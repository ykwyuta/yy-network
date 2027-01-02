//! Moves one packet through the netfilter hooks.

use super::conntrack::{CtConfig, CtInfo, CtTemplate, Dir, Manip, NatRange};
use super::ipset::{IpSets, Meta};
use super::pkt::{bits, from_bits, is_icmp, PROTO_ICMPV6};
use super::*;
use crate::addr::Ipv4Cidr;
use crate::ipv6::Ipv6Cidr;
use crate::network::Layer;
use crate::packet::*;
use std::cmp::Ordering;

/// An interface as the tables see it.
#[derive(Clone, Debug, Default)]
pub struct EnvIface {
    pub name: String,
    pub v4: Option<Ipv4Cidr>,
    pub v6: Option<Ipv6Cidr>,
    pub mtu: u16,
}

/// What the tables can see of the device.
#[derive(Clone, Debug, Default)]
pub struct NfEnv {
    pub now: SimTime,
    pub ifaces: Vec<EnvIface>,
    pub ct: CtConfig,
    /// A connected socket takes this packet; true: a transparent one.
    pub socket: Option<bool>,
    /// Ports with a listening service.
    pub listen: Vec<(u8, u16)>,
}

impl NfEnv {
    fn addr_of(&self, name: &str, v6: bool) -> Option<IpAddr> {
        let i = self.ifaces.iter().find(|i| i.name == name)?;
        if v6 { i.v6.map(|a| a.addr.into()) } else { i.v4.map(|a| a.addr.into()) }
    }
    /// Index into ADDR_TYPES.
    pub(crate) fn addr_type(&self, ip: IpAddr, only: Option<&str>) -> usize {
        let mut on = self.ifaces.iter().filter(|i| only.is_none_or(|n| n == i.name));
        let broadcast = |ip: IpAddr| match ip {
            IpAddr::V4(ip) => ip.is_broadcast() || self.ifaces.iter().filter_map(|i| i.v4).any(|a| a.prefix < 31 && a.broadcast() == ip),
            _ => false,
        };
        if ip.is_unspecified() {
            0
        } else if ip.is_multicast() {
            5
        } else if broadcast(ip) {
            3
        } else if ip.is_loopback() || on.any(|i| i.v4.is_some_and(|a| a.addr == ip) || i.v6.is_some_and(|a| a.addr == ip)) {
            2
        } else {
            1
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
    Reject(RejectWith),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    /// A rule was compared with the packet.
    Rule,
    Policy,
    Conntrack,
    Nat,
    /// Something outside the tables: routing, delivery…
    Note,
}

/// One thing that happened to a packet.
#[derive(Clone, Debug)]
pub struct Step {
    pub hook: Option<Hook>,
    pub table: &'static str,
    pub chain: String,
    /// 1-based rule number.
    pub rule: Option<usize>,
    pub kind: StepKind,
    pub matched: bool,
    pub text: String,
    /// Why it did not match, or what the rule did.
    pub detail: String,
}

/// The way of one packet through the host.
#[derive(Clone, Debug)]
pub struct Traversal {
    pub id: u64,
    pub time: SimTime,
    /// The packet as it came in and as it left.
    pub before: String,
    pub after: String,
    pub iif: Option<String>,
    pub oif: Option<String>,
    pub steps: Vec<Step>,
    pub verdict: Verdict,
    /// Frame that brought the packet (see the packet list).
    pub cause: Option<u64>,
}

impl Traversal {
    /// Hooks the packet went through, in order.
    pub fn hooks(&self) -> Vec<Hook> {
        let mut v: Vec<Hook> = Vec::new();
        for h in self.steps.iter().filter_map(|s| s.hook) {
            if v.last() != Some(&h) {
                v.push(h);
            }
        }
        v
    }
}

/// A packet with the metadata the kernel keeps beside it.
#[derive(Clone, Debug)]
pub struct Skb {
    pub p: Pkt,
    pub iif: Option<String>,
    pub oif: Option<String>,
    pub mark: u32,
    pub mac: Option<MacAddr>,
    /// Switch port it came in through, on a layer 3 switch.
    pub physin: Option<String>,
    /// What `-j CT` chose before the connection exists.
    pub(super) tmpl: CtTemplate,
    /// Deliver to this local port without changing the packet.
    pub tproxy: Option<u16>,
    /// Hosts that get a copy (TEE).
    pub tee: Vec<(Pkt, IpAddr, Option<String>)>,
    pub class: Option<(u16, u16)>,
    /// The helper has seen it.
    pub(super) helped: bool,
    pub pkttype: PktType,
    /// Sent by this host.
    pub local: bool,
    /// Reverse path check: strict, loose.
    pub rpf: (bool, bool),
    /// IPsec: how it came, and how it will leave.
    pub sec_in: Option<crate::ipsec::SecInfo>,
    pub sec_out: Option<crate::ipsec::SecInfo>,
    pub ct: Option<(u64, Dir)>,
    pub(super) info: Option<CtInfo>,
    pub(super) trace: bool,
    /// Ignore the tables (no rules configured).
    pub(crate) off: bool,
    /// Record every comparison, not just the rules that matched.
    pub full: bool,
    /// Pretend that conntrack said this (simulation).
    pub force: Option<CtInfo>,
    pub steps: Vec<Step>,
    pub before: String,
    pub(crate) cause: Option<u64>,
}

/// One-line description of a packet.
pub fn describe(p: &Pkt) -> String {
    let (s, d) = (p.src(), p.dst());
    if let Some((a, b)) = p.ports() {
        let end = std::net::SocketAddr::new;
        return match p.tcp() {
            Some(t) => format!("TCP {} → {} [{}]", end(s, a), end(d, b), t.flags.names()),
            None => format!("UDP {} → {}", end(s, a), end(d, b)),
        };
    }
    let kind = match p {
        _ if p.echo().is_some() => {
            let (id, _, reply) = p.echo().unwrap();
            format!("Echo{} id={id}", if reply { "応答" } else { "要求" })
        }
        Pkt::V4(p) => match &p.payload {
            IpPayload::Icmp(IcmpPacket::DestUnreachable { code, .. }) => unreach_name(*code).to_string(),
            IpPayload::Icmp(_) => "TTL超過".into(),
            _ => String::new(),
        },
        Pkt::V6(p) => match &p.payload {
            crate::ipv6::Ipv6Payload::Icmp(i) => i.summary(),
            _ => String::new(),
        },
    };
    format!("{} {s} → {d} {kind}", proto_name(p.proto())).trim_end().into()
}

impl Skb {
    pub fn new(p: impl Into<Pkt>) -> Self {
        let p = p.into();
        let before = describe(&p);
        Skb {
            p,
            iif: None,
            oif: None,
            mark: 0,
            mac: None,
            physin: None,
            tmpl: CtTemplate::default(),
            tproxy: None,
            tee: vec![],
            class: None,
            helped: false,
            pkttype: PktType::Unicast,
            local: false,
            rpf: (true, true),
            sec_in: None,
            sec_out: None,
            ct: None,
            info: None,
            trace: false,
            off: false,
            full: false,
            force: None,
            steps: vec![],
            before,
            cause: None,
        }
    }
    /// A packet that the tables never see.
    pub(crate) fn bypass(p: impl Into<Pkt>) -> Self {
        Skb { off: true, ..Skb::new(p) }
    }
    pub(super) fn meta(&self, now: SimTime) -> Meta<'_> {
        Meta { mac: self.mac, mark: self.mark, iif: self.iif.as_deref(), oif: self.oif.as_deref(), now }
    }
    pub fn info(&self) -> CtInfo {
        self.force.or(self.info).unwrap_or_default()
    }
    /// Belongs to a connection already (loopback, generated errors).
    pub(crate) fn attach(&mut self, ct: (u64, Dir), info: CtInfo) {
        (self.ct, self.info) = (Some(ct), Some(info));
    }
    pub fn note(&mut self, hook: Option<Hook>, kind: StepKind, text: impl Into<String>, detail: impl Into<String>) {
        if self.off {
            return;
        }
        self.steps.push(Step {
            hook,
            table: "",
            chain: String::new(),
            rule: None,
            kind,
            matched: true,
            text: text.into(),
            detail: detail.into(),
        });
    }
    pub fn finish(self, now: SimTime, verdict: Verdict) -> Traversal {
        Traversal {
            id: 0,
            time: now,
            after: describe(&self.p),
            before: self.before,
            iif: self.iif,
            oif: self.oif,
            steps: self.steps,
            verdict,
            cause: self.cause,
        }
    }
}

pub struct Engine<'a> {
    pub rules: &'a mut Netfilter,
    pub rt: &'a mut NfRuntime,
    pub sets: &'a mut IpSets,
    pub env: &'a NfEnv,
    /// Lines for the device's log.
    pub logs: Vec<(Layer, String)>,
}

enum Flow {
    Next,
    Verdict(Verdict),
    Return,
    Jump(String, bool),
}

impl<'a> Engine<'a> {
    pub fn new(rules: &'a mut Netfilter, rt: &'a mut NfRuntime, sets: &'a mut IpSets, env: &'a NfEnv) -> Self {
        Engine { rules, rt, sets, env, logs: vec![] }
    }

    /// Everything registered at `hook`, in the kernel's priority order.
    pub fn hook(&mut self, hook: Hook, skb: &mut Skb) -> Verdict {
        for &table in hook.tables() {
            if table == "nat" {
                match self.nat(hook, skb) {
                    Verdict::Accept => {}
                    v => return v,
                }
                continue;
            }
            match self.table(hook, table, skb) {
                Verdict::Accept => {}
                v => return v,
            }
            if table == "raw" {
                self.track(hook, skb);
            }
        }
        if matches!(hook, Hook::Input | Hook::Postrouting) {
            if let Some((id, dir)) = skb.ct {
                // (errors and NEW connections have nothing to say yet)
                if !std::mem::replace(&mut skb.helped, true) && skb.p.quoted().is_none() {
                    if let Some(text) = self.rt.ct.help(id, dir, &mut skb.p, self.env.now) {
                        self.logs.push((Layer::Nat, text.clone()));
                        skb.note(Some(hook), StepKind::Conntrack, text, "");
                    }
                }
                if !self.rt.ct.confirm(id) {
                    skb.note(Some(hook), StepKind::Conntrack, "同じ組の接続が先に登録された → 破棄", "");
                    return Verdict::Drop;
                }
            }
        }
        Verdict::Accept
    }

    fn track(&mut self, hook: Hook, skb: &mut Skb) {
        let loaded = self.rules.uses_conntrack() || !self.rt.ct.is_empty();
        if skb.info.is_some() || !loaded {
            return;
        }
        let (info, ct, why) = self.rt.ct.track(&skb.p, self.env.now, &self.env.ct, &skb.tmpl);
        (skb.info, skb.ct) = (Some(info), ct);
        let detail = match ct.and_then(|(id, d)| self.rt.ct.entries.get(&id).map(|e| (e, d))) {
            Some((e, d)) => format!(
                "接続 #{} ({}) {}{}",
                e.id,
                if d == Dir::Original { "行き" } else { "戻り" },
                e.orig.text(),
                if e.orig.proto == PROTO_TCP { format!(" TCP {}", e.tcp.name()) } else { String::new() }
            ),
            None => why.into(),
        };
        if info == CtInfo::Invalid {
            self.logs.push((Layer::Nat, format!("conntrack: INVALID ({why})")));
        }
        skb.note(Some(hook), StepKind::Conntrack, format!("conntrack: {}", skb.info().name()), detail);
    }

    fn nat(&mut self, hook: Hook, skb: &mut Skb) -> Verdict {
        let Some((id, dir)) = skb.ct else { return Verdict::Accept };
        let m = match hook {
            Hook::Prerouting | Hook::Output => Manip::Dst,
            _ => Manip::Src,
        };
        let done = self.rt.ct.entries.get(&id).is_none_or(|e| match m {
            Manip::Src => e.src_done,
            Manip::Dst => e.dst_done,
        });
        if matches!(skb.info, Some(CtInfo::New | CtInfo::Related)) && skb.p.quoted().is_none() && !done {
            // only the first packet of a connection consults the nat table
            match self.table(hook, "nat", skb) {
                Verdict::Accept => {}
                v => return v,
            }
            let done = self.rt.ct.entries.get(&id).is_none_or(|e| match m {
                Manip::Src => e.src_done,
                Manip::Dst => e.dst_done,
            });
            if !done {
                // no rule: keep the address, but the tuple must stay unique
                let e = &self.rt.ct.entries[&id];
                let cur = e.reply.invert();
                let ip = if m == Manip::Src { cur.src.0 } else { cur.dst.0 };
                let range = NatRange { ips: Some((ip, ip)), ports: None, random: false };
                let rnd = self.rt.rand();
                if self.rt.ct.setup_nat(id, range, m, rnd).is_err() {
                    return Verdict::Drop;
                }
            }
        }
        let before = describe(&skb.p);
        if self.rt.ct.translate(id, dir, m, &mut skb.p) {
            let what = if m == Manip::Src { "送信元" } else { "宛先" };
            let after = describe(&skb.p);
            self.logs.push((Layer::Nat, format!("iptables NAT ({}): {what}を変換 {before} ⇒ {after}", hook.name())));
            skb.note(Some(hook), StepKind::Nat, format!("NAT: {what}を変換"), format!("{before} ⇒ {after}"));
            if let Some(s) = skb.steps.last_mut() {
                s.table = "nat";
            }
        }
        Verdict::Accept
    }

    fn table(&mut self, hook: Hook, table: &'static str, skb: &mut Skb) -> Verdict {
        let Some(ti) = self.rules.tables.iter().position(|t| t.name == table) else { return Verdict::Accept };
        *self.rt.seen.entry((hook, table)).or_default() += 1;
        let find = |t: &Table, n: &str| t.chains.iter().position(|c| c.name == n);
        let Some(base) = find(&self.rules.tables[ti], hook.name()) else { return Verdict::Accept };
        let len = skb.p.total_len() as u64;
        let mut stack: Vec<(usize, usize)> = Vec::new();
        let (mut ci, mut ri) = (base, 0);
        loop {
            let chain = &mut self.rules.tables[ti].chains[ci];
            let Some(rule) = chain.rules.get_mut(ri) else {
                // end of the chain
                if let Some((c, r)) = stack.pop() {
                    (ci, ri) = (c, r);
                    continue;
                }
                let chain = &mut self.rules.tables[ti].chains[base];
                chain.pkts += 1;
                chain.bytes += len;
                let accept = chain.policy.unwrap_or(true);
                let name = if accept { "ACCEPT" } else { "DROP" };
                let interesting = !chain.rules.is_empty() || !accept;
                if skb.trace {
                    self.trace_line(table, hook.name(), "policy", 1, skb);
                }
                if interesting || skb.full {
                    let (rules, text) = (self.rules.tables[ti].chains[base].rules.len(), format!("ポリシー {name}"));
                    skb.steps.push(Step {
                        hook: Some(hook),
                        table,
                        chain: hook.name().into(),
                        rule: None,
                        kind: StepKind::Policy,
                        matched: true,
                        text,
                        detail: if rules == 0 { "ルールなし".into() } else { "どのルールでも決まらなかった".into() },
                    });
                }
                if !accept {
                    self.logs.push((Layer::Acl, format!("iptables {table}/{}: ポリシー DROP → 破棄", hook.name())));
                }
                return if accept { Verdict::Accept } else { Verdict::Drop };
            };
            let r = rule.eval(skb, self.env, self.rt, self.sets);
            let name = chain.name.clone();
            let n = ri + 1;
            if let Err(why) = r {
                if skb.full {
                    let text = chain.rules[ri].spec.args().trim().to_string();
                    skb.steps.push(Step {
                        hook: Some(hook),
                        table,
                        chain: name,
                        rule: Some(n),
                        kind: StepKind::Rule,
                        matched: false,
                        text,
                        detail: why,
                    });
                }
                ri += 1;
                continue;
            }
            rule.pkts += 1;
            rule.bytes += len;
            let (spec, args) = (rule.spec.clone(), rule.spec.args().trim().to_string());
            if skb.trace {
                let kind = if spec.target == Target::Return { "return" } else { "rule" };
                self.trace_line(table, &name, kind, n, skb);
            }
            skb.steps.push(Step {
                hook: Some(hook),
                table,
                chain: name.clone(),
                rule: Some(n),
                kind: StepKind::Rule,
                matched: true,
                text: args.clone(),
                detail: String::new(),
            });
            let at = skb.steps.len() - 1;
            let (flow, detail) = self.target(hook, &spec.target, skb);
            skb.steps[at].detail = detail;
            match flow {
                Flow::Next => ri += 1,
                Flow::Verdict(v) => {
                    let layer = if table == "nat" { Layer::Nat } else { Layer::Acl };
                    let tail = match v {
                        Verdict::Accept => "",
                        Verdict::Drop => " → 破棄",
                        Verdict::Reject(_) => " → 拒否を通知して破棄",
                    };
                    self.logs.push((layer, format!("iptables {table}/{name} ルール{n} に一致 [{args}]{tail}")));
                    return v;
                }
                Flow::Return => match stack.pop() {
                    Some((c, r)) => (ci, ri) = (c, r),
                    None => ri = usize::MAX - 1, // the policy decides
                },
                Flow::Jump(to, goto) => {
                    let Some(next) = find(&self.rules.tables[ti], &to) else {
                        ri += 1;
                        continue;
                    };
                    if !goto {
                        stack.push((ci, ri + 1));
                    }
                    (ci, ri) = (next, 0);
                }
            }
        }
    }

    fn bind(&mut self, skb: &mut Skb, range: NatRange, m: Manip) -> (Flow, String) {
        let Some((id, _)) = skb.ct else { return (Flow::Verdict(Verdict::Accept), "追跡されていない".into()) };
        let rnd = self.rt.rand();
        match self.rt.ct.setup_nat(id, range, m, rnd) {
            Ok(Some((a, b))) => {
                let (x, y) = if m == Manip::Src { (a.src, b.src) } else { (a.dst, b.dst) };
                let t = if is_icmp(a.proto) && m == Manip::Dst {
                    format!("{} → {}", x.0, y.0)
                } else if matches!(a.proto, PROTO_TCP | PROTO_UDP | PROTO_ICMP | PROTO_ICMPV6) {
                    format!("{} → {}", std::net::SocketAddr::new(x.0, x.1), std::net::SocketAddr::new(y.0, y.1))
                } else {
                    format!("{} → {}", x.0, y.0)
                };
                (Flow::Verdict(Verdict::Accept), format!("この接続の{}を {t} に割り当て", if m == Manip::Src { "送信元" } else { "宛先" }))
            }
            Ok(None) => (Flow::Verdict(Verdict::Accept), "変換は不要 (アドレスは同じ)".into()),
            Err(()) => (Flow::Verdict(Verdict::Drop), "使えるポートが残っていない".into()),
        }
    }

    fn target(&mut self, hook: Hook, t: &Target, skb: &mut Skb) -> (Flow, String) {
        let range = |n: &NatSpec| NatRange { ips: n.ips, ports: n.ports, random: n.random };
        match t {
            Target::None => (Flow::Next, "カウントのみ → 次のルールへ".into()),
            Target::Accept => (Flow::Verdict(Verdict::Accept), "許可 (このテーブルは終了)".into()),
            Target::Drop => (Flow::Verdict(Verdict::Drop), "破棄".into()),
            Target::Return => (Flow::Return, "呼び出し元のチェインへ戻る".into()),
            Target::Jump(c) => (Flow::Jump(c.clone(), false), format!("チェイン {c} へ")),
            Target::Goto(c) => (Flow::Jump(c.clone(), true), format!("チェイン {c} へ (戻らない)")),
            Target::Reject(w) => (Flow::Verdict(Verdict::Reject(*w)), format!("{} を返して破棄", w.name())),
            Target::Log { prefix, options, .. } => {
                let line = kernel_line(prefix, hook, skb, options);
                self.rt.kernel_log(self.env.now, line.clone());
                self.logs.push((Layer::Sys, format!("kernel: {line}")));
                (Flow::Next, "カーネルログに記録 → 次のルールへ".into())
            }
            Target::NfLog { prefix, group } => {
                let line = kernel_line(prefix, hook, skb, &[]);
                self.rt.kernel_log(self.env.now, format!("[nflog:{group}] {line}"));
                (Flow::Next, format!("nflog グループ {group} に記録 → 次のルールへ"))
            }
            Target::NfQueue { num, last, bypass } => {
                let flow = bits(skb.p.src()) ^ bits(skb.p.dst());
                let num = num + (flow % (u128::from(last - num) + 1)) as u16;
                match (self.rt.queues.get(&num).copied(), bypass) {
                    (Some(accept), _) => {
                        *self.rt.queued.entry(num).or_default() += 1;
                        let v = if accept { Verdict::Accept } else { Verdict::Drop };
                        (Flow::Verdict(v), format!("キュー {num} の受信プログラムが{}と回答", if accept { "許可" } else { "破棄" }))
                    }
                    (None, true) => (Flow::Verdict(Verdict::Accept), format!("キュー {num} に受信プログラムがない → 許可")),
                    (None, false) => (Flow::Verdict(Verdict::Drop), format!("キュー {num} に受信プログラムがない → 破棄")),
                }
            }
            Target::Snat(n) => self.bind(skb, range(n), Manip::Src),
            Target::Dnat(n) => self.bind(skb, range(n), Manip::Dst),
            Target::Masquerade(n) => match skb.oif.as_deref().and_then(|o| self.env.addr_of(o, skb.p.is_v6())) {
                Some(ip) => self.bind(skb, NatRange { ips: Some((ip, ip)), ..range(n) }, Manip::Src),
                // loopback has 127.0.0.1, and local traffic needs no masquerading
                None if skb.oif.as_deref() == Some("lo") => (Flow::Verdict(Verdict::Accept), "lo では変換しない".into()),
                None => (Flow::Verdict(Verdict::Drop), "出力インターフェースにアドレスがない".into()),
            },
            Target::Redirect(n) => {
                let ip = match hook {
                    Hook::Output if skb.p.is_v6() => Some(std::net::Ipv6Addr::LOCALHOST.into()),
                    Hook::Output => Some(std::net::Ipv4Addr::LOCALHOST.into()),
                    _ => skb.iif.as_deref().and_then(|i| self.env.addr_of(i, skb.p.is_v6())),
                };
                match ip {
                    Some(ip) => self.bind(skb, NatRange { ips: Some((ip, ip)), ..range(n) }, Manip::Dst),
                    None => (Flow::Verdict(Verdict::Drop), "入力インターフェースにアドレスがない".into()),
                }
            }
            Target::Netmap(n) => {
                let m = if matches!(hook, Hook::Prerouting | Hook::Output) { Manip::Dst } else { Manip::Src };
                let old = if m == Manip::Src { skb.p.src() } else { skb.p.dst() };
                let ip = from_bits(n.addr, bits(n.addr) | (bits(old) & !n.mask));
                self.bind(skb, NatRange { ips: Some((ip, ip)), ports: None, random: false }, m)
            }
            Target::Mark { value, mask } => {
                skb.mark = (skb.mark & !mask) ^ value;
                (Flow::Next, format!("mark = {:#x} → 次のルールへ", skb.mark))
            }
            Target::ConnMarkSet { .. } | Target::ConnMarkSave { .. } | Target::ConnMarkRestore { .. } => {
                let Some(e) = skb.ct.and_then(|(id, _)| self.rt.ct.entries.get_mut(&id)) else {
                    return (Flow::Next, "追跡されていない → 次のルールへ".into());
                };
                match t {
                    Target::ConnMarkSet { value, mask } => e.mark = (e.mark & !mask) ^ value,
                    Target::ConnMarkSave { nf, ct } => e.mark = (e.mark & !ct) ^ (skb.mark & nf),
                    Target::ConnMarkRestore { nf, ct } => skb.mark = (skb.mark & !nf) ^ (e.mark & ct),
                    _ => {}
                }
                (Flow::Next, format!("mark = {:#x}, connmark = {:#x} → 次のルールへ", skb.mark, e.mark))
            }
            Target::Tos { value, mask } => {
                let tos = ((skb.p.dscp() << 2) & !mask) ^ value;
                *skb.p.dscp_mut() = tos >> 2;
                (Flow::Next, format!("TOS = {tos:#04x} → 次のルールへ"))
            }
            Target::Dscp(v) => {
                *skb.p.dscp_mut() = *v;
                (Flow::Next, format!("DSCP = {v:#04x} → 次のルールへ"))
            }
            Target::Ttl(_, op, n) => {
                let old = skb.p.ttl();
                *skb.p.ttl_mut() = match op {
                    Ordering::Equal => *n,
                    Ordering::Less => old.saturating_sub(*n),
                    Ordering::Greater => old.saturating_add(*n),
                };
                (Flow::Next, format!("TTL {old} → {} → 次のルールへ", skb.p.ttl()))
            }
            Target::TcpMss(want) => {
                let mtu = |n: &Option<String>| {
                    let n = n.as_deref()?;
                    self.env.ifaces.iter().find(|i| i.name == n).map(|i| i.mtu)
                };
                let path = [mtu(&skb.iif), mtu(&skb.oif)].into_iter().flatten().min().unwrap_or(1500);
                let header = if skb.p.is_v6() { 60 } else { 40 };
                let Some(s) = skb.p.tcp_mut() else { return (Flow::Next, String::new()) };
                let old = s.mss;
                let new = match want {
                    Some(n) => *n,
                    // clamping never raises the value
                    None => path.saturating_sub(header).min(old.unwrap_or(536)),
                };
                // like the kernel: --set-mss does not increase it either
                s.mss = Some(old.map_or(new, |o| o.min(new)));
                (Flow::Next, format!("MSS {} → {} → 次のルールへ", old.map_or("なし".into(), |o| o.to_string()), s.mss.unwrap_or(0)))
            }
            Target::NoTrack => self.ct_target(&CtSpec { notrack: true, ..Default::default() }, skb),
            Target::Ct(c) => self.ct_target(c, skb),
            Target::Trace => {
                skb.trace = true;
                (Flow::Next, "以降のルールをカーネルログに記録 → 次のルールへ".into())
            }
            Target::Tee { gateway, oif } => {
                skb.tee.push((skb.p.clone(), *gateway, oif.clone()));
                (Flow::Next, format!("複製を {gateway} へ送る → 次のルールへ"))
            }
            Target::Classify(a, b) => {
                skb.class = Some((*a, *b));
                (Flow::Next, format!("優先度クラス {a:x}:{b:x} を付ける → 次のルールへ"))
            }
            Target::TProxy { port, value, mask, .. } => {
                let proto = skb.p.proto();
                if self.env.socket.is_none() && !self.env.listen.contains(&(proto, *port)) {
                    return (Flow::Verdict(Verdict::Drop), format!("ポート {port} で待ち受けるソケットがない → 破棄"));
                }
                skb.mark = (skb.mark & !mask) ^ value;
                skb.tproxy = Some(*port);
                (Flow::Verdict(Verdict::Accept), format!("宛先を変えずに自機のポート {port} へ (mark = {:#x})", skb.mark))
            }
            Target::Set { add, del, exist, timeout } => {
                let meta = skb.meta(self.env.now);
                let mut done = vec![];
                if let Some(r) = add {
                    match self.sets.add_packet(r, &skb.p, &meta, *exist, *timeout) {
                        Some(e) => done.push(format!("{} に {e} を追加", r.name)),
                        None => done.push(format!("{} に登録済みか追加できない", r.name)),
                    }
                }
                if let Some(r) = del {
                    match self.sets.del_packet(r, &skb.p, &meta) {
                        Some(e) => done.push(format!("{} から {e} を削除", r.name)),
                        None => done.push(format!("{} にない", r.name)),
                    }
                }
                (Flow::Next, format!("ipset {} → 次のルールへ", done.join("、")))
            }
            Target::Checksum => (Flow::Next, "チェックサムを計算 → 次のルールへ".into()),
        }
    }

    fn ct_target(&mut self, c: &CtSpec, skb: &mut Skb) -> (Flow, String) {
        if skb.info.is_some() {
            return (Flow::Next, "追跡済み → 次のルールへ".into());
        }
        if c.notrack {
            skb.info = Some(CtInfo::Untracked);
            return (Flow::Next, "この接続は追跡しない (UNTRACKED) → 次のルールへ".into());
        }
        let mut done = vec![];
        if let Some(z) = &c.zone {
            let id = z.id.unwrap_or(skb.mark as u16);
            skb.tmpl.zone = match z.only {
                None => (id, id),
                Some(Dir::Original) => (id, 0),
                Some(Dir::Reply) => (0, id),
            };
            done.push(format!("ゾーン {id}"));
        }
        if let Some(h) = &c.helper {
            skb.tmpl.helper = Some(h.clone());
            done.push(format!("ヘルパー {h}"));
        }
        if let Some(t) = &c.timeout {
            skb.tmpl.timeout = Some(t.clone());
            done.push(format!("タイムアウト {t}"));
        }
        (Flow::Next, format!("conntrack に{}を指定 → 次のルールへ", done.join("・")))
    }

    fn trace_line(&mut self, table: &str, chain: &str, kind: &str, n: usize, skb: &Skb) {
        let line = kernel_line(&format!("TRACE: {table}:{chain}:{kind}:{n} "), Hook::Prerouting, skb, &[]);
        self.rt.kernel_log(self.env.now, line);
    }
}

/// The text the LOG target writes.
fn kernel_line(prefix: &str, hook: Hook, skb: &Skb, options: &[String]) -> String {
    let p = &skb.p;
    let tos = p.dscp() << 2;
    let mut s = format!("{prefix}IN={} OUT={} ", skb.iif.as_deref().unwrap_or(""), skb.oif.as_deref().unwrap_or(""));
    if let Some(port) = &skb.physin {
        s.push_str(&format!("PHYSIN={port} "));
    }
    if let (Some(mac), Hook::Prerouting | Hook::Input | Hook::Forward) = (skb.mac, hook) {
        s.push_str(&format!("MAC={mac} "));
    }
    s.push_str(&format!("SRC={} DST={} LEN={} ", p.src(), p.dst(), p.total_len()));
    s.push_str(&match p {
        Pkt::V4(p) => format!(
            "TOS={:#04x} PREC={:#04x} TTL={} ID={} {}",
            tos & 0x1e,
            tos & 0xe0,
            p.ttl,
            p.id,
            if p.df { "DF " } else { "" }
        ),
        Pkt::V6(p) => format!("TC={tos} HOPLIMIT={} FLOWLBL=0 ", p.hop_limit),
    });
    s.push_str(&format!("PROTO={} ", proto_name(p.proto())));
    if let Some(t) = p.tcp() {
        s.push_str(&format!("SPT={} DPT={} ", t.src_port, t.dst_port));
        if options.iter().any(|o| o == "--log-tcp-sequence") {
            s.push_str(&format!("SEQ={} ACK={} ", t.seq, t.ack));
        }
        s.push_str(&format!("WINDOW={} RES=0x00 {} URGP=0 ", t.window, t.flags.names().replace(',', " ")));
    } else if let Some(u) = p.udp() {
        s.push_str(&format!("SPT={} DPT={} LEN={} ", u.src_port, u.dst_port, u.payload.len() + 8));
    } else if let Some((ty, code)) = p.icmp_type() {
        s.push_str(&format!("TYPE={ty} CODE={code} "));
        if let Some((id, seq, _)) = p.echo() {
            s.push_str(&format!("ID={id} SEQ={seq} "));
        }
    }
    if options.iter().any(|o| o == "--log-uid") && skb.local {
        s.push_str("UID=0 GID=0 ");
    }
    if skb.mark != 0 {
        s.push_str(&format!("MARK={:#x} ", skb.mark));
    }
    s.trim_end().to_string()
}
