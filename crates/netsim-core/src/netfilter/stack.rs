//! Netfilter inside the IP stack, and the commands around it.

use super::conntrack::{CtConfig, CtEntry, CtInfo, Dir};
use super::engine::{Engine, EnvIface, NfEnv, Skb, Verdict};
use super::route::Policy;
use super::shell::{self, Host, ROUTE_LOCALNET, RP_FILTER};
use super::{parse, Hook, Pkt, PktType, RejectWith};
use crate::addr::Ipv4Cidr;
use crate::device::Ctx;
use crate::ipnode::{IpNode, RouteHit};
use crate::ipv6::{Icmp6, Ipv6Packet, Ipv6Payload, RouteHit6};
use crate::network::Layer;
use crate::packet::*;
use crate::terminal::CommandSink;
use crate::{tcp, SimTime, SEC};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A here-document being typed.
#[derive(Clone, Debug)]
pub struct HereDoc {
    line: String,
    end: String,
    text: String,
}

/// Where policy routing sends a packet.
pub(crate) enum Way<T> {
    /// To our own sockets, whatever its destination.
    Local,
    Out(T),
    /// The chosen route leads nowhere.
    None,
}

impl IpNode {
    pub(crate) fn nf_active(&self) -> bool {
        !self.netfilter.is_empty() || !self.linux.v6.is_empty() || !self.rt.nf.ct.is_empty()
    }

    /// Conntrack reassembles fragments before anything else sees them.
    pub(crate) fn nf_defrag(&self) -> bool {
        self.netfilter.uses_conntrack() || !self.rt.nf.ct.is_empty()
    }

    /// The Linux settings as the commands see them.
    pub fn firewall(&self) -> Host {
        Host { v4: self.netfilter.clone(), linux: self.linux.clone(), forwarding: self.forwarding }
    }

    pub fn set_firewall(&mut self, h: Host) {
        (self.netfilter, self.linux, self.forwarding) = (h.v4, h.linux, h.forwarding);
    }

    pub fn nf_env(&self, now: SimTime) -> NfEnv {
        let extra = self.extra_ips().map(|(i, ip)| EnvIface { name: self.ifaces[i].name.clone(), v4: Some(Ipv4Cidr::new(ip, 32)), v6: None, mtu: self.ifaces[i].mtu });
        let lo = self.loopback_ips.iter().map(|ip| EnvIface { name: "lo".into(), v4: Some(Ipv4Cidr::new(*ip, 32)), v6: None, mtu: 65535 });
        let ifaces = self.ifaces.iter().filter(|i| i.enabled);
        let sockets = self.netfilter.uses_sockets() || self.linux.v6.uses_sockets();
        NfEnv {
            now,
            ifaces: ifaces.map(|i| EnvIface { name: i.name.clone(), v4: i.addr, v6: i.addr6, mtu: i.mtu }).chain(extra).chain(lo).collect(),
            ct: CtConfig { sysctl: self.linux.sysctl.clone(), policies: self.linux.timeouts.clone() },
            socket: None,
            listen: if sockets { self.listen_ports() } else { vec![] },
        }
    }

    /// Is there a connected socket for the packet? true: a transparent one.
    pub(super) fn nf_socket(&self, p: &Pkt) -> Option<bool> {
        let (s, d) = p.ports()?;
        p.tcp()?;
        self.rt.conns.contains_key(&(p.dst(), d, p.src(), s)).then(|| !self.has_address(p.dst()))
    }

    pub(crate) fn has_address(&self, ip: IpAddr) -> bool {
        ip.is_loopback()
            || matches!(ip, IpAddr::V4(ip) if self.is_my_ip(ip))
            || self.ifaces.iter().any(|i| {
                i.enabled && (i.addr.is_some_and(|a| a.addr == ip) || i.addr6.is_some_and(|a| a.addr == ip))
            })
    }

    /// Wrap a packet for its way through the tables.
    pub(crate) fn nf_skb(&self, ctx: &Ctx, p: impl Into<Pkt>) -> Skb {
        if !self.nf_active() {
            return Skb::bypass(p);
        }
        Skb { cause: ctx.trace_cause, ..Skb::new(p) }
    }

    pub(crate) fn nf_received(&self, ctx: &Ctx, ifx: usize, from: crate::MacAddr, pkttype: PktType, p: impl Into<Pkt>) -> Skb {
        let mut skb = self.nf_skb(ctx, p);
        if !skb.off {
            skb.iif = Some(self.ifaces[ifx].name.clone());
            skb.mac = Some(from);
            skb.physin = self.rt.nf.physin.clone();
            skb.pkttype = pkttype;
            skb.sec_in = self.rt.ipsec.inbound.clone();
            skb.rpf = self.nf_rpf(ifx, skb.p.src());
        }
        skb
    }

    /// Would an answer to `src` leave through `ifx` (strict) / at all (loose)?
    pub(crate) fn nf_rpf(&self, ifx: usize, src: IpAddr) -> (bool, bool) {
        if src.is_unspecified() {
            return (true, true);
        }
        let hit = match src {
            IpAddr::V4(src) => self.lookup_from(None, src).map(|h| h.iface),
            IpAddr::V6(src) => self.lookup6(src).map(|h| h.iface),
        };
        (hit == Some(ifx), hit.is_some())
    }

    /// `net.ipv4.conf.all.rp_filter`: the routing code drops impossible sources.
    pub(crate) fn rp_filtered(&self, ifx: usize, src: Ipv4Addr) -> bool {
        let (strict, loose) = match self.linux.flag(RP_FILTER) {
            0 => return false,
            _ => self.nf_rpf(ifx, src.into()),
        };
        !(if self.linux.flag(RP_FILTER) == 1 { strict } else { loose })
    }

    pub(crate) fn route_localnet(&self) -> bool {
        self.linux.flag(ROUTE_LOCALNET) != 0
    }

    /// The routing rules before the `main` table.
    pub(crate) fn policy4(&self, mark: u32, src: Ipv4Addr, dst: Ipv4Addr, iif: Option<&str>) -> Option<Way<RouteHit>> {
        self.policy4_by(&self.linux.policy, mark, src, dst, iif)
    }

    pub(super) fn policy4_by(&self, policy: &Policy, mark: u32, src: Ipv4Addr, dst: Ipv4Addr, iif: Option<&str>) -> Option<Way<RouteHit>> {
        let (rule, r) = policy.lookup(mark, src.into(), dst.into(), iif)?;
        if r.local {
            return Some(Way::Local);
        }
        let via = match r.via {
            Some(IpAddr::V4(v)) => Some(v),
            _ => None,
        };
        let iface = match &r.dev {
            Some(d) => self.iface_by_name(d).filter(|i| self.ifaces[*i].enabled),
            None => via.and_then(|v| self.lookup(v)).filter(|h| Some(h.next_hop) == via).map(|h| h.iface),
        };
        Some(iface.map_or(Way::None, |iface| {
            Way::Out(RouteHit { iface, next_hop: via.unwrap_or(dst), desc: format!("ip rule {} → テーブル {}", rule.pref, r.table) })
        }))
    }

    pub(crate) fn policy6(&self, mark: u32, src: Ipv6Addr, dst: Ipv6Addr, iif: Option<&str>) -> Option<Way<RouteHit6>> {
        self.policy6_by(&self.linux.policy, mark, src, dst, iif)
    }

    pub(super) fn policy6_by(&self, policy: &Policy, mark: u32, src: Ipv6Addr, dst: Ipv6Addr, iif: Option<&str>) -> Option<Way<RouteHit6>> {
        let (_, r) = policy.lookup(mark, src.into(), dst.into(), iif)?;
        if r.local {
            return Some(Way::Local);
        }
        let via = match r.via {
            Some(IpAddr::V6(v)) => Some(v),
            _ => None,
        };
        let iface = match &r.dev {
            Some(d) => self.iface_by_name(d).filter(|i| self.ifaces[*i].enabled),
            None => via.and_then(|v| self.lookup6(v)).filter(|h| Some(h.next_hop) == via).map(|h| h.iface),
        };
        Some(iface.map_or(Way::None, |iface| Way::Out(RouteHit6 { iface, next_hop: via.unwrap_or(dst) })))
    }

    /// The way out for an IPv4 packet, policy routing included.
    pub(crate) fn route4(&self, mark: u32, src: Ipv4Addr, dst: Ipv4Addr, iif: Option<&str>) -> Option<RouteHit> {
        self.route4_by(&self.linux.policy, mark, src, dst, iif)
    }

    pub(super) fn route4_by(&self, policy: &Policy, mark: u32, src: Ipv4Addr, dst: Ipv4Addr, iif: Option<&str>) -> Option<RouteHit> {
        match self.policy4_by(policy, mark, src, dst, iif) {
            Some(Way::Out(h)) => Some(h),
            Some(_) => None,
            None => self.lookup_from((!src.is_unspecified()).then_some(src), dst),
        }
    }

    pub(crate) fn route6(&self, mark: u32, src: Ipv6Addr, dst: Ipv6Addr, iif: Option<&str>) -> Option<RouteHit6> {
        self.route6_by(&self.linux.policy, mark, src, dst, iif)
    }

    pub(super) fn route6_by(&self, policy: &Policy, mark: u32, src: Ipv6Addr, dst: Ipv6Addr, iif: Option<&str>) -> Option<RouteHit6> {
        match self.policy6_by(policy, mark, src, dst, iif) {
            Some(Way::Out(h)) => Some(h),
            Some(_) => None,
            None => self.lookup6(dst),
        }
    }

    /// Run the hook. False: the packet is gone.
    pub(crate) fn nf_hook(&mut self, ctx: &mut Ctx, hook: Hook, skb: &mut Skb) -> bool {
        if skb.off {
            return true;
        }
        let mut env = self.nf_env(ctx.now);
        if !env.listen.is_empty() {
            env.socket = self.nf_socket(&skb.p);
        }
        let rules = if skb.p.is_v6() { &mut self.linux.v6 } else { &mut self.netfilter };
        let mut engine = Engine::new(rules, &mut self.rt.nf, &mut self.linux.sets, &env);
        let v = engine.hook(hook, skb);
        for (layer, text) in engine.logs {
            ctx.log(layer, text);
        }
        for (copy, gateway, oif) in std::mem::take(&mut skb.tee) {
            self.nf_tee(ctx, copy, gateway, oif);
        }
        if v == Verdict::Accept {
            return true;
        }
        self.nf_end(ctx, skb, v);
        if let Verdict::Reject(with) = v {
            self.nf_reject(ctx, skb, with);
        }
        false
    }

    /// Send the copy of a packet that TEE made straight to its gateway.
    fn nf_tee(&mut self, ctx: &mut Ctx, copy: Pkt, gateway: IpAddr, oif: Option<String>) {
        let dev = oif.and_then(|o| self.iface_by_name(&o));
        let hit = match gateway {
            IpAddr::V4(g) => self.lookup(g).map(|h| (h.iface, IpAddr::V4(h.next_hop))),
            IpAddr::V6(g) => self.lookup6(g).map(|h| (h.iface, IpAddr::V6(h.next_hop))),
        };
        let Some((iface, next_hop)) = dev.map(|d| (d, gateway)).or(hit) else {
            ctx.log(Layer::L3, format!("TEE: {gateway} への経路がない → 複製を破棄"));
            return;
        };
        ctx.log(Layer::L3, format!("TEE: 複製を {gateway} へ送信 ({})", self.ifaces[iface].name));
        match (copy, next_hop) {
            (Pkt::V4(p), IpAddr::V4(n)) => self.output(ctx, iface, n, p, true),
            (Pkt::V6(p), IpAddr::V6(n)) => self.queue6(ctx, RouteHit6 { iface, next_hop: n }, p),
            _ => {}
        }
    }

    /// The packet is done: keep its history for the display.
    pub(crate) fn nf_end(&mut self, ctx: &Ctx, skb: &mut Skb, v: Verdict) {
        if skb.off || skb.steps.is_empty() {
            return;
        }
        let mut copy = skb.clone();
        copy.steps = std::mem::take(&mut skb.steps);
        self.rt.nf.remember(copy.finish(ctx.now, v));
    }

    /// Errors about this packet belong to its connection (nf_ct_attach).
    pub(crate) fn nf_attach(&mut self, skb: &Skb) {
        self.rt.nf.attach = skb.ct.map(|(id, d)| (id, d.other()));
    }

    pub(crate) fn nf_take_attached(&mut self, skb: &mut Skb) {
        if let Some((id, d)) = self.rt.nf.attach.take() {
            if !skb.off && self.rt.nf.ct.entries.contains_key(&id) {
                skb.attach((id, d), CtInfo::Related);
            }
        }
    }

    fn nf_reject(&mut self, ctx: &mut Ctx, skb: &Skb, with: RejectWith) {
        let p = &skb.p;
        let broadcast = p.dst() == IpAddr::V4(Ipv4Addr::BROADCAST);
        if broadcast || p.dst().is_multicast() || p.src().is_unspecified() || p.src().is_multicast() {
            return;
        }
        let iface = skb.iif.as_ref().and_then(|n| self.iface_by_name(n));
        let answer: Pkt = if with == RejectWith::TcpReset {
            let Some(rst) = p.tcp().and_then(tcp::reset_for) else { return };
            match p {
                Pkt::V4(p) => Ipv4Packet::new(p.dst, p.src, IpPayload::Tcp(rst)).into(),
                Pkt::V6(p) => Ipv6Packet::new(p.dst, p.src, Ipv6Payload::Tcp(rst)).into(),
            }
        } else {
            if p.quoted().is_some() || p.is_ndp() || p.later_fragment() {
                return; // never errors about errors
            }
            let mut original = p.encode();
            match p {
                Pkt::V4(p) => {
                    original.truncate(28);
                    let src = match iface {
                        Some(i) => self.ifaces[i].addr.map(|a| a.addr),
                        None => Some(p.src),
                    };
                    let icmp = IcmpPacket::DestUnreachable { code: with.code(), original, mtu: 0 };
                    Ipv4Packet::new(src.unwrap_or(p.dst), p.src, IpPayload::Icmp(icmp)).into()
                }
                Pkt::V6(p) => {
                    original.truncate(1232);
                    let src = if self.has_address(p.dst.into()) { None } else { iface.and_then(|i| self.ifaces[i].addr6) };
                    let src = match (src, skb.local) {
                        (_, true) => p.src,
                        (a, _) => a.map_or(p.dst, |a| a.addr),
                    };
                    Ipv6Packet::new(src, p.src, Ipv6Payload::Icmp(Icmp6::Unreachable { code: with.code(), original })).into()
                }
            }
        };
        ctx.log(Layer::Acl, format!("REJECT: {} を {} へ返送", with.name(), p.src()));
        if skb.local {
            // the sender is us; its socket is busy sending right now
            self.rt.nf.local_in.push(answer);
            return;
        }
        self.nf_attach(skb);
        self.send_pkt(ctx, answer);
        self.rt.nf.attach = None;
    }

    fn send_pkt(&mut self, ctx: &mut Ctx, p: Pkt) {
        match p {
            Pkt::V4(p) => self.send_ip(ctx, p),
            Pkt::V6(p) => self.send6(ctx, p),
        };
    }

    /// A packet that a routing daemon (or neighbour discovery) sends on `ifx`
    /// itself: OUTPUT and POSTROUTING still apply.
    pub(crate) fn nf_originate(&mut self, ctx: &mut Ctx, ifx: usize, p: impl Into<Pkt>) -> Option<Pkt> {
        let mut skb = self.nf_skb(ctx, p);
        if !skb.off {
            (skb.local, skb.oif) = (true, Some(self.ifaces[ifx].name.clone()));
        }
        if !self.nf_hook(ctx, Hook::Output, &mut skb) || !self.nf_hook(ctx, Hook::Postrouting, &mut skb) {
            return None;
        }
        self.nf_end(ctx, &mut skb, Verdict::Accept);
        Some(skb.p)
    }

    pub(crate) fn nf_tick(&mut self, ctx: &mut Ctx) {
        for p in std::mem::take(&mut self.rt.nf.local_in) {
            if self.ifaces.is_empty() {
                continue;
            }
            match p {
                Pkt::V4(p) => self.local_deliver(ctx, 0, p),
                Pkt::V6(p) => self.deliver6(ctx, p),
            }
        }
        self.rt.nf.ct.expire(ctx.now);
        if self.rt.nf.hashlimit.len() > 4096 {
            let now = ctx.now;
            self.rt.nf.hashlimit.retain(|_, b| now.saturating_sub(b.last) < 60 * SEC);
        }
    }

    /// An ICMP error about a connection that is still being opened ends it,
    /// like ECONNREFUSED / EHOSTUNREACH.
    pub(crate) fn tcp_unreachable(&mut self, ctx: &mut Ctx, key: tcp::ConnKey, what: &str) {
        if self.rt.conns.get(&key).is_some_and(|(c, _)| c.state == tcp::TcpState::SynSent) {
            self.tcp_refused(ctx, key, what);
        }
    }

    // ------------------------------------------------------------------
    // commands
    // ------------------------------------------------------------------

    /// iptables, ipset, sysctl, conntrack, dmesg … with pipes and redirection.
    /// None: some other command.
    pub(crate) fn nf_command(&mut self, ctx: &mut Ctx, sink: CommandSink, line: &str) -> Option<String> {
        if let Some(i) = self.rt.nf.heredocs.iter().position(|d| d.0 == sink) {
            let doc = &mut self.rt.nf.heredocs[i].1;
            if line.trim() != doc.end {
                doc.text.push_str(line);
                doc.text.push('\n');
                if doc.text.len() > 256 * 1024 {
                    self.rt.nf.heredocs.remove(i);
                    return Some("入力が長すぎます".into());
                }
                return Some(String::new());
            }
            let (_, doc) = self.rt.nf.heredocs.remove(i);
            return self.nf_line(ctx, sink, &doc.line, Some(&doc.text)).or(Some(format!("{}: 標準入力は使えません", doc.line)));
        }
        if let Some(end) = shell::heredoc(line) {
            self.rt.nf.heredocs.push((sink, HereDoc { line: line.into(), end, text: String::new() }));
            return Some(String::new());
        }
        let parts = parse::commands(line);
        if parts.len() < 2 {
            return self.nf_line(ctx, sink, line, None);
        }
        let mut out = String::new();
        for (i, p) in parts.iter().enumerate().filter(|(_, p)| !p.trim().is_empty()) {
            let text = match self.nf_line(ctx, sink, p, None) {
                Some(t) => t,
                None if i == 0 => return None,
                None => format!("{}: 「;」でつなげられるのは iptables などの設定コマンドだけです", p.trim()),
            };
            if !text.is_empty() {
                out.push_str(text.trim_end());
                out.push('\n');
            }
        }
        Some(out)
    }

    /// Lines to come belong to a here-document.
    pub(crate) fn in_heredoc(&self, sink: CommandSink) -> bool {
        self.rt.nf.heredocs.iter().any(|d| d.0 == sink)
    }

    fn nf_line(&mut self, ctx: &mut Ctx, sink: CommandSink, line: &str, document: Option<&str>) -> Option<String> {
        let mut host = self.firewall();
        let now = ctx.now;
        let r = shell::line(&mut host, line, document, now, &mut |_, words, _| {
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            self.nf_state_command(now, &words).or_else(|| {
                // commands that only show something may start a pipe
                let shows = matches!(words.first(), Some(&("show" | "ip" | "ifconfig" | "ss" | "netstat" | "route" | "arp" | "hostname")));
                (line.contains('|') || line.contains('>')).then_some(())?;
                shows.then(|| Ok(self.exec_words(ctx, sink, &words.join(" ")).0))
            })
        })?;
        self.set_firewall(host);
        Some(r.unwrap_or_else(|e| e))
    }

    /// Commands about the running state rather than the configuration.
    fn nf_state_command(&mut self, now: SimTime, words: &[&str]) -> Option<Result<String, String>> {
        let (name, args) = words.split_first()?;
        Some(match *name {
            "conntrack" => self.conntrack_command(now, args),
            "dmesg" => match args {
                ["-C" | "-c", ..] => {
                    self.rt.nf.klog.clear();
                    Ok(String::new())
                }
                _ => {
                    let v: Vec<String> = self.rt.nf.klog.iter().map(|(t, s)| format!("[{}] {s}", crate::fmt_time(*t))).collect();
                    Ok(v.join("\n"))
                }
            },
            "nfqueue" => self.nfqueue_command(args),
            _ => return None,
        })
    }

    /// A stand-in for programs that read an NFQUEUE and give a verdict.
    fn nfqueue_command(&mut self, args: &[&str]) -> Result<String, String> {
        const USAGE: &str = "使い方: nfqueue [番号 accept|drop|off] (NFQUEUE の受信プログラムの代わり)";
        let nf = &mut self.rt.nf;
        match args {
            [] | ["list"] => {
                let line = |(n, accept): (&u16, &bool)| {
                    format!("queue {n}: {} ({} packets)", if *accept { "accept" } else { "drop" }, nf.queued.get(n).copied().unwrap_or(0))
                };
                let v: Vec<String> = nf.queues.iter().map(line).collect();
                return Ok(if v.is_empty() { "受信プログラムはありません".into() } else { v.join("\n") });
            }
            [n, what] => {
                let n: u16 = n.parse().map_err(|_| USAGE)?;
                match *what {
                    "accept" => nf.queues.insert(n, true),
                    "drop" => nf.queues.insert(n, false),
                    "off" => nf.queues.remove(&n),
                    _ => return Err(USAGE.into()),
                };
            }
            _ => return Err(USAGE.into()),
        }
        Ok(String::new())
    }

    fn conntrack_command(&mut self, now: SimTime, args: &[&str]) -> Result<String, String> {
        const USAGE: &str = "使い方: conntrack -L [expect] | -C | -F | -D  [-f ipv4|ipv6] [-p プロトコル] [-s IP] [-d IP] [--sport N] [--dport N] [-m mark] [-w zone]";
        let (op, rest) = args.split_first().ok_or(USAGE)?;
        let expect = rest.first().is_some_and(|a| *a == "expect");
        let rest = if matches!(rest.first(), Some(&("expect" | "conntrack"))) { &rest[1..] } else { rest };
        #[allow(clippy::type_complexity)]
        let mut filters: Vec<Box<dyn Fn(&CtEntry) -> bool>> = vec![];
        let mut it = rest.iter();
        while let Some(a) = it.next() {
            let v = it.next().ok_or(USAGE)?.to_string();
            match *a {
                "-f" | "--family" => {
                    let v6 = match v.as_str() {
                        "ipv4" => false,
                        "ipv6" => true,
                        _ => return Err(USAGE.into()),
                    };
                    filters.push(Box::new(move |e| e.orig.is_v6() == v6));
                }
                "-p" | "--proto" => {
                    let p = parse::proto(&v)?;
                    filters.push(Box::new(move |e| e.orig.proto == p));
                }
                "-s" | "--orig-src" | "-d" | "--orig-dst" => {
                    let n = parse::net(&v, v.contains(':'))?;
                    let src = matches!(*a, "-s" | "--orig-src");
                    filters.push(Box::new(move |e| n.contains(if src { e.orig.src.0 } else { e.orig.dst.0 })));
                }
                "--sport" | "--dport" => {
                    let n = parse::port(&v)?;
                    let src = *a == "--sport";
                    filters.push(Box::new(move |e| n == if src { e.orig.src.1 } else { e.orig.dst.1 }));
                }
                "-m" | "--mark" => {
                    let n: u32 = parse::num(&v, "mark")?;
                    filters.push(Box::new(move |e| e.mark == n));
                }
                "-w" | "--zone" => {
                    let n: u16 = parse::num(&v, "zone")?;
                    filters.push(Box::new(move |e| e.zone.0 == n || e.zone.1 == n));
                }
                "-o" | "--output" => {}
                _ => return Err(USAGE.into()),
            }
        }
        let ct = &mut self.rt.nf.ct;
        let picked = |ct: &super::conntrack::Conntrack| -> Vec<(u64, String)> {
            ct.confirmed().filter(|e| e.expires > now && filters.iter().all(|f| f(e))).map(|e| (e.id, e.line(now))).collect()
        };
        let text = |v: &[(u64, String)]| v.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join("\n");
        Ok(match *op {
            "-L" | "--dump" if expect => {
                let v: Vec<String> = ct.expects.iter().filter(|e| e.expires > now).map(|e| e.line(now)).collect();
                format!("{}\nconntrack: {} expectations have been shown.", v.join("\n"), v.len()).trim_start().into()
            }
            "-F" | "--flush" if expect => {
                ct.expects.clear();
                "conntrack: expectation table has been emptied.".into()
            }
            "-L" | "--dump" => {
                let v = picked(ct);
                format!("{}\nconntrack: {} flow entries have been shown.", text(&v), v.len()).trim_start().into()
            }
            "-C" | "--count" => ct.confirmed().count().to_string(),
            "-F" | "--flush" => {
                ct.clear();
                "conntrack: connection tracking table has been emptied.".into()
            }
            "-D" | "--delete" => {
                let v = picked(ct);
                if v.is_empty() {
                    return Err("conntrack: 0 flow entries have been deleted.".into());
                }
                for (id, _) in &v {
                    ct.remove(*id);
                }
                format!("{}\nconntrack: {} flow entries have been deleted.", text(&v), v.len())
            }
            _ => return Err(USAGE.into()),
        })
    }
}

/// A connection's direction as seen by its first packet.
impl Dir {
    pub fn name(self) -> &'static str {
        match self {
            Dir::Original => "ORIGINAL",
            Dir::Reply => "REPLY",
        }
    }
}
