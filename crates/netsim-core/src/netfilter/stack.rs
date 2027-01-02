//! Netfilter inside the IP stack, and the commands around it.

use super::conntrack::{CtInfo, Dir};
use super::engine::{Engine, NfEnv, Skb, Verdict};
use super::parse;
use super::{Hook, PktType, RejectWith};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::*;
use crate::{tcp, SimTime, SEC};
use std::net::Ipv4Addr;

impl IpNode {
    pub(crate) fn nf_active(&self) -> bool {
        !self.netfilter.is_empty() || !self.rt.nf.ct.is_empty()
    }

    /// Conntrack reassembles fragments before anything else sees them.
    pub(crate) fn nf_defrag(&self) -> bool {
        self.netfilter.uses_conntrack() || !self.rt.nf.ct.is_empty()
    }

    pub fn nf_env(&self, now: SimTime) -> NfEnv {
        NfEnv { now, ifaces: self.ifaces.iter().filter(|i| i.enabled).map(|i| (i.name.clone(), i.addr, i.mtu)).collect() }
    }

    /// Wrap a packet for its way through the tables.
    pub(crate) fn nf_skb(&self, ctx: &Ctx, p: Ipv4Packet) -> Skb {
        if !self.nf_active() {
            return Skb::bypass(p);
        }
        Skb { cause: ctx.trace_cause, ..Skb::new(p) }
    }

    pub(crate) fn nf_received(&self, ctx: &Ctx, ifx: usize, from: crate::MacAddr, pkttype: PktType, p: Ipv4Packet) -> Skb {
        let mut skb = self.nf_skb(ctx, p);
        if !skb.off {
            skb.iif = Some(self.ifaces[ifx].name.clone());
            skb.mac = Some(from);
            skb.pkttype = pkttype;
            skb.rpf = self.nf_rpf(ifx, skb.p.src);
        }
        skb
    }

    /// Would an answer to `src` leave through `ifx` (strict) / at all (loose)?
    pub(super) fn nf_rpf(&self, ifx: usize, src: Ipv4Addr) -> (bool, bool) {
        if src.is_unspecified() {
            return (true, true);
        }
        let hit = self.lookup_from(None, src);
        (hit.as_ref().is_some_and(|h| h.iface == ifx), hit.is_some())
    }

    /// Run the hook. False: the packet is gone.
    pub(crate) fn nf_hook(&mut self, ctx: &mut Ctx, hook: Hook, skb: &mut Skb) -> bool {
        if skb.off {
            return true;
        }
        let env = self.nf_env(ctx.now);
        let mut engine = Engine::new(&mut self.netfilter, &mut self.rt.nf, &env);
        let v = engine.hook(hook, skb);
        for (layer, text) in engine.logs {
            ctx.log(layer, text);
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
        if p.dst.is_broadcast() || p.dst.is_multicast() || p.src.is_unspecified() {
            return;
        }
        let answer = if with == RejectWith::TcpReset {
            let IpPayload::Tcp(seg) = &p.payload else { return };
            let Some(rst) = tcp::reset_for(seg) else { return };
            Ipv4Packet::new(p.dst, p.src, IpPayload::Tcp(rst))
        } else {
            if matches!(&p.payload, IpPayload::Icmp(IcmpPacket::DestUnreachable { .. } | IcmpPacket::TimeExceeded { .. }))
                || matches!(&p.payload, IpPayload::Fragment(f) if f.offset > 0)
            {
                return;
            }
            let bytes = p.encode();
            let original = bytes[..bytes.len().min(28)].to_vec();
            let src = match &skb.iif {
                Some(n) => self.iface_by_name(n).and_then(|i| self.ifaces[i].addr).map(|a| a.addr),
                None => Some(p.src),
            };
            let icmp = IcmpPacket::DestUnreachable { code: with.code(), original, mtu: 0 };
            Ipv4Packet::new(src.unwrap_or(p.dst), p.src, IpPayload::Icmp(icmp))
        };
        ctx.log(Layer::Acl, format!("REJECT: {} を {} へ返送", with.name(), p.src));
        if skb.local {
            // the sender is us; its socket is busy sending right now
            self.rt.nf.local_in.push(answer);
            return;
        }
        self.nf_attach(skb);
        self.send_ip(ctx, answer);
        self.rt.nf.attach = None;
    }

    /// A packet that a routing daemon sends on `ifx` itself: OUTPUT and
    /// POSTROUTING still apply.
    pub(crate) fn nf_originate(&mut self, ctx: &mut Ctx, ifx: usize, p: Ipv4Packet) -> Option<Ipv4Packet> {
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
            if !self.ifaces.is_empty() {
                self.local_deliver(ctx, 0, p);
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
    pub(crate) fn tcp_unreachable(&mut self, ctx: &mut Ctx, original: &[u8], what: &str) {
        let ip = |i: usize| Ipv4Addr::new(original[i], original[i + 1], original[i + 2], original[i + 3]);
        let w = |i: usize| u16::from_be_bytes([original[i], original[i + 1]]);
        let key = (ip(12).into(), w(20), ip(16).into(), w(22));
        if self.rt.conns.get(&key).is_some_and(|(c, _)| c.state == tcp::TcpState::SynSent) {
            self.tcp_refused(ctx, key, what);
        }
    }

    // ------------------------------------------------------------------
    // commands
    // ------------------------------------------------------------------

    /// `iptables`, `iptables-save`, `conntrack`, `dmesg` and `sysctl`.
    /// None: some other command.
    pub(crate) fn nf_command(&mut self, now: SimTime, line: &str) -> Option<String> {
        let first = line.split_whitespace().find(|w| *w != "sudo")?;
        let name = first.rsplit('/').next()?;
        if !matches!(name, "iptables" | "iptables-save" | "iptables-restore" | "ip6tables" | "conntrack" | "dmesg" | "sysctl") {
            return None;
        }
        let mut words = match parse::split(line) {
            Ok(w) => w,
            Err(e) => return Some(e),
        };
        words.retain(|w| w != "sudo");
        let args: Vec<&str> = words[1..].iter().map(String::as_str).collect();
        Some(match (name, &args[..]) {
            ("iptables", _) => parse::iptables(&mut self.netfilter, words[1..].to_vec()).unwrap_or_else(|e| e),
            ("iptables-save", _) => {
                let table = args.iter().position(|a| *a == "-t").and_then(|i| args.get(i + 1)).copied();
                let text = self.netfilter.save(table, args.contains(&"-c"));
                format!("# iptables-save (yy-network)\n{text}")
            }
            ("iptables-restore", _) => {
                "iptables-restore: 端末では標準入力を渡せません。iptables 画面の「スクリプト」に貼り付けて適用してください".into()
            }
            ("ip6tables", _) => "ip6tables: 未対応です (iptables は IPv4 のパケットだけを処理します)".into(),
            ("conntrack", ["-L" | "--dump", ..]) => {
                let v: Vec<String> = self.rt.nf.ct.confirmed().filter(|e| e.expires > now).map(|e| e.line(now)).collect();
                format!("{}\nconntrack: {} flow entries have been shown.", v.join("\n"), v.len()).trim_start().to_string()
            }
            ("conntrack", ["-C" | "--count", ..]) => self.rt.nf.ct.confirmed().count().to_string(),
            ("conntrack", ["-F" | "--flush", ..]) => {
                self.rt.nf.ct.clear();
                "conntrack: connection tracking table has been emptied.".into()
            }
            ("conntrack", _) => "使い方: conntrack -L | -C | -F".into(),
            ("dmesg", ["-C" | "-c", ..]) => {
                self.rt.nf.klog.clear();
                String::new()
            }
            ("dmesg", _) => {
                let v: Vec<String> = self.rt.nf.klog.iter().map(|(t, s)| format!("[{}] {s}", crate::fmt_time(*t))).collect();
                v.join("\n")
            }
            _ => match parse::forwarding(&words) {
                Some(Ok(on)) => {
                    self.forwarding = on;
                    format!("net.ipv4.ip_forward = {}", u8::from(on))
                }
                Some(Err(e)) => e,
                None if args.last() == Some(&"net.ipv4.ip_forward") => {
                    format!("net.ipv4.ip_forward = {}", u8::from(self.forwarding))
                }
                None => "使い方: sysctl [-w] net.ipv4.ip_forward[=0|1]".into(),
            },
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
