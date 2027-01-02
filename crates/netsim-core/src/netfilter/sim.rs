//! Try a packet against a rule set without sending it. The packet goes
//! through the real engine, working on copies of the rules and the state.

use super::conntrack::CtInfo;
use super::engine::{describe, Engine, NfEnv, Skb, StepKind, Traversal, Verdict};
use super::shell::{ROUTE_LOCALNET, RP_FILTER};
use super::stack::Way;
use super::{Hook, Host, NfRuntime, Pkt, PktType};
use crate::acl::{flow_key, FlowKey};
use crate::addr::MacAddr;
use crate::ipnode::IpNode;
use crate::lb::{Lb4, LbRuntime};
use crate::ipv6::{Icmp6, Ipv6Packet, Ipv6Payload};
use crate::nat::{self, NatSide, NatTable};
use crate::packet::*;
use crate::{tcp, SimTime};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimProto {
    Tcp(TcpFlags),
    Udp,
    Ping,
}

/// The packet to try.
#[derive(Clone, Debug, PartialEq)]
pub struct SimPacket {
    /// Interface it arrives on; None: this device sends it.
    pub iif: Option<String>,
    pub proto: SimProto,
    /// Unspecified for a packet of our own: chosen by the route.
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub ttl: u8,
    pub mark: u32,
    pub mac: Option<MacAddr>,
    pub payload: Vec<u8>,
    /// Pretend conntrack classified it like this.
    pub state: Option<CtInfo>,
}

#[derive(Clone, Debug)]
pub struct SimResult {
    pub packet: Traversal,
    /// The answer, when the packet got through.
    pub reply: Option<Traversal>,
    /// What happened in one sentence.
    pub summary: String,
}

impl SimResult {
    /// The request and its answer both got through.
    pub fn works(&self) -> bool {
        self.packet.verdict == Verdict::Accept && self.reply.as_ref().is_none_or(|r| r.verdict == Verdict::Accept)
    }
}

/// Where a packet ended up.
pub(super) enum End {
    Stopped(Verdict),
    Local,
    /// Out of an interface, to this next hop.
    Sent(usize, IpAddr),
    /// To the real network, through the Internet device.
    Outside,
}

/// A device as the packet sees it, with its own copy of all state.
pub(super) struct Lab<'a> {
    pub(super) node: &'a IpNode,
    host: Host,
    rt: NfRuntime,
    nat: NatTable,
    flows: HashMap<FlowKey, SimTime>,
    lb: LbRuntime,
    env: NfEnv,
    /// Unknown destinations lead to the real network.
    pub(super) outside: bool,
}

impl<'a> Lab<'a> {
    pub(super) fn new(node: &'a IpNode, host: &Host, now: SimTime, live: bool) -> Self {
        let mut host = host.clone();
        let mut env = node.nf_env(now);
        env.ct.sysctl = host.linux.sysctl.clone();
        env.ct.policies = host.linux.timeouts.clone();
        env.listen = node.listen_ports();
        let (mut rt, mut nat, mut flows) = Default::default();
        if live {
            (rt, nat, flows) = (node.rt.nf.clone(), node.rt.nat.clone(), node.rt.flows.clone());
        } else {
            rt = NfRuntime { queues: node.rt.nf.queues.clone(), ..rt };
            host.v4.reset_runtime();
            host.linux.v6.reset_runtime();
            host.linux.sets.reset_runtime();
        }
        Lab { node, host, rt, nat, flows, lb: node.rt.lb.snapshot(live), env, outside: node.bridge_egress }
    }

    fn hook(&mut self, h: Hook, skb: &mut Skb) -> Verdict {
        self.env.socket = self.node.nf_socket(&skb.p);
        let rules = if skb.p.is_v6() { &mut self.host.linux.v6 } else { &mut self.host.v4 };
        Engine::new(rules, &mut self.rt, &mut self.host.linux.sets, &self.env).hook(h, skb)
    }

    fn mine(&self, ip: IpAddr) -> bool {
        matches!(self.env.addr_type(ip, None), 2 | 3 | 5)
    }

    pub(super) fn listens(&self, p: &Pkt) -> bool {
        p.ports().is_none_or(|(_, d)| self.env.listen.contains(&(p.proto(), d)) || self.node.nf_socket(p).is_some())
    }

    fn note(skb: &mut Skb, text: impl Into<String>) {
        skb.note(None, StepKind::Note, text, "");
    }

    fn drop(skb: &mut Skb, text: impl Into<String>) -> End {
        Self::note(skb, text);
        End::Stopped(Verdict::Drop)
    }

    /// The routing decision: interface and next hop.
    fn route(&self, skb: &Skb) -> Option<(usize, IpAddr)> {
        let (policy, iif) = (&self.host.linux.policy, skb.iif.as_deref());
        match &skb.p {
            Pkt::V4(p) => self.node.route4_by(policy, skb.mark, p.src, p.dst, iif).map(|h| (h.iface, h.next_hop.into())),
            Pkt::V6(p) => self.node.route6_by(policy, skb.mark, p.src, p.dst, iif).map(|h| (h.iface, h.next_hop.into())),
        }
    }

    /// A routing rule gives the packet to our own sockets.
    fn taken(&self, skb: &Skb) -> bool {
        let (policy, iif) = (&self.host.linux.policy, skb.iif.as_deref());
        match &skb.p {
            Pkt::V4(p) => matches!(self.node.policy4_by(policy, skb.mark, p.src, p.dst, iif), Some(Way::Local)),
            Pkt::V6(p) => matches!(self.node.policy6_by(policy, skb.mark, p.src, p.dst, iif), Some(Way::Local)),
        }
    }

    /// The interface's ACL. Those are for IPv4 only and stop IPv6.
    fn acl(&self, skb: &mut Skb, ifx: usize, inbound: bool) -> bool {
        let Pkt::V4(p) = &skb.p else {
            let i = &self.node.ifaces[ifx];
            let free = if inbound { i.acl_in.is_none() } else { i.acl_out.is_none() };
            if !free {
                Self::note(skb, "このインターフェースの ACL は IPv4 専用 → IPv6 は破棄");
            }
            return free;
        };
        let (ok, text) = self.node.acl_verdict(&self.flows, ifx, inbound, p);
        if let Some(t) = text {
            Self::note(skb, t);
        }
        ok
    }

    fn napt(&mut self, skb: &mut Skb, ifx: usize, inbound: bool) {
        let Pkt::V4(p) = &mut skb.p else { return };
        let Some(a) = self.node.ifaces[ifx].addr else { return };
        let f = if inbound { nat::inbound } else { nat::outbound };
        if let Some(t) = f(a.addr, &self.node.port_forwards, &mut self.nat, p, self.env.now) {
            Self::note(skb, t);
        }
    }

    pub(super) fn received(&mut self, skb: &mut Skb) -> End {
        let node = self.node;
        let ifx = skb.iif.as_ref().and_then(|n| node.iface_by_name(n));
        if let Some(i) = ifx {
            skb.rpf = node.nf_rpf(i, skb.p.src());
            if !self.acl(skb, i, true) {
                return End::Stopped(Verdict::Drop);
            }
        }
        if let Pkt::V4(p) = &mut skb.p {
            let source = |d| node.lookup(d).and_then(|h| node.ifaces[h.iface].addr).map(|a| a.addr);
            match self.lb.packet(&node.lb, p, self.env.now, |a| node.is_my_ip(a), source) {
                None => {}
                Some(Lb4::Rewritten(t)) => Self::note(skb, t),
                Some(Lb4::Refused(t)) => return Self::drop(skb, t),
                Some(Lb4::Direct(to, t)) => {
                    Self::note(skb, t);
                    return match node.lookup(to) {
                        Some(h) => End::Sent(h.iface, to.into()),
                        None => Self::drop(skb, format!("{to} への経路がない → 破棄")),
                    };
                }
            }
        }
        let dst = skb.p.dst();
        let v = self.hook(Hook::Prerouting, skb);
        if v != Verdict::Accept {
            return End::Stopped(v);
        }
        let rp = self.host.linux.flag(RP_FILTER);
        if !skb.p.is_v6() && rp != 0 && !(if rp == 1 { skb.rpf.0 } else { skb.rpf.1 }) {
            return Self::drop(skb, format!("rp_filter: {} への経路はこのインターフェースではない → 破棄", skb.p.src()));
        }
        let local_net = skb.p.dst().is_loopback() && skb.p.dst() != dst;
        if local_net && (skb.p.is_v6() || self.host.linux.flag(ROUTE_LOCALNET) == 0) {
            return Self::drop(skb, "外から来たパケットの宛先をループバックに変換した → 破棄 (route_localnet が無効)");
        }
        if let Some(i) = ifx.filter(|i| node.ifaces[*i].nat == NatSide::Outside) {
            self.napt(skb, i, true);
        }
        if let (Pkt::V4(p), None) = (&skb.p, &skb.sec_in) {
            if let Some(name) = node.ipsec_missing(p) {
                return Self::drop(skb, format!("IPsec {name} で守るはずの通信が平文で届いた → 破棄"));
            }
        }
        let to = skb.p.dst();
        let taken = self.taken(skb);
        if self.mine(to) && !to.is_loopback() || local_net || taken {
            let why = if taken && !self.mine(to) { "ip rule のローカル経路" } else { "自分宛て" };
            Self::note(skb, format!("ルーティング: {to} は{why} → INPUT へ"));
            let v = self.hook(Hook::Input, skb);
            return if v == Verdict::Accept { End::Local } else { End::Stopped(v) };
        }
        if !self.host.forwarding {
            return Self::drop(skb, format!("{to} は自分宛てではなく、IP転送が無効 (net.ipv4.ip_forward=0) → 破棄"));
        }
        if skb.p.is_v6() && node.stateful_firewall {
            return Self::drop(skb, "ステートフルファイアウォールは IPv4 専用 → IPv6 の転送は破棄");
        }
        if skb.p.ttl() <= 1 {
            return Self::drop(skb, "TTL が尽きた → ICMP Time Exceeded を返して破棄");
        }
        let Some((out, next)) = self.route(skb) else {
            if self.outside && !skb.p.is_v6() && skb.p.ports().is_some() {
                Self::note(skb, format!("{to} への仮想の経路はない → 実際のネットワークへ"));
                return End::Outside;
            }
            return Self::drop(skb, format!("{to} への経路がない → 破棄"));
        };
        let oif = node.ifaces[out].name.clone();
        Self::note(skb, format!("ルーティング: {to} は {oif} から {next} へ転送 → FORWARD へ"));
        *skb.p.ttl_mut() -= 1;
        skb.oif = Some(oif);
        skb.sec_out = self.protect(skb);
        let v = self.hook(Hook::Forward, skb);
        if v != Verdict::Accept {
            return End::Stopped(v);
        }
        if node.ifaces[out].nat == NatSide::Outside && ifx.is_none_or(|i| node.ifaces[i].nat != NatSide::Outside) && skb.sec_out.is_none() {
            self.napt(skb, out, false);
        }
        if !self.acl(skb, out, false) {
            return End::Stopped(Verdict::Drop);
        }
        self.remember_flow(skb);
        let v = self.hook(Hook::Postrouting, skb);
        if v != Verdict::Accept {
            return End::Stopped(v);
        }
        End::Sent(out, next)
    }

    fn protect(&self, skb: &Skb) -> Option<crate::ipsec::SecInfo> {
        match &skb.p {
            Pkt::V4(p) => self.node.ipsec_out(p),
            _ => None,
        }
    }

    fn remember_flow(&mut self, skb: &Skb) {
        if let (true, Pkt::V4(p)) = (self.node.stateful_firewall, &skb.p) {
            if let Some(k) = flow_key(p) {
                self.flows.insert(k, self.env.now);
            }
        }
    }

    pub(super) fn sent(&mut self, skb: &mut Skb) -> End {
        let node = self.node;
        skb.local = true;
        let first = skb.p.dst();
        let here = |lab: &Self, skb: &Skb| {
            let d = skb.p.dst();
            lab.env.addr_type(d, None) == 2 && (!d.is_loopback() || d.is_ipv6() || skb.p.src().is_loopback() || lab.listens(&skb.p) || lab.route(skb).is_none())
        };
        let mut out = None;
        if here(self, skb) {
            if skb.p.src().is_unspecified() {
                skb.p.set_src(first);
            }
        } else {
            out = self.route(skb);
            let Some((i, _)) = out else {
                return Self::drop(skb, format!("{first} への経路がない → 送信できない"));
            };
            if skb.p.src().is_unspecified() {
                let i = &node.ifaces[i];
                let src = if first.is_ipv6() { i.addr6.map(|a| a.addr.into()) } else { i.addr.map(|a| a.addr.into()) };
                skb.p.set_src(src.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
            }
        }
        skb.before = describe(&skb.p);
        let name = |o: &Option<(usize, IpAddr)>| o.map_or("lo".to_string(), |(i, _)| node.ifaces[i].name.clone());
        Self::note(skb, format!("ルーティング: 自分が送信、出力は {} → OUTPUT へ", name(&out)));
        skb.oif = Some(name(&out));
        skb.sec_out = self.protect(skb);
        let mark = skb.mark;
        let v = self.hook(Hook::Output, skb);
        if v != Verdict::Accept {
            return End::Stopped(v);
        }
        let changed = skb.p.dst() != first || skb.mark != mark;
        if changed || first.is_loopback() {
            out = if here(self, skb) { None } else { self.route(skb) };
            if out.is_none() && !here(self, skb) {
                return Self::drop(skb, format!("変換後の宛先 {} への経路がない", skb.p.dst()));
            }
            if changed {
                let what = if skb.p.dst() == first { format!("mark が {:#x}", skb.mark) } else { format!("宛先が {}", skb.p.dst()) };
                Self::note(skb, format!("{what} に変わったので経路を引き直し: 出力 {}", name(&out)));
            }
            skb.oif = Some(name(&out));
        }
        let v = self.hook(Hook::Postrouting, skb);
        if v != Verdict::Accept {
            return End::Stopped(v);
        }
        if let Some((i, next)) = out {
            let mine = self.env.addr_type(skb.p.src(), None) == 2;
            if node.ifaces[i].nat == NatSide::Outside && !mine {
                self.napt(skb, i, false);
            }
            if !self.acl(skb, i, false) {
                return End::Stopped(Verdict::Drop);
            }
            self.remember_flow(skb);
            return End::Sent(i, next);
        }
        Self::note(skb, "ループバック (lo) で自分に戻る");
        (skb.iif, skb.oif) = (Some("lo".into()), None);
        for h in [Hook::Prerouting, Hook::Input] {
            let v = self.hook(h, skb);
            if v != Verdict::Accept {
                return End::Stopped(v);
            }
        }
        End::Local
    }
}

/// What a service would answer.
pub(super) fn answer(p: &Pkt) -> Option<Pkt> {
    enum L4 {
        Tcp(TcpSegment),
        Udp(UdpDatagram),
        Echo(u16, u16, Vec<u8>),
    }
    let l4 = if let Some(t) = p.tcp() {
        if t.flags.has(TcpFlags::RST) {
            return None;
        }
        let syn = t.flags.has(TcpFlags::SYN);
        let flags = TcpFlags(if syn { TcpFlags::SYN | TcpFlags::ACK } else { TcpFlags::ACK });
        let len = t.payload.len() as u32 + u32::from(syn) + u32::from(t.flags.has(TcpFlags::FIN));
        L4::Tcp(TcpSegment {
            src_port: t.dst_port, dst_port: t.src_port, seq: if t.ack == 0 { 1000 } else { t.ack }, ack: t.seq.wrapping_add(len), flags,
            window: 65535, mss: syn.then_some(1460), payload: vec![],
        })
    } else if let Some(u) = p.udp() {
        L4::Udp(UdpDatagram { src_port: u.dst_port, dst_port: u.src_port, payload: vec![0; 32] })
    } else {
        let (id, seq, false) = p.echo()? else { return None };
        L4::Echo(id, seq, vec![b'a'; 32])
    };
    if p.dst().is_multicast() || p.dst() == IpAddr::V4(Ipv4Addr::BROADCAST) {
        return None;
    }
    Some(match p {
        Pkt::V4(p) => Ipv4Packet::new(p.dst, p.src, match l4 {
            L4::Tcp(t) => IpPayload::Tcp(t),
            L4::Udp(u) => IpPayload::Udp(u),
            L4::Echo(id, seq, data) => IpPayload::Icmp(IcmpPacket::EchoReply { id, seq, data }),
        }).into(),
        Pkt::V6(p) => Ipv6Packet::new(p.dst, p.src, match l4 {
            L4::Tcp(t) => Ipv6Payload::Tcp(t),
            L4::Udp(u) => Ipv6Payload::Udp(u),
            L4::Echo(id, seq, data) => Ipv6Payload::Icmp(Icmp6::Echo { reply: true, id, seq, data }),
        }).into(),
    })
}

pub(super) fn verdict(end: &End) -> Verdict {
    match end {
        End::Stopped(v) => *v,
        _ => Verdict::Accept,
    }
}

/// Name the step that stopped the packet.
pub(super) fn culprit(t: &Traversal) -> String {
    let Some(s) = t.steps.iter().rev().find(|s| s.matched) else { return String::new() };
    match (s.kind, s.rule) {
        (StepKind::Rule, Some(n)) => format!("{}/{} のルール{n}「{}」", s.table, s.chain, s.text),
        (StepKind::Policy, _) => format!("{}/{} のポリシー", s.table, s.chain),
        _ => s.text.clone(),
    }
}

impl SimPacket {
    /// The packet to send. Err: the addresses do not fit together.
    pub(super) fn build(&self) -> Result<Skb, String> {
        let src = match (self.src, self.dst) {
            (s, d) if s.is_ipv6() == d.is_ipv6() => s,
            (s, d) if s.is_unspecified() => if d.is_ipv6() { std::net::Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() },
            _ => return Err("送信元と宛先のアドレスファミリが違います".into()),
        };
        let data = self.payload.clone();
        let tcp = |flags: TcpFlags| TcpSegment {
            src_port: self.sport, dst_port: self.dport, seq: 1,
            ack: if flags.has(TcpFlags::ACK) { 1000 } else { 0 }, flags, window: 65535,
            mss: flags.has(TcpFlags::SYN).then_some(tcp::MSS as u16), payload: data.clone(),
        };
        let udp = || UdpDatagram { src_port: self.sport, dst_port: self.dport, payload: data.clone() };
        let mut p: Pkt = match (src, self.dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => Ipv4Packet::new(s, d, match self.proto {
                SimProto::Tcp(f) => IpPayload::Tcp(tcp(f)),
                SimProto::Udp => IpPayload::Udp(udp()),
                SimProto::Ping => IpPayload::Icmp(IcmpPacket::EchoRequest { id: self.sport, seq: 1, data: data.clone() }),
            }).into(),
            (IpAddr::V6(s), IpAddr::V6(d)) => Ipv6Packet::new(s, d, match self.proto {
                SimProto::Tcp(f) => Ipv6Payload::Tcp(tcp(f)),
                SimProto::Udp => Ipv6Payload::Udp(udp()),
                SimProto::Ping => Ipv6Payload::Icmp(Icmp6::Echo { reply: false, id: self.sport, seq: 1, data: data.clone() }),
            }).into(),
            _ => unreachable!(),
        };
        *p.ttl_mut() = self.ttl;
        let mut skb = Skb { full: true, force: self.state, mark: self.mark, ..Skb::new(p) };
        if let Some(name) = &self.iif {
            skb.iif = Some(name.clone());
            skb.mac = self.mac.or(Some(MacAddr([2, 0, 0, 0, 0, 1])));
            skb.pkttype = match self.dst {
                d if d.is_multicast() => PktType::Multicast,
                IpAddr::V4(Ipv4Addr::BROADCAST) => PktType::Broadcast,
                _ => PktType::Unicast,
            };
        }
        Ok(skb)
    }
}

impl IpNode {
    /// What would this device do with the packet, had it the settings in
    /// `host`? `live` starts from the current connections and limits instead
    /// of an empty state.
    pub fn nf_simulate(&self, host: &Host, pkt: &SimPacket, now: SimTime, live: bool) -> Result<SimResult, String> {
        let mut lab = Lab::new(self, host, now, live);
        let mut skb = pkt.build()?;
        let end = if pkt.iif.is_none() { lab.sent(&mut skb) } else { lab.received(&mut skb) };
        let sent = skb.p.clone();
        let packet = skb.finish(now, verdict(&end));
        let mut reply = None;
        let mut summary = match &end {
            End::Stopped(Verdict::Reject(w)) => format!("拒否: {} が {} を返して破棄します", culprit(&packet), w.name()),
            End::Stopped(_) => format!("破棄: {} で破棄されます (送信元には何も返りません)", culprit(&packet)),
            End::Local => "通過: この機器のサービスに届きます".to_string(),
            End::Sent(o, _) => format!("通過: {} から送信されます ({})", self.ifaces[*o].name, packet.after),
            End::Outside => format!("通過: 実際のネットワークへ出ます ({})", packet.after),
        };
        if let (End::Local | End::Sent(..), Some(a)) = (&end, answer(&sent)) {
            let mut r = Skb { full: true, ..Skb::new(a) };
            let back = match &end {
                End::Sent(o, _) => {
                    r.iif = Some(self.ifaces[*o].name.clone());
                    r.mac = Some(MacAddr([2, 0, 0, 0, 0, 2]));
                    lab.received(&mut r)
                }
                _ => lab.sent(&mut r),
            };
            let t = r.finish(now, verdict(&back));
            if let End::Stopped(_) = back {
                summary.push_str(&format!("。ただし応答は {} で止まります", culprit(&t)));
            } else {
                summary.push_str("。応答も通ります");
            }
            reply = Some(t);
        }
        Ok(SimResult { packet, reply, summary })
    }
}
