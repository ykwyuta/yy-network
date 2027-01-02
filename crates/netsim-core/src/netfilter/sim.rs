//! Try a packet against a rule set without sending it. The packet goes
//! through the real engine, working on copies of the rules and the state.

use super::conntrack::CtInfo;
use super::engine::{describe, Engine, NfEnv, Skb, StepKind, Traversal, Verdict};
use super::{Hook, Netfilter, NfRuntime, PktType};
use crate::addr::MacAddr;
use crate::ipnode::IpNode;
use crate::packet::*;
use crate::{tcp, SimTime};
use std::net::Ipv4Addr;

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
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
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
enum End {
    Stopped(Verdict),
    Local,
    Sent(String),
}

struct Lab<'a> {
    node: &'a IpNode,
    rules: Netfilter,
    rt: NfRuntime,
    env: NfEnv,
    forwarding: bool,
}

impl Lab<'_> {
    fn hook(&mut self, h: Hook, skb: &mut Skb) -> Verdict {
        Engine::new(&mut self.rules, &mut self.rt, &self.env).hook(h, skb)
    }

    fn mine(&self, ip: Ipv4Addr) -> bool {
        self.env.ifaces.iter().filter_map(|i| i.1).any(|a| a.addr == ip || (a.prefix < 31 && a.broadcast() == ip))
            || ip.is_broadcast() || ip.is_multicast()
    }

    fn note(skb: &mut Skb, text: impl Into<String>) {
        skb.note(None, StepKind::Note, text, "");
    }

    fn received(&mut self, skb: &mut Skb) -> End {
        let dst = skb.p.dst;
        let v = self.hook(Hook::Prerouting, skb);
        if v != Verdict::Accept {
            return End::Stopped(v);
        }
        if skb.p.dst.is_loopback() && skb.p.dst != dst {
            Self::note(skb, "外から来たパケットの宛先を 127.0.0.0/8 に変換した → 破棄 (route_localnet が無効)");
            return End::Stopped(Verdict::Drop);
        }
        if self.mine(skb.p.dst) {
            Self::note(skb, format!("ルーティング: {} は自分宛て → INPUT へ", skb.p.dst));
            let v = self.hook(Hook::Input, skb);
            return if v == Verdict::Accept { End::Local } else { End::Stopped(v) };
        }
        if !self.forwarding {
            Self::note(skb, format!("{} は自分宛てではなく、IP転送が無効 (net.ipv4.ip_forward=0) → 破棄", skb.p.dst));
            return End::Stopped(Verdict::Drop);
        }
        if skb.p.ttl <= 1 {
            Self::note(skb, "TTL が尽きた → ICMP Time Exceeded を返して破棄");
            return End::Stopped(Verdict::Drop);
        }
        let Some(hit) = self.node.lookup_from(Some(skb.p.src), skb.p.dst) else {
            Self::note(skb, format!("{} への経路がない → 破棄", skb.p.dst));
            return End::Stopped(Verdict::Drop);
        };
        let oif = self.node.ifaces[hit.iface].name.clone();
        Self::note(skb, format!("ルーティング: {} は {oif} から {} へ転送 → FORWARD へ", skb.p.dst, hit.next_hop));
        skb.p.ttl -= 1;
        skb.oif = Some(oif.clone());
        for h in [Hook::Forward, Hook::Postrouting] {
            let v = self.hook(h, skb);
            if v != Verdict::Accept {
                return End::Stopped(v);
            }
        }
        End::Sent(oif)
    }

    fn sent(&mut self, skb: &mut Skb) -> End {
        skb.local = true;
        let first = skb.p.dst;
        let route = |skb: &Skb| {
            if self.mine(skb.p.dst) && !skb.p.dst.is_broadcast() && !skb.p.dst.is_multicast() {
                return Some(("lo".to_string(), skb.p.dst));
            }
            let src = (!skb.p.src.is_unspecified()).then_some(skb.p.src);
            let hit = self.node.lookup_from(src, skb.p.dst)?;
            let i = &self.node.ifaces[hit.iface];
            Some((i.name.clone(), i.addr.map_or(Ipv4Addr::UNSPECIFIED, |a| a.addr)))
        };
        let Some((mut oif, src)) = route(skb) else {
            Self::note(skb, format!("{first} への経路がない → 送信できない"));
            return End::Stopped(Verdict::Drop);
        };
        if skb.p.src.is_unspecified() {
            skb.p.src = src;
            skb.before = describe(&skb.p);
        }
        Self::note(skb, format!("ルーティング: 自分が送信、出力は {oif} → OUTPUT へ"));
        skb.oif = Some(oif.clone());
        let v = self.hook(Hook::Output, skb);
        if v != Verdict::Accept {
            return End::Stopped(v);
        }
        if skb.p.dst != first {
            let mine = self.mine(skb.p.dst) || skb.p.dst.is_loopback();
            let hit = self.node.lookup_from(Some(skb.p.src), skb.p.dst);
            oif = match (mine, hit) {
                (true, _) => "lo".into(),
                (_, Some(h)) => self.node.ifaces[h.iface].name.clone(),
                _ => {
                    Self::note(skb, format!("変換後の宛先 {} への経路がない", skb.p.dst));
                    return End::Stopped(Verdict::Drop);
                }
            };
            Self::note(skb, format!("宛先が {} に変わったので経路を引き直し: 出力 {oif}", skb.p.dst));
            skb.oif = Some(oif.clone());
        }
        let v = self.hook(Hook::Postrouting, skb);
        if v != Verdict::Accept {
            return End::Stopped(v);
        }
        if oif != "lo" {
            return End::Sent(oif);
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

    fn answer(&self, p: &Ipv4Packet) -> Option<Ipv4Packet> {
        let payload = match &p.payload {
            IpPayload::Tcp(t) => {
                if t.flags.has(TcpFlags::RST) {
                    return None;
                }
                let syn = t.flags.has(TcpFlags::SYN);
                let flags = TcpFlags(if syn { TcpFlags::SYN | TcpFlags::ACK } else { TcpFlags::ACK });
                IpPayload::Tcp(TcpSegment {
                    src_port: t.dst_port, dst_port: t.src_port, seq: 1000, ack: t.seq.wrapping_add(1), flags,
                    window: 65535, mss: syn.then_some(1460), payload: vec![],
                })
            }
            IpPayload::Udp(u) => IpPayload::Udp(UdpDatagram { src_port: u.dst_port, dst_port: u.src_port, payload: vec![0; 32] }),
            IpPayload::Icmp(IcmpPacket::EchoRequest { id, seq, data }) => {
                IpPayload::Icmp(IcmpPacket::EchoReply { id: *id, seq: *seq, data: data.clone() })
            }
            _ => return None,
        };
        (!p.dst.is_broadcast() && !p.dst.is_multicast()).then(|| Ipv4Packet::new(p.dst, p.src, payload))
    }
}

fn verdict(end: &End) -> Verdict {
    match end {
        End::Stopped(v) => *v,
        _ => Verdict::Accept,
    }
}

/// Name the step that stopped the packet.
fn culprit(t: &Traversal) -> String {
    let Some(s) = t.steps.iter().rev().find(|s| s.matched) else { return String::new() };
    match (s.kind, s.rule) {
        (StepKind::Rule, Some(n)) => format!("{}/{} のルール{n}「{}」", s.table, s.chain, s.text),
        (StepKind::Policy, _) => format!("{}/{} のポリシー", s.table, s.chain),
        _ => s.text.clone(),
    }
}

impl IpNode {
    /// What would `rules` do with this packet? `live` starts from the current
    /// connections and limits instead of an empty state.
    pub fn nf_simulate(&self, rules: &Netfilter, forwarding: bool, pkt: &SimPacket, now: SimTime, live: bool) -> SimResult {
        let payload = match pkt.proto {
            SimProto::Tcp(flags) => IpPayload::Tcp(TcpSegment {
                src_port: pkt.sport,
                dst_port: pkt.dport,
                seq: 1,
                ack: 0,
                flags,
                window: 65535,
                mss: flags.has(TcpFlags::SYN).then_some(tcp::MSS as u16),
                payload: pkt.payload.clone(),
            }),
            SimProto::Udp => IpPayload::Udp(UdpDatagram { src_port: pkt.sport, dst_port: pkt.dport, payload: pkt.payload.clone() }),
            SimProto::Ping => IpPayload::Icmp(IcmpPacket::EchoRequest { id: pkt.sport, seq: 1, data: pkt.payload.clone() }),
        };
        let mut p = Ipv4Packet::new(pkt.src, pkt.dst, payload);
        p.ttl = pkt.ttl;
        let rt = if live { self.rt.nf.clone() } else { NfRuntime::default() };
        let mut lab = Lab { node: self, rules: rules.clone(), rt, env: self.nf_env(now), forwarding };
        if !live {
            lab.rules.reset_runtime();
        }
        let mut skb = Skb { full: true, force: pkt.state, mark: pkt.mark, ..Skb::new(p) };
        let end = match &pkt.iif {
            None => lab.sent(&mut skb),
            Some(name) => {
                skb.iif = Some(name.clone());
                skb.mac = pkt.mac.or(Some(MacAddr([2, 0, 0, 0, 0, 1])));
                skb.pkttype = match pkt.dst {
                    d if d.is_multicast() => PktType::Multicast,
                    d if d.is_broadcast() => PktType::Broadcast,
                    _ => PktType::Unicast,
                };
                if let Some(i) = self.iface_by_name(name) {
                    skb.rpf = self.nf_rpf(i, pkt.src);
                    if self.ifaces[i].acl_in.is_some() || self.ifaces.iter().any(|i| i.nat != crate::nat::NatSide::None) {
                        Lab::note(&mut skb, "この機器には ACL / NAPT の設定もあります。シミュレーションは iptables だけを評価します");
                    }
                }
                lab.received(&mut skb)
            }
        };
        let sent = skb.p.clone();
        let packet = skb.finish(now, verdict(&end));
        let answer = lab.answer(&sent);
        let mut reply = None;
        let mut summary = match &end {
            End::Stopped(Verdict::Reject(w)) => format!("拒否: {} が {} を返して破棄します", culprit(&packet), w.name()),
            End::Stopped(_) => format!("破棄: {} で破棄されます (送信元には何も返りません)", culprit(&packet)),
            End::Local => "通過: この機器のサービスに届きます".to_string(),
            End::Sent(o) => format!("通過: {o} から送信されます ({})", packet.after),
        };
        if let (End::Local | End::Sent(_), Some(a)) = (&end, answer) {
            let mut r = Skb { full: true, ..Skb::new(a) };
            let back = match &end {
                End::Sent(o) => {
                    r.iif = Some(o.clone());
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
        SimResult { packet, reply, summary }
    }
}
