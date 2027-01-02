//! NAT / NAPT (PAT) with static port forwarding.

use crate::packet::{IcmpPacket, IpPayload, Ipv4Packet, PROTO_ICMP};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NatSide {
    #[default]
    None,
    Inside,
    Outside,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatProto {
    #[default]
    Tcp,
    Udp,
}

impl NatProto {
    pub fn num(&self) -> u8 {
        match self {
            NatProto::Tcp => 6,
            NatProto::Udp => 17,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            NatProto::Tcp => "tcp",
            NatProto::Udp => "udp",
        }
    }
}

/// Static NAT rule: outside_ip(outside iface):outside_port → inside_ip:inside_port.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PortForward {
    pub proto: NatProto,
    pub outside_port: u16,
    pub inside_ip: Ipv4Addr,
    pub inside_port: u16,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NatEntry {
    pub proto: u8,
    pub inside: (Ipv4Addr, u16),
    pub outside: (Ipv4Addr, u16),
    pub remote: (Ipv4Addr, u16),
    pub last_used: SimTime,
    pub is_static: bool,
}

#[derive(Default, Clone, Debug)]
pub struct NatTable {
    /// keyed by (proto, outside ip, outside port)
    pub by_outside: HashMap<(u8, Ipv4Addr, u16), NatEntry>,
    /// (proto, inside ip, inside port) -> (outside ip, outside port)
    pub by_inside: HashMap<(u8, Ipv4Addr, u16), (Ipv4Addr, u16)>,
    next_port: u16,
}

impl NatTable {
    pub fn entries(&self) -> Vec<&NatEntry> {
        let mut v: Vec<_> = self.by_outside.values().collect();
        v.sort_by_key(|e| (e.outside.1, e.proto));
        v
    }

    pub fn expire(&mut self, now: SimTime) -> usize {
        let before = self.by_outside.len();
        let mut removed = Vec::new();
        self.by_outside.retain(|_, e| {
            let ttl = if e.proto == 6 { 300 * SEC } else { 60 * SEC };
            let keep = now.saturating_sub(e.last_used) < ttl;
            if !keep {
                removed.push((e.proto, e.inside.0, e.inside.1));
            }
            keep
        });
        for k in removed {
            self.by_inside.remove(&k);
        }
        before - self.by_outside.len()
    }

    /// Allocate (or reuse) a dynamic PAT mapping for an inside endpoint.
    pub fn outbound(
        &mut self,
        proto: u8,
        inside: (Ipv4Addr, u16),
        outside_ip: Ipv4Addr,
        remote: (Ipv4Addr, u16),
        now: SimTime,
    ) -> ((Ipv4Addr, u16), bool) {
        if let Some(&o) = self.by_inside.get(&(proto, inside.0, inside.1)) {
            if let Some(e) = self.by_outside.get_mut(&(proto, o.0, o.1)) {
                e.last_used = now;
                return (o, false);
            }
        }
        if self.next_port < 20000 {
            self.next_port = 20000;
        }
        // find a free port
        let mut port = self.next_port;
        loop {
            if !self.by_outside.contains_key(&(proto, outside_ip, port)) {
                break;
            }
            port = if port >= 65000 { 20000 } else { port + 1 };
        }
        self.next_port = if port >= 65000 { 20000 } else { port + 1 };
        let o = (outside_ip, port);
        self.by_outside.insert(
            (proto, outside_ip, port),
            NatEntry { proto, inside, outside: o, remote, last_used: now, is_static: false },
        );
        self.by_inside.insert((proto, inside.0, inside.1), o);
        (o, true)
    }

    pub fn inbound(&mut self, proto: u8, outside: (Ipv4Addr, u16), now: SimTime) -> Option<(Ipv4Addr, u16)> {
        let e = self.by_outside.get_mut(&(proto, outside.0, outside.1))?;
        e.last_used = now;
        Some(e.inside)
    }

    pub fn record_static(&mut self, proto: u8, inside: (Ipv4Addr, u16), outside: (Ipv4Addr, u16), remote: (Ipv4Addr, u16), now: SimTime) {
        self.by_outside
            .entry((proto, outside.0, outside.1))
            .and_modify(|e| {
                e.last_used = now;
                e.remote = remote;
            })
            .or_insert(NatEntry { proto, inside, outside, remote, last_used: now, is_static: true });
    }
}

/// Translate a packet arriving on the outside interface. Returns what was done.
pub(crate) fn inbound(outside_ip: Ipv4Addr, rules: &[PortForward], table: &mut NatTable, p: &mut Ipv4Packet, now: SimTime) -> Option<String> {
    if p.dst != outside_ip {
        return None;
    }
    let proto = p.payload.proto();
    // ICMP errors about translated flows: rewrite the embedded header too
    if let IpPayload::Icmp(IcmpPacket::TimeExceeded { original } | IcmpPacket::DestUnreachable { original, .. }) = &mut p.payload {
        if original.len() < 28 {
            return None;
        }
        let eproto = original[9];
        let port_off = if eproto == PROTO_ICMP { 24 } else { 20 };
        let eport = u16::from_be_bytes([original[port_off], original[port_off + 1]]);
        let inside = table.inbound(eproto, (outside_ip, eport), now)?;
        original[12..16].copy_from_slice(&inside.0.octets());
        original[port_off..port_off + 2].copy_from_slice(&inside.1.to_be_bytes());
        p.dst = inside.0;
        return Some(format!("NAT: ICMPエラーの宛先を {} → {} に変換", outside_ip, inside.0));
    }
    let dport = dst_port(p)?;
    let sport = src_port(p).unwrap_or(0);
    if let Some(rule) = rules.iter().find(|r| r.proto.num() == proto && r.outside_port == dport) {
        let inside = (rule.inside_ip, rule.inside_port);
        table.record_static(proto, inside, (outside_ip, dport), (p.src, sport), now);
        p.dst = inside.0;
        set_dst_port(p, inside.1);
        return Some(format!("静的NAT(ポートフォワード): 宛先 {}:{} → {}:{}", outside_ip, dport, inside.0, inside.1));
    }
    let inside = table.inbound(proto, (outside_ip, dport), now)?;
    p.dst = inside.0;
    set_dst_port(p, inside.1);
    Some(format!("NAPT(戻り通信): 宛先 {}:{} → {}:{}", outside_ip, dport, inside.0, inside.1))
}

/// Translate a packet leaving through the outside interface.
pub(crate) fn outbound(outside_ip: Ipv4Addr, rules: &[PortForward], table: &mut NatTable, p: &mut Ipv4Packet, now: SimTime) -> Option<String> {
    let proto = p.payload.proto();
    let sport = src_port(p)?;
    if let Some(rule) = rules.iter().find(|r| r.proto.num() == proto && r.inside_ip == p.src && r.inside_port == sport) {
        let text = format!("静的NAT(戻り): 送信元 {}:{} → {}:{}", p.src, sport, outside_ip, rule.outside_port);
        p.src = outside_ip;
        set_src_port(p, rule.outside_port);
        return Some(text);
    }
    let dport = dst_port(p).unwrap_or(0);
    let ((oip, oport), new) = table.outbound(proto, (p.src, sport), outside_ip, (p.dst, dport), now);
    let text = format!("NAPT{}: 送信元 {}:{} → {}:{}", if new { "(新規エントリ作成)" } else { "" }, p.src, sport, oip, oport);
    p.src = oip;
    set_src_port(p, oport);
    Some(text)
}

/// The "port" used to identify a flow for NAT purposes (ICMP echo uses its id).
pub fn src_port(p: &Ipv4Packet) -> Option<u16> {
    match &p.payload {
        IpPayload::Tcp(t) => Some(t.src_port),
        IpPayload::Udp(u) => Some(u.src_port),
        IpPayload::Icmp(IcmpPacket::EchoRequest { id, .. } | IcmpPacket::EchoReply { id, .. }) => Some(*id),
        _ => None,
    }
}

pub fn dst_port(p: &Ipv4Packet) -> Option<u16> {
    match &p.payload {
        IpPayload::Tcp(t) => Some(t.dst_port),
        IpPayload::Udp(u) => Some(u.dst_port),
        IpPayload::Icmp(IcmpPacket::EchoRequest { id, .. } | IcmpPacket::EchoReply { id, .. }) => Some(*id),
        _ => None,
    }
}

pub fn set_src_port(p: &mut Ipv4Packet, port: u16) {
    match &mut p.payload {
        IpPayload::Tcp(t) => t.src_port = port,
        IpPayload::Udp(u) => u.src_port = port,
        IpPayload::Icmp(IcmpPacket::EchoRequest { id, .. } | IcmpPacket::EchoReply { id, .. }) => *id = port,
        _ => {}
    }
}

pub fn set_dst_port(p: &mut Ipv4Packet, port: u16) {
    match &mut p.payload {
        IpPayload::Tcp(t) => t.dst_port = port,
        IpPayload::Udp(u) => u.dst_port = port,
        IpPayload::Icmp(IcmpPacket::EchoRequest { id, .. } | IcmpPacket::EchoReply { id, .. }) => *id = port,
        _ => {}
    }
}
