//! NAT / NAPT (PAT) with static port forwarding.

use crate::packet::{IcmpPacket, IpPayload, Ipv4Packet};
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
