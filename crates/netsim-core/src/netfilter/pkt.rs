//! One packet of either address family, as netfilter sees it.

use crate::ipv6::{Icmp6, Ipv6Packet, Ipv6Payload, ICMP6};
use crate::nat;
use crate::packet::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_ICMPV6: u8 = ICMP6;

#[derive(Clone, Debug, PartialEq)]
pub enum Pkt {
    V4(Ipv4Packet),
    V6(Ipv6Packet),
}

impl From<Ipv4Packet> for Pkt {
    fn from(p: Ipv4Packet) -> Self {
        Pkt::V4(p)
    }
}

impl From<Ipv6Packet> for Pkt {
    fn from(p: Ipv6Packet) -> Self {
        Pkt::V6(p)
    }
}

/// ICMP and ICMPv6: connections are identified by the echo id.
pub(crate) fn is_icmp(proto: u8) -> bool {
    proto == PROTO_ICMP || proto == PROTO_ICMPV6
}

/// An address as a number; IPv4 uses the low 32 bits.
pub(crate) fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => u32::from(a).into(),
        IpAddr::V6(a) => a.into(),
    }
}

/// The address `n` of the same family as `like`.
pub(crate) fn from_bits(like: IpAddr, n: u128) -> IpAddr {
    match like {
        IpAddr::V4(_) => Ipv4Addr::from(n as u32).into(),
        IpAddr::V6(_) => Ipv6Addr::from(n).into(),
    }
}

/// Netmask of a prefix length, in the low bits for IPv4.
pub(crate) fn mask(v6: bool, prefix: u8) -> u128 {
    let width = if v6 { 128 } else { 32 };
    let host = width - u32::from(prefix).min(width);
    let all = if v6 { u128::MAX } else { u32::MAX.into() };
    all & u128::MAX.checked_shl(host).unwrap_or(0)
}

impl Pkt {
    pub fn is_v6(&self) -> bool {
        matches!(self, Pkt::V6(_))
    }
    pub fn src(&self) -> IpAddr {
        match self {
            Pkt::V4(p) => p.src.into(),
            Pkt::V6(p) => p.src.into(),
        }
    }
    pub fn dst(&self) -> IpAddr {
        match self {
            Pkt::V4(p) => p.dst.into(),
            Pkt::V6(p) => p.dst.into(),
        }
    }
    pub fn set_src(&mut self, ip: IpAddr) {
        match (self, ip) {
            (Pkt::V4(p), IpAddr::V4(ip)) => p.src = ip,
            (Pkt::V6(p), IpAddr::V6(ip)) => p.src = ip,
            _ => {}
        }
    }
    pub fn set_dst(&mut self, ip: IpAddr) {
        match (self, ip) {
            (Pkt::V4(p), IpAddr::V4(ip)) => p.dst = ip,
            (Pkt::V6(p), IpAddr::V6(ip)) => p.dst = ip,
            _ => {}
        }
    }
    /// The IPv4 packet; only for code on the IPv4 path.
    pub fn v4(&self) -> &Ipv4Packet {
        match self {
            Pkt::V4(p) => p,
            Pkt::V6(_) => unreachable!("IPv6 packet on the IPv4 path"),
        }
    }
    pub fn v4_mut(&mut self) -> &mut Ipv4Packet {
        match self {
            Pkt::V4(p) => p,
            Pkt::V6(_) => unreachable!("IPv6 packet on the IPv4 path"),
        }
    }
    pub fn into_v4(self) -> Ipv4Packet {
        match self {
            Pkt::V4(p) => p,
            Pkt::V6(_) => unreachable!("IPv6 packet on the IPv4 path"),
        }
    }
    pub fn into_v6(self) -> Ipv6Packet {
        match self {
            Pkt::V6(p) => p,
            Pkt::V4(_) => unreachable!("IPv4 packet on the IPv6 path"),
        }
    }
    pub fn v6(&self) -> &Ipv6Packet {
        match self {
            Pkt::V6(p) => p,
            Pkt::V4(_) => unreachable!("IPv4 packet on the IPv6 path"),
        }
    }
    pub fn v6_mut(&mut self) -> &mut Ipv6Packet {
        match self {
            Pkt::V6(p) => p,
            Pkt::V4(_) => unreachable!("IPv4 packet on the IPv6 path"),
        }
    }
    pub fn proto(&self) -> u8 {
        match self {
            Pkt::V4(p) => p.payload.proto(),
            Pkt::V6(p) => match p.payload {
                Ipv6Payload::Tcp(_) => PROTO_TCP,
                Ipv6Payload::Udp(_) => PROTO_UDP,
                Ipv6Payload::Icmp(_) => PROTO_ICMPV6,
            },
        }
    }
    /// Length as iptables counts it.
    pub fn total_len(&self) -> usize {
        match self {
            Pkt::V4(p) => p.total_len(),
            Pkt::V6(p) => p.total_len(),
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Pkt::V4(p) => p.encode(),
            Pkt::V6(p) => p.encode(),
        }
    }
    /// TTL or hop limit.
    pub fn ttl(&self) -> u8 {
        match self {
            Pkt::V4(p) => p.ttl,
            Pkt::V6(p) => p.hop_limit,
        }
    }
    pub fn ttl_mut(&mut self) -> &mut u8 {
        match self {
            Pkt::V4(p) => &mut p.ttl,
            Pkt::V6(p) => &mut p.hop_limit,
        }
    }
    pub fn dscp(&self) -> u8 {
        match self {
            Pkt::V4(p) => p.dscp,
            Pkt::V6(p) => p.dscp,
        }
    }
    pub fn dscp_mut(&mut self) -> &mut u8 {
        match self {
            Pkt::V4(p) => &mut p.dscp,
            Pkt::V6(p) => &mut p.dscp,
        }
    }
    /// The second or a later fragment: no transport header.
    pub fn later_fragment(&self) -> bool {
        matches!(self, Pkt::V4(p) if matches!(&p.payload, IpPayload::Fragment(f) if f.offset > 0))
    }
    pub fn tcp(&self) -> Option<&TcpSegment> {
        match self {
            Pkt::V4(p) => match p.l4()? {
                IpPayload::Tcp(t) => Some(t),
                _ => None,
            },
            Pkt::V6(p) => match &p.payload {
                Ipv6Payload::Tcp(t) => Some(t),
                _ => None,
            },
        }
    }
    pub fn tcp_mut(&mut self) -> Option<&mut TcpSegment> {
        match self {
            Pkt::V4(Ipv4Packet { payload: IpPayload::Tcp(t), .. }) | Pkt::V6(Ipv6Packet { payload: Ipv6Payload::Tcp(t), .. }) => Some(t),
            _ => None,
        }
    }
    pub fn udp(&self) -> Option<&UdpDatagram> {
        match self {
            Pkt::V4(p) => match p.l4()? {
                IpPayload::Udp(u) => Some(u),
                _ => None,
            },
            Pkt::V6(p) => match &p.payload {
                Ipv6Payload::Udp(u) => Some(u),
                _ => None,
            },
        }
    }
    /// TCP or UDP payload.
    pub fn data_mut(&mut self) -> Option<&mut Vec<u8>> {
        match self {
            Pkt::V4(Ipv4Packet { payload: IpPayload::Tcp(t), .. }) | Pkt::V6(Ipv6Packet { payload: Ipv6Payload::Tcp(t), .. }) => Some(&mut t.payload),
            Pkt::V4(Ipv4Packet { payload: IpPayload::Udp(u), .. }) | Pkt::V6(Ipv6Packet { payload: Ipv6Payload::Udp(u), .. }) => Some(&mut u.payload),
            _ => None,
        }
    }
    /// TCP or UDP ports.
    pub fn ports(&self) -> Option<(u16, u16)> {
        self.tcp().map(|t| (t.src_port, t.dst_port)).or_else(|| self.udp().map(|u| (u.src_port, u.dst_port)))
    }
    /// Echo id and whether it is the reply.
    pub fn echo(&self) -> Option<(u16, u16, bool)> {
        match self {
            Pkt::V4(p) => match p.l4()? {
                IpPayload::Icmp(IcmpPacket::EchoRequest { id, seq, .. }) => Some((*id, *seq, false)),
                IpPayload::Icmp(IcmpPacket::EchoReply { id, seq, .. }) => Some((*id, *seq, true)),
                _ => None,
            },
            Pkt::V6(p) => match &p.payload {
                Ipv6Payload::Icmp(Icmp6::Echo { id, seq, reply, .. }) => Some((*id, *seq, *reply)),
                _ => None,
            },
        }
    }
    /// ICMP type and code.
    pub fn icmp_type(&self) -> Option<(u8, u8)> {
        match self {
            Pkt::V4(p) => match p.l4()? {
                IpPayload::Icmp(i) => Some(match i {
                    IcmpPacket::EchoRequest { .. } => (8, 0),
                    IcmpPacket::EchoReply { .. } => (0, 0),
                    IcmpPacket::DestUnreachable { code, .. } => (3, *code),
                    IcmpPacket::TimeExceeded { .. } => (11, 0),
                }),
                _ => None,
            },
            Pkt::V6(p) => match &p.payload {
                Ipv6Payload::Icmp(i) => Some(match i {
                    Icmp6::Echo { reply: false, .. } => (128, 0),
                    Icmp6::Echo { .. } => (129, 0),
                    Icmp6::Solicitation { .. } => (135, 0),
                    Icmp6::Advertisement { .. } => (136, 0),
                    Icmp6::RouterSolicitation { .. } => (133, 0),
                    Icmp6::RouterAdvertisement { .. } => (134, 0),
                    Icmp6::Unreachable { code, .. } => (1, *code),
                    Icmp6::PacketTooBig { .. } => (2, 0),
                    Icmp6::TimeExceeded { .. } => (3, 0),
                }),
                _ => None,
            },
        }
    }
    /// Neighbour discovery, which conntrack leaves alone.
    pub fn is_ndp(&self) -> bool {
        self.is_v6() && self.icmp_type().is_some_and(|(t, _)| (130..=137).contains(&t))
    }
    /// The start of the packet an ICMP error is about.
    pub fn quoted(&self) -> Option<&Vec<u8>> {
        match self {
            Pkt::V4(p) => match &p.payload {
                IpPayload::Icmp(IcmpPacket::DestUnreachable { original, .. } | IcmpPacket::TimeExceeded { original }) => Some(original),
                _ => None,
            },
            Pkt::V6(p) => match &p.payload {
                Ipv6Payload::Icmp(
                    Icmp6::Unreachable { original, .. } | Icmp6::PacketTooBig { original, .. } | Icmp6::TimeExceeded { original },
                ) => Some(original),
                _ => None,
            },
        }
    }
    pub fn quoted_mut(&mut self) -> Option<&mut Vec<u8>> {
        match self {
            Pkt::V4(p) => match &mut p.payload {
                IpPayload::Icmp(IcmpPacket::DestUnreachable { original, .. } | IcmpPacket::TimeExceeded { original }) => Some(original),
                _ => None,
            },
            Pkt::V6(p) => match &mut p.payload {
                Ipv6Payload::Icmp(
                    Icmp6::Unreachable { original, .. } | Icmp6::PacketTooBig { original, .. } | Icmp6::TimeExceeded { original },
                ) => Some(original),
                _ => None,
            },
        }
    }
    /// Source and destination port; the echo id stands for both.
    pub fn flow_ports(&self) -> (u16, u16) {
        self.ports().or_else(|| self.echo().map(|(id, ..)| (id, id))).unwrap_or_default()
    }
    pub fn set_src_port(&mut self, port: u16) {
        match self {
            Pkt::V4(p) => nat::set_src_port(p, port),
            Pkt::V6(p) => match &mut p.payload {
                Ipv6Payload::Tcp(t) => t.src_port = port,
                Ipv6Payload::Udp(u) => u.src_port = port,
                Ipv6Payload::Icmp(Icmp6::Echo { id, .. }) => *id = port,
                _ => {}
            },
        }
    }
    pub fn set_dst_port(&mut self, port: u16) {
        match self {
            Pkt::V4(p) => nat::set_dst_port(p, port),
            Pkt::V6(p) => match &mut p.payload {
                Ipv6Payload::Tcp(t) => t.dst_port = port,
                Ipv6Payload::Udp(u) => u.dst_port = port,
                Ipv6Payload::Icmp(Icmp6::Echo { id, .. }) => *id = port,
                _ => {}
            },
        }
    }
}
