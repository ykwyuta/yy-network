//! Wire bytes back to packets. Tunnels (GRE, ESP, WireGuard, VXLAN, 802.11)
//! carry other packets as bytes; this is how the far end gets them back.

use crate::addr::MacAddr;
use crate::ipv6::{Icmp6, Ipv6Packet, Ipv6Payload, ICMP6};
use crate::ospf;
use crate::packet::*;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Reads fields in network byte order.
pub(crate) struct Rd<'a>(pub &'a [u8]);

impl<'a> Rd<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    pub fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    pub fn ip(&mut self) -> Option<Ipv4Addr> {
        Some(self.u32()?.into())
    }
    pub fn ip6(&mut self) -> Option<Ipv6Addr> {
        Some(<[u8; 16]>::try_from(self.take(16)?).ok()?.into())
    }
    pub fn mac(&mut self) -> Option<MacAddr> {
        Some(MacAddr(self.take(6)?.try_into().ok()?))
    }
}

fn udp(b: &[u8]) -> Option<UdpDatagram> {
    let mut r = Rd(b);
    let (src_port, dst_port, len) = (r.u16()?, r.u16()?, r.u16()? as usize);
    r.u16()?;
    let payload = r.0.get(..len.checked_sub(8)?)?.to_vec();
    Some(UdpDatagram { src_port, dst_port, payload })
}

fn tcp(b: &[u8]) -> Option<TcpSegment> {
    let mut r = Rd(b);
    let (src_port, dst_port, seq, ack) = (r.u16()?, r.u16()?, r.u32()?, r.u32()?);
    let header = usize::from(r.u8()? >> 4) * 4;
    let flags = TcpFlags(r.u8()?);
    let window = r.u16()?;
    let mut opts = b.get(20..header)?;
    let mut mss = None;
    while let [kind, rest @ ..] = opts {
        match kind {
            0 => break,
            1 => opts = rest,
            _ => {
                let len = usize::from(*rest.first()?);
                if *kind == 2 {
                    mss = Some(u16::from_be_bytes(opts.get(2..4)?.try_into().ok()?));
                }
                opts = opts.get(len.max(2)..)?;
            }
        }
    }
    Some(TcpSegment { src_port, dst_port, seq, ack, flags, window, mss, payload: b[header..].to_vec() })
}

fn icmp(b: &[u8]) -> Option<IcmpPacket> {
    let mut r = Rd(b);
    let (kind, code) = (r.u8()?, r.u8()?);
    r.u16()?;
    let (x, y) = (r.u16()?, r.u16()?);
    let data = r.0.to_vec();
    Some(match kind {
        8 => IcmpPacket::EchoRequest { id: x, seq: y, data },
        0 => IcmpPacket::EchoReply { id: x, seq: y, data },
        3 => IcmpPacket::DestUnreachable { code, original: data, mtu: y },
        11 => IcmpPacket::TimeExceeded { original: data },
        _ => return None,
    })
}

/// What an IPv4 packet of protocol `proto` carries.
pub(crate) fn ip_payload(proto: u8, b: &[u8]) -> Option<IpPayload> {
    Some(match proto {
        PROTO_ICMP => IpPayload::Icmp(icmp(b)?),
        PROTO_UDP => IpPayload::Udp(udp(b)?),
        PROTO_TCP => IpPayload::Tcp(tcp(b)?),
        ospf::PROTO_OSPF => IpPayload::Ospf(ospf::OspfPacket::decode(b)?),
        _ => IpPayload::Raw { proto, data: b.to_vec() },
    })
}

impl Ipv4Packet {
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd(b);
        if r.u8()? != 0x45 {
            return None;
        }
        let dscp = r.u8()? >> 2;
        let total = r.u16()? as usize;
        let (id, frag, ttl, proto) = (r.u16()?, r.u16()?, r.u8()?, r.u8()?);
        r.u16()?;
        let (src, dst) = (r.ip()?, r.ip()?);
        let data = b.get(20..total)?;
        let (offset, more) = ((frag & 0x1fff) * 8, frag & 0x2000 != 0);
        let payload = if offset > 0 || more {
            IpPayload::Fragment(IpFragment { proto, offset, more, data: data.to_vec(), whole: None })
        } else {
            ip_payload(proto, data)?
        };
        Some(Ipv4Packet { src, dst, ttl, id, dscp, df: frag & 0x4000 != 0, payload })
    }
}

impl Ipv6Packet {
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd(b);
        let class = r.u32()?;
        if class >> 28 != 6 {
            return None;
        }
        let (len, next, hop_limit) = (r.u16()? as usize, r.u8()?, r.u8()?);
        let (src, dst) = (r.ip6()?, r.ip6()?);
        let data = r.take(len)?;
        let payload = match next {
            PROTO_TCP => Ipv6Payload::Tcp(tcp(data)?),
            PROTO_UDP => Ipv6Payload::Udp(udp(data)?),
            ICMP6 => Ipv6Payload::Icmp(icmp6(data)?),
            _ => return None,
        };
        Some(Ipv6Packet { src, dst, hop_limit, dscp: ((class >> 22) & 0x3f) as u8, payload })
    }
}

fn icmp6(b: &[u8]) -> Option<Icmp6> {
    let mut r = Rd(b);
    let (kind, code) = (r.u8()?, r.u8()?);
    r.u16()?;
    let word = r.u32()?;
    let data = r.0.to_vec();
    Some(match kind {
        128 | 129 => Icmp6::Echo { reply: kind == 129, id: (word >> 16) as u16, seq: word as u16, data },
        135 | 136 => {
            let target = r.ip6()?;
            r.u16()?;
            let mac = r.mac()?;
            if kind == 135 {
                Icmp6::Solicitation { target, mac }
            } else {
                Icmp6::Advertisement { target, mac, router: word >> 31 == 1 }
            }
        }
        133 => Icmp6::RouterSolicitation { mac: (r.u16() == Some(0x0101)).then(|| r.mac()).flatten() },
        134 => {
            r.take(8)?;
            r.u16()?;
            let mac = r.mac()?;
            r.u16()?;
            let len = r.u8()?;
            r.take(13)?;
            Icmp6::RouterAdvertisement { mac, lifetime: word as u16, prefix: crate::ipv6::Ipv6Cidr { addr: r.ip6()?, prefix: len } }
        }
        1 => Icmp6::Unreachable { code, original: data },
        2 => Icmp6::PacketTooBig { mtu: word, original: data },
        3 => Icmp6::TimeExceeded { original: data },
        _ => return None,
    })
}

fn arp(b: &[u8]) -> Option<ArpPacket> {
    let mut r = Rd(b);
    r.take(6)?;
    let op = if r.u16()? == 1 { ArpOp::Request } else { ArpOp::Reply };
    let (sender_mac, sender_ip, target_mac, target_ip) = (r.mac()?, r.ip()?, r.mac()?, r.ip()?);
    Some(ArpPacket { op, sender_mac, sender_ip, target_mac, target_ip })
}

/// The payload behind an EtherType.
pub(crate) fn ether_payload(ethertype: u16, b: &[u8]) -> Option<EtherPayload> {
    Some(match ethertype {
        ETHERTYPE_ARP => EtherPayload::Arp(arp(b)?),
        ETHERTYPE_IPV4 => EtherPayload::Ipv4(Ipv4Packet::decode(b)?),
        0x86dd => EtherPayload::Ipv6(Ipv6Packet::decode(b)?),
        0..=1535 => return None, // 802.3 length: BPDUs never travel in tunnels
        _ => EtherPayload::Raw { ethertype, data: b.to_vec() },
    })
}

impl EthernetFrame {
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd(b);
        let (dst, src) = (r.mac()?, r.mac()?);
        let mut ethertype = r.u16()?;
        let mut vlan = None;
        if ethertype == ETHERTYPE_VLAN {
            vlan = Some(r.u16()? & 0x0fff);
            ethertype = r.u16()?;
        }
        Some(EthernetFrame { dst, src, vlan, payload: ether_payload(ethertype, r.0)? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn same(p: IpPayload) {
        let mut ip = Ipv4Packet::new([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), p);
        (ip.id, ip.dscp, ip.df) = (7, 46, true);
        let f = EthernetFrame { dst: MacAddr([2; 6]), src: MacAddr([4; 6]), vlan: Some(20), payload: EtherPayload::Ipv4(ip) };
        assert_eq!(EthernetFrame::decode(&f.encode()), Some(f));
    }

    #[test]
    fn packets_survive_the_wire() {
        same(IpPayload::Udp(UdpDatagram { src_port: 1, dst_port: 2, payload: b"abc".to_vec() }));
        same(IpPayload::Icmp(IcmpPacket::EchoRequest { id: 3, seq: 4, data: vec![1; 9] }));
        let flags = TcpFlags(TcpFlags::SYN);
        same(IpPayload::Tcp(TcpSegment { src_port: 5, dst_port: 6, seq: 7, ack: 8, flags, window: 9, mss: Some(1400), payload: vec![] }));
        let lsa = |body| ospf::Lsa { age: 1, id: [1, 1, 1, 1].into(), adv: [2, 2, 2, 2].into(), seq: 0x8000_0001, body };
        let mask = [255, 255, 255, 0].into();
        let link = |kind| ospf::RouterLink { kind, id: [9, 9, 9, 9].into(), data: mask, metric: 10 };
        let lsas = vec![
            lsa(ospf::LsaBody::Router { abr: true, asbr: false, links: vec![link(ospf::LinkType::P2p), link(ospf::LinkType::Stub)] }),
            lsa(ospf::LsaBody::Network { mask, routers: vec![[3, 3, 3, 3].into()] }),
            lsa(ospf::LsaBody::Summary { mask, metric: 5 }),
            lsa(ospf::LsaBody::AsbrSummary { metric: 6 }),
            lsa(ospf::LsaBody::External { mask, e2: true, metric: 20 }),
            lsa(ospf::LsaBody::Nssa { mask, e2: false, metric: 20, fwd: [4, 4, 4, 4].into() }),
        ];
        let headers: Vec<_> = lsas.iter().map(|l| l.header()).collect();
        for body in [
            ospf::OspfBody::Ack(headers.clone()),
            ospf::OspfBody::Dbd(ospf::OspfDbd { mtu: 1476, options: 2, init: true, more: false, master: true, seq: 5, headers }),
            ospf::OspfBody::Lsr(vec![(1, [1, 1, 1, 1].into(), [2, 2, 2, 2].into())]),
            ospf::OspfBody::Lsu(lsas),
        ] {
            for auth in [ospf::OspfAuthData::None, ospf::OspfAuthData::Md5 { key_id: 1, seq: 2, digest: [7; 16] }] {
                same(IpPayload::Ospf(ospf::OspfPacket { router_id: [1, 1, 1, 1].into(), area: 0, body: body.clone(), auth }));
            }
        }
    }
}
