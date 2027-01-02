//! Structured packet model for Ethernet / 802.1Q / ARP / IPv4 / ICMP / UDP / TCP.
//!
//! Frames are kept structured inside the simulator so that every device can
//! inspect them cheaply, but every layer can also be encoded into real wire
//! bytes (with correct checksums) for hex dumps and pcap export.

use crate::addr::MacAddr;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
pub const ETHERTYPE_VLAN: u16 = 0x8100;

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EthernetFrame {
    pub dst: MacAddr,
    pub src: MacAddr,
    /// 802.1Q VLAN id, when the frame is tagged.
    pub vlan: Option<u16>,
    pub payload: EtherPayload,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum EtherPayload {
    Arp(ArpPacket),
    Ipv4(Ipv4Packet),
    Ipv6(crate::ipv6::Ipv6Packet),
    /// IEEE 802.1D BPDU (802.3 length + LLC encapsulation).
    Bpdu(crate::stp::Bpdu),
    /// 802.11: what is in the air instead of Ethernet.
    Wifi(Box<crate::dot11::WifiFrame>),
    Raw { ethertype: u16, data: Vec<u8> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArpOp {
    Request,
    Reply,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ArpPacket {
    pub op: ArpOp,
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ipv4Packet {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub ttl: u8,
    pub id: u16,
    pub dscp: u8,
    /// Don't Fragment flag.
    #[serde(default)]
    pub df: bool,
    pub payload: IpPayload,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum IpPayload {
    Icmp(IcmpPacket),
    Udp(UdpDatagram),
    Tcp(TcpSegment),
    Ospf(crate::ospf::OspfPacket),
    /// A piece of a fragmented datagram.
    Fragment(IpFragment),
    Raw { proto: u8, data: Vec<u8> },
}

/// One IPv4 fragment. `data` is the exact slice of the original payload
/// bytes; the first fragment also carries the structured original payload so
/// that the receiver can rebuild the datagram once every byte has arrived.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IpFragment {
    pub proto: u8,
    /// Byte offset in the original payload (a multiple of 8).
    pub offset: u16,
    /// More Fragments flag.
    pub more: bool,
    pub data: Vec<u8>,
    pub whole: Option<Box<IpPayload>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum IcmpPacket {
    EchoRequest { id: u16, seq: u16, data: Vec<u8> },
    EchoReply { id: u16, seq: u16, data: Vec<u8> },
    /// code: 0 net, 1 host, 3 port, 4 fragmentation needed, 13 administratively prohibited
    DestUnreachable {
        code: u8,
        original: Vec<u8>,
        /// Next-hop MTU (code 4 only, RFC 1191).
        #[serde(default)]
        mtu: u16,
    },
    TimeExceeded { original: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UdpDatagram {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub fn has(&self, f: u8) -> bool {
        self.0 & f != 0
    }
    pub fn names(&self) -> String {
        let mut v = Vec::new();
        for (bit, n) in [
            (Self::SYN, "SYN"),
            (Self::FIN, "FIN"),
            (Self::RST, "RST"),
            (Self::PSH, "PSH"),
            (Self::ACK, "ACK"),
        ] {
            if self.has(bit) {
                v.push(n);
            }
        }
        v.join(",")
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TcpSegment {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub window: u16,
    /// MSS option (SYN segments).
    #[serde(default)]
    pub mss: Option<u16>,
    pub payload: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Classification helpers
// ---------------------------------------------------------------------------

/// Coarse protocol class, used for colouring and filtering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtoClass {
    Arp,
    Icmp,
    Tcp,
    Udp,
    Dhcp,
    Dns,
    Stp,
    Ospf,
    /// Keeps links and gateways redundant: LACP, VRRP.
    Redundancy,
    /// Packets inside packets: GRE, ESP, IKE, WireGuard, VXLAN.
    Tunnel,
    /// Wireless management.
    Wireless,
    /// Phones and pictures: SIP, RTP.
    Media,
    /// Running the network: NTP, syslog, SNMP, LLDP, IGMP.
    Manage,
    Other,
}

/// Protocols kept as bytes: (summary, layer title, details).
fn raw_ip(proto: u8, data: &[u8]) -> Option<(String, &'static str, Vec<String>)> {
    match proto {
        crate::vrrp::PROTO_VRRP => Some((crate::vrrp::summary(data)?, "L3 VRRPv3", crate::vrrp::describe(data)?)),
        crate::mcast::PROTO_IGMP => crate::mcast::describe_igmp(data),
        _ => crate::ipsec::describe_ip(proto, data).or_else(|| crate::tunnel::describe_ip(proto, data)),
    }
}

/// Link protocols kept as bytes: (summary, layer title, details).
fn raw_ether(ethertype: u16, data: &[u8]) -> Option<(String, &'static str, Vec<String>)> {
    crate::guard::describe(ethertype, data).or_else(|| crate::lldp::describe(ethertype, data))
}

/// Tunnels in UDP: (summary, details).
fn udp_tunnel(u: &UdpDatagram) -> Option<(String, Vec<String>)> {
    udp_class(u).map(|x| x.1)
}

fn udp_class(u: &UdpDatagram) -> Option<(ProtoClass, (String, Vec<String>))> {
    let class = |c| move |x| (c, x);
    crate::voice::describe(u).map(class(ProtoClass::Media))
        .or_else(|| crate::manage::describe(u).map(class(ProtoClass::Manage)))
        .or_else(|| tunnel_of(u).map(class(ProtoClass::Tunnel)))
}

fn tunnel_of(u: &UdpDatagram) -> Option<(String, Vec<String>)> {
    crate::tunnel::describe_vxlan(u)
        .or_else(|| crate::wifi::describe_capwap(u))
        .or_else(|| crate::radius::describe(u))
        .or_else(|| crate::ipsec::describe_udp(u))
        .or_else(|| crate::wg::summary(&u.payload).map(|s| (s, vec![])))
}

impl EthernetFrame {
    pub fn ipv4(&self) -> Option<&Ipv4Packet> {
        match &self.payload {
            EtherPayload::Ipv4(p) => Some(p),
            _ => None,
        }
    }
    pub fn ipv4_mut(&mut self) -> Option<&mut Ipv4Packet> {
        match &mut self.payload {
            EtherPayload::Ipv4(p) => Some(p),
            _ => None,
        }
    }

    /// Periodic control traffic (STP hello BPDUs, OSPF Hellos) that the
    /// GUI can hide from the packet list.
    pub fn is_keepalive(&self) -> bool {
        match &self.payload {
            EtherPayload::Bpdu(b) => !b.tc() && !b.proposal() && !b.agreement(),
            EtherPayload::Ipv4(p) => match &p.payload {
                IpPayload::Ospf(o) => o.is_hello(),
                IpPayload::Raw { proto, .. } => matches!(*proto, crate::vrrp::PROTO_VRRP | crate::mcast::PROTO_IGMP),
                IpPayload::Udp(u) => u.dst_port == crate::wifi::CAPWAP_CONTROL || crate::ipsec::keepalive(u) || crate::voice::is_stream(u) || crate::manage::is_routine(u) || u.payload.len() == 32 && crate::wg::summary(&u.payload).is_some(),
                _ => false,
            },
            EtherPayload::Raw { ethertype, .. } => matches!(*ethertype, crate::lacp::ETHERTYPE_SLOW | crate::lldp::ETHERTYPE_LLDP | crate::guard::ETHERTYPE_LOOP),
            EtherPayload::Wifi(w) => w.is_keepalive(),
            _ => false,
        }
    }

    pub fn class(&self) -> ProtoClass {
        match &self.payload {
            EtherPayload::Arp(_) => ProtoClass::Arp,
            EtherPayload::Bpdu(_) => ProtoClass::Stp,
            EtherPayload::Ipv4(ip) => match &ip.payload {
                IpPayload::Ospf(_) => ProtoClass::Ospf,
                IpPayload::Icmp(_) => ProtoClass::Icmp,
                IpPayload::Tcp(t) if t.src_port == 53 || t.dst_port == 53 => ProtoClass::Dns,
                IpPayload::Tcp(_) => ProtoClass::Tcp,
                IpPayload::Udp(u) => {
                    if matches!(u.src_port, 67 | 68) || matches!(u.dst_port, 67 | 68) {
                        ProtoClass::Dhcp
                    } else if u.src_port == 53 || u.dst_port == 53 {
                        ProtoClass::Dns
                    } else if let Some((c, _)) = udp_class(u) {
                        c
                    } else {
                        ProtoClass::Udp
                    }
                }
                IpPayload::Raw { proto: crate::vrrp::PROTO_VRRP, .. } => ProtoClass::Redundancy,
                IpPayload::Raw { proto: crate::mcast::PROTO_IGMP, .. } => ProtoClass::Manage,
                IpPayload::Raw { proto: 4 | 41 | 47 | 50, .. } => ProtoClass::Tunnel,
                IpPayload::Fragment(_) | IpPayload::Raw { .. } => ProtoClass::Other,
            },
            EtherPayload::Ipv6(ip) => ip.class(),
            EtherPayload::Raw { ethertype: crate::lacp::ETHERTYPE_SLOW, .. } => ProtoClass::Redundancy,
            EtherPayload::Raw { ethertype: crate::lldp::ETHERTYPE_LLDP, .. } => ProtoClass::Manage,
            EtherPayload::Raw { .. } => ProtoClass::Other,
            EtherPayload::Wifi(w) => w.class(),
        }
    }

    /// Wire length in bytes (without FCS), padded to the Ethernet minimum.
    pub fn wire_len(&self) -> usize {
        let header = 14 + usize::from(self.vlan.is_some()) * 4;
        let payload = match &self.payload {
            EtherPayload::Arp(_) => 28,
            EtherPayload::Ipv4(ip) => ip.total_len(),
            EtherPayload::Ipv6(ip) => ip.total_len(),
            EtherPayload::Bpdu(bpdu) => bpdu.encode().len() + if bpdu.vlan.is_some() { 8 } else { 3 },
            EtherPayload::Raw { data, .. } => data.len(),
            EtherPayload::Wifi(w) => return w.wire_len(),
        };
        (header + payload).max(60)
    }

    /// One-line human readable summary, like a packet analyser "Info" column.
    pub fn summary(&self) -> String {
        let vlan = self.vlan.map(|v| format!("[VLAN {v}] ")).unwrap_or_default();
        let body = match &self.payload {
            EtherPayload::Ipv6(ip) => ip.summary(),
            EtherPayload::Arp(a) => match a.op {
                ArpOp::Request => format!("ARP Who has {}? Tell {}", a.target_ip, a.sender_ip),
                ArpOp::Reply => format!("ARP {} is at {}", a.sender_ip, a.sender_mac),
            },
            EtherPayload::Bpdu(b) => b.summary(),
            EtherPayload::Ipv4(ip) => {
                let l4 = match &ip.payload {
                    IpPayload::Icmp(i) => match i {
                        IcmpPacket::EchoRequest { id, seq, .. } => {
                            format!("ICMP Echo request id={id} seq={seq}")
                        }
                        IcmpPacket::EchoReply { id, seq, .. } => {
                            format!("ICMP Echo reply id={id} seq={seq}")
                        }
                        IcmpPacket::DestUnreachable { code: 4, mtu, .. } => {
                            format!("ICMP Destination unreachable (Fragmentation needed, MTU={mtu})")
                        }
                        IcmpPacket::DestUnreachable { code, .. } => {
                            format!("ICMP Destination unreachable ({})", unreach_name(*code))
                        }
                        IcmpPacket::TimeExceeded { .. } => "ICMP Time exceeded (TTL=0)".into(),
                    },
                    IpPayload::Udp(u) => {
                        if let Some(d) = crate::dhcp::DhcpMessage::decode(&u.payload) {
                            format!("DHCP {} xid=0x{:08x}", d.msg_type_name(), d.xid)
                        } else if let Some(d) = dns_of(u) {
                            d.summary()
                        } else if let Some(r) = crate::rip::RipMessage::of(u) {
                            r.summary()
                        } else if let Some((s, _)) = udp_tunnel(u) {
                            s
                        } else if let Some(s) = crate::tftp::summary(u) {
                            s
                        } else {
                            format!(
                                "UDP {} → {} len={}",
                                u.src_port,
                                u.dst_port,
                                u.payload.len()
                            )
                        }
                    }
                    IpPayload::Tcp(t) if dns_tcp_of(t).is_some() => dns_tcp_of(t).unwrap().summary(),
                    IpPayload::Tcp(t) if (t.src_port == 179 || t.dst_port == 179) && !crate::bgp::decode_all(&t.payload).is_empty() => {
                        crate::bgp::decode_all(&t.payload).iter().map(|m| m.summary()).collect::<Vec<_>>().join(" / ")
                    }
                    IpPayload::Tcp(t) if crate::desk::describe_tcp(t).is_some() => crate::desk::describe_tcp(t).unwrap().0,
                    IpPayload::Tcp(t) => format!(
                        "TCP {} → {} [{}] seq={} ack={} len={}",
                        t.src_port,
                        t.dst_port,
                        t.flags.names(),
                        t.seq,
                        t.ack,
                        t.payload.len()
                    ),
                    IpPayload::Ospf(o) => o.summary(),
                    IpPayload::Fragment(f) => format!(
                        "IP Fragment ({}) offset={} len={}{}",
                        proto_name(f.proto),
                        f.offset,
                        f.data.len(),
                        if f.more { " MF" } else { " (最後)" }
                    ),
                    IpPayload::Raw { proto, data } => raw_ip(*proto, data).map_or_else(|| format!("IP proto={proto} len={}", data.len()), |x| x.0),
                };
                let df = if ip.df { " DF" } else { "" };
                format!("{} → {} {} TTL={}{df}", ip.src, ip.dst, l4, ip.ttl)
            }
            EtherPayload::Wifi(w) => w.summary(),
            EtherPayload::Raw { ethertype: crate::lacp::ETHERTYPE_SLOW, data } => crate::lacp::summary(data).unwrap_or_default(),
            EtherPayload::Raw { ethertype, data } if raw_ether(*ethertype, data).is_some() => raw_ether(*ethertype, data).unwrap().0,
            EtherPayload::Raw { ethertype, data } => {
                format!("EtherType 0x{ethertype:04x} len={}", data.len())
            }
        };
        format!("{vlan}{body}")
    }

    /// Layer-by-layer decoded description: (layer title, field lines).
    pub fn layers(&self) -> Vec<(String, Vec<String>)> {
        let mut out = Vec::new();
        let mut l2 = vec![
            format!("宛先MAC: {}", self.dst),
            format!("送信元MAC: {}", self.src),
        ];
        if let Some(v) = self.vlan {
            l2.push(format!("802.1Q タグ: VLAN {v}"));
        }
        let et = match &self.payload {
            EtherPayload::Arp(_) => ETHERTYPE_ARP,
            EtherPayload::Ipv4(_) => ETHERTYPE_IPV4,
            EtherPayload::Ipv6(_) => 0x86dd,
            EtherPayload::Bpdu(_) => 0,
            EtherPayload::Raw { ethertype, .. } => *ethertype,
            EtherPayload::Wifi(w) => {
                l2.extend(w.describe());
                l2.push(format!("フレーム長: {} bytes", self.wire_len()));
                return vec![("L2 IEEE 802.11".into(), l2)];
            }
        };
        let title = if let EtherPayload::Bpdu(b) = &self.payload {
            if b.vlan.is_some() {
                l2.push("長さフィールド + LLC/SNAP (OUI 00:00:0c, PID 0x010b = PVST+)".into());
                "L2 IEEE 802.3 + SNAP"
            } else {
                l2.push("長さフィールド + LLC (DSAP 0x42 / SSAP 0x42 / UI)".into());
                "L2 IEEE 802.3 + LLC"
            }
        } else {
            l2.push(format!("EtherType: 0x{et:04x}"));
            "L2 Ethernet II"
        };
        l2.push(format!("フレーム長: {} bytes", self.wire_len()));
        out.push((title.to_string(), l2));
        match &self.payload {
            EtherPayload::Ipv6(ip) => out.extend(ip.layers()),
            EtherPayload::Bpdu(b) => out.push(("L2 STP BPDU".into(), b.describe())),
            EtherPayload::Arp(a) => out.push((
                "L2.5 ARP".into(),
                vec![
                    format!("オペレーション: {:?}", a.op),
                    format!("送信元MAC: {}", a.sender_mac),
                    format!("送信元IP: {}", a.sender_ip),
                    format!("ターゲットMAC: {}", a.target_mac),
                    format!("ターゲットIP: {}", a.target_ip),
                ],
            )),
            EtherPayload::Ipv4(ip) => {
                let proto = ip.payload.proto();
                out.push((
                    "L3 IPv4".into(),
                    vec![
                        format!("送信元: {}", ip.src),
                        format!("宛先: {}", ip.dst),
                        format!("TTL: {}", ip.ttl),
                        format!("ID: 0x{:04x}", ip.id),
                        format!("DSCP: {}", ip.dscp),
                        format!(
                            "フラグ: DF={} MF={}  フラグメントオフセット: {}",
                            ip.df as u8,
                            matches!(&ip.payload, IpPayload::Fragment(f) if f.more) as u8,
                            match &ip.payload {
                                IpPayload::Fragment(f) => f.offset,
                                _ => 0,
                            }
                        ),
                        format!("全長: {} bytes", ip.total_len()),
                        format!("プロトコル: {} ({})", proto, proto_name(proto)),
                    ],
                ));
                match &ip.payload {
                    IpPayload::Icmp(i) => {
                        let mut v = Vec::new();
                        match i {
                            IcmpPacket::EchoRequest { id, seq, data } => {
                                v.push("タイプ: 8 (Echo request)".into());
                                v.push(format!("ID: {id}  シーケンス: {seq}"));
                                v.push(format!("データ: {} bytes", data.len()));
                            }
                            IcmpPacket::EchoReply { id, seq, data } => {
                                v.push("タイプ: 0 (Echo reply)".into());
                                v.push(format!("ID: {id}  シーケンス: {seq}"));
                                v.push(format!("データ: {} bytes", data.len()));
                            }
                            IcmpPacket::DestUnreachable { code, original, mtu } => {
                                v.push("タイプ: 3 (Destination unreachable)".into());
                                v.push(format!("コード: {code} ({})", unreach_name(*code)));
                                if *code == 4 {
                                    v.push(format!("ネクストホップMTU: {mtu} (送信側はこれ以下のサイズに分割する: Path MTU Discovery)"));
                                }
                                v.push(format!("元パケット: {} bytes", original.len()));
                            }
                            IcmpPacket::TimeExceeded { original } => {
                                v.push("タイプ: 11 (Time exceeded)".into());
                                v.push(format!("元パケット: {} bytes", original.len()));
                            }
                        }
                        out.push(("L3 ICMP".into(), v));
                    }
                    IpPayload::Udp(u) => {
                        out.push((
                            "L4 UDP".into(),
                            vec![
                                format!("送信元ポート: {}", u.src_port),
                                format!("宛先ポート: {}", u.dst_port),
                                format!("ペイロード: {} bytes", u.payload.len()),
                            ],
                        ));
                        if let Some((s, mut v)) = udp_tunnel(u) {
                            v.insert(0, s);
                            out.push((if tunnel_of(u).is_some() { "トンネル" } else { "L7" }.into(), v));
                        }
                        if let Some(d) = crate::dhcp::DhcpMessage::decode(&u.payload) {
                            out.push(("L7 DHCP".into(), d.describe()));
                        } else if let Some(d) = dns_of(u) {
                            out.push(("L7 DNS".into(), d.describe()));
                        } else if let Some(r) = crate::rip::RipMessage::of(u) {
                            out.push(("RIPv2".into(), r.describe()));
                        } else if !u.payload.is_empty() {
                            out.push(("L7 データ".into(), vec![preview(&u.payload)]));
                        }
                    }
                    IpPayload::Tcp(t) => {
                        out.push((
                            "L4 TCP".into(),
                            vec![
                                format!("送信元ポート: {}", t.src_port),
                                format!("宛先ポート: {}", t.dst_port),
                                format!("シーケンス番号: {}", t.seq),
                                format!("確認応答番号: {}", t.ack),
                                format!("フラグ: [{}]", t.flags.names()),
                                format!("ウィンドウ: {} (受信側が受け取れる残りバイト数)", t.window),
                                t.mss.map(|m| format!("オプション: MSS {m}")).unwrap_or_else(|| "オプション: なし".into()),
                                format!("ペイロード: {} bytes", t.payload.len()),
                            ],
                        ));
                        let bgp = if t.src_port == 179 || t.dst_port == 179 { crate::bgp::decode_all(&t.payload) } else { vec![] };
                        if !bgp.is_empty() {
                            for m in bgp {
                                out.push(("L7 BGP-4".into(), m.describe()));
                            }
                        } else if let Some(dns) = dns_tcp_of(t) {
                            out.push(("L7 DNS over TCP".into(), dns.describe()));
                        } else if let Some((s, mut v)) = crate::desk::describe_tcp(t) {
                            v.insert(0, s);
                            out.push(("L7".into(), v));
                        } else if !t.payload.is_empty() {
                            out.push(("L7 データ".into(), vec![preview(&t.payload)]));
                        }
                    }
                    IpPayload::Ospf(o) => out.push(("L3 OSPFv2".into(), o.describe())),
                    IpPayload::Fragment(f) => out.push((
                        "IPフラグメント".into(),
                        vec![
                            format!("元のプロトコル: {} ({})", f.proto, proto_name(f.proto)),
                            format!("オフセット: {} bytes (ヘッダ上は {}×8)", f.offset, f.offset / 8),
                            format!("MF (後続あり): {}", f.more),
                            format!("この断片のデータ: {} bytes", f.data.len()),
                            if f.offset == 0 {
                                "先頭の断片: L4ヘッダを含む".into()
                            } else {
                                "途中/最後の断片: L4ヘッダ(ポート番号)を含まない".into()
                            },
                        ],
                    )),
                    IpPayload::Raw { proto, data } if raw_ip(*proto, data).is_some() => {
                        let (_, title, lines) = raw_ip(*proto, data).unwrap();
                        out.push((title.into(), lines));
                    }
                    IpPayload::Raw { data, .. } => {
                        out.push(("データ".into(), vec![format!("{} bytes", data.len())]))
                    }
                }
            }
            EtherPayload::Wifi(_) => {}
            EtherPayload::Raw { ethertype: crate::lacp::ETHERTYPE_SLOW, data } => {
                out.push(("L2 LACP".into(), crate::lacp::describe(data).unwrap_or_default()))
            }
            EtherPayload::Raw { ethertype, data } if raw_ether(*ethertype, data).is_some() => {
                let (_, title, lines) = raw_ether(*ethertype, data).unwrap();
                out.push((title.into(), lines));
            }
            EtherPayload::Raw { data, .. } => {
                out.push(("データ".into(), vec![format!("{} bytes", data.len())]))
            }
        }
        out
    }

    // -----------------------------------------------------------------------
    // Wire encoding
    // -----------------------------------------------------------------------

    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.encode_unpadded();
        if !matches!(self.payload, EtherPayload::Wifi(_)) {
            b.resize(b.len().max(60), 0);
        }
        b
    }

    /// Without the padding Ethernet needs.
    pub(crate) fn encode_unpadded(&self) -> Vec<u8> {
        if let EtherPayload::Wifi(w) = &self.payload {
            return w.encode(self.dst, self.src);
        }
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(&self.dst.0);
        b.extend_from_slice(&self.src.0);
        if let Some(v) = self.vlan {
            b.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
            b.extend_from_slice(&(v & 0x0fff).to_be_bytes());
        }
        match &self.payload {
            EtherPayload::Bpdu(bp) => {
                let body = bp.encode();
                let llc: &[u8] = if bp.vlan.is_some() {
                    &[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x01, 0x0b]
                } else {
                    &[0x42, 0x42, 0x03]
                };
                b.extend_from_slice(&((body.len() + llc.len()) as u16).to_be_bytes());
                b.extend_from_slice(llc);
                b.extend_from_slice(&body);
            }
            EtherPayload::Arp(a) => {
                b.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
                b.extend_from_slice(&[0, 1, 8, 0, 6, 4]);
                let op: u16 = match a.op {
                    ArpOp::Request => 1,
                    ArpOp::Reply => 2,
                };
                b.extend_from_slice(&op.to_be_bytes());
                b.extend_from_slice(&a.sender_mac.0);
                b.extend_from_slice(&a.sender_ip.octets());
                b.extend_from_slice(&a.target_mac.0);
                b.extend_from_slice(&a.target_ip.octets());
            }
            EtherPayload::Ipv4(ip) => {
                b.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
                b.extend_from_slice(&ip.encode());
            }
            EtherPayload::Ipv6(ip) => {
                b.extend_from_slice(&0x86ddu16.to_be_bytes());
                b.extend_from_slice(&ip.encode());
            }
            EtherPayload::Wifi(_) => unreachable!("handled above"),
            EtherPayload::Raw { ethertype, data } => {
                b.extend_from_slice(&ethertype.to_be_bytes());
                b.extend_from_slice(data);
            }
        }
        b
    }

    pub fn hex_dump(&self) -> String {
        hex_dump(&self.encode())
    }
}

impl IpPayload {
    pub fn proto(&self) -> u8 {
        match self {
            IpPayload::Icmp(_) => PROTO_ICMP,
            IpPayload::Udp(_) => PROTO_UDP,
            IpPayload::Tcp(_) => PROTO_TCP,
            IpPayload::Ospf(_) => crate::ospf::PROTO_OSPF,
            IpPayload::Fragment(f) => f.proto,
            IpPayload::Raw { proto, .. } => *proto,
        }
    }
}

impl Ipv4Packet {
    pub fn new(src: Ipv4Addr, dst: Ipv4Addr, payload: IpPayload) -> Self {
        Ipv4Packet { src, dst, ttl: 64, id: 0, dscp: 0, df: false, payload }
    }

    /// The upper-layer payload, looking inside a first fragment.
    pub fn l4(&self) -> Option<&IpPayload> {
        match &self.payload {
            IpPayload::Fragment(f) => f.whole.as_deref(),
            p => Some(p),
        }
    }

    pub fn is_fragment(&self) -> bool {
        matches!(self.payload, IpPayload::Fragment(_))
    }

    /// Payload bytes after the IP header.
    pub fn payload_bytes(&self) -> Vec<u8> {
        match &self.payload {
            IpPayload::Icmp(i) => i.encode(),
            IpPayload::Udp(u) => u.encode(self.src, self.dst),
            IpPayload::Tcp(t) => t.encode(self.src, self.dst),
            IpPayload::Ospf(o) => o.encode(),
            IpPayload::Fragment(f) => f.data.clone(),
            IpPayload::Raw { data, .. } => data.clone(),
        }
    }

    pub fn total_len(&self) -> usize {
        20 + match &self.payload {
            IpPayload::Fragment(f) => f.data.len(),
            IpPayload::Raw { data, .. } => data.len(),
            IpPayload::Udp(u) => 8 + u.payload.len(),
            IpPayload::Tcp(t) => t.wire_len(),
            _ => self.payload_bytes().len(),
        }
    }

    /// Split into fragments that fit `mtu` (RFC 791). A fragment may be
    /// fragmented again: offsets stay relative to the original datagram.
    pub fn fragment(&self, mtu: usize) -> Vec<Ipv4Packet> {
        let (proto, base, more_after, data, whole) = match &self.payload {
            IpPayload::Fragment(f) => (f.proto, f.offset as usize, f.more, f.data.clone(), f.whole.clone()),
            other => (other.proto(), 0, false, self.payload_bytes(), Some(Box::new(other.clone()))),
        };
        let max = ((mtu.max(68) - 20) / 8) * 8;
        let mut out = Vec::new();
        let mut off = 0;
        while off < data.len() {
            let end = (off + max).min(data.len());
            let last = end == data.len();
            let mut p = self.clone();
            p.payload = IpPayload::Fragment(IpFragment {
                proto,
                offset: (base + off) as u16,
                more: !last || more_after,
                data: data[off..end].to_vec(),
                whole: if off == 0 { whole.clone() } else { None },
            });
            out.push(p);
            off = end;
        }
        out
    }

    /// (src_port, dst_port) of TCP/UDP, or (id, id) for ICMP echo.
    pub fn ports(&self) -> Option<(u16, u16)> {
        match self.l4()? {
            IpPayload::Tcp(t) => Some((t.src_port, t.dst_port)),
            IpPayload::Udp(u) => Some((u.src_port, u.dst_port)),
            IpPayload::Icmp(IcmpPacket::EchoRequest { id, .. })
            | IpPayload::Icmp(IcmpPacket::EchoReply { id, .. }) => Some((*id, *id)),
            _ => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let proto = self.payload.proto();
        let l4 = self.payload_bytes();
        let mut flags: u16 = if self.df { 0x4000 } else { 0 };
        if let IpPayload::Fragment(f) = &self.payload {
            flags |= (f.offset / 8) & 0x1fff;
            if f.more {
                flags |= 0x2000;
            }
        }
        let total = 20 + l4.len();
        let mut h = Vec::with_capacity(total);
        h.push(0x45);
        h.push(self.dscp << 2);
        h.extend_from_slice(&(total as u16).to_be_bytes());
        h.extend_from_slice(&self.id.to_be_bytes());
        h.extend_from_slice(&flags.to_be_bytes());
        h.push(self.ttl);
        h.push(proto);
        h.extend_from_slice(&[0, 0]);
        h.extend_from_slice(&self.src.octets());
        h.extend_from_slice(&self.dst.octets());
        let c = checksum(&h, 0);
        h[10..12].copy_from_slice(&c.to_be_bytes());
        h.extend_from_slice(&l4);
        h
    }
}

impl IcmpPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        match self {
            IcmpPacket::EchoRequest { id, seq, data } | IcmpPacket::EchoReply { id, seq, data } => {
                let t = if matches!(self, IcmpPacket::EchoRequest { .. }) { 8 } else { 0 };
                b.extend_from_slice(&[t, 0, 0, 0]);
                b.extend_from_slice(&id.to_be_bytes());
                b.extend_from_slice(&seq.to_be_bytes());
                b.extend_from_slice(data);
            }
            IcmpPacket::DestUnreachable { code, original, mtu } => {
                b.extend_from_slice(&[3, *code, 0, 0, 0, 0]);
                b.extend_from_slice(&mtu.to_be_bytes());
                b.extend_from_slice(original);
            }
            IcmpPacket::TimeExceeded { original } => {
                b.extend_from_slice(&[11, 0, 0, 0, 0, 0, 0, 0]);
                b.extend_from_slice(original);
            }
        }
        let c = checksum(&b, 0);
        b[2..4].copy_from_slice(&c.to_be_bytes());
        b
    }
}

fn pseudo_sum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: usize) -> u32 {
    let s = src.octets();
    let d = dst.octets();
    let mut sum = 0u32;
    sum += u16::from_be_bytes([s[0], s[1]]) as u32;
    sum += u16::from_be_bytes([s[2], s[3]]) as u32;
    sum += u16::from_be_bytes([d[0], d[1]]) as u32;
    sum += u16::from_be_bytes([d[2], d[3]]) as u32;
    sum += proto as u32;
    sum += len as u32;
    sum
}

impl UdpDatagram {
    pub fn encode(&self, src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        self.encode_checksum(pseudo_sum(src, dst, PROTO_UDP, 8 + self.payload.len()))
    }

    pub(crate) fn encode_checksum(&self, pseudo: u32) -> Vec<u8> {
        let len = 8 + self.payload.len();
        let mut b = Vec::with_capacity(len);
        b.extend_from_slice(&self.src_port.to_be_bytes());
        b.extend_from_slice(&self.dst_port.to_be_bytes());
        b.extend_from_slice(&(len as u16).to_be_bytes());
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(&self.payload);
        let mut c = checksum(&b, pseudo);
        if c == 0 {
            c = 0xffff;
        }
        b[6..8].copy_from_slice(&c.to_be_bytes());
        b
    }
}

impl TcpSegment {
    pub fn encode(&self, src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        self.encode_checksum(pseudo_sum(src, dst, PROTO_TCP, self.wire_len()))
    }

    pub(crate) fn wire_len(&self) -> usize {
        20 + self.mss.is_some() as usize * 4 + self.payload.len()
    }

    pub(crate) fn encode_checksum(&self, pseudo: u32) -> Vec<u8> {
        let hl = if self.mss.is_some() { 24 } else { 20 };
        let len = hl + self.payload.len();
        let mut b = Vec::with_capacity(len);
        b.extend_from_slice(&self.src_port.to_be_bytes());
        b.extend_from_slice(&self.dst_port.to_be_bytes());
        b.extend_from_slice(&self.seq.to_be_bytes());
        b.extend_from_slice(&self.ack.to_be_bytes());
        b.push(((hl / 4) as u8) << 4);
        b.push(self.flags.0);
        b.extend_from_slice(&self.window.to_be_bytes());
        b.extend_from_slice(&[0, 0, 0, 0]);
        if let Some(m) = self.mss {
            b.extend_from_slice(&[2, 4]);
            b.extend_from_slice(&m.to_be_bytes());
        }
        b.extend_from_slice(&self.payload);
        let c = checksum(&b, pseudo);
        b[16..18].copy_from_slice(&c.to_be_bytes());
        b
    }
}

/// RFC 1071 internet checksum.
pub fn checksum(data: &[u8], initial: u32) -> u16 {
    let mut sum = initial;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn proto_name(p: u8) -> &'static str {
    match p {
        PROTO_ICMP => "ICMP",
        PROTO_TCP => "TCP",
        PROTO_UDP => "UDP",
        58 => "ICMPv6",
        4 => "IPIP",
        41 => "IPv6 in IP",
        47 => "GRE",
        50 => "ESP",
        89 => "OSPF",
        crate::vrrp::PROTO_VRRP => "VRRP",
        _ => "?",
    }
}

pub fn unreach_name(code: u8) -> &'static str {
    match code {
        0 => "ネットワーク到達不能",
        1 => "ホスト到達不能",
        3 => "ポート到達不能",
        4 => "フラグメント化が必要だがDFが設定されている",
        13 => "管理上禁止",
        _ => "その他",
    }
}

fn dns_tcp_of(t: &TcpSegment) -> Option<crate::dns::DnsMessage> {
    if t.src_port != 53 && t.dst_port != 53 {
        return None;
    }
    let len = u16::from_be_bytes(t.payload.get(..2)?.try_into().ok()?) as usize;
    crate::dns::DnsMessage::decode(t.payload.get(2..2 + len)?)
}

fn dns_of(u: &UdpDatagram) -> Option<crate::dns::DnsMessage> {
    if u.src_port == 53 || u.dst_port == 53 {
        crate::dns::DnsMessage::decode(&u.payload)
    } else {
        None
    }
}

fn preview(data: &[u8]) -> String {
    let s: String = data
        .iter()
        .take(120)
        .map(|&c| {
            if c == b'\n' {
                '⏎'
            } else if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '.'
            }
        })
        .collect();
    if data.len() > 120 {
        format!("{s}…")
    } else {
        s
    }
}

pub fn hex_dump(data: &[u8]) -> String {
    let mut s = String::new();
    for (i, chunk) in data.chunks(16).enumerate() {
        let _ = write!(s, "{:04x}  ", i * 16);
        for j in 0..16 {
            if let Some(b) = chunk.get(j) {
                let _ = write!(s, "{b:02x} ");
            } else {
                s.push_str("   ");
            }
            if j == 7 {
                s.push(' ');
            }
        }
        s.push(' ');
        for &b in chunk {
            s.push(if (0x20..0x7f).contains(&b) { b as char } else { '.' });
        }
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_header_checksum_valid() {
        let p = Ipv4Packet::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            IpPayload::Icmp(IcmpPacket::EchoRequest { id: 1, seq: 1, data: vec![1, 2, 3] }),
        );
        let b = p.encode();
        // checksum over a header containing its checksum is 0
        assert_eq!(checksum(&b[..20], 0), 0);
        // icmp checksum
        assert_eq!(checksum(&b[20..], 0), 0);
    }

    #[test]
    fn tcp_checksum_valid() {
        let src = Ipv4Addr::new(192, 168, 0, 1);
        let dst = Ipv4Addr::new(192, 168, 0, 2);
        let t = TcpSegment {
            src_port: 1234,
            dst_port: 80,
            seq: 1,
            ack: 0,
            flags: TcpFlags(TcpFlags::SYN),
            window: 1000,
            mss: Some(1460),
            payload: b"hello".to_vec(),
        };
        let b = t.encode(src, dst);
        assert_eq!(checksum(&b, pseudo_sum(src, dst, PROTO_TCP, b.len())), 0);
    }
}
