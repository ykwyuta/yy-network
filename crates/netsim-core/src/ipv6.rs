//! IPv6 unicast forwarding and ICMPv6 Neighbor Discovery.

use crate::addr::MacAddr;
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::{checksum, EtherPayload, ProtoClass, TcpSegment, PROTO_TCP};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::net::Ipv6Addr;
use std::str::FromStr;

const ICMP6: u8 = 58;
const NEIGHBOR_LIFETIME: SimTime = 30 * SEC;
const ND_RETRY: SimTime = SEC;
const ND_ATTEMPTS: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6Cidr {
    pub addr: Ipv6Addr,
    pub prefix: u8,
}

impl Ipv6Cidr {
    pub fn network(self) -> Self {
        let mask = u128::MAX
            .checked_shl(128 - u32::from(self.prefix.min(128)))
            .unwrap_or(0);
        Self {
            addr: Ipv6Addr::from(u128::from(self.addr) & mask),
            ..self
        }
    }

    pub fn contains(self, addr: Ipv6Addr) -> bool {
        self.prefix <= 128 && self.network() == Self { addr, ..self }.network()
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for Ipv6Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = s.trim().split_once('/').unwrap_or((s.trim(), "128"));
        let addr = addr
            .parse()
            .map_err(|_| format!("不正なIPv6アドレス: {addr}"))?;
        let prefix = prefix
            .parse::<u8>()
            .ok()
            .filter(|p| *p <= 128)
            .ok_or_else(|| format!("不正なプレフィックス長: {prefix}"))?;
        Ok(Self { addr, prefix })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticRoute6 {
    pub dest: Ipv6Cidr,
    pub next_hop: Ipv6Addr,
}

#[derive(Clone, Debug)]
pub struct RouteHit6 {
    pub iface: usize,
    pub next_hop: Ipv6Addr,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ipv6Packet {
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub hop_limit: u8,
    pub payload: Ipv6Payload,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Ipv6Payload {
    Tcp(TcpSegment),
    Icmp(Icmp6),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Icmp6 {
    Echo {
        reply: bool,
        id: u16,
        seq: u16,
        data: Vec<u8>,
    },
    Solicitation {
        target: Ipv6Addr,
        mac: MacAddr,
    },
    Advertisement {
        target: Ipv6Addr,
        mac: MacAddr,
        router: bool,
    },
    Unreachable {
        code: u8,
        original: Vec<u8>,
    },
    PacketTooBig {
        mtu: u32,
        original: Vec<u8>,
    },
    TimeExceeded {
        original: Vec<u8>,
    },
}

impl Icmp6 {
    fn summary(&self) -> String {
        match self {
            Self::Echo { reply, id, seq, .. } => format!(
                "Echo {} id={id} seq={seq}",
                if *reply { "reply" } else { "request" }
            ),
            Self::Solicitation { target, .. } => format!("Neighbor Solicitation → {target}"),
            Self::Advertisement { target, mac, .. } => {
                format!("Neighbor Advertisement: {target} = {mac}")
            }
            Self::Unreachable { code, .. } => format!("Destination Unreachable (code {code})"),
            Self::PacketTooBig { mtu, .. } => format!("Packet Too Big (MTU {mtu})"),
            Self::TimeExceeded { .. } => "Time Exceeded".into(),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let (kind, code, flags, data) = match self {
            Self::Echo {
                reply,
                id,
                seq,
                data,
            } => (
                if *reply { 129 } else { 128 },
                0,
                (u32::from(*id) << 16) | u32::from(*seq),
                data.clone(),
            ),
            Self::Solicitation { target, mac } | Self::Advertisement { target, mac, .. } => {
                let adv = matches!(self, Self::Advertisement { .. });
                let flags = if adv { 0x6000_0000 } else { 0 }
                    | if matches!(self, Self::Advertisement { router: true, .. }) {
                        0x8000_0000
                    } else {
                        0
                    };
                let mut data = target.octets().to_vec();
                data.extend_from_slice(&[if adv { 2 } else { 1 }, 1]);
                data.extend_from_slice(&mac.0);
                (if adv { 136 } else { 135 }, 0, flags, data)
            }
            Self::Unreachable { code, original } => (1, *code, 0, original.clone()),
            Self::PacketTooBig { mtu, original } => (2, 0, *mtu, original.clone()),
            Self::TimeExceeded { original } => (3, 0, 0, original.clone()),
        };
        let mut bytes = vec![kind, code, 0, 0];
        bytes.extend_from_slice(&flags.to_be_bytes());
        bytes.extend_from_slice(&data);
        bytes
    }
}

fn solicited_node(ip: Ipv6Addr) -> Ipv6Addr {
    let low = u128::from(ip) & 0xff_ffff;
    Ipv6Addr::from(0xff02_0000_0000_0000_0000_0001_ff00_0000 | low)
}

fn multicast_mac(ip: Ipv6Addr) -> MacAddr {
    let bytes = ip.octets();
    MacAddr([0x33, 0x33, bytes[12], bytes[13], bytes[14], bytes[15]])
}

fn is_unicast(ip: Ipv6Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()
}

fn transport_sum(src: Ipv6Addr, dst: Ipv6Addr, next: u8, len: usize) -> u32 {
    let mut pseudo = Vec::with_capacity(40);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&(len as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, next]);
    u32::from(!checksum(&pseudo, 0))
}

impl Ipv6Packet {
    pub(crate) fn total_len(&self) -> usize {
        40 + match &self.payload {
            Ipv6Payload::Tcp(segment) => segment.wire_len(),
            Ipv6Payload::Icmp(message) => 8 + match message {
                Icmp6::Echo { data, .. } => data.len(),
                Icmp6::Solicitation { .. } | Icmp6::Advertisement { .. } => 24,
                Icmp6::Unreachable { original, .. }
                | Icmp6::PacketTooBig { original, .. }
                | Icmp6::TimeExceeded { original } => original.len(),
            },
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let (next, data) = match &self.payload {
            Ipv6Payload::Tcp(seg) => (
                PROTO_TCP,
                seg.encode_checksum(transport_sum(self.src, self.dst, PROTO_TCP, seg.wire_len())),
            ),
            Ipv6Payload::Icmp(icmp) => {
                let mut data = icmp.encode();
                let check = checksum(&data, transport_sum(self.src, self.dst, ICMP6, data.len()));
                data[2..4].copy_from_slice(&check.to_be_bytes());
                (ICMP6, data)
            }
        };
        let mut header = vec![0x60, 0, 0, 0];
        header.extend_from_slice(&(data.len() as u16).to_be_bytes());
        header.extend_from_slice(&[next, self.hop_limit]);
        header.extend_from_slice(&self.src.octets());
        header.extend_from_slice(&self.dst.octets());
        header.extend_from_slice(&data);
        header
    }

    pub(crate) fn class(&self) -> ProtoClass {
        match self.payload {
            Ipv6Payload::Tcp(_) => ProtoClass::Tcp,
            Ipv6Payload::Icmp(_) => ProtoClass::Icmp,
        }
    }

    fn transport_summary(&self) -> String {
        match &self.payload {
            Ipv6Payload::Tcp(s) => format!(
                "TCP {} → {} [{}] Seq={} Ack={} Len={}",
                s.src_port,
                s.dst_port,
                s.flags.names(),
                s.seq,
                s.ack,
                s.payload.len()
            ),
            Ipv6Payload::Icmp(i) => format!("ICMPv6 {}", i.summary()),
        }
    }

    pub(crate) fn summary(&self) -> String {
        format!("{} → {}  {}", self.src, self.dst, self.transport_summary())
    }

    pub(crate) fn layers(&self) -> Vec<(String, Vec<String>)> {
        let (next, layer) = match self.payload {
            Ipv6Payload::Tcp(_) => (PROTO_TCP, "L4 TCP"),
            Ipv6Payload::Icmp(_) => (ICMP6, "L3 ICMPv6"),
        };
        vec![
            (
                "L3 IPv6".into(),
                vec![
                    format!("送信元: {}", self.src),
                    format!("宛先: {}", self.dst),
                    format!("Hop Limit: {}", self.hop_limit),
                    format!("Next Header: {next}"),
                ],
            ),
            (layer.into(), vec![self.transport_summary()]),
        ]
    }

    pub(crate) fn accepts_multicast(&self, dst: MacAddr, iface: Option<Ipv6Cidr>) -> bool {
        matches!(self.payload, Ipv6Payload::Icmp(Icmp6::Solicitation { .. }))
            && iface.is_some_and(|a| {
                self.dst == solicited_node(a.addr) && dst == multicast_mac(self.dst)
            })
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Ipv6Runtime {
    neighbors: HashMap<(usize, Ipv6Addr), (MacAddr, SimTime)>,
    pending: HashMap<(usize, Ipv6Addr), PendingNeighbor>,
    loopback: Vec<Ipv6Packet>,
}

#[derive(Clone, Debug)]
struct PendingNeighbor {
    packets: Vec<(Ipv6Packet, Option<u64>)>,
    attempts: u8,
    retry_at: SimTime,
}

impl IpNode {
    fn local6(&self, ip: Ipv6Addr) -> Option<usize> {
        self.ifaces
            .iter()
            .position(|i| i.enabled && i.addr6.is_some_and(|a| a.addr == ip))
    }

    fn on_link6(&self, dst: Ipv6Addr) -> Option<(usize, Ipv6Cidr)> {
        self.ifaces
            .iter()
            .enumerate()
            .filter(|(_, i)| i.enabled)
            .filter_map(|(i, iface)| iface.addr6.map(|addr| (i, addr)))
            .filter(|(_, a)| is_unicast(a.addr) && a.contains(dst))
            .max_by_key(|(_, a)| a.prefix)
    }

    pub fn lookup6(&self, dst: Ipv6Addr) -> Option<RouteHit6> {
        if !is_unicast(dst) {
            return None;
        }
        let connected = self.on_link6(dst);
        let static_route = self
            .routes6
            .iter()
            .filter(|r| {
                r.dest.contains(dst) && is_unicast(r.next_hop) && self.local6(r.next_hop).is_none()
            })
            .filter_map(|r| {
                self.on_link6(r.next_hop)
                    .map(|(i, _)| (r.dest.prefix, i, r.next_hop))
            })
            .max_by_key(|(prefix, _, _)| *prefix);
        match (connected, static_route) {
            (Some((iface, addr)), route)
                if route.is_none_or(|(prefix, _, _)| addr.prefix >= prefix) =>
            {
                Some(RouteHit6 {
                    iface,
                    next_hop: dst,
                })
            }
            (_, Some((_, iface, next_hop))) => Some(RouteHit6 { iface, next_hop }),
            _ => None,
        }
    }

    pub(crate) fn source6(&self, dst: Ipv6Addr) -> Option<Ipv6Addr> {
        if is_unicast(dst) && self.local6(dst).is_some() {
            return Some(dst);
        }
        self.ifaces[self.lookup6(dst)?.iface].addr6.map(|a| a.addr)
    }

    pub(crate) fn send_tcp6(
        &mut self,
        ctx: &mut Ctx,
        src: Ipv6Addr,
        dst: Ipv6Addr,
        seg: TcpSegment,
    ) {
        self.send6(
            ctx,
            Ipv6Packet {
                src,
                dst,
                hop_limit: 64,
                payload: Ipv6Payload::Tcp(seg),
            },
        );
    }

    pub(crate) fn send_ping6(
        &mut self,
        ctx: &mut Ctx,
        dst: Ipv6Addr,
        id: u16,
        seq: u16,
        hop_limit: u8,
        data: Vec<u8>,
    ) -> bool {
        let Some(src) = self.source6(dst) else {
            ctx.log(Layer::L3, format!("宛先 {dst} へのIPv6ルートがない"));
            return false;
        };
        let payload = Ipv6Payload::Icmp(Icmp6::Echo {
            reply: false,
            id,
            seq,
            data,
        });
        self.send6(
            ctx,
            Ipv6Packet {
                src,
                dst,
                hop_limit,
                payload,
            },
        )
    }

    fn send6(&mut self, ctx: &mut Ctx, p: Ipv6Packet) -> bool {
        if self.local6(p.dst).is_some() {
            self.rt.ipv6.loopback.push(p);
            return true;
        }
        let Some(hit) = self.lookup6(p.dst) else {
            ctx.log(Layer::L3, format!("宛先 {} へのIPv6ルートがない", p.dst));
            return false;
        };
        if self.ifaces[hit.iface].acl_out.is_some() {
            ctx.log(Layer::Acl, "IPv6送信: 出力ACLはIPv4専用 → 破棄");
            return false;
        }
        if p.total_len() > usize::from(self.ifaces[hit.iface].mtu.max(1280)) {
            ctx.log(
                Layer::L3,
                format!(
                    "IPv6パケットが {} の MTU を超過 → 破棄",
                    self.ifaces[hit.iface].name
                ),
            );
            return false;
        }
        self.queue6(ctx, hit, p);
        true
    }

    fn queue6(&mut self, ctx: &mut Ctx, hit: RouteHit6, p: Ipv6Packet) {
        let key = (hit.iface, hit.next_hop);
        if let Some(&(mac, updated)) = self.rt.ipv6.neighbors.get(&key) {
            if ctx.now.saturating_sub(updated) < NEIGHBOR_LIFETIME {
                self.emit(ctx, hit.iface, mac, EtherPayload::Ipv6(p));
                return;
            }
        }
        if let Some(pending) = self.rt.ipv6.pending.get_mut(&key) {
            if pending.packets.len() < 64 {
                pending.packets.push((p, ctx.trace_cause));
            }
            return;
        }
        self.rt.ipv6.pending.insert(
            key,
            PendingNeighbor {
                packets: vec![(p, ctx.trace_cause)],
                attempts: 1,
                retry_at: ctx.now + ND_RETRY,
            },
        );
        self.solicit6(ctx, hit.iface, hit.next_hop);
    }

    fn solicit6(&mut self, ctx: &mut Ctx, iface: usize, target: Ipv6Addr) {
        let Some(a) = self.ifaces[iface].addr6 else {
            return;
        };
        let dst = solicited_node(target);
        ctx.log(Layer::L3, format!("NDP: Neighbor Solicitation → {target}"));
        let payload = Ipv6Payload::Icmp(Icmp6::Solicitation {
            target,
            mac: self.ifaces[iface].mac,
        });
        self.emit(
            ctx,
            iface,
            multicast_mac(dst),
            EtherPayload::Ipv6(Ipv6Packet {
                src: a.addr,
                dst,
                hop_limit: 255,
                payload,
            }),
        );
    }

    fn learn6(&mut self, ctx: &mut Ctx, iface: usize, ip: Ipv6Addr, mac: MacAddr) {
        let key = (iface, ip);
        self.rt.ipv6.neighbors.insert(key, (mac, ctx.now));
        ctx.log(Layer::L3, format!("NDP: {ip} = {mac}"));
        if let Some(pending) = self.rt.ipv6.pending.remove(&key) {
            for (p, cause) in pending.packets {
                self.emit_deferred(ctx, iface, mac, EtherPayload::Ipv6(p), cause);
            }
        }
    }

    pub(crate) fn receive6(&mut self, ctx: &mut Ctx, iface: usize, mut p: Ipv6Packet) {
        let Some(local) = self.ifaces[iface].addr6.filter(|a| is_unicast(a.addr)) else {
            return;
        };
        if !is_unicast(p.src) || self.ifaces[iface].acl_in.is_some() {
            return;
        }
        match &p.payload {
            Ipv6Payload::Icmp(Icmp6::Solicitation { target, mac }) => {
                if p.hop_limit == 255
                    && *target == local.addr
                    && (p.dst == local.addr || p.dst == solicited_node(local.addr))
                    && !mac.is_multicast()
                {
                    self.learn6(ctx, iface, p.src, *mac);
                    let payload = Ipv6Payload::Icmp(Icmp6::Advertisement {
                        target: local.addr,
                        mac: self.ifaces[iface].mac,
                        router: self.forwarding,
                    });
                    self.emit(
                        ctx,
                        iface,
                        *mac,
                        EtherPayload::Ipv6(Ipv6Packet {
                            src: local.addr,
                            dst: p.src,
                            hop_limit: 255,
                            payload,
                        }),
                    );
                }
                return;
            }
            Ipv6Payload::Icmp(Icmp6::Advertisement { target, mac, .. }) => {
                if p.hop_limit == 255
                    && p.dst == local.addr
                    && p.src == *target
                    && !mac.is_multicast()
                    && self.rt.ipv6.pending.contains_key(&(iface, *target))
                {
                    self.learn6(ctx, iface, *target, *mac);
                }
                return;
            }
            _ => {}
        }
        if !is_unicast(p.dst) {
            return;
        }
        if self.local6(p.dst).is_some() {
            let (src, dst, hop_limit) = (p.src, p.dst, p.hop_limit);
            match p.payload {
                Ipv6Payload::Tcp(s) => {
                    self.tcp_segment_in(ctx, (dst.into(), s.dst_port, src.into(), s.src_port), s)
                }
                Ipv6Payload::Icmp(Icmp6::Echo {
                    reply: false,
                    id,
                    seq,
                    data,
                }) => {
                    let payload = Ipv6Payload::Icmp(Icmp6::Echo {
                        reply: true,
                        id,
                        seq,
                        data,
                    });
                    self.send6(
                        ctx,
                        Ipv6Packet {
                            src: dst,
                            dst: src,
                            hop_limit: 64,
                            payload,
                        },
                    );
                }
                Ipv6Payload::Icmp(Icmp6::Echo {
                    reply: true,
                    id,
                    seq,
                    ..
                }) => self.ping_reply(ctx, src, id, seq, hop_limit, false),
                Ipv6Payload::Icmp(err) => self.receive_error6(ctx, src, dst, err),
            }
            return;
        }
        if !self.forwarding || p.src.is_unicast_link_local() || p.dst.is_unicast_link_local() {
            return;
        }
        if self.stateful_firewall {
            ctx.log(
                Layer::Acl,
                "IPv6転送: IPv4ステートフルファイアウォールを適用できない → 破棄",
            );
            return;
        }
        let original = || {
            let mut bytes = p.encode();
            bytes.truncate(1232); // 1280 bytes minus the IPv6 and ICMPv6 headers.
            bytes
        };
        let error = if p.hop_limit <= 1 {
            Icmp6::TimeExceeded {
                original: original(),
            }
        } else if let Some(hit) = self.lookup6(p.dst) {
            let out = &self.ifaces[hit.iface];
            if out.acl_out.is_some() {
                ctx.log(Layer::Acl, "IPv6転送: 出力ACLはIPv4専用 → 破棄");
                return;
            }
            let mtu = u32::from(out.mtu.max(1280));
            if p.total_len() <= mtu as usize {
                p.hop_limit -= 1;
                ctx.log(
                    Layer::L3,
                    format!(
                        "IPv6転送 {} via {} (Hop Limit {})",
                        p.dst, hit.next_hop, p.hop_limit
                    ),
                );
                self.queue6(ctx, hit, p);
                return;
            }
            Icmp6::PacketTooBig {
                mtu,
                original: original(),
            }
        } else {
            Icmp6::Unreachable {
                code: 0,
                original: original(),
            }
        };
        if matches!(
            p.payload,
            Ipv6Payload::Tcp(_) | Ipv6Payload::Icmp(Icmp6::Echo { .. })
        ) {
            self.send6(
                ctx,
                Ipv6Packet {
                    src: local.addr,
                    dst: p.src,
                    hop_limit: 64,
                    payload: Ipv6Payload::Icmp(error),
                },
            );
        }
    }

    fn receive_error6(&mut self, ctx: &mut Ctx, src: Ipv6Addr, dst: Ipv6Addr, err: Icmp6) {
        let summary = err.summary();
        let (original, ttl, mtu) = match err {
            Icmp6::Unreachable { original, .. } => (original, false, None),
            Icmp6::PacketTooBig { mtu, original } => (original, false, Some(mtu)),
            Icmp6::TimeExceeded { original } => (original, true, None),
            _ => return,
        };
        if original.len() < 48 || original[0] >> 4 != 6 || original[8..24] != dst.octets() {
            return;
        }
        let word = |i| u16::from_be_bytes([original[i], original[i + 1]]);
        if original[6] == ICMP6 && original[40] == 128 {
            self.ping_error(ctx, src, word(44), word(46), ttl, &summary);
        } else if let (PROTO_TCP, Some(mtu)) = (original[6], mtu) {
            let peer = Ipv6Addr::from(<[u8; 16]>::try_from(&original[24..40]).unwrap());
            self.tcp_path_mtu(
                ctx,
                (dst.into(), word(40), peer.into(), word(42)),
                mtu.max(1280) as usize,
            );
        }
    }

    pub(crate) fn tick6(&mut self, ctx: &mut Ctx) {
        for p in std::mem::take(&mut self.rt.ipv6.loopback) {
            if let Some(iface) = self.local6(p.dst) {
                self.receive6(ctx, iface, p);
            }
        }
        self.rt
            .ipv6
            .neighbors
            .retain(|_, (_, t)| ctx.now.saturating_sub(*t) < NEIGHBOR_LIFETIME);
        let due: Vec<_> = self
            .rt
            .ipv6
            .pending
            .iter()
            .filter(|(_, p)| ctx.now >= p.retry_at)
            .map(|(key, _)| *key)
            .collect();
        for key @ (iface, target) in due {
            let pending = self.rt.ipv6.pending.get_mut(&key).unwrap();
            if pending.attempts >= ND_ATTEMPTS
                || !self
                    .ifaces
                    .get(iface)
                    .is_some_and(|i| i.enabled && i.addr6.is_some())
            {
                self.rt.ipv6.pending.remove(&key);
                ctx.log(
                    Layer::L3,
                    format!("NDP: {target} のアドレス解決に失敗 → 待機パケットを破棄"),
                );
            } else {
                pending.attempts += 1;
                pending.retry_at = ctx.now + ND_RETRY;
                self.solicit6(ctx, iface, target);
            }
        }
    }

    pub fn show_routes6(&self) -> String {
        let mut s = String::new();
        for iface in self.ifaces.iter().filter(|i| i.enabled) {
            if let Some(a) = iface.addr6 {
                let _ = writeln!(s, "C {} 直接接続 {}", a.network(), iface.name);
            }
        }
        for r in &self.routes6 {
            if let Some((i, _)) = self.on_link6(r.next_hop) {
                let _ = writeln!(
                    s,
                    "S {} via {} ({})",
                    r.dest.network(),
                    r.next_hop,
                    self.ifaces[i].name
                );
            }
        }
        s
    }

    pub fn show_neighbors6(&self, now: SimTime) -> String {
        let mut s = String::new();
        let mut entries: Vec<_> = self.rt.ipv6.neighbors.iter().collect();
        entries.sort_by_key(|(key, _)| **key);
        for (&(i, ip), &(mac, updated)) in entries {
            if let Some(iface) = self.ifaces.get(i).filter(|i| i.enabled) {
                let age = now.saturating_sub(updated) / SEC;
                let _ = writeln!(s, "{ip} {mac} {} {age}s", iface.name);
            }
        }
        s
    }
}
