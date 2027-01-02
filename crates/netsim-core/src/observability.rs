//! Bounded diagnostics derived from simulated frames and bridge events.

use crate::bridge::{BridgeMapping, UdpTarget};
use crate::ipv6::{Icmp6, Ipv6Payload};
use crate::nat::NatSide;
use crate::packet::{EtherPayload, IcmpPacket, IpPayload};
use crate::{DeviceId, Network, SimTime, TraceRecord};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

#[derive(Clone, Debug)]
pub struct CommandTrace {
    pub command: String,
    pub(crate) start: u64,
    pub(crate) end: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Request,
    Response,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Flow(IpAddr, IpAddr, u8, u16, u16);

impl Flow {
    fn reverse(self) -> Self {
        Self(self.1, self.0, self.2, self.4, self.3)
    }

    fn of(t: &TraceRecord) -> Option<Self> {
        let flow = match &t.frame.payload {
            EtherPayload::Arp(p) => Self(p.sender_ip.into(), p.target_ip.into(), 0, 0, 0),
            EtherPayload::Ipv4(p) => {
                let (proto, from, to) = match p.l4()? {
                    IpPayload::Tcp(s) => (6, s.src_port, s.dst_port),
                    IpPayload::Udp(s) if ![67, 68].contains(&s.src_port) => {
                        (17, s.src_port, s.dst_port)
                    }
                    IpPayload::Icmp(
                        IcmpPacket::EchoRequest { id, .. } | IcmpPacket::EchoReply { id, .. },
                    ) => (1, *id, *id),
                    IpPayload::Icmp(
                        IcmpPacket::TimeExceeded { .. } | IcmpPacket::DestUnreachable { .. },
                    ) => (1, 0, 0),
                    _ => return None,
                };
                Self(p.src.into(), p.dst.into(), proto, from, to)
            }
            EtherPayload::Ipv6(p) => {
                let (proto, from, to) = match &p.payload {
                    Ipv6Payload::Tcp(s) => (6, s.src_port, s.dst_port),
                    Ipv6Payload::Udp(s) => (17, s.src_port, s.dst_port),
                    Ipv6Payload::Icmp(Icmp6::Echo { id, .. }) => (58, *id, *id),
                    Ipv6Payload::Icmp(
                        Icmp6::TimeExceeded { .. }
                        | Icmp6::Unreachable { .. }
                        | Icmp6::PacketTooBig { .. },
                    ) => (58, 0, 0),
                    _ => return None,
                };
                Self(p.src.into(), p.dst.into(), proto, from, to)
            }
            _ => return None,
        };
        Some(flow)
    }

    fn quoted(t: &TraceRecord) -> Option<Self> {
        let (src, dst, proto, payload) = match &t.frame.payload {
            EtherPayload::Ipv4(p) => {
                let IpPayload::Icmp(
                    IcmpPacket::TimeExceeded { original }
                    | IcmpPacket::DestUnreachable { original, .. },
                ) = p.l4()?
                else {
                    return None;
                };
                let header = usize::from(*original.first()? & 0x0f) * 4;
                let src = Ipv4Addr::from(<[u8; 4]>::try_from(original.get(12..16)?).ok()?);
                let dst = Ipv4Addr::from(<[u8; 4]>::try_from(original.get(16..20)?).ok()?);
                (
                    src.into(),
                    dst.into(),
                    *original.get(9)?,
                    original.get(header..)?,
                )
            }
            EtherPayload::Ipv6(p) => {
                let Ipv6Payload::Icmp(
                    Icmp6::TimeExceeded { original }
                    | Icmp6::Unreachable { original, .. }
                    | Icmp6::PacketTooBig { original, .. },
                ) = &p.payload
                else {
                    return None;
                };
                let src = Ipv6Addr::from(<[u8; 16]>::try_from(original.get(8..24)?).ok()?);
                let dst = Ipv6Addr::from(<[u8; 16]>::try_from(original.get(24..40)?).ok()?);
                (
                    src.into(),
                    dst.into(),
                    *original.get(6)?,
                    original.get(40..)?,
                )
            }
            _ => return None,
        };
        let word = |i| Some(u16::from_be_bytes([*payload.get(i)?, *payload.get(i + 1)?]));
        let (from, to) = match proto {
            6 | 17 => (word(0)?, word(2)?),
            1 | 58 => (word(4)?, word(4)?),
            _ => return None,
        };
        Some(Self(src, dst, proto, from, to))
    }
}

impl Network {
    pub fn command_trace(&self, device: DeviceId) -> Option<&CommandTrace> {
        self.rt.command_traces.get(&device)
    }

    /// Follow the device's flows and their causal descendants, including NAT hops.
    pub fn command_hops(&self, device: DeviceId) -> Vec<(u64, Direction)> {
        let Some(command) = self.command_trace(device) else {
            return Vec::new();
        };
        let frames = || {
            self.rt
                .trace
                .iter()
                .filter(|t| t.id >= command.start && command.end.is_none_or(|end| t.id < end))
        };
        let mut outgoing = HashSet::new();
        let mut response_roots = HashSet::new();
        for frame in frames() {
            if let Some(flow) = Flow::of(frame) {
                if frame.from.0 == device {
                    outgoing.insert(flow);
                }
                let quoted = Flow::quoted(frame);
                if frame.to.0 == device
                    && (outgoing.contains(&flow.reverse())
                        || quoted.is_some_and(|query| outgoing.contains(&query)))
                {
                    let path = self.trace_path(frame.id);
                    // The response can descend from its request. Start at the
                    // first reversed hop, even when NAT changed the tuple.
                    let mut reply = frame.id;
                    let mut prev = flow;
                    for &id in path.iter().rev().skip(1) {
                        let Some(prior) = self.trace_get(id).and_then(Flow::of) else {
                            break;
                        };
                        if prior.2 != prev.2
                            || (prior.0 != prev.0 && prior.1 != prev.1)
                            || (quoted.is_some() && (prior.3 != 0 || prior.4 != 0))
                        {
                            break;
                        }
                        reply = id;
                        prev = prior;
                    }
                    response_roots.insert(reply);
                }
            }
        }
        let mut directions = HashMap::new();
        for frame in frames() {
            let direction = if response_roots.contains(&frame.id) {
                Direction::Response
            } else if frame.from.0 == device
                && Flow::of(frame).is_some_and(|f| outgoing.contains(&f))
            {
                Direction::Request
            } else if let Some(direction) = frame.cause.and_then(|id| directions.get(&id)).copied()
            {
                direction
            } else {
                continue;
            };
            directions.insert(frame.id, direction);
        }
        frames()
            .filter_map(|frame| Some((frame.id, *directions.get(&frame.id)?)))
            .collect()
    }

    pub(crate) fn external_origin(
        &self,
        trace: Option<u64>,
        gateway: DeviceId,
        client: SocketAddrV4,
    ) -> (DeviceId, SocketAddrV4) {
        trace
            .and_then(|id| {
                let frame = self.trace_get(id)?;
                let destination = frame.frame.ipv4()?.dst;
                self.trace_path(id).into_iter().find_map(|id| {
                    let hop = self.trace_get(id)?;
                    let packet = hop.frame.ipv4()?;
                    let (port, _) = packet.ports()?;
                    (packet.dst == destination && self.devices.get(&hop.from.0)?.ip.is_some())
                        .then_some((hop.from.0, SocketAddrV4::new(packet.src, port)))
                })
            })
            .unwrap_or((gateway, client))
    }

    pub(crate) fn published_endpoint(
        &self,
        gateway: DeviceId,
        config: &BridgeMapping,
    ) -> (DeviceId, SocketAddrV4) {
        let device_at = |address| {
            let mut matches = self.devices.values().filter(|d| {
                d.ip.as_ref().is_some_and(|ip| {
                    ip.ifaces
                        .iter()
                        .any(|iface| iface.addr.is_some_and(|cidr| cidr.addr == address))
                })
            });
            let first = matches.next()?;
            matches.next().is_none().then_some(first)
        };
        let public = SocketAddrV4::new(config.target_ip, config.target_port);
        let Some(device) = device_at(config.target_ip) else {
            return (gateway, public);
        };
        let Some(ip) = &device.ip else {
            return (device.id, public);
        };
        let outside = ip.ifaces.iter().any(|iface| {
            iface.nat == NatSide::Outside
                && iface.addr.is_some_and(|addr| addr.addr == config.target_ip)
        });
        if outside {
            if let Some(rule) = ip.port_forwards.iter().find(|rule| {
                rule.proto == config.protocol && rule.outside_port == config.target_port
            }) {
                if let Some(target) = device_at(rule.inside_ip) {
                    return (
                        target.id,
                        SocketAddrV4::new(rule.inside_ip, rule.inside_port),
                    );
                }
            }
        }
        (device.id, public)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ExternalKey {
    Tcp(u64),
    Udp(UdpTarget),
}

#[derive(Clone, Debug)]
pub struct ExternalFlow {
    pub device: DeviceId,
    pub virtual_addr: Option<SocketAddrV4>,
    pub peer: SocketAddr,
    pub outbound: bool,
    pub udp: bool,
    pub sent_bytes: u64,
    pub received_bytes: u64,
    pub sent_messages: u64,
    pub received_messages: u64,
    pub status: String,
    pub updated: SimTime,
}

impl ExternalFlow {
    pub(crate) fn new(
        device: DeviceId,
        addr: Option<SocketAddrV4>,
        peer: SocketAddr,
        outbound: bool,
        udp: bool,
    ) -> Self {
        Self {
            device,
            virtual_addr: addr,
            peer,
            outbound,
            udp,
            sent_bytes: 0,
            received_bytes: 0,
            sent_messages: 0,
            received_messages: 0,
            status: "中継開始".into(),
            updated: 0,
        }
    }

    pub(crate) fn traffic(&mut self, sent: bool, bytes: usize) {
        if sent {
            self.sent_bytes += bytes as u64;
            self.sent_messages += 1;
        } else {
            self.received_bytes += bytes as u64;
            self.received_messages += 1;
        }
    }
}

#[derive(Default)]
pub struct ExternalMonitor {
    flows: HashMap<ExternalKey, ExternalFlow>,
    order: VecDeque<ExternalKey>,
}

impl ExternalMonitor {
    pub fn flows(&self) -> impl Iterator<Item = &ExternalFlow> {
        self.order
            .iter()
            .rev()
            .filter_map(|key| self.flows.get(key))
    }

    pub fn clear(&mut self) {
        self.flows.clear();
        self.order.clear();
    }

    pub(crate) fn contains(&self, key: ExternalKey) -> bool {
        self.flows.contains_key(&key)
    }

    pub(crate) fn open(&mut self, key: ExternalKey, now: SimTime, mut flow: ExternalFlow) {
        if self.flows.contains_key(&key) {
            return;
        }
        if self.order.len() == 512 {
            if let Some(old) = self.order.pop_front() {
                self.flows.remove(&old);
            }
        }
        flow.updated = now;
        self.flows.insert(key, flow);
        self.order.push_back(key);
    }

    pub(crate) fn update(
        &mut self,
        key: ExternalKey,
        now: SimTime,
        f: impl FnOnce(&mut ExternalFlow),
    ) {
        if let Some(flow) = self.flows.get_mut(&key) {
            flow.updated = now;
            f(flow);
        }
    }

    pub(crate) fn finish_tcp(&mut self, id: u64, now: SimTime) {
        self.update(ExternalKey::Tcp(id), now, |flow| {
            if matches!(
                flow.status.as_str(),
                "中継開始" | "実OS TCP 接続済み" | "実OS TCP 受付済み"
            ) {
                flow.status = "TCP 終了".into();
            }
        });
    }

    pub(crate) fn stop(&mut self, now: SimTime) {
        for flow in self.flows.values_mut() {
            if matches!(
                flow.status.as_str(),
                "中継開始" | "実OS TCP 接続済み" | "実OS TCP 受付済み"
            ) {
                flow.status = "外部接続停止".into();
                flow.updated = now;
            }
        }
    }
}
