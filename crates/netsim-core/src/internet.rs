//! Simulated side of the external TCP and UDP socket bridge.

use crate::apps::App;
use crate::bridge::{BridgeOut, UdpFlow, UdpTarget};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::nat::NatProto;
use crate::packet::{
    IpPayload, Ipv4Packet, TcpFlags, TcpSegment, UdpDatagram, PROTO_TCP, PROTO_UDP,
};
use crate::tcp::{self, ConnKey, TcpConn};
use crate::terminal::CommandSink;
use crate::{SimTime, SEC};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;

const SESSION_TIMEOUT: SimTime = 60 * SEC;
const TCP_PENDING_TIMEOUT: SimTime = 10 * SEC;
const UDP_PROBE_TIMEOUT: SimTime = 8 * SEC;
const MAX_SESSIONS: usize = 256;

#[derive(Debug, Default)]
pub(crate) struct InternetRuntime {
    pending_tcp: HashMap<ConnKey, PendingTcp>,
    incoming_udp: HashMap<IncomingPeer, IncomingUdp>,
    probes: HashMap<u16, UdpProbe>,
}

#[derive(Debug)]
struct PendingTcp {
    id: u64,
    syn: TcpSegment,
    started: SimTime,
    target: SocketAddrV4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct IncomingPeer {
    listener: u64,
    peer: SocketAddr,
}

#[derive(Debug)]
struct IncomingUdp {
    local: SocketAddrV4,
    target: SocketAddrV4,
    used: SimTime,
}

#[derive(Debug)]
struct UdpProbe {
    target: SocketAddr,
    sink: CommandSink,
    expires: SimTime,
}

fn accepts_outside(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast() && ip.octets()[0] != 0
}

impl IpNode {
    /// Called only after forwarding found no route on the simulated side.
    pub(crate) fn internet_egress(&mut self, ctx: &mut Ctx, packet: &Ipv4Packet) -> bool {
        if !ctx.internet_egress
            || !matches!(packet.payload.proto(), PROTO_TCP | PROTO_UDP)
            || !accepts_outside(packet.src)
            || !accepts_outside(packet.dst)
        {
            return false;
        }
        // The socket is the transport endpoint, so it needs the whole datagram.
        let reassembled;
        let p = if packet.is_fragment() {
            let Some(whole) = self.reassemble(ctx, packet.clone()) else {
                return true;
            };
            reassembled = whole;
            &reassembled
        } else {
            packet
        };
        self.socket_egress(ctx, p, None)
    }

    pub(crate) fn private_endpoint_input(&mut self, ctx: &mut Ctx, p: &Ipv4Packet) -> bool {
        let Some(bindings) = &ctx.private_endpoints else { return false };
        if !accepts_outside(p.src) {
            return false;
        }
        let (protocol, port) = match &p.payload {
            IpPayload::Tcp(s) => (NatProto::Tcp, s.dst_port),
            IpPayload::Udp(u) => (NatProto::Udp, u.dst_port),
            _ => return false,
        };
        let server = SocketAddrV4::new(p.dst, port);
        let Some(binding) = bindings.iter().find(|bind| bind.matches(server, protocol)) else {
            return false;
        };
        self.socket_egress(ctx, p, Some(binding.service.target))
    }

    fn socket_egress(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, target: Option<SocketAddrV4>) -> bool {
        let (Some(device), Some(ids)) = (ctx.bridge_device, ctx.bridge_ids.clone()) else {
            return false;
        };
        match &p.payload {
            IpPayload::Tcp(s) => {
                if s.dst_port == 0 || s.src_port == 0 {
                    return false;
                }
                let key = (p.dst.into(), s.dst_port, p.src.into(), s.src_port);
                if self.rt.conns.contains_key(&key) {
                    self.tcp_segment_in(ctx, key, s.clone());
                } else if s.flags.has(TcpFlags::SYN)
                    && !s.flags.has(TcpFlags::ACK)
                    && !s.flags.has(TcpFlags::RST)
                {
                    if self.rt.internet.pending_tcp.contains_key(&key) {
                        return true; // A retransmitted SYN shares the same OS connection attempt.
                    }
                    if self.rt.internet.pending_tcp.len() >= MAX_SESSIONS {
                        self.refuse_internet_tcp(ctx, key, s, "接続待ちの上限に達しました");
                        return true;
                    }
                    let id = ids.fetch_add(1, Ordering::Relaxed);
                    let server = SocketAddrV4::new(p.dst, s.dst_port);
                    let target = target.unwrap_or(server);
                    self.rt.internet.pending_tcp.insert(
                        key,
                        PendingTcp {
                            id,
                            syn: s.clone(),
                            started: ctx.now,
                            target,
                        },
                    );
                    ctx.log(
                        Layer::App,
                        format!("外向きTCP: {target} へ実ソケットを接続"),
                    );
                    ctx.bridge_out.push(BridgeOut::Connect {
                        conn_id: id,
                        device,
                        client: SocketAddrV4::new(p.src, s.src_port),
                        server,
                        target,
                    });
                } else if s.flags.has(TcpFlags::RST) {
                    if let Some(pending) = self.rt.internet.pending_tcp.remove(&key) {
                        ctx.bridge_out.push(BridgeOut::Close {
                            conn_id: pending.id,
                        });
                    }
                } else if let Some(reset) = tcp::reset_for(s) {
                    self.send_tcp(ctx, key, reset);
                }
            }
            IpPayload::Udp(u) => {
                if u.dst_port == 0 || u.src_port == 0 || u.payload.len() > 65_507 {
                    return false;
                }
                let server = SocketAddrV4::new(p.dst, u.dst_port);
                let flow = UdpFlow {
                    device,
                    client: SocketAddrV4::new(p.src, u.src_port),
                    server,
                    target: target.unwrap_or(server),
                };
                ctx.log(
                    Layer::App,
                    format!(
                        "外向きUDP: {} → {} / 実宛先 {} ({} bytes)",
                        flow.client,
                        flow.server,
                        flow.target,
                        u.payload.len()
                    ),
                );
                ctx.bridge_out.push(BridgeOut::Udp {
                    target: UdpTarget::Outside(flow),
                    data: u.payload.clone(),
                });
            }
            _ => return false,
        }
        true
    }

    pub(crate) fn internet_connected(
        &mut self,
        ctx: &mut Ctx,
        id: u64,
        result: Result<(), String>,
    ) -> bool {
        let Some(key) = self
            .rt
            .internet
            .pending_tcp
            .iter()
            .find_map(|(&key, pending)| (pending.id == id).then_some(key))
        else {
            return false;
        };
        let pending = self.rt.internet.pending_tcp.remove(&key).unwrap();
        if let Err(e) = result {
            self.refuse_internet_tcp(ctx, key, &pending.syn, &e);
            return false;
        }
        let iss = self.rand();
        let (conn, syn_ack) = TcpConn::accept(key, iss, &pending.syn, ctx.now, self.tcp_mss(key.2));
        self.rt.conns.insert(
            key,
            (
                conn,
                App::Bridge {
                    conn_id: id,
                    outbound: true,
                },
            ),
        );
        self.send_tcp(ctx, key, syn_ack);
        ctx.log(
            Layer::App,
            format!("外向きTCP: 実ソケット {} に接続", pending.target),
        );
        true
    }

    fn refuse_internet_tcp(&mut self, ctx: &mut Ctx, key: ConnKey, syn: &TcpSegment, reason: &str) {
        ctx.log(
            Layer::App,
            format!("外向きTCP {}:{}: {reason}", key.0, key.1),
        );
        if let Some(reset) = tcp::reset_for(syn) {
            self.send_tcp(ctx, key, reset);
        }
    }

    pub(crate) fn udp_from_outside(&mut self, ctx: &mut Ctx, flow: UdpFlow, data: Vec<u8>) {
        self.send_socket_datagram(ctx, flow.server, flow.client, data);
    }

    pub(crate) fn udp_from_peer(
        &mut self,
        ctx: &mut Ctx,
        listener: u64,
        peer: SocketAddr,
        target: SocketAddrV4,
        data: Vec<u8>,
    ) {
        let source = self
            .lookup(*target.ip())
            .and_then(|hit| self.ifaces[hit.iface].addr)
            .map(|cidr| cidr.addr);
        let Some(source) = source else {
            ctx.log(
                Layer::App,
                format!("外部公開UDP: {target} への経路がありません"),
            );
            return;
        };
        let key = IncomingPeer { listener, peer };
        let existing = self
            .rt
            .internet
            .incoming_udp
            .get(&key)
            .filter(|session| *session.local.ip() == source && session.target == target)
            .map(|session| session.local);
        let local = match existing {
            Some(local) => local,
            None if self.rt.internet.incoming_udp.len() < MAX_SESSIONS => {
                let port = self.ephemeral_port();
                SocketAddrV4::new(source, port)
            }
            None => {
                ctx.log(Layer::App, "外部公開UDP: セッション数の上限に達しました");
                return;
            }
        };
        self.rt.internet.incoming_udp.insert(
            key,
            IncomingUdp {
                local,
                target,
                used: ctx.now,
            },
        );
        ctx.log(
            Layer::App,
            format!("外部公開UDP: {peer} → {target} ({} bytes)", data.len()),
        );
        self.send_socket_datagram(ctx, local, target, data);
    }

    pub(crate) fn internet_udp_reply(
        &mut self,
        ctx: &mut Ctx,
        p: &Ipv4Packet,
        u: &UdpDatagram,
    ) -> bool {
        let Some(device) = ctx.bridge_device else {
            return false;
        };
        let dst = SocketAddrV4::new(p.dst, u.dst_port);
        let src = SocketAddrV4::new(p.src, u.src_port);
        let Some((key, session)) = self
            .rt
            .internet
            .incoming_udp
            .iter_mut()
            .find(|(_, session)| session.local == dst && session.target == src)
        else {
            return false;
        };
        session.used = ctx.now;
        ctx.bridge_out.push(BridgeOut::Udp {
            target: UdpTarget::Peer {
                device,
                listener: key.listener,
                peer: key.peer,
            },
            data: u.payload.clone(),
        });
        true
    }

    fn send_socket_datagram(
        &mut self,
        ctx: &mut Ctx,
        source: SocketAddrV4,
        dest: SocketAddrV4,
        data: Vec<u8>,
    ) -> bool {
        self.send_ip(
            ctx,
            Ipv4Packet::new(
                *source.ip(),
                *dest.ip(),
                IpPayload::Udp(UdpDatagram {
                    src_port: source.port(),
                    dst_port: dest.port(),
                    payload: data,
                }),
            ),
        )
    }

    pub(crate) fn udp_probe(
        &mut self,
        ctx: &mut Ctx,
        target: SocketAddr,
        data: Vec<u8>,
        sink: CommandSink,
    ) {
        let port = self.ephemeral_port();
        self.rt.internet.probes.insert(
            port,
            UdpProbe {
                target,
                sink,
                expires: ctx.now + UDP_PROBE_TIMEOUT,
            },
        );
        let sent = match target {
            SocketAddr::V4(t) => self.send_socket_datagram(ctx, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port), t, data),
            SocketAddr::V6(t) => {
                let u = UdpDatagram { src_port: port, dst_port: t.port(), payload: data };
                self.send_udp6(ctx, None, *t.ip(), u)
            }
        };
        if !sent {
            self.rt.internet.probes.remove(&port);
            self.ping_line(ctx, Some(sink), format!("{target}: UDP 送信失敗"));
            self.finish_cli_later(Some(sink));
        }
    }

    pub(crate) fn udp_probe_reply(
        &mut self,
        ctx: &mut Ctx,
        src: IpAddr,
        u: &UdpDatagram,
    ) -> bool {
        let Some(probe) = self.rt.internet.probes.get(&u.dst_port) else {
            return false;
        };
        let target = SocketAddr::new(src, u.src_port);
        if probe.target != target {
            return false;
        }
        let probe = self.rt.internet.probes.remove(&u.dst_port).unwrap();
        let message = String::from_utf8_lossy(&u.payload[..u.payload.len().min(2048)]);
        self.ping_line(
            ctx,
            Some(probe.sink),
            format!("UDP {target} から {} bytes: {message}", u.payload.len()),
        );
        self.finish_cli_later(Some(probe.sink));
        true
    }

    pub(crate) fn internet_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        let bindings = ctx.private_endpoints.clone();
        let private_tcp = |key: &ConnKey| {
            bindings.as_deref().unwrap_or_default().iter().any(|bind| {
                bind.service.protocol == NatProto::Tcp && key.0 == IpAddr::V4(bind.ip) && key.1 == bind.service.port
            })
        };
        if !ctx.internet_egress && ctx.bridge_device.is_some() {
            self.close_bridge_tcp(ctx, |key, outbound| outbound && !private_tcp(key));
        }
        self.rt
            .internet
            .incoming_udp
            .retain(|_, session| now.saturating_sub(session.used) < SESSION_TIMEOUT);
        let expired: Vec<_> = self
            .rt
            .internet
            .pending_tcp
            .iter()
            .filter(|(key, p)| {
                (!ctx.internet_egress && !private_tcp(key))
                    || now.saturating_sub(p.started) >= TCP_PENDING_TIMEOUT
            })
            .map(|(&key, _)| key)
            .collect();
        for key in expired {
            self.cancel_pending_tcp(ctx, key, "接続待ちが終了しました");
        }
        let expired: Vec<_> = self
            .rt
            .internet
            .probes
            .iter()
            .filter(|(_, p)| now >= p.expires)
            .map(|(&port, _)| port)
            .collect();
        for port in expired {
            if let Some(probe) = self.rt.internet.probes.remove(&port) {
                self.ping_line(
                    ctx,
                    Some(probe.sink),
                    format!("UDP {}: 応答タイムアウト", probe.target),
                );
                self.finish_cli_later(Some(probe.sink));
            }
        }
    }

    pub(crate) fn disconnect_bridge(&mut self, ctx: &mut Ctx) {
        self.rt.internet.incoming_udp.clear();
        let pending = std::mem::take(&mut self.rt.internet.pending_tcp);
        for (key, state) in pending {
            self.refuse_internet_tcp(ctx, key, &state.syn, "外部接続が無効になりました");
        }
        self.close_bridge_tcp(ctx, |_, _| true);
    }

    pub(crate) fn disconnect_private_tcp(&mut self, ctx: &mut Ctx, server: SocketAddrV4) {
        let matches = |key: &ConnKey| key.0 == IpAddr::V4(*server.ip()) && key.1 == server.port();
        let pending: Vec<_> = self.rt.internet.pending_tcp.keys().copied().filter(matches).collect();
        for key in pending {
            self.cancel_pending_tcp(ctx, key, "プライベートエンドポイントの設定が変更されました");
        }
        self.close_bridge_tcp(ctx, |key, outbound| outbound && matches(key));
    }

    fn cancel_pending_tcp(&mut self, ctx: &mut Ctx, key: ConnKey, reason: &str) {
        if let Some(state) = self.rt.internet.pending_tcp.remove(&key) {
            ctx.bridge_out.push(BridgeOut::Close { conn_id: state.id });
            self.refuse_internet_tcp(ctx, key, &state.syn, reason);
        }
    }

    fn close_bridge_tcp(&mut self, ctx: &mut Ctx, close: impl Fn(&ConnKey, bool) -> bool) {
        let keys: Vec<_> = self
            .rt
            .conns
            .iter()
            .filter_map(|(&key, (_, app))| {
                matches!(app, App::Bridge { outbound, .. } if close(&key, *outbound))
                    .then_some(key)
            })
            .collect();
        for key in keys {
            if let Some((conn, App::Bridge { conn_id, .. })) = self.rt.conns.remove(&key) {
                self.send_tcp(ctx, key, conn.rst());
                ctx.bridge_out.push(BridgeOut::Close { conn_id });
            }
        }
    }
}
