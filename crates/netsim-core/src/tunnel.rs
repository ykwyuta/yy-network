//! Tunnel interfaces (GRE, IPIP, WireGuard) and VXLAN.

use crate::addr::MacAddr;
use crate::decode::{ether_payload, Rd};
use crate::device::{Ctx, Device, Port, PortKind};
use crate::ipnode::{IpNode, L3Iface};
use crate::ipv6::Ipv6Packet;
use crate::network::Layer;
use crate::packet::*;
use crate::wg::WireGuard;
use crate::SimTime;
use crate::SEC;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const PROTO_IPIP: u8 = 4;
pub const PROTO_IPV6: u8 = 41;
pub const PROTO_GRE: u8 = 47;
pub const VXLAN_PORT: u16 = 4789;
const MAC_LIFETIME: SimTime = 300 * SEC;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TunnelKind {
    Gre { key: Option<u32> },
    IpIp,
    WireGuard(Box<WireGuard>),
}

impl TunnelKind {
    pub fn name(&self) -> &'static str {
        match self {
            TunnelKind::Gre { .. } => "GRE",
            TunnelKind::IpIp => "IPIP",
            TunnelKind::WireGuard(_) => "WireGuard",
        }
    }
    pub fn mtu(&self) -> u16 {
        match self {
            TunnelKind::Gre { key: None } => 1476,
            TunnelKind::Gre { .. } => 1472,
            TunnelKind::IpIp => 1480,
            TunnelKind::WireGuard(_) => 1420,
        }
    }
}

/// What is behind the layer 3 interface of the same name.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Tunnel {
    pub iface: String,
    pub kind: TunnelKind,
    /// Outer addresses; WireGuard keeps them with its peers.
    #[serde(default)]
    pub local: Option<Ipv4Addr>,
    pub remote: Ipv4Addr,
}

/// One VXLAN segment: a virtual switch port.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vxlan {
    /// Number of the port.
    pub port: usize,
    pub vni: u32,
    #[serde(default)]
    pub local: Option<Ipv4Addr>,
    /// The other tunnel endpoints; broadcasts go to each of them.
    pub remotes: Vec<Ipv4Addr>,
    #[serde(skip)]
    pub learned: HashMap<MacAddr, (Ipv4Addr, SimTime)>,
}

#[derive(Debug, Default)]
pub struct TunnelRuntime {
    /// Frames that came out of a VXLAN: (port, frame).
    pub(crate) bridged: Vec<(usize, EthernetFrame)>,
    depth: u8,
    /// Interface -> (packets in, packets out).
    pub counters: HashMap<String, (u64, u64)>,
}

/// GRE header: (key, ethertype, payload).
fn gre(b: &[u8]) -> Option<(Option<u32>, u16, &[u8])> {
    let mut r = Rd(b);
    let (flags, proto) = (r.u16()?, r.u16()?);
    if flags & 0x8000 != 0 {
        r.take(4)?;
    }
    let key = if flags & 0x2000 != 0 { Some(r.u32()?) } else { None };
    if flags & 0x1000 != 0 {
        r.take(4)?;
    }
    Some((key, proto, r.0))
}

fn inner(data: &[u8]) -> Option<String> {
    Some(match data.first()? >> 4 {
        6 => Ipv6Packet::decode(data)?.summary(),
        _ => EthernetFrame { dst: MacAddr::ZERO, src: MacAddr::ZERO, vlan: None, payload: EtherPayload::Ipv4(Ipv4Packet::decode(data)?) }.summary(),
    })
}

/// For the packet list: (summary, layer, details).
pub(crate) fn describe_ip(proto: u8, data: &[u8]) -> Option<(String, &'static str, Vec<String>)> {
    match proto {
        PROTO_GRE => {
            let (key, ethertype, rest) = gre(data)?;
            let text = inner(rest).unwrap_or_else(|| format!("type=0x{ethertype:04x}"));
            let mut v = vec![format!("プロトコル: 0x{ethertype:04x}")];
            v.extend(key.map(|k| format!("キー: {k}")));
            v.push(format!("中のパケット: {text}"));
            Some((format!("GRE [ {text} ]"), "L3 GRE", v))
        }
        PROTO_IPIP | PROTO_IPV6 => {
            let text = inner(data)?;
            Some((format!("{} [ {text} ]", if proto == 4 { "IPIP" } else { "6in4" }), "L3 IPIP", vec![format!("中のパケット: {text}")]))
        }
        _ => None,
    }
}

pub(crate) fn describe_vxlan(u: &UdpDatagram) -> Option<(String, Vec<String>)> {
    if u.dst_port != VXLAN_PORT || u.payload.first() != Some(&8) {
        return None;
    }
    let vni = u32::from_be_bytes(u.payload.get(4..8)?.try_into().ok()?) >> 8;
    let f = EthernetFrame::decode(&u.payload[8..])?;
    let text = f.summary();
    Some((format!("VXLAN VNI={vni} [ {text} ]"), vec![format!("VNI: {vni}"), format!("中のフレーム: {} → {}", f.src, f.dst), format!("中身: {text}")]))
}

impl IpNode {
    pub(crate) fn tunnel_of(&self, ifx: usize) -> Option<&Tunnel> {
        let i = self.ifaces.get(ifx).filter(|i| i.port.is_none() && i.vlan.is_none())?;
        self.tunnels.iter().find(|t| t.iface == i.name)
    }

    /// Add a tunnel and its interface.
    pub fn add_tunnel(&mut self, kind: TunnelKind, remote: Ipv4Addr) -> String {
        let prefix = match kind {
            TunnelKind::Gre { .. } => "gre",
            TunnelKind::IpIp => "ipip",
            TunnelKind::WireGuard(_) => "wg",
        };
        let name = (0..).map(|n| format!("{prefix}{n}")).find(|n| self.iface_by_name(n).is_none()).unwrap();
        // (the address only has to be unique inside the device)
        let base = self.ifaces.first().map_or(MacAddr::ZERO, |i| i.mac);
        let mut i = L3Iface::physical(&name, 0, MacAddr([0x02, 0xfe, base.0[3], base.0[4], base.0[5], self.ifaces.len() as u8]));
        (i.port, i.mtu, i.ospf_p2p) = (None, kind.mtu(), true);
        self.ifaces.push(i);
        self.tunnels.push(Tunnel { iface: name.clone(), kind, local: None, remote });
        name
    }

    pub fn remove_tunnel(&mut self, name: &str) {
        self.tunnels.retain(|t| t.iface != name);
        self.ifaces.retain(|i| i.name != name);
        self.rt = Default::default();
    }

    /// A packet for a tunnel interface: wrap it up and send it again.
    pub(crate) fn tunnel_send(&mut self, ctx: &mut Ctx, ifx: usize, payload: EtherPayload) {
        let Some(t) = self.tunnel_of(ifx).cloned() else { return };
        let (data, ethertype) = match &payload {
            EtherPayload::Ipv4(p) => (p.encode(), ETHERTYPE_IPV4),
            EtherPayload::Ipv6(p) => (p.encode(), ETHERTYPE_IPV6),
            _ => return,
        };
        self.rt.tunnel.counters.entry(t.iface.clone()).or_default().1 += 1;
        if let TunnelKind::WireGuard(_) = &t.kind {
            return self.wg_send(ctx, &t.iface, &payload, data);
        }
        let (proto, body) = match &t.kind {
            TunnelKind::Gre { key } => {
                let mut h = vec![if key.is_some() { 0x20 } else { 0 }, 0];
                h.extend(ethertype.to_be_bytes());
                h.extend(key.iter().flat_map(|k| k.to_be_bytes()));
                h.extend(data);
                (PROTO_GRE, h)
            }
            _ if ethertype == ETHERTYPE_IPV6 => (PROTO_IPV6, data),
            _ => (PROTO_IPIP, data),
        };
        let p = Ipv4Packet::new(t.local.unwrap_or(Ipv4Addr::UNSPECIFIED), t.remote, IpPayload::Raw { proto, data: body });
        ctx.log(Layer::L3, format!("{}: {} に包んで {} へ", t.iface, t.kind.name(), t.remote));
        self.send_outer(ctx, p);
    }

    /// Send a packet that carries another one.
    pub(crate) fn send_outer(&mut self, ctx: &mut Ctx, p: Ipv4Packet) {
        if self.rt.tunnel.depth >= 4 {
            ctx.log(Layer::L3, format!("{} への経路がトンネル自身を通る (再帰ルーティング) → 破棄", p.dst));
            return;
        }
        let attach = self.rt.nf.attach.take();
        self.rt.tunnel.depth += 1;
        self.send_ip(ctx, p);
        self.rt.tunnel.depth -= 1;
        self.rt.nf.attach = attach;
    }

    /// A packet that came out of a tunnel.
    pub(crate) fn tunnel_received(&mut self, ctx: &mut Ctx, iface: &str, ethertype: u16, data: &[u8]) {
        let Some(ifx) = self.iface_by_name(iface).filter(|i| self.ifaces[*i].enabled) else { return };
        self.rt.tunnel.counters.entry(iface.into()).or_default().0 += 1;
        self.rt.ipsec.inbound = None; // that was the outer packet
        match ether_payload(ethertype, data) {
            Some(EtherPayload::Ipv4(p)) => self.handle_ip(ctx, ifx, p, MacAddr::ZERO, Default::default()),
            Some(EtherPayload::Ipv6(p)) => self.receive6(ctx, ifx, p, MacAddr::ZERO, Default::default()),
            _ => ctx.log(Layer::L3, format!("{iface}: 中身を読めない → 破棄")),
        }
    }

    /// GRE and IPIP for us. False: not a tunnel of ours.
    pub(crate) fn tunnel_input(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, proto: u8, data: &[u8]) -> bool {
        let (key, ethertype, rest) = match proto {
            PROTO_GRE => match gre(data) {
                Some(x) => x,
                None => return false,
            },
            PROTO_IPIP => (None, ETHERTYPE_IPV4, data),
            PROTO_IPV6 => (None, ETHERTYPE_IPV6, data),
            _ => return false,
        };
        let t = self.tunnels.iter().find(|t| {
            t.remote == p.src && t.local.is_none_or(|l| l == p.dst) && match &t.kind {
                TunnelKind::Gre { key: k } => proto == PROTO_GRE && *k == key,
                TunnelKind::IpIp => proto != PROTO_GRE,
                _ => false,
            }
        });
        let Some(name) = t.map(|t| t.iface.clone()) else {
            ctx.log(Layer::L3, format!("{} からの {} に合うトンネルがない → 破棄", p.src, proto_name(proto)));
            return true;
        };
        ctx.log(Layer::L3, format!("{name}: 外側のヘッダを外す ({} から)", p.src));
        self.tunnel_received(ctx, &name, ethertype, rest);
        true
    }

    pub(crate) fn vxlan_input(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, u: &UdpDatagram) -> bool {
        if u.dst_port != VXLAN_PORT || self.vxlans.is_empty() {
            return false;
        }
        let mut r = Rd(&u.payload);
        let (Some(_), Some(vni)) = (r.u32(), r.u32().map(|v| v >> 8)) else { return true };
        let Some(v) = self.vxlans.iter_mut().find(|v| v.vni == vni && v.remotes.contains(&p.src)) else {
            ctx.log(Layer::L2, format!("VXLAN: VNI {vni} は {} との間に設定されていない → 破棄", p.src));
            return true;
        };
        if let Some(f) = EthernetFrame::decode(r.0) {
            if v.learned.insert(f.src, (p.src, ctx.now)).map(|x| x.0) != Some(p.src) {
                ctx.log(Layer::L2, format!("VXLAN VNI {vni}: {} は {} の先にいると学習", f.src, p.src));
            }
            self.rt.tunnel.bridged.push((v.port, f));
        }
        true
    }

    /// The switch sends a frame into a VXLAN.
    fn vxlan_send(&mut self, ctx: &mut Ctx, port: usize, f: &EthernetFrame) {
        let Some(v) = self.vxlans.iter_mut().find(|v| v.port == port) else { return };
        v.learned.retain(|_, x| ctx.now.saturating_sub(x.1) < MAC_LIFETIME);
        let to = match v.learned.get(&f.dst) {
            Some((ip, _)) => vec![*ip],
            None => v.remotes.clone(),
        };
        let mut data = vec![8, 0, 0, 0];
        data.extend((v.vni << 8).to_be_bytes());
        data.extend(f.encode());
        let (vni, local) = (v.vni, v.local.unwrap_or(Ipv4Addr::UNSPECIFIED));
        if f.dst.is_multicast() && to.len() > 1 {
            ctx.log(Layer::L2, format!("VXLAN VNI {vni}: 全体宛てなので {} 台の相手すべてに複製", to.len()));
        }
        // the source port spreads flows over equal paths
        let src_port = 49152 + (crate::crypt::sha256(&[&f.src.0, &f.dst.0])[0] as u16);
        for ip in to {
            ctx.log(Layer::L2, format!("VXLAN VNI {vni}: フレームを UDP に包んで {ip} へ"));
            let u = UdpDatagram { src_port, dst_port: VXLAN_PORT, payload: data.clone() };
            self.send_outer(ctx, Ipv4Packet::new(local, ip, IpPayload::Udp(u)));
        }
    }

    pub fn show_tunnels(&self) -> String {
        let mut s = String::new();
        for t in &self.tunnels {
            let i = self.iface_by_name(&t.iface).map(|i| &self.ifaces[i]);
            let addr = i.and_then(|i| i.addr).map_or("-".into(), |a| a.to_string());
            let (rx, tx) = self.rt.tunnel.counters.get(&t.iface).copied().unwrap_or_default();
            let ends = match &t.kind {
                TunnelKind::WireGuard(_) => String::new(),
                _ => format!("{} → {}", t.local.map_or("自動".into(), |l| l.to_string()), t.remote),
            };
            let _ = writeln!(s, "{:<8} {:<10} {ends}  アドレス {addr}  MTU {}  受信 {rx} / 送信 {tx}", t.iface, t.kind.name(), i.map_or(0, |i| i.mtu));
        }
        for v in &self.vxlans {
            let _ = writeln!(s, "vxlan{}  相手 {}", v.vni, v.remotes.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(", "));
            for (m, (ip, _)) in &v.learned {
                let _ = writeln!(s, "    {m} は {ip} の先");
            }
        }
        if s.is_empty() { "トンネルは設定されていません\n".into() } else { s }
    }
}

impl Device {
    /// Add a VXLAN as a switch port. Returns its number.
    pub fn add_vxlan(&mut self, vni: u32, remotes: Vec<Ipv4Addr>) -> Option<usize> {
        let (sw, ip) = (self.switch.as_mut()?, self.ip.as_mut()?);
        if ip.vxlans.iter().any(|v| v.vni == vni) {
            return None;
        }
        let port = self.ports.len();
        self.ports.push(Port { name: format!("vxlan{vni}"), mac: MacAddr::generate(self.id, port as u32 + 1), enabled: true, kind: PortKind::Virtual, fault: None, count: Default::default(), link: None });
        sw.modes.push(Default::default());
        sw.stp.ports.push(Default::default());
        ip.vxlans.push(Vxlan { port, vni, local: None, remotes, learned: HashMap::new() });
        Some(port)
    }

    /// (The port stays as an unused one: later ports keep their numbers.)
    pub fn remove_vxlan(&mut self, vni: u32) {
        let Some(ip) = &mut self.ip else { return };
        let Some(at) = ip.vxlans.iter().position(|v| v.vni == vni) else { return };
        let port = ip.vxlans.remove(at).port;
        if port + 1 == self.ports.len() {
            self.ports.pop();
            if let Some(sw) = &mut self.switch {
                sw.modes.pop();
                sw.stp.ports.pop();
                sw.mac_table.retain(|_, e| e.port != port);
            }
        } else {
            self.ports[port].enabled = false;
        }
    }

    /// Frames for virtual ports go into their tunnel, and frames that came
    /// out of one into the switch, until nothing moves.
    pub(crate) fn pump(&mut self, ctx: &mut Ctx) {
        let mut at = 0;
        for _ in 0..1000 {
            if let Some((port, frame)) = ctx.out.get(at).cloned() {
                if self.ports.get(port).is_some_and(|p| p.kind == PortKind::Virtual) {
                    ctx.out[at].0 = usize::MAX;
                    if self.ip.as_ref().is_some_and(|ip| ip.vxlans.iter().any(|v| v.port == port)) {
                        self.ip.as_mut().unwrap().vxlan_send(ctx, port, &frame);
                    }
                    self.ssid_out(ctx, port, &frame);
                    self.central_out(ctx, port, &frame);
                    self.flush_ip(ctx);
                } else if self.sta.as_ref().is_some_and(|s| s.port == port) {
                    ctx.out[at].0 = usize::MAX;
                    self.radio_out(ctx, &frame);
                }
                at += 1;
                continue;
            }
            self.capwap_process(ctx);
            self.flush_ip(ctx);
            let Some((port, frame)) = self.ip.as_mut().and_then(|ip| ip.rt.tunnel.bridged.pop()) else { return };
            self.receive(ctx, port, frame);
        }
    }
}
