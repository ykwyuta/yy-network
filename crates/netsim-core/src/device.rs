//! Devices: the glue between physical ports, the L2 switching engine and the
//! IP stack.

use crate::addr::MacAddr;
use crate::bridge::{BoundPrivateEndpoint, BridgeOut};
use crate::ipnode::{IpNode, L3Iface, Services};
use crate::network::{Layer, LinkId};
use crate::packet::EthernetFrame;
use crate::stp::PortView;
use crate::switch::Switch;
use crate::SimTime;
use serde::{Deserialize, Serialize};

pub type DeviceId = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeviceType {
    Pc,
    Server,
    Router,
    Firewall,
    L3Switch,
    Switch,
    Hub,
    Internet,
    PrivateEndpoint,
}

impl DeviceType {
    pub const ALL: [DeviceType; 9] = [
        DeviceType::Pc,
        DeviceType::Server,
        DeviceType::Router,
        DeviceType::Firewall,
        DeviceType::L3Switch,
        DeviceType::Switch,
        DeviceType::Hub,
        DeviceType::Internet,
        DeviceType::PrivateEndpoint,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            DeviceType::Pc => "PC",
            DeviceType::Server => "サーバ",
            DeviceType::Router => "ルータ",
            DeviceType::Firewall => "ファイアウォール",
            DeviceType::L3Switch => "L3スイッチ",
            DeviceType::Switch => "L2スイッチ",
            DeviceType::Hub => "ハブ",
            DeviceType::Internet => "インターネット(外部)",
            DeviceType::PrivateEndpoint => "プライベートエンドポイント",
        }
    }
    pub fn prefix(&self) -> &'static str {
        match self {
            DeviceType::Pc => "PC",
            DeviceType::Server => "SV",
            DeviceType::Router => "R",
            DeviceType::Firewall => "FW",
            DeviceType::L3Switch => "L3SW",
            DeviceType::Switch => "SW",
            DeviceType::Hub => "HUB",
            DeviceType::Internet => "NET",
            DeviceType::PrivateEndpoint => "PE",
        }
    }
    pub fn layer(&self) -> &'static str {
        match self {
            DeviceType::Hub => "L1",
            DeviceType::Switch => "L2",
            DeviceType::L3Switch | DeviceType::Router | DeviceType::Firewall => "L3",
            _ => "L3-L7",
        }
    }
    fn default_ports(&self) -> (usize, &'static str) {
        match self {
            DeviceType::Pc | DeviceType::Server => (1, "eth"),
            DeviceType::Router => (4, "Gi0/"),
            DeviceType::Firewall => (3, "port"),
            DeviceType::Switch | DeviceType::L3Switch => (8, "Fa0/"),
            DeviceType::Hub => (4, "p"),
            DeviceType::Internet => (2, "wan"),
            DeviceType::PrivateEndpoint => (1, "eth"),
        }
    }
    pub fn port_name(&self, i: usize) -> String {
        let (_, p) = self.default_ports();
        match self {
            DeviceType::Switch | DeviceType::L3Switch | DeviceType::Hub | DeviceType::Firewall => {
                format!("{p}{}", i + 1)
            }
            _ => format!("{p}{i}"),
        }
    }
    pub fn has_switch(&self) -> bool {
        matches!(self, DeviceType::Switch | DeviceType::L3Switch)
    }
    pub fn has_ip(&self) -> bool {
        !matches!(self, DeviceType::Switch | DeviceType::Hub)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Port {
    pub name: String,
    pub mac: MacAddr,
    pub enabled: bool,
    #[serde(skip)]
    pub link: Option<LinkId>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub name: String,
    pub dtype: DeviceType,
    pub pos: [f32; 2],
    pub ports: Vec<Port>,
    pub switch: Option<Switch>,
    pub ip: Option<IpNode>,
}

/// Collects everything a device produces while handling one event.
#[derive(Default)]
pub struct Ctx {
    pub(crate) tls: std::sync::Arc<crate::tls::LabTls>,
    pub now: SimTime,
    /// Name of the device being processed (used for prompts / banners).
    pub dev_name: String,
    /// Carrier state of each physical port (enabled, cabled and link up).
    pub port_up: Vec<bool>,
    /// Frames to send: (physical port, frame).
    pub out: Vec<(usize, EthernetFrame)>,
    /// Frames from the IP stack: (L3 interface index, frame).
    pub iface_out: Vec<(usize, EthernetFrame)>,
    pub(crate) trace_cause: Option<u64>,
    pub(crate) iface_causes: Vec<(usize, Option<u64>)>,
    pub(crate) output_causes: Vec<(std::ops::Range<usize>, Option<u64>)>,
    pub logs: Vec<(Layer, String)>,
    pub bridge_out: Vec<BridgeOut>,
    pub(crate) bridge_device: Option<DeviceId>,
    pub(crate) bridge_ids: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    pub(crate) internet_egress: bool,
    pub(crate) private_endpoints: Option<std::sync::Arc<[BoundPrivateEndpoint]>>,
}

impl Ctx {
    pub fn new(now: SimTime) -> Self {
        Ctx { now, ..Default::default() }
    }
    pub fn log(&mut self, layer: Layer, text: impl Into<String>) {
        self.logs.push((layer, text.into()));
    }
}

impl Device {
    pub fn new(id: DeviceId, dtype: DeviceType, name: String, pos: [f32; 2]) -> Self {
        let (n, _) = dtype.default_ports();
        let ports: Vec<Port> = (0..n)
            .map(|i| Port {
                name: dtype.port_name(i),
                mac: MacAddr::generate(id, i as u32 + 1),
                enabled: true,
                link: None,
            })
            .collect();
        let switch = dtype.has_switch().then(|| {
            let mut sw = Switch::new(n);
            sw.bridge_mac = MacAddr::generate(id, 0);
            sw
        });
        let ip = dtype.has_ip().then(|| {
            let mut node = IpNode::default();
            match dtype {
                DeviceType::L3Switch => {
                    node.forwarding = true;
                    node.ifaces.push(L3Iface::svi(1, MacAddr::generate(id, 0)));
                    node.services = Services { telnet: true, ..Default::default() };
                }
                DeviceType::Router | DeviceType::Firewall => {
                    node.forwarding = true;
                    for (i, p) in ports.iter().enumerate() {
                        node.ifaces.push(L3Iface::physical(&p.name, i, p.mac));
                    }
                    node.services = Services { telnet: true, ..Default::default() };
                    if dtype == DeviceType::Firewall {
                        node.stateful_firewall = true;
                    }
                }
                DeviceType::Server => {
                    node.ifaces.push(L3Iface::physical(&ports[0].name, 0, ports[0].mac));
                    node.services =
                        Services { echo: true, http: true, https: true, telnet: true, ..Default::default() };
                }
                DeviceType::Internet => {
                    node.forwarding = true;
                    node.bridge_egress = true;
                    for (i, p) in ports.iter().enumerate() {
                        node.ifaces.push(L3Iface::physical(&p.name, i, p.mac));
                    }
                    node.services = Services { http: true, ..Default::default() };
                }
                DeviceType::PrivateEndpoint => {
                    node.ifaces.push(L3Iface::physical(&ports[0].name, 0, ports[0].mac));
                    node.private_endpoint = Some(crate::bridge::PrivateEndpoint::default());
                }
                _ => {
                    node.ifaces.push(L3Iface::physical(&ports[0].name, 0, ports[0].mac));
                    node.services = Services { telnet: true, ..Default::default() };
                }
            }
            node
        });
        Device { id, name, dtype, pos, ports, switch, ip }
    }

    pub(crate) fn active_private_endpoints(&self) -> Vec<BoundPrivateEndpoint> {
        let Some(ip) = &self.ip else { return Vec::new() };
        let dedicated = if self.dtype == DeviceType::PrivateEndpoint {
            ip.primary_ip().zip(ip.private_endpoint)
                .map(|(ip, service)| BoundPrivateEndpoint { ip, service })
        } else {
            None
        };
        let mut active: Vec<BoundPrivateEndpoint> = Vec::new();
        for bind in dedicated.into_iter().chain(ip.bound_private_endpoints.iter().copied()) {
            if bind.service.is_valid() && ip.ifaces.iter().any(|iface| {
                iface.enabled
                    && iface.port.is_none_or(|port| self.ports.get(port).is_some_and(|p| p.enabled))
                    && iface.addr.is_some_and(|cidr| cidr.addr == bind.ip && !bind.ip.is_unspecified()
                        && !bind.ip.is_multicast() && !bind.ip.is_broadcast()
                        && (cidr.prefix >= 31 || cidr.broadcast() != bind.ip))
            }) && !active.iter().any(|existing| existing.matches(bind.socket(), bind.service.protocol)) {
                active.push(bind);
            }
        }
        active
    }

    pub fn add_port(&mut self) -> usize {
        let i = self.ports.len();
        let name = self.dtype.port_name(i);
        let mac = MacAddr::generate(self.id, i as u32 + 1);
        self.ports.push(Port { name: name.clone(), mac, enabled: true, link: None });
        if let Some(sw) = &mut self.switch {
            sw.modes.push(Default::default());
            sw.stp.ports.push(Default::default());
        }
        if matches!(self.dtype, DeviceType::Router | DeviceType::Firewall | DeviceType::Internet) {
            if let Some(ip) = &mut self.ip {
                ip.ifaces.push(L3Iface::physical(&name, i, mac));
            }
        }
        i
    }

    /// Carrier state per port: the network fills `ctx.port_up` (link present
    /// and up, port enabled); fall back to local knowledge otherwise.
    fn port_up(&self, ctx: &Ctx) -> Vec<bool> {
        if ctx.port_up.len() == self.ports.len() {
            ctx.port_up.clone()
        } else {
            self.ports.iter().map(|p| p.enabled && p.link.is_some()).collect()
        }
    }

    fn port_macs(&self) -> Vec<MacAddr> {
        self.ports.iter().map(|p| p.mac).collect()
    }

    fn port_names(&self) -> Vec<String> {
        self.ports.iter().map(|p| p.name.clone()).collect()
    }

    fn svis(&self) -> Vec<(u16, MacAddr)> {
        match (&self.switch, &self.ip) {
            (Some(_), Some(ip)) => ip
                .ifaces
                .iter()
                .filter(|i| i.port.is_none())
                .filter_map(|i| i.vlan.map(|v| (v, i.mac)))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// A frame arrives on a physical port.
    pub fn receive(&mut self, ctx: &mut Ctx, port: usize, frame: EthernetFrame) {
        let Some(p) = self.ports.get(port) else { return };
        if !p.enabled {
            ctx.log(Layer::Phy, format!("{}: ポートが shutdown のため破棄", p.name));
            return;
        }
        if self.dtype == DeviceType::Hub {
            let mut outs = Vec::new();
            let up = self.port_up(ctx);
            for (i, p) in self.ports.iter().enumerate() {
                if i != port && up[i] {
                    ctx.out.push((i, frame.clone()));
                    outs.push(p.name.clone());
                }
            }
            ctx.log(Layer::Phy, format!("リピート: 全ポートへ電気信号を複製 → {}", outs.join(", ")));
            return;
        }
        let names = self.port_names();
        let up = self.port_up(ctx);
        let macs = self.port_macs();
        let svis = self.svis();
        if let Some(sw) = &mut self.switch {
            let pv = PortView { names: &names, macs: &macs, up: &up };
            if let Some((vlan, f)) = sw.receive(ctx, port, &pv, &svis, frame) {
                if let Some(ip) = &mut self.ip {
                    ip.rt.nf.physin = Some(names[port].clone());
                    ip.receive_svi(ctx, vlan, f);
                    ip.rt.nf.physin = None;
                }
            }
        } else if let Some(ip) = &mut self.ip {
            ip.receive(ctx, port, frame);
        }
        self.flush_ip(ctx);
    }

    /// Periodic timers.
    pub fn tick(&mut self, ctx: &mut Ctx) {
        let names = self.port_names();
        let up = self.port_up(ctx);
        let macs = self.port_macs();
        if let Some(sw) = &mut self.switch {
            sw.tick(ctx, &PortView { names: &names, macs: &macs, up: &up });
        }
        if let Some(ip) = &mut self.ip {
            ip.tick(ctx);
        }
        self.flush_ip(ctx);
    }

    /// Route frames produced by the IP stack to physical ports (adding VLAN
    /// tags for sub-interfaces) or into the switching engine for SVIs.
    pub fn flush_ip(&mut self, ctx: &mut Ctx) {
        if ctx.iface_out.is_empty() {
            return;
        }
        let outs = std::mem::take(&mut ctx.iface_out);
        let mut overrides = std::mem::take(&mut ctx.iface_causes).into_iter().peekable();
        let names = self.port_names();
        let up = self.port_up(ctx);
        let macs = self.port_macs();
        for (index, (iface, mut f)) in outs.into_iter().enumerate() {
            let cause = if overrides.peek().is_some_and(|(i, _)| *i == index) {
                overrides.next().and_then(|(_, cause)| cause)
            } else {
                ctx.trace_cause
            };
            let Some(ifc) = self.ip.as_ref().and_then(|ip| ip.ifaces.get(iface)) else { continue };
            let start = ctx.out.len();
            match (ifc.port, ifc.vlan) {
                (Some(p), vlan) => {
                    f.vlan = vlan;
                    ctx.out.push((p, f));
                }
                (None, Some(vlan)) => {
                    if let Some(sw) = &mut self.switch {
                        sw.forward(ctx, None, vlan, &f, &PortView { names: &names, macs: &macs, up: &up });
                    }
                }
                _ => {}
            }
            let end = ctx.out.len();
            if start < end && cause != ctx.trace_cause {
                ctx.output_causes.push((start..end, cause));
            }
        }
    }

    /// Ask the IP stack to run a user command (ping etc.) and flush output.
    pub fn with_ip<R>(&mut self, ctx: &mut Ctx, f: impl FnOnce(&mut IpNode, &mut Ctx) -> R) -> Option<R> {
        let r = self.ip.as_mut().map(|ip| f(ip, ctx));
        self.flush_ip(ctx);
        r
    }
}
