//! Devices: the glue between physical ports, the L2 switching engine and the
//! IP stack.

use crate::addr::MacAddr;
use crate::bridge::{BoundPrivateEndpoint, BridgeOut};
use crate::ipnode::{IpNode, L3Iface, Services};
use crate::lacp::Lag;
use crate::network::{Layer, LinkId};
use crate::packet::{EtherPayload, EthernetFrame};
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
    LoadBalancer,
    Proxy,
    Waf,
    Ips,
    FileServer,
    VpnGateway,
    AccessPoint,
    WirelessController,
    Laptop,
    Smartphone,
    RadiusServer,
    IpPhone,
    Pbx,
    Printer,
    Camera,
    DirectoryServer,
    MailServer,
    MonitorServer,
    IdentityProvider,
    Swg,
}

impl DeviceType {
    pub const ALL: [DeviceType; 29] = [
        DeviceType::Pc,
        DeviceType::Laptop,
        DeviceType::Smartphone,
        DeviceType::Server,
        DeviceType::FileServer,
        DeviceType::Router,
        DeviceType::Firewall,
        DeviceType::L3Switch,
        DeviceType::Switch,
        DeviceType::Hub,
        DeviceType::AccessPoint,
        DeviceType::WirelessController,
        DeviceType::RadiusServer,
        DeviceType::IpPhone,
        DeviceType::Pbx,
        DeviceType::Printer,
        DeviceType::Camera,
        DeviceType::DirectoryServer,
        DeviceType::MailServer,
        DeviceType::MonitorServer,
        DeviceType::LoadBalancer,
        DeviceType::Proxy,
        DeviceType::Swg,
        DeviceType::Waf,
        DeviceType::Ips,
        DeviceType::VpnGateway,
        DeviceType::IdentityProvider,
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
            DeviceType::LoadBalancer => "ロードバランサ",
            DeviceType::Proxy => "プロキシ",
            DeviceType::Waf => "WAF",
            DeviceType::Ips => "IDS/IPS",
            DeviceType::FileServer => "ファイルサーバ",
            DeviceType::VpnGateway => "VPNゲートウェイ",
            DeviceType::AccessPoint => "無線アクセスポイント",
            DeviceType::WirelessController => "無線コントローラ",
            DeviceType::Laptop => "ノートPC",
            DeviceType::Smartphone => "スマートフォン",
            DeviceType::RadiusServer => "認証サーバ (RADIUS)",
            DeviceType::IpPhone => "IP電話",
            DeviceType::Pbx => "IP-PBX",
            DeviceType::Printer => "プリンタ",
            DeviceType::Camera => "ネットワークカメラ",
            DeviceType::DirectoryServer => "ドメインコントローラ",
            DeviceType::MailServer => "メールサーバ",
            DeviceType::MonitorServer => "監視サーバ",
            DeviceType::IdentityProvider => "クラウド ID (Entra ID 風)",
            DeviceType::Swg => "セキュア Web ゲートウェイ (SWG)",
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
            DeviceType::LoadBalancer => "LB",
            DeviceType::Proxy => "PROXY",
            DeviceType::Waf => "WAF",
            DeviceType::Ips => "IPS",
            DeviceType::FileServer => "FS",
            DeviceType::VpnGateway => "VPN",
            DeviceType::AccessPoint => "AP",
            DeviceType::WirelessController => "WLC",
            DeviceType::Laptop => "NB",
            DeviceType::Smartphone => "SP",
            DeviceType::RadiusServer => "AUTH",
            DeviceType::IpPhone => "TEL",
            DeviceType::Pbx => "PBX",
            DeviceType::Printer => "PRN",
            DeviceType::Camera => "CAM",
            DeviceType::DirectoryServer => "DC",
            DeviceType::MailServer => "MAIL",
            DeviceType::MonitorServer => "MON",
            DeviceType::IdentityProvider => "IDP",
            DeviceType::Swg => "SWG",
        }
    }
    pub fn layer(&self) -> &'static str {
        match self {
            DeviceType::Hub => "L1",
            DeviceType::Switch | DeviceType::AccessPoint => "L2",
            DeviceType::Ips => "L2-L7",
            DeviceType::VpnGateway | DeviceType::WirelessController => "L2-L4",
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
            DeviceType::PrivateEndpoint | DeviceType::FileServer | DeviceType::RadiusServer => (1, "eth"),
            DeviceType::LoadBalancer | DeviceType::Proxy | DeviceType::Waf | DeviceType::Swg => (2, "eth"),
            DeviceType::Ips => (3, "eth"),
            DeviceType::VpnGateway => (6, "lan"),
            DeviceType::AccessPoint => (1, "eth"),
            DeviceType::WirelessController => (2, "eth"),
            DeviceType::Laptop => (2, "eth"),
            DeviceType::Smartphone => (1, "wlan"),
            DeviceType::IpPhone => (2, "sw"),
            DeviceType::Pbx | DeviceType::Printer | DeviceType::Camera | DeviceType::DirectoryServer | DeviceType::MailServer | DeviceType::MonitorServer | DeviceType::IdentityProvider => (1, "eth"),
        }
    }
    pub fn port_name(&self, i: usize) -> String {
        let (_, p) = self.default_ports();
        match self {
            DeviceType::VpnGateway if i < 2 => format!("wan{i}"),
            DeviceType::VpnGateway => format!("{p}{}", i - 1),
            DeviceType::Smartphone => p.into(),
            DeviceType::Laptop if i == 1 => "wlan0".into(),
            DeviceType::IpPhone => if i == 0 { p.into() } else { "pc".into() },
            DeviceType::Switch | DeviceType::L3Switch | DeviceType::Hub | DeviceType::Firewall => {
                format!("{p}{}", i + 1)
            }
            _ => format!("{p}{i}"),
        }
    }
    pub fn has_switch(&self) -> bool {
        matches!(self, DeviceType::Switch | DeviceType::L3Switch | DeviceType::VpnGateway | DeviceType::AccessPoint | DeviceType::WirelessController | DeviceType::IpPhone)
    }
    pub fn has_ip(&self) -> bool {
        *self != DeviceType::Hub
    }
}

/// What is behind a port.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortKind {
    /// A cable; part of the switch when the device has one.
    #[default]
    Cable,
    /// A cable that leads straight to the IP stack (`no switchport`).
    Routed,
    /// No cable: a tunnel or a wireless network inside the device.
    Virtual,
    /// No cable: an antenna.
    Radio,
}

impl PortKind {
    pub fn cabled(&self) -> bool {
        matches!(self, PortKind::Cable | PortKind::Routed)
    }
    fn is_default(&self) -> bool {
        *self == PortKind::Cable
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Port {
    pub name: String,
    pub mac: MacAddr,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "PortKind::is_default")]
    pub kind: PortKind,
    /// Shut by the switch itself (err-disabled).
    #[serde(skip)]
    pub fault: Option<Fault>,
    #[serde(skip)]
    pub link: Option<LinkId>,
    #[serde(skip)]
    pub count: crate::manage::Counters,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Fault {
    pub why: String,
    pub since: SimTime,
}

impl Port {
    /// Neither switched off by hand nor shut by the switch itself.
    pub fn live(&self) -> bool {
        self.enabled && self.fault.is_none()
    }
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
    /// Bundled ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lags: Vec<Lag>,
    /// Port mirroring (SPAN).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror: Option<crate::ips::Mirror>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ips: Option<crate::ips::Ips>,
    /// Access point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ap: Option<crate::wifi::AccessPoint>,
    /// Wireless client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sta: Option<crate::wifi::Station>,
    /// Wireless controller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wlc: Option<crate::wifi::Controller>,
    /// Logs in at the switch (802.1X on the cable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dot1x: Option<crate::guard::Supplicant>,
    #[serde(default)]
    pub lldp: crate::lldp::Lldp,
    #[serde(default)]
    pub power: crate::lldp::Power,
    /// Switched off.
    #[serde(default)]
    pub off: bool,
    /// A magic packet switches it on again.
    #[serde(default)]
    pub wake_on_lan: bool,
    /// Send important packets first.
    #[serde(default)]
    pub qos: bool,
    /// Needs power from the cable and gets none.
    #[serde(skip)]
    pub starved: bool,
}

/// Collects everything a device produces while handling one event.
#[derive(Default)]
pub struct Ctx {
    pub(crate) tls: std::sync::Arc<crate::tls::LabTls>,
    pub now: SimTime,
    /// Name of the device being processed (used for prompts / banners).
    pub dev_name: String,
    /// Carrier state of each port (enabled, cabled and link up). A bundle
    /// shows up as its first member.
    pub port_up: Vec<bool>,
    /// The same for every single cable.
    pub(crate) phys_up: Vec<bool>,
    /// Frames to send: (physical port, frame).
    pub out: Vec<(usize, EthernetFrame)>,
    /// Frames from the IP stack: (L3 interface index, frame).
    pub iface_out: Vec<(usize, EthernetFrame)>,
    /// Frames for the antenna.
    pub(crate) air: Vec<crate::wifi::Air>,
    pub(crate) psk: crate::wifi::PskCache,
    pub(crate) trace_cause: Option<u64>,
    pub(crate) iface_causes: Vec<(usize, Option<u64>)>,
    pub(crate) output_causes: Vec<(std::ops::Range<usize>, Option<u64>)>,
    pub logs: Vec<(Layer, String)>,
    /// What an administrator should hear of: (syslog severity, tag, text).
    pub(crate) notices: Vec<(u8, &'static str, String)>,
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
    /// Log something that is also worth a message to the administrator.
    pub(crate) fn notice(&mut self, severity: u8, tag: &'static str, text: impl Into<String>) {
        let text = text.into();
        self.logs.push((Layer::Sys, format!("%{tag}: {text}")));
        self.notices.push((severity, tag, text));
    }
}

impl Device {
    /// Commands about more than the IP stack.
    pub(crate) fn device_show(&self, words: &[&str], now: SimTime) -> Option<String> {
        match words[..] {
            ["show", "etherchannel" | "lacp" | "lag", ..] => Some(self.show_lag()),
            ["show", "wifi" | "wlan" | "wireless" | "ap", ..] | ["iwconfig" | "iw", ..] => Some(self.show_wifi(now)),
            ["show", "dot1x" | "port-security" | "guard" | "errdisable", ..] | ["show", "ip", "dhcp", "snooping", ..] => Some(self.show_guard(now)),
            ["show", "lldp" | "cdp", ..] => Some(self.show_lldp()),
            ["show", "ip", "igmp", "snooping", ..] => self.switch.as_ref().map(|s| s.show_snooping(&self.port_names())),
            ["show", "radius" | "aaa", ..] => self.ip.as_ref().map(|ip| ip.show_radius(now)),
            ["show", "spanning-tree", ..] => self.switch.as_ref().map(|s| s.show_stp(&self.port_names())),
            _ => None,
        }
    }

    pub fn new(id: DeviceId, dtype: DeviceType, name: String, pos: [f32; 2]) -> Self {
        let (n, _) = dtype.default_ports();
        let mut ports: Vec<Port> = (0..n)
            .map(|i| Port {
                name: dtype.port_name(i),
                mac: MacAddr::generate(id, i as u32 + 1),
                enabled: true,
                kind: PortKind::Cable,
                fault: None,
                link: None,
                count: Default::default(),
            })
            .collect();
        if dtype == DeviceType::VpnGateway {
            ports[..2].iter_mut().for_each(|p| p.kind = PortKind::Routed);
        }
        let radio = match dtype {
            DeviceType::Laptop => Some(1),
            DeviceType::Smartphone => Some(0),
            _ => None,
        };
        if let Some(r) = radio {
            ports[r].kind = PortKind::Radio;
        }
        let switch = dtype.has_switch().then(|| {
            let mut sw = Switch::new(n);
            sw.bridge_mac = MacAddr::generate(id, 0);
            if dtype == DeviceType::IpPhone {
                sw.stp.enabled = false;
                sw.guard.passes_eapol = true;
                sw.modes[0] = crate::switch::PortMode::Trunk { native: 1, allowed: vec![] };
            }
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
                DeviceType::VpnGateway => {
                    node.forwarding = true;
                    for (i, p) in ports[..2].iter().enumerate() {
                        node.ifaces.push(L3Iface::physical(&p.name, i, p.mac));
                    }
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
                DeviceType::LoadBalancer | DeviceType::Proxy | DeviceType::Waf | DeviceType::Swg => {
                    node.forwarding = dtype == DeviceType::LoadBalancer;
                    for (i, p) in ports.iter().enumerate() {
                        node.ifaces.push(L3Iface::physical(&p.name, i, p.mac));
                    }
                    node.services = Services { telnet: true, ..Default::default() };
                    node.proxy.enabled = matches!(dtype, DeviceType::Proxy | DeviceType::Swg);
                    node.swg.enabled = dtype == DeviceType::Swg;
                }
                DeviceType::Ips => {
                    let p = &ports[crate::ips::MONITOR];
                    node.ifaces.push(L3Iface::physical(&p.name, crate::ips::MONITOR, p.mac));
                    node.services = Services { telnet: true, ..Default::default() };
                }
                DeviceType::FileServer => {
                    node.ifaces.push(L3Iface::physical(&ports[0].name, 0, ports[0].mac));
                    node.services = Services { telnet: true, ftp: true, tftp: true, file_upload: true, ..Default::default() };
                }
                DeviceType::AccessPoint | DeviceType::WirelessController => {
                    let mut i = L3Iface::svi(1, MacAddr::generate(id, 0));
                    i.dhcp_client = dtype == DeviceType::AccessPoint;
                    node.ifaces.push(i);
                    node.capwap = true;
                    node.services = Services { telnet: true, ..Default::default() };
                }
                DeviceType::Switch => node.ifaces.push(L3Iface::svi(1, MacAddr::generate(id, 0))),
                DeviceType::IpPhone => {
                    let mut i = L3Iface::svi(1, MacAddr::generate(id, 0));
                    i.dhcp_client = true;
                    node.ifaces.push(i);
                    node.voice.phone = true;
                }
                DeviceType::Laptop | DeviceType::Smartphone => {
                    for (i, p) in ports.iter().enumerate() {
                        let mut x = L3Iface::physical(&p.name, i, p.mac);
                        x.dhcp_client = p.kind == PortKind::Radio;
                        node.ifaces.push(x);
                    }
                    node.services = Services { telnet: dtype == DeviceType::Laptop, ..Default::default() };
                }
                DeviceType::PrivateEndpoint => {
                    node.ifaces.push(L3Iface::physical(&ports[0].name, 0, ports[0].mac));
                    node.private_endpoint = Some(crate::bridge::PrivateEndpoint::default());
                }
                _ => {
                    node.ifaces.push(L3Iface::physical(&ports[0].name, 0, ports[0].mac));
                    node.services = Services { telnet: true, ..Default::default() };
                    node.radius.enabled = dtype == DeviceType::RadiusServer;
                    node.voice.pbx = dtype == DeviceType::Pbx;
                    match dtype {
                        DeviceType::DirectoryServer => {
                            (node.office.directory, node.office.domain) = (true, "corp.example".into());
                            (node.services.dns, node.dns_zones, node.dns_updates) = (true, vec!["corp.example".into()], true);
                        }
                        DeviceType::MailServer => (node.office.mail, node.office.mail_domain) = (true, "corp.example".into()),
                        DeviceType::IdentityProvider => {
                            (node.tenant.enabled, node.services.http, node.services.https) = (true, true, true);
                        }
                        DeviceType::Printer => node.office.printer = Some(Default::default()),
                        _ => {}
                    }
                    if dtype == DeviceType::MonitorServer {
                        (node.manage.syslog_server, node.manage.ntp_server) = (true, true);
                        node.manage.community = "public".into();
                    }
                }
            }
            node
        });
        Device { id, name, dtype, pos, ports, switch, ip, lags: vec![], mirror: None, ips: (dtype == DeviceType::Ips).then(Default::default),
            ap: (dtype == DeviceType::AccessPoint).then(Default::default),
            sta: radio.map(crate::wifi::Station::new),
            wlc: (dtype == DeviceType::WirelessController).then(Default::default),
            dot1x: None,
            lldp: crate::lldp::Lldp::new(dtype == DeviceType::IpPhone),
            power: Default::default(),
            off: false,
            wake_on_lan: false,
            starved: false,
            qos: dtype == DeviceType::IpPhone,
        }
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
        self.ports.push(Port { name: name.clone(), mac, enabled: true, kind: PortKind::Cable, fault: None, link: None, count: Default::default() });
        if let Some(sw) = &mut self.switch {
            sw.modes.push(Default::default());
            sw.stp.ports.push(Default::default());
        }
        if self.dtype.has_ip() && !self.dtype.has_switch() && self.ips.is_none() {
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
            self.ports.iter().map(|p| p.live() && p.link.is_some()).collect()
        }
    }

    /// Carrier for the switching engine: ports of the IP stack are not its own.
    fn switch_up(&self, ctx: &Ctx) -> Vec<bool> {
        let up = self.port_up(ctx);
        let mirror = self.mirror.as_ref().map(|m| m.to);
        let mine = |(i, p): (usize, &Port)| matches!(p.kind, PortKind::Cable | PortKind::Virtual) && Some(i) != mirror;
        up.into_iter().zip(self.ports.iter().enumerate()).map(|(u, p)| u && mine(p)).collect()
    }

    /// Turn a switch port into a routed port or back.
    pub fn set_routed(&mut self, port: usize, routed: bool) {
        let (Some(p), Some(ip), true) = (self.ports.get_mut(port), &mut self.ip, self.switch.is_some()) else { return };
        if !p.kind.cabled() || routed == (p.kind == PortKind::Routed) {
            return;
        }
        p.kind = if routed { PortKind::Routed } else { PortKind::Cable };
        ip.ifaces.retain(|i| i.port != Some(port));
        if routed {
            let at = ip.ifaces.iter().position(|i| i.port.is_some_and(|p| p > port)).unwrap_or(ip.ifaces.len());
            ip.ifaces.insert(at, L3Iface::physical(&p.name, port, p.mac));
        }
        ip.rt = Default::default(); // interface numbers changed
        if let Some(sw) = &mut self.switch {
            sw.mac_table.retain(|_, e| e.port != port);
        }
    }

    fn port_macs(&self) -> Vec<MacAddr> {
        self.ports.iter().map(|p| p.mac).collect()
    }

    pub fn port_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.ports.iter().map(|p| p.name.clone()).collect();
        for l in &self.lags {
            if let Some(n) = names.get_mut(l.lead()) {
                n.clone_from(&l.name);
            }
        }
        names
    }

    fn svis(&self) -> Vec<(u16, MacAddr)> {
        match (&self.switch, &self.ip) {
            (Some(_), Some(ip)) => ip
                .ifaces
                .iter()
                .filter(|i| i.port.is_none())
                .filter_map(|i| i.vlan.map(|v| (v, i)))
                .flat_map(|(v, i)| {
                    let vrrp = ip.virtual_ips().filter(|(g, _)| g.iface == i.name);
                    std::iter::once((v, i.mac)).chain(vrrp.map(move |(g, _)| (v, crate::vrrp::virtual_mac(g.vrid))))
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    /// A frame arrives on a physical port.
    pub fn receive(&mut self, ctx: &mut Ctx, port: usize, frame: EthernetFrame) {
        if matches!(frame.payload, EtherPayload::Wifi(_)) {
            self.wifi_receive(ctx, frame);
            return self.flush_ip(ctx);
        }
        let Some(p) = self.ports.get(port) else { return };
        if !p.live() {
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
        let mut frame = frame;
        if let Some(v) = self.switch.as_ref().and_then(|s| s.guard.port(port).dscp) {
            match &mut frame.payload {
                EtherPayload::Ipv4(p) => p.dscp = v,
                EtherPayload::Ipv6(p) => p.dscp = v,
                _ => {}
            }
        }
        if self.ips.is_some() {
            let Some(f) = self.ips_receive(ctx, port, frame) else { return self.flush_ip(ctx) };
            frame = f;
        }
        let Some(port) = self.lag_receive(ctx, port, &frame) else { return };
        if let Some(m) = &self.mirror {
            if m.to == port {
                return; // the monitor port only sends
            }
            if m.sources.contains(&port) {
                ctx.out.push((m.to, frame.clone()));
            }
        }
        if self.lldp_receive(ctx, port, &frame) || !self.guard_receive(ctx, port, &frame) {
            return self.flush_ip(ctx);
        }
        self.roamed_away(ctx, port, &frame);
        let names = self.port_names();
        let up = self.switch_up(ctx);
        let macs = self.port_macs();
        let svis = self.svis();
        let routed = self.ports[port].kind == PortKind::Routed;
        if let Some(sw) = self.switch.as_mut().filter(|_| !routed) {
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
        self.lag_tick(ctx);
        self.ips_tick(ctx.now);
        self.wifi_tick(ctx);
        self.guard_tick(ctx);
        self.lldp_tick(ctx);
        self.manage_tick(ctx);
        for (sink, line) in self.ip.as_mut().map_or(vec![], |ip| std::mem::take(&mut ip.rt.desk.shows)) {
            let text = self.device_show(&line.split(' ').collect::<Vec<_>>(), ctx.now).unwrap_or_default();
            self.ip.as_mut().unwrap().complete_command(ctx, sink, text);
        }
        let names = self.port_names();
        let up = self.switch_up(ctx);
        let macs = self.port_macs();
        if let Some(sw) = &mut self.switch {
            sw.tick(ctx, &PortView { names: &names, macs: &macs, up: &up });
        }
        if let Some(ip) = &mut self.ip {
            ip.tick(ctx);
        }
        self.flush_ip(ctx);
    }

    /// Forget everything that is not configuration.
    pub(crate) fn restart(&mut self) {
        for l in &mut self.lags {
            l.rt.clear();
        }
        for p in &mut self.ports {
            p.fault = None;
            p.count = Default::default();
        }
        self.lldp = crate::lldp::Lldp::new(self.lldp.enabled);
        if let Some(s) = &mut self.dot1x {
            s.reset();
        }
        if let Some(sw) = &mut self.switch {
            sw.mac_table.clear();
            sw.stp_rt = Default::default();
            sw.guard.rt = Default::default();
            sw.snooping = Default::default();
        }
        if let Some(a) = &mut self.ap {
            a.rt = Default::default();
        }
        if let Some(s) = &mut self.sta {
            s.rt = Default::default();
        }
        if let Some(w) = &mut self.wlc {
            w.rt = Default::default();
        }
        let Some(ip) = &mut self.ip else { return };
        ip.rt = Default::default();
        for g in &mut ip.vrrp {
            g.rt = Default::default();
        }
        ip.netfilter.reset_runtime();
        ip.linux.v6.reset_runtime();
        ip.linux.sets.reset_runtime();
        for i in &mut ip.ifaces {
            if i.dhcp_client {
                i.addr = None;
            }
            if i.slaac {
                i.addr6 = None;
            }
            if self.dtype == DeviceType::IpPhone {
                (i.vlan, i.name) = (Some(1), "Vlan1".into());
            }
        }
        ip.rt.restarted = true;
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
        let up = self.switch_up(ctx);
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
