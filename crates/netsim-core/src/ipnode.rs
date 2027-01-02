//! The IP stack shared by hosts, servers, routers, firewalls, L3 switches and
//! the Internet device: ARP, IPv4 forwarding, ICMP, UDP, TCP, DHCP, NAT, ACL.

use crate::acl::{flow_key, reverse, Acl, FlowKey};
use crate::addr::{Ipv4Cidr, MacAddr};
use crate::apps::{self, App, AppAction, CliState};
use crate::bridge::BridgeOut;
use crate::device::Ctx;
use crate::dhcp::{self, DhcpMessage};
use crate::ipv6::{Ipv6Cidr, Ipv6Runtime, StaticRoute6};
use crate::nat::{self, NatSide, NatTable, PortForward};
use crate::netfilter::{Hook, Linux, Netfilter, NfRuntime, PktType, Skb, Verdict};
use crate::netfilter::Way;
use crate::network::Layer;
use crate::packet::*;
use crate::resolver::AfterResolve;
use crate::tcp::{self, ConnKey, TcpConn, TcpEvent, TcpState};
use crate::terminal::{CommandSink, Terminal};
use crate::web::{WebConnection, WebRequest, HTTP_PORT, HTTPS_PORT};
use std::sync::Arc;
use crate::{SimTime, MS, SEC};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

const ARP_TIMEOUT: SimTime = 300 * SEC;
const ARP_RETRY: SimTime = SEC;
const ARP_GIVE_UP: SimTime = 3 * SEC;
const PING_TIMEOUT: SimTime = 2 * SEC;
const FLOW_TIMEOUT: SimTime = 300 * SEC;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct L3Iface {
    pub name: String,
    /// Physical port; None for an SVI (VLAN interface) of an L3 switch.
    pub port: Option<usize>,
    /// 802.1Q tag for a router sub-interface, or the VLAN of an SVI.
    pub vlan: Option<u16>,
    pub mac: MacAddr,
    pub addr: Option<Ipv4Cidr>,
    #[serde(default)]
    pub addr6: Option<Ipv6Cidr>,
    pub dhcp_client: bool,
    pub nat: NatSide,
    pub acl_in: Option<String>,
    pub acl_out: Option<String>,
    pub enabled: bool,
    /// OSPF runs on this interface.
    #[serde(default)]
    pub ospf: bool,
    /// RIP runs on this interface.
    #[serde(default)]
    pub rip: bool,
    #[serde(default = "default_ospf_cost")]
    pub ospf_cost: u16,
    /// OSPF area of this interface (0 = backbone).
    #[serde(default)]
    pub ospf_area: u32,
    /// DR election priority (0 = never DR/BDR).
    #[serde(default = "default_ospf_priority")]
    pub ospf_priority: u8,
    /// `ip ospf network point-to-point`: no DR/BDR election.
    #[serde(default)]
    pub ospf_p2p: bool,
    /// IP MTU of the interface (bytes, IP header included).
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Take the IPv6 address from router advertisements.
    #[serde(default)]
    pub slaac: bool,
    /// Announce our prefix to the hosts.
    #[serde(default)]
    pub ra: bool,
    /// DHCP servers to pass requests on to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dhcp_relay: Vec<Ipv4Addr>,
}

fn default_mtu() -> u16 {
    1500
}

fn default_ospf_priority() -> u8 {
    1
}

fn default_ospf_cost() -> u16 {
    10
}

impl L3Iface {
    pub fn physical(name: &str, port: usize, mac: MacAddr) -> Self {
        L3Iface {
            name: name.to_string(),
            port: Some(port),
            vlan: None,
            mac,
            addr: None,
            addr6: None,
            dhcp_client: false,
            nat: NatSide::None,
            acl_in: None,
            acl_out: None,
            enabled: true,
            ospf: false,
            rip: false,
            ospf_cost: 10,
            ospf_area: 0,
            ospf_priority: 1,
            ospf_p2p: false,
            mtu: 1500,
            slaac: false,
            ra: false,
            dhcp_relay: vec![],
        }
    }
    pub fn subif(parent: &str, port: usize, vlan: u16, mac: MacAddr) -> Self {
        let mut i = Self::physical(&format!("{parent}.{vlan}"), port, mac);
        i.vlan = Some(vlan);
        i
    }
    pub fn svi(vlan: u16, mac: MacAddr) -> Self {
        let mut i = Self::physical(&format!("Vlan{vlan}"), 0, mac);
        i.port = None;
        i.vlan = Some(vlan);
        i
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StaticRoute {
    pub dest: Ipv4Cidr,
    pub next_hop: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DhcpPool {
    /// Interface the clients are behind; empty: only for relayed requests.
    pub iface: String,
    /// Network of clients behind a relay agent.
    pub subnet: Option<Ipv4Cidr>,
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub lease_secs: u32,
    /// Fixed addresses: always the same one for a device.
    pub reserved: Vec<(MacAddr, Ipv4Addr)>,
    /// Not to be given out.
    pub excluded: Vec<Ipv4Addr>,
    /// Domain name (option 15).
    pub domain: String,
    /// Time server (option 42).
    pub ntp: Option<Ipv4Addr>,
    /// Server for phones (option 120) …
    pub sip: Option<Ipv4Addr>,
    /// … and for their settings or for network boot (option 66).
    pub tftp: String,
    /// Register the names of the clients in the DNS server.
    pub register_dns: bool,
}

impl Default for DhcpPool {
    fn default() -> Self {
        let none = Ipv4Addr::UNSPECIFIED;
        DhcpPool {
            iface: String::new(), subnet: None, start: none, end: none, gateway: None, dns: None, lease_secs: 86400,
            reserved: vec![], excluded: vec![], domain: String::new(), ntp: None, sip: None, tftp: String::new(), register_dns: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Services {
    pub echo: bool,
    pub http: bool,
    #[serde(default)]
    pub https: bool,
    #[serde(default)]
    pub https_names: Vec<String>,
    pub telnet: bool,
    #[serde(default)]
    pub http_message: String,
    /// FTP server (TCP 21) for the files of this device.
    #[serde(default)]
    pub ftp: bool,
    /// FTP logins "name:password"; empty: anybody.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ftp_users: Vec<String>,
    /// FTP and TFTP clients may store files.
    #[serde(default)]
    pub file_upload: bool,
    /// TFTP server (UDP 69) for the same files.
    #[serde(default)]
    pub tftp: bool,
    /// DNS server (UDP/TCP 53).
    #[serde(default)]
    pub dns: bool,
}

#[derive(Clone, Debug)]
pub struct ArpEntry {
    pub mac: MacAddr,
    pub iface: usize,
    pub updated: SimTime,
}

#[derive(Clone, Debug)]
struct Pending {
    iface: usize,
    next_hop: Ipv4Addr,
    pkt: Ipv4Packet,
    since: SimTime,
    forwarded: bool,
    cause: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
enum DhcpClientState {
    Selecting,
    Requesting { server: Ipv4Addr, offered: Ipv4Addr },
    Bound,
}

#[derive(Clone, Debug)]
struct DhcpClient {
    state: DhcpClientState,
    xid: u32,
    next_retry: SimTime,
}

#[derive(Clone, Debug)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub expires: SimTime,
    pub iface: usize,
}

#[derive(Clone, Debug)]
pub struct PingSession {
    pub id: u16,
    pub target: IpAddr,
    pub count: u16,
    pub sent: u16,
    pub received: u16,
    pub traceroute: bool,
    pub size: usize,
    pub df: bool,
    next_send: SimTime,
    outstanding: HashMap<u16, SimTime>,
    rtts: Vec<SimTime>,
    pub done: bool,
    notify: Option<CommandSink>,
    reached: bool,
}

#[derive(Default, Debug)]
pub struct IpRuntime {
    pub arp: HashMap<Ipv4Addr, ArpEntry>,
    pub(crate) ipv6: Ipv6Runtime,
    pub(crate) internet: crate::internet::InternetRuntime,
    tcp4_loopback: Vec<Ipv4Packet>,
    pending: Vec<Pending>,
    arp_requested: HashMap<(usize, Ipv4Addr), SimTime>,
    pub nat: NatTable,
    pub flows: HashMap<FlowKey, SimTime>,
    pub conns: HashMap<ConnKey, (TcpConn, App)>,
    pub pings: Vec<PingSession>,
    dhcp_clients: HashMap<usize, DhcpClient>,
    pub leases: HashMap<MacAddr, Lease>,
    ip_id: u16,
    next_ephemeral: u16,
    rng: u64,
    next_ping_id: u16,
    pub ospf: crate::ospf::OspfRuntime,
    pub rip: crate::rip::RipRuntime,
    pub bgp: crate::bgp::BgpRuntime,
    pub dns: crate::resolver::DnsRuntime,
    /// CLI sessions whose background command finished: print the prompt.
    pub(crate) cli_finish: Vec<CommandSink>,
    cli_lines: Vec<(ConnKey, String)>,
    pub terminal: Terminal,
    tls_config: Option<(Vec<String>, Arc<rustls::ServerConfig>)>,
    /// Connection tracking and the rest of netfilter's state.
    pub nf: NfRuntime,
    pub(crate) ftp: crate::ftp::FtpRuntime,
    pub lb: crate::lb::LbRuntime,
    pub proxy: crate::proxy::ProxyRuntime,
    pub security: crate::waf::SecurityRuntime,
    pub tunnel: crate::tunnel::TunnelRuntime,
    /// CAPWAP messages for the wireless part: (from, port, data).
    pub(crate) capwap: Vec<(Ipv4Addr, u16, Vec<u8>)>,
    pub radius: crate::radius::RadiusRuntime,
    /// Messages between access points: (from, data).
    pub(crate) ap_peers: Vec<(MacAddr, Vec<u8>)>,
    pub wg: crate::wg::WgRuntime,
    pub(crate) ipsec: crate::ipsec::IpsecRuntime,
    pub(crate) tftp: Vec<crate::tftp::Transfer>,
    pub(crate) scan: Option<crate::scan::Scan>,
    /// IPv4 reassembly buffers.
    /// Just switched on: ask for an address at the first tick.
    pub(crate) restarted: bool,
    pub(crate) frags: HashMap<crate::frag::FragKey, crate::frag::FragBuf>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct IpNode {
    pub ifaces: Vec<L3Iface>,
    pub routes: Vec<StaticRoute>,
    #[serde(default)]
    pub routes6: Vec<StaticRoute6>,
    pub forwarding: bool,
    pub services: Services,
    #[serde(default)]
    pub acls: Vec<Acl>,
    #[serde(default)]
    pub port_forwards: Vec<PortForward>,
    #[serde(default)]
    pub dhcp_pools: Vec<DhcpPool>,
    #[serde(default)]
    pub stateful_firewall: bool,
    #[serde(default)]
    pub bridge: Vec<crate::bridge::BridgeMapping>,
    /// Allow OS TCP/UDP connections for destinations outside the simulated routes.
    #[serde(default)]
    pub bridge_egress: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_endpoint: Option<crate::bridge::PrivateEndpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_private_endpoints: Vec<crate::bridge::BoundPrivateEndpoint>,
    #[serde(default)]
    pub ospf: crate::ospf::OspfConfig,
    #[serde(default)]
    pub rip: crate::rip::RipConfig,
    #[serde(default)]
    pub bgp: crate::bgp::BgpConfig,
    /// Virtual addresses shared with other routers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vrrp: Vec<crate::vrrp::VrrpGroup>,
    /// Load balancing and reverse proxy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lb: Vec<crate::lb::VirtualServer>,
    /// The device speaks CAPWAP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) capwap: bool,
    /// RADIUS server.
    #[serde(default, skip_serializing_if = "crate::radius::RadiusServer::is_default")]
    pub radius: crate::radius::RadiusServer,
    /// Forward proxy.
    #[serde(default, skip_serializing_if = "crate::proxy::ProxyConfig::is_default")]
    pub proxy: crate::proxy::ProxyConfig,
    /// Proxy this device's web client uses ("host:port").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_proxy: Option<String>,
    /// Addresses we accept but never announce (servers behind a DSR load
    /// balancer have its virtual address here).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loopback_ips: Vec<Ipv4Addr>,
    /// Tunnel interfaces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnels: Vec<crate::tunnel::Tunnel>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vxlans: Vec<crate::tunnel::Vxlan>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipsec: Vec<crate::ipsec::IpsecConn>,
    /// Resolver: DNS server this node asks.
    #[serde(default)]
    pub dns_server: Option<Ipv4Addr>,
    /// Zone data served when `services.dns` is on.
    #[serde(default)]
    pub dns_records: Vec<crate::resolver::DnsRecord>,
    /// Zones this server is authoritative for ("" or "." = the root).
    /// Empty: authoritative for the exact record names only.
    #[serde(default)]
    pub dns_zones: Vec<String>,
    /// IPv4 clients explicitly permitted to request a complete zone transfer.
    #[serde(default)]
    pub dns_transfer_clients: Vec<Ipv4Addr>,
    /// Sign configured authoritative zones for this simulation.
    #[serde(default)]
    pub dns_signing_seed: Option<String>,
    #[serde(default)]
    pub dns_trust_anchors: Vec<crate::resolver::DnsTrustAnchor>,
    /// Upstream server for names we are not authoritative for.
    #[serde(default)]
    pub dns_forwarder: Option<Ipv4Addr>,
    /// Root servers for iterative resolution (used without a forwarder).
    #[serde(default)]
    pub dns_root_hints: Vec<Ipv4Addr>,
    /// iptables rules.
    #[serde(default, skip_serializing_if = "Netfilter::is_empty")]
    pub netfilter: Netfilter,
    /// ip6tables, ipset, sysctl, policy routing, files.
    #[serde(default, skip_serializing_if = "Linux::is_default")]
    pub linux: Linux,
    #[serde(skip)]
    pub rt: IpRuntime,
}

/// Result of a route lookup.
#[derive(Clone, Debug)]
pub struct RouteHit {
    pub iface: usize,
    pub next_hop: Ipv4Addr,
    pub desc: String,
}

impl IpNode {
    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------

    pub(crate) fn rand(&mut self) -> u32 {
        if self.rt.rng == 0 {
            let m = self.ifaces.first().map(|i| i.mac.0).unwrap_or([7; 6]);
            self.rt.rng = u64::from_le_bytes([m[0], m[1], m[2], m[3], m[4], m[5], 0x5a, 0xa5]) | 1;
        }
        let mut x = self.rt.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rt.rng = x;
        (x >> 16) as u32
    }

    pub(crate) fn next_ip_id(&mut self) -> u16 {
        self.rt.ip_id = self.rt.ip_id.wrapping_add(1);
        self.rt.ip_id
    }

    pub(crate) fn ephemeral_port(&mut self) -> u16 {
        if self.rt.next_ephemeral < 49152 {
            self.rt.next_ephemeral = 49152 + (self.rand() % 1000) as u16;
        }
        let p = self.rt.next_ephemeral;
        self.rt.next_ephemeral = if p == u16::MAX { 49152 } else { p + 1 };
        p
    }

    pub fn iface_by_name(&self, name: &str) -> Option<usize> {
        self.ifaces.iter().position(|i| i.name == name)
    }

    pub fn default_gateway(&self) -> Option<Ipv4Addr> {
        self.routes.iter().find(|r| r.dest.prefix == 0).map(|r| r.next_hop)
    }

    pub fn set_default_gateway(&mut self, gw: Option<Ipv4Addr>) {
        self.routes.retain(|r| r.dest.prefix != 0);
        if let Some(gw) = gw {
            self.routes.insert(0, StaticRoute { dest: Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0), next_hop: gw });
        }
    }

    pub fn primary_ip(&self) -> Option<Ipv4Addr> {
        self.ifaces.iter().find_map(|i| i.addr.map(|a| a.addr))
    }

    pub(crate) fn is_my_ip(&self, ip: Ipv4Addr) -> bool {
        self.ifaces.iter().any(|i| i.enabled && i.addr.map(|a| a.addr) == Some(ip)) || self.extra_ips().any(|(_, x)| x == ip) || self.loopback_ips.contains(&ip)
    }

    /// Addresses we answer for besides those of the interfaces.
    pub(crate) fn extra_ips(&self) -> impl Iterator<Item = (usize, Ipv4Addr)> + '_ {
        let vrrp = self.virtual_ips().filter_map(|(g, ip)| Some((self.iface_by_name(&g.iface)?, ip)));
        // the address of a virtual server, unless VRRP decides who has it
        let lb = self.lb.iter().filter(|v| v.enabled && !v.vip.is_unspecified() && !self.vrrp.iter().any(|g| g.vip == v.vip));
        vrrp.chain(lb.filter_map(|v| {
            let on = self.ifaces.iter().position(|i| i.enabled && i.addr.is_some_and(|a| a.contains(v.vip) && a.addr != v.vip))?;
            Some((on, v.vip))
        }))
    }

    /// Should a packet of our own come straight back through `lo`?
    /// 127.0.0.0/8 is also how the lab reaches the real computer, through the
    /// Internet device: that stays so when nothing here listens on the port.
    fn is_here(&self, p: &Ipv4Packet) -> bool {
        self.is_my_ip(p.dst)
            || p.dst.is_loopback()
                && (p.src.is_loopback()
                    || nat::dst_port(p).filter(|_| p.payload.proto() != PROTO_ICMP)
                        .is_none_or(|d| self.listen_ports().contains(&(p.payload.proto(), d)))
                    || self.lookup(p.dst).is_none())
    }

    /// (protocol, port) of the running services.
    pub(crate) fn listen_ports(&self) -> Vec<(u8, u16)> {
        let s = &self.services;
        let tcp = [
            (s.echo, 7),
            (s.ftp, crate::ftp::FTP_PORT),
            (s.telnet, 23),
            (s.dns, 53),
            (s.http, HTTP_PORT),
            (s.https, HTTPS_PORT),
            (self.bgp.enabled, crate::bgp::BGP_PORT),
        ];
        let mut v: Vec<(u8, u16)> = tcp.into_iter().filter(|x| x.0).map(|x| (PROTO_TCP, x.1)).collect();
        v.extend([(s.echo, 7), (s.dns, 53), (s.tftp, 69)].into_iter().filter(|x| x.0).map(|x| (PROTO_UDP, x.1)));
        if self.radius.enabled {
            v.extend([(PROTO_UDP, crate::radius::AUTH_PORT), (PROTO_UDP, crate::radius::ACCT_PORT)]);
        }
        v.extend(self.rt.ftp.ports().map(|p| (PROTO_TCP, p)));
        v.extend(self.proxy_ports());
        if self.ipsec.iter().any(|c| c.enabled) {
            v.extend([(PROTO_UDP, crate::ipsec::IKE_PORT), (PROTO_UDP, crate::ipsec::NATT_PORT)]);
        }
        v.extend(self.tunnels.iter().filter_map(|t| match &t.kind {
            crate::tunnel::TunnelKind::WireGuard(w) => Some((PROTO_UDP, w.port)),
            _ => None,
        }));
        if !self.vxlans.is_empty() {
            v.push((PROTO_UDP, crate::tunnel::VXLAN_PORT));
        }
        v
    }

    fn is_broadcast_for(&self, ifx: usize, ip: Ipv4Addr) -> bool {
        ip == Ipv4Addr::BROADCAST
            || self.ifaces[ifx].addr.map(|a| a.prefix < 31 && a.broadcast() == ip).unwrap_or(false)
    }

    pub(crate) fn emit(&mut self, ctx: &mut Ctx, ifx: usize, dst: MacAddr, payload: EtherPayload) {
        self.emit_from(ctx, ifx, self.ifaces[ifx].mac, dst, payload);
    }

    pub(crate) fn emit_from(&mut self, ctx: &mut Ctx, ifx: usize, src: MacAddr, dst: MacAddr, payload: EtherPayload) {
        if self.tunnel_of(ifx).is_some() {
            return self.tunnel_send(ctx, ifx, payload);
        }
        ctx.iface_out.push((ifx, EthernetFrame { dst, src, vlan: None, payload }));
    }

    pub(crate) fn emit_deferred(&mut self, ctx: &mut Ctx, ifx: usize, dst: MacAddr, payload: EtherPayload, cause: Option<u64>) {
        if cause != ctx.trace_cause {
            ctx.iface_causes.push((ctx.iface_out.len(), cause));
        }
        self.emit(ctx, ifx, dst, payload);
    }

    // ------------------------------------------------------------------
    // routing
    // ------------------------------------------------------------------

    // ------------------------------------------------------------------
    // ingress
    // ------------------------------------------------------------------

    pub fn receive(&mut self, ctx: &mut Ctx, port: usize, frame: EthernetFrame) {
        let found = self
            .ifaces
            .iter()
            .position(|i| i.port == Some(port) && i.vlan == frame.vlan && i.enabled);
        match found {
            Some(ifx) => self.receive_on(ctx, ifx, frame),
            None => {
                let why = match frame.vlan {
                    Some(v) => format!("VLAN {v} のサブインターフェースがない"),
                    None => "このポートに有効なL3インターフェースがない".to_string(),
                };
                ctx.log(Layer::L2, format!("受信フレームを破棄: {why}"));
            }
        }
    }

    pub fn receive_svi(&mut self, ctx: &mut Ctx, vlan: u16, frame: EthernetFrame) {
        if let Some(ifx) =
            self.ifaces.iter().position(|i| i.port.is_none() && i.vlan == Some(vlan) && i.enabled)
        {
            self.receive_on(ctx, ifx, frame);
        }
    }

    fn receive_on(&mut self, ctx: &mut Ctx, ifx: usize, frame: EthernetFrame) {
        let my_mac = self.ifaces[ifx].mac;
        let ospf_mc = frame.dst == crate::ospf::ALL_SPF_MAC || frame.dst == crate::ospf::ALL_DR_MAC;
        if frame.dst == crate::stp::STP_MAC || frame.dst == crate::stp::PVST_MAC {
            return; // BPDUs are for bridges: a host NIC ignores them silently
        }
        if matches!(frame.payload, EtherPayload::Raw { ethertype: crate::guard::ETHERTYPE_LOOP | crate::guard::ETHERTYPE_EAPOL | crate::lldp::ETHERTYPE_LLDP, .. }) {
            return;
        }
        let rip_mc = frame.dst == crate::rip::RIP_MAC;
        if (ospf_mc && !(self.ospf.enabled && self.ifaces[ifx].ospf))
            || (rip_mc && !(self.rip.enabled && self.ifaces[ifx].rip))
        {
            return; // multicast we did not join: NIC filters it silently
        }
        if let EtherPayload::Ipv6(p) = frame.payload {
            if frame.dst == my_mac || p.accepts_multicast(frame.dst, self.ifaces[ifx].addr6, my_mac) {
                self.receive6(ctx, ifx, p, frame.src, PktType::of(frame.dst));
            }
            return;
        }
        let vrrp = self.vrrp_accepts(ifx, frame.dst);
        if frame.dst == crate::vrrp::VRRP_MAC && !vrrp {
            return;
        }
        if frame.dst != my_mac && !frame.dst.is_broadcast() && !ospf_mc && !rip_mc && !vrrp {
            ctx.log(
                Layer::L2,
                format!("宛先MAC {} は自分({})宛てではない → NICで破棄", frame.dst, my_mac),
            );
            return;
        }
        let pkttype = PktType::of(frame.dst);
        match frame.payload {
            EtherPayload::Ipv6(_) => unreachable!(),
            EtherPayload::Arp(a) => self.handle_arp(ctx, ifx, a),
            EtherPayload::Ipv4(p) => self.handle_ip(ctx, ifx, p, frame.src, pkttype),
            EtherPayload::Bpdu(_) => ctx.log(Layer::L2, "STP BPDU はスイッチ用 → ホスト/ルータは無視".to_string()),
            EtherPayload::Wifi(_) | EtherPayload::Raw { ethertype: crate::wifi::ETHERTYPE_UPDATE, .. } => {}
            EtherPayload::Raw { ethertype: crate::wifi::ETHERTYPE_AP, data } => {
                if self.capwap {
                    self.rt.ap_peers.push((frame.src, data));
                }
            }
            EtherPayload::Raw { ethertype, .. } => {
                ctx.log(Layer::L2, format!("未対応のEtherType 0x{ethertype:04x} → 破棄"))
            }
        }
    }

    fn handle_arp(&mut self, ctx: &mut Ctx, ifx: usize, a: ArpPacket) {
        let my = self.ifaces[ifx].addr;
        let extra = self.extra_ips().any(|x| x == (ifx, a.target_ip));
        let for_me = extra || my.map(|m| m.addr == a.target_ip).unwrap_or(false);
        let known = self.rt.arp.contains_key(&a.sender_ip);
        if (for_me || known) && !a.sender_ip.is_unspecified() {
            let prev = self.rt.arp.insert(a.sender_ip, ArpEntry { mac: a.sender_mac, iface: ifx, updated: ctx.now });
            if prev.map(|p| p.mac != a.sender_mac).unwrap_or(true) {
                ctx.log(Layer::L2, format!("ARPキャッシュ登録: {} = {}", a.sender_ip, a.sender_mac));
            }
        }
        if !for_me {
            if a.op == ArpOp::Request {
                ctx.log(Layer::L2, format!("ARP要求 ({} の問い合わせ) は自分宛てではない → 無視", a.target_ip));
            }
            return;
        }
        if a.op == ArpOp::Request {
            ctx.log(Layer::L2, format!("ARP要求を受信: {} は自分 → ARP応答を {} へ返送", a.target_ip, a.sender_mac));
            let reply = ArpPacket {
                op: ArpOp::Reply,
                sender_mac: self.vrrp_mac_for(ifx, a.target_ip).unwrap_or(self.ifaces[ifx].mac),
                sender_ip: a.target_ip,
                target_mac: a.sender_mac,
                target_ip: a.sender_ip,
            };
            self.emit(ctx, ifx, a.sender_mac, EtherPayload::Arp(reply));
        } else {
            ctx.log(Layer::L2, format!("ARP応答を受信: {} は {}", a.sender_ip, a.sender_mac));
        }
        self.flush_pending(ctx, a.sender_ip);
    }

    fn flush_pending(&mut self, ctx: &mut Ctx, ip: Ipv4Addr) {
        let Some(mac) = self.rt.arp.get(&ip).map(|e| e.mac) else { return };
        let (ready, rest): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.rt.pending).into_iter().partition(|p| p.next_hop == ip);
        self.rt.pending = rest;
        self.rt.arp_requested.retain(|(_, h), _| *h != ip);
        if !ready.is_empty() {
            ctx.log(Layer::L2, format!("ARP解決完了: 待機中の {} 個のパケットを {} へ送信", ready.len(), mac));
        }
        for p in ready {
            self.emit_deferred(ctx, p.iface, mac, EtherPayload::Ipv4(p.pkt), p.cause);
        }
    }

    fn acl_check(&mut self, ctx: &mut Ctx, ifx: usize, inbound: bool, p: &Ipv4Packet) -> bool {
        let (ok, text) = self.acl_verdict(&self.rt.flows, ifx, inbound, p);
        if let Some(t) = text {
            ctx.log(Layer::Acl, t);
        }
        ok
    }

    /// May the packet pass the interface's ACL, and why.
    pub(crate) fn acl_verdict(&self, flows: &HashMap<FlowKey, SimTime>, ifx: usize, inbound: bool, p: &Ipv4Packet) -> (bool, Option<String>) {
        let i = &self.ifaces[ifx];
        let Some(name) = (if inbound { &i.acl_in } else { &i.acl_out }) else { return (true, None) };
        let dir = if inbound { "in" } else { "out" };
        let ifname = &i.name;
        let Some(acl) = self.acls.iter().find(|a| a.name == *name) else { return (true, None) };
        let (ok, rule) = acl.evaluate(p);
        if ok {
            return (true, Some(format!("ACL {name} ({ifname} {dir}): 許可 [{rule}]")));
        }
        if self.stateful_firewall && flow_key(p).is_some_and(|k| flows.contains_key(&reverse(k))) {
            return (true, Some(format!("ステートフル検査: 確立済みセッションの戻り通信として許可 ({ifname} {dir})")));
        }
        (false, Some(format!("ACL {name} ({ifname} {dir}): 拒否 [{rule}] → 破棄")))
    }

    pub(crate) fn handle_ip(&mut self, ctx: &mut Ctx, ifx: usize, mut p: Ipv4Packet, from: MacAddr, pkttype: PktType) {
        if self.needs_reassembly(ifx, &p) {
            match self.reassemble(ctx, p) {
                Some(q) => p = q,
                None => return,
            }
        }
        // (what comes out of IPsec was let in with its outer packet)
        if self.rt.ipsec.inbound.is_none() && !self.acl_check(ctx, ifx, true, &p) {
            return;
        }
        let Some(p) = self.lb_input(ctx, ifx, p) else { return };
        // DHCP clients listen on a raw socket, in front of netfilter
        let dhcp = self.ifaces[ifx].dhcp_client && matches!(&p.payload, IpPayload::Udp(u) if u.dst_port == 68);
        let mut skb = if dhcp { Skb::bypass(p) } else { self.nf_received(ctx, ifx, from, pkttype, p) };
        // (127.0.0.0/8 itself is routed here: it leads to the real computer)
        let dst = skb.p.dst();
        if !self.nf_hook(ctx, Hook::Prerouting, &mut skb) {
            return;
        }
        let local_net = skb.p.dst().is_loopback() && skb.p.dst() != dst;
        if !dhcp && self.rp_filtered(ifx, skb.p.v4().src) {
            ctx.log(Layer::L3, format!("rp_filter: {} への経路は {} ではない → 破棄", skb.p.src(), self.ifaces[ifx].name));
            self.nf_end(ctx, &mut skb, Verdict::Drop);
            return;
        }
        if local_net && !self.route_localnet() {
            ctx.log(Layer::L3, "iptables で宛先が 127.0.0.0/8 に変わった → 破棄 (route_localnet が無効)");
            self.nf_end(ctx, &mut skb, Verdict::Drop);
            return;
        }
        if self.ifaces[ifx].nat == NatSide::Outside {
            self.nat_inbound(ctx, ifx, skb.p.v4_mut());
        }
        let p = skb.p.v4();
        if let Some(name) = self.ipsec_missing(p) {
            ctx.log(Layer::L3, format!("IPsec {name} で守るはずの通信が平文で届いた → 破棄"));
            self.nf_end(ctx, &mut skb, Verdict::Drop);
            return;
        }
        if p.dst.is_multicast() {
            if (p.dst == crate::ospf::ALL_SPF_ROUTERS || p.dst == crate::ospf::ALL_D_ROUTERS)
                && self.ospf.enabled
                && self.ifaces[ifx].ospf
                || p.dst == crate::rip::RIP_GROUP && self.rip.enabled && self.ifaces[ifx].rip
                || p.dst == crate::vrrp::VRRP_GROUP
            {
                self.nf_deliver(ctx, ifx, skb);
            }
            return; // multicast is never routed here
        }
        let ours = self.is_my_ip(p.dst) || self.is_broadcast_for(ifx, p.dst) || local_net;
        if ours || matches!(self.policy4(skb.mark, p.src, p.dst, skb.iif.as_deref()), Some(Way::Local)) {
            self.nf_deliver(ctx, ifx, skb);
            return;
        }
        // A DHCP client without address still needs its offers
        if self.ifaces[ifx].addr.is_none() && self.ifaces[ifx].dhcp_client {
            self.nf_deliver(ctx, ifx, skb);
            return;
        }
        if !self.forwarding {
            ctx.log(Layer::L3, format!("宛先 {} は自分ではなく、IP転送は無効 → 破棄", p.dst));
            self.nf_end(ctx, &mut skb, Verdict::Drop);
            return;
        }
        self.forward(ctx, ifx, skb);
    }

    /// INPUT, then the local sockets.
    fn nf_deliver(&mut self, ctx: &mut Ctx, ifx: usize, mut skb: Skb) {
        if self.nf_hook(ctx, Hook::Input, &mut skb) {
            self.nf_end(ctx, &mut skb, Verdict::Accept);
            self.socket_input(ctx, ifx, skb);
        }
    }

    fn socket_input(&mut self, ctx: &mut Ctx, ifx: usize, skb: Skb) {
        self.rt.nf.tproxy = skb.tproxy;
        self.local_deliver(ctx, ifx, skb.p.into_v4());
        self.rt.nf.tproxy = None;
    }

    /// ICMP error about a packet on its way through the tables.
    fn forward_error(&mut self, ctx: &mut Ctx, in_ifx: usize, skb: &mut Skb, kind: IcmpPacket) {
        self.nf_end(ctx, skb, Verdict::Drop);
        self.nf_attach(skb);
        self.send_icmp_error(ctx, in_ifx, skb.p.v4(), kind);
        self.rt.nf.attach = None;
    }

    fn forward(&mut self, ctx: &mut Ctx, in_ifx: usize, mut skb: Skb) {
        let (mark, iif) = (skb.mark, skb.iif.clone());
        let p = skb.p.v4_mut();
        if p.ttl <= 1 {
            ctx.log(Layer::L3, format!("TTL={} で期限切れ → ICMP Time Exceeded を {} へ返送", p.ttl, p.src));
            self.forward_error(ctx, in_ifx, &mut skb, IcmpPacket::TimeExceeded { original: vec![] });
            return;
        }
        let Some(hit) = self.route4(mark, p.src, p.dst, iif.as_deref()) else {
            if self.internet_egress(ctx, p) {
                self.nf_end(ctx, &mut skb, Verdict::Accept);
                return;
            }
            ctx.log(Layer::L3, format!("宛先 {} へのルートなし → ICMP Network Unreachable", p.dst));
            self.forward_error(ctx, in_ifx, &mut skb, IcmpPacket::DestUnreachable { code: 0, original: vec![], mtu: 0 });
            return;
        };
        p.ttl -= 1;
        ctx.log(
            Layer::L3,
            format!(
                "ルーティング: {} → [{}] 出力 {} / ネクストホップ {} / TTL {}→{}",
                p.dst,
                hit.desc,
                self.ifaces[hit.iface].name,
                hit.next_hop,
                p.ttl + 1,
                p.ttl
            ),
        );
        let protect = self.ipsec_out(skb.p.v4());
        if !skb.off {
            skb.oif = Some(self.ifaces[hit.iface].name.clone());
            skb.sec_out.clone_from(&protect);
        }
        if !self.nf_hook(ctx, Hook::Forward, &mut skb) {
            return;
        }
        if self.ifaces[hit.iface].nat == NatSide::Outside && self.ifaces[in_ifx].nat != NatSide::Outside && protect.is_none() {
            self.nat_outbound(ctx, hit.iface, skb.p.v4_mut());
        }
        if !self.acl_check(ctx, hit.iface, false, skb.p.v4()) {
            return;
        }
        if self.stateful_firewall {
            if let Some(k) = flow_key(skb.p.v4()) {
                self.rt.flows.insert(k, ctx.now);
            }
        }
        if !self.nf_hook(ctx, Hook::Postrouting, &mut skb) {
            return;
        }
        self.nf_end(ctx, &mut skb, Verdict::Accept);
        // "fragmentation needed" belongs to this connection
        self.nf_attach(&skb);
        self.output(ctx, hit.iface, hit.next_hop, skb.p.into_v4(), true);
        self.rt.nf.attach = None;
    }

    /// Hand a packet to L2: resolve the next hop with ARP and encapsulate.
    pub(crate) fn output(&mut self, ctx: &mut Ctx, ifx: usize, next_hop: Ipv4Addr, p: Ipv4Packet, forwarded: bool) {
        for f in self.fit_mtu(ctx, ifx, p, forwarded) {
            match self.ipsec_out(&f) {
                Some(s) => self.ipsec_send(ctx, s.conn, f),
                None => self.output_one(ctx, ifx, next_hop, f, forwarded),
            }
        }
    }

    fn output_one(&mut self, ctx: &mut Ctx, ifx: usize, next_hop: Ipv4Addr, p: Ipv4Packet, forwarded: bool) {
        if self.tunnel_of(ifx).is_some() || self.is_broadcast_for(ifx, p.dst) {
            self.emit(ctx, ifx, MacAddr::BROADCAST, EtherPayload::Ipv4(p));
            return;
        }
        if let Some(e) = self.rt.arp.get(&next_hop) {
            let mac = e.mac;
            ctx.log(Layer::L2, format!("カプセル化: 宛先MAC {mac} (ARPキャッシュ: {next_hop})"));
            self.emit(ctx, ifx, mac, EtherPayload::Ipv4(p));
            return;
        }
        if self.rt.pending.len() > 200 {
            ctx.log(Layer::L2, "ARP待ちキューが満杯 → 破棄");
            return;
        }
        self.rt.pending.push(Pending { iface: ifx, next_hop, pkt: p, since: ctx.now, forwarded, cause: ctx.trace_cause });
        let key = (ifx, next_hop);
        if !self.rt.arp_requested.contains_key(&key) {
            self.send_arp_request(ctx, ifx, next_hop);
        } else {
            ctx.log(Layer::L2, format!("{next_hop} のARP解決待ち → キューに追加"));
        }
    }

    fn send_arp_request(&mut self, ctx: &mut Ctx, ifx: usize, target: Ipv4Addr) {
        let Some(my) = self.ifaces[ifx].addr else { return };
        self.rt.arp_requested.insert((ifx, target), ctx.now);
        ctx.log(
            Layer::L2,
            format!("ARPキャッシュに {target} がない → ARP要求をブロードキャスト ({})", self.ifaces[ifx].name),
        );
        let a = ArpPacket {
            op: ArpOp::Request,
            sender_mac: self.ifaces[ifx].mac,
            sender_ip: my.addr,
            target_mac: MacAddr::ZERO,
            target_ip: target,
        };
        self.emit(ctx, ifx, MacAddr::BROADCAST, EtherPayload::Arp(a));
    }

    /// Originate an IP packet from this node.
    pub fn send_ip(&mut self, ctx: &mut Ctx, mut p: Ipv4Packet) -> bool {
        p.id = self.next_ip_id();
        let mut skb = self.nf_skb(ctx, p);
        self.nf_take_attached(&mut skb);
        skb.local = true;
        if self.is_here(skb.p.v4()) {
            let p = skb.p.v4_mut();
            if p.src.is_unspecified() {
                p.src = p.dst;
            }
            skb.oif = Some("lo".into());
            if !self.nf_hook(ctx, Hook::Output, &mut skb) {
                return false;
            }
            if self.is_here(skb.p.v4()) {
                return self.loop_back(ctx, skb);
            }
            return self.send_routed(ctx, skb, true);
        }
        self.send_routed(ctx, skb, false)
    }

    /// Back into our own stack through `lo`.
    fn loop_back(&mut self, ctx: &mut Ctx, mut skb: Skb) -> bool {
        if self.ifaces.is_empty() {
            return false;
        }
        let dst = skb.p.v4().dst;
        ctx.log(Layer::L3, format!("宛先 {dst} は自分自身 → ループバック"));
        skb.oif = Some("lo".into());
        if !self.nf_hook(ctx, Hook::Postrouting, &mut skb) {
            return false;
        }
        (skb.iif, skb.oif) = (Some("lo".into()), None);
        if !self.nf_hook(ctx, Hook::Prerouting, &mut skb) || !self.nf_hook(ctx, Hook::Input, &mut skb) {
            return false;
        }
        self.nf_end(ctx, &mut skb, Verdict::Accept);
        let ifx = self.ifaces.iter().position(|i| i.addr.map(|a| a.addr) == Some(dst)).unwrap_or(0);
        self.socket_input(ctx, ifx, skb);
        true
    }

    /// `filtered`: OUTPUT has already seen it.
    fn send_routed(&mut self, ctx: &mut Ctx, mut skb: Skb, filtered: bool) -> bool {
        let mut p = skb.p.v4().clone();
        let Some(hit) = self.route4(skb.mark, p.src, p.dst, None) else {
            ctx.log(Layer::L3, format!("宛先 {} へのルートがない (デフォルトゲートウェイ未設定?) → 送信不可", p.dst));
            return false;
        };
        if p.src.is_unspecified() {
            p.src = self.ifaces[hit.iface].addr.map(|a| a.addr).unwrap_or(Ipv4Addr::UNSPECIFIED);
        }
        if !skb.off {
            skb.sec_out = self.ipsec_out(&p);
        }
        skb.p = p.into();
        skb.oif = Some(self.ifaces[hit.iface].name.clone());
        let mut hit = hit;
        if !filtered {
            if skb.before.contains("0.0.0.0") {
                skb.before = crate::netfilter::engine::describe(&skb.p);
            }
            let before = (skb.p.dst(), skb.mark);
            if !self.nf_hook(ctx, Hook::Output, &mut skb) {
                return false;
            }
            if (skb.p.dst(), skb.mark) != before || skb.p.dst().is_loopback() {
                // the destination or the mark changed: route again
                if self.is_here(skb.p.v4()) {
                    return self.loop_back(ctx, skb);
                }
                let p = skb.p.v4();
                let Some(h) = self.route4(skb.mark, p.src, p.dst, None) else {
                    ctx.log(Layer::L3, format!("宛先 {} へのルートがない → 送信不可", p.dst));
                    self.nf_end(ctx, &mut skb, Verdict::Drop);
                    return false;
                };
                skb.oif = Some(self.ifaces[h.iface].name.clone());
                hit = h;
            }
        }
        if !self.nf_hook(ctx, Hook::Postrouting, &mut skb) {
            return false;
        }
        self.nf_end(ctx, &mut skb, Verdict::Accept);
        let mut p = skb.p.into_v4();
        if self.ifaces[hit.iface].nat == NatSide::Outside && !self.is_my_ip(p.src) {
            self.nat_outbound(ctx, hit.iface, &mut p);
        }
        ctx.log(
            Layer::L3,
            format!("送信: {} → {} [{}] 出力 {}", p.src, p.dst, hit.desc, self.ifaces[hit.iface].name),
        );
        if !self.acl_check(ctx, hit.iface, false, &p) {
            return false;
        }
        if self.stateful_firewall {
            if let Some(k) = flow_key(&p) {
                self.rt.flows.insert(k, ctx.now);
            }
        }
        self.output(ctx, hit.iface, hit.next_hop, p, false);
        true
    }

    pub(crate) fn send_icmp_error(&mut self, ctx: &mut Ctx, in_ifx: usize, orig: &Ipv4Packet, kind: IcmpPacket) {
        if matches!(
            orig.payload,
            IpPayload::Icmp(IcmpPacket::DestUnreachable { .. } | IcmpPacket::TimeExceeded { .. })
        ) {
            return; // never send errors about errors
        }
        if orig.src.is_unspecified() || orig.dst == Ipv4Addr::BROADCAST {
            return;
        }
        let bytes = orig.encode();
        let original = bytes[..bytes.len().min(28)].to_vec();
        let icmp = match kind {
            IcmpPacket::TimeExceeded { .. } => IcmpPacket::TimeExceeded { original },
            IcmpPacket::DestUnreachable { code, mtu, .. } => IcmpPacket::DestUnreachable { code, original, mtu },
            other => other,
        };
        let src = self.ifaces[in_ifx].addr.map(|a| a.addr).unwrap_or(Ipv4Addr::UNSPECIFIED);
        let p = Ipv4Packet::new(src, orig.src, IpPayload::Icmp(icmp));
        self.send_ip(ctx, p);
    }

    // ------------------------------------------------------------------
    // NAT
    // ------------------------------------------------------------------

    fn nat_inbound(&mut self, ctx: &mut Ctx, ifx: usize, p: &mut Ipv4Packet) {
        let Some(outside) = self.ifaces[ifx].addr else { return };
        if let Some(text) = nat::inbound(outside.addr, &self.port_forwards, &mut self.rt.nat, p, ctx.now) {
            ctx.log(Layer::Nat, text);
        }
    }

    fn nat_outbound(&mut self, ctx: &mut Ctx, out_ifx: usize, p: &mut Ipv4Packet) {
        let Some(outside) = self.ifaces[out_ifx].addr else { return };
        if let Some(text) = nat::outbound(outside.addr, &self.port_forwards, &mut self.rt.nat, p, ctx.now) {
            ctx.log(Layer::Nat, text);
        }
    }

    // ------------------------------------------------------------------
    // local delivery
    // ------------------------------------------------------------------

    pub(crate) fn local_deliver(&mut self, ctx: &mut Ctx, ifx: usize, p: Ipv4Packet) {
        let bcast = self.is_broadcast_for(ifx, p.dst);
        if !bcast && self.private_endpoint_input(ctx, &p) {
            return;
        }
        match &p.payload {
            IpPayload::Icmp(icmp) => match icmp {
                IcmpPacket::EchoRequest { id, seq, data } => {
                    ctx.log(Layer::L3, format!("ICMP Echo要求を受信 ({}) → Echo応答を返送", p.src));
                    let src = if bcast || p.dst.is_multicast() {
                        self.ifaces[ifx].addr.map(|a| a.addr).unwrap_or(Ipv4Addr::UNSPECIFIED)
                    } else {
                        p.dst
                    };
                    let r = Ipv4Packet::new(
                        src,
                        p.src,
                        IpPayload::Icmp(IcmpPacket::EchoReply { id: *id, seq: *seq, data: data.clone() }),
                    );
                    self.send_ip(ctx, r);
                }
                IcmpPacket::EchoReply { id, seq, .. } => {
                    let (id, seq) = (*id, *seq);
                    self.ping_reply(ctx, p.src, id, seq, p.ttl, false);
                }
                IcmpPacket::TimeExceeded { original } | IcmpPacket::DestUnreachable { original, .. } => {
                    let what = match icmp {
                        IcmpPacket::TimeExceeded { .. } => "TTL超過".to_string(),
                        IcmpPacket::DestUnreachable { code, .. } => unreach_name(*code).to_string(),
                        _ => unreachable!(),
                    };
                    let what = match icmp {
                        IcmpPacket::DestUnreachable { code: 4, mtu, .. } => format!("{what} (ネクストホップMTU {mtu})"),
                        _ => what,
                    };
                    ctx.log(Layer::L3, format!("ICMPエラー受信 from {}: {what}", p.src));
                    if let IcmpPacket::DestUnreachable { code: 4, mtu, .. } = icmp {
                        if original.len() >= 24 && original[9] == PROTO_TCP {
                            let a = Ipv4Addr::new(original[12], original[13], original[14], original[15]);
                            let b = Ipv4Addr::new(original[16], original[17], original[18], original[19]);
                            let sp = u16::from_be_bytes([original[20], original[21]]);
                            let dp = u16::from_be_bytes([original[22], original[23]]);
                            self.tcp_path_mtu(ctx, (a.into(), sp, b.into(), dp), *mtu as usize);
                        }
                    }
                    if original.len() >= 24 && original[9] == PROTO_TCP && matches!(icmp, IcmpPacket::DestUnreachable { code, .. } if *code != 4) {
                        let ip = |i: usize| Ipv4Addr::new(original[i], original[i + 1], original[i + 2], original[i + 3]);
                        let w = |i: usize| u16::from_be_bytes([original[i], original[i + 1]]);
                        self.tcp_unreachable(ctx, (ip(12).into(), w(20), ip(16).into(), w(22)), &what);
                    }
                    if original.len() >= 24 && original[9] == PROTO_UDP && matches!(icmp, IcmpPacket::DestUnreachable { code, .. } if *code != 4) {
                        self.tftp_refused(ctx, u16::from_be_bytes([original[20], original[21]]), &what);
                    }
                    if original.len() >= 28 && original[9] == PROTO_ICMP {
                        let id = u16::from_be_bytes([original[24], original[25]]);
                        let seq = u16::from_be_bytes([original[26], original[27]]);
                        let te = matches!(icmp, IcmpPacket::TimeExceeded { .. });
                        self.ping_error(ctx, p.src, id, seq, te, &what);
                    }
                }
            },
            IpPayload::Udp(u) => {
                if !bcast && (self.internet_udp_reply(ctx, &p, u) || self.udp_probe_reply(ctx, p.src.into(), u)) {
                    return;
                }
                if u.dst_port == 68 || u.dst_port == 67 {
                    if let Some(m) = DhcpMessage::decode(&u.payload) {
                        if u.dst_port == 68 {
                            self.dhcp_client_input(ctx, ifx, m);
                        } else {
                            self.dhcp_server_input(ctx, ifx, m);
                        }
                    }
                    return;
                }
                if self.rip_input(ctx, ifx, &p, u) {
                    return;
                }
                if !bcast && (self.tftp_input(ctx, &p, u) || self.ipsec_udp(ctx, ifx, &p, u) || self.wg_input(ctx, &p, u) || self.vxlan_input(ctx, &p, u) || self.capwap_input(&p, u) || self.radius_input(ctx, &p, u)) {
                    return;
                }
                if !bcast && self.dns_udp_input(ctx, &p, u) {
                    return;
                }
                if self.rt.nf.tproxy.unwrap_or(u.dst_port) == 7 && self.services.echo {
                    ctx.log(Layer::L4, format!("UDP Echo: {} bytes を返送", u.payload.len()));
                    let r = Ipv4Packet::new(
                        p.dst,
                        p.src,
                        IpPayload::Udp(UdpDatagram { src_port: u.dst_port, dst_port: u.src_port, payload: u.payload.clone() }),
                    );
                    self.send_ip(ctx, r);
                    return;
                }
                if !bcast {
                    ctx.log(Layer::L4, format!("UDPポート {} は待ち受けていない → ICMP Port Unreachable", u.dst_port));
                    self.send_icmp_error(ctx, ifx, &p, IcmpPacket::DestUnreachable { code: 3, original: vec![], mtu: 0 });
                }
            }
            IpPayload::Tcp(_) => {
                if !bcast {
                    self.tcp_input(ctx, p);
                }
            }
            IpPayload::Ospf(o) => {
                if self.ospf.enabled && self.ifaces[ifx].ospf {
                    self.ospf_input(ctx, ifx, p.src, p.dst, o.clone());
                } else {
                    ctx.log(Layer::L3, "OSPFが無効なインターフェース → 破棄".to_string());
                }
            }
            IpPayload::Fragment(_) => {
                ctx.log(Layer::L3, "再構築されていないフラグメント → 破棄".to_string());
            }
            IpPayload::Raw { proto: crate::vrrp::PROTO_VRRP, data } => self.vrrp_input(ctx, ifx, &p, data),
            IpPayload::Raw { proto: crate::ipsec::PROTO_ESP, data } if !self.ipsec.is_empty() => self.esp_input(ctx, ifx, &p, data, None),
            IpPayload::Raw { proto, data } if self.tunnel_input(ctx, &p, *proto, data) => {}
            IpPayload::Raw { proto, .. } => {
                ctx.log(Layer::L3, format!("未対応プロトコル {proto} → 破棄"));
            }
        }
    }

    // ------------------------------------------------------------------
    // TCP
    // ------------------------------------------------------------------

    fn listening(&mut self, ctx: &mut Ctx, port: u16) -> Option<App> {
        match port {
            53 if self.services.dns => Some(App::DnsServer { rx: vec![] }),
            7 if self.services.echo => Some(App::Echo),
            HTTP_PORT if self.services.http => self.accept_web(ctx, false),
            HTTPS_PORT if self.services.https => self.accept_web(ctx, true),
            crate::ftp::FTP_PORT if self.services.ftp => Some(App::Ftp(Default::default())),
            23 if self.services.telnet => Some(App::Cli(CliState::default())),
            _ => None,
        }
    }

    fn accept_web(&mut self, ctx: &mut Ctx, https: bool) -> Option<App> {
        let result = if https {
            self.web_server_config(ctx).and_then(|config| WebConnection::server(Some(config), ctx.now))
        } else {
            WebConnection::server(None, ctx.now)
        };
        match result {
            Ok(web) => Some(App::Web(Box::new(web))),
            Err(e) => {
                ctx.log(Layer::App, format!("HTTPSサーバ: {e}"));
                None
            }
        }
    }

    fn web_server_config(&mut self, ctx: &Ctx) -> Result<Arc<rustls::ServerConfig>, String> {
        let mut names = self.services.https_names.clone();
        for iface in self.ifaces.iter().filter(|i| i.enabled) {
            names.extend(iface.addr.map(|a| a.addr.to_string()));
            names.extend(iface.addr6.map(|a| a.addr.to_string()));
        }
        names.sort_unstable();
        names.dedup();
        if let Some((_, config)) = self.rt.tls_config.as_ref().filter(|(old, _)| *old == names) {
            return Ok(config.clone());
        }
        let config = ctx.tls.server_config(names.clone())?;
        self.rt.tls_config = Some((names, config.clone()));
        Ok(config)
    }

    pub(crate) fn send_tcp(&mut self, ctx: &mut Ctx, key: ConnKey, seg: TcpSegment) {
        match (key.0, key.2) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mut p = Ipv4Packet::new(a, b, IpPayload::Tcp(seg));
                p.df = true; // Path MTU Discovery
                if self.is_here(&p) {
                    self.rt.tcp4_loopback.push(p);
                } else {
                    self.send_ip(ctx, p);
                }
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => self.send_tcp6(ctx, a, b, seg),
            _ => {}
        }
    }

    /// MSS we announce for a connection: outgoing interface MTU - 40.
    pub(crate) fn tcp_mss(&self, dst: IpAddr) -> usize {
        let mtu = match dst {
            IpAddr::V4(d) => self.lookup(d).map(|h| self.ifaces[h.iface].mtu as usize),
            IpAddr::V6(d) => self.lookup6(d).map(|h| self.ifaces[h.iface].mtu as usize),
        };
        let hdr = if dst.is_ipv6() { 60 } else { 40 };
        mtu.unwrap_or(1500).saturating_sub(hdr).clamp(200, tcp::MSS)
    }

    /// ICMP "fragmentation needed" for one of our connections: lower the MSS
    /// and resend what is in flight (RFC 1191).
    pub(crate) fn tcp_path_mtu(&mut self, ctx: &mut Ctx, key: ConnKey, mtu: usize) {
        let hdr = if key.0.is_ipv6() { 60 } else { 40 };
        let Some((c, _)) = self.rt.conns.get_mut(&key) else { return };
        let old = c.mss;
        if c.reduce_mss(mtu.saturating_sub(hdr).max(68)) {
            ctx.log(
                Layer::L4,
                format!(
                    "Path MTU Discovery: 経路MTU {mtu} → TCP {}:{} の MSS を {old} から {} に下げて再送",
                    key.2, key.3, c.mss
                ),
            );
            self.poll_conn(ctx, key);
        }
    }

    fn tcp_input(&mut self, ctx: &mut Ctx, p: Ipv4Packet) {
        let IpPayload::Tcp(seg) = p.payload else { return };
        let key: ConnKey = (p.dst.into(), seg.dst_port, p.src.into(), seg.src_port);
        self.tcp_segment_in(ctx, key, seg);
    }

    pub(crate) fn tcp_segment_in(&mut self, ctx: &mut Ctx, key: ConnKey, seg: TcpSegment) {
        if let Some((mut conn, app)) = self.rt.conns.remove(&key) {
            let (segs, evs) = conn.on_segment(&seg, ctx.now);
            for s in segs {
                self.send_tcp(ctx, key, s);
            }
            self.after_tcp(ctx, conn, app, evs);
            return;
        }
        if seg.flags.has(TcpFlags::SYN) && !seg.flags.has(TcpFlags::ACK) {
            let port = self.rt.nf.tproxy.unwrap_or(seg.dst_port);
            let app = if let Some(data) = self.ftp_accept(ctx, port) {
                Some(data)
            } else if port == crate::bgp::BGP_PORT {
                self.bgp_accept(ctx, key.2)
            } else if let Some(front) = self.proxy_accept(ctx, key, port) {
                Some(front)
            } else {
                self.listening(ctx, port)
            };
            if let Some(app) = app {
                let iss = self.rand();
                let mss = self.tcp_mss(key.2);
                let (conn, synack) = TcpConn::accept(key, iss, &seg, ctx.now, mss);
                ctx.log(
                    Layer::L4,
                    format!(
                        "TCP SYN受信 {}:{} (MSS {}) → ポート {} は LISTEN → SYN+ACK (MSS {mss}) を返送 (3ウェイハンドシェイク)",
                        key.2,
                        seg.src_port,
                        seg.mss.map(|m| m.to_string()).unwrap_or("-".into()),
                        seg.dst_port
                    ),
                );
                self.rt.conns.insert(key, (conn, app));
                self.send_tcp(ctx, key, synack);
                return;
            }
        }
        if let Some(rst) = tcp::reset_for(&seg) {
            ctx.log(Layer::L4, format!("TCPポート {} に該当する接続/待受なし → RST を返送", seg.dst_port));
            self.send_tcp(ctx, key, rst);
        }
    }

    /// Process TCP events, run the application, transmit, and store the conn.
    fn after_tcp(&mut self, ctx: &mut Ctx, mut conn: TcpConn, mut app: App, evs: Vec<TcpEvent>) {
        let key = conn.key;
        let expired = matches!(&app, App::Web(web) if web.timed_out(ctx.now))
            || matches!(&app, App::TcpProbe { output: Some(_), started } if ctx.now.saturating_sub(*started) >= 10 * SEC)
            || matches!(&app, App::FtpClient(c) if c.timed_out(ctx.now))
            || matches!(&app, App::ProxyFront(f) if f.timed_out(ctx.now))
            || matches!(&app, App::ProxyBack(b) if b.timed_out(ctx.now))
            || matches!(&app, App::LbProbe(p) if p.timed_out(ctx.now))
            || matches!(&app, App::Scan { started, done: false } if ctx.now.saturating_sub(*started) >= Self::SCAN_WAIT);
        if expired {
            self.tcp_app_finished(ctx, &mut app, key, Some("タイムアウト"));
            self.send_tcp(ctx, key, conn.rst());
            return;
        }
        let mut actions = Vec::new();
        for ev in evs {
            match ev {
                TcpEvent::StateChange(a, b) => ctx.log(
                    Layer::L4,
                    format!("TCP {}:{} ⇄ {}:{} 状態 {} → {}", key.0, key.1, key.2, key.3, a.name(), b.name()),
                ),
                TcpEvent::Info(t) => ctx.log(Layer::L4, format!("TCP {}:{} → {}:{} {t}", key.0, key.1, key.2, key.3)),
                TcpEvent::Opened => actions.extend(self.app_open(ctx, key, &mut app)),
                TcpEvent::Data(d) => actions.extend(self.app_data(ctx, key, &mut app, &d)),
                TcpEvent::PeerClosed => actions.extend(self.app_peer_closed(ctx, key, &mut app)),
                TcpEvent::Reset | TcpEvent::Closed => {
                    if let App::Bgp { peer, .. } = &app {
                        self.bgp_conn_down(ctx, key, *peer);
                    }
                    let error = matches!(ev, TcpEvent::Reset).then_some("TCP 接続が拒否またはリセットされました");
                    self.tcp_app_finished(ctx, &mut app, key, error);
                }
            }
        }
        for a in actions {
            match a {
                AppAction::Write(d) => conn.write(&d),
                AppAction::Close => conn.close(),
                AppAction::Log(s) => ctx.log(Layer::App, s),
                AppAction::Command(_) => {}
            }
        }
        let (segs, evs2) = conn.poll(ctx.now);
        for s in segs {
            self.send_tcp(ctx, key, s);
        }
        for ev in evs2 {
            match ev {
                TcpEvent::StateChange(a, b) => ctx.log(
                    Layer::L4,
                    format!("TCP {}:{} ⇄ {}:{} 状態 {} → {}", key.0, key.1, key.2, key.3, a.name(), b.name()),
                ),
                TcpEvent::Info(t) => ctx.log(Layer::L4, format!("TCP {}:{} → {}:{} {t}", key.0, key.1, key.2, key.3)),
                TcpEvent::Closed | TcpEvent::Reset => self.tcp_app_finished(ctx, &mut app, key, Some("TCP 接続が終了しました")),
                _ => {}
            }
        }
        if !conn.is_closed() {
            self.rt.conns.insert(key, (conn, app));
        }
    }

    fn app_open(&mut self, ctx: &mut Ctx, key: ConnKey, app: &mut App) -> Vec<AppAction> {
        match app {
            App::Ftp(_) => vec![AppAction::Write(b"220 yy-network FTP server ready.\r\n".to_vec())],
            App::FtpData(d) => self.ftp_data_open(ctx, key, d),
            App::ProxyBack(b) => self.proxy_back_open(ctx, b),
            App::LbProbe(p) => {
                let out = p.open();
                if matches!(out[..], [AppAction::Close]) {
                    self.lb_probe_done(ctx, p, None);
                }
                out
            }
            App::Scan { started, done } => {
                *done = true;
                self.scan_result(ctx, key, *started, None);
                vec![AppAction::Close]
            }
            App::DnsClient { query, .. } => vec![AppAction::Write(query.tcp_frame().unwrap_or_default())],
            App::Cli(_) => {
                ctx.log(Layer::App, format!("Telnet セッション開始 from {}:{}", key.2, key.3));
                let mut v = apps::TELNET_GREETING.to_vec();
                v.extend_from_slice(
                    format!(
                        "\r\n*** yy-network 仮想デバイス {} ***\r\n'help' でコマンド一覧を表示します。\r\n\r\n{}> ",
                        ctx.dev_name, ctx.dev_name
                    )
                    .as_bytes(),
                );
                vec![AppAction::Write(v)]
            }
            App::Web(web) => match web.open(ctx, key) {
                Ok(actions) => actions,
                Err(e) => {
                    self.report_web_finished(ctx, web, Some(&e));
                    vec![AppAction::Close]
                }
            },
            App::TcpProbe { output, .. } => {
                if let Some(sink) = output.take() {
                    self.complete_command(ctx, sink, format!("{}:{} TCP 接続成功", key.2, key.3));
                }
                vec![AppAction::Close]
            },
            App::Bgp { peer, .. } => self.bgp_on_open(ctx, key, *peer),
            App::Bridge { conn_id, .. } => {
                vec![AppAction::Log(format!("外部接続 #{conn_id}: 仮想TCP接続 {}:{} → {}:{} 確立", key.0, key.1, key.2, key.3))]
            }
            _ => vec![],
        }
    }

    fn app_data(&mut self, ctx: &mut Ctx, key: ConnKey, app: &mut App, d: &[u8]) -> Vec<AppAction> {
        match app {
            App::Ftp(s) => self.ftp_server(ctx, key, s, d),
            App::FtpClient(c) => self.ftp_client(ctx, key, c, d),
            App::ProxyFront(f) => self.proxy_front_data(ctx, key, f, d),
            App::ProxyBack(b) => self.proxy_back_data(ctx, key, b, d),
            App::LbProbe(p) => {
                self.lb_probe_data(p, d);
                vec![]
            }
            App::FtpData(x) => {
                x.data.extend_from_slice(d);
                vec![]
            }
            App::DnsServer { rx } => self.dns_tcp_server(ctx, key, rx, d),
            App::DnsClient { rx, query, transaction, transfer } =>
                self.dns_tcp_client(ctx, rx, query, *transaction, transfer, d),
            App::Bgp { peer, rx } => self.bgp_on_data(ctx, key, *peer, rx, d),
            App::Echo => vec![
                AppAction::Log(format!("Echoサーバ: {} bytes を受信 → そのまま返送", d.len())),
                AppAction::Write(d.to_vec()),
            ],
            App::Web(web) => match web.data(ctx, key, d, &self.services.http_message) {
                Ok(actions) => actions,
                Err(e) => {
                    self.report_web_finished(ctx, web, Some(&e));
                    web.close()
                }
            },
            App::TcpProbe { .. } | App::Scan { .. } => vec![],
            App::Cli(st) => {
                let (echo, lines) = st.feed(d);
                let mut v = vec![];
                if !echo.is_empty() {
                    v.push(AppAction::Write(echo));
                }
                for line in lines {
                    if st.busy {
                        continue;
                    }
                    ctx.log(Layer::App, format!("Telnetコマンド: {line}"));
                    let (out, close, busy) = self.cli_exec(ctx, key, &line);
                    v.push(AppAction::Write(out.replace('\n', "\r\n").into_bytes()));
                    if close {
                        v.push(AppAction::Close);
                        break;
                    }
                    if busy {
                        st.busy = true;
                    } else if self.in_heredoc(CommandSink::Telnet(key)) {
                        v.push(AppAction::Write(b"> ".to_vec()));
                    } else {
                        v.push(AppAction::Write(format!("{}> ", ctx.dev_name).into_bytes()));
                    }
                }
                v
            }
            App::Bridge { conn_id, .. } => {
                ctx.bridge_out.push(BridgeOut::Data { conn_id: *conn_id, data: d.to_vec() });
                vec![]
            }

        }
    }

    fn app_peer_closed(&mut self, ctx: &mut Ctx, key: ConnKey, app: &mut App) -> Vec<AppAction> {
        match app {
            App::Bgp { peer, .. } => {
                self.bgp_conn_down(ctx, key, *peer);
                vec![AppAction::Close]
            }
            App::Bridge { conn_id, .. } => {
                ctx.bridge_out.push(BridgeOut::ShutdownWrite { conn_id: *conn_id });
                vec![]
            }
            App::Web(web) => {
                self.report_web_finished(ctx, web, None);
                web.close()
            }
            App::FtpData(d) => {
                self.ftp_data_done(ctx, d, None);
                vec![AppAction::Close]
            }
            App::ProxyFront(f) => self.proxy_front_closed(ctx, f),
            App::ProxyBack(_) | App::LbProbe(_) => {
                self.tcp_app_finished(ctx, app, key, None);
                vec![AppAction::Close]
            }
            App::TcpProbe { .. } => {
                self.tcp_app_finished(ctx, app, key, Some("相手が接続を切断しました"));
                vec![AppAction::Close]
            }
            _ => vec![AppAction::Close],
        }
    }

    // ------------------------------------------------------------------
    // CLI
    // ------------------------------------------------------------------

    /// Execute a console command. Returns (output, close, busy).
    pub fn cli_exec(&mut self, ctx: &mut Ctx, key: ConnKey, line: &str) -> (String, bool, bool) {
        self.exec_command(ctx, CommandSink::Telnet(key), line)
    }

    pub(crate) fn exec_command(&mut self, ctx: &mut Ctx, sink: CommandSink, line: &str) -> (String, bool, bool) {
        if let Some(mut output) = self.nf_command(ctx, sink, line) {
            if !output.is_empty() && !output.ends_with('\n') {
                output.push('\n');
            }
            return (output, false, false);
        }
        self.exec_words(ctx, sink, line)
    }

    pub(crate) fn exec_words(&mut self, ctx: &mut Ctx, sink: CommandSink, line: &str) -> (String, bool, bool) {
        let words: Vec<&str> = line.split_whitespace().collect();
        if let Some((mut output, busy)) = self.linux_command(ctx, sink, &words) {
            if !output.is_empty() && !output.ends_with('\n') {
                output.push('\n');
            }
            return (output, false, busy);
        }
        let now = ctx.now;
        let out = match words.as_slice() {
            [] => String::new(),
            ["help"] | ["?"] if sink == CommandSink::Terminal => crate::terminal::HELP.into(),
            ["help"] | ["?"] => "コマンド:\n  show ip interface | show ip route | show arp | show nat\n  show tcp | show dhcp | show acl | show dns\n  show ipv6 interface | show ipv6 route | show ipv6 neighbors\n  show ip ospf neighbor | show ip ospf database | show ip ospf interface\n  show ip rip | show ip bgp | show ip bgp summary\n  ping <IP|名前> [回数] [-l サイズ] [-f (DF)]\n  traceroute <IP|名前>\n  nslookup [-type=MX] <名前|IP> / dig <名前> [種別]\n  exit\n".into(),
            ["exit"] | ["quit"] | ["logout"] => return ("切断します。\n".into(), true, false),
            ["show", "ip", "int", ..] | ["show", "ip", "interface", ..] | ["show", "interfaces"] | ["ipconfig"] | ["ip", "a"] => {
                self.show_interfaces()
            }
            ["show", "ipv6", "interface"] => self.show_interfaces(),
            ["show", "ipv6", "route"] => self.show_routes6(),
            ["show", "ipv6", "neighbors"] => self.show_neighbors6(now),
            ["show", "ip", "route"] | ["show", "route"] | ["route"] => self.show_routes(),
            ["show", "arp"] | ["arp", ..] | ["show", "ip", "arp"] => self.show_arp(now),
            ["show", "nat"] | ["show", "ip", "nat", ..] => self.show_nat(now),
            ["show", "tcp"] | ["netstat"] => self.show_tcp(),
            ["show", "dhcp"] => self.show_dhcp(now),
            ["show", "acl"] | ["show", "access-lists"] => self.show_acl(),
            ["show", "lb" | "loadbalancer" | "slb", ..] => self.show_lb(),
            ["show", "proxy", ..] => self.show_proxy(),
            ["show", "tunnel" | "tunnels" | "vxlan", ..] => self.show_tunnels(),
            ["show", "ipsec" | "ike" | "crypto", ..] | ["ipsec", "status" | "statusall"] => self.show_ipsec(ctx.now),
            ["wg"] | ["wg", "show", ..] | ["show", "wg" | "wireguard", ..] => self.show_wg(ctx.now),
            ["show", "alerts" | "waf" | "ips", ..] => self.show_alerts(),
            ["show", "vrrp", ..] | ["show", "standby", ..] => self.show_vrrp(),
            ["show", "dns"] | ["show", "hosts"] => self.show_dns(now),
            ["show", "ip", "rip", ..] => self.show_rip(now),
            ["show", "ip", "bgp", "sum", ..] | ["show", "ip", "bgp", "summary", ..] | ["show", "bgp", "summary"] => self.show_bgp_summary(now),
            ["show", "ip", "bgp", ..] | ["show", "bgp"] => self.show_bgp(),
            ["show", "ip", "ospf", "nei", ..] | ["show", "ip", "ospf", "neighbor", ..] => self.show_ospf_neighbors(now),
            ["show", "ip", "ospf", "data", ..] | ["show", "ip", "ospf", "database", ..] => self.show_ospf_database(now),
            ["show", "ip", "ospf", "int", ..] | ["show", "ip", "ospf", "interface", ..] | ["show", "ip", "ospf"] => {
                self.show_ospf_interfaces()
            }
            ["ping", args @ ..] => {
                let (mut count, mut size, mut df, mut target) = (4u16, 32usize, false, None);
                let mut family = None;
                let mut it = args.iter().peekable();
                while let Some(a) = it.next() {
                    match *a {
                        "-4" => family = Some(false),
                        "-6" => family = Some(true),
                        "-n" if it.peek().is_some_and(|c| c.parse::<u16>().is_ok()) => {
                            count = it.next().and_then(|c| c.parse().ok()).unwrap_or(4);
                        }
                        "-n" => {}
                        "-c" => count = it.next().and_then(|c| c.parse().ok()).unwrap_or(4),
                        "-l" | "-s" | "size" => size = it.next().and_then(|c| c.parse().ok()).unwrap_or(32),
                        "-f" | "df-bit" => df = true,
                        x if target.is_none() => target = Some(x),
                        x => count = x.parse().unwrap_or(4),
                    }
                }
                let Some(target) = target else { return ("使い方: ping <IP|名前> [回数] [-l サイズ] [-f]\n".into(), false, false) };
                let count = count.clamp(1, 100);
                let size = size.min(65000);
                let head = self.run_target(ctx, target, AfterResolve::Ping { count, size, df, family, notify: Some(sink) });
                return (head, false, true);
            }
            ["traceroute" | "tracert" | "trace", target] => {
                let head = self.run_target(ctx, target, AfterResolve::Trace { notify: Some(sink) });
                return (head, false, true);
            }
            ["nslookup" | "host" | "dig", ..] => {
                let mut qtype = crate::dns::TYPE_A;
                let mut target = None;
                for a in &words[1..] {
                    if let Some(t) = a.strip_prefix("-type=").or_else(|| a.strip_prefix("-q=")).or_else(|| a.strip_prefix("-t=")) {
                        match crate::dns::type_from_name(t) {
                            Some(q) => qtype = q,
                            None => return (format!("不明なレコード種別: {t}\n"), false, false),
                        }
                    } else if let (Some(_), Some(q)) = (target, crate::dns::type_from_name(a)) {
                        qtype = q;
                    } else {
                        target = Some(*a);
                    }
                }
                let Some(target) = target else { return ("使い方: nslookup [-type=A|AAAA|MX|NS|CNAME|PTR|TXT] <名前|IP>\n".into(), false, false) };
                if target.parse::<IpAddr>().is_ok() {
                    qtype = crate::dns::TYPE_PTR;
                }
                let head = self.run_target(ctx, target, AfterResolve::Lookup { notify: Some(sink), qtype });
                return (head, false, true);
            }
            _ => format!("不明なコマンド: {line}  ('help' で一覧)\n"),
        };
        (out, false, false)
    }

    // ------------------------------------------------------------------
    // ping / traceroute
    // ------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn start_ping(
        &mut self,
        ctx: &mut Ctx,
        target: impl Into<IpAddr>,
        count: u16,
        size: usize,
        df: bool,
        traceroute: bool,
        notify: Option<CommandSink>,
    ) -> String {
        let target = target.into();
        let df = df && target.is_ipv4();
        self.rt.next_ping_id = self.rt.next_ping_id.wrapping_add(1).max(1);
        let id = (self.rt.next_ping_id as u32 * 97 + (self.rand() & 0xff)) as u16;
        let head = if traceroute {
            format!("traceroute {target} (最大30ホップ)\n")
        } else {
            format!("ping {target}: {size} bytes x {count}{}\n", if df { " (DF=1 分割禁止)" } else { "" })
        };
        ctx.log(Layer::App, head.trim_end().to_string());
        self.rt.pings.push(PingSession {
            id,
            target,
            count,
            sent: 0,
            received: 0,
            traceroute,
            size,
            df,
            next_send: ctx.now,
            outstanding: HashMap::new(),
            rtts: vec![],
            done: false,
            notify,
            reached: false,
        });
        self.run_pings(ctx);
        head
    }

    pub(crate) fn ping_line(&mut self, ctx: &mut Ctx, notify: Option<CommandSink>, line: String) {
        ctx.log(Layer::App, line.clone());
        match notify {
            Some(CommandSink::Telnet(key)) => {
                let clean: String = line.chars().filter(|c| !c.is_control() || matches!(c, '\n' | '\t')).collect();
                let text = format!("{}\r\n", clean.replace('\n', "\r\n"));
                if let Some((c, _)) = self.rt.conns.get_mut(&key) {
                    c.write(text.as_bytes());
                } else {
                    self.rt.cli_lines.push((key, text));
                }
            }
            Some(CommandSink::Terminal) => self.rt.terminal.push(&line),
            None => {}
        }
    }

    pub(crate) fn ping_reply(&mut self, ctx: &mut Ctx, from: impl Into<IpAddr>, id: u16, seq: u16, ttl: u8, _err: bool) {
        let from = from.into();
        let Some(i) = self.rt.pings.iter().position(|s| s.id == id && s.target == from && !s.done) else {
            ctx.log(Layer::L3, format!("ICMP Echo応答 from {from} (対応するpingなし)"));
            return;
        };
        let s = &mut self.rt.pings[i];
        let Some(t0) = s.outstanding.remove(&seq) else { return };
        let rtt = ctx.now - t0;
        s.received += 1;
        s.rtts.push(rtt);
        let notify = s.notify;
        let line = if s.traceroute {
            s.reached = true;
            s.next_send = ctx.now;
            format!("{:>3}  {from}  {:.3} ms  (到達)", seq, rtt as f64 / MS as f64)
        } else {
            format!("{from} からの応答: seq={seq} TTL={ttl} 時間={:.3} ms", rtt as f64 / MS as f64)
        };
        self.ping_line(ctx, notify, line);
    }

    pub(crate) fn ping_error(&mut self, ctx: &mut Ctx, from: impl Into<IpAddr>, id: u16, seq: u16, time_exceeded: bool, what: &str) {
        let from = from.into();
        let Some(i) = self.rt.pings.iter().position(|s| s.id == id && s.target.is_ipv4() == from.is_ipv4() && !s.done) else { return };
        let s = &mut self.rt.pings[i];
        let Some(t0) = s.outstanding.remove(&seq) else { return };
        let rtt = ctx.now - t0;
        let notify = s.notify;
        let line = if s.traceroute && time_exceeded {
            s.next_send = ctx.now;
            format!("{:>3}  {from}  {:.3} ms", seq, rtt as f64 / MS as f64)
        } else {
            if s.traceroute {
                s.reached = true;
                s.next_send = ctx.now;
            }
            format!("{from} からの応答: {what}")
        };
        self.ping_line(ctx, notify, line);
    }

    fn run_pings(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        let mut i = 0;
        while i < self.rt.pings.len() {
            if self.rt.pings[i].done {
                i += 1;
                continue;
            }
            // timeouts
            let timed_out: Vec<u16> = self.rt.pings[i]
                .outstanding
                .iter()
                .filter(|(_, t)| now.saturating_sub(**t) >= PING_TIMEOUT)
                .map(|(s, _)| *s)
                .collect();
            for seq in timed_out {
                let s = &mut self.rt.pings[i];
                s.outstanding.remove(&seq);
                let notify = s.notify;
                let line = if s.traceroute {
                    s.next_send = now;
                    format!("{seq:>3}  *  (タイムアウト)")
                } else {
                    format!("seq={seq}: 要求がタイムアウトしました")
                };
                self.ping_line(ctx, notify, line);
            }
            let s = &self.rt.pings[i];
            let can_send = if s.traceroute {
                !s.reached && s.outstanding.is_empty() && s.sent < s.count && now >= s.next_send
            } else {
                s.sent < s.count && now >= s.next_send
            };
            if can_send {
                let s = &mut self.rt.pings[i];
                s.sent += 1;
                let seq = s.sent;
                let (id, target, tr, size, df) = (s.id, s.target, s.traceroute, s.size, s.df);
                s.outstanding.insert(seq, now);
                s.next_send = if tr { now + PING_TIMEOUT } else { now + SEC };
                let data = (0..size).map(|i| b'a' + (i % 23) as u8).collect();
                let sent = match target {
                    IpAddr::V4(target) => {
                        let mut p = Ipv4Packet::new(Ipv4Addr::UNSPECIFIED, target,
                            IpPayload::Icmp(IcmpPacket::EchoRequest { id, seq, data }));
                        p.df = df;
                        if tr {
                            p.ttl = seq as u8;
                        }
                        self.send_ip(ctx, p)
                    }
                    IpAddr::V6(target) => self.send_ping6(ctx, target, id, seq, if tr { seq as u8 } else { 64 }, data),
                };
                if !sent {
                    let s = &mut self.rt.pings[i];
                    s.outstanding.remove(&seq);
                    let notify = s.notify;
                    self.ping_line(ctx, notify, format!("seq={seq}: 送信失敗"));
                }
            }
            let s = &self.rt.pings[i];
            let finished = s.outstanding.is_empty() && (s.sent >= s.count || (s.traceroute && s.reached));
            if finished {
                let s = &mut self.rt.pings[i];
                s.done = true;
                let notify = s.notify;
                let summary = if s.traceroute {
                    "traceroute 完了".to_string()
                } else {
                    let loss = 100 - (s.received as u32 * 100 / s.sent.max(1) as u32);
                    let avg = if s.rtts.is_empty() {
                        String::new()
                    } else {
                        let a = s.rtts.iter().sum::<u64>() / s.rtts.len() as u64;
                        format!(", 平均RTT {:.3} ms", a as f64 / MS as f64)
                    };
                    format!(
                        "--- {} の ping 統計: 送信 {}, 受信 {}, 損失 {}%{} ---",
                        s.target, s.sent, s.received, loss, avg
                    )
                };
                self.ping_line(ctx, notify, summary);
                self.finish_cli_later(notify);
            }
            i += 1;
        }
        self.rt.pings.retain(|s| !s.done);
    }

    // ------------------------------------------------------------------
    // TCP clients (GUI / bridge)
    // ------------------------------------------------------------------

    pub(crate) fn open_conn(&mut self, ctx: &mut Ctx, dst: impl Into<IpAddr>, dport: u16, app: App) -> Option<ConnKey> {
        let dst = dst.into();
        let src = match dst {
            IpAddr::V4(d) if self.is_my_ip(d) => Some(dst),
            IpAddr::V4(d) if d.is_loopback() && (self.listen_ports().contains(&(PROTO_TCP, dport)) || self.lookup(d).is_none()) => Some(dst),
            IpAddr::V4(d) => self.lookup(d).and_then(|h| self.ifaces[h.iface].addr).map(|a| a.addr.into()),
            IpAddr::V6(d) => self.source6(d).map(IpAddr::V6),
        };
        let Some(src) = src else {
            ctx.log(Layer::L3, format!("宛先 {dst} へのルートがない → TCP接続不可"));
            return None;
        };
        let sport = self.ephemeral_port();
        Some(self.connect_from(ctx, (src, sport), (dst, dport), app))
    }

    pub(crate) fn connect_from(&mut self, ctx: &mut Ctx, (src, sport): (IpAddr, u16), (dst, dport): (IpAddr, u16), app: App) -> ConnKey {
        let key: ConnKey = (src, sport, dst, dport);
        let iss = self.rand();
        let mss = self.tcp_mss(key.2);
        let (conn, syn) = TcpConn::connect(key, iss, ctx.now, mss);
        ctx.log(Layer::L4, format!("TCP接続開始 {src}:{sport} → {dst}:{dport} (SYN送信, 状態 SYN_SENT)"));
        self.rt.conns.insert(key, (conn, app));
        self.send_tcp(ctx, key, syn);
        key
    }

    pub fn http_get(&mut self, ctx: &mut Ctx, dst: impl Into<IpAddr>, port: u16, path: &str) {
        let dst = dst.into();
        self.open_web(ctx, dst, WebRequest {
            host: dst.to_string(), port, path: path.into(), ..Default::default()
        }, None);
    }

    pub(crate) fn open_web(&mut self, ctx: &mut Ctx, dst: IpAddr, request: WebRequest, sink: Option<CommandSink>) {
        let protocol = request.protocol();
        let port = request.connect_to().1;
        let result = WebConnection::client(ctx, request, sink).and_then(|web| {
            self.open_conn(ctx, dst, port, App::Web(Box::new(web))).ok_or_else(|| "宛先への経路がありません".into())
        });
        if let Err(e) = result {
            let message = format!("{protocol}: {e}");
            if let Some(sink) = sink {
                self.complete_command(ctx, sink, message);
            } else {
                ctx.log(Layer::App, message);
            }
        }
    }

    pub(crate) fn open_probe(&mut self, ctx: &mut Ctx, dst: IpAddr, port: u16, sink: Option<CommandSink>) {
        if self.open_conn(ctx, dst, port, App::TcpProbe { output: sink, started: ctx.now }).is_none() {
            self.ping_line(ctx, sink, format!("{dst}:{port}: 宛先への経路がありません"));
            self.finish_cli_later(sink);
        }
    }

    fn report_web_finished(&mut self, ctx: &mut Ctx, web: &mut WebConnection, error: Option<&str>) {
        if let Some((sink, output)) = web.finish(ctx, error) {
            self.complete_command(ctx, sink, output);
        }
    }

    fn tcp_app_finished(&mut self, ctx: &mut Ctx, app: &mut App, key: ConnKey, error: Option<&str>) {
        match app {
            App::Bridge { conn_id, .. } => ctx.bridge_out.push(BridgeOut::Close { conn_id: *conn_id }),
            App::Web(web) => self.report_web_finished(ctx, web, error),
            App::FtpData(d) => self.ftp_data_done(ctx, d, error),
            App::FtpClient(c) => self.ftp_finish(ctx, c, error.unwrap_or("制御接続が終了しました")),
            App::Ftp(_) => self.rt.ftp.forget(key),
            App::ProxyFront(f) => {
                self.proxy_front_closed(ctx, f);
            }
            App::ProxyBack(b) => self.proxy_back_done(ctx, b, error),
            App::LbProbe(p) => self.lb_probe_done(ctx, p, error),
            App::Scan { started, done } => {
                if !std::mem::replace(done, true) {
                    self.scan_result(ctx, key, *started, Some(error.unwrap_or("")));
                }
            }
            App::TcpProbe { output, .. } => {
                if let Some(sink) = output.take() {
                    let why = error.unwrap_or("TCP 接続が終了しました");
                    self.complete_command(ctx, sink, format!("{}:{} {why}", key.2, key.3));
                }
            }
            _ => {}
        }
    }

    /// The network refused a connection we are opening.
    pub(crate) fn tcp_refused(&mut self, ctx: &mut Ctx, key: ConnKey, why: &str) {
        let Some((_, mut app)) = self.rt.conns.remove(&key) else { return };
        ctx.log(Layer::L4, format!("TCP {}:{} への接続は拒否された: {why}", key.2, key.3));
        if let App::Bgp { peer, .. } = &app {
            self.bgp_conn_down(ctx, key, *peer);
        }
        self.tcp_app_finished(ctx, &mut app, key, Some(&format!("接続できません: {why}")));
    }

    pub(crate) fn complete_command(&mut self, ctx: &mut Ctx, sink: CommandSink, output: String) {
        self.ping_line(ctx, Some(sink), output);
        self.finish_cli_later(Some(sink));
    }

    pub fn bridge_open(&mut self, ctx: &mut Ctx, conn_id: u64, dst: Ipv4Addr, port: u16, peer: &str) {
        ctx.log(Layer::App, format!("外部接続 #{conn_id} を受付: 実クライアント {peer} → 仮想 {dst}:{port}"));
        if self.open_conn(ctx, dst, port, App::Bridge { conn_id, outbound: false }).is_none() {
            ctx.bridge_out.push(BridgeOut::Close { conn_id });
        }
    }

    fn find_bridge_conn(&self, conn_id: u64) -> Option<ConnKey> {
        self.rt.conns.iter().find_map(|(k, (_, a))| match a {
            App::Bridge { conn_id: c, .. } if *c == conn_id => Some(*k),
            _ => None,
        })
    }

    pub fn bridge_data(&mut self, ctx: &mut Ctx, conn_id: u64, data: &[u8]) {
        if let Some(k) = self.find_bridge_conn(conn_id) {
            if let Some((c, _)) = self.rt.conns.get_mut(&k) {
                c.write(data);
            }
            self.poll_conn(ctx, k);
        } else {
            ctx.bridge_out.push(BridgeOut::Close { conn_id });
        }
    }

    pub fn bridge_close(&mut self, ctx: &mut Ctx, conn_id: u64) {
        if let Some(k) = self.find_bridge_conn(conn_id) {
            ctx.log(Layer::App, format!("外部接続 #{conn_id}: 実クライアントが切断 → 仮想TCPをクローズ"));
            if let Some((c, _)) = self.rt.conns.get_mut(&k) {
                c.close();
            }
            self.poll_conn(ctx, k);
        }
    }

    pub(crate) fn poll_conn(&mut self, ctx: &mut Ctx, key: ConnKey) {
        if let Some((conn, app)) = self.rt.conns.remove(&key) {
            self.after_tcp(ctx, conn, app, vec![]);
        }
    }

    // ------------------------------------------------------------------
    // DHCP
    // ------------------------------------------------------------------

    /// Start asking for an address unless that is already going on.
    pub(crate) fn dhcp_ensure(&mut self, ctx: &mut Ctx) {
        let i = self.ifaces.iter().position(|i| i.dhcp_client && i.addr.is_none());
        if let Some(i) = i.filter(|i| !self.rt.dhcp_clients.contains_key(i)) {
            self.dhcp_start(ctx, i);
        }
    }

    pub fn dhcp_start(&mut self, ctx: &mut Ctx, ifx: usize) {
        if ifx >= self.ifaces.len() {
            return;
        }
        self.ifaces[ifx].dhcp_client = true;
        self.ifaces[ifx].addr = None;
        let xid = self.rand();
        self.rt.dhcp_clients.insert(ifx, DhcpClient { state: DhcpClientState::Selecting, xid, next_retry: ctx.now + 4 * SEC });
        ctx.log(Layer::App, format!("DHCP: {} でアドレス取得を開始 → DHCPDISCOVER をブロードキャスト", self.ifaces[ifx].name));
        let m = DhcpMessage::new(1, dhcp::DISCOVER, xid, self.ifaces[ifx].mac);
        self.dhcp_send_client(ctx, ifx, m);
    }

    fn dhcp_send_client(&mut self, ctx: &mut Ctx, ifx: usize, m: DhcpMessage) {
        let mut p = Ipv4Packet::new(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            IpPayload::Udp(UdpDatagram { src_port: 68, dst_port: 67, payload: m.encode() }),
        );
        p.id = self.next_ip_id();
        self.emit(ctx, ifx, MacAddr::BROADCAST, EtherPayload::Ipv4(p));
    }

    fn dhcp_client_input(&mut self, ctx: &mut Ctx, ifx: usize, m: DhcpMessage) {
        let Some(cl) = self.rt.dhcp_clients.get(&ifx).cloned() else { return };
        if m.xid != cl.xid || m.chaddr != self.ifaces[ifx].mac {
            return;
        }
        match (&cl.state, m.msg_type) {
            (DhcpClientState::Selecting, dhcp::OFFER) => {
                let server = m.server_id.unwrap_or(Ipv4Addr::UNSPECIFIED);
                ctx.log(Layer::App, format!("DHCPOFFER受信: {} (サーバ {server}) → DHCPREQUEST を送信", m.yiaddr));
                let mut r = DhcpMessage::new(1, dhcp::REQUEST, cl.xid, self.ifaces[ifx].mac);
                r.requested_ip = Some(m.yiaddr);
                r.server_id = m.server_id;
                self.rt.dhcp_clients.insert(
                    ifx,
                    DhcpClient {
                        state: DhcpClientState::Requesting { server, offered: m.yiaddr },
                        xid: cl.xid,
                        next_retry: ctx.now + 4 * SEC,
                    },
                );
                self.dhcp_send_client(ctx, ifx, r);
            }
            (DhcpClientState::Requesting { .. }, dhcp::ACK) => {
                let prefix = m.subnet_mask.map(|mk| u32::from(mk).count_ones() as u8).unwrap_or(24);
                self.ifaces[ifx].addr = Some(Ipv4Cidr::new(m.yiaddr, prefix));
                if let Some(gw) = m.router {
                    self.set_default_gateway(Some(gw));
                }
                if m.dns.is_some() {
                    self.dns_server = m.dns;
                }
                ctx.log(
                    Layer::App,
                    format!(
                        "DHCPACK受信: {} を {}/{prefix} に設定, ゲートウェイ {}",
                        self.ifaces[ifx].name,
                        m.yiaddr,
                        m.router.map(|g| g.to_string()).unwrap_or("-".into())
                    ),
                );
                if let Some(c) = self.rt.dhcp_clients.get_mut(&ifx) {
                    c.state = DhcpClientState::Bound;
                }
            }
            (_, dhcp::NAK) => {
                ctx.log(Layer::App, "DHCPNAK受信 → 再取得");
                self.dhcp_start(ctx, ifx);
            }
            _ => {}
        }
    }

    fn dhcp_server_input(&mut self, ctx: &mut Ctx, ifx: usize, m: DhcpMessage) {
        let ifname = self.ifaces[ifx].name.clone();
        let Some(pool) = self.dhcp_pools.iter().find(|p| p.iface == ifname).cloned() else { return };
        let Some(my) = self.ifaces[ifx].addr else { return };
        if m.op != 1 {
            return;
        }
        let reply = |s: &Self, t: u8, ip: Ipv4Addr| {
            let mut r = DhcpMessage::new(2, t, m.xid, m.chaddr);
            r.yiaddr = ip;
            r.siaddr = my.addr;
            r.server_id = Some(my.addr);
            r.subnet_mask = Some(my.mask());
            r.router = pool.gateway.or(Some(my.addr));
            r.dns = pool.dns;
            r.lease_secs = Some(pool.lease_secs);
            let _ = s;
            r
        };
        match m.msg_type {
            dhcp::DISCOVER => {
                let Some(ip) = self.dhcp_allocate(&pool, m.chaddr, ifx) else {
                    ctx.log(Layer::App, format!("DHCPサーバ({ifname}): プールが枯渇"));
                    return;
                };
                ctx.log(Layer::App, format!("DHCPサーバ({ifname}): DISCOVER from {} → OFFER {ip}", m.chaddr));
                let r = reply(self, dhcp::OFFER, ip);
                self.dhcp_send_server(ctx, ifx, my.addr, r);
            }
            dhcp::REQUEST => {
                if m.server_id.map(|s| s != my.addr).unwrap_or(false) {
                    ctx.log(Layer::App, format!("DHCPサーバ({ifname}): 他サーバ宛のREQUEST → 無視"));
                    return;
                }
                let Some(req) = m.requested_ip.or((!m.ciaddr.is_unspecified()).then_some(m.ciaddr)) else { return };
                let in_pool = u32::from(req) >= u32::from(pool.start) && u32::from(req) <= u32::from(pool.end);
                let taken = self.rt.leases.iter().any(|(mac, l)| l.ip == req && *mac != m.chaddr);
                if !in_pool || taken {
                    ctx.log(Layer::App, format!("DHCPサーバ({ifname}): {req} は割当不可 → NAK"));
                    let r = reply(self, dhcp::NAK, Ipv4Addr::UNSPECIFIED);
                    self.dhcp_send_server(ctx, ifx, my.addr, r);
                    return;
                }
                self.rt.leases.insert(
                    m.chaddr,
                    Lease { ip: req, expires: ctx.now + pool.lease_secs as u64 * SEC, iface: ifx },
                );
                ctx.log(Layer::App, format!("DHCPサーバ({ifname}): REQUEST {req} from {} → ACK (リース登録)", m.chaddr));
                let r = reply(self, dhcp::ACK, req);
                self.dhcp_send_server(ctx, ifx, my.addr, r);
            }
            dhcp::RELEASE => {
                self.rt.leases.remove(&m.chaddr);
            }
            _ => {}
        }
    }

    fn dhcp_allocate(&self, pool: &DhcpPool, mac: MacAddr, _ifx: usize) -> Option<Ipv4Addr> {
        if let Some(l) = self.rt.leases.get(&mac) {
            return Some(l.ip);
        }
        let (s, e) = (u32::from(pool.start), u32::from(pool.end));
        (s..=e).map(Ipv4Addr::from).find(|ip| {
            !self.rt.leases.values().any(|l| l.ip == *ip) && !self.is_my_ip(*ip) && Some(*ip) != pool.gateway
        })
    }

    fn dhcp_send_server(&mut self, ctx: &mut Ctx, ifx: usize, src: Ipv4Addr, m: DhcpMessage) {
        let mut p = Ipv4Packet::new(
            src,
            Ipv4Addr::BROADCAST,
            IpPayload::Udp(UdpDatagram { src_port: 67, dst_port: 68, payload: m.encode() }),
        );
        p.id = self.next_ip_id();
        self.emit(ctx, ifx, MacAddr::BROADCAST, EtherPayload::Ipv4(p));
    }

    // ------------------------------------------------------------------
    // timers
    // ------------------------------------------------------------------

    pub fn tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        if std::mem::take(&mut self.rt.restarted) {
            for i in 0..self.ifaces.len() {
                if self.ifaces[i].dhcp_client {
                    self.dhcp_start(ctx, i);
                }
            }
        }
        self.tick6(ctx);
        self.nf_tick(ctx);
        self.internet_tick(ctx);
        for p in std::mem::take(&mut self.rt.tcp4_loopback) {
            self.send_ip(ctx, p);
        }
        // ARP retries / give up
        let mut give_up = Vec::new();
        let reqs: Vec<_> = self.rt.arp_requested.iter().map(|(k, t)| (*k, *t)).collect();
        for ((ifx, ip), t) in reqs {
            let oldest = self.rt.pending.iter().filter(|p| p.next_hop == ip).map(|p| p.since).min();
            match oldest {
                None => {
                    self.rt.arp_requested.remove(&(ifx, ip));
                }
                Some(since) if now.saturating_sub(since) >= ARP_GIVE_UP => give_up.push(ip),
                Some(_) if now.saturating_sub(t) >= ARP_RETRY => {
                    ctx.log(Layer::L2, format!("ARP応答なし → {ip} へ再送"));
                    self.send_arp_request(ctx, ifx, ip);
                }
                _ => {}
            }
        }
        for ip in give_up {
            let (dead, rest): (Vec<_>, Vec<_>) =
                std::mem::take(&mut self.rt.pending).into_iter().partition(|p| p.next_hop == ip);
            self.rt.pending = rest;
            self.rt.arp_requested.retain(|(_, h), _| *h != ip);
            ctx.log(Layer::L2, format!("ARP解決失敗: {ip} が応答しない → {} 個のパケットを破棄", dead.len()));
            for d in dead {
                if d.forwarded {
                    self.send_icmp_error(ctx, d.iface, &d.pkt, IcmpPacket::DestUnreachable { code: 1, original: vec![], mtu: 0 });
                }
            }
        }
        self.rt.arp.retain(|_, e| now.saturating_sub(e.updated) < ARP_TIMEOUT);
        let n = self.rt.nat.expire(now);
        if n > 0 {
            ctx.log(Layer::Nat, format!("NATテーブル: {n} エントリがタイムアウト"));
        }
        self.rt.flows.retain(|_, t| now.saturating_sub(*t) < FLOW_TIMEOUT);
        self.rt.leases.retain(|_, l| l.expires > now);

        // DHCP client retries
        let retry: Vec<usize> = self
            .rt
            .dhcp_clients
            .iter()
            .filter(|(i, c)| {
                let cable = self.ifaces.get(**i).and_then(|x| x.port).is_none_or(|p| ctx.port_up.get(p).copied().unwrap_or(true));
                c.state != DhcpClientState::Bound && now >= c.next_retry && cable
            })
            .map(|(i, _)| *i)
            .collect();
        for ifx in retry {
            ctx.log(Layer::App, "DHCP: 応答なし → 再試行");
            self.dhcp_start(ctx, ifx);
        }

        // TCP timers
        let keys: Vec<ConnKey> = self.rt.conns.keys().copied().collect();
        for k in keys {
            self.poll_conn(ctx, k);
        }
        self.run_pings(ctx);
        self.frag_tick(ctx);
        self.vrrp_tick(ctx);
        self.lb_tick(ctx);
        self.proxy_tick(ctx);
        self.tftp_tick(ctx);
        self.ipsec_tick(ctx);
        self.wg_tick(ctx);
        self.scan_tick(ctx);
        self.ospf_tick(ctx);
        self.rip_tick(ctx);
        self.bgp_tick(ctx);
        self.dns_tick(ctx);
        for (key, text) in std::mem::take(&mut self.rt.cli_lines) {
            if let Some((conn, _)) = self.rt.conns.get_mut(&key) {
                conn.write(text.as_bytes());
            }
        }
        for sink in std::mem::take(&mut self.rt.cli_finish) {
            match sink {
                CommandSink::Terminal => self.rt.terminal.busy = false,
                CommandSink::Telnet(k) => {
                    if let Some((c, App::Cli(st))) = self.rt.conns.get_mut(&k) {
                        if st.busy {
                            st.busy = false;
                            c.write(format!("{}> ", ctx.dev_name).as_bytes());
                        }
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // show commands (also used by the GUI)
    // ------------------------------------------------------------------

    pub fn show_interfaces(&self) -> String {
        let mut s = String::from("インターフェース     MACアドレス         IPアドレス          状態  NAT      ACL(in/out)\n");
        for i in &self.ifaces {
            let mut ip = match (i.addr, i.dhcp_client) {
                (Some(a), true) => format!("{a} (DHCP)"),
                (Some(a), false) => a.to_string(),
                (None, true) => "DHCP取得中".into(),
                (None, false) => "未設定".into(),
            };
            if let Some(addr) = i.addr6 {
                let _ = write!(ip, " / {addr}");
            }
            let _ = writeln!(
                s,
                "{:<20} {} {:<19} {:<5} {:<8} {}/{}",
                i.name,
                i.mac,
                ip,
                if i.enabled { "up" } else { "down" },
                format!("{:?}", i.nat),
                i.acl_in.as_deref().unwrap_or("-"),
                i.acl_out.as_deref().unwrap_or("-")
            );
        }
        s
    }

    pub fn show_arp(&self, now: SimTime) -> String {
        let mut v: Vec<_> = self.rt.arp.iter().collect();
        v.sort_by_key(|(ip, _)| **ip);
        let mut s = String::from("IPアドレス        MACアドレス         経過(秒) インターフェース\n");
        for (ip, e) in v {
            let _ = writeln!(
                s,
                "{:<17} {}  {:>7} {}",
                ip.to_string(),
                e.mac,
                (now.saturating_sub(e.updated)) / SEC,
                self.ifaces.get(e.iface).map(|i| i.name.as_str()).unwrap_or("?")
            );
        }
        s
    }

    pub fn show_nat(&self, now: SimTime) -> String {
        let mut s = String::from("Proto 内部ローカル            内部グローバル          外部                経過\n");
        for e in self.rt.nat.entries() {
            let _ = writeln!(
                s,
                "{:<5} {:<22} {:<22} {:<19} {}s{}",
                proto_name(e.proto),
                format!("{}:{}", e.inside.0, e.inside.1),
                format!("{}:{}", e.outside.0, e.outside.1),
                format!("{}:{}", e.remote.0, e.remote.1),
                now.saturating_sub(e.last_used) / SEC,
                if e.is_static { " (static)" } else { "" }
            );
        }
        for r in &self.port_forwards {
            let _ = writeln!(s, "静的ルール: {} 外部:{} → {}:{}", r.proto.name(), r.outside_port, r.inside_ip, r.inside_port);
        }
        s
    }

    pub fn show_tcp(&self) -> String {
        let mut s = String::from("ローカル               リモート               状態          アプリ\n");
        let mut v: Vec<_> = self.rt.conns.values().collect();
        v.sort_by_key(|(c, _)| c.key);
        for (c, a) in v {
            let app = match a {
                App::Ftp(_) => "ftp".into(),
                App::FtpClient(_) => "ftp-client".into(),
                App::FtpData(_) => "ftp-data".into(),
                App::Echo => "echo".to_string(),
                App::Web(web) => web.label().into(),
                App::TcpProbe { .. } => "nc".into(),
                App::Cli(_) => "telnet".to_string(),
                App::Bridge { conn_id, .. } => format!("外部接続#{conn_id}"),
                App::DnsServer { .. } => "dns-server".into(),
                App::DnsClient { .. } => "dns-client".into(),
                App::Bgp { peer, .. } => format!("bgp {peer}"),
                App::ProxyFront(f) => f.label().into(),
                App::ProxyBack(_) => "proxy→サーバ".into(),
                App::LbProbe(_) => "ヘルスチェック".into(),
                App::Scan { .. } => "nmap".into(),
            };
            let _ = writeln!(
                s,
                "{:<22} {:<22} {:<13} {app}",
                format!("{}:{}", c.key.0, c.key.1),
                format!("{}:{}", c.key.2, c.key.3),
                c.state.name()
            );
            if matches!(c.state, crate::tcp::TcpState::Established | crate::tcp::TcpState::CloseWait | crate::tcp::TcpState::FinWait1) {
                let _ = writeln!(s, "    {}", c.window_info());
            }
        }
        let mut l = vec![];
        if self.services.echo {
            l.push("7/echo");
        }
        if self.services.telnet {
            l.push("23/telnet");
        }
        if self.services.http {
            l.push("80/http");
        }
        let _ = writeln!(s, "LISTEN: {}", if l.is_empty() { "なし".into() } else { l.join(", ") });
        s
    }

    pub fn show_dhcp(&self, now: SimTime) -> String {
        let mut s = String::new();
        for p in &self.dhcp_pools {
            let _ = writeln!(s, "プール {}: {} - {} GW {}", p.iface, p.start, p.end, p.gateway.map(|g| g.to_string()).unwrap_or("(自IF)".into()));
        }
        let mut v: Vec<_> = self.rt.leases.iter().collect();
        v.sort_by_key(|(_, l)| l.ip);
        for (mac, l) in v {
            let _ = writeln!(s, "  {} → {} (残り {}s)", mac, l.ip, l.expires.saturating_sub(now) / SEC);
        }
        for (ifx, c) in &self.rt.dhcp_clients {
            let st = match &c.state {
                DhcpClientState::Selecting => "SELECTING".to_string(),
                DhcpClientState::Requesting { offered, .. } => format!("REQUESTING {offered}"),
                DhcpClientState::Bound => "BOUND".to_string(),
            };
            let _ = writeln!(s, "クライアント {}: {st}", self.ifaces.get(*ifx).map(|i| i.name.as_str()).unwrap_or("?"));
        }
        if s.is_empty() {
            s.push_str("DHCP設定なし\n");
        }
        s
    }

    pub fn show_acl(&self) -> String {
        let mut s = String::new();
        for a in &self.acls {
            let _ = writeln!(s, "ACL {}", a.name);
            for (i, r) in a.rules.iter().enumerate() {
                let _ = writeln!(s, "  {:>3} {}", (i + 1) * 10, r.describe());
            }
            let _ = writeln!(s, "      (暗黙の deny ip any any)");
        }
        if self.stateful_firewall {
            let _ = writeln!(s, "ステートフル検査: 有効 (追跡中セッション {})", self.rt.flows.len());
        }
        if s.is_empty() {
            s.push_str("ACLなし\n");
        }
        s
    }

    pub fn tcp_state_count(&self) -> usize {
        self.rt.conns.values().filter(|(c, _)| c.state == TcpState::Established).count()
    }
}
