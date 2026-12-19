//! Sample topologies.

use crate::acl::{Acl, AclAction, AclProto, AclRule};
use crate::addr::Ipv4Cidr;
use crate::bridge::BridgeMapping;
use crate::device::{DeviceId, DeviceType};
use crate::ipnode::{DhcpPool, L3Iface};
use crate::nat::{NatProto, NatSide, PortForward};
use crate::network::Network;
use crate::switch::PortMode;
use std::net::Ipv4Addr;

pub const PRESETS: &[(&str, &str)] = &[
    ("nat", "NAT + 外部公開 (実PCのブラウザ/telnetから接続)"),
    ("lan", "基本: スイッチで繋いだLAN"),
    ("routing", "ルーティング: 3つのネットワークと2台のルータ"),
    ("vlan", "VLAN + ルータ・オン・ア・スティック"),
    ("l3fw", "L3スイッチ + ファイアウォール(ACL/ステートフル)"),
    ("hub", "ハブとスイッチの違い"),
];

pub fn build(name: &str) -> Network {
    match name {
        "lan" => lan(),
        "routing" => routing(),
        "vlan" => vlan(),
        "l3fw" => l3fw(),
        "hub" => hub(),
        _ => nat(),
    }
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}
fn cidr(s: &str) -> Ipv4Cidr {
    s.parse().unwrap()
}

/// Helpers for building topologies in code.
pub trait NetBuilder {
    fn dev(&mut self, t: DeviceType, name: &str, x: f32, y: f32) -> DeviceId;
    fn addr(&mut self, d: DeviceId, iface: usize, c: &str);
    fn gw(&mut self, d: DeviceId, gw: &str);
    fn link(&mut self, a: DeviceId, ap: usize, b: DeviceId, bp: usize);
}

impl NetBuilder for Network {
    fn dev(&mut self, t: DeviceType, name: &str, x: f32, y: f32) -> DeviceId {
        let id = self.add_device(t, [x, y]);
        self.devices.get_mut(&id).unwrap().name = name.to_string();
        id
    }
    fn addr(&mut self, d: DeviceId, iface: usize, c: &str) {
        self.ip_mut(d).unwrap().ifaces[iface].addr = Some(cidr(c));
    }
    fn gw(&mut self, d: DeviceId, g: &str) {
        self.ip_mut(d).unwrap().set_default_gateway(Some(ip(g)));
    }
    fn link(&mut self, a: DeviceId, ap: usize, b: DeviceId, bp: usize) {
        self.connect((a, ap), (b, bp)).unwrap();
    }
}

fn nat() -> Network {
    let mut n = Network::new();
    let net = n.dev(DeviceType::Internet, "Internet", 120.0, 260.0);
    let r1 = n.dev(DeviceType::Router, "R1", 340.0, 260.0);
    let sw = n.dev(DeviceType::Switch, "SW1", 560.0, 260.0);
    let pc1 = n.dev(DeviceType::Pc, "PC1", 760.0, 140.0);
    let pc2 = n.dev(DeviceType::Pc, "PC2", 760.0, 260.0);
    let sv = n.dev(DeviceType::Server, "WebServer", 760.0, 390.0);
    n.addr(net, 0, "203.0.113.254/24");
    n.addr(r1, 0, "203.0.113.1/24");
    n.addr(r1, 1, "192.168.1.1/24");
    n.gw(r1, "203.0.113.254");
    n.addr(sv, 0, "192.168.1.10/24");
    n.gw(sv, "192.168.1.1");
    {
        let r = n.ip_mut(r1).unwrap();
        r.ifaces[0].nat = NatSide::Outside;
        r.ifaces[1].nat = NatSide::Inside;
        r.port_forwards = vec![
            PortForward { proto: NatProto::Tcp, outside_port: 8080, inside_ip: ip("192.168.1.10"), inside_port: 80 },
            PortForward { proto: NatProto::Tcp, outside_port: 2323, inside_ip: ip("192.168.1.10"), inside_port: 23 },
            PortForward { proto: NatProto::Tcp, outside_port: 7007, inside_ip: ip("192.168.1.10"), inside_port: 7 },
        ];
        r.dhcp_pools.push(DhcpPool {
            iface: "Gi0/1".into(),
            start: ip("192.168.1.100"),
            end: ip("192.168.1.199"),
            gateway: Some(ip("192.168.1.1")),
            dns: Some(ip("203.0.113.254")),
            lease_secs: 86400,
        });
    }
    for pc in [pc1, pc2] {
        n.ip_mut(pc).unwrap().ifaces[0].dhcp_client = true;
    }
    n.ip_mut(sv).unwrap().services.http_message =
        "インターネット → R1 (NAT: 203.0.113.1:8080 → 192.168.1.10:80) → SW1 → WebServer の経路で届きました。".into();
    {
        let i = n.ip_mut(net).unwrap();
        let m = |lp: u16, tp: u16| BridgeMapping {
            bind_all: false,
            listen_port: lp,
            target_ip: ip("203.0.113.1"),
            target_port: tp,
            enabled: true,
        };
        i.bridge = vec![m(8080, 8080), m(2323, 2323), m(7007, 7007), m(2300, 23)];
    }
    n.link(net, 0, r1, 0);
    n.link(r1, 1, sw, 0);
    n.link(sw, 1, pc1, 0);
    n.link(sw, 2, pc2, 0);
    n.link(sw, 3, sv, 0);
    n
}

fn lan() -> Network {
    let mut n = Network::new();
    let sw = n.dev(DeviceType::Switch, "SW1", 400.0, 250.0);
    let names = ["PC1", "PC2", "PC3"];
    for (i, nm) in names.iter().enumerate() {
        let pc = n.dev(DeviceType::Pc, nm, 200.0 + i as f32 * 200.0, 430.0);
        n.addr(pc, 0, &format!("192.168.0.{}/24", 11 + i));
        n.link(sw, i, pc, 0);
    }
    let sv = n.dev(DeviceType::Server, "SV1", 400.0, 80.0);
    n.addr(sv, 0, "192.168.0.100/24");
    n.link(sw, 4, sv, 0);
    n
}

fn routing() -> Network {
    let mut n = Network::new();
    let r1 = n.dev(DeviceType::Router, "R1", 300.0, 250.0);
    let r2 = n.dev(DeviceType::Router, "R2", 560.0, 250.0);
    let s1 = n.dev(DeviceType::Switch, "SW1", 120.0, 250.0);
    let s2 = n.dev(DeviceType::Switch, "SW2", 760.0, 250.0);
    let pc1 = n.dev(DeviceType::Pc, "PC1", 60.0, 420.0);
    let pc2 = n.dev(DeviceType::Pc, "PC2", 180.0, 420.0);
    let sv = n.dev(DeviceType::Server, "SV1", 760.0, 420.0);
    n.addr(r1, 0, "10.1.0.1/24");
    n.addr(r1, 1, "10.0.12.1/30");
    n.addr(r2, 0, "10.0.12.2/30");
    n.addr(r2, 1, "10.2.0.1/24");
    n.ip_mut(r1).unwrap().routes.push(crate::ipnode::StaticRoute { dest: cidr("10.2.0.0/24"), next_hop: ip("10.0.12.2") });
    n.ip_mut(r2).unwrap().routes.push(crate::ipnode::StaticRoute { dest: cidr("10.1.0.0/24"), next_hop: ip("10.0.12.1") });
    n.addr(pc1, 0, "10.1.0.11/24");
    n.gw(pc1, "10.1.0.1");
    n.addr(pc2, 0, "10.1.0.12/24");
    n.gw(pc2, "10.1.0.1");
    n.addr(sv, 0, "10.2.0.10/24");
    n.gw(sv, "10.2.0.1");
    n.link(s1, 0, r1, 0);
    n.link(r1, 1, r2, 0);
    n.link(r2, 1, s2, 0);
    n.link(s1, 1, pc1, 0);
    n.link(s1, 2, pc2, 0);
    n.link(s2, 1, sv, 0);
    n
}

fn vlan() -> Network {
    let mut n = Network::new();
    let r1 = n.dev(DeviceType::Router, "R1", 420.0, 80.0);
    let sw = n.dev(DeviceType::Switch, "SW1", 420.0, 260.0);
    let pcs = [("PC-A1", 10, 200.0), ("PC-A2", 10, 340.0), ("PC-B1", 20, 500.0), ("PC-B2", 20, 640.0)];
    {
        let d = n.devices.get_mut(&r1).unwrap();
        let mac = d.ports[0].mac;
        let ip = d.ip.as_mut().unwrap();
        ip.ifaces.push(L3Iface::subif("Gi0/0", 0, 10, mac));
        ip.ifaces.push(L3Iface::subif("Gi0/0", 0, 20, mac));
    }
    let nif = n.ip_mut(r1).unwrap().ifaces.len();
    n.addr(r1, nif - 2, "192.168.10.1/24");
    n.addr(r1, nif - 1, "192.168.20.1/24");
    n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().modes[0] =
        PortMode::Trunk { native: 1, allowed: vec![10, 20] };
    n.link(r1, 0, sw, 0);
    for (i, (nm, v, x)) in pcs.iter().enumerate() {
        let pc = n.dev(DeviceType::Pc, nm, *x, 440.0);
        let host = if i % 2 == 0 { 11 } else { 12 };
        n.addr(pc, 0, &format!("192.168.{v}.{host}/24"));
        n.gw(pc, &format!("192.168.{v}.1"));
        n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().modes[i + 1] = PortMode::Access { vlan: *v };
        n.link(sw, i + 1, pc, 0);
    }
    n
}

fn l3fw() -> Network {
    let mut n = Network::new();
    let l3 = n.dev(DeviceType::L3Switch, "L3SW", 300.0, 260.0);
    let fw = n.dev(DeviceType::Firewall, "FW1", 560.0, 260.0);
    let sv = n.dev(DeviceType::Server, "DMZ-Web", 780.0, 260.0);
    let pc1 = n.dev(DeviceType::Pc, "営業PC", 160.0, 440.0);
    let pc2 = n.dev(DeviceType::Pc, "開発PC", 440.0, 440.0);
    {
        let d = n.devices.get_mut(&l3).unwrap();
        let mac = d.ifaces_mac();
        let ip = d.ip.as_mut().unwrap();
        ip.ifaces.clear();
        for v in [10u16, 20, 99] {
            ip.ifaces.push(L3Iface::svi(v, mac));
        }
        let sw = d.switch.as_mut().unwrap();
        sw.modes[0] = PortMode::Access { vlan: 99 };
        sw.modes[1] = PortMode::Access { vlan: 10 };
        sw.modes[2] = PortMode::Access { vlan: 20 };
    }
    n.addr(l3, 0, "192.168.10.1/24");
    n.addr(l3, 1, "192.168.20.1/24");
    n.addr(l3, 2, "10.99.0.1/30");
    n.gw(l3, "10.99.0.2");
    n.addr(fw, 0, "10.99.0.2/30");
    n.addr(fw, 1, "172.16.0.1/24");
    {
        let f = n.ip_mut(fw).unwrap();
        f.routes.push(crate::ipnode::StaticRoute { dest: cidr("192.168.0.0/16"), next_hop: ip("10.99.0.1") });
        let any = cidr("0.0.0.0/0");
        f.acls.push(Acl {
            name: "TO-DMZ".into(),
            rules: vec![
                AclRule { action: AclAction::Permit, proto: AclProto::Tcp, src: cidr("192.168.0.0/16"), dst: cidr("172.16.0.10/32"), dst_ports: Some((80, 80)) },
                AclRule { action: AclAction::Permit, proto: AclProto::Icmp, src: cidr("192.168.20.0/24"), dst: any, dst_ports: None },
                AclRule::any(AclAction::Deny),
            ],
        });
        f.acls.push(Acl { name: "FROM-DMZ".into(), rules: vec![AclRule::any(AclAction::Deny)] });
        f.ifaces[1].acl_out = Some("TO-DMZ".into());
        f.ifaces[1].acl_in = Some("FROM-DMZ".into());
        f.stateful_firewall = true;
    }
    n.addr(sv, 0, "172.16.0.10/24");
    n.gw(sv, "172.16.0.1");
    n.addr(pc1, 0, "192.168.10.11/24");
    n.gw(pc1, "192.168.10.1");
    n.addr(pc2, 0, "192.168.20.11/24");
    n.gw(pc2, "192.168.20.1");
    n.link(l3, 0, fw, 0);
    n.link(fw, 1, sv, 0);
    n.link(l3, 1, pc1, 0);
    n.link(l3, 2, pc2, 0);
    n
}

fn hub() -> Network {
    let mut n = Network::new();
    let h = n.dev(DeviceType::Hub, "HUB1", 250.0, 200.0);
    let s = n.dev(DeviceType::Switch, "SW1", 600.0, 200.0);
    for i in 0..3 {
        let pc = n.dev(DeviceType::Pc, &format!("H-PC{}", i + 1), 120.0 + i as f32 * 130.0, 400.0);
        n.addr(pc, 0, &format!("192.168.1.{}/24", 11 + i));
        n.link(h, i, pc, 0);
        let pc = n.dev(DeviceType::Pc, &format!("S-PC{}", i + 1), 470.0 + i as f32 * 130.0, 400.0);
        n.addr(pc, 0, &format!("192.168.2.{}/24", 11 + i));
        n.link(s, i, pc, 0);
    }
    n
}

impl crate::device::Device {
    fn ifaces_mac(&self) -> crate::addr::MacAddr {
        crate::addr::MacAddr::generate(self.id, 0)
    }
}
