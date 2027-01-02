//! Sample topologies for redundancy, load balancers, security devices,
//! proxies, VPNs and wireless LAN.

use crate::crypt::{sha256, to_base64};
use crate::desk::Account;
use crate::guard::{PortGuard, Supplicant};
use crate::lldp::Power;
use crate::mcast::Stream;
use crate::policy::Policy;
use crate::smb::Share;
use crate::voice::Extension;
use crate::device::{DeviceId, DeviceType};
use crate::ipnode::{DhcpPool, L3Iface, StaticRoute};
use crate::ipsec::IpsecConn;
use crate::lacp::LagMode;
use crate::lb::{HealthCheck, LbMember, LbMode, LbPersistence, VirtualServer};
use crate::network::Network;
use crate::presets::{cidr, ip, NetBuilder};
use crate::resolver::{DnsRecord, RecordType};
use crate::stp::StpMode;
use crate::switch::PortMode;
use crate::tunnel::TunnelKind;
use crate::vrrp::VrrpGroup;
use crate::waf::WafConfig;
use crate::wg::{WgPeer, WireGuard};
use crate::eap::{EapMethod, Login};
use crate::nat::NatSide;
use crate::portal::{Portal, PortalMode};
use crate::radius::{RadiusMac, RadiusTarget, RadiusUser};
use crate::wifi::{MacAuth, Material, Profile, Security, Ssid, Wall};
use DeviceType::*;

fn host(n: &mut Network, t: DeviceType, name: &str, at: (f32, f32), a: &str, gw: &str) -> DeviceId {
    let d = n.dev(t, name, at.0, at.1);
    n.addr(d, 0, a);
    n.ip_mut(d).unwrap().set_default_gateway(gw.parse().ok());
    d
}

fn trunk(n: &mut Network, d: DeviceId, port: usize) {
    n.devices.get_mut(&d).unwrap().switch.as_mut().unwrap().modes[port] = PortMode::Trunk { native: 1, allowed: vec![] };
}

fn members(list: &[&str]) -> Vec<LbMember> {
    list.iter().map(|a| LbMember { ip: ip(a), ..Default::default() }).collect()
}

/// Switches that are joined to each other: no waiting for 802.1D timers.
fn rapid(n: &mut Network) {
    for sw in n.devices.values_mut().filter_map(|d| d.switch.as_mut()) {
        sw.stp.mode = StpMode::Rstp;
    }
}

/// Two routers share a gateway address; the switches are joined by a bundle.
pub(crate) fn redundancy() -> Network {
    let mut n = Network::new();
    let pc1 = host(&mut n, Pc, "PC1", (110.0, 150.0), "192.168.10.11/24", "192.168.10.254");
    let pc2 = host(&mut n, Pc, "PC2", (110.0, 400.0), "192.168.10.12/24", "192.168.10.254");
    let s1 = n.dev(Switch, "SW1", 290.0, 150.0);
    let s2 = n.dev(Switch, "SW2", 290.0, 400.0);
    let r1 = n.dev(Router, "R1", 480.0, 150.0);
    let r2 = n.dev(Router, "R2", 480.0, 400.0);
    let core = n.dev(Switch, "CORE", 660.0, 275.0);
    let sv = host(&mut n, Server, "SV1", (820.0, 275.0), "10.0.0.80/24", "10.0.0.254");
    n.link(pc1, 0, s1, 0);
    n.link(pc2, 0, s2, 0);
    for p in [6, 7] {
        n.link(s1, p, s2, p);
    }
    for s in [s1, s2] {
        n.devices.get_mut(&s).unwrap().set_lag("Po1", &[6, 7], LagMode::Active);
    }
    for (k, r, s) in [(1u8, r1, s1), (2, r2, s2)] {
        n.addr(r, 0, &format!("192.168.10.{k}/24"));
        n.addr(r, 1, &format!("10.0.0.{k}/24"));
        n.link(r, 0, s, 1);
        n.link(r, 1, core, k as usize - 1);
        n.ip_mut(r).unwrap().vrrp = [("Gi0/0", 10, "192.168.10.254", "Gi0/1"), ("Gi0/1", 20, "10.0.0.254", "Gi0/0")]
            .into_iter()
            .map(|(i, vrid, vip, track)| VrrpGroup {
                iface: i.into(), vrid, vip: ip(vip), priority: if k == 1 { 110 } else { 100 }, track: Some(track.into()), ..Default::default()
            })
            .collect();
    }
    n.link(sv, 0, core, 7);
    rapid(&mut n);
    n
}

/// An L4 and an L7 virtual server in front of three web servers.
pub(crate) fn load_balancer() -> Network {
    let mut n = Network::new();
    let sw = n.dev(Switch, "SW1", 290.0, 275.0);
    for (i, y) in [150.0, 400.0].into_iter().enumerate() {
        let pc = host(&mut n, Pc, &format!("PC{}", i + 1), (110.0, y), &format!("10.0.0.{}/24", 11 + i), "10.0.0.1");
        n.link(pc, 0, sw, i);
    }
    let lb = host(&mut n, LoadBalancer, "LB1", (470.0, 275.0), "10.0.0.1/24", "");
    n.addr(lb, 1, "172.16.0.1/24");
    n.link(lb, 0, sw, 7);
    let back = n.dev(Switch, "SW2", 640.0, 275.0);
    n.link(lb, 1, back, 7);
    for i in 0..3 {
        let sv = host(&mut n, Server, &format!("WEB{}", i + 1), (810.0, 130.0 + 145.0 * i as f32), &format!("172.16.0.{}/24", 11 + i), "172.16.0.1");
        n.link(sv, 0, back, i);
    }
    let all = ["172.16.0.11", "172.16.0.12", "172.16.0.13"];
    let mut by_path = members(&all);
    by_path[2].path = "/images".into();
    n.ip_mut(lb).unwrap().lb = vec![
        VirtualServer { name: "l4".into(), vip: ip("10.0.0.100"), snat: false, members: members(&all), ..Default::default() },
        VirtualServer {
            name: "l7".into(), vip: ip("10.0.0.101"), port: 443, tls: true, mode: LbMode::L7Http, persistence: LbPersistence::Cookie,
            health: HealthCheck::Http("/".into()), members: by_path, ..Default::default()
        },
    ];
    n
}

/// Attacker - IPS - WAF - web server.
pub(crate) fn security() -> Network {
    let mut n = Network::new();
    let out = n.dev(Switch, "WAN", 270.0, 275.0);
    for (i, (name, y)) in [("Client", 150.0), ("Attacker", 400.0)].into_iter().enumerate() {
        let pc = host(&mut n, Pc, name, (110.0, y), &format!("203.0.113.{}/24", 50 + i), "");
        n.link(pc, 0, out, i);
    }
    let ips = n.dev(Ips, "IPS1", 420.0, 275.0);
    let waf = host(&mut n, Waf, "WAF1", (570.0, 275.0), "203.0.113.80/24", "");
    n.addr(waf, 1, "192.168.20.1/24");
    let dmz = n.dev(Switch, "DMZ", 710.0, 275.0);
    let web = host(&mut n, Server, "WEB1", (850.0, 190.0), "192.168.20.80/24", "192.168.20.1");
    let ids = n.dev(Ips, "IDS1", 850.0, 400.0);
    n.link(out, 7, ips, 0);
    n.link(ips, 1, waf, 0);
    n.link(waf, 1, dmz, 7);
    n.link(web, 0, dmz, 0);
    n.link(ids, crate::ips::MONITOR, dmz, 6);
    n.devices.get_mut(&ids).unwrap().ips.as_mut().unwrap().cfg.prevent = false;
    n.devices.get_mut(&dmz).unwrap().mirror = Some(crate::ips::Mirror { sources: vec![0], to: 6 });
    // the two halves of the defence are seen best one at a time
    n.devices.get_mut(&ips).unwrap().ips.as_mut().unwrap().cfg.web = false;
    n.ip_mut(waf).unwrap().lb = vec![VirtualServer {
        name: "web".into(), vip: ip("203.0.113.80"), mode: LbMode::L7Http, members: members(&["192.168.20.80"]),
        waf: WafConfig { enabled: true, ..Default::default() }, ..Default::default()
    }];
    n
}

/// An office that may reach the web only through a proxy, and a file server.
pub(crate) fn proxy_files() -> Network {
    let mut n = Network::new();
    let sw = n.dev(Switch, "LAN", 300.0, 275.0);
    for (i, y) in [150.0, 400.0].into_iter().enumerate() {
        let pc = host(&mut n, Pc, &format!("PC{}", i + 1), (110.0, y), &format!("192.168.1.{}/24", 11 + i), "");
        n.ip_mut(pc).unwrap().http_proxy = Some("192.168.1.5:3128".into());
        n.link(pc, 0, sw, i);
    }
    let fs = host(&mut n, FileServer, "FS1", (300.0, 440.0), "192.168.1.20/24", "");
    n.link(fs, 0, sw, 2);
    let f = n.ip_mut(fs).unwrap();
    f.services.ftp_users = vec!["taro:himitsu".into()];
    let px = host(&mut n, Proxy, "PROXY1", (480.0, 275.0), "192.168.1.5/24", "");
    n.addr(px, 1, "203.0.113.5/24");
    n.link(px, 0, sw, 7);
    let wan = n.dev(Switch, "WAN", 640.0, 275.0);
    n.link(px, 1, wan, 7);
    for (i, name) in ["news", "games"].into_iter().enumerate() {
        let sv = host(&mut n, Server, name, (810.0, 150.0 + 125.0 * i as f32), &format!("203.0.113.{}/24", 80 + i), "");
        n.link(sv, 0, wan, i);
    }
    let dns = host(&mut n, Server, "DNS", (810.0, 400.0), "203.0.113.53/24", "");
    n.link(dns, 0, wan, 3);
    let d = n.ip_mut(dns).unwrap();
    d.services.dns = true;
    d.dns_records = vec![DnsRecord::a("www.news.test", ip("203.0.113.80")), DnsRecord::a("www.games.test", ip("203.0.113.81"))];
    let p = n.ip_mut(px).unwrap();
    p.dns_server = Some(ip("203.0.113.53"));
    p.proxy.deny = vec!["games.test".into()];
    n
}

/// Two offices joined by IPsec, and a laptop that dials in with WireGuard.
pub(crate) fn vpn() -> Network {
    let mut n = Network::new();
    let isp = n.dev(Router, "ISP", 480.0, 180.0);
    n.addr(isp, 0, "198.51.100.1/24");
    n.addr(isp, 1, "203.0.113.1/24");
    n.addr(isp, 2, "192.0.2.1/24");
    let mut gw = vec![];
    for (k, (name, x, wan, net)) in [("東京", 300.0, "198.51.100", 1), ("大阪", 660.0, "203.0.113", 2)].into_iter().enumerate() {
        let g = n.dev(VpnGateway, &format!("VPN-{name}"), x, 300.0);
        n.addr(g, 0, &format!("{wan}.2/24"));
        n.addr(g, 2, &format!("192.168.{net}.1/24"));
        n.ip_mut(g).unwrap().set_default_gateway(Some(ip(&format!("{wan}.1"))));
        n.link(g, 0, isp, k);
        let pc = host(&mut n, Pc, &format!("PC-{name}"), (if k == 0 { 130.0 } else { 830.0 }, 300.0), &format!("192.168.{net}.11/24"), &format!("192.168.{net}.1"));
        n.link(pc, 0, g, 2);
        let sv = host(&mut n, Server, &format!("SV-{name}"), (x, 440.0), &format!("192.168.{net}.80/24"), &format!("192.168.{net}.1"));
        n.link(sv, 0, g, 3);
        gw.push(g);
    }
    for (g, peer, here, there) in [(gw[0], "203.0.113.2", 1, 2), (gw[1], "198.51.100.2", 2, 1)] {
        n.ip_mut(g).unwrap().ipsec = vec![IpsecConn {
            name: "tokyo-osaka".into(), remote: ip(peer), psk: "k8s2-Zp0q-77Lm".into(),
            local_nets: vec![cidr(&format!("192.168.{here}.0/24"))], remote_nets: vec![cidr(&format!("192.168.{there}.0/24"))], ..Default::default()
        }];
    }
    // the sample always has the same (therefore worthless) keys
    let key = |who: &str| to_base64(&sha256(&[b"yy-network sample ", who.as_bytes()]));
    let laptop = host(&mut n, Laptop, "出張先のPC", (480.0, 60.0), "192.0.2.20/24", "192.0.2.1");
    n.link(laptop, 0, isp, 2);
    n.devices.get_mut(&laptop).unwrap().sta.as_mut().unwrap().enabled = false;
    n.ip_mut(laptop).unwrap().ifaces[1].enabled = false;
    let (office, road) = (WireGuard { private_key: key("office"), ..Default::default() }, WireGuard { private_key: key("road"), ..Default::default() });
    let (office_key, road_key) = (office.public_key(), road.public_key());
    let peer = |name: &str, public_key: String, endpoint, allowed: &[&str]| WgPeer {
        name: name.into(), public_key, endpoint, allowed: allowed.iter().map(|a| cidr(a)).collect(), ..Default::default()
    };
    let office = WireGuard { peers: vec![peer("出張先のPC", road_key, None, &["10.9.0.2/32"])], ..office };
    let road = WireGuard { peers: vec![peer("VPN-東京", office_key, Some((ip("198.51.100.2"), 51820)), &["10.9.0.0/24", "192.168.1.0/24"])], ..road };
    for (d, w, a) in [(gw[0], office, "10.9.0.1/24"), (laptop, road, "10.9.0.2/24")] {
        let node = n.ip_mut(d).unwrap();
        let name = node.add_tunnel(TunnelKind::WireGuard(Box::new(w)), ip("0.0.0.0"));
        let i = node.iface_by_name(&name).unwrap();
        node.ifaces[i].addr = Some(cidr(a));
    }
    n.ip_mut(laptop).unwrap().routes.push(StaticRoute { dest: cidr("192.168.1.0/24"), next_hop: ip("10.9.0.1") });
    n
}

/// A domain that a real Windows PC can join: it comes in with WireGuard
/// through the one port of the internet device.
pub(crate) fn domain() -> Network {
    const DC: &str = "192.168.10.10";
    let mut n = Network::new();
    let net = n.dev(Internet, "インターネット", 480.0, 60.0);
    n.addr(net, 0, "203.0.113.1/24");
    n.ip_mut(net).unwrap().bridge = vec![crate::bridge::BridgeMapping { protocol: crate::nat::NatProto::Udp, bind_all: true, listen_port: 51820, target_ip: ip("203.0.113.2"), target_port: 51820, enabled: true }];
    let gw = n.dev(VpnGateway, "VPN-GW", 480.0, 180.0);
    n.addr(gw, 0, "203.0.113.2/24");
    n.addr(gw, 2, "192.168.10.1/24");
    n.link(gw, 0, net, 0);
    let node = n.ip_mut(gw).unwrap();
    node.set_default_gateway(Some(ip("203.0.113.1")));
    // (real keys: this one is open to the network the tool runs in)
    let w = WireGuard { peers: vec![WgPeer { name: "実機のPC".into(), allowed: vec![cidr("10.9.0.2/32")], ..Default::default() }], ..Default::default() };
    let name = node.add_tunnel(TunnelKind::WireGuard(Box::new(w)), ip("0.0.0.0"));
    let i = node.iface_by_name(&name).unwrap();
    node.ifaces[i].addr = Some(cidr("10.9.0.1/24"));
    let sw = n.dev(Switch, "SW1", 480.0, 300.0);
    n.link(sw, 0, gw, 2);
    let mut all = vec![];
    for (k, (t, name, a)) in [(DirectoryServer, "DC1", DC), (FileServer, "FS1", "192.168.10.20"), (Pc, "PC-suzuki", "192.168.10.101")].into_iter().enumerate() {
        let d = host(&mut n, t, name, (300.0 + 180.0 * k as f32, 430.0), &format!("{a}/24"), "192.168.10.1");
        n.link(d, 0, sw, 1 + k);
        let node = n.ip_mut(d).unwrap();
        node.dns_server = Some(ip(DC));
        node.manage.real_time = true;
        node.office.domain = "corp.example".into();
        if k > 0 {
            node.office.directory_server = Some(ip(DC));
        }
        all.push(d);
    }
    let dc = n.ip_mut(all[0]).unwrap();
    let person = |name: &str, full: &str, groups: &[&str]| Account { name: name.into(), password: format!("Pw-{name}-1"), full_name: full.into(), groups: groups.iter().map(|g| (*g).into()).collect(), ..Default::default() };
    dc.office.accounts = vec![person("administrator", "管理者", &["Domain Admins"]), person("sato", "佐藤 花子", &["sales"]), person("suzuki", "鈴木 一郎", &["dev"])];
    dc.office.computers = vec![crate::desk::Computer { name: "FS1".into(), password: "fs1-machine-password".into(), ..Default::default() }];
    dc.office.policies = vec![
        Policy { name: "Welcome".into(), message: "このPCは仮想ネットワークのドメインで管理されています".into(), ..Default::default() },
        Policy { name: "Sales drives".into(), groups: vec!["sales".into()], drives: vec!["S: //fs1.corp.example/sales".into()], ..Default::default() },
    ];
    dc.manage.ntp_server = true;
    dc.dns_zones.push("corp.example".into());
    dc.dns_updates = true;
    dc.dns_records.push(DnsRecord::a("fs1.corp.example", ip("192.168.10.20")));
    let f = n.ip_mut(all[1]).unwrap();
    f.office.smb = true;
    f.office.machine_password = "fs1-machine-password".into();
    f.office.shares = vec![Share { name: "sales".into(), path: "sales".into(), allowed: vec!["sales".into()], ..Default::default() }, Share { name: "public".into(), path: "public".into(), ..Default::default() }];
    f.linux.files.insert("sales/plan.txt".into(), "4月: 新しいお客様を10社訪問する\r\n".into());
    f.linux.files.insert("public/welcome.txt".into(), "このファイルは仮想ネットワークの中のサーバにあります\r\n".into());
    let o = &mut n.ip_mut(all[2]).unwrap().office;
    (o.user, o.password) = ("suzuki".into(), "Pw-suzuki-1".into());
    rapid(&mut n);
    n
}

/// One L2 network in two places, over a routed network.
pub(crate) fn vxlan() -> Network {
    let mut n = Network::new();
    let r = n.dev(Router, "R1", 480.0, 150.0);
    for k in 1..=2u8 {
        let x = if k == 1 { 300.0 } else { 660.0 };
        n.addr(r, k as usize - 1, &format!("10.{k}.0.1/24"));
        let s = n.dev(L3Switch, &format!("LEAF{k}"), x, 275.0);
        n.link(s, 7, r, k as usize - 1);
        let d = n.devices.get_mut(&s).unwrap();
        d.set_routed(7, true);
        let port = d.add_vxlan(100, vec![ip(&format!("10.{}.0.2", 3 - k))]).unwrap();
        let sw = d.switch.as_mut().unwrap();
        for p in [0, 1, port] {
            sw.modes[p] = PortMode::Access { vlan: 10 };
        }
        let node = d.ip.as_mut().unwrap();
        let i = node.ifaces.iter().position(|i| i.port == Some(7)).unwrap();
        node.ifaces[i].addr = Some(cidr(&format!("10.{k}.0.2/24")));
        node.set_default_gateway(Some(ip(&format!("10.{k}.0.1"))));
        for p in 0..2u8 {
            let t = if p == 0 { Pc } else { Server };
            let h = host(&mut n, t, &format!("{}{k}", t.prefix()), (x + f32::from(p) * 160.0 - 80.0, 420.0), &format!("192.168.100.{}/24", u16::from(k) * 10 + u16::from(p)), "");
            n.link(h, 0, s, p as usize);
        }
    }
    n
}

/// A controller, two access points and stations to walk around with.
pub(crate) fn wireless() -> Network {
    let mut n = Network::new();
    let core = n.dev(L3Switch, "CORE", 480.0, 110.0);
    for v in [10u16, 20] {
        let mac = crate::MacAddr::generate(core, 0);
        n.ip_mut(core).unwrap().ifaces.push(L3Iface::svi(v, mac));
    }
    for (i, v) in [1, 10, 20].into_iter().enumerate() {
        n.addr(core, i, &format!("10.0.{v}.1/24"));
        n.ip_mut(core).unwrap().dhcp_pools.push(DhcpPool {
            iface: format!("Vlan{v}"), start: ip(&format!("10.0.{v}.100")), end: ip(&format!("10.0.{v}.199")), gateway: Some(ip(&format!("10.0.{v}.1"))), dns: None, lease_secs: 3600, ..Default::default()
        });
    }
    let wlc = host(&mut n, WirelessController, "WLC1", (300.0, 110.0), "10.0.1.5/24", "10.0.1.1");
    let sv = host(&mut n, Server, "SV1", (660.0, 110.0), "10.0.1.80/24", "10.0.1.1");
    n.link(wlc, 0, core, 6);
    n.link(sv, 0, core, 7);
    trunk(&mut n, core, 6);
    trunk(&mut n, wlc, 0);
    n.devices.get_mut(&wlc).unwrap().wlc.as_mut().unwrap().ssids = vec![
        Ssid { name: "office".into(), passphrase: "shanai-only".into(), security: Security::Wpa3, vlan: 10, ..Default::default() },
        Ssid { name: "guest".into(), passphrase: "welcome123".into(), vlan: 20, isolation: true, central: true, ..Default::default() },
    ];
    for (k, x) in [340.0, 620.0].into_iter().enumerate() {
        let ap = n.dev(AccessPoint, &format!("AP{}", k + 1), x, 280.0);
        n.link(ap, 0, core, k);
        trunk(&mut n, core, k);
        trunk(&mut n, ap, 0);
        n.devices.get_mut(&ap).unwrap().ap.as_mut().unwrap().controller = Some(ip("10.0.1.5"));
    }
    for (t, name, x, ssid, pass) in [
        (Laptop, "社員PC", 250.0, "office", "shanai-only"),
        (Smartphone, "社員スマホ", 380.0, "office", "shanai-only"),
        (Smartphone, "来客スマホ", 680.0, "guest", "welcome123"),
    ] {
        let d = n.dev(t, name, x, 430.0);
        n.devices.get_mut(&d).unwrap().sta.as_mut().unwrap().profiles = vec![Profile { ssid: ssid.into(), passphrase: pass.into(), ..Default::default() }];
    }
    rapid(&mut n);
    n
}

/// The network of a company on one floor: departments with their own VLAN,
/// users known to a RADIUS server, guests, and walls.
pub(crate) fn office() -> Network {
    let mut n = Network::new();
    let core = n.dev(L3Switch, "CORE", 480.0, 110.0);
    for v in [10u16, 20, 30, 40] {
        let mac = crate::MacAddr::generate(core, 0);
        n.ip_mut(core).unwrap().ifaces.push(L3Iface::svi(v, mac));
    }
    for (i, v) in [1, 10, 20, 30, 40].into_iter().enumerate() {
        n.addr(core, i, &format!("10.0.{v}.1/24"));
        n.ip_mut(core).unwrap().dhcp_pools.push(DhcpPool {
            iface: format!("Vlan{v}"), start: ip(&format!("10.0.{v}.100")), end: ip(&format!("10.0.{v}.199")), gateway: Some(ip(&format!("10.0.{v}.1"))), dns: None, lease_secs: 3600, ..Default::default()
        });
    }
    // the way out
    let gw = n.dev(Router, "GW1", 300.0, 110.0);
    n.addr(gw, 0, "203.0.113.1/24");
    n.addr(gw, 1, "10.0.1.254/24");
    n.link(gw, 1, core, 5);
    let r = n.ip_mut(gw).unwrap();
    r.ifaces[0].nat = NatSide::Outside;
    r.ifaces[1].nat = NatSide::Inside;
    r.routes.push(StaticRoute { dest: cidr("10.0.0.0/16"), next_hop: ip("10.0.1.1") });
    n.ip_mut(core).unwrap().set_default_gateway(Some(ip("10.0.1.254")));
    let www = host(&mut n, Server, "社外サイト", (130.0, 110.0), "203.0.113.80/24", "");
    n.link(www, 0, gw, 0);
    // guests may only go there
    let c = n.ip_mut(core).unwrap();
    let rules = crate::netfilter::parse::script(&c.firewall(), "iptables -A FORWARD -s 10.0.30.0/24 -d 10.0.0.0/8 -j DROP\niptables -A FORWARD -s 10.0.40.0/24 -d 10.0.20.0/24 -j DROP\n");
    c.set_firewall(rules.host);
    let sv = host(&mut n, Server, "業務サーバ", (640.0, 60.0), "10.0.1.80/24", "10.0.1.1");
    n.link(sv, 0, core, 7);
    let printer = n.dev(Laptop, "無線プリンタ", 800.0, 440.0);
    let mac = n.devices[&printer].ports[1].mac;
    for (k, a) in ["10.0.1.11", "10.0.1.12"].into_iter().enumerate() {
        let d = host(&mut n, RadiusServer, &format!("AUTH{}", k + 1), (780.0 + 100.0 * k as f32, 110.0 - 50.0 * k as f32), &format!("{a}/24"), "10.0.1.1");
        n.link(d, 0, core, 3 + k);
        let user = |name: &str, password: &str, vlan| RadiusUser { name: name.into(), password: password.into(), vlan, ..Default::default() };
        let conf = &mut n.ip_mut(d).unwrap().radius;
        conf.users = vec![user("tanaka", "eigyo-2024", Some(10)), user("suzuki", "kaihatsu-2024", Some(20))];
        conf.macs = vec![RadiusMac { mac, vlan: Some(40), note: "プリンタ".into() }];
    }
    let desk = n.dev(Pc, "受付PC", 130.0, 440.0);
    n.ip_mut(desk).unwrap().ifaces[0].dhcp_client = true;
    n.link(desk, 0, core, 2);
    n.devices.get_mut(&core).unwrap().switch.as_mut().unwrap().modes[2] = PortMode::Access { vlan: 10 };
    let ssids = vec![
        Ssid { name: "corp".into(), security: Security::Wpa2Enterprise, vlan: 10, fast_roaming: true, ..Default::default() },
        Ssid { name: "iot".into(), passphrase: "kiki-dake".into(), vlan: 40, mac_auth: MacAuth::Radius, ..Default::default() },
        Ssid {
            name: "guest".into(), security: Security::Open, vlan: 30, isolation: true,
            portal: Portal { enabled: true, mode: PortalMode::Local, users: vec!["guest:welcome".into()], ..Default::default() },
            ..Default::default()
        },
    ];
    for (k, x) in [300.0, 660.0].into_iter().enumerate() {
        let ap = n.dev(AccessPoint, &format!("AP{}", k + 1), x, 270.0);
        n.link(ap, 0, core, k);
        trunk(&mut n, core, k);
        trunk(&mut n, ap, 0);
        let a = n.devices.get_mut(&ap).unwrap().ap.as_mut().unwrap();
        a.ssids.clone_from(&ssids);
        a.radius = ["10.0.1.11", "10.0.1.12"].map(|s| RadiusTarget { server: ip(s), secret: "radius-secret".into() }).into();
    }
    let login = |method, user: &str, password: &str| Login { method, user: user.into(), password: password.into(), verify: true };
    let mut joins = vec![(printer, Profile { ssid: "iot".into(), passphrase: "kiki-dake".into(), ..Default::default() })];
    for (t, name, x, y, ssid, login) in [
        (Laptop, "営業 田中のPC", 250.0, 440.0, "corp", login(EapMethod::Peap, "tanaka", "eigyo-2024")),
        (Laptop, "開発 鈴木のPC", 400.0, 400.0, "corp", login(EapMethod::Tls, "suzuki", "")),
        (Smartphone, "来客スマホ", 620.0, 440.0, "guest", Login::default()),
    ] {
        joins.push((n.dev(t, name, x, y), Profile { ssid: ssid.into(), login, ..Default::default() }));
    }
    for (d, p) in joins {
        n.devices.get_mut(&d).unwrap().sta.as_mut().unwrap().profiles = vec![p];
    }
    let wall = |a: [f32; 2], b: [f32; 2], material| Wall { a, b, material };
    use Material::*;
    n.walls = vec![
        wall([70.0, 200.0], [890.0, 200.0], Concrete),
        wall([890.0, 200.0], [890.0, 520.0], Concrete),
        wall([890.0, 520.0], [70.0, 520.0], Glass),
        wall([70.0, 520.0], [70.0, 200.0], Concrete),
        // (with a door)
        wall([500.0, 200.0], [500.0, 330.0], Brick),
        wall([500.0, 390.0], [500.0, 520.0], Brick),
        wall([500.0, 360.0], [690.0, 360.0], Board),
    ];
    rapid(&mut n);
    n
}

/// The wired side of an office: servers, two floors with managed switches,
/// telephones with a PC behind each, a printer and a camera.
pub(crate) fn company() -> Network {
    const DC: &str = "10.0.1.10";
    const MON: &str = "10.0.1.14";
    let mut n = Network::new();
    let core = n.dev(L3Switch, "CORE", 460.0, 190.0);
    for v in [10u16, 20, 50, 60] {
        let mac = crate::MacAddr::generate(core, 0);
        n.ip_mut(core).unwrap().ifaces.push(L3Iface::svi(v, mac));
    }
    for (i, v) in [1, 10, 20, 50, 60].into_iter().enumerate() {
        n.addr(core, i, &format!("10.0.{v}.1/24"));
        if i > 0 {
            n.ip_mut(core).unwrap().ifaces[i].dhcp_relay = vec![ip(DC)];
        }
    }
    n.ip_mut(core).unwrap().mcast.routing = true;
    // the way out
    let gw = n.dev(Router, "GW1", 250.0, 190.0);
    n.addr(gw, 0, "203.0.113.1/24");
    n.addr(gw, 1, "10.0.1.254/24");
    n.link(gw, 1, core, 0);
    let r = n.ip_mut(gw).unwrap();
    (r.ifaces[0].nat, r.ifaces[1].nat) = (NatSide::Outside, NatSide::Inside);
    r.routes.push(StaticRoute { dest: cidr("10.0.0.0/16"), next_hop: ip("10.0.1.1") });
    n.ip_mut(core).unwrap().set_default_gateway(Some(ip("10.0.1.254")));
    let www = host(&mut n, Server, "社外サイト", (90.0, 190.0), "203.0.113.80/24", "");
    n.link(www, 0, gw, 0);

    // the server room
    let servers = [(DirectoryServer, "DC", DC), (FileServer, "FILES", "10.0.1.11"), (MailServer, "MAIL", "10.0.1.12"), (Pbx, "PBX", "10.0.1.13"), (MonitorServer, "MON", MON)];
    let [dc, files, mail, pbx, mon] = std::array::from_fn(|i| {
        let (t, name, a) = servers[i];
        let d = host(&mut n, t, name, (210.0 + 130.0 * i as f32, 50.0), &format!("{a}/24"), "10.0.1.1");
        n.link(d, 0, core, 1 + i);
        n.ip_mut(d).unwrap().dns_server = Some(ip(DC));
        d
    });
    let o = n.ip_mut(dc).unwrap();
    let person = |name: &str, full: &str, group: &str, vlan| Account {
        name: name.into(), password: format!("pw-{name}"), full_name: full.into(), groups: vec![group.into()], vlan, disabled: false,
    };
    o.office.accounts = vec![person("tanaka", "田中", "営業部", Some(10)), person("suzuki", "鈴木", "開発部", Some(20)), person("admin", "管理者", "管理者", None)];
    o.office.computers = vec![crate::desk::Computer { name: "FILES".into(), password: "files-machine-password".into(), ..Default::default() }];
    o.office.policies = vec![
        Policy { name: "営業部".into(), groups: vec!["営業部".into()], drives: vec!["S: //files.corp.example/sales".into()], ..Default::default() },
        Policy { name: "全員".into(), message: "社内のファイルは共有フォルダに保存してください".into(), secure: true, ..Default::default() },
    ];
    o.radius.enabled = true;
    o.dns_zones.push("www.example".into()); // stands for the DNS servers outside
    o.dns_records = vec![
        DnsRecord::a("files.corp.example", ip("10.0.1.11")), DnsRecord::a("mail.corp.example", ip("10.0.1.12")), DnsRecord::a("www.example", ip("203.0.113.80")),
        DnsRecord::new("corp.example", RecordType::Mx, "10 mail.corp.example"),
    ];
    let f = n.ip_mut(files).unwrap();
    f.office.smb = true;
    f.office.machine_password = "files-machine-password".into();
    f.office.shares = vec![
        Share { name: "sales".into(), path: "sales".into(), allowed: vec!["営業部".into()], ..Default::default() },
        Share { name: "public".into(), path: "public".into(), ..Default::default() },
    ];
    f.linux.files.insert("sales/plan.txt".into(), "4月: 新しいお客様を10社訪問する\n".into());
    f.linux.files.insert("public/rules.txt".into(), "席を離れるときは画面をロックすること\n".into());
    n.devices.get_mut(&files).unwrap().wake_on_lan = true;
    for d in [files, mail] {
        let o = &mut n.ip_mut(d).unwrap().office;
        (o.directory_server, o.domain) = (Some(ip(DC)), "corp.example".into());
    }
    n.ip_mut(pbx).unwrap().voice.extensions =
        [("201", "田中"), ("202", "鈴木")].map(|(x, name)| Extension { number: x.into(), password: format!("pw{x}"), name: name.into() }).into();

    // two floors
    let floors = [1, 2].map(|k| {
        let sw = n.dev(Switch, &format!("SW-{k}F"), 230.0 + 460.0 * (k - 1) as f32, 310.0);
        n.addr(sw, 0, &format!("10.0.1.{}/24", k + 1));
        n.link(sw, 7, core, 5 + k);
        trunk(&mut n, sw, 7);
        trunk(&mut n, core, 5 + k);
        n.ip_mut(sw).unwrap().set_default_gateway(Some(ip("10.0.1.1")));
        let g = &mut n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().guard;
        (g.dhcp_snooping, g.arp_inspection, g.loop_detect, g.poe_watts, g.recovery_secs) = (true, true, true, 60, 60);
        g.radius = vec![RadiusTarget { server: ip(DC), secret: "radius-secret".into() }];
        for p in 0..7 {
            *g.port_mut(p) = PortGuard { dot1x: true, mab: true, bpdu_guard: true, storm_pps: 500, voice_vlan: Some(50), ..Default::default() };
        }
        g.port_mut(7).trusted = true;
        sw
    });
    let mut known = vec![];
    for (k, (user, x)) in [("tanaka", 130.0), ("suzuki", 590.0)].into_iter().enumerate() {
        let phone = n.dev(IpPhone, &format!("電話 {}", 201 + k), x, 400.0);
        n.devices.get_mut(&phone).unwrap().power = Power::Poe;
        let v = &mut n.ip_mut(phone).unwrap().voice;
        (v.number, v.password) = (format!("{}", 201 + k), format!("pw{}", 201 + k));
        n.link(phone, 0, floors[k], 0);
        let pc = n.dev(Pc, &format!("PC-{user}"), x, 490.0);
        n.link(pc, 0, phone, 1);
        let d = n.devices.get_mut(&pc).unwrap();
        d.dot1x = Some(Supplicant::new(Login { method: EapMethod::Peap, user: user.into(), password: format!("pw-{user}"), verify: true }));
        let i = d.ip.as_mut().unwrap();
        i.ifaces[0].dhcp_client = true;
        let o = &mut i.office;
        (o.user, o.password, o.mail_server) = (user.into(), format!("pw-{user}"), "mail.corp.example".into());
        (o.directory_server, o.domain) = (Some(ip(DC)), "corp.example".into());
    }
    let printer = n.dev(Printer, "プリンタ", 320.0, 400.0);
    let camera = n.dev(Camera, "玄関カメラ", 780.0, 400.0);
    for (d, sw, vlan, note) in [(printer, floors[0], 10, "プリンタ"), (camera, floors[1], 60, "カメラ")] {
        n.link(d, 0, sw, 1);
        let d = n.devices.get_mut(&d).unwrap();
        d.ip.as_mut().unwrap().ifaces[0].dhcp_client = true;
        known.push((d.ports[0].mac, vlan, note));
    }
    n.devices.get_mut(&camera).unwrap().power = Power::Poe;
    n.ip_mut(camera).unwrap().mcast.stream = Some(Stream { group: ip("239.1.1.1"), port: 5004, kbps: 200 });
    n.ip_mut(mon).unwrap().mcast.join = vec![ip("239.1.1.1")];

    // addresses for everybody from one server
    let d = n.ip_mut(dc).unwrap();
    d.radius.macs = known.iter().map(|(mac, vlan, note)| RadiusMac { mac: *mac, vlan: Some(*vlan), note: (*note).into() }).collect();
    d.dhcp_pools = [10, 20, 50, 60].map(|v| DhcpPool {
        subnet: Some(cidr(&format!("10.0.{v}.0/24"))), start: ip(&format!("10.0.{v}.100")), end: ip(&format!("10.0.{v}.199")), gateway: Some(ip(&format!("10.0.{v}.1"))),
        dns: Some(ip(DC)), lease_secs: 3600, domain: "corp.example".into(), ntp: Some(ip(MON)), sip: (v == 50).then(|| ip("10.0.1.13")), register_dns: true,
        reserved: if v == 10 { vec![(known[0].0, ip("10.0.10.30"))] } else { vec![] },
        ..Default::default()
    }).into();

    // one place to look when something is wrong
    for d in [core, floors[0], floors[1]] {
        let d = n.devices.get_mut(&d).unwrap();
        (d.qos, d.lldp.enabled) = (true, true);
        d.switch.as_mut().unwrap().igmp_snooping = true;
        let i = d.ip.as_mut().unwrap();
        (i.office.ssh, i.office.directory_server, i.office.domain) = (true, Some(ip(DC)), "corp.example".into());
        i.services.telnet = false;
    }
    for d in [core, floors[0], floors[1], gw, dc, files, mail, pbx, printer] {
        let m = &mut n.ip_mut(d).unwrap().manage;
        (m.ntp_from, m.syslog_to, m.trap_to, m.community) = (Some(ip(MON)), Some(ip(MON)), Some(ip(MON)), "public".into());
    }
    n.ip_mut(mon).unwrap().manage.watch = ["10.0.1.1", "10.0.1.2", "10.0.1.3", "10.0.1.10", "10.0.1.11", "10.0.1.12", "10.0.1.13", "10.0.10.30"].map(ip).into();
    rapid(&mut n);
    n
}

/// A company whose people sign in with a provider in the cloud, and reach
/// the web only through a security gateway.
pub(crate) fn cloud() -> Network {
    use crate::cloud::idp::{Access, CloudApp, CloudUser, Demand, Place};
    use crate::cloud::login::{Sso, SsoKind};
    use crate::swg::{Action, Rule};
    const DC: &str = "10.0.1.10";
    const IDP: &str = "login.cloud.test";
    let mut n = Network::new();
    let lan = n.dev(Switch, "社内", 330.0, 280.0);
    let wan = n.dev(Switch, "インターネット", 700.0, 280.0);
    let person = |name: &str, full: &str, group: &str| Account { name: name.into(), password: format!("pw-{name}"), full_name: full.into(), groups: vec![group.into()], ..Default::default() };

    // at home: a directory that is copied to the cloud
    let dc = host(&mut n, DirectoryServer, "DC", (330.0, 90.0), &format!("{DC}/24"), "");
    n.link(dc, 0, lan, 0);
    let d = n.ip_mut(dc).unwrap();
    d.dns_server = Some(ip(DC));
    d.dns_records = vec![DnsRecord::a("swg.corp.example", ip("10.0.1.5"))];
    d.office.accounts = vec![person("tanaka", "田中", "営業部"), person("suzuki", "鈴木", "開発部")];
    d.office.policies = vec![Policy { name: "Web の出口".into(), proxy: "swg.corp.example:3128".into(), corporate_ca: true, message: "Web は SWG を通して見ます".into(), ..Default::default() }];
    (d.http_proxy, d.corporate_ca, d.cloud.sync.enabled) = (Some("swg.corp.example:3128".into()), true, true);
    for (i, user) in ["tanaka", "suzuki"].into_iter().enumerate() {
        let pc = host(&mut n, Pc, &format!("PC-{user}"), (110.0, 200.0 + 170.0 * i as f32), &format!("10.0.1.{}/24", 101 + i), "");
        n.link(pc, 0, lan, 1 + i);
        let p = n.ip_mut(pc).unwrap();
        p.dns_server = Some(ip(DC));
        // (the group policy says the same, but only after the logon)
        (p.http_proxy, p.corporate_ca) = (Some("swg.corp.example:3128".into()), true);
        let o = &mut p.office;
        (o.user, o.password) = (user.into(), format!("pw-{user}"));
        (o.directory_server, o.domain) = (Some(ip(DC)), "corp.example".into());
    }

    // the only way out
    let gw = host(&mut n, Swg, "SWG", (510.0, 280.0), "10.0.1.5/24", "");
    n.addr(gw, 1, "203.0.113.5/24");
    n.link(gw, 0, lan, 7);
    n.link(gw, 1, wan, 7);
    let g = n.ip_mut(gw).unwrap();
    g.dns_server = Some(ip("203.0.113.53"));
    let s = &mut g.swg;
    s.rules.extend([
        Rule { name: "営業部は SNS を使える".into(), who: vec!["営業部".into()], what: vec!["SNS".into()], action: Action::Allow, ..Default::default() },
        Rule { name: "SNS は禁止".into(), what: vec!["SNS".into()], ..Default::default() },
        Rule { name: "ファイル共有は確認してから".into(), what: vec!["ファイル共有".into()], action: Action::Warn, ..Default::default() },
    ]);
    (s.cards, s.my_number, s.keywords, s.tenants) = (true, true, vec!["社外秘".into()], vec!["corp.example".into()]);
    s.login = Sso { enabled: true, client_id: "swg".into(), secret: "swg-secret".into(), ..Default::default() };

    // outside
    let idp = host(&mut n, IdentityProvider, "クラウド ID", (700.0, 90.0), "203.0.113.10/24", "");
    n.link(idp, 0, wan, 0);
    let t = &mut n.ip_mut(idp).unwrap().tenant;
    t.trusted = vec![cidr("203.0.113.5/32")];
    t.users = vec![CloudUser { name: "admin".into(), password: "pw-admin".into(), full_name: "クラウド管理者".into(), groups: vec!["管理者".into()], ..Default::default() }];
    t.apps = vec![
        CloudApp { name: "社員ポータル".into(), client_id: "portal".into(), secret: "portal-secret".into(), redirects: vec!["https://portal.example/signin-oidc".into()], ..Default::default() },
        CloudApp { name: "経費精算".into(), entity: "https://keihi.example".into(), redirects: vec!["https://keihi.example/saml/acs".into()], allowed: vec!["営業部".into(), "管理者".into()], ..Default::default() },
        CloudApp { name: "SWG".into(), client_id: "swg".into(), secret: "swg-secret".into(), redirects: vec!["http://swg.corp.example/signin-oidc".into()], ..Default::default() },
    ];
    t.policies = vec![
        Access { name: "社外からは多要素認証".into(), place: Place::Untrusted, ..Default::default() },
        Access { name: "社外からの経費精算は登録済みの機器だけ".into(), apps: vec!["経費精算".into()], place: Place::Untrusted, demand: Demand::Device, ..Default::default() },
    ];
    let mut names = vec![DnsRecord::a(IDP, ip("203.0.113.10"))];
    for (i, (name, h, x, y)) in [("社員ポータル", "portal.example", 890.0, 150.0), ("経費精算", "keihi.example", 890.0, 250.0), ("SNS", "sns.example", 890.0, 350.0), ("ファイル置き場", "storage.example", 890.0, 450.0)].into_iter().enumerate() {
        let a = format!("203.0.113.{}", 20 + i);
        let sv = host(&mut n, Server, name, (x, y), &format!("{a}/24"), "");
        n.link(sv, 0, wan, 1 + i);
        names.push(DnsRecord::a(h, ip(&a)));
        let sv = n.ip_mut(sv).unwrap();
        sv.services.https_names = vec![h.into()];
        sv.dns_server = Some(ip("203.0.113.53"));
        sv.services.http_message = format!("{name}のページです");
        match i {
            0 => sv.cloud.sso = Sso { enabled: true, client_id: "portal".into(), secret: "portal-secret".into(), ..Default::default() },
            1 => sv.cloud.sso = Sso { enabled: true, kind: SsoKind::Saml, client_id: "https://keihi.example".into(), ..Default::default() },
            3 => {
                sv.linux.files.insert("www/catalog.txt".into(), "商品の一覧\n".into());
                sv.linux.files.insert("www/tool.exe".into(), format!("無料の便利なツール\n{}\n", crate::swg::TEST_MALWARE));
            }
            _ => {}
        }
    }
    let dns = host(&mut n, Server, "外の DNS", (560.0, 450.0), "203.0.113.53/24", "");
    n.link(dns, 0, wan, 5);
    let d = n.ip_mut(dns).unwrap();
    (d.services.dns, d.dns_records) = (true, names);
    let home = host(&mut n, Pc, "自宅のPC", (700.0, 450.0), "203.0.113.200/24", "");
    n.link(home, 0, wan, 6);
    n.ip_mut(home).unwrap().dns_server = Some(ip("203.0.113.53"));
    rapid(&mut n);
    n
}
