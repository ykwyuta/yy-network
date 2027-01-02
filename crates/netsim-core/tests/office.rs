//! What an office network needs besides routing and switching.

use netsim_core::eap::{EapMethod, Login};
use netsim_core::guard::{PortGuard, Supplicant, Violation};
use netsim_core::ipnode::{DhcpPool, L3Iface};
use netsim_core::lldp::Power;
use netsim_core::resolver::{DnsRecord, RecordType};
use netsim_core::radius::{RadiusMac, RadiusTarget, RadiusUser};
use netsim_core::switch::PortMode;
use netsim_core::{DeviceId, DeviceType, MacAddr, Network, MS, SEC};

fn run(n: &mut Network, ms: u64) {
    let t = n.rt.now + ms * MS;
    n.advance_to(t);
}

fn add(n: &mut Network, t: DeviceType, name: &str) -> DeviceId {
    let id = n.add_device(t, [0.0, 0.0]);
    n.devices.get_mut(&id).unwrap().name = name.into();
    id
}

fn host(n: &mut Network, t: DeviceType, name: &str, a: &str, gw: &str) -> DeviceId {
    let id = add(n, t, name);
    let ip = n.ip_mut(id).unwrap();
    if a.is_empty() {
        ip.ifaces[0].dhcp_client = true;
    } else {
        ip.ifaces[0].addr = Some(a.parse().unwrap());
        ip.set_default_gateway(gw.parse().ok());
    }
    id
}

fn sh(n: &mut Network, dev: DeviceId, cmd: &str) -> String {
    n.ip_mut(dev).unwrap().rt.terminal.clear();
    n.terminal_command(dev, cmd);
    for _ in 0..600 {
        run(n, 50);
        if !n.ip_mut(dev).unwrap().rt.terminal.busy {
            break;
        }
    }
    n.ip_mut(dev).unwrap().rt.terminal.transcript()
}

fn ok(n: &mut Network, from: DeviceId, to: &str) -> bool {
    let out = sh(n, from, &format!("ping -c 2 {to}"));
    out.contains("受信 2") || out.contains("受信=2") || out.contains("2 受信") || out.contains("2/2")
}

fn guard(n: &mut Network, sw: DeviceId, port: usize, f: impl FnOnce(&mut PortGuard)) {
    f(n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().guard.port_mut(port));
}

fn logged(n: &Network, what: &str) -> bool {
    n.rt.logs.iter().any(|l| l.text.contains(what))
}

fn dump(n: &Network) -> String {
    n.rt.logs.iter().rev().filter(|l| !["転送", "送信:", "カプセル化", "TCP"].iter().any(|x| l.text.trim_start().starts_with(x))).take(60).map(|l| format!("{} {:?} {}\n", l.time / 1000, l.device, l.text)).collect()
}

fn addr_of(n: &mut Network, d: DeviceId) -> String {
    n.ip_mut(d).unwrap().ifaces[0].addr.map_or(String::new(), |a| a.addr.to_string())
}

/// An L3 switch with VLANs 1, 10, 20, 30, a RADIUS server and an access switch.
fn campus() -> (Network, DeviceId, DeviceId, DeviceId) {
    let mut n = Network::new();
    let core = add(&mut n, DeviceType::L3Switch, "CORE");
    for v in [10u16, 20, 30] {
        let mac = MacAddr::generate(core, 0);
        n.ip_mut(core).unwrap().ifaces.push(L3Iface::svi(v, mac));
    }
    for (i, v) in [1, 10, 20, 30].into_iter().enumerate() {
        let ip = n.ip_mut(core).unwrap();
        ip.ifaces[i].addr = Some(format!("10.0.{v}.1/24").parse().unwrap());
        ip.dhcp_pools.push(DhcpPool {
            iface: format!("Vlan{v}"), start: format!("10.0.{v}.100").parse().unwrap(), end: format!("10.0.{v}.199").parse().unwrap(),
            gateway: format!("10.0.{v}.1").parse().ok(), dns: None, lease_secs: 3600, ..Default::default()
        });
    }
    let auth = host(&mut n, DeviceType::RadiusServer, "AUTH", "10.0.1.11/24", "10.0.1.1");
    let sw = host(&mut n, DeviceType::Switch, "SW", "10.0.1.2/24", "10.0.1.1");
    n.connect((auth, 0), (core, 0)).unwrap();
    n.connect((sw, 7), (core, 7)).unwrap();
    for (d, p) in [(sw, 7), (core, 7)] {
        n.devices.get_mut(&d).unwrap().switch.as_mut().unwrap().modes[p] = PortMode::Trunk { native: 1, allowed: vec![] };
    }
    for d in [core, sw] {
        n.devices.get_mut(&d).unwrap().switch.as_mut().unwrap().stp.enabled = false;
    }
    guard(&mut n, sw, 7, |g| g.trusted = true);
    (n, core, sw, auth)
}

#[test]
fn users_and_devices_log_in_at_the_switch() {
    let (mut n, _, sw, auth) = campus();
    let pc = host(&mut n, DeviceType::Pc, "PC", "", "");
    let bad = host(&mut n, DeviceType::Pc, "BAD", "", "");
    let printer = host(&mut n, DeviceType::Printer, "PRN", "", "");
    let guest = host(&mut n, DeviceType::Pc, "GUEST", "", "");
    let login = |user: &str, password: &str, method| Some(Supplicant::new(Login { user: user.into(), password: password.into(), method, ..Default::default() }));
    n.devices.get_mut(&pc).unwrap().dot1x = login("tanaka", "pw", EapMethod::Peap);
    n.devices.get_mut(&bad).unwrap().dot1x = login("tanaka", "wrong", EapMethod::Peap);
    for (i, d) in [pc, bad, printer, guest].into_iter().enumerate() {
        n.connect((d, 0), (sw, i)).unwrap();
        guard(&mut n, sw, i, |g| (g.dot1x, g.mab, g.guest_vlan) = (true, true, Some(30)));
    }
    let g = &mut n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().guard;
    g.radius = vec![RadiusTarget { server: "10.0.1.11".parse().unwrap(), secret: "radius-secret".into() }];
    let mac = n.devices[&printer].ports[0].mac;
    let r = &mut n.ip_mut(auth).unwrap().radius;
    r.users = vec![RadiusUser { name: "tanaka".into(), password: "pw".into(), vlan: Some(10), ..Default::default() }];
    r.macs = vec![RadiusMac { mac, vlan: Some(20), note: "プリンタ".into() }];
    n.start_dhcp_clients();
    run(&mut n, 20_000);
    let show = n.devices[&sw].show_guard(n.rt.now);
    assert!(addr_of(&mut n, pc).starts_with("10.0.10."), "{show}\n{}", dump(&n));
    assert!(addr_of(&mut n, printer).starts_with("10.0.20."), "{show}");
    assert!(addr_of(&mut n, guest).starts_with("10.0.30."), "{show}");
    assert_eq!(addr_of(&mut n, bad), "", "{show}");
    assert!(ok(&mut n, pc, "10.0.1.11"));
    let now = n.rt.now;
    assert!(n.ip_mut(auth).unwrap().show_radius(now).contains("tanaka"));
    // unplugged: the next one has to log in again
    let link = n.devices[&pc].ports[0].link.unwrap();
    n.links.get_mut(&link).unwrap().up = false;
    run(&mut n, 200);
    assert!(!n.devices[&sw].show_guard(n.rt.now).contains("許可 (802.1X)"));
    assert!(n.devices[&sw].show_guard(n.rt.now).contains("許可 (MAC認証)"));
    // the configuration survives
    let again = Network::from_json(&n.to_json()).unwrap();
    assert!(again.devices[&sw].switch.as_ref().unwrap().guard.port(0).dot1x && again.devices[&pc].dot1x.is_some());
}

#[test]
fn a_port_knows_its_devices() {
    for v in Violation::ALL {
        let (mut n, _, sw, _) = campus();
        let (a, b) = (host(&mut n, DeviceType::Pc, "A", "10.0.1.50/24", "10.0.1.1"), host(&mut n, DeviceType::Pc, "B", "10.0.1.51/24", "10.0.1.1"));
        let hub = add(&mut n, DeviceType::Hub, "HUB");
        n.connect((a, 0), (hub, 0)).unwrap();
        n.connect((b, 0), (hub, 1)).unwrap();
        n.connect((hub, 2), (sw, 0)).unwrap();
        guard(&mut n, sw, 0, |g| (g.max_macs, g.violation, g.sticky) = (1, v, true));
        assert!(ok(&mut n, a, "10.0.1.1"));
        assert!(!ok(&mut n, b, "10.0.1.1"));
        assert_eq!(ok(&mut n, a, "10.0.1.1"), v != Violation::Shutdown);
        assert_eq!(n.devices[&sw].ports[0].fault.is_some(), v == Violation::Shutdown);
        assert_eq!(n.devices[&sw].switch.as_ref().unwrap().guard.port(0).macs.len(), 1);
    }
}

#[test]
fn false_servers_and_addresses_are_stopped() {
    let (mut n, _, sw, _) = campus();
    let pc = host(&mut n, DeviceType::Pc, "PC", "", "");
    let rogue = host(&mut n, DeviceType::Router, "ROGUE", "192.168.9.1/24", "");
    n.ip_mut(rogue).unwrap().dhcp_pools.push(DhcpPool { iface: "Gi0/0".into(), start: "192.168.9.10".parse().unwrap(), end: "192.168.9.20".parse().unwrap(), lease_secs: 600, ..Default::default() });
    n.connect((rogue, 0), (sw, 0)).unwrap();
    n.connect((pc, 0), (sw, 1)).unwrap();
    let g = &mut n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().guard;
    (g.dhcp_snooping, g.arp_inspection, g.source_guard) = (true, true, true);
    n.start_dhcp_clients();
    run(&mut n, 6000);
    assert!(addr_of(&mut n, pc).starts_with("10.0.1.1"), "{}", dump(&n));
    assert!(logged(&n, "%DHCP_SNOOPING"));
    assert!(ok(&mut n, pc, "10.0.1.11"));
    // somebody takes an address for himself
    n.ip_mut(pc).unwrap().ifaces[0].addr = Some("10.0.1.77/24".parse().unwrap());
    n.ip_mut(pc).unwrap().rt.arp.clear();
    assert!(!ok(&mut n, pc, "10.0.1.11"));
    assert!(logged(&n, "%DAI"));
}

#[test]
fn loops_and_foreign_switches_are_shut_out() {
    // a cable from one wall socket to another, over a cheap hub
    let (mut n, _, sw, _) = campus();
    let pc = host(&mut n, DeviceType::Pc, "PC", "10.0.1.50/24", "10.0.1.1");
    let hub = add(&mut n, DeviceType::Hub, "HUB");
    n.connect((pc, 0), (sw, 0)).unwrap();
    n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().guard.loop_detect = true;
    n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().guard.recovery_secs = 60;
    run(&mut n, 1000);
    n.connect((hub, 0), (sw, 1)).unwrap();
    n.connect((hub, 1), (sw, 2)).unwrap();
    run(&mut n, 4000);
    assert!(logged(&n, "ループ検知"), "{}", dump(&n));
    assert!(ok(&mut n, pc, "10.0.1.11"));
    let l = n.devices[&hub].ports[1].link.unwrap();
    n.remove_link(l);
    run(&mut n, 61_000);
    assert!(n.devices[&sw].ports.iter().all(|p| p.fault.is_none()));

    // BPDU guard and root guard
    for root in [false, true] {
        let (mut n, _, sw, _) = campus();
        let private = add(&mut n, DeviceType::Switch, "PRIVATE");
        n.devices.get_mut(&private).unwrap().switch.as_mut().unwrap().stp.priority = 0;
        n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().stp.enabled = true;
        guard(&mut n, sw, 3, |g| (g.bpdu_guard, g.root_guard) = (!root, root));
        n.connect((private, 0), (sw, 3)).unwrap();
        run(&mut n, 5000);
        assert!(logged(&n, if root { "ルートガード" } else { "BPDUガード" }));
        assert!(n.devices[&sw].switch.as_ref().unwrap().is_root_bridge());
    }
}

#[test]
fn storms_and_isolated_ports() {
    let (mut n, _, sw, _) = campus();
    let (a, b) = (host(&mut n, DeviceType::Pc, "A", "10.0.1.50/24", "10.0.1.1"), host(&mut n, DeviceType::Pc, "B", "10.0.1.51/24", "10.0.1.1"));
    for (i, d) in [a, b].into_iter().enumerate() {
        n.connect((d, 0), (sw, i)).unwrap();
        guard(&mut n, sw, i, |g| (g.isolated, g.storm_pps) = (true, 5));
    }
    assert!(!ok(&mut n, a, "10.0.1.51"));
    assert!(ok(&mut n, a, "10.0.1.1"));
    run(&mut n, 1000);
    for _ in 0..20 {
        n.terminal_command(a, "udp 10.0.1.255 9 x");
        run(&mut n, 10);
        n.ip_mut(a).unwrap().rt.terminal.busy = false;
    }
    assert!(logged(&n, "ストーム制御"), "{}", dump(&n));
}

#[test]
fn a_phone_finds_its_vlan_and_its_power() {
    let (mut n, _, sw, _) = campus();
    let tel = add(&mut n, DeviceType::IpPhone, "TEL");
    let pc = host(&mut n, DeviceType::Pc, "PC", "", "");
    n.devices.get_mut(&tel).unwrap().power = Power::Poe;
    n.connect((tel, 0), (sw, 0)).unwrap();
    n.connect((pc, 0), (tel, 1)).unwrap();
    guard(&mut n, sw, 0, |g| g.voice_vlan = Some(20));
    let d = n.devices.get_mut(&sw).unwrap();
    d.lldp.enabled = true;
    d.switch.as_mut().unwrap().modes[0] = PortMode::Access { vlan: 10 };
    n.start_dhcp_clients();
    run(&mut n, 3000);
    assert!(n.devices[&tel].dead() && addr_of(&mut n, tel).is_empty());
    n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().guard.poe_watts = 60;
    run(&mut n, 15_000);
    assert!(addr_of(&mut n, tel).starts_with("10.0.20."), "{}", dump(&n));
    assert!(addr_of(&mut n, pc).starts_with("10.0.10."), "{}", dump(&n));
    assert!(n.devices[&sw].show_lldp().contains("TEL"));
}

#[test]
fn hosts_make_their_own_ipv6_address() {
    let (mut n, core, sw, _) = campus();
    let pc = host(&mut n, DeviceType::Pc, "PC", "10.0.1.50/24", "10.0.1.1");
    let rogue = add(&mut n, DeviceType::Router, "ROGUE");
    n.connect((pc, 0), (sw, 0)).unwrap();
    n.connect((rogue, 0), (sw, 1)).unwrap();
    for (d, a) in [(core, "2001:db8:1::1/64"), (rogue, "2001:db8:bad::1/64")] {
        let i = &mut n.ip_mut(d).unwrap().ifaces[0];
        (i.addr6, i.ra) = (a.parse().ok(), true);
    }
    n.ip_mut(core).unwrap().ifaces[1].addr6 = "2001:db8:10::1/64".parse().ok();
    n.ip_mut(pc).unwrap().ifaces[0].slaac = true;
    n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().guard.ra_guard = true;
    run(&mut n, 5000);
    let a = n.ip_mut(pc).unwrap().ifaces[0].addr6.unwrap().to_string();
    assert!(a.starts_with("2001:db8:1::ff:fe"), "{a}");
    assert!(logged(&n, "%RA_GUARD"));
    assert!(ok(&mut n, pc, "2001:db8:10::1"), "{}", dump(&n));
    let _ = SEC;
}

#[test]
fn one_dhcp_server_for_all_networks() {
    let (mut n, core, sw, srv) = campus();
    n.ip_mut(core).unwrap().dhcp_pools.clear();
    for i in 1..4 {
        n.ip_mut(core).unwrap().ifaces[i].dhcp_relay = vec!["10.0.1.11".parse().unwrap()];
    }
    let (a, b) = (host(&mut n, DeviceType::Pc, "PC A", "", ""), host(&mut n, DeviceType::Printer, "PRN", "", ""));
    let fixed = n.devices[&b].ports[0].mac;
    for (i, d) in [a, b].into_iter().enumerate() {
        n.connect((d, 0), (sw, i)).unwrap();
        n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().modes[i] = PortMode::Access { vlan: 10 };
    }
    let squatter = host(&mut n, DeviceType::Pc, "SQUATTER", "10.0.10.100/24", "10.0.10.1");
    n.connect((squatter, 0), (sw, 2)).unwrap();
    n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().modes[2] = PortMode::Access { vlan: 10 };
    let ip = n.ip_mut(srv).unwrap();
    ip.dhcp_pools.push(DhcpPool {
        subnet: "10.0.10.0/24".parse().ok(), start: "10.0.10.100".parse().unwrap(), end: "10.0.10.120".parse().unwrap(), dns: "10.0.1.11".parse().ok(), lease_secs: 20,
        reserved: vec![(fixed, "10.0.10.50".parse().unwrap())], excluded: vec!["10.0.10.101".parse().unwrap()], domain: "corp.example".into(), register_dns: true, ..Default::default()
    });
    ip.services.dns = true;
    ip.dns_zones = vec!["corp.example".into()];
    n.start_dhcp_clients();
    run(&mut n, 8000);
    // .100 is taken, .101 is not to be used
    assert_eq!(addr_of(&mut n, a), "10.0.10.102", "{}", dump(&n));
    assert_eq!(addr_of(&mut n, b), "10.0.10.50");
    assert!(logged(&n, "%DUPADDR"));
    // names: short ones belong to the domain from DHCP
    assert!(ok(&mut n, a, "prn"), "{}", dump(&n));
    // the lease goes on as long as the server answers
    run(&mut n, 60_000);
    assert_eq!(addr_of(&mut n, a), "10.0.10.102");
    assert!(logged(&n, "の貸出を更新"));
    n.switch_power(srv, false);
    run(&mut n, 30_000);
    assert_eq!(addr_of(&mut n, a), "");
}

#[test]
fn updates_reach_another_dns_server_if_it_allows_them() {
    for allowed in [true, false] {
        let (mut n, core, sw, srv) = campus();
        let ip = n.ip_mut(srv).unwrap();
        (ip.services.dns, ip.dns_zones, ip.dns_updates) = (true, vec!["corp.example".into()], allowed);
        let p = &mut n.ip_mut(core).unwrap().dhcp_pools[0];
        (p.dns, p.domain, p.register_dns) = ("10.0.1.11".parse().ok(), "corp.example".into(), true);
        let a = host(&mut n, DeviceType::Pc, "PC-A", "", "");
        n.connect((a, 0), (sw, 0)).unwrap();
        n.start_dhcp_clients();
        run(&mut n, 3000);
        assert_eq!(ok(&mut n, a, "pc-a.corp.example"), allowed, "{}", dump(&n));
    }
}

#[test]
fn clocks_messages_and_measurements() {
    let (mut n, core, sw, _) = campus();
    let mon = host(&mut n, DeviceType::MonitorServer, "MON", "10.0.1.20/24", "10.0.1.1");
    let pc = host(&mut n, DeviceType::Pc, "PC", "10.0.1.50/24", "10.0.1.1");
    n.connect((mon, 0), (core, 2)).unwrap();
    n.connect((pc, 0), (sw, 0)).unwrap();
    n.ip_mut(mon).unwrap().manage.watch = vec!["10.0.1.2".parse().unwrap(), "10.0.1.50".parse().unwrap()];
    let m = &mut n.ip_mut(sw).unwrap().manage;
    (m.clock_error_ms, m.community) = (-90_000, "public".into());
    (m.ntp_from, m.syslog_to, m.trap_to) = ("10.0.1.20".parse().ok(), "10.0.1.20".parse().ok(), "10.0.1.20".parse().ok());
    guard(&mut n, sw, 0, |g| g.bpdu_guard = true);
    run(&mut n, 15_000);
    let now = n.rt.now;
    let wrong = n.ip_mut(sw).unwrap().clock(now) - n.ip_mut(mon).unwrap().clock(now);
    assert!(wrong.abs() <= 2, "{wrong} {}", n.ip_mut(sw).unwrap().show_ntp(now));
    let walk = sh(&mut n, mon, "snmpwalk -v2c -c public 10.0.1.2 ifOperStatus");
    assert!(walk.contains("ifOperStatus.1 = INTEGER: 1") && walk.contains("ifOperStatus.2 = INTEGER: 2"), "{walk}");
    assert!(sh(&mut n, mon, "snmpget -v2c -c public 10.0.1.2 sysName.0").contains("STRING: SW"));
    assert!(sh(&mut n, mon, "snmpget -v2c -c wrong 10.0.1.2 sysName.0").contains("タイムアウト"));
    // the PC is switched off
    n.switch_power(pc, false);
    run(&mut n, 45_000);
    let (log, watch) = (n.ip_mut(mon).unwrap().show_syslog(), sh(&mut n, mon, "show monitor"));
    assert!(log.contains("%LINK-3: Fa0/1 がリンクダウン") && log.contains("[SNMPトラップ]") && log.contains("応答しない"), "{log}");
    assert!(watch.contains("停止") && watch.contains("正常") && watch.contains("SW"), "{watch}");
    // and woken up over the network
    n.devices.get_mut(&pc).unwrap().wake_on_lan = true;
    let mac = n.devices[&pc].ports[0].mac;
    sh(&mut n, mon, &format!("wakeonlan {mac}"));
    run(&mut n, 25_000);
    assert!(n.ip_mut(mon).unwrap().show_syslog().contains("復旧"));
}

#[test]
fn names_without_a_server() {
    let (mut n, core, sw, _) = campus();
    let (a, b) = (host(&mut n, DeviceType::Pc, "A", "10.0.1.50/24", "10.0.1.1"), host(&mut n, DeviceType::Printer, "PRN1", "10.0.1.51/24", "10.0.1.1"));
    n.connect((a, 0), (sw, 0)).unwrap();
    n.connect((b, 0), (core, 1)).unwrap();
    assert!(!ok(&mut n, a, "prn1.local"));
    n.ip_mut(b).unwrap().manage.mdns = true;
    assert!(ok(&mut n, a, "prn1.local"), "{}", dump(&n));
}

#[test]
fn pictures_go_only_where_somebody_watches() {
    let (mut n, core, sw, _) = campus();
    let cam = host(&mut n, DeviceType::Camera, "CAM", "10.0.10.9/24", "10.0.10.1");
    let (a, b) = (host(&mut n, DeviceType::Pc, "A", "10.0.1.50/24", "10.0.1.1"), host(&mut n, DeviceType::Pc, "B", "10.0.1.51/24", "10.0.1.1"));
    for (i, d) in [cam, a, b].into_iter().enumerate() {
        n.connect((d, 0), (sw, i)).unwrap();
    }
    for d in [sw, core] {
        n.devices.get_mut(&d).unwrap().switch.as_mut().unwrap().igmp_snooping = true;
    }
    n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().modes[0] = PortMode::Access { vlan: 10 };
    n.ip_mut(core).unwrap().mcast.routing = true;
    n.ip_mut(cam).unwrap().mcast.stream = Some(netsim_core::mcast::Stream { group: "239.1.1.1".parse().unwrap(), port: 5004, kbps: 500 });
    run(&mut n, 2000);
    sh(&mut n, a, "mcast join 239.1.1.1");
    run(&mut n, 5000);
    let show = sh(&mut n, a, "mcast show");
    assert!(show.contains("10.0.10.9 → 239.1.1.1") && show.contains("欠落 0"), "{show}\n{}", dump(&n));
    let count = |n: &Network, d: DeviceId| n.devices[&d].ports[0].count.rx;
    assert!(count(&n, a) > 100 && count(&n, b) < 40, "{} {}", count(&n, a), count(&n, b));
    sh(&mut n, a, "mcast leave 239.1.1.1");
    run(&mut n, 4000);
    let before = count(&n, a);
    run(&mut n, 2000);
    assert!(count(&n, a) < before + 10);
}

/// Two phones at both ends of a slow line.
fn telephones(qos: bool) -> (Network, DeviceId, DeviceId, DeviceId) {
    let (mut n, core, sw, _) = campus();
    let pbx = host(&mut n, DeviceType::Pbx, "PBX", "10.0.1.30/24", "10.0.1.1");
    n.connect((pbx, 0), (core, 1)).unwrap();
    let phones = [(core, 2, "201"), (sw, 0, "202")].map(|(d, p, number)| {
        let t = add(&mut n, DeviceType::IpPhone, number);
        n.connect((t, 0), (d, p)).unwrap();
        let v = &mut n.ip_mut(t).unwrap().voice;
        (v.number, v.password, v.server) = (number.into(), format!("pw{number}"), "10.0.1.30".parse().ok());
        t
    });
    n.ip_mut(pbx).unwrap().voice.extensions =
        ["201", "202"].map(|x| netsim_core::voice::Extension { number: x.into(), password: format!("pw{x}"), name: String::new() }).into();
    for d in [core, sw] {
        n.devices.get_mut(&d).unwrap().qos = qos;
    }
    n.start_dhcp_clients();
    run(&mut n, 12_000);
    (n, phones[0], phones[1], sw)
}

#[test]
fn phones_ring_and_priority_keeps_them_clear() {
    let (mut n, a, b, _) = telephones(false);
    let good = sh(&mut n, a, "call 202 3");
    assert!(good.contains("良好") && good.contains("欠落 0.0%"), "{good}\n{}", dump(&n));
    assert!(n.ip_mut(b).unwrap().show_voice(0).contains("相手が切りました"));
    assert!(sh(&mut n, a, "call 299").contains("使われていません"));
    n.ip_mut(b).unwrap().voice.auto_answer = false;
    sh(&mut n, a, "call 202 0");
    run(&mut n, 2000);
    sh(&mut n, b, "answer");
    run(&mut n, 1000);
    assert!(n.ip_mut(a).unwrap().show_voice(0).contains("通話中"));
    sh(&mut n, a, "hangup");
    run(&mut n, 500);
    assert!(n.ip_mut(b).unwrap().rt.voice.call.is_none());

    // a big download over the same slow line
    let score = |qos| {
        let (mut n, a, _, sw) = telephones(qos);
        let uplink = n.devices[&sw].ports[7].link.unwrap();
        let l = n.links.get_mut(&uplink).unwrap();
        (l.bandwidth_mbps, l.queue_frames) = (2.0, 60);
        let pc = host(&mut n, DeviceType::Pc, "PC", "10.0.1.50/24", "10.0.1.1");
        let web = host(&mut n, DeviceType::Server, "WEB", "10.0.1.60/24", "10.0.1.1");
        let core = n.device_by_name("CORE").unwrap();
        n.connect((pc, 0), (sw, 1)).unwrap();
        n.connect((web, 0), (core, 3)).unwrap();
        for _ in 0..4 {
            n.http_get_path(pc, "10.0.1.60", 80, "/download/3000000");
        }
        run(&mut n, 2000);
        let b = n.device_by_name("202").unwrap();
        sh(&mut n, a, "call 202 6");
        let s = n.ip_mut(b).unwrap().show_voice(0);
        let line = s.lines().find(|l| l.contains("MOS")).unwrap_or_else(|| panic!("{s}")).to_string();
        line.split("MOS ").nth(1).unwrap()[..3].parse::<f64>().unwrap()
    };
    let (plain, first) = (score(false), score(true));
    assert!(first > 4.0 && plain < 3.6, "{plain} {first}");
}

use netsim_core::desk::Account;
use netsim_core::smb::Share;

fn account(name: &str, group: &str) -> Account {
    Account { name: name.into(), password: format!("pw-{name}"), full_name: format!("{name} さん"), groups: vec![group.into()], ..Default::default() }
}

/// A directory, a file server, a mail server, a printer and a PC.
fn desks() -> (Network, [DeviceId; 5]) {
    let (mut n, core, sw, srv) = campus();
    let dc = host(&mut n, DeviceType::DirectoryServer, "DC", "10.0.1.20/24", "10.0.1.1");
    let mail = host(&mut n, DeviceType::MailServer, "MAIL", "10.0.1.21/24", "10.0.1.1");
    let prn = host(&mut n, DeviceType::Printer, "PRN", "10.0.10.30/24", "10.0.10.1");
    let pc = host(&mut n, DeviceType::Pc, "PC", "10.0.10.50/24", "10.0.10.1");
    for (d, to, p) in [(dc, core, 1), (mail, core, 2), (prn, sw, 0), (pc, sw, 1)] {
        n.connect((d, 0), (to, p)).unwrap();
    }
    for p in [0, 1] {
        n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().modes[p] = PortMode::Access { vlan: 10 };
    }
    let server = "10.0.1.20".parse().ok();
    let d = n.ip_mut(dc).unwrap();
    d.office.accounts = vec![account("sato", "営業部"), account("suzuki", "開発部")];
    d.dns_records = ["files A 10.0.1.11", "mail A 10.0.1.21", "@ MX 10 mail.corp.example"].iter().map(|l| {
        let w: Vec<&str> = l.splitn(3, ' ').collect();
        let t = if w[1] == "MX" { RecordType::Mx } else { RecordType::A };
        DnsRecord::new(&if w[0] == "@" { "corp.example".into() } else { format!("{}.corp.example", w[0]) }, t, w[2])
    }).collect();
    let f = n.ip_mut(srv).unwrap();
    (f.office.smb, f.office.directory_server, f.office.domain) = (true, server, "corp.example".into());
    f.office.shares = vec![Share { name: "sales".into(), path: "sales".into(), allowed: vec!["営業部".into()], ..Default::default() }, Share { name: "all".into(), path: "all".into(), read_only: true, ..Default::default() }];
    f.linux.files.insert("sales/plan.txt".into(), "sell more\n".into());
    f.linux.files.insert("all/rules.txt".into(), "be kind\n".into());
    n.ip_mut(mail).unwrap().office.directory_server = server;
    let p = n.ip_mut(pc).unwrap();
    (p.dns_server, p.office.directory_server, p.office.domain, p.office.mail_server) = (server, server, "corp.example".into(), "mail.corp.example".into());
    p.linux.files.insert("report.txt".into(), "line\n".repeat(150));
    run(&mut n, 3000);
    (n, [dc, srv, mail, prn, pc])
}

#[test]
fn a_day_at_the_office() {
    let (mut n, [dc, srv, mail, prn, pc]) = desks();
    assert!(sh(&mut n, pc, "logon sato wrong").contains("パスワードが違います"));
    let s = sh(&mut n, pc, "logon sato pw-sato");
    assert!(s.contains("営業部") && s.contains("ログオンしました"), "{s}\n{}", dump(&n));
    assert!(sh(&mut n, pc, "ldapsearch (&(objectClass=user)(cn=su*))").contains("mail: suzuki@corp.example"));
    // files: the server lets the directory check the login
    let s = sh(&mut n, pc, "smbclient //files.corp.example/sales -c \"ls; get plan.txt; put report.txt; mkdir old; rename report.txt old/r1.txt; ls old; rm plan.txt; get nothing\"");
    assert!(s.contains("plan.txt") && s.contains("10 バイト") && s.contains("r1.txt") && s.contains("plan.txt を削除") && s.contains("nothing: そのファイルはありません"), "{s}\n{}", dump(&n));
    assert_eq!(n.ip_mut(pc).unwrap().linux.files["plan.txt"], "sell more\n");
    assert_eq!(n.ip_mut(srv).unwrap().linux.files["sales/old/r1.txt"].len(), 750);
    assert!(sh(&mut n, pc, "smbclient //files.corp.example/all -c \"get rules.txt; put plan.txt\"").contains("アクセスが拒否"));
    assert!(sh(&mut n, pc, "smbclient //files.corp.example/sales -U suzuki%pw-suzuki").contains("アクセスが拒否"));
    assert!(sh(&mut n, pc, "smbclient //files.corp.example/all -U suzuki%x").contains("パスワードが違い"));
    // printing: 150 lines are 3 pages
    assert!(sh(&mut n, pc, "lp -h 10.0.10.30 -n 2 report.txt").contains("ジョブ 1"), "{}", dump(&n));
    assert!(sh(&mut n, pc, "lpstat -h 10.0.10.30").contains("report.txt"));
    n.ip_mut(prn).unwrap().office.printer.as_mut().unwrap().paper = 4;
    run(&mut n, 15_000);
    assert!(n.ip_mut(prn).unwrap().show_printer().contains("用紙切れ") && logged(&n, "%PRINTER"));
    n.ip_mut(prn).unwrap().office.printer.as_mut().unwrap().paper = 10;
    sh(&mut n, pc, "lp -h 10.0.10.30 --raw report.txt");
    run(&mut n, 12_000);
    let s = n.ip_mut(prn).unwrap().show_printer();
    assert!(s.contains("用紙 5 枚") && s.contains("生データ"), "{s}");
    // mail within the company
    assert!(sh(&mut n, pc, "mail suzuki@corp.example 会議 10時から .").contains("送信しました"), "{}", dump(&n));
    assert!(sh(&mut n, pc, "mail nobody@other.example hello").contains("送信しました"));
    sh(&mut n, pc, "logon suzuki pw-suzuki");
    let s = sh(&mut n, pc, "mail -d");
    assert!(s.contains("1 通") && s.contains("Subject: 会議") && s.contains("10時から ."), "{s}");
    assert!(sh(&mut n, pc, "mail").contains("0 通"));
    run(&mut n, 1000);
    assert!(sh(&mut n, mail, "mailq").contains("送信待ち") || sh(&mut n, mail, "mailq").contains("差出人に返送"), "{}", sh(&mut n, mail, "mailq"));
    // five wrong passwords lock the account
    for _ in 0..6 {
        sh(&mut n, pc, "logon sato x");
    }
    assert!(sh(&mut n, pc, "logon sato pw-sato").contains("ロック"));
    n.ip_mut(dc).unwrap().office.accounts[1].disabled = true;
    assert!(sh(&mut n, pc, "logon suzuki pw-suzuki").contains("無効"));
}

#[test]
fn mail_finds_the_other_company() {
    let (mut n, [dc, _, mail, _, pc]) = desks();
    let core = n.device_by_name("CORE").unwrap();
    let other = host(&mut n, DeviceType::MailServer, "OTHER", "10.0.1.40/24", "10.0.1.1");
    n.connect((other, 0), (core, 4)).unwrap();
    let o = n.ip_mut(other).unwrap();
    o.office.mail_domain = "shop.example".into();
    o.office.accounts = vec![account("mori", "")];
    let d = n.ip_mut(dc).unwrap();
    d.dns_zones.push("shop.example".into());
    d.dns_records.push(DnsRecord::new("shop.example", RecordType::Mx, "10 mx.shop.example"));
    d.dns_records.push(DnsRecord::a("mx.shop.example", "10.0.1.40".parse().unwrap()));
    n.ip_mut(mail).unwrap().dns_server = "10.0.1.20".parse().ok();
    run(&mut n, 2000);
    sh(&mut n, pc, "logon sato pw-sato");
    sh(&mut n, pc, "mail mori@shop.example order 3個");
    sh(&mut n, pc, "mail nobody@shop.example order 3個");
    run(&mut n, 5000);
    assert!(n.ip_mut(other).unwrap().show_mail().contains("mori         1 通"), "{}", n.ip_mut(mail).unwrap().show_mail());
    assert!(sh(&mut n, pc, "mail").contains("配達できませんでした"));
    // no relaying for strangers
    let p = n.ip_mut(pc).unwrap();
    p.office.mail_server = "10.0.1.40".into();
    sh(&mut n, pc, "logoff");
    assert!(sh(&mut n, pc, "mail x@third.example spam").contains("Relay access denied"));
}

#[test]
fn switches_are_managed_over_ssh() {
    let (mut n, [_, _, _, _, pc]) = desks();
    let sw = n.device_by_name("SW").unwrap();
    let o = &mut n.ip_mut(sw).unwrap().office;
    (o.ssh, o.accounts) = (true, vec![account("admin", "")]);
    for d in n.devices.values_mut() {
        d.lldp.enabled = true;
    }
    run(&mut n, 3000);
    let s = sh(&mut n, pc, "ssh admin:pw-admin@10.0.1.2 show lldp");
    assert!(s.contains("ホスト鍵を記録") && s.contains("CORE"), "{s}\n{}", dump(&n));
    assert!(sh(&mut n, pc, "ssh admin:pw-admin@10.0.1.2 ping 10.0.1.1").contains("ttl=64") || sh(&mut n, pc, "ssh admin:pw-admin@10.0.1.2 ping 10.0.1.1").contains("TTL"));
    assert!(sh(&mut n, pc, "ssh admin:nope@10.0.1.2 show arp").contains("Permission denied"));
    assert!(logged(&n, "%SSH"));
    // another switch with the same address
    n.ip_mut(pc).unwrap().rt.desk.ssh_known.insert("10.0.1.2".parse().unwrap(), [1; 32]);
    assert!(sh(&mut n, pc, "ssh admin:pw-admin@10.0.1.2 show arp").contains("★警告"));
}

#[test]
fn the_sample_office_works() {
    let mut n = netsim_core::presets::build("company");
    n.start_dhcp_clients();
    run(&mut n, 25_000);
    let at = |n: &Network, name: &str| {
        let d = n.device_by_name(name).unwrap();
        (d, n.devices[&d].ip.as_ref().unwrap().ifaces.iter().find_map(|i| i.addr).map_or(String::new(), |a| a.addr.to_string()))
    };
    for (name, net) in [("PC-tanaka", "10.0.10."), ("PC-suzuki", "10.0.20."), ("電話 201", "10.0.50."), ("電話 202", "10.0.50."), ("プリンタ", "10.0.10.30"), ("玄関カメラ", "10.0.60.")] {
        let (_, a) = at(&n, name);
        assert!(a.starts_with(net), "{name}: {a:?}\n{}", dump(&n));
    }
    let (pc, _) = at(&n, "PC-tanaka");
    let (suzuki, _) = at(&n, "PC-suzuki");
    assert!(sh(&mut n, pc, "logon").contains("営業部"), "{}", dump(&n));
    run(&mut n, 2000);
    let s = sh(&mut n, pc, "gpresult") + &sh(&mut n, pc, "smbclient S: -c ls") + &sh(&mut n, pc, "klist");
    assert!(s.contains("plan.txt") && s.contains("cifs/files.corp.example"), "{s}\n{}", dump(&n));
    assert!(sh(&mut n, pc, "smbclient //files.corp.example/sales -c \"ls; get plan.txt\"").contains("plan.txt"));
    assert!(sh(&mut n, pc, "lp -h 10.0.10.30 readme.txt").contains("ジョブ"));
    assert!(sh(&mut n, pc, "mail suzuki@corp.example 会議 10時から").contains("送信しました"));
    assert!(sh(&mut n, suzuki, "logon").contains("開発部"));
    assert!(sh(&mut n, suzuki, "mail").contains("会議"));
    assert!(sh(&mut n, suzuki, "smbclient //10.0.1.11/sales -c ls").contains("拒否"));
    let (phone, _) = at(&n, "電話 201");
    let s = sh(&mut n, phone, "call 202 3");
    assert!(s.contains("良好"), "{s}\n{}", dump(&n));
    let s = sh(&mut n, pc, "curl http://www.example/") + &sh(&mut n, pc, "ping -c 1 203.0.113.80") + &sh(&mut n, pc, "nslookup www.example");
    assert!(s.contains("社外サイト"), "{s}");
    assert!(sh(&mut n, pc, "ssh admin:pw-admin@10.0.1.2 show lldp").contains("CORE"));
    let (mon, _) = at(&n, "MON");
    let s = sh(&mut n, mon, "show monitor") + &sh(&mut n, mon, "mcast show");
    assert!(!s.contains("停止") && s.contains("SW-2F") && s.contains("239.1.1.1") && s.contains("欠落 0"), "{s}");
    let (dc, _) = at(&n, "DC");
    assert!(sh(&mut n, dc, "show dns").to_lowercase().contains("suzuki"), "{}", sh(&mut n, dc, "show dns"));
    // the monitor notices a server that is off, and can wake it
    let (files, _) = at(&n, "FILES");
    n.switch_power(files, false);
    run(&mut n, 40_000);
    assert!(sh(&mut n, mon, "show monitor").contains("停止"));
    let mac = n.devices[&files].ports[0].mac;
    sh(&mut n, mon, &format!("wakeonlan {mac}"));
    run(&mut n, 15_000);
    assert!(!n.devices[&files].off && !sh(&mut n, mon, "show monitor").contains("停止"), "{}", dump(&n));
    assert!(n.to_json().len() > 1000 && Network::from_json(&n.to_json()).is_ok());
}

#[test]
fn the_sample_office_protects_itself() {
    let mut n = netsim_core::presets::build("company");
    n.start_dhcp_clients();
    run(&mut n, 15_000);
    let floor = ["SW-1F", "SW-2F"].map(|s| n.device_by_name(s).unwrap());
    // a stranger gets no address
    let pc = add(&mut n, DeviceType::Pc, "GUEST");
    n.ip_mut(pc).unwrap().ifaces[0].dhcp_client = true;
    n.connect((pc, 0), (floor[0], 4)).unwrap();
    // a ring through a switch without spanning tree
    let s = add(&mut n, DeviceType::Switch, "RING");
    n.devices.get_mut(&s).unwrap().switch.as_mut().unwrap().stp.enabled = false;
    n.connect((s, 0), (floor[0], 2)).unwrap();
    n.connect((s, 1), (floor[0], 3)).unwrap();
    n.start_dhcp_clients();
    run(&mut n, 15_000);
    assert!(n.ip_mut(pc).unwrap().ifaces[0].addr.is_none());
    let down = |n: &Network| n.devices[&floor[0]].ports[2..4].iter().filter(|p| p.fault.is_some()).count();
    assert!(down(&n) > 0, "{}", dump(&n));
    // not enough power for the phone and the camera
    n.devices.get_mut(&floor[1]).unwrap().switch.as_mut().unwrap().guard.poe_watts = 10;
    run(&mut n, 2000);
    let dark = ["電話 202", "玄関カメラ"].map(|d| n.devices[&n.device_by_name(d).unwrap()].starved);
    assert_eq!(dark, [false, true]);
}

/// A directory server, a file server, a PC and a mail server with names.
fn domain_lab() -> (Network, [DeviceId; 4]) {
    use netsim_core::smb::Share;
    let mut n = Network::new();
    let sw = add(&mut n, DeviceType::Switch, "SW");
    let list = [(DeviceType::DirectoryServer, "dc1"), (DeviceType::FileServer, "fs"), (DeviceType::Pc, "pc"), (DeviceType::MailServer, "mail")];
    let ids = std::array::from_fn(|i| {
        let d = host(&mut n, list[i].0, list[i].1, &format!("10.1.0.{}/24", i + 1), "10.1.0.254");
        n.connect((d, 0), (sw, i)).unwrap();
        let ip = n.ip_mut(d).unwrap();
        if i == 0 {
            ip.dns_records = ["dc1", "fs", "pc", "mail"].iter().enumerate().map(|(j, h)| DnsRecord::a(&format!("{h}.corp.example"), [10, 1, 0, j as u8 + 1].into())).collect();
        } else {
            ip.dns_server = "10.1.0.1".parse().ok();
        }
        ip.office.domain = "corp.example".into();
        ip.office.mail_domain = "corp.example".into();
        ip.office.directory_server = (i > 0).then(|| "10.1.0.1".parse().unwrap());
        d
    });
    let o = &mut n.ip_mut(ids[0]).unwrap().office;
    o.directory = true;
    o.accounts = vec![account("sato", "sales"), account("ito", "dev")];
    let f = n.ip_mut(ids[1]).unwrap();
    f.office.smb = true;
    f.office.shares = vec![Share { name: "sales".into(), path: "sales".into(), allowed: vec!["sales".into()], encrypt: true, ..Default::default() }];
    f.linux.files.insert("sales/plan.txt".into(), "sell more\n".into());
    (n, ids)
}

#[test]
fn one_login_for_everything() {
    let (mut n, [dc, fs, pc, _]) = domain_lab();
    let out = sh(&mut n, fs, "join corp.example sato wrong");
    assert!(out.contains("パスワードが違います"), "{out}");
    let out = sh(&mut n, fs, "join corp.example sato pw-sato");
    assert!(out.contains("参加しました"), "{out}\n{}", dump(&n));
    assert_eq!(n.ip_mut(dc).unwrap().office.computers[0].name, "FS");
    n.ip_mut(dc).unwrap().office.policies = vec![
        netsim_core::policy::Policy { name: "営業".into(), groups: vec!["sales".into()], drives: vec!["S: //fs.corp.example/sales".into()], ..Default::default() },
        netsim_core::policy::Policy { name: "全員".into(), mail_server: "mail.corp.example".into(), secure: true, ..Default::default() },
    ];
    run(&mut n, 100);
    let out = sh(&mut n, pc, "logon sato pw-sato");
    assert!(out.contains("ログオンしました"), "{out}");
    run(&mut n, 2000);
    let out = sh(&mut n, pc, "gpresult");
    assert!(out.contains("S:") && n.ip_mut(pc).unwrap().office.secure, "{out}\n{}", dump(&n));
    let out = sh(&mut n, pc, "smbclient S: -c ls");
    assert!(out.contains("plan.txt"), "{out}\n{}", dump(&n));
    assert!(logged(&n, "Kerberos のチケットでログオン"), "{}", dump(&n));
    let out = sh(&mut n, pc, "klist");
    assert!(out.contains("krbtgt/CORP.EXAMPLE") && out.contains("cifs/fs.corp.example"), "{out}");
    // clocks that differ too much
    n.ip_mut(pc).unwrap().manage.clock_error_ms = 400_000;
    let out = sh(&mut n, pc, "kinit sato pw-sato");
    assert!(out.contains("時計"), "{out}");
    let out = sh(&mut n, pc, "kinit sato bad");
    assert!(out.contains("パスワードが違います"), "{out}");
}

#[test]
fn mail_and_passwords_are_encrypted() {
    let (mut n, [dc, _, pc, mail]) = domain_lab();
    for d in [dc, mail] {
        n.ip_mut(d).unwrap().office.require_tls = true;
    }
    n.ip_mut(mail).unwrap().office.mail = true;
    n.ip_mut(mail).unwrap().office.secure = true;
    n.ip_mut(pc).unwrap().office.mail_server = "mail.corp.example".into();
    let out = sh(&mut n, pc, "logon sato pw-sato");
    assert!(out.contains("暗号化していない"), "{out}");
    n.ip_mut(pc).unwrap().office.secure = true;
    let out = sh(&mut n, pc, "logon sato pw-sato");
    assert!(out.contains("ログオンしました"), "{out}\n{}", dump(&n));
    let out = sh(&mut n, pc, "mail sato@corp.example hello text");
    assert!(out.contains("送信しました"), "{out}\n{}", dump(&n));
    n.ip_mut(pc).unwrap().office.imap = true;
    let out = sh(&mut n, pc, "mail");
    assert!(out.contains("未読") && out.contains("Subject: hello"), "{out}");
    assert!(sh(&mut n, pc, "mail").contains("既読"));
    // the name in the certificate counts
    n.ip_mut(pc).unwrap().office.mail_server = "10.1.0.4".into();
    assert!(sh(&mut n, pc, "mail").contains("既読"));
    n.ip_mut(dc).unwrap().dns_records.push(DnsRecord::a("post.corp.example", [10, 1, 0, 4].into()));
    n.ip_mut(pc).unwrap().office.mail_server = "post.corp.example".into();
    let out = sh(&mut n, pc, "mail -d");
    assert!(out.contains("証明書に書かれた名前"), "{out}");
}

#[test]
fn keys_copies_and_measurements_with_users() {
    use netsim_core::usm::SnmpUser;
    let (mut n, [_, fs, pc, mail]) = domain_lab();
    let f = n.ip_mut(fs).unwrap();
    f.office.ssh = true;
    f.office.accounts = vec![account("admin", "it")];
    f.manage.snmp_users = vec![SnmpUser { name: "ops".into(), auth: "password1".into(), secret: "password2".into(), sha256: true }];
    sh(&mut n, pc, "ssh-keygen");
    let out = sh(&mut n, pc, "ssh-copy-id admin:pw-admin@10.1.0.2");
    assert!(!out.contains("Permission"), "{out}");
    let out = sh(&mut n, pc, "ssh admin@10.1.0.2 show ssh");
    assert!(logged(&n, "公開鍵でログイン"), "{out}\n{}", dump(&n));
    let data = netsim_core::blob::pack(&(0..200_000u32).map(|i| ((i * 31) >> 3) as u8).collect::<Vec<_>>());
    n.ip_mut(pc).unwrap().linux.files.insert("x.bin".into(), data.clone());
    let out = sh(&mut n, pc, "scp x.bin admin@10.1.0.2:up/");
    assert!(out.contains("200000 バイト"), "{out}\n{}", dump(&n));
    assert!(n.ip_mut(fs).unwrap().linux.files["up/x.bin"] == data);
    let out = sh(&mut n, pc, "scp admin@10.1.0.2:up/x.bin y.bin");
    assert!(out.contains("200000 バイト") && n.ip_mut(pc).unwrap().linux.files["y.bin"] == data, "{out}");
    assert!(sh(&mut n, pc, "sftp admin@10.1.0.2 ls up").contains("x.bin"));
    assert!(sh(&mut n, pc, "smbclient -L 10.1.0.2 -U sato%pw-sato").contains("sales"));
    let out = sh(&mut n, pc, "snmpget -v3 -u ops -a SHA-256 -A password1 -x AES -X password2 10.1.0.2 sysName.0");
    assert!(out.contains("STRING: fs"), "{out}\n{}", dump(&n));
    let out = sh(&mut n, pc, "snmpget -v3 -u ops -a SHA-256 -A password9 -x AES -X password2 10.1.0.2 sysName.0");
    assert!(out.contains("認証パスワード"), "{out}");
    let m = &mut n.ip_mut(mail).unwrap().manage;
    m.snmp_users = vec![SnmpUser { name: "ops".into(), auth: "password1".into(), secret: "password2".into(), sha256: true }];
    m.watch = vec!["10.1.0.2".parse().unwrap()];
    run(&mut n, 15_000);
    let now = n.rt.now;
    assert!(n.ip_mut(mail).unwrap().show_watch(now).contains("fs"), "{}", dump(&n));
}

#[test]
fn what_devices_keep_is_saved() {
    let mut n = netsim_core::presets::build("company");
    n.start_dhcp_clients();
    run(&mut n, 25_000);
    let id = |n: &Network, s: &str| n.device_by_name(s).unwrap();
    let pc = id(&n, "PC-tanaka");
    sh(&mut n, pc, "logon");
    sh(&mut n, pc, "mail suzuki@corp.example 会議 10時から");
    sh(&mut n, pc, "lp -h 10.0.10.30 readme.txt");
    sh(&mut n, pc, "logger saved?");
    run(&mut n, 5000);
    let clock = n.rt.now;
    let json = n.to_json();
    assert!(!n.config_json().contains("会議"));
    let mut n = Network::from_json(&json).unwrap();
    assert_eq!((n.rt.now, &n.to_json()), (clock, &json));
    let of = |n: &Network, s: &str| n.devices[&id(n, s)].ip.as_ref().unwrap().rt.leases.len() + n.devices[&id(n, s)].ip.as_ref().unwrap().rt.desk.mail.boxes.len();
    let served: usize = n.devices.values().filter_map(|d| d.ip.as_ref()).map(|i| i.rt.leases.len()).sum();
    assert!(served >= 4 && of(&n, "MAIL") > 0);
    n.start_dhcp_clients();
    run(&mut n, 25_000);
    let suzuki = id(&n, "PC-suzuki");
    sh(&mut n, suzuki, "logon");
    assert!(sh(&mut n, suzuki, "mail").contains("会議"), "{}", dump(&n));
    // the client goes on with its lease
    let now = n.rt.now;
    assert!(n.ip_mut(pc).unwrap().show_dhcp(now).contains("BOUND"));
}

/// The sample a real PC can join, used here by the PC inside.
#[test]
fn the_sample_domain_is_ready_for_a_real_computer() {
    let mut n = netsim_core::presets::build("domain");
    n.set_real_time(1_798_900_000_000);
    run(&mut n, 3000);
    let pc = n.device_by_name("PC-suzuki").unwrap();
    for (name, want) in [("_ldap._tcp.dc._msdcs.corp.example", "389 dc1.corp.example"), ("_kerberos._udp.corp.example", "88 dc1.corp.example")] {
        let s = sh(&mut n, pc, &format!("nslookup -type=srv {name}"));
        assert!(s.contains(want), "{s}");
    }
    let s = sh(&mut n, pc, "logon");
    assert!(s.contains("dev"), "{s}\n{}", dump(&n));
    run(&mut n, 2000);
    assert!(sh(&mut n, pc, "smbclient //fs1.corp.example/public -c ls").contains("welcome.txt"), "{}", dump(&n));
    assert!(sh(&mut n, pc, "smbclient //dc1.corp.example/sysvol -c ls").contains("corp.example"), "{}", dump(&n));
    assert!(sh(&mut n, pc, "nsupdate winpc.corp.example 10.9.0.2").contains("10.9.0.2"), "{}", dump(&n));
    // the settings for the PC outside
    let gw = n.device_by_name("VPN-GW").unwrap();
    let netsim_core::tunnel::TunnelKind::WireGuard(w) = &mut n.ip_mut(gw).unwrap().tunnels[0].kind else { panic!() };
    let c = w.invite(0, "192.0.2.5:51820", &["192.168.10.0/24".parse().unwrap()], Some(("192.168.10.10".parse().unwrap(), "corp.example"))).unwrap();
    assert!(c.contains("Address = 10.9.0.2/32") && c.contains("DNS = 192.168.10.10, corp.example") && c.contains(&w.public_key()) && !w.peers[0].public_key.is_empty());
}
