//! What an office network needs besides routing and switching.

use netsim_core::eap::{EapMethod, Login};
use netsim_core::guard::{PortGuard, Supplicant, Violation};
use netsim_core::ipnode::{DhcpPool, L3Iface};
use netsim_core::lldp::Power;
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
    n.rt.logs.iter().rev().take(60).map(|l| format!("{} {:?} {}\n", l.time / 1000, l.device, l.text)).collect()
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
