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
