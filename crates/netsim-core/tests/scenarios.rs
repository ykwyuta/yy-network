use netsim_core::network::Layer;
use netsim_core::presets;
use netsim_core::{Network, SEC};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

fn run(n: &mut Network, secs: u64) {
    let t = n.rt.now + secs * SEC;
    n.advance_to(t);
}

fn logs(n: &Network, dev: &str) -> Vec<String> {
    let id = n.device_by_name(dev).unwrap();
    n.rt.logs.iter().filter(|l| l.device == Some(id)).map(|l| l.text.clone()).collect()
}

fn has(n: &Network, dev: &str, needle: &str) -> bool {
    logs(n, dev).iter().any(|l| l.contains(needle))
}

fn cidr(s: &str) -> netsim_core::addr::Ipv4Cidr {
    s.parse().unwrap()
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

#[test]
fn lan_ping_and_mac_learning() {
    let mut n = presets::build("lan");
    let pc1 = n.device_by_name("PC1").unwrap();
    n.ping(pc1, ip("192.168.0.12"), 3);
    run(&mut n, 5);
    assert!(has(&n, "PC1", "受信 3, 損失 0%"), "{:#?}", logs(&n, "PC1"));
    let sw = n.device_by_name("SW1").unwrap();
    let table = n.devices[&sw].switch.as_ref().unwrap().table();
    assert_eq!(table.len(), 2);
    // PC3 only saw the ARP broadcast, never the unicast echo
    assert!(has(&n, "SW1", "フラッディング (ブロードキャスト"));
}

#[test]
fn routing_traceroute() {
    let mut n = presets::build("routing");
    let pc1 = n.device_by_name("PC1").unwrap();
    n.traceroute(pc1, ip("10.2.0.10"));
    run(&mut n, 10);
    let l = logs(&n, "PC1");
    assert!(l.iter().any(|s| s.contains("10.1.0.1 ")), "{l:#?}");
    assert!(l.iter().any(|s| s.contains("10.0.12.2 ")), "{l:#?}");
    assert!(l.iter().any(|s| s.contains("10.2.0.10") && s.contains("到達")), "{l:#?}");
}

#[test]
fn vlan_router_on_a_stick() {
    let mut n = presets::build("vlan");
    let a1 = n.device_by_name("PC-A1").unwrap();
    n.ping(a1, ip("192.168.20.11"), 2);
    run(&mut n, 5);
    assert!(has(&n, "PC-A1", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC-A1"));
    // frames on the trunk are tagged
    let tagged = n.rt.trace.iter().filter(|t| t.frame.vlan.is_some()).count();
    assert!(tagged > 0);
}

#[test]
fn firewall_acl() {
    let mut n = presets::build("l3fw");
    let sales = n.device_by_name("営業PC").unwrap();
    let dev = n.device_by_name("開発PC").unwrap();
    n.ping(sales, ip("172.16.0.10"), 1);
    n.ping(dev, ip("172.16.0.10"), 1);
    n.http_get(sales, ip("172.16.0.10"), 80);
    run(&mut n, 8);
    assert!(has(&n, "営業PC", "受信 0"), "{:#?}", logs(&n, "営業PC"));
    assert!(has(&n, "開発PC", "受信 1, 損失 0%"), "{:#?}", logs(&n, "開発PC"));
    assert!(has(&n, "営業PC", "HTTP応答受信: HTTP/1.1 200 OK"), "{:#?}", logs(&n, "営業PC"));
    assert!(has(&n, "FW1", "ステートフル検査"));
}

#[test]
fn hub_repeats_everything() {
    let mut n = presets::build("hub");
    let h = n.device_by_name("H-PC1").unwrap();
    n.ping(h, ip("192.168.1.12"), 1);
    run(&mut n, 3);
    // H-PC3 sees unicast frames not destined to it
    assert!(has(&n, "H-PC3", "自分"), "{:#?}", logs(&n, "H-PC3"));
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[test]
fn nat_dhcp_and_external_bridge() {
    let mut n = presets::build("nat");
    n.start_dhcp_clients();
    run(&mut n, 3);
    let pc1 = n.device_by_name("PC1").unwrap();
    let addr = n.devices[&pc1].ip.as_ref().unwrap().ifaces[0].addr;
    assert!(addr.is_some(), "{:#?}", logs(&n, "PC1"));
    // Outbound PAT
    n.ping(pc1, ip("203.0.113.254"), 2);
    run(&mut n, 4);
    assert!(has(&n, "PC1", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC1"));
    assert!(has(&n, "R1", "NAPT(新規エントリ作成)"));

    // External bridge: a real TCP client reaches the simulated web server
    let port = free_port();
    let echo_port = free_port();
    let inet = n.device_by_name("Internet").unwrap();
    {
        let b = &mut n.ip_mut(inet).unwrap().bridge;
        b[0].listen_port = port;
        b[2].listen_port = echo_port;
        b[1].enabled = false;
        b[3].enabled = false;
        b[4].enabled = false;
    }
    n.sync_bridge(true);
    let client = std::thread::spawn(move || {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.write_all(b"GET /hello HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    });
    let echo = std::thread::spawn(move || {
        let mut s = TcpStream::connect(("127.0.0.1", echo_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.write_all(b"ping-through-nat").unwrap();
        let mut buf = [0u8; 16];
        s.read_exact(&mut buf).unwrap();
        buf.to_vec()
    });
    let start = Instant::now();
    while !(client.is_finished() && echo.is_finished()) && start.elapsed() < Duration::from_secs(20) {
        run(&mut n, 1);
        std::thread::sleep(Duration::from_millis(5));
    }
    let body = client.join().unwrap();
    assert!(body.starts_with("HTTP/1.1 200 OK"), "{body}");
    assert!(body.contains("WebServer"));
    assert!(body.contains("/hello"));
    assert_eq!(echo.join().unwrap(), b"ping-through-nat".to_vec());
    assert!(has(&n, "R1", "静的NAT(ポートフォワード)"));
    n.sync_bridge(false);
    let _ = Layer::L2;
}

#[test]
fn telnet_cli_over_tcp() {
    let mut n = presets::build("nat");
    let port = free_port();
    let inet = n.device_by_name("Internet").unwrap();
    {
        let b = &mut n.ip_mut(inet).unwrap().bridge;
        for m in b.iter_mut() {
            m.enabled = false;
        }
        b[3].enabled = true; // router CLI
        b[3].listen_port = port;
    }
    n.sync_bridge(true);
    let client = std::thread::spawn(move || {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.write_all(b"show ip route\r\nping 192.168.1.10 2\r\n").unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(15) {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(k) => out.extend_from_slice(&buf[..k]),
                Err(_) => break,
            }
            if String::from_utf8_lossy(&out).contains("ping 統計") {
                s.write_all(b"exit\r\n").unwrap();
            }
        }
        String::from_utf8_lossy(&out).to_string()
    });
    let start = Instant::now();
    while !client.is_finished() && start.elapsed() < Duration::from_secs(20) {
        run(&mut n, 1);
        std::thread::sleep(Duration::from_millis(5));
    }
    let out = client.join().unwrap();
    assert!(out.contains("R1>"), "{out}");
    assert!(out.contains("S*"), "{out}");
    assert!(out.contains("受信 2"), "{out}");
}

#[test]
fn json_roundtrip() {
    let n = presets::build("l3fw");
    let s = n.to_json();
    let m = Network::from_json(&s).unwrap();
    assert_eq!(m.devices.len(), n.devices.len());
    assert_eq!(m.links.len(), n.links.len());
    let linked = m.devices.values().flat_map(|d| d.ports.iter()).filter(|p| p.link.is_some()).count();
    assert_eq!(linked, m.links.len() * 2);
}

#[test]
fn trace_ids_are_contiguous() {
    let mut n = presets::build("nat");
    n.start_dhcp_clients();
    run(&mut n, 3);
    let pc1 = n.device_by_name("PC1").unwrap();
    n.ping(pc1, ip("203.0.113.254"), 2);
    run(&mut n, 4);
    let first = n.rt.trace.front().unwrap().id;
    for (i, t) in n.rt.trace.iter().enumerate() {
        assert_eq!(t.id, first + i as u64);
    }
    let last = n.rt.trace.back().unwrap().id;
    assert_eq!(n.trace_get(last).unwrap().id, last);
}

fn link_between(n: &Network, a: &str, b: &str) -> u32 {
    let (a, b) = (n.device_by_name(a).unwrap(), n.device_by_name(b).unwrap());
    let l = n
        .links
        .values()
        .find(|l| (l.a.0 == a && l.b.0 == b) || (l.a.0 == b && l.b.0 == a))
        .unwrap();
    l.id
}

fn stp_states(n: &Network) -> Vec<(String, usize, netsim_core::stp::PortState, netsim_core::stp::PortRole)> {
    stp_states_vlan(n, 1)
}

fn stp_states_vlan(n: &Network, vlan: u16) -> Vec<(String, usize, netsim_core::stp::PortState, netsim_core::stp::PortRole)> {
    let mut v = Vec::new();
    for d in n.devices.values() {
        if let Some(sw) = &d.switch {
            for p in 0..d.ports.len() {
                let Some(inst) = sw.stp_instance(vlan) else { continue };
                if d.ports[p].link.is_some() && inst.ports.get(p).map(|x| x.up).unwrap_or(false) {
                    v.push((d.name.clone(), p, sw.port_state(p, vlan), inst.ports[p].role));
                }
            }
        }
    }
    v
}

#[test]
fn stp_breaks_loop_and_reconverges() {
    use netsim_core::stp::{PortRole, PortState};
    let mut n = presets::build("stp");
    run(&mut n, 30);
    let st = stp_states(&n);
    let blocked: Vec<_> = st.iter().filter(|s| s.2 == PortState::Blocking).collect();
    assert_eq!(blocked.len(), 1, "{st:#?}");
    // SW1 (priority 4096) is the root, so the blocked port is on the SW2-SW3 link
    let sw1 = n.device_by_name("SW1").unwrap();
    assert!(n.devices[&sw1].switch.as_ref().unwrap().is_root_bridge());
    assert_eq!(blocked[0].3, PortRole::Alternate);
    assert_ne!(blocked[0].0, "SW1");

    let sent_before = n.rt.frames_sent;
    let pc1 = n.device_by_name("PC1").unwrap();
    n.ping(pc1, "192.168.10.12", 3);
    run(&mut n, 5);
    assert!(has(&n, "PC1", "受信 3, 損失 0%"), "{:#?}", logs(&n, "PC1"));
    // no broadcast storm: a handful of frames, not thousands
    assert!(n.rt.frames_sent - sent_before < 200, "{}", n.rt.frames_sent - sent_before);

    // Cut SW1-SW3: the alternate port must take over
    let l = link_between(&n, "SW1", "SW3");
    n.links.get_mut(&l).unwrap().up = false;
    run(&mut n, 30);
    let st = stp_states(&n);
    assert!(!st.iter().any(|s| s.2 == PortState::Blocking), "{st:#?}");
    n.ping(pc1, "192.168.10.12", 2);
    run(&mut n, 5);
    assert!(has(&n, "PC1", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC1"));
}

#[test]
fn dns_names_local_forwarded_and_nxdomain() {
    let mut n = presets::build("nat");
    n.start_dhcp_clients();
    run(&mut n, 3);
    let pc1 = n.device_by_name("PC1").unwrap();
    assert_eq!(n.devices[&pc1].ip.as_ref().unwrap().dns_server, Some(ip("192.168.1.1")));
    n.ping(pc1, "web.lan", 2);
    run(&mut n, 4);
    assert!(has(&n, "PC1", "web.lan → 192.168.1.10"), "{:#?}", logs(&n, "PC1"));
    assert!(has(&n, "PC1", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC1"));
    // forwarded to the ISP resolver through NAT
    n.nslookup(pc1, "isp.example");
    run(&mut n, 4);
    assert!(has(&n, "PC1", "isp.example → 203.0.113.254"), "{:#?}", logs(&n, "PC1"));
    assert!(has(&n, "R1", "ルートサーバ 203.0.113.254 から辿る"), "{:#?}", logs(&n, "R1"));
    // cached on R1 now
    let pc2 = n.device_by_name("PC2").unwrap();
    n.nslookup(pc2, "isp.example");
    run(&mut n, 4);
    assert!(has(&n, "R1", "キャッシュから応答"), "{:#?}", logs(&n, "R1"));
    // unknown name
    n.ping(pc1, "nothing.invalid", 1);
    run(&mut n, 8);
    assert!(has(&n, "PC1", "nothing.invalid を解決できません (NXDOMAIN)"), "{:#?}", logs(&n, "PC1"));
}

#[test]
fn dns_iterative_delegation_cname_mx_ptr() {
    let mut n = presets::build("nat");
    n.start_dhcp_clients();
    run(&mut n, 3);
    let pc1 = n.device_by_name("PC1").unwrap();
    // root → referral to example.com (glue) → CNAME www → web
    n.nslookup(pc1, "www.example.com");
    run(&mut n, 4);
    assert!(has(&n, "Internet", "リファーラル"), "{:#?}", logs(&n, "Internet"));
    assert!(has(&n, "R1", "委任 (リファーラル): example.com は ns1.example.com (198.51.100.53)"), "{:#?}", logs(&n, "R1"));
    assert!(has(&n, "PC1", "www.example.com → 198.51.100.53"), "{:#?}", logs(&n, "PC1"));
    // the delegation is cached: the next name in example.com skips the root
    n.nslookup_type(pc1, "example.com", "MX");
    run(&mut n, 4);
    assert!(has(&n, "R1", "キャッシュ済みの example.com のネームサーバ"), "{:#?}", logs(&n, "R1"));
    assert!(has(&n, "PC1", "mail exchanger = 10 mail.example.com"), "{:#?}", logs(&n, "PC1"));
    // local zone: CNAME chased inside the zone, TXT, reverse lookup
    n.nslookup(pc1, "www.lan");
    n.nslookup_type(pc1, "lan", "TXT");
    n.nslookup(pc1, "192.168.1.10");
    run(&mut n, 3);
    assert!(has(&n, "PC1", "www.lan → 192.168.1.10 (CNAME経由: web.lan)"), "{:#?}", logs(&n, "PC1"));
    assert!(has(&n, "PC1", "text = \"yy-network 社内LAN\""), "{:#?}", logs(&n, "PC1"));
    assert!(has(&n, "PC1", "10.1.168.192.in-addr.arpa\tname = web.lan"), "{:#?}", logs(&n, "PC1"));
    // AAAA
    n.nslookup_type(pc1, "v6.example.com", "AAAA");
    run(&mut n, 3);
    assert!(has(&n, "PC1", "2001:db8::53"), "{:#?}", logs(&n, "PC1"));
    // NXDOMAIN below a delegated zone comes from the child, with SOA
    n.nslookup(pc1, "nope.example.com");
    run(&mut n, 4);
    assert!(has(&n, "ExtDNS", "NXDOMAIN (権威, SOA付き)"), "{:#?}", logs(&n, "ExtDNS"));
    assert!(has(&n, "PC1", "nope.example.com を解決できません (NXDOMAIN)"), "{:#?}", logs(&n, "PC1"));
    // HTTP by name across NAT to the external server
    n.http_get(pc1, "www.example.com", 80);
    run(&mut n, 5);
    assert!(has(&n, "PC1", "HTTP GET / を 198.51.100.53:80"), "{:#?}", logs(&n, "PC1"));
    assert!(has(&n, "PC1", "200 OK"), "{:#?}", logs(&n, "PC1"));
}

#[test]
fn ospf_learns_routes_and_reroutes() {
    let mut n = presets::build("ospf");
    run(&mut n, 30);
    let r1 = n.device_by_name("R1").unwrap();
    let routes = n.devices[&r1].ip.as_ref().unwrap().show_routes();
    assert!(routes.contains("O    192.168.3.0/24"), "{routes}\n{:#?}", logs(&n, "R1"));
    assert!(routes.contains("O    10.0.23.0/30"), "{routes}");
    let pc1 = n.device_by_name("PC1").unwrap();
    n.ping(pc1, "192.168.3.11", 2);
    run(&mut n, 4);
    assert!(has(&n, "PC1", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC1"));

    // Cut R1-R2 and R1 must go round through R4
    let l = link_between(&n, "R1", "R2");
    n.links.get_mut(&l).unwrap().up = false;
    run(&mut n, 30);
    let rt = n.devices[&r1].ip.as_ref().unwrap();
    let hit = rt.lookup(ip("10.0.23.1")).unwrap();
    assert_eq!(hit.next_hop, ip("10.0.41.1"), "{}", rt.show_routes());
    n.ping(pc1, "192.168.3.11", 2);
    run(&mut n, 4);
    let l = logs(&n, "PC1");
    assert_eq!(l.iter().filter(|s| s.contains("受信 2, 損失 0%")).count(), 2, "{l:#?}");
}

fn ospf_iface(n: &Network, dev: &str, ifx: usize) -> netsim_core::ospf::OspfIface {
    let d = n.device_by_name(dev).unwrap();
    n.devices[&d].ip.as_ref().unwrap().rt.ospf.ifaces[ifx].clone()
}

#[test]
fn ospf_multi_area_dr_bdr_abr_and_externals() {
    use netsim_core::ospf::IfState;
    let mut n = presets::build("ospf-area");
    run(&mut n, 45);
    // DR/BDR on the backbone segment: R5 has priority 0, R3 has the highest ID
    assert_eq!(ospf_iface(&n, "R3", 0).state, IfState::Dr, "{:#?}", logs(&n, "R3"));
    assert_eq!(ospf_iface(&n, "R2", 0).state, IfState::Backup);
    assert_eq!(ospf_iface(&n, "R1", 0).state, IfState::DrOther);
    assert_eq!(ospf_iface(&n, "R5", 0).state, IfState::DrOther);
    let r1 = n.device_by_name("R1").unwrap();
    let nb = n.devices[&r1].ip.as_ref().unwrap().show_ospf_neighbors(n.rt.now);
    assert!(nb.contains("FULL/DR"), "{nb}");
    assert!(nb.contains("FULL/BDR"), "{nb}");
    assert!(nb.contains("2WAY/DROTHER"), "{nb}"); // R1 and R5 are both DROTHERs
    // the exchange went through ExStart/Exchange/Loading
    assert!(has(&n, "R1", "EXCHANGE"), "{:#?}", logs(&n, "R1"));
    let db = n.devices[&r1].ip.as_ref().unwrap().show_ospf_database(n.rt.now);
    assert!(db.contains("Net Link States (Area 0.0.0.0)"), "{db}");
    assert!(db.contains("Summary Net Link States (Area 0.0.0.1)"), "{db}");
    assert!(db.contains("Type-5 AS External Link States"), "{db}");
    // R4 in area 1 sees the backbone as inter-area routes and the default as E2
    let r4 = n.device_by_name("R4").unwrap();
    let routes = n.devices[&r4].ip.as_ref().unwrap().show_routes();
    assert!(routes.contains("O IA 192.168.3.0/24"), "{routes}\n{:#?}", logs(&n, "R4"));
    assert!(routes.contains("O IA 10.0.0.0/24"), "{routes}");
    assert!(routes.contains("O E2 0.0.0.0/0"), "{routes}");
    assert!(routes.contains("O E2 198.51.100.0/24"), "{routes}");
    // R3 reaches area 1 through the ABR
    let r3 = n.device_by_name("R3").unwrap();
    let routes3 = n.devices[&r3].ip.as_ref().unwrap().show_routes();
    assert!(routes3.contains("O IA 192.168.4.0/24"), "{routes3}");
    assert!(routes3.contains("O    192.168.1.0/24"), "{routes3}");
    let pc4 = n.device_by_name("PC4").unwrap();
    n.ping(pc4, "192.168.3.11", 2);
    n.ping(pc4, "203.0.113.254", 2);
    run(&mut n, 5);
    let l = logs(&n, "PC4");
    assert_eq!(l.iter().filter(|s| s.contains("受信 2, 損失 0%")).count(), 2, "{l:#?}");

    // R3 loses the backbone segment: R2 takes over as DR and traffic to
    // 192.168.3.0/24 goes over the R2-R3 link
    let l = link_between(&n, "R3", "SW0");
    n.links.get_mut(&l).unwrap().up = false;
    run(&mut n, 30);
    assert_eq!(ospf_iface(&n, "R2", 0).state, IfState::Dr, "{:#?}", logs(&n, "R2"));
    assert_eq!(ospf_iface(&n, "R1", 0).dr, ip("10.0.0.2"));
    let rt = n.devices[&r1].ip.as_ref().unwrap();
    let hit = rt.lookup(ip("192.168.3.11")).unwrap();
    assert_eq!(hit.next_hop, ip("10.0.0.2"), "{}", rt.show_routes());
    n.ping(pc4, "192.168.3.11", 2);
    run(&mut n, 5);
    let l = logs(&n, "PC4");
    assert_eq!(l.iter().filter(|s| s.contains("受信 2, 損失 0%")).count(), 3, "{l:#?}");
}

#[test]
fn presets_forward_immediately_without_loops() {
    // switch ports facing hosts/routers are edge ports: no STP delay
    for (name, _) in presets::PRESETS.iter().filter(|(n, _)| !matches!(*n, "stp" | "pvst" | "mstp")) {
        let mut n = presets::build(name);
        run(&mut n, 1);
        let st = stp_states(&n);
        let waiting: Vec<_> = st.iter().filter(|s| s.2 != netsim_core::stp::PortState::Forwarding).collect();
        assert!(waiting.is_empty(), "{name}: {waiting:#?}");
    }
}

fn set_rstp(n: &mut Network) {
    for d in n.devices.values_mut() {
        if let Some(sw) = &mut d.switch {
            sw.stp.mode = netsim_core::stp::StpMode::Rstp;
        }
    }
}

#[test]
fn rstp_converges_with_proposal_agreement_and_fails_over_at_once() {
    use netsim_core::stp::{PortRole, PortState};
    let mut n = presets::build("stp");
    set_rstp(&mut n);
    // 802.1D would need 2 x Forward Delay (8 s); RSTP converges in ms
    run(&mut n, 1);
    let st = stp_states(&n);
    let disc: Vec<_> = st.iter().filter(|s| s.2 != PortState::Forwarding).collect();
    assert_eq!(disc.len(), 1, "{st:#?}");
    assert_eq!(disc[0].2, PortState::Discarding);
    assert_eq!(disc[0].3, PortRole::Alternate);
    assert!(has(&n, "SW2", "Proposal を受信") || has(&n, "SW3", "Proposal を受信"), "{:#?}", logs(&n, "SW2"));
    assert!(has(&n, "SW1", "Agreement を受信"), "{:#?}", logs(&n, "SW1"));
    let pc1 = n.device_by_name("PC1").unwrap();
    n.ping(pc1, "192.168.10.12", 2);
    run(&mut n, 3);
    assert!(has(&n, "PC1", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC1"));

    // cut the root port of the blocked switch: its alternate port takes over
    let blocked = disc[0].0.clone();
    let l = link_between(&n, "SW1", &blocked);
    n.links.get_mut(&l).unwrap().up = false;
    let t = n.rt.now + 50 * netsim_core::MS;
    n.advance_to(t);
    let st = stp_states(&n);
    assert!(st.iter().all(|s| s.2 == PortState::Forwarding), "{st:#?}");
    assert!(has(&n, &blocked, "Alternate が即座に昇格"), "{:#?}", logs(&n, &blocked));
    n.ping(pc1, "192.168.10.12", 2);
    run(&mut n, 3);
    let l = logs(&n, "PC1");
    assert_eq!(l.iter().filter(|s| s.contains("受信 2, 損失 0%")).count(), 2, "{l:#?}");
}

#[test]
fn rstp_falls_back_to_stp_with_legacy_neighbour() {
    let mut n = presets::build("stp");
    set_rstp(&mut n);
    let sw3 = n.device_by_name("SW3").unwrap();
    n.devices.get_mut(&sw3).unwrap().switch.as_mut().unwrap().stp.mode = netsim_core::stp::StpMode::Stp;
    run(&mut n, 30);
    assert!(has(&n, "SW1", "802.1D (旧STP) のBPDUを受信"), "{:#?}", logs(&n, "SW1"));
    let pc1 = n.device_by_name("PC1").unwrap();
    n.ping(pc1, "192.168.10.12", 2);
    run(&mut n, 3);
    assert!(has(&n, "PC1", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC1"));
}

#[test]
fn pvst_blocks_a_different_link_per_vlan() {
    use netsim_core::stp::PortState;
    let mut n = presets::build("pvst");
    run(&mut n, 2);
    let sw1 = n.device_by_name("SW1").unwrap();
    let sw2 = n.device_by_name("SW2").unwrap();
    assert!(n.devices[&sw1].switch.as_ref().unwrap().stp_instance(10).unwrap().is_root());
    assert!(n.devices[&sw2].switch.as_ref().unwrap().stp_instance(20).unwrap().is_root());
    let blocked = |vlan| {
        let st = stp_states_vlan(&n, vlan);
        let b: Vec<_> = st.iter().filter(|s| s.2 != PortState::Forwarding).map(|s| (s.0.clone(), s.1)).collect();
        assert_eq!(b.len(), 1, "VLAN {vlan}: {st:#?}");
        b[0].clone()
    };
    let b10 = blocked(10);
    let b20 = blocked(20);
    assert_ne!(b10, b20);
    // VLAN 10: root SW1 → the SW2-SW3 link is blocked
    assert_ne!(b10.0, "SW1");
    // VLAN 20: root SW2 → the SW1-SW3 link is blocked
    assert_ne!(b20.0, "SW2");
    for (src, dst) in [("PC-A10", "192.168.10.12"), ("PC-B20", "192.168.20.12")] {
        let id = n.device_by_name(src).unwrap();
        n.ping(id, dst, 2);
    }
    run(&mut n, 3);
    assert!(has(&n, "PC-A10", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC-A10"));
    assert!(has(&n, "PC-B20", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC-B20"));
}

#[test]
fn mstp_instances_block_different_links() {
    use netsim_core::stp::PortState;
    let mut n = presets::build("mstp");
    run(&mut n, 2);
    let sw = |name: &str| n.devices[&n.device_by_name(name).unwrap()].switch.as_ref().unwrap();
    assert!(sw("SW1").stp_instance(10).unwrap().is_root());
    assert!(sw("SW2").stp_instance(20).unwrap().is_root());
    assert!(sw("SW1").stp_instance(1).unwrap().is_root(), "CIST root");
    // VLAN 10 and 11 share MSTI 1
    assert_eq!(sw("SW3").stp_instance(10).unwrap().vlan, 1);
    assert_eq!(sw("SW3").stp_instance(11).unwrap().vlan, 1);
    let blocked = |vlan| {
        let st = stp_states_vlan(&n, vlan);
        let b: Vec<_> = st.iter().filter(|s| s.2 != PortState::Forwarding).map(|s| (s.0.clone(), s.1)).collect();
        assert_eq!(b.len(), 1, "VLAN {vlan}: {st:#?}");
        b[0].clone()
    };
    let b10 = blocked(10);
    let b20 = blocked(20);
    assert_ne!(b10, b20);
    assert_ne!(b10.0, "SW1");
    assert_ne!(b20.0, "SW2");
    // one BPDU per port carries every instance
    let mst: Vec<_> = n
        .rt
        .trace
        .iter()
        .filter_map(|t| match &t.frame.payload {
            netsim_core::packet::EtherPayload::Bpdu(b) => Some(b.clone()),
            _ => None,
        })
        .collect();
    assert!(!mst.is_empty());
    assert!(mst.iter().all(|b| b.version == 3), "only MST BPDUs");
    assert!(mst.iter().any(|b| b.summary().contains("MST BPDU [CAMPUS] MSTI×2")), "{:?}", mst.last());
    assert!(mst.iter().all(|b| b.encode().len() >= 102));
    let show = n.devices[&n.device_by_name("SW3").unwrap()].switch.as_ref().unwrap().show_stp(&["Gi0/0".into(), "Gi0/1".into(), "Gi0/2".into(), "Gi0/3".into()]);
    for (src, dst) in [("PC-A10", "192.168.10.12"), ("PC-B20", "192.168.20.12")] {
        let id = n.device_by_name(src).unwrap();
        n.ping(id, dst, 2);
    }
    run(&mut n, 3);
    assert!(has(&n, "PC-A10", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC-A10"));
    assert!(has(&n, "PC-B20", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC-B20"));
    assert!(show.contains("MSTI 1") && show.contains("CIST"), "{show}");
}

#[test]
fn mstp_region_mismatch_makes_boundary_port() {
    use netsim_core::stp::PortState;
    let mut n = presets::build("mstp");
    let s3 = n.device_by_name("SW3").unwrap();
    n.devices.get_mut(&s3).unwrap().switch.as_mut().unwrap().stp.mst.region = "OTHER".into();
    run(&mut n, 3);
    assert!(has(&n, "SW3", "別リージョンとの境界"), "{:#?}", logs(&n, "SW3"));
    let sw3 = n.devices[&s3].switch.as_ref().unwrap();
    assert_eq!(sw3.stp_rt.boundary.len(), 2);
    // the loop is still broken: exactly one blocked inter-switch port in every VLAN
    for vlan in [1, 10, 20] {
        let mut st = Vec::new();
        for name in ["SW1", "SW2", "SW3"] {
            let sw = n.devices[&n.device_by_name(name).unwrap()].switch.as_ref().unwrap();
            for p in 0..2 {
                st.push((name, p, sw.port_state(p, vlan)));
            }
        }
        let b = st.iter().filter(|s| s.2 != PortState::Forwarding).count();
        assert_eq!(b, 1, "VLAN {vlan}: {st:#?}");
    }
    let pc = n.device_by_name("PC-A10").unwrap();
    n.ping(pc, "192.168.10.12", 2);
    run(&mut n, 3);
    assert!(has(&n, "PC-A10", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC-A10"));
}

#[test]
fn tcp_congestion_control_over_a_slow_link() {
    let mut n = presets::build("routing");
    // R1-R2 becomes a 2 Mbps bottleneck with a short queue on R2's side
    let l = link_between(&n, "R1", "R2");
    {
        let lk = n.links.get_mut(&l).unwrap();
        lk.bandwidth_mbps = 2.0;
        lk.queue_frames = 8;
    }
    let pc1 = n.device_by_name("PC1").unwrap();
    n.http_get_path(pc1, "10.2.0.10", 80, "/download/300000");
    run(&mut n, 30);
    let pc = logs(&n, "PC1");
    let sv = logs(&n, "SV1");
    let all = [pc.clone(), sv.clone()].concat();
    assert!(all.iter().any(|l| l.contains("スロースタート")), "{sv:#?}");
    assert!(
        all.iter().any(|l| l.contains("高速再送") || l.contains("再送タイムアウト")),
        "{sv:#?}"
    );
    assert!(has(&n, "R2", "テールドロップ") || has(&n, "R1", "テールドロップ"));
    // the whole body arrived despite the losses
    assert!(pc.iter().any(|l| l.contains("HTTP応答受信: HTTP/1.1 200 OK") && l.contains("bytes")), "{pc:#?}");
    let got = pc.iter().find(|l| l.contains("HTTP応答受信")).unwrap();
    let n_bytes: usize = got.split('(').nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
    assert!(n_bytes > 300_000, "{got}");
}

fn set_mtu(n: &mut netsim_core::network::Network, dev: &str, iface: usize, mtu: u16) {
    let d = n.device_by_name(dev).unwrap();
    n.ip_mut(d).unwrap().ifaces[iface].mtu = mtu;
}

#[test]
fn ip_fragmentation_and_reassembly() {
    let mut n = presets::build("routing");
    set_mtu(&mut n, "R1", 1, 576);
    set_mtu(&mut n, "R2", 0, 576);
    let pc1 = n.device_by_name("PC1").unwrap();
    n.ping_ex(pc1, "10.2.0.10", 2, 1400, false);
    run(&mut n, 5);
    assert!(has(&n, "R1", "個のフラグメントに分割"), "{:#?}", logs(&n, "R1"));
    assert!(has(&n, "SV1", "フラグメント再構築完了"), "{:#?}", logs(&n, "SV1"));
    // the reply is fragmented by R2 and rebuilt by PC1
    assert!(has(&n, "R2", "個のフラグメントに分割"));
    assert!(has(&n, "PC1", "フラグメント再構築完了"));
    assert!(has(&n, "PC1", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC1"));
}

#[test]
fn dont_fragment_gets_icmp_frag_needed() {
    let mut n = presets::build("routing");
    set_mtu(&mut n, "R1", 1, 576);
    let pc1 = n.device_by_name("PC1").unwrap();
    n.ping_ex(pc1, "10.2.0.10", 1, 1400, true);
    run(&mut n, 5);
    assert!(has(&n, "R1", "DF=1 (分割禁止)"), "{:#?}", logs(&n, "R1"));
    assert!(has(&n, "PC1", "ネクストホップMTU 576"), "{:#?}", logs(&n, "PC1"));
}

#[test]
fn tcp_path_mtu_discovery() {
    let mut n = presets::build("routing");
    set_mtu(&mut n, "R1", 1, 576);
    set_mtu(&mut n, "R2", 0, 576);
    let pc1 = n.device_by_name("PC1").unwrap();
    n.http_get_path(pc1, "10.2.0.10", 80, "/download/20000");
    run(&mut n, 10);
    assert!(has(&n, "SV1", "Path MTU Discovery"), "{:#?}", logs(&n, "SV1"));
    let pc = logs(&n, "PC1");
    assert!(pc.iter().any(|l| l.contains("HTTP応答受信: HTTP/1.1 200 OK")), "{pc:#?}");
    // no router had to fragment TCP (DF set)
    assert!(!has(&n, "R2", "個のフラグメントに分割"));
}

#[test]
fn rip_learns_routes_and_reroutes() {
    let mut n = presets::build("rip");
    run(&mut n, 25);
    let r1 = n.device_by_name("R1").unwrap();
    let routes = n.devices[&r1].ip.as_ref().unwrap().show_routes();
    assert!(routes.contains("R    192.168.3.0/24"), "{routes}\n{:#?}", logs(&n, "R1"));
    assert!(routes.contains("[120/2]"), "{routes}");
    assert!(routes.contains("R    10.0.23.0/30"), "{routes}");
    let pc1 = n.device_by_name("PC1").unwrap();
    n.ping(pc1, "192.168.3.11", 2);
    run(&mut n, 4);
    assert!(has(&n, "PC1", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC1"));
    // poison reverse: R2 advertises R1's LAN back to R1 as unreachable
    assert!(has(&n, "R1", "RIP: 10.0.12.2 から Response"), "{:#?}", logs(&n, "R1"));

    // which way does R1 go? cut that link
    let first = n.devices[&r1].ip.as_ref().unwrap().lookup(ip("10.0.23.1")).unwrap().next_hop;
    let (peer, other) = if first == ip("10.0.12.2") { ("R2", ip("10.0.41.1")) } else { ("R4", ip("10.0.12.2")) };
    let l = link_between(&n, "R1", peer);
    n.links.get_mut(&l).unwrap().up = false;
    run(&mut n, 15);
    assert!(has(&n, "R1", "トリガードアップデート"));
    let rt = n.devices[&r1].ip.as_ref().unwrap();
    let hit = rt.lookup(ip("192.168.3.11")).unwrap();
    assert_eq!(hit.next_hop, other, "{}\n{}", rt.show_routes(), rt.show_rip(n.rt.now));
    n.ping(pc1, "192.168.3.11", 2);
    run(&mut n, 4);
    let l = logs(&n, "PC1");
    assert_eq!(l.iter().filter(|s| s.contains("受信 2, 損失 0%")).count(), 2, "{l:#?}");
}

#[test]
fn rip_invalid_timer_expires_silent_neighbour() {
    let mut n = presets::build("rip");
    run(&mut n, 25);
    // R3 stops speaking RIP without any link going down
    let r3 = n.device_by_name("R3").unwrap();
    n.ip_mut(r3).unwrap().rip.enabled = false;
    run(&mut n, 90);
    assert!(has(&n, "R2", "invalidタイマー"), "{:#?}", logs(&n, "R2"));
    assert!(has(&n, "R2", "flushタイマー"));
    let r1 = n.device_by_name("R1").unwrap();
    let routes = n.devices[&r1].ip.as_ref().unwrap().show_routes();
    assert!(!routes.contains("192.168.3.0"), "{routes}");
}

#[test]
fn bgp_sessions_routes_and_best_path() {
    let mut n = presets::build("bgp");
    run(&mut n, 20);
    let r1 = n.device_by_name("R1").unwrap();
    let node = n.devices[&r1].ip.as_ref().unwrap();
    let sum = node.show_bgp_summary(n.rt.now);
    assert_eq!(node.rt.bgp.peers.values().filter(|p| p.state == netsim_core::bgp::BgpState::Established).count(), 3, "{sum}\n{:#?}", logs(&n, "R1"));
    assert!(has(&n, "R1", "OpenConfirm"));
    let routes = node.show_routes();
    assert!(routes.contains("B    192.168.3.0/24"), "{routes}\n{}", node.show_bgp());
    // shortest AS path wins: directly from AS65002
    let hit = node.lookup(ip("192.168.3.11")).unwrap();
    assert_eq!(hit.next_hop, ip("10.0.13.2"), "{}", node.show_bgp());
    assert!(node.show_bgp().contains("AS_PATH が短い"), "{}", node.show_bgp());
    // R2 learns external routes over iBGP with R1 as next hop (next-hop-self)
    let r2 = n.device_by_name("R2").unwrap();
    let n2 = n.devices[&r2].ip.as_ref().unwrap();
    let hit = n2.lookup(ip("192.168.4.11")).unwrap();
    assert_eq!(hit.next_hop, ip("10.0.12.1"), "{}", n2.show_bgp());
    assert!(n2.show_routes().contains("[200/"), "{}", n2.show_routes());
    // R3 must not accept its own AS back (loop prevention), and sees R2's LAN
    assert!(n.devices[&n.device_by_name("R3").unwrap()].ip.as_ref().unwrap().show_bgp().contains("192.168.2.0/24"));
    let pc2 = n.device_by_name("PC2").unwrap();
    n.ping(pc2, "192.168.3.11", 2);
    n.ping(pc2, "192.168.4.11", 2);
    run(&mut n, 4);
    let l = logs(&n, "PC2");
    assert_eq!(l.iter().filter(|s| s.contains("受信 2, 損失 0%")).count(), 2, "{l:#?}");

    // policy: prefer AS65003 for everything (LOCAL_PREF 200 inbound)
    n.ip_mut(r1).unwrap().bgp.neighbors[2].local_pref = Some(200);
    let k = n.ip_mut(r1).unwrap().bgp.neighbors[2].addr;
    // a route refresh: bounce the session so the new policy applies
    n.ip_mut(r1).unwrap().bgp.neighbors[2].enabled = false;
    run(&mut n, 1);
    n.ip_mut(r1).unwrap().bgp.neighbors[2].enabled = true;
    run(&mut n, 15);
    let node = n.devices[&r1].ip.as_ref().unwrap();
    let hit = node.lookup(ip("192.168.3.11")).unwrap();
    assert_eq!(hit.next_hop, k, "{}", node.show_bgp());
    assert!(node.show_bgp().contains("LOCAL_PREF が大きい"));

    // the AS65003 link fails: hold timer / TCP loss → back to the direct path
    let l = link_between(&n, "R1", "R4");
    n.links.get_mut(&l).unwrap().up = false;
    run(&mut n, 40);
    let node = n.devices[&r1].ip.as_ref().unwrap();
    let hit = node.lookup(ip("192.168.3.11")).unwrap();
    assert_eq!(hit.next_hop, ip("10.0.13.2"), "{}\n{}", node.show_bgp(), node.show_bgp_summary(n.rt.now));
    assert!(has(&n, "R1", "ホールドタイマー満了"), "{:#?}", logs(&n, "R1"));
}

#[test]
fn bgp_wrong_remote_as_is_refused() {
    let mut n = presets::build("bgp");
    let r3 = n.device_by_name("R3").unwrap();
    n.ip_mut(r3).unwrap().bgp.neighbors[0].remote_as = 65009;
    run(&mut n, 15);
    assert!(has(&n, "R3", "AS番号不一致") || has(&n, "R1", "Bad Peer AS"), "{:#?}", logs(&n, "R3"));
}

fn set_area(n: &mut Network, dev: &str, area: netsim_core::ospf::OspfArea) {
    let d = n.device_by_name(dev).unwrap();
    let o = &mut n.ip_mut(d).unwrap().ospf;
    o.areas.retain(|a| a.id != area.id);
    o.areas.push(area);
}

fn routes_of(n: &Network, dev: &str) -> String {
    n.devices[&n.device_by_name(dev).unwrap()].ip.as_ref().unwrap().show_routes()
}

#[test]
fn ospf_stub_and_totally_stubby_areas() {
    use netsim_core::ospf::{AreaKind, OspfArea};
    let mut n = presets::build("ospf-area");
    for r in ["R1", "R4"] {
        set_area(&mut n, r, OspfArea { id: 1, kind: AreaKind::Stub, ..Default::default() });
    }
    run(&mut n, 45);
    let r4 = routes_of(&n, "R4");
    assert!(r4.contains("O IA 0.0.0.0/0"), "{r4}\n{:#?}", logs(&n, "R4"));
    assert!(r4.contains("O IA 192.168.3.0/24"), "{r4}");
    assert!(!r4.contains("O E2"), "{r4}");
    let pc4 = n.device_by_name("PC4").unwrap();
    n.ping(pc4, "203.0.113.254", 2);
    run(&mut n, 4);
    assert!(has(&n, "PC4", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC4"));

    for r in ["R1", "R4"] {
        set_area(&mut n, r, OspfArea { id: 1, kind: AreaKind::TotallyStub, ..Default::default() });
    }
    run(&mut n, 10);
    let r4 = routes_of(&n, "R4");
    assert!(r4.contains("O IA 0.0.0.0/0"), "{r4}");
    assert!(!r4.contains("192.168.3.0"), "{r4}");
}

#[test]
fn ospf_stub_flag_mismatch_blocks_adjacency() {
    use netsim_core::ospf::{AreaKind, OspfArea};
    let mut n = presets::build("ospf-area");
    set_area(&mut n, "R4", OspfArea { id: 1, kind: AreaKind::Stub, ..Default::default() });
    run(&mut n, 30);
    assert!(has(&n, "R4", "エリア種別フラグ不一致"), "{:#?}", logs(&n, "R4"));
    assert!(!routes_of(&n, "R4").contains("O IA"), "{}", routes_of(&n, "R4"));
}

#[test]
fn ospf_nssa_type7_translated_to_type5() {
    use netsim_core::ospf::{AreaKind, OspfArea};
    let mut n = presets::build("ospf-area");
    for r in ["R1", "R4"] {
        set_area(&mut n, r, OspfArea { id: 1, kind: AreaKind::Nssa, ..Default::default() });
    }
    let r4 = n.device_by_name("R4").unwrap();
    {
        let x = n.ip_mut(r4).unwrap();
        x.ospf.redistribute_static = true;
        x.routes.push(netsim_core::ipnode::StaticRoute { dest: cidr("172.16.0.0/16"), next_hop: ip("192.168.4.11") });
    }
    run(&mut n, 45);
    let r1 = routes_of(&n, "R1");
    assert!(r1.contains("O N2 172.16.0.0/16"), "{r1}\n{:#?}", logs(&n, "R1"));
    let r3 = routes_of(&n, "R3");
    assert!(r3.contains("O E2 172.16.0.0/16"), "{r3}");
    let r4s = routes_of(&n, "R4");
    assert!(!r4s.contains("O E2"), "{r4s}");
    assert!(r4s.contains("O IA 192.168.3.0/24"), "{r4s}");
    let db = n.devices[&n.device_by_name("R1").unwrap()].ip.as_ref().unwrap().show_ospf_database(n.rt.now);
    assert!(db.contains("Type-7 AS External Link States (NSSA)"), "{db}");
}

#[test]
fn ospf_area_range_summarises() {
    use netsim_core::ospf::{AreaRange, OspfArea};
    let mut n = presets::build("ospf-area");
    set_area(&mut n, "R1", OspfArea { id: 1, ranges: vec![AreaRange { prefix: cidr("192.168.4.0/22"), advertise: true }], ..Default::default() });
    run(&mut n, 45);
    let r3 = routes_of(&n, "R3");
    assert!(r3.contains("O IA 192.168.4.0/22"), "{r3}");
    assert!(!r3.contains("192.168.4.0/24"), "{r3}");
    assert!(r3.contains("10.0.14.0/30"), "{r3}");
}

#[test]
fn ospf_md5_authentication() {
    use netsim_core::ospf::{OspfArea, OspfAuth};
    let mut n = presets::build("ospf-area");
    let md5 = |k: &str| OspfArea { id: 0, auth: OspfAuth::Md5 { key_id: 1, key: k.into() }, ..Default::default() };
    for r in ["R1", "R2", "R3"] {
        set_area(&mut n, r, md5("s3cret"));
    }
    set_area(&mut n, "R5", md5("wrong"));
    run(&mut n, 45);
    assert!(has(&n, "R5", "MD5ダイジェスト不一致"), "{:#?}", logs(&n, "R5"));
    let r1 = n.device_by_name("R1").unwrap();
    let nb = n.devices[&r1].ip.as_ref().unwrap().show_ospf_neighbors(n.rt.now);
    assert!(nb.contains("FULL"), "{nb}");
    assert!(!nb.contains("5.5.5.5"), "{nb}");
    assert!(routes_of(&n, "R1").contains("O    192.168.3.0/24"));
    assert!(!routes_of(&n, "R1").contains("192.168.5.0"));
}

#[test]
fn ospf_equal_cost_multipath() {
    let mut n = presets::build("ospf");
    run(&mut n, 30);
    let r1 = n.device_by_name("R1").unwrap();
    let node = n.devices[&r1].ip.as_ref().unwrap();
    let routes = node.show_routes();
    assert!(routes.contains("等コスト 2 経路"), "{routes}");
    let r = node.rt.ospf.routes.iter().find(|r| r.dest == cidr("192.168.3.0/24")).unwrap();
    assert_eq!(r.next_hops, vec![ip("10.0.12.2"), ip("10.0.41.1")]);
    // different flows can take different paths
    let a = node.lookup_from(Some(ip("192.168.1.11")), ip("192.168.3.11")).unwrap();
    assert!(a.desc.contains("ECMP"), "{}", a.desc);
}

#[test]
fn ospf_virtual_link_reaches_detached_area() {
    let mut n = presets::build("ospf-vlink");
    let r1 = n.device_by_name("R1").unwrap();
    let r4 = n.device_by_name("R4").unwrap();
    let vl1 = std::mem::take(&mut n.ip_mut(r1).unwrap().ospf.virtual_links);
    let vl4 = std::mem::take(&mut n.ip_mut(r4).unwrap().ospf.virtual_links);
    run(&mut n, 45);
    // without the virtual link area 2 is cut off from the backbone
    assert!(!routes_of(&n, "R3").contains("192.168.6.0"), "{}", routes_of(&n, "R3"));
    n.ip_mut(r1).unwrap().ospf.virtual_links = vl1;
    n.ip_mut(r4).unwrap().ospf.virtual_links = vl4;
    run(&mut n, 40);
    assert!(has(&n, "R1", "仮想リンク → 4.4.4.4"), "{:#?}", logs(&n, "R1"));
    let r3 = routes_of(&n, "R3");
    assert!(r3.contains("O IA 192.168.6.0/24"), "{r3}\n{}", routes_of(&n, "R4"));
    let nb = n.devices[&r1].ip.as_ref().unwrap().show_ospf_interfaces();
    assert!(nb.contains("VIRTUAL_LINK"), "{nb}");
    let pc3 = n.device_by_name("PC3").unwrap();
    n.ping(pc3, "192.168.6.11", 2);
    run(&mut n, 4);
    assert!(has(&n, "PC3", "受信 2, 損失 0%"), "{:#?}", logs(&n, "PC3"));
}

#[test]
fn ipv6_static_routing_neighbor_discovery_and_tcp() {
    use netsim_core::device::DeviceType;
    use netsim_core::ipv6::{Ipv6Payload, StaticRoute6};
    use netsim_core::packet::{checksum, EtherPayload};

    let mut n = Network::new();
    let pc = n.add_device(DeviceType::Pc, [0.0, 0.0]);
    let r = n.add_device(DeviceType::Router, [100.0, 0.0]);
    let server = n.add_device(DeviceType::Server, [200.0, 0.0]);
    n.connect((pc, 0), (r, 0)).unwrap();
    n.connect((r, 1), (server, 0)).unwrap();
    for (device, iface, addr) in [
        (pc, 0, "2001:db8:1::2/64"),
        (r, 0, "2001:db8:1::1/64"),
        (r, 1, "2001:db8:2::1/64"),
        (server, 0, "2001:db8:2::2/64"),
    ] {
        let iface = &mut n.ip_mut(device).unwrap().ifaces[iface];
        iface.addr6 = Some(addr.parse().unwrap());
        iface.addr = None;
        iface.dhcp_client = false;
    }
    for (device, gateway) in [(pc, "2001:db8:1::1"), (server, "2001:db8:2::1")] {
        n.ip_mut(device).unwrap().routes6.push(StaticRoute6 {
            dest: "::/0".parse().unwrap(),
            next_hop: gateway.parse().unwrap(),
        });
    }
    n.ip_mut(server).unwrap().services.http = true;
    let mut n = Network::from_json(&n.to_json()).unwrap();
    n.ping(pc, "2001:db8:2::2", 2);
    n.traceroute(pc, "2001:db8:2::2");
    n.http_get(pc, "2001:db8:2::2", 80);
    run(&mut n, 5);
    let pc_name = &n.devices[&pc].name;
    assert!(has(&n, pc_name, "受信 2, 損失 0%"), "{:?}", logs(&n, pc_name));
    assert!(has(&n, pc_name, "1  2001:db8:1::1"), "{:?}", logs(&n, pc_name));
    assert!(has(&n, pc_name, "HTTP応答受信: HTTP/1.1 200 OK"), "{:?}", logs(&n, pc_name));
    assert!(n.rt.trace.iter().any(|t| t.frame.summary().contains("Neighbor Solicitation")));
    n.ip_mut(r).unwrap().ifaces[1].mtu = 1280;
    n.ping_ex(pc, "2001:db8:2::2", 1, 1400, false);
    run(&mut n, 3);
    let pc_name = &n.devices[&pc].name;
    assert!(has(&n, pc_name, "Packet Too Big (MTU 1280)"), "{:?}", logs(&n, pc_name));

    // Verify the IPv6 pseudo-header checksum in transmitted TCP and ICMPv6 packets.
    for trace in &n.rt.trace {
        let EtherPayload::Ipv6(packet) = &trace.frame.payload else { continue };
        let bytes = packet.encode();
        assert_eq!(trace.frame.wire_len(), trace.frame.encode().len());
        let mut pseudo = bytes[8..40].to_vec();
        pseudo.extend_from_slice(&((bytes.len() - 40) as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, bytes[6]]);
        pseudo.extend_from_slice(&bytes[40..]);
        assert_eq!(checksum(&pseudo, 0), 0);
        if matches!(packet.payload, Ipv6Payload::Tcp(_)) {
            assert_eq!(&trace.frame.encode()[12..14], &[0x86, 0xdd]);
        }
    }
}

#[test]
fn dns_tcp_fallback_and_axfr_authorization() {
    use netsim_core::device::DeviceType;
    use netsim_core::dns::DnsMessage;
    use netsim_core::packet::IpPayload;
    use netsim_core::resolver::{DnsRecord, RecordType};

    let mut n = Network::new();
    let pc = n.add_device(DeviceType::Pc, [0.0, 0.0]);
    let resolver = n.add_device(DeviceType::Router, [100.0, 0.0]);
    let server = n.add_device(DeviceType::Server, [200.0, 0.0]);
    n.connect((pc, 0), (resolver, 0)).unwrap();
    n.connect((resolver, 1), (server, 0)).unwrap();
    for (dev, iface, addr) in [(pc, 0, "192.0.2.1/24"), (resolver, 0, "192.0.2.2/24"),
        (resolver, 1, "198.51.100.1/24"), (server, 0, "198.51.100.2/24")]
    {
        let iface = &mut n.ip_mut(dev).unwrap().ifaces[iface];
        iface.addr = Some(cidr(addr));
        iface.dhcp_client = false;
    }
    let client = n.ip_mut(pc).unwrap();
    client.dns_server = Some(ip("192.0.2.2"));
    client.set_default_gateway(Some(ip("192.0.2.2")));
    let recursor = n.ip_mut(resolver).unwrap();
    recursor.services.dns = true;
    recursor.dns_forwarder = Some(ip("198.51.100.2"));
    let authority = n.ip_mut(server).unwrap();
    authority.services.dns = true;
    authority.set_default_gateway(Some(ip("198.51.100.1")));
    authority.dns_zones.push("example.test".into());
    for i in 0..20 {
        authority.dns_records.push(DnsRecord::new("bulk.example.test", RecordType::Txt,
            &format!("part-{i}-{}", "x".repeat(205))));
    }

    n.nslookup_type(pc, "bulk.example.test", "TXT");
    run(&mut n, 8);
    let client_name = n.devices[&pc].name.clone();
    let resolver_name = &n.devices[&resolver].name;
    assert!(has(&n, &client_name, "DNS over TCP"), "{:?}", logs(&n, &client_name));
    assert!(has(&n, resolver_name, "DNS over TCP"), "{:?}", logs(&n, resolver_name));
    assert!(n.devices[&pc].ip.as_ref().unwrap().rt.dns.cache.values().any(|entry| entry.rrs.len() == 20));
    assert!(n.rt.trace.iter().any(|t| matches!(t.frame.ipv4().map(|p| &p.payload), Some(IpPayload::Udp(u))
        if DnsMessage::decode(&u.payload).is_some_and(|m| m.truncated && m.answers.is_empty()))));

    n.ip_mut(pc).unwrap().dns_server = Some(ip("198.51.100.2"));
    n.nslookup_type(pc, "example.test", "AXFR");
    run(&mut n, 4);
    assert!(has(&n, &client_name, "REFUSED"));

    n.ip_mut(server).unwrap().dns_transfer_clients = vec![ip("192.0.2.1")];
    n.nslookup_type(pc, "example.test", "AXFR");
    run(&mut n, 4);
    assert!(has(&n, &client_name, "ゾーン転送 22 レコード"), "{:?}", logs(&n, &client_name));

    let authority = n.ip_mut(server).unwrap();
    authority.dns_server = Some(ip("198.51.100.2"));
    authority.dns_transfer_clients.push(ip("198.51.100.2"));
    n.nslookup_type(server, "example.test", "AXFR");
    run(&mut n, 5);
    let server_name = &n.devices[&server].name;
    assert!(has(&n, server_name, "ゾーン転送 22 レコード"), "{:?}", logs(&n, server_name));
}

#[test]
fn dnssec_validates_direct_zone_with_pinned_public_key() {
    use netsim_core::device::DeviceType;
    use netsim_core::resolver::{DnsRecord, RecordType};

    let mut n = Network::new();
    let pc = n.add_device(DeviceType::Pc, [0.0, 0.0]);
    let server = n.add_device(DeviceType::Server, [100.0, 0.0]);
    n.connect((pc, 0), (server, 0)).unwrap();
    let client = n.ip_mut(pc).unwrap();
    client.ifaces[0].dhcp_client = false;
    client.ifaces[0].addr = Some(cidr("192.0.2.1/24"));
    client.ifaces[0].addr6 = Some("2001:db8::1/64".parse().unwrap());
    client.dns_server = Some(ip("192.0.2.2"));
    let authority = n.ip_mut(server).unwrap();
    authority.ifaces[0].addr = Some(cidr("192.0.2.2/24"));
    authority.ifaces[0].addr6 = Some("2001:db8::2/64".parse().unwrap());
    authority.services.dns = true;
    authority.dns_zones.push("signed.test".into());
    authority.dns_signing_seed = Some("scenario-signing-key".into());
    authority.dns_records.push(DnsRecord::new("host.signed.test", RecordType::Aaaa, "2001:db8::2"));
    let anchors = authority.dns_signing_keys();
    n.ip_mut(pc).unwrap().dns_trust_anchors = anchors;

    n.ping(pc, "host.signed.test", 1);
    n.nslookup_type(pc, "absent.signed.test", "A");
    run(&mut n, 3);
    let name = n.devices[&pc].name.clone();
    assert!(has(&n, &name, "受信 1, 損失 0%"), "{:?}", logs(&n, &name));
    assert!(has(&n, &name, "DNSSEC 検証成功: absent.signed.test"), "{:?}", logs(&n, &name));
    assert!(has(&n, &name, "NXDOMAIN"));

    n.ip_mut(pc).unwrap().dns_trust_anchors[0].key = [0; 32];
    n.nslookup_type(pc, "host.signed.test", "AAAA");
    run(&mut n, 2);
    assert!(has(&n, &name, "DNSSEC 検証失敗"));
}

#[test]
fn ospf_database_descriptions_span_multiple_packets_at_interface_mtu() {
    use netsim_core::device::DeviceType;
    use netsim_core::ipnode::StaticRoute;
    use netsim_core::ospf::{NbrState, OspfBody};
    use netsim_core::packet::IpPayload;

    let mut n = Network::new();
    let master = n.add_device(DeviceType::Router, [0.0, 0.0]);
    let slave = n.add_device(DeviceType::Router, [100.0, 0.0]);
    for (dev, host, subnet) in [(master, 2, 1), (slave, 1, 2)] {
        let node = n.ip_mut(dev).unwrap();
        node.ospf.enabled = true;
        node.ospf.redistribute_static = true;
        node.ifaces[0].addr = Some(cidr(&format!("192.0.2.{host}/24")));
        node.ifaces[0].ospf = true;
        node.ifaces[0].ospf_p2p = true;
        node.ifaces[0].mtu = 224;
        let count = if dev == slave { 32 } else { 16 };
        for i in 0..count {
            node.routes.push(StaticRoute { dest: cidr(&format!("10.{subnet}.{i}.0/24")), next_hop: ip("192.0.2.254") });
        }
    }
    // Let each router originate its own database before they become neighbors.
    run(&mut n, 5);
    n.connect((master, 0), (slave, 0)).unwrap();
    run(&mut n, 35);
    for dev in [master, slave] {
        let node = n.devices[&dev].ip.as_ref().unwrap();
        assert!(node.rt.ospf.neighbors.values().any(|n| n.state == NbrState::Full));
        assert_eq!(node.rt.ospf.lsdb.values().filter(|e| e.lsa.header().ls_type == 5).count(), 48);
        let dbds: Vec<_> = n.rt.trace.iter().filter(|trace| trace.from.0 == dev)
            .filter_map(|trace| {
                let packet = trace.frame.ipv4()?;
                let IpPayload::Ospf(ospf) = &packet.payload else { return None };
                let OspfBody::Dbd(dbd) = &ospf.body else { return None };
                Some((packet, dbd))
            }).collect();
        assert!(dbds.iter().any(|(_, d)| !d.init && d.more && !d.headers.is_empty()));
        assert!(dbds.iter().all(|(p, d)| p.encode().len() <= 224 && d.mtu == 224));
    }
}

#[test]
fn web_terminal_uses_virtual_dns_http_tls_and_tcp() {
    use netsim_core::packet::IpPayload;

    let mut n = Network::from_json(&presets::build("web").to_json()).unwrap();
    let terminal = n.device_by_name("TerminalServer").unwrap();
    let http = n.device_by_name("HTTPServer").unwrap();
    let https = n.device_by_name("HTTPSServer").unwrap();

    for cmd in ["ip addr", "ss -lnt", "dig @192.0.2.10 https.web.test A", "ping -4 -c 1 https.web.test",
        "nc -zv https.web.test 443", "nc -zv https.web.test 80",
        "curl -i http://http.web.test/", "curl -I https://https.web.test/", "curl https://https.web.test/"]
    {
        n.terminal_command(terminal, cmd);
        run(&mut n, 4);
        assert!(!n.devices[&terminal].ip.as_ref().unwrap().rt.terminal.busy, "{cmd}");
    }

    let text = n.devices[&terminal].ip.as_ref().unwrap().rt.terminal.transcript();
    assert!(text.contains("192.0.2.10/24"), "{text}");
    assert!(text.contains("LISTEN  *:53"), "{text}");
    assert!(text.contains("アドレス: 192.0.2.43"), "{text}");
    assert!(text.contains("受信 1, 損失 0%"), "{text}");
    assert!(text.contains("192.0.2.43:443 TCP 接続成功"), "{text}");
    assert!(text.contains("192.0.2.43:80 TCP 接続が拒否"), "{text}");
    assert!(text.contains("HTTP サーバからの応答です。"), "{text}");
    let head = text.split("$ curl -I https://https.web.test/").nth(1).unwrap()
        .split("$ curl https://https.web.test/").next().unwrap();
    assert!(head.contains("HTTP/1.1 200 OK") && !head.contains("<!DOCTYPE"), "{head}");
    assert!(text.contains("HTTPS サーバからの応答です。"), "{text}");
    assert!(n.devices[&https].ip.as_ref().unwrap().rt.terminal.transcript().is_empty());
    assert!(has(&n, "TerminalServer", "HTTPS: TLS ハンドシェイク完了"));
    assert!(n.https_ca_pem().unwrap().starts_with("-----BEGIN CERTIFICATE-----"));

    let segments = n.rt.trace.iter().filter_map(|trace| {
        let packet = trace.frame.ipv4()?;
        let IpPayload::Tcp(tcp) = &packet.payload else { return None };
        (!tcp.payload.is_empty()).then_some(tcp)
    });
    let mut saw_tls = false;
    let mut saw_http = false;
    for tcp in segments {
        if tcp.src_port == 443 || tcp.dst_port == 443 {
            saw_tls |= tcp.payload.starts_with(&[0x16, 0x03]);
            assert!(!tcp.payload.windows(8).any(|bytes| bytes == b"HTTP/1.1"));
        }
        if tcp.src_port == 80 && tcp.payload.starts_with(b"HTTP/1.1 200") {
            saw_http = true;
        }
    }
    assert!(saw_tls && saw_http);
    assert!(n.devices[&http].ip.as_ref().unwrap().services.http);

    n.terminal_command(terminal, "tcpdump -n -i eth0 -c 2");
    n.ping(https, "192.0.2.10", 1);
    run(&mut n, 3);
    let console = &n.devices[&terminal].ip.as_ref().unwrap().rt.terminal;
    assert!(!console.busy);
    assert!(console.transcript().contains("2 フレームをキャプチャしました"));
}

#[test]
fn web_terminal_verifies_certificate_name_and_ipv6_address() {
    use netsim_core::resolver::DnsRecord;

    let mut n = presets::build("web");
    let terminal = n.device_by_name("TerminalServer").unwrap();
    let https = n.device_by_name("HTTPSServer").unwrap();
    let node = n.ip_mut(terminal).unwrap();
    node.dns_records.push(DnsRecord::a("wrong.web.test", ip("192.0.2.43")));
    node.ifaces[0].addr6 = Some("2001:db8::10/64".parse().unwrap());
    n.ip_mut(https).unwrap().ifaces[0].addr6 = Some("2001:db8::43/64".parse().unwrap());

    n.terminal_command(terminal, "curl https://wrong.web.test/");
    run(&mut n, 4);
    let text = n.ip_mut(terminal).unwrap().rt.terminal.transcript();
    assert!(text.contains("certificate") && !text.contains("HTTPS サーバからの応答です。"), "{text}");
    assert!(!n.ip_mut(terminal).unwrap().rt.terminal.busy);

    n.terminal_command(terminal, "clear");
    n.terminal_command(terminal, "ping -6 -c 1 2001:db8::43");
    run(&mut n, 3);
    assert!(n.ip_mut(terminal).unwrap().rt.terminal.transcript().contains("受信 1, 損失 0%"));
    n.terminal_command(terminal, "curl https://[2001:db8::43]/");
    run(&mut n, 4);
    let text = n.ip_mut(terminal).unwrap().rt.terminal.transcript();
    assert!(text.contains("HTTPS サーバからの応答です。"), "{text}");
    assert!(!n.ip_mut(terminal).unwrap().rt.terminal.busy);
}

#[test]
fn a_short_simulation_slice_preserves_pending_timestamps_and_long_links() {
    use netsim_core::device::DeviceType;
    use netsim_core::packet::{EtherPayload, EthernetFrame};
    use netsim_core::MacAddr;

    let mut n = Network::new();
    let a = n.add_device(DeviceType::Pc, [0.0, 0.0]);
    let b = n.add_device(DeviceType::Pc, [1.0, 0.0]);
    let c = n.add_device(DeviceType::Pc, [0.0, 1.0]);
    let d = n.add_device(DeviceType::Pc, [1.0, 1.0]);
    let long = n.connect((a, 0), (b, 0)).unwrap();
    n.connect((c, 0), (d, 0)).unwrap();
    n.links.get_mut(&long).unwrap().delay_us = 20 * SEC;
    for node in [a, c] {
        n.run_device(node, None, |_, ctx| {
            ctx.out.push((0, EthernetFrame {
                src: MacAddr::generate(node, 0),
                dst: MacAddr::BROADCAST,
                vlan: None,
                payload: EtherPayload::Raw { ethertype: 0x9000, data: vec![0; 64] },
            }));
        });
    }

    n.advance_slice(7 * SEC, Duration::ZERO);
    assert_eq!(n.rt.now, 0);
    assert_eq!(n.pending_events(), 2);
    n.advance_to(7 * SEC);
    assert_eq!(n.rt.now, 7 * SEC);
    assert_eq!(n.in_flight().map(|trace| trace.link).collect::<Vec<_>>(), vec![long]);
    n.clear_trace();
    assert_eq!(n.in_flight().count(), 1);
    n.remove_link(long);
    n.advance_to(21 * SEC);
    assert_eq!(n.in_flight().count(), 0);
    assert_eq!(n.pending_events(), 0);
}

#[test]
fn learning_lan_case_is_repaired_by_restoring_the_access_link() {
    let mut n = Network::from_json(&presets::build("case-lan").to_json()).unwrap();
    let pc1 = n.device_by_name("PC1").unwrap();
    let pc2 = n.device_by_name("PC2").unwrap();
    n.terminal_command(pc1, "ip link");
    n.ping(pc1, "192.168.0.100", 2);
    n.ping(pc2, "192.168.0.100", 2);
    run(&mut n, 6);
    assert!(n.ip_mut(pc1).unwrap().rt.terminal.transcript().contains("NO-CARRIER"));
    assert!(has(&n, "PC1", "受信 0, 損失 100%"));
    assert!(has(&n, "PC2", "受信 2, 損失 0%"));

    let access = link_between(&n, "PC1", "SW1");
    n.links.get_mut(&access).unwrap().up = true;
    run(&mut n, 20);
    n.ping(pc1, "192.168.0.100", 2);
    run(&mut n, 5);
    assert!(has(&n, "PC1", "受信 2, 損失 0%"));
}

#[test]
fn learning_web_case_recovers_after_fixing_the_dns_record() {
    let mut n = presets::build("case-web");
    let client = n.device_by_name("TerminalServer").unwrap();
    n.terminal_command(client, "dig @192.0.2.10 https.web.test A");
    run(&mut n, 1);
    assert!(n.ip_mut(client).unwrap().rt.terminal.transcript().contains("192.0.2.80"));

    n.terminal_command(client, "curl -I https://https.web.test/");
    run(&mut n, 4);
    assert!(n.ip_mut(client).unwrap().rt.terminal.transcript().contains("TCP 接続が拒否"));
    n.terminal_command(client, "curl -I https://192.0.2.43/");
    run(&mut n, 4);
    assert!(n.ip_mut(client).unwrap().rt.terminal.transcript().contains("HTTP/1.1 200 OK"));

    let dns = n.ip_mut(client).unwrap().dns_records.iter_mut().find(|rr| rr.name == "https.web.test").unwrap();
    dns.value = "192.0.2.43".into();
    n.terminal_command(client, "clear");
    run(&mut n, 16);
    n.terminal_command(client, "curl -I https://https.web.test/");
    run(&mut n, 4);
    assert!(n.ip_mut(client).unwrap().rt.terminal.transcript().contains("HTTP/1.1 200 OK"));
}

#[test]
fn learning_ospf_case_restores_the_preferred_path_and_can_fail_over() {
    let mut n = presets::build("case-ospf");
    let r1 = n.device_by_name("R1").unwrap();
    let r2 = n.device_by_name("R2").unwrap();
    let pc1 = n.device_by_name("PC1").unwrap();
    let next_hop = |n: &Network| n.devices[&r1].ip.as_ref().unwrap().lookup(ip("192.168.3.11")).unwrap().next_hop;
    run(&mut n, 30);
    assert!(has(&n, "R2", "と一致しない → 破棄"));
    assert_eq!(next_hop(&n), ip("10.0.41.1"));
    n.ping(pc1, "192.168.3.11", 2);
    run(&mut n, 4);
    assert!(has(&n, "PC1", "受信 2, 損失 0%"));

    n.ip_mut(r2).unwrap().ifaces[2].ospf_area = 0;
    run(&mut n, 30);
    assert_eq!(next_hop(&n), ip("10.0.12.2"));

    let primary = link_between(&n, "R1", "R2");
    n.links.get_mut(&primary).unwrap().up = false;
    run(&mut n, 30);
    assert_eq!(next_hop(&n), ip("10.0.41.1"));
}

#[test]
fn external_tcp_and_udp_connect_outward_through_napt() {
    use std::net::UdpSocket;

    let mut n = presets::build("nat");
    n.start_dhcp_clients();
    run(&mut n, 2);
    let pc = n.device_by_name("PC1").unwrap();
    let internet = n.device_by_name("Internet").unwrap();
    for mapping in &mut n.ip_mut(internet).unwrap().bridge {
        mapping.enabled = false;
    }
    n.sync_bridge(true);

    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    tcp.set_nonblocking(true).unwrap();
    let http_port = tcp.local_addr().unwrap().port();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let udp_port = udp.local_addr().unwrap().port();

    n.terminal_command(pc, &format!("curl -i http://127.0.0.1:{http_port}/outside"));
    let mut http_seen = Vec::new();
    let mut http_socket = None;
    let deadline = Instant::now() + Duration::from_secs(8);
    while !has(&n, "PC1", "HTTP応答受信: HTTP/1.1 200 OK") && Instant::now() < deadline {
        n.advance_to(n.rt.now + 10_000);
        if http_socket.is_none() && http_seen.is_empty() {
            if let Ok((socket, _)) = tcp.accept() {
                socket.set_nonblocking(true).unwrap();
                http_socket = Some(socket);
            }
        }
        if let Some(socket) = &mut http_socket {
            let mut bytes = [0; 4096];
            match socket.read(&mut bytes) {
                Ok(n) => http_seen.extend_from_slice(&bytes[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("{e}"),
            }
            if http_seen.ends_with(b"\r\n\r\n") {
                socket.set_nonblocking(false).unwrap();
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nreal TCP").unwrap();
                http_socket = None;
            }
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    assert!(http_seen.starts_with(b"GET /outside HTTP/1.1"), "request={:?} PC1={:?} Internet={:?}", String::from_utf8_lossy(&http_seen), logs(&n, "PC1"), logs(&n, "Internet"));
    assert!(has(&n, "PC1", "HTTP応答受信: HTTP/1.1 200 OK"), "{:?}", logs(&n, "Internet"));
    run(&mut n, 1);
    assert!(!n.ip_mut(pc).unwrap().rt.terminal.busy);

    n.terminal_command(pc, &format!("udp 127.0.0.1 {udp_port} virtual-outbound"));
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut udp_seen = false;
    while !has(&n, "PC1", "real UDP") && Instant::now() < deadline {
        n.advance_to(n.rt.now + 10_000);
        let mut bytes = [0; 128];
        if let Ok((len, peer)) = udp.recv_from(&mut bytes) {
            assert_eq!(&bytes[..len], b"virtual-outbound");
            udp.send_to(b"real UDP", peer).unwrap();
            udp_seen = true;
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    assert!(udp_seen && has(&n, "PC1", "real UDP"), "{:?}", logs(&n, "Internet"));
    assert!(has(&n, "R1", "NAPT(新規エントリ作成)"));
    assert!(has(&n, "Internet", "外向きTCP:"));
    assert!(has(&n, "Internet", "外向きUDP:"));
    assert!(n.rt.trace.iter().any(|t| t.frame.ipv4().is_some_and(|p|
        p.dst == Ipv4Addr::LOCALHOST && p.src == ip("203.0.113.1")
            && matches!(&p.payload, netsim_core::packet::IpPayload::Udp(u) if u.payload == b"virtual-outbound"))));
    n.advance_to(n.rt.now + 10_000);
    let flows: Vec<_> = n.rt.external_monitor.flows().collect();
    assert!(flows.iter().any(|f| f.device == pc && f.outbound && !f.udp
        && f.peer.port() == http_port && f.sent_bytes > 0 && f.received_bytes > 0), "{flows:?}");
    assert!(flows.iter().any(|f| f.device == pc && f.outbound && f.udp
        && f.peer.port() == udp_port && f.sent_bytes == 16 && f.received_bytes == 8), "{flows:?}");

    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    n.terminal_command(pc, &format!("nc -zv 127.0.0.1 {}", closed.port()));
    let deadline = Instant::now() + Duration::from_secs(3);
    while !n.rt.external_monitor.flows().any(|f| f.peer == closed && f.status.contains("接続失敗"))
        && Instant::now() < deadline
    {
        n.advance_to(n.rt.now + 10_000);
        std::thread::sleep(Duration::from_millis(3));
    }
    assert!(n.rt.external_monitor.flows().any(|f| f.device == pc && f.peer == closed
        && f.status.contains("接続失敗") && f.sent_bytes == 0 && f.received_bytes == 0));

    n.sync_bridge(false);
    assert!(!n.rt.bridge.is_listening(internet, 0));
    assert_eq!(n.rt.bridge.active_connections, 0);
}

#[test]
fn private_endpoint_reaches_only_its_configured_external_service() {
    use netsim_core::bridge::PrivateEndpoint;
    use netsim_core::device::DeviceType;
    use netsim_core::nat::NatProto;
    use std::net::{SocketAddr, UdpSocket};

    let mut n = Network::new();
    let pc = n.add_device(DeviceType::Pc, [0.0, 0.0]);
    let endpoint = n.add_device(DeviceType::PrivateEndpoint, [100.0, 0.0]);
    n.connect((pc, 0), (endpoint, 0)).unwrap();
    n.ip_mut(pc).unwrap().ifaces[0].addr = Some(cidr("10.20.0.2/24"));
    n.ip_mut(endpoint).unwrap().ifaces[0].addr = Some(cidr("10.20.0.10/24"));
    let pc_name = n.devices[&pc].name.clone();

    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    tcp.set_nonblocking(true).unwrap();
    let external = tcp.local_addr().unwrap();
    let SocketAddr::V4(target) = external else { unreachable!() };
    let config = PrivateEndpoint { enabled: true, protocol: NatProto::Tcp, port: 8080, target };
    n.ip_mut(endpoint).unwrap().private_endpoint = Some(config);

    // Saved topologies retain the mapping and start with the OS bridge off.
    let mut n = Network::from_json(&n.to_json()).unwrap();
    assert_eq!(n.ip_mut(endpoint).unwrap().private_endpoint, Some(config));
    n.terminal_command(pc, "nc -zv 10.20.0.10 8080");
    run(&mut n, 1);
    assert_eq!(n.rt.external_monitor.flows().count(), 0);

    n.sync_bridge(true);
    n.terminal_command(pc, "nc -zv 10.20.0.10 8081");
    run(&mut n, 1);
    assert_eq!(n.rt.external_monitor.flows().count(), 0);
    assert!(!n.rt.bridge.is_listening(endpoint, 0));

    n.terminal_command(pc, "nc -zv 10.20.0.10 8080");
    let deadline = Instant::now() + Duration::from_secs(3);
    let stream = loop {
        n.advance_to(n.rt.now + 10_000);
        if let Ok((stream, _)) = tcp.accept() {
            break stream;
        }
        assert!(Instant::now() < deadline, "{:?}", logs(&n, &pc_name));
        std::thread::sleep(Duration::from_millis(3));
    };
    run(&mut n, 1);
    assert!(n.rt.external_monitor.flows().any(|f| f.peer == external && !f.udp));
    assert!(n.rt.trace.iter().any(|t| t.frame.ipv4().is_some_and(|p|
        p.src == ip("10.20.0.10") && matches!(&p.payload,
            netsim_core::packet::IpPayload::Tcp(s) if s.src_port == 8080 && s.flags.has(netsim_core::packet::TcpFlags::SYN)))));
    drop(stream);

    // Changing the configured protocol and backend takes effect without a global restart.
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let SocketAddr::V4(target) = udp.local_addr().unwrap() else { unreachable!() };
    n.ip_mut(endpoint).unwrap().private_endpoint = Some(PrivateEndpoint {
        protocol: NatProto::Udp, target, ..config
    });
    n.terminal_command(pc, "udp 10.20.0.10 8080 request");
    let deadline = Instant::now() + Duration::from_secs(3);
    while !has(&n, &pc_name, "endpoint response") && Instant::now() < deadline {
        n.advance_to(n.rt.now + 10_000);
        let mut buf = [0; 32];
        if let Ok((len, peer)) = udp.recv_from(&mut buf) {
            assert_eq!(&buf[..len], b"request");
            udp.send_to(b"endpoint response", peer).unwrap();
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    assert!(has(&n, &pc_name, "endpoint response"), "{:?}", logs(&n, &pc_name));
    assert!(n.rt.external_monitor.flows().any(|f| f.peer == target.into() && f.udp));

    n.ip_mut(endpoint).unwrap().private_endpoint.as_mut().unwrap().enabled = false;
    n.terminal_command(pc, "udp 10.20.0.10 8080 disabled");
    run(&mut n, 1);
    let mut buf = [0; 32];
    assert_eq!(udp.recv_from(&mut buf).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
}

#[test]
fn private_endpoint_on_existing_ip_preserves_other_ports() {
    use netsim_core::bridge::{BoundPrivateEndpoint, PrivateEndpoint};
    use netsim_core::device::DeviceType;
    use std::net::SocketAddr;

    let mut n = Network::new();
    let pc = n.add_device(DeviceType::Pc, [0.0, 0.0]);
    let server = n.add_device(DeviceType::Server, [100.0, 0.0]);
    n.connect((pc, 0), (server, 0)).unwrap();
    n.ip_mut(pc).unwrap().ifaces[0].addr = Some(cidr("10.20.0.2/24"));
    n.ip_mut(server).unwrap().ifaces[0].addr = Some(cidr("10.20.0.10/24"));
    let pc_name = n.devices[&pc].name.clone();

    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    tcp.set_nonblocking(true).unwrap();
    let backend = tcp.local_addr().unwrap();
    let SocketAddr::V4(target) = backend else { unreachable!() };
    n.ip_mut(server).unwrap().bound_private_endpoints.push(BoundPrivateEndpoint {
        ip: ip("10.20.0.10"),
        service: PrivateEndpoint { enabled: true, port: 8080, target, ..Default::default() },
    });
    let mut n = Network::from_json(&n.to_json()).unwrap();
    n.sync_bridge(true);

    n.terminal_command(pc, "curl http://10.20.0.10:80/");
    run(&mut n, 1);
    assert!(has(&n, &pc_name, "HTTP応答受信: HTTP/1.1 200 OK"));
    assert_eq!(n.rt.external_monitor.flows().count(), 0);

    n.terminal_command(pc, "nc -zv 10.20.0.10 8080");
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut accepted = None;
    while !has(&n, &pc_name, "10.20.0.10:8080 TCP 接続成功") && Instant::now() < deadline {
        n.advance_to(n.rt.now + 10_000);
        if accepted.is_none() {
            accepted = tcp.accept().ok();
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    assert!(accepted.is_some());
    assert!(has(&n, &pc_name, "10.20.0.10:8080 TCP 接続成功"), "{:?}", logs(&n, &pc_name));
    assert!(n.rt.external_monitor.flows().any(|f| f.peer == backend));

    n.ip_mut(server).unwrap().bound_private_endpoints[0].service.enabled = false;
    n.terminal_command(pc, "nc -zv 10.20.0.10 8080");
    run(&mut n, 1);
    assert_eq!(n.rt.external_monitor.flows().count(), 1);
    assert_eq!(tcp.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
}

#[test]
fn external_udp_forwarding_preserves_peer_identity_and_datagram_boundaries() {
    use netsim_core::nat::NatProto;
    use std::net::UdpSocket;

    let mut n = presets::build("nat");
    let internet = n.device_by_name("Internet").unwrap();
    let index = {
        let mappings = &mut n.ip_mut(internet).unwrap().bridge;
        for mapping in mappings.iter_mut() {
            mapping.enabled = mapping.protocol == NatProto::Udp;
            mapping.listen_port = 0;
        }
        mappings.iter().position(|m| m.enabled).unwrap()
    };
    n.sync_bridge(true);
    let addr = n.rt.bridge.listener_address(internet, index).unwrap();
    let mut clients = Vec::new();
    for messages in [vec![Vec::new(), vec![42; 2500]], vec![b"another-peer".to_vec(), b"second message".to_vec()]] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        for data in &messages {
            socket.send_to(data, addr).unwrap();
        }
        clients.push((socket, messages));
    }

    let deadline = Instant::now() + Duration::from_secs(8);
    while clients.iter().any(|(_, expected)| !expected.is_empty()) && Instant::now() < deadline {
        n.advance_to(n.rt.now + 10_000);
        for (socket, expected) in &mut clients {
            let mut buf = [0; 4096];
            if let Ok((n, from)) = socket.recv_from(&mut buf) {
                assert_eq!(from, addr);
                let i = expected.iter().position(|data| *data == buf[..n]).expect("unexpected or split datagram");
                expected.remove(i);
            }
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    assert!(clients.iter().all(|(_, expected)| expected.is_empty()), "{:?}", logs(&n, "Internet"));
    assert!(has(&n, "WebServer", "UDP Echo: 2500 bytes"));
    assert!(has(&n, "R1", "静的NAT(ポートフォワード)"));
    n.advance_to(n.rt.now + 10_000);
    let flows: Vec<_> = n.rt.external_monitor.flows().collect();
    assert_eq!(flows.len(), 2);
    assert!(flows.iter().all(|f| !f.outbound && f.udp && f.sent_messages == 2 && f.received_messages == 2), "{flows:?}");

    n.sync_bridge(false);
    // Turning off the bridge releases its UDP port synchronously.
    assert!(UdpSocket::bind(addr).is_ok());
}

#[test]
fn saved_external_mapping_without_protocol_still_means_tcp() {
    use netsim_core::bridge::BridgeMapping;
    use netsim_core::nat::NatProto;

    let data = r#"{"bind_all":false,"listen_port":8080,"target_ip":"203.0.113.1","target_port":80,"enabled":true}"#;
    assert_eq!(serde_json::from_str::<BridgeMapping>(data).unwrap().protocol, NatProto::Tcp);
}
