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
    let mut v = Vec::new();
    for d in n.devices.values() {
        if let Some(sw) = &d.switch {
            for p in 0..d.ports.len() {
                if d.ports[p].link.is_some() {
                    v.push((d.name.clone(), p, sw.port_state(p), sw.stp_rt.ports[p].role));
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
    assert!(has(&n, "R1", "フォワーダ"), "{:#?}", logs(&n, "R1"));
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

#[test]
fn presets_forward_immediately_without_loops() {
    // switch ports facing hosts/routers are edge ports: no STP delay
    for (name, _) in presets::PRESETS.iter().filter(|(n, _)| *n != "stp") {
        let mut n = presets::build(name);
        run(&mut n, 1);
        let st = stp_states(&n);
        let waiting: Vec<_> = st.iter().filter(|s| s.2 != netsim_core::stp::PortState::Forwarding).collect();
        assert!(waiting.is_empty(), "{name}: {waiting:#?}");
    }
}
