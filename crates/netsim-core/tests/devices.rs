//! Redundant links and gateways, load balancing, tunnels, wireless and
//! security devices.

use netsim_core::lacp::LagMode;
use netsim_core::packet::EtherPayload;
use netsim_core::switch::PortMode;
use netsim_core::vrrp::{VrrpGroup, VrrpState};
use netsim_core::{DeviceId, DeviceType, Network, MS, SEC};

fn run(n: &mut Network, ms: u64) {
    let t = n.rt.now + ms * MS;
    n.advance_to(t);
}

fn add(n: &mut Network, t: DeviceType, name: &str) -> DeviceId {
    let id = n.add_device(t, [0.0, 0.0]);
    n.devices.get_mut(&id).unwrap().name = name.into();
    id
}

fn addr(n: &mut Network, id: DeviceId, ifx: usize, a: &str) {
    n.ip_mut(id).unwrap().ifaces[ifx].addr = Some(a.parse().unwrap());
}

fn host(n: &mut Network, t: DeviceType, name: &str, a: &str, gw: &str) -> DeviceId {
    let id = add(n, t, name);
    addr(n, id, 0, a);
    n.ip_mut(id).unwrap().set_default_gateway(gw.parse().ok());
    id
}

/// Run a terminal command and return what it printed.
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

fn pings(n: &mut Network, from: DeviceId, to: &str) -> bool {
    let out = sh(n, from, &format!("ping -c 2 {to}"));
    let ok = out.contains("受信 2") || out.contains("受信=2") || out.contains("2 受信") || out.contains("2/2");
    if !ok {
        println!("{out}");
    }
    ok
}

/// PC1 - SW1 === SW2 - PC2 with two cables between the switches.
fn bundle(mode1: LagMode, mode2: LagMode) -> (Network, [DeviceId; 4], [u32; 2]) {
    let mut n = Network::new();
    let pc1 = host(&mut n, DeviceType::Pc, "PC1", "10.0.0.1/24", "10.0.0.254");
    let pc2 = host(&mut n, DeviceType::Pc, "PC2", "10.0.0.2/24", "10.0.0.254");
    let (s1, s2) = (add(&mut n, DeviceType::Switch, "SW1"), add(&mut n, DeviceType::Switch, "SW2"));
    n.connect((pc1, 0), (s1, 0)).unwrap();
    n.connect((pc2, 0), (s2, 0)).unwrap();
    let l = [n.connect((s1, 6), (s2, 6)).unwrap(), n.connect((s1, 7), (s2, 7)).unwrap()];
    n.devices.get_mut(&s1).unwrap().set_lag("Po1", &[6, 7], mode1);
    n.devices.get_mut(&s2).unwrap().set_lag("Po1", &[6, 7], mode2);
    (n, [pc1, pc2, s1, s2], l)
}

#[test]
fn lacp_bundles_links_and_survives_a_cut() {
    let (mut n, [pc1, pc2, s1, _], links) = bundle(LagMode::Active, LagMode::Passive);
    run(&mut n, 5000);
    let text = n.devices[&s1].show_lag();
    assert!(text.contains("稼働中 (2/2 本)"), "{text}");
    run(&mut n, 35_000); // 802.1D listening and learning
    // both cables forward: spanning tree sees a single port
    assert!(pings(&mut n, pc1, "10.0.0.2"));
    for l in links {
        n.links.get_mut(&l).unwrap().up = false;
        let ok = pings(&mut n, pc1, "10.0.0.2");
        assert!(ok, "one cable is enough: {l} {} {:#?}", n.devices[&s1].show_lag(), n.rt.logs.iter().rev().take(40).map(|l| &l.text).collect::<Vec<_>>());
        n.links.get_mut(&l).unwrap().up = true;
        run(&mut n, 2000);
    }
    // different conversations use different cables
    n.ip_mut(pc2).unwrap().services.echo = true;
    n.clear_trace();
    for i in 0..12 {
        let s = sh(&mut n, pc1, &format!("udp 10.0.0.2 {} hi", 7 + i));
        assert!(!s.is_empty());
    }
    for l in links {
        let used = n.rt.trace.iter().filter(|t| t.link == l && matches!(t.frame.payload, EtherPayload::Ipv4(_))).count();
        assert!(used > 0, "cable {l} carries traffic");
    }
}

#[test]
fn two_passive_sides_never_form_a_bundle() {
    let (mut n, [pc1, _, s1, _], _) = bundle(LagMode::Passive, LagMode::Passive);
    run(&mut n, 5000);
    assert!(n.devices[&s1].show_lag().contains("ダウン"));
    assert!(!pings(&mut n, pc1, "10.0.0.2"));
    let (mut n, [pc1, ..], _) = bundle(LagMode::Static, LagMode::Static);
    run(&mut n, 40_000);
    assert!(pings(&mut n, pc1, "10.0.0.2"));
}

/// PC - SW - (R1, R2) - SW - SV with 10.0.0.254 and 10.1.0.254 virtual.
fn two_routers() -> (Network, [DeviceId; 4]) {
    let mut n = Network::new();
    let pc = host(&mut n, DeviceType::Pc, "PC", "10.0.0.1/24", "10.0.0.254");
    let sv = host(&mut n, DeviceType::Server, "SV", "10.1.0.1/24", "10.1.0.254");
    let (s1, s2) = (add(&mut n, DeviceType::Switch, "SW1"), add(&mut n, DeviceType::Switch, "SW2"));
    n.auto_connect(pc, s1).unwrap();
    n.auto_connect(sv, s2).unwrap();
    let mut rs = vec![];
    for k in 1..=2u8 {
        let r = add(&mut n, DeviceType::Router, &format!("R{k}"));
        addr(&mut n, r, 0, &format!("10.0.0.{}/24", 250 + k));
        addr(&mut n, r, 1, &format!("10.1.0.{}/24", 250 + k));
        n.auto_connect(r, s1).unwrap();
        n.auto_connect(r, s2).unwrap();
        for (i, net) in ["10.0.0.254", "10.1.0.254"].iter().enumerate() {
            let g = VrrpGroup {
                iface: format!("Gi0/{i}"),
                vrid: i as u8 + 1,
                vip: net.parse().unwrap(),
                priority: if k == 1 { 110 } else { 100 },
                track: Some(format!("Gi0/{}", 1 - i)),
                ..Default::default()
            };
            n.ip_mut(r).unwrap().vrrp.push(g);
        }
        rs.push(r);
    }
    (n, [pc, sv, rs[0], rs[1]])
}

#[test]
fn vrrp_moves_the_gateway() {
    let (mut n, [pc, _, r1, r2]) = two_routers();
    run(&mut n, 8000);
    let state = |n: &mut Network, r| n.ip_mut(r).unwrap().vrrp[0].rt.state;
    assert_eq!((state(&mut n, r1), state(&mut n, r2)), (VrrpState::Master, VrrpState::Backup));
    assert!(pings(&mut n, pc, "10.1.0.1"));
    assert!(pings(&mut n, pc, "10.0.0.254"), "the virtual address answers");
    let arp = sh(&mut n, pc, "arp -n");
    assert!(arp.contains("00:00:5e:00:01:01"), "{arp}");

    // the other side of R1 goes down: tracking hands over both groups
    let l = n.devices[&r1].ports[1].link.unwrap();
    n.links.get_mut(&l).unwrap().up = false;
    run(&mut n, 6000);
    assert_eq!((state(&mut n, r1), state(&mut n, r2)), (VrrpState::Backup, VrrpState::Master));
    assert!(pings(&mut n, pc, "10.1.0.1"), "same gateway address, other router");
    n.links.get_mut(&l).unwrap().up = true;
    run(&mut n, 8000);
    assert_eq!(state(&mut n, r1), VrrpState::Master, "preempts");
    assert!(pings(&mut n, pc, "10.1.0.1"));
    let show = sh(&mut n, r1, "show vrrp");
    assert!(show.contains("Master"), "{show}");
}

#[test]
fn routed_ports_and_json() {
    let mut n = Network::new();
    let sw = add(&mut n, DeviceType::L3Switch, "L3");
    let pc = host(&mut n, DeviceType::Pc, "PC", "10.0.0.1/24", "10.0.0.254");
    let sv = host(&mut n, DeviceType::Server, "SV", "10.1.0.1/24", "10.1.0.254");
    n.connect((pc, 0), (sw, 0)).unwrap();
    n.connect((sv, 0), (sw, 1)).unwrap();
    addr(&mut n, sw, 0, "10.0.0.254/24");
    n.devices.get_mut(&sw).unwrap().set_routed(1, true);
    let i = n.ip_mut(sw).unwrap().iface_by_name("Fa0/2").unwrap();
    addr(&mut n, sw, i, "10.1.0.254/24");
    n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().modes[2] = PortMode::Trunk { native: 1, allowed: vec![] };
    let mut n = Network::from_json(&n.to_json()).unwrap();
    run(&mut n, 3 * SEC / MS);
    assert!(pings(&mut n, pc, "10.1.0.1"));
}

// ---------------------------------------------------------------------------
// load balancer, proxy, WAF
// ---------------------------------------------------------------------------

use netsim_core::lb::{HealthCheck, LbAlgorithm, LbMember, LbMode, LbPersistence, VirtualServer};
use netsim_core::netfilter::sim::{SimPacket, SimProto};
use netsim_core::packet::TcpFlags;

/// PC (10.0.0.1) - LB (10.0.0.254 / 10.1.0.254) - SV1..3 (10.1.0.1..3).
fn farm() -> (Network, DeviceId, DeviceId, Vec<DeviceId>) {
    let mut n = Network::new();
    let pc = host(&mut n, DeviceType::Pc, "PC", "10.0.0.1/24", "10.0.0.254");
    let lb = add(&mut n, DeviceType::LoadBalancer, "LB");
    addr(&mut n, lb, 0, "10.0.0.254/24");
    addr(&mut n, lb, 1, "10.1.0.254/24");
    let (s1, s2) = (add(&mut n, DeviceType::Switch, "SW1"), add(&mut n, DeviceType::Switch, "SW2"));
    n.auto_connect(lb, s1).unwrap();
    n.auto_connect(lb, s2).unwrap();
    n.auto_connect(pc, s1).unwrap();
    let mut svs = vec![];
    for k in 1..=3 {
        let s = host(&mut n, DeviceType::Server, &format!("SV{k}"), &format!("10.1.0.{k}/24"), "10.1.0.254");
        n.auto_connect(s, s2).unwrap();
        svs.push(s);
    }
    (n, pc, lb, svs)
}

fn pool(mode: LbMode) -> VirtualServer {
    let members = (1..=3).map(|k| LbMember { ip: [10, 1, 0, k].into(), ..Default::default() }).collect();
    VirtualServer { vip: "10.0.0.100".parse().unwrap(), mode, members, snat: false, ..Default::default() }
}

fn cut(n: &mut Network, d: DeviceId, up: bool) {
    let l = n.devices[&d].ports[0].link.unwrap();
    n.links.get_mut(&l).unwrap().up = up;
}

/// Which server answered.
fn who(out: &str) -> String {
    out.split("<h1>").nth(1).and_then(|s| s.split('<').next()).unwrap_or("-").to_string()
}

fn ask(n: &mut Network, pc: DeviceId, times: usize, cmd: &str) -> Vec<String> {
    (0..times).map(|_| who(&sh(n, pc, cmd))).collect()
}

#[test]
fn l4_balances_keeps_the_client_address_and_skips_dead_servers() {
    let (mut n, pc, lb, sv) = farm();
    n.ip_mut(lb).unwrap().lb = vec![pool(LbMode::L4Nat)];
    run(&mut n, 5000);
    assert_eq!(ask(&mut n, pc, 4, "curl http://10.0.0.100/"), ["SV1", "SV2", "SV3", "SV1"]);
    let out = sh(&mut n, pc, "curl http://10.0.0.100/");
    assert!(out.contains("<td>10.0.0.1</td>"), "the server sees the client: {out}");
    cut(&mut n, sv[1], false);
    run(&mut n, 12_000);
    let show = sh(&mut n, lb, "show lb");
    assert!(show.contains("DOWN"), "{show}");
    let got = ask(&mut n, pc, 4, "curl http://10.0.0.100/");
    assert!(!got.contains(&"SV2".to_string()) && !got.contains(&"-".to_string()), "{got:?}");
    cut(&mut n, sv[1], true);
    run(&mut n, 12_000);
    assert!(ask(&mut n, pc, 3, "curl http://10.0.0.100/").contains(&"SV2".to_string()));

    // the whole-path simulation goes through it as well
    let pkt = SimPacket {
        iif: None, proto: SimProto::Tcp(TcpFlags(TcpFlags::SYN)), src: "0.0.0.0".parse().unwrap(), dst: "10.0.0.100".parse().unwrap(),
        sport: 40000, dport: 80, ttl: 64, mark: 0, mac: None, payload: vec![], state: None,
    };
    let r = n.nf_path(pc, &Default::default(), &pkt, false).unwrap();
    assert!(r.works, "{}", r.summary);
    assert!(r.request.last().unwrap().name.starts_with("SV"));
}

#[test]
fn l4_algorithms_and_persistence() {
    let (mut n, pc, lb, _) = farm();
    let mut v = pool(LbMode::L4Nat);
    v.members[0].weight = 3;
    v.members[2].enabled = false;
    n.ip_mut(lb).unwrap().lb = vec![v];
    run(&mut n, 5000);
    let got = ask(&mut n, pc, 8, "curl http://10.0.0.100/");
    assert_eq!(got.iter().filter(|x| *x == "SV1").count(), 6, "{got:?}");
    for (a, p) in [(LbAlgorithm::SourceHash, LbPersistence::None), (LbAlgorithm::RoundRobin, LbPersistence::SourceIp)] {
        let v = &mut n.ip_mut(lb).unwrap().lb[0];
        (v.algorithm, v.persistence) = (a, p);
        let got = ask(&mut n, pc, 4, "curl http://10.0.0.100/");
        assert!(got.iter().all(|x| *x == got[0] && x != "-"), "{got:?}");
    }
}

#[test]
fn one_arm_needs_source_nat_or_dsr() {
    // servers in the client's own network answer it directly
    let mut n = Network::new();
    let sw = add(&mut n, DeviceType::Switch, "SW");
    let pc = host(&mut n, DeviceType::Pc, "PC", "10.1.0.50/24", "");
    let lb = add(&mut n, DeviceType::LoadBalancer, "LB");
    addr(&mut n, lb, 0, "10.1.0.254/24");
    let sv = host(&mut n, DeviceType::Server, "SV1", "10.1.0.1/24", "");
    for d in [pc, lb, sv] {
        n.auto_connect(d, sw).unwrap();
    }
    let mut v = pool(LbMode::L4Nat);
    v.vip = "10.1.0.100".parse().unwrap();
    v.members.truncate(1);
    n.ip_mut(lb).unwrap().lb = vec![v];
    run(&mut n, 5000);
    assert_eq!(ask(&mut n, pc, 1, "curl http://10.1.0.100/"), ["-"], "the answer comes from the wrong address");
    n.ip_mut(lb).unwrap().lb[0].snat = true;
    assert_eq!(ask(&mut n, pc, 1, "curl http://10.1.0.100/"), ["SV1"]);
    n.ip_mut(lb).unwrap().lb[0].mode = LbMode::L4Dsr;
    assert_eq!(ask(&mut n, pc, 1, "curl http://10.1.0.100/"), ["-"], "the server does not know the address yet");
    n.ip_mut(sv).unwrap().loopback_ips = vec!["10.1.0.100".parse().unwrap()];
    assert_eq!(ask(&mut n, pc, 1, "curl http://10.1.0.100/"), ["SV1"]);
}

#[test]
fn l7_reads_http() {
    let (mut n, pc, lb, sv) = farm();
    let mut v = pool(LbMode::L7Http);
    v.persistence = LbPersistence::Cookie;
    v.health = HealthCheck::Http("/".into());
    v.members[2].path = "/api".into();
    let mut https = VirtualServer { port: 443, tls: true, tls_names: vec!["www.example.com".into()], ..v.clone() };
    https.persistence = LbPersistence::None;
    n.ip_mut(lb).unwrap().lb = vec![v, https];
    run(&mut n, 5000);
    let first = sh(&mut n, pc, "curl -i http://10.0.0.100/");
    assert!(first.contains("Set-Cookie: YYSRV=1"), "{first}");
    assert!(first.contains("元のクライアント)</td><td>10.0.0.1</td>"), "{first}");
    let got = ask(&mut n, pc, 3, "curl -b YYSRV=2 http://10.0.0.100/");
    assert_eq!(got, ["SV2"; 3]);
    assert_eq!(ask(&mut n, pc, 2, "curl http://10.0.0.100/api/users"), ["SV3"; 2]);
    assert_ne!(ask(&mut n, pc, 1, "curl https://10.0.0.100/"), ["-"], "TLS ends at the load balancer");
    // POST bodies arrive
    let out = sh(&mut n, pc, "curl -d 'name=taro yamada' http://10.0.0.100/");
    assert!(out.contains("name=taro yamada"), "{out}");
    // a server that just died: the request is retried elsewhere
    n.ip_mut(sv[0]).unwrap().services.http = false;
    assert_eq!(ask(&mut n, pc, 2, "curl http://10.0.0.100/"), ["SV2"; 2]);
    n.ip_mut(sv[1]).unwrap().services.http = false;
    let out = sh(&mut n, pc, "curl -i http://10.0.0.100/");
    assert!(out.contains("503") || out.contains("502"), "{out}");
}

#[test]
fn waf_blocks_attacks() {
    let (mut n, pc, lb, _) = farm();
    let mut v = pool(LbMode::L7Http);
    v.waf.enabled = true;
    v.waf.rate_limit = 20;
    n.ip_mut(lb).unwrap().lb = vec![v];
    run(&mut n, 5000);
    assert_ne!(ask(&mut n, pc, 1, "curl http://10.0.0.100/?id=5"), ["-"]);
    for bad in ["curl -i \"http://10.0.0.100/?id=1' OR 1=1--\"", "curl -i -d 'q=<script>alert(1)</script>' http://10.0.0.100/", "curl -i -A '${jndi:ldap://x}' http://10.0.0.100/"] {
        let out = sh(&mut n, pc, bad);
        assert!(out.contains("403 Forbidden"), "{bad}: {out}");
    }
    let alerts = sh(&mut n, lb, "show alerts");
    assert!(alerts.contains("遮断 3 件"), "{alerts}");
    n.ip_mut(lb).unwrap().lb[0].waf.block = false;
    let out = sh(&mut n, pc, "curl -i \"http://10.0.0.100/?id=1' OR 1=1--\"");
    assert!(out.contains("200 OK"), "{out}");
}

#[test]
fn two_load_balancers_share_the_address() {
    let (mut n, pc, lb, _) = farm();
    let lb2 = add(&mut n, DeviceType::LoadBalancer, "LB2");
    addr(&mut n, lb2, 0, "10.0.0.253/24");
    addr(&mut n, lb2, 1, "10.1.0.253/24");
    let (s1, s2) = (n.device_by_name("SW1").unwrap(), n.device_by_name("SW2").unwrap());
    n.auto_connect(lb2, s1).unwrap();
    n.auto_connect(lb2, s2).unwrap();
    for (d, priority) in [(lb, 120), (lb2, 100)] {
        let ip = n.ip_mut(d).unwrap();
        let iface = ip.ifaces[0].name.clone();
        ip.lb = vec![VirtualServer { snat: true, ..pool(LbMode::L4Nat) }];
        ip.vrrp = vec![VrrpGroup { iface, vip: "10.0.0.100".parse().unwrap(), priority, ..Default::default() }];
    }
    run(&mut n, 9000);
    assert_ne!(ask(&mut n, pc, 1, "curl http://10.0.0.100/"), ["-"]);
    for p in 0..2 {
        let l = n.devices[&lb].ports[p].link.unwrap();
        n.links.get_mut(&l).unwrap().up = false;
    }
    run(&mut n, 5000);
    assert_ne!(ask(&mut n, pc, 1, "curl http://10.0.0.100/"), ["-"]);
}

#[test]
fn forward_proxy() {
    // the PC has no route to the servers; only the proxy has one
    let mut n = Network::new();
    let pc = host(&mut n, DeviceType::Pc, "PC", "10.0.0.1/24", "");
    let px = add(&mut n, DeviceType::Proxy, "PX");
    addr(&mut n, px, 0, "10.0.0.5/24");
    addr(&mut n, px, 1, "10.1.0.5/24");
    let sv = host(&mut n, DeviceType::Server, "SV", "10.1.0.1/24", "");
    let sw = add(&mut n, DeviceType::Switch, "SW");
    n.auto_connect(pc, px).unwrap();
    n.auto_connect(px, sw).unwrap();
    n.auto_connect(sv, sw).unwrap();
    {
        let s = n.ip_mut(sv).unwrap();
        s.services.dns = true;
        s.dns_records = ["www.example.com", "bad.example.net"].iter().map(|r| netsim_core::resolver::DnsRecord::a(r, [10, 1, 0, 1].into())).collect();
        s.services.https_names = vec!["www.example.com".into()];
        let p = n.ip_mut(px).unwrap();
        p.dns_server = "10.1.0.1".parse().ok();
        p.proxy.deny = vec!["example.net".into()];
        assert!(p.proxy.enabled);
    }
    run(&mut n, 5000);
    assert_eq!(ask(&mut n, pc, 1, "curl http://www.example.com/"), ["-"]);
    let out = sh(&mut n, pc, "curl -i -x 10.0.0.5:3128 http://www.example.com/a");
    assert!(out.contains("X-Cache: MISS") && out.contains("Via (経由したプロキシ)"), "{out}");
    let out = sh(&mut n, pc, "curl -i -x 10.0.0.5:3128 http://www.example.com/a");
    assert!(out.contains("X-Cache: HIT"), "{out}");
    n.ip_mut(pc).unwrap().http_proxy = Some("10.0.0.5:3128".into());
    assert_eq!(ask(&mut n, pc, 1, "curl https://www.example.com/"), ["SV"], "CONNECT keeps TLS end to end");
    assert!(sh(&mut n, pc, "curl -i http://bad.example.net/").contains("403"));
    assert!(sh(&mut n, pc, "curl https://bad.example.net/").contains("403"));
    assert!(sh(&mut n, pc, "curl -i http://nowhere.example.com/").contains("502"));
    n.ip_mut(px).unwrap().proxy.users = vec!["taro:secret".into()];
    assert!(sh(&mut n, pc, "curl -i http://www.example.com/b").contains("407"));
    assert!(sh(&mut n, pc, "curl -i -U taro:secret http://www.example.com/b").contains("200 OK"));
    let log = sh(&mut n, px, "show proxy");
    assert!(log.contains("CONNECT www.example.com:443"), "{log}");
}

// ---------------------------------------------------------------------------
// file server, intrusion prevention
// ---------------------------------------------------------------------------

fn two(a: DeviceType, b: DeviceType) -> (Network, DeviceId, DeviceId) {
    let mut n = Network::new();
    let x = host(&mut n, a, "A", "10.0.0.1/24", "");
    let y = host(&mut n, b, "B", "10.0.0.2/24", "");
    n.auto_connect(x, y).unwrap();
    run(&mut n, 100);
    (n, x, y)
}

#[test]
fn ftp_logins_uploads_and_directories() {
    let (mut n, pc, fs) = two(DeviceType::Pc, DeviceType::FileServer);
    sh(&mut n, pc, "echo hello world > note.txt");
    for mode in ["", "-P - "] {
        let out = sh(&mut n, pc, &format!("curl {mode}-T note.txt ftp://10.0.0.2/pub/"));
        assert!(out.contains("送信しました"), "{out}");
        assert!(sh(&mut n, pc, &format!("curl {mode}ftp://10.0.0.2/pub/note.txt")).contains("hello world"));
        assert!(sh(&mut n, pc, "curl ftp://10.0.0.2/").contains("pub"));
        assert!(sh(&mut n, pc, "curl ftp://10.0.0.2/pub/").contains("note.txt"));
        let out = sh(&mut n, pc, "curl -Q \"DELE pub/note.txt\" ftp://10.0.0.2/pub/");
        assert!(!out.contains("-rw"), "{out}");
    }
    let s = &mut n.ip_mut(fs).unwrap().services;
    s.ftp_users = vec!["taro:secret".into()];
    assert!(sh(&mut n, pc, "curl ftp://10.0.0.2/").contains("530"));
    assert!(sh(&mut n, pc, "curl -u taro:wrong ftp://10.0.0.2/").contains("530"));
    assert!(sh(&mut n, pc, "curl ftp://taro:secret@10.0.0.2/").contains("readme.txt"));
    n.ip_mut(fs).unwrap().services.file_upload = false;
    assert!(sh(&mut n, pc, "curl -u taro:secret -T note.txt ftp://10.0.0.2/").contains("550"));
}

#[test]
fn tftp_copies_files() {
    let (mut n, rt, fs) = two(DeviceType::Router, DeviceType::FileServer);
    let config = "interface Gi0/0\n".repeat(64); // exactly two blocks
    n.ip_mut(fs).unwrap().linux.files.insert("router.cfg".into(), config.clone());
    let out = sh(&mut n, rt, "tftp 10.0.0.2 get router.cfg");
    assert!(out.contains("1024 bytes"), "{out}");
    assert_eq!(n.ip_mut(rt).unwrap().linux.files["router.cfg"], config);
    sh(&mut n, rt, "echo backup > b.cfg");
    assert!(sh(&mut n, rt, "tftp 10.0.0.2 put b.cfg").contains("送信しました"));
    assert!(n.ip_mut(fs).unwrap().linux.files["b.cfg"].contains("backup"));
    assert!(sh(&mut n, rt, "tftp 10.0.0.2 get none").contains("File not found"));
    n.ip_mut(fs).unwrap().services.tftp = false;
    assert!(sh(&mut n, rt, "tftp 10.0.0.2 get b.cfg").contains("tftp: b.cfg"));
}

#[test]
fn ips_stops_scans_and_attacks() {
    let mut n = Network::new();
    let bad = host(&mut n, DeviceType::Pc, "BAD", "10.0.0.66/24", "");
    let sv = host(&mut n, DeviceType::Server, "SV", "10.0.0.80/24", "");
    let ips = add(&mut n, DeviceType::Ips, "IPS");
    n.connect((bad, 0), (ips, 0)).unwrap();
    n.connect((sv, 0), (ips, 1)).unwrap();
    run(&mut n, 100);
    assert!(pings(&mut n, bad, "10.0.0.80"), "transparent");
    assert_eq!(ask(&mut n, bad, 1, "curl http://10.0.0.80/"), ["SV"]);
    let scan = sh(&mut n, bad, "nmap -p 20-25,80,443 10.0.0.80");
    assert!(scan.contains("80/tcp") && scan.contains("open 3"), "{scan}");
    let out = sh(&mut n, bad, "curl http://10.0.0.80/../../etc/passwd");
    assert!(!out.contains("<h1>"), "{out}");
    assert!(!pings(&mut n, bad, "10.0.0.80"), "the source is blocked for a while");
    run(&mut n, 31_000);
    assert!(pings(&mut n, bad, "10.0.0.80"));
    let scan = sh(&mut n, bad, "nmap -p 1-200 10.0.0.80");
    assert!(scan.contains("filtered"), "{scan}");
    let alerts = sh(&mut n, ips, "show alerts");
    assert!(alerts.contains("ポートスキャン") && alerts.contains("パスワードファイル"), "{alerts}");
    // detection only
    run(&mut n, 61_000);
    n.devices.get_mut(&ips).unwrap().ips.as_mut().unwrap().cfg.prevent = false;
    let scan = sh(&mut n, bad, "nmap -p 1-200 10.0.0.80");
    assert!(scan.contains("filtered 0"), "{scan}");
    assert!(sh(&mut n, bad, "nmap 8.8.8.8").contains("仮想ネットワーク"));
}

#[test]
fn mirrored_traffic_reaches_the_sensor() {
    let mut n = Network::new();
    let sw = add(&mut n, DeviceType::Switch, "SW");
    let pc = host(&mut n, DeviceType::Pc, "PC", "10.0.0.1/24", "");
    let sv = host(&mut n, DeviceType::Server, "SV", "10.0.0.2/24", "");
    let ids = add(&mut n, DeviceType::Ips, "IDS");
    for (i, (d, p)) in [(pc, 0), (sv, 0), (ids, 2)].into_iter().enumerate() {
        n.connect((sw, i), (d, p)).unwrap();
    }
    run(&mut n, 35_000);
    sh(&mut n, pc, "curl 'http://10.0.0.2/?q=<script>'");
    assert!(!sh(&mut n, ids, "show alerts").contains("XSS"));
    n.devices.get_mut(&sw).unwrap().mirror = Some(netsim_core::ips::Mirror { sources: vec![0], to: 2 });
    let out = sh(&mut n, pc, "curl 'http://10.0.0.2/?q=<script>'");
    assert!(out.contains("SV"), "only watched, not stopped");
    let alerts = sh(&mut n, ids, "show alerts");
    assert!(alerts.contains("XSS"), "{alerts}");
}

// ---------------------------------------------------------------------------
// VPN and tunnels
// ---------------------------------------------------------------------------

use netsim_core::crypt::{to_base64, Cipher};
use netsim_core::ipsec::IpsecConn;
use netsim_core::tunnel::TunnelKind;
use netsim_core::wg::{WgPeer, WireGuard};

fn ip4(s: &str) -> std::net::Ipv4Addr {
    s.parse().unwrap()
}

/// PC1 (192.168.1.10) - VPN1 (203.0.113.1) - Internet router - VPN2
/// (198.51.100.1) - PC2 (192.168.2.10). The router knows no private networks.
fn sites() -> (Network, [DeviceId; 2], [DeviceId; 2], DeviceId) {
    let mut n = Network::new();
    let r = add(&mut n, DeviceType::Router, "ISP");
    addr(&mut n, r, 0, "203.0.113.254/24");
    addr(&mut n, r, 1, "198.51.100.254/24");
    let (mut pcs, mut gws) = (vec![], vec![]);
    for (k, wan, hop) in [(1, "203.0.113.1/24", "203.0.113.254"), (2, "198.51.100.1/24", "198.51.100.254")] {
        let g = add(&mut n, DeviceType::VpnGateway, &format!("VPN{k}"));
        addr(&mut n, g, 0, wan);
        addr(&mut n, g, 2, &format!("192.168.{k}.1/24"));
        n.ip_mut(g).unwrap().set_default_gateway(Some(ip4(hop)));
        n.connect((g, 0), (r, k - 1)).unwrap();
        let p = host(&mut n, DeviceType::Pc, &format!("PC{k}"), &format!("192.168.{k}.10/24"), &format!("192.168.{k}.1"));
        n.connect((p, 0), (g, 2)).unwrap();
        pcs.push(p);
        gws.push(g);
    }
    (n, [pcs[0], pcs[1]], [gws[0], gws[1]], r)
}

fn path(n: &Network, from: DeviceId, to: &str) -> netsim_core::netfilter::path::PathResult {
    let pkt = SimPacket {
        iif: None, proto: SimProto::Ping, src: "0.0.0.0".parse().unwrap(), dst: to.parse().unwrap(),
        sport: 0, dport: 0, ttl: 64, mark: 0, mac: None, payload: vec![], state: None,
    };
    n.nf_path(from, &Default::default(), &pkt, true).unwrap()
}

fn seen_by(n: &Network, d: DeviceId, what: &str) -> bool {
    n.rt.trace.iter().any(|t| (t.from.0 == d || t.to.0 == d) && t.frame.summary().contains(what))
}

fn tunnel(n: &mut Network, g: DeviceId, kind: TunnelKind, remote: &str, a: &str, net: &str, via: &str) -> String {
    let ip = n.ip_mut(g).unwrap();
    let name = ip.add_tunnel(kind, ip4(remote));
    let i = ip.iface_by_name(&name).unwrap();
    ip.ifaces[i].addr = Some(a.parse().unwrap());
    ip.routes.push(netsim_core::ipnode::StaticRoute { dest: net.parse().unwrap(), next_hop: ip4(via) });
    name
}

#[test]
fn gre_and_ipip_join_two_sites() {
    for kind in [TunnelKind::Gre { key: Some(7) }, TunnelKind::IpIp] {
        let (mut n, pc, gw, _) = sites();
        run(&mut n, 35_000);
        assert!(!pings(&mut n, pc[0], "192.168.2.10"));
        tunnel(&mut n, gw[0], kind.clone(), "198.51.100.1", "10.9.9.1/30", "192.168.2.0/24", "10.9.9.2");
        tunnel(&mut n, gw[1], kind.clone(), "203.0.113.1", "10.9.9.2/30", "192.168.1.0/24", "10.9.9.1");
        assert!(pings(&mut n, pc[0], "192.168.2.10"), "{kind:?}");
        let r = path(&n, pc[0], "192.168.2.10");
        assert!(r.works, "{}", r.summary);
        // large packets: the sender learns the smaller MTU, or the outer one is cut
        let out = sh(&mut n, pc[0], "ping -c 2 -s 1472 192.168.2.10");
        assert!(out.contains("受信 2"), "{out}");
        let out = sh(&mut n, pc[0], "ping -c 2 -s 1472 -f 192.168.2.10");
        assert!(out.contains("受信 0"), "{out}");
    }
}

#[test]
fn ospf_runs_over_gre() {
    let (mut n, pc, gw, _) = sites();
    for (k, a, far) in [(0, "10.9.9.1/30", "198.51.100.1"), (1, "10.9.9.2/30", "203.0.113.1")] {
        let ip = n.ip_mut(gw[k]).unwrap();
        let t = ip.add_tunnel(TunnelKind::Gre { key: None }, ip4(far));
        ip.ospf.enabled = true;
        let i = ip.iface_by_name(&t).unwrap();
        ip.ifaces[i].addr = Some(a.parse().unwrap());
        ip.ifaces[i].ospf = true;
        ip.ifaces[2].ospf = true;
    }
    run(&mut n, 90_000);
    assert!(pings(&mut n, pc[0], "192.168.2.10"), "{}", sh(&mut n, gw[0], "show ip route"));
}

fn ipsec(n: &mut Network, gw: [DeviceId; 2], edit: impl Fn(&mut IpsecConn)) {
    for (k, far) in [(0, "198.51.100.1"), (1, "203.0.113.1")] {
        let net = |k: usize| vec![format!("192.168.{}.0/24", k + 1).parse().unwrap()];
        let mut c = IpsecConn { remote: ip4(far), psk: "himitsu".into(), local_nets: net(k), remote_nets: net(1 - k), ..Default::default() };
        edit(&mut c);
        n.ip_mut(gw[k]).unwrap().ipsec = vec![c];
    }
}

#[test]
fn ipsec_site_to_site() {
    for cipher in Cipher::ALL {
        let (mut n, pc, gw, isp) = sites();
        ipsec(&mut n, gw, |c| c.cipher = cipher);
        run(&mut n, 36_000);
        assert!(n.ip_mut(gw[0]).unwrap().ipsec_up(0), "{}", sh(&mut n, gw[0], "show ipsec"));
        assert!(pings(&mut n, pc[0], "192.168.2.10"), "{}", sh(&mut n, gw[0], "show ipsec"));
        assert!(pings(&mut n, pc[1], "192.168.1.10"));
        assert!(seen_by(&n, isp, "ESP SPI") && !seen_by(&n, isp, "192.168.2.10"), "nobody on the way can read it");
        let out = sh(&mut n, pc[0], "ping -c 2 -s 1472 192.168.2.10");
        assert!(out.contains("受信 2"), "{out}");
        let r = path(&n, pc[0], "192.168.2.10");
        assert!(r.works, "{}", r.summary);
        // NAT for the Internet leaves the protected traffic alone
        n.ip_mut(gw[0]).unwrap().ifaces[0].nat = netsim_core::nat::NatSide::Outside;
        n.ip_mut(gw[0]).unwrap().ifaces[2].nat = netsim_core::nat::NatSide::Inside;
        assert!(pings(&mut n, pc[0], "192.168.2.10"));
        // the far end restarts: found out and set up again
        n.ip_mut(gw[1]).unwrap().rt = Default::default();
        run(&mut n, 45_000);
        assert!(pings(&mut n, pc[0], "192.168.2.10"), "{}", sh(&mut n, gw[0], "show ipsec"));
    }
}

#[test]
fn ipsec_survives_new_keys() {
    let (mut n, pc, gw, _) = sites();
    ipsec(&mut n, gw, |c| c.lifetime_secs = 60);
    run(&mut n, 36_000);
    for _ in 0..8 {
        assert!(pings(&mut n, pc[0], "192.168.2.10"), "{}", sh(&mut n, gw[0], "show ipsec"));
        run(&mut n, 15_000);
    }
}

#[test]
fn ipsec_mistakes_are_reported() {
    for (what, error) in [(0, "AUTHENTICATION_FAILED"), (1, "NO_PROPOSAL_CHOSEN"), (2, "TS_UNACCEPTABLE")] {
        let (mut n, pc, gw, _) = sites();
        ipsec(&mut n, gw, |c| c.initiate = false);
        let c = &mut n.ip_mut(gw[1]).unwrap().ipsec[0];
        match what {
            0 => c.psk = "chigau".into(),
            1 => c.cipher = Cipher::ChaCha20Poly1305,
            _ => c.local_nets = vec!["10.99.0.0/16".parse().unwrap()],
        }
        run(&mut n, 35_000);
        assert!(!pings(&mut n, pc[0], "192.168.2.10"));
        let out = sh(&mut n, gw[0], "show ipsec");
        assert!(out.contains(error), "{out}");
    }
}

#[test]
fn policy_match_sees_ipsec() {
    let (mut n, pc, gw, _) = sites();
    ipsec(&mut n, gw, |_| {});
    // only what came through the VPN may enter the second site
    sh(&mut n, gw[1], "iptables -P FORWARD DROP");
    sh(&mut n, gw[1], "iptables -A FORWARD -i wan0 -m policy --dir in --pol ipsec --mode tunnel --tunnel-src 203.0.113.1 -j ACCEPT");
    sh(&mut n, gw[1], "iptables -A FORWARD -o wan0 -m policy --dir out --pol ipsec -j ACCEPT");
    // the usual exception from masquerading
    sh(&mut n, gw[0], "iptables -t nat -A POSTROUTING -o wan0 -m policy --dir out --pol none -j MASQUERADE");
    run(&mut n, 36_000);
    assert!(pings(&mut n, pc[0], "192.168.2.10"));
    let r = path(&n, pc[0], "192.168.2.10");
    assert!(r.works, "{}", r.summary);
    sh(&mut n, gw[1], "iptables -I FORWARD -m policy --dir in --pol ipsec --mode transport -j ACCEPT");
    sh(&mut n, gw[1], "iptables -D FORWARD 2");
    assert!(!pings(&mut n, pc[0], "192.168.2.10"));
}

#[test]
fn gre_over_ipsec_transport() {
    let (mut n, pc, gw, isp) = sites();
    ipsec(&mut n, gw, |c| c.transport = true);
    tunnel(&mut n, gw[0], TunnelKind::Gre { key: None }, "198.51.100.1", "10.9.9.1/30", "192.168.2.0/24", "10.9.9.2");
    tunnel(&mut n, gw[1], TunnelKind::Gre { key: None }, "203.0.113.1", "10.9.9.2/30", "192.168.1.0/24", "10.9.9.1");
    run(&mut n, 36_000);
    assert!(pings(&mut n, pc[0], "192.168.2.10"), "{}", sh(&mut n, gw[0], "show ipsec"));
    assert!(seen_by(&n, isp, "ESP SPI") && !seen_by(&n, isp, "GRE"));
}

#[test]
fn ipsec_through_nat() {
    // VPN1 sits behind a home router that translates addresses
    let (mut n, pc, gw, isp) = sites();
    let l = n.devices[&gw[0]].ports[0].link.unwrap();
    n.remove_link(l);
    let home = add(&mut n, DeviceType::Router, "HOME");
    addr(&mut n, home, 0, "203.0.113.77/24");
    addr(&mut n, home, 1, "172.16.0.1/24");
    {
        let ip = n.ip_mut(home).unwrap();
        ip.ifaces[0].nat = netsim_core::nat::NatSide::Outside;
        ip.ifaces[1].nat = netsim_core::nat::NatSide::Inside;
        ip.set_default_gateway(Some(ip4("203.0.113.254")));
    }
    n.connect((home, 0), (isp, 0)).unwrap();
    n.connect((gw[0], 0), (home, 1)).unwrap();
    addr(&mut n, gw[0], 0, "172.16.0.2/24");
    n.ip_mut(gw[0]).unwrap().set_default_gateway(Some(ip4("172.16.0.1")));
    ipsec(&mut n, gw, |_| {});
    let c = &mut n.ip_mut(gw[1]).unwrap().ipsec[0];
    (c.remote, c.remote_id) = (ip4("0.0.0.0"), "tokyo".into());
    n.ip_mut(gw[0]).unwrap().ipsec[0].local_id = "tokyo".into();
    run(&mut n, 36_000);
    assert!(pings(&mut n, pc[0], "192.168.2.10"), "{}", sh(&mut n, gw[0], "show ipsec"));
    assert!(pings(&mut n, pc[1], "192.168.1.10"));
    assert!(sh(&mut n, gw[1], "show ipsec").contains("NAT-T"));
}

#[test]
fn wireguard_site_and_road_warrior() {
    let (mut n, pc, gw, isp) = sites();
    let key = |x: u8| to_base64(&[x; 32]);
    let public = |x: u8| WireGuard { private_key: key(x), ..Default::default() }.public_key();
    let peer = |x: u8, endpoint: Option<&str>, allowed: &[&str]| WgPeer {
        public_key: public(x), endpoint: endpoint.map(|e| (ip4(e), 51820)), allowed: allowed.iter().map(|a| a.parse().unwrap()).collect(), ..Default::default()
    };
    let conf = |x: u8, peers| TunnelKind::WireGuard(Box::new(WireGuard { private_key: key(x), port: 51820, peers }));
    tunnel(&mut n, gw[0], conf(1, vec![peer(2, Some("198.51.100.1"), &["10.8.0.2/32", "192.168.2.0/24"])]), "0.0.0.0", "10.8.0.1/24", "192.168.2.0/24", "10.8.0.2");
    tunnel(&mut n, gw[1], conf(2, vec![peer(1, None, &["10.8.0.1/32", "192.168.1.0/24"]), peer(3, None, &["10.8.0.3/32"])]), "0.0.0.0", "10.8.0.2/24", "192.168.1.0/24", "10.8.0.1");
    // a laptop anywhere, here in the first site
    let nb = host(&mut n, DeviceType::Laptop, "NB", "192.168.1.20/24", "192.168.1.1");
    n.connect((nb, 0), (gw[0], 3)).unwrap();
    tunnel(&mut n, nb, conf(3, vec![peer(2, Some("198.51.100.1"), &["10.8.0.0/24"])]), "0.0.0.0", "10.8.0.3/24", "172.31.0.0/24", "10.8.0.2");
    {
        let ip = n.ip_mut(gw[0]).unwrap();
        ip.ifaces[0].nat = netsim_core::nat::NatSide::Outside;
        ip.ifaces[2].nat = netsim_core::nat::NatSide::Inside;
    }
    run(&mut n, 35_000);
    assert!(pings(&mut n, pc[0], "192.168.2.10"), "{}", sh(&mut n, gw[0], "wg"));
    assert!(pings(&mut n, nb, "10.8.0.2"), "{}", sh(&mut n, nb, "wg"));
    let r = path(&n, pc[0], "192.168.2.10");
    assert!(r.works, "{}", r.summary);
    assert!(seen_by(&n, isp, "WireGuard 暗号化データ"));
    let out = sh(&mut n, pc[0], "ping -c 2 -s 1472 192.168.2.10");
    assert!(out.contains("受信 2"), "{out}");
    // new keys after two minutes
    for _ in 0..5 {
        run(&mut n, 50_000);
        assert!(pings(&mut n, pc[0], "192.168.2.10"), "{}", sh(&mut n, gw[0], "wg"));
    }
    // a source the peer may not use
    n.ip_mut(pc[0]).unwrap().ifaces[0].addr = Some("192.168.1.10/24".parse().unwrap());
    if let TunnelKind::WireGuard(w) = &mut n.ip_mut(gw[1]).unwrap().tunnels[0].kind {
        w.peers[0].allowed.pop();
    }
    assert!(!pings(&mut n, pc[0], "192.168.2.10"));
}

#[test]
fn vxlan_stretches_a_network() {
    let (mut n, _, gw, _) = sites();
    let mut pcs = vec![];
    for (k, far) in [(0, "198.51.100.1"), (1, "203.0.113.1")] {
        let d = n.devices.get_mut(&gw[k]).unwrap();
        let p = d.add_vxlan(100, vec![ip4(far)]).unwrap();
        let sw = d.switch.as_mut().unwrap();
        for port in [p, 4] {
            sw.modes[port] = netsim_core::switch::PortMode::Access { vlan: 10 };
        }
        let h = host(&mut n, DeviceType::Pc, &format!("X{k}"), &format!("10.10.0.{}/24", k + 1), "");
        n.connect((h, 0), (gw[k], 4)).unwrap();
        pcs.push(h);
    }
    run(&mut n, 36_000);
    assert!(pings(&mut n, pcs[0], "10.10.0.2"), "{}", sh(&mut n, gw[0], "show vxlan"));
    assert!(sh(&mut n, gw[0], "show vxlan").contains("の先"));
    let r = path(&n, pcs[0], "10.10.0.2");
    assert!(r.works, "{}", r.summary);
    let out = sh(&mut n, pcs[0], "ping -c 2 -s 1472 10.10.0.2");
    assert!(out.contains("受信 2"), "{out}");
    // saved and loaded again
    let json = n.to_json();
    let mut n = Network::from_json(&json).unwrap();
    run(&mut n, 36_000);
    assert!(pings(&mut n, pcs[0], "10.10.0.2"));
}

// ---------------------------------------------------------------------------
// wireless
// ---------------------------------------------------------------------------

use netsim_core::ipnode::{DhcpPool, L3Iface};
use netsim_core::eap::{EapMethod, Login};
use netsim_core::portal::{Portal, PortalMode};
use netsim_core::radius::{RadiusMac, RadiusTarget, RadiusUser};
use netsim_core::wifi::{Band, MacAuth, Material, Phase, Profile, Security, Ssid, Wall};

/// L3SW (10.0.1.1 in VLAN 1, 10.0.10.1, 10.0.20.1, DHCP everywhere) with a
/// server and `n` access points on trunks, 28 m apart.
fn campus(aps: usize) -> (Network, DeviceId, DeviceId, Vec<DeviceId>) {
    let mut n = Network::new();
    let core = add(&mut n, DeviceType::L3Switch, "CORE");
    let sv = host(&mut n, DeviceType::Server, "SV", "10.0.1.10/24", "10.0.1.1");
    n.connect((sv, 0), (core, 7)).unwrap();
    for v in [10u16, 20] {
        n.ip_mut(core).unwrap().ifaces.push(L3Iface::svi(v, netsim_core::MacAddr::generate(core, 0)));
    }
    for (i, v) in [1, 10, 20].iter().enumerate() {
        addr(&mut n, core, i, &format!("10.0.{v}.1/24"));
        n.ip_mut(core).unwrap().dhcp_pools.push(DhcpPool {
            iface: format!("Vlan{v}"), start: ip4(&format!("10.0.{v}.100")), end: ip4(&format!("10.0.{v}.150")), gateway: Some(ip4(&format!("10.0.{v}.1"))), dns: None, lease_secs: 3600, ..Default::default()
        });
    }
    let list = (0..aps).map(|k| {
        let ap = n.add_device(DeviceType::AccessPoint, [k as f32 * 280.0, 0.0]);
        n.connect((ap, 0), (core, k)).unwrap();
        n.devices.get_mut(&core).unwrap().switch.as_mut().unwrap().modes[k] = PortMode::Trunk { native: 1, allowed: vec![] };
        let d = n.devices.get_mut(&ap).unwrap();
        d.switch.as_mut().unwrap().modes[0] = PortMode::Trunk { native: 1, allowed: vec![] };
        d.ap.as_mut().unwrap().ssids = vec![
            Ssid { name: "office".into(), passphrase: "secret-123".into(), vlan: 10, ..Default::default() },
            Ssid { name: "guest".into(), security: Security::Open, vlan: 20, isolation: true, ..Default::default() },
        ];
        ap
    }).collect();
    (n, core, sv, list)
}

fn phone(n: &mut Network, x: f32, ssid: &str, pass: &str) -> DeviceId {
    let p = n.add_device(DeviceType::Smartphone, [x, 20.0]);
    n.devices.get_mut(&p).unwrap().sta.as_mut().unwrap().profiles = vec![Profile { ssid: ssid.into(), passphrase: pass.into(), ..Default::default() }];
    p
}

fn my_ip(n: &Network, d: DeviceId) -> String {
    let ip = n.devices[&d].ip.as_ref().unwrap();
    ip.ifaces.iter().find_map(|i| i.addr).map_or(String::new(), |a| a.addr.to_string())
}

fn wifi(n: &Network, d: DeviceId) -> String {
    let logs: Vec<&str> = n.rt.logs.iter().filter(|l| l.device == Some(d)).map(|l| l.text.as_str()).collect();
    format!("{}{}", n.devices[&d].show_wifi(n.rt.now), logs.join("\n"))
}

#[test]
fn stations_join_their_vlan_and_reach_the_wire() {
    let (mut n, _, sv, aps) = campus(1);
    let office = phone(&mut n, 50.0, "office", "secret-123");
    let office2 = phone(&mut n, 80.0, "office", "secret-123");
    let guests = [phone(&mut n, 90.0, "guest", ""), phone(&mut n, 30.0, "guest", "")];
    let wrong = phone(&mut n, 60.0, "office", "secret-124");
    let far = phone(&mut n, 4000.0, "office", "secret-123");
    run(&mut n, 50_000);
    assert!(my_ip(&n, office).starts_with("10.0.10."), "{}", wifi(&n, office));
    assert!(my_ip(&n, guests[0]).starts_with("10.0.20."), "{}", wifi(&n, guests[0]));
    assert!(wifi(&n, wrong).contains("パスワードが違う"), "{}", wifi(&n, wrong));
    assert_eq!(n.devices[&far].sta.as_ref().unwrap().rt.phase, Phase::Searching);
    assert!(pings(&mut n, office, "10.0.1.10"));
    assert!(sh(&mut n, office, "curl http://10.0.1.10/").contains("SV"));
    let (a, b) = (my_ip(&n, office2), my_ip(&n, guests[1]));
    assert!(pings(&mut n, sv, &a), "the wired side reaches stations");
    assert!(pings(&mut n, office, &a), "stations talk through the access point");
    assert!(!pings(&mut n, guests[0], &b), "isolated");
    // nobody can read the protected network, everybody the open one
    let air = |w: &str| n.rt.trace.iter().filter(|t| t.link == netsim_core::network::AIR).any(|t| t.frame.summary().contains(w));
    assert!(air("暗号化 #") && air("データ [ 10.0.20."));
    assert!(!air("データ [ 10.0.10."));
    // the simulator finds the way
    let p = path(&n, office, "10.0.1.10");
    assert!(p.works, "{}", p.summary);
    assert!(path(&n, sv, &a).works);
    assert!(path(&n, office, &a).works);
    assert!(!path(&n, guests[0], &b).works);
    assert!(sh(&mut n, aps[0], "show wifi").contains("office"));
    // everything survives saving
    let m = Network::from_json(&n.to_json()).unwrap();
    assert_eq!(m.devices[&aps[0]].ap.as_ref().unwrap().ssids.len(), 2);
}

#[test]
fn stations_roam_and_keep_their_connections() {
    let (mut n, _, sv, aps) = campus(2);
    let p = phone(&mut n, 20.0, "office", "secret-123");
    run(&mut n, 50_000);
    let ip = my_ip(&n, p);
    let bssid = |n: &Network| n.devices[&p].sta.as_ref().unwrap().rt.bssid;
    let first = bssid(&n);
    assert!(pings(&mut n, sv, &ip), "{}", wifi(&n, p));
    for x in 1..=14 {
        n.devices.get_mut(&p).unwrap().pos[0] = x as f32 * 20.0;
        run(&mut n, 500);
    }
    run(&mut n, 3000);
    assert_ne!(bssid(&n), first, "{}", wifi(&n, p));
    assert_eq!(my_ip(&n, p), ip, "the address stays");
    assert!(pings(&mut n, sv, &ip), "the switches know the new place");
    let count = |n: &Network, a: DeviceId| n.devices[&a].ap.as_ref().unwrap().rt.clients.len();
    assert_eq!((count(&n, aps[0]), count(&n, aps[1])), (0, 1));
    // the two chose different channels
    let ch = |a: DeviceId| n.devices[&a].ap.as_ref().unwrap().rt.channel;
    assert!(ch(aps[0])[0] != ch(aps[1])[0] && ch(aps[0])[1] != ch(aps[1])[1], "{:?} {:?}", ch(aps[0]), ch(aps[1]));
    // out of reach, and back
    n.devices.get_mut(&p).unwrap().pos[0] = 9000.0;
    run(&mut n, 20_000);
    assert!(!n.devices[&p].wifi_connected() && !pings(&mut n, p, "10.0.1.10"));
    assert_eq!(count(&n, aps[1]), 0);
    n.devices.get_mut(&p).unwrap().pos[0] = 280.0;
    run(&mut n, 5000);
    assert!(pings(&mut n, p, "10.0.1.10"), "{}", wifi(&n, p));
}

#[test]
fn wpa3_and_hidden_networks() {
    let (mut n, _, _, aps) = campus(1);
    for s in &mut n.devices.get_mut(&aps[0]).unwrap().ap.as_mut().unwrap().ssids {
        (s.security, s.hidden, s.passphrase) = (Security::Wpa3, true, "correct horse".into());
    }
    let good = phone(&mut n, 50.0, "office", "correct horse");
    let bad = phone(&mut n, 50.0, "office", "battery staple");
    let other = phone(&mut n, 50.0, "cafe", "x");
    run(&mut n, 50_000);
    assert!(pings(&mut n, good, "10.0.1.10"), "{}", wifi(&n, good));
    assert!(wifi(&n, bad).contains("パスワードが違う"), "{}", wifi(&n, bad));
    assert!(!wifi(&n, other).contains("office"));
    // a new password throws everybody out
    n.devices.get_mut(&aps[0]).unwrap().ap.as_mut().unwrap().ssids[0].passphrase = "battery staple".into();
    run(&mut n, 10_000);
    assert!(!n.devices[&good].wifi_connected() && n.devices[&bad].wifi_connected(), "{}", wifi(&n, bad));
}

#[test]
fn controller_runs_the_access_points() {
    for central in [false, true] {
        let (mut n, core, sv, aps) = campus(3);
        let wlc = add(&mut n, DeviceType::WirelessController, "WLC");
        addr(&mut n, wlc, 0, "10.0.1.5/24");
        n.ip_mut(wlc).unwrap().set_default_gateway("10.0.1.1".parse().ok());
        n.connect((wlc, 0), (core, 6)).unwrap();
        for (d, p) in [(core, 6), (wlc, 0)] {
            n.devices.get_mut(&d).unwrap().switch.as_mut().unwrap().modes[p] = PortMode::Trunk { native: 1, allowed: vec![] };
        }
        n.devices.get_mut(&wlc).unwrap().wlc.as_mut().unwrap().ssids = vec![
            Ssid { name: "corp".into(), passphrase: "from-the-controller".into(), vlan: 10, central, ..Default::default() },
        ];
        for a in &aps {
            n.devices.get_mut(a).unwrap().ap.as_mut().unwrap().controller = Some(ip4("10.0.1.5"));
        }
        let p = phone(&mut n, 20.0, "corp", "from-the-controller");
        let q = phone(&mut n, 560.0, "corp", "from-the-controller");
        run(&mut n, 70_000);
        assert!(my_ip(&n, p).starts_with("10.0.10."), "central={central} {}\n{}\n{}", wifi(&n, p), wifi(&n, aps[0]), wifi(&n, wlc));
        assert!(pings(&mut n, p, "10.0.1.10"));
        let far = my_ip(&n, q);
        assert!(pings(&mut n, p, &far), "between access points");
        assert!(sh(&mut n, p, "curl http://10.0.1.10/").contains("SV"));
        let tunnelled = n.rt.trace.iter().any(|t| t.frame.summary().contains("CAPWAP データ"));
        assert_eq!(tunnelled, central);
        assert!(path(&n, p, "10.0.1.10").works, "{}", path(&n, p, "10.0.1.10").summary);
        let text = sh(&mut n, wlc, "show ap");
        assert!(text.contains("3 台") && text.contains("corp"), "{text}");
        let ch: Vec<u16> = aps.iter().map(|a| n.devices[a].ap.as_ref().unwrap().rt.channel[0]).collect();
        assert!(ch[1] != ch[0] && ch[1] != ch[2], "neighbours use different channels: {ch:?}");
        // without the controller the access points go on
        if !central {
            cut(&mut n, wlc, false);
            run(&mut n, 15_000);
            assert!(pings(&mut n, sv, &far));
        }
    }
}

/// RADIUS server with users at 10.0.1.20.
fn radius(n: &mut Network, core: DeviceId, port: usize, a: &str) -> DeviceId {
    let r = host(n, DeviceType::RadiusServer, &format!("AUTH{port}"), a, "10.0.1.1");
    n.connect((r, 0), (core, port)).unwrap();
    let user = |name: &str, vlan| RadiusUser { name: name.into(), password: format!("{name}-pw"), vlan, ..Default::default() };
    n.ip_mut(r).unwrap().radius.users = vec![user("alice", Some(10)), user("bob", Some(20)), user("carol", None)];
    r
}

fn ap_of(n: &mut Network, a: DeviceId) -> &mut netsim_core::wifi::AccessPoint {
    n.devices.get_mut(&a).unwrap().ap.as_mut().unwrap()
}

fn login(n: &mut Network, x: f32, method: EapMethod, user: &str, password: &str) -> DeviceId {
    let p = phone(n, x, "corp", "");
    n.devices.get_mut(&p).unwrap().sta.as_mut().unwrap().profiles[0].login = Login { method, user: user.into(), password: password.into(), verify: true };
    p
}

fn corp(n: &mut Network, aps: &[DeviceId], s: Ssid, servers: &[&str]) {
    for a in aps {
        let ap = ap_of(n, *a);
        ap.ssids = vec![Ssid { name: "corp".into(), ..s.clone() }];
        ap.radius = servers.iter().map(|s| RadiusTarget { server: ip4(s), secret: "radius-secret".into() }).collect();
    }
}

fn logged(n: &Network, d: DeviceId, text: &str) -> usize {
    n.devices[&d].ip.as_ref().unwrap().rt.radius.log.iter().filter(|l| l.1.contains(text)).count()
}

#[test]
fn users_log_in_and_get_their_vlan() {
    for central in [false, true] {
        let (mut n, core, sv, aps) = campus(1);
        let r = radius(&mut n, core, 6, "10.0.1.20/24");
        let net = Ssid { security: Security::Wpa2Enterprise, vlan: 1, central, ..Default::default() };
        // (the first server does not exist)
        corp(&mut n, &aps, net.clone(), &["10.0.1.99", "10.0.1.20"]);
        let mut wlc = None;
        if central {
            let w = add(&mut n, DeviceType::WirelessController, "WLC");
            addr(&mut n, w, 0, "10.0.1.5/24");
            n.connect((w, 0), (core, 5)).unwrap();
            for (d, p) in [(core, 5), (w, 0)] {
                n.devices.get_mut(&d).unwrap().switch.as_mut().unwrap().modes[p] = PortMode::Trunk { native: 1, allowed: vec![] };
            }
            let c = n.devices.get_mut(&w).unwrap().wlc.as_mut().unwrap();
            c.ssids = vec![Ssid { name: "corp".into(), ..net }];
            c.radius = vec![RadiusTarget { server: ip4("10.0.1.20"), secret: "radius-secret".into() }];
            ap_of(&mut n, aps[0]).controller = Some(ip4("10.0.1.5"));
            wlc = Some(w);
        }
        let alice = login(&mut n, 50.0, EapMethod::Peap, "alice", "alice-pw");
        let bob = login(&mut n, 60.0, EapMethod::Tls, "bob", "");
        let carol = login(&mut n, 70.0, EapMethod::Peap, "carol", "carol-pw");
        let wrong = login(&mut n, 80.0, EapMethod::Peap, "alice", "guess");
        let nobody = login(&mut n, 90.0, EapMethod::Tls, "mallory", "");
        run(&mut n, 70_000);
        let all = format!("{}{}{}", wifi(&n, aps[0]), sh(&mut n, r, "show radius"), wlc.map_or(String::new(), |w| wifi(&n, w)));
        for (d, net) in [(alice, "10.0.10."), (bob, "10.0.20."), (carol, "10.0.1.")] {
            assert!(my_ip(&n, d).starts_with(net), "central={central} {}\n{all}", wifi(&n, d));
            assert!(pings(&mut n, d, "10.0.1.10"), "{}", wifi(&n, d));
            let a = my_ip(&n, d);
            assert!(path(&n, sv, &a).works, "{}", path(&n, sv, &a).summary);
            assert!(path(&n, d, "10.0.1.10").works);
        }
        assert!(wifi(&n, wrong).contains("パスワードが違う"), "{}", wifi(&n, wrong));
        assert!(!n.devices[&wrong].wifi_connected() && !n.devices[&nobody].wifi_connected(), "{all}");
        let b = my_ip(&n, bob);
        assert!(pings(&mut n, alice, &b), "routed between the VLANs");
        assert_eq!(n.ip_mut(r).unwrap().rt.radius.online.len(), 3, "{all}");
        // switching off ends the session
        n.devices.get_mut(&bob).unwrap().sta.as_mut().unwrap().enabled = false;
        run(&mut n, 1000);
        assert_eq!(logged(&n, r, "利用終了 bob"), 1);
        assert!(n.rt.trace.iter().any(|t| t.frame.summary().contains("RADIUS")));
    }
}

#[test]
fn stations_do_not_trust_a_false_radius_server() {
    let (mut n, core, _, aps) = campus(1);
    let r = radius(&mut n, core, 6, "10.0.1.20/24");
    n.ip_mut(r).unwrap().radius.trusted = false;
    corp(&mut n, &aps, Ssid { security: Security::Wpa3Enterprise, vlan: 10, ..Default::default() }, &["10.0.1.20"]);
    let p = login(&mut n, 50.0, EapMethod::Peap, "alice", "alice-pw");
    run(&mut n, 50_000);
    assert!(!n.devices[&p].wifi_connected() && wifi(&n, p).contains("証明書"), "{}", wifi(&n, p));
    n.devices.get_mut(&p).unwrap().sta.as_mut().unwrap().profiles[0].login.verify = false;
    run(&mut n, 20_000);
    assert!(pings(&mut n, p, "10.0.1.10"), "{}", wifi(&n, p));
    // another secret: the server does not answer
    ap_of(&mut n, aps[0]).radius[0].secret = "typo".into();
    n.devices.get_mut(&p).unwrap().sta.as_mut().unwrap().enabled = false;
    run(&mut n, 1000);
    n.devices.get_mut(&p).unwrap().sta.as_mut().unwrap().enabled = true;
    run(&mut n, 15_000);
    assert!(!n.devices[&p].wifi_connected() && logged(&n, r, "共有鍵の不一致") > 0, "{}", wifi(&n, aps[0]));
}

#[test]
fn old_and_new_devices_share_a_network() {
    use netsim_core::dot11crypt::Akm;
    let (mut n, _, _, aps) = campus(1);
    corp(&mut n, &aps, Ssid { security: Security::Wpa2Wpa3, passphrase: "both-of-them".into(), vlan: 10, ..Default::default() }, &[]);
    let new = phone(&mut n, 50.0, "corp", "both-of-them");
    let old = phone(&mut n, 60.0, "corp", "both-of-them");
    n.devices.get_mut(&old).unwrap().sta.as_mut().unwrap().wpa3 = false;
    run(&mut n, 50_000);
    let akm = |n: &Network, d: DeviceId| n.devices[&d].sta.as_ref().unwrap().rt.akm;
    assert_eq!((akm(&n, new), akm(&n, old)), (Akm::Sae, Akm::Psk));
    let a = my_ip(&n, new);
    assert!(pings(&mut n, old, &a), "{}", wifi(&n, old));
    ap_of(&mut n, aps[0]).ssids[0].security = Security::Wpa3;
    run(&mut n, 10_000);
    assert!(wifi(&n, old).contains("対応していない"), "{}", wifi(&n, old));
    assert!(n.devices[&new].wifi_connected() && !n.devices[&old].wifi_connected(), "{}", wifi(&n, new));
    ap_of(&mut n, aps[0]).ssids[0].security = Security::Owe;
    run(&mut n, 10_000);
    assert!(akm(&n, new) == Akm::Owe && pings(&mut n, new, "10.0.1.10"), "{}", wifi(&n, new));
}

#[test]
fn fast_roaming_needs_no_new_login() {
    for (security, fast) in [(Security::Wpa2Enterprise, true), (Security::Wpa3Enterprise, false), (Security::Wpa2, true), (Security::Wpa3, true)] {
        let (mut n, core, sv, aps) = campus(2);
        let r = radius(&mut n, core, 6, "10.0.1.20/24");
        corp(&mut n, &aps, Ssid { security, fast_roaming: fast, passphrase: "password1".into(), vlan: 1, ..Default::default() }, &["10.0.1.20"]);
        let p = login(&mut n, 20.0, EapMethod::Peap, "alice", "alice-pw");
        n.devices.get_mut(&p).unwrap().sta.as_mut().unwrap().profiles[0].passphrase = "password1".into();
        run(&mut n, 50_000);
        let ip = my_ip(&n, p);
        let state = |n: &Network| {
            let s = &n.devices[&p].sta.as_ref().unwrap().rt;
            (s.bssid, s.quick, s.took)
        };
        let (first, _, full) = state(&n);
        let go = |n: &mut Network, x: f32| {
            n.devices.get_mut(&p).unwrap().pos[0] = x;
            run(n, 4000);
            state(n)
        };
        let (second, quick, took) = go(&mut n, 280.0);
        let text = format!("{security:?} {}\n{}", wifi(&n, p), wifi(&n, aps[1]));
        assert!(first != second && quick == fast, "{text}");
        if fast {
            assert!(took < 15 * MS, "{took} {full} {text}");
        }
        assert!(pings(&mut n, sv, &ip), "{text}");
        assert_eq!(my_ip(&n, p), ip);
        // and back: the first access point remembers us in any case
        let (third, quick, _) = go(&mut n, 0.0);
        assert!(third == first && quick, "{security:?} {}", wifi(&n, p));
        assert!(pings(&mut n, sv, &ip));
        if security.enterprise() {
            assert_eq!(logged(&n, r, "許可"), if fast { 1 } else { 2 }, "{}", sh(&mut n, r, "show radius"));
        }
    }
}

#[test]
fn guests_log_in_on_a_web_page() {
    let (mut n, core, _, aps) = campus(2);
    radius(&mut n, core, 6, "10.0.1.20/24");
    let portal = Portal { enabled: true, mode: PortalMode::Local, users: vec!["guest:tea".into()], minutes: 1, ..Default::default() };
    corp(&mut n, &aps, Ssid { security: Security::Open, vlan: 20, portal, ..Default::default() }, &["10.0.1.20"]);
    let p = phone(&mut n, 20.0, "corp", "");
    run(&mut n, 50_000);
    assert!(my_ip(&n, p).starts_with("10.0.20."), "{}", wifi(&n, p));
    assert!(!pings(&mut n, p, "10.0.1.10"));
    assert!(!path(&n, p, "10.0.1.10").works);
    let first = sh(&mut n, p, "curl -i http://10.0.1.10/");
    assert!(first.contains("302") && first.contains("http://192.0.2.1/login"), "{first}");
    assert!(sh(&mut n, p, "curl http://192.0.2.1/login").contains("name=password"));
    assert!(sh(&mut n, p, "curl -d user=guest&password=coffee http://192.0.2.1/login").contains("違います"));
    assert!(!pings(&mut n, p, "10.0.1.10"));
    assert!(sh(&mut n, p, "curl -d user=guest&password=tea http://192.0.2.1/login").contains("ログインしました"));
    assert!(pings(&mut n, p, "10.0.1.10"), "{}", wifi(&n, aps[0]));
    assert!(path(&n, p, "10.0.1.10").works);
    assert!(sh(&mut n, p, "curl http://10.0.1.10/").contains("SV"));
    // the next access point knows
    n.devices.get_mut(&p).unwrap().pos[0] = 280.0;
    run(&mut n, 5000);
    assert!(pings(&mut n, p, "10.0.1.10"), "{}", wifi(&n, aps[1]));
    run(&mut n, 60_000);
    assert!(!pings(&mut n, p, "10.0.1.10"), "time is up");
    for a in &aps {
        ap_of(&mut n, *a).ssids[0].portal.mode = PortalMode::Radius;
    }
    run(&mut n, 8000);
    assert!(sh(&mut n, p, "curl -d user=carol&password=carol-pw http://192.0.2.1/login").contains("ログインしました"), "{}", wifi(&n, aps[1]));
    assert!(pings(&mut n, p, "10.0.1.10"));
}

#[test]
fn only_known_devices_may_connect() {
    let (mut n, core, _, aps) = campus(1);
    let r = radius(&mut n, core, 6, "10.0.1.20/24");
    let p = phone(&mut n, 20.0, "corp", "password1");
    let q = phone(&mut n, 30.0, "corp", "password1");
    let mac = n.devices[&p].ports[0].mac;
    let net = Ssid { passphrase: "password1".into(), vlan: 1, mac_auth: MacAuth::List, macs: vec![mac], ..Default::default() };
    corp(&mut n, &aps, net, &["10.0.1.20"]);
    run(&mut n, 50_000);
    assert!(n.devices[&p].wifi_connected() && !n.devices[&q].wifi_connected(), "{}", wifi(&n, aps[0]));
    assert!(wifi(&n, q).contains("許可されていない"), "{}", wifi(&n, q));
    ap_of(&mut n, aps[0]).ssids[0].mac_auth = MacAuth::Radius;
    let other = n.devices[&q].ports[0].mac;
    n.ip_mut(r).unwrap().radius.macs = vec![RadiusMac { mac: other, vlan: Some(20), note: "printer".into() }];
    run(&mut n, 20_000);
    assert!(!n.devices[&p].wifi_connected() && my_ip(&n, q).starts_with("10.0.20."), "{}\n{}", wifi(&n, aps[0]), wifi(&n, q));
}

#[test]
fn isolation_holds_between_access_points() {
    let (mut n, _, _, aps) = campus(2);
    let a = phone(&mut n, 0.0, "guest", "");
    let b = phone(&mut n, 280.0, "guest", "");
    run(&mut n, 50_000);
    let to = my_ip(&n, b);
    assert!(to.starts_with("10.0.20.") && pings(&mut n, b, "10.0.1.10"));
    assert!(!pings(&mut n, a, &to));
    for x in aps {
        ap_of(&mut n, x).ssids[1].isolation = false;
    }
    run(&mut n, 10_000);
    assert!(pings(&mut n, a, &to), "{}", wifi(&n, a));
}

#[test]
fn walls_and_hidden_stations() {
    let (mut n, _, _, aps) = campus(1);
    let (ap, left) = (n.devices[&aps[0]].pos, [-150.0, 0.0]);
    let level = |n: &Network| n.signal(17.0, Band::Ghz5, left, ap);
    let free = level(&n);
    n.walls.push(Wall { a: [-100.0, -400.0], b: [-100.0, 400.0], material: Material::Concrete });
    assert_eq!(level(&n), free - 20.0);
    // the wall does not reach this far
    assert_eq!(n.signal(17.0, Band::Ghz5, [-150.0, 900.0], [0.0, 900.0]), n.signal(17.0, Band::Ghz5, [0.0, 0.0], [150.0, 0.0]));
    assert_eq!(Network::from_json(&n.to_json()).unwrap().walls.len(), 1);
    // two that hear the access point, but not each other
    n.walls = vec![Wall { a: [0.0, 10.0], b: [0.0, 400.0], material: Material::Metal }, Wall { a: [1.0, 10.0], b: [1.0, 400.0], material: Material::Metal }];
    let a = phone(&mut n, -120.0, "office", "secret-123");
    let b = phone(&mut n, 120.0, "office", "secret-123");
    for d in [a, b] {
        n.devices.get_mut(&d).unwrap().pos[1] = 80.0;
    }
    run(&mut n, 50_000);
    assert!(n.devices[&a].wifi_connected() && n.devices[&b].wifi_connected());
    let before = n.rt.collisions;
    for _ in 0..20 {
        n.terminal_command(a, "ping 10.0.1.10");
        n.terminal_command(b, "ping 10.0.1.10");
        run(&mut n, 1000);
    }
    assert!(n.rt.collisions > before, "both talk at the same time");
    assert!(pings(&mut n, a, "10.0.1.10") && pings(&mut n, b, "10.0.1.10"), "sent again");
}

/// A preset after `secs`, as it comes from a file.
fn preset(name: &str, secs: u64) -> Network {
    let mut n = Network::from_json(&netsim_core::presets::build(name).to_json()).unwrap();
    n.start_dhcp_clients();
    run(&mut n, secs * 1000);
    n
}

fn on(n: &mut Network, dev: &str, cmd: &str) -> String {
    let d = n.device_by_name(dev).unwrap();
    sh(n, d, cmd)
}

fn reaches(n: &mut Network, dev: &str, to: &str) {
    let d = n.device_by_name(dev).unwrap();
    assert!(pings(n, d, to), "{dev} -> {to}");
}

#[test]
fn presets_work() {
    let mut n = preset("redundancy", 40);
    reaches(&mut n, "PC1", "10.0.0.80");
    let r1 = n.device_by_name("R1").unwrap();
    cut(&mut n, r1, false);
    run(&mut n, 5000);
    reaches(&mut n, "PC1", "10.0.0.80");

    let mut n = preset("office", 20);
    for (d, net) in [("営業 田中のPC", "10.0.10."), ("開発 鈴木のPC", "10.0.20."), ("無線プリンタ", "10.0.40."), ("来客スマホ", "10.0.30."), ("受付PC", "10.0.10.")] {
        let id = n.device_by_name(d).unwrap();
        assert!(my_ip(&n, id).starts_with(net), "{d} {}", if n.devices[&id].sta.is_some() { wifi(&n, id) } else { my_ip(&n, id) });
    }
    reaches(&mut n, "営業 田中のPC", "10.0.1.80");
    reaches(&mut n, "開発 鈴木のPC", "203.0.113.80");
    let guest = n.device_by_name("来客スマホ").unwrap();
    assert!(n.waiting_portal(guest).is_some() && !pings(&mut n, guest, "203.0.113.80"));
    assert!(on(&mut n, "来客スマホ", "curl -d user=guest&password=welcome http://192.0.2.1/login").contains("ログインしました"));
    assert!(n.waiting_portal(guest).is_none());
    reaches(&mut n, "来客スマホ", "203.0.113.80");
    assert!(!pings(&mut n, guest, "10.0.1.80"));
    // the first RADIUS server fails
    let auth = n.device_by_name("AUTH1").unwrap();
    cut(&mut n, auth, false);
    let tanaka = n.device_by_name("営業 田中のPC").unwrap();
    for on in [false, true] {
        n.devices.get_mut(&tanaka).unwrap().sta.as_mut().unwrap().enabled = on;
        run(&mut n, 8000);
    }
    reaches(&mut n, "営業 田中のPC", "10.0.1.80");
    // what the picture shows is what the radio does
    let ap = n.devices[&n.device_by_name("AP1").unwrap()].pos;
    for k in 0..36 {
        let a = k as f32 / 36.0 * std::f32::consts::TAU;
        let r = n.reach(17.0, Band::Ghz5, -75.0, ap, a);
        let at = |r: f32| n.signal(17.0, Band::Ghz5, ap, [ap[0] + r * a.cos(), ap[1] + r * a.sin()]);
        assert!(at(r * 0.99) >= -75.1 && at(r * 1.01) <= -74.9, "{k}: {r} {} {}", at(r * 0.99), at(r * 1.01));
    }

    let mut n = preset("lb", 40);
    let got: std::collections::BTreeSet<String> = (0..3).map(|_| who(&on(&mut n, "PC1", "curl http://10.0.0.100/"))).collect();
    assert_eq!(got.len(), 3, "{got:?}");
    for _ in 0..3 {
        let out = on(&mut n, "PC1", "curl https://10.0.0.101/images/a");
        assert!(out.contains("WEB3"), "{out}");
    }

    let mut n = preset("security", 40);
    assert!(on(&mut n, "Client", "curl http://203.0.113.80/").contains("WEB1"));
    assert!(on(&mut n, "Attacker", "curl 'http://203.0.113.80/?id=1%27%20or%201=1'").contains("403"));
    on(&mut n, "Attacker", "nmap -p 1-60 203.0.113.80");
    assert!(on(&mut n, "IPS1", "show alerts").contains("ポートスキャン"));
    assert!(on(&mut n, "Client", "curl http://203.0.113.80/").contains("WEB1"));

    let mut n = preset("proxy", 40);
    assert!(on(&mut n, "PC1", "curl http://www.news.test/").contains("news"));
    assert!(on(&mut n, "PC1", "curl http://www.games.test/").contains("403"));
    let out = on(&mut n, "PC1", "curl -u taro:himitsu ftp://192.168.1.20/readme.txt");
    assert!(out.contains("FTP"), "{out}");

    let mut n = preset("vpn", 40);
    reaches(&mut n, "PC-東京", "192.168.2.80");
    assert!(on(&mut n, "出張先のPC", "curl http://192.168.1.80/").contains("SV-東京"));

    let mut n = preset("vxlan", 40);
    reaches(&mut n, "PC1", "192.168.100.21");

    let mut n = preset("wifi", 60);
    for d in ["社員PC", "社員スマホ", "来客スマホ"] {
        reaches(&mut n, d, "10.0.1.80");
    }
    // everybody is at the nearest access point
    let (ap, guest) = (n.device_by_name("AP2").unwrap(), n.device_by_name("来客スマホ").unwrap());
    let at = n.devices[&guest].sta.as_ref().unwrap().rt.bssid;
    assert!(n.devices[&ap].ap.as_ref().unwrap().owns(ap, at), "{}", wifi(&n, guest));
}
