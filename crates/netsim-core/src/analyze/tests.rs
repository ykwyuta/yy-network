use super::stats::{self, Kind};
use super::*;
use crate::{presets, MS};

fn go(n: &mut Network, s: &mut Session, ms: u64) {
    for _ in 0..ms.div_ceil(50) {
        let t = n.rt.now + 50 * MS;
        n.advance_to(t);
        while s.pull(n, 500) {}
    }
}

fn sh(n: &mut Network, s: &mut Session, who: &str, cmd: &str) {
    let d = n.device_by_name(who).unwrap();
    n.terminal_command(d, cmd);
    for _ in 0..200 {
        go(n, s, 50);
        if !n.ip_mut(d).unwrap().rt.terminal.busy {
            break;
        }
    }
}

fn hits(s: &Session, f: &str) -> Vec<usize> {
    let f = Filter::parse(f).unwrap_or_else(|e| panic!("{f}: {e}"));
    s.ready().iter().filter(|p| s.passes(&f, p)).map(|p| p.no).collect()
}

fn web(decrypt: bool) -> (Network, Session) {
    let mut n = presets::build("web");
    let at = n.device_by_name("TerminalServer").unwrap();
    let mut s = Session::default();
    s.start(&n, Point::Port(at, 0), false);
    s.set_decrypt(decrypt);
    go(&mut n, &mut s, 500);
    for c in ["curl http://http.web.test/", "curl https://https.web.test/", "ping -c 2 192.0.2.43", "nslookup nobody.web.test"] {
        sh(&mut n, &mut s, "TerminalServer", c);
    }
    s.stop();
    while s.analyze(7) {}
    (n, s)
}

#[test]
fn a_capture_is_taken_apart_and_filtered() {
    let (n, mut s) = web(false);
    assert!(s.ready().len() >= 30, "{:#?}", s.ready().iter().map(|p| &p.sum.info).collect::<Vec<_>>());
    for (f, count) in [("http.request", 1), ("http.response.code == 200", 1), ("http.response.code in {200, 300..399}", 1), ("icmp.type == 8", 2), ("icmp.type == 0 and icmp.resptime > 0", 2),
        ("tcp.flags.syn == 1 and not tcp.flags.ack == 1", 2), ("tls.handshake.type == 1", 1), ("tls.handshake.extensions_server_name == \"https.web.test\"", 1),
        ("ip.addr == 10.0.0.0/8", 0), ("http.host matches \"^HTTP\\.web\"", 1), ("tcp.port != 80 && http", 0), ("eth.type == 0x806 && arp.opcode == 1 && frame.number < 0", 0)]
    {
        assert_eq!(hits(&s, f).len(), count, "{f}");
    }
    assert_eq!(hits(&s, "ip.addr == 192.0.2.0/24"), hits(&s, "ip"));
    assert_eq!(hits(&s, "tcp or udp or icmp").len(), hits(&s, "ip").len());
    assert_eq!(hits(&s, "!tcp").len() + hits(&s, "tcp").len(), s.ready().len());
    assert_eq!(hits(&s, "tcp.srcport == 80 or tcp.dstport == 80"), hits(&s, "tcp.port == 80"));
    assert_eq!(hits(&s, "eth.src[0:3] == 02:00:00").len(), s.ready().len());
    // (the page repeats what it was asked)
    assert_eq!((hits(&s, "frame contains \"GET / HTTP\"")[0], hits(&s, "tcp contains \"GET / HTTP\"")[0]), (hits(&s, "http.request")[0], hits(&s, "http.request")[0]));
    let reply = s.get(hits(&s, "http.response")[0]).unwrap();
    assert_eq!((reply.sum.proto, reply.notes.answers.unwrap().0), ("HTTP", hits(&s, "http.request")[0]));
    assert!(reply.sum.info.starts_with("HTTP/1.1 200 OK"), "{}", reply.sum.info);

    // nothing secret is readable without the keys
    assert!(hits(&s, "tls contains \"HTTPS サーバ\"").is_empty());
    let before = s.generation;
    s.set_decrypt(true);
    assert!(s.ready().is_empty() && s.generation != before);
    while s.analyze(1000) {}
    assert_eq!(hits(&s, "http.response.code == 200").len(), 2);
    assert_eq!(hits(&s, "tls and http.request.method == \"GET\"").len(), 1);
    let names: Vec<String> = stats::objects(&s).iter().map(|o| format!("{}/{} {}", o.host, o.name, o.data.len() > 50)).collect();
    assert_eq!(names, ["http.web.test/index.html true", "https.web.test/index.html true"]);

    // what was said
    let tcp = stats::conversations(s.ready().iter(), Kind::Tcp);
    assert_eq!(tcp.len(), 2);
    let plain = stats::conversation(&s, true, tcp[1].stream.unwrap(), true);
    assert!(plain.len() == 2 && plain[0].first && plain[0].data.starts_with(b"GET / HTTP/1.1") && String::from_utf8_lossy(&plain[1].data).contains("HTTPS サーバからの応答です。"));
    let raw = stats::conversation(&s, true, tcp[1].stream.unwrap(), false);
    assert!(raw[0].data.starts_with(&[0x16, 3]));
    assert_eq!(hits(&s, &tcp[0].filter).len(), tcp[0].there.0 + tcp[0].back.0);
    let top = stats::hierarchy(s.ready().iter());
    assert_eq!((top.packets, top.inside[0].name, top.inside[0].packets), (s.ready().len(), "eth", s.ready().len()));
    assert!(stats::endpoints(s.ready().iter(), Kind::Ip).iter().any(|e| e.name == "192.0.2.43"));
    assert!(stats::answers(s.ready().iter()).iter().any(|a| a.name == "ICMP" && a.count == 2 && a.least > 0));

    let mut file = vec![];
    assert_eq!(s.write_pcapng(&mut file, s.ready().iter()).unwrap(), s.ready().len());
    assert!(file.len() > s.bytes() && file.windows(31).any(|w| w == b"CLIENT_HANDSHAKE_TRAFFIC_SECRET"));
    assert!(n.rt.keys().export().lines().all(|l| l.split(' ').count() == 3));
}

#[test]
fn a_field_becomes_a_filter() {
    let (_, s) = web(true);
    for p in s.ready() {
        let d = s.dissect(p);
        let mut all = vec![];
        d.layers.iter().for_each(|l| l.all(&mut all));
        for f in all {
            if let Some(t) = equals(f) {
                assert!(hits(&s, &t).contains(&p.no), "#{}: {t}", p.no);
            }
        }
    }
}

#[test]
fn filters_explain_what_is_wrong() {
    for (f, part) in [("tcp.prot == 80", "tcp.port"), ("ip.addr = 1.1.1.1", "=="), ("(tcp", "「)」"), ("tcp udp", "and"), ("http contains", "値"), ("tcp.port in 80", "{ 80"), ("== 3", "項目の名前"), ("http.host matches \"(\"", "正規表現"), ("ip.src == \"x", "\""), (&"(".repeat(5000), "深")] {
        let e = Filter::parse(f).unwrap_err();
        assert!(e.contains(part), "{f}: {e}");
    }
    assert!(Filter::parse("  ").unwrap().is_all());
    for (t, f) in [("192.168.1.10", "ip.addr == 192.168.1.10"), ("10.0.0.0/8", "ip.addr == 10.0.0.0/8"), ("443", "tcp.port == 443 or udp.port == 443"), ("HTTP", "http"), ("hello", "_ws.col.info contains \"hello\"")] {
        let s = suggest(t).unwrap();
        assert_eq!(s, f);
        Filter::parse(&s).unwrap();
    }
    assert_eq!(suggest("tcp"), None);
}

#[test]
fn every_field_can_be_asked_for() {
    let all = filter::fields();
    for f in [include_str!("dissect.rs"), include_str!("apps.rs"), include_str!("follow.rs")] {
        for name in regex_lite::Regex::new(r#""([a-z][a-z0-9_]*(?:\.[A-Za-z0-9_-]+)+)""#).unwrap().captures_iter(f) {
            assert!(&name[1] == "tls.inner" || all.contains(&&name[1]), "{}", &name[1]);
        }
    }
}

#[test]
fn lost_segments_are_noticed() {
    let mut n = presets::build("web");
    for l in n.links.values_mut() {
        l.loss_percent = 15.0;
    }
    let (t, h) = (n.device_by_name("TerminalServer").unwrap(), n.device_by_name("HTTPServer").unwrap());
    let (mut a, mut b) = (Session::default(), Session::default());
    a.start(&n, Point::Port(t, 0), false);
    b.start(&n, Point::Port(h, 0), false);
    for _ in 0..8 {
        sh(&mut n, &mut a, "TerminalServer", "curl http://192.0.2.80/");
        while b.pull(&n, 500) {}
    }
    for s in [&mut a, &mut b] {
        while s.analyze(100) {}
    }
    let repeated = hits(&a, "tcp.analysis.retransmission");
    assert!(!repeated.is_empty());
    let r = stats::expert(a.ready().iter());
    assert!(r.iter().any(|r| r.text.contains("再送") && r.packets.iter().all(|p| repeated.contains(p))), "{r:?}");
    // the server does not see what was lost on the way to it
    let sent = |s: &Session| hits(s, "tcp.dstport == 80").len();
    assert!(sent(&b) < sent(&a), "{} {}", sent(&b), sent(&a));
    assert!(a.ready().windows(2).all(|w| w[0].time <= w[1].time));
}

#[test]
fn whatever_arrives_is_taken_apart_without_trouble() {
    let mut seed = 7u64;
    let mut random = move |n: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize % n.max(1)
    };
    for name in ["company", "office", "wifi", "vpn", "vxlan", "ospf", "bgp", "rip", "mstp", "redundancy"] {
        let mut n = presets::build(name);
        let mut s = Session::default();
        s.start(&n, Point::All, true);
        s.set_decrypt(true);
        n.start_dhcp_clients();
        go(&mut n, &mut s, 12_000);
        if name == "company" {
            sh(&mut n, &mut s, "PC-tanaka", "logon");
            sh(&mut n, &mut s, "PC-tanaka", "mail suzuki@corp.example a b");
        }
        while s.analyze(1000) {}
        assert!(s.ready().len() > 50, "{name}");
        for p in s.ready() {
            assert!(!p.sum.layers.is_empty() && p.sum.expert.iter().all(|e| e.1 != "形式"), "{name} #{}: {:?}", p.no, p.sum);
            for f in &s.dissect(p).layers {
                let mut all = vec![];
                f.all(&mut all);
                for f in all {
                    let size = if f.at.0 == 0 { p.data.len() } else { p.notes.buffers[f.at.0 - 1].data.len() };
                    assert!(f.at.1 <= f.at.2 && f.at.2 <= size, "{name} #{}: {f:?}", p.no);
                }
            }
        }
        // broken frames, one after another through the same connections
        let mut state = follow::Follow::default();
        for (i, p) in s.ready().iter().enumerate().take(1500) {
            let mut b = p.data.clone();
            for _ in 0..random(4) {
                let at = random(b.len());
                b[at] = random(256) as u8;
            }
            if random(3) == 0 {
                b.truncate(random(b.len()));
            }
            let notes = state.frame(&b, p.wireless, p.link, i + 1, p.time, Some(&s.keys));
            dissect::dissect(&b, p.wireless, &notes);
        }
    }
}
