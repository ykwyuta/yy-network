//! iptables on the virtual network, with real traffic between the devices.

use netsim_core::netfilter::parse::{iptables, script, split};
use netsim_core::netfilter::sim::{SimPacket, SimProto};
use netsim_core::netfilter::{CtInfo, Hook, Host, Netfilter, Verdict};
use netsim_core::network::Network;
use netsim_core::packet::TcpFlags;
use netsim_core::{presets, SEC};
use std::net::IpAddr;

fn run(n: &mut Network, secs: u64) {
    let t = n.rt.now + secs * SEC;
    n.advance_to(t);
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Type a command at the device's terminal and return what it printed.
fn sh(n: &mut Network, dev: &str, cmd: &str) -> String {
    let id = n.device_by_name(dev).unwrap();
    n.ip_mut(id).unwrap().rt.terminal.clear();
    n.terminal_command(id, cmd);
    for _ in 0..40 {
        if !n.ip_mut(id).unwrap().rt.terminal.busy {
            break;
        }
        run(n, 1);
    }
    n.ip_mut(id).unwrap().rt.terminal.transcript()
}

/// A command that must succeed silently.
fn ipt(n: &mut Network, dev: &str, rule: &str) {
    let id = n.device_by_name(dev).unwrap();
    let out = iptables(&mut n.ip_mut(id).unwrap().netfilter, split(rule).unwrap());
    assert_eq!(out, Ok(String::new()), "{rule}");
}

fn has(n: &Network, dev: &str, needle: &str) -> bool {
    let id = n.device_by_name(dev).unwrap();
    n.rt.logs.iter().any(|l| l.device == Some(id) && l.text.contains(needle))
}

/// The firewall preset without rules.
fn open() -> Network {
    let mut n = presets::build("iptables");
    let fw = n.device_by_name("FW").unwrap();
    n.ip_mut(fw).unwrap().netfilter = Netfilter::default();
    n
}

fn http(n: &mut Network, from: &str, url: &str) -> String {
    sh(n, from, &format!("curl -i {url}"))
}

const OK: &str = "HTTP/1.1 200";

#[test]
fn preset_protects_the_networks() {
    let mut n = presets::build("iptables");
    // LAN → WAN is masqueraded
    assert!(http(&mut n, "PC1", "http://203.0.113.80/").contains(OK));
    assert!(has(&n, "FW", "192.168.10.11"));
    let ct = sh(&mut n, "FW", "conntrack -L");
    assert!(ct.contains("src=192.168.10.11 dst=203.0.113.80") && ct.contains("dst=203.0.113.1"), "{ct}");
    // WAN → published server
    assert!(http(&mut n, "Client", "http://203.0.113.1/").contains("DMZ の公開サーバ"));
    // the router's own telnet is closed towards the WAN and open to the LAN
    let closed = sh(&mut n, "Client", "nc -zv 203.0.113.1 23");
    assert!(!closed.contains("成功") && closed.lines().count() > 1, "{closed}");
    assert!(sh(&mut n, "FW", "dmesg").contains("FW-DROP: IN=Gi0/0 OUT= MAC="));
    let opened = sh(&mut n, "PC1", "nc -zv 192.168.10.1 23");
    assert!(opened.contains("成功"), "{opened}");
    // DMZ → LAN is refused with an error
    assert!(sh(&mut n, "Web", "ping -c 1 192.168.10.11").contains("100%"));
    assert!(has(&n, "FW", "REJECT: icmp-admin-prohibited"));
    assert!(sh(&mut n, "PC1", "ping -c 2 192.168.20.80").contains(" 0%"));
}

#[test]
fn no_rules_change_nothing() {
    let mut n = open();
    assert!(http(&mut n, "PC1", "http://192.168.20.80/").contains(OK));
    let fw = n.device_by_name("FW").unwrap();
    let node = n.ip_mut(fw).unwrap();
    assert!(node.rt.nf.ct.is_empty() && node.rt.nf.recent_packets.is_empty());
    assert!(!n.to_json().contains("netfilter"));
}

#[test]
fn drop_reject_and_policy() {
    let mut n = open();
    ipt(&mut n, "FW", "-A FORWARD -p tcp --dport 80 -j REJECT --reject-with tcp-reset");
    let out = http(&mut n, "PC1", "http://192.168.20.80/");
    assert!(!out.contains(OK), "{out}");
    assert!(has(&n, "PC1", "RST") || has(&n, "PC1", "リセット"));
    ipt(&mut n, "FW", "-R FORWARD 1 -p tcp --dport 80 -j REJECT");
    http(&mut n, "PC1", "http://192.168.20.80/");
    assert!(has(&n, "PC1", "への接続は拒否された"));
    ipt(&mut n, "FW", "-F");
    ipt(&mut n, "FW", "-P FORWARD DROP");
    assert!(sh(&mut n, "PC1", "ping -c 1 192.168.20.80").contains("100%"));
    // the router itself still answers
    assert!(sh(&mut n, "PC1", "ping -c 1 192.168.10.1").contains(" 0%"));
    ipt(&mut n, "FW", "-P FORWARD ACCEPT");
    ipt(&mut n, "FW", "-A INPUT -p icmp --icmp-type echo-request -j DROP");
    assert!(sh(&mut n, "PC1", "ping -c 1 192.168.10.1").contains("100%"));
    assert!(sh(&mut n, "PC1", "ping -c 1 192.168.20.80").contains(" 0%"));
}

#[test]
fn own_packets_pass_output() {
    let mut n = open();
    ipt(&mut n, "PC1", "-A OUTPUT -p tcp --dport 80 -j REJECT");
    http(&mut n, "PC1", "http://192.168.20.80/");
    assert!(has(&n, "PC1", "への接続は拒否された"));
    ipt(&mut n, "PC1", "-F");
    ipt(&mut n, "PC1", "-A OUTPUT -d 192.168.20.80 -j DROP");
    assert!(!sh(&mut n, "PC1", "ping -c 1 192.168.20.80").contains(" 0%"));
    assert!(sh(&mut n, "PC1", "ping -c 1 192.168.10.1").contains(" 0%"));
}

#[test]
fn nat_targets() {
    // REDIRECT to a local port
    let mut n = open();
    ipt(&mut n, "Web", "-t nat -A PREROUTING -p tcp --dport 8080 -j REDIRECT --to-ports 80");
    assert!(http(&mut n, "PC1", "http://192.168.20.80:8080/").contains(OK));
    // OUTPUT: DNAT elsewhere, and REDIRECT to ourselves
    ipt(&mut n, "PC1", "-t nat -A OUTPUT -d 10.9.9.9 -p tcp -j DNAT --to-destination 192.168.20.80:80");
    assert!(http(&mut n, "PC1", "http://10.9.9.9:1234/").contains("DMZ の公開サーバ"));
    ipt(&mut n, "Web", "-t nat -A OUTPUT -d 10.9.9.9 -p tcp -j REDIRECT --to-ports 80");
    assert!(http(&mut n, "Web", "http://10.9.9.9:1234/").contains("DMZ の公開サーバ"));
    // SNAT to a range with ports, ICMP included
    ipt(&mut n, "FW", "-t nat -A POSTROUTING -o Gi0/2 -p tcp -j SNAT --to-source 192.168.20.1:5000-5001");
    ipt(&mut n, "FW", "-t nat -A POSTROUTING -o Gi0/2 -p icmp -j MASQUERADE");
    assert!(http(&mut n, "PC1", "http://192.168.20.80/").contains(OK));
    assert!(http(&mut n, "PC2", "http://192.168.20.80/").contains(OK));
    assert!(sh(&mut n, "PC1", "ping -c 2 192.168.20.80").contains(" 0%"));
    assert!(has(&n, "FW", "192.168.20.1:500"));
    // NETMAP one network onto another
    let mut n = open();
    ipt(&mut n, "FW", "-t nat -A PREROUTING -d 172.16.5.0/24 -j NETMAP --to 192.168.20.0/24");
    assert!(sh(&mut n, "PC1", "ping -c 1 172.16.5.80").contains(" 0%"));
}

#[test]
fn stateful_and_icmp_errors() {
    let mut n = open();
    ipt(&mut n, "FW", "-P FORWARD DROP");
    ipt(&mut n, "FW", "-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT");
    ipt(&mut n, "FW", "-A FORWARD -i Gi0/1 -m state --state NEW -j ACCEPT");
    ipt(&mut n, "FW", "-t nat -A POSTROUTING -o Gi0/2 -j MASQUERADE");
    assert!(http(&mut n, "PC1", "http://192.168.20.80/").contains(OK));
    assert!(sh(&mut n, "Web", "ping -c 1 192.168.10.11").contains("100%"));
    // port unreachable from behind the NAT comes back to the right host
    sh(&mut n, "PC1", "udp 192.168.20.80 9999 hello");
    run(&mut n, 2);
    let pc = n.device_by_name("PC1").unwrap();
    let seen: Vec<_> = n.rt.logs.iter().filter(|l| l.device == Some(pc)).map(|l| l.text.clone()).collect();
    assert!(seen.iter().any(|l| l.contains("ICMP") && l.contains("ポート") || l.contains("Port Unreachable")), "{seen:#?}");
    assert!(sh(&mut n, "FW", "conntrack -L").contains("192.168.10.11"));
    sh(&mut n, "FW", "conntrack -F");
    assert!(sh(&mut n, "FW", "conntrack -C").contains('0'));
}

#[test]
fn limits_counters_and_chains() {
    let mut n = open();
    ipt(&mut n, "FW", "-N PINGS");
    ipt(&mut n, "FW", "-A PINGS -m limit --limit 1/min --limit-burst 2 -j ACCEPT");
    ipt(&mut n, "FW", "-A PINGS -j DROP");
    ipt(&mut n, "FW", "-A FORWARD -p icmp --icmp-type 8 -j PINGS");
    let out = sh(&mut n, "PC1", "ping -c 4 192.168.20.80");
    assert!(out.contains("50%"), "{out}");
    let l = sh(&mut n, "FW", "iptables -nvL --line-numbers");
    assert!(l.contains("Chain PINGS (1 references)"), "{l}");
    assert!(l.contains("Chain FORWARD (policy ACCEPT 2 packets"), "{l}");
    assert!(l.lines().any(|x| x.starts_with("1 ") && x.contains("    4 ") && x.contains("PINGS")), "{l}");
    let fw = n.device_by_name("FW").unwrap();
    let nf = &mut n.ip_mut(fw).unwrap().netfilter;
    let e = |nf: &mut Netfilter, s: &str| iptables(nf, split(s).unwrap()).unwrap_err();
    assert!(e(nf, "-X PINGS").contains("not empty"));
    nf.table_mut("filter").unwrap().chain_mut("PINGS").unwrap().rules.clear();
    assert!(e(nf, "-X PINGS").contains("Too many links"));
}

#[test]
fn errors_like_the_real_command() {
    let mut nf = Netfilter::default();
    for (cmd, want) in [
        ("-A INPUT --dport 80 -j ACCEPT", "unknown option"),
        ("-A NOPE -j ACCEPT", "No chain/target/match"),
        ("-A INPUT -j NOPE", "Couldn't load target"),
        ("-t nat -A POSTROUTING -j DROP", "not intended for filtering"),
        ("-A INPUT -o eth0 -j DROP", "Can't use -o with INPUT"),
        ("-A INPUT -j MASQUERADE", "nat"),
        ("-t nat -A PREROUTING -j SNAT --to-source 1.1.1.1", "POSTROUTING"),
        ("-t nat -A PREROUTING -j DNAT --to-destination 1.1.1.1:80", "Need TCP, UDP"),
        ("-A INPUT -j REJECT --reject-with tcp-reset", "-p tcp"),
        ("-A INPUT -m nosuch -j DROP", "Couldn't load match"),
        ("-A INPUT -s 10.0.0.0/33 -j DROP", "invalid mask"),
        ("-t nope -L", "Table does not exist"),
        ("-D INPUT 1", "too big"),
        ("-A INPUT -m multiport --dports 80 -j DROP", "multiport needs"),
    ] {
        let e = iptables(&mut nf, split(cmd).unwrap()).unwrap_err();
        assert!(e.contains(want), "{cmd}: {e}");
    }
    assert!(nf.is_empty());
    for c in ["-N A", "-N B", "-A A -j B"] {
        iptables(&mut nf, split(c).unwrap()).unwrap();
    }
    assert!(iptables(&mut nf, split("-A B -j A").unwrap()).is_err());
}

/// Every option survives being printed and read again.
#[test]
fn save_and_restore_round_trip() {
    let rules = [
        "-A INPUT -s 10.0.0.0/8 ! -d 10.1.1.1/32 -i eth+ -p tcp -m tcp ! --sport 1024:65535 --dport 22 -j ACCEPT",
        "-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j DROP",
        "-A INPUT -p tcp -m tcp --tcp-option 2 -j DROP",
        "-A INPUT -p udp -m multiport --dports 53,67:68 -j ACCEPT",
        "-A INPUT -p icmp -m icmp --icmp-type 3/4 -j ACCEPT",
        "-A INPUT -f -j DROP",
        "-A INPUT -m conntrack --ctstate NEW,DNAT --ctorigdst 1.2.3.4 --ctdir ORIGINAL -j ACCEPT",
        "-A INPUT -m state --state INVALID -j DROP",
        "-A INPUT -m hashlimit --hashlimit-above 5/min --hashlimit-burst 7 --hashlimit-mode srcip,dstport --hashlimit-name h -j DROP",
        "-A INPUT -m recent --update --seconds 60 --hitcount 4 --name SSH --rsource -j DROP",
        "-A INPUT -p tcp -m connlimit --connlimit-above 3 --connlimit-mask 24 -j REJECT --reject-with tcp-reset",
        "-A INPUT -m iprange --src-range 10.0.0.1-10.0.0.9 ! --dst-range 10.0.1.1-10.0.1.2 -j DROP",
        "-A INPUT -m mac ! --mac-source 02:00:00:00:00:01 -j DROP",
        "-A INPUT -m comment --comment \"a \\\"b\\\" c\" -j LOG --log-prefix \"x y: \" --log-level 6 --log-tcp-sequence",
        "-A INPUT -m length --length 100:200 -m ttl --ttl-lt 5 -m pkttype --pkt-type broadcast -j DROP",
        "-A INPUT -m addrtype --dst-type LOCAL,MULTICAST -j ACCEPT",
        "-A INPUT -m string --string \"GET /\" --algo bm --to 100 -j DROP",
        "-A INPUT -m string --hex-string \"|deadbeef|\" --algo kmp -j DROP",
        "-A INPUT -m time --timestart 09:00 --timestop 18:00 --weekdays Mon,Fri -j ACCEPT",
        "-A INPUT -m statistic --mode nth --every 3 --packet 0 -j ACCEPT",
        "-A INPUT -m statistic --mode random --probability 0.5 -j ACCEPT",
        "-A INPUT -m connbytes --connbytes 1000:2000 --connbytes-dir both --connbytes-mode bytes -j ACCEPT",
        "-A OUTPUT -m owner --uid-owner 0 -j ACCEPT",
        "-A INPUT -m quota --quota 5000 -j ACCEPT",
        "-A INPUT -m mark --mark 0x1/0xff -m connmark ! --mark 2 -j ACCEPT",
        "-A INPUT -j NFLOG --nflog-prefix p --nflog-group 3",
        "-A INPUT -j NFQUEUE --queue-num 2 --queue-bypass",
        "-t mangle -A PREROUTING -m tos --tos 0x10/0x3f -m dscp --dscp-class EF -j MARK --set-mark 7",
        "-t mangle -A PREROUTING -j CONNMARK --save-mark --nfmask 0xff --ctmask 0xff",
        "-t mangle -A PREROUTING -j CONNMARK --restore-mark",
        "-t mangle -A FORWARD -j TTL --ttl-set 64",
        "-t mangle -A FORWARD -j DSCP --set-dscp 10",
        "-t mangle -A FORWARD -j TOS --set-tos Minimize-Delay",
        "-t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1400:1500 -j TCPMSS --clamp-mss-to-pmtu",
        "-t mangle -A FORWARD -p tcp --syn -j TCPMSS --set-mss 1200",
        "-t nat -A PREROUTING -p tcp --dport 80 -j DNAT --to-destination 10.0.0.1-10.0.0.3:8080-8090 --random",
        "-t nat -A POSTROUTING -j SNAT --to-source 1.1.1.1 --persistent",
        "-t nat -A POSTROUTING -p udp -j MASQUERADE --to-ports 1000-2000",
        "-t nat -A OUTPUT -p tcp -j REDIRECT --to-ports 3128",
        "-t nat -A PREROUTING -d 10.5.0.0/16 -j NETMAP --to 10.6.0.0/16",
        "-t raw -A PREROUTING -p udp -j CT --notrack",
        "-t raw -A PREROUTING -m rpfilter --invert -j DROP",
        "-t raw -A OUTPUT -j TRACE",
        "-t security -A INPUT -j ACCEPT",
    ];
    for r in rules {
        let mut nf = Netfilter::default();
        iptables(&mut nf, split(r).unwrap()).unwrap_or_else(|e| panic!("{r}: {e}"));
        let text = nf.save(None, false);
        let mut back = Netfilter::default();
        netsim_core::netfilter::parse::restore(&mut back, &text, false, false).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(back.save(None, false), text);
        // the rule it printed can be used to delete it
        let line = text.lines().find(|l| l.starts_with("-A")).unwrap();
        let table = text[1..].lines().next().unwrap();
        iptables(&mut nf, split(&format!("-t {table} {}", line.replacen("-A", "-D", 1))).unwrap()).unwrap_or_else(|e| panic!("{line}: {e}"));
        assert!(nf.is_empty(), "{line}");
        iptables(&mut nf, split("-nvL").unwrap()).unwrap();
    }
    // and with the network file
    let n = presets::build("iptables");
    let m = Network::from_json(&n.to_json()).unwrap();
    assert_eq!(n.to_json(), m.to_json());
}

#[test]
fn more_matches_on_real_traffic() {
    // mark in PREROUTING, decide in FORWARD; remember it on the connection
    let mut n = open();
    for r in [
        "-t mangle -A PREROUTING -s 192.168.10.11 -j MARK --set-mark 5",
        "-t mangle -A PREROUTING -s 192.168.10.11 -j CONNMARK --save-mark",
        "-A FORWARD -m mark --mark 5 -j ACCEPT",
        "-A FORWARD -m connmark --mark 5 -j ACCEPT",
        "-A FORWARD -j DROP",
    ] {
        ipt(&mut n, "FW", r);
    }
    assert!(http(&mut n, "PC1", "http://192.168.20.80/").contains(OK));
    assert!(sh(&mut n, "PC2", "ping -c 1 192.168.20.80").contains("100%"));

    // recent: the third attempt in a minute is refused
    let mut n = open();
    for r in [
        "-A INPUT -p icmp -m recent --name P --update --seconds 60 --hitcount 3 -j DROP",
        "-A INPUT -p icmp -m recent --name P --set -j ACCEPT",
    ] {
        ipt(&mut n, "FW", r);
    }
    let out = sh(&mut n, "PC1", "ping -c 4 192.168.10.1");
    assert!(out.contains("25%"), "{out}");

    // content of the request
    let mut n = open();
    ipt(&mut n, "FW", "-A FORWARD -p tcp -m string --string secret --algo bm -j REJECT --reject-with tcp-reset");
    assert!(http(&mut n, "PC1", "http://192.168.20.80/").contains(OK));
    assert!(!http(&mut n, "PC1", "http://192.168.20.80/secret").contains(OK));

    // untracked packets and TTL
    let mut n = open();
    ipt(&mut n, "FW", "-t raw -A PREROUTING -p icmp -j NOTRACK");
    ipt(&mut n, "FW", "-A FORWARD -m conntrack --ctstate UNTRACKED -j ACCEPT");
    ipt(&mut n, "FW", "-A FORWARD -j DROP");
    assert!(sh(&mut n, "PC1", "ping -c 1 192.168.20.80").contains(" 0%"));
    assert!(!http(&mut n, "PC1", "http://192.168.20.80/").contains(OK));
}

/// Large packets are judged after reassembly once conntrack is on.
#[test]
fn fragments_are_tracked() {
    let mut n = open();
    ipt(&mut n, "FW", "-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT");
    ipt(&mut n, "FW", "-A FORWARD -i Gi0/1 -p icmp --icmp-type echo-request -j ACCEPT");
    ipt(&mut n, "FW", "-A FORWARD -j DROP");
    ipt(&mut n, "FW", "-t nat -A POSTROUTING -o Gi0/2 -j MASQUERADE");
    let pc = n.device_by_name("PC1").unwrap();
    n.ping_ex(pc, "192.168.20.80", 2, 4000, false);
    run(&mut n, 5);
    assert!(has(&n, "PC1", "受信 2, 損失 0%"));
}

#[test]
fn scripts() {
    let base = Host::default();
    let s = script(&base, presets::IPTABLES_SAMPLE);
    assert_eq!(s.errors().count(), 0, "{:#?}", s.errors().collect::<Vec<_>>());
    assert!(s.host.forwarding);
    assert!(s.host.v4.rule_count() > 10);
    let s = script(&base, "X=eth0\niptables -A INPUT \\\n  -i ${X} -j DROP\niptables -A INPUT -j OOPS\nreboot\n");
    let e: Vec<usize> = s.errors().map(|l| l.line).collect();
    assert_eq!(e, [4, 5]);
    assert_eq!(s.host.v4.rule_count(), 1);
    let s = script(&base, "*filter\n:INPUT DROP [0:0]\n-A INPUT -j ACCEPT\nCOMMIT\n");
    assert_eq!(s.errors().count(), 0);
    let s = script(&base, "*filter\n:INPUT DROP [0:0]\n-A INPUT -j WHAT\nCOMMIT\n");
    assert_eq!(s.errors().next().unwrap().line, 3);
}

fn sim(iif: Option<&str>, src: &str, dst: &str, dport: u16) -> SimPacket {
    SimPacket {
        iif: iif.map(Into::into),
        proto: SimProto::Tcp(TcpFlags(TcpFlags::SYN)),
        src: ip(src),
        dst: ip(dst),
        sport: 50000,
        dport,
        ttl: 64,
        mark: 0,
        mac: None,
        payload: vec![],
        state: None,
    }
}

#[test]
fn simulation_agrees_with_the_network() {
    let mut n = presets::build("iptables");
    let fw = n.device_by_name("FW").unwrap();
    let node = n.ip_mut(fw).unwrap();
    let rules = node.firewall();
    let go = |p: &SimPacket| node.nf_simulate(&rules, p, 0, false).unwrap();

    let r = go(&sim(Some("Gi0/0"), "203.0.113.50", "203.0.113.1", 80));
    assert!(r.works(), "{}", r.summary);
    assert_eq!(r.packet.hooks(), [Hook::Prerouting, Hook::Forward, Hook::Postrouting]);
    assert!(r.packet.after.contains("192.168.20.80:80"));
    assert!(r.reply.unwrap().after.contains("203.0.113.1:80 → 203.0.113.50:50000"));

    let r = go(&sim(Some("Gi0/0"), "203.0.113.50", "203.0.113.1", 23));
    assert_eq!(r.packet.verdict, Verdict::Drop);
    assert!(r.summary.contains("LOGDROP"), "{}", r.summary);
    // every rule that was compared is listed, with the reason
    assert!(r.packet.steps.iter().any(|s| !s.matched && !s.detail.is_empty()));

    let r = go(&sim(Some("Gi0/2"), "192.168.20.80", "192.168.10.11", 22));
    assert!(matches!(r.packet.verdict, Verdict::Reject(_)));
    let r = go(&SimPacket { state: Some(CtInfo::Established), ..sim(Some("Gi0/2"), "192.168.20.80", "192.168.10.11", 22) });
    assert_eq!(r.packet.verdict, Verdict::Accept);

    // from the router itself: the source comes from the route
    let r = go(&sim(None, "0.0.0.0", "203.0.113.80", 80));
    assert!(r.works(), "{}", r.summary);
    assert!(r.packet.before.contains("203.0.113.1:50000"));
    let r = go(&sim(None, "0.0.0.0", "192.168.10.1", 23));
    assert!(r.works(), "{}", r.summary);
    let off = Host { forwarding: false, ..rules.clone() };
    assert!(!node.nf_simulate(&off, &sim(Some("Gi0/1"), "192.168.10.11", "203.0.113.80", 80), 0, false).unwrap().works());

    // nothing above left a trace on the device
    assert_eq!(node.netfilter.save(None, true), rules.v4.save(None, true));
    assert!(node.rt.nf.ct.is_empty());
}

#[test]
fn live_packets_are_recorded() {
    let mut n = presets::build("iptables");
    http(&mut n, "Client", "http://203.0.113.1/");
    let fw = n.device_by_name("FW").unwrap();
    let t = &n.ip_mut(fw).unwrap().rt.nf.recent_packets;
    let first = t.front().unwrap();
    assert!(first.cause.is_some());
    assert!(first.steps.iter().any(|s| s.text.contains("DNAT")));
    assert!(first.before.contains("203.0.113.1:80") && first.after.contains("192.168.20.80:80"));
    n.reset_runtime();
    let node = n.ip_mut(fw).unwrap();
    assert!(node.rt.nf.recent_packets.is_empty());
    assert!(!node.netfilter.save(None, true).contains("[1:"));
}
