//! ip6tables, ipset, TPROXY, conntrack helpers and the other Linux pieces
//! around iptables, with real traffic between the devices.

use netsim_core::netfilter::parse::script;
use netsim_core::netfilter::sim::{SimPacket, SimProto};
use netsim_core::netfilter::{Host, Netfilter};
use netsim_core::network::Network;
use netsim_core::packet::{IpPayload, Ipv4Packet, TcpFlags, TcpSegment};
use netsim_core::{presets, SEC};
use std::collections::BTreeMap;

fn run(n: &mut Network, secs: u64) {
    let t = n.rt.now + secs * SEC;
    n.advance_to(t);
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
    let all = n.ip_mut(id).unwrap().rt.terminal.transcript();
    all.split_once('\n').map_or(String::new(), |x| x.1.to_string())
}

/// Commands that must print nothing.
fn ok(n: &mut Network, dev: &str, cmds: &[&str]) {
    for c in cmds {
        assert_eq!(sh(n, dev, c), "", "{c}");
    }
}

fn has(n: &Network, dev: &str, needle: &str) -> bool {
    let id = n.device_by_name(dev).unwrap();
    n.rt.logs.iter().any(|l| l.device == Some(id) && l.text.contains(needle))
}

fn six(n: &mut Network, dev: &str, iface: usize, addr: &str, gw: Option<&str>) {
    let id = n.device_by_name(dev).unwrap();
    let node = n.ip_mut(id).unwrap();
    node.ifaces[iface].addr6 = Some(addr.parse().unwrap());
    if let Some(gw) = gw {
        node.routes6.push(netsim_core::ipv6::StaticRoute6 { dest: "::/0".parse().unwrap(), next_hop: gw.parse().unwrap() });
    }
}

/// The firewall preset without rules, with IPv6 addresses and FTP servers.
fn open() -> Network {
    let mut n = presets::build("iptables");
    let fw = n.device_by_name("FW").unwrap();
    n.ip_mut(fw).unwrap().netfilter = Netfilter::default();
    six(&mut n, "FW", 0, "2001:db8:1::1/64", None);
    six(&mut n, "FW", 1, "2001:db8:10::1/64", None);
    six(&mut n, "FW", 2, "2001:db8:20::1/64", None);
    six(&mut n, "Client", 0, "2001:db8:1::50/64", Some("2001:db8:1::1"));
    six(&mut n, "WanServer", 0, "2001:db8:1::80/64", Some("2001:db8:1::1"));
    six(&mut n, "PC1", 0, "2001:db8:10::11/64", Some("2001:db8:10::1"));
    six(&mut n, "Web", 0, "2001:db8:20::80/64", Some("2001:db8:20::1"));
    for d in ["Web", "WanServer", "PC1"] {
        let id = n.device_by_name(d).unwrap();
        n.ip_mut(id).unwrap().services.ftp = d != "PC1";
    }
    let wan = n.device_by_name("WanServer").unwrap();
    n.ip_mut(wan).unwrap().set_default_gateway(Some("203.0.113.1".parse().unwrap()));
    let c = n.device_by_name("Client").unwrap();
    n.ip_mut(c).unwrap().set_default_gateway(Some("203.0.113.1".parse().unwrap()));
    n
}

const OK: &str = "HTTP/1.1 200";

// ----------------------------------------------------------------------
// ip6tables
// ----------------------------------------------------------------------

#[test]
fn ip6tables_filters_and_rejects() {
    let mut n = open();
    let web = "[2001:db8:20::80]";
    assert!(sh(&mut n, "PC1", &format!("curl -i http://{web}/")).contains(OK));
    ok(&mut n, "FW", &[
        "ip6tables -P FORWARD DROP",
        "ip6tables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "ip6tables -A FORWARD -p icmpv6 --icmpv6-type echo-request -j ACCEPT",
        "ip6tables -A FORWARD -s 2001:db8:10::/64 -p tcp --dport 80 -j ACCEPT",
        "ip6tables -A FORWARD -p tcp --dport 23 -j REJECT --reject-with tcp-reset",
        "ip6tables -A FORWARD -p tcp --dport 443 -j REJECT --reject-with icmp6-adm-prohibited",
        "ip6tables -A FORWARD -j LOG --log-prefix \"V6: \"",
    ]);
    assert!(sh(&mut n, "PC1", &format!("curl -i http://{web}/")).contains(OK));
    assert!(sh(&mut n, "PC1", "ping -c 2 2001:db8:20::80").contains(" 0%"));
    let t = n.rt.now;
    let out = sh(&mut n, "PC1", "nc -zv 2001:db8:20::80 23");
    assert!(out.contains("拒否") && n.rt.now - t < 3 * SEC, "{out}");
    let t = n.rt.now;
    let out = sh(&mut n, "PC1", "nc -zv 2001:db8:20::80 443");
    assert!(out.contains("接続できません") && n.rt.now - t < 3 * SEC, "{out}");
    // dropped and logged
    assert!(sh(&mut n, "PC1", "udp 2001:db8:20::80 7 hello").contains("タイムアウト"));
    let log = sh(&mut n, "FW", "dmesg");
    assert!(log.contains("V6: IN=Gi0/1 OUT=Gi0/2") && log.contains("SRC=2001:db8:10::11") && log.contains("HOPLIMIT=63"), "{log}");
    // IPv4 has its own rules
    assert!(sh(&mut n, "PC1", "nc -zv 192.168.20.80 23").contains("成功"));
    let saved = sh(&mut n, "FW", "ip6tables-save");
    assert!(saved.contains("-A FORWARD -s 2001:db8:10::/64 -p tcp -m tcp --dport 80 -j ACCEPT"), "{saved}");
    assert!(sh(&mut n, "FW", "ip6tables -S FORWARD").contains("--reject-with icmp6-adm-prohibited"));
    assert!(sh(&mut n, "FW", "ip6tables -L -n").contains("::/0"));
}

#[test]
fn ip6tables_sees_neighbour_discovery() {
    let mut n = open();
    ok(&mut n, "FW", &["ip6tables -P INPUT DROP"]);
    // without NDP nobody can even find the router
    assert!(sh(&mut n, "PC1", "ping -c 1 2001:db8:20::80").contains("100%"));
    ok(&mut n, "FW", &[
        "ip6tables -A INPUT -p icmpv6 --icmpv6-type neighbour-solicitation -m hl --hl-eq 255 -j ACCEPT",
        "ip6tables -A INPUT -p icmpv6 --icmpv6-type neighbour-advertisement -j ACCEPT",
    ]);
    assert!(sh(&mut n, "PC1", "ping -c 1 2001:db8:20::80").contains(" 0%"));
    assert!(sh(&mut n, "PC1", "ping -c 1 2001:db8:10::1").contains("100%"));
}

#[test]
fn nat66() {
    let mut n = open();
    ok(&mut n, "FW", &[
        "ip6tables -t nat -A PREROUTING -d 2001:db8:1::1 -p tcp --dport 8080 -j DNAT --to-destination [2001:db8:20::80]:80",
        "ip6tables -t nat -A POSTROUTING -o Gi0/0 -j MASQUERADE",
        "ip6tables -t mangle -A POSTROUTING -o Gi0/0 -p tcp -j HL --hl-set 99",
    ]);
    let out = sh(&mut n, "Client", "curl -i http://[2001:db8:1::1]:8080/");
    assert!(out.contains(OK), "{out}");
    let page = sh(&mut n, "PC1", "curl http://[2001:db8:1::80]/");
    assert!(page.contains("2001:db8:1::1") && !page.contains("2001:db8:10::11"), "{page}");
    assert!(sh(&mut n, "PC1", "ping -c 1 2001:db8:1::80").contains(" 0%"));
    let ct = sh(&mut n, "FW", "conntrack -L -f ipv6 -p tcp");
    assert!(ct.contains("dst=2001:db8:1::1 sport=") && ct.contains("src=2001:db8:20::80"), "{ct}");
    let saved = sh(&mut n, "FW", "ip6tables-save -t nat");
    assert!(saved.contains("--to-destination [2001:db8:20::80]:80"), "{saved}");
    // errors are translated back
    ok(&mut n, "WanServer", &["ip6tables -A INPUT -p tcp --dport 7 -j REJECT"]);
    let t = n.rt.now;
    assert!(sh(&mut n, "PC1", "nc -zv 2001:db8:1::80 7").contains("接続できません"));
    assert!(n.rt.now - t < 3 * SEC);
}

#[test]
fn ipv6_udp() {
    let mut n = open();
    assert!(sh(&mut n, "PC1", "udp 2001:db8:20::80 7 hello").contains("hello"));
    sh(&mut n, "PC1", "udp 2001:db8:20::80 9999 hello");
    assert!(has(&n, "Web", "ICMPv6 Port Unreachable"));
}

#[test]
fn families_do_not_mix() {
    let mut n = open();
    for c in [
        "ip6tables -A INPUT -s 10.0.0.1 -j DROP",
        "iptables -A INPUT -s 2001:db8::1 -j DROP",
        "ip6tables -A INPUT -p icmp -j DROP",
        "ip6tables -A INPUT -j REJECT --reject-with icmp-port-unreachable",
        "ip6tables -t mangle -A FORWARD -j TTL --ttl-set 3",
        "iptables -t mangle -A FORWARD -j HL --hl-set 3",
    ] {
        assert!(!sh(&mut n, "FW", c).is_empty(), "{c}");
    }
    let fw = n.device_by_name("FW").unwrap();
    assert!(n.ip_mut(fw).unwrap().linux.v6.is_empty() && n.ip_mut(fw).unwrap().netfilter.is_empty());
}

// ----------------------------------------------------------------------
// ipset
// ----------------------------------------------------------------------

#[test]
fn ipset_matches_and_learns() {
    let mut n = open();
    ok(&mut n, "FW", &[
        "ipset create bad hash:net",
        "ipset add bad 192.168.10.0/28",
        "ipset add bad 192.168.10.12 nomatch",
        "ipset create web hash:ip,port",
        "ipset add web 192.168.20.80,tcp:80",
        "ipset create seen hash:ip timeout 20",
        "iptables -A FORWARD -m set --match-set bad src -p icmp -j DROP",
        "iptables -A FORWARD -m set ! --match-set web dst,dst -p tcp -j DROP",
        "iptables -A FORWARD -p udp -j SET --add-set seen src",
    ]);
    assert!(sh(&mut n, "PC1", "ping -c 1 192.168.20.80").contains("100%"));
    assert!(sh(&mut n, "PC2", "ping -c 1 192.168.20.80").contains(" 0%"));
    assert!(sh(&mut n, "PC1", "nc -zv 192.168.20.80 23").contains("タイムアウト") || !sh(&mut n, "PC1", "nc -zv 192.168.20.80 23").contains("成功"));
    // (the answers need their own rule: the set only knows the server)
    ok(&mut n, "FW", &["iptables -I FORWARD -m conntrack --ctstate ESTABLISHED -j ACCEPT"]);
    assert!(sh(&mut n, "PC1", "nc -zv 192.168.20.80 80").contains("成功"));
    sh(&mut n, "PC2", "udp 192.168.20.80 7 x");
    let list = sh(&mut n, "FW", "ipset list seen");
    assert!(list.contains("192.168.10.12 timeout "), "{list}");
    run(&mut n, 21);
    assert!(!sh(&mut n, "FW", "ipset list seen").contains("192.168.10.12"));
    // in use / missing
    assert!(sh(&mut n, "FW", "ipset destroy bad").contains("in use"));
    assert!(sh(&mut n, "FW", "iptables -A INPUT -m set --match-set nope src -j DROP").contains("doesn't exist"));
    // a saved network keeps the sets (not what the rules added)
    ok(&mut n, "FW", &["ipset flush seen"]);
    let copy = Network::from_json(&n.to_json()).unwrap();
    let fw = copy.device_by_name("FW").unwrap();
    let (a, b) = (copy.devices[&fw].ip.as_ref().unwrap(), n.devices[&fw].ip.as_ref().unwrap());
    assert_eq!(a.linux.sets, b.linux.sets);
    assert_eq!(a.netfilter.save(None, false), b.netfilter.save(None, false));
}

// ----------------------------------------------------------------------
// conntrack helpers, windows, zones
// ----------------------------------------------------------------------

/// Only the control port is open; the data ports depend on the helper.
fn ftp_firewall(n: &mut Network, helper: bool) {
    ok(n, "FW", &[
        "iptables -P FORWARD DROP",
        "iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "iptables -A FORWARD -p tcp --dport 21 -j ACCEPT",
        "iptables -t nat -A POSTROUTING -o Gi0/0 -j MASQUERADE",
    ]);
    if helper {
        ok(n, "FW", &["iptables -t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp"]);
    }
}

#[test]
fn ftp_needs_the_helper() {
    let mut n = open();
    assert!(sh(&mut n, "PC1", "curl ftp://203.0.113.80/readme.txt").contains("FTP サーバです"));
    ftp_firewall(&mut n, false);
    assert!(!sh(&mut n, "PC1", "curl ftp://203.0.113.80/readme.txt").contains("FTP サーバです"));
    let mut n = open();
    ftp_firewall(&mut n, true);
    // passive, and active: there the address in PORT must be translated
    let out = sh(&mut n, "PC1", "curl ftp://203.0.113.80/readme.txt");
    assert!(out.contains("FTP サーバです"), "{out}");
    let out = sh(&mut n, "PC1", "curl -P - ftp://203.0.113.80/readme.txt");
    assert!(out.contains("FTP サーバです"), "{out}");
    assert!(has(&n, "WanServer", "PORT 203,0,113,1,"), "the server sees the public address");
    let ct = sh(&mut n, "FW", "conntrack -L");
    assert!(ct.contains("helper=ftp"), "{ct}");
    // files made with the shell are served
    ok(&mut n, "WanServer", &["echo hello from a file > hello.txt"]);
    assert!(sh(&mut n, "PC1", "curl ftp://203.0.113.80/hello.txt").contains("hello from a file"));
    assert!(sh(&mut n, "PC1", "curl ftp://203.0.113.80/").contains("hello.txt"));
    assert!(sh(&mut n, "PC1", "curl ftp://203.0.113.80/nothing").contains("550"));
}

#[test]
fn ftp_server_behind_dnat() {
    let mut n = open();
    ftp_firewall(&mut n, true);
    ok(&mut n, "FW", &["iptables -t nat -A PREROUTING -i Gi0/0 -p tcp --dport 21 -j DNAT --to-destination 192.168.20.80"]);
    let out = sh(&mut n, "Client", "curl ftp://203.0.113.1/readme.txt");
    assert!(out.contains("FTP サーバです"), "{out}");
    assert!(has(&n, "Client", "227 Entering Passive Mode (203,0,113,1,"));
    let out = sh(&mut n, "Client", "curl -P - ftp://203.0.113.1/readme.txt");
    assert!(out.contains("FTP サーバです"), "{out}");
}

#[test]
fn ftp_over_ipv6() {
    let mut n = open();
    ok(&mut n, "FW", &[
        "ip6tables -P FORWARD DROP",
        "ip6tables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "ip6tables -A FORWARD -p tcp --dport 21 -j ACCEPT",
    ]);
    assert!(!sh(&mut n, "PC1", "curl ftp://[2001:db8:1::80]/readme.txt").contains("FTP サーバです"));
    sh(&mut n, "FW", "sysctl -w net.netfilter.nf_conntrack_helper=1");
    let out = sh(&mut n, "PC1", "curl ftp://[2001:db8:1::80]/readme.txt");
    assert!(out.contains("FTP サーバです"), "{out}");
    assert!(sh(&mut n, "PC1", "curl -P - ftp://[2001:db8:1::80]/readme.txt").contains("FTP サーバです"));
}

/// TFTP and IRC have no programs in the lab: the helpers see bare packets.
#[test]
fn tftp_and_irc_helpers() {
    use netsim_core::netfilter::conntrack::Conntrack;
    use netsim_core::netfilter::{CtConfig, CtInfo, CtTemplate, Pkt};
    use netsim_core::packet::UdpDatagram;
    let (c, s) = ("10.0.0.2".parse().unwrap(), "10.0.1.9".parse().unwrap());
    let cfg = CtConfig::default();
    let udp = |a, sp, b, dp, data: &[u8]| Pkt::from(Ipv4Packet::new(a, b, IpPayload::Udp(UdpDatagram { src_port: sp, dst_port: dp, payload: data.to_vec() })));
    let tcp = |a, sp, b, dp, seq, ack, flags: u8, data: &[u8]| {
        let t = TcpSegment { src_port: sp, dst_port: dp, seq, ack, flags: TcpFlags(flags as _), window: 65535, mss: None, payload: data.to_vec() };
        Pkt::from(Ipv4Packet::new(a, b, IpPayload::Tcp(t)))
    };
    let pass = |ct: &mut Conntrack, mut p: Pkt, helper: &str| {
        let t = CtTemplate { helper: Some(helper.into()), ..Default::default() };
        let (info, hit, _) = ct.track(&p, 1, &cfg, &t);
        if let Some((id, dir)) = hit {
            ct.help(id, dir, &mut p, 1);
            ct.confirm(id);
        }
        info
    };
    let mut ct = Conntrack::default();
    assert_eq!(pass(&mut ct, udp(c, 4000, s, 69, b"\0\x01file\0octet\0"), "tftp"), CtInfo::New);
    assert_eq!(ct.expects.len(), 1);
    // the server answers from a new port
    assert_eq!(pass(&mut ct, udp(s, 3333, c, 4000, b"\0\x03\0\x01data"), ""), CtInfo::Related);
    assert_eq!(pass(&mut ct, udp(c, 4000, s, 3333, b"\0\x04\0\x01"), ""), CtInfo::Established);
    assert_eq!(pass(&mut ct, udp(s, 3334, c, 4001, b"x"), ""), CtInfo::New);

    let mut ct = Conntrack::default();
    pass(&mut ct, tcp(c, 5000, s, 6667, 1, 0, 2, b""), "irc");
    pass(&mut ct, tcp(s, 6667, c, 5000, 9, 2, 0x12, b""), "irc");
    pass(&mut ct, tcp(c, 5000, s, 6667, 2, 10, 0x18, b"PRIVMSG bob :\x01DCC SEND a.txt 167772162 5555 100\x01\r\n"), "irc");
    assert_eq!(ct.expects.iter().map(|e| e.dst).collect::<Vec<_>>(), [(c.into(), 5555)]);
    let other = "10.0.7.7".parse().unwrap();
    assert_eq!(pass(&mut ct, tcp(other, 1234, c, 5555, 1, 0, 2, b""), ""), CtInfo::Related);
    assert_eq!(ct.confirmed().filter(|e| e.master.is_some_and(|m| m.1 == "irc")).count(), 1);
}

#[test]
fn packets_outside_the_window_are_invalid() {
    let mut n = open();
    ok(&mut n, "FW", &["iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP"]);
    assert!(sh(&mut n, "PC1", "curl -i http://203.0.113.80/").contains(OK));
    // open a connection, then forge a segment far outside the window
    let (pc, wan) = (n.device_by_name("PC1").unwrap(), n.device_by_name("WanServer").unwrap());
    n.http_get_path(pc, "203.0.113.80", 80, "/download/3000000");
    let t = n.rt.now + SEC / 10;
    n.advance_to(t);
    let node = n.devices[&wan].ip.as_ref().unwrap();
    let key = *node.rt.conns.keys().next().unwrap();
    let seg = TcpSegment {
        src_port: key.3, dst_port: key.1, seq: 0x7000_0000, ack: 1, flags: TcpFlags(TcpFlags::RST | TcpFlags::ACK),
        window: 1000, mss: None, payload: vec![],
    };
    let count = |n: &mut Network| sh(n, "FW", "iptables -vnL FORWARD").lines().find(|l| l.contains("INVALID")).unwrap().split_whitespace().next().unwrap().to_string();
    assert_eq!(count(&mut n), "0");
    let p = Ipv4Packet::new("192.168.10.11".parse().unwrap(), "203.0.113.80".parse().unwrap(), IpPayload::Tcp(seg));
    n.run_ip(pc, |ip, ctx| ip.send_ip(ctx, p));
    run(&mut n, 1);
    assert_eq!(count(&mut n), "1");
    assert!(has(&n, "FW", "INVALID"));
}

#[test]
fn bulk_transfer_keeps_its_window() {
    let mut n = open();
    ok(&mut n, "FW", &[
        "iptables -A FORWARD -m conntrack --ctstate INVALID -j LOG --log-prefix BAD",
        "iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP",
    ]);
    for l in n.links.values_mut() {
        l.loss_percent = 2.0;
    }
    let pc = n.device_by_name("PC1").unwrap();
    n.http_get_path(pc, "203.0.113.80", 80, "/download/400000");
    run(&mut n, 60);
    let log = sh(&mut n, "FW", "dmesg");
    assert!(!log.contains("BAD"), "{log}");
    assert!(has(&n, "PC1", "400000"));
}

#[test]
fn zones_timeouts_and_deletion() {
    let mut n = open();
    ok(&mut n, "FW", &[
        "nfct timeout add short inet udp unreplied 3 replied 5",
        "iptables -t raw -A PREROUTING -i Gi0/1 -j CT --zone 7",
        "iptables -t raw -A PREROUTING -i Gi0/2 -j CT --zone 7",
        "iptables -t raw -A PREROUTING -p udp -j CT --timeout short",
    ]);
    assert!(sh(&mut n, "PC1", "nc -zv 192.168.20.80 80").contains("成功"));
    assert!(sh(&mut n, "FW", "conntrack -L -p tcp").contains("zone=7"));
    assert!(sh(&mut n, "FW", "conntrack -L -w 8").contains("0 flow entries"));
    assert!(sh(&mut n, "FW", "conntrack -D -p tcp --dport 80").contains("1 flow entries have been deleted"));
    assert!(sh(&mut n, "FW", "iptables -t raw -A PREROUTING -p udp -j CT --timeout nope").contains("No such timeout policy"));
    assert!(sh(&mut n, "FW", "nfct timeout delete short").contains("busy"));
    // state from a policy of another zone-less protocol
    sh(&mut n, "Client", "udp 192.168.20.80 9 x");
    let left: u64 = sh(&mut n, "FW", "conntrack -L -p udp").split_whitespace().nth(2).and_then(|x| x.parse().ok()).unwrap_or(0);
    assert!(left <= 5);
}

// ----------------------------------------------------------------------
// policy routing, TPROXY, TEE
// ----------------------------------------------------------------------

#[test]
fn transparent_proxy() {
    let mut n = open();
    let fw = n.device_by_name("FW").unwrap();
    n.ip_mut(fw).unwrap().services.http = true;
    n.ip_mut(fw).unwrap().services.http_message = "プロキシが答えました".into();
    let page = |n: &mut Network| sh(n, "PC1", "curl http://203.0.113.80/");
    assert!(!page(&mut n).contains("プロキシ"));
    ok(&mut n, "FW", &["iptables -t mangle -A PREROUTING -i Gi0/1 -p tcp --dport 80 -j TPROXY --on-port 80 --tproxy-mark 0x1/0x1"]);
    // the mark alone is not enough: routing must bring it to the local sockets
    assert!(!page(&mut n).contains("プロキシ"));
    ok(&mut n, "FW", &["ip rule add fwmark 1 lookup 100", "ip route add local 0.0.0.0/0 dev lo table 100"]);
    let p = page(&mut n);
    assert!(p.contains("プロキシが答えました") && p.contains("203.0.113.80"), "the address stays: {p}");
    assert!(sh(&mut n, "FW", "ip rule").contains("from all fwmark 0x1 lookup 100"));
    assert!(sh(&mut n, "FW", "ip route show table 100").contains("local default dev lo"));
    // nobody listens there: dropped
    ok(&mut n, "FW", &["iptables -t mangle -F", "iptables -t mangle -A PREROUTING -p tcp --dport 80 -j TPROXY --on-port 3128 --tproxy-mark 1"]);
    assert!(!page(&mut n).contains("<h1>"));
}

#[test]
fn socket_match_diverts_known_connections() {
    let mut n = open();
    let fw = n.device_by_name("FW").unwrap();
    n.ip_mut(fw).unwrap().services.echo = true;
    ok(&mut n, "FW", &[
        "iptables -t mangle -N DIVERT",
        "iptables -t mangle -A DIVERT -j MARK --set-mark 1",
        "iptables -t mangle -A DIVERT -j ACCEPT",
        "iptables -t mangle -A PREROUTING -p tcp -m socket --transparent -j DIVERT",
        "iptables -t mangle -A PREROUTING -p tcp --syn --dport 8080 -j TPROXY --on-port 7 --tproxy-mark 1",
        "ip rule add fwmark 1 lookup 100",
        "ip route add local default dev lo table 100",
    ]);
    assert!(sh(&mut n, "PC1", "nc -zv 203.0.113.80 8080").contains("成功"));
    let v = sh(&mut n, "FW", "iptables -t mangle -vnL PREROUTING");
    assert!(v.lines().any(|l| l.contains("DIVERT") && !l.trim_start().starts_with("0 ")), "{v}");
}

#[test]
fn marks_choose_the_route() {
    let mut n = open();
    ok(&mut n, "FW", &[
        "ip rule add fwmark 0x2 table 50",
        "ip route add default via 192.168.20.80 table 50",
        "iptables -t mangle -A PREROUTING -p icmp -j MARK --set-mark 2",
    ]);
    // PC1's pings are now sent to the DMZ server, everything else is not
    sh(&mut n, "PC1", "ping -c 1 203.0.113.80");
    assert!(has(&n, "FW", "テーブル 50"));
    assert!(sh(&mut n, "PC1", "nc -zv 203.0.113.80 80").contains("成功"));
    // a mark set in OUTPUT routes again
    n.clear_trace();
    ok(&mut n, "FW", &["iptables -t mangle -A OUTPUT -p icmp -j MARK --set-mark 2"]);
    sh(&mut n, "FW", "ping -c 1 203.0.113.80");
    assert!(has(&n, "FW", "出力 Gi0/2"));
    ok(&mut n, "FW", &["ip rule del fwmark 2"]);
    assert!(sh(&mut n, "FW", "ping -c 1 203.0.113.80").contains(" 0%"));
}

#[test]
fn tee_copies_packets() {
    let mut n = open();
    ok(&mut n, "FW", &["iptables -t mangle -A PREROUTING -i Gi0/1 -p icmp -j TEE --gateway 192.168.20.80"]);
    ok(&mut n, "Web", &["iptables -A INPUT -p icmp -j DROP", "iptables -t raw -A PREROUTING -d 203.0.113.80 -j LOG --log-prefix COPY"]);
    assert!(sh(&mut n, "PC1", "ping -c 2 203.0.113.80").contains(" 0%"));
    let log = sh(&mut n, "Web", "dmesg");
    assert_eq!(log.lines().filter(|l| l.contains("COPY") && l.contains("SRC=192.168.10.11")).count(), 2, "{log}");
}

#[test]
fn queue_receivers_decide() {
    let mut n = open();
    ok(&mut n, "FW", &["iptables -A FORWARD -p icmp -j NFQUEUE --queue-num 3"]);
    let ping = |n: &mut Network| sh(n, "PC1", "ping -c 1 192.168.20.80").contains(" 0%");
    assert!(!ping(&mut n));
    ok(&mut n, "FW", &["nfqueue 3 accept"]);
    assert!(ping(&mut n));
    assert!(sh(&mut n, "FW", "nfqueue").contains("queue 3: accept (2 packets)"));
    ok(&mut n, "FW", &["nfqueue 3 drop"]);
    assert!(!ping(&mut n));
}

// ----------------------------------------------------------------------
// the remaining matches
// ----------------------------------------------------------------------

#[test]
fn u32_bpf_and_friends() {
    let mut n = open();
    let hits = |n: &mut Network, text: &str| {
        sh(n, "FW", "iptables -vnL FORWARD").lines().find(|l| l.contains(text)).unwrap_or_else(|| panic!("{text}")).split_whitespace().next().unwrap().parse::<u32>().unwrap()
    };
    ok(&mut n, "FW", &[
        "iptables -A FORWARD -m u32 --u32 \"6&0xFF=1 && 0>>22&0x3C@0>>24=8\" -m comment --comment r1",
        "iptables -A FORWARD -m u32 --u32 \"6&0xFF=17\" -m comment --comment r2",
        // tcpdump -ddd icmp, without the link layer
        "iptables -A FORWARD -m bpf --bytecode \"4,48 0 0 9,21 0 1 1,6 0 0 65535,6 0 0 0\" -m comment --comment r3",
        "iptables -A FORWARD -m policy --dir in --pol none -m comment --comment r4",
        "iptables -A FORWARD -m policy --dir in --pol ipsec -m comment --comment r5",
        "iptables -A FORWARD -m realm --realm 0 -m comment --comment r6",
        "iptables -A FORWARD -m physdev --physdev-is-in -m comment --comment r7",
        "iptables -t mangle -A POSTROUTING -j CLASSIFY --set-class 1:10",
        "iptables -t mangle -A POSTROUTING -p udp -j CHECKSUM --checksum-fill",
        "iptables -A OUTPUT -m cgroup --cgroup 0 -j ACCEPT",
    ]);
    assert!(sh(&mut n, "PC1", "ping -c 3 192.168.20.80").contains(" 0%"));
    for (rule, want) in [("r1", 3), ("r2", 0), ("r3", 6), ("r4", 6), ("r5", 0), ("r6", 6), ("r7", 0)] {
        assert_eq!(hits(&mut n, &format!("/* {rule} */")), want, "{rule}");
    }
    for bad in ["-m u32 --u32 \"6&\"", "-m bpf --bytecode \"1,5 0 0 9\"", "-m bpf --bytecode \"2,6 0 0 0\"", "-m socket", "-m policy --pol none"] {
        assert!(!sh(&mut n, "FW", &format!("iptables -A FORWARD {bad} -j DROP")).is_empty(), "{bad}");
    }
}

// ----------------------------------------------------------------------
// shell, loopback
// ----------------------------------------------------------------------

#[test]
fn restore_in_the_terminal() {
    let mut n = open();
    ok(&mut n, "FW", &[
        "iptables -A FORWARD -s 10.0.0.0/8 -j DROP",
        "iptables-save > rules.v4",
        "iptables -F",
        "iptables-restore < rules.v4",
    ]);
    assert!(sh(&mut n, "FW", "iptables -S FORWARD").contains("-s 10.0.0.0/8 -j DROP"));
    ok(&mut n, "FW", &["iptables -F; iptables -X"]);
    ok(&mut n, "FW", &["cat rules.v4 | iptables-restore"]);
    assert_eq!(sh(&mut n, "FW", "iptables-save | grep -c 10.0.0.0/8"), "1");
    // a here-document, line by line
    for l in ["iptables-restore <<EOF", "*filter", ":INPUT DROP [0:0]", "-A INPUT -i lo -j ACCEPT", "COMMIT"] {
        sh(&mut n, "FW", l);
    }
    assert!(!sh(&mut n, "FW", "EOF").contains("line"));
    let s = sh(&mut n, "FW", "iptables -S INPUT");
    assert_eq!(s, "-P INPUT DROP\n-A INPUT -i lo -j ACCEPT");
    // errors change nothing
    for l in ["iptables-restore <<EOF", "*filter", "-A INPUT -j NOPE", "COMMIT"] {
        sh(&mut n, "FW", l);
    }
    assert!(sh(&mut n, "FW", "EOF").contains("line 2"));
    assert_eq!(sh(&mut n, "FW", "iptables -S INPUT"), s);
    assert!(sh(&mut n, "FW", "ss -lnt | grep 23").contains("telnet"));
    assert!(sh(&mut n, "FW", "cat /proc/sys/net/ipv4/ip_forward").contains('1'));
    ok(&mut n, "FW", &["echo 0 > /proc/sys/net/ipv4/ip_forward"]);
    let fw = n.device_by_name("FW").unwrap();
    assert!(!n.ip_mut(fw).unwrap().forwarding);
    assert!(sh(&mut n, "FW", "cat nothing").contains("No such file"));
}

#[test]
fn loopback_addresses() {
    let mut n = open();
    for a in ["127.0.0.1", "localhost", "[::1]"] {
        let out = sh(&mut n, "Web", &format!("curl -i http://{a}/"));
        assert!(out.contains(OK), "{a}: {out}");
    }
    assert!(sh(&mut n, "PC1", "ping -c 1 127.0.0.1").contains(" 0%"));
    assert!(sh(&mut n, "PC1", "ping -c 1 ::1").contains(" 0%"));
    assert!(sh(&mut n, "Web", "udp 127.0.0.1 7 hi").contains("hi"));
    ok(&mut n, "Web", &["iptables -A INPUT -i lo -d 127.0.0.1 -p tcp --dport 80 -j DROP", "ip6tables -A OUTPUT -o lo -p tcp -j REJECT"]);
    assert!(!sh(&mut n, "Web", "curl -i http://127.0.0.1/").contains(OK));
    assert!(!sh(&mut n, "Web", "curl -i http://[::1]/").contains(OK));
    assert!(sh(&mut n, "Web", "curl -i http://192.168.20.80/").contains(OK));
    // a local port redirected to the service
    ok(&mut n, "Web", &["iptables -F", "iptables -t nat -A OUTPUT -d 127.0.0.1 -p tcp --dport 8080 -j REDIRECT --to-ports 80"]);
    assert!(sh(&mut n, "Web", "curl -i http://127.0.0.1:8080/").contains(OK));
}

#[test]
fn route_localnet_and_rp_filter() {
    let mut n = open();
    ok(&mut n, "Web", &["iptables -t nat -A PREROUTING -p tcp --dport 8080 -j DNAT --to-destination 127.0.0.1:80"]);
    assert!(!sh(&mut n, "PC1", "curl -i http://192.168.20.80:8080/").contains(OK));
    sh(&mut n, "Web", "sysctl -w net.ipv4.conf.all.route_localnet=1");
    assert!(sh(&mut n, "PC1", "curl -i http://192.168.20.80:8080/").contains(OK));
    sh(&mut n, "FW", "sysctl -w net.ipv4.conf.all.rp_filter=1");
    let pc = n.device_by_name("PC1").unwrap();
    let p = Ipv4Packet::new("203.0.113.9".parse().unwrap(), "192.168.20.80".parse().unwrap(), IpPayload::Raw { proto: 99, data: vec![] });
    n.run_ip(pc, |ip, ctx| ip.send_ip(ctx, p));
    run(&mut n, 1);
    assert!(has(&n, "FW", "rp_filter"));
}

// ----------------------------------------------------------------------
// scripts and simulation
// ----------------------------------------------------------------------

#[test]
fn scripts_cover_everything() {
    let s = script(&Host::default(), "\
#!/bin/sh
sysctl -w net.ipv4.ip_forward=1
ipset create -exist blocked hash:net family inet
ipset add blocked 198.51.100.0/24
iptables -A INPUT -m set --match-set blocked src -j DROP
ip6tables -A INPUT -p icmpv6 -j ACCEPT
ip rule add fwmark 1 table 100
ip route add local default dev lo table 100
iptables-restore -n <<'EOF'
*nat
-A POSTROUTING -o eth0 -j MASQUERADE
COMMIT
EOF
iptables-save > /etc/rules.v4
");
    let e: Vec<_> = s.errors().collect();
    assert!(e.is_empty(), "{e:?}");
    assert!(s.host.forwarding && s.host.v4.rule_count() == 2 && s.host.linux.v6.rule_count() == 1);
    assert!(s.host.linux.files["/etc/rules.v4"].contains("MASQUERADE"));
    let mut all = s.host.clone();
    all.linux.files.clear();
    for c in ["sysctl -w net.ipv4.conf.all.rp_filter=1", "nfct timeout add a inet tcp established 90", "nfct timeout add b inet6 icmpv6 timeout 9", "nfct timeout add c inet generic timeout 8"] {
        let words: Vec<String> = c.split(' ').map(String::from).collect();
        all.command(&words, None, 0).unwrap().unwrap();
    }
    let again = script(&Host { forwarding: true, ..Default::default() }, &all.script());
    assert_eq!(again.errors().next(), None, "{}", all.script());
    assert_eq!(again.host, all);
    let json = serde_json::to_string(&s.host.linux).unwrap();
    let back: netsim_core::netfilter::Linux = serde_json::from_str(&json).unwrap();
    assert_eq!(back, s.host.linux);
}

fn syn(iif: Option<&str>, src: &str, dst: &str, dport: u16) -> SimPacket {
    SimPacket {
        iif: iif.map(Into::into),
        proto: SimProto::Tcp(TcpFlags(TcpFlags::SYN)),
        src: src.parse().unwrap(),
        dst: dst.parse().unwrap(),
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
fn path_simulation_crosses_devices() {
    let n = presets::build("iptables");
    let id = |x: &str| n.device_by_name(x).unwrap();
    let go = |from: &str, p: &SimPacket, edit: &BTreeMap<u32, Host>| n.nf_path(id(from), edit, p, false).unwrap();
    let none = BTreeMap::new();
    let names = |h: &[netsim_core::netfilter::path::Hop]| h.iter().map(|h| h.name.clone()).collect::<Vec<_>>();
    let r = go("Client", &syn(None, "0.0.0.0", "203.0.113.1", 80), &none);
    assert!(r.works, "{}", r.summary);
    assert_eq!(names(&r.request), ["Client", "FW", "Web"]);
    assert_eq!(names(&r.reply), ["Web", "FW", "Client"]);
    assert_eq!(r.request[1].wire, ["WAN"]);
    let r = go("Client", &syn(None, "0.0.0.0", "203.0.113.1", 23), &none);
    assert!(!r.works && r.summary.contains("FW"), "{}", r.summary);
    let r = go("PC1", &syn(None, "0.0.0.0", "203.0.113.80", 80), &none);
    assert!(r.works && r.request.last().unwrap().packet.before.contains("203.0.113.1:"), "{}", r.summary);
    let r = go("PC1", &syn(None, "0.0.0.0", "203.0.113.80", 4444), &none);
    assert!(!r.works && r.summary.contains("待ち受けていない"), "{}", r.summary);
    // edited rules on the far end
    let mut web = n.devices[&id("Web")].ip.as_ref().unwrap().firewall();
    web = script(&web, "iptables -A OUTPUT -p tcp --sport 80 -j DROP").host;
    let r = go("Client", &syn(None, "0.0.0.0", "203.0.113.1", 80), &BTreeMap::from([(id("Web"), web)]));
    assert!(!r.works && r.reply.len() == 1 && r.summary.contains("Web"), "{}", r.summary);
}

/// The simulation must agree with what really happens, ACL and NAPT included.
#[test]
fn simulation_agrees_with_traffic() {
    for preset in ["nat", "lan", "vlan", "iptables", "dmz", "l3switch", "ospf"] {
        if !presets::PRESETS.iter().any(|p| p.0 == preset) {
            continue;
        }
        let mut n = presets::build(preset);
        run(&mut n, 60);
        let hosts: Vec<(u32, String)> = n.devices.values().filter(|d| d.ip.is_some() && d.switch.is_none()).map(|d| (d.id, d.name.clone())).collect();
        let mut tried = 0;
        for (a, an) in &hosts {
            for (b, bn) in &hosts {
                let Some(dst) = n.devices[b].ip.as_ref().unwrap().primary_ip() else { continue };
                for port in [23, 80, 4444] {
                    if tried > 160 || a == b {
                        continue;
                    }
                    tried += 1;
                    let r = n.nf_path(*a, &BTreeMap::new(), &syn(None, "0.0.0.0", &dst.to_string(), port), true).unwrap();
                    let out = sh(&mut n, an, &format!("nc -zv {dst} {port}"));
                    assert_eq!(r.works, out.contains("成功"), "{preset}: {an} → {bn} {dst}:{port}: {} / {out}", r.summary);
                }
            }
        }
        assert!(tried > 5, "{preset}");
    }
}
