//! The `iptables` and `ip6tables` command lines, their `-save` / `-restore`
//! format, and scripts made of them.

use super::code::{Bpf, U32};
use super::conntrack::Dir;
use super::pkt::{bits as ip_bits, from_bits, is_icmp, mask, PROTO_ICMPV6};
use super::shell::{self, helper_proto, Host};
use super::*;
use std::cmp::Ordering;
use std::net::{Ipv4Addr, Ipv6Addr};

pub type Result<T> = std::result::Result<T, String>;

const USAGE: &str = "使い方: iptables [-t テーブル] コマンド\n\
  -A チェイン ルール | -I チェイン [番号] ルール | -D チェイン ルール|番号 | -R チェイン 番号 ルール | -C チェイン ルール\n\
  -L [チェイン] [-n] [-v] [-x] [--line-numbers] | -S [チェイン] | -F [チェイン] | -Z [チェイン [番号]]\n\
  -P チェイン ACCEPT|DROP | -N チェイン | -X [チェイン] | -E 旧名 新名\n\
ルール: [!] -p -s -d -i -o -f  -m モジュール [オプション]  -j ターゲット [オプション] | -g チェイン\n\
モジュール: tcp udp icmp multiport state conntrack limit hashlimit recent connlimit iprange mac mark connmark\n\
  comment length ttl tos dscp pkttype addrtype string time owner statistic quota connbytes tcpmss rpfilter\n\
  set u32 bpf cgroup policy socket physdev helper realm / ip6tables: icmp6 hl\n\
ターゲット: ACCEPT DROP RETURN REJECT LOG NFLOG NFQUEUE SNAT DNAT MASQUERADE REDIRECT NETMAP MARK CONNMARK\n\
  TOS DSCP TTL TCPMSS CT NOTRACK TRACE TEE CLASSIFY TPROXY SET CHECKSUM / ip6tables: HL\n";

/// Split a command line like a shell: quotes, backslashes and comments.
pub fn split(line: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    let mut it = line.chars();
    while let Some(c) = it.next() {
        match c {
            '\'' => {
                let s = cur.get_or_insert_default();
                loop {
                    match it.next() {
                        Some('\'') => break,
                        Some(c) => s.push(c),
                        None => return Err("引用符 ' が閉じていません".into()),
                    }
                }
            }
            '"' => {
                let s = cur.get_or_insert_default();
                loop {
                    match it.next() {
                        Some('"') => break,
                        Some('\\') => s.extend(it.next()),
                        Some(c) => s.push(c),
                        None => return Err("引用符 \" が閉じていません".into()),
                    }
                }
            }
            '\\' => cur.get_or_insert_default().extend(it.next()),
            '#' if cur.is_none() => break,
            c if c.is_whitespace() => out.extend(cur.take()),
            c => cur.get_or_insert_default().push(c),
        }
    }
    out.extend(cur);
    Ok(out)
}

struct Args {
    v: Vec<String>,
    i: usize,
    /// ip6tables
    v6: bool,
}

impl Args {
    fn next(&mut self) -> Option<String> {
        let s = self.v.get(self.i).cloned();
        self.i += 1;
        s
    }
    fn peek(&self) -> Option<&str> {
        self.v.get(self.i).map(String::as_str)
    }
    fn value(&mut self, opt: &str) -> Result<String> {
        self.next().ok_or_else(|| format!("option \"{opt}\" requires an argument"))
    }
    /// A following word that is not an option.
    fn optional(&mut self) -> Option<String> {
        if self.peek().is_some_and(|s| !s.starts_with('-') && s != "!") {
            return self.next();
        }
        None
    }
}

pub(super) fn num<T: TryFrom<u64>>(s: &str, what: &str) -> Result<T> {
    let v = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    };
    v.and_then(|v| T::try_from(v).ok()).ok_or_else(|| format!("{what}: 不正な値 \"{s}\""))
}

const SERVICES: [(&str, u16); 29] = [
    ("ftp-data", 20), ("ftp", 21), ("ssh", 22), ("telnet", 23), ("smtp", 25), ("domain", 53), ("bootps", 67), ("bootpc", 68),
    ("tftp", 69), ("http", 80), ("www", 80), ("pop3", 110), ("ntp", 123), ("imap2", 143), ("imap", 143), ("snmp", 161),
    ("bgp", 179), ("ldap", 389), ("https", 443), ("submission", 587), ("imaps", 993), ("pop3s", 995), ("mysql", 3306),
    ("postgresql", 5432), ("http-alt", 8080), ("echo", 7), ("syslog", 514), ("isakmp", 500), ("router", 520),
];

pub(crate) fn service_name(port: u16) -> Option<&'static str> {
    SERVICES.iter().find(|s| s.1 == port).map(|s| s.0)
}

pub(super) fn port(s: &str) -> Result<u16> {
    match SERVICES.iter().find(|x| x.0 == s) {
        Some(x) => Ok(x.1),
        None => s.parse().map_err(|_| format!("invalid port/service `{s}' specified")),
    }
}

fn port_range(s: &str, sep: char) -> Result<Ports> {
    let Some((a, b)) = s.split_once(sep) else {
        let p = port(s)?;
        return Ok((p, p));
    };
    let r = (if a.is_empty() { 0 } else { port(a)? }, if b.is_empty() { 65535 } else { port(b)? });
    if r.0 > r.1 {
        return Err(format!("invalid portrange (min > max): {s}"));
    }
    Ok(r)
}

fn range(s: &str, what: &str, max: u32) -> Result<(u32, u32)> {
    let Some((a, b)) = s.split_once([':', '-']) else {
        let v = num(s, what)?;
        return Ok((v, v));
    };
    Ok((if a.is_empty() { 0 } else { num(a, what)? }, if b.is_empty() { max } else { num(b, what)? }))
}

pub(super) fn proto(s: &str) -> Result<u8> {
    Ok(match s.to_ascii_lowercase().as_str() {
        "all" | "ip" => 0,
        "icmp" => 1,
        "igmp" => 2,
        "ipencap" | "ipip" => 4,
        "tcp" => 6,
        "udp" => 17,
        "gre" => 47,
        "esp" | "ipsec-esp" => 50,
        "ah" | "ipsec-ah" => 51,
        "icmpv6" | "ipv6-icmp" | "icmp6" => 58,
        "ospf" => 89,
        "vrrp" => 112,
        "sctp" => 132,
        n => n.parse().map_err(|_| format!("unknown protocol \"{s}\" specified"))?,
    })
}

/// An address of the family the command works on.
fn address(s: &str, v6: bool) -> Result<IpAddr> {
    let name = if v6 { "IPv6" } else { "IPv4" };
    s.parse::<IpAddr>().ok().filter(|a| a.is_ipv6() == v6).ok_or_else(|| format!("host/network `{s}' not found ({name}アドレスで指定してください)"))
}

fn prefix(n: &str, what: &str, v6: bool) -> Result<u8> {
    let max = if v6 { 128 } else { 32 };
    num::<u8>(n, what).ok().filter(|n| *n <= max).ok_or_else(|| format!("{what}: 不正なプレフィックス長 \"{n}\""))
}

pub(super) fn net(s: &str, v6: bool) -> Result<Net> {
    if matches!(s, "any" | "anywhere") {
        let addr = if v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
        return Ok(Net { addr, mask: 0 });
    }
    let (a, m) = s.split_once('/').map_or((s, None), |(a, m)| (a, Some(m)));
    // "10/8" and "192.168/16" are accepted like iptables does
    let dots = a.matches('.').count();
    let full = if !v6 && dots < 3 && a.chars().all(|c| c.is_ascii_digit() || c == '.') && m.is_some() {
        format!("{a}{}", ".0".repeat(3 - dots))
    } else {
        a.to_string()
    };
    let addr = address(&full, v6)?;
    let bad = |m: &str| format!("invalid mask `{m}' specified");
    let bits = match m {
        None => mask(v6, 128),
        Some(m) if m.contains(['.', ':']) => ip_bits(address(m, v6).map_err(|_| bad(m))?),
        Some(m) => mask(v6, prefix(m, "マスク", v6).map_err(|_| bad(m))?),
    };
    Ok(Net { addr: from_bits(addr, ip_bits(addr) & bits), mask: bits })
}

fn ip_range(s: &str, v6: bool) -> Result<(IpAddr, IpAddr)> {
    let (a, b) = s.split_once('-').unwrap_or((s, s));
    let r = (address(a, v6)?, address(b, v6)?);
    if r.0 > r.1 {
        return Err(format!("不正なアドレス範囲: {s}"));
    }
    Ok(r)
}

/// Names in `table` (comma separated) as a bit mask.
fn bits(s: &str, table: &[&str], what: &str) -> Result<u32> {
    let mut m = 0;
    for w in s.split(',') {
        let i = table.iter().position(|t| t.eq_ignore_ascii_case(w)).ok_or_else(|| format!("Bad {what} \"{w}\""))?;
        m |= 1 << i;
    }
    Ok(m)
}

fn tcp_flags(s: &str) -> Result<u8> {
    let mut m = 0;
    for w in s.split(',') {
        m |= match w.to_ascii_uppercase().as_str() {
            "ALL" => 0x3f,
            "NONE" => 0,
            w => TCP_FLAGS.iter().find(|f| f.0 == w).ok_or_else(|| format!("Unknown TCP flag `{w}'"))?.1,
        };
    }
    Ok(m)
}

fn rate(s: &str) -> Result<Rate> {
    let (n, u) = s.split_once('/').unwrap_or((s, "second"));
    let amount: u32 = num(n, "--limit")?;
    let unit = match u.chars().next() {
        Some('s') => 1,
        Some('m') => 60,
        Some('h') => 3600,
        Some('d') => 86400,
        _ => return Err(format!("bad rate \"{s}\"")),
    };
    if amount == 0 {
        return Err(format!("bad rate \"{s}\""));
    }
    Ok(Rate { amount, unit })
}

fn masked(s: &str) -> Result<(u32, u32)> {
    let (v, m) = s.split_once('/').unwrap_or((s, "0xffffffff"));
    Ok((num(v, "mark")?, num(m, "mark")?))
}

fn day_time(s: &str) -> Result<u32> {
    let p: Vec<u32> = s.split(':').map(|x| num(x, "time")).collect::<Result<_>>()?;
    match p[..] {
        [h, m] if h < 24 && m < 60 => Ok(h * 3600 + m * 60),
        [h, m, s] if h < 24 && m < 60 && s < 60 => Ok(h * 3600 + m * 60 + s),
        _ => Err(format!("不正な時刻: {s}")),
    }
}

fn dscp_class(s: &str) -> Result<u8> {
    DSCP_CLASSES.iter().find(|c| c.0.eq_ignore_ascii_case(s)).map(|c| c.1).ok_or_else(|| format!("Invalid DSCP class `{s}'"))
}

const TOS_NAMES: [(&str, u8); 5] =
    [("Minimize-Delay", 0x10), ("Maximize-Throughput", 8), ("Maximize-Reliability", 4), ("Minimize-Cost", 2), ("Normal-Service", 0)];

fn tos(s: &str) -> Result<(u8, u8)> {
    if let Some(t) = TOS_NAMES.iter().find(|t| t.0.eq_ignore_ascii_case(s)) {
        return Ok((t.1, 0x3f));
    }
    let (v, m) = s.split_once('/').unwrap_or((s, "0xff"));
    Ok((num(v, "--tos")?, num(m, "--tos")?))
}

fn hex_string(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for (i, part) in s.split('|').enumerate() {
        if i % 2 == 0 {
            out.extend_from_slice(part.as_bytes());
            continue;
        }
        let h: String = part.chars().filter(|c| !c.is_whitespace()).collect();
        if !h.len().is_multiple_of(2) || !h.is_ascii() {
            return Err("--hex-string: 16進数の桁数が奇数です".into());
        }
        for k in (0..h.len()).step_by(2) {
            out.push(u8::from_str_radix(&h[k..k + 2], 16).map_err(|_| "--hex-string: 不正な16進数です".to_string())?);
        }
    }
    Ok(out)
}

fn new_match(name: &str, v6: bool) -> Result<Match> {
    if matches!((name, v6), ("icmp" | "ttl" | "realm", true) | ("icmp6" | "icmpv6" | "hl", false)) {
        return Err(format!("Couldn't load match `{name}': {} では使えません", if v6 { "ip6tables" } else { "iptables" }));
    }
    let full = if v6 { 128 } else { 32 };
    Ok(match name {
        "tcp" => Match::Tcp { sport: None, dport: None, flags: None, option: None },
        "udp" => Match::Udp { sport: None, dport: None },
        "icmp" => Match::Icmp(false, Not { neg: false, v: (255, 255) }),
        "icmp6" | "icmpv6" | "ipv6-icmp" => Match::Icmp(true, Not { neg: false, v: (255, 255) }),
        "multiport" => Match::Multiport(PortSide::Either, Not { neg: false, v: vec![] }),
        "state" => Match::Ct(CtMatch { legacy: true, ..Default::default() }),
        "conntrack" => Match::Ct(CtMatch::default()),
        "limit" => Match::Limit { rate: Rate { amount: 3, unit: 3600 }, burst: 5 },
        "hashlimit" => Match::HashLimit {
            name: String::new(), upto: true, rate: Rate { amount: 0, unit: 1 }, burst: 5, mode: [false; 4], srcmask: None, dstmask: None,
        },
        "recent" => Match::Recent {
            op: Not { neg: false, v: RecentOp::Set }, seconds: None, hitcount: None, rttl: false, name: String::new(), rsource: true,
        },
        "connlimit" => Match::ConnLimit { upto: false, n: u32::MAX, mask: full, saddr: true },
        "iprange" => Match::IpRange { src: None, dst: None },
        "mac" => Match::Mac(Not { neg: false, v: MacAddr::ZERO }),
        "mark" => Match::Mark(Not { neg: false, v: (0, 0) }),
        "connmark" => Match::ConnMark(Not { neg: false, v: (0, 0) }),
        "comment" => Match::Comment(String::new()),
        "length" => Match::Length(Not { neg: false, v: (0, 65535) }),
        "ttl" | "hl" => Match::Ttl(v6, Ordering::Equal, Not { neg: false, v: 0 }),
        "tos" => Match::Tos(Not { neg: false, v: (0, 0) }),
        "dscp" => Match::Dscp(Not { neg: false, v: 0 }),
        "pkttype" => Match::PktType(Not { neg: false, v: PktType::Unicast }),
        "addrtype" => Match::AddrType { src: None, dst: None, limit_in: false, limit_out: false },
        "string" => Match::Text { pattern: Not { neg: false, v: vec![] }, hex: false, algo: String::new(), from: 0, to: 65535, icase: false },
        "time" => Match::Time { start: 0, stop: 86399, days: None, kerneltz: false },
        "owner" => Match::Owner { uid: None, gid: None },
        // the mode decides; replaced while parsing
        "statistic" => Match::StatRandom(Not { neg: false, v: -1.0 }),
        "quota" => Match::Quota(Not { neg: false, v: 0 }),
        "connbytes" => Match::ConnBytes { range: Not { neg: false, v: (0, u64::MAX) }, dir: None, mode: 3 },
        "tcpmss" => Match::TcpMss(Not { neg: false, v: (0, 0) }),
        "rpfilter" => Match::RpFilter { loose: false, invert: false },
        "set" => Match::Set {
            set: Not { neg: false, v: SetRef { name: String::new(), src: vec![] } }, nomatch: false, quiet: false, packets: None, bytes: None,
        },
        "u32" => Match::U32(Not { neg: false, v: U32::parse("0=0")? }),
        "bpf" => Match::Bpf(Bpf::parse("1,6 0 0 0")?),
        "cgroup" => Match::Cgroup(Not { neg: false, v: Cgroup::Path(String::new()) }),
        "policy" => Match::Policy { inbound: false, none: false, options: vec![] },
        "socket" => Match::Socket { transparent: false, nowildcard: false },
        "physdev" => Match::PhysDev { pin: None, pout: None, is_in: None, is_out: None, bridged: None },
        "helper" => Match::Helper(Not { neg: false, v: String::new() }),
        "realm" => Match::Realm(Not { neg: false, v: (0, 0) }),
        _ => return Err(format!("Couldn't load match `{name}':No such file or directory (このエミュレータは未対応)")),
    })
}

/// Give option `o` to match `m`. Ok(false): not one of its options.
fn match_option(m: &mut Match, o: &str, neg: bool, a: &mut Args) -> Result<bool> {
    fn n<T>(neg: bool, v: T) -> Option<Not<T>> {
        Some(Not { neg, v })
    }
    match m {
        Match::Tcp { sport, dport, flags, option } => match o {
            "--sport" | "--source-port" => *sport = n(neg, port_range(&a.value(o)?, ':')?),
            "--dport" | "--destination-port" => *dport = n(neg, port_range(&a.value(o)?, ':')?),
            "--syn" => *flags = n(neg, (0x17, 2)),
            "--tcp-flags" => *flags = n(neg, (tcp_flags(&a.value(o)?)?, tcp_flags(&a.value(o)?)?)),
            "--tcp-option" => *option = n(neg, num(&a.value(o)?, o)?),
            _ => return Ok(false),
        },
        Match::Udp { sport, dport } => match o {
            "--sport" | "--source-port" => *sport = n(neg, port_range(&a.value(o)?, ':')?),
            "--dport" | "--destination-port" => *dport = n(neg, port_range(&a.value(o)?, ':')?),
            _ => return Ok(false),
        },
        Match::Icmp(v6, t) => match o {
            "--icmp-type" | "--icmpv6-type" if o.contains("v6") == *v6 => {
                let v = a.value(o)?;
                let table: &[(&str, u8, u8)] = if *v6 { &ICMP6_TYPES } else { &ICMP_TYPES };
                let named = table.iter().find(|x| x.0.eq_ignore_ascii_case(&v)).map(|x| (x.1, x.2));
                let (ty, code) = v.split_once('/').unwrap_or((&v, "255"));
                let bad = |_| format!("Invalid ICMP type `{v}'");
                *t = Not { neg, v: match named { Some(x) => x, None => (num(ty, o).map_err(bad)?, num(code, o).map_err(bad)?) } };
            }
            _ => return Ok(false),
        },
        Match::Multiport(side, l) => {
            *side = match o {
                "--sports" | "--source-ports" | "--sport" => PortSide::Src,
                "--dports" | "--destination-ports" | "--dport" => PortSide::Dst,
                "--ports" | "--port" => PortSide::Either,
                _ => return Ok(false),
            };
            let v: Vec<Ports> = a.value(o)?.split(',').map(|p| port_range(p, ':')).collect::<Result<_>>()?;
            if v.iter().map(|p| if p.0 == p.1 { 1 } else { 2 }).sum::<usize>() > 15 {
                return Err("too many ports specified (最大15)".into());
            }
            *l = Not { neg, v };
        }
        Match::Ct(c) => {
            if let Some(i) = CT_ADDRS.iter().position(|x| *x == o) {
                c.addrs[i] = n(neg, net(&a.value(o)?, a.v6)?);
                return Ok(true);
            }
            if let Some(i) = CT_PORTS.iter().position(|x| *x == o) {
                c.ports[i] = n(neg, port_range(&a.value(o)?, ':')?);
                return Ok(true);
            }
            match o {
                "--state" if c.legacy => c.state = n(neg, bits(&a.value(o)?, &CT_STATES[..5], "state")? as u8),
                "--ctstate" if !c.legacy => c.state = n(neg, bits(&a.value(o)?, &CT_STATES, "ctstate")? as u8),
                "--ctproto" => c.proto = n(neg, proto(&a.value(o)?)?),
                "--ctstatus" => c.status = n(neg, bits(&a.value(o)?, &CT_STATUS, "ctstatus")? as u8),
                "--ctexpire" => c.expire = n(neg, range(&a.value(o)?, o, u32::MAX)?),
                "--ctdir" => {
                    c.dir = Some(match a.value(o)?.to_ascii_uppercase().as_str() {
                        "ORIGINAL" => Dir::Original,
                        "REPLY" => Dir::Reply,
                        x => return Err(format!("Bad ctdir \"{x}\"")),
                    })
                }
                _ => return Ok(false),
            }
        }
        Match::Limit { rate: r, burst } => match o {
            "--limit" => *r = rate(&a.value(o)?)?,
            "--limit-burst" => *burst = num(&a.value(o)?, o)?,
            _ => return Ok(false),
        },
        Match::HashLimit { name, upto, rate: r, burst, mode, srcmask, dstmask } => match o {
            "--hashlimit-upto" | "--hashlimit" | "--hashlimit-above" => {
                *r = rate(&a.value(o)?)?;
                *upto = (o != "--hashlimit-above") != neg;
            }
            "--hashlimit-burst" => *burst = num(&a.value(o)?, o)?,
            "--hashlimit-mode" => {
                let b = bits(&a.value(o)?, &["srcip", "srcport", "dstip", "dstport"], "hashlimit-mode")?;
                *mode = std::array::from_fn(|i| b & (1 << i) != 0);
            }
            "--hashlimit-name" => *name = a.value(o)?,
            "--hashlimit-srcmask" => *srcmask = Some(prefix(&a.value(o)?, o, a.v6)?),
            "--hashlimit-dstmask" => *dstmask = Some(prefix(&a.value(o)?, o, a.v6)?),
            "--hashlimit-htable-size" | "--hashlimit-htable-max" | "--hashlimit-htable-expire" | "--hashlimit-htable-gcinterval" => {
                a.value(o)?;
            }
            _ => return Ok(false),
        },
        Match::Recent { op, seconds, hitcount, rttl, name, rsource } => match o {
            "--set" => *op = Not { neg, v: RecentOp::Set },
            "--rcheck" => *op = Not { neg, v: RecentOp::Rcheck },
            "--update" => *op = Not { neg, v: RecentOp::Update },
            "--remove" => *op = Not { neg, v: RecentOp::Remove },
            "--seconds" => *seconds = Some(num(&a.value(o)?, o)?),
            "--hitcount" => {
                let h = num(&a.value(o)?, o)?;
                if h > 20 {
                    return Err("recent: --hitcount は 20 以下です (ip_pkt_list_tot)".into());
                }
                *hitcount = Some(h);
            }
            "--rttl" => *rttl = true,
            "--name" => *name = a.value(o)?,
            "--rsource" => *rsource = true,
            "--rdest" => *rsource = false,
            "--mask" => {
                a.value(o)?;
            }
            _ => return Ok(false),
        },
        Match::ConnLimit { upto, n: limit, mask, saddr } => match o {
            "--connlimit-above" | "--connlimit-upto" => {
                *limit = num(&a.value(o)?, o)?;
                *upto = (o == "--connlimit-upto") != neg;
            }
            "--connlimit-mask" => *mask = prefix(&a.value(o)?, o, a.v6)?,
            "--connlimit-saddr" => *saddr = true,
            "--connlimit-daddr" => *saddr = false,
            _ => return Ok(false),
        },
        Match::IpRange { src, dst } => match o {
            "--src-range" => *src = n(neg, ip_range(&a.value(o)?, a.v6)?),
            "--dst-range" => *dst = n(neg, ip_range(&a.value(o)?, a.v6)?),
            _ => return Ok(false),
        },
        Match::Mac(x) => match o {
            "--mac-source" => {
                let v = a.value(o)?;
                let b: Vec<u8> = v.split(':').filter_map(|h| u8::from_str_radix(h, 16).ok()).collect();
                let b: [u8; 6] = b.try_into().map_err(|_| format!("Bad mac address \"{v}\""))?;
                *x = Not { neg, v: MacAddr(b) };
            }
            _ => return Ok(false),
        },
        Match::Mark(x) | Match::ConnMark(x) => match o {
            "--mark" => *x = Not { neg, v: masked(&a.value(o)?)? },
            _ => return Ok(false),
        },
        Match::Comment(c) => match o {
            "--comment" => *c = a.value(o)?,
            _ => return Ok(false),
        },
        Match::Length(l) => match o {
            "--length" => *l = Not { neg, v: range(&a.value(o)?, o, 65535)? },
            _ => return Ok(false),
        },
        Match::Ttl(v6, op, v) => {
            *op = match o.strip_prefix(if *v6 { "--hl" } else { "--ttl" }) {
                Some("-eq" | "") => Ordering::Equal,
                Some("-gt") => Ordering::Greater,
                Some("-lt") => Ordering::Less,
                _ => return Ok(false),
            };
            *v = Not { neg, v: num(&a.value(o)?, o)? };
        }
        Match::Tos(t) => match o {
            "--tos" => *t = Not { neg, v: tos(&a.value(o)?)? },
            _ => return Ok(false),
        },
        Match::Dscp(d) => match o {
            "--dscp" => *d = Not { neg, v: num(&a.value(o)?, o)? },
            "--dscp-class" => *d = Not { neg, v: dscp_class(&a.value(o)?)? },
            _ => return Ok(false),
        },
        Match::PktType(t) => match o {
            "--pkt-type" => {
                let v = match a.value(o)?.as_str() {
                    "unicast" | "host" => PktType::Unicast,
                    "broadcast" => PktType::Broadcast,
                    "multicast" => PktType::Multicast,
                    x => return Err(format!("Bad packet type '{x}'")),
                };
                *t = Not { neg, v };
            }
            _ => return Ok(false),
        },
        Match::AddrType { src, dst, limit_in, limit_out } => match o {
            "--src-type" => *src = n(neg, bits(&a.value(o)?, &ADDR_TYPES, "addrtype")? as u16),
            "--dst-type" => *dst = n(neg, bits(&a.value(o)?, &ADDR_TYPES, "addrtype")? as u16),
            "--limit-iface-in" => *limit_in = true,
            "--limit-iface-out" => *limit_out = true,
            _ => return Ok(false),
        },
        Match::Text { pattern, hex, algo, from, to, icase } => match o {
            "--string" => (*pattern, *hex) = (Not { neg, v: a.value(o)?.into_bytes() }, false),
            "--hex-string" => (*pattern, *hex) = (Not { neg, v: hex_string(&a.value(o)?)? }, true),
            "--algo" => {
                *algo = a.value(o)?;
                if !matches!(algo.as_str(), "bm" | "kmp") {
                    return Err(format!("string: 未知のアルゴリズム \"{algo}\" (bm か kmp)"));
                }
            }
            "--from" => *from = num(&a.value(o)?, o)?,
            "--to" => *to = num(&a.value(o)?, o)?,
            "--icase" => *icase = true,
            _ => return Ok(false),
        },
        Match::Time { start, stop, days, kerneltz } => match o {
            "--timestart" => *start = day_time(&a.value(o)?)?,
            "--timestop" => *stop = day_time(&a.value(o)?)?,
            "--weekdays" => {
                let v = a.value(o)?;
                let mut m = 0;
                for w in v.split(',') {
                    let i = match w.parse::<usize>() {
                        Ok(k @ 1..=7) => k - 1,
                        _ => DAYS
                            .iter()
                            .position(|d| w.len() >= 2 && d.to_lowercase().starts_with(&w.to_lowercase().chars().take(3).collect::<String>()))
                            .ok_or_else(|| format!("不正な曜日: {w}"))?,
                    };
                    m |= 1 << i;
                }
                *days = n(neg, m);
            }
            "--kerneltz" => *kerneltz = true,
            "--utc" => {}
            _ => return Ok(false),
        },
        Match::Owner { uid, gid } => {
            let who = |s: &str| if s == "root" { Ok((0, 0)) } else { range(s, o, u32::MAX) };
            match o {
                "--uid-owner" => *uid = n(neg, who(&a.value(o)?)?),
                "--gid-owner" => *gid = n(neg, who(&a.value(o)?)?),
                _ => return Ok(false),
            }
        }
        Match::StatRandom(_) | Match::StatNth { .. } => match o {
            "--mode" => match a.value(o)?.as_str() {
                "random" => *m = Match::StatRandom(Not { neg: false, v: -1.0 }),
                "nth" => *m = Match::StatNth { every: Not { neg: false, v: 0 }, packet: 0 },
                x => return Err(format!("Bad mode \"{x}\"")),
            },
            "--probability" => match m {
                Match::StatRandom(p) => {
                    let v = a.value(o)?;
                    let v = v.parse().ok().filter(|v| (0.0..=1.0).contains(v)).ok_or_else(|| format!("{o}: 0〜1 で指定してください"))?;
                    *p = Not { neg, v };
                }
                _ => return Err("--probability は --mode random で使います".into()),
            },
            "--every" | "--packet" => match m {
                Match::StatNth { every, packet } => {
                    let v = num(&a.value(o)?, o)?;
                    if o == "--every" {
                        *every = Not { neg, v };
                    } else {
                        *packet = v;
                    }
                }
                _ => return Err(format!("{o} は --mode nth で使います")),
            },
            _ => return Ok(false),
        },
        Match::Quota(q) => match o {
            "--quota" => *q = Not { neg, v: num(&a.value(o)?, o)? },
            _ => return Ok(false),
        },
        Match::ConnBytes { range: r, dir, mode } => match o {
            "--connbytes" => {
                let v = a.value(o)?;
                let (lo, hi) = v.split_once(':').unwrap_or((&v, ""));
                *r = Not { neg, v: (num(lo, o)?, if hi.is_empty() { u64::MAX } else { num(hi, o)? }) };
            }
            "--connbytes-dir" => {
                *dir = match a.value(o)?.as_str() {
                    "original" => Some(Dir::Original),
                    "reply" => Some(Dir::Reply),
                    "both" => None,
                    x => return Err(format!("Unknown --connbytes-dir `{x}'")),
                }
            }
            "--connbytes-mode" => {
                let v = a.value(o)?;
                *mode = ["packets", "bytes", "avgpkt"]
                    .iter()
                    .position(|x| *x == v)
                    .ok_or_else(|| format!("Unknown --connbytes-mode `{v}'"))? as u8;
            }
            _ => return Ok(false),
        },
        Match::TcpMss(x) => match o {
            "--mss" => *x = Not { neg, v: range(&a.value(o)?, o, 65535)? },
            _ => return Ok(false),
        },
        Match::RpFilter { loose, invert } => match o {
            "--loose" => *loose = true,
            "--invert" => *invert = true,
            "--validmark" | "--accept-local" => {}
            _ => return Ok(false),
        },
        Match::Set { set, nomatch, quiet, packets, bytes } => match o {
            "--match-set" => *set = Not { neg, v: SetRef::parse(a.value(o)?, &a.value(o)?)? },
            "--return-nomatch" => *nomatch = true,
            "--update-counters" | "--update-subcounters" => *quiet = neg,
            _ => {
                let Some((what, op)) = o.strip_prefix("--").and_then(|x| x.split_once('-')) else { return Ok(false) };
                let op = match op {
                    "eq" => Ordering::Equal,
                    "lt" => Ordering::Less,
                    "gt" => Ordering::Greater,
                    _ => return Ok(false),
                };
                let to = match what {
                    "packets" => packets,
                    "bytes" => bytes,
                    _ => return Ok(false),
                };
                *to = n(neg, (op, num(&a.value(o)?, o)?));
            }
        },
        Match::U32(u) => match o {
            "--u32" => *u = Not { neg, v: U32::parse(&a.value(o)?)? },
            _ => return Ok(false),
        },
        Match::Bpf(b) => match o {
            "--bytecode" => *b = Bpf::parse(&a.value(o)?)?,
            "--object-pinned" => return Err("bpf: --object-pinned (eBPF) は未対応です。--bytecode を使ってください".into()),
            _ => return Ok(false),
        },
        Match::Cgroup(c) => match o {
            "--cgroup" => *c = Not { neg, v: Cgroup::Class(num(&a.value(o)?, o)?) },
            "--path" => *c = Not { neg, v: Cgroup::Path(a.value(o)?) },
            _ => return Ok(false),
        },
        Match::Policy { inbound, none, options } => match o {
            "--dir" => {
                *inbound = match a.value(o)?.as_str() {
                    "in" => true,
                    "out" => false,
                    x => return Err(format!("policy match: invalid dir `{x}'")),
                };
                options.insert(0, "dir".into());
            }
            "--pol" => {
                *none = match a.value(o)?.as_str() {
                    "none" => true,
                    "ipsec" => false,
                    x => return Err(format!("policy match: invalid policy `{x}'")),
                };
                options.insert(0, "pol".into());
            }
            "--strict" | "--next" => options.push(o.into()),
            "--reqid" | "--spi" | "--proto" | "--mode" | "--tunnel-src" | "--tunnel-dst" => {
                options.push(format!("{}{o} {}", if neg { "! " } else { "" }, a.value(o)?));
            }
            _ => return Ok(false),
        },
        Match::Socket { transparent, nowildcard } => match o {
            "--transparent" => *transparent = true,
            "--nowildcard" => *nowildcard = true,
            "--restore-skmark" => return Err("socket: --restore-skmark は未対応です (仮想デバイスのソケットに mark はありません)".into()),
            _ => return Ok(false),
        },
        Match::PhysDev { pin, pout, is_in, is_out, bridged } => match o {
            "--physdev-in" => *pin = n(neg, IfName(a.value(o)?)),
            "--physdev-out" => *pout = n(neg, IfName(a.value(o)?)),
            "--physdev-is-in" => *is_in = Some(!neg),
            "--physdev-is-out" => *is_out = Some(!neg),
            "--physdev-is-bridged" => *bridged = Some(!neg),
            _ => return Ok(false),
        },
        Match::Helper(h) => match o {
            "--helper" => *h = Not { neg, v: a.value(o)? },
            _ => return Ok(false),
        },
        Match::Realm(r) => match o {
            "--realm" => *r = Not { neg, v: masked(&a.value(o)?)? },
            _ => return Ok(false),
        },
    }
    Ok(true)
}

/// A match given without an option it needs.
fn check_match(m: &mut Match) -> Result<()> {
    let bad = match m {
        Match::Multiport(_, l) => l.v.is_empty().then_some("multiport expects an option: --sports, --dports, --ports"),
        Match::Ct(c) if c.legacy => c.state.is_none().then_some("You must specify \"--state\""),
        Match::Ct(c) => (*c == CtMatch::default()).then_some("conntrack: At least one option is required"),
        Match::HashLimit { name, rate, .. } => {
            (name.is_empty() || rate.amount == 0).then_some("hashlimit: --hashlimit-upto/above と --hashlimit-name が必要です")
        }
        Match::Recent { name, seconds, hitcount, op, .. } => {
            if name.is_empty() {
                *name = "DEFAULT".into();
            }
            ((seconds.is_some() || hitcount.is_some()) && !matches!(op.v, RecentOp::Rcheck | RecentOp::Update))
                .then_some("recent: --seconds / --hitcount は --rcheck か --update と使います")
        }
        Match::ConnLimit { n, .. } => (*n == u32::MAX).then_some("connlimit: --connlimit-upto か --connlimit-above が必要です"),
        Match::IpRange { src, dst } => (src.is_none() && dst.is_none()).then_some("iprange match: You must specify `--src-range' or `--dst-range'"),
        Match::Mac(x) => (x.v == MacAddr::ZERO).then_some("mac: --mac-source が必要です"),
        Match::AddrType { src, dst, .. } => (src.is_none() && dst.is_none()).then_some("addrtype: --src-type か --dst-type が必要です"),
        Match::Text { pattern, algo, .. } => {
            (pattern.v.is_empty() || algo.is_empty()).then_some("STRING match: --string と --algo が必要です")
        }
        Match::Owner { uid, gid } => (uid.is_none() && gid.is_none()).then_some("owner: At least one of --uid-owner, --gid-owner is required"),
        Match::StatRandom(p) => (p.v < 0.0).then_some("statistic: --mode と --probability (または --every) が必要です"),
        Match::StatNth { every, packet } => {
            (every.v == 0 || *packet >= every.v).then_some("statistic: --every は 1 以上、--packet はそれ未満です")
        }
        Match::Set { set, .. } => set.v.name.is_empty().then_some("You must specify `--match-set' with proper arguments"),
        Match::U32(u) => (u.v.text == "0=0").then_some("u32: --u32 が必要です"),
        Match::Bpf(b) => (b.text == "1,6 0 0 0").then_some("bpf: --bytecode が必要です"),
        Match::Policy { options, .. } => {
            // (the two words only recorded that --dir and --pol were given)
            let given = options.iter().filter(|o| matches!(o.as_str(), "dir" | "pol")).count();
            options.retain(|o| !matches!(o.as_str(), "dir" | "pol"));
            (given < 2).then_some("policy match: --dir と --pol が必要です")
        }
        Match::PhysDev { pin, pout, is_in, is_out, bridged } => (pin.is_none() && pout.is_none() && is_in.is_none() && is_out.is_none() && bridged.is_none())
            .then_some("PHYSDEV: no physdev option specified"),
        Match::ConnBytes { mode, .. } => (*mode > 2).then_some("connbytes: --connbytes-mode が必要です"),
        _ => None,
    };
    bad.map_or(Ok(()), |b| Err(b.into()))
}

fn nat_spec(v: &str, v6: bool) -> Result<NatSpec> {
    // "[2001:db8::1]:80", "[a-b]:80" and "a-b" in IPv6
    let (ip, po) = if v6 {
        match v.strip_prefix('[').and_then(|r| r.split_once(']')) {
            Some((i, p)) => (i, p.strip_prefix(':')),
            None => (v, None),
        }
    } else {
        v.split_once(':').map_or((v, None), |(i, p)| (i, Some(p)))
    };
    Ok(NatSpec {
        ips: if ip.is_empty() { None } else { Some(ip_range(ip, v6)?) },
        ports: po.map(|p| port_range(p, '-')).transpose()?,
        random: false,
        persistent: false,
    })
}

fn new_target(name: &str, v6: bool) -> Target {
    let empty = NatSpec { ips: None, ports: None, random: false, persistent: false };
    match name {
        "ACCEPT" => Target::Accept,
        "DROP" => Target::Drop,
        "RETURN" => Target::Return,
        "REJECT" => Target::Reject(if v6 { RejectWith::Port6 } else { RejectWith::Port }),
        "LOG" => Target::Log { prefix: String::new(), level: 4, options: vec![] },
        "NFLOG" => Target::NfLog { prefix: String::new(), group: 0 },
        "NFQUEUE" | "QUEUE" => Target::NfQueue { num: 0, last: 0, bypass: false },
        "SNAT" => Target::Snat(empty),
        "DNAT" => Target::Dnat(empty),
        "MASQUERADE" => Target::Masquerade(empty),
        "REDIRECT" => Target::Redirect(empty),
        "NETMAP" => Target::Netmap(Net { addr: Ipv4Addr::UNSPECIFIED.into(), mask: 1 }),
        "MARK" => Target::Mark { value: 0, mask: 0 },
        "CONNMARK" => Target::ConnMarkSet { value: 0, mask: 0 },
        "TOS" => Target::Tos { value: 0, mask: 0 },
        "DSCP" => Target::Dscp(255),
        "TTL" if !v6 => Target::Ttl(false, Ordering::Equal, 0),
        "HL" if v6 => Target::Ttl(true, Ordering::Equal, 0),
        "TCPMSS" => Target::TcpMss(Some(0)),
        "CT" => Target::Ct(CtSpec::default()),
        "NOTRACK" => Target::NoTrack,
        "TEE" => Target::Tee { gateway: Ipv4Addr::UNSPECIFIED.into(), oif: None },
        "CLASSIFY" => Target::Classify(0, 0),
        "TPROXY" => Target::TProxy { port: 0, ip: None, value: 0, mask: 0 },
        "SET" => Target::Set { add: None, del: None, exist: false, timeout: None },
        "CHECKSUM" => Target::Checksum,
        "TRACE" => Target::Trace,
        chain => Target::Jump(chain.into()),
    }
}

fn target_option(t: &mut Target, o: &str, a: &mut Args, given: &mut bool) -> Result<bool> {
    match t {
        Target::Reject(r) => match o {
            "--reject-with" => {
                let v = a.value(o)?;
                let long = match v.as_str() {
                    "tcp-rst" => "tcp-reset".to_string(),
                    "no-route" | "adm-prohibited" | "addr-unreachable" | "port-unreachable" | "policy-fail" | "reject-route" if a.v6 => format!("icmp6-{v}"),
                    "addr-unreach" | "port-unreach" if a.v6 => format!("icmp6-{v}able"),
                    s if a.v6 => s.to_string(),
                    s if s.starts_with("icmp-") || s == "tcp-reset" => s.to_string(),
                    s => format!("icmp-{}", s.replace("unreach", "unreachable").replace("unreachableable", "unreachable")),
                };
                let all: &[_] = if a.v6 { &RejectWith::ALL6 } else { &RejectWith::ALL };
                *r = all.iter().find(|x| x.1 == long).ok_or_else(|| format!("unknown reject type \"{v}\""))?.0;
            }
            _ => return Ok(false),
        },
        Target::Log { prefix, level, options } => match o {
            "--log-prefix" => {
                *prefix = a.value(o)?;
                if prefix.len() > 29 {
                    return Err("Maximum prefix length 29 for --log-prefix".into());
                }
            }
            "--log-level" => {
                let v = a.value(o)?;
                let alias = match v.as_str() {
                    "error" => "err",
                    "warn" => "warning",
                    "panic" => "emerg",
                    x => x,
                };
                *level = match LEVELS.iter().position(|l| *l == alias) {
                    Some(i) => i as u8,
                    None => num::<u8>(&v, o).ok().filter(|l| *l < 8).ok_or_else(|| format!("log-level `{v}' unknown"))?,
                };
            }
            "--log-tcp-sequence" | "--log-tcp-options" | "--log-ip-options" | "--log-uid" | "--log-macdecode" => options.push(o.into()),
            _ => return Ok(false),
        },
        Target::NfLog { prefix, group } => match o {
            "--nflog-prefix" => *prefix = a.value(o)?,
            "--nflog-group" => *group = num(&a.value(o)?, o)?,
            "--nflog-range" | "--nflog-size" | "--nflog-threshold" => {
                a.value(o)?;
            }
            _ => return Ok(false),
        },
        Target::NfQueue { num: n, last, bypass } => match o {
            "--queue-num" => {
                *n = num(&a.value(o)?, o)?;
                *last = *n;
            }
            "--queue-balance" => {
                let v = a.value(o)?;
                let (x, y) = v.split_once(':').ok_or("NFQUEUE: --queue-balance は 開始:終了 で指定します")?;
                (*n, *last) = (num(x, o)?, num(y, o)?);
                if *n >= *last {
                    return Err("NFQUEUE: --queue-balance の範囲が不正です".into());
                }
            }
            "--queue-bypass" => *bypass = true,
            _ => return Ok(false),
        },
        Target::Snat(n) | Target::Dnat(n) | Target::Masquerade(n) | Target::Redirect(n) => match o {
            "--random" | "--random-fully" => n.random = true,
            _ => return nat_option(t, o, a, given),
        },
        Target::Netmap(n) => match o {
            "--to" => (*n, *given) = (net(&a.value(o)?, a.v6)?, true),
            _ => return Ok(false),
        },
        Target::Mark { value, mask } => {
            let v = match o {
                "--set-mark" | "--set-xmark" | "--or-mark" | "--and-mark" | "--xor-mark" => a.value(o)?,
                _ => return Ok(false),
            };
            (*value, *mask) = set_mark(o, &v)?;
            *given = true;
        }
        Target::ConnMarkSet { .. } | Target::ConnMarkSave { .. } | Target::ConnMarkRestore { .. } => match o {
            "--set-mark" | "--set-xmark" | "--or-mark" | "--and-mark" | "--xor-mark" => {
                let (value, mask) = set_mark(o, &a.value(o)?)?;
                (*t, *given) = (Target::ConnMarkSet { value, mask }, true);
            }
            "--save-mark" => (*t, *given) = (Target::ConnMarkSave { nf: u32::MAX, ct: u32::MAX }, true),
            "--restore-mark" => (*t, *given) = (Target::ConnMarkRestore { nf: u32::MAX, ct: u32::MAX }, true),
            "--nfmask" | "--ctmask" | "--mask" => {
                let m = num(&a.value(o)?, o)?;
                let (Target::ConnMarkSave { nf, ct } | Target::ConnMarkRestore { nf, ct }) = t else {
                    return Err(format!("CONNMARK: {o} は --save-mark か --restore-mark の後に指定します"));
                };
                if o != "--ctmask" {
                    *nf = m;
                }
                if o != "--nfmask" {
                    *ct = m;
                }
            }
            _ => return Ok(false),
        },
        Target::Tos { value, mask } => match o {
            "--set-tos" => ((*value, *mask), *given) = (tos(&a.value(o)?)?, true),
            "--or-tos" => {
                let v = num(&a.value(o)?, o)?;
                (*value, *mask, *given) = (v, v, true);
            }
            _ => return Ok(false),
        },
        Target::Dscp(d) => match o {
            "--set-dscp" => *d = num::<u8>(&a.value(o)?, o)?.min(63),
            "--set-dscp-class" => *d = dscp_class(&a.value(o)?)?,
            _ => return Ok(false),
        },
        Target::Ttl(v6, op, n) => {
            *op = match o.strip_prefix(if *v6 { "--hl-" } else { "--ttl-" }) {
                Some("set") => Ordering::Equal,
                Some("dec") => Ordering::Less,
                Some("inc") => Ordering::Greater,
                _ => return Ok(false),
            };
            (*n, *given) = (num(&a.value(o)?, o)?, true);
        }
        Target::TcpMss(m) => match o {
            "--set-mss" => (*m, *given) = (Some(num(&a.value(o)?, o)?), true),
            "--clamp-mss-to-pmtu" => (*m, *given) = (None, true),
            _ => return Ok(false),
        },
        Target::Ct(c) => {
            match o {
                "--notrack" => c.notrack = true,
                "--helper" => {
                    let h = a.value(o)?;
                    if helper_proto(&h).is_none() {
                        return Err(format!("CT: No such helper \"{h}\" (使えるのは ftp / tftp / irc)"));
                    }
                    c.helper = Some(h);
                }
                "--zone" | "--zone-orig" | "--zone-reply" => {
                    let v = a.value(o)?;
                    let id = if v == "mark" { None } else { Some(num(&v, o)?) };
                    let only = match o {
                        "--zone-orig" => Some(Dir::Original),
                        "--zone-reply" => Some(Dir::Reply),
                        _ => None,
                    };
                    c.zone = Some(Zone { id, only });
                }
                "--timeout" => c.timeout = Some(a.value(o)?),
                "--ctevents" => c.events = Some(a.value(o)?),
                "--expevents" => c.expevents = Some(a.value(o)?),
                _ => return Ok(false),
            }
            *given = true;
        }
        Target::Tee { gateway, oif } => match o {
            "--gateway" => (*gateway, *given) = (address(&a.value(o)?, a.v6)?, true),
            "--oif" => *oif = Some(a.value(o)?),
            _ => return Ok(false),
        },
        Target::Classify(x, y) => match o {
            "--set-class" => {
                let v = a.value(o)?;
                let hex = |s: &str| u16::from_str_radix(s, 16).map_err(|_| format!("Bad class value `{v}' (major:minor、16進)"));
                let (m, n) = v.split_once(':').ok_or_else(|| format!("Bad class value `{v}' (major:minor、16進)"))?;
                (*x, *y, *given) = (hex(m)?, hex(n)?, true);
            }
            _ => return Ok(false),
        },
        Target::TProxy { port: p, ip, value, mask } => match o {
            "--on-port" => (*p, *given) = (port(&a.value(o)?)?, true),
            "--on-ip" => *ip = Some(address(&a.value(o)?, a.v6)?),
            "--tproxy-mark" => {
                let (v, m) = masked(&a.value(o)?)?;
                (*value, *mask) = (v & m, m);
            }
            _ => return Ok(false),
        },
        Target::Set { add, del, exist, timeout } => match o {
            "--add-set" => (*add, *given) = (Some(SetRef::parse(a.value(o)?, &a.value(o)?)?), true),
            "--del-set" => (*del, *given) = (Some(SetRef::parse(a.value(o)?, &a.value(o)?)?), true),
            "--exist" => *exist = true,
            "--timeout" => *timeout = Some(num(&a.value(o)?, o)?),
            "--map-set" => return Err("SET: --map-set (skbinfo) は未対応です".into()),
            _ => return Ok(false),
        },
        Target::Checksum => match o {
            "--checksum-fill" => *given = true,
            _ => return Ok(false),
        },
        _ => return Ok(false),
    }
    Ok(true)
}

fn nat_option(t: &mut Target, o: &str, a: &mut Args, given: &mut bool) -> Result<bool> {
    let to = match t {
        Target::Snat(_) => "--to-source",
        Target::Dnat(_) => "--to-destination",
        _ => "--to-ports",
    };
    let (Target::Snat(n) | Target::Dnat(n) | Target::Masquerade(n) | Target::Redirect(n)) = t else { return Ok(false) };
    if o == "--persistent" && to != "--to-ports" {
        n.persistent = true;
        return Ok(true);
    }
    if o != to && !(o == "--to" || (o == "--to-port" && to == "--to-ports")) {
        return Ok(false);
    }
    let v = a.value(o)?;
    if *given {
        return Err(format!("{}: Multiple {to} not supported", t.name()));
    }
    *given = true;
    if to == "--to-ports" {
        n.ports = Some(port_range(&v, '-')?);
    } else {
        *n = NatSpec { random: n.random, persistent: n.persistent, ..nat_spec(&v, a.v6)? };
    }
    Ok(true)
}

/// (value, mask) of `--set-xmark`: mark = (mark & !mask) ^ value.
fn set_mark(o: &str, v: &str) -> Result<(u32, u32)> {
    let (value, mask) = masked(v)?;
    Ok(match o {
        "--set-mark" => (value, value | mask),
        "--or-mark" => (value, value),
        "--and-mark" => (0, !value),
        "--xor-mark" => (value, 0),
        _ => (value, mask),
    })
}

struct Cmd {
    op: char,
    chain: Option<String>,
    num: Option<usize>,
    arg: Option<String>,
}

#[derive(Default)]
struct View {
    numeric: bool,
    verbose: bool,
    exact: bool,
    lines: bool,
}

struct Parsed {
    table: String,
    cmd: Option<Cmd>,
    view: View,
    /// One rule per combination of `-s a,b -d c,d`.
    rules: Vec<RuleSpec>,
    counters: (u64, u64),
}

fn long_command(s: &str) -> Option<char> {
    Some(match s {
        "-A" | "--append" => 'A',
        "-I" | "--insert" => 'I',
        "-D" | "--delete" => 'D',
        "-R" | "--replace" => 'R',
        "-C" | "--check" => 'C',
        "-L" | "--list" => 'L',
        "-S" | "--list-rules" => 'S',
        "-F" | "--flush" => 'F',
        "-Z" | "--zero" => 'Z',
        "-N" | "--new-chain" => 'N',
        "-X" | "--delete-chain" => 'X',
        "-P" | "--policy" => 'P',
        "-E" | "--rename-chain" => 'E',
        _ => return None,
    })
}

fn parse_args(words: Vec<String>, table: &str, v6: bool) -> Result<Parsed> {
    // "-nvL" → "-n -v -L", "--dport=80" → "--dport 80"
    let mut v = Vec::new();
    for w in words {
        let b = w.as_bytes();
        let single = b.len() > 2 && b[0] == b'-' && b[1] != b'-' && w[1..].chars().all(|c| "nvxLSFZw".contains(c));
        if single {
            // the command last, because a chain name may follow it
            let mut flags: Vec<char> = w[1..].chars().collect();
            flags.sort_by_key(|c| c.is_ascii_uppercase());
            v.extend(flags.into_iter().map(|c| format!("-{c}")));
        } else if let Some((o, x)) = w.split_once('=').filter(|(o, _)| o.starts_with("--")) {
            v.extend([o.to_string(), x.to_string()]);
        } else {
            v.push(w);
        }
    }
    let mut a = Args { v, i: 0, v6 };
    let mut out = Parsed { table: table.into(), cmd: None, view: View::default(), rules: vec![], counters: (0, 0) };
    let mut r = RuleSpec::default();
    let (mut srcs, mut dsts) = (vec![], vec![]);
    let (mut neg, mut given) = (false, false);
    let mut in_target = false;
    while let Some(o) = a.next() {
        if o == "!" {
            if std::mem::replace(&mut neg, true) {
                return Err("Multiple `!' flags not allowed".into());
            }
            continue;
        }
        // the old spelling "--dport ! 80"
        if a.peek() == Some("!") && o.starts_with('-') && !neg {
            a.i += 1;
            neg = true;
        }
        let was_neg = std::mem::take(&mut neg);
        let no_neg = |what: &str| if was_neg { Err(format!("unexpected ! flag before {what}")) } else { Ok(()) };
        if let Some(op) = long_command(&o) {
            no_neg(&o)?;
            if let Some(c) = &out.cmd {
                // -L -Z: list, then zero
                if !matches!((c.op, op), ('L' | 'S' | 'Z', 'Z' | 'L')) {
                    return Err(format!("Cannot use -{op} with -{}", c.op));
                }
            }
            let mut c = Cmd { op, chain: None, num: None, arg: None };
            match op {
                'A' | 'C' | 'N' => c.chain = Some(a.value(&o)?),
                'I' => {
                    c.chain = Some(a.value(&o)?);
                    c.num = Some(1);
                    if let Some(n) = a.peek().and_then(|s| s.parse().ok()) {
                        a.i += 1;
                        c.num = Some(n);
                    }
                }
                'D' => {
                    c.chain = Some(a.value(&o)?);
                    c.num = a.peek().and_then(|s| s.parse().ok());
                    a.i += usize::from(c.num.is_some());
                }
                'R' => {
                    c.chain = Some(a.value(&o)?);
                    c.num = Some(a.value(&o)?.parse().map_err(|_| "-R requires a chain and a rule number".to_string())?);
                }
                'P' | 'E' => {
                    c.chain = Some(a.value(&o)?);
                    c.arg = Some(a.value(&o)?);
                }
                _ => {
                    c.chain = a.optional();
                    if c.chain.is_some() {
                        c.num = a.peek().and_then(|s| s.parse().ok());
                        a.i += usize::from(c.num.is_some());
                    }
                }
            }
            out.cmd = Some(c);
            continue;
        }
        let multi = |v: String| -> Result<Vec<Option<Not<Net>>>> {
            let l: Vec<_> = v.split(',').map(|s| net(s, v6).map(|v| Some(Not { neg: was_neg, v }))).collect::<Result<_>>()?;
            if was_neg && l.len() > 1 {
                return Err("! not allowed with multiple source or destination IP addresses".into());
            }
            Ok(l)
        };
        let ifname = |v: String| -> Result<Option<Not<IfName>>> {
            if v.len() > 15 {
                return Err(format!("interface name `{v}' must be shorter than 16 characters"));
            }
            Ok(Some(Not { neg: was_neg, v: IfName(v) }))
        };
        match o.as_str() {
            "-t" | "--table" => out.table = a.value(&o)?,
            "-s" | "--source" | "--src" => srcs = multi(a.value(&o)?)?,
            "-d" | "--destination" | "--dst" => dsts = multi(a.value(&o)?)?,
            "-i" | "--in-interface" => r.iif = ifname(a.value(&o)?)?,
            "-o" | "--out-interface" => r.oif = ifname(a.value(&o)?)?,
            "-p" | "--protocol" | "--proto" => {
                let p = proto(&a.value(&o)?)?;
                if p == 0 && was_neg {
                    return Err("rule would never match protocol".into());
                }
                if p == if v6 { 1 } else { 58 } {
                    return Err(format!("-p {}: {} では使えません ({} を使ってください)", proto_arg(p), if v6 { "ip6tables" } else { "iptables" }, if v6 { "-p icmpv6" } else { "-p icmp" }));
                }
                r.proto = (p != 0).then_some(Not { neg: was_neg, v: p });
            }
            "-f" | "--fragment" if !v6 => r.frag = Some(was_neg),
            "-m" | "--match" => {
                let name = a.value(&o)?;
                let m = new_match(&name, v6)?;
                if let Match::Tcp { .. } | Match::Udp { .. } | Match::Icmp(..) = m {
                    let p = proto(&name)?;
                    if r.proto.is_none_or(|x| x.neg || x.v != p) {
                        return Err(format!("{name} match requires -p {name}"));
                    }
                }
                r.matches.push(m);
                in_target = false;
            }
            "-j" | "--jump" | "-g" | "--goto" => {
                no_neg(&o)?;
                if r.target != Target::None {
                    return Err("multiple -j flags not allowed".into());
                }
                let name = a.value(&o)?;
                r.target = if o.contains('g') { Target::Goto(name) } else { new_target(&name, v6) };
                in_target = true;
            }
            "-c" | "--set-counters" => {
                out.counters = (num(&a.value(&o)?, &o)?, num(&a.value(&o)?, &o)?);
            }
            "-n" | "--numeric" => out.view.numeric = true,
            "-v" | "--verbose" => out.view.verbose = true,
            "-x" | "--exact" => out.view.exact = true,
            "--line-numbers" | "--line-number" | "--lines" => out.view.lines = true,
            "-w" | "--wait" => {
                if a.peek().is_some_and(|s| s.parse::<u32>().is_ok()) {
                    a.i += 1;
                }
            }
            "-4" | "--ipv4" if v6 => return Err("ip6tables で -4 は使えません".into()),
            "-6" | "--ipv6" if !v6 => return Err("iptables で -6 は使えません (ip6tables を使ってください)".into()),
            "-4" | "--ipv4" | "-6" | "--ipv6" | "-h" | "--help" => {}
            _ => {
                if in_target && target_option(&mut r.target, &o, &mut a, &mut given)? {
                    no_neg(&o)?;
                    continue;
                }
                let at = a.i;
                let mut hit = false;
                for m in r.matches.iter_mut().rev() {
                    if match_option(m, &o, was_neg, &mut a)? {
                        hit = true;
                        break;
                    }
                    a.i = at;
                }
                // "-p tcp --dport 80" loads the protocol's match by itself
                let implicit = r.proto.filter(|p| !p.neg).and_then(|p| match p.v {
                    6 => Some("tcp"),
                    17 => Some("udp"),
                    1 => Some("icmp"),
                    PROTO_ICMPV6 => Some("icmp6"),
                    _ => None,
                });
                if let (false, Some(name)) = (hit, implicit) {
                    if !r.matches.iter().any(|m| m.module() == name) {
                        let mut m = new_match(name, v6)?;
                        if match_option(&mut m, &o, was_neg, &mut a)? {
                            r.matches.push(m);
                            hit = true;
                        }
                    }
                }
                if !hit {
                    if !o.starts_with('-') {
                        return Err(format!("Bad argument `{o}'"));
                    }
                    let hint = if o.contains("port") { " (-p tcp か -p udp を先に指定してください)" } else { "" };
                    return Err(format!("unknown option \"{o}\"{hint}"));
                }
            }
        }
    }
    if neg {
        return Err("`!' の後に条件がありません".into());
    }
    for m in &mut r.matches {
        check_match(m)?;
    }
    check_target(&r, given)?;
    if srcs.is_empty() {
        srcs.push(None);
    }
    if dsts.is_empty() {
        dsts.push(None);
    }
    let any = |n: &Option<Not<Net>>| n.filter(|n| n.neg || n.v.mask != 0);
    for s in &srcs {
        for d in &dsts {
            out.rules.push(RuleSpec { src: any(s), dst: any(d), ..r.clone() });
        }
    }
    Ok(out)
}

fn check_target(r: &RuleSpec, given: bool) -> Result<()> {
    if r.matches.iter().any(|m| matches!(m, Match::Icmp(..))) && !r.proto.is_some_and(|p| is_icmp(p.v)) {
        return Err("icmp のマッチには -p icmp / -p icmpv6 が必要です".into());
    }
    let is = |p: &[u8]| r.proto.is_some_and(|x| !x.neg && p.contains(&x.v));
    if r.matches.iter().any(|m| matches!(m, Match::Multiport(..))) && !is(&[6, 17, 132]) {
        return Err("multiport needs `-p tcp', `-p udp', `-p udplite', `-p sctp' or `-p dccp'".into());
    }
    let bad = match &r.target {
        Target::Reject(RejectWith::TcpReset) if !is(&[6]) => "REJECT: tcp-reset には -p tcp が必要です",
        Target::Snat(_) if !given => "SNAT: option \"--to-source\" must be specified",
        Target::Dnat(_) if !given => "DNAT: option \"--to-destination\" must be specified",
        Target::Netmap(_) if !given => "NETMAP: option \"--to\" must be specified",
        Target::Snat(n) | Target::Dnat(n) | Target::Masquerade(n) | Target::Redirect(n) if n.ports.is_some() && !is(&[6, 17, 132]) => {
            "Need TCP, UDP, SCTP or DCCP with port specification"
        }
        Target::Tee { .. } if !given => "TEE: --gateway が必要です",
        Target::Classify(..) if !given => "CLASSIFY: Parameter --set-class is required",
        Target::TProxy { .. } if !given => "TPROXY target: Parameter --on-port is required",
        Target::TProxy { .. } if !is(&[6, 17]) => "TPROXY: -p tcp か -p udp が必要です",
        Target::Set { .. } if !given => "SET: --add-set か --del-set が必要です",
        Target::Checksum if !given => "CHECKSUM: --checksum-fill が必要です",
        Target::Ct(CtSpec { helper: Some(h), .. }) if !is(&[helper_proto(h).unwrap_or(0)]) => {
            "CT: ヘルパーには対応するプロトコルの指定が必要です (ftp / irc は -p tcp、tftp は -p udp)"
        }
        Target::Mark { .. } | Target::ConnMarkSet { .. } | Target::Tos { .. } | Target::Ttl(..) if !given => {
            "ターゲットのオプションが必要です (--set-mark / --set-tos / --ttl-set など)"
        }
        Target::Dscp(255) => "DSCP target: Parameter --set-dscp is required",
        Target::TcpMss(_) if !given => "TCPMSS target: At least one parameter is required",
        Target::TcpMss(_)
            if !is(&[6])
                || !r.matches.iter().any(|m| matches!(m, Match::Tcp { flags: Some(f), .. } if !f.neg && f.v.0 & 2 != 0 && f.v.1 & 2 != 0)) =>
        {
            "TCPMSS target: Only works on TCP SYN packets (-p tcp --tcp-flags SYN,RST SYN が必要)"
        }
        Target::Ct(_) if !given => "CT: --notrack / --helper / --zone / --timeout のどれかが必要です",
        _ => return Ok(()),
    };
    Err(bad.into())
}

const NO_CHAIN: &str = "No chain/target/match by that name.";

/// Checks that need to know where the rule goes.
fn check_place(t: &Table, chain: &str, r: &RuleSpec) -> Result<()> {
    let hook = Hook::ALL.into_iter().find(|h| h.name() == chain && h.tables().contains(&t.name));
    if let Some(h) = hook {
        if r.iif.is_some() && matches!(h, Hook::Output | Hook::Postrouting) {
            return Err(format!("Can't use -i with {chain}"));
        }
        if r.oif.is_some() && matches!(h, Hook::Input | Hook::Prerouting) {
            return Err(format!("Can't use -o with {chain}"));
        }
    }
    let in_hooks = |hs: &[Hook]| hook.is_none_or(|h| hs.contains(&h));
    let only = |tables: &[&str], hs: &[Hook]| {
        if tables.contains(&t.name) && in_hooks(hs) {
            return Ok(());
        }
        let hs: Vec<_> = hs.iter().filter(|h| tables.iter().any(|t| h.tables().contains(t))).map(|h| h.name()).collect();
        Err(format!(
            "Invalid argument: {} は {} テーブルの {} でだけ使えます",
            r.target.name(),
            tables.join("/"),
            hs.join(", ")
        ))
    };
    use Hook::*;
    match &r.target {
        Target::Jump(c) | Target::Goto(c) => {
            let Some(x) = t.chain(c) else {
                return Err(format!("Couldn't load target `{c}':No such file or directory"));
            };
            if x.policy.is_some() {
                return Err(format!("Invalid argument: 組み込みチェイン {c} にはジャンプできません"));
            }
            if c == chain || reaches(t, c, chain, 0) {
                return Err("Too many levels of symbolic links: チェインのジャンプが循環しています".into());
            }
        }
        Target::Drop if t.name == "nat" => {
            return Err("The \"nat\" table is not intended for filtering, the use of DROP is therefore inhibited.".into());
        }
        Target::Reject(_) => only(&["filter"], &[Input, Forward, Output])?,
        Target::Snat(_) => only(&["nat"], &[Postrouting, Input])?,
        Target::Dnat(_) | Target::Redirect(_) => only(&["nat"], &[Prerouting, Output])?,
        Target::Netmap(_) => only(&["nat"], &Hook::ALL)?,
        Target::Masquerade(_) => only(&["nat"], &[Postrouting])?,
        Target::Tos { .. } | Target::Ttl(..) | Target::Dscp(_) => only(&["mangle"], &Hook::ALL)?,
        Target::TcpMss(None) => only(&["mangle", "filter"], &[Forward, Output, Postrouting])?,
        Target::NoTrack | Target::Ct(_) | Target::Trace => only(&["raw"], &[Prerouting, Output])?,
        Target::TProxy { .. } => only(&["mangle"], &[Prerouting])?,
        Target::Classify(..) => only(&["mangle"], &[Forward, Output, Postrouting])?,
        Target::Checksum => only(&["mangle"], &Hook::ALL)?,
        _ => {}
    }
    if r.matches.iter().any(|m| matches!(m, Match::Owner { .. })) && !in_hooks(&[Output, Postrouting]) {
        return Err("Invalid argument: owner は OUTPUT か POSTROUTING でだけ使えます".into());
    }
    if r.matches.iter().any(|m| matches!(m, Match::Mac(_))) && !in_hooks(&[Prerouting, Input, Forward]) {
        return Err("Invalid argument: mac は PREROUTING, INPUT, FORWARD でだけ使えます".into());
    }
    if r.matches.iter().any(|m| matches!(m, Match::Socket { .. })) && !(t.name == "mangle" && in_hooks(&[Prerouting, Input])) {
        return Err("Invalid argument: socket は mangle の PREROUTING / INPUT でだけ使えます".into());
    }
    if r.matches.iter().any(|m| matches!(m, Match::Cgroup(_))) && !in_hooks(&[Input, Output, Postrouting]) {
        return Err("Invalid argument: cgroup は INPUT, OUTPUT, POSTROUTING でだけ使えます".into());
    }
    if r.matches.iter().any(|m| matches!(m, Match::Realm(_))) && in_hooks(&[Prerouting]) && chain == "PREROUTING" {
        return Err("Invalid argument: realm は PREROUTING では使えません".into());
    }
    for m in &r.matches {
        let Match::Policy { inbound, .. } = m else { continue };
        if !*inbound && matches!(hook, Some(Prerouting | Input)) {
            return Err("policy match: output policy not valid in PREROUTING and INPUT".into());
        }
        if *inbound && matches!(hook, Some(Postrouting | Output)) {
            return Err("policy match: input policy not valid in POSTROUTING and OUTPUT".into());
        }
    }
    if r.matches.iter().any(|m| matches!(m, Match::RpFilter { .. })) && !(t.name == "raw" || t.name == "mangle") | !in_hooks(&[Prerouting]) {
        return Err("Invalid argument: rpfilter は raw / mangle の PREROUTING でだけ使えます".into());
    }
    Ok(())
}

fn reaches(t: &Table, from: &str, to: &str, depth: usize) -> bool {
    depth > 64
        || t.chain(from)
            .into_iter()
            .flat_map(|c| &c.rules)
            .filter_map(|r| r.spec.target.chain())
            .any(|c| c == to || reaches(t, c, to, depth + 1))
}

/// Run `iptables` (or `ip6tables`, by the rule set's family) with these arguments. Nothing changes when it fails.
pub fn iptables(nf: &mut Netfilter, words: Vec<String>) -> Result<String> {
    let help = words.is_empty() || words.iter().any(|w| matches!(w.as_str(), "-h" | "--help"));
    if help {
        return Ok(USAGE.into());
    }
    let name = if nf.v6 { "ip6tables" } else { "iptables" };
    if words.iter().any(|w| matches!(w.as_str(), "-V" | "--version")) {
        return Ok(format!("{name} v1.8 (yy-network netfilter エミュレーション)"));
    }
    let p = parse_args(words, "filter", nf.v6).map_err(|e| format!("{name}: {e}"))?;
    apply(nf, p).map_err(|e| format!("{name}: {e}"))
}

fn apply(nf: &mut Netfilter, p: Parsed) -> Result<String> {
    let v6 = nf.v6;
    let Some(t) = nf.table_mut(&p.table) else {
        return Err(format!("can't initialize iptables table `{}': Table does not exist", p.table));
    };
    let Some(cmd) = p.cmd else { return Err("no command specified (-A, -L など)".into()) };
    let chain = cmd.chain.clone().unwrap_or_default();
    if !matches!(cmd.op, 'N') && cmd.chain.is_some() && t.chain(&chain).is_none() {
        return Err(NO_CHAIN.into());
    }
    let no_rule = p.rules.len() == 1 && p.rules[0] == RuleSpec::default();
    if matches!(cmd.op, 'L' | 'S' | 'F' | 'Z' | 'N' | 'X' | 'P' | 'E') && !no_rule {
        return Err(format!("-{} にルールの条件は指定できません", cmd.op));
    }
    let counted = |spec: &RuleSpec| Rule { pkts: p.counters.0, bytes: p.counters.1, ..Rule::from(spec.clone()) };
    match cmd.op {
        'A' | 'I' | 'R' => {
            for r in &p.rules {
                check_place(t, &chain, r)?;
            }
            let rules = &mut t.chain_mut(&chain).unwrap().rules;
            match (cmd.op, cmd.num) {
                ('A', _) => rules.extend(p.rules.iter().map(counted)),
                ('I', Some(n)) => {
                    if n == 0 || n > rules.len() + 1 {
                        return Err("Index of insertion too big.".into());
                    }
                    for r in p.rules.iter().rev() {
                        rules.insert(n - 1, counted(r));
                    }
                }
                (_, n) => {
                    let n = n.unwrap_or(0);
                    if p.rules.len() > 1 {
                        return Err("Replacing with multiple source or destination addresses not allowed".into());
                    }
                    if n == 0 || n > rules.len() {
                        return Err("Index of replacement too big.".into());
                    }
                    rules[n - 1] = counted(&p.rules[0]);
                }
            }
        }
        'D' | 'C' => {
            let c = t.chain_mut(&chain).unwrap();
            if let Some(n) = cmd.num {
                if n == 0 || n > c.rules.len() {
                    return Err("Index of deletion too big.".into());
                }
                c.rules.remove(n - 1);
                return Ok(String::new());
            }
            for r in &p.rules {
                let at = c.rules.iter().position(|x| x.spec == *r).ok_or("Bad rule (does a matching rule exist in that chain?).")?;
                if cmd.op == 'D' {
                    c.rules.remove(at);
                }
            }
        }
        'F' | 'Z' => {
            for c in t.chains.iter_mut().filter(|c| cmd.chain.as_ref().is_none_or(|n| *n == c.name)) {
                match (cmd.op, cmd.num) {
                    ('F', _) => c.rules.clear(),
                    (_, Some(n)) => {
                        let r = c.rules.get_mut(n.wrapping_sub(1)).ok_or("Index of counter too big.")?;
                        (r.pkts, r.bytes) = (0, 0);
                    }
                    _ => c.zero(),
                }
            }
        }
        'N' => {
            new_chain(t, &chain, v6)?;
        }
        'X' => {
            let doomed: Vec<String> = match &cmd.chain {
                Some(c) => vec![c.clone()],
                None => t.chains.iter().filter(|c| c.policy.is_none()).map(|c| c.name.clone()).collect(),
            };
            for c in &doomed {
                let x = t.chain(c).unwrap();
                if x.policy.is_some() {
                    return Err("Invalid argument: 組み込みチェインは削除できません".into());
                }
                if !x.rules.is_empty() {
                    return Err(format!("Directory not empty: {c} にルールが残っています (-F {c})"));
                }
                if t.references(c) > 0 {
                    return Err(format!("Too many links: {c} は他のルールから参照されています"));
                }
            }
            t.chains.retain(|c| !doomed.contains(&c.name));
        }
        'P' => {
            let c = t.chain_mut(&chain).unwrap();
            if c.policy.is_none() {
                return Err("Bad built-in chain name: ポリシーは組み込みチェインにだけ設定できます".into());
            }
            let accept = match cmd.arg.as_deref() {
                Some("ACCEPT") => true,
                Some("DROP") => false,
                _ => return Err("Bad policy name. Run `dmesg' for more information. (ACCEPT か DROP)".into()),
            };
            if p.table == "nat" && !accept {
                return Err("The \"nat\" table is not intended for filtering, the use of DROP is therefore inhibited.".into());
            }
            c.policy = Some(accept);
        }
        'E' => {
            let new = cmd.arg.unwrap_or_default();
            if t.chain(&chain).is_some_and(|c| c.policy.is_some()) {
                return Err("Invalid argument: 組み込みチェインの名前は変更できません".into());
            }
            check_chain_name(t, &new, v6)?;
            for c in &mut t.chains {
                if c.name == chain {
                    c.name = new.clone();
                }
                for r in &mut c.rules {
                    if let Target::Jump(x) | Target::Goto(x) = &mut r.spec.target {
                        if *x == chain {
                            *x = new.clone();
                        }
                    }
                }
            }
        }
        'S' => {
            let mut s = String::new();
            let pick = |c: &&Chain| cmd.chain.as_ref().is_none_or(|n| *n == c.name);
            for c in t.chains.iter().filter(pick) {
                s.push_str(&match c.policy {
                    Some(a) => format!("-P {} {}\n", c.name, if a { "ACCEPT" } else { "DROP" }),
                    None => format!("-N {}\n", c.name),
                });
            }
            for c in t.chains.iter().filter(pick) {
                for (_, r) in c.rules.iter().enumerate().filter(|(i, _)| cmd.num.is_none_or(|n| n == i + 1)) {
                    let c2 = if p.view.verbose { format!(" -c {} {}", r.pkts, r.bytes) } else { String::new() };
                    s.push_str(&format!("-A {}{}{c2}\n", c.name, r.spec.args()));
                }
            }
            return Ok(s);
        }
        _ => {
            let s = list(t, cmd.chain.as_deref(), cmd.num, &p.view, v6);
            return Ok(s);
        }
    }
    Ok(String::new())
}

fn check_chain_name(t: &Table, n: &str, v6: bool) -> Result<()> {
    if t.chain(n).is_some() {
        return Err("Chain already exists.".into());
    }
    if n.is_empty() || n.len() > 28 || n.starts_with(['-', '!']) || n.contains(char::is_whitespace) {
        return Err(format!("chain name `{n}' is invalid (28文字以内)"));
    }
    if !matches!(new_target(n, v6), Target::Jump(_)) {
        return Err(format!("chain name `{n}' はターゲット名と衝突しています"));
    }
    Ok(())
}

fn new_chain(t: &mut Table, n: &str, v6: bool) -> Result<()> {
    check_chain_name(t, n, v6)?;
    t.chains.push(Chain { name: n.into(), policy: None, pkts: 0, bytes: 0, rules: vec![] });
    Ok(())
}

fn human(n: u64, exact: bool) -> String {
    if exact || n < 100_000 {
        return n.to_string();
    }
    for (d, u) in [(1_000, 'K'), (1_000_000, 'M'), (1_000_000_000, 'G')] {
        if n / d < 10_000 {
            return format!("{}{u}", n / d);
        }
    }
    format!("{}T", n / 1_000_000_000_000)
}

fn list(t: &Table, only: Option<&str>, num: Option<usize>, v: &View, v6: bool) -> String {
    let mut s = String::new();
    for c in t.chains.iter().filter(|c| only.is_none_or(|n| n == c.name)) {
        if !s.is_empty() {
            s.push('\n');
        }
        let head = match c.policy {
            Some(a) if v.verbose => format!(
                "policy {} {} packets, {} bytes",
                if a { "ACCEPT" } else { "DROP" },
                human(c.pkts, v.exact),
                human(c.bytes, v.exact)
            ),
            Some(a) => format!("policy {}", if a { "ACCEPT" } else { "DROP" }),
            None => format!("{} references", t.references(&c.name)),
        };
        s.push_str(&format!("Chain {} ({head})\n", c.name));
        if v.lines {
            s.push_str("num  ");
        }
        if v.verbose {
            s.push_str(" pkts bytes target     prot opt in     out     source               destination\n");
        } else {
            s.push_str("target     prot opt source               destination\n");
        }
        for (i, r) in c.rules.iter().enumerate().filter(|(i, _)| num.is_none_or(|n| n == i + 1)) {
            let sp = &r.spec;
            if v.lines {
                s.push_str(&format!("{:<4} ", i + 1));
            }
            if v.verbose {
                s.push_str(&format!("{:>5} {:>5} ", human(r.pkts, v.exact), human(r.bytes, v.exact)));
            }
            let addr = |n: &Option<Not<Net>>| match n {
                None if v.numeric => if v6 { "::/0" } else { "0.0.0.0/0" }.to_string(),
                None => "anywhere".to_string(),
                Some(n) => {
                    let t = if n.v.is_host() { n.v.addr.to_string() } else { n.v.to_string() };
                    format!("{}{t}", if n.neg { "!" } else { "" })
                }
            };
            let iface = |n: &Option<Not<IfName>>| match n {
                None if v.numeric => "*".to_string(),
                None => "any".to_string(),
                Some(n) => format!("{}{}", if n.neg { "!" } else { "" }, n.v.0),
            };
            let prot = match sp.proto {
                None => "all".to_string(),
                Some(n) => format!("{}{}", if n.neg { "!" } else { "" }, proto_arg(n.v)),
            };
            let opt = match sp.frag {
                None => "--",
                Some(false) => "-f",
                Some(true) => "!f",
            };
            s.push_str(&format!("{:<10} {prot:<4} {opt:<3} ", sp.target.name()));
            if v.verbose {
                s.push_str(&format!("{:<6} {:<6}  ", iface(&sp.iif), iface(&sp.oif)));
            }
            s.push_str(format!("{:<20} {:<20} {}", addr(&sp.src), addr(&sp.dst), sp.extra()).trim_end());
            s.push('\n');
        }
    }
    s
}

/// `iptables-restore`: every table is replaced as a whole at its COMMIT.
pub fn restore(nf: &mut Netfilter, text: &str, noflush: bool, counters: bool) -> Result<()> {
    let mut work = nf.clone();
    let mut table: Option<String> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let fail = |e: String| format!("iptables-restore: line {}: {e}", i + 1);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(t) = line.strip_prefix('*') {
            if table.is_some() {
                return Err(fail("前のテーブルに COMMIT がありません".into()));
            }
            let t = t.trim();
            let Some(name) = TABLES.iter().find(|x| **x == t) else { return Err(fail(format!("テーブル {t} はありません"))) };
            if !noflush {
                *work.table_mut(t).unwrap() = Table::new(name);
            }
            table = Some(t.into());
            continue;
        }
        let Some(t) = table.clone() else { return Err(fail("テーブル (*filter など) の指定より前に行があります".into())) };
        if line == "COMMIT" {
            table = None;
            continue;
        }
        if let Some(c) = line.strip_prefix(':') {
            let w: Vec<&str> = c.split_whitespace().collect();
            let [name, policy, rest @ ..] = &w[..] else { return Err(fail("チェインの定義が不正です".into())) };
            let tb = work.table_mut(&t).unwrap();
            if tb.chain(name).is_none() {
                new_chain(tb, name, nf.v6).map_err(fail)?;
            }
            let c = tb.chain_mut(name).unwrap();
            match (*policy, c.policy) {
                ("-", None) => {}
                ("ACCEPT", Some(_)) => c.policy = Some(true),
                ("DROP", Some(_)) if t != "nat" => c.policy = Some(false),
                _ => return Err(fail(format!("{name} にポリシー {policy} は設定できません"))),
            }
            if let (true, Some(v)) = (counters, rest.first().and_then(|s| bracket(s))) {
                (c.pkts, c.bytes) = v;
            }
            continue;
        }
        let (line, count) = match line.strip_prefix('[').and_then(|l| l.split_once(']')) {
            Some((n, l)) => (l.trim(), bracket(&format!("[{n}]"))),
            None => (line, None),
        };
        let mut words = split(line).map_err(fail)?;
        if let (true, Some((a, b))) = (counters, count) {
            words.extend(["-c".into(), a.to_string(), b.to_string()]);
        }
        let p = parse_args(words, &t, nf.v6).map_err(fail)?;
        if p.table != t {
            return Err(fail("iptables-restore の中で -t は使えません".into()));
        }
        apply(&mut work, p).map_err(fail)?;
    }
    if table.is_some() {
        return Err("iptables-restore: 最後に COMMIT がありません".into());
    }
    *nf = work;
    Ok(())
}

fn bracket(s: &str) -> Option<(u64, u64)> {
    let (a, b) = s.strip_prefix('[')?.strip_suffix(']')?.split_once(':')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// What one line of a script did.
#[derive(Clone, Debug, PartialEq)]
pub struct ScriptLine {
    /// 1-based line number.
    pub line: usize,
    pub text: String,
    pub result: std::result::Result<String, String>,
}

/// The outcome of a script.
#[derive(Clone, Debug)]
pub struct Script {
    pub host: Host,
    pub lines: Vec<ScriptLine>,
}

impl Script {
    pub fn errors(&self) -> impl Iterator<Item = &ScriptLine> {
        self.lines.iter().filter(|l| l.result.is_err())
    }
}

/// Evaluate a shell script of iptables commands (with variables, `sudo`,
/// `ipset`, `sysctl`, here-documents and line continuations), or
/// `iptables-save` text, starting from `base`. `base` is not changed.
pub fn script(base: &Host, text: &str) -> Script {
    script_as(base, text, false)
}

/// `v6`: rules in `iptables-save` form belong to ip6tables.
pub fn script_as(base: &Host, text: &str, v6: bool) -> Script {
    let mut out = Script { host: base.clone(), lines: vec![] };
    let first = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#'));
    if first.is_some_and(|l| l.starts_with('*')) {
        let name = if v6 { "ip6tables-restore" } else { "iptables-restore" };
        let words = [name.to_string(), "-c".into()];
        let r = out.host.command(&words, Some(text), 0).unwrap_or(Ok(String::new()));
        let line = r.as_ref().err().and_then(|e| e.split("line ").nth(1)?.split(':').next()?.parse().ok()).unwrap_or(1);
        out.lines.push(ScriptLine {
            line,
            text: text.lines().nth(line - 1).unwrap_or("").trim().into(),
            result: r.map(|_| name.into()),
        });
        return out;
    }
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut lines = text.lines().enumerate();
    while let Some((i, raw)) = lines.next() {
        let mut full = String::new();
        let mut part = raw;
        while let Some(head) = part.trim_end().strip_suffix('\\') {
            full.push_str(head);
            full.push(' ');
            match lines.next() {
                Some((_, next)) => part = next,
                None => part = "",
            }
        }
        full.push_str(part);
        let mut document = None;
        if let Some(end) = shell::heredoc(&full).filter(|_| !full.trim_start().starts_with('#')) {
            let quoted = full.contains(&format!("'{end}'")) || full.contains(&format!("\"{end}\""));
            let mut doc = String::new();
            let mut closed = false;
            for (_, l) in lines.by_ref() {
                if l.trim() == end {
                    closed = true;
                    break;
                }
                let l = if quoted { Ok(l.to_string()) } else { expand(l, &vars) };
                doc.push_str(&l.unwrap_or_else(|e| format!("# {e}")));
                doc.push('\n');
            }
            if !closed {
                out.lines.push(ScriptLine { line: i + 1, text: full.trim().into(), result: Err(format!("<<{end} が閉じていません")) });
                break;
            }
            document = Some(doc);
        }
        for part in commands(&full) {
            let text = part.trim().to_string();
            if text.is_empty() || text.starts_with('#') {
                continue;
            }
            let result = script_line(&mut out.host, &mut vars, &text, document.as_deref());
            out.lines.push(ScriptLine { line: i + 1, text, result });
        }
    }
    out
}

/// Split at `;` and `&&` outside quotes, and drop comments.
pub(super) fn commands(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quote = None;
    let mut prev = ' ';
    let mut it = line.chars().peekable();
    while let Some(c) = it.next() {
        match (quote, c) {
            (Some(q), _) if c == q && prev != '\\' => quote = None,
            (None, '"' | '\'') => quote = Some(c),
            (None, '#') if prev.is_whitespace() => break,
            (None, ';') => {
                out.push(String::new());
                prev = ' ';
                continue;
            }
            (None, '&') if it.peek() == Some(&'&') => {
                it.next();
                out.push(String::new());
                prev = ' ';
                continue;
            }
            _ => {}
        }
        out.last_mut().unwrap().push(c);
        prev = c;
    }
    out
}

fn expand(s: &str, vars: &BTreeMap<String, String>) -> Result<String> {
    let mut out = String::new();
    let mut rest = s;
    let mut single = false;
    while let Some(i) = rest.find(['$', '\'']) {
        out.push_str(&rest[..i]);
        if rest.as_bytes()[i] == b'\'' {
            single = !single;
            out.push('\'');
            rest = &rest[i + 1..];
            continue;
        }
        rest = &rest[i + 1..];
        if single {
            out.push('$');
            continue;
        }
        let name: String;
        if let Some(r) = rest.strip_prefix('{') {
            let Some((n, r)) = r.split_once('}') else { return Err("${ が閉じていません".into()) };
            name = n.into();
            rest = r;
        } else {
            name = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            rest = &rest[name.len()..];
        }
        if name.is_empty() {
            return Err("コマンド置換 $(...) には対応していません".into());
        }
        out.push_str(vars.get(&name).ok_or_else(|| format!("変数 ${name} が設定されていません"))?);
    }
    out.push_str(rest);
    Ok(out)
}

fn script_line(host: &mut Host, vars: &mut BTreeMap<String, String>, text: &str, document: Option<&str>) -> Result<String> {
    let text = expand(text, vars)?;
    let text = text.strip_prefix("export ").unwrap_or(&text);
    let words = split(text)?;
    let Some(cmd) = words.first().cloned() else { return Ok(String::new()) };
    if let Some((k, v)) = cmd.split_once('=').filter(|(k, _)| !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')) {
        vars.insert(k.into(), v.into());
        return Ok(format!("{k} = {v}"));
    }
    if matches!(cmd.as_str(), "exit" | "set") {
        return Ok(String::new());
    }
    let forwarding = host.forwarding;
    let out = shell::line(host, text, document, 0, &mut |_, _, _| None).unwrap_or_else(|| {
        Err(format!("{cmd}: スクリプトで使えるのは iptables / ip6tables / ipset / sysctl / ip rule / nfct / 変数の代入だけです"))
    })?;
    Ok(if forwarding != host.forwarding && out.is_empty() { format!("ip_forward = {}", u8::from(host.forwarding)) } else { out })
}
