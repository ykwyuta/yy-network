//! The `iptables`, `iptables-save` and `iptables-restore` command lines.

use super::conntrack::Dir;
use super::*;
use std::cmp::Ordering;

pub type Result<T> = std::result::Result<T, String>;

const USAGE: &str = "使い方: iptables [-t テーブル] コマンド\n\
  -A チェイン ルール | -I チェイン [番号] ルール | -D チェイン ルール|番号 | -R チェイン 番号 ルール | -C チェイン ルール\n\
  -L [チェイン] [-n] [-v] [-x] [--line-numbers] | -S [チェイン] | -F [チェイン] | -Z [チェイン [番号]]\n\
  -P チェイン ACCEPT|DROP | -N チェイン | -X [チェイン] | -E 旧名 新名\n\
ルール: [!] -p -s -d -i -o -f  -m モジュール [オプション]  -j ターゲット [オプション] | -g チェイン\n\
モジュール: tcp udp icmp multiport state conntrack limit hashlimit recent connlimit iprange mac mark connmark\n\
  comment length ttl tos dscp pkttype addrtype string time owner statistic quota connbytes tcpmss rpfilter\n\
ターゲット: ACCEPT DROP RETURN REJECT LOG NFLOG NFQUEUE SNAT DNAT MASQUERADE REDIRECT NETMAP MARK CONNMARK\n\
  TOS DSCP TTL TCPMSS CT NOTRACK TRACE\n";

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

fn num<T: TryFrom<u64>>(s: &str, what: &str) -> Result<T> {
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

fn port(s: &str) -> Result<u16> {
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

fn proto(s: &str) -> Result<u8> {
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
        "ospf" => 89,
        "vrrp" => 112,
        "sctp" => 132,
        n => n.parse().map_err(|_| format!("unknown protocol \"{s}\" specified"))?,
    })
}

fn ipv4(s: &str) -> Result<Ipv4Addr> {
    s.parse().map_err(|_| format!("host/network `{s}' not found (IPv4アドレスで指定してください)"))
}

fn prefix(n: &str, what: &str) -> Result<u8> {
    num::<u8>(n, what).ok().filter(|n| *n <= 32).ok_or_else(|| format!("{what}: 不正なプレフィックス長 \"{n}\""))
}

fn net(s: &str) -> Result<Net> {
    if matches!(s, "any" | "anywhere") {
        return Ok(Net { addr: Ipv4Addr::UNSPECIFIED, mask: 0 });
    }
    let (a, m) = s.split_once('/').unwrap_or((s, "32"));
    // "10/8" and "192.168/16" are accepted like iptables does
    let dots = a.matches('.').count();
    let full = if dots < 3 && a.chars().all(|c| c.is_ascii_digit() || c == '.') && s.contains('/') {
        format!("{a}{}", ".0".repeat(3 - dots))
    } else {
        a.to_string()
    };
    let addr = ipv4(&full)?;
    let mask = if m.contains('.') {
        u32::from(m.parse::<Ipv4Addr>().map_err(|_| format!("invalid mask `{m}' specified"))?)
    } else {
        crate::addr::prefix_mask(prefix(m, "マスク").map_err(|_| format!("invalid mask `{m}' specified"))?)
    };
    Ok(Net { addr: Ipv4Addr::from(u32::from(addr) & mask), mask })
}

fn ip_range(s: &str) -> Result<(Ipv4Addr, Ipv4Addr)> {
    let (a, b) = s.split_once('-').unwrap_or((s, s));
    let r = (ipv4(a)?, ipv4(b)?);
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

fn new_match(name: &str) -> Result<Match> {
    Ok(match name {
        "tcp" => Match::Tcp { sport: None, dport: None, flags: None, option: None },
        "udp" => Match::Udp { sport: None, dport: None },
        "icmp" => Match::Icmp(Not { neg: false, v: (255, 255) }),
        "multiport" => Match::Multiport(PortSide::Either, Not { neg: false, v: vec![] }),
        "state" => Match::Ct(CtMatch { legacy: true, ..Default::default() }),
        "conntrack" => Match::Ct(CtMatch::default()),
        "limit" => Match::Limit { rate: Rate { amount: 3, unit: 3600 }, burst: 5 },
        "hashlimit" => Match::HashLimit {
            name: String::new(), upto: true, rate: Rate { amount: 0, unit: 1 }, burst: 5, mode: [false; 4], srcmask: 32, dstmask: 32,
        },
        "recent" => Match::Recent {
            op: Not { neg: false, v: RecentOp::Set }, seconds: None, hitcount: None, rttl: false, name: String::new(), rsource: true,
        },
        "connlimit" => Match::ConnLimit { upto: false, n: u32::MAX, mask: 32, saddr: true },
        "iprange" => Match::IpRange { src: None, dst: None },
        "mac" => Match::Mac(Not { neg: false, v: MacAddr::ZERO }),
        "mark" => Match::Mark(Not { neg: false, v: (0, 0) }),
        "connmark" => Match::ConnMark(Not { neg: false, v: (0, 0) }),
        "comment" => Match::Comment(String::new()),
        "length" => Match::Length(Not { neg: false, v: (0, 65535) }),
        "ttl" => Match::Ttl(Ordering::Equal, Not { neg: false, v: 0 }),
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
        Match::Icmp(t) => match o {
            "--icmp-type" => {
                let v = a.value(o)?;
                let named = ICMP_TYPES.iter().find(|x| x.0.eq_ignore_ascii_case(&v)).map(|x| (x.1, x.2));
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
                c.addrs[i] = n(neg, net(&a.value(o)?)?);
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
            "--hashlimit-srcmask" => *srcmask = prefix(&a.value(o)?, o)?,
            "--hashlimit-dstmask" => *dstmask = prefix(&a.value(o)?, o)?,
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
            "--connlimit-mask" => *mask = prefix(&a.value(o)?, o)?,
            "--connlimit-saddr" => *saddr = true,
            "--connlimit-daddr" => *saddr = false,
            _ => return Ok(false),
        },
        Match::IpRange { src, dst } => match o {
            "--src-range" => *src = n(neg, ip_range(&a.value(o)?)?),
            "--dst-range" => *dst = n(neg, ip_range(&a.value(o)?)?),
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
        Match::Ttl(op, v) => {
            *op = match o {
                "--ttl-eq" | "--ttl" => Ordering::Equal,
                "--ttl-gt" => Ordering::Greater,
                "--ttl-lt" => Ordering::Less,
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
        Match::ConnBytes { mode, .. } => (*mode > 2).then_some("connbytes: --connbytes-mode が必要です"),
        _ => None,
    };
    bad.map_or(Ok(()), |b| Err(b.into()))
}

fn nat_spec(v: &str) -> Result<NatSpec> {
    let (ip, po) = match v.split_once(':') {
        Some((i, p)) => (i, Some(p)),
        None => (v, None),
    };
    Ok(NatSpec {
        ips: if ip.is_empty() { None } else { Some(ip_range(ip)?) },
        ports: po.map(|p| port_range(p, '-')).transpose()?,
        random: false,
        persistent: false,
    })
}

fn new_target(name: &str) -> Target {
    let empty = NatSpec { ips: None, ports: None, random: false, persistent: false };
    match name {
        "ACCEPT" => Target::Accept,
        "DROP" => Target::Drop,
        "RETURN" => Target::Return,
        "REJECT" => Target::Reject(RejectWith::Port),
        "LOG" => Target::Log { prefix: String::new(), level: 4, options: vec![] },
        "NFLOG" => Target::NfLog { prefix: String::new(), group: 0 },
        "NFQUEUE" | "QUEUE" => Target::NfQueue { num: 0, bypass: false },
        "SNAT" => Target::Snat(empty),
        "DNAT" => Target::Dnat(empty),
        "MASQUERADE" => Target::Masquerade(empty),
        "REDIRECT" => Target::Redirect(empty),
        "NETMAP" => Target::Netmap(Net { addr: Ipv4Addr::UNSPECIFIED, mask: 1 }),
        "MARK" => Target::Mark { value: 0, mask: 0 },
        "CONNMARK" => Target::ConnMarkSet { value: 0, mask: 0 },
        "TOS" => Target::Tos { value: 0, mask: 0 },
        "DSCP" => Target::Dscp(255),
        "TTL" => Target::Ttl(Ordering::Equal, 0),
        "TCPMSS" => Target::TcpMss(Some(0)),
        "CT" => Target::NoTrack { ct: true },
        "NOTRACK" => Target::NoTrack { ct: false },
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
                    s if s.starts_with("icmp-") || s == "tcp-reset" => s.to_string(),
                    s => format!("icmp-{}", s.replace("unreach", "unreachable").replace("unreachableable", "unreachable")),
                };
                *r = RejectWith::ALL.iter().find(|x| x.1 == long).ok_or_else(|| format!("unknown reject type \"{v}\""))?.0;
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
        Target::NfQueue { num: n, bypass } => match o {
            "--queue-num" => *n = num(&a.value(o)?, o)?,
            "--queue-bypass" => *bypass = true,
            _ => return Ok(false),
        },
        Target::Snat(n) | Target::Dnat(n) | Target::Masquerade(n) | Target::Redirect(n) => match o {
            "--random" | "--random-fully" => n.random = true,
            _ => return nat_option(t, o, a, given),
        },
        Target::Netmap(n) => match o {
            "--to" => (*n, *given) = (net(&a.value(o)?)?, true),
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
        Target::Ttl(op, n) => {
            *op = match o {
                "--ttl-set" => Ordering::Equal,
                "--ttl-dec" => Ordering::Less,
                "--ttl-inc" => Ordering::Greater,
                _ => return Ok(false),
            };
            (*n, *given) = (num(&a.value(o)?, o)?, true);
        }
        Target::TcpMss(m) => match o {
            "--set-mss" => (*m, *given) = (Some(num(&a.value(o)?, o)?), true),
            "--clamp-mss-to-pmtu" => (*m, *given) = (None, true),
            _ => return Ok(false),
        },
        Target::NoTrack { ct: true } => match o {
            "--notrack" => *given = true,
            "--helper" | "--zone" | "--timeout" | "--ctevents" => return Err(format!("CT: {o} は未対応です (--notrack のみ)")),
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
        *n = NatSpec { random: n.random, persistent: n.persistent, ..nat_spec(&v)? };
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

fn parse_args(words: Vec<String>, table: &str) -> Result<Parsed> {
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
    let mut a = Args { v, i: 0 };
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
            let l: Vec<_> = v.split(',').map(|s| net(s).map(|v| Some(Not { neg: was_neg, v }))).collect::<Result<_>>()?;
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
                r.proto = (p != 0).then_some(Not { neg: was_neg, v: p });
            }
            "-f" | "--fragment" => r.frag = Some(was_neg),
            "-m" | "--match" => {
                let name = a.value(&o)?;
                let m = new_match(&name)?;
                if let Match::Tcp { .. } | Match::Udp { .. } | Match::Icmp(_) = m {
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
                r.target = if o.contains('g') { Target::Goto(name) } else { new_target(&name) };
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
            "-4" | "--ipv4" | "-h" | "--help" => {}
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
                    _ => None,
                });
                if let (false, Some(name)) = (hit, implicit) {
                    if !r.matches.iter().any(|m| m.module() == name) {
                        let mut m = new_match(name)?;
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
        Target::NoTrack { ct: true } if !given => "CT: --notrack が必要です",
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
        Target::NoTrack { .. } | Target::Trace => only(&["raw"], &[Prerouting, Output])?,
        _ => {}
    }
    if r.matches.iter().any(|m| matches!(m, Match::Owner { .. })) && !in_hooks(&[Output, Postrouting]) {
        return Err("Invalid argument: owner は OUTPUT か POSTROUTING でだけ使えます".into());
    }
    if r.matches.iter().any(|m| matches!(m, Match::Mac(_))) && !in_hooks(&[Prerouting, Input, Forward]) {
        return Err("Invalid argument: mac は PREROUTING, INPUT, FORWARD でだけ使えます".into());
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

/// Run `iptables` with these arguments. Nothing changes when it fails.
pub fn iptables(nf: &mut Netfilter, words: Vec<String>) -> Result<String> {
    let help = words.is_empty() || words.iter().any(|w| matches!(w.as_str(), "-h" | "--help"));
    if help {
        return Ok(USAGE.into());
    }
    if words.iter().any(|w| matches!(w.as_str(), "-V" | "--version")) {
        return Ok("iptables v1.8 (yy-network netfilter エミュレーション)".into());
    }
    let p = parse_args(words, "filter").map_err(|e| format!("iptables: {e}"))?;
    apply(nf, p).map_err(|e| format!("iptables: {e}"))
}

fn apply(nf: &mut Netfilter, p: Parsed) -> Result<String> {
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
            new_chain(t, &chain)?;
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
            check_chain_name(t, &new)?;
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
            let s = list(t, cmd.chain.as_deref(), cmd.num, &p.view);
            return Ok(s);
        }
    }
    Ok(String::new())
}

fn check_chain_name(t: &Table, n: &str) -> Result<()> {
    if t.chain(n).is_some() {
        return Err("Chain already exists.".into());
    }
    if n.is_empty() || n.len() > 28 || n.starts_with(['-', '!']) || n.contains(char::is_whitespace) {
        return Err(format!("chain name `{n}' is invalid (28文字以内)"));
    }
    if !matches!(new_target(n), Target::Jump(_)) {
        return Err(format!("chain name `{n}' はターゲット名と衝突しています"));
    }
    Ok(())
}

fn new_chain(t: &mut Table, n: &str) -> Result<()> {
    check_chain_name(t, n)?;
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

fn list(t: &Table, only: Option<&str>, num: Option<usize>, v: &View) -> String {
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
                None if v.numeric => "0.0.0.0/0".to_string(),
                None => "anywhere".to_string(),
                Some(n) => {
                    let t = if n.v.mask == u32::MAX { n.v.addr.to_string() } else { n.v.to_string() };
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
                new_chain(tb, name).map_err(fail)?;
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
        let p = parse_args(words, &t).map_err(fail)?;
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

/// The outcome of a script: the new rules, and `ip_forward` if it was set.
#[derive(Clone, Debug)]
pub struct Script {
    pub rules: Netfilter,
    pub forwarding: Option<bool>,
    pub lines: Vec<ScriptLine>,
}

impl Script {
    pub fn errors(&self) -> impl Iterator<Item = &ScriptLine> {
        self.lines.iter().filter(|l| l.result.is_err())
    }
}

/// Evaluate a shell script of iptables commands (with variables, `sudo`,
/// `sysctl` and line continuations), or `iptables-save` text, starting from
/// `base`. `base` itself is not changed.
pub fn script(base: &Netfilter, text: &str) -> Script {
    let mut out = Script { rules: base.clone(), forwarding: None, lines: vec![] };
    let first = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#'));
    if first.is_some_and(|l| l.starts_with('*')) {
        let r = restore(&mut out.rules, text, false, true);
        let line = r.as_ref().err().and_then(|e| e.split("line ").nth(1)?.split(':').next()?.parse().ok()).unwrap_or(1);
        out.lines.push(ScriptLine {
            line,
            text: text.lines().nth(line - 1).unwrap_or("").trim().into(),
            result: r.map(|_| "iptables-restore".into()),
        });
        return out;
    }
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut joined = String::new();
    let mut start = 0;
    for (i, raw) in text.lines().enumerate() {
        if joined.is_empty() {
            start = i + 1;
        }
        if let Some(head) = raw.trim_end().strip_suffix('\\') {
            joined.push_str(head);
            joined.push(' ');
            continue;
        }
        joined.push_str(raw);
        let full = std::mem::take(&mut joined);
        for part in commands(&full) {
            let text = part.trim().to_string();
            if text.is_empty() || text.starts_with('#') {
                continue;
            }
            let result = script_line(&mut out, &mut vars, &text);
            out.lines.push(ScriptLine { line: start, text, result });
        }
    }
    if !joined.trim().is_empty() {
        let text = joined.trim().to_string();
        let result = script_line(&mut out, &mut vars, &text);
        out.lines.push(ScriptLine { line: start, text, result });
    }
    out
}

/// Split at `;` and `&&` outside quotes, and drop comments.
fn commands(line: &str) -> Vec<String> {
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

fn script_line(out: &mut Script, vars: &mut BTreeMap<String, String>, text: &str) -> Result<String> {
    let text = expand(text, vars)?;
    let mut words = split(&text)?;
    if words.first().is_some_and(|w| w == "export") {
        words.remove(0);
    }
    if words.first().is_some_and(|w| w == "sudo") {
        words.remove(0);
    }
    let Some(cmd) = words.first().cloned() else { return Ok(String::new()) };
    if let Some((k, v)) = cmd.split_once('=').filter(|(k, _)| k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')) {
        vars.insert(k.into(), v.into());
        return Ok(format!("{k} = {v}"));
    }
    let args = words[1..].to_vec();
    match cmd.rsplit('/').next().unwrap_or("") {
        "iptables" | "iptables-nft" | "iptables-legacy" => iptables(&mut out.rules, args),
        "set" | "exit" | "true" | ":" => Ok(String::new()),
        "modprobe" => Ok("カーネルモジュールは組み込み済み".into()),
        "sysctl" | "echo" => match forwarding(&words) {
            Some(Ok(on)) => {
                out.forwarding = Some(on);
                Ok(format!("net.ipv4.ip_forward = {}", u8::from(on)))
            }
            Some(Err(e)) => Err(e),
            None if cmd == "echo" => Ok(args.join(" ")),
            None => Err("sysctl: 対応しているのは net.ipv4.ip_forward だけです".into()),
        },
        _ => Err(format!("{cmd}: このスクリプト欄で使えるのは iptables / sysctl / 変数の代入だけです")),
    }
}

/// `sysctl -w net.ipv4.ip_forward=1` or `echo 1 > /proc/sys/net/ipv4/ip_forward`.
pub fn forwarding(words: &[String]) -> Option<Result<bool>> {
    let v = if words.iter().any(|w| w.ends_with("/proc/sys/net/ipv4/ip_forward")) {
        words.get(1).cloned().unwrap_or_default()
    } else {
        let joined = words[1..].iter().filter(|w| !w.starts_with('-')).cloned().collect::<Vec<_>>().join("");
        joined.strip_prefix("net.ipv4.ip_forward=").or_else(|| joined.strip_prefix("net/ipv4/ip_forward="))?.to_string()
    };
    Some(match v.trim_end_matches('>') {
        "0" => Ok(false),
        "1" => Ok(true),
        x => Err(format!("ip_forward: 0 か 1 を指定してください ({x})")),
    })
}
