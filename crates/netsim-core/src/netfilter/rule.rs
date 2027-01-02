//! Rules: match extensions, targets, their evaluation and their
//! `iptables-save` spelling.

use super::conntrack::{CtInfo, Dir};
use super::engine::{NfEnv, Skb};
use super::{Bucket, NfRuntime, PktType};
use crate::addr::MacAddr;
use crate::packet::*;
use crate::{SimTime, SEC};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

/// A possibly negated value (`! --option value`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Not<T> {
    pub neg: bool,
    pub v: T,
}

impl<T> Not<T> {
    fn ok(&self, hit: bool) -> bool {
        hit != self.neg
    }
    fn bang(&self) -> &'static str {
        if self.neg {
            "! "
        } else {
            ""
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net {
    pub addr: Ipv4Addr,
    pub mask: u32,
}

impl Net {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask == u32::from(self.addr) & self.mask
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self.mask.leading_ones();
        if n + self.mask.trailing_zeros() == 32 || self.mask == 0 {
            write!(f, "{}/{n}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, Ipv4Addr::from(self.mask))
        }
    }
}

pub type Ports = (u16, u16);

fn ports(p: Ports) -> String {
    if p.0 == p.1 {
        p.0.to_string()
    } else {
        format!("{}:{}", p.0, p.1)
    }
}

fn range32(a: u32, b: u32) -> String {
    if a == b {
        a.to_string()
    } else {
        format!("{a}:{b}")
    }
}

pub(crate) const CT_STATES: [&str; 7] = ["INVALID", "NEW", "RELATED", "ESTABLISHED", "UNTRACKED", "SNAT", "DNAT"];
pub(crate) const CT_STATUS: [&str; 5] = ["NONE", "EXPECTED", "SEEN_REPLY", "ASSURED", "CONFIRMED"];
pub(crate) const TCP_FLAGS: [(&str, u8); 6] = [("FIN", 1), ("SYN", 2), ("RST", 4), ("PSH", 8), ("ACK", 16), ("URG", 32)];
pub(crate) const ADDR_TYPES: [&str; 9] =
    ["UNSPEC", "UNICAST", "LOCAL", "BROADCAST", "ANYCAST", "MULTICAST", "BLACKHOLE", "UNREACHABLE", "PROHIBIT"];
pub(crate) const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
pub(crate) const UNITS: [(&str, u64); 4] = [("sec", 1), ("min", 60), ("hour", 3600), ("day", 86400)];
pub(crate) const LEVELS: [&str; 8] = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"];
pub(crate) const DSCP_CLASSES: [(&str, u8); 22] = [
    ("BE", 0), ("CS0", 0), ("CS1", 8), ("CS2", 16), ("CS3", 24), ("CS4", 32), ("CS5", 40), ("CS6", 48), ("CS7", 56),
    ("AF11", 10), ("AF12", 12), ("AF13", 14), ("AF21", 18), ("AF22", 20), ("AF23", 22), ("AF31", 26), ("AF32", 28),
    ("AF33", 30), ("AF41", 34), ("AF42", 36), ("AF43", 38), ("EF", 46),
];
/// (name, type, code); code 255 = any.
pub(crate) const ICMP_TYPES: [(&str, u8, u8); 27] = [
    ("any", 255, 255), ("echo-reply", 0, 255), ("pong", 0, 255), ("destination-unreachable", 3, 255),
    ("network-unreachable", 3, 0), ("host-unreachable", 3, 1), ("protocol-unreachable", 3, 2), ("port-unreachable", 3, 3),
    ("fragmentation-needed", 3, 4), ("source-route-failed", 3, 5), ("network-prohibited", 3, 9), ("host-prohibited", 3, 10),
    ("communication-prohibited", 3, 13), ("source-quench", 4, 255), ("redirect", 5, 255), ("echo-request", 8, 255),
    ("ping", 8, 255), ("router-advertisement", 9, 255), ("router-solicitation", 10, 255), ("time-exceeded", 11, 255),
    ("ttl-exceeded", 11, 255), ("ttl-zero-during-transit", 11, 0), ("ttl-zero-during-reassembly", 11, 1),
    ("parameter-problem", 12, 255), ("timestamp-request", 13, 255), ("timestamp-reply", 14, 255), ("address-mask-request", 17, 255),
];

/// A packet rate: `amount` per `unit` seconds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rate {
    pub amount: u32,
    pub unit: u64,
}

impl Rate {
    fn per_sec(&self) -> f64 {
        f64::from(self.amount) / self.unit as f64
    }
    fn text(&self) -> String {
        let u = UNITS.iter().find(|u| u.1 == self.unit).map_or("sec", |u| u.0);
        format!("{}/{u}", self.amount)
    }
    fn take(&self, b: &mut Bucket, burst: u32, now: SimTime, fresh: bool) -> bool {
        if fresh {
            b.tokens = f64::from(burst);
        } else {
            let gained = now.saturating_sub(b.last) as f64 / SEC as f64 * self.per_sec();
            b.tokens = (b.tokens + gained).min(f64::from(burst));
        }
        b.last = now;
        if b.tokens >= 1.0 - 1e-9 {
            b.tokens -= 1.0;
            return true;
        }
        false
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CtMatch {
    /// `-m state` spelling.
    pub legacy: bool,
    pub state: Option<Not<u8>>,
    pub proto: Option<Not<u8>>,
    /// orig src, orig dst, reply src, reply dst
    pub addrs: [Option<Not<Net>>; 4],
    pub ports: [Option<Not<Ports>>; 4],
    pub status: Option<Not<u8>>,
    pub expire: Option<Not<(u32, u32)>>,
    pub dir: Option<Dir>,
}

pub(crate) const CT_ADDRS: [&str; 4] = ["--ctorigsrc", "--ctorigdst", "--ctreplsrc", "--ctrepldst"];
pub(crate) const CT_PORTS: [&str; 4] = ["--ctorigsrcport", "--ctorigdstport", "--ctreplsrcport", "--ctrepldstport"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecentOp {
    Set,
    Rcheck,
    Update,
    Remove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortSide {
    Src,
    Dst,
    Either,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Match {
    Tcp { sport: Option<Not<Ports>>, dport: Option<Not<Ports>>, flags: Option<Not<(u8, u8)>>, option: Option<Not<u8>> },
    Udp { sport: Option<Not<Ports>>, dport: Option<Not<Ports>> },
    Icmp(Not<(u8, u8)>),
    Multiport(PortSide, Not<Vec<Ports>>),
    Ct(CtMatch),
    Limit { rate: Rate, burst: u32 },
    HashLimit { name: String, upto: bool, rate: Rate, burst: u32, mode: [bool; 4], srcmask: u8, dstmask: u8 },
    Recent { op: Not<RecentOp>, seconds: Option<u32>, hitcount: Option<u32>, rttl: bool, name: String, rsource: bool },
    ConnLimit { upto: bool, n: u32, mask: u8, saddr: bool },
    IpRange { src: Option<Not<(Ipv4Addr, Ipv4Addr)>>, dst: Option<Not<(Ipv4Addr, Ipv4Addr)>> },
    Mac(Not<MacAddr>),
    Mark(Not<(u32, u32)>),
    ConnMark(Not<(u32, u32)>),
    Comment(String),
    Length(Not<(u32, u32)>),
    /// Less than / equal / greater than.
    Ttl(std::cmp::Ordering, Not<u8>),
    Tos(Not<(u8, u8)>),
    Dscp(Not<u8>),
    PktType(Not<PktType>),
    AddrType { src: Option<Not<u16>>, dst: Option<Not<u16>>, limit_in: bool, limit_out: bool },
    Text { pattern: Not<Vec<u8>>, hex: bool, algo: String, from: usize, to: usize, icase: bool },
    Time { start: u32, stop: u32, days: Option<Not<u8>>, kerneltz: bool },
    Owner { uid: Option<Not<(u32, u32)>>, gid: Option<Not<(u32, u32)>> },
    StatRandom(Not<f64>),
    StatNth { every: Not<u64>, packet: u64 },
    Quota(Not<u64>),
    ConnBytes { range: Not<(u64, u64)>, dir: Option<Dir>, mode: u8 },
    TcpMss(Not<(u32, u32)>),
    RpFilter { loose: bool, invert: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectWith {
    Net,
    Host,
    Proto,
    Port,
    NetProhibited,
    HostProhibited,
    AdminProhibited,
    TcpReset,
}

impl RejectWith {
    pub const ALL: [(RejectWith, &'static str, u8); 8] = [
        (RejectWith::Net, "icmp-net-unreachable", 0),
        (RejectWith::Host, "icmp-host-unreachable", 1),
        (RejectWith::Proto, "icmp-proto-unreachable", 2),
        (RejectWith::Port, "icmp-port-unreachable", 3),
        (RejectWith::NetProhibited, "icmp-net-prohibited", 9),
        (RejectWith::HostProhibited, "icmp-host-prohibited", 10),
        (RejectWith::AdminProhibited, "icmp-admin-prohibited", 13),
        (RejectWith::TcpReset, "tcp-reset", 255),
    ];
    pub fn name(self) -> &'static str {
        Self::ALL.iter().find(|x| x.0 == self).unwrap().1
    }
    pub fn code(self) -> u8 {
        Self::ALL.iter().find(|x| x.0 == self).unwrap().2
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NatSpec {
    pub ips: Option<(Ipv4Addr, Ipv4Addr)>,
    pub ports: Option<Ports>,
    pub random: bool,
    pub persistent: bool,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub enum Target {
    /// No `-j`: only count.
    #[default]
    None,
    Accept,
    Drop,
    Return,
    Jump(String),
    Goto(String),
    Reject(RejectWith),
    Log { prefix: String, level: u8, options: Vec<String> },
    NfLog { prefix: String, group: u16 },
    NfQueue { num: u16, bypass: bool },
    Snat(NatSpec),
    Dnat(NatSpec),
    Masquerade(NatSpec),
    Redirect(NatSpec),
    Netmap(Net),
    Mark { value: u32, mask: u32 },
    ConnMarkSet { value: u32, mask: u32 },
    ConnMarkSave { nf: u32, ct: u32 },
    ConnMarkRestore { nf: u32, ct: u32 },
    Tos { value: u8, mask: u8 },
    Dscp(u8),
    /// Set / decrement / increment.
    Ttl(std::cmp::Ordering, u8),
    /// None: clamp to the path MTU.
    TcpMss(Option<u16>),
    /// `-j CT --notrack` or the older `-j NOTRACK`.
    NoTrack { ct: bool },
    Trace,
}

impl Target {
    pub fn chain(&self) -> Option<&str> {
        match self {
            Target::Jump(c) | Target::Goto(c) => Some(c),
            _ => None,
        }
    }
    pub fn name(&self) -> &str {
        match self {
            Target::None => "",
            Target::Accept => "ACCEPT",
            Target::Drop => "DROP",
            Target::Return => "RETURN",
            Target::Jump(c) | Target::Goto(c) => c,
            Target::Reject(_) => "REJECT",
            Target::Log { .. } => "LOG",
            Target::NfLog { .. } => "NFLOG",
            Target::NfQueue { .. } => "NFQUEUE",
            Target::Snat(_) => "SNAT",
            Target::Dnat(_) => "DNAT",
            Target::Masquerade(_) => "MASQUERADE",
            Target::Redirect(_) => "REDIRECT",
            Target::Netmap(_) => "NETMAP",
            Target::Mark { .. } => "MARK",
            Target::ConnMarkSet { .. } | Target::ConnMarkSave { .. } | Target::ConnMarkRestore { .. } => "CONNMARK",
            Target::Tos { .. } => "TOS",
            Target::Dscp(_) => "DSCP",
            Target::Ttl(..) => "TTL",
            Target::TcpMss(_) => "TCPMSS",
            Target::NoTrack { ct: true } => "CT",
            Target::NoTrack { .. } => "NOTRACK",
            Target::Trace => "TRACE",
        }
    }
    /// The options after `-j NAME`, with a leading space.
    pub fn options(&self) -> String {
        let nat = |flag: &str, n: &NatSpec| {
            let mut s = String::new();
            let port = n.ports.map(|(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") });
            match (n.ips, port) {
                (Some((a, b)), p) => {
                    let _ = write!(s, " {flag} {a}");
                    if a != b {
                        let _ = write!(s, "-{b}");
                    }
                    if let Some(p) = p {
                        let _ = write!(s, ":{p}");
                    }
                }
                (None, Some(p)) => {
                    let _ = write!(s, " {flag} {p}");
                }
                _ => {}
            }
            if n.random {
                s.push_str(" --random");
            }
            if n.persistent {
                s.push_str(" --persistent");
            }
            s
        };
        match self {
            Target::Reject(r) => format!(" --reject-with {}", r.name()),
            Target::Log { prefix, level, options } => {
                let mut s = String::new();
                if !prefix.is_empty() {
                    let _ = write!(s, " --log-prefix {}", quote(prefix));
                }
                if *level != 4 {
                    let _ = write!(s, " --log-level {level}");
                }
                for o in options {
                    let _ = write!(s, " {o}");
                }
                s
            }
            Target::NfLog { prefix, group } => {
                let mut s = String::new();
                if !prefix.is_empty() {
                    let _ = write!(s, " --nflog-prefix {}", quote(prefix));
                }
                if *group != 0 {
                    let _ = write!(s, " --nflog-group {group}");
                }
                s
            }
            Target::NfQueue { num, bypass } => {
                format!(" --queue-num {num}{}", if *bypass { " --queue-bypass" } else { "" })
            }
            Target::Snat(n) => nat("--to-source", n),
            Target::Dnat(n) => {
                if n.ips.is_none() {
                    nat("--to-destination", n).replacen("--to-destination ", "--to-destination :", 1)
                } else {
                    nat("--to-destination", n)
                }
            }
            Target::Masquerade(n) | Target::Redirect(n) => nat("--to-ports", n),
            Target::Netmap(n) => format!(" --to {n}"),
            Target::Mark { value, mask } => format!(" --set-xmark {value:#x}/{mask:#x}"),
            Target::ConnMarkSet { value, mask } => format!(" --set-xmark {value:#x}/{mask:#x}"),
            Target::ConnMarkSave { nf, ct } => format!(" --save-mark --nfmask {nf:#x} --ctmask {ct:#x}"),
            Target::ConnMarkRestore { nf, ct } => format!(" --restore-mark --nfmask {nf:#x} --ctmask {ct:#x}"),
            Target::Tos { value, mask } => format!(" --set-tos {value:#04x}/{mask:#04x}"),
            Target::Dscp(v) => format!(" --set-dscp {v:#04x}"),
            Target::Ttl(op, n) => format!(
                " --ttl-{} {n}",
                match op {
                    std::cmp::Ordering::Less => "dec",
                    std::cmp::Ordering::Equal => "set",
                    std::cmp::Ordering::Greater => "inc",
                }
            ),
            Target::TcpMss(Some(n)) => format!(" --set-mss {n}"),
            Target::TcpMss(None) => " --clamp-mss-to-pmtu".into(),
            Target::NoTrack { ct: true } => " --notrack".into(),
            _ => String::new(),
        }
    }
}

pub(crate) fn quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || "_-.:/,+=@%".contains(c)) {
        s.to_string()
    } else {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RuleSpec {
    pub src: Option<Not<Net>>,
    pub dst: Option<Not<Net>>,
    pub iif: Option<Not<IfName>>,
    pub oif: Option<Not<IfName>>,
    pub proto: Option<Not<u8>>,
    /// `-f`: second and further fragments.
    pub frag: Option<bool>,
    pub matches: Vec<Match>,
    pub target: Target,
}

/// An interface name; a trailing `+` matches any suffix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfName(pub String);

impl IfName {
    fn hit(&self, name: Option<&str>) -> bool {
        let name = name.unwrap_or("");
        match self.0.strip_suffix('+') {
            Some(p) => name.starts_with(p),
            None => name == self.0,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct RuleState {
    bucket: Bucket,
    started: bool,
    nth: u64,
    quota: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Rule {
    pub spec: RuleSpec,
    pub pkts: u64,
    pub bytes: u64,
    pub st: RuleState,
}

impl From<RuleSpec> for Rule {
    fn from(spec: RuleSpec) -> Self {
        Rule { spec, ..Default::default() }
    }
}

pub(crate) fn proto_arg(p: u8) -> String {
    match p {
        0 => "all".into(),
        1 => "icmp".into(),
        2 => "igmp".into(),
        4 => "ipencap".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        47 => "gre".into(),
        50 => "esp".into(),
        51 => "ah".into(),
        89 => "ospf".into(),
        112 => "vrrp".into(),
        132 => "sctp".into(),
        n => n.to_string(),
    }
}

fn names(mask: u8, table: &[&str]) -> String {
    table.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0).map(|(_, n)| *n).collect::<Vec<_>>().join(",")
}

fn flag_names(m: u8) -> String {
    let v: Vec<_> = TCP_FLAGS.iter().filter(|f| m & f.1 != 0).map(|f| f.0).collect();
    if v.is_empty() {
        "NONE".into()
    } else {
        v.join(",")
    }
}

fn clock(s: u32) -> String {
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

fn mark_arg(v: u32, m: u32) -> String {
    if m == u32::MAX {
        format!("{v:#x}")
    } else {
        format!("{v:#x}/{m:#x}")
    }
}

impl Match {
    pub fn module(&self) -> &'static str {
        match self {
            Match::Tcp { .. } => "tcp",
            Match::Udp { .. } => "udp",
            Match::Icmp(_) => "icmp",
            Match::Multiport(..) => "multiport",
            Match::Ct(c) if c.legacy => "state",
            Match::Ct(_) => "conntrack",
            Match::Limit { .. } => "limit",
            Match::HashLimit { .. } => "hashlimit",
            Match::Recent { .. } => "recent",
            Match::ConnLimit { .. } => "connlimit",
            Match::IpRange { .. } => "iprange",
            Match::Mac(_) => "mac",
            Match::Mark(_) => "mark",
            Match::ConnMark(_) => "connmark",
            Match::Comment(_) => "comment",
            Match::Length(_) => "length",
            Match::Ttl(..) => "ttl",
            Match::Tos(_) => "tos",
            Match::Dscp(_) => "dscp",
            Match::PktType(_) => "pkttype",
            Match::AddrType { .. } => "addrtype",
            Match::Text { .. } => "string",
            Match::Time { .. } => "time",
            Match::Owner { .. } => "owner",
            Match::StatRandom(_) | Match::StatNth { .. } => "statistic",
            Match::Quota(_) => "quota",
            Match::ConnBytes { .. } => "connbytes",
            Match::TcpMss(_) => "tcpmss",
            Match::RpFilter { .. } => "rpfilter",
        }
    }

    /// Options after `-m NAME`, each with a leading space.
    fn args(&self) -> String {
        let mut s = String::new();
        macro_rules! opt {
            ($o:expr, $f:expr) => {
                if let Some(o) = &$o {
                    let _ = write!(s, " {}{}", o.bang(), $f(&o.v));
                }
            };
        }
        match self {
            Match::Tcp { sport, dport, flags, option } => {
                opt!(sport, |p: &Ports| format!("--sport {}", ports(*p)));
                opt!(dport, |p: &Ports| format!("--dport {}", ports(*p)));
                opt!(option, |o: &u8| format!("--tcp-option {o}"));
                opt!(flags, |f: &(u8, u8)| format!("--tcp-flags {} {}", flag_names(f.0), flag_names(f.1)));
            }
            Match::Udp { sport, dport } => {
                opt!(sport, |p: &Ports| format!("--sport {}", ports(*p)));
                opt!(dport, |p: &Ports| format!("--dport {}", ports(*p)));
            }
            Match::Icmp(t) => {
                let v = match t.v {
                    (255, _) => "any".into(),
                    (a, 255) => a.to_string(),
                    (a, b) => format!("{a}/{b}"),
                };
                let _ = write!(s, " {}--icmp-type {v}", t.bang());
            }
            Match::Multiport(side, l) => {
                let f = match side {
                    PortSide::Src => "--sports",
                    PortSide::Dst => "--dports",
                    PortSide::Either => "--ports",
                };
                let _ = write!(s, " {}{f} {}", l.bang(), l.v.iter().map(|p| ports(*p)).collect::<Vec<_>>().join(","));
            }
            Match::Ct(c) => {
                let st = if c.legacy { "--state" } else { "--ctstate" };
                opt!(c.state, |m: &u8| format!("{st} {}", names(*m, &CT_STATES)));
                opt!(c.proto, |p: &u8| format!("--ctproto {p}"));
                for i in 0..4 {
                    opt!(c.addrs[i], |n: &Net| format!("{} {n}", CT_ADDRS[i]));
                    opt!(c.ports[i], |p: &Ports| format!("{} {}", CT_PORTS[i], ports(*p)));
                }
                opt!(c.status, |m: &u8| format!("--ctstatus {}", names(*m, &CT_STATUS)));
                opt!(c.expire, |e: &(u32, u32)| format!("--ctexpire {}", range32(e.0, e.1)));
                if let Some(d) = c.dir {
                    s.push_str(if d == Dir::Original { " --ctdir ORIGINAL" } else { " --ctdir REPLY" });
                }
            }
            Match::Limit { rate, burst } => {
                let _ = write!(s, " --limit {}", rate.text());
                if *burst != 5 {
                    let _ = write!(s, " --limit-burst {burst}");
                }
            }
            Match::HashLimit { name, upto, rate, burst, mode, srcmask, dstmask } => {
                let _ = write!(s, " --hashlimit-{} {} --hashlimit-burst {burst}", if *upto { "upto" } else { "above" }, rate.text());
                let m: Vec<_> = ["srcip", "srcport", "dstip", "dstport"].into_iter().zip(mode).filter(|x| *x.1).map(|x| x.0).collect();
                if !m.is_empty() {
                    let _ = write!(s, " --hashlimit-mode {}", m.join(","));
                }
                let _ = write!(s, " --hashlimit-name {}", quote(name));
                if *srcmask != 32 {
                    let _ = write!(s, " --hashlimit-srcmask {srcmask}");
                }
                if *dstmask != 32 {
                    let _ = write!(s, " --hashlimit-dstmask {dstmask}");
                }
            }
            Match::Recent { op, seconds, hitcount, rttl, name, rsource } => {
                let o = match op.v {
                    RecentOp::Set => "--set",
                    RecentOp::Rcheck => "--rcheck",
                    RecentOp::Update => "--update",
                    RecentOp::Remove => "--remove",
                };
                let _ = write!(s, " {}{o}", op.bang());
                if let Some(n) = seconds {
                    let _ = write!(s, " --seconds {n}");
                }
                if let Some(n) = hitcount {
                    let _ = write!(s, " --hitcount {n}");
                }
                if *rttl {
                    s.push_str(" --rttl");
                }
                let _ = write!(s, " --name {} {}", quote(name), if *rsource { "--rsource" } else { "--rdest" });
            }
            Match::ConnLimit { upto, n, mask, saddr } => {
                let _ = write!(
                    s,
                    " --connlimit-{} {n} --connlimit-mask {mask} --connlimit-{}",
                    if *upto { "upto" } else { "above" },
                    if *saddr { "saddr" } else { "daddr" }
                );
            }
            Match::IpRange { src, dst } => {
                opt!(src, |r: &(Ipv4Addr, Ipv4Addr)| format!("--src-range {}-{}", r.0, r.1));
                opt!(dst, |r: &(Ipv4Addr, Ipv4Addr)| format!("--dst-range {}-{}", r.0, r.1));
            }
            Match::Mac(m) => {
                let _ = write!(s, " {}--mac-source {}", m.bang(), m.v);
            }
            Match::Mark(m) | Match::ConnMark(m) => {
                let _ = write!(s, " {}--mark {}", m.bang(), mark_arg(m.v.0, m.v.1));
            }
            Match::Comment(c) => {
                let _ = write!(s, " --comment {}", quote(c));
            }
            Match::Length(l) => {
                let _ = write!(s, " {}--length {}", l.bang(), range32(l.v.0, l.v.1));
            }
            Match::Ttl(op, v) => {
                let o = match op {
                    std::cmp::Ordering::Less => "lt",
                    std::cmp::Ordering::Equal => "eq",
                    std::cmp::Ordering::Greater => "gt",
                };
                let _ = write!(s, " {}--ttl-{o} {}", v.bang(), v.v);
            }
            Match::Tos(t) => {
                let _ = write!(s, " {}--tos {:#04x}/{:#04x}", t.bang(), t.v.0, t.v.1);
            }
            Match::Dscp(d) => {
                let _ = write!(s, " {}--dscp {:#04x}", d.bang(), d.v);
            }
            Match::PktType(t) => {
                let _ = write!(s, " {}--pkt-type {}", t.bang(), t.v.name());
            }
            Match::AddrType { src, dst, limit_in, limit_out } => {
                let f = |m: &u16| {
                    ADDR_TYPES.iter().enumerate().filter(|(i, _)| m & (1 << i) != 0).map(|(_, n)| *n).collect::<Vec<_>>().join(",")
                };
                opt!(src, |m: &u16| format!("--src-type {}", f(m)));
                opt!(dst, |m: &u16| format!("--dst-type {}", f(m)));
                if *limit_in {
                    s.push_str(" --limit-iface-in");
                }
                if *limit_out {
                    s.push_str(" --limit-iface-out");
                }
            }
            Match::Text { pattern, hex, algo, from, to, icase } => {
                let text = if *hex {
                    let h: Vec<_> = pattern.v.iter().map(|b| format!("{b:02x}")).collect();
                    format!("--hex-string \"|{}|\"", h.join(""))
                } else {
                    format!("--string {}", quote(&String::from_utf8_lossy(&pattern.v)))
                };
                let _ = write!(s, " {}{text} --algo {algo}", pattern.bang());
                if *from != 0 {
                    let _ = write!(s, " --from {from}");
                }
                if *to != 65535 {
                    let _ = write!(s, " --to {to}");
                }
                if *icase {
                    s.push_str(" --icase");
                }
            }
            Match::Time { start, stop, days, kerneltz } => {
                if (*start, *stop) != (0, 86399) {
                    let _ = write!(s, " --timestart {} --timestop {}", clock(*start), clock(*stop));
                }
                opt!(days, |m: &u8| format!("--weekdays {}", names(*m, &DAYS)));
                if *kerneltz {
                    s.push_str(" --kerneltz");
                }
            }
            Match::Owner { uid, gid } => {
                let r = |r: &(u32, u32)| if r.0 == r.1 { r.0.to_string() } else { format!("{}-{}", r.0, r.1) };
                opt!(uid, |v: &(u32, u32)| format!("--uid-owner {}", r(v)));
                opt!(gid, |v: &(u32, u32)| format!("--gid-owner {}", r(v)));
            }
            Match::StatRandom(p) => {
                let _ = write!(s, " --mode random {}--probability {:.11}", p.bang(), p.v);
            }
            Match::StatNth { every, packet } => {
                let _ = write!(s, " --mode nth {}--every {} --packet {packet}", every.bang(), every.v);
            }
            Match::Quota(q) => {
                let _ = write!(s, " {}--quota {}", q.bang(), q.v);
            }
            Match::ConnBytes { range, dir, mode } => {
                let hi = if range.v.1 == u64::MAX { String::new() } else { range.v.1.to_string() };
                let d = match dir {
                    Some(Dir::Original) => "original",
                    Some(Dir::Reply) => "reply",
                    None => "both",
                };
                let m = ["packets", "bytes", "avgpkt"][*mode as usize];
                let _ = write!(s, " {}--connbytes {}:{hi} --connbytes-mode {m} --connbytes-dir {d}", range.bang(), range.v.0);
            }
            Match::TcpMss(m) => {
                let _ = write!(s, " {}--mss {}", m.bang(), range32(m.v.0, m.v.1));
            }
            Match::RpFilter { loose, invert } => {
                if *loose {
                    s.push_str(" --loose");
                }
                if *invert {
                    s.push_str(" --invert");
                }
            }
        }
        s
    }

    /// Ok, or what the packet has instead.
    fn eval(&self, skb: &Skb, env: &NfEnv, rt: &mut NfRuntime, st: &mut RuleState) -> Result<(), String> {
        let p = &skb.p;
        let pair = tcp_udp_ports(p);
        let port = |side: &Option<Not<Ports>>, dst: bool| -> Result<(), String> {
            let Some(n) = side else { return Ok(()) };
            let name = if dst { "--dport" } else { "--sport" };
            let Some((s, d)) = pair else { return Err(format!("{name}: 後続フラグメントにはポート番号がない")) };
            let v = if dst { d } else { s };
            n.ok(n.v.0 <= v && v <= n.v.1).then_some(()).ok_or_else(|| format!("{name}: パケットは {v}"))
        };
        let check = |ok: bool, why: &dyn Fn() -> String| if ok { Ok(()) } else { Err(why()) };
        match self {
            Match::Tcp { sport, dport, flags, option } => {
                let Some(IpPayload::Tcp(t)) = p.l4() else { return Err("TCPヘッダがない".into()) };
                port(sport, false)?;
                port(dport, true)?;
                if let Some(f) = flags {
                    check(f.ok(t.flags.0 & f.v.0 == f.v.1), &|| format!("TCPフラグ: パケットは [{}]", t.flags.names()))?;
                }
                if let Some(o) = option {
                    // the emulator's segments only carry the MSS option
                    check(o.ok(o.v == 2 && t.mss.is_some()), &|| "TCPオプションがない".into())?;
                }
                Ok(())
            }
            Match::Udp { sport, dport } => {
                if !matches!(p.l4(), Some(IpPayload::Udp(_))) {
                    return Err("UDPヘッダがない".into());
                }
                port(sport, false)?;
                port(dport, true)
            }
            Match::Icmp(n) => {
                let Some((ty, code)) = icmp_type(p) else { return Err("ICMPヘッダがない".into()) };
                let hit = n.v.0 == 255 || (n.v.0 == ty && (n.v.1 == 255 || n.v.1 == code));
                check(n.ok(hit), &|| format!("--icmp-type: パケットは {ty}/{code}"))
            }
            Match::Multiport(side, l) => {
                let Some((s, d)) = pair else { return Err("ポート番号がない".into()) };
                let has = |v: u16| l.v.iter().any(|r| r.0 <= v && v <= r.1);
                let hit = match side {
                    PortSide::Src => has(s),
                    PortSide::Dst => has(d),
                    PortSide::Either => has(s) || has(d),
                };
                check(l.ok(hit), &|| format!("multiport: パケットは {s} → {d}"))
            }
            Match::Ct(c) => {
                let e = skb.ct.and_then(|(id, _)| rt.ct.entries.get(&id));
                if let Some(m) = &c.state {
                    let mut bits = match skb.info() {
                        CtInfo::Invalid => 1,
                        CtInfo::New => 2,
                        CtInfo::Related => 4,
                        CtInfo::Established => 8,
                        CtInfo::Untracked => 16,
                    };
                    if let Some(e) = e {
                        bits |= if e.snat { 32 } else { 0 } | if e.dnat { 64 } else { 0 };
                    }
                    check(m.ok(m.v & bits != 0), &|| {
                        format!("{}: パケットは {}", if c.legacy { "--state" } else { "--ctstate" }, names(bits, &CT_STATES))
                    })?;
                }
                if c.proto.is_none() && c.status.is_none() && c.expire.is_none() && c.dir.is_none()
                    && c.addrs.iter().all(Option::is_none) && c.ports.iter().all(Option::is_none)
                {
                    return Ok(());
                }
                let Some(e) = e else { return Err("conntrack エントリがない".into()) };
                if let Some(n) = &c.proto {
                    check(n.ok(n.v == e.orig.proto), &|| format!("--ctproto: 接続は {}", e.orig.proto))?;
                }
                let ends = [e.orig.src, e.orig.dst, e.reply.src, e.reply.dst];
                for (i, end) in ends.iter().enumerate() {
                    if let Some(n) = &c.addrs[i] {
                        check(n.ok(n.v.contains(end.0)), &|| format!("{}: 接続は {}", CT_ADDRS[i], end.0))?;
                    }
                    if let Some(n) = &c.ports[i] {
                        check(n.ok(n.v.0 <= end.1 && end.1 <= n.v.1), &|| format!("{}: 接続は {}", CT_PORTS[i], end.1))?;
                    }
                }
                if let Some(n) = &c.status {
                    let have = if e.seen_reply { 4 } else { 0 } | if e.assured { 8 } else { 0 } | if e.confirmed { 16 } else { 0 };
                    let have = if have == 0 { 1 } else { have };
                    check(n.ok(n.v & have != 0), &|| format!("--ctstatus: 接続は {}", names(have, &CT_STATUS)))?;
                }
                if let Some(n) = &c.expire {
                    let left = (e.expires.saturating_sub(env.now) / SEC) as u32;
                    check(n.ok(n.v.0 <= left && left <= n.v.1), &|| format!("--ctexpire: 残り {left} 秒"))?;
                }
                if let Some(d) = c.dir {
                    check(skb.ct.is_some_and(|x| x.1 == d), &|| "--ctdir: 向きが違う".into())?;
                }
                Ok(())
            }
            Match::Limit { rate, burst } => {
                let fresh = !std::mem::replace(&mut st.started, true);
                check(rate.take(&mut st.bucket, *burst, env.now, fresh), &|| format!("limit: {} を超過", rate.text()))
            }
            Match::HashLimit { name, upto, rate, burst, mode, srcmask, dstmask } => {
                let (s, d) = pair.unwrap_or_default();
                let on = |i: usize, v: u32| if mode[i] { v } else { 0 };
                let key = [
                    on(0, u32::from(p.src) & crate::addr::prefix_mask(*srcmask)),
                    on(1, u32::from(s)),
                    on(2, u32::from(p.dst) & crate::addr::prefix_mask(*dstmask)),
                    on(3, u32::from(d)),
                ];
                let mut fresh = false;
                let b = rt.hashlimit.entry((name.clone(), key)).or_insert_with(|| {
                    fresh = true;
                    Bucket::default()
                });
                let within = rate.take(b, *burst, env.now, fresh);
                check(within == *upto, &|| {
                    format!("hashlimit {name}: {} の{}", rate.text(), if within { "範囲内" } else { "超過" })
                })
            }
            Match::Recent { op, seconds, hitcount, rttl, name, rsource } => {
                let ip = if *rsource { p.src } else { p.dst };
                let list = rt.recent.entry(name.clone()).or_default();
                let hit = match op.v {
                    RecentOp::Set => {
                        let e = list.entry(ip).or_default();
                        e.ttl = p.ttl;
                        e.stamps.push_back(env.now);
                        while e.stamps.len() > 20 {
                            e.stamps.pop_front();
                        }
                        true
                    }
                    RecentOp::Remove => list.remove(&ip).is_some(),
                    RecentOp::Rcheck | RecentOp::Update => match list.get_mut(&ip).filter(|e| !*rttl || e.ttl == p.ttl) {
                        None => false,
                        Some(e) => {
                            let since = seconds.map_or(0, |s| env.now.saturating_sub(u64::from(s) * SEC));
                            let hits = e.stamps.iter().filter(|t| **t >= since).count() as u32;
                            let hit = hits >= hitcount.unwrap_or(1).max(1);
                            if hit && op.v == RecentOp::Update {
                                e.stamps.push_back(env.now);
                                e.ttl = p.ttl;
                                while e.stamps.len() > 20 {
                                    e.stamps.pop_front();
                                }
                            }
                            hit
                        }
                    },
                };
                check(op.ok(hit), &|| format!("recent {name}: {ip} は条件に合わない"))
            }
            Match::ConnLimit { upto, n, mask, saddr } => {
                let m = crate::addr::prefix_mask(*mask);
                let of = |ip: Ipv4Addr| u32::from(ip) & m;
                let me = if *saddr { p.src } else { p.dst };
                let mine = skb.ct.map(|c| c.0);
                let others = rt.ct.confirmed().filter(|e| {
                    use super::conntrack::TcpCt;
                    Some(e.id) != mine
                        && !matches!(e.tcp, TcpCt::TimeWait | TcpCt::Close)
                        && of(if *saddr { e.orig.src.0 } else { e.orig.dst.0 }) == of(me)
                });
                let count = others.count() as u32 + 1;
                check((count <= *n) == *upto, &|| format!("connlimit: 現在 {count} 接続"))
            }
            Match::IpRange { src, dst } => {
                for (r, ip) in [(src, p.src), (dst, p.dst)] {
                    if let Some(n) = r {
                        check(n.ok(n.v.0 <= ip && ip <= n.v.1), &|| format!("iprange: パケットは {ip}"))?;
                    }
                }
                Ok(())
            }
            Match::Mac(m) => {
                let Some(mac) = skb.mac else { return Err("送信元MACがない".into()) };
                check(m.ok(m.v == mac), &|| format!("--mac-source: パケットは {mac}"))
            }
            Match::Mark(m) => check(m.ok(skb.mark & m.v.1 == m.v.0), &|| format!("--mark: パケットは {:#x}", skb.mark)),
            Match::ConnMark(m) => {
                let Some(e) = skb.ct.and_then(|(id, _)| rt.ct.entries.get(&id)) else {
                    return Err("conntrack エントリがない".into());
                };
                check(m.ok(e.mark & m.v.1 == m.v.0), &|| format!("connmark: 接続は {:#x}", e.mark))
            }
            Match::Comment(_) => Ok(()),
            Match::Length(l) => {
                let n = p.total_len() as u32;
                check(l.ok(l.v.0 <= n && n <= l.v.1), &|| format!("--length: パケットは {n}"))
            }
            Match::Ttl(op, v) => check(v.ok(p.ttl.cmp(&v.v) == *op), &|| format!("ttl: パケットは {}", p.ttl)),
            Match::Tos(t) => {
                let tos = p.dscp << 2;
                check(t.ok(tos & t.v.1 == t.v.0), &|| format!("--tos: パケットは {tos:#04x}"))
            }
            Match::Dscp(d) => check(d.ok(p.dscp == d.v), &|| format!("--dscp: パケットは {:#04x}", p.dscp)),
            Match::PktType(t) => check(t.ok(skb.pkttype == t.v), &|| format!("--pkt-type: パケットは {}", skb.pkttype.name())),
            Match::AddrType { src, dst, limit_in, limit_out } => {
                let limit = match (limit_in, limit_out) {
                    (true, _) => skb.iif.as_deref(),
                    (_, true) => skb.oif.as_deref(),
                    _ => None,
                };
                for (r, ip, name) in [(src, p.src, "--src-type"), (dst, p.dst, "--dst-type")] {
                    if let Some(n) = r {
                        let t = env.addr_type(ip, limit);
                        check(n.ok(n.v & (1 << t) != 0), &|| format!("{name}: {ip} は {}", ADDR_TYPES[t]))?;
                    }
                }
                Ok(())
            }
            Match::Text { pattern, from, to, icase, .. } => {
                // offsets count from the start of the IP header
                let bytes = p.encode();
                let end = bytes.len().min(to.saturating_add(pattern.v.len()));
                let hay = bytes.get(*from..end).unwrap_or(&[]);
                let n = pattern.v.len().max(1);
                let hit = hay.windows(n).any(|w| if *icase { w.eq_ignore_ascii_case(&pattern.v) } else { w == pattern.v });
                check(pattern.ok(hit), &|| "string: 文字列の条件に合わない".into())
            }
            Match::Time { start, stop, days, .. } => {
                let secs = env.now / SEC;
                let t = (secs % 86400) as u32;
                let day = (secs / 86400 + 3) % 7; // the epoch was a Thursday
                let inside = if start <= stop { *start <= t && t <= *stop } else { t >= *start || t <= *stop };
                check(inside, &|| format!("time: シミュレーション時刻は {}", clock(t)))?;
                match days {
                    Some(d) => check(d.ok(d.v & (1 << day) != 0), &|| format!("time: {} 曜日", DAYS[day as usize])),
                    None => Ok(()),
                }
            }
            Match::Owner { uid, gid } => {
                if !skb.local {
                    return Err("owner: 自分が送信したパケットではない".into());
                }
                for n in [uid, gid].into_iter().flatten() {
                    check(n.ok(n.v.0 == 0), &|| "owner: プロセスは root (0)".into())?;
                }
                Ok(())
            }
            Match::StatRandom(q) => {
                let x = f64::from(rt.rand()) / f64::from(u32::MAX);
                check(q.ok(x < q.v), &|| "statistic: 乱数で不一致".into())
            }
            Match::StatNth { every, packet } => {
                let k = st.nth % every.v.max(1);
                st.nth += 1;
                check(every.ok(k == *packet), &|| format!("statistic: {} 個中 {} 番目", every.v, k))
            }
            Match::Quota(q) => {
                let len = p.total_len() as u64;
                let hit = st.quota + len <= q.v;
                st.quota = if hit { st.quota + len } else { q.v };
                check(q.ok(hit), &|| format!("quota: {} bytes を使い切った", q.v))
            }
            Match::ConnBytes { range, dir, mode } => {
                let Some(e) = skb.ct.and_then(|(id, _)| rt.ct.entries.get(&id)) else {
                    return Err("conntrack エントリがない".into());
                };
                let [o, r] = e.counters;
                let (pk, by) = match dir {
                    Some(Dir::Original) => o,
                    Some(Dir::Reply) => r,
                    None => (o.0 + r.0, o.1 + r.1),
                };
                let v = [pk, by, by / pk.max(1)][*mode as usize];
                check(range.ok(range.v.0 <= v && v <= range.v.1), &|| format!("connbytes: 現在 {v}"))
            }
            Match::TcpMss(m) => {
                let mss = match p.l4() {
                    Some(IpPayload::Tcp(t)) => t.mss,
                    _ => None,
                };
                let Some(v) = mss else { return Err("MSSオプションがない".into()) };
                check(m.ok(m.v.0 <= u32::from(v) && u32::from(v) <= m.v.1), &|| format!("--mss: パケットは {v}"))
            }
            Match::RpFilter { loose, invert } => {
                let ok = if *loose { skb.rpf.1 } else { skb.rpf.0 };
                check(ok != *invert, &|| format!("rpfilter: 逆方向の経路検査は{}", if ok { "合格" } else { "不合格" }))
            }
        }
    }
}

pub(crate) fn tcp_udp_ports(p: &Ipv4Packet) -> Option<(u16, u16)> {
    match p.l4()? {
        IpPayload::Tcp(t) => Some((t.src_port, t.dst_port)),
        IpPayload::Udp(u) => Some((u.src_port, u.dst_port)),
        _ => None,
    }
}

pub(crate) fn icmp_type(p: &Ipv4Packet) -> Option<(u8, u8)> {
    match p.l4()? {
        IpPayload::Icmp(i) => Some(match i {
            IcmpPacket::EchoRequest { .. } => (8, 0),
            IcmpPacket::EchoReply { .. } => (0, 0),
            IcmpPacket::DestUnreachable { code, .. } => (3, *code),
            IcmpPacket::TimeExceeded { .. } => (11, 0),
        }),
        _ => None,
    }
}

impl RuleSpec {
    pub fn needs_conntrack(&self) -> bool {
        matches!(
            self.target,
            Target::ConnMarkSet { .. } | Target::ConnMarkSave { .. } | Target::ConnMarkRestore { .. } | Target::NoTrack { .. }
        ) || self
            .matches
            .iter()
            .any(|m| matches!(m, Match::Ct(_) | Match::ConnLimit { .. } | Match::ConnMark(_) | Match::ConnBytes { .. }))
    }

    /// Everything after the chain name, as `iptables-save` writes it.
    pub fn args(&self) -> String {
        let mut s = self.match_args();
        if self.target != Target::None {
            let flag = if matches!(self.target, Target::Goto(_)) { "-g" } else { "-j" };
            let _ = write!(s, " {flag} {}{}", self.target.name(), self.target.options());
        }
        s
    }

    pub fn match_args(&self) -> String {
        let mut s = String::new();
        if let Some(n) = &self.src {
            let _ = write!(s, " {}-s {}", n.bang(), n.v);
        }
        if let Some(n) = &self.dst {
            let _ = write!(s, " {}-d {}", n.bang(), n.v);
        }
        if let Some(n) = &self.iif {
            let _ = write!(s, " {}-i {}", n.bang(), n.v.0);
        }
        if let Some(n) = &self.oif {
            let _ = write!(s, " {}-o {}", n.bang(), n.v.0);
        }
        if let Some(n) = &self.proto {
            let _ = write!(s, " {}-p {}", n.bang(), proto_arg(n.v));
        }
        if let Some(neg) = self.frag {
            s.push_str(if neg { " ! -f" } else { " -f" });
        }
        for m in &self.matches {
            let _ = write!(s, " -m {}{}", m.module(), m.args());
        }
        s
    }

    /// The last column of `iptables -L`.
    pub fn extra(&self) -> String {
        let mut s = String::new();
        for m in &self.matches {
            let a = m.args();
            let a = a.trim_start();
            let text = match m {
                Match::Tcp { .. } | Match::Udp { .. } => {
                    format!("{} {}", m.module(), a.replace("! --", "!").replace("--dport ", "dpt:").replace("--sport ", "spt:").replace("--tcp-flags ", "flags:"))
                }
                Match::Multiport(..) => format!("multiport {}", a.replace("--", "")),
                Match::Comment(c) => format!("/* {c} */"),
                Match::Ct(_) => a.replace("--", ""),
                Match::Icmp(_) => a.replace("--icmp-type ", "icmptype "),
                _ => format!("{} {}", m.module(), a.replace("--", "")),
            };
            let _ = write!(s, "{} ", text.trim());
        }
        let o = self.target.options();
        let o = o.trim_start().replace("--to-source ", "to:").replace("--to-destination ", "to:").replace("--reject-with", "reject-with");
        s.push_str(&o);
        if matches!(self.target, Target::Goto(_)) {
            s.push_str("[goto] ");
        }
        s.trim_end().to_string()
    }
}

impl Rule {
    /// Does the packet match? Err: the first condition that failed.
    pub(crate) fn eval(&mut self, skb: &Skb, env: &NfEnv, rt: &mut NfRuntime) -> Result<(), String> {
        let (r, p) = (&self.spec, &skb.p);
        if let Some(n) = &r.src {
            if !n.ok(n.v.contains(p.src)) {
                return Err(format!("-s: パケットは {}", p.src));
            }
        }
        if let Some(n) = &r.dst {
            if !n.ok(n.v.contains(p.dst)) {
                return Err(format!("-d: パケットは {}", p.dst));
            }
        }
        if let Some(n) = &r.iif {
            if !n.ok(n.v.hit(skb.iif.as_deref())) {
                return Err(format!("-i: 入力は {}", skb.iif.as_deref().unwrap_or("なし")));
            }
        }
        if let Some(n) = &r.oif {
            if !n.ok(n.v.hit(skb.oif.as_deref())) {
                return Err(format!("-o: 出力は {}", skb.oif.as_deref().unwrap_or("なし")));
            }
        }
        if let Some(n) = &r.proto {
            let v = p.payload.proto();
            if !n.ok(n.v == v) {
                return Err(format!("-p: パケットは {}", proto_arg(v)));
            }
        }
        if let Some(neg) = r.frag {
            let later = matches!(&p.payload, IpPayload::Fragment(f) if f.offset > 0);
            if later == neg {
                return Err("-f: フラグメントの条件に合わない".into());
            }
        }
        for m in &self.spec.matches {
            m.eval(skb, env, rt, &mut self.st)?;
        }
        Ok(())
    }
}
