//! `ipset`: named sets of addresses, ports and so on, used by `-m set` and
//! `-j SET`.

use super::parse::{net, port, proto, Result};
use super::pkt::{bits, from_bits, is_icmp, mask, Pkt};
use super::rule::{proto_arg, quote, Net};
use crate::addr::MacAddr;
use crate::{SimTime, SEC};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::Write as _;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dim {
    Ip,
    Net,
    Port,
    Mac,
    Mark,
    Iface,
    Set,
}

/// The set types the kernel offers.
const TYPES: [(&str, &[Dim]); 16] = {
    use Dim::*;
    [
        ("hash:ip", &[Ip]),
        ("hash:net", &[Net]),
        ("hash:mac", &[Mac]),
        ("hash:ip,mac", &[Ip, Mac]),
        ("hash:ip,mark", &[Ip, Mark]),
        ("hash:ip,port", &[Ip, Port]),
        ("hash:net,port", &[Net, Port]),
        ("hash:net,net", &[Net, Net]),
        ("hash:net,iface", &[Net, Iface]),
        ("hash:ip,port,ip", &[Ip, Port, Ip]),
        ("hash:ip,port,net", &[Ip, Port, Net]),
        ("hash:net,port,net", &[Net, Port, Net]),
        ("bitmap:ip", &[Ip]),
        ("bitmap:ip,mac", &[Ip, Mac]),
        ("bitmap:port", &[Port]),
        ("list:set", &[Set]),
    ]
};

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Net(Net),
    /// Protocol (0 in a bitmap) and port, or ICMP type << 8 | code.
    Port(u8, u16),
    Mac(MacAddr),
    Mark(u32),
    Iface(String),
    Set(String),
}

impl std::fmt::Display for Val {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Val::Net(n) if n.is_host() => write!(f, "{}", n.addr),
            Val::Net(n) => write!(f, "{n}"),
            Val::Port(0, p) => write!(f, "{p}"),
            Val::Port(x, p) if is_icmp(*x) => write!(f, "{}:{}/{}", proto_arg(*x), p >> 8, p & 255),
            Val::Port(x, p) => write!(f, "{}:{p}", proto_arg(*x)),
            Val::Mac(m) => write!(f, "{}", m.to_string().to_uppercase()),
            Val::Mark(m) => write!(f, "{m:#010x}"),
            Val::Iface(s) | Val::Set(s) => f.write_str(s),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub v: Vec<Val>,
    pub nomatch: bool,
    /// When the entry disappears; None: never.
    pub expires: Option<SimTime>,
    /// Its lifetime in seconds when it was added.
    pub ttl: Option<u64>,
    pub pkts: u64,
    pub bytes: u64,
    pub comment: String,
    /// Added by `-j SET`: gone when the simulation is reset.
    pub dynamic: bool,
}

impl Entry {
    pub fn text(&self) -> String {
        self.v.iter().map(Val::to_string).collect::<Vec<_>>().join(",")
    }
}

#[derive(Clone, Debug)]
pub struct IpSet {
    pub name: String,
    pub kind: &'static str,
    pub dims: &'static [Dim],
    pub v6: bool,
    /// Default lifetime in seconds; None: the set has no timeouts.
    pub timeout: Option<u64>,
    pub counters: bool,
    pub comments: bool,
    pub forceadd: bool,
    /// bitmap:*: the first and last element.
    pub range: Option<(u128, u128)>,
    pub netmask: Option<u8>,
    pub maxelem: usize,
    pub hashsize: u32,
    pub entries: Vec<Entry>,
}

/// How a rule looks a packet up: which set, and per dimension source (true)
/// or destination.
#[derive(Clone, Debug, PartialEq)]
pub struct SetRef {
    pub name: String,
    pub src: Vec<bool>,
}

impl SetRef {
    pub(crate) fn parse(name: String, flags: &str) -> Result<SetRef> {
        let src = flags.split(',').map(|f| match f {
            "src" => Ok(true),
            "dst" => Ok(false),
            _ => Err("You must spefify (the comma separated list of) 'src' or 'dst'.".to_string()),
        });
        let src: Vec<bool> = src.collect::<Result<_>>()?;
        if src.len() > 6 {
            return Err("Can't be more src/dst options than 6.".into());
        }
        Ok(SetRef { name, src })
    }
}

impl std::fmt::Display for SetRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let dirs: Vec<_> = self.src.iter().map(|s| if *s { "src" } else { "dst" }).collect();
        write!(f, "{} {}", quote(&self.name), dirs.join(","))
    }
}

/// What the packet side of a lookup needs besides the packet.
pub(crate) struct Meta<'a> {
    pub mac: Option<MacAddr>,
    pub mark: u32,
    pub iif: Option<&'a str>,
    pub oif: Option<&'a str>,
    pub now: SimTime,
}

#[derive(Clone, Debug, Default)]
pub struct IpSets {
    pub sets: Vec<IpSet>,
}

impl PartialEq for IpSets {
    fn eq(&self, o: &Self) -> bool {
        self.save(None, None) == o.save(None, None)
    }
}

const NO_SET: &str = "The set with the given name does not exist";

fn live(e: &Entry, now: SimTime) -> bool {
    e.expires.is_none_or(|t| t > now)
}

impl IpSet {
    /// The packet's values in this set's dimensions.
    fn key(&self, p: &Pkt, dirs: &[bool], m: &Meta) -> Option<Vec<Val>> {
        let uses_ip = self.dims.iter().any(|d| matches!(d, Dim::Ip | Dim::Net));
        if (uses_ip && self.v6 != p.is_v6()) || dirs.len() < self.dims.len() {
            return None;
        }
        self.dims
            .iter()
            .zip(dirs)
            .map(|(d, src)| {
                Some(match d {
                    Dim::Ip | Dim::Net => Val::Net(Net::host(if *src { p.src() } else { p.dst() })),
                    Dim::Port => {
                        let proto = if self.kind == "bitmap:port" { 0 } else { p.proto() };
                        match (p.icmp_type(), p.ports()) {
                            (Some((t, c)), _) if proto != 0 => Val::Port(proto, u16::from(t) << 8 | u16::from(c)),
                            (_, Some((s, d))) => Val::Port(proto, if *src { s } else { d }),
                            _ => return None,
                        }
                    }
                    Dim::Mac if *src => Val::Mac(m.mac?),
                    Dim::Mac => return None,
                    Dim::Mark => Val::Mark(m.mark),
                    Dim::Iface => Val::Iface((if *src { m.iif } else { m.oif })?.into()),
                    Dim::Set => return None,
                })
            })
            .collect()
    }

    fn masked(&self, mut v: Vec<Val>) -> Vec<Val> {
        if let (Some(n), Some(Val::Net(x))) = (self.netmask, v.first_mut()) {
            x.addr = from_bits(x.addr, bits(x.addr) & mask(self.v6, n));
        }
        v
    }

    /// The most specific entry containing `key`.
    fn find(&self, key: &[Val], now: SimTime) -> Option<usize> {
        let hit = |e: &Entry| {
            e.v.iter().zip(key).all(|(a, b)| match (a, b) {
                (Val::Net(n), Val::Net(h)) => n.contains(h.addr),
                (Val::Iface(n), Val::Iface(h)) => n == h,
                (a, b) => a == b,
            })
        };
        let width = |e: &Entry| e.v.iter().map(|v| if let Val::Net(n) = v { n.mask.count_ones() } else { 0 }).sum::<u32>();
        (0..self.entries.len()).filter(|&i| live(&self.entries[i], now) && hit(&self.entries[i])).max_by_key(|&i| width(&self.entries[i]))
    }

    fn parse(&self, text: &str) -> Result<Vec<Vec<Val>>> {
        let parts: Vec<&str> = text.split(',').collect();
        if parts.len() != self.dims.len() {
            return Err(format!("Syntax error: {} の要素は「{}」の形で指定します", self.kind, self.kind.split(':').nth(1).unwrap_or("")));
        }
        let mut out: Vec<Vec<Val>> = vec![vec![]];
        for (d, s) in self.dims.iter().zip(parts) {
            let vals = self.dim(*d, s)?;
            if out.len() * vals.len() > 65536 {
                return Err("範囲が広すぎます (65536 要素まで)".into());
            }
            out = out.iter().flat_map(|o| vals.iter().map(|v| [o.as_slice(), std::slice::from_ref(v)].concat())).collect();
        }
        Ok(out)
    }

    fn dim(&self, d: Dim, s: &str) -> Result<Vec<Val>> {
        let hosts = |a: IpAddr, b: u128| {
            if b < bits(a) || b - bits(a) >= 65536 {
                return Err(format!("Syntax error: 不正な範囲か、65536 要素を超えています: {s}"));
            }
            Ok((bits(a)..=b).map(|n| Val::Net(Net::host(from_bits(a, n)))).collect())
        };
        let same = |ip: IpAddr| {
            if ip.is_ipv6() == self.v6 {
                return Ok(ip);
            }
            Err(format!("Syntax error: {s} はこのセットのアドレスファミリ ({}) と違います", if self.v6 { "inet6" } else { "inet" }))
        };
        let parse_ip = |s: &str| s.parse::<IpAddr>().map_err(|_| format!("Syntax error: cannot parse {s}: resolving to address failed")).and_then(same);
        Ok(match d {
            Dim::Ip | Dim::Net => {
                if let Some((a, b)) = s.split_once('-').filter(|_| !self.v6) {
                    return hosts(parse_ip(a)?, bits(parse_ip(b)?));
                }
                let n = if s.contains('/') {
                    parse_ip(s.split('/').next().unwrap_or(""))?;
                    net(s, self.v6)?
                } else {
                    Net::host(parse_ip(s)?)
                };
                if d == Dim::Net {
                    if n.mask == 0 && self.kind != "hash:net,iface" {
                        return Err("The value of the CIDR parameter of the IP address is invalid".into());
                    }
                    return Ok(vec![Val::Net(n)]);
                }
                let last = bits(n.addr) | (mask(self.v6, if self.v6 { 128 } else { 32 }) & !n.mask);
                return hosts(n.addr, last);
            }
            Dim::Port => {
                let (pr, rest) = match s.split_once(':') {
                    Some((p, r)) => (proto(p)?, r),
                    None => (if self.kind == "bitmap:port" { 0 } else { 6 }, s),
                };
                if is_icmp(pr) {
                    let (t, c) = rest.split_once('/').ok_or_else(|| format!("Syntax error: ICMP は type/code で指定します: {s}"))?;
                    let n = |x: &str| x.parse::<u8>().map(u16::from).map_err(|_| format!("Syntax error: {s}"));
                    return Ok(vec![Val::Port(pr, n(t)? << 8 | n(c)?)]);
                }
                let (a, b) = rest.split_once('-').unwrap_or((rest, rest));
                let (a, b) = (port(a)?, port(b)?);
                (a.min(b)..=a.max(b)).map(|p| Val::Port(pr, p)).collect()
            }
            Dim::Mac => {
                let b: Vec<u8> = s.split(':').filter_map(|h| u8::from_str_radix(h, 16).ok()).collect();
                vec![Val::Mac(MacAddr(b.try_into().map_err(|_| format!("Syntax error: cannot parse MAC address {s}"))?))]
            }
            Dim::Mark => vec![Val::Mark(super::parse::num(s, "mark")?)],
            Dim::Iface => vec![Val::Iface(s.into())],
            Dim::Set => vec![Val::Set(s.into())],
        })
    }

    fn header(&self, save: bool) -> String {
        let mut s = String::new();
        if self.kind.starts_with("hash:") {
            if self.kind != "hash:mac" {
                let _ = write!(s, "family {} ", if self.v6 { "inet6" } else { "inet" });
            }
            let _ = write!(s, "hashsize {} maxelem {}", self.hashsize, self.maxelem);
        } else if let Some((a, b)) = self.range {
            let show = |n: u128| {
                if self.kind == "bitmap:port" { n.to_string() } else { from_bits(IpAddr::from([0, 0, 0, 0]), n).to_string() }
            };
            let _ = write!(s, "range {}-{}", show(a), show(b));
        } else {
            let _ = write!(s, "size {}", self.maxelem);
        }
        if let Some(n) = self.netmask {
            let _ = write!(s, " netmask {n}");
        }
        if let Some(t) = self.timeout {
            let _ = write!(s, " timeout {t}");
        }
        for (on, name) in [(self.counters, "counters"), (self.comments, "comment"), (self.forceadd, "forceadd")] {
            if on {
                let _ = write!(s, " {name}");
            }
        }
        if save { s } else { s.trim().into() }
    }

    fn entry_text(&self, e: &Entry, now: Option<SimTime>) -> String {
        let mut s = e.text();
        if self.timeout.is_some() {
            let _ = write!(s, " timeout {}", now.map_or(e.ttl, |now| e.expires.map(|t| t.saturating_sub(now).div_ceil(SEC))).unwrap_or(0));
        }
        if self.counters {
            let _ = write!(s, " packets {} bytes {}", e.pkts, e.bytes);
        }
        if !e.comment.is_empty() {
            let _ = write!(s, " comment \"{}\"", e.comment);
        }
        if e.nomatch {
            s.push_str(" nomatch");
        }
        s
    }
}

impl IpSets {
    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }
    pub fn get(&self, name: &str) -> Option<&IpSet> {
        self.sets.iter().find(|s| s.name == name)
    }
    fn at(&self, name: &str) -> Result<usize> {
        self.sets.iter().position(|s| s.name == name).ok_or_else(|| NO_SET.into())
    }

    /// The entry (set index, entry index) the packet is in.
    pub(crate) fn lookup(&self, r: &SetRef, p: &Pkt, m: &Meta) -> Option<(usize, usize)> {
        let i = self.at(&r.name).ok()?;
        let set = &self.sets[i];
        if set.kind == "list:set" {
            // the first member that has it
            return set.entries.iter().filter(|e| live(e, m.now)).find_map(|e| {
                let Some(Val::Set(n)) = e.v.first() else { return None };
                self.lookup(&SetRef { name: n.clone(), src: r.src.clone() }, p, m)
            });
        }
        let key = set.masked(set.key(p, &r.src, m)?);
        set.find(&key, m.now).map(|e| (i, e))
    }

    /// `-j SET --add-set`.
    pub(crate) fn add_packet(&mut self, r: &SetRef, p: &Pkt, m: &Meta, exist: bool, timeout: Option<u64>) -> Option<String> {
        let i = self.at(&r.name).ok()?;
        let set = &self.sets[i];
        if set.kind == "list:set" {
            let members: Vec<String> = set.entries.iter().map(Entry::text).collect();
            return members.into_iter().find_map(|name| self.add_packet(&SetRef { name, src: r.src.clone() }, p, m, exist, timeout));
        }
        let key = set.masked(set.key(p, &r.src, m)?);
        let text = key.iter().map(Val::to_string).collect::<Vec<_>>().join(",");
        self.insert(i, key, exist, timeout, m.now, true).ok()?;
        Some(text)
    }

    pub(crate) fn del_packet(&mut self, r: &SetRef, p: &Pkt, m: &Meta) -> Option<String> {
        let (i, e) = self.lookup(r, p, m)?;
        Some(self.sets[i].entries.remove(e).text())
    }

    fn insert(&mut self, i: usize, v: Vec<Val>, exist: bool, timeout: Option<u64>, now: SimTime, dynamic: bool) -> Result<&mut Entry> {
        let set = &mut self.sets[i];
        set.entries.retain(|e| live(e, now));
        let ttl = match (set.timeout, timeout) {
            (None, Some(_)) => return Err("Timeout cannot be used: set was created without timeout support".into()),
            (d, t) => t.or(d).filter(|t| *t > 0),
        };
        let expires = ttl.map(|t| now + t * SEC);
        if let Some((lo, hi)) = set.range {
            let n = match &v[0] {
                Val::Net(n) => bits(n.addr),
                Val::Port(_, p) => u128::from(*p),
                _ => lo,
            };
            if n < lo || n > hi {
                return Err("Element is out of the range of the set".into());
            }
        }
        if let Some(k) = set.entries.iter().position(|e| e.v == v) {
            if !exist {
                return Err("Element cannot be added to the set: it's already added".into());
            }
            let e = &mut set.entries[k];
            (e.expires, e.ttl) = (expires, ttl);
            return Ok(e);
        }
        if set.entries.len() >= set.maxelem && set.range.is_none() {
            if !set.forceadd {
                return Err("Hash is full, cannot add more elements".into());
            }
            set.entries.remove(0);
        }
        set.entries.push(Entry { v, nomatch: false, expires, ttl, pkts: 0, bytes: 0, comment: String::new(), dynamic });
        Ok(set.entries.last_mut().unwrap())
    }

    /// Forget what the packets did.
    pub fn reset_runtime(&mut self) {
        for s in &mut self.sets {
            s.entries.retain(|e| !e.dynamic);
            for e in &mut s.entries {
                (e.pkts, e.bytes) = (0, 0);
                // the clock starts again
                e.expires = e.ttl.map(|t| t * SEC);
            }
        }
    }

    /// `ipset save`.
    /// Without a time the entries keep the lifetime they were added with.
    pub fn save(&self, only: Option<&str>, now: Option<SimTime>) -> String {
        let mut s = String::new();
        // lists after the sets they name
        let order = |list: bool| self.sets.iter().filter(move |x| (x.kind == "list:set") == list);
        for x in order(false).chain(order(true)).filter(|x| only.is_none_or(|n| n == x.name)) {
            let _ = writeln!(s, "create {} {} {}", x.name, x.kind, x.header(true));
            for e in x.entries.iter().filter(|e| now.is_none_or(|n| live(e, n))) {
                let _ = writeln!(s, "add {} {}", x.name, x.entry_text(e, now));
            }
        }
        s
    }

    /// Run `ipset` with these arguments. `used` counts the references of the
    /// iptables rules to a set.
    pub fn command(&mut self, args: &[String], stdin: Option<&str>, now: SimTime, used: &dyn Fn(&str) -> usize) -> Result<String> {
        let mut exist = false;
        let mut terse = false;
        let mut names = false;
        let mut w: Vec<&str> = Vec::new();
        for a in args {
            match a.as_str() {
                "-exist" | "-!" | "--exist" => exist = true,
                "-t" | "-terse" => terse = true,
                "-n" | "-name" => names = true,
                "-q" | "-quiet" | "-s" | "-sorted" | "-r" | "-resolve" => {}
                x => w.push(x),
            }
        }
        let refs = |sets: &IpSets, n: &str| {
            used(n) + sets.sets.iter().flat_map(|s| &s.entries).flat_map(|e| &e.v).filter(|v| matches!(v, Val::Set(x) if x == n)).count()
        };
        let Some((&cmd, rest)) = w.split_first() else { return Err(USAGE.into()) };
        match (cmd, rest) {
            ("create" | "n" | "-N" | "new", [name, kind, opts @ ..]) => {
                let set = new_set(name, kind, opts)?;
                match self.get(name) {
                    Some(old) if exist && old.kind == set.kind && old.header(true) == set.header(true) => return Ok(String::new()),
                    Some(_) => return Err("Set cannot be created: set with the same name already exists".into()),
                    None => self.sets.push(set),
                }
            }
            ("add" | "a" | "-A", [name, elem, opts @ ..]) => {
                let i = self.at(name)?;
                let (mut timeout, mut nomatch, mut comment, mut count) = (None, false, String::new(), (0, 0));
                let mut it = opts.iter();
                while let Some(o) = it.next() {
                    let mut val = || it.next().copied().ok_or_else(|| format!("Syntax error: {o} の値がありません"));
                    match *o {
                        "timeout" => timeout = Some(super::parse::num(val()?, "timeout")?),
                        "nomatch" => nomatch = true,
                        "comment" => comment = val()?.into(),
                        "packets" => count.0 = super::parse::num(val()?, "packets")?,
                        "bytes" => count.1 = super::parse::num(val()?, "bytes")?,
                        "before" | "after" => return Err(format!("{o}: 未対応です (list:set は追加した順に調べます)")),
                        x => return Err(format!("Unknown argument: `{x}'")),
                    }
                }
                if nomatch && !self.sets[i].dims.contains(&Dim::Net) {
                    return Err("nomatch は hash:net 系のセットでだけ使えます".into());
                }
                if !comment.is_empty() && !self.sets[i].comments {
                    return Err("Comment cannot be used: set was created without comment support".into());
                }
                let values = self.sets[i].parse(elem)?;
                let many = values.len() > 1;
                let mut work = self.clone();
                for v in values {
                    if let Some(Val::Set(n)) = v.first() {
                        if work.get(n).ok_or("Set to be added/deleted/tested as element does not exist.")?.kind == "list:set" {
                            return Err("Sets of type list:set cannot be added to the set.".into());
                        }
                    }
                    let v = work.sets[i].masked(v);
                    let e = work.insert(i, v, exist || many, timeout, now, false)?;
                    (e.nomatch, e.comment, e.dynamic) = (nomatch, comment.clone(), false);
                    (e.pkts, e.bytes) = count;
                }
                *self = work;
            }
            ("del" | "d" | "-D", [name, elem, ..]) => {
                let i = self.at(name)?;
                let values = self.sets[i].parse(elem)?;
                let before = self.sets[i].entries.len();
                let set = &mut self.sets[i];
                let values: Vec<_> = values.into_iter().map(|v| set.masked(v)).collect();
                set.entries.retain(|e| live(e, now) && !values.contains(&e.v));
                if set.entries.len() == before && !exist {
                    return Err("Element cannot be deleted from the set: it's not added".into());
                }
            }
            ("test" | "-T", [name, elem, ..]) => {
                let set = &self.sets[self.at(name)?];
                let key = set.masked(set.parse(elem)?.swap_remove(0));
                let hit = set.find(&key, now).is_some_and(|e| !set.entries[e].nomatch);
                return if hit { Ok(format!("{elem} is in set {name}.")) } else { Err(format!("{elem} is NOT in set {name}.")) };
            }
            ("list" | "l" | "-L", rest) => {
                let only = rest.first().copied();
                if let Some(n) = only {
                    self.at(n)?;
                }
                let mut s = String::new();
                for x in self.sets.iter().filter(|x| only.is_none_or(|n| n == x.name)) {
                    if names {
                        let _ = writeln!(s, "{}", x.name);
                        continue;
                    }
                    let alive: Vec<_> = x.entries.iter().filter(|e| live(e, now)).collect();
                    let _ = writeln!(
                        s,
                        "{}Name: {}\nType: {}\nHeader: {}\nReferences: {}\nNumber of entries: {}",
                        if s.is_empty() { "" } else { "\n" },
                        x.name,
                        x.kind,
                        x.header(false),
                        refs(self, &x.name),
                        alive.len()
                    );
                    if !terse {
                        s.push_str("Members:\n");
                        for e in alive {
                            let _ = writeln!(s, "{}", x.entry_text(e, Some(now)));
                        }
                    }
                }
                return Ok(s);
            }
            ("save" | "-S", rest) => {
                if let Some(n) = rest.first() {
                    self.at(n)?;
                }
                return Ok(self.save(rest.first().copied(), Some(now)));
            }
            ("restore" | "-R", _) => {
                let text = stdin.ok_or("restore: 標準入力がありません (ipset restore < ファイル)")?;
                let mut work = self.clone();
                for (n, line) in text.lines().enumerate() {
                    let mut args = super::parse::split(line)?;
                    if args.is_empty() {
                        continue;
                    }
                    if exist {
                        args.push("-exist".into());
                    }
                    work.command(&args, None, now, used).map_err(|e| format!("Error in line {}: {e}", n + 1))?;
                }
                *self = work;
            }
            ("flush" | "f" | "-F", rest) => {
                let only = rest.first().map(|n| self.at(n)).transpose()?;
                for (i, s) in self.sets.iter_mut().enumerate() {
                    if only.is_none_or(|o| o == i) {
                        s.entries.clear();
                    }
                }
            }
            ("destroy" | "x" | "-X", rest) => {
                const BUSY: &str = "Set cannot be destroyed: it is in use by a kernel component";
                match rest.first() {
                    Some(n) => {
                        let i = self.at(n)?;
                        if refs(self, n) > 0 {
                            return Err(BUSY.into());
                        }
                        self.sets.remove(i);
                    }
                    None => {
                        if self.sets.iter().any(|s| used(&s.name) > 0) {
                            return Err(BUSY.into());
                        }
                        self.sets.clear();
                    }
                }
            }
            ("rename" | "e" | "-E", [from, to]) => {
                let i = self.at(from)?;
                if self.get(to).is_some() {
                    return Err("Set cannot be renamed: a set with the new name already exists".into());
                }
                if refs(self, from) > 0 {
                    return Err("Set cannot be renamed: it is in use by a kernel component".into());
                }
                self.sets[i].name = to.to_string();
            }
            ("swap" | "w" | "-W", [a, b]) => {
                let (i, j) = (self.at(a)?, self.at(b)?);
                if self.sets[i].v6 != self.sets[j].v6 || self.sets[i].kind != self.sets[j].kind {
                    return Err("The sets cannot be swapped: they type does not match".into());
                }
                // the rules keep their name, so only the contents change place
                let (x, y) = (self.sets[i].name.clone(), self.sets[j].name.clone());
                self.sets.swap(i, j);
                (self.sets[i].name, self.sets[j].name) = (x, y);
            }
            ("version" | "-v" | "--version", _) => return Ok("ipset v7 (yy-network エミュレーション)".into()),
            ("help" | "-h" | "--help", _) => return Ok(USAGE.into()),
            _ => return Err(USAGE.into()),
        }
        Ok(String::new())
    }
}

const USAGE: &str = "使い方: ipset create 名前 種類 [family inet|inet6] [timeout 秒] [counters] [comment] [range 範囲]\n\
  ipset add|del|test 名前 要素 [timeout 秒] [nomatch] [comment 文字列] [-exist]\n\
  ipset list|save|flush|destroy [名前] | rename 旧 新 | swap A B | restore < ファイル\n\
種類: hash:ip hash:net hash:mac hash:ip,mac hash:ip,mark hash:ip,port hash:net,port hash:net,net hash:net,iface\n\
  hash:ip,port,ip hash:ip,port,net hash:net,port,net bitmap:ip bitmap:ip,mac bitmap:port list:set";

fn new_set(name: &str, kind: &str, opts: &[&str]) -> Result<IpSet> {
    if name.is_empty() || name.len() > 31 {
        return Err("Syntax error: setname は 31 文字以内です".into());
    }
    let kind = match kind {
        "iphash" => "hash:ip",
        "nethash" => "hash:net",
        "portmap" => "bitmap:port",
        k => k,
    };
    let &(kind, dims) = TYPES.iter().find(|t| t.0 == kind).ok_or_else(|| format!("Syntax error: unknown settype {kind}"))?;
    let mut s = IpSet {
        name: name.into(),
        kind,
        dims,
        v6: false,
        timeout: None,
        counters: false,
        comments: false,
        forceadd: false,
        range: None,
        netmask: None,
        maxelem: if kind == "list:set" { 8 } else { 65536 },
        hashsize: 1024,
        entries: vec![],
    };
    let bitmap = kind.starts_with("bitmap:");
    let mut it = opts.iter();
    while let Some(o) = it.next() {
        let mut val = || it.next().copied().ok_or_else(|| format!("Syntax error: {o} の値がありません"));
        match *o {
            "family" | "-6" if !bitmap => {
                s.v6 = *o == "-6"
                    || match val()? {
                        "inet" | "ipv4" => false,
                        "inet6" | "ipv6" => true,
                        x => return Err(format!("Syntax error: unknown INET family {x}")),
                    }
            }
            "timeout" => s.timeout = Some(super::parse::num(val()?, "timeout")?),
            "maxelem" | "size" => s.maxelem = super::parse::num::<u32>(val()?, o)? as usize,
            "hashsize" => s.hashsize = super::parse::num(val()?, o)?,
            "netmask" => s.netmask = Some(super::parse::num(val()?, o)?),
            "bucketsize" | "initval" | "markmask" => {
                val()?;
            }
            "counters" => s.counters = true,
            "comment" => s.comments = true,
            "forceadd" => s.forceadd = true,
            "range" if bitmap => {
                let v = val()?;
                let pair = if kind == "bitmap:port" {
                    let (a, b) = v.split_once('-').ok_or("Syntax error: range は 開始-終了 で指定します")?;
                    (u128::from(port(a)?), u128::from(port(b)?))
                } else if let Some((a, b)) = v.split_once('-') {
                    let ip = |s: &str| s.parse::<std::net::Ipv4Addr>().map(|a| bits(a.into())).map_err(|_| format!("Syntax error: {s}"));
                    (ip(a)?, ip(b)?)
                } else {
                    let n = net(v, false)?;
                    (bits(n.addr), bits(n.addr) | (mask(false, 32) & !n.mask))
                };
                if pair.0 > pair.1 || pair.1 - pair.0 > 65535 {
                    return Err("The range you specified exceeds the size limit of the set type".into());
                }
                s.range = Some(pair);
            }
            "skbinfo" => return Err("skbinfo は未対応です".into()),
            x => return Err(format!("Unknown argument: `{x}'")),
        }
    }
    if bitmap && s.range.is_none() {
        return Err("Syntax error: range が必要です (例: range 192.168.0.0/24)".into());
    }
    Ok(s)
}

// Saved as the commands that would rebuild the sets.
impl Serialize for IpSets {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let mut plain = self.clone();
        for x in &mut plain.sets {
            x.entries.retain(|e| !e.dynamic);
        }
        plain.save(None, None).lines().collect::<Vec<_>>().serialize(s)
    }
}

impl<'de> Deserialize<'de> for IpSets {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = Vec::<String>::deserialize(d)?.join("\n");
        let mut s = IpSets::default();
        s.command(&["restore".into()], Some(&text), 0, &|_| 0).map_err(serde::de::Error::custom)?;
        Ok(s)
    }
}
