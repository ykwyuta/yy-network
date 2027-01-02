//! Numbers about many packets, and what belongs together.

use super::dissect::{Field, Value};
use super::follow::{find_ip, Reasm};
use super::{Level, Packet, Session};
use crate::SimTime;
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Kind {
    Ethernet,
    #[default]
    Ip,
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Default)]
pub struct Talk {
    pub a: String,
    pub b: String,
    /// Packets and bytes, from a to b and back.
    pub there: (usize, usize),
    pub back: (usize, usize),
    pub start: SimTime,
    pub end: SimTime,
    pub stream: Option<u32>,
    /// A display filter for it.
    pub filter: String,
}

fn ends(p: &Packet, kind: Kind) -> Option<(String, String)> {
    let s = &p.sum;
    match kind {
        Kind::Ethernet => s.eth.map(|(a, b)| (a.to_string(), b.to_string())),
        Kind::Ip => s.ip.map(|(a, b)| (a.to_string(), b.to_string())),
        Kind::Tcp | Kind::Udp => {
            let (tcp, x, y) = s.ports?;
            let (a, b) = s.ip?;
            let end = |a: std::net::IpAddr, p| std::net::SocketAddr::new(a, p).to_string();
            (tcp == (kind == Kind::Tcp)).then(|| (end(a, x), end(b, y)))
        }
    }
}

fn family(a: &str) -> &'static str {
    if a.parse::<std::net::Ipv6Addr>().is_ok() { "ipv6" } else { "ip" }
}

pub fn conversations<'a>(packets: impl Iterator<Item = &'a Packet>, kind: Kind) -> Vec<Talk> {
    let mut at: HashMap<(String, String, Option<u32>), usize> = HashMap::new();
    let mut v: Vec<Talk> = vec![];
    for p in packets {
        let Some((a, b)) = ends(p, kind) else { continue };
        let stream = if matches!(kind, Kind::Tcp | Kind::Udp) { p.notes.stream } else { None };
        let key = if a <= b { (a.clone(), b.clone(), stream) } else { (b.clone(), a.clone(), stream) };
        let i = *at.entry(key).or_insert_with(|| {
            let filter = match (kind, stream) {
                (Kind::Ethernet, _) => format!("eth.addr == {a} and eth.addr == {b}"),
                (Kind::Tcp, Some(n)) => format!("tcp.stream == {n}"),
                (Kind::Udp, Some(n)) => format!("udp.stream == {n}"),
                _ => format!("{f}.addr == {a} and {f}.addr == {b}", f = family(&a)),
            };
            v.push(Talk { a: a.clone(), b, start: p.time, stream, filter, ..Default::default() });
            v.len() - 1
        });
        let t = &mut v[i];
        let side = if t.a == a { &mut t.there } else { &mut t.back };
        side.0 += 1;
        side.1 += p.data.len();
        t.start = t.start.min(p.time);
        t.end = t.end.max(p.time);
    }
    v
}

#[derive(Clone, Debug, Default)]
pub struct Endpoint {
    pub name: String,
    pub sent: (usize, usize),
    pub received: (usize, usize),
    pub filter: String,
}

pub fn endpoints<'a>(packets: impl Iterator<Item = &'a Packet>, kind: Kind) -> Vec<Endpoint> {
    let mut m: BTreeMap<String, Endpoint> = BTreeMap::new();
    for p in packets {
        let Some((a, b)) = ends(p, kind) else { continue };
        for (name, sent) in [(a, true), (b, false)] {
            let e = m.entry(name.clone()).or_default();
            let n = if sent { &mut e.sent } else { &mut e.received };
            n.0 += 1;
            n.1 += p.data.len();
            e.name = name;
        }
    }
    let mut v: Vec<Endpoint> = m.into_values().collect();
    for e in &mut v {
        e.filter = match kind {
            Kind::Ethernet => format!("eth.addr == {}", e.name),
            Kind::Ip => format!("{}.addr == {}", family(&e.name), e.name),
            _ => {
                let a: Option<std::net::SocketAddr> = e.name.parse().ok();
                a.map_or(String::new(), |a| format!("{}.addr == {} and {}.port == {}", if a.is_ipv6() { "ipv6" } else { "ip" }, a.ip(), if kind == Kind::Tcp { "tcp" } else { "udp" }, a.port()))
            }
        };
    }
    v.sort_by_key(|e| std::cmp::Reverse(e.sent.1 + e.received.1));
    v
}

#[derive(Clone, Debug, Default)]
pub struct Share {
    pub name: &'static str,
    pub packets: usize,
    pub bytes: usize,
    pub inside: Vec<Share>,
}

/// Which protocol carried which.
pub fn hierarchy<'a>(packets: impl Iterator<Item = &'a Packet>) -> Share {
    let mut top = Share::default();
    for p in packets {
        let n = p.data.len();
        top.packets += 1;
        top.bytes += n;
        let mut at = &mut top;
        let mut last = "";
        for l in &p.sum.layers {
            if *l == last {
                continue;
            }
            last = l;
            let i = at.inside.iter().position(|x| x.name == *l).unwrap_or_else(|| {
                at.inside.push(Share { name: l, ..Default::default() });
                at.inside.len() - 1
            });
            at = &mut at.inside[i];
            at.packets += 1;
            at.bytes += n;
        }
    }
    fn sort(s: &mut Share) {
        s.inside.sort_by_key(|x| std::cmp::Reverse(x.packets));
        s.inside.iter_mut().for_each(sort);
    }
    sort(&mut top);
    top
}

/// One kind of remark, and the packets it is about.
#[derive(Clone, Debug)]
pub struct Remark {
    pub level: Level,
    pub group: &'static str,
    pub text: String,
    pub packets: Vec<usize>,
}

pub fn expert<'a>(packets: impl Iterator<Item = &'a Packet>) -> Vec<Remark> {
    let mut v: Vec<Remark> = vec![];
    let mut at: HashMap<(Level, &str, String), usize> = HashMap::new();
    for p in packets {
        for (level, group, text) in &p.sum.expert {
            // (without the numbers that differ each time)
            let plain = text.split(" (前に").next().unwrap_or(text);
            let plain = if let Some((_, b)) = plain.split_once(" 回目") { format!("同じ ACK の繰り返しです{}", b.trim_start_matches("の繰り返しです")) } else if plain.starts_with("この前の") { "この前のデータが見当たりません".into() } else { plain.to_string() };
            let i = *at.entry((*level, group, plain.clone())).or_insert_with(|| {
                v.push(Remark { level: *level, group, text: plain, packets: vec![] });
                v.len() - 1
            });
            if v[i].packets.last() != Some(&p.no) {
                v[i].packets.push(p.no);
            }
        }
    }
    v.sort_by_key(|r| (std::cmp::Reverse(r.level), std::cmp::Reverse(r.packets.len())));
    v
}

/// How long the answers took, for each protocol.
#[derive(Clone, Debug, Default)]
pub struct Answers {
    pub name: &'static str,
    pub server: String,
    pub count: usize,
    pub least: u64,
    pub most: u64,
    pub sum: u64,
    /// The slowest one.
    pub worst: usize,
}

pub fn answers<'a>(packets: impl Iterator<Item = &'a Packet>) -> Vec<Answers> {
    let mut v: Vec<Answers> = vec![];
    for p in packets {
        let Some((_, t)) = p.notes.answers else { continue };
        let i = v.iter().position(|a| a.name == p.sum.proto && a.server == p.sum.src).unwrap_or_else(|| {
            v.push(Answers { name: p.sum.proto, server: p.sum.src.clone(), least: u64::MAX, ..Default::default() });
            v.len() - 1
        });
        let a = &mut v[i];
        a.count += 1;
        a.sum += t;
        a.least = a.least.min(t);
        if t >= a.most {
            a.most = t;
            a.worst = p.no;
        }
    }
    v.sort_by_key(|a| (a.name, std::cmp::Reverse(a.sum / a.count as u64)));
    v
}

/// Part of a conversation: from the side that spoke first?
#[derive(Clone, Debug)]
pub struct Said {
    pub first: bool,
    pub no: usize,
    pub data: Vec<u8>,
}

/// What both sides said in a stream, in order. `plain`: what was inside TLS,
/// when it could be read.
pub fn conversation(s: &Session, tcp: bool, stream: u32, plain: bool) -> Vec<Said> {
    let mut v: Vec<Said> = vec![];
    let mut sides: [Reasm; 2] = Default::default();
    let mut first = None;
    for p in s.ready().iter().filter(|p| p.notes.stream == Some(stream) && p.sum.ports.is_some_and(|x| x.0 == tcp)) {
        let Some((t, src)) = transport(p) else { continue };
        let port = u16::from_be_bytes([t[0], t[1]]);
        let me = *first.get_or_insert((src, port)) == (src, port);
        let mut add = |data: Vec<u8>| {
            if !data.is_empty() {
                match v.last_mut().filter(|l| tcp && l.first == me) {
                    Some(l) => l.data.extend(data),
                    None => v.push(Said { first: me, no: p.no, data }),
                }
            }
        };
        if !tcp {
            add(t.get(8..).unwrap_or(&[]).to_vec());
        } else if plain {
            for m in p.notes.messages.iter().filter(|m| m.proto == "tls.inner" && m.kind == 23) {
                if let super::dissect::Place::Buffer(i) = m.place {
                    add(p.notes.buffers[i].data.clone());
                }
            }
        } else if t.len() >= 20 {
            let seq = u32::from_be_bytes(t[4..8].try_into().unwrap()).wrapping_add(u32::from(t[13] & 2 != 0));
            if let Some((_, d)) = t.get(usize::from(t[12] >> 4) * 4..).and_then(|d| sides[usize::from(me)].push(seq, d, None)) {
                add(d);
            }
        }
    }
    v
}

fn transport(p: &Packet) -> Option<(&[u8], std::net::IpAddr)> {
    let ip = find_ip(&p.data, p.wireless)?;
    let b = match p.notes.datagram {
        Some(i) => &p.notes.buffers.get(i)?.data[..],
        None => ip.body,
    };
    (b.len() >= 8).then_some((b, ip.src))
}

/// A file somebody fetched with HTTP.
#[derive(Clone, Debug)]
pub struct Object {
    pub no: usize,
    pub host: String,
    pub name: String,
    pub kind: String,
    pub data: Vec<u8>,
}

pub fn objects(s: &Session) -> Vec<Object> {
    let mut v = vec![];
    for p in s.ready().iter().filter(|p| p.sum.layers.contains(&"http")) {
        let d = s.dissect(p);
        let get = |l: &Field, name: &str| {
            let mut all = vec![];
            l.all(&mut all);
            all.iter().find(|f| f.name == name).map(|f| f.value.clone())
        };
        for l in d.layers.iter().filter(|l| l.name == "http") {
            let (Some(Value::Num(_)), Some(Value::Bytes(body))) = (get(l, "http.response.code"), get(l, "http.file_data")) else { continue };
            let text = |v: Option<Value>| match v {
                Some(Value::Text(t)) => t,
                _ => String::new(),
            };
            let asked = p.notes.answers.and_then(|a| s.get(a.0)).map(|q| s.dissect(q));
            let of = |name| text(asked.as_ref().and_then(|d| d.layers.iter().rfind(|l| l.name == "http")).and_then(|l| get(l, name)));
            let uri = of("http.request.uri");
            let name = uri.split('?').next().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
            let chunked = l.children.iter().any(|f| f.text.to_lowercase().starts_with("transfer-encoding") && f.text.to_lowercase().contains("chunked"));
            v.push(Object { no: p.no, host: of("http.host"), name: if name.is_empty() { "index.html".into() } else { name }, kind: text(get(l, "http.content_type")), data: if chunked { unchunk(&body) } else { body } });
        }
    }
    v
}

fn unchunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    while let Some(n) = b.windows(2).position(|w| w == b"\r\n") {
        let size = std::str::from_utf8(&b[..n]).ok().and_then(|s| usize::from_str_radix(s.split(';').next()?.trim(), 16).ok()).unwrap_or(0);
        let Some(d) = b.get(n + 2..n + 2 + size).filter(|d| !d.is_empty()) else { break };
        out.extend(d);
        b = b.get(n + 4 + size..).unwrap_or(&[]);
    }
    out
}
