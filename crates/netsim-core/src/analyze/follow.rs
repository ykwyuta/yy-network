//! What the frames tell together: streams, lost and repeated segments,
//! messages in several segments, and answers.

use super::apps::{guess, length};
use super::dissect::{Buffer, Level, Message, Notes, Place};
use super::keys::{KeyStore, Tls};
use crate::network::LinkId;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

type End = (IpAddr, u16);

/// A stream is one connection at one place: the same segment on the next
/// cable is not a repetition.
type Key = (LinkId, bool, End, End);

#[derive(Default)]
struct Side {
    /// Sequence number at the start, and the one after everything sent.
    isn: Option<u32>,
    next: u32,
    next_at: u64,
    ack: u32,
    window: u32,
    scale: Option<u8>,
    repeated: u32,
    repeated_at: u64,
    /// The other side answers a keep-alive.
    probing: bool,
    /// (end, packet, time) of segments nobody acknowledged
    waiting: VecDeque<(u32, usize, u64)>,
    data: Reasm,
    pending: Vec<u8>,
    /// What was inside the TLS records.
    inner: Vec<u8>,
}

/// Bytes in their order.
#[derive(Default)]
pub(crate) struct Reasm {
    pub next: Option<u32>,
    early: BTreeMap<u32, Vec<u8>>,
}

impl Reasm {
    /// How much of this segment was there before, and all the bytes that can
    /// be read now. `seen`: the receiver has everything before this.
    pub fn push(&mut self, seq: u32, data: &[u8], seen: Option<u32>) -> Option<(usize, Vec<u8>)> {
        let next = *self.next.get_or_insert(seq);
        let ahead = seq.wrapping_sub(next) as i32;
        if ahead > 0 {
            if seen.is_some_and(|a| a.wrapping_sub(next) as i32 >= ahead) || self.early.len() > 2000 {
                // the missing part went another way: go on without it
                self.next = Some(seq);
            } else {
                self.early.insert(seq, data.to_vec());
                return None;
            }
        }
        let skip = self.next?.wrapping_sub(seq) as usize;
        let fresh = data.get(skip..).filter(|d| !d.is_empty())?;
        let mut out = fresh.to_vec();
        let mut next = self.next?.wrapping_add(fresh.len() as u32);
        while let Some((&s, _)) = self.early.iter().min_by_key(|x| x.0.wrapping_sub(next) as i32) {
            if s.wrapping_sub(next) as i32 > 0 {
                break;
            }
            let d = self.early.remove(&s)?;
            let skip = next.wrapping_sub(s) as usize;
            if let Some(d) = d.get(skip..) {
                out.extend(d);
                next = next.wrapping_add(d.len() as u32);
            }
        }
        self.next = Some(next);
        Some((skip, out))
    }
}

struct Tcp {
    index: u32,
    sides: [Side; 2],
    port: &'static str,
    tls: Tls,
    requests: VecDeque<(usize, u64, bool)>,
}

struct Pieces {
    first: u64,
    parts: BTreeMap<usize, Vec<u8>>,
    total: Option<usize>,
}

#[derive(Default)]
pub(crate) struct Follow {
    tcp: HashMap<Key, Tcp>,
    udp: HashMap<Key, u32>,
    next: [u32; 2],
    fragments: HashMap<(LinkId, IpAddr, IpAddr, u16, u8), Pieces>,
    /// Questions: who asked whom, and the number.
    asked: HashMap<(LinkId, End, End, u32), (usize, u64)>,
}

pub(crate) struct Ip<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub body: &'a [u8],
    /// (identification, offset, more to come)
    pub piece: Option<(u16, usize, bool)>,
}

fn be(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

pub(crate) fn find_ip(b: &[u8], wireless: bool) -> Option<Ip<'_>> {
    let mut at;
    let mut kind;
    if wireless {
        let n = usize::from(u16::from_le_bytes(b.get(2..4)?.try_into().ok()?));
        let fc = b.get(n..n + 2)?;
        // plain data only
        if fc[0] & 0x0c != 8 || fc[0] & 0x40 != 0 || fc[1] & 0x40 != 0 {
            return None;
        }
        at = n + 24 + if fc[0] & 0x80 != 0 { 2 } else { 0 } + 6;
        kind = be(b, at)?;
    } else {
        at = 12;
        kind = be(b, at)?;
        while matches!(kind, 0x8100 | 0x88a8) {
            at += 4;
            kind = be(b, at)?;
        }
    }
    let p = b.get(at + 2..)?;
    match kind {
        0x0800 => {
            let h = usize::from(*p.first()? & 15) * 4;
            let end = usize::from(be(p, 2)?).min(p.len());
            let f = be(p, 6)?;
            let a = |at: usize| Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(p.get(at..at + 4)?).ok()?)));
            Some(Ip { src: a(12)?, dst: a(16)?, proto: *p.get(9)?, body: p.get(h..end)?, piece: (f & 0x3fff != 0).then_some((be(p, 4)?, usize::from(f & 0x1fff) * 8, f & 0x2000 != 0)) })
        }
        0x86dd => {
            let a = |at: usize| Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(p.get(at..at + 16)?).ok()?)));
            let (mut proto, mut at) = (*p.get(6)?, 40);
            while matches!(proto, 0 | 43 | 60) {
                proto = *p.get(at)?;
                at += usize::from(*p.get(at + 1)?) * 8 + 8;
            }
            Some(Ip { src: a(8)?, dst: a(24)?, proto, body: p.get(at..)?, piece: None })
        }
        _ => None,
    }
}

impl Follow {
    /// `keys`: also read what is encrypted with TLS.
    pub fn frame(&mut self, b: &[u8], wireless: bool, link: LinkId, no: usize, time: u64, keys: Option<&KeyStore>) -> Notes {
        let mut notes = Notes::default();
        let Some(ip) = find_ip(b, wireless) else { return notes };
        let whole;
        let mut body = ip.body;
        if let Some((id, at, more)) = ip.piece {
            let key = (link, ip.src, ip.dst, id, ip.proto);
            self.fragments.retain(|_, p| time.saturating_sub(p.first) < 30_000_000);
            let p = self.fragments.entry(key).or_insert(Pieces { first: time, parts: BTreeMap::new(), total: None });
            p.parts.insert(at, body.to_vec());
            if !more {
                p.total = Some(at + body.len());
            }
            let mut have = 0;
            while let Some(x) = p.parts.get(&have).filter(|x| !x.is_empty()) {
                have += x.len();
            }
            if p.total != Some(have) {
                return notes;
            }
            whole = p.parts.values().flatten().copied().collect::<Vec<u8>>();
            self.fragments.remove(&key);
            notes.datagram = Some(0);
            notes.buffers.push(Buffer { title: "組み立てた IP データグラム", data: whole.clone() });
            body = &whole;
        }
        let asked = match ip.proto {
            6 => {
                self.segment(&ip, body, link, no, time, keys, &mut notes);
                None
            }
            17 => self.datagram(&ip, body, link, &mut notes),
            1 | 58 if body.len() >= 8 && matches!(body[0], 0 | 8 | 128 | 129) => {
                let n = u32::from_be_bytes(body[4..8].try_into().unwrap());
                Some((matches!(body[0], 8 | 128), (ip.src, 0), (ip.dst, 0), n))
            }
            _ => None,
        };
        if let Some((question, a, b, n)) = asked {
            if question {
                // (a repeated question: count from the first)
                let at = self.asked.entry((link, a, b, n)).or_insert((no, time));
                if time.saturating_sub(at.1) > 30_000_000 {
                    *at = (no, time);
                }
            } else {
                notes.answers = self.asked.remove(&(link, b, a, n)).map(|(q, t)| (q, time.saturating_sub(t)));
            }
            if self.asked.len() > 50_000 {
                self.asked.clear();
            }
        }
        notes
    }

    fn datagram(&mut self, ip: &Ip, b: &[u8], link: LinkId, notes: &mut Notes) -> Option<(bool, End, End, u32)> {
        let (s, d) = ((ip.src, be(b, 0)?), (ip.dst, be(b, 2)?));
        let next = &mut self.next[1];
        notes.stream = Some(*self.udp.entry((link, false, s.min(d), s.max(d))).or_insert_with(|| {
            *next += 1;
            *next - 1
        }));
        if s.1 != 53 && d.1 != 53 {
            return None;
        }
        Some((be(b, 10)? & 0x8000 == 0, s, d, be(b, 8)?.into()))
    }

    #[allow(clippy::too_many_arguments)]
    fn segment(&mut self, ip: &Ip, b: &[u8], link: LinkId, no: usize, time: u64, keys: Option<&KeyStore>, notes: &mut Notes) -> Option<()> {
        let (s, d) = ((ip.src, be(b, 0)?), (ip.dst, be(b, 2)?));
        let num = |at: usize| Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?));
        let (seq, ack) = (num(4)?, num(8)?);
        let flags = *b.get(13)?;
        let (fin, syn, rst, has_ack) = (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0, flags & 16 != 0);
        let header = usize::from(b[12] >> 4) * 4;
        let data = b.get(header..)?;
        let window = u32::from(be(b, 14)?);
        let key = (link, true, s.min(d), s.max(d));
        let me = usize::from(s > d);
        // the same ports again: another connection
        if syn && !has_ack && self.tcp.get(&key).is_some_and(|t| t.sides[me].isn.is_some_and(|i| i != seq)) {
            self.tcp.remove(&key);
        }
        let next = &mut self.next[0];
        let t = self.tcp.entry(key).or_insert_with(|| {
            *next += 1;
            Tcp { index: *next - 1, sides: Default::default(), port: super::apps::by_port(s.1, d.1), tls: Tls::default(), requests: VecDeque::new() }
        });
        notes.stream = Some(t.index);
        let [x, y] = &mut t.sides;
        let (a, o) = if me == 0 { (x, y) } else { (y, x) };
        let first = a.isn.is_none();
        if first {
            // (joined in the middle: as if it started just before)
            let isn = if syn { seq } else { seq.wrapping_sub(1) };
            a.isn = Some(isn);
            a.next = seq;
            a.data.next = Some(isn.wrapping_add(1));
        }
        if has_ack && o.isn.is_none() {
            o.isn = Some(ack.wrapping_sub(1));
            o.next = ack;
            o.data.next = Some(ack);
        }
        let len = data.len() as u32;
        let size = len + u32::from(syn) + u32::from(fin);
        let end = seq.wrapping_add(size);
        let after = seq.wrapping_sub(a.next) as i32;
        let quiet = !(syn || fin || rst);
        if syn {
            a.scale = options(&b[20..header]);
        }
        let scale = match (a.scale, o.scale, syn) {
            (Some(n), Some(_), false) => n.min(14),
            _ => 0,
        };
        notes.scale = scale;
        let window = window << scale;
        let mut say = |level, name, text: String| notes.tcp.push((level, name, text));
        if !first {
            if len <= 1 && quiet && after == -1 {
                a.probing = true;
                say(Level::Note, "tcp.analysis.keep_alive", "相手がまだいるかを確かめています (キープアライブ)".into());
            } else if size > 0 && after < 0 {
                if o.ack.wrapping_sub(end) as i32 >= 0 && o.ack != 0 {
                    say(Level::Note, "tcp.analysis.spurious_retransmission", "届いていたデータをもう一度送っています (不要な再送)".into());
                } else if o.repeated >= 2 && seq == o.ack && time.saturating_sub(o.repeated_at) < 20_000 {
                    say(Level::Note, "tcp.analysis.fast_retransmission", "重複した ACK を受けて、すぐに送り直しています (高速再送)".into());
                } else if time.saturating_sub(a.next_at) < 3000 && end != a.next {
                    say(Level::Warn, "tcp.analysis.out_of_order", "順番が入れ替わって届きました".into());
                } else {
                    say(Level::Note, "tcp.analysis.retransmission", format!("再送です (前に送ってから {:.3} 秒)", time.saturating_sub(a.next_at) as f64 / 1e6));
                }
            } else if after > 0 && !rst {
                say(Level::Warn, "tcp.analysis.lost_segment", format!("この前の {after} バイトが見当たりません"));
            } else if len == 1 && quiet && o.window == 0 && o.ack != 0 {
                say(Level::Note, "tcp.analysis.zero_window_probe", "受け取れるようになったかを確かめています".into());
            }
            if quiet && len == 0 && has_ack && after == 0 && ack == a.ack {
                if window != a.window {
                    if a.window < window {
                        say(Level::Chat, "tcp.analysis.window_update", "受け取れる量が増えました".into());
                    }
                } else if window > 0 && !std::mem::take(&mut o.probing) {
                    a.repeated += 1;
                    a.repeated_at = time;
                    say(Level::Note, "tcp.analysis.duplicate_ack", format!("同じ ACK の {} 回目の繰り返しです (続きが届いていません)", a.repeated));
                }
            }
        }
        if len > 0 && quiet && o.ack != 0 && o.window > 0 && end == o.ack.wrapping_add(o.window) {
            say(Level::Warn, "tcp.analysis.window_full", "相手が受け取れる量を使い切りました".into());
        }
        if window == 0 && quiet {
            say(Level::Warn, "tcp.analysis.zero_window", "受け取る場所が無くなりました (ゼロウィンドウ)".into());
        }
        if has_ack {
            if ack != a.ack {
                a.repeated = 0;
            }
            while o.waiting.front().is_some_and(|w| ack.wrapping_sub(w.0) as i32 >= 0) {
                let w = o.waiting.pop_front()?;
                notes.acks = Some((time.saturating_sub(w.2), w.1));
            }
            a.ack = ack;
        }
        a.window = window;
        if end.wrapping_sub(a.next) as i32 > 0 {
            a.next = end;
            a.next_at = time;
            a.waiting.push_back((end, no, time));
            a.waiting.truncate(5000);
        } else if size > 0 {
            a.next_at = time;
        }
        if size > 0 && o.ack != 0 {
            notes.in_flight = a.next.wrapping_sub(o.ack);
        }
        notes.base = Some((a.isn?, o.isn.unwrap_or(0)));
        if data.is_empty() {
            return Some(());
        }
        let Some((skip, fresh)) = a.data.push(seq.wrapping_add(syn.into()), data, Some(o.ack).filter(|a| *a != 0)) else {
            notes.partial = after > 0;
            return Some(());
        };
        let here = a.pending.len();
        a.pending.extend(fresh);
        let mut at = 0;
        while at < a.pending.len() {
            let b = &a.pending[at..];
            let proto = guess(b, t.port);
            let Some(n) = measure(proto, b, &t.requests) else { break };
            let part = &b[..n];
            let place = if at >= here && at + n <= here + data.len() - skip {
                Place::Segment(at - here + skip, at - here + skip + n)
            } else {
                notes.buffers.push(Buffer { title: "組み立てたメッセージ", data: part.to_vec() });
                Place::Buffer(notes.buffers.len() - 1)
            };
            notes.messages.push(Message { proto, place, kind: 0 });
            if proto == "http" {
                http(part, no, time, &mut t.requests, notes);
            }
            if let Some((kind, plain)) = keys.filter(|_| proto == "tls").and_then(|k| t.tls.record(k, me, part)) {
                notes.buffers.push(Buffer { title: "復号した TLS", data: plain.clone() });
                notes.messages.push(Message { proto: "tls.inner", place: Place::Buffer(notes.buffers.len() - 1), kind });
                if kind == 23 {
                    a.inner.extend(plain);
                    let mut at = 0;
                    while at < a.inner.len() {
                        let b = &a.inner[at..];
                        let proto = guess(b, t.port);
                        let Some(n) = measure(proto, b, &t.requests) else { break };
                        notes.buffers.push(Buffer { title: "TLS の中のメッセージ", data: b[..n].to_vec() });
                        notes.messages.push(Message { proto, place: Place::Buffer(notes.buffers.len() - 1), kind: 0 });
                        if proto == "http" {
                            http(&b[..n], no, time, &mut t.requests, notes);
                        }
                        at += n;
                    }
                    a.inner.drain(..at);
                }
            }
            at += n;
        }
        a.pending.drain(..at);
        notes.partial = !a.pending.is_empty();
        Some(())
    }
}

/// The length of the first message, if it is complete.
fn measure(proto: &str, b: &[u8], requests: &VecDeque<(usize, u64, bool)>) -> Option<usize> {
    if proto == "http" && b.starts_with(b"HTTP/") && requests.front().is_some_and(|r| r.2) {
        // the answer to HEAD has no body, whatever its length says
        return b.windows(4).position(|w| w == b"\r\n\r\n").map(|n| n + 4);
    }
    match length(proto, b) {
        Ok(n) if n > 0 => Some(n),
        _ if b.len() > 8 << 20 => Some(b.len()),
        _ => None,
    }
}

fn http(b: &[u8], no: usize, time: u64, requests: &mut VecDeque<(usize, u64, bool)>, notes: &mut Notes) {
    let line = b.split(|x| *x == b'\r').next().unwrap_or(b"");
    if line.starts_with(b"HTTP/") {
        if !line[8.min(line.len())..].starts_with(b" 1") {
            notes.answers = requests.pop_front().map(|(q, t, _)| (q, time.saturating_sub(t)));
        }
    } else if line.windows(5).any(|w| w == b"HTTP/") {
        requests.push_back((no, time, line.starts_with(b"HEAD ")));
    }
}

/// The window scale in the options of a SYN.
fn options(mut o: &[u8]) -> Option<u8> {
    while let [k, rest @ ..] = o {
        match k {
            0 => break,
            1 => o = rest,
            _ => {
                let n = usize::from(*rest.first()?);
                if (*k, n) == (3, 3) {
                    return rest.get(1).copied();
                }
                o = o.get(n.max(2)..)?;
            }
        }
    }
    None
}
