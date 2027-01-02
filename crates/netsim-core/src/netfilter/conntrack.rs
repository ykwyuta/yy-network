//! Connection tracking (nf_conntrack) and the address rewriting on top of it
//! (nf_nat). Both sides of a connection are stored as tuples: what the
//! original direction looks like when it arrives, and what its replies look
//! like when they arrive. NAT only edits the reply tuple; the packets are
//! then rewritten so that they match the opposite tuple.
//!
//! TCP sequence numbers are checked against the windows both ends announced
//! (`tcp_in_window`), and the FTP / TFTP / IRC helpers read the control
//! connection to expect the data connection that follows.

use super::pkt::{bits, from_bits, is_icmp, Pkt, PROTO_ICMPV6};
use crate::packet::*;
use crate::{SimTime, SEC};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Endpoint identity of a packet. ICMP: `src.1` is the echo id and `dst.1`
/// is type << 8 | code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Tuple {
    pub proto: u8,
    pub src: (IpAddr, u16),
    pub dst: (IpAddr, u16),
}

const ECHO: [(u8, u8); 2] = [(8, 0), (128, 129)];

impl Tuple {
    pub fn of(p: &Pkt) -> Option<Tuple> {
        let proto = p.proto();
        let (a, b) = if is_icmp(proto) {
            let (ty, _) = p.icmp_type()?;
            (p.echo()?.0, u16::from(ty) << 8)
        } else {
            if p.later_fragment() {
                return None;
            }
            p.ports().unwrap_or_default()
        };
        Some(Tuple { proto, src: (p.src(), a), dst: (p.dst(), b) })
    }
    /// The packet quoted inside an ICMP error.
    fn embedded(o: &[u8]) -> Option<Tuple> {
        let w = |i: usize| Some(u16::from_be_bytes([*o.get(i)?, *o.get(i + 1)?]));
        let (proto, src, dst, at): (u8, IpAddr, IpAddr, usize) = match o.first()? >> 4 {
            6 => {
                let ip = |i: usize| Some(Ipv6Addr::from(<[u8; 16]>::try_from(o.get(i..i + 16)?).ok()?));
                (o[6], ip(8)?.into(), ip(24)?.into(), 40)
            }
            _ => {
                let ip = |i: usize| Some(Ipv4Addr::from(<[u8; 4]>::try_from(o.get(i..i + 4)?).ok()?));
                (*o.get(9)?, ip(12)?.into(), ip(16)?.into(), 20)
            }
        };
        let (a, b) = match proto {
            PROTO_ICMP | PROTO_ICMPV6 => (w(at + 4)?, w(at)?),
            PROTO_TCP | PROTO_UDP => (w(at)?, w(at + 2)?),
            _ => (0, 0),
        };
        Some(Tuple { proto, src: (src, a), dst: (dst, b) })
    }
    pub fn invert(self) -> Tuple {
        if is_icmp(self.proto) {
            let ty = (self.dst.1 >> 8) as u8;
            let other = ECHO.iter().find_map(|&(q, r)| if ty == q { Some(r) } else if ty == r { Some(q) } else { None });
            return Tuple { proto: self.proto, src: (self.dst.0, self.src.1), dst: (self.src.0, u16::from(other.unwrap_or(ty)) << 8) };
        }
        Tuple { proto: self.proto, src: self.dst, dst: self.src }
    }
    pub fn is_v6(&self) -> bool {
        self.src.0.is_ipv6()
    }
    pub fn text(&self) -> String {
        match self.proto {
            PROTO_ICMP | PROTO_ICMPV6 => {
                format!("src={} dst={} type={} code=0 id={}", self.src.0, self.dst.0, self.dst.1 >> 8, self.src.1)
            }
            PROTO_TCP | PROTO_UDP => {
                format!("src={} dst={} sport={} dport={}", self.src.0, self.dst.0, self.src.1, self.dst.1)
            }
            _ => format!("src={} dst={}", self.src.0, self.dst.0),
        }
    }
}

/// A timeout policy (`nfct timeout add`), attached with `-j CT --timeout`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CtTimeout {
    pub name: String,
    pub proto: u8,
    /// State name → seconds.
    pub values: BTreeMap<String, u64>,
}

/// Settings of the connection tracker.
#[derive(Clone, Debug, Default)]
pub struct CtConfig {
    pub sysctl: BTreeMap<String, u64>,
    pub policies: Vec<CtTimeout>,
}

impl CtConfig {
    fn on(&self, key: &str, default: bool) -> bool {
        self.sysctl.get(&format!("net.netfilter.{key}")).map_or(default, |v| *v != 0)
    }
    fn secs(&self, policy: Option<&str>, state: &str, key: &str, default: u64) -> SimTime {
        let named = policy.and_then(|p| self.policies.iter().find(|x| x.name == p)).and_then(|p| p.values.get(state));
        SEC * named.or_else(|| self.sysctl.get(&format!("net.netfilter.{key}"))).copied().unwrap_or(default)
    }
    fn tcp(&self, policy: Option<&str>, s: TcpCt) -> SimTime {
        let state = s.name().to_lowercase();
        self.secs(policy, &state, &format!("nf_conntrack_tcp_timeout_{state}"), s.timeout())
    }
    fn other(&self, policy: Option<&str>, proto: u8, stream: bool) -> SimTime {
        match proto {
            PROTO_UDP if stream => self.secs(policy, "replied", "nf_conntrack_udp_timeout_stream", 120),
            PROTO_UDP => self.secs(policy, "unreplied", "nf_conntrack_udp_timeout", 30),
            PROTO_ICMP => self.secs(policy, "timeout", "nf_conntrack_icmp_timeout", 30),
            PROTO_ICMPV6 => self.secs(policy, "timeout", "nf_conntrack_icmpv6_timeout", 30),
            _ => self.secs(policy, "timeout", "nf_conntrack_generic_timeout", 600),
        }
    }
}

/// What `-j CT` prepared for a connection that does not exist yet.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CtTemplate {
    pub zone: (u16, u16),
    pub helper: Option<String>,
    pub timeout: Option<String>,
}

pub const HELPERS: [(&str, u8, u16); 3] = [("ftp", PROTO_TCP, 21), ("irc", PROTO_TCP, 6667), ("tftp", PROTO_UDP, 69)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Original,
    Reply,
}

impl Dir {
    pub fn other(self) -> Dir {
        match self {
            Dir::Original => Dir::Reply,
            Dir::Reply => Dir::Original,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CtInfo {
    New,
    Established,
    Related,
    Invalid,
    #[default]
    Untracked,
}

impl CtInfo {
    pub fn name(self) -> &'static str {
        match self {
            CtInfo::New => "NEW",
            CtInfo::Established => "ESTABLISHED",
            CtInfo::Related => "RELATED",
            CtInfo::Invalid => "INVALID",
            CtInfo::Untracked => "UNTRACKED",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpCt {
    Unset,
    SynSent,
    SynRecv,
    Established,
    FinWait,
    CloseWait,
    LastAck,
    TimeWait,
    Close,
    SynSent2,
}

impl TcpCt {
    pub fn name(self) -> &'static str {
        match self {
            TcpCt::Unset => "NONE",
            TcpCt::SynSent => "SYN_SENT",
            TcpCt::SynRecv => "SYN_RECV",
            TcpCt::Established => "ESTABLISHED",
            TcpCt::FinWait => "FIN_WAIT",
            TcpCt::CloseWait => "CLOSE_WAIT",
            TcpCt::LastAck => "LAST_ACK",
            TcpCt::TimeWait => "TIME_WAIT",
            TcpCt::Close => "CLOSE",
            TcpCt::SynSent2 => "SYN_SENT2",
        }
    }
    fn timeout(self) -> u64 {
        match self {
            TcpCt::Unset | TcpCt::SynSent | TcpCt::SynSent2 | TcpCt::FinWait | TcpCt::TimeWait => 120,
            TcpCt::SynRecv | TcpCt::CloseWait => 60,
            TcpCt::Established => 432_000,
            TcpCt::LastAck => 30,
            TcpCt::Close => 10,
        }
    }
}

enum Next {
    To(TcpCt),
    Ignore,
    Invalid,
}

/// The kernel's `tcp_conntracks` transition table.
fn tcp_next(dir: Dir, flags: TcpFlags, state: TcpCt) -> Next {
    use TcpCt::*;
    const X: Option<Option<TcpCt>> = None; // invalid
    const I: Option<Option<TcpCt>> = Some(None); // ignore
    const fn t(s: TcpCt) -> Option<Option<TcpCt>> {
        Some(Some(s))
    }
    // columns: NONE SYN_SENT SYN_RECV ESTABLISHED FIN_WAIT CLOSE_WAIT LAST_ACK TIME_WAIT CLOSE SYN_SENT2
    let (ss, sr, es, fw, cw, la, tw, cl, s2) =
        (t(SynSent), t(SynRecv), t(Established), t(FinWait), t(CloseWait), t(LastAck), t(TimeWait), t(Close), t(SynSent2));
    let (syn, ack) = (flags.has(TcpFlags::SYN), flags.has(TcpFlags::ACK));
    let row = if flags.has(TcpFlags::RST) {
        [X, cl, cl, cl, cl, cl, cl, cl, cl, cl]
    } else {
        match (dir, syn, flags.has(TcpFlags::FIN), ack) {
            (Dir::Original, true, _, false) => [ss, ss, I, I, I, I, I, ss, ss, s2],
            (Dir::Original, true, _, true) => [X, X, sr, X, X, X, X, X, X, sr],
            (Dir::Original, _, true, _) => [X, X, fw, fw, la, la, la, tw, cl, X],
            (Dir::Original, _, _, true) => [es, X, es, es, cw, cw, tw, tw, cl, X],
            (Dir::Reply, true, _, false) => [X, s2, X, X, X, X, X, ss, X, s2],
            (Dir::Reply, true, _, true) => [X, sr, I, I, I, I, I, I, I, sr],
            (Dir::Reply, _, true, _) => [X, X, fw, fw, la, la, la, tw, cl, X],
            (Dir::Reply, _, _, true) => [X, I, sr, es, cw, cw, tw, tw, cl, I],
            _ => [X; 10],
        }
    };
    match row[state as usize] {
        None => Next::Invalid,
        Some(None) => Next::Ignore,
        Some(Some(s)) => Next::To(s),
    }
}

/// What one end of a TCP connection has sent and may send
/// (struct ip_ct_tcp_state).
#[derive(Clone, Copy, Debug, Default)]
struct TcpWin {
    end: u32,
    maxend: u32,
    maxwin: u32,
    maxack: Option<u32>,
}

/// Correction after a helper changed the length of the payload.
#[derive(Clone, Copy, Debug, Default)]
struct SeqAdj {
    pos: u32,
    before: i32,
    after: i32,
}

fn after(a: u32, b: u32) -> bool {
    (b.wrapping_sub(a) as i32) < 0
}

impl SeqAdj {
    fn offset(&self, seq: u32) -> u32 {
        (if after(seq, self.pos) { self.after } else { self.before }) as u32
    }
}

/// A connection that a helper saw being announced.
#[derive(Clone, Debug)]
pub struct Expect {
    pub master: u64,
    pub zone: u16,
    pub proto: u8,
    pub src: Option<IpAddr>,
    pub dst: (IpAddr, u16),
    pub expires: SimTime,
    /// The announced port, and the direction that announced it.
    saved_port: u16,
    dir: Dir,
    nat: bool,
    helper: &'static str,
}

impl Expect {
    /// One line of `conntrack -L expect`.
    pub fn line(&self, now: SimTime) -> String {
        let any = if self.dst.0.is_ipv6() { "::" } else { "0.0.0.0" };
        format!(
            "{} proto={} src={} dst={} sport=0 dport={} helper={}",
            self.expires.saturating_sub(now) / SEC,
            self.proto,
            self.src.map_or(any.into(), |a| a.to_string()),
            self.dst.0,
            self.dst.1,
            self.helper
        )
    }
}

#[derive(Clone, Debug)]
pub struct CtEntry {
    pub id: u64,
    /// Zone of the original and of the reply direction.
    pub zone: (u16, u16),
    pub helper: Option<String>,
    /// The control connection that announced this one, and its helper.
    pub master: Option<(u64, &'static str)>,
    pub timeout: Option<String>,
    win: [TcpWin; 2],
    adj: [SeqAdj; 2],
    /// Picked up in the middle: the windows are unknown.
    liberal: bool,
    pub orig: Tuple,
    pub reply: Tuple,
    pub confirmed: bool,
    pub seen_reply: bool,
    pub assured: bool,
    pub snat: bool,
    pub dnat: bool,
    pub(crate) src_done: bool,
    pub(crate) dst_done: bool,
    pub tcp: TcpCt,
    pub mark: u32,
    pub expires: SimTime,
    /// (packets, bytes) per direction.
    pub counters: [(u64, u64); 2],
}

impl CtEntry {
    pub fn tuple(&self, d: Dir) -> Tuple {
        match d {
            Dir::Original => self.orig,
            Dir::Reply => self.reply,
        }
    }
    /// One line of `conntrack -L`.
    pub fn line(&self, now: SimTime) -> String {
        let left = self.expires.saturating_sub(now) / SEC;
        let state = if self.orig.proto == PROTO_TCP { format!(" {}", self.tcp.name()) } else { String::new() };
        let (o, r) = self.counters.split_at(1);
        let zone = match self.zone {
            (0, 0) => String::new(),
            (a, b) if a == b => format!(" zone={a}"),
            (a, 0) => format!(" zone-orig={a}"),
            (0, b) => format!(" zone-reply={b}"),
            (a, b) => format!(" zone-orig={a} zone-reply={b}"),
        };
        let helper = self.helper.as_ref().map(|h| format!(" helper={h}")).unwrap_or_default();
        format!(
            "{:<8} {} {left}{state} {} packets={} bytes={}{} {} packets={} bytes={}{} mark={}{zone}{helper} use=1",
            proto_name(self.orig.proto).to_lowercase(),
            self.orig.proto,
            self.orig.text(),
            o[0].0,
            o[0].1,
            if self.seen_reply { "" } else { " [UNREPLIED]" },
            self.reply.text(),
            r[0].0,
            r[0].1,
            if self.assured { " [ASSURED]" } else { "" },
            self.mark
        )
    }
}

/// Which half of the addresses NAT rewrites.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Manip {
    Src,
    Dst,
}

/// Addresses and ports a NAT target may pick from.
#[derive(Clone, Copy, Debug)]
pub struct NatRange {
    pub ips: Option<(IpAddr, IpAddr)>,
    pub ports: Option<(u16, u16)>,
    pub random: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Conntrack {
    pub entries: BTreeMap<u64, CtEntry>,
    pub expects: Vec<Expect>,
    hash: HashMap<(u16, Tuple), (u64, Dir)>,
    next: u64,
}

impl Conntrack {
    pub fn confirmed(&self) -> impl Iterator<Item = &CtEntry> {
        self.entries.values().filter(|e| e.confirmed)
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn clear(&mut self) {
        self.entries.clear();
        self.hash.clear();
        self.expects.clear();
    }
    pub fn remove(&mut self, id: u64) {
        self.expects.retain(|x| x.master != id);
        if let Some(e) = self.entries.remove(&id) {
            if e.confirmed {
                self.hash.remove(&(e.zone.0, e.orig));
                self.hash.remove(&(e.zone.1, e.reply));
            }
        }
    }
    /// Drop timed-out connections and those whose first packet was dropped.
    pub fn expire(&mut self, now: SimTime) {
        let dead: Vec<u64> = self.entries.values().filter(|e| !e.confirmed || e.expires <= now).map(|e| e.id).collect();
        for id in dead {
            self.remove(id);
        }
        self.expects.retain(|x| x.expires > now);
    }

    /// Classify a packet and update its connection. The text explains INVALID.
    pub fn track(&mut self, p: &Pkt, now: SimTime, cfg: &CtConfig, tmpl: &CtTemplate) -> (CtInfo, Option<(u64, Dir)>, &'static str) {
        const NEW_ONLY: &str = "対応する接続がなく、新しい接続の始まりでもない";
        let zone = tmpl.zone.0;
        if p.is_ndp() {
            return (CtInfo::Untracked, None, "近隣探索は追跡しない");
        }
        if let Some(original) = p.quoted() {
            let hit = Tuple::embedded(original).and_then(|t| {
                let t = t.invert();
                self.lookup(zone, &t, now).or_else(|| self.lookup(tmpl.zone.1, &t, now))
            });
            return match hit {
                Some(hit) => (CtInfo::Related, Some(hit), ""),
                None => (CtInfo::Invalid, None, "ICMPエラーの元になった接続がない"),
            };
        }
        let Some(t) = Tuple::of(p) else { return (CtInfo::Invalid, None, "接続を識別できない") };
        let len = p.total_len() as u64;
        let tcp = p.tcp();
        if let Some((id, dir)) = self.lookup(zone, &t, now) {
            let policy = tmpl.timeout.clone().or_else(|| self.entries[&id].timeout.clone());
            let e = self.entries.get_mut(&id).unwrap();
            if let Some(seg) = tcp {
                let next = tcp_next(dir, seg.flags, e.tcp);
                match next {
                    Next::Invalid => return (CtInfo::Invalid, None, "TCPの状態に合わないフラグ"),
                    Next::To(TcpCt::SynSent) if matches!(e.tcp, TcpCt::TimeWait | TcpCt::Close) => {
                        // the same ports again: a new connection
                        self.remove(id);
                        return self.track(p, now, cfg, tmpl);
                    }
                    _ => {}
                }
                if !e.liberal && !cfg.on("nf_conntrack_tcp_be_liberal", false) {
                    if let Err(why) = e.window(dir, seg) {
                        return (CtInfo::Invalid, None, why);
                    }
                } else {
                    let _ = e.window(dir, seg);
                }
                if let Next::To(s) = next {
                    if s == TcpCt::Established && matches!(e.tcp, TcpCt::SynRecv | TcpCt::Established) && e.seen_reply {
                        e.assured = true;
                    }
                    e.tcp = s;
                    e.expires = now + cfg.tcp(policy.as_deref(), s);
                }
            } else {
                if t.proto == PROTO_UDP && e.seen_reply {
                    e.assured = true;
                }
                e.expires = now + cfg.other(policy.as_deref(), t.proto, e.assured);
            }
            let c = &mut e.counters[dir as usize];
            *c = (c.0 + 1, c.1 + len);
            let info = if dir == Dir::Reply || e.seen_reply {
                CtInfo::Established
            } else if e.master.is_some() {
                CtInfo::Related
            } else {
                CtInfo::New
            };
            e.seen_reply |= dir == Dir::Reply;
            return (info, Some((id, dir)), "");
        }
        let mut state = TcpCt::Unset;
        let mut life = cfg.other(tmpl.timeout.as_deref(), t.proto, false);
        let mut win = [TcpWin::default(); 2];
        let mut liberal = false;
        if let Some(seg) = tcp {
            match tcp_next(Dir::Original, seg.flags, TcpCt::Unset) {
                Next::To(s) => (state, life) = (s, cfg.tcp(tmpl.timeout.as_deref(), s)),
                _ => return (CtInfo::Invalid, None, NEW_ONLY),
            }
            let end = seg_end(seg);
            let w = u32::from(seg.window).max(1);
            win[0] = TcpWin { end, maxend: end, maxwin: w, maxack: None };
            if state != TcpCt::SynSent {
                if !cfg.on("nf_conntrack_tcp_loose", true) {
                    return (CtInfo::Invalid, None, "途中からの接続は追跡しない (nf_conntrack_tcp_loose=0)");
                }
                win[0].maxend = end.wrapping_add(w);
                liberal = true;
            }
        } else if is_icmp(t.proto) && !ECHO.iter().any(|x| u16::from(x.0) == t.dst.1 >> 8) {
            return (CtInfo::Invalid, None, NEW_ONLY);
        }
        self.next += 1;
        let id = self.next;
        let expected = self.expects.iter().position(|x| {
            x.zone == zone && x.proto == t.proto && x.dst == t.dst && x.src.is_none_or(|s| s == t.src.0) && x.expires > now
        });
        let expected = expected.map(|i| self.expects.remove(i));
        let auto = || {
            if !cfg.on("nf_conntrack_helper", false) {
                return None;
            }
            HELPERS.iter().find(|h| h.1 == t.proto && h.2 == t.dst.1).map(|h| h.0.to_string())
        };
        let mark = expected.as_ref().and_then(|x| self.entries.get(&x.master)).map_or(0, |m| m.mark);
        self.entries.insert(
            id,
            CtEntry {
                id,
                zone: tmpl.zone,
                helper: tmpl.helper.clone().or_else(auto),
                master: expected.as_ref().map(|x| (x.master, x.helper)),
                timeout: tmpl.timeout.clone(),
                win,
                adj: Default::default(),
                liberal,
                orig: t,
                reply: t.invert(),
                confirmed: false,
                seen_reply: false,
                assured: false,
                snat: false,
                dnat: false,
                src_done: false,
                dst_done: false,
                tcp: state,
                mark,
                expires: now + life,
                counters: [(1, len), (0, 0)],
            },
        );
        let Some(x) = expected else { return (CtInfo::New, Some((id, Dir::Original)), "") };
        if let Some(m) = self.entries.get(&x.master).filter(|_| x.nat).map(|m| m.tuple(x.dir)) {
            // nf_nat_follow_master: translate like the control connection
            let one = |ip: IpAddr, port: Option<u16>| NatRange { ips: Some((ip, ip)), ports: port.map(|p| (p, p)), random: false };
            let _ = self.setup_nat(id, one(m.dst.0, None), Manip::Src, 0);
            let _ = self.setup_nat(id, one(m.src.0, Some(x.saved_port)), Manip::Dst, 0);
        }
        (CtInfo::Related, Some((id, Dir::Original)), "")
    }

    fn lookup(&mut self, zone: u16, t: &Tuple, now: SimTime) -> Option<(u64, Dir)> {
        let hit = *self.hash.get(&(zone, *t))?;
        if self.entries.get(&hit.0).is_none_or(|e| e.expires <= now) {
            self.remove(hit.0);
            return None;
        }
        Some(hit)
    }

    /// The first packet left the host (or reached a socket): remember it.
    /// False when another connection took the same tuple.
    pub fn confirm(&mut self, id: u64) -> bool {
        let Some(e) = self.entries.get_mut(&id) else { return true };
        if e.confirmed {
            return true;
        }
        let keys = [(e.zone.0, e.orig), (e.zone.1, e.reply)];
        if keys.iter().any(|k| self.hash.contains_key(k)) {
            self.entries.remove(&id);
            return false;
        }
        e.confirmed = true;
        self.hash.insert(keys[0], (id, Dir::Original));
        self.hash.insert(keys[1], (id, Dir::Reply));
        true
    }

    fn taken(&self, zone: u16, t: &Tuple) -> bool {
        self.hash.contains_key(&(zone, t.invert()))
    }

    /// Choose the translated tuple of a new connection (get_unique_tuple).
    /// None: every port of the range is in use.
    fn unique(&self, zone: u16, cur: Tuple, r: NatRange, m: Manip, rnd: u32) -> Option<Tuple> {
        let ports = matches!(cur.proto, PROTO_TCP | PROTO_UDP | PROTO_ICMP | PROTO_ICMPV6);
        let in_ips = |ip: IpAddr| r.ips.is_none_or(|(a, b)| a <= ip && ip <= b);
        let in_ports = |p: u16| r.ports.is_none_or(|(a, b)| a <= p && p <= b);
        let side = if m == Manip::Src { cur.src } else { cur.dst };
        if m == Manip::Src && !r.random && in_ips(side.0) && in_ports(side.1) && !self.taken(zone, &cur) {
            return Some(cur);
        }
        let mut t = cur;
        let set = |t: &mut Tuple, v: (IpAddr, u16)| if m == Manip::Src { t.src = v } else { t.dst = v };
        let ip = match r.ips {
            Some((a, b)) if a != b => {
                // the same client keeps the same address
                let n = (bits(b) - bits(a)).saturating_add(1);
                let s = bits(cur.src.0);
                let h = ((s ^ (s >> 32) ^ (s >> 64) ^ (s >> 96)) as u32).wrapping_mul(0x9e37_79b1).rotate_left(7);
                from_bits(a, bits(a) + u128::from(h) % n)
            }
            Some((a, _)) => a,
            None => side.0,
        };
        set(&mut t, (ip, side.1));
        if !ports || (is_icmp(cur.proto) && m == Manip::Dst) {
            return Some(t);
        }
        if !r.random && in_ports(side.1) && (r.ports.is_some_and(|(a, b)| a == b) || !self.taken(zone, &t)) {
            return Some(t);
        }
        let (lo, hi) = match (r.ports, side.1) {
            (Some(range), _) => range,
            // without a port range a destination port never changes
            (None, _) if m == Manip::Dst => return Some(t),
            (None, 0..=511) if !is_icmp(cur.proto) => (1, 511),
            (None, 512..=1023) if !is_icmp(cur.proto) => (600, 1023),
            _ => (1024, 65535),
        };
        let n = u32::from(hi - lo) + 1;
        let start = if r.random || r.ports.is_some() { rnd % n } else { u32::from(side.1.saturating_sub(lo)) % n };
        for k in 0..n {
            set(&mut t, (ip, lo + ((start + k) % n) as u16));
            if !self.taken(zone, &t) {
                return Some(t);
            }
        }
        // a DNAT range is shared by many clients
        (m == Manip::Dst).then_some(t)
    }

    /// Bind a new connection to an address of `range` (nf_nat_setup_info).
    /// Returns (before, after) when something changes, or Err when every
    /// port of the range is taken.
    #[allow(clippy::result_unit_err)]
    pub fn setup_nat(&mut self, id: u64, range: NatRange, m: Manip, rnd: u32) -> Result<Option<(Tuple, Tuple)>, ()> {
        let Some(e) = self.entries.get(&id) else { return Ok(None) };
        let cur = e.reply.invert();
        let new = self.unique(e.zone.1, cur, range, m, rnd).ok_or(())?;
        let e = self.entries.get_mut(&id).unwrap();
        match m {
            Manip::Src => e.src_done = true,
            Manip::Dst => e.dst_done = true,
        }
        if new == cur {
            return Ok(None);
        }
        e.reply = new.invert();
        match m {
            Manip::Src => e.snat = true,
            Manip::Dst => e.dnat = true,
        }
        Ok(Some((cur, new)))
    }

    /// Rewrite a packet of a translated connection at a hook that edits
    /// `m` (nf_nat_packet / nf_nat_icmp_reply_translation).
    pub fn translate(&self, id: u64, dir: Dir, m: Manip, p: &mut Pkt) -> bool {
        let Some(e) = self.entries.get(&id) else { return false };
        // a source NAT is undone on the destination of the replies
        let needed = match (m, dir) {
            (Manip::Src, Dir::Original) | (Manip::Dst, Dir::Reply) => e.snat,
            _ => e.dnat,
        };
        if !needed {
            return false;
        }
        let opposite = e.tuple(dir.other());
        let target = opposite.invert();
        let before = (p.src(), p.dst(), p.flow_ports());
        let v6 = p.is_v6();
        let error = match p.quoted_mut() {
            Some(original) => {
                let (at, l4, proto) = if v6 { ((8, 24), 40, 6) } else { ((12, 16), 20, 9) };
                if original.len() >= l4 + 8 {
                    // the quoted packet travels the other way: edit its other half
                    let (at, side) = if m == Manip::Src { (at.1, opposite.dst) } else { (at.0, opposite.src) };
                    match side.0 {
                        IpAddr::V4(a) => original[at..at + 4].copy_from_slice(&a.octets()),
                        IpAddr::V6(a) => original[at..at + 16].copy_from_slice(&a.octets()),
                    }
                    match original[proto] {
                        PROTO_ICMP | PROTO_ICMPV6 => original[l4 + 4..l4 + 6].copy_from_slice(&opposite.src.1.to_be_bytes()),
                        PROTO_TCP | PROTO_UDP => {
                            let at = if m == Manip::Src { l4 + 2 } else { l4 };
                            original[at..at + 2].copy_from_slice(&side.1.to_be_bytes());
                        }
                        _ => {}
                    }
                }
                true
            }
            None => false,
        };
        match m {
            Manip::Src => p.set_src(target.src.0),
            Manip::Dst => p.set_dst(target.dst.0),
        }
        if !error {
            match m {
                _ if is_icmp(p.proto()) => p.set_src_port(target.src.1),
                Manip::Src => p.set_src_port(target.src.1),
                Manip::Dst => p.set_dst_port(target.dst.1),
            }
        }
        before != (p.src(), p.dst(), p.flow_ports())
    }

    /// Let the connection's helper read (and with NAT rewrite) the packet,
    /// then correct the sequence numbers that follow a rewrite.
    /// Returns what was learnt.
    pub fn help(&mut self, id: u64, dir: Dir, p: &mut Pkt, now: SimTime) -> Option<String> {
        let said = self.listen(id, dir, p, now);
        if let (Some(e), Some(t)) = (self.entries.get(&id), p.tcp_mut()) {
            let (mine, other) = (e.adj[dir as usize], e.adj[dir.other() as usize]);
            t.seq = t.seq.wrapping_add(mine.offset(t.seq));
            if t.flags.has(TcpFlags::ACK) {
                let past = after(t.ack.wrapping_sub(other.before as u32), other.pos);
                t.ack = t.ack.wrapping_sub(if past { other.after } else { other.before } as u32);
            }
        }
        said
    }

    fn listen(&mut self, id: u64, dir: Dir, p: &mut Pkt, now: SimTime) -> Option<String> {
        let e = self.entries.get(&id)?;
        let helper = HELPERS.iter().find(|h| Some(h.0) == e.helper.as_deref() && h.1 == e.orig.proto)?.0;
        if helper != "tftp" && !e.seen_reply {
            return None;
        }
        let seq = p.tcp().map(|t| t.seq);
        let (mine, back) = (e.tuple(dir), e.tuple(dir.other()));
        let data = p.data_mut()?;
        let found = match helper {
            "ftp" => ftp(data, dir, mine.src.0)?,
            "irc" => dcc(data)?,
            _ if matches!(data.get(..2), Some([0, 1 | 2])) => Announced { at: 0..0, ip: mine.src.0, port: mine.src.1, style: Style::None },
            _ => return None,
        };
        if found.ip != mine.src.0 {
            return Some(format!("{helper}: 通知されたアドレス {} が送信元 {} と違うので無視", found.ip, mine.src.0));
        }
        let (nat, zone, proto) = (e.snat || e.dnat, if dir == Dir::Original { e.zone.1 } else { e.zone.0 }, e.orig.proto);
        // replies come back to the translated address
        let mut port = if helper == "tftp" { back.dst.1 } else { found.port };
        self.expects.retain(|x| x.master != id);
        if nat && helper != "tftp" {
            let used = |p: u16| self.expects.iter().any(|x| x.proto == proto && x.dst == (back.dst.0, p));
            while used(port) {
                port = if port == u16::MAX { 1024 } else { port + 1 };
            }
            let text = found.style.text(back.dst.0, port);
            let delta = text.len() as i32 - found.at.len() as i32;
            data.splice(found.at.clone(), text.into_bytes());
            if let (Some(seq), true) = (seq, delta != 0) {
                let a = &mut self.entries.get_mut(&id)?.adj[dir as usize];
                if a.before == a.after || after(seq, a.pos) {
                    *a = SeqAdj { pos: seq, before: a.after, after: a.after + delta };
                }
            }
        }
        let dst = (back.dst.0, port);
        self.expects.push(Expect {
            master: id,
            zone,
            proto,
            src: (helper != "irc").then_some(back.src.0),
            dst,
            expires: now + 300 * SEC,
            saved_port: if helper == "tftp" { mine.src.1 } else { found.port },
            dir,
            nat,
            helper,
        });
        let show = |a: IpAddr, p: u16| std::net::SocketAddr::new(a, p);
        let changed = if nat && dst != (found.ip, found.port) { format!(" (NAT: {} を書き換え)", show(found.ip, found.port)) } else { String::new() };
        Some(format!("conntrack ヘルパー {helper}: {} へのデータ接続を予約{changed}", show(dst.0, dst.1)))
    }
}

fn seg_end(t: &TcpSegment) -> u32 {
    t.seq.wrapping_add(t.payload.len() as u32 + u32::from(t.flags.has(TcpFlags::SYN)) + u32::from(t.flags.has(TcpFlags::FIN)))
}

impl CtEntry {
    /// tcp_in_window(): does the segment fit what both ends announced?
    fn window(&mut self, dir: Dir, t: &TcpSegment) -> Result<(), &'static str> {
        let (syn, rst, has_ack) = (t.flags.has(TcpFlags::SYN), t.flags.has(TcpFlags::RST), t.flags.has(TcpFlags::ACK));
        let (mut seq, mut end, win) = (t.seq, seg_end(t), u32::from(t.window));
        // the peer acknowledges our rewritten numbers
        let mut ack = t.ack.wrapping_sub(self.adj[dir.other() as usize].offset(t.ack.wrapping_sub(1)));
        let (mut s, mut r) = (self.win[dir as usize], self.win[dir.other() as usize]);
        if let (true, Some(max), false) = (rst, r.maxack, self.liberal) {
            if after(max, seq) {
                return Err("RSTのシーケンス番号が確認応答済みの範囲");
            }
        }
        let opening = matches!(self.tcp, TcpCt::SynSent | TcpCt::SynRecv);
        if syn && (s.maxwin == 0 || (opening && after(end, s.end))) {
            s = TcpWin { end, maxend: end, maxwin: win.max(1), maxack: s.maxack };
            if !has_ack && dir == Dir::Reply {
                self.win[dir as usize] = s;
                return Ok(()); // simultaneous open
            }
        } else if s.maxwin == 0 {
            // in the middle of a connection: its history is unknown
            s = TcpWin { end, maxend: end.wrapping_add(win.max(1)), maxwin: win.max(1), maxack: None };
            if r.maxwin == 0 {
                (r.end, r.maxend) = (ack, ack);
            } else if ack == r.end.wrapping_add(1) {
                r.end = ack;
            }
        }
        if !has_ack || (rst && ack == 0) {
            ack = r.end;
        }
        if rst && seq == 0 && self.tcp == TcpCt::SynSent {
            (seq, end) = (s.end, s.end);
        }
        if after(seq, s.maxend) {
            return Err("シーケンス番号が受信ウィンドウの上限を超えている");
        }
        if after(ack, r.end) {
            return Err("まだ送られていないデータへの確認応答");
        }
        if r.maxwin != 0 && !after(end, s.end.wrapping_sub(r.maxwin).wrapping_sub(1)) {
            return Err("シーケンス番号が受信ウィンドウの下限より前");
        }
        if !after(ack, r.end.wrapping_sub(s.maxwin.max(66_000)).wrapping_sub(1)) {
            return Err("確認応答番号が古すぎる");
        }
        s.maxwin = s.maxwin.max(win);
        if after(end, s.end) {
            s.end = end;
        }
        if has_ack && s.maxack.is_none_or(|m| after(ack, m)) {
            s.maxack = Some(ack);
        }
        if r.maxwin != 0 && after(end, s.maxend) {
            r.maxwin = r.maxwin.wrapping_add(end.wrapping_sub(s.maxend));
        }
        if after(ack.wrapping_add(win), r.maxend.wrapping_sub(1)) {
            r.maxend = ack.wrapping_add(win.max(1));
        }
        self.win[dir as usize] = s;
        self.win[dir.other() as usize] = r;
        Ok(())
    }
}

/// How a helper's protocol spells an address.
#[derive(Clone, Copy)]
enum Style {
    None,
    /// `192,168,1,2,7,138`
    Comma,
    /// `|1|192.168.1.2|1930|`
    Bar,
    /// `|||1930|`
    Port,
    /// `3232235778 1930`
    Number,
}

impl Style {
    fn text(self, ip: IpAddr, port: u16) -> String {
        match self {
            Style::None => String::new(),
            Style::Comma => format!("{},{},{}", ip.to_string().replace('.', ","), port >> 8, port & 255),
            Style::Bar => format!("|{}|{ip}|{port}|", if ip.is_ipv6() { 2 } else { 1 }),
            Style::Port => format!("|||{port}|"),
            Style::Number => format!("{} {port}", bits(ip)),
        }
    }
}

struct Announced {
    at: std::ops::Range<usize>,
    ip: IpAddr,
    port: u16,
    style: Style,
}

/// PORT / EPRT from the client, 227 / 229 from the server.
fn ftp(data: &[u8], dir: Dir, me: IpAddr) -> Option<Announced> {
    let text = std::str::from_utf8(data).ok()?;
    let upper = text.to_ascii_uppercase();
    let (start, comma) = match dir {
        Dir::Original if upper.starts_with("PORT ") => (5, true),
        Dir::Original if upper.starts_with("EPRT ") => (5, false),
        Dir::Reply if text.starts_with("227 ") => (text.find('(')? + 1, true),
        Dir::Reply if text.starts_with("229 ") => (text.find('(')? + 1, false),
        _ => return None,
    };
    let rest = &text[start..];
    let end = start + rest.find([')', '\r', '\n'])?;
    let body = &text[start..end];
    if comma {
        let n: Vec<u8> = body.split(',').map(|x| x.trim().parse()).collect::<Result<_, _>>().ok()?;
        let [a, b, c, d, hi, lo] = n[..] else { return None };
        let ip = Ipv4Addr::new(a, b, c, d).into();
        return Some(Announced { at: start..end, ip, port: u16::from_be_bytes([hi, lo]), style: Style::Comma });
    }
    let v: Vec<&str> = body.split(body.chars().next()?).collect();
    let [_, _, ip, port, _] = v[..] else { return None };
    let (ip, style) = if ip.is_empty() { (me, Style::Port) } else { (ip.parse().ok()?, Style::Bar) };
    Some(Announced { at: start..end, ip, port: port.parse().ok()?, style })
}

/// `\x01DCC SEND file address port`
fn dcc(data: &[u8]) -> Option<Announced> {
    let text = std::str::from_utf8(data).ok()?;
    let from = text.find("\x01DCC ")? + 5;
    let end = from + text[from..].find(['\x01', '\r', '\n'])?;
    let words: Vec<&str> = text[from..end].split(' ').collect();
    let k = words.windows(2).position(|w| w[0].parse::<u32>().is_ok() && w[1].parse::<u16>().is_ok())?;
    let start = from + words[..k].iter().map(|w| w.len() + 1).sum::<usize>();
    let at = start..start + words[k].len() + 1 + words[k + 1].len();
    Some(Announced { at, ip: Ipv4Addr::from(words[k].parse::<u32>().ok()?).into(), port: words[k + 1].parse().ok()?, style: Style::Number })
}
