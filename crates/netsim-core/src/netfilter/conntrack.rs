//! Connection tracking (nf_conntrack) and the address rewriting on top of it
//! (nf_nat). Both sides of a connection are stored as tuples: what the
//! original direction looks like when it arrives, and what its replies look
//! like when they arrive. NAT only edits the reply tuple; the packets are
//! then rewritten so that they match the opposite tuple.

use crate::packet::*;
use crate::{nat, SimTime, SEC};
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

/// Endpoint identity of a packet. ICMP: `src.1` is the echo id and `dst.1`
/// is type << 8 | code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Tuple {
    pub proto: u8,
    pub src: (Ipv4Addr, u16),
    pub dst: (Ipv4Addr, u16),
}

impl Tuple {
    pub fn of(p: &Ipv4Packet) -> Option<Tuple> {
        let proto = p.payload.proto();
        let (a, b) = match p.l4()? {
            IpPayload::Tcp(t) => (t.src_port, t.dst_port),
            IpPayload::Udp(u) => (u.src_port, u.dst_port),
            IpPayload::Icmp(IcmpPacket::EchoRequest { id, .. }) => (*id, 8 << 8),
            IpPayload::Icmp(IcmpPacket::EchoReply { id, .. }) => (*id, 0),
            IpPayload::Icmp(_) => return None,
            _ => (0, 0),
        };
        Some(Tuple { proto, src: (p.src, a), dst: (p.dst, b) })
    }
    /// The packet quoted inside an ICMP error.
    fn embedded(o: &[u8]) -> Option<Tuple> {
        if o.len() < 28 {
            return None;
        }
        let ip = |i: usize| Ipv4Addr::new(o[i], o[i + 1], o[i + 2], o[i + 3]);
        let w = |i: usize| u16::from_be_bytes([o[i], o[i + 1]]);
        let (a, b) = match o[9] {
            PROTO_ICMP => (w(24), w(20)),
            PROTO_TCP | PROTO_UDP => (w(20), w(22)),
            _ => (0, 0),
        };
        Some(Tuple { proto: o[9], src: (ip(12), a), dst: (ip(16), b) })
    }
    pub fn invert(self) -> Tuple {
        if self.proto == PROTO_ICMP {
            let ty = match self.dst.1 >> 8 {
                8 => 0,
                0 => 8 << 8,
                t => t << 8,
            };
            return Tuple { proto: self.proto, src: (self.dst.0, self.src.1), dst: (self.src.0, ty) };
        }
        Tuple { proto: self.proto, src: self.dst, dst: self.src }
    }
    pub fn text(&self) -> String {
        match self.proto {
            PROTO_ICMP => format!("src={} dst={} type={} code=0 id={}", self.src.0, self.dst.0, self.dst.1 >> 8, self.src.1),
            PROTO_TCP | PROTO_UDP => {
                format!("src={} dst={} sport={} dport={}", self.src.0, self.dst.0, self.src.1, self.dst.1)
            }
            _ => format!("src={} dst={}", self.src.0, self.dst.0),
        }
    }
}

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
    fn timeout(self) -> SimTime {
        SEC * match self {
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

#[derive(Clone, Debug)]
pub struct CtEntry {
    pub id: u64,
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
        format!(
            "{:<8} {} {left}{state} {} packets={} bytes={}{} {} packets={} bytes={}{} mark={} use=1",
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
    pub ips: Option<(Ipv4Addr, Ipv4Addr)>,
    pub ports: Option<(u16, u16)>,
    pub random: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Conntrack {
    pub entries: BTreeMap<u64, CtEntry>,
    hash: HashMap<Tuple, (u64, Dir)>,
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
    }
    pub fn remove(&mut self, id: u64) {
        if let Some(e) = self.entries.remove(&id) {
            if e.confirmed {
                self.hash.remove(&e.orig);
                self.hash.remove(&e.reply);
            }
        }
    }
    /// Drop timed-out connections and those whose first packet was dropped.
    pub fn expire(&mut self, now: SimTime) {
        let dead: Vec<u64> = self.entries.values().filter(|e| !e.confirmed || e.expires <= now).map(|e| e.id).collect();
        for id in dead {
            self.remove(id);
        }
    }

    /// Classify a packet and update its connection.
    pub fn track(&mut self, p: &Ipv4Packet, now: SimTime) -> (CtInfo, Option<(u64, Dir)>) {
        if let IpPayload::Icmp(IcmpPacket::DestUnreachable { original, .. } | IcmpPacket::TimeExceeded { original }) = &p.payload {
            return match Tuple::embedded(original).and_then(|t| self.lookup(&t.invert(), now)) {
                Some(hit) => (CtInfo::Related, Some(hit)),
                None => (CtInfo::Invalid, None),
            };
        }
        let Some(t) = Tuple::of(p) else { return (CtInfo::Invalid, None) };
        let len = p.total_len() as u64;
        let flags = match &p.payload {
            IpPayload::Tcp(s) => Some(s.flags),
            _ => None,
        };
        if let Some((id, dir)) = self.lookup(&t, now) {
            let e = self.entries.get_mut(&id).unwrap();
            if let Some(f) = flags {
                match tcp_next(dir, f, e.tcp) {
                    Next::Invalid => return (CtInfo::Invalid, None),
                    Next::Ignore => {}
                    Next::To(TcpCt::SynSent) if matches!(e.tcp, TcpCt::TimeWait | TcpCt::Close) => {
                        // the same ports again: a new connection
                        self.remove(id);
                        return self.track(p, now);
                    }
                    Next::To(s) => {
                        if s == TcpCt::Established && matches!(e.tcp, TcpCt::SynRecv | TcpCt::Established) && e.seen_reply {
                            e.assured = true;
                        }
                        e.tcp = s;
                        e.expires = now + s.timeout();
                    }
                }
            } else {
                if t.proto == PROTO_UDP && e.seen_reply {
                    e.assured = true;
                }
                let secs = match t.proto {
                    PROTO_UDP if e.assured => 120,
                    PROTO_UDP | PROTO_ICMP => 30,
                    _ => 600,
                };
                e.expires = now + secs * SEC;
            }
            let c = &mut e.counters[dir as usize];
            *c = (c.0 + 1, c.1 + len);
            let info = if dir == Dir::Reply || e.seen_reply { CtInfo::Established } else { CtInfo::New };
            e.seen_reply |= dir == Dir::Reply;
            return (info, Some((id, dir)));
        }
        let mut tcp = TcpCt::Unset;
        let mut life = 600 * SEC;
        match t.proto {
            PROTO_TCP => match tcp_next(Dir::Original, flags.unwrap_or_default(), TcpCt::Unset) {
                Next::To(s) => (tcp, life) = (s, s.timeout()),
                _ => return (CtInfo::Invalid, None),
            },
            PROTO_ICMP if t.dst.1 >> 8 != 8 => return (CtInfo::Invalid, None),
            PROTO_ICMP | PROTO_UDP => life = 30 * SEC,
            _ => {}
        }
        self.next += 1;
        let id = self.next;
        self.entries.insert(
            id,
            CtEntry {
                id,
                orig: t,
                reply: t.invert(),
                confirmed: false,
                seen_reply: false,
                assured: false,
                snat: false,
                dnat: false,
                src_done: false,
                dst_done: false,
                tcp,
                mark: 0,
                expires: now + life,
                counters: [(1, len), (0, 0)],
            },
        );
        (CtInfo::New, Some((id, Dir::Original)))
    }

    fn lookup(&mut self, t: &Tuple, now: SimTime) -> Option<(u64, Dir)> {
        let hit = *self.hash.get(t)?;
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
        if self.hash.contains_key(&e.orig) || self.hash.contains_key(&e.reply) {
            self.entries.remove(&id);
            return false;
        }
        e.confirmed = true;
        self.hash.insert(e.orig, (id, Dir::Original));
        self.hash.insert(e.reply, (id, Dir::Reply));
        true
    }

    fn taken(&self, t: &Tuple) -> bool {
        self.hash.contains_key(&t.invert())
    }

    /// Choose the translated tuple of a new connection (get_unique_tuple).
    /// None: every port of the range is in use.
    fn unique(&self, cur: Tuple, r: NatRange, m: Manip, rnd: u32) -> Option<Tuple> {
        let ports = matches!(cur.proto, PROTO_TCP | PROTO_UDP | PROTO_ICMP);
        let in_ips = |ip: Ipv4Addr| r.ips.is_none_or(|(a, b)| a <= ip && ip <= b);
        let in_ports = |p: u16| r.ports.is_none_or(|(a, b)| a <= p && p <= b);
        let side = if m == Manip::Src { cur.src } else { cur.dst };
        if m == Manip::Src && !r.random && in_ips(side.0) && in_ports(side.1) && !self.taken(&cur) {
            return Some(cur);
        }
        let mut t = cur;
        let set = |t: &mut Tuple, v: (Ipv4Addr, u16)| if m == Manip::Src { t.src = v } else { t.dst = v };
        let ip = match r.ips {
            Some((a, b)) if a != b => {
                // the same client keeps the same address
                let n = u32::from(b) - u32::from(a) + 1;
                let h = u32::from(cur.src.0).wrapping_mul(0x9e37_79b1).rotate_left(7);
                Ipv4Addr::from(u32::from(a) + h % n.max(1))
            }
            Some((a, _)) => a,
            None => side.0,
        };
        set(&mut t, (ip, side.1));
        if !ports || (cur.proto == PROTO_ICMP && m == Manip::Dst) {
            return Some(t);
        }
        if !r.random && in_ports(side.1) && (r.ports.is_some_and(|(a, b)| a == b) || !self.taken(&t)) {
            return Some(t);
        }
        let (lo, hi) = match (r.ports, side.1) {
            (Some(range), _) => range,
            // without a port range a destination port never changes
            (None, _) if m == Manip::Dst => return Some(t),
            (None, 0..=511) if cur.proto != PROTO_ICMP => (1, 511),
            (None, 512..=1023) if cur.proto != PROTO_ICMP => (600, 1023),
            _ => (1024, 65535),
        };
        let n = u32::from(hi - lo) + 1;
        let start = if r.random || r.ports.is_some() { rnd % n } else { u32::from(side.1.saturating_sub(lo)) % n };
        for k in 0..n {
            set(&mut t, (ip, lo + ((start + k) % n) as u16));
            if !self.taken(&t) {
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
        let new = self.unique(cur, range, m, rnd).ok_or(())?;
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
    pub fn translate(&self, id: u64, dir: Dir, m: Manip, p: &mut Ipv4Packet) -> bool {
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
        let before = (p.src, p.dst, nat::src_port(p), nat::dst_port(p));
        if let IpPayload::Icmp(IcmpPacket::DestUnreachable { original, .. } | IcmpPacket::TimeExceeded { original }) = &mut p.payload {
            if original.len() >= 28 {
                // the quoted packet travels the other way: edit its other half
                let (at, side) = if m == Manip::Src { (16, opposite.dst) } else { (12, opposite.src) };
                original[at..at + 4].copy_from_slice(&side.0.octets());
                match original[9] {
                    PROTO_ICMP => original[24..26].copy_from_slice(&opposite.src.1.to_be_bytes()),
                    PROTO_TCP | PROTO_UDP => {
                        let at = if m == Manip::Src { 22 } else { 20 };
                        original[at..at + 2].copy_from_slice(&side.1.to_be_bytes());
                    }
                    _ => {}
                }
            }
            match m {
                Manip::Src => p.src = target.src.0,
                Manip::Dst => p.dst = target.dst.0,
            }
            return before.0 != p.src || before.1 != p.dst;
        }
        match m {
            Manip::Src => p.src = target.src.0,
            Manip::Dst => p.dst = target.dst.0,
        }
        match (p.payload.proto(), m) {
            (PROTO_ICMP, _) => nat::set_src_port(p, target.src.1),
            (_, Manip::Src) => nat::set_src_port(p, target.src.1),
            (_, Manip::Dst) => nat::set_dst_port(p, target.dst.1),
        }
        before != (p.src, p.dst, nat::src_port(p), nat::dst_port(p))
    }
}
