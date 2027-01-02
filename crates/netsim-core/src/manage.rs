//! Running a network: clocks (NTP), messages (syslog), measurements (SNMP),
//! the monitoring server, and names without a server (mDNS).

use crate::addr::MacAddr;
use crate::decode::Rd;
use crate::device::{Ctx, Device};
use crate::dns::{norm, DnsMessage, RData, Rr, TYPE_A};
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::*;
use crate::resolver::AfterResolve;
use crate::terminal::CommandSink;
use crate::usm::{self, Engine, SnmpUser};
use crate::{SimTime, MS, SEC};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

/// The simulation starts at 2026-04-01 00:00:00 UTC.
pub const EPOCH: u64 = 1_775_001_600;
/// … which is nine in the morning here.
const ZONE: i64 = 9 * 3600;
/// Seconds from 1900 (NTP) to 1970.
const NTP_ERA: u64 = 2_208_988_800;
const NTP: u16 = 123;
const SYSLOG: u16 = 514;
const SNMP: u16 = 161;
const TRAP: u16 = 162;
const MDNS: u16 = 5353;
const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const WATCH_ID: u16 = 0xfffe;
const WATCH_PORT: u16 = 49161;
const WATCH_EVERY: SimTime = 10 * SEC;
const KEEP: usize = 500;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Manage {
    /// How wrong the clock is when the device starts.
    pub clock_error_ms: i64,
    /// Show the time of the real world instead.
    pub real_time: bool,
    pub ntp_server: bool,
    /// Where to get the time.
    pub ntp_from: Option<Ipv4Addr>,
    pub syslog_server: bool,
    pub syslog_to: Option<Ipv4Addr>,
    /// SNMP community; empty: no SNMP.
    pub community: String,
    /// SNMPv3; the first one is also used to ask others and for traps.
    pub snmp_users: Vec<SnmpUser>,
    pub trap_to: Option<Ipv4Addr>,
    /// Devices this one keeps an eye on.
    pub watch: Vec<Ipv4Addr>,
    /// Answers to "name.local".
    pub mdns: bool,
}

impl Manage {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// A port as SNMP shows it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PortInfo {
    pub name: String,
    pub mac: MacAddr,
    pub admin: bool,
    pub up: bool,
    pub mbps: u32,
    pub count: Counters,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counters {
    pub rx: u64,
    pub rx_bytes: u64,
    pub tx: u64,
    pub tx_bytes: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Watched {
    pub up: Option<bool>,
    pub name: String,
    pub uptime: String,
    pub since: SimTime,
    pub rtt: SimTime,
    asked: SimTime,
    missed: u8,
    /// SNMPv3: the other side, as we know it since then.
    engine: Option<(Engine, SimTime)>,
}

#[derive(Debug)]
struct Query {
    id: u32,
    to: Ipv4Addr,
    port: u16,
    community: String,
    user: Option<SnmpUser>,
    engine: Option<(Engine, SimTime)>,
    base: Vec<u32>,
    at: Vec<u32>,
    walk: bool,
    sink: CommandSink,
    lines: usize,
    tries: u8,
    next: SimTime,
}

#[derive(Debug, Default)]
pub struct ManageRuntime {
    /// What NTP has corrected so far, in ms.
    adjust: i64,
    /// How far the real time is ahead of ours, in ms.
    pub(crate) real: Option<i64>,
    /// Our stratum, once the time is right.
    pub stratum: Option<u8>,
    pub offset_ms: i64,
    next_ntp: SimTime,
    asked: Option<(Ipv4Addr, u64)>,
    pub syslog: VecDeque<(SimTime, Ipv4Addr, String)>,
    pub ports: Vec<PortInfo>,
    lldp: Vec<(usize, String, String)>,
    queries: Vec<Query>,
    pub watched: BTreeMap<Ipv4Addr, Watched>,
    next_watch: SimTime,
    names: Vec<(String, AfterResolve, SimTime)>,
    /// From DHCP.
    pub ntp: Option<Ipv4Addr>,
    pub sip: Option<Ipv4Addr>,
    pub domain: String,
    pub(crate) boot: SimTime,
    usm: usm::Keys,
}

/// (year, month, day, hour, minute, second)
pub(crate) fn civil(unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let (days, s) = (unix.div_euclid(86400), unix.rem_euclid(86400) as u32);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, (doy - (153 * mp + 2) / 5 + 1) as u32, s / 3600, s / 60 % 60, s % 60)
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

fn udp(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, payload: Vec<u8>) -> Ipv4Packet {
    Ipv4Packet::new(src, dst, IpPayload::Udp(UdpDatagram { src_port, dst_port, payload }))
}

// --- BER, for SNMP and LDAP --------------------------------------------------------

pub(crate) mod ber {
    use crate::decode::Rd;

    pub fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
        let mut b = vec![tag];
        match v.len() {
            n if n < 128 => b.push(n as u8),
            n if n < 256 => b.extend([0x81, n as u8]),
            n => {
                b.push(0x82);
                b.extend((n as u16).to_be_bytes());
            }
        }
        b.extend(v);
        b
    }
    pub fn seq(tag: u8, parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(tag, &parts.concat())
    }
    pub fn int(tag: u8, n: i64) -> Vec<u8> {
        let b = n.to_be_bytes();
        let skip = (0..7).take_while(|i| (b[*i] == 0 && b[i + 1] < 128) || (b[*i] == 255 && b[i + 1] >= 128)).count();
        tlv(tag, &b[skip..])
    }
    pub fn text(s: &str) -> Vec<u8> {
        tlv(4, s.as_bytes())
    }
    pub fn read<'a>(r: &mut Rd<'a>) -> Option<(u8, &'a [u8])> {
        let tag = r.u8()?;
        let n = match r.u8()? {
            n if n < 128 => usize::from(n),
            0x81 => usize::from(r.u8()?),
            0x82 => usize::from(r.u16()?),
            0x83 => usize::from(r.u8()?) << 16 | usize::from(r.u16()?),
            0x84 => r.u32()? as usize,
            _ => return None,
        };
        Some((tag, r.take(n)?))
    }
    pub fn all(b: &[u8]) -> Option<Vec<(u8, &[u8])>> {
        let (mut r, mut v) = (Rd(b), vec![]);
        while !r.0.is_empty() {
            v.push(read(&mut r)?);
        }
        Some(v)
    }
    pub fn number(b: &[u8]) -> i64 {
        b.iter().skip(1).fold(b.first().map_or(0, |x| i64::from(*x as i8)), |n, x| n << 8 | i64::from(*x))
    }
    pub fn oid(tag: u8, o: &[u32]) -> Vec<u8> {
        let mut b = vec![(o[0] * 40 + o.get(1).unwrap_or(&0)) as u8];
        for n in &o[2.min(o.len())..] {
            let mut part = vec![(n & 127) as u8];
            let mut n = n >> 7;
            while n > 0 {
                part.push((n & 127) as u8 | 128);
                n >>= 7;
            }
            b.extend(part.iter().rev());
        }
        tlv(tag, &b)
    }
    pub fn read_oid(b: &[u8]) -> Vec<u32> {
        let mut o = b.first().map_or(vec![], |x| vec![u32::from(x / 40), u32::from(x % 40)]);
        let mut n = 0u32;
        for x in b.iter().skip(1) {
            n = n << 7 | u32::from(x & 127);
            if x & 128 == 0 {
                o.push(n);
                n = 0;
            }
        }
        o
    }
}

const GET: u8 = 0xa0;
const NEXT: u8 = 0xa1;
const RESPONSE: u8 = 0xa2;
const SET: u8 = 0xa3;
const BULK: u8 = 0xa5;
const TRAP2: u8 = 0xa7;
const SYS: [u32; 7] = [1, 3, 6, 1, 2, 1, 1];
const IF_TABLE: [u32; 9] = [1, 3, 6, 1, 2, 1, 2, 2, 1];
/// Our traps: netSnmpExperimental, for the lab.
const LAB: [u32; 9] = [1, 3, 6, 1, 4, 1, 8072, 9999, 1];

/// A variable and its value (tag and bytes).
type Var = (Vec<u32>, Vec<u8>);

struct Snmp {
    community: String,
    kind: u8,
    id: u32,
    error: i64,
    vars: Vec<Var>,
}

impl Snmp {
    fn pdu(&self) -> Vec<u8> {
        let vars: Vec<Vec<u8>> = self.vars.iter().map(|(o, v)| ber::seq(0x30, &[ber::oid(6, o), v.clone()])).collect();
        ber::seq(self.kind, &[ber::int(2, self.id.into()), ber::int(2, self.error), ber::int(2, 0), ber::seq(0x30, &vars)])
    }
    fn encode(&self) -> Vec<u8> {
        ber::seq(0x30, &[ber::int(2, 1), ber::text(&self.community), self.pdu()])
    }
    fn decode(b: &[u8]) -> Option<Snmp> {
        let (0x30, m) = ber::read(&mut Rd(b))? else { return None };
        let m = ber::all(m)?;
        let [(2, [1]), (4, community), (kind @ 0xa0..=0xa8, pdu)] = m[..] else { return None };
        Some(Snmp { community: String::from_utf8_lossy(community).into(), ..Self::read(kind, pdu)? })
    }
    fn decode_pdu(b: &[u8]) -> Option<Snmp> {
        let (kind, pdu) = ber::read(&mut Rd(b))?;
        Self::read(kind, pdu)
    }
    fn read(kind: u8, pdu: &[u8]) -> Option<Snmp> {
        let pdu = ber::all(pdu)?;
        let [(2, id), (2, error), (2, _), (0x30, vars)] = pdu[..] else { return None };
        let vars = ber::all(vars)?.into_iter().map(|(_, v)| {
            let mut r = Rd(v);
            let (_, o) = ber::read(&mut r)?;
            Some((ber::read_oid(o), r.0.to_vec()))
        }).collect::<Option<_>>()?;
        Some(Snmp { community: String::new(), kind, id: ber::number(id) as u32, error: ber::number(error), vars })
    }
}

fn dotted(o: &[u32]) -> String {
    o.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".")
}

fn oid_name(o: &[u32]) -> String {
    const NAMES: [(&[u32], &str); 20] = [
        (&[1, 3, 6, 1, 2, 1, 1, 1], "sysDescr"), (&[1, 3, 6, 1, 2, 1, 1, 2], "sysObjectID"), (&[1, 3, 6, 1, 2, 1, 1, 3], "sysUpTime"),
        (&[1, 3, 6, 1, 2, 1, 1, 5], "sysName"), (&[1, 3, 6, 1, 2, 1, 2, 1], "ifNumber"), (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1], "ifIndex"),
        (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2], "ifDescr"), (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 3], "ifType"), (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 5], "ifSpeed"),
        (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 6], "ifPhysAddress"), (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 7], "ifAdminStatus"), (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 8], "ifOperStatus"),
        (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 10], "ifInOctets"), (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 11], "ifInUcastPkts"), (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 16], "ifOutOctets"),
        (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 17], "ifOutUcastPkts"), (&[1, 3, 6, 1, 2, 1, 4, 20, 1, 1], "ipAdEntAddr"), (&[1, 3, 6, 1, 2, 1, 4, 20, 1, 2], "ipAdEntIfIndex"),
        (&[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 7], "lldpRemPortId"), (&[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 9], "lldpRemSysName"),
    ];
    let known = NAMES.iter().filter(|(p, _)| o.starts_with(p)).max_by_key(|x| x.0.len());
    known.map_or_else(|| format!(".{}", dotted(o)), |(p, n)| if o.len() > p.len() { format!("{n}.{}", dotted(&o[p.len()..])) } else { n.to_string() })
}

fn parse_oid(s: &str) -> Option<Vec<u32>> {
    let (name, rest) = s.split_once('.').filter(|x| !x.0.is_empty() && x.0.parse::<u32>().is_err()).unwrap_or((s, ""));
    let base: Option<&[u32]> = match name {
        "system" => Some(&SYS),
        "interfaces" => Some(&SYS[..6]),
        _ => None,
    };
    let mut o = match (name, base) {
        ("interfaces", _) => vec![1, 3, 6, 1, 2, 1, 2],
        (_, Some(b)) => b.to_vec(),
        _ => match (1..=17).map(|n| [&SYS[..], &[n]].concat()).chain((1..=17).map(|n| [&IF_TABLE[..], &[n]].concat())).find(|o| oid_name(o) == name) {
            Some(o) => o,
            None => return s.trim_start_matches('.').split('.').map(|x| x.parse().ok()).collect::<Option<Vec<u32>>>().filter(|o| o.len() >= 2),
        },
    };
    for x in rest.split('.').filter(|x| !x.is_empty()) {
        o.push(x.parse().ok()?);
    }
    Some(o)
}

fn value(v: &[u8]) -> String {
    let Some((tag, b)) = ber::read(&mut Rd(v)) else { return "?".into() };
    let n = || b.iter().fold(0u64, |n, x| n << 8 | u64::from(*x));
    match tag {
        2 => format!("INTEGER: {}", ber::number(b)),
        4 => match std::str::from_utf8(b).ok().filter(|s| !s.chars().any(char::is_control)) {
            Some(s) => format!("STRING: {s}"),
            None => format!("Hex-STRING: {}", b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(" ")),
        },
        5 => "NULL".into(),
        6 => format!("OID: {}", oid_name(&ber::read_oid(b))),
        0x40 => format!("IpAddress: {}", b.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(".")),
        0x41 => format!("Counter32: {}", n()),
        0x42 => format!("Gauge32: {}", n()),
        0x43 => {
            let t = n();
            format!("Timeticks: ({t}) {}:{:02}:{:02}.{:02}", t / 360_000, t / 6000 % 60, t / 100 % 60, t % 100)
        }
        0x80 | 0x81 => "この項目はありません".into(),
        0x82 => "ここまで (endOfMibView)".into(),
        _ => "?".into(),
    }
}

// --- descriptions ------------------------------------------------------------------

/// What comes again and again.
pub(crate) fn is_routine(u: &UdpDatagram) -> bool {
    u.src_port == NTP && u.dst_port == NTP || u.src_port == WATCH_PORT || u.dst_port == WATCH_PORT
}

pub(crate) fn describe(u: &UdpDatagram) -> Option<(String, Vec<String>)> {
    let on = |p: u16| u.src_port == p || u.dst_port == p;
    let text = || String::from_utf8_lossy(&u.payload).into_owned();
    if on(NTP) && u.payload.len() == 48 {
        let server = u.payload[0] & 7 == 4;
        let at = Rd(&u.payload[40..]).u32()?;
        let (y, m, d, h, min, s) = civil((u64::from(at) - NTP_ERA) as i64 + ZONE);
        let time = format!("{y}-{m:02}-{d:02} {h:02}:{min:02}:{s:02}");
        return Some((format!("NTP {} {time}", if server { "応答" } else { "要求" }), vec![format!("階層 (stratum): {}", u.payload[1]), format!("送信側の時計: {time}")]));
    }
    if u.dst_port == SYSLOG {
        return Some((format!("Syslog {}", text()), vec![text()]));
    }
    if u.src_port == SNMP || u.dst_port == SNMP || u.dst_port == TRAP {
        let m = Snmp::decode(&u.payload)?;
        let kind = match m.kind {
            GET => "GetRequest",
            NEXT => "GetNextRequest",
            RESPONSE => "Response",
            SET => "SetRequest",
            BULK => "GetBulkRequest",
            TRAP2 => "Trap",
            _ => "?",
        };
        let first = m.vars.last().map_or(String::new(), |v| oid_name(&v.0));
        let mut v = vec![format!("コミュニティ: {} (暗号化されない)", m.community)];
        v.extend(m.vars.iter().map(|(o, x)| format!("{} = {}", oid_name(o), value(x))));
        return Some((format!("SNMPv2c {kind} {first}"), v));
    }
    if on(MDNS) {
        let m = DnsMessage::decode(&u.payload)?;
        return Some((format!("mDNS {}", m.summary()), m.describe()));
    }
    None
}

impl Device {
    /// Hand what happened to the administrator, and tell SNMP about the ports.
    pub(crate) fn report(&mut self, ctx: &mut Ctx) {
        let notices = std::mem::take(&mut ctx.notices);
        let Some(ip) = self.ip.as_mut().filter(|ip| !notices.is_empty() && !ip.manage.is_default()) else { return };
        for (severity, tag, text) in notices {
            ip.report(ctx, severity, tag, &text);
        }
        self.flush_ip(ctx);
    }

    pub(crate) fn manage_tick(&mut self, ctx: &mut Ctx) {
        let Some(ip) = self.ip.as_mut().filter(|ip| !ip.manage.is_default()) else { return };
        let old = std::mem::take(&mut ip.rt.manage.ports);
        for (i, p) in self.ports.iter().enumerate().filter(|(_, p)| p.kind.cabled()) {
            let up = ctx.phys_up.get(i) == Some(&true);
            if let Some(o) = old.iter().find(|o| o.name == p.name).filter(|o| o.up != up) {
                ctx.notice(if o.up { 3 } else { 5 }, "LINK", format!("{} が{}", p.name, if up { "リンクアップ" } else { "リンクダウン" }));
            }
            ip.rt.manage.ports.push(PortInfo { name: p.name.clone(), mac: p.mac, admin: p.enabled, up, mbps: 100, count: p.count });
        }
        ip.rt.manage.lldp = self.lldp.neighbors.iter().map(|(p, n)| (*p, n.name.clone(), n.port.clone())).collect();
    }
}

impl IpNode {
    /// What the clock of this device shows: milliseconds since 1970.
    pub fn clock(&self, now: SimTime) -> i64 {
        if let Some(r) = self.rt.manage.real.filter(|_| self.manage.real_time) {
            return (EPOCH * 1000) as i64 + (now / MS) as i64 + r;
        }
        (EPOCH * 1000) as i64 + (now / MS) as i64 + self.manage.clock_error_ms + self.rt.manage.adjust
    }

    pub fn clock_text(&self, now: SimTime) -> String {
        let (y, m, d, h, min, s) = civil(self.clock(now).div_euclid(1000) + ZONE);
        format!("{y}-{m:02}-{d:02} {h:02}:{min:02}:{s:02} JST")
    }

    /// Send a message to the syslog server and a trap to the SNMP manager.
    pub(crate) fn report(&mut self, ctx: &mut Ctx, severity: u8, tag: &str, text: &str) {
        let none = Ipv4Addr::UNSPECIFIED;
        if let Some(to) = self.manage.syslog_to {
            let (_, m, d, h, min, s) = civil(self.clock(ctx.now).div_euclid(1000) + ZONE);
            let host: String = ctx.dev_name.split_whitespace().collect();
            let line = format!("<{}>{} {d:>2} {h:02}:{min:02}:{s:02} {host} %{tag}-{severity}: {text}", 23 * 8 + severity, MONTHS[m as usize - 1]);
            self.send_outer(ctx, udp(none, to, SYSLOG, SYSLOG, line.into_bytes()));
        }
        if let Some(to) = self.manage.trap_to.filter(|_| severity <= 5) {
            let id = self.rand() & 0x7fff_ffff;
            let trap = match tag {
                "LINK" if severity == 3 => vec![1, 3, 6, 1, 6, 3, 1, 1, 5, 3],
                "LINK" => vec![1, 3, 6, 1, 6, 3, 1, 1, 5, 4],
                _ => LAB.to_vec(),
            };
            let vars = vec![
                ([&SYS[..], &[3, 0]].concat(), self.uptime(ctx.now)),
                (vec![1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0], ber::oid(6, &trap)),
                ([&LAB[..], &[1]].concat(), ber::text(&format!("{tag}: {text}"))),
            ];
            let m = Snmp { community: self.manage.community.clone(), kind: TRAP2, id, error: 0, vars };
            let b = match self.manage.snmp_users.first().cloned() {
                Some(u) => {
                    let e = self.engine(ctx.now);
                    let salt = self.salt();
                    usm::seal(&mut self.rt.manage.usm, Some(&u), &e, &e.id, id.into(), salt, false, &m.pdu())
                }
                None => m.encode(),
            };
            self.send_outer(ctx, udp(none, to, TRAP, TRAP, b));
        }
    }

    /// Who we are in SNMPv3.
    fn engine(&self, now: SimTime) -> Engine {
        let mac = self.ifaces.first().map_or([0; 6], |i| i.mac.0);
        Engine { id: [&[0x80, 0, 0x1f, 0x88, 3][..], &mac].concat(), boots: 1, time: ((now - self.rt.manage.boot) / SEC) as i64 }
    }

    fn salt(&mut self) -> [u8; 8] {
        (u64::from(self.rand()) << 32 | u64::from(self.rand())).to_be_bytes()
    }

    /// A question to another device: with a user once its engine is known.
    fn snmp_question(&mut self, now: SimTime, user: &SnmpUser, engine: &Option<(Engine, SimTime)>, m: &Snmp) -> Vec<u8> {
        let salt = self.salt();
        let keys = &mut self.rt.manage.usm;
        match engine {
            Some((e, at)) => {
                let e = Engine { time: e.time + ((now - at) / SEC) as i64, ..e.clone() };
                usm::seal(keys, Some(user), &e, &e.id, m.id.into(), salt, true, &m.pdu())
            }
            None => usm::seal(keys, None, &Engine::default(), &[], m.id.into(), salt, true, &Snmp { community: String::new(), kind: GET, id: m.id, error: 0, vars: vec![] }.pdu()),
        }
    }

    /// An SNMPv3 message. The engine of its sender goes into `engine`; Err:
    /// what it complains about.
    fn snmp_opened(&mut self, now: SimTime, user: &SnmpUser, engine: &mut Option<(Engine, SimTime)>, b: &[u8]) -> Option<Result<Snmp, String>> {
        let o = match usm::open(&mut self.rt.manage.usm, std::slice::from_ref(user), None, b)? {
            Ok(o) => o,
            Err((_, n)) => return Some(Err(format!("応答を確かめられません: {}", usm::complaint(n)))),
        };
        let m = Snmp::decode_pdu(&o.pdu)?;
        if m.kind == usm::REPORT {
            let n = m.vars.first().and_then(|v| v.0.get(9).copied()).unwrap_or(0);
            // who it is, or what time it is there
            if (n == 4 && engine.is_none()) || (n == 2 && engine.as_ref().is_some_and(|e| e.0.time != o.engine.time)) {
                *engine = Some((o.engine, now));
                return None;
            }
            return Some(Err(usm::complaint(n).into()));
        }
        (o.signed || user.auth.is_empty()).then_some(Ok(m))
    }

    fn uptime(&self, now: SimTime) -> Vec<u8> {
        ber::int(0x43, ((now - self.rt.manage.boot) / (10 * MS)) as i64)
    }

    pub(crate) fn manage_input(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, u: &UdpDatagram) -> bool {
        match (u.dst_port, u.src_port) {
            (NTP, _) if matches!(u.payload.len(), 48 | 68) && u.payload[0] & 7 == 3 && self.manage.ntp_server => {
                let time = self.ntp_time(ctx.now).to_be_bytes();
                let mut b = vec![0x24, self.rt.manage.stratum.unwrap_or(if self.ntp_source().is_some() { 16 } else { 1 }), 6, 0xec];
                b.extend([0; 8]);
                b.extend(b"LOCL");
                b.extend(time);
                b.extend(&u.payload[40..48]);
                b.extend(time);
                b.extend(time);
                // (computers of the domain want it signed)
                if u.payload.len() == 68 && self.is_dc() {
                    b = self.signed_time(&ctx.dev_name, &b, &u.payload[48..]).unwrap_or(b);
                }
                self.send_ip(ctx, udp(p.dst, p.src, NTP, u.src_port, b));
            }
            (NTP, NTP) if u.payload.len() == 48 && u.payload[0] & 7 == 4 => self.ntp_answer(ctx, p.src, &u.payload),
            (crate::krb5::KRB_PORT, _) if self.office.directory => {
                if let Some(b) = self.kdc_udp(ctx, p.src.into(), &u.payload) {
                    self.send_ip(ctx, udp(p.dst, p.src, u.dst_port, u.src_port, b));
                }
            }
            (crate::krb5::KPASSWD_PORT, _) if self.is_dc() => {
                if let Some(b) = self.kpasswd(ctx, &u.payload) {
                    self.send_ip(ctx, udp(p.dst, p.src, u.dst_port, u.src_port, b));
                }
            }
            (crate::desk::LDAP_PORT, _) if self.is_dc() => {
                if let Some(b) = self.cldap(ctx, p.dst, p.src, &u.payload) {
                    self.send_ip(ctx, udp(p.dst, p.src, u.dst_port, u.src_port, b));
                }
            }
            (SYSLOG, _) if self.manage.syslog_server => {
                let text = String::from_utf8_lossy(&u.payload).into_owned();
                self.keep(ctx.now, p.src, text);
            }
            (TRAP, _) if self.manage.syslog_server || !self.manage.watch.is_empty() => {
                let t = if usm::version3(&u.payload) {
                    let users = self.manage.snmp_users.clone();
                    match usm::open(&mut self.rt.manage.usm, &users, None, &u.payload) {
                        Some(Ok(o)) if o.signed || users.iter().any(|u| u.name == o.user && u.auth.is_empty()) => Snmp::decode_pdu(&o.pdu),
                        _ => {
                            ctx.log(Layer::App, format!("SNMP: {} からのトラップを確かめられない → 無視", p.src));
                            None
                        }
                    }
                } else {
                    Snmp::decode(&u.payload)
                };
                if let Some(t) = t.filter(|t| t.kind == TRAP2) {
                    let what = t.vars.last().map_or(String::new(), |v| value(&v.1).trim_start_matches("STRING: ").to_string());
                    self.keep(ctx.now, p.src, format!("[SNMPトラップ] {what}"));
                }
            }
            (SNMP, _) if !self.manage.snmp_users.is_empty() && usm::version3(&u.payload) => {
                let (me, users, salt) = (self.engine(ctx.now), self.manage.snmp_users.clone(), self.salt());
                let b = match usm::open(&mut self.rt.manage.usm, &users, Some(&me), &u.payload) {
                    Some(Ok(o)) => {
                        let Some(q) = Snmp::decode_pdu(&o.pdu) else { return true };
                        let r = self.snmp_answer(ctx, q);
                        let user = users.iter().find(|u| u.name == o.user);
                        usm::seal(&mut self.rt.manage.usm, user, &me, &me.id, o.message, salt, false, &r.pdu())
                    }
                    Some(Err((id, n))) => {
                        if n != 4 {
                            ctx.log(Layer::App, format!("SNMPv3: {} を拒否: {}", p.src, usm::complaint(n)));
                        }
                        usm::seal(&mut self.rt.manage.usm, None, &me, &me.id, id, salt, false, &usm::report(id, n))
                    }
                    None => return true,
                };
                self.send_ip(ctx, udp(p.dst, p.src, SNMP, u.src_port, b));
            }
            (SNMP, _) if !self.manage.community.is_empty() => {
                let Some(q) = Snmp::decode(&u.payload) else { return true };
                if q.community != self.manage.community {
                    ctx.log(Layer::App, format!("SNMP: {} のコミュニティ名が違う → 無視", p.src));
                    return true;
                }
                let r = self.snmp_answer(ctx, q);
                self.send_ip(ctx, udp(p.dst, p.src, SNMP, u.src_port, r.encode()));
            }
            (port, SNMP) => {
                let r = if usm::version3(&u.payload) {
                    let me = self.manage.snmp_users.first().cloned().unwrap_or_default();
                    let at = self.rt.manage.queries.iter().position(|q| q.port == port && q.to == p.src);
                    let (user, mut engine) = match at {
                        _ if port == WATCH_PORT => (me, self.rt.manage.watched.get(&p.src).and_then(|w| w.engine.clone())),
                        Some(i) => (self.rt.manage.queries[i].user.clone().unwrap_or_default(), self.rt.manage.queries[i].engine.clone()),
                        None => return false,
                    };
                    let r = self.snmp_opened(ctx.now, &user, &mut engine, &u.payload);
                    match (at, self.rt.manage.watched.get_mut(&p.src)) {
                        (_, Some(w)) if port == WATCH_PORT => w.engine = engine.clone(),
                        (Some(i), _) => self.rt.manage.queries[i].engine = engine.clone(),
                        _ => {}
                    }
                    match (r, at) {
                        (Some(Ok(r)), _) => r,
                        (None, _) if port == WATCH_PORT => {
                            self.watch_ask(ctx, p.src);
                            return true;
                        }
                        (None, Some(i)) => {
                            if self.rt.manage.queries[i].tries < 4 {
                                self.snmp_ask(ctx, i);
                            }
                            return true;
                        }
                        (Some(Err(e)), Some(i)) if port != WATCH_PORT => {
                            let q = self.rt.manage.queries.remove(i);
                            self.complete_command(ctx, q.sink, format!("SNMPv3: {e}"));
                            return true;
                        }
                        _ => return true,
                    }
                } else {
                    match Snmp::decode(&u.payload) {
                        Some(r) => r,
                        None => return false,
                    }
                };
                if r.kind != RESPONSE {
                    return false;
                }
                if port == WATCH_PORT {
                    let text = |v: &Var| value(&v.1).split_once(": ").map_or(String::new(), |x| x.1.to_string());
                    if let (Some(w), [name, up]) = (self.rt.manage.watched.get_mut(&p.src), &r.vars[..]) {
                        (w.name, w.uptime) = (text(name), text(up));
                    }
                    return true;
                }
                return self.snmp_result(ctx, p.src, port, r);
            }
            _ => return false,
        }
        true
    }

    fn keep(&mut self, now: SimTime, from: Ipv4Addr, text: String) {
        let log = &mut self.rt.manage.syslog;
        log.push_back((now, from, text));
        while log.len() > KEEP {
            log.pop_front();
        }
    }

    // --- NTP --------------------------------------------------------------------------

    fn ntp_source(&self) -> Option<Ipv4Addr> {
        self.manage.ntp_from.or(self.rt.manage.ntp)
    }

    /// Seconds since 1900 with a binary fraction.
    fn ntp_time(&self, now: SimTime) -> u64 {
        let ms = self.clock(now) as u64;
        ((ms / 1000 + NTP_ERA) << 32) | (((ms % 1000) << 32) / 1000)
    }

    fn ntp_answer(&mut self, ctx: &mut Ctx, from: Ipv4Addr, b: &[u8]) {
        let now = self.ntp_time(ctx.now);
        let m = &mut self.rt.manage;
        let word = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().unwrap());
        let Some((_, sent)) = m.asked.take_if(|a| a.0 == from && a.1 == word(24)) else { return };
        if b[1] == 0 || b[1] >= 16 {
            ctx.log(Layer::App, format!("NTP: {from} 自身の時刻が合っていない → 使わない"));
            return;
        }
        // (half of the way there and back)
        let diff = |a: u64, b: u64| ((i128::from(a) - i128::from(b)) * 1000) >> 32;
        let offset = ((diff(word(32), sent) + diff(word(40), now)) / 2) as i64;
        (m.adjust, m.offset_ms, m.stratum) = (m.adjust + offset, offset, Some(b[1] + 1));
        m.next_ntp = ctx.now + 64 * SEC;
        if offset != 0 {
            ctx.log(Layer::App, format!("NTP: {from} に合わせて時計を {offset:+} ms 修正"));
        }
    }

    // --- SNMP ------------------------------------------------------------------------

    fn mib(&self, ctx: &Ctx) -> Vec<Var> {
        let m = &self.rt.manage;
        let mut v: Vec<Var> = vec![];
        let sys = |n: u32| [&SYS[..], &[n, 0]].concat();
        v.push((sys(1), ber::text("yy-network virtual device")));
        v.push((sys(2), ber::oid(6, &LAB)));
        v.push((sys(3), self.uptime(ctx.now)));
        v.push((sys(4), ber::text("")));
        v.push((sys(5), ber::text(&ctx.dev_name)));
        v.push((sys(6), ber::text("")));
        v.push((vec![1, 3, 6, 1, 2, 1, 2, 1, 0], ber::int(2, m.ports.len() as i64)));
        for column in [1, 2, 3, 5, 6, 7, 8, 10, 11, 16, 17] {
            for (i, p) in m.ports.iter().enumerate() {
                let count = |n: u64| ber::int(0x41, (n & 0xffff_ffff) as i64);
                let x = match column {
                    1 => ber::int(2, i as i64 + 1),
                    2 => ber::text(&p.name),
                    3 => ber::int(2, 6),
                    5 => ber::int(0x42, i64::from(p.mbps) * 1_000_000),
                    6 => ber::tlv(4, &p.mac.0),
                    7 => ber::int(2, if p.admin { 1 } else { 2 }),
                    8 => ber::int(2, if p.up { 1 } else { 2 }),
                    10 => count(p.count.rx_bytes),
                    11 => count(p.count.rx),
                    16 => count(p.count.tx_bytes),
                    _ => count(p.count.tx),
                };
                v.push(([&IF_TABLE[..], &[column, i as u32 + 1]].concat(), x));
            }
        }
        for column in [1, 2] {
            for (i, a) in self.ifaces.iter().enumerate().filter_map(|(i, x)| x.addr.map(|a| (i, a.addr))) {
                let o = [&[1, 3, 6, 1, 2, 1, 4, 20, 1, column][..], &a.octets().map(u32::from)].concat();
                v.push((o, if column == 1 { ber::tlv(0x40, &a.octets()) } else { ber::int(2, i as i64 + 1) }));
            }
        }
        for column in [7, 9] {
            for (p, name, port) in &m.lldp {
                v.push((vec![1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, column, 0, *p as u32 + 1, 1], ber::text(if column == 7 { port } else { name })));
            }
        }
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    fn snmp_answer(&self, ctx: &mut Ctx, q: Snmp) -> Snmp {
        let mib = self.mib(ctx);
        ctx.log(Layer::App, format!("SNMP: {} を問い合わせられた", q.vars.first().map_or(String::new(), |v| oid_name(&v.0))));
        let mut r = Snmp { kind: RESPONSE, error: if q.kind == SET { 17 } else { 0 }, vars: vec![], ..q };
        for (o, x) in q.vars {
            r.vars.extend(match q.kind {
                GET => vec![mib.iter().find(|v| v.0 == o).cloned().unwrap_or((o, vec![0x80, 0]))],
                NEXT | BULK => {
                    let at = mib.partition_point(|v| v.0 <= o);
                    let n = if q.kind == BULK { 10 } else { 1 };
                    if at == mib.len() { vec![(o, vec![0x82, 0])] } else { mib[at..mib.len().min(at + n)].to_vec() }
                }
                _ => vec![(o, x)],
            });
        }
        r
    }

    /// `snmpget` and `snmpwalk`.
    pub(crate) fn snmp_command(&mut self, ctx: &mut Ctx, sink: CommandSink, walk: bool, args: &[&str]) -> (String, bool) {
        const USAGE: &str = "使い方: snmpget|snmpwalk -v2c -c <コミュニティ> <IP> [項目 (例 sysName.0, ifOperStatus, system, .1.3.6.1.2.1)]\n        または -v3 -u <ユーザー> [-a SHA|SHA-256 -A <認証パスワード>] [-x AES -X <暗号化パスワード>] <IP> [項目]";
        let (mut user, mut v3) = (self.manage.snmp_users.first().cloned().unwrap_or_default(), false);
        let (mut community, mut rest, mut it) = ("public", vec![], args.iter());
        while let Some(a) = it.next() {
            match *a {
                "-v2c" => {}
                "-v3" => v3 = true,
                "-v" => v3 = it.next() == Some(&"3"),
                "-u" => user = SnmpUser { name: it.next().unwrap_or(&"").to_string(), ..Default::default() },
                "-a" => user.sha256 = it.next().is_some_and(|a| a.to_uppercase().ends_with("256")),
                "-A" => user.auth = it.next().unwrap_or(&"").to_string(),
                "-X" => user.secret = it.next().unwrap_or(&"").to_string(),
                "-x" | "-l" => _ = it.next(),
                "-c" => community = it.next().unwrap_or(&""),
                x => rest.push(x),
            }
        }
        let Some(to) = rest.first().and_then(|a| a.parse().ok()) else { return (USAGE.into(), false) };
        let Some(base) = rest.get(1).map_or(Some(vec![1, 3, 6, 1, 2, 1]), |o| parse_oid(o)) else { return (USAGE.into(), false) };
        let (id, port) = (self.rand() & 0x7fff_ffff, self.ephemeral_port());
        self.rt.manage.queries.push(Query { id, to, port, community: community.into(), user: v3.then_some(user), engine: None, at: base.clone(), base, walk, sink, lines: 0, tries: 0, next: ctx.now });
        self.snmp_ask(ctx, self.rt.manage.queries.len() - 1);
        (String::new(), true)
    }

    fn snmp_ask(&mut self, ctx: &mut Ctx, at: usize) {
        let q = &mut self.rt.manage.queries[at];
        (q.tries, q.next) = (q.tries + 1, ctx.now + SEC);
        let m = Snmp { community: q.community.clone(), kind: if q.walk { NEXT } else { GET }, id: q.id, error: 0, vars: vec![(q.at.clone(), vec![5, 0])] };
        let (to, port, user, engine) = (q.to, q.port, q.user.clone(), q.engine.clone());
        let b = match user {
            Some(u) => self.snmp_question(ctx.now, &u, &engine, &m),
            None => m.encode(),
        };
        let p = udp(Ipv4Addr::UNSPECIFIED, to, port, SNMP, b);
        self.send_ip(ctx, p);
    }

    fn snmp_result(&mut self, ctx: &mut Ctx, from: Ipv4Addr, port: u16, r: Snmp) -> bool {
        let Some(i) = self.rt.manage.queries.iter().position(|q| q.port == port && q.to == from && q.id == r.id) else { return false };
        let q = &mut self.rt.manage.queries[i];
        let (sink, walk) = (q.sink, q.walk);
        let Some((o, x)) = r.vars.first() else { return true };
        let more = walk && o.starts_with(&q.base) && *o != q.at && x.first() != Some(&0x82);
        if more || !walk {
            (q.at, q.tries, q.lines, q.id) = (o.clone(), 0, q.lines + 1, q.id.wrapping_add(1) & 0x7fff_ffff);
            self.ping_line(ctx, Some(sink), format!("{} = {}", oid_name(o), value(x)));
        }
        if more {
            self.snmp_ask(ctx, i);
        } else {
            self.rt.manage.queries.remove(i);
            self.finish_cli_later(Some(sink));
        }
        true
    }

    // --- the monitoring server -----------------------------------------------------------

    fn watch_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        if self.manage.watch.is_empty() || now < self.rt.manage.next_watch {
            return;
        }
        self.rt.manage.next_watch = now + WATCH_EVERY;
        let targets = self.manage.watch.clone();
        self.rt.manage.watched.retain(|a, _| targets.contains(a));
        for (n, to) in targets.into_iter().enumerate() {
            let w = self.rt.manage.watched.entry(to).or_default();
            if w.asked > 0 {
                w.missed += 1;
                if w.missed >= 2 && w.up != Some(false) {
                    (w.up, w.since) = (Some(false), now);
                    ctx.notice(2, "MONITOR", format!("監視: {to} {} が応答しない", w.name));
                    self.keep(now, to, "[監視] 応答しない".into());
                }
            }
            let w = self.rt.manage.watched.get_mut(&to).unwrap();
            w.asked = now.max(1);
            let echo = IcmpPacket::EchoRequest { id: WATCH_ID, seq: n as u16, data: vec![0; 32] };
            self.send_ip(ctx, Ipv4Packet::new(Ipv4Addr::UNSPECIFIED, to, IpPayload::Icmp(echo)));
            self.watch_ask(ctx, to);
        }
    }

    fn watch_ask(&mut self, ctx: &mut Ctx, to: Ipv4Addr) {
        let user = self.manage.snmp_users.first().cloned();
        if self.manage.community.is_empty() && user.is_none() {
            return;
        }
        let vars = [5, 3].map(|n| ([&SYS[..], &[n, 0]].concat(), vec![5, 0])).into();
        let m = Snmp { community: self.manage.community.clone(), kind: GET, id: self.rand() & 0xffff, error: 0, vars };
        let engine = self.rt.manage.watched.get(&to).and_then(|w| w.engine.clone());
        let b = match user {
            Some(u) => self.snmp_question(ctx.now, &u, &engine, &m),
            None => m.encode(),
        };
        self.send_ip(ctx, udp(Ipv4Addr::UNSPECIFIED, to, WATCH_PORT, SNMP, b));
    }

    /// True: the echo was for the monitoring.
    pub(crate) fn watch_reply(&mut self, ctx: &mut Ctx, from: Ipv4Addr, id: u16) -> bool {
        let Some(w) = self.rt.manage.watched.get_mut(&from).filter(|_| id == WATCH_ID) else { return false };
        (w.missed, w.rtt) = (0, ctx.now - w.asked);
        w.asked = 0;
        if w.up != Some(true) {
            let back = w.up.is_some();
            (w.up, w.since) = (Some(true), ctx.now);
            if back {
                ctx.notice(5, "MONITOR", format!("監視: {from} が復旧"));
                self.keep(ctx.now, from, "[監視] 復旧".into());
            }
        }
        true
    }

    pub fn show_watch(&self, now: SimTime) -> String {
        let mut s = String::from("対象             状態      応答     継続      名前 / 稼働時間\n");
        for (a, w) in &self.rt.manage.watched {
            let state = match w.up {
                Some(true) => "正常",
                Some(false) => "停止",
                None => "確認中",
            };
            let _ = writeln!(s, "{:<16} {state}  {:>4} ms  {:>5} 秒  {} {}", a.to_string(), w.rtt / MS, (now - w.since) / SEC, w.name, w.uptime);
        }
        s
    }

    pub fn show_syslog(&self) -> String {
        let mut s = String::new();
        for (t, from, text) in self.rt.manage.syslog.iter().rev().take(100) {
            let _ = writeln!(s, "{} {from} {text}", crate::fmt_time(*t));
        }
        if s.is_empty() { "届いたメッセージはありません\n".into() } else { s }
    }

    pub fn show_ntp(&self, now: SimTime) -> String {
        let m = &self.rt.manage;
        let source = match (self.ntp_source(), m.stratum) {
            (Some(a), Some(n)) => format!("{a} に同期 (階層 {n}, 最後の修正 {:+} ms)", m.offset_ms),
            (Some(a), None) => format!("{a} に同期していない"),
            (None, _) => "時刻を合わせる相手が設定されていない".into(),
        };
        format!("{}\n{source}\n", self.clock_text(now))
    }

    // --- mDNS -----------------------------------------------------------------------------

    /// Ask everybody on the link for a name.
    pub(crate) fn mdns_ask(&mut self, ctx: &mut Ctx, name: &str, then: AfterResolve) -> String {
        let mut q = DnsMessage::query(0, name, TYPE_A);
        q.recursion_desired = false;
        self.rt.manage.names.push((norm(name), then, ctx.now + 2 * SEC));
        self.mdns_send(ctx, q);
        ctx.log(Layer::App, format!("mDNS: {name} は誰かをリンク全体に尋ねる"));
        String::new()
    }

    fn mdns_send(&mut self, ctx: &mut Ctx, m: DnsMessage) {
        for i in 0..self.ifaces.len() {
            if let Some(a) = self.ifaces[i].addr.filter(|_| self.ifaces[i].enabled) {
                self.send_group(ctx, i, Ipv4Packet { ttl: 255, ..udp(a.addr, MDNS_GROUP, MDNS, MDNS, m.encode()) });
            }
        }
    }

    pub(crate) fn mdns_listens(&self) -> bool {
        self.manage.mdns || !self.rt.manage.names.is_empty()
    }

    pub(crate) fn mdns_input(&mut self, ctx: &mut Ctx, ifx: usize, u: &UdpDatagram) {
        let Some(m) = (u.dst_port == MDNS).then(|| DnsMessage::decode(&u.payload)).flatten() else { return };
        if !m.response {
            let name = format!("{}.local", ctx.dev_name.replace(' ', "-"));
            if let (true, Some(a)) = (self.manage.mdns && norm(&m.question) == norm(&name), self.ifaces[ifx].addr) {
                let mut r = DnsMessage::answer_to(&m);
                r.authoritative = true;
                r.answers.push(Rr::new(&name, 120, RData::A(a.addr)));
                self.mdns_send(ctx, r);
            }
            return;
        }
        for r in &m.answers {
            let RData::A(ip) = r.data else { continue };
            while let Some(i) = self.rt.manage.names.iter().position(|n| n.0 == norm(&r.name)) {
                let (name, then, _) = self.rt.manage.names.remove(i);
                let sink = then.notify();
                let out = self.execute(ctx, ip.into(), Some(&name), then);
                self.ping_line(ctx, sink, format!("{name} = {ip} (mDNS)"));
                if !out.is_empty() {
                    self.ping_line(ctx, sink, out.trim_end().into());
                }
            }
        }
    }

    pub(crate) fn manage_services_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        self.watch_tick(ctx);
        if let Some(to) = self.ntp_source().filter(|_| now >= self.rt.manage.next_ntp) {
            let time = self.ntp_time(now);
            let mut b = vec![0; 40];
            b[0] = 0x23;
            b.extend(time.to_be_bytes());
            self.rt.manage.next_ntp = now + 4 * SEC;
            self.rt.manage.asked = Some((to, time));
            self.send_outer(ctx, udp(Ipv4Addr::UNSPECIFIED, to, NTP, NTP, b));
        }
        for i in (0..self.rt.manage.queries.len()).rev() {
            let q = &self.rt.manage.queries[i];
            if now < q.next {
                continue;
            }
            if q.tries < 3 {
                self.snmp_ask(ctx, i);
            } else {
                let q = self.rt.manage.queries.remove(i);
                self.complete_command(ctx, q.sink, format!("タイムアウト: {} から応答がない (コミュニティ名が違う、SNMP が無効、または届かない)", q.to));
            }
        }
        while let Some(i) = self.rt.manage.names.iter().position(|n| now >= n.2) {
            let (name, then, _) = self.rt.manage.names.remove(i);
            if let Some(s) = then.notify() {
                self.complete_command(ctx, s, format!("{name}: 応答がない (mDNS は同じ VLAN の中だけ)"));
            }
        }
    }

    /// Commands about all this. None: not ours.
    pub(crate) fn manage_command(&mut self, ctx: &mut Ctx, sink: CommandSink, words: &[&str]) -> Option<(String, bool)> {
        Some(match words {
            ["date"] | ["show", "clock"] => (self.clock_text(ctx.now), false),
            ["ntpq", ..] | ["show", "ntp", ..] => (self.show_ntp(ctx.now), false),
            ["show", "syslog" | "logging", ..] => (self.show_syslog(), false),
            ["show", "monitor", ..] => (self.show_watch(ctx.now), false),
            ["logger", text @ ..] if !text.is_empty() => {
                self.report(ctx, 5, "USER", &text.join(" "));
                (if self.manage.syslog_to.is_none() { "Syslog の送り先が設定されていません".into() } else { String::new() }, false)
            }
            ["snmpget", args @ ..] => self.snmp_command(ctx, sink, false, args),
            ["snmpwalk", args @ ..] => self.snmp_command(ctx, sink, true, args),
            ["wakeonlan" | "wol" | "etherwake", mac] => {
                let Ok(mac) = mac.parse::<MacAddr>() else { return Some(("使い方: wakeonlan <MACアドレス>".into(), false)) };
                let data = crate::lldp::magic_packet(mac);
                for i in 0..self.ifaces.len() {
                    if let Some(a) = self.ifaces[i].addr {
                        let mut p = udp(a.addr, Ipv4Addr::BROADCAST, 9, 9, data.clone());
                        p.id = self.next_ip_id();
                        self.emit(ctx, i, MacAddr::BROADCAST, EtherPayload::Ipv4(p));
                    }
                }
                (format!("{mac} へマジックパケットを送信しました"), false)
            }
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_ber() {
        assert_eq!(civil(EPOCH as i64), (2026, 4, 1, 0, 0, 0));
        assert_eq!(civil(951_782_400), (2000, 2, 29, 0, 0, 0));
        for n in [0, 127, 128, 255, 256, -1, -128, -129, 1 << 40] {
            let b = ber::int(2, n);
            assert_eq!(ber::number(ber::read(&mut Rd(&b)).unwrap().1), n);
        }
        let o = [1, 3, 6, 1, 4, 1, 8072, 9999, 200_000];
        assert_eq!(ber::read_oid(&ber::oid(6, &o)[2..]), o);
        assert_eq!(oid_name(&parse_oid("ifOperStatus.3").unwrap()), "ifOperStatus.3");
        assert_eq!(parse_oid(".1.3.6.1.2.1").unwrap(), [1, 3, 6, 1, 2, 1]);
    }
}
