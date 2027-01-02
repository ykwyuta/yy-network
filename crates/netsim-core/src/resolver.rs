//! DNS on top of the IP stack.
//!
//! * Authoritative server: zones (apexes) with A / AAAA / NS / CNAME / PTR /
//!   MX / TXT records, a synthesised SOA for negative answers, delegations
//!   to child zones (referrals with glue), CNAME chasing inside the zone.
//! * Recursive (caching) server: either forwards to an upstream resolver or
//!   resolves iteratively from root hints, following referrals and CNAMEs.
//!   Positive and negative answers are cached for their TTL.
//! * Stub resolver used by ping, traceroute, HTTP and nslookup (any type,
//!   reverse lookups through in-addr.arpa), with retries.

use crate::apps::{App, AppAction};
use crate::device::Ctx;
use crate::dns::*;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::{IpPayload, Ipv4Packet, UdpDatagram};
use crate::tcp::ConnKey;
use crate::terminal::CommandSink;
use crate::web::WebRequest;
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const RESOLVE_TIMEOUT: SimTime = 2 * SEC;
const RESOLVE_TRIES: u8 = 3;
const DNS_TCP_TIMEOUT: SimTime = 15 * SEC;
const UPSTREAM_TIMEOUT: SimTime = 2 * SEC;
const UPSTREAM_TRIES: u8 = 2;
const MAX_STEPS: u8 = 16;
const NEGATIVE_TTL: u32 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RecordType {
    #[default]
    A,
    Aaaa,
    Ns,
    Cname,
    Ptr,
    Mx,
    Txt,
    Srv,
}

impl RecordType {
    pub const ALL: [RecordType; 8] =
        [RecordType::A, RecordType::Aaaa, RecordType::Ns, RecordType::Cname, RecordType::Ptr, RecordType::Mx, RecordType::Txt, RecordType::Srv];
    pub fn name(&self) -> &'static str {
        match self {
            RecordType::A => "A",
            RecordType::Aaaa => "AAAA",
            RecordType::Ns => "NS",
            RecordType::Cname => "CNAME",
            RecordType::Ptr => "PTR",
            RecordType::Mx => "MX",
            RecordType::Txt => "TXT",
            RecordType::Srv => "SRV",
        }
    }
    pub fn hint(&self) -> &'static str {
        match self {
            RecordType::A => "例 192.168.1.10",
            RecordType::Aaaa => "例 2001:db8::10",
            RecordType::Ns => "例 ns1.example.com",
            RecordType::Cname => "例 web.example.com",
            RecordType::Ptr => "例 web.example.com",
            RecordType::Mx => "例 10 mail.example.com",
            RecordType::Txt => "例 v=spf1 mx -all",
            RecordType::Srv => "例 0 100 389 dc1.example.com",
        }
    }
}

fn default_ttl() -> u32 {
    300
}

/// A resource record in a server's zone data.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    #[serde(default)]
    pub rtype: RecordType,
    /// Record data as text (address, host name, "pref host" for MX, text).
    #[serde(alias = "addr")]
    pub value: String,
    #[serde(default = "default_ttl")]
    pub ttl: u32,
}

impl DnsRecord {
    pub fn new(name: &str, rtype: RecordType, value: &str) -> Self {
        DnsRecord { name: name.to_string(), rtype, value: value.to_string(), ttl: 300 }
    }
    pub fn a(name: &str, ip: Ipv4Addr) -> Self {
        Self::new(name, RecordType::A, &ip.to_string())
    }
    /// Parse into a wire-format record.
    pub fn to_rr(&self) -> Result<Rr, String> {
        let v = self.value.trim();
        let data = match self.rtype {
            RecordType::A => RData::A(v.parse().map_err(|_| format!("Aレコードの値 {v} がIPv4アドレスではない"))?),
            RecordType::Aaaa => RData::Aaaa(v.parse::<Ipv6Addr>().map_err(|_| format!("AAAAレコードの値 {v} がIPv6アドレスではない"))?),
            RecordType::Ns => RData::Ns(norm(v)),
            RecordType::Cname => RData::Cname(norm(v)),
            RecordType::Ptr => RData::Ptr(norm(v)),
            RecordType::Mx => {
                let mut it = v.split_whitespace();
                let (a, b) = (it.next().unwrap_or(""), it.next());
                match (a.parse::<u16>(), b) {
                    (Ok(p), Some(h)) => RData::Mx(p, norm(h)),
                    _ => RData::Mx(10, norm(a)),
                }
            }
            RecordType::Txt => RData::Txt(v.to_string()),
            RecordType::Srv => {
                let p: Vec<&str> = v.split_whitespace().collect();
                let n = |i: usize| p.get(i).and_then(|x| x.parse::<u16>().ok());
                match (n(0), n(1), n(2), p.get(3)) {
                    (Some(a), Some(b), Some(c), Some(h)) => RData::Srv(a, b, c, norm(h)),
                    _ => return Err(format!("SRVレコードの値 {v} が「優先度 重み ポート ホスト名」ではない")),
                }
            }
        };
        Ok(Rr::new(&self.name, self.ttl, data))
    }
}

/// What to do once a name has been resolved.
#[derive(Clone, Debug)]
pub enum AfterResolve {
    Ping { count: u16, size: usize, df: bool, family: Option<bool>, notify: Option<CommandSink> },
    Trace { notify: Option<CommandSink> },
    Ftp { port: u16, job: crate::ftp::FtpJob, notify: Option<CommandSink> },
    Http { port: u16, path: String },
    Web { request: WebRequest, notify: Option<CommandSink> },
    Connect { port: u16, notify: Option<CommandSink> },
    Tftp { file: String, upload: Option<Vec<u8>>, notify: Option<CommandSink> },
    /// A proxy looks up where its client wants to go.
    Proxy { front: crate::tcp::ConnKey },
    Lookup { notify: Option<CommandSink>, qtype: u16 },
    /// An office service; `mail`: find the mail server of a domain first.
    Desk { job: u32, mail: bool, notify: Option<CommandSink> },
}

impl AfterResolve {
    pub(crate) fn notify(&self) -> Option<CommandSink> {
        match self {
            AfterResolve::Ping { notify, .. } | AfterResolve::Trace { notify } | AfterResolve::Lookup { notify, .. } => *notify,
            AfterResolve::Web { notify, .. } | AfterResolve::Connect { notify, .. } | AfterResolve::Ftp { notify, .. } | AfterResolve::Tftp { notify, .. } | AfterResolve::Desk { notify, .. } => *notify,
            AfterResolve::Http { .. } | AfterResolve::Proxy { .. } => None,
        }
    }
    fn qtype(&self) -> u16 {
        match self {
            AfterResolve::Lookup { qtype, .. } => *qtype,
            AfterResolve::Desk { mail: true, .. } => TYPE_MX,
            AfterResolve::Ping { family: Some(true), .. } => TYPE_AAAA,
            _ => TYPE_A,
        }
    }
}

/// An Ed25519 public key pinned for a simulated authoritative zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsTrustAnchor {
    pub zone: String,
    pub key: [u8; 32],
}

impl std::fmt::Display for DnsTrustAnchor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}=", zname(&norm(&self.zone)))?;
        for byte in self.key {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for DnsTrustAnchor {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || "ゾーン名=公開鍵(64桁の16進表記) で指定してください".to_string();
        let (zone, hex) = text.trim().split_once('=').ok_or_else(invalid)?;
        if zone.is_empty() || hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let mut key = [0; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| invalid())?;
        }
        Ok(Self { zone: norm(zone), key })
    }
}

/// A stub resolver query in flight.
#[derive(Clone, Debug)]
pub struct Resolve {
    pub id: u16,
    /// The name originally asked for.
    pub name: String,
    /// The name currently queried (after CNAMEs).
    pub cur: String,
    pub qtype: u16,
    sport: u16,
    tcp: bool,
    anchor: Option<DnsTrustAnchor>,
    explicit_server: bool,
    server: Ipv4Addr,
    sent: SimTime,
    tries: u8,
    hops: u8,
    chain: Vec<Rr>,
    then: AfterResolve,
}

#[derive(Clone, Copy, Debug)]
enum DnsClient {
    Udp { client: Ipv4Addr, server: Ipv4Addr, port: u16 },
    Tcp(ConnKey),
}

impl DnsClient {
    fn address(self) -> IpAddr {
        match self {
            Self::Udp { client, .. } => client.into(),
            Self::Tcp(key) => key.2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsTransaction {
    Stub(u16),
    Upstream(u16),
}

/// A recursive resolution performed by the DNS server for a client.
#[derive(Clone, Debug)]
struct Recursion {
    client: DnsClient,
    query: DnsMessage,
    tcp: bool,
    qname: String,
    qtype: u16,
    cur: String,
    chain: Vec<Rr>,
    ns_ip: Ipv4Addr,
    zone: String,
    id: u16,
    sent: SimTime,
    tries: u8,
    steps: u8,
    via_forwarder: bool,
}

#[derive(Clone, Debug)]
pub struct CacheEntry {
    pub rrs: Vec<Rr>,
    pub expiry: SimTime,
    /// NXDOMAIN for a negative entry; NOERROR with no records = no data.
    pub rcode: u8,
}

#[derive(Default, Clone, Debug)]
pub struct DnsRuntime {
    pub resolves: Vec<Resolve>,
    /// (name, type) → records
    pub cache: HashMap<(String, u16), CacheEntry>,
    recursions: HashMap<u16, Recursion>,
    /// Registered by DHCP servers.
    pub dynamic: Vec<DnsRecord>,
    /// Those of a domain controller.
    pub(crate) domain: Vec<DnsRecord>,
}

/// Answer computed from a server's own zone data.
struct AuthAnswer {
    zone: String,
    rcode: u8,
    referral: bool,
    answers: Vec<Rr>,
    authority: Vec<Rr>,
    additional: Vec<Rr>,
}

fn zname(z: &str) -> String {
    if z.is_empty() {
        ".".into()
    } else {
        z.to_string()
    }
}

/// Follow CNAMEs from `name` through `rrs`: (records of `qtype` at the end
/// of the chain, the CNAMEs walked, the final name).
fn chase(rrs: &[Rr], name: &str, qtype: u16) -> (Vec<Rr>, Vec<Rr>, String) {
    let mut cur = norm(name);
    let mut chain = Vec::new();
    for _ in 0..8 {
        let hits: Vec<Rr> = rrs.iter().filter(|r| r.name == cur && (r.rtype() == qtype || qtype == TYPE_ANY)).cloned().collect();
        if !hits.is_empty() {
            return (hits, chain, cur);
        }
        match rrs.iter().find(|r| r.name == cur && r.rtype() == TYPE_CNAME) {
            Some(c) if qtype != TYPE_CNAME => {
                chain.push(c.clone());
                cur = norm(c.data.target().unwrap_or_default());
            }
            _ => break,
        }
    }
    (Vec::new(), chain, cur)
}

impl Resolve {
    fn query(&self) -> DnsMessage {
        let mut query = DnsMessage::query(self.id, &self.cur, self.qtype);
        if self.anchor.is_some() {
            query.edns = Some(1232);
            query.dnssec_ok = true;
            query.recursion_desired = false;
        }
        query
    }
}

fn response_matches(message: &DnsMessage, id: u16, name: &str, qtype: u16) -> bool {
    message.response && message.opcode == OPCODE_QUERY
        && message.id == id && message.question == name && message.qtype == qtype
}

fn validate_direct(anchor: &DnsTrustAnchor, message: &DnsMessage, now: SimTime) -> bool {
    let zone = norm(&anchor.zone);
    if !message.authoritative || !in_zone(&message.question, &zone)
        || !matches!(message.rcode, RCODE_NOERROR | RCODE_NXDOMAIN)
    {
        return false;
    }
    let key = RData::Dnskey { flags: 257, alg: crate::dnssec::ALG_ED25519, key: anchor.key.to_vec() };
    let wall = crate::dnssec::SIM_EPOCH.saturating_add((now / SEC).min(u64::from(u32::MAX)) as u32);
    let signed = |section: &[Rr], name: &str, rtype: u16| {
        let rrset: Vec<_> = section.iter().filter(|rr| rr.name == name && rr.rtype() == rtype).map(|rr| &rr.data).collect();
        !rrset.is_empty() && in_zone(name, &zone)
            && crate::dnssec::sigs_for(section, name, rtype).iter().any(|rr| {
                matches!(&rr.data, RData::Rrsig(sig) if sig.signer == zone
                    && crate::dnssec::verify(sig, name, &rrset, &[&key], wall).is_ok())
            })
    };
    if !message.answers.is_empty() {
        let (answers, cnames, _) = chase(&message.answers, &message.question, message.qtype);
        return message.rcode == RCODE_NOERROR && (!answers.is_empty() || !cnames.is_empty())
            && answers.iter().chain(&cnames).all(|rr| signed(&message.answers, &rr.name, rr.rtype()))
            && message.answers.iter().all(|rr| rr.rtype() == TYPE_RRSIG || answers.contains(rr) || cnames.contains(rr));
    }
    let nsecs: Vec<_> = message.authority.iter().filter(|rr| {
        matches!(&rr.data, RData::Nsec { next, .. } if in_zone(next, &zone))
            && signed(&message.authority, &rr.name, TYPE_NSEC)
    }).collect();
    if !signed(&message.authority, &zone, TYPE_SOA) {
        return false;
    }
    if message.rcode == RCODE_NOERROR {
        return nsecs.iter().any(|rr| {
            rr.name == message.question && matches!(&rr.data, RData::Nsec { types, .. }
                if !types.contains(&message.qtype) && !types.contains(&TYPE_CNAME))
        });
    }
    let covers = |name: &str| nsecs.iter().any(|rr| {
        matches!(&rr.data, RData::Nsec { next, .. } if crate::dnssec::nsec_covers(&rr.name, next, name))
    });
    let closest = nsecs.iter().filter(|rr| in_zone(&message.question, &rr.name)).max_by_key(|rr| rr.name.len());
    closest.is_some_and(|rr| {
        let Some(next) = next_closer(&message.question, &rr.name) else { return false };
        matches!(&rr.data, RData::Nsec { types, .. } if rr.name == zone || !types.contains(&TYPE_NS))
            && covers(next) && covers(&wildcard(&rr.name))
    })
}

fn next_closer<'a>(name: &'a str, ancestor: &str) -> Option<&'a str> {
    if name == ancestor || !in_zone(name, ancestor) {
        return None;
    }
    let end = name.len() - ancestor.len() - usize::from(!ancestor.is_empty());
    let start = name[..end].rfind('.').map_or(0, |i| i + 1);
    Some(&name[start..])
}

fn wildcard(name: &str) -> String {
    if name.is_empty() { "*".into() } else { format!("*.{name}") }
}

fn append_signatures(section: &mut Vec<Rr>, records: &[Rr]) {
    let mut signatures = Vec::new();
    for rr in section.iter() {
        for sig in crate::dnssec::sigs_for(records, &rr.name, rr.rtype()) {
            if !signatures.contains(sig) && !section.contains(sig) {
                signatures.push(sig.clone());
            }
        }
    }
    section.extend(signatures);
}

fn dns_frame(message: DnsMessage) -> Vec<u8> {
    message.tcp_frame().unwrap_or_else(|| {
        let mut failure = DnsMessage::answer_to(&message);
        failure.rcode = RCODE_SERVFAIL;
        failure.tcp_frame().expect("DNS question fits in a TCP message")
    })
}

fn read_tcp_dns(rx: &mut Vec<u8>, continuation: Option<&str>) -> Option<Result<DnsMessage, ()>> {
    let len = u16::from_be_bytes(rx.get(..2)?.try_into().ok()?) as usize;
    let message = DnsMessage::decode_axfr(rx.get(2..2 + len)?, continuation).ok_or(());
    rx.drain(..2 + len);
    Some(message)
}

impl IpNode {
    // ------------------------------------------------------------------
    // cache
    // ------------------------------------------------------------------

    fn cache_put(&mut self, now: SimTime, rrs: &[Rr]) {
        let mut sets: HashMap<(String, u16), Vec<Rr>> = HashMap::new();
        for r in rrs {
            if r.rtype() == TYPE_SOA {
                continue;
            }
            sets.entry((r.name.clone(), r.rtype())).or_default().push(r.clone());
        }
        for (k, v) in sets {
            let ttl = v.iter().map(|r| r.ttl).min().unwrap_or(0).max(1);
            self.rt.dns.cache.insert(k, CacheEntry { rrs: v, expiry: now + ttl as SimTime * SEC, rcode: RCODE_NOERROR });
        }
    }

    fn cache_negative(&mut self, now: SimTime, name: &str, qtype: u16, rcode: u8, soa: Option<&Rr>) {
        let ttl = soa
            .and_then(|s| match &s.data {
                RData::Soa { minimum, .. } => Some((*minimum).min(s.ttl)),
                _ => None,
            })
            .unwrap_or(NEGATIVE_TTL)
            .max(1);
        self.rt.dns.cache.insert((norm(name), qtype), CacheEntry { rrs: vec![], expiry: now + ttl as SimTime * SEC, rcode });
    }

    fn cache_get(&self, now: SimTime, name: &str, qtype: u16) -> Option<&CacheEntry> {
        self.rt.dns.cache.get(&(norm(name), qtype)).filter(|e| e.expiry > now)
    }

    /// Answer from the cache following cached CNAMEs:
    /// (CNAME chain + records, rcode).
    fn cache_lookup(&self, now: SimTime, name: &str, qtype: u16) -> Option<(Vec<Rr>, u8)> {
        let mut cur = norm(name);
        let mut out = Vec::new();
        for _ in 0..8 {
            if let Some(e) = self.cache_get(now, &cur, qtype) {
                out.extend(e.rrs.iter().cloned().map(|mut r| {
                    r.ttl = ((e.expiry - now) / SEC) as u32;
                    r
                }));
                return Some((out, e.rcode));
            }
            if qtype == TYPE_CNAME {
                return None;
            }
            let c = self.cache_get(now, &cur, TYPE_CNAME).and_then(|e| e.rrs.first().cloned())?;
            cur = norm(c.data.target().unwrap_or_default());
            out.push(c);
        }
        None
    }

    // ------------------------------------------------------------------
    // stub resolver
    // ------------------------------------------------------------------

    /// Run `then` against `target`, which may be an IP address or a host
    /// name (resolved through DNS first). Returns the first output line.
    pub fn run_target(&mut self, ctx: &mut Ctx, target: &str, then: AfterResolve) -> String {
        self.run_target_via(ctx, target, then, None)
    }

    pub(crate) fn run_target_via(&mut self, ctx: &mut Ctx, target: &str, then: AfterResolve, server: Option<Ipv4Addr>) -> String {
        let target = match (target.trim(), &then) {
            (t, AfterResolve::Lookup { .. }) => t,
            ("localhost", AfterResolve::Ping { family: Some(true), .. }) => "::1",
            ("localhost", _) => "127.0.0.1",
            (t, _) => t,
        };
        let (name, qtype) = match target.parse::<std::net::IpAddr>() {
            Ok(ip) => {
                if let AfterResolve::Lookup { .. } = then {
                    (match ip {
                        std::net::IpAddr::V4(ip) => reverse_name(ip),
                        std::net::IpAddr::V6(ip) => {
                            let hex = format!("{:032x}", u128::from(ip));
                            let mut reverse = String::with_capacity(72);
                            for c in hex.chars().rev() {
                                reverse.push(c);
                                reverse.push('.');
                            }
                            reverse.push_str("ip6.arpa");
                            reverse
                        }
                    }, TYPE_PTR)
                } else {
                    return self.execute(ctx, ip, None, then);
                }
            }
            Err(_) => (norm(target), then.qtype()),
        };
        if name.is_empty() {
            self.finish_cli_later(then.notify());
            return "宛先が空です\n".into();
        }
        if server.is_none() && qtype == TYPE_A && name.strip_suffix(".local").is_some_and(|n| !n.is_empty() && !n.contains('.')) {
            return self.mdns_ask(ctx, &name, then);
        }
        // (a short name belongs to our own domain)
        let name = match self.rt.manage.domain.as_str() {
            d if !d.is_empty() && !name.contains('.') && qtype != TYPE_AXFR => format!("{name}.{}", norm(d)),
            _ => name,
        };
        let anchor = if qtype == TYPE_AXFR { None } else { self.dns_anchor(&name) };
        if let Some((rrs, rcode)) = (anchor.is_none() && server.is_none()).then(|| self.cache_lookup(ctx.now, &name, qtype)).flatten() {
            let (fin, chain, _) = chase(&rrs, &name, qtype);
            if rcode == RCODE_NOERROR && !fin.is_empty() {
                ctx.log(Layer::App, format!("DNSキャッシュ: {name} {} → {}", type_name(qtype), fin[0].data.text()));
                let mut all = chain;
                all.extend(fin);
                return format!("{name} (キャッシュ)\n") + &self.resolved(ctx, &name, qtype, &all, false, None, then);
            }
        }
        let explicit_server = server.is_some();
        let Some(server) = server.or(self.dns_server) else {
            ctx.log(Layer::App, format!("名前解決できない: {name} (DNSサーバが設定されていない)"));
            self.finish_cli_later(then.notify());
            return format!("{name}: DNSサーバが設定されていません\n");
        };
        let id = (self.rand() & 0xffff) as u16;
        let sport = self.ephemeral_port();
        ctx.log(
            Layer::App,
            format!("DNS: {name} ({}) を DNSサーバ {server} に問い合わせ (ID 0x{id:04x})", type_name(qtype)),
        );
        let tcp = qtype == TYPE_AXFR;
        let resolve = Resolve {
            id,
            name: name.clone(),
            cur: name.clone(),
            qtype,
            sport,
            tcp,
            anchor,
            explicit_server,
            server,
            sent: ctx.now,
            tries: 1,
            hops: 0,
            chain: vec![],
            then,
        };
        let mut query = resolve.query();
        if tcp {
            query.recursion_desired = false;
        }
        self.rt.dns.resolves.push(resolve);
        if tcp {
            self.dns_open_tcp(ctx, server, query, DnsTransaction::Stub(sport));
        } else {
            self.send_dns(ctx, None, server, sport, 53, query);
        }
        format!("{name} を名前解決中 (DNS {server}) ...\n")
    }

    fn send_dns(&mut self, ctx: &mut Ctx, src: Option<Ipv4Addr>, dst: Ipv4Addr, sport: u16, dport: u16, m: DnsMessage) {
        let p = Ipv4Packet::new(
            src.unwrap_or(Ipv4Addr::UNSPECIFIED),
            dst,
            IpPayload::Udp(UdpDatagram { src_port: sport, dst_port: dport, payload: m.encode() }),
        );
        self.send_ip(ctx, p);
    }

    pub(crate) fn execute(&mut self, ctx: &mut Ctx, ip: IpAddr, name: Option<&str>, then: AfterResolve) -> String {
        match then {
            AfterResolve::Ping { count, size, df, family, notify } => {
                if family.is_some_and(|v6| v6 != ip.is_ipv6()) {
                    self.finish_cli_later(notify);
                    return "指定されたアドレスファミリと宛先が一致しません\n".into();
                }
                self.start_ping(ctx, ip, count, size, df, false, notify)
            }
            AfterResolve::Trace { notify } => self.start_ping(ctx, ip, 30, 32, false, true, notify),
            AfterResolve::Http { port, path } => {
                let host = name.map(str::to_string).unwrap_or_else(|| ip.to_string());
                self.open_web(ctx, ip, WebRequest { host, port, path, ..Default::default() }, None);
                String::new()
            }
            AfterResolve::Web { request, notify } => {
                self.open_web(ctx, ip, request, notify);
                String::new()
            }
            AfterResolve::Tftp { file, upload, notify } => {
                let IpAddr::V4(ip) = ip else {
                    self.finish_cli_later(notify);
                    return "tftp: IPv4 の宛先を指定してください\n".into();
                };
                self.tftp_start(ctx, ip, file, upload, notify);
                String::new()
            }
            AfterResolve::Ftp { port, job, notify } => {
                self.open_ftp(ctx, ip, port, job, notify);
                String::new()
            }
            AfterResolve::Proxy { front } => {
                self.rt.proxy.resolved.push((front, Ok(ip)));
                String::new()
            }
            AfterResolve::Desk { job, .. } => {
                self.desk_go(ctx, job, Ok(ip));
                String::new()
            }
            AfterResolve::Connect { port, notify } => {
                self.open_probe(ctx, ip, port, notify);
                String::new()
            }
            AfterResolve::Lookup { notify, .. } => {
                self.finish_cli_later(notify);
                format!("アドレス: {ip}\n")
            }
        }
    }

    /// A name was resolved to `rrs` (CNAME chain + final records).
    #[allow(clippy::too_many_arguments)]
    fn resolved(
        &mut self,
        ctx: &mut Ctx,
        name: &str,
        qtype: u16,
        rrs: &[Rr],
        authoritative: bool,
        server: Option<Ipv4Addr>,
        then: AfterResolve,
    ) -> String {
        if let AfterResolve::Lookup { notify, .. } = then {
            let mut s = String::new();
            if let Some(sv) = server {
                let _ = writeln!(s, "サーバー: {sv}");
            }
            if !authoritative {
                let _ = writeln!(s, "権威のない回答:");
            }
            for r in rrs {
                let n = &r.name;
                let _ = match &r.data {
                    RData::A(a) => writeln!(s, "名前: {n}\nアドレス: {a}"),
                    RData::Aaaa(a) => writeln!(s, "名前: {n}\nアドレス: {a} (IPv6)"),
                    RData::Cname(t) => writeln!(s, "{n}\tcanonical name = {t}"),
                    RData::Srv(a, b, c, t) => writeln!(s, "{n}\tservice = {a} {b} {c} {t}"),
                    RData::Mx(p, t) => writeln!(s, "{n}\tmail exchanger = {p} {t}"),
                    RData::Ns(t) => writeln!(s, "{n}\tnameserver = {t}"),
                    RData::Ptr(t) => writeln!(s, "{n}\tname = {t}"),
                    RData::Txt(t) => writeln!(s, "{n}\ttext = \"{t}\""),
                    other => writeln!(s, "{n}\t{} {}", type_name(qtype), other.text()),
                };
            }
            ctx.log(Layer::App, format!("nslookup {name} ({}): {}", type_name(qtype), s.trim_end().replace('\n', " / ")));
            self.finish_cli_later(notify);
            return s;
        }
        if let AfterResolve::Desk { job, mail: true, notify } = then {
            // (without an MX record the domain itself takes the mail)
            let host = rrs.iter().filter_map(|r| match &r.data {
                RData::Mx(p, t) => Some((*p, t.clone())),
                _ => None,
            }).min().map_or(name.to_string(), |x| x.1);
            return self.run_target(ctx, &host, AfterResolve::Desk { job, mail: false, notify });
        }
        match rrs.iter().find_map(|r| match r.data {
            RData::A(a) => Some(IpAddr::from(a)),
            RData::Aaaa(a) => Some(IpAddr::from(a)),
            _ => None,
        }) {
            Some(ip) => self.execute(ctx, ip, Some(name), then),
            None => {
                if let AfterResolve::Proxy { front } = then {
                    self.rt.proxy.resolved.push((front, Err(format!("{name} にアドレスがありません"))));
                }
                if let AfterResolve::Desk { job, .. } = then {
                    self.desk_go(ctx, job, Err(format!("{name} にアドレスがありません")));
                }
                if let AfterResolve::Web { request: WebRequest { then: Some(t), .. }, .. } = &then {
                    self.rt.cloud.fetched.push((t.clone(), Err(format!("{name} にアドレスがありません"))));
                }
                let notify = then.notify();
                self.finish_cli_later(notify);
                format!("{name} にアドレスレコードがありません\n")
            }
        }
    }

    /// Mark a CLI session idle again (prompt is printed on the next poll).
    pub(crate) fn finish_cli_later(&mut self, notify: Option<CommandSink>) {
        if let Some(k) = notify {
            self.rt.cli_finish.push(k);
        }
    }

    fn stub_response(&mut self, ctx: &mut Ctx, i: usize, m: DnsMessage) {
        let now = ctx.now;
        let mut r = self.rt.dns.resolves.remove(i);
        if r.qtype == TYPE_AXFR && m.rcode == RCODE_NOERROR {
            let notify = r.then.notify();
            self.ping_line(ctx, notify, m.summary());
            for rr in &m.answers {
                self.ping_line(ctx, notify, format!("{} {} {} {}", zname(&rr.name), rr.ttl, type_name(rr.rtype()), rr.data.text()));
            }
            self.finish_cli_later(notify);
            return;
        }
        if let Some(anchor) = &r.anchor {
            if !validate_direct(anchor, &m, now) {
                self.resolve_failed(ctx, r, "DNSSEC 検証失敗");
                return;
            }
            ctx.log(Layer::App, format!("DNSSEC 検証成功: {} (信頼アンカー {})", r.cur, zname(&anchor.zone)));
        } else if !r.explicit_server {
            let all: Vec<Rr> = m.answers.iter().chain(&m.authority).chain(&m.additional).cloned().collect();
            self.cache_put(now, &all);
        }
        if m.rcode != RCODE_NOERROR {
            if m.rcode == RCODE_NXDOMAIN && !r.explicit_server {
                let soa = m.authority.iter().find(|x| x.rtype() == TYPE_SOA);
                self.cache_negative(now, &r.cur, r.qtype, RCODE_NXDOMAIN, soa);
            }
            ctx.log(Layer::App, format!("DNS応答: {} は {} → 名前解決失敗", r.cur, m.rcode_name()));
            let why = m.rcode_name().to_string();
            self.resolve_failed(ctx, r, &why);
            return;
        }
        let (fin, chain, end) = chase(&m.answers, &r.cur, r.qtype);
        r.chain.extend(chain);
        if fin.is_empty() && end != r.cur && r.hops < 8 {
            // the server returned only a CNAME: ask again for its target
            ctx.log(Layer::App, format!("DNS応答: {} は {end} の別名 (CNAME) → {end} を問い合わせ", r.cur));
            r.cur = end.clone();
            r.tcp = false;
            r.hops += 1;
            r.tries = 1;
            r.sent = now;
            r.id = (self.rand() & 0xffff) as u16;
            if r.anchor.is_some() {
                r.anchor = self.dns_anchor(&end);
                if r.anchor.is_none() {
                    self.resolve_failed(ctx, r, "DNSSEC: CNAME の参照先に信頼アンカーがありません");
                    return;
                }
            }
            let query = r.query();
            let (server, sport) = (r.server, r.sport);
            self.rt.dns.resolves.push(r);
            self.send_dns(ctx, None, server, sport, 53, query);
            return;
        }
        if fin.is_empty() {
            let soa = m.authority.iter().find(|x| x.rtype() == TYPE_SOA);
            if !r.explicit_server {
                self.cache_negative(now, &end, r.qtype, RCODE_NOERROR, soa);
            }
            ctx.log(Layer::App, format!("DNS応答: {end} に {} レコードはない (NOERROR / データなし)", type_name(r.qtype)));
            if r.qtype == TYPE_A && !matches!(r.then, AfterResolve::Lookup { .. } | AfterResolve::Ping { family: Some(false), .. }) {
                r.qtype = TYPE_AAAA;
                r.cur = end;
                r.id = (self.rand() & 0xffff) as u16;
                r.sent = now;
                r.tries = 1;
                r.tcp = false;
                if r.anchor.is_some() {
                    r.anchor = self.dns_anchor(&r.cur);
                    if r.anchor.is_none() {
                        self.resolve_failed(ctx, r, "DNSSEC: CNAME の参照先に信頼アンカーがありません");
                        return;
                    }
                }
                let query = r.query();
                let (server, sport) = (r.server, r.sport);
                self.rt.dns.resolves.push(r);
                self.send_dns(ctx, None, server, sport, 53, query);
                return;
            }
            let why = format!("{} レコードなし", type_name(r.qtype));
            self.resolve_failed(ctx, r, &why);
            return;
        }
        let first = &fin[0];
        let alias = if r.chain.is_empty() { String::new() } else { format!(" (CNAME経由: {end})") };
        let ttl = first.ttl;
        let cached = if r.explicit_server || r.anchor.is_some() { "" } else { ", キャッシュに保存" };
        match &first.data {
            RData::A(ip) => ctx.log(Layer::App, format!("DNS応答: {} → {ip}{alias} (TTL {ttl}秒{cached})", r.name)),
            d => ctx.log(Layer::App, format!("DNS応答: {} {} → {}{alias} (TTL {ttl}秒{cached})", r.name, type_name(r.qtype), d.text())),
        }
        let notify = r.then.notify();
        let mut rrs = r.chain.clone();
        rrs.extend(fin);
        let name = r.name.clone();
        let head = match &r.then {
            AfterResolve::Lookup { .. } => String::new(),
            _ => format!("{name} は {}{alias}\n", rrs.last().map(|x| x.data.text()).unwrap_or_default()),
        };
        let out = head + &self.resolved(ctx, &name, r.qtype, &rrs, m.authoritative, Some(r.server), r.then);
        if notify.is_some() {
            for l in out.lines() {
                self.ping_line(ctx, notify, l.to_string());
            }
        }
    }

    fn resolve_failed(&mut self, ctx: &mut Ctx, r: Resolve, why: &str) {
        let line = format!("{} を解決できません ({why})", r.name);
        if let AfterResolve::Proxy { front } = r.then {
            self.rt.proxy.resolved.push((front, Err(line.clone())));
        }
        if let AfterResolve::Desk { job, .. } = r.then {
            self.desk_go(ctx, job, Err(line.clone()));
        }
        if let AfterResolve::Web { request: WebRequest { then: Some(t), .. }, .. } = &r.then {
            self.rt.cloud.fetched.push((t.clone(), Err(line.clone())));
        }
        let notify = r.then.notify();
        self.ping_line(ctx, notify, line);
        self.finish_cli_later(notify);
    }

    // ------------------------------------------------------------------
    // UDP dispatch
    // ------------------------------------------------------------------

    /// Handle UDP addressed to us. Returns true when DNS consumed it.
    pub(crate) fn dns_udp_input(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, u: &UdpDatagram) -> bool {
        if u.dst_port == 53 && self.services.dns {
            if let Some(q) = DnsMessage::decode(&u.payload) {
                if !q.response {
                    let limit = q.udp_limit().min(1232);
                    let client = DnsClient::Udp { client: p.src, server: p.dst, port: u.src_port };
                    for r in self.dns_serve(ctx, client, q) {
                        self.send_dns(ctx, Some(p.dst), p.src, 53, u.src_port, r.truncate_to(limit).unwrap_or(r));
                    }
                }
            }
            return true;
        }
        if u.src_port != 53 {
            return false;
        }
        if let Some(i) = self.rt.dns.resolves.iter().position(|r| r.sport == u.dst_port && r.server == p.src && !r.tcp) {
            let Some(m) = DnsMessage::decode(&u.payload) else { return true };
            let r = &self.rt.dns.resolves[i];
            if !response_matches(&m, r.id, &r.cur, r.qtype) {
                ctx.log(Layer::App, "DNS: IDが一致しない応答 → 破棄".to_string());
                return true;
            }
            if m.truncated {
                let q = r.query();
                self.rt.dns.resolves[i].tcp = true;
                self.rt.dns.resolves[i].sent = ctx.now;
                self.dns_open_tcp(ctx, p.src, q, DnsTransaction::Stub(u.dst_port));
            } else {
                self.stub_response(ctx, i, m);
            }
            return true;
        }
        if let Some(rec) = self.rt.dns.recursions.get(&u.dst_port).cloned() {
            let Some(m) = DnsMessage::decode(&u.payload) else { return true };
            if rec.ns_ip != p.src || rec.tcp || !response_matches(&m, rec.id, &rec.cur, rec.qtype) {
                return true;
            }
            if m.truncated {
                let mut q = DnsMessage::query(rec.id, &rec.cur, rec.qtype);
                q.recursion_desired = rec.via_forwarder;
                if let Some(waiting) = self.rt.dns.recursions.get_mut(&u.dst_port) {
                    waiting.tcp = true;
                    waiting.sent = ctx.now;
                }
                self.dns_open_tcp(ctx, p.src, q, DnsTransaction::Upstream(u.dst_port));
            } else {
                self.rt.dns.recursions.remove(&u.dst_port);
                self.rec_response(ctx, rec, m);
            }
            return true;
        }
        false
    }

    fn close_dns_tcp(&mut self, txn: DnsTransaction) {
        for (conn, app) in self.rt.conns.values_mut() {
            if matches!(app, App::DnsClient { transaction, .. } if *transaction == txn) {
                conn.close();
            }
        }
    }

    fn dns_open_tcp(&mut self, ctx: &mut Ctx, server: Ipv4Addr, query: DnsMessage, transaction: DnsTransaction) {
        ctx.log(Layer::App, format!("DNS over TCP: {} {} → {server}", query.question, type_name(query.qtype)));
        self.open_conn(ctx, server, 53, App::DnsClient { query, transaction, rx: vec![], transfer: vec![] });
    }

    pub(crate) fn dns_tcp_server(&mut self, ctx: &mut Ctx, key: ConnKey, rx: &mut Vec<u8>, data: &[u8]) -> Vec<AppAction> {
        rx.extend_from_slice(data);
        let mut actions = vec![];
        while let Some(message) = read_tcp_dns(rx, None) {
            let Ok(query) = message else {
                actions.push(AppAction::Close);
                break;
            };
            if !query.response {
                let responses = self.dns_serve(ctx, DnsClient::Tcp(key), query);
                actions.extend(responses.into_iter().map(|r| AppAction::Write(dns_frame(r))));
            }
        }
        actions
    }

    pub(crate) fn dns_tcp_client(
        &mut self, ctx: &mut Ctx, rx: &mut Vec<u8>, query: &DnsMessage,
        transaction: DnsTransaction, transfer: &mut Vec<Rr>, data: &[u8],
    ) -> Vec<AppAction> {
        rx.extend_from_slice(data);
        while let Some(message) = read_tcp_dns(rx, (!transfer.is_empty()).then_some(query.question.as_str())) {
            let Ok(mut response) = message else { return vec![AppAction::Close] };
            if response.truncated || !response_matches(&response, query.id, &query.question, query.qtype) {
                return vec![AppAction::Close];
            }
            if query.qtype == TYPE_AXFR && response.rcode == RCODE_NOERROR {
                if response.answers.is_empty() || transfer.len() + response.answers.len() > 65_535 {
                    return vec![AppAction::Close];
                }
                for (i, rr) in response.answers.iter().enumerate() {
                    if transfer.is_empty() && (rr.name != query.question || rr.rtype() != TYPE_SOA) {
                        return vec![AppAction::Close];
                    }
                    if !transfer.is_empty() && rr.rtype() == TYPE_SOA {
                        if transfer.first() != Some(rr) || i + 1 != response.answers.len() {
                            return vec![AppAction::Close];
                        }
                        transfer.push(rr.clone());
                        response.answers = std::mem::take(transfer);
                        break;
                    }
                    transfer.push(rr.clone());
                }
                if !transfer.is_empty() {
                    continue;
                }
            }
            match transaction {
                DnsTransaction::Stub(port) => {
                    if let Some(i) = self.rt.dns.resolves.iter().position(|r| r.tcp && r.sport == port
                        && response_matches(&response, r.id, &r.cur, r.qtype))
                    {
                        self.stub_response(ctx, i, response);
                    }
                }
                DnsTransaction::Upstream(port) => {
                    if self.rt.dns.recursions.get(&port).is_some_and(|r| r.tcp && response_matches(&response, r.id, &r.cur, r.qtype)) {
                        if let Some(rec) = self.rt.dns.recursions.remove(&port) {
                            self.rec_response(ctx, rec, response);
                        }
                    }
                }
            }
            return vec![AppAction::Close];
        }
        vec![]
    }

    fn dns_axfr(&self, ctx: &mut Ctx, client: DnsClient, q: DnsMessage, mut response: DnsMessage) -> Vec<DnsMessage> {
        if !matches!(client, DnsClient::Tcp(_)) {
            response.truncated = true;
            return vec![response];
        }
        let name = &q.question;
        let source = client.address();
        if !matches!(source, IpAddr::V4(ip) if self.dns_transfer_clients.contains(&ip))
            || !self.dns_zone_list().contains(name)
        {
            response.rcode = RCODE_REFUSED;
            return vec![response];
        }
        let records = self.records_in_zone(name);
        let soa = self.soa_for(name, &records);
        let mut transfer = vec![soa.clone()];
        transfer.extend(records.into_iter().filter(|r| r.rtype() != TYPE_SOA));
        transfer.push(soa);
        response.authoritative = true;
        ctx.log(Layer::App, format!("DNS AXFR: {} の {} レコードを {source} へ転送", zname(name), transfer.len()));
        transfer.chunks(16).map(|chunk| {
            let mut message = response.clone();
            message.answers.extend_from_slice(chunk);
            message
        }).collect()
    }

    fn records_in_zone(&self, zone: &str) -> Vec<Rr> {
        let zones = self.dns_zone_list();
        let mut records: Vec<_> = self.zone_rrs().into_iter().filter(|rr| {
            in_zone(&rr.name, zone) && !zones.iter().any(|child| child != zone && in_zone(child, zone) && in_zone(&rr.name, child))
        }).collect();
        if !records.iter().any(|rr| rr.name == zone && rr.rtype() == TYPE_SOA) {
            records.push(self.soa_for(zone, &records));
        }
        if let Some(seed) = &self.dns_signing_seed {
            records = crate::dnssec::sign_zone(zone, seed, &records);
        }
        records
    }

    // ------------------------------------------------------------------
    // authoritative server
    // ------------------------------------------------------------------

    fn dns_anchor(&self, name: &str) -> Option<DnsTrustAnchor> {
        self.dns_trust_anchors.iter().filter(|a| in_zone(name, &norm(&a.zone)))
            .max_by_key(|a| norm(&a.zone).len()).cloned()
    }

    pub fn dns_signing_keys(&self) -> Vec<DnsTrustAnchor> {
        let Some(seed) = &self.dns_signing_seed else { return vec![] };
        self.dns_zone_list().into_iter().map(|zone| {
            let key = crate::dnssec::zone_key(&zone, seed).verifying_key().to_bytes();
            DnsTrustAnchor { zone, key }
        }).collect()
    }

    pub(crate) fn zone_rrs(&self) -> Vec<Rr> {
        self.dns_records.iter().chain(&self.rt.dns.dynamic).chain(&self.rt.dns.domain).filter_map(|r| r.to_rr().ok()).collect()
    }

    /// Zone apexes this server is authoritative for ("" = root).
    pub fn dns_zone_list(&self) -> Vec<String> {
        self.dns_zones.iter().map(|z| norm(z)).collect()
    }

    fn authoritative_zone(&self, name: &str, rrs: &[Rr]) -> Option<String> {
        let zones = self.dns_zone_list();
        if zones.is_empty() {
            // no zones configured: authoritative for the exact names only
            return rrs.iter().any(|r| r.name == name).then(|| name.to_string());
        }
        zones.into_iter().filter(|z| in_zone(name, z)).max_by_key(|z| if z.is_empty() { 0 } else { z.len() + 1 })
    }

    fn soa_for(&self, zone: &str, rrs: &[Rr]) -> Rr {
        if let Some(soa) = rrs.iter().find(|r| r.name == zone && r.rtype() == TYPE_SOA) {
            return soa.clone();
        }
        let mname = rrs
            .iter()
            .find(|r| r.name == zone && r.rtype() == TYPE_NS)
            .and_then(|r| r.data.target().map(|t| t.to_string()))
            .or_else(|| self.rt.dns.domain.iter().find(|r| norm(&r.name) == format!("_ldap._tcp.{zone}")).and_then(|r| r.value.rsplit(' ').next().map(str::to_string)))
            .unwrap_or_else(|| if zone.is_empty() { "ns.root".into() } else { format!("ns.{zone}") });
        let rname = if zone.is_empty() { "hostmaster".to_string() } else { format!("hostmaster.{zone}") };
        Rr::new(zone, NEGATIVE_TTL, RData::Soa { mname, rname, serial: 1, refresh: 3600, minimum: NEGATIVE_TTL })
    }

    fn auth_answer(&self, qname: &str, qtype: u16, dnssec_ok: bool) -> Option<AuthAnswer> {
        let rrs = self.zone_rrs();
        let zone = self.authoritative_zone(qname, &rrs)?;
        let rrs = if self.dns_signing_seed.is_some() && self.dns_zone_list().contains(&zone) {
            self.records_in_zone(&zone)
        } else {
            rrs
        };
        let glue = |names: Vec<String>| -> Vec<Rr> {
            rrs.iter().filter(|r| matches!(r.rtype(), TYPE_A | TYPE_AAAA) && names.contains(&r.name)).cloned().collect()
        };
        // delegation to a child zone?
        if !self.dns_zones.is_empty() {
            let cut = rrs
                .iter()
                .filter(|r| r.rtype() == TYPE_NS && r.name != zone && in_zone(qname, &r.name) && in_zone(&r.name, &zone))
                .map(|r| r.name.clone())
                .max_by_key(|n| n.len());
            if let Some(cut) = cut {
                let ns: Vec<Rr> = rrs.iter().filter(|r| r.name == cut && r.rtype() == TYPE_NS).cloned().collect();
                let targets = ns.iter().filter_map(|r| r.data.target().map(|t| t.to_string())).collect();
                return Some(AuthAnswer { zone: cut, rcode: RCODE_NOERROR, referral: true, answers: vec![], authority: ns, additional: glue(targets) });
            }
        }
        let zones = self.dns_zone_list();
        let mine = |n: &str| zones.iter().any(|z| in_zone(n, z));
        let mut answers = Vec::new();
        let mut cur = norm(qname);
        let mut rcode = RCODE_NOERROR;
        for _ in 0..8 {
            let at: Vec<&Rr> = rrs.iter().filter(|r| r.name == cur).collect();
            let hits: Vec<Rr> = at.iter().filter(|r| r.rtype() == qtype ||
                (qtype == TYPE_ANY && (dnssec_ok || !matches!(r.rtype(), TYPE_RRSIG | TYPE_NSEC | TYPE_DNSKEY | TYPE_DS))))
                .map(|r| (*r).clone()).collect();
            if !hits.is_empty() {
                answers.extend(hits);
                break;
            }
            if qtype == TYPE_SOA && cur == zone {
                answers.push(self.soa_for(&zone, &rrs));
                break;
            }
            if let Some(c) = at.iter().find(|r| r.rtype() == TYPE_CNAME).filter(|_| qtype != TYPE_CNAME) {
                answers.push((*c).clone());
                cur = norm(c.data.target().unwrap_or_default());
                if mine(&cur) {
                    continue;
                }
                break;
            }
            if answers.is_empty() {
                let exists = cur == zone || !at.is_empty() || rrs.iter().any(|r| in_zone(&r.name, &cur));
                if !exists {
                    rcode = RCODE_NXDOMAIN;
                }
            }
            break;
        }
        let mut additional = Vec::new();
        if matches!(qtype, TYPE_MX | TYPE_NS | TYPE_SRV) {
            let targets = answers.iter().filter_map(|r| r.data.target().map(|t| t.to_string())).collect();
            additional = glue(targets);
        }
        let mut authority = if answers.is_empty() { vec![self.soa_for(&zone, &rrs)] } else { vec![] };
        if dnssec_ok {
            if authority.is_empty() {
                append_signatures(&mut answers, &rrs);
            } else {
                let closest = rrs.iter().filter(|rr| rr.rtype() == TYPE_NSEC && in_zone(&cur, &rr.name))
                    .max_by_key(|rr| rr.name.len());
                let wildcard_name = closest.map(|rr| wildcard(&rr.name));
                let next_closer_name = closest.and_then(|rr| next_closer(&cur, &rr.name));
                authority.extend(rrs.iter().filter(|rr| {
                    let RData::Nsec { next, .. } = &rr.data else { return false };
                    if rcode == RCODE_NOERROR {
                        return rr.name == cur;
                    }
                    closest == Some(*rr)
                        || next_closer_name.is_some_and(|name| crate::dnssec::nsec_covers(&rr.name, next, name))
                        || wildcard_name.as_ref().is_some_and(|name| crate::dnssec::nsec_covers(&rr.name, next, name))
                }).cloned());
                append_signatures(&mut authority, &rrs);
            }
        }
        Some(AuthAnswer { zone, rcode, referral: false, answers, authority, additional })
    }

    fn recursion_available(&self) -> bool {
        self.dns_forwarder.is_some() || !self.dns_root_hints.is_empty()
    }

    fn dns_serve(&mut self, ctx: &mut Ctx, client: DnsClient, q: DnsMessage) -> Vec<DnsMessage> {
        let src = client.address();
        let name = norm(&q.question);
        let shown = zname(&name);
        let qt = type_name(q.qtype);
        let mut r = DnsMessage::answer_to(&q);
        r.recursion_available = self.recursion_available();
        if q.opcode == crate::dns::OPCODE_UPDATE {
            r.rcode = self.dns_update(ctx, src, &q);
            return vec![r];
        }
        if q.opcode != OPCODE_QUERY {
            r.rcode = 4; // NOTIMP
            return vec![r];
        }
        if q.qtype == TYPE_AXFR {
            return self.dns_axfr(ctx, client, q, r);
        }
        if let Some(a) = self.auth_answer(&name, q.qtype, q.dnssec_ok) {
            // a referral only helps a resolver that iterates; a client asking
            // for recursion gets it when we can recurse
            if !(a.referral && q.recursion_desired && self.recursion_available()) {
                let z = zname(&a.zone);
                if a.referral {
                    let ns: Vec<String> = a.authority.iter().filter_map(|x| x.data.target().map(|t| t.to_string())).collect();
                    ctx.log(
                        Layer::App,
                        format!("DNSサーバ: {src} から {shown} {qt} → {z} は {} に委任されている → リファーラル (NS + グルー) を返す", ns.join(", ")),
                    );
                } else if a.rcode == RCODE_NXDOMAIN {
                    ctx.log(Layer::App, format!("DNSサーバ: {} から {shown} {qt} → ゾーン {z} に存在しない → NXDOMAIN (権威, SOA付き)", src));
                } else if a.answers.is_empty() {
                    ctx.log(Layer::App, format!("DNSサーバ: {} から {shown} {qt} → 名前はあるが {qt} レコードはない (NOERROR/データなし)", src));
                } else {
                    let v: Vec<String> = a.answers.iter().map(|x| format!("{} {}", type_name(x.rtype()), x.data.text())).collect();
                    ctx.log(
                        Layer::App,
                        format!("DNSサーバ: {} から {shown} {qt} の問い合わせ → ゾーン {z} のレコード [{}] を応答 (権威)", src, v.join(", ")),
                    );
                }
                r.authoritative = !a.referral;
                r.rcode = a.rcode;
                r.answers = a.answers;
                r.authority = a.authority;
                r.additional = a.additional;
                return vec![r];
            }
        }
        if !q.recursion_desired || !self.recursion_available() {
            r.rcode = RCODE_REFUSED;
            let why = if q.recursion_desired { "再帰問い合わせを提供していない" } else { "再帰要求なし & 権威を持たない" };
            ctx.log(Layer::App, format!("DNSサーバ: {} から {shown} {qt} → {why} → REFUSED", src));
            return vec![r];
        }
        if let Some((rrs, rcode)) = self.cache_lookup(ctx.now, &name, q.qtype) {
            ctx.log(
                Layer::App,
                format!(
                    "DNSサーバ: {shown} {qt} → キャッシュから応答 ({})",
                    if rcode == RCODE_NXDOMAIN { "NXDOMAIN".to_string() } else { rrs.iter().map(|x| x.data.text()).collect::<Vec<_>>().join(", ") }
                ),
            );
            r.rcode = rcode;
            r.answers = rrs;
            return vec![r];
        }
        let rec = Recursion {
            client,
            query: q.clone(),
            tcp: false,
            qname: name.clone(),
            qtype: q.qtype,
            cur: name,
            chain: vec![],
            ns_ip: Ipv4Addr::UNSPECIFIED,
            zone: String::new(),
            id: 0,
            sent: ctx.now,
            tries: 0,
            steps: 0,
            via_forwarder: false,
        };
        self.rec_step(ctx, rec);
        vec![]
    }

    // ------------------------------------------------------------------
    // recursive server
    // ------------------------------------------------------------------

    /// Closest enclosing zone whose name server address is cached.
    fn best_ns(&self, now: SimTime, name: &str) -> Option<(String, String, Ipv4Addr)> {
        let n = norm(name);
        let mut labels: Vec<&str> = n.split('.').filter(|l| !l.is_empty()).collect();
        loop {
            let zone = labels.join(".");
            if let Some(e) = self.cache_get(now, &zone, TYPE_NS) {
                for ns in &e.rrs {
                    let Some(t) = ns.data.target() else { continue };
                    if let Some(a) = self.cache_get(now, t, TYPE_A).and_then(|e| e.rrs.first()) {
                        if let RData::A(ip) = a.data {
                            return Some((zone, t.to_string(), ip));
                        }
                    }
                }
            }
            if labels.is_empty() {
                return None;
            }
            labels.remove(0);
        }
    }

    /// Ask the next server for `rec.cur` (or answer from the cache).
    fn rec_step(&mut self, ctx: &mut Ctx, mut rec: Recursion) {
        let now = ctx.now;
        if rec.steps >= MAX_STEPS {
            ctx.log(Layer::App, format!("DNSサーバ: {} の解決で問い合わせ回数の上限 → SERVFAIL", rec.qname));
            return self.rec_finish(ctx, rec, RCODE_SERVFAIL, vec![]);
        }
        if let Some((rrs, rcode)) = self.cache_lookup(now, &rec.cur, rec.qtype) {
            if rec.cur != rec.qname {
                ctx.log(Layer::App, format!("DNSサーバ: {} はキャッシュにある", rec.cur));
            }
            return self.rec_finish(ctx, rec, rcode, rrs);
        }
        rec.steps += 1;
        rec.tries = 1;
        rec.tcp = false;
        rec.sent = now;
        rec.id = (self.rand() & 0xffff) as u16;
        let sport = self.ephemeral_port();
        let mut q = DnsMessage::query(rec.id, &rec.cur, rec.qtype);
        if let Some(fwd) = self.dns_forwarder {
            rec.via_forwarder = true;
            rec.ns_ip = fwd;
            ctx.log(
                Layer::App,
                format!("DNSサーバ: {} {} は自分のゾーンに無い → フォワーダ {fwd} へ再帰問い合わせ", rec.cur, type_name(rec.qtype)),
            );
        } else {
            q.recursion_desired = false;
            match self.best_ns(now, &rec.cur) {
                Some((zone, ns, ip)) => {
                    ctx.log(
                        Layer::App,
                        format!(
                            "DNSサーバ: 反復問い合わせ {} {} → キャッシュ済みの {} のネームサーバ {ns} ({ip}) に問い合わせ",
                            rec.cur,
                            type_name(rec.qtype),
                            zname(&zone)
                        ),
                    );
                    rec.zone = zone;
                    rec.ns_ip = ip;
                }
                None => {
                    let Some(root) = self.dns_root_hints.first().copied() else {
                        return self.rec_finish(ctx, rec, RCODE_SERVFAIL, vec![]);
                    };
                    ctx.log(
                        Layer::App,
                        format!("DNSサーバ: 反復問い合わせ {} {} → ルートサーバ {root} から辿る", rec.cur, type_name(rec.qtype)),
                    );
                    rec.zone = String::new();
                    rec.ns_ip = root;
                }
            }
        }
        let dst = rec.ns_ip;
        self.rt.dns.recursions.insert(sport, rec);
        self.send_dns(ctx, None, dst, sport, 53, q);
    }

    fn rec_response(&mut self, ctx: &mut Ctx, mut rec: Recursion, m: DnsMessage) {
        let now = ctx.now;
        let all: Vec<Rr> = m.answers.iter().chain(&m.authority).chain(&m.additional).cloned().collect();
        self.cache_put(now, &all);
        let src = rec.ns_ip;
        if m.rcode == RCODE_NXDOMAIN {
            let soa = m.authority.iter().find(|x| x.rtype() == TYPE_SOA);
            self.cache_negative(now, &rec.cur, rec.qtype, RCODE_NXDOMAIN, soa);
            ctx.log(Layer::App, format!("DNSサーバ: {src} の応答: {} は存在しない (NXDOMAIN) → 否定キャッシュに保存", rec.cur));
            return self.rec_finish(ctx, rec, RCODE_NXDOMAIN, vec![]);
        }
        if m.rcode != RCODE_NOERROR {
            ctx.log(Layer::App, format!("DNSサーバ: {src} の応答が {} → SERVFAIL", m.rcode_name()));
            return self.rec_finish(ctx, rec, RCODE_SERVFAIL, vec![]);
        }
        if !m.answers.is_empty() {
            let (fin, chain, end) = chase(&m.answers, &rec.cur, rec.qtype);
            rec.chain.extend(chain);
            if !fin.is_empty() {
                let v: Vec<String> = fin.iter().map(|x| x.data.text()).collect();
                ctx.log(
                    Layer::App,
                    format!(
                        "DNSサーバ: {src} から回答 {} {} {} を取得{} → キャッシュに保存",
                        end,
                        type_name(rec.qtype),
                        v.join(", "),
                        if m.authoritative { " (権威)" } else { "" }
                    ),
                );
                return self.rec_finish(ctx, rec, RCODE_NOERROR, fin);
            }
            if end != rec.cur {
                ctx.log(Layer::App, format!("DNSサーバ: {} は {end} の別名 (CNAME) → {end} を改めて解決", rec.cur));
                rec.cur = end;
                return self.rec_step(ctx, rec);
            }
        }
        if m.is_referral() && !rec.via_forwarder {
            let zone = m.authority.iter().find(|r| r.rtype() == TYPE_NS).map(|r| r.name.clone()).unwrap_or_default();
            if !in_zone(&rec.cur, &zone) || (zone.len() <= rec.zone.len() && !rec.zone.is_empty()) {
                ctx.log(Layer::App, format!("DNSサーバ: {src} から不正なリファーラル ({}) → SERVFAIL", zname(&zone)));
                return self.rec_finish(ctx, rec, RCODE_SERVFAIL, vec![]);
            }
            let targets: Vec<String> = m.authority.iter().filter_map(|r| r.data.target().map(|t| t.to_string())).collect();
            let glue = m.additional.iter().find_map(|r| match r.data {
                RData::A(ip) if targets.contains(&r.name) => Some((r.name.clone(), ip)),
                _ => None,
            });
            let glue = glue.or_else(|| {
                targets.iter().find_map(|t| {
                    self.cache_get(now, t, TYPE_A).and_then(|e| e.rrs.first()).and_then(|r| match r.data {
                        RData::A(ip) => Some((t.clone(), ip)),
                        _ => None,
                    })
                })
            });
            let Some((ns, ip)) = glue else {
                ctx.log(
                    Layer::App,
                    format!("DNSサーバ: {} は {} に委任されているがグルー(Aレコード)がない → SERVFAIL", zname(&zone), targets.join(", ")),
                );
                return self.rec_finish(ctx, rec, RCODE_SERVFAIL, vec![]);
            };
            ctx.log(
                Layer::App,
                format!("DNSサーバ: {src} から委任 (リファーラル): {} は {ns} ({ip}) が管理 → そちらへ問い合わせ", zname(&zone)),
            );
            rec.steps += 1;
            rec.tries = 1;
            rec.tcp = false;
            rec.sent = now;
            rec.id = (self.rand() & 0xffff) as u16;
            rec.zone = zone;
            rec.ns_ip = ip;
            let sport = self.ephemeral_port();
            let mut q = DnsMessage::query(rec.id, &rec.cur, rec.qtype);
            q.recursion_desired = false;
            self.rt.dns.recursions.insert(sport, rec);
            self.send_dns(ctx, None, ip, sport, 53, q);
            return;
        }
        // no data
        let soa = m.authority.iter().find(|x| x.rtype() == TYPE_SOA);
        self.cache_negative(now, &rec.cur, rec.qtype, RCODE_NOERROR, soa);
        ctx.log(Layer::App, format!("DNSサーバ: {src} の応答: {} に {} レコードはない", rec.cur, type_name(rec.qtype)));
        self.rec_finish(ctx, rec, RCODE_NOERROR, vec![])
    }

    fn rec_finish(&mut self, ctx: &mut Ctx, rec: Recursion, rcode: u8, fin: Vec<Rr>) {
        let mut r = DnsMessage::answer_to(&rec.query);
        r.recursion_available = true;
        r.rcode = rcode;
        r.answers = rec.chain.clone();
        r.answers.extend(fin);
        let what = if rcode != RCODE_NOERROR {
            r.rcode_name().to_string()
        } else if r.answers.is_empty() {
            "データなし".to_string()
        } else {
            r.answers.iter().map(|x| format!("{} {}", type_name(x.rtype()), x.data.text())).collect::<Vec<_>>().join(", ")
        };
        ctx.log(Layer::App, format!("DNSサーバ: {} の解決完了 [{what}] → クライアント {} へ返送 (権威なし)", rec.qname, rec.client.address()));
        match rec.client {
            DnsClient::Udp { client, server, port } => {
                let limit = rec.query.udp_limit().min(1232);
                self.send_dns(ctx, Some(server), client, 53, port, r.truncate_to(limit).unwrap_or(r));
            }
            DnsClient::Tcp(key) => {
                if let Some((conn, _)) = self.rt.conns.get_mut(&key) {
                    conn.write(&dns_frame(r));
                }
                self.poll_conn(ctx, key);
            }
        }
    }

    pub(crate) fn dns_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        let mut i = 0;
        while i < self.rt.dns.resolves.len() {
            let r = &self.rt.dns.resolves[i];
            let timeout = if r.tcp { DNS_TCP_TIMEOUT } else { RESOLVE_TIMEOUT };
            if now.saturating_sub(r.sent) < timeout {
                i += 1;
                continue;
            }
            if r.tcp || r.tries >= RESOLVE_TRIES {
                let r = self.rt.dns.resolves.remove(i);
                if r.tcp {
                    self.close_dns_tcp(DnsTransaction::Stub(r.sport));
                }
                ctx.log(Layer::App, format!("DNS: {} の応答がない → 名前解決失敗", r.name));
                self.resolve_failed(ctx, r, "タイムアウト");
                continue;
            }
            let query = r.query();
            let (cur, server, sport) = (r.cur.clone(), r.server, r.sport);
            self.rt.dns.resolves[i].tries += 1;
            self.rt.dns.resolves[i].sent = now;
            ctx.log(Layer::App, format!("DNS: {cur} の応答がない → 再送"));
            self.send_dns(ctx, None, server, sport, 53, query);
            i += 1;
        }
        let late: Vec<u16> = self
            .rt
            .dns
            .recursions
            .iter()
            .filter(|(_, r)| now.saturating_sub(r.sent) >= if r.tcp { DNS_TCP_TIMEOUT } else { UPSTREAM_TIMEOUT })
            .map(|(k, _)| *k)
            .collect();
        for sport in late {
            let Some(mut rec) = self.rt.dns.recursions.remove(&sport) else { continue };
            if !rec.tcp && rec.tries < UPSTREAM_TRIES {
                rec.tries += 1;
                rec.sent = now;
                ctx.log(Layer::App, format!("DNSサーバ: {} が応答しない → 再送", rec.ns_ip));
                let mut q = DnsMessage::query(rec.id, &rec.cur, rec.qtype);
                q.recursion_desired = rec.via_forwarder;
                let dst = rec.ns_ip;
                self.rt.dns.recursions.insert(sport, rec);
                self.send_dns(ctx, None, dst, sport, 53, q);
            } else {
                if rec.tcp {
                    self.close_dns_tcp(DnsTransaction::Upstream(sport));
                }
                ctx.log(Layer::App, format!("DNSサーバ: {} が応答しない → {} に SERVFAIL", rec.ns_ip, rec.client.address()));
                self.rec_finish(ctx, rec, RCODE_SERVFAIL, vec![]);
            }
        }
        self.rt.dns.cache.retain(|_, e| e.expiry > now);
    }

    pub fn show_dns(&self, now: SimTime) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "参照DNSサーバ: {}", self.dns_server.map(|d| d.to_string()).unwrap_or("未設定".into()));
        if self.services.dns {
            let rec = match (self.dns_forwarder, self.dns_root_hints.first()) {
                (Some(f), _) => format!("フォワーダ {f}"),
                (None, Some(r)) => format!("反復問い合わせ (ルートヒント {r})"),
                _ => "なし (権威サーバのみ)".into(),
            };
            let zones: Vec<String> = self.dns_zone_list().iter().map(|z| zname(z)).collect();
            let _ = writeln!(
                s,
                "DNSサーバ機能: 有効 / ゾーン {} / 再帰: {rec}",
                if zones.is_empty() { "(レコード名のみ)".to_string() } else { zones.join(", ") }
            );
            for r in &self.dns_records {
                let _ = writeln!(s, "  {:<28} {:<5} {}", r.name, r.rtype.name(), r.value);
            }
            for r in &self.rt.dns.dynamic {
                let _ = writeln!(s, "  {:<28} {:<5} {} (動的に登録)", r.name, r.rtype.name(), r.value);
            }
        }
        if !self.rt.dns.cache.is_empty() {
            let _ = writeln!(s, "キャッシュ:");
            let mut v: Vec<_> = self.rt.dns.cache.iter().filter(|(_, e)| e.expiry > now).collect();
            v.sort_by(|a, b| a.0.cmp(b.0));
            for ((n, t), e) in v {
                let left = e.expiry.saturating_sub(now) / SEC;
                let data = if e.rcode == RCODE_NXDOMAIN {
                    "NXDOMAIN (否定キャッシュ)".to_string()
                } else if e.rrs.is_empty() {
                    "データなし (否定キャッシュ)".to_string()
                } else {
                    e.rrs.iter().map(|r| r.data.text()).collect::<Vec<_>>().join(", ")
                };
                let _ = writeln!(s, "  {:<28} {:<5} {data} (残り {left}s)", zname(n), type_name(*t));
            }
        }
        s
    }
}
