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

use crate::device::Ctx;
use crate::dns::*;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::{IpPayload, Ipv4Packet, UdpDatagram};
use crate::tcp::ConnKey;
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

const RESOLVE_TIMEOUT: SimTime = 2 * SEC;
const RESOLVE_TRIES: u8 = 3;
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
}

impl RecordType {
    pub const ALL: [RecordType; 7] =
        [RecordType::A, RecordType::Aaaa, RecordType::Ns, RecordType::Cname, RecordType::Ptr, RecordType::Mx, RecordType::Txt];
    pub fn name(&self) -> &'static str {
        match self {
            RecordType::A => "A",
            RecordType::Aaaa => "AAAA",
            RecordType::Ns => "NS",
            RecordType::Cname => "CNAME",
            RecordType::Ptr => "PTR",
            RecordType::Mx => "MX",
            RecordType::Txt => "TXT",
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
        };
        Ok(Rr::new(&self.name, self.ttl, data))
    }
}

/// What to do once a name has been resolved.
#[derive(Clone, Debug)]
pub enum AfterResolve {
    Ping { count: u16, size: usize, df: bool, notify: Option<ConnKey> },
    Trace { notify: Option<ConnKey> },
    Http { port: u16, path: String },
    Lookup { notify: Option<ConnKey>, qtype: u16 },
}

impl AfterResolve {
    fn notify(&self) -> Option<ConnKey> {
        match self {
            AfterResolve::Ping { notify, .. } | AfterResolve::Trace { notify } | AfterResolve::Lookup { notify, .. } => *notify,
            AfterResolve::Http { .. } => None,
        }
    }
    fn qtype(&self) -> u16 {
        match self {
            AfterResolve::Lookup { qtype, .. } => *qtype,
            _ => TYPE_A,
        }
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
    server: Ipv4Addr,
    sent: SimTime,
    tries: u8,
    hops: u8,
    chain: Vec<Rr>,
    then: AfterResolve,
}

/// A recursive resolution performed by the DNS server for a client.
#[derive(Clone, Debug)]
struct Recursion {
    client: Ipv4Addr,
    client_port: u16,
    server_ip: Ipv4Addr,
    orig_id: u16,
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
        let target = target.trim();
        let (name, qtype) = match target.parse::<Ipv4Addr>() {
            Ok(ip) => {
                if let AfterResolve::Lookup { .. } = then {
                    (reverse_name(ip), TYPE_PTR) // reverse lookup
                } else {
                    return self.execute(ctx, ip, None, then);
                }
            }
            Err(_) => (norm(target), then.qtype()),
        };
        if name.is_empty() {
            return "宛先が空です\n".into();
        }
        if let Some((rrs, rcode)) = self.cache_lookup(ctx.now, &name, qtype) {
            let (fin, chain, _) = chase(&rrs, &name, qtype);
            if rcode == RCODE_NOERROR && !fin.is_empty() {
                ctx.log(Layer::App, format!("DNSキャッシュ: {name} {} → {}", type_name(qtype), fin[0].data.text()));
                let mut all = chain;
                all.extend(fin);
                return format!("{name} (キャッシュ)\n") + &self.resolved(ctx, &name, qtype, &all, false, None, then);
            }
        }
        let Some(server) = self.dns_server else {
            ctx.log(Layer::App, format!("名前解決できない: {name} (DNSサーバが設定されていない)"));
            self.finish_cli_later(then.notify());
            return format!("{name}: DNSサーバが設定されていません\n");
        };
        let id = (self.rand() & 0xffff) as u16;
        let sport = self.ephemeral_port();
        ctx.log(
            Layer::App,
            format!("DNS: {name} ({}) を解決するため DNSサーバ {server} に問い合わせ (ID 0x{id:04x}, 再帰要求あり)", type_name(qtype)),
        );
        self.rt.dns.resolves.push(Resolve {
            id,
            name: name.clone(),
            cur: name.clone(),
            qtype,
            sport,
            server,
            sent: ctx.now,
            tries: 1,
            hops: 0,
            chain: vec![],
            then,
        });
        self.send_dns(ctx, None, server, sport, 53, DnsMessage::query(id, &name, qtype));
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

    fn execute(&mut self, ctx: &mut Ctx, ip: Ipv4Addr, _name: Option<&str>, then: AfterResolve) -> String {
        match then {
            AfterResolve::Ping { count, size, df, notify } => self.start_ping(ctx, ip, count, size, df, false, notify),
            AfterResolve::Trace { notify } => self.start_ping(ctx, ip, 30, 32, false, true, notify),
            AfterResolve::Http { port, path } => {
                self.http_get(ctx, ip, port, &path);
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
        match rrs.iter().find_map(|r| if let RData::A(a) = r.data { Some(a) } else { None }) {
            Some(ip) => self.execute(ctx, ip, Some(name), then),
            None => {
                let notify = then.notify();
                self.finish_cli_later(notify);
                format!("{name} に Aレコードがありません\n")
            }
        }
    }

    /// Mark a CLI session idle again (prompt is printed on the next poll).
    fn finish_cli_later(&mut self, notify: Option<ConnKey>) {
        if let Some(k) = notify {
            self.rt.cli_finish.push(k);
        }
    }

    fn stub_response(&mut self, ctx: &mut Ctx, i: usize, m: DnsMessage) {
        let now = ctx.now;
        let mut r = self.rt.dns.resolves.remove(i);
        let all: Vec<Rr> = m.answers.iter().chain(&m.authority).chain(&m.additional).cloned().collect();
        self.cache_put(now, &all);
        if m.rcode != RCODE_NOERROR {
            if m.rcode == RCODE_NXDOMAIN {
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
            r.hops += 1;
            r.tries = 1;
            r.sent = now;
            r.id = (self.rand() & 0xffff) as u16;
            let (id, server, sport, qtype) = (r.id, r.server, r.sport, r.qtype);
            self.rt.dns.resolves.push(r);
            self.send_dns(ctx, None, server, sport, 53, DnsMessage::query(id, &end, qtype));
            return;
        }
        if fin.is_empty() {
            let soa = m.authority.iter().find(|x| x.rtype() == TYPE_SOA);
            self.cache_negative(now, &end, r.qtype, RCODE_NOERROR, soa);
            ctx.log(Layer::App, format!("DNS応答: {end} に {} レコードはない (NOERROR / データなし)", type_name(r.qtype)));
            let why = format!("{} レコードなし", type_name(r.qtype));
            self.resolve_failed(ctx, r, &why);
            return;
        }
        let first = &fin[0];
        let alias = if r.chain.is_empty() { String::new() } else { format!(" (CNAME経由: {end})") };
        let ttl = first.ttl;
        match &first.data {
            RData::A(ip) => ctx.log(Layer::App, format!("DNS応答: {} → {ip}{alias} (TTL {ttl}秒, キャッシュに保存)", r.name)),
            d => ctx.log(Layer::App, format!("DNS応答: {} {} → {}{alias} (TTL {ttl}秒, キャッシュに保存)", r.name, type_name(r.qtype), d.text())),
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
                    self.dns_serve(ctx, p, u, q);
                }
            }
            return true;
        }
        if u.src_port != 53 {
            return false;
        }
        if let Some(i) = self.rt.dns.resolves.iter().position(|r| r.sport == u.dst_port) {
            let Some(m) = DnsMessage::decode(&u.payload) else { return true };
            if m.id != self.rt.dns.resolves[i].id || !m.response {
                ctx.log(Layer::App, "DNS: IDが一致しない応答 → 破棄".to_string());
                return true;
            }
            self.stub_response(ctx, i, m);
            return true;
        }
        if let Some(rec) = self.rt.dns.recursions.get(&u.dst_port).cloned() {
            let Some(m) = DnsMessage::decode(&u.payload) else { return true };
            if m.id != rec.id || !m.response {
                return true;
            }
            self.rt.dns.recursions.remove(&u.dst_port);
            self.rec_response(ctx, rec, m);
            return true;
        }
        false
    }

    // ------------------------------------------------------------------
    // authoritative server
    // ------------------------------------------------------------------

    fn zone_rrs(&self) -> Vec<Rr> {
        self.dns_records.iter().filter_map(|r| r.to_rr().ok()).collect()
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
        let mname = rrs
            .iter()
            .find(|r| r.name == zone && r.rtype() == TYPE_NS)
            .and_then(|r| r.data.target().map(|t| t.to_string()))
            .unwrap_or_else(|| if zone.is_empty() { "ns.root".into() } else { format!("ns.{zone}") });
        let rname = if zone.is_empty() { "hostmaster".to_string() } else { format!("hostmaster.{zone}") };
        Rr::new(zone, NEGATIVE_TTL, RData::Soa { mname, rname, serial: 1, refresh: 3600, minimum: NEGATIVE_TTL })
    }

    fn auth_answer(&self, qname: &str, qtype: u16) -> Option<AuthAnswer> {
        let rrs = self.zone_rrs();
        let zone = self.authoritative_zone(qname, &rrs)?;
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
            let hits: Vec<Rr> = at.iter().filter(|r| r.rtype() == qtype || qtype == TYPE_ANY).map(|r| (*r).clone()).collect();
            if !hits.is_empty() {
                answers.extend(hits);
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
                let exists = !at.is_empty() || rrs.iter().any(|r| r.name.ends_with(&format!(".{cur}")));
                if !exists {
                    rcode = RCODE_NXDOMAIN;
                }
            }
            break;
        }
        let mut additional = Vec::new();
        if qtype == TYPE_MX || qtype == TYPE_NS {
            let targets = answers.iter().filter_map(|r| r.data.target().map(|t| t.to_string())).collect();
            additional = glue(targets);
        }
        let authority = if answers.is_empty() { vec![self.soa_for(&zone, &rrs)] } else { vec![] };
        Some(AuthAnswer { zone, rcode, referral: false, answers, authority, additional })
    }

    fn recursion_available(&self) -> bool {
        self.dns_forwarder.is_some() || !self.dns_root_hints.is_empty()
    }

    fn dns_serve(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, u: &UdpDatagram, q: DnsMessage) {
        let name = norm(&q.question);
        let shown = zname(&name);
        let qt = type_name(q.qtype);
        let mut r = DnsMessage::answer_to(&q);
        r.recursion_available = self.recursion_available();
        if let Some(a) = self.auth_answer(&name, q.qtype) {
            // a referral only helps a resolver that iterates; a client asking
            // for recursion gets it when we can recurse
            if !(a.referral && q.recursion_desired && self.recursion_available()) {
                let z = zname(&a.zone);
                if a.referral {
                    let ns: Vec<String> = a.authority.iter().filter_map(|x| x.data.target().map(|t| t.to_string())).collect();
                    ctx.log(
                        Layer::App,
                        format!("DNSサーバ: {} から {shown} {qt} → {z} は {} に委任されている → リファーラル (NS + グルー) を返す", p.src, ns.join(", ")),
                    );
                } else if a.rcode == RCODE_NXDOMAIN {
                    ctx.log(Layer::App, format!("DNSサーバ: {} から {shown} {qt} → ゾーン {z} に存在しない → NXDOMAIN (権威, SOA付き)", p.src));
                } else if a.answers.is_empty() {
                    ctx.log(Layer::App, format!("DNSサーバ: {} から {shown} {qt} → 名前はあるが {qt} レコードはない (NOERROR/データなし)", p.src));
                } else {
                    let v: Vec<String> = a.answers.iter().map(|x| format!("{} {}", type_name(x.rtype()), x.data.text())).collect();
                    ctx.log(
                        Layer::App,
                        format!("DNSサーバ: {} から {shown} {qt} の問い合わせ → ゾーン {z} のレコード [{}] を応答 (権威)", p.src, v.join(", ")),
                    );
                }
                r.authoritative = !a.referral;
                r.rcode = a.rcode;
                r.answers = a.answers;
                r.authority = a.authority;
                r.additional = a.additional;
                self.send_dns(ctx, Some(p.dst), p.src, 53, u.src_port, r);
                return;
            }
        }
        if !q.recursion_desired || !self.recursion_available() {
            r.rcode = RCODE_REFUSED;
            let why = if q.recursion_desired { "再帰問い合わせを提供していない" } else { "再帰要求なし & 権威を持たない" };
            ctx.log(Layer::App, format!("DNSサーバ: {} から {shown} {qt} → {why} → REFUSED", p.src));
            self.send_dns(ctx, Some(p.dst), p.src, 53, u.src_port, r);
            return;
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
            self.send_dns(ctx, Some(p.dst), p.src, 53, u.src_port, r);
            return;
        }
        let rec = Recursion {
            client: p.src,
            client_port: u.src_port,
            server_ip: p.dst,
            orig_id: q.id,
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
        let mut r = DnsMessage::query(rec.orig_id, &rec.qname, rec.qtype);
        r.response = true;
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
        ctx.log(Layer::App, format!("DNSサーバ: {} の解決完了 [{what}] → クライアント {} へ返送 (権威なし)", rec.qname, rec.client));
        self.send_dns(ctx, Some(rec.server_ip), rec.client, 53, rec.client_port, r);
    }

    pub(crate) fn dns_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        let mut i = 0;
        while i < self.rt.dns.resolves.len() {
            let r = &self.rt.dns.resolves[i];
            if now.saturating_sub(r.sent) < RESOLVE_TIMEOUT {
                i += 1;
                continue;
            }
            if r.tries >= RESOLVE_TRIES {
                let r = self.rt.dns.resolves.remove(i);
                ctx.log(Layer::App, format!("DNS: {} の応答がない → 名前解決失敗", r.name));
                self.resolve_failed(ctx, r, "タイムアウト");
                continue;
            }
            let (id, cur, server, sport, qtype) = (r.id, r.cur.clone(), r.server, r.sport, r.qtype);
            self.rt.dns.resolves[i].tries += 1;
            self.rt.dns.resolves[i].sent = now;
            ctx.log(Layer::App, format!("DNS: {cur} の応答がない → 再送"));
            self.send_dns(ctx, None, server, sport, 53, DnsMessage::query(id, &cur, qtype));
            i += 1;
        }
        let late: Vec<u16> = self
            .rt
            .dns
            .recursions
            .iter()
            .filter(|(_, r)| now.saturating_sub(r.sent) >= UPSTREAM_TIMEOUT)
            .map(|(k, _)| *k)
            .collect();
        for sport in late {
            let Some(mut rec) = self.rt.dns.recursions.remove(&sport) else { continue };
            if rec.tries < UPSTREAM_TRIES {
                rec.tries += 1;
                rec.sent = now;
                ctx.log(Layer::App, format!("DNSサーバ: {} が応答しない → 再送", rec.ns_ip));
                let mut q = DnsMessage::query(rec.id, &rec.cur, rec.qtype);
                q.recursion_desired = rec.via_forwarder;
                let dst = rec.ns_ip;
                self.rt.dns.recursions.insert(sport, rec);
                self.send_dns(ctx, None, dst, sport, 53, q);
            } else {
                ctx.log(Layer::App, format!("DNSサーバ: {} が応答しない → {} に SERVFAIL", rec.ns_ip, rec.client));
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
