//! DNS on top of the IP stack: authoritative / forwarding (caching) DNS
//! server and a stub resolver used by ping, traceroute, HTTP and nslookup.

use crate::device::Ctx;
use crate::dns::{DnsMessage, RCODE_NXDOMAIN, RCODE_SERVFAIL};
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::{IpPayload, Ipv4Packet, UdpDatagram};
use crate::tcp::ConnKey;
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;

const RESOLVE_TIMEOUT: SimTime = 2 * SEC;
const RESOLVE_TRIES: u8 = 3;
const FORWARD_TIMEOUT: SimTime = 5 * SEC;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    pub addr: Ipv4Addr,
}

/// What to do once a name has been resolved.
#[derive(Clone, Debug)]
pub enum AfterResolve {
    Ping { count: u16, notify: Option<ConnKey> },
    Trace { notify: Option<ConnKey> },
    Http { port: u16, path: String },
    Lookup { notify: Option<ConnKey> },
}

impl AfterResolve {
    fn notify(&self) -> Option<ConnKey> {
        match self {
            AfterResolve::Ping { notify, .. } | AfterResolve::Trace { notify } | AfterResolve::Lookup { notify } => *notify,
            AfterResolve::Http { .. } => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Resolve {
    pub id: u16,
    pub name: String,
    sport: u16,
    server: Ipv4Addr,
    sent: SimTime,
    tries: u8,
    then: AfterResolve,
}

#[derive(Clone, Debug)]
struct Forward {
    client: Ipv4Addr,
    client_port: u16,
    server_ip: Ipv4Addr,
    orig_id: u16,
    id: u16,
    name: String,
    sent: SimTime,
}

#[derive(Default, Clone, Debug)]
pub struct DnsRuntime {
    pub resolves: Vec<Resolve>,
    /// name → (address, expiry)
    pub cache: HashMap<String, (Ipv4Addr, SimTime)>,
    forwards: HashMap<u16, Forward>,
}

impl IpNode {
    /// Run `then` against `target`, which may be an IP address or a host
    /// name (resolved through DNS first). Returns the first output line.
    pub fn run_target(&mut self, ctx: &mut Ctx, target: &str, then: AfterResolve) -> String {
        let target = target.trim();
        if let Ok(ip) = target.parse::<Ipv4Addr>() {
            return self.execute(ctx, ip, None, then);
        }
        let name = target.trim_end_matches('.').to_lowercase();
        if name.is_empty() {
            return "宛先が空です\n".into();
        }
        if let Some((ip, exp)) = self.rt.dns.cache.get(&name) {
            if *exp > ctx.now {
                let ip = *ip;
                ctx.log(Layer::App, format!("DNSキャッシュ: {name} → {ip}"));
                let head = format!("{name} は {ip} (キャッシュ)\n");
                return head + &self.execute(ctx, ip, Some(&name), then);
            }
        }
        let Some(server) = self.dns_server else {
            ctx.log(Layer::App, format!("名前解決できない: {name} (DNSサーバが設定されていない)"));
            let notify = then.notify();
            if notify.is_some() {
                self.finish_cli_later(notify);
            }
            return format!("{name}: DNSサーバが設定されていません\n");
        };
        let id = (self.rand() & 0xffff) as u16;
        let sport = self.ephemeral_port();
        ctx.log(Layer::App, format!("DNS: {name} を解決するため DNSサーバ {server} に問い合わせ (ID 0x{id:04x})"));
        self.rt.dns.resolves.push(Resolve { id, name: name.clone(), sport, server, sent: ctx.now, tries: 1, then });
        self.send_dns(ctx, None, server, sport, 53, DnsMessage::query(id, &name));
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

    fn execute(&mut self, ctx: &mut Ctx, ip: Ipv4Addr, name: Option<&str>, then: AfterResolve) -> String {
        match then {
            AfterResolve::Ping { count, notify } => self.start_ping(ctx, ip, count, false, notify),
            AfterResolve::Trace { notify } => self.start_ping(ctx, ip, 30, true, notify),
            AfterResolve::Http { port, path } => {
                self.http_get(ctx, ip, port, &path);
                String::new()
            }
            AfterResolve::Lookup { notify } => {
                let line = match name {
                    Some(n) => format!("名前: {n}\nアドレス: {ip}\n"),
                    None => format!("アドレス: {ip}\n"),
                };
                ctx.log(Layer::App, line.trim_end().replace('\n', " / "));
                self.finish_cli_later(notify);
                line
            }
        }
    }

    /// Mark a CLI session idle again (prompt is printed on the next poll).
    fn finish_cli_later(&mut self, notify: Option<ConnKey>) {
        if let Some(k) = notify {
            self.rt.cli_finish.push(k);
        }
    }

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
        if let Some(i) = self.rt.dns.resolves.iter().position(|r| r.sport == u.dst_port && u.src_port == 53) {
            let Some(m) = DnsMessage::decode(&u.payload) else { return true };
            if m.id != self.rt.dns.resolves[i].id || !m.response {
                return true;
            }
            let r = self.rt.dns.resolves.remove(i);
            if let Some((_, ip, ttl)) = m.answers.first().cloned() {
                self.rt.dns.cache.insert(r.name.clone(), (ip, ctx.now + ttl as SimTime * SEC));
                ctx.log(Layer::App, format!("DNS応答: {} → {ip} (TTL {ttl}秒, キャッシュに保存)", r.name));
                let notify = r.then.notify();
                let head = format!("{} は {ip}\n", r.name);
                let out = head + &self.execute(ctx, ip, Some(&r.name), r.then);
                if notify.is_some() {
                    for l in out.lines() {
                        self.ping_line(ctx, notify, l.to_string());
                    }
                }
            } else {
                self.resolve_failed(ctx, r, m.rcode_name());
            }
            return true;
        }
        if let Some(f) = self.rt.dns.forwards.get(&u.dst_port).cloned() {
            let Some(m) = DnsMessage::decode(&u.payload) else { return true };
            if m.id != f.id {
                return true;
            }
            self.rt.dns.forwards.remove(&u.dst_port);
            if let Some((_, ip, ttl)) = m.answers.first() {
                self.rt.dns.cache.insert(f.name.clone(), (*ip, ctx.now + *ttl as SimTime * SEC));
            }
            let mut reply = m.clone();
            reply.id = f.orig_id;
            reply.authoritative = false;
            ctx.log(
                Layer::App,
                format!("DNSサーバ: フォワーダから {} の応答 ({}) → キャッシュして {} へ返送", f.name, m.summary(), f.client),
            );
            self.send_dns(ctx, Some(f.server_ip), f.client, 53, f.client_port, reply);
            return true;
        }
        false
    }

    fn resolve_failed(&mut self, ctx: &mut Ctx, r: Resolve, why: &str) {
        let line = format!("{} を解決できません ({why})", r.name);
        let notify = r.then.notify();
        self.ping_line(ctx, notify, line);
        self.finish_cli_later(notify);
    }

    fn dns_serve(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, u: &UdpDatagram, q: DnsMessage) {
        let name = q.question.trim_end_matches('.').to_lowercase();
        let mut r = DnsMessage::answer_to(&q);
        if let Some(rec) = self.dns_records.iter().find(|x| x.name.trim_end_matches('.').eq_ignore_ascii_case(&name)) {
            r.authoritative = true;
            r.answers.push((q.question.clone(), rec.addr, 300));
            ctx.log(Layer::App, format!("DNSサーバ: {} から {name} の問い合わせ → 自分のゾーンのレコード {} を応答 (権威)", p.src, rec.addr));
        } else if let Some((ip, exp)) = self.rt.dns.cache.get(&name).copied().filter(|(_, e)| *e > ctx.now) {
            let ttl = ((exp - ctx.now) / SEC) as u32;
            r.answers.push((q.question.clone(), ip, ttl));
            ctx.log(Layer::App, format!("DNSサーバ: {name} → {ip} をキャッシュから応答"));
        } else if let (Some(fwd), true) = (self.dns_forwarder, q.recursion_desired) {
            let sport = self.ephemeral_port();
            let id = (self.rand() & 0xffff) as u16;
            ctx.log(Layer::App, format!("DNSサーバ: {name} は自分のゾーンに無い → フォワーダ {fwd} へ再帰問い合わせ"));
            self.rt.dns.forwards.insert(
                sport,
                Forward { client: p.src, client_port: u.src_port, server_ip: p.dst, orig_id: q.id, id, name: name.clone(), sent: ctx.now },
            );
            let mut fq = DnsMessage::query(id, &name);
            fq.recursion_desired = true;
            self.send_dns(ctx, None, fwd, sport, 53, fq);
            return;
        } else {
            r.rcode = RCODE_NXDOMAIN;
            ctx.log(Layer::App, format!("DNSサーバ: {name} は存在しない → NXDOMAIN"));
        }
        self.send_dns(ctx, Some(p.dst), p.src, 53, u.src_port, r);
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
            let (id, name, server, sport) = (r.id, r.name.clone(), r.server, r.sport);
            self.rt.dns.resolves[i].tries += 1;
            self.rt.dns.resolves[i].sent = now;
            ctx.log(Layer::App, format!("DNS: {name} の応答がない → 再送"));
            self.send_dns(ctx, None, server, sport, 53, DnsMessage::query(id, &name));
            i += 1;
        }
        let expired: Vec<u16> =
            self.rt.dns.forwards.iter().filter(|(_, f)| now.saturating_sub(f.sent) >= FORWARD_TIMEOUT).map(|(k, _)| *k).collect();
        for k in expired {
            if let Some(f) = self.rt.dns.forwards.remove(&k) {
                ctx.log(Layer::App, format!("DNSサーバ: フォワーダが応答しない → {} に SERVFAIL", f.client));
                let mut r = DnsMessage::query(f.orig_id, &f.name);
                r.response = true;
                r.recursion_available = true;
                r.rcode = RCODE_SERVFAIL;
                self.send_dns(ctx, Some(f.server_ip), f.client, 53, f.client_port, r);
            }
        }
        self.rt.dns.cache.retain(|_, (_, e)| *e > now);
    }

    pub fn show_dns(&self, now: SimTime) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "参照DNSサーバ: {}", self.dns_server.map(|d| d.to_string()).unwrap_or("未設定".into()));
        if self.services.dns {
            let _ = writeln!(
                s,
                "DNSサーバ機能: 有効 (フォワーダ {})",
                self.dns_forwarder.map(|d| d.to_string()).unwrap_or("なし".into())
            );
            for r in &self.dns_records {
                let _ = writeln!(s, "  {:<28} A {}", r.name, r.addr);
            }
        }
        if !self.rt.dns.cache.is_empty() {
            let _ = writeln!(s, "キャッシュ:");
            let mut v: Vec<_> = self.rt.dns.cache.iter().collect();
            v.sort();
            for (n, (ip, e)) in v {
                let _ = writeln!(s, "  {n:<28} {ip} (残り {}s)", e.saturating_sub(now) / SEC);
            }
        }
        s
    }
}
