//! HTTP proxy: the forward proxy for clients, and the reverse proxy behind
//! layer 7 virtual servers (load balancer, TLS termination, WAF, cache).

use crate::addr::Ipv4Cidr;
use crate::apps::{http_error, App, AppAction};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::lb::{LbMode, LbPersistence, COOKIE};
use crate::network::Layer;
use crate::resolver::AfterResolve;
use crate::tcp::ConnKey;
use crate::{fmt_time, SimTime, SEC};
use rustls::ServerConnection;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::{Cursor, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

pub const PROXY_PORT: u16 = 3128;
const TIMEOUT: SimTime = 20 * SEC;
const CACHE_TIME: SimTime = 60 * SEC;
const CACHE_LIMIT: usize = 64 * 1024;
const REQUEST_LIMIT: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub enabled: bool,
    pub port: u16,
    /// Refused host names, subdomains included.
    pub deny: Vec<String>,
    /// Who may use it (empty: everybody).
    pub clients: Vec<Ipv4Cidr>,
    /// "name:password"; empty: no authentication.
    pub users: Vec<String>,
    pub cache: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        ProxyConfig { enabled: false, port: PROXY_PORT, deny: vec![], clients: vec![], users: vec![], cache: true }
    }
}

impl ProxyConfig {
    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug)]
pub struct AccessLog {
    pub time: SimTime,
    pub client: IpAddr,
    pub request: String,
    pub status: String,
    /// The server that answered, or "cache".
    pub via: String,
}

#[derive(Debug, Default)]
pub struct ProxyRuntime {
    cache: HashMap<String, (Vec<u8>, SimTime)>,
    pub log: VecDeque<AccessLog>,
    pub(crate) resolved: Vec<(ConnKey, Result<IpAddr, String>)>,
    tls: HashMap<Vec<String>, Arc<rustls::ServerConfig>>,
}

#[derive(Clone, Debug, Default)]
struct Request {
    method: String,
    host: String,
    port: u16,
    path: String,
    headers: Vec<String>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().filter_map(|h| h.split_once(':')).find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.trim())
    }
    fn url(&self) -> String {
        format!("{}:{}{}", self.host, self.port, self.path)
    }
    fn line(&self) -> String {
        if self.method == "CONNECT" { format!("CONNECT {}:{}", self.host, self.port) } else { format!("{} {}", self.method, self.url()) }
    }
}

/// None: more bytes are needed.
fn parse(rx: &[u8], default_port: u16) -> Option<Result<Request, &'static str>> {
    let Some(end) = rx.windows(4).position(|w| w == b"\r\n\r\n") else {
        return (rx.len() > REQUEST_LIMIT).then_some(Err("431 Request Header Fields Too Large"));
    };
    let text = String::from_utf8_lossy(&rx[..end]);
    let mut lines = text.split("\r\n");
    let words: Vec<&str> = lines.next().unwrap_or("").split(' ').collect();
    let [method, target, "HTTP/1.0" | "HTTP/1.1"] = words[..] else { return Some(Err("400 Bad Request")) };
    let mut r = Request { method: method.into(), headers: lines.map(str::to_string).collect(), ..Default::default() };
    let authority = |a: &str, port: u16| -> Option<(String, u16)> {
        match a.rsplit_once(':').filter(|x| !x.1.contains(']')) {
            Some((h, p)) => Some((h.trim_matches(['[', ']']).to_string(), p.parse().ok()?)),
            None => Some((a.trim_matches(['[', ']']).to_string(), port)),
        }
    };
    let (place, port) = if method == "CONNECT" {
        (target.to_string(), 443)
    } else if let Some(rest) = target.strip_prefix("http://") {
        let (a, path) = rest.find(['/', '?']).map_or((rest, ""), |i| rest.split_at(i));
        r.path = if path.starts_with('/') { path.into() } else { format!("/{path}") };
        (a.to_string(), 80)
    } else {
        r.path = target.into();
        (r.header("Host").unwrap_or("").to_string(), default_port)
    };
    let Some((host, port)) = authority(&place, port) else { return Some(Err("400 Bad Request")) };
    (r.host, r.port) = (host.to_lowercase(), port);
    let len = r.header("Content-Length").map_or(Ok(0), str::parse::<usize>);
    let Ok(len) = len else { return Some(Err("400 Bad Request")) };
    if len > REQUEST_LIMIT {
        return Some(Err("413 Content Too Large"));
    }
    let body = &rx[end + 4..];
    if body.len() < len {
        return None;
    }
    r.body = body[..len].to_vec();
    Some(Ok(r))
}

pub(crate) fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    data.chunks(3).flat_map(|c| {
        let n = u32::from(c[0]) << 16 | u32::from(*c.get(1).unwrap_or(&0)) << 8 | u32::from(*c.get(2).unwrap_or(&0));
        (0..4).map(move |i| if i > c.len() { '=' } else { T[(n >> (18 - 6 * i) & 63) as usize] as char })
    }).collect()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Reading,
    /// Waiting for the name or the server.
    Waiting,
    Tunnel,
    Done,
}

/// The side towards the client.
#[derive(Debug)]
pub struct ProxyFront {
    /// Layer 7 virtual server; None: forward proxy.
    vs: Option<usize>,
    tls: Option<ServerConnection>,
    rx: Vec<u8>,
    state: State,
    request: Request,
    back: Option<ConnKey>,
    tried: Vec<usize>,
    progress: SimTime,
}

/// The side towards the server.
#[derive(Debug)]
pub struct ProxyBack {
    front: ConnKey,
    /// (virtual server, member)
    pub(crate) member: Option<(usize, usize)>,
    send: Vec<u8>,
    tunnel: bool,
    head: Vec<u8>,
    head_done: bool,
    cookie: bool,
    cache: Option<String>,
    copy: Vec<u8>,
    started: SimTime,
    done: bool,
}

impl ProxyBack {
    pub(crate) fn timed_out(&self, now: SimTime) -> bool {
        !self.done && !self.head_done && now.saturating_sub(self.started) >= TIMEOUT
    }
}

impl ProxyFront {
    fn new(vs: Option<usize>, tls: Option<ServerConnection>, now: SimTime) -> Self {
        ProxyFront { vs, tls, rx: vec![], state: State::Reading, request: Request::default(), back: None, tried: vec![], progress: now }
    }
    pub(crate) fn label(&self) -> &'static str {
        match (self.vs, &self.tls) {
            (None, _) => "proxy",
            (_, Some(_)) => "lb-https",
            _ => "lb-http",
        }
    }
    pub(crate) fn timed_out(&self, now: SimTime) -> bool {
        self.state == State::Reading && now.saturating_sub(self.progress) >= 3 * TIMEOUT
    }

    fn wire(&mut self) -> Vec<AppAction> {
        let Some(t) = &mut self.tls else { return vec![] };
        let mut b = vec![];
        while t.wants_write() && t.write_tls(&mut b).is_ok() {}
        if b.is_empty() { vec![] } else { vec![AppAction::Write(b)] }
    }

    fn write(&mut self, data: &[u8]) -> Vec<AppAction> {
        if let Some(t) = &mut self.tls {
            let _ = t.writer().write_all(data);
            return self.wire();
        }
        vec![AppAction::Write(data.to_vec())]
    }

    fn close(&mut self) -> Vec<AppAction> {
        self.state = State::Done;
        if let Some(t) = &mut self.tls {
            t.send_close_notify();
        }
        let mut v = self.wire();
        v.push(AppAction::Close);
        v
    }

    fn end(&mut self, data: &[u8]) -> Vec<AppAction> {
        let mut v = self.write(data);
        v.extend(self.close());
        v
    }

    fn plain(&mut self, d: &[u8]) -> Result<Vec<u8>, String> {
        let Some(t) = &mut self.tls else { return Ok(d.to_vec()) };
        let mut plain = vec![];
        let mut input = Cursor::new(d);
        while (input.position() as usize) < d.len() {
            if t.read_tls(&mut input).map_err(|e| e.to_string())? == 0 {
                break;
            }
            t.process_new_packets().map_err(|e| e.to_string())?;
            let mut buf = [0; 4096];
            loop {
                match t.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => plain.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.to_string()),
                }
            }
        }
        Ok(plain)
    }
}

fn page(status: &str, text: &str) -> Vec<u8> {
    let body = format!("<!DOCTYPE html><meta charset=\"utf-8\"><title>{status}</title><h1>{status}</h1><p>{text}</p>");
    format!("HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

/// Add header lines behind the status line.
fn with_headers(head: &[u8], add: &str) -> Vec<u8> {
    let at = head.iter().position(|b| *b == b'\n').map_or(head.len(), |i| i + 1);
    [&head[..at], add.as_bytes(), &head[at..]].concat()
}

impl IpNode {
    /// Ports the proxy side listens on, as (protocol, port).
    pub(crate) fn proxy_ports(&self) -> Vec<(u8, u16)> {
        let mut v: Vec<(u8, u16)> = self.lb.iter().filter(|v| v.enabled).map(|v| (v.proto(), v.port)).collect();
        if self.proxy.enabled {
            v.push((crate::packet::PROTO_TCP, self.proxy.port));
        }
        v
    }

    pub(crate) fn proxy_accept(&mut self, ctx: &mut Ctx, key: ConnKey, port: u16) -> Option<App> {
        let vs = self.lb.iter().position(|v| {
            v.enabled && v.mode == LbMode::L7Http && v.port == port && (v.vip.is_unspecified() || key.0 == v.vip)
        });
        let tls = match vs.map(|i| &self.lb[i]).filter(|v| v.tls) {
            None => None,
            Some(v) => {
                let mut names = v.tls_names.clone();
                names.push(key.0.to_string());
                let config = match self.rt.proxy.tls.get(&names) {
                    Some(c) => Ok(c.clone()),
                    None => ctx.tls.server_config(names.clone()),
                };
                match config.and_then(|c| Ok((c.clone(), ServerConnection::new(c).map_err(|e| e.to_string())?))) {
                    Ok((c, mut t)) => {
                        t.set_buffer_limit(None);
                        self.rt.proxy.tls.insert(names, c);
                        Some(t)
                    }
                    Err(e) => {
                        ctx.log(Layer::App, format!("TLS終端: {e}"));
                        return None;
                    }
                }
            }
        };
        (vs.is_some() || self.proxy.enabled && port == self.proxy.port)
            .then(|| App::ProxyFront(Box::new(ProxyFront::new(vs, tls, ctx.now))))
    }

    fn access(&mut self, ctx: &mut Ctx, client: IpAddr, f: &ProxyFront, status: &str, via: &str) {
        let (time, request) = (ctx.now, f.request.line());
        ctx.log(Layer::App, format!("プロキシ: {client} {request} → {status} ({via})"));
        let log = &mut self.rt.proxy.log;
        log.push_back(AccessLog { time, client, request, status: status.into(), via: via.into() });
        if log.len() > 500 {
            log.pop_front();
        }
    }

    fn refuse(&mut self, ctx: &mut Ctx, key: ConnKey, f: &mut ProxyFront, status: &str, why: &str) -> Vec<AppAction> {
        self.access(ctx, key.2, f, status, why);
        f.end(&page(status, why))
    }

    /// Run something on a front connection that is not being processed.
    fn front(&mut self, ctx: &mut Ctx, key: ConnKey, run: impl FnOnce(&mut Self, &mut Ctx, &mut ProxyFront) -> Vec<AppAction>) {
        let Some((mut conn, mut app)) = self.rt.conns.remove(&key) else { return };
        if let App::ProxyFront(f) = &mut app {
            for a in run(self, ctx, f) {
                match a {
                    AppAction::Write(d) => conn.write(&d),
                    AppAction::Close => conn.close(),
                    AppAction::Log(t) => ctx.log(Layer::App, t),
                    AppAction::Command(_) | AppAction::StartTls => {}
                }
            }
        }
        self.rt.conns.insert(key, (conn, app));
        self.poll_conn(ctx, key);
    }

    pub(crate) fn proxy_front_data(&mut self, ctx: &mut Ctx, key: ConnKey, f: &mut ProxyFront, d: &[u8]) -> Vec<AppAction> {
        f.progress = ctx.now;
        let plain = match f.plain(d) {
            Ok(p) => p,
            Err(e) => {
                ctx.log(Layer::App, format!("TLS終端: {e}"));
                let mut v = f.wire(); // the alert
                v.extend(f.close());
                return v;
            }
        };
        let mut out = f.wire();
        match f.state {
            State::Tunnel => {
                if let Some((c, _)) = f.back.and_then(|b| self.rt.conns.get_mut(&b)) {
                    c.write(&plain);
                    self.poll_conn(ctx, f.back.unwrap());
                }
            }
            State::Reading => {
                f.rx.extend_from_slice(&plain);
                match parse(&f.rx, key.1) {
                    None => {}
                    Some(Err(status)) => out.extend(f.end(&http_error(status))),
                    Some(Ok(r)) => {
                        f.request = r;
                        f.state = State::Waiting;
                        out.extend(self.proxy_request(ctx, key, f));
                    }
                }
            }
            _ => {}
        }
        out
    }

    fn proxy_request(&mut self, ctx: &mut Ctx, key: ConnKey, f: &mut ProxyFront) -> Vec<AppAction> {
        let r = f.request.clone();
        let Some(vs) = f.vs else { return self.forward_request(ctx, key, f) };
        if let Err(status) = self.waf_check(ctx, vs, key.2, &r.path, &r.headers, &r.body) {
            return self.refuse(ctx, key, f, status, "WAF が要求を遮断しました");
        }
        if let Some(hit) = self.cached(ctx, self.lb[vs].cache, &r) {
            self.access(ctx, key.2, f, "200", "キャッシュ");
            return f.end(&hit);
        }
        self.send_to_member(ctx, key, f, vs)
    }

    /// Send the request to a server of the pool.
    fn send_to_member(&mut self, ctx: &mut Ctx, key: ConnKey, f: &mut ProxyFront, vs: usize) -> Vec<AppAction> {
        let r = f.request.clone();
        let cookie = r.header("Cookie").and_then(|c| c.split(';').find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('=')?.parse::<usize>().ok())).and_then(|n| n.checked_sub(1));
        let active = self.lb_active(vs);
        let client = match key.2 {
            IpAddr::V4(a) => a,
            IpAddr::V6(a) => Ipv4Addr::from(u128::from(a) as u32),
        };
        let mut rt = std::mem::take(&mut self.rt.lb);
        let choice = rt.pick(&self.lb, vs, client, Some((&r.host, &r.path, cookie)), &f.tried, &active, ctx.now);
        self.rt.lb = rt;
        let Some(m) = choice else {
            let (status, why) = if f.tried.is_empty() { ("503 Service Unavailable", "使えるサーバがありません") } else { ("502 Bad Gateway", "どのサーバにも接続できません") };
            return self.refuse(ctx, key, f, status, why);
        };
        f.tried.push(m);
        let v = &self.lb[vs];
        let to = v.members[m].clone();
        ctx.log(Layer::App, format!("{}: {} {} をサーバ {}:{} へ振り分け ({})", v.name, r.method, r.path, to.ip, to.port, v.algorithm.name()));
        let mut extra = String::new();
        if v.forwarded_for {
            let before = r.header("X-Forwarded-For").map(|x| format!("{x}, ")).unwrap_or_default();
            let _ = write!(extra, "X-Forwarded-For: {before}{}\r\nX-Forwarded-Proto: {}\r\n", key.2, if v.tls { "https" } else { "http" });
        }
        let cookie = v.persistence == LbPersistence::Cookie && cookie != Some(m);
        let cache = v.cache.then(|| r.url());
        self.open_back(ctx, key, f, to.ip.into(), to.port, Some((vs, m)), extra, cookie, cache)
    }

    #[allow(clippy::too_many_arguments)]
    fn open_back(&mut self, ctx: &mut Ctx, key: ConnKey, f: &mut ProxyFront, ip: IpAddr, port: u16, member: Option<(usize, usize)>, extra: String, cookie: bool, cache: Option<String>) -> Vec<AppAction> {
        let r = &f.request;
        let tunnel = r.method == "CONNECT";
        let mut send = format!("{} {} HTTP/1.1\r\n", r.method, r.path);
        for h in &r.headers {
            let name = h.split(':').next().unwrap_or("").to_ascii_lowercase();
            if !matches!(name.as_str(), "connection" | "proxy-connection" | "proxy-authorization" | "keep-alive") && !(name == "x-forwarded-for" && !extra.is_empty()) {
                let _ = write!(send, "{h}\r\n");
            }
        }
        let _ = write!(send, "{extra}Via: 1.1 {}\r\nConnection: close\r\n\r\n", ctx.dev_name.chars().filter(|c| c.is_ascii_graphic()).collect::<String>());
        let mut send = send.into_bytes();
        send.extend_from_slice(&r.body);
        let cache = cache.filter(|_| r.method == "GET" && r.header("Cookie").is_none() && r.header("Authorization").is_none());
        let back = ProxyBack {
            front: key, member, send, tunnel, head: vec![], head_done: false, cookie, cache, copy: vec![], started: ctx.now, done: false,
        };
        f.back = self.open_conn(ctx, ip, port, App::ProxyBack(Box::new(back)));
        if f.back.is_none() {
            return self.refuse(ctx, key, f, "502 Bad Gateway", "サーバへの経路がありません");
        }
        vec![]
    }

    fn cached(&self, ctx: &Ctx, on: bool, r: &Request) -> Option<Vec<u8>> {
        if !on || r.method != "GET" || r.header("Cache-Control").is_some_and(|c| c.contains("no-cache")) {
            return None;
        }
        let (data, until) = self.rt.proxy.cache.get(&r.url())?;
        (*until > ctx.now).then(|| with_headers(data, &format!("X-Cache: HIT\r\nAge: {}\r\n", (CACHE_TIME - (*until - ctx.now)) / SEC)))
    }

    fn forward_request(&mut self, ctx: &mut Ctx, key: ConnKey, f: &mut ProxyFront) -> Vec<AppAction> {
        let (r, cfg) = (f.request.clone(), self.proxy.clone());
        let allowed = cfg.clients.is_empty() || matches!(key.2, IpAddr::V4(c) if cfg.clients.iter().any(|n| n.contains(c)));
        if !allowed {
            return self.refuse(ctx, key, f, "403 Forbidden", "このクライアントはプロキシを使えません");
        }
        if !cfg.users.is_empty() {
            let given = r.header("Proxy-Authorization").and_then(|a| a.strip_prefix("Basic "));
            if !cfg.users.iter().any(|u| given == Some(&base64(u.as_bytes()))) {
                self.access(ctx, key.2, f, "407", "認証が必要");
                return f.end(&with_headers(&page("407 Proxy Authentication Required", "プロキシの認証が必要です"), "Proxy-Authenticate: Basic realm=\"yy-network\"\r\n"));
            }
        }
        if let Some(d) = cfg.deny.iter().map(|d| d.trim_start_matches(['*', '.']).to_lowercase()).find(|d| !d.is_empty() && (r.host == *d || r.host.ends_with(&format!(".{d}")))) {
            self.alert(ctx, "プロキシ", "URLフィルタ", key.2, format!("→ {} (禁止 {d})", r.host), true);
            return self.refuse(ctx, key, f, "403 Forbidden", "URLフィルタで禁止されたサイトです");
        }
        if r.host.is_empty() {
            return self.refuse(ctx, key, f, "400 Bad Request", "宛先のホスト名がありません");
        }
        if let Some(hit) = self.cached(ctx, cfg.cache, &r) {
            self.access(ctx, key.2, f, "200", "キャッシュ");
            return f.end(&hit);
        }
        // the client's address was kept (TPROXY): the destination is known
        if !matches!(key.0, IpAddr::V4(a) if self.is_my_ip(a)) && !self.has_address(key.0) {
            return self.open_back(ctx, key, f, key.0, key.1, None, String::new(), false, cfg.cache.then(|| r.url()));
        }
        let text = self.run_target(ctx, &r.host, AfterResolve::Proxy { front: key });
        if text.contains("DNSサーバが設定されていません") {
            return self.refuse(ctx, key, f, "502 Bad Gateway", "名前を解決できません (プロキシに DNS サーバが設定されていません)");
        }
        vec![]
    }

    pub(crate) fn proxy_tick(&mut self, ctx: &mut Ctx) {
        for (key, r) in std::mem::take(&mut self.rt.proxy.resolved) {
            self.front(ctx, key, |me, ctx, f| match r {
                Ok(ip) => {
                    let cache = me.proxy.cache.then(|| f.request.url());
                    let port = f.request.port;
                    me.open_back(ctx, key, f, ip, port, None, String::new(), false, cache)
                }
                Err(e) => me.refuse(ctx, key, f, "502 Bad Gateway", &e),
            });
        }
        if !self.rt.proxy.cache.is_empty() {
            self.rt.proxy.cache.retain(|_, c| c.1 > ctx.now);
        }
    }

    pub(crate) fn proxy_back_open(&mut self, ctx: &mut Ctx, b: &mut ProxyBack) -> Vec<AppAction> {
        if !b.tunnel {
            return vec![AppAction::Write(std::mem::take(&mut b.send))];
        }
        b.head_done = true;
        self.front(ctx, b.front, |me, ctx, f| {
            f.state = State::Tunnel;
            me.access(ctx, b.front.2, f, "200", "TLSのままトンネル");
            f.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        });
        vec![]
    }

    pub(crate) fn proxy_back_data(&mut self, ctx: &mut Ctx, key: ConnKey, b: &mut ProxyBack, d: &[u8]) -> Vec<AppAction> {
        let mut data = d.to_vec();
        if !b.head_done {
            b.head.extend_from_slice(d);
            if !b.head.windows(4).any(|w| w == b"\r\n\r\n") {
                return vec![];
            }
            b.head_done = true;
            data = std::mem::take(&mut b.head);
            let status = String::from_utf8_lossy(&data[..data.len().min(64)]).split_whitespace().nth(1).unwrap_or("?").to_string();
            if status != "200" {
                b.cache = None;
            }
            let mut add = String::new();
            if b.cache.is_some() {
                b.copy.clone_from(&data);
                add.push_str("X-Cache: MISS\r\n");
                data = vec![];
            }
            if let Some((_, m)) = b.member.filter(|_| b.cookie) {
                let _ = write!(add, "Set-Cookie: {COOKIE}={}; Path=/\r\n", m + 1);
            }
            if b.cache.is_some() {
                data = with_headers(&b.copy, &add);
            } else {
                data = with_headers(&data, &add);
            }
            self.front(ctx, b.front, |me, ctx, f| {
                me.access(ctx, b.front.2, f, &status, &format!("{}:{}", key.2, key.3));
                vec![]
            });
        } else if b.cache.is_some() {
            b.copy.extend_from_slice(d);
            if b.copy.len() > CACHE_LIMIT {
                b.cache = None;
            }
        }
        self.front(ctx, b.front, |_, _, f| f.write(&data));
        vec![]
    }

    /// The server closed, or could not be reached.
    pub(crate) fn proxy_back_done(&mut self, ctx: &mut Ctx, b: &mut ProxyBack, error: Option<&str>) {
        if std::mem::replace(&mut b.done, true) {
            return;
        }
        if b.head_done {
            if let (Some(url), None) = (b.cache.take(), error) {
                self.rt.proxy.cache.insert(url, (std::mem::take(&mut b.copy), ctx.now + CACHE_TIME));
            }
            self.front(ctx, b.front, |_, _, f| f.close());
            return;
        }
        let why = error.unwrap_or("応答の前に切断された").to_string();
        if let Some((vs, m)) = b.member {
            self.lb_checked(ctx, vs, m, Err(why.clone()));
        }
        self.front(ctx, b.front, |me, ctx, f| match f.vs {
            Some(vs) if f.tried.len() < 3 => {
                ctx.log(Layer::App, format!("サーバに接続できない ({why}) → 別のサーバで再試行"));
                me.send_to_member(ctx, b.front, f, vs)
            }
            _ => me.refuse(ctx, b.front, f, "502 Bad Gateway", &format!("サーバに接続できません: {why}")),
        });
    }

    /// The client went away.
    pub(crate) fn proxy_front_closed(&mut self, ctx: &mut Ctx, f: &mut ProxyFront) -> Vec<AppAction> {
        if let Some(b) = f.back.take() {
            if let Some((c, _)) = self.rt.conns.get_mut(&b) {
                c.close();
                self.poll_conn(ctx, b);
            }
        }
        f.close()
    }

    pub fn show_proxy(&self) -> String {
        let p = &self.proxy;
        let mut s = if p.enabled {
            format!("フォワードプロキシ: ポート {} / キャッシュ {} / 禁止サイト {} / 認証 {}\n", p.port, if p.cache { "有効" } else { "無効" }, p.deny.len(), if p.users.is_empty() { "なし" } else { "あり" })
        } else {
            "フォワードプロキシ: 停止中\n".into()
        };
        let _ = writeln!(s, "キャッシュ済み: {} 件", self.rt.proxy.cache.len());
        for a in self.rt.proxy.log.iter().rev().take(50) {
            let _ = writeln!(s, "{:>12} {} {} → {} ({})", fmt_time(a.time), a.client, a.request, a.status, a.via);
        }
        s
    }
}
