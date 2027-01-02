//! Web login for guests (captive portal): until somebody has logged in, an
//! access point answers their web requests itself.

use crate::addr::MacAddr;
use crate::packet::*;
use crate::tcp::{ConnKey, TcpConn, TcpEvent};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;

/// Where the login page lives; exists only inside the access points.
pub const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortalMode {
    /// Agreeing to the terms is enough.
    #[default]
    Accept,
    /// Names and passwords from the list here.
    Local,
    /// The RADIUS server knows them.
    Radius,
}

impl PortalMode {
    pub const ALL: [PortalMode; 3] = [PortalMode::Accept, PortalMode::Local, PortalMode::Radius];
    pub fn name(&self) -> &'static str {
        match self {
            PortalMode::Accept => "利用規約に同意するだけ",
            PortalMode::Local => "ここに登録した利用者",
            PortalMode::Radius => "RADIUS サーバの利用者",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Portal {
    pub enabled: bool,
    pub mode: PortalMode,
    /// "name:password"
    pub users: Vec<String>,
    pub message: String,
    /// Log in again after this time.
    pub minutes: u32,
}

impl Default for Portal {
    fn default() -> Self {
        Portal { enabled: false, mode: PortalMode::Accept, users: vec![], message: "ゲスト用 Wi-Fi へようこそ".into(), minutes: 60 }
    }
}

impl Portal {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// What everybody may send and receive before logging in.
pub(crate) fn always(f: &EthernetFrame) -> bool {
    match &f.payload {
        EtherPayload::Arp(_) => true,
        EtherPayload::Ipv4(p) => match &p.payload {
            IpPayload::Udp(u) => [u.src_port, u.dst_port].iter().any(|p| matches!(p, 53 | 67 | 68)),
            _ => false,
        },
        _ => false,
    }
}

#[derive(Clone, Debug)]
struct Conn {
    tcp: TcpConn,
    input: Vec<u8>,
    /// The router the station talks to, whose place we take.
    gateway: MacAddr,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct PortalRuntime {
    conns: HashMap<(MacAddr, ConnKey), Conn>,
    /// Waiting for the RADIUS server.
    waiting: HashMap<MacAddr, ConnKey>,
}

#[derive(Debug, Default)]
pub(crate) struct Out {
    pub frames: Vec<(MacAddr, EthernetFrame)>,
    /// Somebody wants to log in.
    pub login: Option<(String, String)>,
}

enum Request {
    Login(String, String),
    Page,
    Redirect(String),
}

/// Complete HTTP request: what does it want?
fn parse(b: &[u8], own: bool) -> Option<Request> {
    let end = b.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&b[..end]).into_owned();
    let field = |n: &str| head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(n)).map(|x| x.1.trim().to_string()));
    let len: usize = field("content-length").and_then(|l| l.parse().ok()).unwrap_or(0);
    let body = b.get(end..end + len.min(4096))?;
    let mut words = head.split(' ');
    let (method, path) = (words.next()?, words.next()?.to_string());
    if !own {
        return Some(Request::Redirect(format!("http://{}{path}", field("host").unwrap_or_default())));
    }
    let query = path.split_once('?').map_or("", |x| x.1).as_bytes();
    let form: HashMap<String, String> = url::form_urlencoded::parse(if method == "POST" { body } else { query }).into_owned().collect();
    let get = |k: &str| form.get(k).cloned().unwrap_or_default();
    Some(if method == "POST" || form.contains_key("user") || form.contains_key("accept") { Request::Login(get("user"), get("password")) } else { Request::Page })
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;")
}

fn response(status: &str, extra: &str, title: &str, inside: &str) -> Vec<u8> {
    let body = format!("<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1>{inside}</body></html>\n");
    format!("HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n{extra}Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

fn login_page(conf: &Portal, error: &str) -> Vec<u8> {
    let form = match conf.mode {
        PortalMode::Accept => "<form method=post action=/login><input type=hidden name=accept value=1><button>利用規約に同意して接続</button></form>",
        _ => "<form method=post action=/login>ユーザー名 <input name=user> パスワード <input type=password name=password> <button>ログイン</button></form>",
    };
    let error = if error.is_empty() { String::new() } else { format!("<p>{error}</p>") };
    response(if error.is_empty() { "200 OK" } else { "401 Unauthorized" }, "", &escape(&conf.message), &format!("{error}{form}"))
}

fn result_page(conf: &Portal, ok: bool) -> Vec<u8> {
    if ok {
        response("200 OK", "", "ログインしました", "<p>インターネットと社内で許可された範囲を利用できます。</p>")
    } else {
        login_page(conf, "ユーザー名かパスワードが違います")
    }
}

impl PortalRuntime {
    /// Does this connection belong to us?
    pub fn mine(&self, sta: MacAddr, f: &EthernetFrame, logged_in: bool) -> bool {
        let EtherPayload::Ipv4(p) = &f.payload else { return false };
        let IpPayload::Tcp(t) = &p.payload else { return false };
        p.dst == ADDRESS || !logged_in && t.dst_port == 80 || self.conns.contains_key(&(sta, key(p, t)))
    }

    fn wrap(out: &mut Out, sta: MacAddr, c: &Conn, segments: Vec<TcpSegment>) {
        let (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) = (c.tcp.key.0, c.tcp.key.2) else { return };
        for s in segments {
            out.frames.push((sta, EthernetFrame { dst: sta, src: c.gateway, vlan: None, payload: EtherPayload::Ipv4(Ipv4Packet::new(a, b, IpPayload::Tcp(s))) }));
        }
    }

    pub fn input(&mut self, now: SimTime, iss: u32, sta: MacAddr, f: &EthernetFrame, conf: &Portal) -> Out {
        let mut out = Out::default();
        let EtherPayload::Ipv4(p) = &f.payload else { return out };
        let IpPayload::Tcp(t) = &p.payload else { return out };
        let k = key(p, t);
        if let std::collections::hash_map::Entry::Vacant(e) = self.conns.entry((sta, k)) {
            if !t.flags.has(TcpFlags::SYN) || t.flags.has(TcpFlags::ACK) || t.dst_port != 80 {
                if let Some(r) = crate::tcp::reset_for(t) {
                    let c = Conn { tcp: TcpConn::accept(k, iss, t, now, 1400).0, input: vec![], gateway: f.dst };
                    Self::wrap(&mut out, sta, &c, vec![r]);
                }
                return out;
            }
            let (tcp, answer) = TcpConn::accept(k, iss, t, now, 1400);
            let c = Conn { tcp, input: vec![], gateway: f.dst };
            Self::wrap(&mut out, sta, &c, vec![answer]);
            e.insert(c);
            return out;
        }
        let c = self.conns.get_mut(&(sta, k)).unwrap();
        let (mut segments, events) = c.tcp.on_segment(t, now);
        for e in events {
            match e {
                TcpEvent::Data(d) => {
                    c.input.extend(d);
                    let Some(r) = parse(&c.input, p.dst == ADDRESS) else { continue };
                    c.input.clear();
                    let answer = match r {
                        Request::Redirect(to) => {
                            let to: String = url::form_urlencoded::byte_serialize(to.as_bytes()).collect();
                            response("302 Found", &format!("Location: http://{ADDRESS}/login?url={to}\r\n"), "ログインが必要です", &format!("<p><a href=\"http://{ADDRESS}/login\">ログイン画面</a></p>"))
                        }
                        Request::Page => login_page(conf, ""),
                        Request::Login(user, password) => {
                            out.login = Some((user, password));
                            self.waiting.insert(sta, k);
                            continue;
                        }
                    };
                    c.tcp.write(&answer);
                    c.tcp.close();
                }
                TcpEvent::PeerClosed => c.tcp.close(),
                _ => {}
            }
        }
        let (more, _) = c.tcp.poll(now);
        segments.extend(more);
        let c = c.clone();
        Self::wrap(&mut out, sta, &c, segments);
        if c.tcp.is_closed() {
            self.conns.remove(&(sta, k));
        }
        out
    }

    /// The decision about a login.
    pub fn answer(&mut self, now: SimTime, sta: MacAddr, conf: &Portal, ok: bool) -> Out {
        let mut out = Out::default();
        let Some(k) = self.waiting.remove(&sta) else { return out };
        let Some(c) = self.conns.get_mut(&(sta, k)) else { return out };
        c.tcp.write(&result_page(conf, ok));
        c.tcp.close();
        let (segments, _) = c.tcp.poll(now);
        let c = c.clone();
        Self::wrap(&mut out, sta, &c, segments);
        out
    }

    pub fn tick(&mut self, now: SimTime) -> Out {
        let mut out = Out::default();
        for ((sta, _), c) in &mut self.conns {
            let (segments, _) = c.tcp.poll(now);
            let c = c.clone();
            Self::wrap(&mut out, *sta, &c, segments);
        }
        self.conns.retain(|_, c| !c.tcp.is_closed());
        if now.is_multiple_of(60 * SEC) && self.conns.len() > 500 {
            self.conns.clear();
        }
        out
    }
}

fn key(p: &Ipv4Packet, t: &TcpSegment) -> ConnKey {
    (p.dst.into(), t.dst_port, p.src.into(), t.src_port)
}
