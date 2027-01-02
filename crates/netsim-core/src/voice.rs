//! Telephony: phones and a PBX that speak SIP (RFC 3261) over UDP with digest
//! login, voice as RTP with G.711, and how good it sounds (E-model).

use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::*;
use crate::terminal::CommandSink;
use crate::{SimTime, MS, SEC};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const SIP_PORT: u16 = 5060;
pub const RTP_PORT: u16 = 16384;
const PACKET: SimTime = 20 * MS;
const EXPIRES: u64 = 120;
/// What the receiver holds back to even out late packets.
const BUFFER: SimTime = 60 * MS;
const RING: SimTime = 30 * SEC;
/// Call signalling (CS3).
const DSCP_SIGNAL: u8 = 24;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Extension {
    pub number: String,
    pub password: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Voice {
    /// This is the PBX.
    pub pbx: bool,
    pub extensions: Vec<Extension>,
    /// This is a phone (or runs one).
    pub phone: bool,
    pub number: String,
    pub password: String,
    /// The PBX; empty: the one DHCP tells about (option 120).
    pub server: Option<Ipv4Addr>,
    /// Priority of the voice packets; 46 is EF.
    pub dscp: u8,
    /// Pick up after a moment.
    pub auto_answer: bool,
}

impl Default for Voice {
    fn default() -> Self {
        Voice { pbx: false, extensions: vec![], phone: false, number: String::new(), password: String::new(), server: None, dscp: 46, auto_answer: true }
    }
}

impl Voice {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CallState {
    Calling,
    Ringing,
    Talking,
    Ending,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Quality {
    pub received: u64,
    pub lost: u64,
    /// Came after the moment they should have been heard.
    pub late: u64,
    pub delay: SimTime,
    pub jitter: f64,
    first: SimTime,
    best: SimTime,
    seq: Option<u16>,
}

impl Quality {
    fn receive(&mut self, now: SimTime, seq: u16, ts: u32) {
        // (all clocks of the simulation agree, so the delay can be measured)
        let sent = u64::from(ts) * 125;
        let delay = (now & 0xffff_ffff).saturating_sub(sent & 0xffff_ffff).min(5 * SEC);
        if self.received == 0 {
            (self.first, self.best, self.delay) = (now, delay, delay);
        }
        if let Some(a) = self.seq {
            self.lost += u64::from(seq.wrapping_sub(a).wrapping_sub(1)).min(500);
        }
        self.seq = Some(seq);
        self.jitter += ((delay as f64 - self.delay as f64).abs() / 1000.0 - self.jitter) / 16.0;
        self.best = self.best.min(delay);
        self.late += u64::from(delay > self.best + BUFFER);
        (self.received, self.delay) = (self.received + 1, delay);
    }
    pub fn loss(&self) -> f64 {
        let all = self.received + self.lost;
        if all == 0 { 100.0 } else { (self.lost + self.late) as f64 * 100.0 / all as f64 }
    }
    /// Mean opinion score, 1 (bad) to 4.4 (ITU-T G.107 with G.711).
    pub fn mos(&self) -> f64 {
        let d = (self.best + BUFFER + PACKET) as f64 / 1000.0;
        let delay = 0.024 * d + if d > 177.3 { 0.11 * (d - 177.3) } else { 0.0 };
        let loss = self.loss();
        let r = (93.2 - delay - 95.0 * loss / (loss + 25.1)).clamp(0.0, 100.0);
        (1.0 + 0.035 * r + 7e-6 * r * (r - 60.0) * (100.0 - r)).max(1.0)
    }
    pub fn text(&self) -> String {
        if self.received == 0 {
            return "相手の声が届いていない (RTP を受信していない)".into();
        }
        let mos = self.mos();
        let word = match mos {
            m if m >= 4.0 => "良好",
            m if m >= 3.6 => "普通",
            m if m >= 3.1 => "聞き取りにくい",
            _ => "会話にならない",
        };
        format!("受信 {} 個, 欠落 {:.1}%, 遅延 {} ms, ゆらぎ {:.1} ms → MOS {mos:.1} ({word})", self.received, self.loss(), self.best / MS, self.jitter)
    }
}

#[derive(Debug)]
pub struct Call {
    id: String,
    pub peer: String,
    pub outgoing: bool,
    pub state: CallState,
    pub since: SimTime,
    until: Option<SimTime>,
    sink: Option<CommandSink>,
    /// The INVITE the other side sent, to answer it.
    invite: Option<Sip>,
    tag: String,
    far_tag: String,
    cseq: u32,
    media: Option<(Ipv4Addr, u16)>,
    /// Unanswered message: sent again after a while.
    again: Option<(Vec<u8>, SimTime, u8)>,
    next_rtp: SimTime,
    seq: u16,
    pub quality: Quality,
}

#[derive(Clone, Debug)]
struct Binding {
    at: (Ipv4Addr, u16),
    expires: SimTime,
}

#[derive(Debug, Default)]
pub struct VoiceRuntime {
    pub registered: bool,
    pub problem: String,
    next_register: SimTime,
    register_seq: u32,
    nonce: String,
    pub call: Option<Call>,
    /// PBX: where the phones are, and who talks to whom.
    bindings: BTreeMap<String, Binding>,
    calls: BTreeMap<String, (String, String, bool, SimTime)>,
    pub log: VecDeque<(SimTime, String)>,
}

// --- messages ---------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct Sip {
    start: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Sip {
    fn decode(b: &[u8]) -> Option<Sip> {
        let s = std::str::from_utf8(b).ok()?;
        let (head, body) = s.split_once("\r\n\r\n")?;
        let mut lines = head.split("\r\n");
        let start = lines.next().filter(|l| l.ends_with("SIP/2.0") || l.starts_with("SIP/2.0 "))?.to_string();
        let headers = lines.filter_map(|l| l.split_once(':')).map(|(a, b)| (a.trim().into(), b.trim().into())).collect();
        Some(Sip { start, headers, body: body.into() })
    }
    fn encode(&self) -> Vec<u8> {
        let mut s = format!("{}\r\n", self.start);
        for (a, b) in &self.headers {
            let _ = write!(s, "{a}: {b}\r\n");
        }
        if !self.body.is_empty() {
            s.push_str("Content-Type: application/sdp\r\n");
        }
        let _ = write!(s, "Content-Length: {}\r\n\r\n{}", self.body.len(), self.body);
        s.into_bytes()
    }
    fn get(&self, name: &str) -> &str {
        self.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name)).map_or("", |h| &h.1)
    }
    fn code(&self) -> Option<u16> {
        self.start.strip_prefix("SIP/2.0 ")?.get(..3)?.parse().ok()
    }
    fn method(&self) -> &str {
        if self.code().is_some() { self.get("CSeq").split(' ').nth(1).unwrap_or("") } else { self.start.split(' ').next().unwrap_or("") }
    }
    /// Who is meant: the user of the request line.
    fn user(&self) -> &str {
        user(self.start.split(' ').nth(1).unwrap_or(""))
    }
    fn tag(&self, header: &str) -> String {
        self.get(header).split_once(";tag=").map_or(String::new(), |x| x.1.into())
    }
    fn media(&self) -> Option<(Ipv4Addr, u16)> {
        let line = |p: &str| self.body.lines().find_map(|l| l.strip_prefix(p).map(str::to_string));
        Some((line("c=IN IP4 ")?.trim().parse().ok()?, line("m=audio ")?.split(' ').next()?.parse().ok()?))
    }
    fn reply(&self, code: u16, why: &str, tag: &str) -> Sip {
        let mut r = Sip { start: format!("SIP/2.0 {code} {why}"), ..Default::default() };
        for h in ["Via", "From", "To", "Call-ID", "CSeq"] {
            for (a, b) in self.headers.iter().filter(|x| x.0.eq_ignore_ascii_case(h)) {
                let tagged = h == "To" && !tag.is_empty() && !b.contains(";tag=");
                r.headers.push((a.clone(), if tagged { format!("{b};tag={tag}") } else { b.clone() }));
            }
        }
        r
    }
}

fn user(s: &str) -> &str {
    s.split_once("sip:").map_or("", |x| x.1).split(['@', '>', ';']).next().unwrap_or("")
}

fn md5(s: String) -> String {
    Md5::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn digest(user: &str, password: &str, nonce: &str, method: &str, uri: &str) -> String {
    md5(format!("{}:{nonce}:{}", md5(format!("{user}:yy-network:{password}")), md5(format!("{method}:{uri}"))))
}

fn param<'a>(s: &'a str, name: &str) -> &'a str {
    let key = format!("{name}=\"");
    s.split_once(key.as_str()).and_then(|x| x.1.split('"').next()).unwrap_or("")
}

/// An RTP packet (RFC 3550).
pub(crate) fn rtp(kind: u8, seq: u16, ts: u32, ssrc: u32, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0x80, kind];
    b.extend(seq.to_be_bytes());
    b.extend(ts.to_be_bytes());
    b.extend(ssrc.to_be_bytes());
    b.extend(data);
    b
}

pub(crate) fn rtp_seq(b: &[u8]) -> Option<u16> {
    (b.len() > 40 && b[0] == 0x80 && matches!(b[1] & 127, 0 | 96)).then(|| u16::from_be_bytes([b[2], b[3]]))
}

/// One of many packets that all look the same.
pub(crate) fn is_stream(u: &UdpDatagram) -> bool {
    rtp_seq(&u.payload).is_some_and(|s| s != 1) && (u.dst_port == RTP_PORT || u.src_port == u.dst_port)
}

/// 20 ms of a 400 Hz tone in G.711 µ-law.
fn tone() -> Vec<u8> {
    (0..160).map(|i| {
        let x = ((f64::from(i) / 20.0 * std::f64::consts::TAU).sin() * 8000.0) as i32;
        let (sign, m) = (if x < 0 { 0x80 } else { 0 }, x.abs() + 132);
        let e = (31 - m.leading_zeros() as i32 - 7).clamp(0, 7);
        !(sign | (e << 4) as u8 | ((m >> (e + 3)) & 15) as u8)
    }).collect()
}

pub(crate) fn describe(u: &UdpDatagram) -> Option<(String, Vec<String>)> {
    if u.src_port == SIP_PORT || u.dst_port == SIP_PORT {
        let m = Sip::decode(&u.payload)?;
        let first = m.start.trim_start_matches("SIP/2.0 ").trim_end_matches(" SIP/2.0");
        let v = String::from_utf8_lossy(&u.payload).lines().map(str::to_string).filter(|l| !l.is_empty()).collect();
        return Some((format!("SIP {first}"), v));
    }
    let seq = rtp_seq(&u.payload).filter(|_| u.dst_port >= 1024)?;
    let kind = if u.payload[1] & 127 == 0 { "音声 G.711" } else { "映像" };
    Some((format!("RTP {kind} #{seq}"), vec![format!("番号: {seq}"), format!("時刻: {}", u32::from_be_bytes(u.payload[4..8].try_into().ok()?)), format!("中身: {} bytes", u.payload.len() - 12)]))
}

// --- phone and PBX ------------------------------------------------------------------

impl IpNode {
    fn sip_server(&self) -> Option<Ipv4Addr> {
        self.voice.server.or(self.rt.manage.sip)
    }

    fn sip_send(&mut self, ctx: &mut Ctx, to: (Ipv4Addr, u16), data: Vec<u8>) {
        let u = UdpDatagram { src_port: SIP_PORT, dst_port: to.1, payload: data };
        self.send_ip(ctx, Ipv4Packet { dscp: DSCP_SIGNAL, ..Ipv4Packet::new(Ipv4Addr::UNSPECIFIED, to.0, IpPayload::Udp(u)) });
    }

    fn voice_log(&mut self, ctx: &mut Ctx, text: String) {
        ctx.log(Layer::App, format!("電話: {text}"));
        let log = &mut self.rt.voice.log;
        log.push_back((ctx.now, text));
        while log.len() > 100 {
            log.pop_front();
        }
    }

    fn sdp(&self) -> String {
        let a = self.primary_ip().unwrap_or(Ipv4Addr::UNSPECIFIED);
        format!("v=0\r\no=- 1 1 IN IP4 {a}\r\ns=call\r\nc=IN IP4 {a}\r\nt=0 0\r\nm=audio {RTP_PORT} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n")
    }

    /// A request of the current call.
    fn call_request(&self, method: &str) -> Option<Sip> {
        let (c, me) = (self.rt.voice.call.as_ref()?, self.primary_ip()?);
        let (server, number) = (self.sip_server()?, &self.voice.number);
        let far = if c.far_tag.is_empty() { String::new() } else { format!(";tag={}", c.far_tag) };
        // (an ACK or CANCEL belongs to the INVITE)
        let seq = if matches!(method, "ACK" | "CANCEL") { 1 } else { c.cseq };
        Some(Sip {
            start: format!("{method} sip:{}@{server} SIP/2.0", c.peer),
            headers: [
                ("Via", format!("SIP/2.0/UDP {me}:{SIP_PORT};branch=z9hG4bK{}{}", &c.id[..8.min(c.id.len())], if method == "BYE" { "b" } else { "a" })),
                ("Max-Forwards", "70".into()),
                ("From", format!("<sip:{number}@{server}>;tag={}", c.tag)),
                ("To", format!("<sip:{}@{server}>{far}", c.peer)),
                ("Call-ID", c.id.clone()),
                ("CSeq", format!("{seq} {method}")),
                ("Contact", format!("<sip:{number}@{me}:{SIP_PORT}>")),
            ].map(|(a, b)| (a.to_string(), b)).into(),
            body: if method == "INVITE" { self.sdp() } else { String::new() },
        })
    }

    fn call_send(&mut self, ctx: &mut Ctx, method: &str) {
        let (Some(m), Some(to)) = (self.call_request(method), self.sip_server()) else { return };
        let data = m.encode();
        if let (true, Some(c)) = (method != "ACK", &mut self.rt.voice.call) {
            c.again = Some((data.clone(), ctx.now + 500 * MS, 0));
        }
        self.sip_send(ctx, (to, SIP_PORT), data);
    }

    fn register(&mut self, ctx: &mut Ctx, nonce: &str) {
        let (Some(server), Some(me)) = (self.sip_server(), self.primary_ip()) else { return };
        let (number, uri) = (self.voice.number.clone(), format!("sip:{server}"));
        self.rt.voice.register_seq += 1;
        let seq = self.rt.voice.register_seq;
        let mut m = Sip {
            start: format!("REGISTER {uri} SIP/2.0"),
            headers: [
                ("Via", format!("SIP/2.0/UDP {me}:{SIP_PORT};branch=z9hG4bKr{seq}")),
                ("Max-Forwards", "70".into()),
                ("From", format!("<sip:{number}@{server}>;tag=r{seq}")),
                ("To", format!("<sip:{number}@{server}>")),
                ("Call-ID", format!("register-{number}-{me}")),
                ("CSeq", format!("{seq} REGISTER")),
                ("Contact", format!("<sip:{number}@{me}:{SIP_PORT}>")),
                ("Expires", EXPIRES.to_string()),
            ].map(|(a, b)| (a.to_string(), b)).into(),
            body: String::new(),
        };
        if !nonce.is_empty() {
            let proof = digest(&number, &self.voice.password, nonce, "REGISTER", &uri);
            m.headers.push(("Authorization".into(), format!("Digest username=\"{number}\", realm=\"yy-network\", nonce=\"{nonce}\", uri=\"{uri}\", response=\"{proof}\"")));
        }
        self.sip_send(ctx, (server, SIP_PORT), m.encode());
    }

    pub(crate) fn voice_input(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, u: &UdpDatagram) -> bool {
        if u.dst_port == RTP_PORT && self.voice.phone {
            if let (Some(c), Some(seq)) = (self.rt.voice.call.as_mut().filter(|c| c.state == CallState::Talking), rtp_seq(&u.payload)) {
                c.quality.receive(ctx.now, seq, u32::from_be_bytes(u.payload[4..8].try_into().unwrap()));
            }
            return true;
        }
        if u.dst_port != SIP_PORT || !(self.voice.phone || self.voice.pbx) {
            return false;
        }
        let Some(m) = Sip::decode(&u.payload) else { return true };
        if self.voice.pbx {
            self.pbx_input(ctx, (p.src, u.src_port), m);
        } else if let Some(code) = m.code() {
            self.phone_reply(ctx, code, m);
        } else {
            self.phone_request(ctx, (p.src, u.src_port), m);
        }
        true
    }

    fn pbx_input(&mut self, ctx: &mut Ctx, from: (Ipv4Addr, u16), mut m: Sip) {
        let now = ctx.now;
        let Some(me) = self.primary_ip() else { return };
        let id = m.get("Call-ID").to_string();
        if let Some(code) = m.code() {
            // back the way the request came
            let Some(i) = m.headers.iter().position(|h| h.0 == "Via" && h.1.contains(&me.to_string())) else { return };
            m.headers.remove(i);
            let via = m.get("Via").split([' ', ';']).nth(1).and_then(|v| v.split_once(':').and_then(|(a, p)| Some((a.parse().ok()?, p.parse().ok()?))));
            let Some(to) = via else { return };
            match (m.method(), code) {
                ("INVITE", 200) => {
                    if let Some(c) = self.rt.voice.calls.get_mut(&id).filter(|c| !c.2) {
                        (c.2, c.3) = (true, now);
                        let text = format!("{} ⇄ {} 通話開始", c.0, c.1);
                        self.voice_log(ctx, text);
                    }
                }
                ("INVITE", 300..) => {
                    if let Some((a, b, ..)) = self.rt.voice.calls.remove(&id) {
                        self.voice_log(ctx, format!("{a} → {b} つながらなかった ({})", m.start.trim_start_matches("SIP/2.0 ")));
                    }
                }
                _ => {}
            }
            return self.sip_send(ctx, to, m.encode());
        }
        let caller = user(m.get("From")).to_string();
        if m.method() == "REGISTER" {
            let auth = m.get("Authorization").to_string();
            let ext = self.voice.extensions.iter().find(|e| e.number == caller).cloned();
            let nonce = self.rt.voice.nonce.clone();
            if auth.is_empty() || nonce.is_empty() || param(&auth, "nonce") != nonce {
                if nonce.is_empty() {
                    self.rt.voice.nonce = format!("{:08x}{:08x}", self.rand(), self.rand());
                }
                let mut r = m.reply(401, "Unauthorized", "pbx");
                r.headers.push(("WWW-Authenticate".into(), format!("Digest realm=\"yy-network\", nonce=\"{}\"", self.rt.voice.nonce)));
                return self.sip_send(ctx, from, r.encode());
            }
            let good = ext.is_some_and(|e| digest(&e.number, &e.password, &nonce, "REGISTER", param(&auth, "uri")) == param(&auth, "response"));
            if !good {
                self.voice_log(ctx, format!("内線 {caller} の登録を拒否 ({}): 番号かパスワードが違う", from.0));
                return self.sip_send(ctx, from, m.reply(403, "Forbidden", "pbx").encode());
            }
            let old = self.rt.voice.bindings.insert(caller.clone(), Binding { at: from, expires: now + EXPIRES * SEC });
            if old.is_none_or(|b| b.at != from) {
                self.voice_log(ctx, format!("内線 {caller} を登録 ({})", from.0));
            }
            let mut r = m.reply(200, "OK", "pbx");
            r.headers.push(("Expires".into(), EXPIRES.to_string()));
            return self.sip_send(ctx, from, r.encode());
        }
        let refuse = |s: &mut Self, ctx: &mut Ctx, code, why| {
            if m.method() != "ACK" {
                s.sip_send(ctx, from, m.reply(code, why, "pbx").encode());
            }
        };
        if self.rt.voice.bindings.get(&caller).is_none_or(|b| b.at != from) {
            return refuse(self, ctx, 403, "Forbidden");
        }
        let callee = m.user().to_string();
        if !self.voice.extensions.iter().any(|e| e.number == callee) {
            return refuse(self, ctx, 404, "Not Found");
        }
        let Some(to) = self.rt.voice.bindings.get(&callee).map(|b| b.at) else { return refuse(self, ctx, 480, "Temporarily Unavailable") };
        match m.method() {
            "INVITE" => {
                self.sip_send(ctx, from, m.reply(100, "Trying", "").encode());
                if !self.rt.voice.calls.contains_key(&id) {
                    self.voice_log(ctx, format!("{caller} → {callee} 呼び出し"));
                    self.rt.voice.calls.insert(id, (caller, callee, false, now));
                }
            }
            "BYE" => {
                if let Some((a, b, _, since)) = self.rt.voice.calls.remove(&id) {
                    self.voice_log(ctx, format!("{a} ⇄ {b} 通話終了 ({} 秒)", (now - since) / SEC));
                }
            }
            _ => {}
        }
        m.headers.insert(0, ("Via".into(), format!("SIP/2.0/UDP {me}:{SIP_PORT};branch=z9hG4bKp{:x}", u32::from(from.0))));
        self.sip_send(ctx, to, m.encode());
    }

    fn phone_reply(&mut self, ctx: &mut Ctx, code: u16, m: Sip) {
        let now = ctx.now;
        if m.method() == "REGISTER" {
            let tried = m.get("CSeq").split(' ').next().and_then(|n| n.parse().ok()) == Some(self.rt.voice.register_seq);
            match code {
                401 if tried => {
                    let nonce = param(m.get("WWW-Authenticate"), "nonce").to_string();
                    self.rt.voice.next_register = now + 4 * SEC;
                    self.register(ctx, &nonce);
                }
                200 => {
                    if !std::mem::replace(&mut self.rt.voice.registered, true) {
                        self.voice_log(ctx, format!("内線 {} として登録完了", self.voice.number));
                    }
                    self.rt.voice.problem.clear();
                    self.rt.voice.next_register = now + EXPIRES / 2 * SEC;
                }
                403 => {
                    self.rt.voice.registered = false;
                    self.rt.voice.problem = "番号かパスワードが違う".into();
                    self.rt.voice.next_register = now + 30 * SEC;
                }
                _ => {}
            }
            return;
        }
        let Some(c) = self.rt.voice.call.as_mut().filter(|c| c.id == m.get("Call-ID")) else { return };
        if code == 100 {
            return; // (the PBX leaves it to us to ask again until the other phone rings)
        }
        c.again = None;
        match (m.method(), code) {
            ("INVITE", 101..200) if c.state == CallState::Calling => {
                (c.state, c.since) = (CallState::Ringing, now);
                let text = format!("{} を呼び出し中", c.peer);
                self.voice_log(ctx, text);
            }
            ("INVITE", 200) => {
                c.far_tag = m.tag("To");
                let new = matches!(c.state, CallState::Calling | CallState::Ringing);
                if new {
                    (c.state, c.since, c.media, c.next_rtp) = (CallState::Talking, now, m.media(), now);
                    c.until = c.until.map(|t| now + t);
                    c.cseq += 1;
                }
                let text = format!("{} と通話中", c.peer);
                self.call_send(ctx, "ACK");
                if new {
                    self.voice_log(ctx, text);
                }
            }
            ("INVITE", 300..) => {
                c.far_tag = m.tag("To");
                self.call_send(ctx, "ACK");
                let why = match code {
                    404 => "その番号は使われていません",
                    480 => "相手の電話が登録されていません",
                    486 => "話し中です",
                    487 => "応答がありませんでした",
                    403 => "この電話は PBX に登録されていません",
                    _ => "つながりませんでした",
                };
                self.call_over(ctx, why);
            }
            ("BYE", _) => self.call_over(ctx, "切断しました"),
            _ => {}
        }
    }

    fn phone_request(&mut self, ctx: &mut Ctx, from: (Ipv4Addr, u16), m: Sip) {
        let id = m.get("Call-ID").to_string();
        let known = self.rt.voice.call.as_ref().is_some_and(|c| c.id == id);
        match m.method() {
            "INVITE" if known => {
                // (asked again: the answer got lost)
                let talking = self.rt.voice.call.as_ref().is_some_and(|c| c.state == CallState::Talking);
                if !talking {
                    self.sip_send(ctx, from, m.reply(180, "Ringing", "callee").encode());
                }
            }
            "INVITE" if self.rt.voice.call.is_some() => self.sip_send(ctx, from, m.reply(486, "Busy Here", "busy").encode()),
            "INVITE" => {
                let peer = user(m.get("From")).to_string();
                self.voice_log(ctx, format!("{peer} から着信"));
                self.sip_send(ctx, from, m.reply(180, "Ringing", "callee").encode());
                self.rt.voice.call = Some(Call {
                    id, peer, outgoing: false, state: CallState::Ringing, since: ctx.now, until: None, sink: None, tag: "callee".into(), far_tag: m.tag("From"), cseq: 1,
                    media: m.media(), invite: Some(m), again: None, next_rtp: 0, seq: 0, quality: Quality::default(),
                });
            }
            "ACK" => {
                if let Some(c) = self.rt.voice.call.as_mut().filter(|_| known) {
                    c.again = None;
                }
            }
            "BYE" => {
                self.sip_send(ctx, from, m.reply(200, "OK", "callee").encode());
                if known {
                    self.call_over(ctx, "相手が切りました");
                }
            }
            "CANCEL" => {
                self.sip_send(ctx, from, m.reply(200, "OK", "callee").encode());
                if let Some(i) = self.rt.voice.call.as_ref().filter(|_| known).and_then(|c| c.invite.clone()) {
                    self.sip_send(ctx, from, i.reply(487, "Request Terminated", "callee").encode());
                    self.call_over(ctx, "相手があきらめました");
                }
            }
            _ => self.sip_send(ctx, from, m.reply(501, "Not Implemented", "x").encode()),
        }
    }

    fn call_over(&mut self, ctx: &mut Ctx, why: &str) {
        let Some(c) = self.rt.voice.call.take() else { return };
        let talked = matches!(c.state, CallState::Talking | CallState::Ending) && c.media.is_some();
        let text = if talked { format!("{} との通話: {why}。{}", c.peer, c.quality.text()) } else { format!("{}: {why}", c.peer) };
        self.voice_log(ctx, text.clone());
        if let Some(s) = c.sink {
            self.complete_command(ctx, s, text);
        }
    }

    /// `secs`: hang up after that long; 0: only when told to.
    pub fn call(&mut self, ctx: &mut Ctx, number: &str, secs: u64, sink: Option<CommandSink>) -> Result<(), String> {
        let v = &self.rt.voice;
        let problem = match () {
            _ if !self.voice.phone => "この機器は電話ではありません",
            _ if v.call.is_some() => "通話中です",
            _ if !v.registered => "PBX に登録されていません",
            _ if number == self.voice.number => "自分の番号です",
            _ => "",
        };
        if !problem.is_empty() {
            return Err(format!("{problem}{}", if v.problem.is_empty() { String::new() } else { format!(" ({})", v.problem) }));
        }
        let (id, tag) = (format!("{:08x}{:08x}", self.rand(), self.rand()), format!("{:08x}", self.rand()));
        self.rt.voice.call = Some(Call {
            id, peer: number.into(), outgoing: true, state: CallState::Calling, since: ctx.now, until: (secs > 0).then(|| secs * SEC), sink, invite: None, tag, far_tag: String::new(),
            cseq: 1, media: None, again: None, next_rtp: 0, seq: 0, quality: Quality::default(),
        });
        self.voice_log(ctx, format!("{number} に発信"));
        self.call_send(ctx, "INVITE");
        Ok(())
    }

    pub fn hang_up(&mut self, ctx: &mut Ctx) -> bool {
        let Some(c) = &mut self.rt.voice.call else { return false };
        match c.state {
            CallState::Talking => {
                c.state = CallState::Ending;
                self.call_send(ctx, "BYE");
            }
            CallState::Calling | CallState::Ringing if c.outgoing => {
                c.state = CallState::Ending;
                self.call_send(ctx, "CANCEL");
            }
            CallState::Ringing => {
                let (i, to) = (c.invite.clone(), self.sip_server());
                if let (Some(i), Some(to)) = (i, to) {
                    self.sip_send(ctx, (to, SIP_PORT), i.reply(486, "Busy Here", "callee").encode());
                }
                self.call_over(ctx, "着信を断りました");
            }
            _ => {}
        }
        true
    }

    pub fn answer(&mut self, ctx: &mut Ctx) {
        let (sdp, number, me, to) = (self.sdp(), self.voice.number.clone(), self.primary_ip(), self.sip_server());
        let Some(c) = self.rt.voice.call.as_mut().filter(|c| !c.outgoing && c.state == CallState::Ringing) else { return };
        let (Some(i), Some(me), Some(to)) = (&c.invite, me, to) else { return };
        let mut r = i.reply(200, "OK", "callee");
        r.headers.push(("Contact".into(), format!("<sip:{number}@{me}:{SIP_PORT}>")));
        r.body = sdp;
        let data = r.encode();
        (c.state, c.since, c.next_rtp) = (CallState::Talking, ctx.now, ctx.now);
        c.again = Some((data.clone(), ctx.now + 500 * MS, 0));
        let text = format!("{} からの電話に出た", c.peer);
        self.voice_log(ctx, text);
        self.sip_send(ctx, (to, SIP_PORT), data);
    }

    pub(crate) fn voice_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        if self.voice.pbx {
            self.rt.voice.bindings.retain(|_, b| b.expires > now);
        }
        if !self.voice.phone {
            return;
        }
        if now >= self.rt.voice.next_register && !self.voice.number.is_empty() && self.sip_server().is_some() && self.primary_ip().is_some() {
            if self.rt.voice.registered && self.rt.voice.register_seq > 0 && self.rt.voice.problem == "応答待ち" {
                self.rt.voice.registered = false;
            }
            self.rt.voice.problem = if self.rt.voice.registered || self.rt.voice.register_seq == 0 { "応答待ち" } else { "PBX が応答しない" }.into();
            self.rt.voice.next_register = now + 4 * SEC;
            self.register(ctx, "");
        }
        let (dscp, me) = (self.voice.dscp, self.primary_ip());
        let Some(c) = &mut self.rt.voice.call else { return };
        if let Some((data, next, n)) = c.again.as_mut().filter(|a| now >= a.1) {
            *n += 1;
            *next = now + ((500 * MS) << (*n).min(3));
            if *n > 6 {
                return self.call_over(ctx, "PBX か相手が応答しません");
            }
            let (data, to) = (data.clone(), self.sip_server());
            if let Some(to) = to {
                self.sip_send(ctx, (to, SIP_PORT), data);
            }
            return;
        }
        match c.state {
            CallState::Ringing if !c.outgoing && self.voice.auto_answer && now >= c.since + 1500 * MS => self.answer(ctx),
            CallState::Ringing if c.outgoing && now >= c.since + RING => _ = self.hang_up(ctx),
            CallState::Talking => {
                if c.until.is_some_and(|t| now >= t) {
                    self.hang_up(ctx);
                    return;
                }
                let Some((to, port)) = c.media.filter(|_| now >= c.next_rtp) else { return };
                c.next_rtp += PACKET;
                c.seq = c.seq.wrapping_add(1);
                let first = if c.seq == 1 { 0x80 } else { 0 };
                let payload = rtp(first, c.seq, (now / 125) as u32, 0x1000 + u32::from(me.unwrap_or(to)), &tone());
                let u = UdpDatagram { src_port: RTP_PORT, dst_port: port, payload };
                self.send_ip(ctx, Ipv4Packet { dscp, ..Ipv4Packet::new(Ipv4Addr::UNSPECIFIED, to, IpPayload::Udp(u)) });
            }
            _ => {}
        }
    }

    pub(crate) fn voice_command(&mut self, ctx: &mut Ctx, sink: CommandSink, words: &[&str]) -> Option<(String, bool)> {
        Some(match words {
            ["call", number, secs @ ..] if secs.len() < 2 => {
                let secs = secs.first().map_or(Some(5), |s| s.parse().ok());
                let Some(secs) = secs else { return Some(("使い方: call <内線番号> [秒数]  (0 = hangup まで)".into(), false)) };
                match self.call(ctx, number, secs, (secs > 0).then_some(sink)) {
                    Ok(()) => (String::new(), secs > 0),
                    Err(e) => (e, false),
                }
            }
            ["call", ..] => ("使い方: call <内線番号> [秒数]  (0 = hangup まで)".into(), false),
            ["hangup"] => (if self.hang_up(ctx) { String::new() } else { "通話していません".into() }, false),
            ["answer"] => {
                self.answer(ctx);
                (String::new(), false)
            }
            ["show", "voice" | "phone" | "sip" | "pbx" | "calls", ..] => (self.show_voice(ctx.now), false),
            _ => return None,
        })
    }

    pub fn show_voice(&self, now: SimTime) -> String {
        let (v, mut s) = (&self.rt.voice, String::new());
        if self.voice.phone {
            let _ = writeln!(s, "内線 {}: {}{}", self.voice.number, if v.registered { "登録済み" } else { "未登録" }, if v.registered || v.problem.is_empty() { String::new() } else { format!(" ({})", v.problem) });
            if let Some(c) = &v.call {
                let _ = writeln!(s, "{} {}: {}", c.peer, match c.state {
                    CallState::Calling => "発信中",
                    CallState::Ringing if c.outgoing => "呼び出し中",
                    CallState::Ringing => "着信中",
                    CallState::Talking => "通話中",
                    CallState::Ending => "切断中",
                }, if c.state == CallState::Talking { c.quality.text() } else { String::new() });
            }
        }
        if self.voice.pbx {
            for e in &self.voice.extensions {
                let at = v.bindings.get(&e.number).map_or("未登録".into(), |b| b.at.0.to_string());
                let _ = writeln!(s, "内線 {:<6} {:<12} {at}", e.number, e.name);
            }
            for (a, b, up, since) in v.calls.values() {
                let _ = writeln!(s, "{a} → {b} {} {} 秒", if *up { "通話中" } else { "呼び出し中" }, (now - since) / SEC);
            }
        }
        for (t, text) in v.log.iter().rev().take(20) {
            let _ = writeln!(s, "{} {text}", crate::fmt_time(*t));
        }
        if s.is_empty() { "電話の機能は使っていません\n".into() } else { s }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quality_follows_loss_and_delay() {
        let feed = |delay: u64, lose: u16| {
            let mut q = Quality::default();
            for i in 1..=200u16 {
                if lose == 0 || i % lose != 0 {
                    let t = u64::from(i) * PACKET;
                    q.receive(t + delay, i, (t / 125) as u32);
                }
            }
            q.mos()
        };
        assert!(feed(5 * MS, 0) > 4.2);
        assert!(feed(400 * MS, 0) < 3.6);
        assert!(feed(5 * MS, 5) < 3.0);
        assert_eq!(tone().len(), 160);
    }
}
