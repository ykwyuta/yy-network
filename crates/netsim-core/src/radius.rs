//! RADIUS (RFC 2865, 2866, 3579, 3580): the server that knows the users, and
//! the side of an access point that asks it.

use crate::addr::MacAddr;
use crate::crypt::Key;
use crate::device::Ctx;
use crate::dot11crypt::hmac_md5;
use crate::eap::{self, EapMethod, Msk, ServerStep};
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::*;
use crate::{SimTime, MS, SEC};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const AUTH_PORT: u16 = 1812;
pub const ACCT_PORT: u16 = 1813;
/// Where access points ask from.
const CLIENT_PORT: u16 = 49812;
const MAX_LOG: usize = 200;

const ACCESS_REQUEST: u8 = 1;
const ACCESS_ACCEPT: u8 = 2;
const ACCESS_REJECT: u8 = 3;
const ACCOUNTING_REQUEST: u8 = 4;
const ACCOUNTING_RESPONSE: u8 = 5;
const ACCESS_CHALLENGE: u8 = 11;

const USER_NAME: u8 = 1;
const USER_PASSWORD: u8 = 2;
const NAS_IP: u8 = 4;
const SERVICE_TYPE: u8 = 6;
const REPLY_MESSAGE: u8 = 18;
const STATE: u8 = 24;
const VENDOR: u8 = 26;
const SESSION_TIMEOUT: u8 = 27;
const CALLED: u8 = 30;
const CALLING: u8 = 31;
const NAS_ID: u8 = 32;
const ACCT_STATUS: u8 = 40;
const ACCT_IN: u8 = 42;
const ACCT_OUT: u8 = 43;
const ACCT_SESSION: u8 = 44;
const ACCT_TIME: u8 = 46;
const PORT_TYPE: u8 = 61;
const TUNNEL_TYPE: u8 = 64;
const TUNNEL_MEDIUM: u8 = 65;
const EAP_MESSAGE: u8 = 79;
const MESSAGE_AUTH: u8 = 80;
const TUNNEL_GROUP: u8 = 81;

const MICROSOFT: u32 = 311;
const CALL_CHECK: u32 = 10;

/// A server to ask.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RadiusTarget {
    pub server: Ipv4Addr,
    pub secret: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RadiusUser {
    pub name: String,
    pub password: String,
    /// Network the user is put into; None: the one of the SSID.
    pub vlan: Option<u16>,
    pub enabled: bool,
}

impl Default for RadiusUser {
    fn default() -> Self {
        RadiusUser { name: String::new(), password: String::new(), vlan: None, enabled: true }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RadiusMac {
    pub mac: MacAddr,
    pub vlan: Option<u16>,
    #[serde(default)]
    pub note: String,
}

/// The server.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RadiusServer {
    pub enabled: bool,
    /// Shared with the access points.
    pub secret: String,
    pub users: Vec<RadiusUser>,
    /// Devices that come in by their address.
    pub macs: Vec<RadiusMac>,
    pub peap: bool,
    pub tls: bool,
    /// Certificate from the lab's authority (otherwise signed by itself).
    pub trusted: bool,
    /// Log in again after this time (0: never).
    pub session_secs: u32,
}

impl Default for RadiusServer {
    fn default() -> Self {
        RadiusServer { enabled: false, secret: "radius-secret".into(), users: vec![], macs: vec![], peap: true, tls: true, trusted: true, session_secs: 0 }
    }
}

impl RadiusServer {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl eap::Accounts for RadiusServer {
    fn password(&self, user: &str) -> Option<String> {
        self.users.iter().find(|u| u.enabled && u.name == user).map(|u| u.password.clone())
    }
    fn methods(&self) -> Vec<EapMethod> {
        [(EapMethod::Peap, self.peap), (EapMethod::Tls, self.tls)].into_iter().filter(|x| x.1).map(|x| x.0).collect()
    }
    fn trusted(&self) -> bool {
        self.trusted
    }
}

/// Somebody who is connected, as the access points report.
#[derive(Clone, Debug)]
pub struct Online {
    pub user: String,
    pub station: String,
    pub at: String,
    pub since: SimTime,
}

#[derive(Debug, Default)]
pub struct RadiusRuntime {
    conversations: HashMap<u32, (eap::Server, SimTime)>,
    /// Answers already given, for requests that come again.
    replies: VecDeque<((Ipv4Addr, u8, [u8; 16]), Vec<u8>)>,
    pub log: VecDeque<(SimTime, String)>,
    pub online: BTreeMap<String, Online>,
    /// Answers for the access point part of this device.
    pub(crate) inbox: Vec<(Ipv4Addr, Vec<u8>)>,
    /// A switch asks for the users of its ports.
    pub(crate) client: bool,
}

// --- packets ---------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Packet {
    code: u8,
    id: u8,
    auth: [u8; 16],
    attrs: Vec<(u8, Vec<u8>)>,
}

impl Packet {
    fn decode(b: &[u8]) -> Option<Packet> {
        let n = u16::from_be_bytes([*b.get(2)?, *b.get(3)?]) as usize;
        let mut rest = b.get(20..n)?;
        let mut attrs = vec![];
        while let [t, n, ..] = *rest {
            attrs.push((t, rest.get(2..n as usize)?.to_vec()));
            rest = &rest[n as usize..];
        }
        Some(Packet { code: b[0], id: b[1], auth: b[4..20].try_into().unwrap(), attrs })
    }
    fn get(&self, t: u8) -> Option<&[u8]> {
        self.attrs.iter().find(|a| a.0 == t).map(|a| &a.1[..])
    }
    fn text(&self, t: u8) -> String {
        String::from_utf8_lossy(self.get(t).unwrap_or_default()).into_owned()
    }
    fn number(&self, t: u8) -> Option<u32> {
        Some(u32::from_be_bytes(self.get(t)?.try_into().ok()?))
    }
    fn eap(&self) -> Option<Vec<u8>> {
        let v: Vec<u8> = self.attrs.iter().filter(|a| a.0 == EAP_MESSAGE).flat_map(|a| a.1.clone()).collect();
        (!v.is_empty()).then_some(v)
    }
    fn vlan(&self) -> Option<u16> {
        self.text(TUNNEL_GROUP).trim_start_matches(|c: char| c < ' ').parse().ok()
    }

    /// `auth`: the authenticator that the integrity code is made with.
    fn encode(&self, secret: &str, auth: [u8; 16]) -> Vec<u8> {
        let mut b = vec![self.code, self.id, 0, 0];
        b.extend(auth);
        let mut code_at = None;
        for (t, d) in &self.attrs {
            if *t == MESSAGE_AUTH {
                code_at = Some(b.len() + 2);
            }
            b.extend([*t, d.len() as u8 + 2]);
            b.extend(d);
        }
        let n = (b.len() as u16).to_be_bytes();
        b[2..4].copy_from_slice(&n);
        if let Some(i) = code_at {
            let mac = hmac_md5(secret.as_bytes(), &[&b]);
            b[i..i + 16].copy_from_slice(&mac);
        }
        b
    }

    /// A reply carries proof of the secret in place of the authenticator.
    fn reply(&self, secret: &str, request: &[u8; 16]) -> Vec<u8> {
        let mut b = self.encode(secret, *request);
        let d: [u8; 16] = Md5::digest([&b[..], secret.as_bytes()].concat()).into();
        b[4..20].copy_from_slice(&d);
        b
    }

    /// Integrity of a packet whose code was made with `auth`.
    fn intact(&self, secret: &str, auth: [u8; 16]) -> bool {
        let Some(code) = self.get(MESSAGE_AUTH) else { return self.eap().is_none() };
        let blank = Packet { attrs: self.attrs.iter().map(|(t, d)| (*t, if *t == MESSAGE_AUTH { vec![0; 16] } else { d.clone() })).collect(), ..self.clone() };
        let b = blank.encode(secret, auth);
        // (encode has just filled it in again)
        Packet::decode(&b).is_some_and(|p| p.get(MESSAGE_AUTH) == Some(code))
    }
}

/// XOR with a chain of MD5 blocks: passwords and keys.
fn hide(secret: &str, first: &[u8], data: &[u8], undo: bool) -> Vec<u8> {
    let mut last = first.to_vec();
    let mut out = vec![];
    for block in data.chunks(16) {
        let pad = Md5::digest([secret.as_bytes(), &last].concat());
        let x: Vec<u8> = block.iter().zip(pad).map(|(a, b)| a ^ b).collect();
        last = if undo { block.to_vec() } else { x.clone() };
        out.extend(x);
    }
    out
}

fn eap_attrs(p: &[u8]) -> Vec<(u8, Vec<u8>)> {
    p.chunks(253).map(|c| (EAP_MESSAGE, c.to_vec())).chain([(MESSAGE_AUTH, vec![0; 16])]).collect()
}

/// MS-MPPE-Send-Key (16) and -Recv-Key (17): the session keys, encrypted.
fn mppe(kind: u8, key: &[u8], secret: &str, auth: &[u8; 16], salt: [u8; 2]) -> (u8, Vec<u8>) {
    let mut plain = [&[key.len() as u8], key].concat();
    plain.resize(plain.len().next_multiple_of(16), 0);
    let c = hide(secret, &[&auth[..], &salt].concat(), &plain, false);
    (VENDOR, [&MICROSOFT.to_be_bytes()[..], &[kind, c.len() as u8 + 4], &salt, &c].concat())
}

fn mppe_key(p: &Packet, kind: u8, secret: &str, auth: &[u8; 16]) -> Option<Key> {
    let a = p.attrs.iter().find(|(t, d)| *t == VENDOR && d.len() > 8 && d[..4] == MICROSOFT.to_be_bytes() && d[4] == kind)?;
    let plain = hide(secret, &[&auth[..], &a.1[6..8]].concat(), &a.1[8..], true);
    plain.get(1..33)?.try_into().ok()
}

/// For the packet list: (summary, details).
pub(crate) fn describe(u: &UdpDatagram) -> Option<(String, Vec<String>)> {
    if ![u.src_port, u.dst_port].iter().any(|p| matches!(*p, AUTH_PORT | ACCT_PORT)) {
        return None;
    }
    let p = Packet::decode(&u.payload)?;
    let name = match p.code {
        ACCESS_REQUEST => "Access-Request",
        ACCESS_ACCEPT => "Access-Accept (許可)",
        ACCESS_REJECT => "Access-Reject (拒否)",
        ACCESS_CHALLENGE => "Access-Challenge",
        ACCOUNTING_REQUEST if p.number(ACCT_STATUS) == Some(1) => "Accounting-Request (利用開始)",
        ACCOUNTING_REQUEST => "Accounting-Request (利用終了)",
        ACCOUNTING_RESPONSE => "Accounting-Response",
        _ => return None,
    };
    let eap = p.eap();
    let inside = eap.as_ref().map(|e| format!(" [ {} ]", eap::summary(e))).unwrap_or_default();
    let mut lines = vec![];
    for (t, d) in &p.attrs {
        let text = || String::from_utf8_lossy(d).into_owned();
        let number = || d[..].try_into().map_or(0, u32::from_be_bytes);
        lines.push(match *t {
            USER_NAME => format!("User-Name: {}", text()),
            USER_PASSWORD => "User-Password: (共有鍵で暗号化)".into(),
            NAS_IP => format!("NAS-IP-Address: {}", Ipv4Addr::from(number())),
            NAS_ID => format!("NAS-Identifier: {}", text()),
            CALLED => format!("Called-Station-Id: {}", text()),
            CALLING => format!("Calling-Station-Id: {}", text()),
            REPLY_MESSAGE => format!("Reply-Message: {}", text()),
            SESSION_TIMEOUT => format!("Session-Timeout: {} 秒", number()),
            TUNNEL_GROUP => format!("Tunnel-Private-Group-Id: {} (割り当てる VLAN)", text()),
            VENDOR => "MS-MPPE-Key: (暗号鍵のもと。共有鍵で暗号化)".into(),
            MESSAGE_AUTH => "Message-Authenticator: (改ざん検出)".into(),
            ACCT_IN => format!("Acct-Input-Octets: {}", number()),
            ACCT_OUT => format!("Acct-Output-Octets: {}", number()),
            ACCT_TIME => format!("Acct-Session-Time: {} 秒", number()),
            _ => continue,
        });
    }
    lines.extend(eap.iter().flat_map(|e| eap::describe(e)));
    Some((format!("RADIUS {name}{inside}"), lines))
}

// --- the client -------------------------------------------------------------------

/// What an access point wants to know.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Question {
    Eap(Vec<u8>),
    /// May this device in, going by its address?
    Mac,
    Password(String, String),
    Start,
    /// (seconds, bytes from and to the station)
    Stop(u32, u64, u64),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Answer {
    Challenge(Vec<u8>),
    Accept { eap: Option<Vec<u8>>, msk: Option<Msk>, vlan: Option<u16>, user: String, secs: u32 },
    Reject(Option<Vec<u8>>),
    /// Nobody answers.
    Silence,
}

#[derive(Clone, Debug)]
struct Pending {
    id: u8,
    sta: MacAddr,
    question: Question,
    attrs: Vec<(u8, Vec<u8>)>,
    auth: [u8; 16],
    server: usize,
    tries: u8,
    next: SimTime,
}

/// Who is asking, for the attributes.
pub(crate) struct Asker<'a> {
    pub nas: &'a str,
    pub bssid: MacAddr,
    pub ssid: &'a str,
    pub sta: MacAddr,
    pub user: &'a str,
    pub session: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RadiusClient {
    pending: Vec<Pending>,
    next_id: u8,
    /// Conversation with the server, per station.
    states: HashMap<MacAddr, Vec<u8>>,
    /// The server that answered last.
    prefer: usize,
}

fn dashed(m: MacAddr) -> String {
    m.to_string().to_uppercase().replace(':', "-")
}

impl RadiusClient {
    pub fn ask(&mut self, ip: &mut IpNode, ctx: &mut Ctx, servers: &[RadiusTarget], who: &Asker, question: Question) {
        self.next_id = self.next_id.wrapping_add(1);
        if matches!(question, Question::Eap(_)) {
            self.pending.retain(|p| p.sta != who.sta || !matches!(p.question, Question::Eap(_)));
        }
        let plain = who.sta.to_string().replace(':', "");
        let mut a = vec![
            (USER_NAME, match &question {
                Question::Mac => plain.clone().into_bytes(),
                Question::Password(u, _) => u.clone().into_bytes(),
                _ => who.user.as_bytes().to_vec(),
            }),
            (NAS_IP, ip.primary_ip().unwrap_or(Ipv4Addr::UNSPECIFIED).octets().to_vec()),
            (NAS_ID, who.nas.as_bytes().to_vec()),
            (CALLED, if who.ssid.is_empty() { dashed(who.bssid) } else { format!("{}:{}", dashed(who.bssid), who.ssid) }.into_bytes()),
            (CALLING, dashed(who.sta).into_bytes()),
            // (no network name: a cable)
            (PORT_TYPE, if who.ssid.is_empty() { 15u32 } else { 19 }.to_be_bytes().to_vec()),
        ];
        let n = |t: u8, v: u32| (t, v.to_be_bytes().to_vec());
        match &question {
            Question::Eap(p) => {
                if let Some(s) = self.states.get(&who.sta).filter(|_| eap::identity(p).is_none()) {
                    a.push((STATE, s.clone()));
                }
                a.extend(eap_attrs(p));
            }
            Question::Mac => a.extend([n(SERVICE_TYPE, CALL_CHECK), (USER_PASSWORD, plain.into_bytes()), (MESSAGE_AUTH, vec![0; 16])]),
            Question::Password(_, p) => a.extend([(USER_PASSWORD, p.clone().into_bytes()), (MESSAGE_AUTH, vec![0; 16])]),
            Question::Start => a.extend([n(ACCT_STATUS, 1), (ACCT_SESSION, who.session.clone().into_bytes())]),
            Question::Stop(secs, rx, tx) => a.extend([n(ACCT_STATUS, 2), (ACCT_SESSION, who.session.clone().into_bytes()), n(ACCT_TIME, *secs), n(ACCT_IN, *rx as u32), n(ACCT_OUT, *tx as u32)]),
        }
        let auth = ip.fresh_key()[..16].try_into().unwrap();
        let p = Pending { id: self.next_id, sta: who.sta, question, attrs: a, auth, server: self.prefer.min(servers.len().saturating_sub(1)), tries: 0, next: ctx.now };
        self.pending.push(p);
        self.send(ip, ctx, servers, self.pending.len() - 1);
    }

    fn send(&mut self, ip: &mut IpNode, ctx: &mut Ctx, servers: &[RadiusTarget], at: usize) {
        let p = &mut self.pending[at];
        p.tries += 1;
        p.next = ctx.now + 1500 * MS;
        let Some(t) = servers.get(p.server) else { return };
        let accounting = matches!(p.question, Question::Start | Question::Stop(..));
        let mut attrs = p.attrs.clone();
        for (t2, d) in &mut attrs {
            if *t2 == USER_PASSWORD {
                d.resize(d.len().max(1).next_multiple_of(16), 0);
                *d = hide(&t.secret, &p.auth, d, false);
            }
        }
        let q = Packet { code: if accounting { ACCOUNTING_REQUEST } else { ACCESS_REQUEST }, id: p.id, auth: p.auth, attrs };
        // (an accounting request is signed like a reply)
        let payload = if accounting { q.reply(&t.secret, &[0; 16]) } else { q.encode(&t.secret, p.auth) };
        if accounting {
            p.auth = payload[4..20].try_into().unwrap();
        }
        let port = if accounting { ACCT_PORT } else { AUTH_PORT };
        ip.send_outer(ctx, Ipv4Packet::new(Ipv4Addr::UNSPECIFIED, t.server, IpPayload::Udp(UdpDatagram { src_port: CLIENT_PORT, dst_port: port, payload })));
    }

    /// Ask again, or the next server. Returns questions without an answer.
    pub fn tick(&mut self, ip: &mut IpNode, ctx: &mut Ctx, servers: &[RadiusTarget]) -> Vec<(MacAddr, Question, Answer)> {
        let mut lost = vec![];
        let mut i = 0;
        while i < self.pending.len() {
            let p = &mut self.pending[i];
            if ctx.now < p.next {
                i += 1;
                continue;
            }
            if p.tries >= 2 {
                let t = servers.get(p.server).map_or("(なし)".into(), |t| t.server.to_string());
                if p.server + 1 < servers.len() && p.server >= self.prefer {
                    ctx.log(Layer::App, format!("RADIUS: サーバ {t} が応答しない → 次のサーバ {}", servers[p.server + 1].server));
                    (p.server, p.tries) = (p.server + 1, 0);
                    self.prefer = p.server;
                } else {
                    ctx.log(Layer::App, format!("RADIUS: サーバ {t} が応答しない"));
                    self.prefer = 0;
                    let p = self.pending.remove(i);
                    lost.push((p.sta, p.question, Answer::Silence));
                    continue;
                }
            }
            self.send(ip, ctx, servers, i);
            i += 1;
        }
        lost
    }

    /// A reply arrived.
    pub fn receive(&mut self, ctx: &mut Ctx, servers: &[RadiusTarget], from: Ipv4Addr, data: &[u8]) -> Option<(MacAddr, Question, Answer)> {
        let r = Packet::decode(data)?;
        let at = self.pending.iter().position(|p| p.id == r.id && servers.get(p.server).is_some_and(|t| t.server == from))?;
        let (secret, auth) = (&servers[self.pending[at].server].secret, self.pending[at].auth);
        let mut b = data.to_vec();
        b[4..20].copy_from_slice(&auth);
        let proof: [u8; 16] = Md5::digest([&b[..], secret.as_bytes()].concat()).into();
        if proof != r.auth || !r.intact(secret, auth) {
            ctx.log(Layer::App, format!("RADIUS: {from} の応答の署名が合わない (共有鍵の不一致) → 破棄"));
            return None;
        }
        let p = self.pending.remove(at);
        let answer = match r.code {
            ACCESS_CHALLENGE => {
                self.states.insert(p.sta, r.get(STATE)?.to_vec());
                Answer::Challenge(r.eap()?)
            }
            ACCESS_ACCEPT => {
                let keys = mppe_key(&r, 17, secret, &auth).zip(mppe_key(&r, 16, secret, &auth));
                let user = r.text(USER_NAME);
                Answer::Accept {
                    eap: r.eap(),
                    msk: keys.map(|(a, b)| [a, b].concat().try_into().unwrap()),
                    vlan: r.vlan(),
                    user: if user.is_empty() { String::from_utf8_lossy(&p.attrs[0].1).into_owned() } else { user },
                    secs: r.number(SESSION_TIMEOUT).unwrap_or(0),
                }
            }
            ACCESS_REJECT => Answer::Reject(r.eap()),
            _ => return None,
        };
        Some((p.sta, p.question, answer))
    }
}

// --- the server ---------------------------------------------------------------------

impl IpNode {
    pub(crate) fn radius_input(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, u: &UdpDatagram) -> bool {
        if (self.capwap || self.rt.radius.client) && u.dst_port == CLIENT_PORT {
            self.rt.radius.inbox.push((p.src, u.payload.clone()));
            return true;
        }
        if !self.radius.enabled || !matches!(u.dst_port, AUTH_PORT | ACCT_PORT) {
            return false;
        }
        let Some(q) = Packet::decode(&u.payload) else { return true };
        let key = (p.src, q.id, q.auth);
        let known = self.rt.radius.replies.iter().find(|r| r.0 == key).map(|r| r.1.clone());
        let Some(payload) = known.or_else(|| self.radius_answer(ctx, p.src, &q, &u.payload)) else { return true };
        if !self.rt.radius.replies.iter().any(|r| r.0 == key) {
            self.rt.radius.replies.push_back((key, payload.clone()));
            while self.rt.radius.replies.len() > 64 {
                self.rt.radius.replies.pop_front();
            }
        }
        self.send_ip(ctx, Ipv4Packet::new(p.dst, p.src, IpPayload::Udp(UdpDatagram { src_port: u.dst_port, dst_port: u.src_port, payload })));
        true
    }

    fn radius_log(&mut self, ctx: &mut Ctx, text: String) {
        ctx.log(Layer::App, format!("RADIUS: {text}"));
        self.rt.radius.log.push_back((ctx.now, text));
        while self.rt.radius.log.len() > MAX_LOG {
            self.rt.radius.log.pop_front();
        }
    }

    fn radius_answer(&mut self, ctx: &mut Ctx, from: Ipv4Addr, q: &Packet, raw: &[u8]) -> Option<Vec<u8>> {
        let mut conf = self.radius.clone();
        if self.office.directory {
            // the users of the domain on the same server
            conf.users.extend(self.office.accounts.iter().map(|a| RadiusUser { name: a.name.clone(), password: a.password.clone(), vlan: a.vlan, enabled: !a.disabled }));
        }
        let (secret, now) = (&conf.secret, ctx.now);
        let (user, nas, station) = (q.text(USER_NAME), q.text(NAS_ID), q.text(CALLING));
        let signed = match q.code {
            ACCOUNTING_REQUEST => {
                let mut b = raw.to_vec();
                b[4..20].fill(0);
                <[u8; 16]>::from(Md5::digest([&b[..], secret.as_bytes()].concat())) == q.auth
            }
            _ => q.intact(secret, q.auth),
        };
        if !signed {
            self.radius_log(ctx, format!("{from} からの要求の署名が合わない (共有鍵の不一致) → 無視"));
            return None;
        }
        let reply = |code, attrs| Packet { code, id: q.id, auth: [0; 16], attrs }.reply(secret, &q.auth);
        if q.code == ACCOUNTING_REQUEST {
            let session = q.text(ACCT_SESSION);
            if q.number(ACCT_STATUS) == Some(1) {
                self.radius_log(ctx, format!("利用開始 {user} ({station}) {nas}"));
                self.rt.radius.online.insert(session, Online { user, station, at: nas, since: now });
            } else {
                let n = |t| q.number(t).unwrap_or(0);
                self.radius_log(ctx, format!("利用終了 {user} ({station}) {nas} {} 秒, 受信 {} / 送信 {} bytes", n(ACCT_TIME), n(ACCT_IN), n(ACCT_OUT)));
                self.rt.radius.online.remove(&session);
            }
            return Some(reply(ACCOUNTING_RESPONSE, vec![]));
        }
        if q.code != ACCESS_REQUEST {
            return None;
        }
        let accept = |vlan: Option<u16>, user: &str| {
            let mut a = vec![(USER_NAME, user.as_bytes().to_vec())];
            if let Some(v) = vlan {
                a.extend([(TUNNEL_TYPE, vec![0, 0, 0, 13]), (TUNNEL_MEDIUM, vec![0, 0, 0, 6]), (TUNNEL_GROUP, v.to_string().into_bytes())]);
            }
            if conf.session_secs > 0 {
                a.push((SESSION_TIMEOUT, conf.session_secs.to_be_bytes().to_vec()));
            }
            a
        };
        let into = |v: Option<u16>| v.map(|v| format!(" → VLAN {v}")).unwrap_or_default();
        let signature = || (MESSAGE_AUTH, vec![0; 16]);
        let Some(e) = q.eap() else {
            let given = hide(secret, &q.auth, q.get(USER_PASSWORD).unwrap_or_default(), true);
            let given = String::from_utf8_lossy(&given).trim_end_matches('\0').to_string();
            if q.number(SERVICE_TYPE) == Some(CALL_CHECK) {
                let found = conf.macs.iter().find(|m| m.mac.to_string().replace(':', "") == user);
                return Some(match found {
                    Some(m) => {
                        self.radius_log(ctx, format!("許可 (MAC アドレス) {station} {}{}", m.note, into(m.vlan)));
                        reply(ACCESS_ACCEPT, [accept(m.vlan, &user), vec![signature()]].concat())
                    }
                    None => {
                        self.radius_log(ctx, format!("拒否 {station}: 登録されていない MAC アドレス"));
                        reply(ACCESS_REJECT, vec![signature()])
                    }
                });
            }
            let found = conf.users.iter().find(|u| u.enabled && u.name == user && u.password == given);
            return Some(match found {
                Some(u) => {
                    self.radius_log(ctx, format!("許可 (Web ログイン) {user} ({station})"));
                    reply(ACCESS_ACCEPT, [accept(u.vlan, &user), vec![signature()]].concat())
                }
                None => {
                    self.radius_log(ctx, format!("拒否 {user} ({station}): ユーザー名かパスワードが違う"));
                    reply(ACCESS_REJECT, vec![(REPLY_MESSAGE, "ユーザー名かパスワードが違います".into()), signature()])
                }
            });
        };
        self.rt.radius.conversations.retain(|_, c| now - c.1 < 60 * SEC);
        let (state, mut talk) = match eap::identity(&e) {
            Some(name) => {
                let random = self.fresh_key();
                (self.rand(), eap::Server::new(&name, &random))
            }
            None => {
                let state = q.number(STATE)?;
                (state, self.rt.radius.conversations.remove(&state)?.0)
            }
        };
        let tls = ctx.tls.clone();
        Some(match talk.input(&e, &tls, &conf) {
            ServerStep::Challenge(p) => {
                self.rt.radius.conversations.insert(state, (talk, now));
                reply(ACCESS_CHALLENGE, [vec![(STATE, state.to_be_bytes().to_vec())], eap_attrs(&p)].concat())
            }
            ServerStep::Accept(p, msk) => {
                let vlan = conf.users.iter().find(|u| u.name == talk.user).and_then(|u| u.vlan);
                self.radius_log(ctx, format!("許可 ({}) {} ({station}){}", if talk.method == EapMethod::Tls { "EAP-TLS" } else { "PEAP" }, talk.user, into(vlan)));
                let r = self.rand().to_be_bytes();
                let keys = vec![mppe(17, &msk[..32], secret, &q.auth, [r[0] | 0x80, r[1]]), mppe(16, &msk[32..], secret, &q.auth, [r[2] | 0x80, r[3] ^ 1])];
                reply(ACCESS_ACCEPT, [accept(vlan, &talk.user), keys, eap_attrs(&p)].concat())
            }
            ServerStep::Reject(p, why) => {
                self.radius_log(ctx, format!("拒否 {} ({station}): {why}", talk.user));
                reply(ACCESS_REJECT, eap_attrs(&p))
            }
        })
    }

    pub fn show_radius(&self, now: SimTime) -> String {
        let mut s = String::new();
        if !self.radius.enabled {
            return "RADIUS サーバは動いていません\n".into();
        }
        let _ = writeln!(s, "ユーザー {} 人 / MAC アドレス {} 件", self.radius.users.len(), self.radius.macs.len());
        let _ = writeln!(s, "利用中:");
        for o in self.rt.radius.online.values() {
            let _ = writeln!(s, "  {:<16} {} {} {} 秒", o.user, o.station, o.at, (now - o.since) / SEC);
        }
        let _ = writeln!(s, "記録 (新しい順):");
        for (t, l) in self.rt.radius.log.iter().rev().take(40) {
            let _ = writeln!(s, "  {} {l}", crate::fmt_time(*t));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_values_and_signatures() {
        // RFC 2865, 7.1: user nemo, password arctangent, secret xyzzy5461
        let auth = [0x0f, 0x40, 0x3f, 0x94, 0x73, 0x97, 0x80, 0x57, 0xbd, 0x83, 0xd5, 0xcb, 0x98, 0xf4, 0x22, 0x7a];
        let mut pass = b"arctangent".to_vec();
        pass.resize(16, 0);
        let h = hide("xyzzy5461", &auth, &pass, false);
        assert_eq!(h, [0x0d, 0xbe, 0x70, 0x8d, 0x93, 0xd4, 0x13, 0xce, 0x31, 0x96, 0xe4, 0x3f, 0x78, 0x2a, 0x0a, 0xee]);
        assert_eq!(hide("xyzzy5461", &auth, &h, true), pass);
        let key = [5; 32];
        let p = Packet { code: 2, id: 1, auth: [0; 16], attrs: vec![mppe(17, &key, "s", &auth, [0x81, 2]), (MESSAGE_AUTH, vec![0; 16])] };
        let d = Packet::decode(&p.reply("s", &auth)).unwrap();
        assert_eq!(mppe_key(&d, 17, "s", &auth), Some(key));
        assert!(d.intact("s", auth) && !d.intact("t", auth));
    }
}
