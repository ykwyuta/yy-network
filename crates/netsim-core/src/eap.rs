//! EAP, the authentication inside 802.1X: PEAP with MS-CHAPv2 (name and
//! password) and EAP-TLS (certificates). The TLS in it is real.

use crate::crypt::sha256;
use crate::tls::LabTls;
use des::cipher::generic_array::GenericArray;
use des::cipher::{BlockEncrypt, KeyInit};
use md4::{Digest, Md4};
use rustls::Connection;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::io::{Read, Write};

const REQUEST: u8 = 1;
const RESPONSE: u8 = 2;
const SUCCESS: u8 = 3;
const FAILURE: u8 = 4;

const IDENTITY: u8 = 1;
const NAK: u8 = 3;
const TLS: u8 = 13;
const PEAP: u8 = 25;
const MSCHAPV2: u8 = 26;
const TLV: u8 = 33;

/// Bytes of TLS in one EAP packet: fits into RADIUS and into 802.11.
const FRAGMENT: usize = 1020;

pub type Msk = [u8; 64];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EapMethod {
    /// PEAP-MSCHAPv2: name and password inside a TLS tunnel.
    #[default]
    Peap,
    /// Certificates on both sides.
    Tls,
}

impl EapMethod {
    pub const ALL: [EapMethod; 2] = [EapMethod::Peap, EapMethod::Tls];
    pub fn name(&self) -> &'static str {
        match self {
            EapMethod::Peap => "PEAP (ユーザー名とパスワード)",
            EapMethod::Tls => "EAP-TLS (証明書)",
        }
    }
    fn code(self) -> u8 {
        match self {
            EapMethod::Peap => PEAP,
            EapMethod::Tls => TLS,
        }
    }
}

fn packet(code: u8, id: u8, body: &[u8]) -> Vec<u8> {
    [&[code, id][..], &(body.len() as u16 + 4).to_be_bytes(), body].concat()
}

pub(crate) fn identity_request(id: u8) -> Vec<u8> {
    packet(REQUEST, id, &[IDENTITY])
}

pub(crate) fn is_identity_request(p: &[u8]) -> bool {
    matches!(p, [REQUEST, _, _, _, IDENTITY, ..])
}

pub(crate) fn failure(id: u8) -> Vec<u8> {
    packet(FAILURE, id, &[])
}

/// The name in an identity response.
pub(crate) fn identity(p: &[u8]) -> Option<String> {
    (p.len() >= 5 && p[0] == RESPONSE && p[4] == IDENTITY).then(|| String::from_utf8_lossy(&p[5..]).into_owned())
}

pub(crate) fn summary(p: &[u8]) -> String {
    let [code, id, _, _, rest @ ..] = p else { return "EAP ?".into() };
    let code = match *code {
        REQUEST => "要求",
        RESPONSE => "応答",
        SUCCESS => return format!("EAP 成功 (id {id})"),
        FAILURE => return format!("EAP 失敗 (id {id})"),
        _ => "?",
    };
    let what = match rest {
        [IDENTITY] => "Identity".into(),
        [IDENTITY, name @ ..] => format!("Identity \"{}\"", String::from_utf8_lossy(name)),
        [NAK, want, ..] => format!("NAK ({} を希望)", if *want == TLS { "EAP-TLS" } else { "PEAP" }),
        [t @ (TLS | PEAP), flags, data @ ..] => {
            let data = if flags & 0x80 != 0 { data.get(4..).unwrap_or_default() } else { data };
            let inside = if flags & 0x20 != 0 { "開始" } else { tls_record(data) };
            format!("{} {inside}{}", if *t == TLS { "EAP-TLS" } else { "PEAP" }, if flags & 0x40 != 0 { " (続きあり)" } else { "" })
        }
        _ => "?".into(),
    };
    format!("EAP {code} {what}")
}

fn tls_record(d: &[u8]) -> &'static str {
    match d {
        [] => "確認",
        [22, 3, _, _, _, 1, ..] => "ClientHello",
        [22, 3, _, _, _, 2, ..] => "ServerHello・証明書",
        [22, 3, _, _, _, 11, ..] => "クライアント証明書",
        [22, 3, _, _, _, 16, ..] => "鍵交換",
        [20, 3, ..] => "暗号化開始",
        [21, 3, ..] => "TLS アラート",
        [23, 3, ..] => "暗号化された認証",
        _ => "証明書の続き",
    }
}

pub(crate) fn describe(p: &[u8]) -> Vec<String> {
    let mut v = vec![format!("EAP {} bytes, id {}", p.len(), p.get(1).copied().unwrap_or(0))];
    if matches!(p.get(4), Some(&TLS | &PEAP)) {
        v.push("AP は中身を読まず、端末と RADIUS サーバの間を中継するだけ".into());
    }
    v
}

// --- MS-CHAPv2 (RFC 2759) ------------------------------------------------------

fn des(key7: &[u8], data: &[u8]) -> [u8; 8] {
    let n = key7.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
    let key: [u8; 8] = std::array::from_fn(|i| ((n >> (49 - 7 * i)) as u8 & 0x7f) << 1);
    let mut block = GenericArray::clone_from_slice(data);
    des::Des::new(&key.into()).encrypt_block(&mut block);
    block.into()
}

/// A hash of a password encrypted with another one (MS-SAMR 2.2.11.1.1).
pub(crate) fn des_hash(data: &[u8; 16], key: &[u8; 16]) -> [u8; 16] {
    [des(&key[..7], &data[..8]), des(&key[7..14], &data[8..])].concat().try_into().unwrap()
}

fn nt_hash(password: &str) -> [u8; 16] {
    Md4::digest(password.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>()).into()
}

fn challenge_hash(peer: &[u8], server: &[u8], user: &str) -> [u8; 8] {
    let user = user.rsplit('\\').next().unwrap_or(user);
    Sha1::digest([peer, server, user.as_bytes()].concat())[..8].try_into().unwrap()
}

fn nt_response(server: &[u8], peer: &[u8], user: &str, password: &str) -> [u8; 24] {
    let c = challenge_hash(peer, server, user);
    let mut k = nt_hash(password).to_vec();
    k.resize(21, 0);
    let out: Vec<u8> = k.chunks(7).flat_map(|k| des(k, &c)).collect();
    out.try_into().unwrap()
}

/// What the server answers to prove that it knows the password as well.
fn authenticator_response(server: &[u8], peer: &[u8], user: &str, password: &str, response: &[u8]) -> String {
    let hash = Md4::digest(nt_hash(password));
    let d = Sha1::digest([&hash, response, b"Magic server to client signing constant"].concat());
    let d = Sha1::digest([&d[..], &challenge_hash(peer, server, user), b"Pad to make it do more than one iteration"].concat());
    format!("S={}", d.iter().map(|b| format!("{b:02X}")).collect::<String>())
}

// --- TLS in EAP ------------------------------------------------------------------

/// The TLS connection with its fragments.
#[derive(Debug)]
struct Tunnel {
    method: u8,
    tls: Connection,
    out: Vec<u8>,
    sent: usize,
    input: Vec<u8>,
}

enum Step {
    /// More fragments are to come, or ours have to be continued.
    Continue,
    Complete,
}

impl Tunnel {
    fn new(method: EapMethod, tls: Connection) -> Self {
        Tunnel { method: method.code(), tls, out: vec![], sent: 0, input: vec![] }
    }

    /// Type data of a packet that arrived.
    fn read(&mut self, d: &[u8]) -> Result<Step, String> {
        let (flags, mut data) = d.split_first().ok_or("空の EAP")?;
        if flags & 0x80 != 0 {
            data = data.get(4..).ok_or("短すぎる EAP")?;
        }
        if data.is_empty() && self.sent < self.out.len() {
            return Ok(Step::Continue);
        }
        self.input.extend(data);
        if flags & 0x40 != 0 {
            return Ok(Step::Continue);
        }
        let input = std::mem::take(&mut self.input);
        let mut rest = &input[..];
        while !rest.is_empty() {
            self.tls.read_tls(&mut rest).map_err(|e| e.to_string())?;
            if let Err(e) = self.tls.process_new_packets() {
                return Err(match e {
                    rustls::Error::InvalidCertificate(_) => "相手の証明書を信頼できない".into(),
                    rustls::Error::AlertReceived(_) => "相手が証明書を拒否した".into(),
                    rustls::Error::NoCertificatesPresented => "証明書が提示されない".into(),
                    e => e.to_string(),
                });
            }
        }
        Ok(Step::Complete)
    }

    /// What was sent through the tunnel.
    fn plain(&mut self) -> Vec<u8> {
        let mut b = vec![0; 4096];
        let n = self.tls.reader().read(&mut b).unwrap_or(0);
        b.truncate(n);
        b
    }

    /// Our next packet.
    fn write(&mut self, code: u8, id: u8, plain: &[u8]) -> Vec<u8> {
        if self.sent == self.out.len() {
            (self.out, self.sent) = (vec![], 0);
            let _ = self.tls.writer().write_all(plain);
            while self.tls.wants_write() && self.tls.write_tls(&mut self.out).is_ok() {}
        }
        let end = (self.sent + FRAGMENT).min(self.out.len());
        let (first, more) = (self.sent == 0, end < self.out.len());
        let mut b = vec![self.method, u8::from(more) << 6 | u8::from(first && more) << 7];
        if first && more {
            b.extend((self.out.len() as u32).to_be_bytes());
        }
        b.extend(&self.out[self.sent..end]);
        self.sent = end;
        packet(code, id, &b)
    }

    fn msk(&self) -> Msk {
        let mut out = [0; 64];
        let label = b"client EAP encryption";
        let _ = match &self.tls {
            Connection::Client(c) => c.export_keying_material(&mut out, label, None).map(|_| ()),
            Connection::Server(c) => c.export_keying_material(&mut out, label, None).map(|_| ()),
        };
        out
    }
}

// --- the station's side -----------------------------------------------------------

/// Who we are.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Login {
    pub method: EapMethod,
    pub user: String,
    pub password: String,
    /// Check that the RADIUS server's certificate comes from our authority.
    pub verify: bool,
}

impl Default for Login {
    fn default() -> Self {
        Login { method: EapMethod::Peap, user: String::new(), password: String::new(), verify: true }
    }
}

#[derive(Debug)]
pub(crate) struct Peer {
    login: Login,
    tunnel: Option<Tunnel>,
    /// The answer expected from the server.
    expect: String,
    pub error: Option<String>,
    last: Option<(u8, Vec<u8>)>,
}

pub(crate) enum PeerStep {
    Reply(Vec<u8>),
    Done(Msk),
    Failed(String),
    Ignore,
}

impl Peer {
    pub fn new(login: Login) -> Self {
        Peer { login, tunnel: None, expect: String::new(), error: None, last: None }
    }

    pub fn input(&mut self, p: &[u8], tls: &LabTls, random: &[u8; 32]) -> PeerStep {
        let [code, id, _, _, rest @ ..] = p else { return PeerStep::Ignore };
        match *code {
            SUCCESS => return match &self.tunnel {
                Some(t) if !t.tls.is_handshaking() && self.error.is_none() => PeerStep::Done(t.msk()),
                _ => PeerStep::Ignore,
            },
            FAILURE => return PeerStep::Failed(self.error.clone().unwrap_or_else(|| "RADIUS サーバが認証を拒否した".into())),
            REQUEST => {}
            _ => return PeerStep::Ignore,
        }
        if let Some((n, reply)) = &self.last {
            if n == id {
                return PeerStep::Reply(reply.clone());
            }
        }
        let reply = match rest {
            [IDENTITY, ..] => {
                *self = Peer::new(self.login.clone());
                packet(RESPONSE, *id, &[&[IDENTITY], self.login.user.as_bytes()].concat())
            }
            [t, data @ ..] if *t == self.login.method.code() => match self.method(*id, data, tls, random) {
                Ok(r) => r,
                Err(e) => {
                    self.error = Some(e);
                    // pass the alert on
                    match &mut self.tunnel {
                        Some(t) => t.write(RESPONSE, *id, &[]),
                        None => return PeerStep::Failed(self.error.clone().unwrap()),
                    }
                }
            },
            [_, ..] => packet(RESPONSE, *id, &[NAK, self.login.method.code()]),
            _ => return PeerStep::Ignore,
        };
        self.last = Some((*id, reply.clone()));
        PeerStep::Reply(reply)
    }

    fn method(&mut self, id: u8, data: &[u8], tls: &LabTls, random: &[u8; 32]) -> Result<Vec<u8>, String> {
        if data.first().is_some_and(|f| f & 0x20 != 0) {
            let cert = (self.login.method == EapMethod::Tls).then_some(self.login.user.as_str());
            self.tunnel = Some(Tunnel::new(self.login.method, tls.eap_client(cert, self.login.verify)?.into()));
            return Ok(self.tunnel.as_mut().unwrap().write(RESPONSE, id, &[]));
        }
        let t = self.tunnel.as_mut().ok_or("TLS が始まっていない")?;
        if let Step::Continue = t.read(data)? {
            return Ok(if t.sent < t.out.len() { t.write(RESPONSE, id, &[]) } else { packet(RESPONSE, id, &[t.method, 0]) });
        }
        let inner = t.plain();
        let answer = if inner.is_empty() { vec![] } else { self.inner(id, &inner, random) };
        Ok(self.tunnel.as_mut().unwrap().write(RESPONSE, id, &answer))
    }

    /// The conversation inside PEAP (without headers, as version 0 has it).
    fn inner(&mut self, id: u8, d: &[u8], random: &[u8; 32]) -> Vec<u8> {
        let l = &self.login;
        match d {
            // result: a complete packet
            [REQUEST, _, _, _, TLV, 0x80, 3, 0, 2, 0, r, ..] => {
                let ok = *r == 1 && self.error.is_none();
                packet(RESPONSE, id, &[TLV, 0x80, 3, 0, 2, 0, if ok { 1 } else { 2 }])
            }
            [IDENTITY, ..] => [&[IDENTITY], l.user.as_bytes()].concat(),
            [MSCHAPV2, 1, n, _, _, 16, rest @ ..] if rest.len() >= 16 => {
                let (server, peer) = (&rest[..16], &sha256(&[b"peer", random])[..16]);
                let r = nt_response(server, peer, &l.user, &l.password);
                self.expect = authenticator_response(server, peer, &l.user, &l.password, &r);
                let len = (54 + l.user.len() as u16).to_be_bytes();
                [&[MSCHAPV2, 2, *n][..], &len, &[49], peer, &[0; 8], &r, &[0], l.user.as_bytes()].concat()
            }
            [MSCHAPV2, 3, _, _, _, text @ ..] => {
                if !text.starts_with(self.expect.as_bytes()) {
                    self.error = Some("RADIUS サーバがパスワードを知らない (偽物の可能性)".into());
                }
                vec![MSCHAPV2, 3]
            }
            [MSCHAPV2, 4, ..] => {
                self.error = Some("ユーザー名かパスワードが違う".into());
                vec![MSCHAPV2, 4]
            }
            _ => vec![NAK, MSCHAPV2],
        }
    }
}

// --- the RADIUS server's side -------------------------------------------------------

/// Who may come in.
pub(crate) trait Accounts {
    /// The password of an enabled user.
    fn password(&self, user: &str) -> Option<String>;
    fn methods(&self) -> Vec<EapMethod>;
    fn trusted(&self) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Inner {
    Handshake,
    Identity,
    Challenge,
    Success,
    Result(bool),
}

#[derive(Debug)]
pub(crate) struct Server {
    /// The name given outside, which anybody can read.
    outer: String,
    pub user: String,
    pub method: EapMethod,
    tunnel: Option<Tunnel>,
    inner: Inner,
    challenge: [u8; 16],
    why: String,
    id: u8,
}

pub(crate) enum ServerStep {
    Challenge(Vec<u8>),
    Accept(Vec<u8>, Msk),
    Reject(Vec<u8>, String),
}

impl Server {
    /// Starts with the identity response.
    pub fn new(identity: &str, random: &[u8; 32]) -> Self {
        Server {
            outer: identity.into(), user: identity.into(), method: EapMethod::Peap, tunnel: None, inner: Inner::Handshake,
            challenge: random[..16].try_into().unwrap(), why: String::new(), id: 0,
        }
    }

    fn start(&mut self, method: EapMethod, tls: &LabTls, accounts: &dyn Accounts) -> Result<Vec<u8>, String> {
        let c = tls.eap_server(accounts.trusted(), method == EapMethod::Tls)?;
        self.method = method;
        self.tunnel = Some(Tunnel::new(method, rustls::ServerConnection::new(c).map_err(|e| e.to_string())?.into()));
        Ok(packet(REQUEST, self.id, &[method.code(), 0x20]))
    }

    pub fn input(&mut self, p: &[u8], tls: &LabTls, accounts: &dyn Accounts) -> ServerStep {
        match self.step(p, tls, accounts) {
            Ok(s) => s,
            Err(why) => ServerStep::Reject(failure(self.id), why),
        }
    }

    fn step(&mut self, p: &[u8], tls: &LabTls, accounts: &dyn Accounts) -> Result<ServerStep, String> {
        let [RESPONSE, id, _, _, rest @ ..] = p else { return Err("EAP 応答ではない".into()) };
        self.id = id.wrapping_add(1);
        let methods = accounts.methods();
        let (t, data) = match rest {
            [IDENTITY, ..] => {
                let first = *methods.first().ok_or("使える EAP 方式がない")?;
                return Ok(ServerStep::Challenge(self.start(first, tls, accounts)?));
            }
            [NAK, want, ..] => {
                let m = methods.into_iter().find(|m| m.code() == *want && *m != self.method).ok_or("端末の EAP 方式がサーバで許可されていない")?;
                return Ok(ServerStep::Challenge(self.start(m, tls, accounts)?));
            }
            [t, data @ ..] if *t == self.method.code() => (self.tunnel.as_mut().ok_or("TLS が始まっていない")?, data),
            _ => return Err("予期しない EAP".into()),
        };
        if t.sent < t.out.len() {
            t.read(data)?;
            return Ok(ServerStep::Challenge(t.write(REQUEST, self.id, &[])));
        }
        if let Step::Continue = t.read(data)? {
            return Ok(ServerStep::Challenge(packet(REQUEST, self.id, &[t.method, 0])));
        }
        let acknowledged = data == [0];
        if t.tls.is_handshaking() || t.tls.wants_write() {
            return Ok(ServerStep::Challenge(t.write(REQUEST, self.id, &[])));
        }
        if self.method == EapMethod::Tls {
            let Connection::Server(c) = &t.tls else { return Err("TLS".into()) };
            let cert = c.peer_certificates().and_then(|c| c.first()).ok_or("証明書が提示されない")?;
            self.user = crate::tls::common_name(cert).ok_or("証明書に名前がない")?;
            if self.user != self.outer {
                return Err(format!("証明書の名前 {} が申告した名前 {} と違う", self.user, self.outer));
            }
            accounts.password(&self.user).ok_or(format!("ユーザー {} は登録されていないか無効", self.user))?;
            return Ok(ServerStep::Accept(packet(SUCCESS, self.id, &[]), t.msk()));
        }
        let plain = t.plain();
        let say = self.inner(&plain, acknowledged, accounts);
        if let Inner::Result(ok) = self.inner {
            if say.is_empty() {
                return if ok {
                    Ok(ServerStep::Accept(packet(SUCCESS, self.id, &[]), self.tunnel.as_ref().unwrap().msk()))
                } else {
                    Err(self.why.clone())
                };
            }
        }
        Ok(ServerStep::Challenge(self.tunnel.as_mut().unwrap().write(REQUEST, self.id, &say)))
    }

    /// Inside PEAP: what to say next. Empty: it is over.
    fn inner(&mut self, d: &[u8], acknowledged: bool, accounts: &dyn Accounts) -> Vec<u8> {
        let (id, challenge) = (self.id, self.challenge);
        let result = |ok: bool| packet(REQUEST, id, &[TLV, 0x80, 3, 0, 2, 0, if ok { 1 } else { 2 }]);
        match (self.inner, d) {
            (Inner::Handshake, _) if acknowledged => {
                self.inner = Inner::Identity;
                vec![IDENTITY]
            }
            (Inner::Identity, [IDENTITY, name @ ..]) => {
                self.user = String::from_utf8_lossy(name).into_owned();
                self.inner = Inner::Challenge;
                [&[MSCHAPV2, 1, id, 0, 30, 16][..], &challenge, b"yy-radius"].concat()
            }
            (Inner::Challenge, [MSCHAPV2, 2, n, _, _, 49, rest @ ..]) if rest.len() >= 49 => {
                let (peer, response) = (&rest[..16], &rest[24..48]);
                match accounts.password(&self.user) {
                    Some(p) if nt_response(&challenge, peer, &self.user, &p) == *response => {
                        self.inner = Inner::Success;
                        let text = format!("{} M=OK", authenticator_response(&challenge, peer, &self.user, &p, response));
                        [&[MSCHAPV2, 3, *n][..], &(text.len() as u16 + 4).to_be_bytes(), text.as_bytes()].concat()
                    }
                    p => {
                        self.why = if p.is_none() { format!("ユーザー {} は登録されていないか無効", self.user) } else { format!("ユーザー {} のパスワードが違う", self.user) };
                        self.inner = Inner::Success;
                        let text = b"E=691 R=0 V=3 M=Authentication failed";
                        [&[MSCHAPV2, 4, *n][..], &(text.len() as u16 + 4).to_be_bytes(), text].concat()
                    }
                }
            }
            (Inner::Success, [MSCHAPV2, op, ..]) => {
                let ok = *op == 3 && self.why.is_empty();
                self.inner = Inner::Result(ok);
                result(ok)
            }
            (Inner::Result(ok), [RESPONSE, _, _, _, TLV, 0x80, 3, 0, 2, 0, r, ..]) => {
                if ok && *r != 1 {
                    self.why = "端末がサーバを拒否した".into();
                }
                self.inner = Inner::Result(ok && *r == 1);
                vec![]
            }
            _ => {
                self.why = "端末が認証をやめた".into();
                self.inner = Inner::Result(false);
                vec![]
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mschapv2_vector() {
        // RFC 2759, 9.2
        let hex = |s: &str| -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect() };
        let (server, peer) = (hex("5B5D7C7D7B3F2F3E3C2C602132262628"), hex("21402324255E262A28295F2B3A337C7E"));
        let r = nt_response(&server, &peer, "User", "clientPass");
        assert_eq!(r[..], hex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"));
        assert_eq!(authenticator_response(&server, &peer, "User", "clientPass", &r), "S=407A5589115FD0D6209F510FE9C04566932CDA56");
    }

    struct Book(Vec<EapMethod>, bool);
    impl Accounts for Book {
        fn password(&self, user: &str) -> Option<String> {
            (user == "tanaka").then(|| "himitsu".into())
        }
        fn methods(&self) -> Vec<EapMethod> {
            self.0.clone()
        }
        fn trusted(&self) -> bool {
            self.1
        }
    }

    /// Both sides in turn; the keys or the reasons for failing.
    fn talk(login: Login, book: Book) -> Result<(Msk, Msk, String), (String, String)> {
        let tls = LabTls::default();
        let mut peer = Peer::new(login);
        let mut next = identity_request(1);
        let mut server: Option<Server> = None;
        let mut done = Err(String::new());
        for _ in 0..40 {
            let r = match peer.input(&next, &tls, &[9; 32]) {
                PeerStep::Reply(r) => r,
                PeerStep::Done(k) => return Ok((k, done.unwrap(), server.unwrap().user)),
                PeerStep::Failed(e) => return Err((e, done.unwrap_err())),
                PeerStep::Ignore => panic!("ignored: {}", summary(&next)),
            };
            let s = server.get_or_insert_with(|| Server::new(&identity(&r).unwrap(), &[7; 32]));
            next = match s.input(&r, &tls, &book) {
                ServerStep::Challenge(p) => p,
                ServerStep::Accept(p, k) => {
                    done = Ok(k);
                    p
                }
                ServerStep::Reject(p, why) => {
                    done = Err(why);
                    p
                }
            };
        }
        panic!("no end")
    }

    #[test]
    fn peap_and_tls_agree_on_a_key() {
        let both = || vec![EapMethod::Peap, EapMethod::Tls];
        let login = |method, user: &str, password: &str, verify| Login { method, user: user.into(), password: password.into(), verify };
        for m in EapMethod::ALL {
            let (a, b, user) = talk(login(m, "tanaka", "himitsu", true), Book(both(), true)).unwrap();
            assert!(a == b && a != [0; 64] && user == "tanaka", "{m:?}");
        }
        let e = talk(login(EapMethod::Peap, "tanaka", "wrong", true), Book(both(), true)).unwrap_err();
        assert!(e.0.contains("パスワードが違う") && e.1.contains("パスワードが違う"), "{e:?}");
        for m in EapMethod::ALL {
            let e = talk(login(m, "suzuki", "himitsu", true), Book(both(), true)).unwrap_err();
            assert!(e.1.contains("登録されていない"), "{e:?}");
            // a server with a certificate of its own making
            let e = talk(login(m, "tanaka", "himitsu", true), Book(both(), false)).unwrap_err();
            assert!(e.0.contains("証明書を信頼できない"), "{e:?}");
            talk(login(m, "tanaka", "himitsu", false), Book(both(), false)).unwrap();
        }
        let e = talk(login(EapMethod::Tls, "tanaka", "", true), Book(vec![EapMethod::Peap], true)).unwrap_err();
        assert!(e.1.contains("許可されていない"), "{e:?}");
    }
}
