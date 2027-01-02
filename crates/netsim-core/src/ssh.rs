//! SSH-2 (RFC 4251–4254): remote shells and single commands. Curve25519 with
//! Ed25519 host keys, AES-128-CTR, HMAC-SHA-256; logins with passwords or
//! Ed25519 keys; fresh session keys whenever a side wants them.

use crate::apps::{AppAction, CliState};
use crate::crypt::{dh, hmac_sha256, public_key, sha256, Key};
use crate::decode::Rd;
use crate::desk::{Desk, Role, Verdict};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::tcp::ConnKey;
use crate::sftp::Goal;
use crate::terminal::CommandSink;
use aes::cipher::{BlockEncrypt, KeyInit};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

pub const SSH_PORT: u16 = 22;
const VERSION: &str = "SSH-2.0-yy-network";
const WINDOW: u32 = 1 << 30;
const CHUNK: usize = 16000;

const DISCONNECT: u8 = 1;
const SERVICE: u8 = 5;
const KEXINIT: u8 = 20;
const NEWKEYS: u8 = 21;
const ECDH_INIT: u8 = 30;
const ECDH_REPLY: u8 = 31;
const AUTH: u8 = 50;
const AUTH_FAIL: u8 = 51;
const AUTH_OK: u8 = 52;
const OPEN: u8 = 90;
const OPENED: u8 = 91;
const ADJUST: u8 = 93;
const DATA: u8 = 94;
const EOF: u8 = 96;
const CLOSE: u8 = 97;
const REQUEST: u8 = 98;
const SUCCESS: u8 = 99;
/// Bytes after which we ask for new keys.
const REKEY: u64 = 1 << 28;
const KEY_FILE: &str = ".ssh/id_ed25519";

struct Cipher {
    aes: aes::Aes128,
    counter: u128,
    left: Vec<u8>,
    mac: Key,
}

impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cipher")
    }
}

impl Cipher {
    fn apply(&mut self, b: &mut [u8]) {
        for x in b {
            if self.left.is_empty() {
                let mut block = self.counter.to_be_bytes().into();
                self.aes.encrypt_block(&mut block);
                self.counter = self.counter.wrapping_add(1);
                self.left = block.iter().rev().copied().collect();
            }
            *x ^= self.left.pop().unwrap();
        }
    }
}

/// The encrypted packets, the same for both sides.
#[derive(Debug, Default)]
struct Transport {
    server: bool,
    versions: [String; 2],
    inits: [Vec<u8>; 2],
    secret: Key,
    public: Key,
    session: Option<Key>,
    /// Keys agreed on, waiting for NEWKEYS.
    next: Option<Cipher>,
    newkeys: Option<Cipher>,
    input: Option<Cipher>,
    output: Option<Cipher>,
    seq_in: u32,
    seq_out: u32,
    /// Plain first block of a packet whose rest has not come yet.
    head: Option<Vec<u8>>,
    out: Vec<u8>,
    /// An exchange is going on: everything else waits.
    busy: bool,
    held: Vec<Vec<u8>>,
    random: Key,
    bytes: u64,
}

pub(crate) fn text(b: &mut Vec<u8>, s: &[u8]) {
    b.extend((s.len() as u32).to_be_bytes());
    b.extend(s);
}

pub(crate) fn string<'a>(r: &mut Rd<'a>) -> Option<&'a [u8]> {
    let n = r.u32()? as usize;
    r.take(n)
}

pub(crate) fn word(r: &mut Rd) -> Option<String> {
    Some(String::from_utf8_lossy(string(r)?).into_owned())
}

fn mpint(k: &Key) -> Vec<u8> {
    let skip = k.iter().take_while(|b| **b == 0).count();
    let mut v = if k.get(skip).is_some_and(|b| *b >= 128) { vec![0] } else { vec![] };
    v.extend(&k[skip..]);
    let mut b = vec![];
    text(&mut b, &v);
    b
}

fn host_blob(k: &VerifyingKey) -> Vec<u8> {
    let mut b = vec![];
    text(&mut b, b"ssh-ed25519");
    text(&mut b, k.as_bytes());
    b
}

impl Transport {
    fn new(server: bool, secret: Key, cookie: &Key) -> Transport {
        let mut t = Transport { server, random: sha256(&[&secret, cookie]), ..Default::default() };
        t.versions[usize::from(server)] = VERSION.into();
        t.out.extend(format!("{VERSION}\r\n").as_bytes());
        t.exchange();
        t
    }

    /// Ask for new keys.
    fn exchange(&mut self) {
        self.random = sha256(&[b"next", &self.random]);
        self.secret = sha256(&[b"secret", &self.random]);
        self.public = public_key(&self.secret);
        let mut init = vec![KEXINIT];
        init.extend(&sha256(&[b"cookie", &self.random])[..16]);
        for l in ["curve25519-sha256,curve25519-sha256@libssh.org", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""] {
            text(&mut init, l.as_bytes());
        }
        init.extend([0; 5]);
        self.send(&init);
        self.inits[usize::from(self.server)] = init;
        (self.busy, self.bytes) = (true, 0);
    }

    fn send(&mut self, payload: &[u8]) {
        if self.busy && payload[0] >= AUTH {
            self.held.push(payload.to_vec());
            return;
        }
        self.bytes += payload.len() as u64;
        let block = if self.output.is_some() { 16 } else { 8 };
        let pad = (block - (payload.len() + 5) % block) % block;
        let pad = if pad < 4 { pad + block } else { pad };
        let mut p = ((payload.len() + pad + 1) as u32).to_be_bytes().to_vec();
        p.push(pad as u8);
        p.extend(payload);
        p.resize(p.len() + pad, 0);
        if let Some(c) = &mut self.output {
            let mac = hmac_sha256(&c.mac, &[&self.seq_out.to_be_bytes(), &p]);
            c.apply(&mut p);
            p.extend(mac);
        }
        self.seq_out = self.seq_out.wrapping_add(1);
        self.out.extend(p);
        if self.bytes > REKEY && !self.busy {
            self.exchange();
        }
    }

    /// The next packet of the other side.
    fn receive(&mut self, rx: &mut Vec<u8>) -> Result<Option<Vec<u8>>, &'static str> {
        let peer = usize::from(!self.server);
        if self.versions[peer].is_empty() {
            let Some(n) = rx.iter().position(|b| *b == b'\n') else { return Ok(None) };
            let line: Vec<u8> = rx.drain(..=n).collect();
            let line = String::from_utf8_lossy(&line).trim_end().to_string();
            if !line.starts_with("SSH-2.0-") {
                return Err("SSH ではない相手");
            }
            self.versions[peer] = line;
        }
        let first = if self.input.is_some() { 16 } else { 4 };
        if self.head.is_none() {
            if rx.len() < first {
                return Ok(None);
            }
            let mut h: Vec<u8> = rx.drain(..first).collect();
            if let Some(c) = &mut self.input {
                c.apply(&mut h);
            }
            self.head = Some(h);
        }
        let n = u32::from_be_bytes(self.head.as_ref().unwrap()[..4].try_into().unwrap()) as usize;
        if !(2..=40_000).contains(&n) {
            return Err("壊れたパケット");
        }
        let mac = if self.input.is_some() { 32 } else { 0 };
        let rest = (n + 4).checked_sub(first).ok_or("壊れたパケット")?;
        if rx.len() < rest + mac {
            return Ok(None);
        }
        let mut p = self.head.take().unwrap();
        let mut more: Vec<u8> = rx.drain(..rest).collect();
        if let Some(c) = &mut self.input {
            c.apply(&mut more);
        }
        p.extend(more);
        if let Some(c) = &self.input {
            let given: Vec<u8> = rx.drain(..32).collect();
            if given != hmac_sha256(&c.mac, &[&self.seq_in.to_be_bytes(), &p]) {
                return Err("改ざんされたパケット");
            }
        }
        self.seq_in = self.seq_in.wrapping_add(1);
        let pad = p[4] as usize;
        let payload = p.get(5..p.len().saturating_sub(pad)).ok_or("壊れたパケット")?.to_vec();
        match payload.first() {
            Some(&KEXINIT) => {
                let mut r = Rd(&payload[17.min(payload.len())..]);
                for want in ["curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none"] {
                    if !word(&mut r).is_some_and(|l| l.split(',').any(|x| x.split('@').next() == Some(want))) {
                        return Err("共通の暗号方式がない");
                    }
                }
                if !self.busy {
                    self.exchange();
                }
                self.inits[peer] = payload.clone();
            }
            Some(&NEWKEYS) => {
                self.input = Some(self.next.take().ok_or("順序が違う")?);
            }
            _ => {}
        }
        Ok(Some(payload))
    }

    /// Both secrets are known: make the keys. Returns the exchange hash.
    fn agree(&mut self, host: &[u8], client: &[u8], server: &[u8]) -> Option<Key> {
        let shared = dh(&self.secret, if self.server { client } else { server })?;
        let k = mpint(&shared);
        let mut b = vec![];
        for s in [self.versions[0].as_bytes(), self.versions[1].as_bytes(), &self.inits[0], &self.inits[1], host, client, server] {
            text(&mut b, s);
        }
        b.extend(&k);
        let h = sha256(&[&b]);
        let session = *self.session.get_or_insert(h);
        let make = |iv: u8, key: u8, mac: u8| {
            let part = |x: u8| sha256(&[&k, &h, &[x], &session]);
            Cipher { aes: aes::Aes128::new(part(key)[..16].into()), counter: u128::from_be_bytes(part(iv)[..16].try_into().unwrap()), left: vec![], mac: part(mac) }
        };
        let (to_server, to_client) = (make(b'A', b'C', b'E'), make(b'B', b'D', b'F'));
        let (input, output) = if self.server { (to_server, to_client) } else { (to_client, to_server) };
        self.next = Some(input);
        self.newkeys = Some(output);
        Some(h)
    }

    /// NEWKEYS goes out in the old way, everything after it in the new one.
    fn change(&mut self) {
        self.send(&[NEWKEYS]);
        self.output = self.newkeys.take();
        self.busy = false;
        for p in std::mem::take(&mut self.held) {
            self.send(&p);
        }
    }
}

/// The one channel of a connection.
#[derive(Debug, Default)]
struct Channel {
    peer: u32,
    window: u32,
    queue: Vec<u8>,
    /// Exit code once everything was said.
    end: Option<u32>,
    closed: bool,
}

impl Channel {
    fn flush(&mut self, t: &mut Transport) {
        while !self.queue.is_empty() && self.window > 0 {
            let n = self.queue.len().min(CHUNK).min(self.window as usize);
            let part: Vec<u8> = self.queue.drain(..n).collect();
            self.window -= n as u32;
            let mut b = vec![DATA];
            b.extend(self.peer.to_be_bytes());
            text(&mut b, &part);
            t.send(&b);
        }
        if let Some(code) = self.end.filter(|_| self.queue.is_empty() && !self.closed) {
            self.closed = true;
            let id = self.peer.to_be_bytes();
            let mut b = [&[REQUEST][..], &id].concat();
            text(&mut b, b"exit-status");
            b.push(0);
            b.extend(code.to_be_bytes());
            t.send(&b);
            t.send(&[&[EOF][..], &id].concat());
            t.send(&[&[CLOSE][..], &id].concat());
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Server {
    name: String,
    t: Transport,
    user: Option<String>,
    asking: Option<String>,
    channel: Option<Channel>,
    shell: Option<CliState>,
    files: Option<crate::sftp::Server>,
    tries: u8,
}

#[derive(Debug)]
pub(crate) struct Client {
    t: Transport,
    user: String,
    password: String,
    /// Our key, tried before the password.
    key: Option<SigningKey>,
    command: String,
    files: Option<crate::sftp::Client>,
    /// A file that came.
    got: Option<(String, Vec<u8>)>,
    channel: Channel,
    text: Vec<u8>,
    pub finished: bool,
}

impl Server {
    pub fn new(name: &str) -> Server {
        Server { name: name.into(), ..Default::default() }
    }
    fn refuse(&mut self) {
        let mut b = vec![AUTH_FAIL];
        text(&mut b, b"publickey,password");
        b.push(0);
        self.t.send(&b);
    }
    /// Something a command wrote.
    pub fn say(&mut self, s: &str) -> Vec<u8> {
        if let Some(c) = &mut self.channel {
            c.queue.extend(s.as_bytes());
            c.flush(&mut self.t);
        }
        std::mem::take(&mut self.t.out)
    }
    /// A command that took its time is over.
    pub fn command_done(&mut self) -> Vec<u8> {
        match &mut self.shell {
            Some(s) if s.busy => {
                s.busy = false;
                let p = format!("{}> ", self.name);
                self.say(&p)
            }
            Some(_) => vec![],
            None => {
                if let Some(c) = &mut self.channel {
                    c.end = Some(0);
                }
                self.say("")
            }
        }
    }
}

impl Client {
    pub fn output(&self) -> String {
        let s = String::from_utf8_lossy(&self.text).replace('\r', "");
        if s.is_empty() || s.ends_with('\n') { s } else { s + "\n" }
    }
}

impl IpNode {
    fn host_key(&self) -> SigningKey {
        let mac = self.ifaces.first().map_or([0; 6], |i| i.mac.0);
        SigningKey::from_bytes(&sha256(&[b"ssh host key", &mac]))
    }

    /// The way `ssh-keygen -l` shows it.
    pub fn ssh_fingerprint(&self) -> String {
        fingerprint(&host_blob(&self.host_key().verifying_key()))
    }

    pub(crate) fn ssh_open(&mut self, _: &mut Ctx, _: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let (secret, cookie) = (self.fresh_key(), self.fresh_key());
        let t = match &mut d.role {
            Role::Ssh(s) => {
                s.t = Transport::new(true, secret, &cookie);
                &mut s.t
            }
            Role::SshClient(c) => {
                c.t = Transport::new(false, secret, &cookie);
                &mut c.t
            }
            _ => return vec![],
        };
        vec![AppAction::Write(std::mem::take(&mut t.out))]
    }

    pub(crate) fn ssh_serve(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        while let Role::Ssh(s) = &mut d.role {
            if s.asking.is_some() {
                break;
            }
            let p = match s.t.receive(&mut d.rx) {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(e) => {
                    ctx.log(Layer::App, format!("SSH: {} からの接続を切断: {e}", key.2));
                    out.push(AppAction::Close);
                    break;
                }
            };
            let Some(more) = self.ssh_packet(ctx, key, d, &p) else {
                out.push(AppAction::Close);
                break;
            };
            out.extend(more);
        }
        if let Role::Ssh(s) = &mut d.role {
            out.insert(0, AppAction::Write(std::mem::take(&mut s.t.out)));
        }
        out
    }

    fn ssh_packet(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk, p: &[u8]) -> Option<Vec<AppAction>> {
        let host = self.host_key();
        let Role::Ssh(s) = &mut d.role else { return None };
        let mut r = Rd(&p[1..]);
        match p[0] {
            ECDH_INIT => {
                let q = string(&mut r)?;
                let (blob, public) = (host_blob(&host.verifying_key()), s.t.public);
                let h = s.t.agree(&blob, q, &public)?;
                let mut sig = vec![];
                text(&mut sig, b"ssh-ed25519");
                text(&mut sig, &host.sign(&h).to_bytes());
                let mut b = vec![ECDH_REPLY];
                [&blob[..], &public, &sig].iter().for_each(|x| text(&mut b, x));
                s.t.send(&b);
                s.t.change();
            }
            SERVICE => {
                let mut b = vec![SERVICE + 1];
                text(&mut b, string(&mut r)?);
                s.t.send(&b);
            }
            AUTH => {
                let (user, _, method) = (word(&mut r)?, word(&mut r)?, word(&mut r)?);
                if method == "password" {
                    r.u8()?;
                    let password = word(&mut r)?;
                    s.asking = Some(user.clone());
                    if let Some(v) = self.verify(ctx, key, &user, &password) {
                        return Some(self.ssh_login(ctx, key, d, v));
                    }
                } else if method == "publickey" {
                    let signed = r.u8()? != 0;
                    let (kind, blob) = (word(&mut r)?, string(&mut r)?.to_vec());
                    let body = &p[..p.len() - r.0.len()];
                    let known = kind == "ssh-ed25519" && self.ssh_key_known(&user, &blob);
                    let good = known && signed && {
                        let mut sig = Rd(string(&mut r)?);
                        string(&mut sig)?;
                        let mut b = vec![];
                        text(&mut b, &s.t.session?);
                        b.extend(body);
                        let (k, sig) = (blob.get(blob.len().checked_sub(32)?..)?.try_into().ok()?, Signature::from_slice(string(&mut sig)?).ok()?);
                        VerifyingKey::from_bytes(k).is_ok_and(|k| k.verify(&b, &sig).is_ok())
                    };
                    if good {
                        ctx.notice(6, "SSH", format!("{user} が {} から公開鍵でログイン", key.2));
                        s.user = Some(user);
                        s.t.send(&[AUTH_OK]);
                    } else if known && !signed {
                        let mut b = vec![60];
                        text(&mut b, kind.as_bytes());
                        text(&mut b, &blob);
                        s.t.send(&b);
                    } else {
                        s.refuse();
                    }
                } else {
                    s.refuse();
                }
            }
            // (nothing else before the login)
            80.. if s.user.is_none() => return None,
            80 => {
                string(&mut r)?;
                if r.u8()? != 0 {
                    s.t.send(&[82]);
                }
            }
            OPEN => {
                let (kind, peer, window) = (word(&mut r)?, r.u32()?, r.u32()?);
                if kind != "session" || s.channel.is_some() {
                    let mut b = [&[92][..], &peer.to_be_bytes(), &1u32.to_be_bytes()].concat();
                    text(&mut b, b"only one session");
                    text(&mut b, b"");
                    s.t.send(&b);
                    return Some(vec![]);
                }
                s.channel = Some(Channel { peer, window, ..Default::default() });
                s.t.send(&[&[OPENED][..], &peer.to_be_bytes(), &0u32.to_be_bytes(), &WINDOW.to_be_bytes(), &32768u32.to_be_bytes()].concat());
            }
            ADJUST => {
                r.u32()?;
                let n = r.u32()?;
                let c = s.channel.as_mut()?;
                c.window = c.window.saturating_add(n);
                c.flush(&mut s.t);
            }
            REQUEST => {
                r.u32()?;
                let (kind, reply) = (word(&mut r)?, r.u8()? != 0);
                let peer = s.channel.as_ref()?.peer;
                let sftp = kind == "subsystem" && word(&mut Rd(r.0)).as_deref() == Some("sftp");
                let good = sftp || matches!(kind.as_str(), "pty-req" | "env" | "shell" | "exec" | "window-change");
                if reply {
                    s.t.send(&[&[if good { SUCCESS } else { SUCCESS + 1 }][..], &peer.to_be_bytes()].concat());
                }
                match kind.as_str() {
                    "subsystem" if sftp => s.files = Some(Default::default()),
                    "shell" => {
                        s.shell = Some(CliState::default());
                        let hello = format!("*** yy-network 仮想デバイス {0} ***\r\n'help' でコマンド一覧を表示します。\r\n\r\n{0}> ", ctx.dev_name);
                        s.channel.as_mut()?.queue.extend(hello.as_bytes());
                    }
                    "exec" => {
                        let line = word(&mut r)?;
                        ctx.log(Layer::App, format!("SSH: {} がコマンドを実行: {line}", s.user.as_deref().unwrap_or("?")));
                        let (text, _, busy) = self.cli_exec(ctx, key, &line);
                        let Role::Ssh(s) = &mut d.role else { return None };
                        let c = s.channel.as_mut()?;
                        c.queue.extend(text.as_bytes());
                        if !busy {
                            c.end = Some(0);
                        }
                    }
                    _ => {}
                }
                let Role::Ssh(s) = &mut d.role else { return None };
                s.channel.as_mut()?.flush(&mut s.t);
            }
            DATA => {
                r.u32()?;
                let data = string(&mut r)?;
                if let Some(f) = &mut s.files {
                    let (answer, log) = f.feed(data, &mut self.linux.files);
                    for l in log {
                        ctx.log(Layer::App, format!("SFTP: {} が {l}", s.user.as_deref().unwrap_or("?")));
                    }
                    let c = s.channel.as_mut()?;
                    c.queue.extend(answer);
                    c.flush(&mut s.t);
                    return Some(vec![]);
                }
                let Some(cli) = &mut s.shell else { return Some(vec![]) };
                let (echo, lines) = cli.feed(data);
                s.channel.as_mut()?.queue.extend(echo);
                for line in lines {
                    let Role::Ssh(s) = &mut d.role else { return None };
                    if s.shell.as_ref().is_some_and(|c| c.busy) {
                        continue;
                    }
                    ctx.log(Layer::App, format!("SSHコマンド: {line}"));
                    let (out, close, busy) = self.cli_exec(ctx, key, &line);
                    let Role::Ssh(s) = &mut d.role else { return None };
                    let c = s.channel.as_mut()?;
                    c.queue.extend(out.replace('\n', "\r\n").as_bytes());
                    if close {
                        c.end = Some(0);
                        break;
                    }
                    if busy {
                        s.shell.as_mut()?.busy = true;
                    } else {
                        c.queue.extend(format!("{}> ", ctx.dev_name).as_bytes());
                    }
                }
                let Role::Ssh(s) = &mut d.role else { return None };
                s.channel.as_mut()?.flush(&mut s.t);
            }
            // (sftp is over when the client says so)
            EOF if s.files.is_some() => {
                let c = s.channel.as_mut()?;
                c.end = Some(0);
                c.flush(&mut s.t);
            }
            CLOSE => {
                let c = s.channel.as_mut()?;
                if !c.closed {
                    c.end = Some(0);
                    c.queue.clear();
                    c.flush(&mut s.t);
                }
                return Some(vec![AppAction::Close]);
            }
            DISCONNECT => return None,
            _ => {}
        }
        Some(vec![])
    }

    pub(crate) fn ssh_login(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk, v: Verdict) -> Vec<AppAction> {
        let Role::Ssh(s) = &mut d.role else { return vec![] };
        let Some(user) = s.asking.take() else { return vec![] };
        match v {
            Ok(_) => {
                ctx.notice(6, "SSH", format!("{user} が {} からログイン", key.2));
                s.user = Some(user);
                s.t.send(&[AUTH_OK]);
            }
            Err(e) => {
                ctx.notice(4, "SSH", format!("{} からの {user} のログイン失敗: {e}", key.2));
                s.tries += 1;
                s.refuse();
                if s.tries >= 3 {
                    return vec![AppAction::Write(std::mem::take(&mut s.t.out)), AppAction::Close];
                }
            }
        }
        // (what came in the meantime)
        self.ssh_serve(ctx, key, d)
    }

    pub(crate) fn ssh_client(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let mut problem = None;
        loop {
            let Role::SshClient(c) = &mut d.role else { return vec![] };
            let p = match c.t.receive(&mut d.rx) {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(e) => {
                    problem = Some(e.to_string());
                    break;
                }
            };
            match self.ssh_answer(ctx, key, c, &p) {
                Some(Ok(())) => {}
                Some(Err(e)) => problem = Some(e),
                None => problem = Some("壊れた応答".into()),
            }
            if problem.is_some() {
                break;
            }
        }
        let Role::SshClient(c) = &mut d.role else { return vec![] };
        let mut out = vec![AppAction::Write(std::mem::take(&mut c.t.out))];
        let text = match problem {
            Some(e) => format!("{}ssh: {e}", c.output()),
            None if c.finished => c.output(),
            None => return out,
        };
        out.push(AppAction::Close);
        if let Some((name, data)) = c.got.take() {
            self.linux.files.insert(name, crate::blob::pack(&data));
        }
        self.desk_finish(ctx, d, text);
        out
    }

    fn ssh_answer(&mut self, ctx: &mut Ctx, key: ConnKey, c: &mut Client, p: &[u8]) -> Option<Result<(), String>> {
        let mut r = Rd(&p[1..]);
        match p[0] {
            KEXINIT => {
                let mut b = vec![ECDH_INIT];
                text(&mut b, &c.t.public);
                c.t.send(&b);
            }
            ECDH_REPLY => {
                let (blob, q, mut sig) = (string(&mut r)?, string(&mut r)?, Rd(string(&mut r)?));
                let public = c.t.public;
                let h = c.t.agree(blob, &public, q)?;
                let host: Key = blob.get(blob.len().checked_sub(32)?..)?.try_into().ok()?;
                string(&mut sig)?;
                let sig = Signature::from_slice(string(&mut sig)?).ok()?;
                if !VerifyingKey::from_bytes(&host).is_ok_and(|k| k.verify(&h, &sig).is_ok()) {
                    return Some(Err("サーバの署名が正しくありません".into()));
                }
                match self.rt.desk.ssh_known.get(&key.2) {
                    Some(k) if *k != host => {
                        ctx.notice(3, "SSH", format!("{} のホスト鍵が前と違う: なりすましの疑い", key.2));
                        return Some(Err(format!("★警告: {} のホスト鍵が前回と違います (機器の交換か、なりすまし)。接続を中止しました\n新しい鍵: {}", key.2, fingerprint(blob))));
                    }
                    Some(_) => {}
                    None => {
                        c.text.extend(format!("ホスト鍵を記録: {} {}\n", key.2, fingerprint(blob)).as_bytes());
                        self.rt.desk.ssh_known.insert(key.2, host);
                    }
                }
                let first = c.t.output.is_none();
                c.t.change();
                if !first {
                    return Some(Ok(()));
                }
                let mut b = vec![SERVICE];
                text(&mut b, b"ssh-userauth");
                c.t.send(&b);
            }
            6 if c.key.is_some() => {
                let k = c.key.as_ref()?;
                let blob = host_blob(&k.verifying_key());
                let mut b = vec![AUTH];
                [c.user.as_bytes(), b"ssh-connection", b"publickey"].iter().for_each(|x| text(&mut b, x));
                b.push(1);
                text(&mut b, b"ssh-ed25519");
                text(&mut b, &blob);
                let mut signed = vec![];
                text(&mut signed, &c.t.session?);
                signed.extend(&b);
                let mut sig = vec![];
                text(&mut sig, b"ssh-ed25519");
                text(&mut sig, &k.sign(&signed).to_bytes());
                text(&mut b, &sig);
                c.t.send(&b);
            }
            // (the key did not help: now the password)
            AUTH_FAIL if c.key.take().is_some() => return self.ssh_answer(ctx, key, c, &[6]),
            6 => {
                let mut b = vec![AUTH];
                [c.user.as_bytes(), b"ssh-connection", b"password"].iter().for_each(|x| text(&mut b, x));
                b.push(0);
                text(&mut b, c.password.as_bytes());
                c.t.send(&b);
            }
            AUTH_FAIL => return Some(Err(format!("{}@{}: ユーザー名かパスワードが違います (Permission denied)", c.user, key.2))),
            AUTH_OK => {
                let mut b = vec![OPEN];
                text(&mut b, b"session");
                b.extend([0u32.to_be_bytes(), WINDOW.to_be_bytes(), 32768u32.to_be_bytes()].concat());
                c.t.send(&b);
            }
            OPENED => {
                r.u32()?;
                c.channel.peer = r.u32()?;
                c.channel.window = r.u32()?;
                let mut b = [&[REQUEST][..], &c.channel.peer.to_be_bytes()].concat();
                text(&mut b, if c.files.is_some() { b"subsystem" } else { b"exec" });
                b.push(1);
                text(&mut b, if c.files.is_some() { b"sftp" } else { c.command.as_bytes() });
                c.t.send(&b);
                if c.files.is_some() {
                    c.channel.queue = crate::sftp::Client::start();
                    c.channel.flush(&mut c.t);
                }
            }
            DATA => {
                r.u32()?;
                let data = string(&mut r)?;
                let Some(f) = &mut c.files else {
                    c.text.extend(data);
                    return Some(Ok(()));
                };
                match f.feed(data) {
                    Some(crate::sftp::Step::Send(b)) => c.channel.queue.extend(b),
                    Some(crate::sftp::Step::Done(t, got)) => {
                        c.text.extend(t.as_bytes());
                        (c.got, c.finished) = (got, true);
                    }
                    None => {}
                }
                c.channel.flush(&mut c.t);
            }
            ADJUST => {
                r.u32()?;
                c.channel.window = c.channel.window.saturating_add(r.u32()?);
                c.channel.flush(&mut c.t);
            }
            CLOSE => {
                c.t.send(&[&[CLOSE][..], &c.channel.peer.to_be_bytes()].concat());
                c.finished = true;
            }
            DISCONNECT => return Some(Err("相手が切断しました".into())),
            _ => {}
        }
        Some(Ok(()))
    }

    fn ssh_start(&mut self, ctx: &mut Ctx, sink: CommandSink, target: &str, command: &str, goal: Option<Goal>) -> (String, bool) {
        let (login, host) = target.rsplit_once('@').unwrap_or(("", target));
        let (mine, mut password) = self.who();
        let mut key = self.linux.files.get(KEY_FILE).and_then(|t| private_key(t));
        let user = match login.split_once(':') {
            Some((u, p)) => {
                (password, key) = (p.into(), None);
                u.to_string()
            }
            None if login.is_empty() => mine,
            None => login.into(),
        };
        let c = Client { t: Transport::default(), user, password, key, command: command.into(), files: goal.map(crate::sftp::Client::new), got: None, channel: Channel::default(), text: vec![], finished: false };
        (self.desk_connect(ctx, host, SSH_PORT, Role::SshClient(Box::new(c)), Some(sink)), true)
    }

    /// Is this key in the user's list?
    fn ssh_key_known(&self, user: &str, blob: &[u8]) -> bool {
        let list = self.linux.files.get(&authorized(user)).map_or("", String::as_str);
        let wanted = crate::mail::base64(blob);
        let locked = self.office.accounts.iter().any(|a| a.name.eq_ignore_ascii_case(user) && a.disabled);
        !locked && list.lines().any(|l| !l.starts_with('#') && l.split_whitespace().any(|w| w == wanted))
    }

    pub(crate) fn ssh_command(&mut self, ctx: &mut Ctx, sink: CommandSink, words: &[&str]) -> Option<(String, bool)> {
        Some(match words {
            ["ssh-keygen"] => {
                if let Some(k) = self.linux.files.get(KEY_FILE).and_then(|t| private_key(t)) {
                    return Some((format!("鍵はもうあります: {}\n作り直すには rm {KEY_FILE} をしてからもう一度", fingerprint(&host_blob(&k.verifying_key()))), false));
                }
                let k = SigningKey::from_bytes(&self.fresh_key());
                let (user, blob) = (self.who().0, host_blob(&k.verifying_key()));
                let public = format!("ssh-ed25519 {} {}@{}\n", crate::mail::base64(&blob), if user.is_empty() { "user" } else { &user }, ctx.dev_name.replace(' ', "-"));
                self.linux.files.insert(KEY_FILE.into(), private_text(&k));
                self.linux.files.insert(format!("{KEY_FILE}.pub"), public);
                (format!("鍵を作りました: {KEY_FILE} と {KEY_FILE}.pub\n{}\n使う機器には ssh-copy-id <ユーザー>@<ホスト> で登録します", fingerprint(&blob)), false)
            }
            ["ssh-copy-id", target] => match self.linux.files.get(&format!("{KEY_FILE}.pub")) {
                Some(k) => {
                    let login = target.rsplit_once('@').map_or(self.who().0, |x| x.0.split(':').next().unwrap_or("").into());
                    let line = format!("echo {} >> {}", k.trim(), authorized(&login));
                    return self.ssh_command(ctx, sink, &["ssh", target, &line]);
                }
                None => ("先に ssh-keygen で鍵を作ってください".into(), false),
            },
            ["scp", from, to] => {
                let (host, goal) = match (from.split_once(':').filter(|x| !x.0.contains('/')), to.rsplit_once(':')) {
                    (_, Some((h, p))) => match self.file(from) {
                        Some(t) => (h, Goal::Put(if p.is_empty() || p.ends_with('/') { format!("{p}{}", from.rsplit('/').next().unwrap_or(from)) } else { p.into() }, crate::blob::unpack(&t))),
                        None => return Some((format!("{from} というファイルはありません"), false)),
                    },
                    _ => match from.rsplit_once(':') {
                        Some((h, p)) => (h, Goal::Get(p.into(), if *to == "." { p.rsplit('/').next().unwrap_or(p).into() } else { to.to_string() })),
                        None => return Some((COPY.into(), false)),
                    },
                };
                self.ssh_start(ctx, sink, host, "", Some(goal))
            }
            ["sftp", host] | ["sftp", host, "ls"] => self.ssh_start(ctx, sink, host, "", Some(Goal::List(String::new()))),
            ["sftp", host, "ls", dir] => self.ssh_start(ctx, sink, host, "", Some(Goal::List(dir.to_string()))),
            ["scp" | "sftp" | "ssh-copy-id", ..] => (COPY.into(), false),
            ["ssh-keygen", "-R", host] => {
                let found = host.parse().ok().and_then(|ip: std::net::IpAddr| self.rt.desk.ssh_known.remove(&ip)).is_some();
                (if found { format!("{host} の鍵を忘れました") } else { format!("{host} の鍵は記録されていません") }, false)
            }
            ["ssh", target, command @ ..] if !target.starts_with('-') && !command.is_empty() => {
                self.ssh_start(ctx, sink, target, command.join(" ").trim_matches(['"', '\'']), None)
            }
            ["ssh", ..] => ("使い方: ssh [ユーザー名[:パスワード]@]<ホスト> <コマンド>  例: ssh admin:secret@192.168.1.1 show ip route".into(), false),
            _ => return None,
        })
    }
}

const COPY: &str = "使い方: scp <ファイル> [ユーザー[:パスワード]@]<ホスト>:<名前>  /  scp <ホスト>:<ファイル> <名前 または .>  /  sftp <ホスト> ls [フォルダ]  /  ssh-keygen → ssh-copy-id <ユーザー>@<ホスト> (鍵でログイン)";

fn authorized(user: &str) -> String {
    format!("home/{}/.ssh/authorized_keys", user.to_lowercase())
}

/// The format of OpenSSH, without a passphrase.
fn private_text(k: &SigningKey) -> String {
    let blob = host_blob(&k.verifying_key());
    let mut inner = [1u8, 2, 3, 4, 1, 2, 3, 4].to_vec();
    inner.extend(&blob);
    text(&mut inner, &k.to_keypair_bytes());
    text(&mut inner, b"yy-network");
    let pad = inner.len().next_multiple_of(8) - inner.len();
    inner.extend(1..=pad as u8);
    let mut b = b"openssh-key-v1\0".to_vec();
    [&b"none"[..], b"none", b""].iter().for_each(|x| text(&mut b, x));
    b.extend(1u32.to_be_bytes());
    text(&mut b, &blob);
    text(&mut b, &inner);
    let s = crate::mail::base64(&b);
    let lines: Vec<&str> = s.as_bytes().chunks(70).map(|c| std::str::from_utf8(c).unwrap_or("")).collect();
    format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", lines.join("\n"))
}

fn private_key(s: &str) -> Option<SigningKey> {
    let b = crate::mail::unbase64(&s.lines().filter(|l| !l.starts_with("---")).collect::<String>())?;
    let mut r = Rd(b.strip_prefix(b"openssh-key-v1\0")?);
    (0..3).try_for_each(|_| string(&mut r).map(|_| ()))?;
    r.u32()?;
    string(&mut r)?;
    let mut r = Rd(string(&mut r)?.get(8..)?);
    if word(&mut r)? != "ssh-ed25519" {
        return None;
    }
    string(&mut r)?;
    SigningKey::from_keypair_bytes(string(&mut r)?.try_into().ok()?).ok()
}

fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", crate::mail::base64(&sha256(&[blob])).trim_end_matches('='))
}
