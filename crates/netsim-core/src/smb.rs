//! Shared folders: SMB 2.0.2 to 3.1.1 ([MS-SMB2]) with NTLMv2 logins ([MS-NLMP]).

use crate::apps::AppAction;
use crate::crypt::hmac_sha256;
use crate::desk::{Answer, Desk, Identity, Role};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::rpc::{self, Rpc};
use crate::smb3::{self, Crypto, ShareInfo};
use crate::tcp::ConnKey;
use crate::terminal::CommandSink;
use crate::SimTime;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::net::IpAddr;

pub const SMB_PORT: u16 = 445;
const CHUNK: usize = 60_000;

const OK: u32 = 0;
const MORE: u32 = 0xc000_0016;
const NO_MORE_FILES: u32 = 0x8000_0006;
const INVALID: u32 = 0xc000_000d;
const END_OF_FILE: u32 = 0xc000_0011;
const DENIED: u32 = 0xc000_0022;
const NOT_FOUND: u32 = 0xc000_0034;
const EXISTS: u32 = 0xc000_0035;
const LOGON_FAILURE: u32 = 0xc000_006d;
const NOT_SUPPORTED: u32 = 0xc000_00bb;
const BAD_SHARE: u32 = 0xc000_00cc;
const MORE_DATA: u32 = 0x8000_0005;
const PIPE_EMPTY: u32 = 0xc000_00d9;
const PIPE_BROKEN: u32 = 0xc000_014b;
const IS_DIRECTORY: u32 = 0xc000_00ba;
const SESSION_GONE: u32 = 0xc000_0203;

const NEGOTIATE: u16 = 0;
const SETUP: u16 = 1;
const LOGOFF: u16 = 2;
const TREE: u16 = 3;
const TREE_OFF: u16 = 4;
const CREATE: u16 = 5;
const CLOSE: u16 = 6;
const FLUSH: u16 = 7;
const READ: u16 = 8;
const WRITE: u16 = 9;
const LOCK: u16 = 10;
const IOCTL: u16 = 11;
const ECHO: u16 = 13;
const DIR: u16 = 14;
const QUERY: u16 = 16;
const SET: u16 = 17;
const NAMES: [&str; 19] = [
    "Negotiate", "Session Setup", "Logoff", "Tree Connect", "Tree Disconnect", "Create", "Close", "Flush", "Read", "Write", "Lock", "Ioctl", "Cancel", "Echo", "Query Directory", "Change Notify",
    "Query Info", "Set Info", "Oplock Break",
];

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Share {
    pub name: String,
    /// Files whose names begin with this folder; empty: all of them.
    pub path: String,
    pub read_only: bool,
    /// Users or groups who may use it; empty: everybody who can log in.
    pub allowed: Vec<String>,
    /// Users or groups who may change files; empty: all of the above.
    pub writers: Vec<String>,
    /// Only with SMB 3 encryption.
    pub encrypt: bool,
}

impl Share {
    fn admits(list: &[String], who: &Identity) -> bool {
        list.iter().all(|x| x.is_empty()) || list.iter().any(|x| x.eq_ignore_ascii_case(&who.name) || who.groups.iter().any(|g| g.eq_ignore_ascii_case(x)))
    }
    fn prefix(&self) -> String {
        let p = self.path.trim_matches('/');
        if p.is_empty() { String::new() } else { format!("{p}/") }
    }
}

// --- NTLM -----------------------------------------------------------------------------

pub(crate) mod ntlm {
    use hmac::{Hmac, Mac};
    use md4::Md4;
    use md5::{Digest, Md5};

    const SIGNATURE: &[u8] = b"NTLMSSP\0";
    const FLAGS: u32 = 0x2288_8235;

    fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
        let mut m = <Hmac<Md5> as Mac>::new_from_slice(key).unwrap();
        parts.iter().for_each(|p| m.update(p));
        m.finalize().into_bytes().into()
    }
    pub fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    pub fn narrow(b: &[u8]) -> String {
        String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
    }
    /// Of a password in UTF-16.
    pub fn nt_hash(password: &[u8]) -> [u8; 16] {
        Md4::digest(password).into()
    }
    /// The hash everything else is made of.
    fn owf(user: &str, domain: &str, nt: &[u8; 16]) -> [u8; 16] {
        hmac(nt, &[&wide(&user.to_uppercase()), &wide(domain)])
    }

    /// The NTLM message in a security token, with its type.
    pub fn find(token: &[u8]) -> Option<(u32, &[u8])> {
        let at = token.windows(8).position(|w| w == SIGNATURE)?;
        let m = &token[at..];
        Some((u32::from_le_bytes(m.get(8..12)?.try_into().ok()?), m))
    }

    fn field(m: &[u8], at: usize) -> Option<&[u8]> {
        let n = u16::from_le_bytes(m.get(at..at + 2)?.try_into().ok()?) as usize;
        let o = u32::from_le_bytes(m.get(at + 4..at + 8)?.try_into().ok()?) as usize;
        m.get(o..o.checked_add(n)?)
    }

    /// (fixed part, then the named parts, whose places are noted in it)
    fn build(mut head: Vec<u8>, size: usize, fields: &[(usize, Vec<u8>)]) -> Vec<u8> {
        head.resize(size, 0);
        for (at, v) in fields {
            let n = (v.len() as u16).to_le_bytes();
            head[*at..at + 2].copy_from_slice(&n);
            head[at + 2..at + 4].copy_from_slice(&n);
            let o = (head.len() as u32).to_le_bytes();
            head[at + 4..at + 8].copy_from_slice(&o);
            head.extend(v);
        }
        head
    }

    fn start(kind: u32) -> Vec<u8> {
        [SIGNATURE, &kind.to_le_bytes()].concat()
    }

    pub fn negotiate() -> Vec<u8> {
        let mut b = start(1);
        b.extend(FLAGS.to_le_bytes());
        b.resize(40, 0);
        b
    }

    pub fn challenge(c: &[u8; 8], name: &str, domain: &str) -> Vec<u8> {
        let (host, short) = (name.to_uppercase(), domain.split('.').next().unwrap_or("").to_uppercase());
        let short = if short.is_empty() { host.clone() } else { short };
        let mut info = vec![];
        for (id, v) in [(2u16, &short), (1, &host), (4, &domain.to_string()), (3, &format!("{}.{domain}", name.to_lowercase()))] {
            let v = wide(v);
            info.extend(id.to_le_bytes());
            info.extend((v.len() as u16).to_le_bytes());
            info.extend(v);
        }
        info.extend([0; 4]);
        let mut b = start(2);
        b.resize(20, 0);
        b.extend(FLAGS.to_le_bytes());
        b.extend(c);
        build(b, 56, &[(12, wide(&short)), (40, info)])
    }

    /// The last message of a client, and the key of the session.
    pub fn authenticate(challenge: &[u8], user: &str, domain: &str, password: &str, random: [u8; 8]) -> Option<(Vec<u8>, [u8; 16])> {
        let (2, m) = find(challenge)? else { return None };
        let (c, info) = (m.get(24..32)?, field(m, 40)?);
        let hash = owf(user, domain, &nt_hash(&wide(password)));
        // (no clock here that the other side would trust)
        let blob = [&[1, 1, 0, 0, 0, 0, 0, 0][..], &[0; 8], &random, &[0; 4], info, &[0; 4]].concat();
        let proof = hmac(&hash, &[c, &blob]);
        let key = hmac(&hash, &[&proof]);
        let mut b = start(3);
        b.resize(60, 0);
        b.extend(FLAGS.to_le_bytes());
        let b = build(b, 64, &[(12, vec![0; 24]), (20, [&proof[..], &blob].concat()), (28, wide(domain)), (36, wide(user)), (44, wide("YY")), (52, vec![])]);
        Some((b, key))
    }

    pub struct Login {
        pub user: String,
        pub domain: String,
        pub response: Vec<u8>,
    }

    impl Login {
        pub fn decode(token: &[u8]) -> Option<Login> {
            let (3, m) = find(token)? else { return None };
            Some(Login { user: narrow(field(m, 36)?), domain: narrow(field(m, 28)?), response: field(m, 20)?.to_vec() })
        }
        /// The key of the session if the password is right.
        pub fn check(&self, challenge: &[u8; 8], nt: &[u8; 16]) -> Option<[u8; 16]> {
            let (proof, blob) = self.response.split_at_checked(16).filter(|x| !x.1.is_empty())?;
            let hash = owf(&self.user, &self.domain, nt);
            (hmac(&hash, &[challenge, blob]) == proof).then(|| hmac(&hash, &[proof]))
        }
    }

    /// Wrappers of GSS-API (RFC 4178).
    pub mod spnego {
        use crate::manage::ber;
        const SPNEGO: [u32; 7] = [1, 3, 6, 1, 5, 5, 2];
        const NTLM: [u32; 10] = [1, 3, 6, 1, 4, 1, 311, 2, 2, 10];
        /// An offer; of Kerberos too, whose token comes first if there is one.
        pub fn init(token: Option<&[u8]>, kerberos: bool) -> Vec<u8> {
            let mut mechs = if kerberos { crate::krb5::MECHS.concat() } else { vec![] };
            mechs.extend(ber::oid(6, &NTLM));
            let mut v = vec![ber::tlv(0xa0, &ber::tlv(0x30, &mechs))];
            v.extend(token.map(|t| ber::tlv(0xa2, &ber::tlv(4, t))));
            ber::seq(0x60, &[ber::oid(6, &SPNEGO), ber::tlv(0xa0, &ber::seq(0x30, &v))])
        }
        pub fn kerberos(mech: &[u8], token: &[u8]) -> Vec<u8> {
            ber::tlv(0xa1, &ber::seq(0x30, &[ber::tlv(0xa0, &ber::tlv(10, &[0])), ber::tlv(0xa1, mech), ber::tlv(0xa2, &ber::tlv(4, token))]))
        }
        pub fn response(state: u8, token: Option<&[u8]>) -> Vec<u8> {
            let mut v = vec![ber::tlv(0xa0, &ber::tlv(10, &[state]))];
            if state == 1 {
                v.push(ber::tlv(0xa1, &ber::oid(6, &NTLM)));
            }
            v.extend(token.map(|t| ber::tlv(0xa2, &ber::tlv(4, t))));
            ber::tlv(0xa1, &ber::seq(0x30, &v))
        }
    }
}

use ntlm::{narrow, spnego, wide};

// --- packets ----------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Header {
    command: u16,
    status: u32,
    flags: u32,
    message: u64,
    tree: u32,
    session: u64,
    credits: u16,
}

impl Header {
    fn encode(&self) -> Vec<u8> {
        let mut b = b"\xfeSMB".to_vec();
        b.extend(64u16.to_le_bytes());
        b.extend(1u16.to_le_bytes());
        b.extend(self.status.to_le_bytes());
        b.extend(self.command.to_le_bytes());
        b.extend(self.credits.to_le_bytes());
        b.extend(self.flags.to_le_bytes());
        b.extend([0; 4]);
        b.extend(self.message.to_le_bytes());
        b.extend(0xfeffu32.to_le_bytes());
        b.extend(self.tree.to_le_bytes());
        b.extend(self.session.to_le_bytes());
        b.resize(64, 0);
        b
    }
    fn decode(b: &[u8]) -> Option<Header> {
        (b.len() >= 64 && b.starts_with(b"\xfeSMB")).then(|| Header { command: u16at(b, 12), status: u32at(b, 8), flags: u32at(b, 16), message: u64at(b, 24), tree: u32at(b, 36), session: u64at(b, 40), credits: u16at(b, 14) })
    }
}

pub(crate) fn u16at(b: &[u8], i: usize) -> u16 {
    b.get(i..i + 2).map_or(0, |x| u16::from_le_bytes(x.try_into().unwrap()))
}
pub(crate) fn u32at(b: &[u8], i: usize) -> u32 {
    b.get(i..i + 4).map_or(0, |x| u32::from_le_bytes(x.try_into().unwrap()))
}
pub(crate) fn u64at(b: &[u8], i: usize) -> u64 {
    b.get(i..i + 8).map_or(0, |x| u64::from_le_bytes(x.try_into().unwrap()))
}

/// Little-endian writer: `le![b; 2 => x, 4 => y]`.
macro_rules! le {
    ($b:expr; $($n:literal => $v:expr),* $(,)?) => {{ $( $b.extend(&($v as u64).to_le_bytes()[..$n]); )* }};
}

fn framed(b: Vec<u8>) -> Vec<u8> {
    let mut v = (b.len() as u32).to_be_bytes().to_vec();
    v.extend(b);
    v
}

fn unframe(rx: &mut Vec<u8>) -> Option<Vec<u8>> {
    let n = (u32::from_be_bytes(rx.get(..4)?.try_into().unwrap()) & 0xff_ffff) as usize;
    if rx.len() < n + 4 {
        return None;
    }
    let b: Vec<u8> = rx.drain(..n + 4).collect();
    Some(b[4..].to_vec())
}

pub(crate) fn sign(b: &mut [u8], key: &[u8; 16]) {
    let flags = u32at(b, 16) | 8;
    b[16..20].copy_from_slice(&flags.to_le_bytes());
    b[48..64].fill(0);
    let mac = hmac_sha256(key, &[b]);
    b[48..64].copy_from_slice(&mac[..16]);
}

fn status_text(s: u32) -> String {
    match s {
        OK => "OK".into(),
        MORE => "続きが必要".into(),
        LOGON_FAILURE => "ユーザー名かパスワードが違います (NT_STATUS_LOGON_FAILURE)".into(),
        DENIED => "アクセスが拒否されました (NT_STATUS_ACCESS_DENIED)".into(),
        NOT_FOUND => "そのファイルはありません (NT_STATUS_OBJECT_NAME_NOT_FOUND)".into(),
        BAD_SHARE => "その共有はありません (NT_STATUS_BAD_NETWORK_NAME)".into(),
        EXISTS => "すでにあります (NT_STATUS_OBJECT_NAME_COLLISION)".into(),
        s => format!("エラー 0x{s:08X}"),
    }
}

pub(crate) fn describe(b: &[u8]) -> Option<(String, Vec<String>)> {
    let b = b.get(4..)?;
    if b.starts_with(b"\xfdSMB") {
        let s = smb3::describe(b);
        return Some((s.clone(), vec![s]));
    }
    let Some(h) = Header::decode(b) else {
        return b.starts_with(b"\xffSMB").then(|| ("SMB1 Negotiate".into(), vec![]));
    };
    let name = NAMES.get(usize::from(h.command)).copied().unwrap_or("?");
    let reply = h.flags & 1 != 0;
    let (off, len) = match h.command {
        TREE => (68, 70),
        CREATE => (108, 110),
        _ => (0, 0),
    };
    let what = if !reply && off > 0 {
        let (o, n) = (u16at(b, off) as usize, u16at(b, len) as usize);
        b.get(o..o + n).map_or(String::new(), |x| format!(" {}", narrow(x)))
    } else {
        String::new()
    };
    let text = if reply { format!("SMB2 {name} 応答: {}", status_text(h.status)) } else { format!("SMB2 {name} 要求{what}") };
    Some((text.clone(), vec![text, format!("メッセージ {} / セッション {:x} / ツリー {}", h.message, h.session, h.tree), format!("署名: {}", if h.flags & 8 != 0 { "あり" } else { "なし" })]))
}

// --- server -------------------------------------------------------------------------------

#[derive(Debug, Default)]
pub(crate) struct Server {
    challenge: Option<[u8; 8]>,
    session: u64,
    who: Option<Identity>,
    crypto: Crypto,
    /// The message we are answering came encrypted.
    sealed: bool,
    caps: u32,
    /// tree number → share; None: IPC$
    trees: BTreeMap<u32, Option<Share>>,
    files: BTreeMap<u64, Open>,
    /// Remote procedure calls over pipes, with the answers not fetched yet.
    pipes: BTreeMap<u64, (Rpc, VecDeque<Vec<u8>>)>,
    next: u32,
    /// The directory is checking this login.
    waiting: Option<(Header, bool)>,
}

#[derive(Clone, Debug)]
struct Open {
    /// Full name in the device's files; a folder ends with '/'.
    name: String,
    folder: bool,
    write: bool,
    delete: bool,
    listed: bool,
    pipe: bool,
}

type Reply = (u32, Vec<u8>);

/// What there is to read from a pipe: a message, or the part that fits.
fn fetch(queue: &mut VecDeque<Vec<u8>>, room: usize) -> Option<(u32, Vec<u8>)> {
    let mut m = queue.pop_front()?;
    let rest = m.split_off(m.len().min(room));
    if rest.is_empty() {
        return Some((OK, m));
    }
    queue.push_front(rest);
    Some((MORE_DATA, m))
}

impl Server {
    fn respond(&mut self, h: &Header, (status, body): Reply, last: bool) -> Vec<u8> {
        // (a new tree gets its number here)
        let tree = if h.command == TREE && status == OK { self.next } else { h.tree };
        let r = Header { status, tree, flags: 1, session: if h.command == NEGOTIATE { 0 } else { self.session }, credits: h.credits.clamp(1, 128), ..h.clone() };
        let mut b = r.encode();
        b.extend(if body.is_empty() { vec![9, 0, 0, 0, 0, 0, 0, 0, 0] } else { body });
        if !last {
            b.resize(b.len().next_multiple_of(8), 0);
            let n = (b.len() as u32).to_le_bytes();
            b[20..24].copy_from_slice(&n);
        }
        // (the answer to the last step of a login is signed even if the question was not)
        if h.command == SETUP && status == OK {
            self.crypto.agree(&self.who.as_ref().map_or([0; 16], |w| w.key));
        }
        if !self.sealed && (h.flags & 8 != 0 || (h.command == SETUP && status == OK)) && self.crypto.has_key() {
            self.crypto.sign(&mut b);
        }
        match h.command {
            NEGOTIATE => self.crypto.said_hello(&b),
            SETUP if status == MORE => self.crypto.logged_in(&b),
            _ => {}
        }
        b
    }

    /// The login is good. `strict`: only with encryption.
    fn welcome(&mut self, who: Identity, strict: bool, blob: &[u8]) -> Reply {
        if strict && self.crypto.cipher == 0 {
            return (DENIED, vec![]);
        }
        let nobody = who.name.is_empty();
        self.who = Some(who);
        let mut b = setup_body(blob);
        b[2] = if nobody { 2 } else if strict { 4 } else { 0 };
        (OK, b)
    }
}

fn setup_body(blob: &[u8]) -> Vec<u8> {
    let mut b = vec![];
    le![b; 2 => 9, 2 => 0, 2 => 72, 2 => blob.len()];
    b.extend(blob);
    b
}

/// The times of everything: the lab was built on a fine day.
const TIME: u64 = 133_800_000_000_000_000;

fn sizes(size: u64, folder: bool) -> Vec<u8> {
    let mut b = vec![];
    le![b; 8 => TIME, 8 => TIME, 8 => TIME, 8 => TIME, 8 => size.next_multiple_of(4096), 8 => size, 4 => if folder { 0x10 } else { 0x80 }];
    b
}

impl IpNode {
    pub(crate) fn smb_serve(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        while let Role::Smb(s) = &mut d.role {
            if s.waiting.is_some() {
                break;
            }
            let Some(mut b) = unframe(&mut d.rx) else { break };
            s.sealed = b.starts_with(b"\xfdSMB");
            if s.sealed {
                let Some(plain) = s.crypto.open(&b) else {
                    ctx.log(Layer::App, format!("ファイル共有: {} からの暗号文を復号できない", key.2));
                    out.push(AppAction::Close);
                    return out;
                };
                b = plain;
            }
            if b.starts_with(b"\xffSMB") {
                // an old hello that offers SMB 2 as well
                let h = Header { command: NEGOTIATE, status: 0, flags: 0, message: 0, tree: 0, session: 0, credits: 1 };
                let r = self.smb_hello(ctx.now, 0x2ff, &[], 0);
                out.push(AppAction::Write(framed(s.respond(&h, r, true))));
                continue;
            }
            let (mut at, mut answer, mut last_file) = (0, vec![], u64::MAX);
            loop {
                let b = &b[at..];
                let Some(h) = Header::decode(b) else {
                    out.push(AppAction::Close);
                    return out;
                };
                let next = u32at(b, 20) as usize;
                let part = &b[..if next == 0 { b.len() } else { next.min(b.len()) }];
                let Role::Smb(s) = &mut d.role else { return out };
                match h.command {
                    NEGOTIATE => {
                        s.crypto = Crypto::new(true);
                        s.crypto.said_hello(part);
                    }
                    SETUP => {
                        if h.session == 0 {
                            s.crypto.new_login();
                        }
                        s.crypto.logged_in(part);
                    }
                    _ => {}
                }
                let forged = h.command != SETUP && h.flags & 8 != 0 && !s.sealed && !s.crypto.genuine(part);
                let r = if forged {
                    ctx.log(Layer::App, format!("ファイル共有: {} からのメッセージの署名が違う", key.2));
                    Some((DENIED, vec![]))
                } else {
                    self.smb_request(ctx, key, d, &h, part, &mut last_file)
                };
                let Role::Smb(s) = &mut d.role else { return out };
                match r {
                    Some(r) => answer.extend(s.respond(&h, r, next == 0)),
                    None => s.waiting = Some((h.clone(), part.get(64..).is_some_and(|p| p.windows(8).any(|w| w == b"NTLMSSP\0") && u16at(p, 0) == 25 && !p[24..].starts_with(b"NTLMSSP\0")))),
                }
                if next == 0 || at + next >= at + b.len() {
                    break;
                }
                at += next;
            }
            if !answer.is_empty() {
                match &mut d.role {
                    Role::Smb(s) if s.sealed => answer = s.crypto.seal(s.session, &answer),
                    _ => {}
                }
                out.push(AppAction::Write(framed(answer)));
            }
        }
        out
    }

    fn smb_hello(&self, now: SimTime, dialect: u16, contexts: &[u8], caps: u32) -> Reply {
        let time = crate::ad::nt_time(self.clock(now).div_euclid(1000));
        let blob = spnego::init(None, self.has_service_key());
        let mut b = vec![];
        le![b; 2 => 65, 2 => 1, 2 => dialect, 2 => smb3::contexts(contexts).len()];
        b.extend([&self.ifaces.first().map_or([0; 6], |i| i.mac.0)[..], &[0; 10]].concat());
        let at = if contexts.is_empty() { 0 } else { (128 + blob.len()).next_multiple_of(8) };
        le![b; 4 => caps, 4 => 65536, 4 => 65536, 4 => 65536, 8 => time, 8 => TIME, 2 => 128, 2 => blob.len(), 4 => at];
        b.extend(blob);
        if at > 0 {
            b.resize(at - 64, 0);
            b.extend(contexts);
        }
        (OK, b)
    }

    /// None: the directory has to check the login first.
    fn smb_request(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk, h: &Header, b: &[u8], last: &mut u64) -> Option<Reply> {
        let Role::Smb(s) = &mut d.role else { return Some((INVALID, vec![])) };
        let p = &b[64..];
        let simple = (OK, vec![4, 0, 0, 0]);
        let bytes = |off: usize, len: usize| b.get(off..off.checked_add(len)?);
        match h.command {
            NEGOTIATE => {
                let n = usize::from(u16at(p, 2));
                let best = (0..n).map(|i| u16at(p, 36 + 2 * i)).filter(|d| matches!(d, 0x202 | 0x210 | 0x300 | 0x302 | 0x311)).max();
                let Some(best) = best else { return Some((NOT_SUPPORTED, vec![])) };
                let salt = self.fresh_key();
                let c = s.crypto.choose(best, u32at(p, 8), b.get(u32at(p, 28) as usize..).unwrap_or(&[]), &salt);
                s.caps = if best < 0x311 && s.crypto.cipher != 0 { 0x40 } else { 0 };
                let caps = s.caps;
                return Some(self.smb_hello(ctx.now, best, &c, caps));
            }
            SETUP => {
                let token = bytes(u16at(p, 12).into(), u16at(p, 14).into()).unwrap_or(&[]);
                let wrapped = !token.starts_with(b"NTLMSSP\0");
                if s.session == 0 {
                    s.session = 0x1000_0000 + u64::from(self.rand() >> 4);
                }
                if let Some((_, mech)) = crate::krb5::find(token).filter(|_| self.has_service_key()) {
                    return Some(match self.kerberos_login(ctx, token) {
                        Ok((who, answer)) => {
                            ctx.log(Layer::App, format!("ファイル共有: {} ({}) が Kerberos のチケットでログオン", who.name, key.2));
                            s.welcome(who, self.office.require_tls, &spnego::kerberos(mech, &answer))
                        }
                        Err(e) => {
                            ctx.notice(4, "SMB", format!("{} からの Kerberos ログオン失敗: {e}", key.2));
                            (LOGON_FAILURE, vec![])
                        }
                    });
                }
                return match ntlm::find(token) {
                    Some((1, t)) => {
                        s.who = None;
                        let local = self.office.directory || self.office.directory_server.is_none();
                        if !local && self.relay_ntlm(ctx, key, t, true) {
                            return None;
                        }
                        let c: [u8; 8] = std::array::from_fn(|_| self.rand() as u8);
                        s.challenge = Some(c);
                        let m = ntlm::challenge(&c, &ctx.dev_name, &self.office.domain);
                        Some((MORE, setup_body(&if wrapped { spnego::response(1, Some(&m)) } else { m })))
                    }
                    Some((3, t)) => match s.challenge.take() {
                        Some(c) => Some(match self.verify_ntlm(ctx, &c, t) {
                            Ok(who) => {
                                ctx.log(Layer::App, format!("ファイル共有: {} ({}) がログオン", who.name, key.2));
                                s.welcome(who, self.office.require_tls, &if wrapped { spnego::response(0, None) } else { vec![] })
                            }
                            Err(_) => {
                                ctx.notice(4, "SMB", format!("{} からのログオン失敗", key.2));
                                (LOGON_FAILURE, vec![])
                            }
                        }),
                        None if self.relay_ntlm(ctx, key, t, false) => None,
                        None => Some((INVALID, vec![])),
                    },
                    // an offer that prefers another mechanism
                    _ => Some((MORE, setup_body(&spnego::response(1, None)))),
                };
            }
            ECHO => return Some(simple),
            _ => {}
        }
        let Some(who) = s.who.clone().filter(|_| h.session == s.session) else { return Some((SESSION_GONE, vec![])) };
        // the file number of a request; all ones in a chain: the one just opened
        let at = match h.command {
            CLOSE | FLUSH | LOCK | DIR | IOCTL => 8,
            READ | WRITE => 16,
            QUERY => 24,
            SET => 16,
            _ => usize::MAX - 16,
        };
        let fid = Some(u64at(p, at)).filter(|f| *f != u64::MAX).unwrap_or(*last);
        let open = s.files.get(&fid).cloned();
        let secret = matches!(s.trees.get(&h.tree), Some(Some(x)) if x.encrypt) && !matches!(h.command, LOGOFF | TREE | TREE_OFF);
        if !s.sealed && (secret || (self.office.require_tls && h.command != LOGOFF)) {
            return Some((DENIED, vec![]));
        }
        Some(match h.command {
            LOGOFF => {
                s.who = None;
                simple
            }
            TREE => {
                let path = narrow(bytes(u16at(p, 4).into(), u16at(p, 6).into()).unwrap_or(&[]));
                let name = path.rsplit('\\').next().unwrap_or("").to_string();
                let share = self.all_shares().into_iter().find(|x| x.name.eq_ignore_ascii_case(&name));
                if share.is_some() && who.name.is_empty() {
                    return Some((DENIED, vec![]));
                }
                if share.is_none() && !name.eq_ignore_ascii_case("IPC$") {
                    return Some((BAD_SHARE, vec![]));
                }
                if share.as_ref().is_some_and(|x| !Share::admits(&x.allowed, &who)) {
                    ctx.notice(4, "SMB", format!("{} ({}) は共有 {name} を使えない", who.name, key.2));
                    return Some((DENIED, vec![]));
                }
                let encrypt = share.as_ref().is_some_and(|x| x.encrypt);
                if encrypt && !s.crypto.can_encrypt() {
                    ctx.notice(4, "SMB", format!("{} ({}) は共有 {name} を使えない: SMB3 の暗号化に対応していない", who.name, key.2));
                    return Some((DENIED, vec![]));
                }
                ctx.log(Layer::App, format!("ファイル共有: {} が {name} に接続", who.name));
                s.next += 1;
                let disk = share.is_some();
                s.trees.insert(s.next, share);
                let mut b = vec![];
                le![b; 2 => 16, 2 => if disk { 1 } else { 2 }, 4 => if encrypt { 0x8000 } else { 0 }, 4 => 0, 4 => 0x1f01ff];
                (OK, b)
            }
            TREE_OFF => {
                s.trees.remove(&h.tree);
                simple
            }
            CREATE => {
                let rel = narrow(bytes(u16at(p, 44).into(), u16at(p, 46).into()).unwrap_or(&[])).replace('\\', "/");
                if matches!(s.trees.get(&h.tree), Some(None)) && rpc::pipe(&rel, self.is_dc()).is_some() {
                    let pipe = rpc::pipe(&rel, self.is_dc())?;
                    s.next += 1;
                    let id = u64::from(s.next);
                    s.files.insert(id, Open { name: format!("\0{pipe}"), folder: false, write: false, delete: false, listed: false, pipe: true });
                    s.pipes.insert(id, (Rpc::on_pipe(pipe, who, s.crypto.app), VecDeque::new()));
                    *last = id;
                    let mut b = vec![];
                    le![b; 2 => 89, 2 => 0, 4 => 1];
                    b.extend(sizes(0, false));
                    le![b; 4 => 0, 8 => id, 8 => id, 4 => 0, 4 => 0];
                    return Some((OK, b));
                }
                let Some(Some(share)) = s.trees.get(&h.tree) else { return Some((NOT_FOUND, vec![])) };
                let full = self.any_case(format!("{}{}", share.prefix(), rel.trim_matches('/')));
                let (access, how, options) = (u32at(p, 24), u32at(p, 36), u32at(p, 40));
                let is_folder = rel.is_empty() || self.linux.files.keys().any(|f| f.starts_with(&format!("{full}/")));
                let exists = self.linux.files.contains_key(&full);
                let wants = access & 0x1001_0116 != 0 || access & 0x5000_0000 != 0 || options & 0x1000 != 0;
                let may = !share.read_only && Share::admits(&share.writers, &who);
                // 0 supersede, 1 open, 2 create, 3 open-if, 4 overwrite, 5 overwrite-if
                let problem = match how {
                    _ if (wants || (!exists && !is_folder && how != 1)) && !may => DENIED,
                    _ if is_folder && options & 0x40 != 0 => IS_DIRECTORY,
                    1 | 4 if !exists && !is_folder => NOT_FOUND,
                    2 if exists || is_folder => EXISTS,
                    _ => OK,
                };
                if problem != OK {
                    if problem == DENIED {
                        ctx.log(Layer::App, format!("ファイル共有: {} は {full} に書き込めない", who.name));
                    }
                    return Some((problem, vec![]));
                }
                let folder = is_folder || options & 1 != 0 && !exists;
                if folder && !is_folder {
                    // (an empty folder lives as long as it is not empty)
                    self.linux.files.insert(format!("{full}/.folder"), String::new());
                } else if !folder && (!exists || matches!(how, 0 | 4 | 5)) {
                    self.linux.files.insert(full.clone(), String::new());
                }
                s.next += 1;
                let id = u64::from(s.next);
                let size = self.linux.files.get(&full).map_or(0, |f| crate::blob::size(f) as u64);
                s.files.insert(id, Open { name: full, folder, write: wants && may, delete: options & 0x1000 != 0, listed: false, pipe: false });
                *last = id;
                let mut b = vec![];
                le![b; 2 => 89, 2 => 0, 4 => if exists || is_folder { 1 } else { 2 }];
                b.extend(sizes(size, folder));
                le![b; 4 => 0, 8 => id, 8 => id, 4 => 0, 4 => 0];
                (OK, b)
            }
            CLOSE => {
                s.pipes.remove(&fid);
                let Some(f) = s.files.remove(&fid) else { return Some((INVALID, vec![])) };
                if f.delete {
                    self.linux.files.remove(&f.name);
                    self.linux.files.remove(&format!("{}/.folder", f.name));
                    ctx.log(Layer::App, format!("ファイル共有: {} が {} を削除", who.name, f.name));
                } else if f.write {
                    ctx.log(Layer::App, format!("ファイル共有: {} が {} に書き込んだ", who.name, f.name));
                }
                let mut b = vec![];
                le![b; 2 => 60, 2 => 0, 4 => 0];
                b.resize(60, 0);
                (OK, b)
            }
            FLUSH | LOCK => simple,
            READ => {
                let (n, from) = (u32at(p, 4) as usize, u64at(p, 8) as usize);
                if let Some((_, queue)) = s.pipes.get_mut(&fid) {
                    let Some((code, part)) = fetch(queue, n) else { return Some((PIPE_EMPTY, vec![])) };
                    let mut b = vec![];
                    le![b; 2 => 17, 2 => 80, 4 => part.len(), 4 => 0, 4 => 0];
                    b.extend(part);
                    return Some((code, b));
                }
                let Some(f) = open.filter(|o| !o.folder).and_then(|o| self.linux.files.get(&o.name)) else { return Some((INVALID, vec![])) };
                let f = crate::blob::unpack(f);
                let part = f.get(from..).filter(|x| !x.is_empty()).map(|x| &x[..n.min(x.len()).min(65536)]);
                let Some(part) = part else { return Some((END_OF_FILE, vec![])) };
                let mut b = vec![];
                le![b; 2 => 17, 2 => 80, 4 => part.len(), 4 => 0, 4 => 0];
                b.extend(part);
                (OK, b)
            }
            WRITE => {
                let (n, from) = (u32at(p, 4) as usize, u64at(p, 8) as usize);
                let Some(o) = open.filter(|o| !o.folder) else { return Some((INVALID, vec![])) };
                if let Some((rpc, queue)) = s.pipes.get_mut(&fid) {
                    let data = bytes(u16at(p, 2).into(), n).unwrap_or(&[]);
                    match self.rpc_input(ctx, rpc, key.0, key.2, data) {
                        Ok(v) => queue.extend(v),
                        Err(()) => return Some((PIPE_BROKEN, vec![])),
                    }
                    let mut b = vec![];
                    le![b; 2 => 17, 2 => 0, 4 => n, 4 => 0, 4 => 0];
                    b.push(0);
                    return Some((OK, b));
                }
                if !o.write {
                    return Some((DENIED, vec![]));
                }
                let data = bytes(u16at(p, 2).into(), n).unwrap_or(&[]);
                let mut f = self.linux.files.get(&o.name).map_or(vec![], |f| crate::blob::unpack(f));
                if from > 4 << 20 {
                    return Some((0xc000_007f, vec![])); // disk full
                }
                f.resize(f.len().max(from + data.len()), 0);
                f[from..from + data.len()].copy_from_slice(data);
                self.linux.files.insert(o.name, crate::blob::pack(&f));
                let mut b = vec![];
                le![b; 2 => 17, 2 => 0, 4 => data.len(), 4 => 0, 4 => 0];
                b.push(0);
                (OK, b)
            }
            DIR => {
                let (class, flags) = (p.get(2).copied().unwrap_or(0), p.get(3).copied().unwrap_or(0));
                let Some(o) = s.files.get_mut(&fid).filter(|o| o.folder) else { return Some((INVALID, vec![])) };
                if o.listed && flags & 1 == 0 {
                    return Some((NO_MORE_FILES, vec![]));
                }
                o.listed = true;
                let mask = narrow(bytes(u16at(p, 24).into(), u16at(p, 26).into()).unwrap_or(&[]));
                let here = if o.name.is_empty() || o.name.ends_with('/') { o.name.clone() } else { format!("{}/", o.name) };
                let mut list: BTreeMap<String, Option<u64>> = BTreeMap::new();
                for (f, text) in &self.linux.files {
                    let Some(rest) = f.strip_prefix(&here) else { continue };
                    match rest.split_once('/') {
                        Some((dir, _)) => _ = list.insert(dir.into(), None),
                        None if rest != ".folder" => _ = list.insert(rest.into(), Some(crate::blob::size(text) as u64)),
                        None => {}
                    }
                }
                let dots = [".", ".."].map(|d| (d.to_string(), None));
                let found: Vec<_> = dots.into_iter().chain(list).filter(|(n, _)| fits(&mask, n)).collect();
                if found.is_empty() {
                    return Some((0xc000_000f, vec![])); // no such file
                }
                let mut out: Vec<u8> = vec![];
                for (i, (name, size)) in found.iter().enumerate() {
                    let (start, w) = (out.len(), wide(name));
                    le![out; 4 => 0, 4 => i];
                    if class != 12 {
                        let mut t = sizes(size.unwrap_or(0), size.is_none());
                        // (here the real size comes before the one on the disk)
                        let (a, e) = (t[32..40].to_vec(), t[40..48].to_vec());
                        t[32..40].copy_from_slice(&e);
                        t[40..48].copy_from_slice(&a);
                        out.extend(t);
                    }
                    le![out; 4 => w.len()];
                    match class {
                        1 | 12 => {}
                        2 => out.extend([0; 4]),
                        38 => {
                            out.extend([0; 8]);
                            le![out; 8 => i + 100];
                        }
                        _ => {
                            out.extend([0; 30]);
                            if class == 37 {
                                le![out; 2 => 0, 8 => i + 100];
                            }
                        }
                    }
                    out.extend(w);
                    if i + 1 < found.len() {
                        out.resize(out.len().next_multiple_of(8), 0);
                        let n = ((out.len() - start) as u32).to_le_bytes();
                        out[start..start + 4].copy_from_slice(&n);
                    }
                }
                let mut b = vec![];
                le![b; 2 => 9, 2 => 72, 4 => out.len()];
                b.extend(out);
                (OK, b)
            }
            QUERY => {
                let (kind, class) = (p.get(2).copied().unwrap_or(0), p.get(3).copied().unwrap_or(0));
                let Some(o) = open else { return Some((INVALID, vec![])) };
                let size = self.linux.files.get(&o.name).map_or(0, |f| crate::blob::size(f) as u64);
                let t = sizes(size, o.folder);
                let (basic, standard) = ([&t[..32], &t[48..52], &[0; 4]].concat(), [&t[32..48], &[1, 0, 0, 0, 0, u8::from(o.folder), 0, 0]].concat());
                let mut v = vec![];
                match (kind, class) {
                    (1, 4) => v = basic,
                    (1, 5) => v = standard,
                    (1, 6) => le![v; 8 => fid],
                    (1, 7) => le![v; 4 => 0],
                    (1, 18) => {
                        v = [basic, standard].concat();
                        let n = wide(&o.name.replace('/', "\\"));
                        le![v; 8 => fid, 4 => 0, 4 => 0x1f01ff, 8 => 0, 4 => 0, 4 => 0, 4 => n.len()];
                        v.extend(n);
                    }
                    (1, 22) if !o.folder => {
                        let n = wide("::$DATA");
                        le![v; 4 => 0, 4 => n.len(), 8 => size, 8 => size.next_multiple_of(4096)];
                        v.extend(n);
                    }
                    (1, 8) => le![v; 4 => 0x1f01ff],
                    (1, 14) => le![v; 8 => 0],
                    (1, 16 | 17) => le![v; 4 => 0],
                    (1, 21) => {
                        let n = wide(o.name.rsplit('/').next().unwrap_or(""));
                        le![v; 4 => n.len()];
                        v.extend(n);
                    }
                    (1, 28) => le![v; 8 => size, 8 => 0],
                    (1, 35) => le![v; 4 => if o.folder { 0x10 } else { 0x80 }, 4 => 0],
                    (1, 48) => {
                        let prefix = s.trees.get(&h.tree).and_then(|t| t.as_ref()).map_or(String::new(), Share::prefix);
                        let n = wide(&o.name.strip_prefix(&prefix).unwrap_or("").replace('/', "\\"));
                        le![v; 4 => n.len()];
                        v.extend(n);
                    }
                    (1, 34) => v = [&t[..], &[0; 4]].concat(),
                    (2, 1) => {
                        let n = wide("yy-network");
                        le![v; 8 => TIME, 4 => 0x59595959, 4 => n.len(), 2 => 0];
                        v.extend(n);
                    }
                    (2, 3) => le![v; 8 => 262144, 8 => 200000, 4 => 8, 4 => 512],
                    (2, 5) => {
                        let n = wide("NTFS");
                        le![v; 4 => 3, 4 => 255, 4 => n.len()];
                        v.extend(n);
                    }
                    (2, 4) => le![v; 4 => 7, 4 => 0x20],
                    (2, 8) => v = [&self.guid("volume")[..], &[0; 48]].concat(),
                    (2, 11) => le![v; 4 => 512, 4 => 4096, 4 => 4096, 4 => 512, 4 => 3, 4 => 0, 4 => 0],
                    // administrators everything, everybody who logged in may read
                    (3, _) => {
                        use crate::ad::{security, sid};
                        let admins = sid(5, &[32, 544]);
                        v = security(&admins, &[(0x1f_01ff, admins.clone(), None), (0x1f_01ff, sid(5, &[18]), None), (if o.write { 0x13_01bf } else { 0x12_00a9 }, sid(5, &[11]), None)]);
                        let room = u32at(p, 4) as usize;
                        if v.len() > room {
                            let mut b = vec![];
                            le![b; 2 => 9, 2 => 0, 4 => 4, 4 => v.len()];
                            return Some((0xc000_0023, b));
                        }
                    }
                    (2, 7) => le![v; 8 => 262144, 8 => 200000, 8 => 200000, 4 => 8, 4 => 512],
                    _ => return Some((NOT_SUPPORTED, vec![])),
                }
                let mut b = vec![];
                le![b; 2 => 9, 2 => 72, 4 => v.len()];
                b.extend(v);
                (OK, b)
            }
            IOCTL => {
                let (code, input) = (u32at(p, 4), bytes(u32at(p, 24) as usize, u32at(p, 28) as usize).unwrap_or(&[]));
                let mut state = OK;
                let answer = match code {
                    smb3::PIPE if open.is_some_and(|o| o.pipe) => {
                        let (rpc, queue) = s.pipes.get_mut(&fid)?;
                        match self.rpc_input(ctx, rpc, key.0, key.2, input) {
                            Ok(v) => queue.extend(v),
                            Err(()) => return Some((PIPE_BROKEN, vec![])),
                        }
                        let (code, part) = fetch(queue, u32at(p, 44) as usize).unwrap_or((PIPE_EMPTY, vec![]));
                        state = code;
                        part
                    }
                    // where are the shares of the whole domain?
                    0x0006_0194 | 0x0006_01b0 if self.is_dc() && !who.name.is_empty() => {
                        let name = if code == 0x0006_0194 { input.get(2..) } else { input.get(10..10 + usize::from(u16at(input, 8))) };
                        let name = narrow(name.unwrap_or(&[])).split('\0').next().unwrap_or("").to_string();
                        match self.dfs(ctx, &name) {
                            Some(b) => b,
                            None => return Some((0xc000_0225, vec![])),
                        }
                    }
                    // (nobody made us choose an old version)
                    smb3::VALIDATE => {
                        let mut b = vec![];
                        le![b; 4 => s.caps];
                        b.extend([&self.ifaces.first().map_or([0; 6], |i| i.mac.0)[..], &[0; 10]].concat());
                        le![b; 2 => 1, 2 => s.crypto.dialect];
                        b
                    }
                    0x0006_0194 => return Some((0xc000_0225, vec![])), // no DFS here
                    _ => return Some((NOT_SUPPORTED, vec![])),
                };
                let mut b = vec![];
                le![b; 2 => 49, 2 => 0, 4 => code];
                b.extend(p.get(8..24).unwrap_or(&[0; 16]));
                le![b; 4 => 112, 4 => 0, 4 => 112, 4 => answer.len(), 4 => 0, 4 => 0];
                b.extend(answer);
                (state, b)
            }
            SET => {
                let (class, n, off) = (p.get(3).copied().unwrap_or(0), u32at(p, 4) as usize, usize::from(u16at(p, 8)));
                let v = bytes(off, n).unwrap_or(&[]).to_vec();
                let prefix = s.trees.get(&h.tree).and_then(|t| t.as_ref()).map_or(String::new(), Share::prefix);
                let Some(o) = s.files.get_mut(&fid) else { return Some((INVALID, vec![])) };
                if !o.write {
                    return Some((DENIED, vec![]));
                }
                match class {
                    13 | 64 => o.delete = v.first().is_some_and(|x| x & 1 != 0),
                    10 => {
                        let n = u32at(&v, 16) as usize;
                        let to = format!("{prefix}{}", narrow(v.get(20..20 + n).unwrap_or(&[])).replace('\\', "/").trim_matches('/'));
                        let moved: Vec<String> = self.linux.files.keys().filter(|f| **f == o.name || f.starts_with(&format!("{}/", o.name))).cloned().collect();
                        for f in moved {
                            if let Some(t) = self.linux.files.remove(&f) {
                                self.linux.files.insert(format!("{to}{}", &f[o.name.len()..]), t);
                            }
                        }
                        ctx.log(Layer::App, format!("ファイル共有: {} が {} を {to} に改名", who.name, o.name));
                        o.name = to;
                    }
                    20 => {
                        let n = (u64at(&v, 0) as usize).min(4 << 20);
                        if let Some(f) = self.linux.files.get_mut(&o.name) {
                            let mut b = crate::blob::unpack(f);
                            b.resize(n, 0);
                            *f = crate::blob::pack(&b);
                        }
                    }
                    _ => {}
                }
                (OK, vec![2, 0])
            }
            _ => (NOT_SUPPORTED, vec![]),
        })
    }

    pub(crate) fn smb_login(&mut self, ctx: &mut Ctx, d: &mut Desk, a: Answer) -> Vec<AppAction> {
        let Role::Smb(s) = &mut d.role else { return vec![] };
        let Some((h, wrapped)) = s.waiting.take() else { return vec![] };
        let r = match a {
            Answer::Challenge(m) => (MORE, setup_body(&if wrapped { spnego::response(1, Some(&m)) } else { m })),
            Answer::Verdict(Ok(who)) => {
                ctx.log(Layer::App, format!("ファイル共有: {} がログオン (ディレクトリで確認)", who.name));
                s.welcome(who, self.office.require_tls, &if wrapped { spnego::response(0, None) } else { vec![] })
            }
            Answer::Verdict(Err(e)) => {
                ctx.notice(4, "SMB", format!("ログオン失敗: {e}"));
                (LOGON_FAILURE, vec![])
            }
        };
        vec![AppAction::Write(framed(s.respond(&h, r, true)))]
    }
}

/// Wildcards of file names.
fn fits(mask: &str, name: &str) -> bool {
    fn go(m: &[char], n: &[char]) -> bool {
        match (m.first(), n.first()) {
            (None, None) => true,
            (Some('*'), _) => go(&m[1..], n) || (!n.is_empty() && go(m, &n[1..])),
            (Some('?'), Some(_)) => go(&m[1..], &n[1..]),
            (Some(a), Some(b)) => a == b && go(&m[1..], &n[1..]),
            _ => false,
        }
    }
    let low = |s: &str| s.to_lowercase().chars().collect::<Vec<_>>();
    mask.is_empty() || mask == "*.*" || go(&low(mask), &low(name))
}

// --- client -------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Task {
    List(String),
    Get(String, String),
    Put(String, Vec<u8>),
    Shares,
    Delete(String),
    Rename(String, String),
    Folder(String),
}

#[derive(Debug)]
pub(crate) struct Client {
    host: String,
    share: String,
    user: String,
    domain: String,
    password: String,
    random: [u8; 8],
    tasks: Vec<Task>,
    header: Header,
    crypto: Crypto,
    /// Insist on encryption.
    encrypt: bool,
    /// A ticket for this server, and the key that goes with it.
    pub ticket: Option<(Vec<u8>, [u8; 16])>,
    /// Settings of the domain are fetched.
    policy: bool,
    /// Known without asking the DNS.
    address: Option<IpAddr>,
    file: [u8; 16],
    /// Data of the file on its way, in or out.
    data: Vec<u8>,
    sent: usize,
    text: String,
}

impl Client {
    pub fn host(&self) -> &str {
        &self.host
    }

    fn request(&mut self, command: u16, body: Vec<u8>) -> AppAction {
        self.header.command = command;
        self.header.message += 1;
        let mut b = self.header.encode();
        b.extend(body);
        if command == SETUP {
            self.crypto.logged_in(&b);
        } else if self.crypto.on {
            b = self.crypto.seal(self.header.session, &b);
        } else {
            self.crypto.sign(&mut b);
        }
        AppAction::Write(framed(b))
    }

    pub fn start(&mut self) -> Vec<AppAction> {
        let mut b: Vec<u8> = vec![];
        let salt = crate::crypt::sha256(&[&self.random]);
        le![b; 2 => 36, 2 => 5, 2 => 1, 2 => 0, 4 => 0x40, 8 => 0x5959, 8 => 0x5959, 4 => 112, 2 => 2, 2 => 0, 2 => 0x202, 2 => 0x210, 2 => 0x300, 2 => 0x302, 2 => 0x311];
        b.resize(48, 0);
        b.extend(smb3::hello_contexts(&salt, &[2, 1]));
        // (the first message has number 0)
        self.header.message = 0;
        let mut p = self.header.encode();
        p.extend(b);
        self.crypto = Crypto::new(false);
        self.crypto.said_hello(&p);
        vec![AppAction::Write(framed(p))]
    }

    fn setup(&mut self, token: Vec<u8>) -> AppAction {
        let mut b = vec![];
        le![b; 2 => 25, 1 => 0, 1 => 1, 4 => 0, 4 => 0, 2 => 88, 2 => token.len(), 8 => 0];
        b.extend(token);
        self.request(SETUP, b)
    }

    /// Ask a pipe.
    fn pipe(&mut self, data: &[u8]) -> AppAction {
        let mut b = vec![];
        le![b; 2 => 57, 2 => 0, 4 => smb3::PIPE];
        b.extend(self.file);
        le![b; 4 => 120, 4 => data.len(), 4 => 0, 4 => 120, 4 => 0, 4 => 65536, 4 => 1, 4 => 0];
        b.extend(data);
        self.request(IOCTL, b)
    }

    fn create(&mut self, name: &str, access: u32, how: u32, options: u32) -> AppAction {
        let n = wide(&name.trim_matches('/').replace('/', "\\"));
        let mut b = vec![];
        le![b; 2 => 57, 2 => 0, 4 => 2, 8 => 0, 8 => 0, 4 => access, 4 => 0x80, 4 => 7, 4 => how, 4 => options, 2 => 120, 2 => n.len(), 4 => 0, 4 => 0];
        b.extend(&n);
        if n.is_empty() {
            b.push(0);
        }
        self.request(CREATE, b)
    }

    fn close(&mut self) -> AppAction {
        let mut b = vec![];
        le![b; 2 => 24, 2 => 0, 4 => 0];
        b.extend(self.file);
        self.request(CLOSE, b)
    }

    fn read(&mut self) -> AppAction {
        let mut b = vec![];
        le![b; 2 => 49, 2 => 80, 4 => CHUNK, 8 => self.data.len()];
        b.extend(self.file);
        b.resize(49, 0);
        self.request(READ, b)
    }

    fn write(&mut self) -> AppAction {
        let part = self.data[self.sent..(self.sent + CHUNK).min(self.data.len())].to_vec();
        let mut b = vec![];
        le![b; 2 => 49, 2 => 112, 4 => part.len(), 8 => self.sent];
        b.extend(self.file);
        b.resize(48, 0);
        b.extend(&part);
        self.sent += part.len();
        self.request(WRITE, b)
    }

    /// Begin with the next task.
    fn next(&mut self) -> Option<AppAction> {
        (self.data, self.sent) = (vec![], 0);
        Some(match self.tasks.first()?.clone() {
            Task::List(d) => self.create(&d, 0x100081, 1, 1),
            Task::Get(f, _) => self.create(&f, 0x120089, 1, 0x40),
            Task::Put(f, text) => {
                self.data = text;
                self.create(&f, 0x120196, 5, 0x40)
            }
            Task::Shares => self.create("srvsvc", 0x12019f, 1, 0),
            Task::Delete(f) => self.create(&f, 0x110080, 1, 0x1000),
            Task::Rename(f, _) => self.create(&f, 0x110080, 1, 0),
            Task::Folder(d) => self.create(&d, 0x100081, 2, 1),
        })
    }
}

impl IpNode {
    /// A file of this device by name.
    pub(crate) fn file(&self, name: &str) -> Option<String> {
        self.linux.files.get(name).or_else(|| self.linux.files.get(name.trim_start_matches('/'))).cloned().or_else(|| (name == "readme.txt").then(|| crate::ftp::README.into()))
    }

    pub(crate) fn smb_client(&mut self, ctx: &mut Ctx, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        while let Some(mut b) = unframe(&mut d.rx) {
            let Role::SmbClient(c) = &mut d.role else { break };
            let sealed = b.starts_with(b"\xfdSMB");
            if sealed {
                b = c.crypto.open(&b).unwrap_or_default();
            }
            if sealed != c.crypto.on || (b.len() > 20 && u32at(&b, 16) & 8 != 0 && u16at(&b, 12) != SETUP && !c.crypto.genuine(&b)) {
                self.desk_finish(ctx, d, "ファイル共有: 応答が改ざんされています (署名か暗号が違う)");
                return vec![AppAction::Close];
            }
            let Some(h) = Header::decode(&b) else { continue };
            let p = &b[64..];
            let blob = |off: usize, len: usize| b.get(off..off.checked_add(len)?).map(<[u8]>::to_vec).unwrap_or_default().into();
            let done = |c: &mut Client, line: String| {
                let _ = writeln!(c.text, "{line}");
                c.tasks.remove(0);
            };
            let task = c.tasks.first().cloned();
            let bad = h.status != OK && !(h.command == SETUP && h.status == MORE) && !(h.command == DIR && h.status == NO_MORE_FILES) && !(h.command == READ && h.status == END_OF_FILE);
            if bad {
                let why = status_text(h.status);
                if matches!(h.command, NEGOTIATE | SETUP | TREE) {
                    self.desk_finish(ctx, d, format!("ファイル共有に接続できません: {why}"));
                    out.push(AppAction::Close);
                    return out;
                }
                let name = match &task {
                    Some(Task::Shares) => "共有の一覧".into(),
                    Some(Task::List(n) | Task::Get(n, _) | Task::Put(n, _) | Task::Delete(n) | Task::Rename(n, _) | Task::Folder(n)) => n.clone(),
                    None => String::new(),
                };
                done(c, format!("{name}: {why}"));
                if h.command != CREATE && h.command != CLOSE {
                    c.tasks.insert(0, Task::List("\0".into())); // only close
                    out.push(c.close());
                    continue;
                }
            } else {
                match h.command {
                    NEGOTIATE => {
                        c.crypto.said_hello(&b);
                        c.crypto.dialect = u16at(p, 4);
                        c.crypto.cipher = match c.crypto.dialect {
                            0x311 => smb3::contexts(b.get(u32at(p, 60) as usize..).unwrap_or(&[])).iter().find(|c| c.0 == 2).map_or(0, |c| u16at(&c.1, 2)),
                            0x300.. if u32at(p, 24) & 0x40 != 0 => 1,
                            _ => 0,
                        };
                        if let Some((token, k)) = c.ticket.take() {
                            out.push(c.setup(spnego::init(Some(&token), true)));
                            c.crypto.agree(&k);
                            continue;
                        }
                        out.push(c.setup(spnego::init(Some(&ntlm::negotiate()), false)));
                        continue;
                    }
                    SETUP if h.status == MORE => {
                        c.header.session = h.session;
                        c.crypto.logged_in(&b);
                        let token: Option<Vec<u8>> = blob(u16at(p, 4).into(), u16at(p, 6).into());
                        match ntlm::authenticate(&token.unwrap_or_default(), &c.user, &c.domain, &c.password, c.random) {
                            Some((m, k)) => {
                                out.push(c.setup(spnego::response(1, Some(&m))));
                                c.crypto.agree(&k);
                            }
                            None => {
                                self.desk_finish(ctx, d, "ファイル共有: サーバの応答がわかりません");
                                return vec![AppAction::Close];
                            }
                        }
                        continue;
                    }
                    SETUP => {
                        c.header.session = h.session;
                        // (a server that asked the directory does not know the key, so it cannot sign)
                        if h.flags & 8 == 0 {
                            c.crypto.new_login();
                        }
                        c.crypto.on = c.crypto.can_encrypt() && (c.encrypt || u16at(p, 2) & 4 != 0);
                        if c.encrypt && !c.crypto.on {
                            self.desk_finish(ctx, d, "ファイル共有: 相手が暗号化に対応していません");
                            return vec![AppAction::Close];
                        }
                        let path = wide(&format!("\\\\{}\\{}", c.host, c.share));
                        let mut r = vec![];
                        le![r; 2 => 9, 2 => 0, 2 => 72, 2 => path.len()];
                        r.extend(path);
                        out.push(c.request(TREE, r));
                        continue;
                    }
                    TREE => {
                        c.header.tree = h.tree;
                        c.crypto.on |= u32at(p, 4) & 0x8000 != 0 && c.crypto.can_encrypt();
                    }
                    CREATE => {
                        c.file.copy_from_slice(p.get(64..80).unwrap_or(&[0; 16]));
                        out.push(match &task {
                            Some(Task::List(_)) => {
                                let mask = wide("*");
                                let mut r = vec![];
                                le![r; 2 => 33, 1 => 37, 1 => 0, 4 => 0];
                                r.extend(c.file);
                                le![r; 2 => 96, 2 => mask.len(), 4 => 65536];
                                r.extend(mask);
                                c.request(DIR, r)
                            }
                            Some(Task::Shares) => c.pipe(&smb3::bind()),
                            Some(Task::Get(..)) => c.read(),
                            Some(Task::Put(..)) if !c.data.is_empty() => c.write(),
                            Some(Task::Rename(_, to)) => {
                                let to = wide(&to.trim_matches('/').replace('/', "\\"));
                                let mut r = vec![];
                                le![r; 2 => 33, 1 => 1, 1 => 10, 4 => 20 + to.len(), 2 => 96, 2 => 0, 4 => 0];
                                r.extend(c.file);
                                le![r; 8 => 0, 8 => 0, 4 => to.len()];
                                r.extend(to);
                                c.request(SET, r)
                            }
                            _ => c.close(),
                        });
                        continue;
                    }
                    IOCTL => {
                        let data = b.get(u32at(p, 32) as usize..).unwrap_or(&[]);
                        out.push(if data.get(2) == Some(&12) {
                            let ask = smb3::ask_shares(&c.host);
                            c.pipe(&ask)
                        } else {
                            match smb3::read_shares(data) {
                                Some(list) => list.iter().for_each(|x| {
                                    let _ = writeln!(c.text, "  {:<16} {:<8} {}", x.name, match x.kind & 0xff { 0 => "フォルダ", 1 => "プリンタ", _ => "IPC" }, x.comment);
                                }),
                                None => c.text.push_str("一覧を読めません\n"),
                            }
                            c.close()
                        });
                        continue;
                    }
                    DIR if h.status == OK => {
                        let list: Option<Vec<u8>> = blob(u16at(p, 2).into(), u32at(p, 4) as usize);
                        let (list, mut at) = (list.unwrap_or_default(), 0);
                        loop {
                            let e = &list[at.min(list.len())..];
                            let n = u32at(e, 60) as usize;
                            let name = narrow(e.get(104..104 + n).unwrap_or(&[]));
                            let folder = u32at(e, 56) & 0x10 != 0;
                            if !matches!(name.as_str(), "." | ".." | "") {
                                let _ = writeln!(c.text, "  {:<30} {}", name, if folder { "<フォルダ>".into() } else { format!("{} バイト", u64at(e, 40)) });
                            }
                            match u32at(e, 0) as usize {
                                0 => break,
                                n => at += n,
                            }
                        }
                        out.push(c.close());
                        continue;
                    }
                    READ if h.status == OK => {
                        let part: Option<Vec<u8>> = blob(p[2].into(), u32at(p, 4) as usize);
                        c.data.extend(part.unwrap_or_default());
                        out.push(c.read());
                        continue;
                    }
                    WRITE if c.sent < c.data.len() => {
                        out.push(c.write());
                        continue;
                    }
                    DIR | READ | WRITE | SET => {
                        out.push(c.close());
                        continue;
                    }
                    CLOSE => match task {
                        Some(Task::List(_) | Task::Shares) | None => _ = (!c.tasks.is_empty()).then(|| c.tasks.remove(0)),
                        Some(Task::Get(f, to)) => {
                            let data = std::mem::take(&mut c.data);
                            done(c, format!("{f} を取得 ({} バイト) → {to}", data.len()));
                            if c.policy {
                                self.policy_apply(ctx, &String::from_utf8_lossy(&data));
                                let Role::SmbClient(c) = &mut d.role else { break };
                                c.text = self.show_policy();
                            } else {
                                self.linux.files.insert(to, crate::blob::pack(&data));
                            }
                        }
                        Some(Task::Put(f, t)) => done(c, format!("{f} に保存 ({} バイト)", t.len())),
                        Some(Task::Delete(f)) => done(c, format!("{f} を削除")),
                        Some(Task::Rename(f, to)) => done(c, format!("{f} → {to}")),
                        Some(Task::Folder(f)) => done(c, format!("フォルダ {f} を作成")),
                    },
                    _ => {}
                }
            }
            let Role::SmbClient(c) = &mut d.role else { break };
            match c.next() {
                Some(a) => out.push(a),
                None => {
                    let text = std::mem::take(&mut c.text);
                    self.desk_finish(ctx, d, text);
                    out.push(AppAction::Close);
                    return out;
                }
            }
        }
        out
    }

    pub(crate) fn smb_command(&mut self, ctx: &mut Ctx, sink: CommandSink, words: &[&str]) -> Option<(String, bool)> {
        let (cmd, rest) = words.split_first()?;
        if matches!(words, ["show", "smb" | "shares", ..]) {
            return Some((self.show_shares(), false));
        }
        if *cmd != "smbclient" {
            return None;
        }
        let usage = || Some(("使い方: smbclient -L <サーバ> (共有の一覧)  /  smbclient //<サーバ>/<共有> [-e (暗号化)] [-U ユーザー%パスワード] -c \"<命令>[; …]\"\n命令: ls [フォルダ] / get <ファイル> [名前] / put <ファイル> [名前] / rm <ファイル> / rename <前> <後> / mkdir <フォルダ>".to_string(), false));
        let (mut target, mut commands, mut list, mut encrypt) = ("", String::from("ls"), false, self.office.secure);
        let (mut user, mut password) = self.who();
        let (mut it, mut other) = (rest, false);
        while let Some((w, r)) = it.split_first() {
            it = r;
            match (*w, r.first()) {
                ("-U", Some(u)) => {
                    let (a, b) = u.split_once('%').unwrap_or((u, ""));
                    other = true;
                    (user, password, it) = (a.into(), b.into(), &r[1..]);
                }
                ("-L", _) => list = true,
                ("-e", _) => encrypt = true,
                ("-c", Some(_)) => {
                    commands = r.join(" ").replace(['"', '\''], "");
                    break;
                }
                _ => target = w,
            }
        }
        let drive = self.rt.desk.drives.get(&target.to_uppercase()).cloned();
        let path = drive.as_deref().unwrap_or(target).replace('\\', "/");
        let path = path.trim_start_matches('/');
        let (host, share) = if list { (path.trim_matches('/'), "IPC$") } else { path.split_once('/').unwrap_or(("", "")) };
        if host.is_empty() || share.is_empty() {
            return usage();
        }
        let mut tasks = if list { vec![Task::Shares] } else { vec![] };
        for c in commands.split(';').filter(|_| !list) {
            let w: Vec<&str> = c.split_whitespace().collect();
            tasks.push(match w[..] {
                ["ls" | "dir"] => Task::List(String::new()),
                ["ls" | "dir", d] => Task::List(d.into()),
                ["get", f] => Task::Get(f.into(), f.rsplit('/').next().unwrap_or(f).into()),
                ["get", f, to] => Task::Get(f.into(), to.into()),
                ["put", f] | ["put", f, _] => match self.file(f) {
                    Some(t) => Task::Put(w.get(2).unwrap_or(&f).to_string(), crate::blob::unpack(&t)),
                    None => return Some((format!("{f} というファイルはありません"), false)),
                },
                ["rm" | "del", f] => Task::Delete(f.into()),
                ["rename" | "mv", a, b] => Task::Rename(a.into(), b.into()),
                ["mkdir", d] => Task::Folder(d.into()),
                [] => continue,
                _ => return usage(),
            });
        }
        let domain = match user.split_once('\\') {
            Some((d, u)) => {
                let d = d.to_string();
                user = u.into();
                d
            }
            None => self.office.domain.split('.').next().unwrap_or("").to_uppercase(),
        };
        let random = std::array::from_fn(|_| self.rand() as u8);
        let header = Header { command: 0, status: 0, flags: 0, message: 0, tree: 0, session: 0, credits: 31 };
        let c = Client { host: host.into(), share: share.into(), user, domain, password, random, tasks, header, crypto: Crypto::new(false), encrypt, ticket: None, policy: false, address: None, file: [0; 16], data: vec![], sent: 0, text: String::new() };
        let c = if other { Err(c) } else { self.smb_with_ticket(ctx, c, Some(sink)) };
        if let Err(c) = c {
            self.smb_connect(ctx, c, Some(sink));
        }
        Some((String::new(), true))
    }

    pub(crate) fn smb_connect(&mut self, ctx: &mut Ctx, c: Client, sink: Option<CommandSink>) {
        let (host, address) = (c.host.clone(), c.address);
        let role = Role::SmbClient(Box::new(c));
        match address {
            Some(ip) => {
                let job = self.desk_job(ctx, SMB_PORT, role, sink);
                self.desk_go(ctx, job, Ok(ip));
            }
            None => {
                let text = self.desk_connect(ctx, &host, SMB_PORT, role, sink);
                match sink {
                    Some(s) if !text.is_empty() => self.ping_line(ctx, Some(s), text),
                    _ => {}
                }
            }
        }
    }

    /// Ask the server of the domain for its settings.
    pub(crate) fn policy_fetch(&mut self, ctx: &mut Ctx, sink: Option<CommandSink>) {
        let Some(server) = self.office.directory_server else { return };
        let (user, password) = self.who();
        let random = std::array::from_fn(|_| self.rand() as u8);
        let header = Header { command: 0, status: 0, flags: 0, message: 0, tree: 0, session: 0, credits: 31 };
        let tasks = vec![Task::Get(format!("{}/policies.ini", self.office.domain), String::new())];
        let domain = self.office.domain.split('.').next().unwrap_or("").to_uppercase();
        let c = Client {
            host: self.office.domain.clone(), share: "SYSVOL".into(), user, domain, password, random, tasks, header, crypto: Crypto::new(false), encrypt: false, ticket: None, policy: true,
            address: Some(server.into()), file: [0; 16], data: vec![], sent: 0, text: String::new(),
        };
        if let Err(c) = self.smb_with_ticket(ctx, c, sink) {
            self.smb_connect(ctx, c, sink);
        }
    }

    fn all_shares(&self) -> Vec<Share> {
        let mut v = self.office.shares.clone();
        if self.is_dc() {
            v.push(Share { name: "SYSVOL".into(), path: "sysvol".into(), read_only: true, ..Default::default() });
            v.push(Share { name: "NETLOGON".into(), path: format!("sysvol/{}/scripts", self.office.domain), read_only: true, ..Default::default() });
        }
        v
    }

    /// Windows does not care about upper and lower case in names.
    fn any_case(&self, name: String) -> String {
        if name.is_empty() || self.linux.files.contains_key(&name) {
            return name;
        }
        let low = name.to_lowercase();
        let found = self.linux.files.keys().filter_map(|k| {
            let l = k.to_lowercase();
            (l == low || l.starts_with(&format!("{low}/"))).then(|| k.get(..name.len()).map(str::to_string))?
        }).next();
        found.unwrap_or(name)
    }

    /// Who keeps the shares of the domain (MS-DFSC).
    fn dfs(&self, ctx: &Ctx, name: &str) -> Option<Vec<u8>> {
        let (dns, net, host) = (self.office.domain.to_lowercase(), self.netbios(), self.dc_name(ctx));
        let parts: Vec<&str> = name.split('\\').filter(|p| !p.is_empty()).collect();
        let mine = |d: &str| d.eq_ignore_ascii_case(&dns) || d.eq_ignore_ascii_case(&net);
        // (texts of every entry, whether it is a list of names)
        let (entries, names, consumed) = match parts[..] {
            [] => (vec![vec![format!("\\{net}")], vec![format!("\\{dns}")]], true, 0),
            [d] if mine(d) => (vec![vec![format!("\\{d}"), format!("\\{host}")]], true, 0),
            [d, s, ..] if mine(d) && ["sysvol", "netlogon"].contains(&s.to_lowercase().as_str()) => {
                let p = format!("\\{d}\\{s}");
                let n = 2 * p.encode_utf16().count();
                (vec![vec![p.clone(), p, format!("\\{host}\\{s}")]], false, n)
            }
            _ => return None,
        };
        let mut b = vec![];
        le![b; 2 => consumed, 2 => entries.len(), 4 => if names { 0 } else { 2 }];
        let (size, mut texts, start) = (34, vec![], b.len());
        for (i, e) in entries.iter().enumerate() {
            let places: Vec<usize> = e.iter().map(|t| {
                let at = (entries.len() - i) * size + texts.len();
                texts.extend(wide(&format!("{t}\0")));
                at
            }).collect();
            le![b; 2 => 3, 2 => size, 2 => 0, 2 => if names { 2 } else { 0 }, 4 => 600, 2 => places[0]];
            if names {
                le![b; 2 => e.len() - 1, 2 => places.get(1).copied().unwrap_or(0)];
            } else {
                le![b; 2 => places[1], 2 => places[2]];
            }
            b.resize(start + (i + 1) * size, 0);
        }
        b.extend(texts);
        Some(b)
    }

    pub(crate) fn share_list(&self) -> Vec<ShareInfo> {
        let shares = self.all_shares().into_iter().map(|x| ShareInfo { name: x.name.clone(), comment: if x.read_only { "読み取り専用".into() } else { String::new() }, kind: 0 });
        shares.chain([ShareInfo { name: "IPC$".into(), comment: "IPC Service".into(), kind: 0x8000_0003 }]).collect()
    }

    pub fn show_shares(&self) -> String {
        if !self.office.smb {
            return "ファイル共有は無効です\n".into();
        }
        let mut s = String::new();
        for x in &self.office.shares {
            let or = |v: &[String], none: &str| if v.is_empty() { none.to_string() } else { v.join(", ") };
            let write = if x.read_only { "読み取り専用".into() } else { format!("書き込み: {}", or(&x.writers, "使える人全員")) };
            let _ = writeln!(s, "{:<12} /{:<12} 使える人: {} / {write}{}", x.name, x.path, or(&x.allowed, "ログオンできる人全員"), if x.encrypt || self.office.require_tls { " / 暗号化が必要" } else { "" });
        }
        if s.is_empty() { "共有フォルダがありません\n".into() } else { s }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntlm_login() {
        // [MS-NLMP] 4.2.4: User / Domain / Password
        let c = ntlm::challenge(&[1, 2, 3, 4, 5, 6, 7, 8], "Server", "corp.example");
        let (m, k) = ntlm::authenticate(&c, "User", "Domain", "Password", [0xaa; 8]).unwrap();
        let l = ntlm::Login::decode(&spnego::response(1, Some(&m))).unwrap();
        assert_eq!(l.user, "User");
        assert_eq!(l.check(&[1, 2, 3, 4, 5, 6, 7, 8], &ntlm::nt_hash(&ntlm::wide("Password"))), Some(k));
        assert_eq!(l.check(&[1, 2, 3, 4, 5, 6, 7, 8], &ntlm::nt_hash(&ntlm::wide("password"))), None);
        assert!(fits("*.txt", "A.TXT") && fits("a?c*", "abcd") && !fits("*.txt", "a.doc"));
    }
}
