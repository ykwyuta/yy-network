//! What SMB 3 adds ([MS-SMB2]): keys derived for every purpose, AES-CMAC
//! signatures, encrypted messages; and the list of shares (DCE/RPC).

use crate::crypt::{hmac_sha256, Cipher};
use crate::decode::Rd;
use crate::smb::{ntlm::{narrow, wide}, sign, u16at, u32at, u64at};
use ccm::aead::{Aead, KeyInit, Payload};

type Ccm11 = ccm::Ccm<aes::Aes128, ccm::consts::U16, ccm::consts::U11>;
type Key16 = [u8; 16];

const CCM: u16 = 1;
const GCM: u16 = 2;
pub(crate) const PIPE: u32 = 0x0011_c017;
pub(crate) const VALIDATE: u32 = 0x0014_0204;

/// The protection of one connection with one session, on either side.
#[derive(Debug)]
pub(crate) struct Crypto {
    pub dialect: u16,
    pub cipher: u16,
    server: bool,
    /// Hash over the messages of the hello, and of the login after it.
    hello: [u8; 64],
    login: [u8; 64],
    signing: Option<Key16>,
    out: Key16,
    inn: Key16,
    nonce: u64,
    /// From now on everything we send is encrypted.
    pub on: bool,
}

fn kdf(key: &Key16, label: &[u8], context: &[u8]) -> Key16 {
    hmac_sha256(key, &[&1u32.to_be_bytes(), label, &[0], context, &128u32.to_be_bytes()])[..16].try_into().unwrap()
}

fn chain(h: &mut [u8; 64], b: &[u8]) {
    let mut c = ring::digest::Context::new(&ring::digest::SHA512);
    c.update(h);
    c.update(b);
    h.copy_from_slice(c.finish().as_ref());
}

impl Default for Crypto {
    fn default() -> Crypto {
        Crypto::new(true)
    }
}

impl Crypto {
    pub fn new(server: bool) -> Crypto {
        Crypto { dialect: 0x210, cipher: 0, server, hello: [0; 64], login: [0; 64], signing: None, out: [0; 16], inn: [0; 16], nonce: 0, on: false }
    }
    pub fn said_hello(&mut self, b: &[u8]) {
        chain(&mut self.hello, b);
        self.login = self.hello;
    }
    pub fn new_login(&mut self) {
        self.login = self.hello;
        (self.signing, self.on) = (None, false);
    }
    pub fn logged_in(&mut self, b: &[u8]) {
        chain(&mut self.login, b);
    }
    pub fn has_key(&self) -> bool {
        self.signing.is_some()
    }
    pub fn can_encrypt(&self) -> bool {
        self.cipher != 0 && self.has_key()
    }
    /// The login is over: all keys come from its key.
    pub fn agree(&mut self, key: &Key16) {
        if *key == [0; 16] {
            return;
        }
        let (mine, yours) = match self.dialect {
            0x311 => (kdf(key, b"SMBS2CCipherKey\0", &self.login), kdf(key, b"SMBC2SCipherKey\0", &self.login)),
            _ => (kdf(key, b"SMB2AESCCM\0", b"ServerOut\0"), kdf(key, b"SMB2AESCCM\0", b"ServerIn \0")),
        };
        (self.out, self.inn) = if self.server { (mine, yours) } else { (yours, mine) };
        self.signing = Some(match self.dialect {
            0x311 => kdf(key, b"SMBSigningKey\0", &self.login),
            0x300.. => kdf(key, b"SMB2AESCMAC\0", b"SmbSign\0"),
            _ => *key,
        });
    }
    pub fn sign(&self, b: &mut [u8]) {
        let Some(k) = &self.signing else { return };
        if self.dialect < 0x300 {
            return sign(b, k);
        }
        let flags = u32at(b, 16) | 8;
        b[16..20].copy_from_slice(&flags.to_le_bytes());
        b[48..64].fill(0);
        let mac = crate::dot11crypt::aes_cmac(k, &[b]);
        b[48..64].copy_from_slice(&mac);
    }
    /// Was it signed with our key?
    pub fn genuine(&self, b: &[u8]) -> bool {
        let mut c = b.to_vec();
        self.sign(&mut c);
        self.signing.is_none() || c == b
    }
    pub fn seal(&mut self, session: u64, b: &[u8]) -> Vec<u8> {
        self.nonce += 1;
        let mut nonce = [0u8; 16];
        nonce[..8].copy_from_slice(&self.nonce.to_le_bytes());
        let mut head = nonce.to_vec();
        head.extend((b.len() as u32).to_le_bytes());
        head.extend([0, 0, 1, 0]);
        head.extend(session.to_le_bytes());
        let mut data = if self.cipher == GCM {
            Cipher::Aes256Gcm.seal(&self.out, nonce[..12].try_into().unwrap(), &head, b)
        } else {
            Ccm11::new(&self.out.into()).encrypt(nonce[..11].into(), Payload { msg: b, aad: &head }).expect("length")
        };
        let tag = data.split_off(b.len());
        [b"\xfdSMB", &tag[..], &head, &data].concat()
    }
    pub fn open(&self, b: &[u8]) -> Option<Vec<u8>> {
        if b.len() < 52 || !self.can_encrypt() {
            return None;
        }
        let (head, nonce) = (&b[20..52], &b[20..36]);
        let data = [&b[52..], &b[4..20]].concat();
        if self.cipher == GCM {
            Cipher::Aes256Gcm.open(&self.inn, nonce[..12].try_into().unwrap(), head, &data)
        } else {
            Ccm11::new(&self.inn.into()).decrypt(nonce[..11].into(), Payload { msg: &data, aad: head }).ok()
        }
    }

    /// Choose from what a client offers; the contexts of our answer.
    pub fn choose(&mut self, dialect: u16, caps: u32, offer: &[u8], salt: &[u8; 32]) -> Vec<u8> {
        self.dialect = dialect;
        self.cipher = 0;
        if dialect < 0x311 {
            if dialect >= 0x300 && caps & 0x40 != 0 {
                self.cipher = CCM;
            }
            return vec![];
        }
        let list = contexts(offer);
        if let Some((_, c)) = list.iter().find(|c| c.0 == 2) {
            let known = |x: &u16| matches!(*x, CCM | GCM);
            self.cipher = (0..usize::from(u16at(c, 0))).map(|i| u16at(c, 2 + 2 * i)).find(known).unwrap_or(0);
        }
        hello_contexts(salt, if self.cipher == 0 { &[] } else { std::slice::from_ref(&self.cipher) })
    }
}

/// SHA-512, a salt, and the ciphers.
pub(crate) fn hello_contexts(salt: &[u8; 32], ciphers: &[u16]) -> Vec<u8> {
    let mut hash = vec![1, 0, 32, 0, 1, 0];
    hash.extend(salt);
    let mut list = vec![(1u16, hash)];
    if !ciphers.is_empty() {
        let mut c = (ciphers.len() as u16).to_le_bytes().to_vec();
        c.extend(ciphers.iter().flat_map(|c| c.to_le_bytes()));
        list.push((2, c));
    }
    let mut b: Vec<u8> = vec![];
    for (id, d) in list {
        b.resize(b.len().next_multiple_of(8), 0);
        b.extend(id.to_le_bytes());
        b.extend((d.len() as u16).to_le_bytes());
        b.extend([0; 4]);
        b.extend(d);
    }
    b
}

pub(crate) fn contexts(mut b: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut v = vec![];
    while b.len() >= 8 {
        let n = usize::from(u16at(b, 2));
        v.push((u16at(b, 0), b.get(8..8 + n).unwrap_or(&[]).to_vec()));
        b = b.get((8 + n).next_multiple_of(8)..).unwrap_or(&[]);
    }
    v
}

// --- DCE/RPC: the server service -----------------------------------------------------------

const NDR: [u8; 20] = [4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0];
/// 4b324fc8-1670-01d3-1278-5a47bf6ee188 v3
const SRVSVC: [u8; 20] = [0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 1, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88, 3, 0, 0, 0];
const SHARE_ENUM: u16 = 15;

fn rpc(kind: u8, call: u32, body: &[u8]) -> Vec<u8> {
    let mut b = vec![5, 0, kind, 3, 0x10, 0, 0, 0];
    b.extend((body.len() as u16 + 16).to_le_bytes());
    b.extend([0, 0]);
    b.extend(call.to_le_bytes());
    b.extend(body);
    b
}

/// A string, or the place where a pointer leads.
fn string(b: &mut Vec<u8>, s: &str) {
    let w = wide(&format!("{s}\0"));
    let n = (w.len() as u32 / 2).to_le_bytes();
    b.extend([n, [0; 4], n].concat());
    b.extend(w);
    b.resize(b.len().next_multiple_of(4), 0);
}

pub(crate) struct ShareInfo {
    pub name: String,
    pub comment: String,
    /// Printer, IPC or a folder.
    pub kind: u32,
}

/// The answer of the pipe `srvsvc`.
pub(crate) fn srvsvc(b: &[u8], shares: &[ShareInfo]) -> Vec<u8> {
    let call = u32at(b, 12);
    match b.get(2) {
        Some(11 | 14) => {
            let n = b.get(24).copied().unwrap_or(0);
            let mut r = [&4280u16.to_le_bytes()[..], &4280u16.to_le_bytes(), &0x5959u32.to_le_bytes(), &13u16.to_le_bytes(), b"\\PIPE\\srvsvc\0"].concat();
            r.resize((r.len() + 16).next_multiple_of(4) - 16, 0);
            r.extend([n, 0, 0, 0]);
            let mut at = 28;
            for _ in 0..n {
                let m = usize::from(b.get(at + 2).copied().unwrap_or(0));
                let good = b.get(at + 4..at + 24) == Some(&SRVSVC) && (0..m).any(|i| b.get(at + 24 + 20 * i..at + 44 + 20 * i) == Some(&NDR));
                if good {
                    r.extend([0; 4]);
                    r.extend(NDR);
                } else {
                    r.extend([2, 0, 2, 0]); // refused: transfer syntaxes not supported
                    r.extend([0; 20]);
                }
                at += 24 + 20 * m;
            }
            rpc(if b[2] == 11 { 12 } else { 15 }, call, &r)
        }
        Some(0) if u16at(b, 22) == SHARE_ENUM => {
            let n = shares.len() as u32;
            let mut s = vec![];
            for v in [1, 1, 0x2_0000, n, 0x2_0004, n] {
                s.extend(u32::to_le_bytes(v));
            }
            for (i, x) in shares.iter().enumerate() {
                for v in [0x3_0000 + 8 * i as u32, x.kind, 0x3_0004 + 8 * i as u32] {
                    s.extend(v.to_le_bytes());
                }
            }
            shares.iter().for_each(|x| {
                string(&mut s, &x.name);
                string(&mut s, &x.comment);
            });
            for v in [n, 0, 0] {
                s.extend(u32::to_le_bytes(v));
            }
            let mut r = (s.len() as u32).to_le_bytes().to_vec();
            r.extend(&b[20..22]);
            r.extend([0, 0]);
            r.extend(s);
            rpc(2, call, &r)
        }
        // no such operation
        _ => rpc(3, call, &[&32u32.to_le_bytes()[..], &[0; 4], &0x1c01_0002u32.to_le_bytes(), &[0; 4]].concat()),
    }
}

pub(crate) fn bind() -> Vec<u8> {
    rpc(11, 1, &[&4280u16.to_le_bytes()[..], &4280u16.to_le_bytes(), &[0; 4], &[1, 0, 0, 0], &[0, 0, 1, 0], &SRVSVC, &NDR].concat())
}

pub(crate) fn ask_shares(host: &str) -> Vec<u8> {
    let mut s = 0x2_0000u32.to_le_bytes().to_vec();
    string(&mut s, &format!("\\\\{host}"));
    for v in [1, 1, 0x2_0004, 0, 0, u32::MAX, 0] {
        s.extend(u32::to_le_bytes(v));
    }
    let mut r = (s.len() as u32).to_le_bytes().to_vec();
    r.extend([0, 0, SHARE_ENUM as u8, 0]);
    r.extend(s);
    rpc(0, 2, &r)
}

/// The shares in the answer to `ask_shares`.
pub(crate) fn read_shares(b: &[u8]) -> Option<Vec<ShareInfo>> {
    if b.get(2) != Some(&2) {
        return None;
    }
    let mut r = Rd(b.get(24..)?);
    let n = u32at(r.take(24)?, 12) as usize;
    let kinds: Vec<u32> = (0..n).map(|_| r.take(12).map(|x| u32at(x, 4))).collect::<Option<_>>()?;
    let mut text = || {
        let n = u32at(r.take(12)?, 8) as usize * 2;
        let s = narrow(r.take(n)?);
        r.take(n.next_multiple_of(4) - n)?;
        Some(s.trim_end_matches('\0').to_string())
    };
    kinds.into_iter().map(|kind| Some(ShareInfo { name: text()?, comment: text()?, kind })).collect()
}

pub(crate) fn describe(b: &[u8]) -> String {
    format!("SMB3 暗号化されたメッセージ {} bytes (セッション {:x})", u32at(b, 36), u64at(b, 44))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree() {
        for (dialect, cipher) in [(0x300, CCM), (0x302, CCM), (0x311, GCM), (0x311, CCM)] {
            let (mut s, mut c) = (Crypto::new(true), Crypto::new(false));
            for x in [&mut s, &mut c] {
                (x.dialect, x.cipher) = (dialect, cipher);
                x.said_hello(b"hello");
                x.logged_in(b"login");
                x.agree(&[7; 16]);
            }
            let b = c.seal(5, b"a message");
            assert_eq!(s.open(&b).unwrap(), b"a message");
            let b = s.seal(5, b"an answer");
            assert_eq!(c.open(&b).unwrap(), b"an answer");
            let mut bad = b.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(c.open(&bad).is_none());
            let mut m = [&b"\xfeSMB"[..], &[0; 100]].concat();
            c.sign(&mut m);
            assert!(s.genuine(&m));
            m[80] = 1;
            assert!(!s.genuine(&m));
        }
    }

    #[test]
    fn shares_by_rpc() {
        let list = [ShareInfo { name: "docs".into(), comment: "共有".into(), kind: 0 }, ShareInfo { name: "IPC$".into(), comment: String::new(), kind: 0x8000_0003 }];
        assert_eq!(srvsvc(&bind(), &list)[2], 12);
        let got = read_shares(&srvsvc(&ask_shares("fs"), &list)).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].name.as_str(), got[0].comment.as_str(), got[1].kind), ("docs", "共有", 0x8000_0003));
    }
}
