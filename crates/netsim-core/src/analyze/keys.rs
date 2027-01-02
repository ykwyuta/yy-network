//! Secrets of the TLS connections in the simulated network, and reading the
//! records with them. Real browsers and servers write the same into the file
//! named by SSLKEYLOGFILE.

use ring::{aead, hkdf, hmac};
use std::collections::HashMap;
use std::fmt::Write;
use std::sync::Mutex;

const MAX: usize = 20_000;

/// By label and client random.
type Secrets = HashMap<(String, Vec<u8>), Vec<u8>>;

#[derive(Default)]
pub struct KeyStore(Mutex<Secrets>);

impl std::fmt::Debug for KeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyStore")
    }
}

impl rustls::KeyLog for KeyStore {
    fn log(&self, label: &str, random: &[u8], secret: &[u8]) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= MAX {
            m.clear();
        }
        m.insert((label.into(), random.into()), secret.into());
    }
}

impl KeyStore {
    fn get(&self, label: &str, random: &[u8]) -> Option<Vec<u8>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).get(&(label.to_string(), random.to_vec())).cloned()
    }

    /// In the format of SSLKEYLOGFILE, which Wireshark reads.
    pub fn export(&self) -> String {
        let hex = |b: &[u8]| b.iter().fold(String::new(), |mut s, x| {
            _ = write!(s, "{x:02x}");
            s
        });
        let mut v: Vec<String> = self.0.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|((l, r), s)| format!("{l} {} {}\n", hex(r), hex(s))).collect();
        v.sort();
        v.concat()
    }
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label of TLS 1.3.
fn expand(alg: hkdf::Algorithm, secret: &[u8], label: &str, n: usize) -> Option<Vec<u8>> {
    let label = format!("tls13 {label}");
    let info = [&(n as u16).to_be_bytes()[..], &[label.len() as u8], label.as_bytes(), &[0]].concat();
    let mut out = vec![0; n];
    hkdf::Prk::new_less_safe(alg, secret).expand(&[&info], Len(n)).ok()?.fill(&mut out).ok()?;
    Some(out)
}

/// The pseudorandom function of TLS 1.2.
fn prf(alg: hmac::Algorithm, secret: &[u8], seed: &[u8], n: usize) -> Vec<u8> {
    let key = hmac::Key::new(alg, secret);
    let (mut a, mut out) = (hmac::sign(&key, seed), vec![]);
    while out.len() < n {
        out.extend(hmac::sign(&key, &[a.as_ref(), seed].concat()).as_ref());
        a = hmac::sign(&key, a.as_ref());
    }
    out.truncate(n);
    out
}

/// (cipher, key length, SHA-384?)
fn suite(s: u16) -> Option<(&'static aead::Algorithm, usize, bool)> {
    Some(match s {
        0x1301 | 0xc02b | 0xc02f => (&aead::AES_128_GCM, 16, false),
        0x1302 | 0xc02c | 0xc030 => (&aead::AES_256_GCM, 32, true),
        0x1303 | 0xcca8 | 0xcca9 => (&aead::CHACHA20_POLY1305, 32, false),
        _ => return None,
    })
}

#[derive(Default)]
struct Side {
    key: Option<(aead::LessSafeKey, Vec<u8>)>,
    secret: Vec<u8>,
    seq: u64,
    encrypted: bool,
    application: bool,
    /// Handshake messages that are not complete.
    rest: Vec<u8>,
}

/// One TLS connection, as an observer with the secrets sees it.
#[derive(Default)]
pub(crate) struct Tls {
    /// Which side of the stream sent the Client Hello.
    client: usize,
    random: Vec<u8>,
    server_random: Vec<u8>,
    suite: u16,
    v13: bool,
    sides: [Side; 2],
}

impl Tls {
    /// A record (with its header). Gives kind and content if it was encrypted
    /// and can be read.
    pub fn record(&mut self, keys: &KeyStore, side: usize, r: &[u8]) -> Option<(u8, Vec<u8>)> {
        let (kind, body) = (*r.first()?, r.get(5..)?);
        if kind == 22 && !self.sides[side].encrypted && self.hello(side, body).is_some() {
            return None;
        }
        if kind == 20 {
            // (in TLS 1.3 it means nothing)
            if !self.v13 {
                self.sides[side].encrypted = true;
                self.sides[side].seq = 0;
                self.derive12(keys, side);
            }
            return None;
        }
        if self.v13 && kind != 23 || !self.v13 && !self.sides[side].encrypted {
            return None;
        }
        if self.v13 && self.sides[side].key.is_none() {
            self.sides[side].encrypted = true;
            self.derive13(keys, side)?;
        }
        let v13 = self.v13;
        let s = &mut self.sides[side];
        let (key, iv) = s.key.as_ref()?;
        let mut nonce = [0; 12];
        let (aad, mut data) = if v13 || iv.len() == 12 {
            nonce.copy_from_slice(iv);
            nonce[4..].iter_mut().zip(s.seq.to_be_bytes()).for_each(|(a, b)| *a ^= b);
            (r[..5].to_vec(), body.to_vec())
        } else {
            nonce[..4].copy_from_slice(iv);
            nonce[4..].copy_from_slice(body.get(..8)?);
            (vec![], body[8..].to_vec())
        };
        let aad = if v13 { aad } else {
            let n = data.len().checked_sub(16)? as u16;
            [&s.seq.to_be_bytes()[..], &r[..3], &n.to_be_bytes()].concat()
        };
        let n = key.open_in_place(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(aad), &mut data).ok()?.len();
        s.seq += 1;
        data.truncate(n);
        let mut inner = kind;
        if v13 {
            let end = data.iter().rposition(|b| *b != 0)?;
            inner = data[end];
            data.truncate(end);
        }
        if v13 && inner == 22 {
            s.rest.extend(&data);
            while s.rest.len() >= 4 {
                let n = 4 + (usize::from(s.rest[1]) << 16 | usize::from(s.rest[2]) << 8 | usize::from(s.rest[3]));
                if s.rest.len() < n {
                    break;
                }
                let t = s.rest[0];
                s.rest.drain(..n);
                if t == 20 {
                    // after Finished come the other keys
                    s.application = true;
                    s.key = None;
                } else if t == 24 {
                    let (_, _, big) = suite(self.suite)?;
                    s.secret = expand(if big { hkdf::HKDF_SHA384 } else { hkdf::HKDF_SHA256 }, &s.secret, "traffic upd", s.secret.len())?;
                    s.key = keys13(self.suite, &s.secret);
                    s.seq = 0;
                }
            }
        }
        Some((inner, data))
    }

    /// Some: it was one of the hellos.
    fn hello(&mut self, side: usize, b: &[u8]) -> Option<()> {
        let kind = *b.first()?;
        let random = b.get(6..38)?;
        let n = usize::from(*b.get(38)?);
        match kind {
            1 => {
                *self = Tls { client: side, random: random.into(), ..Default::default() };
            }
            2 => {
                let p = b.get(39 + n..)?;
                self.server_random = random.into();
                self.suite = u16::from_be_bytes([*p.first()?, *p.get(1)?]);
                let mut e = p.get(5..).unwrap_or(&[]);
                while let [a, b, c, d, rest @ ..] = e {
                    let n = usize::from(*c) << 8 | usize::from(*d);
                    self.v13 |= (*a, *b) == (0, 43) && rest.get(..2) == Some(&[3, 4]);
                    e = rest.get(n..).unwrap_or(&[]);
                }
            }
            _ => return None,
        }
        Some(())
    }

    fn derive13(&mut self, keys: &KeyStore, side: usize) -> Option<()> {
        let label = match (side == self.client, self.sides[side].application) {
            (true, false) => "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            (false, false) => "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            (true, true) => "CLIENT_TRAFFIC_SECRET_0",
            (false, true) => "SERVER_TRAFFIC_SECRET_0",
        };
        let secret = keys.get(label, &self.random)?;
        let s = &mut self.sides[side];
        s.key = keys13(self.suite, &secret);
        s.secret = secret;
        s.seq = 0;
        Some(())
    }

    fn derive12(&mut self, keys: &KeyStore, side: usize) -> Option<()> {
        let master = keys.get("CLIENT_RANDOM", &self.random)?;
        let (alg, n, big) = suite(self.suite)?;
        let iv = if n == 32 && !big { 12 } else { 4 };
        let block = prf(if big { hmac::HMAC_SHA384 } else { hmac::HMAC_SHA256 }, &master, &[b"key expansion", &self.server_random[..], &self.random].concat(), 2 * (n + iv));
        let i = usize::from(side != self.client);
        let key = aead::UnboundKey::new(alg, &block[i * n..(i + 1) * n]).ok()?;
        let at = 2 * n + i * iv;
        self.sides[side].key = Some((aead::LessSafeKey::new(key), block[at..at + iv].to_vec()));
        Some(())
    }
}

fn keys13(s: u16, secret: &[u8]) -> Option<(aead::LessSafeKey, Vec<u8>)> {
    let (alg, n, big) = suite(s)?;
    let h = if big { hkdf::HKDF_SHA384 } else { hkdf::HKDF_SHA256 };
    let key = aead::UnboundKey::new(alg, &expand(h, secret, "key", n)?).ok()?;
    Some((aead::LessSafeKey::new(key), expand(h, secret, "iv", 12)?))
}
