//! Cryptography shared by the tunnels and the wireless LAN.

use curve25519_dalek::MontgomeryPoint;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::{digest, hmac, rand::SecureRandom};

pub(crate) type Key = [u8; 32];

pub(crate) fn public_key(private: &Key) -> Key {
    MontgomeryPoint::mul_base_clamped(*private).to_bytes()
}

/// X25519.
pub(crate) fn dh(private: &Key, public: &[u8]) -> Option<Key> {
    let p = MontgomeryPoint(public.try_into().ok()?);
    Some(p.mul_clamped(*private).to_bytes()).filter(|k| *k != [0; 32])
}

pub(crate) fn sha256(parts: &[&[u8]]) -> Key {
    let mut c = digest::Context::new(&digest::SHA256);
    parts.iter().for_each(|p| c.update(p));
    c.finish().as_ref().try_into().unwrap()
}

pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Key {
    let mut c = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    parts.iter().for_each(|p| c.update(p));
    c.sign().as_ref().try_into().unwrap()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Cipher {
    #[default]
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Cipher {
    pub const ALL: [Cipher; 2] = [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305];
    pub fn name(&self) -> &'static str {
        match self {
            Cipher::Aes256Gcm => "AES-256-GCM",
            Cipher::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        }
    }
    fn key(&self, key: &[u8]) -> Option<LessSafeKey> {
        let a = match self {
            _ if key.len() == 16 => &aead::AES_128_GCM,
            Cipher::Aes256Gcm => &aead::AES_256_GCM,
            Cipher::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        };
        Some(LessSafeKey::new(UnboundKey::new(a, key).ok()?))
    }
    /// Encrypt; the 16 byte tag follows the text.
    pub(crate) fn seal(&self, key: &[u8], nonce: [u8; 12], aad: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        let k = self.key(key).expect("key length");
        k.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut out).expect("length");
        out
    }
    pub(crate) fn open(&self, key: &[u8], nonce: [u8; 12], aad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let mut out = data.to_vec();
        let n = self.key(key)?.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut out).ok()?.len();
        out.truncate(n);
        Some(out)
    }
}

/// A key from the system's random numbers.
pub fn random_key() -> Key {
    let mut k = [0; 32];
    let _ = ring::rand::SystemRandom::new().fill(&mut k);
    k
}

pub fn to_base64(k: &[u8]) -> String {
    crate::proxy::base64(k)
}

pub fn from_base64(s: &str) -> Option<Key> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut n, mut bits, mut out) = (0u32, 0, vec![]);
    for b in s.trim().trim_end_matches('=').bytes() {
        n = n << 6 | T.iter().position(|t| *t == b)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
            n &= (1 << bits) - 1;
        }
    }
    out.try_into().ok()
}

/// Sliding window against replayed packets.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Replay {
    /// Highest number seen plus one.
    top: u64,
    seen: u128,
}

impl Replay {
    pub fn check(&mut self, n: u64) -> bool {
        if n >= self.top {
            let by = n + 1 - self.top;
            self.seen = if by >= 128 { 0 } else { self.seen << by } | 1;
            self.top = n + 1;
            return true;
        }
        let age = self.top - 1 - n;
        if age >= 128 || self.seen >> age & 1 == 1 {
            return false;
        }
        self.seen |= 1 << age;
        true
    }
}

impl crate::ipnode::IpNode {
    /// Keys made during a simulation come from the device's own generator, so
    /// that a run can be repeated.
    pub(crate) fn fresh_key(&mut self) -> Key {
        let n: Vec<u8> = (0..4).flat_map(|_| self.rand().to_be_bytes()).collect();
        let m = self.ifaces.first().map_or([0; 6], |i| i.mac.0);
        sha256(&[b"yy-network", &n, &m])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window_and_base64() {
        let mut r = Replay::default();
        assert!(r.check(0) && r.check(5) && r.check(3) && !r.check(3) && !r.check(5) && r.check(300) && !r.check(5) && r.check(299));
        let k = sha256(&[b"x"]);
        assert_eq!(from_base64(&to_base64(&k)), Some(k));
        // RFC 7748
        let a = sha256(&[b"a"]);
        let b = sha256(&[b"b"]);
        assert_eq!(dh(&a, &public_key(&b)), dh(&b, &public_key(&a)));
    }
}
