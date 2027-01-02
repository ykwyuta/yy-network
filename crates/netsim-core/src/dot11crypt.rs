//! The cryptography of IEEE 802.11: CCMP, the key hierarchy, SAE, OWE and
//! fast transition, as the standard has it.

use crate::addr::MacAddr;
use crate::crypt::{hmac_sha256, sha256, Key};
use aes::cipher::consts::{U13, U8};
use aes::Aes128;
use ccm::aead::{Aead, KeyInit, Payload};
use hmac::Mac;
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::point::DecompressPoint;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::subtle::Choice;
use p256::elliptic_curve::PrimeField;
use p256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar, U256};

pub(crate) type Name = [u8; 16];

/// How a station proves itself: the suites of the RSN element.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Akm {
    #[default]
    None,
    Dot1x,
    Psk,
    FtDot1x,
    FtPsk,
    Dot1xSha256,
    Sae,
    FtSae,
    Owe,
}

impl Akm {
    const SUITES: [(Akm, u8); 8] = [
        (Akm::Dot1x, 1), (Akm::Psk, 2), (Akm::FtDot1x, 3), (Akm::FtPsk, 4), (Akm::Dot1xSha256, 5), (Akm::Sae, 8), (Akm::FtSae, 9), (Akm::Owe, 18),
    ];
    pub fn suite(self) -> u8 {
        Self::SUITES.iter().find(|x| x.0 == self).map_or(0, |x| x.1)
    }
    pub fn of(suite: u8) -> Akm {
        Self::SUITES.iter().find(|x| x.1 == suite).map_or(Akm::None, |x| x.0)
    }
    pub fn name(self) -> &'static str {
        match self {
            Akm::None => "なし",
            Akm::Dot1x => "802.1X",
            Akm::Psk => "PSK",
            Akm::FtDot1x => "FT-802.1X",
            Akm::FtPsk => "FT-PSK",
            Akm::Dot1xSha256 => "802.1X-SHA256",
            Akm::Sae => "SAE",
            Akm::FtSae => "FT-SAE",
            Akm::Owe => "OWE",
        }
    }
    pub fn ft(self) -> bool {
        matches!(self, Akm::FtDot1x | Akm::FtPsk | Akm::FtSae)
    }
    pub fn dot1x(self) -> bool {
        matches!(self, Akm::Dot1x | Akm::FtDot1x | Akm::Dot1xSha256)
    }
    pub fn sae(self) -> bool {
        matches!(self, Akm::Sae | Akm::FtSae)
    }
    fn sha1(self) -> bool {
        matches!(self, Akm::Dot1x | Akm::Psk)
    }
    /// Key descriptor version in EAPOL-Key frames.
    pub fn version(self) -> u16 {
        match self {
            Akm::Dot1x | Akm::Psk => 2,
            Akm::Sae | Akm::FtSae | Akm::Owe | Akm::None => 0,
            _ => 3,
        }
    }
}

// --- hashes ----------------------------------------------------------------

pub(crate) fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let mut m = <hmac::Hmac<sha1::Sha1> as Mac>::new_from_slice(key).expect("any length");
    parts.iter().for_each(|p| m.update(p));
    m.finalize().into_bytes().into()
}

pub(crate) fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> Name {
    let mut m = <hmac::Hmac<md5::Md5> as Mac>::new_from_slice(key).expect("any length");
    parts.iter().for_each(|p| m.update(p));
    m.finalize().into_bytes().into()
}

pub(crate) fn aes_cmac(key: &[u8], parts: &[&[u8]]) -> Name {
    let mut m = <cmac::Cmac<Aes128> as Mac>::new_from_slice(key).expect("16 bytes");
    parts.iter().for_each(|p| m.update(p));
    m.finalize().into_bytes().into()
}

/// KDF-SHA256 (12.7.1.7.2).
pub(crate) fn kdf(key: &[u8], label: &str, data: &[&[u8]], n: usize) -> Vec<u8> {
    let data = data.concat();
    (1u16..).flat_map(|i| hmac_sha256(key, &[&i.to_le_bytes(), label.as_bytes(), &data, &((n * 8) as u16).to_le_bytes()])).take(n).collect()
}

/// PRF-SHA1 (12.7.1.2).
fn prf(key: &[u8], label: &str, data: &[&[u8]], n: usize) -> Vec<u8> {
    let data = data.concat();
    (0u8..).flat_map(|i| hmac_sha1(key, &[label.as_bytes(), &[0], &data, &[i]])).take(n).collect()
}

pub(crate) fn name(b: &[u8]) -> Name {
    b[..16].try_into().unwrap()
}

// --- keys ------------------------------------------------------------------

/// PTK: confirmation key, encryption key for keys, traffic key.
pub(crate) fn ptk(akm: Akm, pmk: &Key, ap: MacAddr, sta: MacAddr, a: &Key, s: &Key) -> Vec<u8> {
    let (m1, m2) = if ap < sta { (ap, sta) } else { (sta, ap) };
    let (n1, n2) = if a < s { (a, s) } else { (s, a) };
    let (label, data) = ("Pairwise key expansion", [&m1.0[..], &m2.0, n1, n2]);
    if akm.sha1() { prf(pmk, label, &data, 48) } else { kdf(pmk, label, &data, 48) }
}

/// Integrity code of an EAPOL-Key frame (with its own field zeroed).
pub(crate) fn eapol_mic(akm: Akm, kck: &[u8], frame: &[u8]) -> Name {
    match akm {
        _ if akm.sha1() => name(&hmac_sha1(kck, &[frame])),
        Akm::Owe => name(&hmac_sha256(kck, &[frame])),
        _ => aes_cmac(kck, &[frame]),
    }
}

pub(crate) fn pmkid(akm: Akm, pmk: &Key, ap: MacAddr, sta: MacAddr) -> Name {
    let d: [&[u8]; 3] = [b"PMK Name", &ap.0, &sta.0];
    if akm.sha1() { name(&hmac_sha1(pmk, &d)) } else { name(&hmac_sha256(pmk, &d)) }
}

/// AES key wrap (RFC 3394) of key data, padded as the standard asks.
pub(crate) fn wrap(kek: &[u8], data: &[u8]) -> Vec<u8> {
    let mut d = data.to_vec();
    if d.len() < 16 || !d.len().is_multiple_of(8) {
        d.push(0xdd);
        while d.len() < 16 || !d.len().is_multiple_of(8) {
            d.push(0);
        }
    }
    wrap_exact(kek, &d)
}

pub(crate) fn wrap_exact(kek: &[u8], d: &[u8]) -> Vec<u8> {
    aes_kw::KekAes128::try_from(kek).expect("16 bytes").wrap_vec(d).expect("multiple of 8")
}

pub(crate) fn unwrap(kek: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    aes_kw::KekAes128::try_from(kek).ok()?.unwrap_vec(data).ok()
}

// --- CCMP ------------------------------------------------------------------

type Ccmp = ccm::Ccm<Aes128, U8, U13>;

fn ccmp_nonce(from: MacAddr, pn: u64, management: bool) -> [u8; 13] {
    let mut n = [0; 13];
    n[0] = if management { 0x10 } else { 0 };
    n[1..7].copy_from_slice(&from.0);
    n[7..].copy_from_slice(&pn.to_be_bytes()[2..]);
    n
}

/// `header`: the 24 byte MAC header, whose mutable parts are not covered.
fn ccmp_aad(header: &[u8]) -> Vec<u8> {
    let mut a = header[..2].to_vec();
    if a[0] & 0x0c == 0x08 {
        a[0] &= 0x8f;
    }
    a[1] = a[1] & 0xc7 | 0x40;
    a.extend(&header[4..22]);
    a.extend([header[22] & 0x0f, 0]);
    a
}

pub(crate) fn ccmp_seal(tk: &[u8], header: &[u8], pn: u64, plain: &[u8]) -> Vec<u8> {
    let from = MacAddr(header[10..16].try_into().unwrap());
    let n = ccmp_nonce(from, pn, header[0] & 0x0c == 0);
    Ccmp::new_from_slice(tk).expect("16 bytes").encrypt(&n.into(), Payload { msg: plain, aad: &ccmp_aad(header) }).expect("length")
}

pub(crate) fn ccmp_open(tk: &[u8], header: &[u8], pn: u64, data: &[u8]) -> Option<Vec<u8>> {
    let from = MacAddr(header[10..16].try_into().unwrap());
    let n = ccmp_nonce(from, pn, header[0] & 0x0c == 0);
    Ccmp::new_from_slice(tk).ok()?.decrypt(&n.into(), Payload { msg: data, aad: &ccmp_aad(header) }).ok()
}

// --- elliptic curve (group 19, P-256) ---------------------------------------

pub(crate) const GROUP: u16 = 19;

fn scalar(k: &Key) -> Scalar {
    <Scalar as Reduce<U256>>::reduce_bytes(&(*k).into())
}

/// x and y, 64 bytes.
fn point_bytes(p: &ProjectivePoint) -> Vec<u8> {
    let b = p.to_affine().to_encoded_point(false).as_bytes()[1..].to_vec();
    if b.len() == 64 { b } else { vec![0; 64] }
}

fn point(xy: &[u8]) -> Option<ProjectivePoint> {
    let e = EncodedPoint::from_bytes([&[4], xy].concat()).ok()?;
    Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&e)).map(Into::into)
}

/// One side of a simultaneous authentication of equals.
#[derive(Clone, Debug)]
pub(crate) struct Sae {
    rand: Scalar,
    scalar: Scalar,
    pe: ProjectivePoint,
    /// Body of the commit message.
    pub commit: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SaeKeys {
    kck: Key,
    pub pmk: Key,
    pub pmkid: Name,
    mine: Vec<u8>,
    theirs: Vec<u8>,
}

/// The secret point that a password stands for: "hunting and pecking".
fn sae_point(pass: &str, a: MacAddr, b: MacAddr) -> ProjectivePoint {
    const P: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
    let p: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&P[i * 2..i * 2 + 2], 16).unwrap()).collect();
    let (hi, lo) = if a > b { (a, b) } else { (b, a) };
    for counter in 1..=255u8 {
        let seed = hmac_sha256(&[hi.0, lo.0].concat(), &[pass.as_bytes(), &[counter]]);
        let x = kdf(&seed, "SAE Hunting and Pecking", &[&p], 32);
        if x >= p {
            continue;
        }
        let x: Key = x.try_into().unwrap();
        if let Some(q) = Option::<AffinePoint>::from(AffinePoint::decompress(&x.into(), Choice::from(seed[31] & 1))) {
            return q.into();
        }
    }
    unreachable!("half of all numbers are points")
}

impl Sae {
    pub fn new(pass: &str, a: MacAddr, b: MacAddr, rand: &Key, mask: &Key) -> Sae {
        let pe = sae_point(pass, a, b);
        let (rand, mask) = (scalar(rand), scalar(mask));
        let s = rand + mask;
        let element = -(pe * mask);
        Sae { rand, scalar: s, pe, commit: [&GROUP.to_le_bytes()[..], &s.to_bytes(), &point_bytes(&element)].concat() }
    }

    /// The other side's commit arrived.
    pub fn keys(&self, theirs: &[u8]) -> Option<SaeKeys> {
        if theirs.len() != 98 || theirs[..2] != GROUP.to_le_bytes() || theirs == self.commit {
            return None;
        }
        let bytes: Key = theirs[2..34].try_into().unwrap();
        let s = Option::<Scalar>::from(Scalar::from_repr(bytes.into()))?;
        let k = (self.pe * s + point(&theirs[34..])?) * self.rand;
        if bool::from(k.is_identity()) {
            return None;
        }
        let seed = hmac_sha256(&[0; 32], &[&point_bytes(&k)[..32]]);
        let context: Key = (self.scalar + s).to_bytes().into();
        let out = kdf(&seed, "SAE KCK and PMK", &[&context], 64);
        Some(SaeKeys { kck: out[..32].try_into().unwrap(), pmk: out[32..].try_into().unwrap(), pmkid: name(&context), mine: self.commit[2..].into(), theirs: theirs[2..].into() })
    }
}

impl SaeKeys {
    /// Body of our confirm message.
    pub fn confirm(&self) -> Vec<u8> {
        let n = [1u8, 0];
        [&n[..], &hmac_sha256(&self.kck, &[&n, &self.mine, &self.theirs])].concat()
    }
    pub fn check(&self, data: &[u8]) -> bool {
        data.len() == 34 && data[2..] == hmac_sha256(&self.kck, &[&data[..2], &self.theirs, &self.mine])
    }
}

/// Opportunistic encryption: our public value (x only).
pub(crate) fn owe_public(private: &Key) -> Vec<u8> {
    point_bytes(&(ProjectivePoint::GENERATOR * scalar(private)))[..32].into()
}

/// (PMK, PMKID) from a Diffie-Hellman exchange.
pub(crate) fn owe_keys(private: &Key, peer: &[u8], station: &[u8], ap: &[u8]) -> Option<(Key, Name)> {
    let x: Key = peer.try_into().ok()?;
    let p = Option::<AffinePoint>::from(AffinePoint::decompress(&x.into(), Choice::from(0)))?;
    let z = point_bytes(&(ProjectivePoint::from(p) * scalar(private)));
    let prk = hmac_sha256(&[station, ap, &GROUP.to_le_bytes()].concat(), &[&z[..32]]);
    Some((hmac_sha256(&prk, &[b"OWE Key Generation", &[1]]), name(&sha256(&[station, ap]))))
}

// --- fast transition (802.11r) ----------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct FtKey {
    pub key: Key,
    pub name: Name,
}

impl FtKey {
    /// PMK-R0, held by the first access point.
    pub fn r0(xx: &Key, ssid: &str, domain: u16, holder: &[u8], sta: MacAddr) -> FtKey {
        let d = kdf(xx, "FT-R0", &[&[ssid.len() as u8], ssid.as_bytes(), &domain.to_le_bytes(), &[holder.len() as u8], holder, &sta.0], 48);
        FtKey { key: d[..32].try_into().unwrap(), name: name(&sha256(&[b"FT-R0N", &d[32..]])) }
    }
    /// PMK-R1, for one access point.
    pub fn r1(&self, holder: MacAddr, sta: MacAddr) -> FtKey {
        FtKey {
            key: kdf(&self.key, "FT-R1", &[&holder.0, &sta.0], 32).try_into().unwrap(),
            name: name(&sha256(&[b"FT-R1N", &self.name, &holder.0, &sta.0])),
        }
    }
    /// The PTK that belongs to a PMK-R1.
    pub fn ptk(&self, ap: MacAddr, sta: MacAddr, a: &Key, s: &Key) -> Vec<u8> {
        kdf(&self.key, "FT-PTK", &[s, a, &ap.0, &sta.0], 48)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
    }

    #[test]
    fn published_vectors() {
        // IEEE 802.11 J.3: PRF
        assert_eq!(prf(&[0x0b; 20], "prefix", &[b"Hi There"], 16), hex("bcd4c650b30b9684951829e0d75f9d54"));
        // RFC 3394 4.1
        let (k, d) = (hex("000102030405060708090A0B0C0D0E0F"), hex("00112233445566778899AABBCCDDEEFF"));
        let w = wrap(&k, &d);
        assert_eq!(w, hex("1FA68B0A8112B447 AEF34BD8FB5A7B82 9D3E862371D2CFE5"));
        assert_eq!(unwrap(&k, &w), Some(d));
        // IEEE 802.11 J.6.4: CCMP
        let header = hex("08 48 c3 2c 0f d2 e1 28 a5 7c 50 30 f1 84 44 08 ab ae a5 b8 fc ba 80 33");
        let tk = hex("c9 7c 1f 67 ce 37 11 85 51 4a 8a 19 f2 bd d5 2f");
        let plain = hex("f8 ba 1a 55 d0 2f 85 ae 96 7b b6 2f b6 cd a8 eb 7e 78 a0 50");
        let c = ccmp_seal(&tk, &header, 0xb5039776e70c, &plain);
        assert_eq!(c, hex("f3 d0 a2 fe 9a 3d bf 23 42 a6 43 e4 32 46 e8 0c 3c 04 d0 19 78 45 ce 0b 16 f9 76 23"));
        assert_eq!(ccmp_open(&tk, &header, 0xb5039776e70c, &c), Some(plain));
    }

    /// IEEE 802.11-2020 J.10, without the password identifier (as hostapd
    /// tests it).
    #[test]
    fn sae_vector() {
        let (a, b) = (MacAddr([0x4d, 0x3f, 0x2f, 0xff, 0xe3, 0x87]), MacAddr([0xa5, 0xd8, 0xaa, 0x95, 0x8e, 0x3c]));
        let rand = hex("992465fd3daa3c60aa6565b7f62a2a7f2e12dd12f198faf4fbed89d7ff1ace94").try_into().unwrap();
        let mask = hex("9507a90f777a044d6a0830b91ea3d5dd70bece44e1acffb86983b5e1bf9fb322").try_into().unwrap();
        let s = Sae::new("mekmitasdigoat", a, b, &rand, &mask);
        assert_eq!(s.commit, hex("13002e2c0f0db52440ad146d967114ce005ce1eab0aa2c2e5c2871b774f6c257 5c65d5ad9e00829707aa36ba8b859738fc961d08243505f47c035376d7ac4bc8 d7b95083bf43827d0fc31ed778dd3671fd21a46d1091d64b6f9a1e1272621325 dbe1"));
        let k = s.keys(&hex("1300591b96f3397fb945100848e7b550543b6720d88337ee93fc49fd6df7e08b 5223e71b9bb048d3873f20556953a96c91536fd8ee6ca9b4a68a148b056a909b e03e83ae208f60f8ef5537858074db06687032399862999b511e0a1552a5fea3 17c2")).unwrap();
        assert_eq!(k.kck[..], hex("1e733f6d9bd53256287304338831b09a39406d121017073a5c30db36f36cb81a"));
        assert_eq!(k.pmk[..], hex("4e4dfab1a2dd8ac1a91790f953faaa452ae5c6873ab75b63605ba663f8a7fe59"));
        assert_eq!(k.pmkid[..], hex("8747a600eea3f9f22475df58ca1e5498"));
    }

    #[test]
    fn sae_and_owe_agree() {
        let (a, b) = (MacAddr([2, 0, 0, 0, 0, 1]), MacAddr([2, 0, 0, 0, 0, 2]));
        let r = |n: u8| sha256(&[&[n]]);
        let side = |p: &str, n| Sae::new(p, a, b, &r(n), &r(n + 1));
        let (x, y, z) = (side("secret", 1), side("secret", 3), side("Secret", 5));
        let (kx, ky) = (x.keys(&y.commit).unwrap(), y.keys(&x.commit).unwrap());
        assert_eq!((kx.pmk, kx.pmkid), (ky.pmk, ky.pmkid));
        assert!(ky.check(&kx.confirm()) && kx.check(&ky.confirm()) && !kx.check(&kx.confirm()));
        assert!(!z.keys(&x.commit).unwrap().check(&x.keys(&z.commit).unwrap().confirm()));
        assert!(x.keys(&x.commit).is_none());
        let (p, q) = (owe_public(&r(7)), owe_public(&r(8)));
        assert_eq!(owe_keys(&r(7), &q, &p, &q), owe_keys(&r(8), &p, &p, &q));
    }
}
