//! Signed tokens (JWT with ES256 and HS256) and one-time codes (RFC 6238).

use ring::signature::{EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};

pub(crate) fn url64(b: &[u8]) -> String {
    crate::mail::base64(b).trim_end_matches('=').replace('+', "-").replace('/', "_")
}

pub(crate) fn from_url64(s: &str) -> Option<Vec<u8>> {
    crate::mail::unbase64(&s.replace('-', "+").replace('_', "/"))
}

/// The key a provider signs with.
#[derive(Debug)]
pub(crate) struct Signer {
    pair: EcdsaKeyPair,
    pub kid: String,
    /// The certificate with the public key, for SAML.
    pub cert: Vec<u8>,
}

impl Signer {
    pub fn new(name: &str) -> Option<Signer> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).ok()?;
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).ok()?;
        params.distinguished_name.push(rcgen::DnType::CommonName, format!("{name} token signing"));
        let cert = params.self_signed(&key).ok()?.der().to_vec();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &key.serialize_der(), &ring::rand::SystemRandom::new()).ok()?;
        let kid = url64(&crate::crypt::sha256(&[pair.public_key().as_ref()])[..16]);
        Some(Signer { pair, kid, cert })
    }
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.pair.sign(&ring::rand::SystemRandom::new(), data).map_or(vec![], |s| s.as_ref().to_vec())
    }
    pub fn public(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }
    pub fn jwt(&self, claims: &Value) -> String {
        let head = json!({"typ": "JWT", "alg": "ES256", "kid": self.kid});
        let t = format!("{}.{}", url64(head.to_string().as_bytes()), url64(claims.to_string().as_bytes()));
        let s = url64(&self.sign(t.as_bytes()));
        format!("{t}.{s}")
    }
    pub fn jwks(&self) -> Value {
        let p = self.public();
        json!({"keys": [{"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": self.kid, "x": url64(&p[1..33]), "y": url64(&p[33..65]), "x5c": [crate::mail::base64(&self.cert)]}]})
    }
}

pub(crate) fn good_signature(public: &[u8], data: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public).verify(data, signature).is_ok()
}

/// The public keys in a JWKS document: (kid, point).
pub(crate) fn keys(v: &Value) -> Vec<(String, Vec<u8>)> {
    v["keys"].as_array().into_iter().flatten().filter_map(|k| {
        let part = |n: &str| from_url64(k[n].as_str()?).filter(|b| b.len() == 32);
        Some((k["kid"].as_str()?.to_string(), [vec![4], part("x")?, part("y")?].concat()))
    }).collect()
}

/// The key in a certificate: a point on P-256.
pub(crate) fn key_of(cert: &[u8]) -> Option<Vec<u8>> {
    // (the algorithm "prime256v1", then the bit string)
    const MARK: [u8; 13] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7, 3, 0x42, 0, 4, 0];
    let at = cert.windows(12).position(|w| w == &MARK[..12])? + 11;
    cert.get(at..at + 65).map(<[u8]>::to_vec)
}

/// Header and claims without checking anything.
pub(crate) fn peek(jwt: &str) -> Option<(Value, Value)> {
    let mut p = jwt.split('.');
    let mut part = || serde_json::from_slice(&from_url64(p.next()?)?).ok();
    Some((part()?, part()?))
}

pub(crate) fn signed_by(jwt: &str, public: &[u8]) -> bool {
    let Some((data, sign)) = jwt.rsplit_once('.') else { return false };
    from_url64(sign).is_some_and(|s| good_signature(public, data.as_bytes(), &s))
}

/// A token both sides know the key of.
pub(crate) fn shared(key: &str, claims: &Value) -> String {
    let t = format!("{}.{}", url64(br#"{"alg":"HS256","typ":"JWT"}"#), url64(claims.to_string().as_bytes()));
    let s = url64(&crate::crypt::hmac_sha256(key.as_bytes(), &[t.as_bytes()]));
    format!("{t}.{s}")
}

pub(crate) fn open_shared(key: &str, jwt: &str) -> Option<Value> {
    let (head, claims) = peek(jwt)?;
    (head["alg"] == "HS256" && shared_sign(key, jwt)).then_some(claims)
}

fn shared_sign(key: &str, jwt: &str) -> bool {
    jwt.rsplit_once('.').is_some_and(|(t, s)| url64(&crate::crypt::hmac_sha256(key.as_bytes(), &[t.as_bytes()])) == s)
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// A new secret for an authenticator app.
pub(crate) fn authenticator_secret() -> String {
    crate::crypt::random_key()[..16].iter().map(|b| BASE32[usize::from(b & 31)] as char).collect()
}

/// The code for this moment.
pub(crate) fn code(secret: &str, unix: i64) -> Option<String> {
    let (mut key, mut n, mut bits) = (vec![], 0u32, 0);
    for c in secret.bytes().filter(|c| !matches!(c, b' ' | b'=' | b'-')) {
        n = n << 5 | BASE32.iter().position(|b| *b == c.to_ascii_uppercase())? as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push((n >> bits) as u8);
            n &= (1 << bits) - 1;
        }
    }
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key);
    let h = ring::hmac::sign(&k, &(unix.max(0) as u64 / 30).to_be_bytes());
    let h = h.as_ref();
    let at = usize::from(h[19] & 15);
    let v = u32::from_be_bytes([h[at] & 0x7f, h[at + 1], h[at + 2], h[at + 3]]);
    Some(format!("{:06}", v % 1_000_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_and_codes() {
        let s = Signer::new("login.test").unwrap();
        let t = s.jwt(&json!({"sub": "x"}));
        assert!(signed_by(&t, &s.public()));
        assert!(!signed_by(&t.replacen('e', "f", 1), &s.public()));
        assert_eq!(peek(&t).unwrap().1["sub"], "x");
        assert_eq!(keys(&s.jwks()), [(s.kid.clone(), s.public())]);
        assert_eq!(key_of(&s.cert).unwrap(), s.public());
        let t = shared("k", &json!({"a": 1}));
        assert!(open_shared("k", &t).is_some() && open_shared("j", &t).is_none());
        // RFC 6238, the key "12345678901234567890"
        let k = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(code(k, 59).unwrap(), "287082");
        assert_eq!(code(k, 1_111_111_109).unwrap(), "081804");
        assert_eq!(code(k, 20_000_000_000).unwrap(), "353130");
    }
}
