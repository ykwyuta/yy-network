//! What a login leaves behind: the protection of the messages that follow,
//! with NTLM (MS-NLMP), Kerberos (RFC 4121) or the secure channel of a
//! computer with its domain (MS-NRPC). For LDAP and remote procedure calls.

use crate::crypt::hmac_sha256;
use crate::desk::Identity;
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::krb5;
use crate::manage::ber;
use crate::smb::ntlm;
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};

#[derive(Clone, Debug)]
pub(crate) struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Rc4 {
        let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j.into());
        }
        Rc4 { s, i: 0, j: 0 }
    }
    pub fn apply(&mut self, b: &mut [u8]) {
        for x in b {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[usize::from(self.i)]);
            self.s.swap(self.i.into(), self.j.into());
            *x ^= self.s[usize::from(self.s[usize::from(self.i)].wrapping_add(self.s[usize::from(self.j)]))];
        }
    }
}

/// AES-128 in CFB-8 mode; `iv` goes on with the next call.
pub(crate) fn cfb8(key: &[u8; 16], iv: &mut [u8; 16], b: &mut [u8], encrypt: bool) {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let aes = aes::Aes128::new(key.into());
    for x in b {
        let mut k = *iv;
        aes.encrypt_block((&mut k).into());
        let c = if encrypt { *x ^ k[0] } else { *x };
        *x ^= k[0];
        iv.rotate_left(1);
        iv[15] = c;
    }
}

fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut m = <Hmac<Md5> as Mac>::new_from_slice(key).unwrap();
    parts.iter().for_each(|p| m.update(p));
    m.finalize().into_bytes().into()
}

#[derive(Clone, Debug)]
pub(crate) enum Guard {
    Ntlm { sign: [[u8; 16]; 2], seal: Box<[Rc4; 2]>, seq: [u32; 2] },
    /// `subkey`: the key is one that we chose.
    Krb { key: Vec<u8>, seq: [u64; 2], subkey: bool },
    Netlogon { key: [u8; 16], seq: [u32; 2] },
}

/// Directions: what we send and what we get; we are always the server.
const OUT: usize = 0;
const IN: usize = 1;

impl Guard {
    pub fn ntlm(key: &[u8; 16]) -> Guard {
        let make = |what: &str, way: &str| md5(&[key, format!("session key to {way} {what} key magic constant\0").as_bytes()]);
        let ways = ["server-to-client", "client-to-server"];
        Guard::Ntlm { sign: ways.map(|w| make("signing", w)), seal: Box::new(ways.map(|w| Rc4::new(&make("sealing", w)))), seq: [0; 2] }
    }

    /// How long the token is that `protect` makes.
    pub fn token_len(&self, seal: bool) -> usize {
        match self {
            Guard::Ntlm { .. } => 16,
            Guard::Krb { .. } => if seal { 76 } else { 28 },
            Guard::Netlogon { .. } => if seal { 56 } else { 48 },
        }
    }

    /// Sign `head`, `data` and `tail` and, if asked to, encrypt `data`.
    pub fn protect(&mut self, seal: bool, head: &[u8], data: &mut [u8], tail: &[u8], random: &[u8; 16]) -> Vec<u8> {
        self.run(OUT, seal, head, data, tail, random)
    }

    /// The reverse. Is everything as it was sent?
    pub fn check(&mut self, seal: bool, head: &[u8], data: &mut [u8], tail: &[u8], token: &[u8]) -> bool {
        if token.len() < match self { Guard::Krb { .. } if seal => 60, _ => self.token_len(seal) } {
            return false;
        }
        match self {
            Guard::Ntlm { seal: k, .. } => {
                if seal {
                    k[IN].apply(data);
                }
                self.ntlm_token(IN, head, data, tail) == token[..16]
            }
            Guard::Krb { key, .. } if seal => {
                let n = data.len();
                // filler, copy of the header and checksum come before the rest
                let turned = usize::from(u16::from_be_bytes([token[6], token[7]])) + usize::from(u16::from_be_bytes([token[4], token[5]]));
                if turned < 28 || token.len() != 32 + turned {
                    return false;
                }
                let (end, sum) = (16 + turned - 12, 16 + turned);
                let mut plain = [&token[sum..], data, &token[16..end]].concat();
                krb5::cts(key, 24, &mut plain, false);
                let good = krb5::checksum(key, 24, 0x55, &[&plain[..16], head, &plain[16..16 + n], tail, &plain[16 + n..]].concat()) == token[end..sum];
                data.copy_from_slice(&plain[16..16 + n]);
                good
            }
            Guard::Krb { key, .. } => krb5::checksum(key, 25, 0x99, &[head, data, tail, &token[..16]].concat()) == token[16..28],
            Guard::Netlogon { key, seq: count } => {
                let sum: [u8; 8] = token[16..24].try_into().unwrap();
                let mut iv = [sum, sum].concat().try_into().unwrap();
                let mut seq: [u8; 8] = token[8..16].try_into().unwrap();
                cfb8(key, &mut iv, &mut seq, false);
                // (both directions share one counter)
                *count = [u32::from_be_bytes(seq[..4].try_into().unwrap()).wrapping_add(1); 2];
                // (the documents say 48, but Windows uses the place of the older kind)
                let mut conf: [u8; 8] = token.get(24..32).map_or([0; 8], |c| c.try_into().unwrap());
                if seal {
                    let mut iv = [seq, seq].concat().try_into().unwrap();
                    let k = key.map(|x| x ^ 0xf0);
                    cfb8(&k, &mut iv, &mut conf, false);
                    cfb8(&k, &mut iv, data, false);
                }
                let want = hmac_sha256(key, &[&token[..8], if seal { &conf[..] } else { &[] }, head, data, tail]);
                want[..8] == sum
            }
        }
    }

    fn ntlm_token(&mut self, way: usize, head: &[u8], data: &[u8], tail: &[u8]) -> [u8; 16] {
        let Guard::Ntlm { sign, seq, .. } = self else { return [0; 16] };
        let n = seq[way].to_le_bytes();
        seq[way] += 1;
        let sum = hmac_md5(&sign[way], &[&n, head, data, tail]);
        [&1u32.to_le_bytes()[..], &sum[..8], &n].concat().try_into().unwrap()
    }

    fn run(&mut self, way: usize, seal: bool, head: &[u8], data: &mut [u8], tail: &[u8], random: &[u8; 16]) -> Vec<u8> {
        match self {
            Guard::Ntlm { .. } => {
                let t = self.ntlm_token(way, head, data, tail);
                if let Guard::Ntlm { seal: k, .. } = self {
                    if seal {
                        k[way].apply(data);
                    }
                }
                t.into()
            }
            Guard::Krb { key, seq, subkey, .. } => {
                let flags = 1 | if seal { 2 } else { 0 } | if *subkey { 4 } else { 0 };
                let n = seq[OUT].to_be_bytes();
                seq[OUT] += 1;
                if !seal {
                    let h = [&[4, 4, flags, 255, 255, 255, 255, 255][..], &n].concat();
                    let sum = krb5::checksum(key, 23, 0x99, &[head, data, tail, &h].concat());
                    return [h, sum].concat();
                }
                let inner = [&[5, 4, flags, 255, 0, 16, 0, 0][..], &n].concat();
                let outer = [&[5, 4, flags, 255, 0, 16, 0, 28][..], &n].concat();
                let mut c = [&random[..], data, &[0; 16], &inner].concat();
                let sum = krb5::checksum(key, 22, 0x55, &[random, head, data, tail, &[0; 16], &inner].concat());
                krb5::cts(key, 22, &mut c, true);
                let len = data.len();
                data.copy_from_slice(&c[16..16 + len]);
                [&outer, &c[16 + len..], &sum, &c[..16]].concat()
            }
            Guard::Netlogon { key, seq } => {
                let mut n: [u8; 8] = [&seq[way].to_be_bytes()[..], &[0; 4]].concat().try_into().unwrap();
                seq[way] += 1;
                let mark = [0x13, 0, if seal { 0x1a } else { 0xff }, if seal { 0 } else { 0xff }, 0xff, 0xff, 0, 0];
                let mut conf: [u8; 8] = random[..8].try_into().unwrap();
                let sum = hmac_sha256(key, &[&mark[..], if seal { &conf[..] } else { &[] }, head, data, tail]);
                if seal {
                    let mut iv = [n, n].concat().try_into().unwrap();
                    let k = key.map(|x| x ^ 0xf0);
                    cfb8(&k, &mut iv, &mut conf, true);
                    cfb8(&k, &mut iv, data, true);
                }
                let mut iv = [&sum[..8], &sum[..8]].concat().try_into().unwrap();
                cfb8(key, &mut iv, &mut n, true);
                [&mark[..], &n, &sum[..8], if seal { &conf[..] } else { &[0; 8] }, &[0; 16], if seal { &[0; 8] } else { &[] }].concat()
            }
        }
    }

    /// A message of its own (LDAP).
    pub fn wrap(&mut self, b: &[u8], seal: bool, random: &[u8; 16]) -> Vec<u8> {
        if !seal && matches!(self, Guard::Krb { .. }) {
            return self.wrap_open(b);
        }
        let Guard::Krb { key, seq, subkey, .. } = self else {
            let mut data = b.to_vec();
            return [self.protect(seal, &[], &mut data, &[], random), data].concat();
        };
        let n = seq[OUT].to_be_bytes();
        seq[OUT] += 1;
        let flags = 3 | if *subkey { 4 } else { 0 };
        let mut c = krb5::encrypt(key, 22, random, &[b, &[5, 4, flags, 255, 0, 0, 0, 0], &n].concat());
        c.rotate_right(28);
        [&[5, 4, flags, 255, 0, 0, 0, 28], &n[..], &c].concat()
    }

    pub fn unwrap(&mut self, b: &[u8], seal: bool) -> Option<Vec<u8>> {
        let Guard::Krb { key, .. } = self else {
            let (t, d) = b.split_at_checked(16)?;
            let mut d = d.to_vec();
            return self.check(seal, &[], &mut d, &[], t).then_some(d);
        };
        let (h, c) = b.split_at_checked(16)?;
        if c.is_empty() || h[..2] != [5, 4] {
            return None;
        }
        let (filler, turn) = (usize::from(u16::from_be_bytes([h[4], h[5]])), usize::from(u16::from_be_bytes([h[6], h[7]])));
        let mut c = c.to_vec();
        let n = c.len();
        c.rotate_left(turn % n);
        if h[2] & 2 != 0 {
            let mut p = krb5::decrypt(key, 24, &c)?;
            p.truncate(p.len().checked_sub(16 + filler)?);
            return Some(p);
        }
        // signed only
        let (d, sum) = c.split_at_checked(n.checked_sub(filler)?)?;
        (krb5::checksum(key, 24, 0x99, &[d, &h[..4], &[0; 4], &h[8..]].concat()) == sum).then(|| d.to_vec())
    }

    /// Like `wrap`, but everybody may read it.
    pub fn wrap_open(&mut self, b: &[u8]) -> Vec<u8> {
        let Guard::Krb { key, seq, subkey, .. } = self else { return b.to_vec() };
        let n = seq[OUT].to_be_bytes();
        seq[OUT] += 1;
        let flags = 1 | if *subkey { 4 } else { 0 };
        let sum = krb5::checksum(key, 22, 0x99, &[b, &[5, 4, flags, 255, 0, 0, 0, 0], &n].concat());
        [&[5, 4, flags, 255, 0, 12, 0, 0], &n[..], b, &sum].concat()
    }
}

// --- logging in -------------------------------------------------------------------------------

/// The server side of a login in several steps.
#[derive(Clone, Debug, Default)]
pub(crate) struct Login {
    challenge: Option<[u8; 8]>,
    /// The mechanisms the client offered, as it wrote them.
    mechs: Vec<u8>,
    /// A third message follows (Kerberos for remote procedure calls).
    last: bool,
    pub who: Option<Identity>,
    pub guard: Option<Guard>,
    /// The client wants messages encrypted, not only signed.
    pub seal: bool,
}

pub(crate) enum Step {
    /// Say this, then hear the client again.
    More(Vec<u8>),
    Done(Vec<u8>),
    Failed(String),
}

impl Login {
    /// `dce`: the form for remote procedure calls.
    pub fn step(&mut self, node: &mut IpNode, ctx: &mut Ctx, token: &[u8], dce: bool) -> Step {
        let (mut inner, mut wrapped, mut mic, mut refused) = (token.to_vec(), false, None, false);
        let fields = |b: &[u8]| ber::all(b).map(|v| v.into_iter().filter_map(|(t, v)| Some((t, ber::all(v)?.first()?.1.to_vec()))).collect::<std::collections::BTreeMap<u8, Vec<u8>>>());
        let spnego = ber::oid(6, &[1, 3, 6, 1, 5, 5, 2]);
        match token.first() {
            Some(0x60) if token.windows(spnego.len()).take(12).any(|w| w == spnego) => {
                wrapped = true;
                let offer = (|| {
                    let all = ber::all(ber::all(token)?.first()?.1)?;
                    fields(ber::all(all.get(1)?.1)?.first()?.1)
                })();
                let Some(f) = offer else { return Step::Failed("わからないトークン".into()) };
                self.mechs = ber::tlv(0x30, f.get(&0xa0).map_or(&[], |m| m));
                inner = f.get(&0xa2).cloned().unwrap_or_default();
                // the token belongs to the first mechanism of the list
                refused = inner.is_empty() || !(krb5::ap_req(&inner).is_some_and(|_| node.has_service_key()) || ntlm::find(&inner).is_some());
            }
            Some(0xa1) => {
                wrapped = true;
                let Some(f) = ber::all(token).and_then(|v| fields(ber::all(v.first()?.1)?.first()?.1)) else { return Step::Failed("わからないトークン".into()) };
                inner = f.get(&0xa2).cloned().unwrap_or_default();
                mic = f.get(&0xa3).cloned();
            }
            _ => {}
        }
        let krb = krb5::MECHS.iter().filter_map(|m| Some((self.mechs.windows(11).position(|w| w == *m)?, *m))).min().map(|x| x.1);
        let ntlmssp = ber::oid(6, &[1, 3, 6, 1, 4, 1, 311, 2, 2, 10]);
        if refused {
            let mech = krb.filter(|_| node.has_service_key()).map_or(ntlmssp, <[u8]>::to_vec);
            return Step::More(answer(1, Some(&mech), None, None));
        }
        if self.last {
            // the third message of Kerberos says that the client got the second
            self.last = false;
            let mine = mic.and_then(|_| Some(self.guard.as_mut()?.protect(false, &self.mechs, &mut [], &[], &[0; 16])));
            return Step::Done(if wrapped { answer(0, None, None, mine.as_deref()) } else { vec![] });
        }
        if krb5::ap_req(&inner).is_some() {
            return match node.kerberos_accept(ctx, &inner) {
                Ok(a) => {
                    let dce = dce && a.dce;
                    (self.who, self.guard, self.last, self.seal) = (Some(a.who), Some(a.guard), dce, a.seal);
                    let reply = if wrapped { answer(u8::from(dce), krb, Some(&a.reply).filter(|r| !r.is_empty()).map(|r| &r[..]), None) } else { a.reply };
                    if dce { Step::More(reply) } else { Step::Done(reply) }
                }
                Err(e) => Step::Failed(e),
            };
        }
        match ntlm::find(&inner) {
            Some((1, _)) => {
                let c: [u8; 8] = std::array::from_fn(|_| node.rand() as u8);
                self.challenge = Some(c);
                let m = ntlm::challenge(&c, &ctx.dev_name, &node.office.domain);
                Step::More(if wrapped { answer(1, Some(&ntlmssp), Some(&m), None) } else { m })
            }
            Some((3, t)) => {
                self.seal = t.get(60).is_some_and(|f| f & 0x20 != 0);
                let Some(c) = self.challenge.take() else { return Step::Failed("順番が違う".into()) };
                match node.verify_ntlm(ctx, &c, t) {
                    Ok(who) => {
                        let mut guard = Guard::ntlm(&who.key);
                        // both sides sign the list, so that nobody can shorten it
                        let mine = mic.map(|_| {
                            guard.ntlm_token(IN, &self.mechs, &[], &[]);
                            guard.ntlm_token(OUT, &self.mechs, &[], &[])
                        });
                        (self.who, self.guard) = (Some(who), Some(guard));
                        Step::Done(if wrapped { answer(0, None, None, mine.as_ref().map(|m| &m[..])) } else { vec![] })
                    }
                    Err(e) => Step::Failed(e.into()),
                }
            }
            _ => Step::Failed("わからないトークン".into()),
        }
    }
}

fn answer(state: u8, mech: Option<&[u8]>, token: Option<&[u8]>, mic: Option<&[u8]>) -> Vec<u8> {
    let mut v = vec![ber::tlv(0xa0, &ber::tlv(10, &[state]))];
    v.extend(mech.map(|m| ber::tlv(0xa1, m)));
    v.extend(token.map(|t| ber::tlv(0xa2, &ber::tlv(4, t))));
    v.extend(mic.map(|t| ber::tlv(0xa3, &ber::tlv(4, t))));
    ber::tlv(0xa1, &ber::seq(0x30, &v))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_ciphers() {
        // RFC 6229 / the classic test of RC4
        let mut b = *b"Plaintext";
        Rc4::new(b"Key").apply(&mut b);
        assert_eq!(b, [0xbb, 0xf3, 0x16, 0xe8, 0xd9, 0x40, 0xaf, 0x0a, 0xd3]);
        // NIST SP 800-38A F.3.7
        let key = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 9, 0xcf, 0x4f, 0x3c];
        let mut iv = std::array::from_fn(|i| i as u8);
        let mut b = [0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9];
        cfb8(&key, &mut iv, &mut b, true);
        assert_eq!(b, [0x3b, 0x79, 0x42, 0x4c, 0x9c, 0x0d, 0xd4, 0x36, 0xba]);
    }
    /// A call of Samba 4.19 to a domain controller, as it was on the wire.
    #[test]
    fn secure_channel() {
        let b = |s: &str| (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<u8>>();
        let key: [u8; 16] = b("8e677b3213e9a72d435397e06cacea6c").try_into().unwrap();
        let token = [b("13001a00ffff00009cb0ad912b320de4476366e3c620612e2d2658648a16accb"), vec![0; 24]].concat();
        let plain = b("1300000000000000130000005c005c006400630031002e0063006f00720070002e006500780061006d0070006c00650000000000000002000700000000000000070000004c0049004e0055005800320000000000acef28de81d7bea1a60c396b000000000000000000000000010000008ae3137102f43671010004000100000002402800785634123412cdabef0001234567cffb01000000045d888aeb1cc9119fe808002b1048600200000000000000");
        let head = b("05000003100000000801380009000000ac00000000001500");
        let tail = b("4406040001000000");
        // encrypt it again with the same random number
        let mut data = plain.clone();
        let mut iv = [0, 0, 0, 0, 0x80, 0, 0, 0].repeat(2).try_into().unwrap();
        let k = key.map(|x| x ^ 0xf0);
        cfb8(&k, &mut iv, &mut b("3815359d2a2c9db8"), true);
        cfb8(&k, &mut iv, &mut data, true);
        assert!(Guard::Netlogon { key, seq: [0; 2] }.check(true, &head, &mut data, &tail, &token));
        assert_eq!(data, plain);
        // and what we say can be read
        for seal in [false, true] {
            let mut g = Guard::Netlogon { key, seq: [5; 2] };
            let token = g.protect(seal, &head, &mut data, &tail, &[7; 16]);
            assert!(g.clone().check(seal, &head, &mut data.clone(), &tail, &token) && !g.check(seal, &tail, &mut data, &tail, &token));
            data = plain.clone();
        }
    }
}
