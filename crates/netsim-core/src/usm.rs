//! SNMPv3 with the user-based security model (RFC 3412, 3414, 3826, 7860):
//! HMAC-SHA-1/SHA-256 and AES-128-CFB.

use crate::decode::Rd;
use crate::manage::ber;
use aes::cipher::{BlockEncrypt, KeyInit};
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub(crate) const REPORT: u8 = 0xa8;
const AUTH: u8 = 1;
const PRIV: u8 = 2;
const REPORTABLE: u8 = 4;
/// usmStats: what a report complains about.
const STATS: [u32; 10] = [1, 3, 6, 1, 6, 3, 15, 1, 1, 0];

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct SnmpUser {
    pub name: String,
    /// Empty: no signature.
    pub auth: String,
    /// Empty: no encryption.
    pub secret: String,
    pub sha256: bool,
}

/// Keys made from passwords take long, so they are kept.
pub(crate) type Keys = HashMap<(String, bool, Vec<u8>), Vec<u8>>;

/// The engine that answers for a message, and its clock.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Engine {
    pub id: Vec<u8>,
    pub boots: i64,
    pub time: i64,
}

pub(crate) struct Opened {
    pub user: String,
    pub engine: Engine,
    pub message: i64,
    /// Protected by a signature.
    pub signed: bool,
    pub pdu: Vec<u8>,
}

fn localized(keys: &mut Keys, password: &str, sha256: bool, engine: &[u8]) -> Vec<u8> {
    keys.entry((password.into(), sha256, engine.to_vec())).or_insert_with(|| {
        let a = if sha256 { &digest::SHA256 } else { &digest::SHA1_FOR_LEGACY_USE_ONLY };
        let long: Vec<u8> = password.bytes().cycle().take(1 << 20).collect();
        let k = digest::digest(a, &long);
        let mut c = digest::Context::new(a);
        [k.as_ref(), engine, k.as_ref()].iter().for_each(|p| c.update(p));
        c.finish().as_ref().to_vec()
    }).clone()
}

fn mac(key: &[u8], sha256: bool, b: &[u8]) -> Vec<u8> {
    let (a, n) = if sha256 { (hmac::HMAC_SHA256, 24) } else { (hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, 12) };
    hmac::sign(&hmac::Key::new(a, key), b).as_ref()[..n].to_vec()
}

fn cfb(key: &[u8], e: &Engine, salt: &[u8], data: &mut [u8], encrypt: bool) {
    let aes = aes::Aes128::new(key[..16].into());
    let mut block: [u8; 16] = [0; 16];
    block[..4].copy_from_slice(&(e.boots as u32).to_be_bytes());
    block[4..8].copy_from_slice(&(e.time as u32).to_be_bytes());
    block[8..].copy_from_slice(salt);
    for part in data.chunks_mut(16) {
        aes.encrypt_block((&mut block).into());
        for (x, k) in part.iter_mut().zip(&mut block) {
            let plain = *x;
            *x ^= *k;
            *k = if encrypt { *x } else { plain };
        }
    }
}

/// A message around `pdu`. No user: the question who the other side is.
pub(crate) fn seal(keys: &mut Keys, user: Option<&SnmpUser>, e: &Engine, context: &[u8], message: i64, salt: [u8; 8], ask: bool, pdu: &[u8]) -> Vec<u8> {
    let none = SnmpUser::default();
    let u = user.unwrap_or(&none);
    let (auth, secret) = (!u.auth.is_empty(), !u.auth.is_empty() && !u.secret.is_empty());
    let flags = if auth { AUTH } else { 0 } | if secret { PRIV } else { 0 } | if ask { REPORTABLE } else { 0 };
    let mut body = ber::seq(0x30, &[ber::tlv(4, context), ber::text(""), pdu.to_vec()]);
    if secret {
        let k = localized(keys, &u.secret, u.sha256, &e.id);
        cfb(&k, e, &salt, &mut body, true);
        body = ber::tlv(4, &body);
    }
    let n = match () {
        _ if !auth => 0,
        _ if u.sha256 => 24,
        _ => 12,
    };
    let build = |sign: &[u8]| {
        let p = ber::seq(0x30, &[ber::tlv(4, &e.id), ber::int(2, e.boots), ber::int(2, e.time), ber::text(&u.name), ber::tlv(4, sign), ber::tlv(4, if secret { &salt } else { &[] })]);
        let head = ber::seq(0x30, &[ber::int(2, message), ber::int(2, 65507), ber::tlv(4, &[flags]), ber::int(2, 3)]);
        ber::seq(0x30, &[ber::int(2, 3), head, ber::tlv(4, &p), body.clone()])
    };
    let m = build(&vec![0; n]);
    if n == 0 {
        return m;
    }
    let k = localized(keys, &u.auth, u.sha256, &e.id);
    build(&mac(&k, u.sha256, &m))
}

/// What a report says, by its number in usmStats.
pub(crate) fn complaint(n: u32) -> &'static str {
    match n {
        1 => "暗号化・認証のレベルが合いません",
        2 => "時刻がずれています",
        3 => "そのユーザーはいません",
        4 => "エンジンIDが違います",
        5 => "認証パスワードが違います",
        6 => "暗号化パスワードが違います",
        _ => "断られました",
    }
}

pub(crate) fn report(id: i64, n: u32) -> Vec<u8> {
    let mut o = STATS.to_vec();
    o.insert(9, n);
    let var = ber::seq(0x30, &[ber::oid(6, &o), ber::int(0x41, 1)]);
    ber::seq(REPORT, &[ber::int(2, id), ber::int(2, 0), ber::int(2, 0), ber::seq(0x30, &[var])])
}

/// Is it a message of version 3?
pub(crate) fn version3(b: &[u8]) -> bool {
    ber::read(&mut Rd(b)).is_some_and(|(_, m)| m.starts_with(&[2, 1, 3]))
}

/// Err: the number of the complaint, for the message with this number.
/// `me`: requests must name this engine.
pub(crate) fn open(keys: &mut Keys, users: &[SnmpUser], me: Option<&Engine>, b: &[u8]) -> Option<Result<Opened, (i64, u32)>> {
    let m = ber::all(ber::read(&mut Rd(b))?.1)?;
    let [(2, [3]), (0x30, head), (4, sec), (kind, body)] = m[..] else { return None };
    let head = ber::all(head)?;
    let [(2, message), _, (4, [flags]), (2, [3])] = head[..] else { return None };
    let message = ber::number(message);
    let sec = ber::all(ber::read(&mut Rd(sec))?.1)?;
    let [(4, id), (2, boots), (2, time), (4, name), (4, sign), (4, salt)] = sec[..] else { return None };
    let engine = Engine { id: id.to_vec(), boots: ber::number(boots), time: ber::number(time) };
    let bad = |n| Some(Err((message, n)));
    if let Some(me) = me.filter(|m| m.id != engine.id) {
        let _ = me;
        return bad(4);
    }
    let name = String::from_utf8_lossy(name).into_owned();
    let user = users.iter().find(|u| u.name == name);
    let mut plain = body.to_vec();
    if flags & AUTH != 0 || (me.is_some() && !name.is_empty()) {
        let Some(u) = user else { return bad(3) };
        // (requests must be as safe as the user's settings demand)
        if me.is_some() && ((flags & AUTH == 0) == !u.auth.is_empty() || (flags & PRIV == 0) == (!u.auth.is_empty() && !u.secret.is_empty())) {
            return bad(1);
        }
        if flags & AUTH != 0 {
            let at = sign.as_ptr() as usize - b.as_ptr() as usize;
            let mut zero = b.to_vec();
            zero[at..at + sign.len()].fill(0);
            let k = localized(keys, &u.auth, u.sha256, id);
            if sign != mac(&k, u.sha256, &zero) {
                return bad(5);
            }
            if me.is_some_and(|m| m.boots != engine.boots || (m.time - engine.time).abs() > 150) {
                return bad(2);
            }
        }
        if flags & PRIV != 0 {
            if kind != 4 || salt.len() != 8 {
                return bad(6);
            }
            let k = localized(keys, &u.secret, u.sha256, id);
            cfb(&k, &engine, salt, &mut plain, false);
            match ber::read(&mut Rd(&plain)) {
                Some((0x30, p)) => plain = p.to_vec(),
                _ => return bad(6),
            }
        }
    }
    let scoped = ber::all(&plain);
    let Some([_, _, (kind, pdu)]) = scoped.as_deref() else { return bad(6) };
    Some(Ok(Opened { user: name, engine, message, signed: flags & AUTH != 0, pdu: ber::tlv(*kind, pdu) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_and_passwords() {
        // RFC 3414 A.3.2
        let id = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let mut keys = Keys::new();
        assert_eq!(localized(&mut keys, "maplesyrup", false, &id)[..4], [0x66, 0x95, 0xfe, 0xbc]);
        for sha256 in [false, true] {
            let u = SnmpUser { name: "ops".into(), auth: "password1".into(), secret: "password2".into(), sha256 };
            let e = Engine { id: id.to_vec(), boots: 1, time: 100 };
            let b = seal(&mut keys, Some(&u), &e, &id, 7, [9; 8], true, &report(1, 3));
            assert_eq!(open(&mut keys, std::slice::from_ref(&u), Some(&e), &b).unwrap().ok().unwrap().pdu, report(1, 3));
            let wrong = SnmpUser { auth: "password3".into(), ..u.clone() };
            assert_eq!(open(&mut keys, &[wrong], Some(&e), &b).unwrap().err(), Some((7, 5)));
            let later = Engine { time: 900, ..e };
            assert_eq!(open(&mut keys, &[u], Some(&later), &b).unwrap().err(), Some((7, 2)));
        }
    }
}
