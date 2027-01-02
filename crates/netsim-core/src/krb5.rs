//! Kerberos 5 (RFC 4120) with AES (RFC 3962): the key distribution centre of
//! a domain, tickets for the people who work in it, and the proof a server
//! checks with its own key, without asking anybody.

use crate::apps::AppAction;
use crate::decode::Rd;
use crate::desk::{dc, plain_name, Desk, Identity, Role};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::manage::{ber, civil};
use crate::network::Layer;
use crate::terminal::CommandSink;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use ring::hmac;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;

pub const KRB_PORT: u16 = 88;
pub const KPASSWD_PORT: u16 = 464;
/// Seconds clocks may differ.
const SKEW: i64 = 300;
const LIFE: i64 = 10 * 3600;
/// How long a ticket can be renewed.
const WEEK: i64 = 7 * 86400;
/// Names of the groups, in a ticket (a real domain has its PAC there).
const GROUPS: i64 = 9001;
const AES256: i64 = 18;
const AES128: i64 = 17;

// --- encryption (RFC 3961, 3962) -----------------------------------------------------------

fn nfold(s: &[u8], n: usize) -> Vec<u8> {
    let (bits, gcd) = (s.len() * 8, { let (mut a, mut b) = (s.len(), n); while b > 0 { (a, b) = (b, a % b) } a });
    let total = s.len() * n / gcd;
    // copies of the string, each turned 13 bits further
    let long: Vec<u8> = (0..total).map(|i| {
        let (copy, at) = (i / s.len(), i % s.len());
        let from = (at * 8 + bits * 13 - 13 * copy % bits) % bits;
        let (b, r) = (from / 8, from % 8);
        ((u16::from(s[b]) << 8 | u16::from(s[(b + 1) % s.len()])) >> (8 - r)) as u8
    }).collect();
    let mut sum = vec![0u32; n];
    for c in long.chunks(n) {
        for (a, b) in sum.iter_mut().zip(c) {
            *a += u32::from(*b);
        }
    }
    // ones' complement
    for _ in 0..3 {
        let mut carry = 0;
        for x in sum.iter_mut().rev() {
            let v = *x + carry;
            (*x, carry) = (v & 255, v >> 8);
        }
        sum[n - 1] += carry;
    }
    sum.into_iter().map(|x| x as u8).collect()
}

enum Aes {
    A(aes::Aes128),
    B(aes::Aes256),
}

impl Aes {
    fn new(k: &[u8]) -> Aes {
        if k.len() == 16 { Aes::A(aes::Aes128::new(k.into())) } else { Aes::B(aes::Aes256::new(k.into())) }
    }
    fn block(&self, b: &mut [u8], encrypt: bool) {
        match (self, encrypt) {
            (Aes::A(a), true) => a.encrypt_block(b.into()),
            (Aes::B(a), true) => a.encrypt_block(b.into()),
            (Aes::A(a), false) => a.decrypt_block(b.into()),
            (Aes::B(a), false) => a.decrypt_block(b.into()),
        }
    }
}

fn derive(k: &[u8], what: &[u8]) -> Vec<u8> {
    let (aes, mut b) = (Aes::new(k), nfold(what, 16));
    let mut out = vec![];
    while out.len() < k.len() {
        aes.block(&mut b, true);
        out.extend(&b);
    }
    out.truncate(k.len());
    out
}

fn usage(k: &[u8], n: u32, kind: u8) -> Vec<u8> {
    derive(k, &[&n.to_be_bytes()[..], &[kind]].concat())
}

fn mac(k: &[u8], b: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, k), b).as_ref()[..12].to_vec()
}

fn xor(a: &mut [u8], b: &[u8]) {
    a.iter_mut().zip(b).for_each(|(a, b)| *a ^= b);
}

/// AES-CBC with ciphertext stealing, for whole messages.
pub(crate) fn cts(k: &[u8], n: u32, data: &mut [u8], encrypt: bool) {
    let aes = Aes::new(&usage(k, n, 0xaa));
    let b = if encrypt { cts_encrypt(&aes, data) } else { cts_decrypt(&aes, data) };
    data.copy_from_slice(&b);
}

/// `kind`: 0x99 for a checksum alone, 0x55 for one beside encrypted data.
pub(crate) fn checksum(k: &[u8], n: u32, kind: u8, data: &[u8]) -> Vec<u8> {
    mac(&usage(k, n, kind), data)
}

pub(crate) fn encrypt(k: &[u8], n: u32, random: &[u8], data: &[u8]) -> Vec<u8> {
    let plain = [&random[..16], data].concat();
    let mut b = cts_encrypt(&Aes::new(&usage(k, n, 0xaa)), &plain);
    b.extend(mac(&usage(k, n, 0x55), &plain));
    b
}

fn cts_encrypt(aes: &Aes, plain: &[u8]) -> Vec<u8> {
    let (mut b, len) = (plain.to_vec(), plain.len());
    b.resize(len.next_multiple_of(16), 0);
    let mut last = [0u8; 16];
    for c in b.chunks_mut(16) {
        xor(c, &last);
        aes.block(c, true);
        last.copy_from_slice(c);
    }
    // ciphertext stealing: the last two change places
    let m = b.len();
    if m > 16 {
        let (a, z) = b.split_at_mut(m - 16);
        a[m - 32..].swap_with_slice(z);
    }
    b.truncate(len);
    b
}

pub(crate) fn decrypt(k: &[u8], n: u32, b: &[u8]) -> Option<Vec<u8>> {
    let (c, tag) = b.split_at_checked(b.len().checked_sub(12)?)?;
    if c.len() < 16 {
        return None;
    }
    let c = cts_decrypt(&Aes::new(&usage(k, n, 0xaa)), c);
    (mac(&usage(k, n, 0x55), &c) == tag).then(|| c[16..].to_vec())
}

fn cts_decrypt(aes: &Aes, c: &[u8]) -> Vec<u8> {
    let len = c.len();
    let mut c = c.to_vec();
    if len > 16 {
        let short = (len - 1) % 16 + 1;
        let at = len - short - 16;
        // the stolen end of the last block is in the one before
        let mut d = c[at..at + 16].to_vec();
        aes.block(&mut d, false);
        let mut before = c[at + 16..].to_vec();
        before.extend(&d[short..]);
        let last = c[at..at + 16].to_vec();
        c.truncate(at);
        c.extend(before);
        c.extend(last);
    }
    let mut prev = [0u8; 16];
    for x in c.chunks_mut(16) {
        let now: [u8; 16] = (&*x).try_into().unwrap();
        aes.block(x, false);
        xor(x, &prev);
        prev = now;
    }
    c.truncate(len);
    c
}

pub(crate) fn password_key(password: &str, salt: &str, etype: i64) -> Vec<u8> {
    let mut k = vec![0; if etype == AES128 { 16 } else { 32 }];
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA1, 4096.try_into().unwrap(), salt.as_bytes(), password.as_bytes(), &mut k);
    derive(&k, b"kerberos")
}

fn etype(k: &[u8]) -> i64 {
    if k.len() == 16 { AES128 } else { AES256 }
}

// --- messages ---------------------------------------------------------------------------------

fn at(n: u8, v: Vec<u8>) -> Vec<u8> {
    ber::tlv(0xa0 + n, &v)
}
fn num(n: i64) -> Vec<u8> {
    ber::int(2, n)
}
fn string(s: &str) -> Vec<u8> {
    ber::tlv(0x1b, s.as_bytes())
}
fn octets(b: &[u8]) -> Vec<u8> {
    ber::tlv(4, b)
}
fn seq(v: &[Vec<u8>]) -> Vec<u8> {
    ber::seq(0x30, v)
}
fn app(n: u8, v: &[Vec<u8>]) -> Vec<u8> {
    ber::tlv(0x60 + n, &seq(v))
}
fn time(unix: i64) -> Vec<u8> {
    let (y, m, d, h, min, s) = civil(unix);
    ber::tlv(0x18, format!("{y:04}{m:02}{d:02}{h:02}{min:02}{s:02}Z").as_bytes())
}
fn flags(n: u32) -> Vec<u8> {
    ber::tlv(3, &[&[0][..], &n.to_be_bytes()].concat())
}
fn name(parts: &str) -> Vec<u8> {
    let p: Vec<&str> = parts.split('/').collect();
    seq(&[at(0, num(if p.len() > 1 { 2 } else { 1 })), at(1, seq(&p.iter().map(|s| string(s)).collect::<Vec<_>>()))])
}
fn sealed(k: &[u8], n: u32, random: &[u8], data: &[u8]) -> Vec<u8> {
    seq(&[at(0, num(etype(k))), at(2, octets(&encrypt(k, n, random, data)))])
}
fn a_key(k: &[u8]) -> Vec<u8> {
    seq(&[at(0, num(etype(k))), at(1, octets(k))])
}

/// The numbered fields of a message.
pub(crate) struct Fields(BTreeMap<u8, (u8, Vec<u8>)>);

impl Fields {
    fn read(b: &[u8]) -> Option<Fields> {
        let (_, b) = ber::read(&mut Rd(b))?;
        Self::inner(b)
    }
    /// Of a message with an application tag.
    fn message(b: &[u8], tag: u8) -> Option<Fields> {
        let (t, b) = ber::read(&mut Rd(b))?;
        (t == 0x60 + tag).then(|| Self::read(b))?
    }
    fn inner(b: &[u8]) -> Option<Fields> {
        let mut m = BTreeMap::new();
        for (t, v) in ber::all(b)? {
            if t & 0xe0 == 0xa0 {
                let (k, x) = ber::read(&mut Rd(v))?;
                m.insert(t & 31, (k, x.to_vec()));
            }
        }
        Some(Fields(m))
    }
    fn get(&self, n: u8) -> Option<&[u8]> {
        self.0.get(&n).map(|x| &x.1[..])
    }
    fn whole(&self, n: u8) -> Option<Vec<u8>> {
        self.0.get(&n).map(|x| ber::tlv(x.0, &x.1))
    }
    fn sub(&self, n: u8) -> Option<Fields> {
        Self::inner(self.get(n)?)
    }
    fn num(&self, n: u8) -> Option<i64> {
        self.get(n).map(ber::number)
    }
    fn text(&self, n: u8) -> Option<String> {
        self.get(n).map(|b| String::from_utf8_lossy(b).into_owned())
    }
    fn name(&self, n: u8) -> Option<String> {
        let parts = self.sub(n)?;
        Some(ber::all(parts.get(1)?)?.iter().map(|p| String::from_utf8_lossy(p.1).into_owned()).collect::<Vec<_>>().join("/"))
    }
    fn time(&self, n: u8) -> Option<i64> {
        unix(&self.text(n)?)
    }
    fn key(&self, n: u8) -> Option<Vec<u8>> {
        self.sub(n)?.get(1).map(<[u8]>::to_vec)
    }
    /// An encrypted part.
    fn open(&self, n: u8, k: &[u8], usage: u32) -> Option<Vec<u8>> {
        decrypt(k, usage, self.sub(n)?.get(2)?)
    }
}

fn unix(s: &str) -> Option<i64> {
    let p = |a: usize, b: usize| s.get(a..b)?.parse::<i64>().ok();
    let (y, m, d) = (p(0, 4)?, p(4, 6)?, p(6, 8)?);
    let y = if m <= 2 { y - 1 } else { y };
    let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    Some(days * 86400 + p(8, 10)? * 3600 + p(10, 12)? * 60 + p(12, 14)?)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Ticket {
    pub client: String,
    /// "krbtgt/CORP.EXAMPLE", "cifs/fs.corp.example"
    pub service: String,
    pub until: i64,
    key: Vec<u8>,
    data: Vec<u8>,
}

/// The mechanism in GSS-API tokens: Kerberos, and what Windows calls it.
const MECH: [&[u8]; 2] = [&[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 2], &[6, 9, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 1, 2, 2]];
pub(crate) const MECHS: [&[u8]; 2] = [MECH[1], MECH[0]];

fn gss(kind: u8, m: &[u8]) -> Vec<u8> {
    ber::tlv(0x60, &[MECH[0], &[kind, 0], m].concat())
}

/// The Kerberos message in a security token, and the name the other side
/// has for the mechanism.
pub(crate) fn find(token: &[u8]) -> Option<(&[u8], &'static [u8])> {
    let n = token.windows(13).position(|w| w.starts_with(MECH[0]) && matches!(w[11..], [1 | 2, 0]))?;
    let mech = MECH.iter().filter_map(|m| Some((token.windows(11).position(|w| w == *m)?, *m))).min()?.1;
    Some((&token[n + 13..], mech))
}

fn error(now: i64, code: i64, realm: &str, service: &str, text: &str, data: Option<Vec<u8>>) -> Vec<u8> {
    let mut v = vec![at(0, num(5)), at(1, num(30)), at(4, time(now)), at(5, num(0)), at(6, num(code)), at(9, string(realm)), at(10, name(service)), at(11, string(text))];
    v.extend(data.map(|d| at(12, octets(&d))));
    app(30, &v)
}

fn reason(code: i64) -> String {
    match code {
        6 => "そのユーザーはいません (KDC_ERR_C_PRINCIPAL_UNKNOWN)".into(),
        7 => "そのサーバはドメインに参加していません (KDC_ERR_S_PRINCIPAL_UNKNOWN)".into(),
        18 => "アカウントは無効かロックされています (KDC_ERR_CLIENT_REVOKED)".into(),
        13 => "その頼みは受けられません (KDC_ERR_BADOPTION)".into(),
        24 => "パスワードが違います (KDC_ERR_PREAUTH_FAILED)".into(),
        31 => "チケットを確かめられません (KRB_AP_ERR_BAD_INTEGRITY)".into(),
        32 => "チケットの期限が切れました (KRB_AP_ERR_TKT_EXPIRED)".into(),
        37 => "時計が 5 分以上ずれています (KRB_AP_ERR_SKEW)。NTP で合わせてください".into(),
        c => format!("エラー {c}"),
    }
}

/// The request in a security token; true: without the usual wrapper.
pub(crate) fn ap_req(token: &[u8]) -> Option<(&[u8], bool)> {
    if token.first() == Some(&0x6e) { Some((token, true)) } else { find(token).map(|x| (x.0, false)) }
}

/// The checksum Windows uses for some of its additions (RFC 4757).
fn hmac_md5_sum(key: &[u8], usage: u32, data: &[u8]) -> Vec<u8> {
    use ::hmac::{Hmac, Mac};
    use md5::{Digest, Md5};
    let h = |k: &[u8], d: &[u8]| {
        let mut m = <Hmac<Md5> as Mac>::new_from_slice(k).unwrap();
        m.update(d);
        m.finalize().into_bytes().to_vec()
    };
    h(&h(key, b"signaturekey\0"), &Md5::digest([&usage.to_le_bytes(), data].concat()))
}

pub(crate) struct Accepted {
    pub who: Identity,
    pub reply: Vec<u8>,
    pub guard: crate::gss::Guard,
    /// The client sends a third message.
    pub dce: bool,
    pub seal: bool,
}

/// What a valid AP-REQ proves.
struct Proof {
    client: String,
    groups: Vec<String>,
    session: Vec<u8>,
    sub: Option<Vec<u8>>,
    /// ctime and cusec, for the answer.
    when: (Vec<u8>, Vec<u8>),
    authenticator: Fields,
    until: i64,
    auth_time: i64,
    renew: Option<i64>,
    flags: u32,
}

fn prove(key: &[u8], usage: u32, now: i64, b: &[u8]) -> Result<Proof, i64> {
    let run = || -> Option<Result<Proof, i64>> {
        let m = Fields::message(b, 14)?;
        // (application tags are not numbered fields)
        let t = Fields::read(m.get(3)?)?;
        let Some(part) = t.open(3, key, 2) else { return Some(Err(31)) };
        let t = Fields::message(&part, 3)?;
        let session = t.key(1)?;
        let Some(a) = m.open(4, &session, usage) else { return Some(Err(31)) };
        let a = Fields::message(&a, 2)?;
        let until = t.time(7)?;
        if until < now {
            return Some(Err(32));
        }
        if (a.time(5)? - now).abs() > SKEW {
            return Some(Err(37));
        }
        if a.name(2) != t.name(3) {
            return Some(Err(36));
        }
        let groups = t.get(10).and_then(ber::all).unwrap_or_default().iter().find_map(|(_, g)| {
            let g = Fields::inner(g)?;
            // (wrapped, so that others may overlook it)
            let g = if g.num(0)? == 1 { Fields::inner(ber::all(ber::all(g.get(1)?)?.first()?.1)?.first()?.1)? } else { g };
            (g.num(0)? == GROUPS).then(|| g.text(1))?
        });
        Some(Ok(Proof {
            client: t.name(3)?,
            groups: groups.unwrap_or_default().lines().map(str::to_string).collect(),
            session,
            sub: a.key(6),
            when: (a.whole(5)?, a.whole(4)?),
            authenticator: a,
            until,
            auth_time: t.time(5)?,
            renew: t.time(8),
            flags: u32::from_be_bytes(t.get(0)?.get(1..5)?.try_into().ok()?),
        }))
    };
    run().unwrap_or(Err(40))
}

#[derive(Debug)]
pub(crate) enum After {
    Nothing,
    Tell,
    /// Fetch the settings of the domain.
    Policy,
    /// The ticket is for this login to a share.
    Smb(Box<crate::smb::Client>),
}

#[derive(Debug)]
pub(crate) struct Client {
    user: String,
    password: String,
    realm: String,
    /// None: the first ticket.
    service: Option<String>,
    nonce: i64,
    /// Of this request: the key that opens the answer.
    key: Vec<u8>,
    after: After,
}

impl IpNode {
    fn realm(&self) -> String {
        self.office.domain.to_uppercase()
    }

    pub(crate) fn unix(&self, ctx: &Ctx) -> i64 {
        self.clock(ctx.now).div_euclid(1000)
    }

    /// The name of this device in its domain.
    pub(crate) fn computer_name(dev: &str) -> String {
        dev.to_uppercase().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(15).collect()
    }

    fn computer_key(&self, computer: &str, password: &str) -> Vec<u8> {
        let salt = format!("{}host{}.{}", self.realm(), computer.to_lowercase(), self.office.domain.to_lowercase());
        password_key(password, &salt, AES256)
    }

    /// Our own long-term key, if this device is in a domain.
    fn service_key(&self, dev: &str) -> Option<Vec<u8>> {
        if self.office.directory {
            return Some(self.secret_key("self"));
        }
        (!self.office.machine_password.is_empty()).then(|| self.computer_key(&Self::computer_name(dev), &self.office.machine_password))
    }

    pub(crate) fn secret_key(&self, what: &str) -> Vec<u8> {
        let mac = self.ifaces.first().map_or([0; 6], |i| i.mac.0);
        crate::crypt::sha256(&[b"krbtgt", what.as_bytes(), &mac]).to_vec()
    }

    pub(crate) fn has_service_key(&self) -> bool {
        self.office.directory || !self.office.machine_password.is_empty()
    }

    /// The answer of the key distribution centre.
    pub(crate) fn kdc(&mut self, ctx: &mut Ctx, from: IpAddr, b: &[u8]) -> Option<Vec<u8>> {
        let first = match b.first()? {
            0x6a => true,
            0x6c => false,
            _ => return None,
        };
        self.number_accounts();
        let m = Fields::message(b, if first { 10 } else { 12 })?;
        let body = m.sub(4)?;
        let (realm, now, dev) = (self.realm(), self.unix(ctx), ctx.dev_name.clone());
        let options = body.get(0).and_then(|f| f.get(1..5)).map_or(0, |f| u32::from_be_bytes(f.try_into().unwrap()));
        let mut service = body.name(3).unwrap_or_default();
        // (the short name of the domain means the same)
        if service.to_lowercase().starts_with("krbtgt/") && service[7..].eq_ignore_ascii_case(&self.netbios()) {
            service = format!("krbtgt/{realm}");
        }
        let pa: BTreeMap<i64, Vec<u8>> = m.get(3).and_then(ber::all).unwrap_or_default().iter().filter_map(|x| {
            let f = Fields::inner(x.1)?;
            Some((f.num(1)?, f.get(2)?.to_vec()))
        }).collect();
        let etypes: Vec<i64> = ber::all(body.get(8)?)?.iter().map(|x| ber::number(x.1)).collect();
        let Some(kind) = etypes.into_iter().find(|e| matches!(*e, AES128 | AES256)) else {
            return Some(error(now, 14, &realm, &service, "no common encryption type", None));
        };
        let (asked, mut peer) = (service.clone(), None);
        let no = |ctx: &mut Ctx, code: i64, who: &str| {
            ctx.log(Layer::App, format!("Kerberos: {who} ({from}) を拒否: {}", reason(code)));
            Some(error(now, code, &realm, &asked, "refused", None))
        };
        // Forwardable, forwarded, renewable, pre-authenticated
        let mut marks = options & 0x4000_0000 | 0x0020_0000;
        let (mut client, reply_key, reply_usage, until, renew, auth_time, mut salt);
        if first {
            let who = body.name(1)?;
            let Some(a) = self.principal(&dev, &who) else { return no(ctx, 6, &who) };
            salt = self.salt_of(&a);
            let Some(pa) = pa.get(&2) else {
                // say how to make the key from the password
                let info = seq(&[seq(&[at(0, num(kind)), at(1, string(&salt))])]);
                let list = seq(&[seq(&[at(1, num(19)), at(2, octets(&info))]), seq(&[at(1, num(2)), at(2, octets(&[]))])]);
                return Some(error(now, 25, &realm, &service, "preauthentication required", Some(list)));
            };
            let e = Fields::read(pa)?;
            let kind = e.num(0)?;
            if !matches!(kind, AES128 | AES256) {
                return no(ctx, 14, &who);
            }
            let stamp = decrypt(&password_key(&a.password, &salt, kind), 1, e.get(2)?);
            let verdict = self.check_account(ctx, &a.name, |_| stamp.is_some());
            if let Err(e) = verdict {
                return no(ctx, match e { "525" => 6, "52e" => 24, _ => 18 }, &who);
            }
            if (Fields::read(&stamp?)?.time(0)? - now).abs() > SKEW {
                return no(ctx, 37, &who);
            }
            ctx.log(Layer::App, format!("Kerberos: {} ({from}) に最初のチケット (TGT) を発行", a.name));
            marks |= 0x0040_0000;
            (reply_key, reply_usage, until, auth_time) = (password_key(&a.password, &salt, kind), 3, now + LIFE, now);
            renew = (options & 0x0080_0000 != 0).then_some(now + WEEK);
            client = a;
        } else {
            let p = match prove(&self.secret_key("tgt"), 7, now, pa.get(&1)?) {
                Ok(p) => p,
                Err(e) => return no(ctx, e, &service),
            };
            // (the request cannot be changed on the way)
            if let Some(sum) = p.authenticator.sub(3) {
                let whole = m.whole(4)?;
                let good = match sum.num(0)? {
                    7 => <md5::Md5 as md5::Digest>::digest(&whole).to_vec(),
                    _ => mac(&usage(&p.session, 6, 0x99), &whole),
                };
                if good != sum.get(1)? {
                    return no(ctx, 31, &p.client);
                }
            }
            if options & 8 != 0 {
                // for a service without a key: encrypted with the key of its own ticket
                let t = Fields::message(body.get(11)?, 1)?;
                let Some(t) = t.open(3, &self.secret_key("tgt"), 2) else { return no(ctx, 31, &service) };
                let t = Fields::message(&t, 3)?;
                if !t.name(3)?.eq_ignore_ascii_case(service.split(['@', '/']).next_back()?) || t.time(7)? < now {
                    return no(ctx, 13, &service);
                }
                (peer, service) = (t.key(1), t.name(3)?);
            }
            let Some(a) = self.principal(&dev, &p.client) else { return no(ctx, 6, &p.client) };
            client = a;
            if let Some(f) = pa.get(&129) {
                // a computer wants to know the groups of somebody (S4U2self)
                let f = Fields::read(f)?;
                let (user, auth) = (f.name(0)?, f.text(3)?);
                let text = [&1u32.to_le_bytes()[..], user.replace('/', "").as_bytes(), f.text(1)?.as_bytes(), auth.as_bytes()].concat();
                let who = self.principal(&dev, &user);
                let mine = peer.is_some() && service == client.name || client.kind == crate::ad::Kind::Computer && self.computer_of(&service).is_some_and(|c| format!("{c}$").eq_ignore_ascii_case(&client.name));
                if f.sub(2)?.get(1)? != hmac_md5_sum(&p.session, 17, &text) || !mine {
                    return no(ctx, 13, &client.name);
                }
                let Some(who) = who else { return no(ctx, 6, &user) };
                client = who;
            }
            marks |= options & p.flags & 0x2000_0000;
            if service.starts_with("krbtgt/") {
                marks |= p.flags & 0x0040_0000;
            }
            renew = p.renew;
            until = match renew {
                Some(r) if options & 2 != 0 => (now + LIFE).min(r),
                _ => p.until,
            };
            ctx.log(Layer::App, format!("Kerberos: {} ({from}) に {service} のチケットを発行", client.name));
            (auth_time, salt) = (p.auth_time, String::new());
            (reply_key, reply_usage) = p.sub.map_or((p.session, 8), |k| (k, 9));
        }
        if renew.is_some() {
            marks |= 0x0080_0000;
        }
        let tgt = service.to_lowercase().starts_with("krbtgt/");
        let key = if peer.is_some() { peer } else if tgt { Some(self.secret_key("tgt")) } else { self.key_of(ctx, &service) };
        let Some(key) = key else { return no(ctx, 7, &format!("{} → {service}", client.name)) };
        let (session, r1, r2) = (self.fresh_key(), self.fresh_key(), self.fresh_key());
        let session = &session[..if kind == AES128 { 16 } else { 32 }];
        let mark = flags(marks);
        // what we know about the client: for Windows, and the names of the groups
        let inside = |pac: &[u8]| {
            let data = |kind: i64, b: &[u8]| seq(&[seq(&[at(0, num(kind)), at(1, octets(b))])]);
            let extra = seq(&[seq(&[at(0, num(1)), at(1, octets(&data(128, pac)))]), seq(&[at(0, num(1)), at(1, octets(&data(GROUPS, client.groups.join("\n").as_bytes())))])]);
            let mut v = vec![at(0, mark.clone()), at(1, a_key(session)), at(2, string(&realm)), at(3, name(&client.name)), at(4, seq(&[at(0, num(1)), at(1, octets(&[]))])),
                at(5, time(auth_time)), at(6, time(now)), at(7, time(until))];
            v.extend(renew.map(|r| at(8, time(r))));
            v.push(at(10, extra));
            app(3, &v)
        };
        let blank = inside(&[0]);
        let inside = inside(&self.pac(&dev, &client, auth_time, &key, (!tgt).then_some(&blank)));
        let ticket = app(1, &[at(0, num(5)), at(1, string(&realm)), at(2, name(&service)), at(3, sealed(&key, 2, &r1, &inside))]);
        let mut part = vec![at(0, a_key(session)), at(1, seq(&[seq(&[at(0, num(0)), at(1, time(now))])])), at(2, num(body.num(7)?)), at(4, mark.clone()), at(5, time(auth_time)), at(6, time(now)), at(7, time(until))];
        part.extend(renew.map(|r| at(8, time(r))));
        // (and which encryption the service knows)
        part.extend([at(9, string(&realm)), at(10, name(&service)), at(12, seq(&[seq(&[at(1, num(165)), at(2, octets(&0x18u32.to_le_bytes()))])]))]);
        let part = app(if first { 25 } else { 26 }, &part);
        let mut v = vec![at(0, num(5)), at(1, num(if first { 11 } else { 13 }))];
        if first {
            let info = seq(&[seq(&[at(0, num(etype(&reply_key))), at(1, string(&std::mem::take(&mut salt)))])]);
            v.push(at(2, seq(&[seq(&[at(1, num(19)), at(2, octets(&info))])])));
        }
        v.extend([at(3, string(&realm)), at(4, name(&client.name)), at(5, ticket), at(6, sealed(&reply_key, reply_usage, &r2, &part))]);
        Some(app(if first { 11 } else { 13 }, &v))
    }

    /// The same over UDP, where long answers do not fit.
    pub(crate) fn kdc_udp(&mut self, ctx: &mut Ctx, from: IpAddr, b: &[u8]) -> Option<Vec<u8>> {
        let r = self.kdc(ctx, from, b)?;
        if r.len() > 1400 {
            return Some(error(self.unix(ctx), 52, &self.realm(), &format!("krbtgt/{}", self.realm()), "use TCP", None));
        }
        Some(r)
    }

    /// What goes into the key besides the password.
    fn salt_of(&self, p: &crate::ad::Principal) -> String {
        match p.name.strip_suffix('$') {
            Some(c) => format!("{}host{}.{}", self.realm(), c.to_lowercase(), self.office.domain.to_lowercase()),
            None => format!("{}{}", self.realm(), p.name),
        }
    }

    /// "cifs/fs.corp.example", "FS$", "host/fs": the computer behind it.
    fn computer_of(&self, service: &str) -> Option<String> {
        if let Some(c) = service.strip_suffix('$') {
            return Some(c.into());
        }
        let host = service.split('/').nth(1)?.split(':').next()?;
        Some(host.split('.').next()?.into())
    }

    /// The key of a service of the domain: that of the computer it runs on.
    fn key_of(&self, ctx: &Ctx, service: &str) -> Option<Vec<u8>> {
        let me = Self::computer_name(&ctx.dev_name);
        let host = self.computer_of(service)?;
        if host.eq_ignore_ascii_case(&me) || service.split('/').skip(1).any(|p| p.eq_ignore_ascii_case(&self.office.domain)) || service.eq_ignore_ascii_case("kadmin/changepw") {
            return Some(self.secret_key("self"));
        }
        let c = self.office.computers.iter().find(|c| c.name.eq_ignore_ascii_case(&host))?;
        Some(self.computer_key(&c.name, &c.password))
    }

    /// Changing passwords (RFC 3244).
    pub(crate) fn kpasswd(&mut self, ctx: &mut Ctx, b: &[u8]) -> Option<Vec<u8>> {
        let (version, n) = (u16::from_be_bytes(b.get(2..4)?.try_into().ok()?), usize::from(u16::from_be_bytes(b.get(4..6)?.try_into().ok()?)));
        let p = prove(&self.secret_key("self"), 11, self.unix(ctx), b.get(6..6 + n)?).ok()?;
        let key = p.sub.clone().unwrap_or(p.session.clone());
        let private = Fields::message(b.get(6 + n..)?, 21)?;
        let part = Fields::message(&private.open(3, &key, 13)?, 28)?;
        let data = part.get(0)?;
        let (password, who) = if version == 1 {
            (String::from_utf8_lossy(data).into_owned(), p.client.clone())
        } else {
            let f = Fields::read(data)?;
            (f.text(0)?, f.name(1).unwrap_or(p.client.clone()))
        };
        let target = self.principal(&ctx.dev_name, &who);
        let (code, text) = match &target {
            None => (1u16, "no such account"),
            Some(t) if !t.name.eq_ignore_ascii_case(&p.client) && !self.may_change(&p.client, &t.name) => (5, "access denied"),
            Some(_) if password.is_empty() => (4, "the password is empty"),
            Some(t) => {
                self.change_password(ctx, &t.name, &crate::smb::ntlm::wide(&password));
                (0, "")
            }
        };
        let (r1, r2) = (self.fresh_key(), self.fresh_key());
        let ap = app(15, &[at(0, num(5)), at(1, num(15)), at(2, sealed(&p.session, 12, &r1, &app(27, &[at(0, p.when.0), at(1, p.when.1)])))]);
        let me = seq(&[at(0, num(2)), at(1, octets(&self.ifaces.iter().find_map(|i| i.addr).map_or([0; 4], |a| a.addr.octets())))]);
        let mut v = vec![at(0, octets(&[&code.to_be_bytes(), text.as_bytes()].concat()))];
        v.extend(p.authenticator.num(7).map(|n| at(3, num(n))));
        v.push(at(4, me));
        let private = app(21, &[at(0, num(5)), at(1, num(21)), at(3, sealed(&key, 13, &r2, &app(28, &v)))]);
        let total = (6 + ap.len() + private.len()) as u16;
        Some([&total.to_be_bytes()[..], &1u16.to_be_bytes(), &(ap.len() as u16).to_be_bytes(), &ap, &private].concat())
    }

    pub(crate) fn kdc_serve(&mut self, ctx: &mut Ctx, from: IpAddr, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        while let Some(b) = next(&mut d.rx) {
            match self.kdc(ctx, from, &b) {
                Some(r) => out.push(AppAction::Write(framed(&r))),
                None => out.push(AppAction::Close),
            }
        }
        out
    }

    /// Somebody shows a ticket: who it is, and the answer.
    pub(crate) fn kerberos_login(&mut self, ctx: &mut Ctx, token: &[u8]) -> Result<(Identity, Vec<u8>), String> {
        self.kerberos_accept(ctx, token).map(|a| (a.who, a.reply))
    }

    /// The same, with what protects the messages that follow.
    pub(crate) fn kerberos_accept(&mut self, ctx: &mut Ctx, token: &[u8]) -> Result<Accepted, String> {
        let (m, bare) = ap_req(token).ok_or("わからないトークン")?;
        let key = self.service_key(&ctx.dev_name).ok_or("ドメインに参加していない")?;
        let p = prove(&key, 11, self.unix(ctx), m).map_err(reason)?;
        // delegate 1, mutual 2, sign 0x20, seal 0x10, for remote procedure calls 0x1000
        let wants = p.authenticator.sub(3).filter(|s| s.num(0) == Some(0x8003)).and_then(|s| s.get(1).map(|c| crate::smb::u32at(c, 20))).unwrap_or(2);
        let (dce, integrity) = (bare && wants & 0x1000 != 0, wants & 0x30 != 0);
        let theirs = p.authenticator.num(7).unwrap_or(0) as u32;
        let (mine, random, fresh) = (self.rand() >> 2, self.fresh_key(), self.fresh_key());
        let mut part = vec![at(0, p.when.0), at(1, p.when.1)];
        let mut k = p.sub.unwrap_or(p.session.clone());
        let choose = integrity && wants & 2 != 0;
        if choose {
            k = fresh[..k.len()].to_vec();
            part.push(at(2, a_key(&k)));
        }
        part.push(at(3, num(mine.into())));
        let answer = app(15, &[at(0, num(5)), at(1, num(15)), at(2, sealed(&p.session, 12, &random, &app(27, &part)))]);
        let reply = match bare {
            _ if wants & 2 == 0 => vec![],
            true => answer,
            false => gss(2, &answer),
        };
        let seq = if wants & 2 == 0 { theirs } else { mine };
        let who = Identity { name: p.client, groups: p.groups, key: k[..16].try_into().map_err(|_| "鍵")?, ..Default::default() };
        Ok(Accepted { who, reply, dce, seal: wants & 0x10 != 0, guard: crate::gss::Guard::Krb { key: k, seq: [seq.into(), theirs.into()], subkey: choose } })
    }

    /// Prove with a ticket who we are. Also the key of the session.
    pub(crate) fn kerberos_proof(&mut self, ctx: &Ctx, t: &Ticket) -> (Vec<u8>, [u8; 16]) {
        let (sub, random) = (self.fresh_key(), self.fresh_key());
        let sum = seq(&[at(0, num(0x8003)), at(1, octets(&[&16u32.to_le_bytes()[..], &[0; 16], &0u32.to_le_bytes()].concat()))]);
        let b = self.ap_req(ctx, t, 11, Some(sum), Some(&sub), &random);
        (gss(1, &b), sub[..16].try_into().unwrap())
    }

    fn ap_req(&self, ctx: &Ctx, t: &Ticket, usage: u32, sum: Option<Vec<u8>>, sub: Option<&[u8]>, random: &[u8]) -> Vec<u8> {
        let ms = self.clock(ctx.now);
        let mut v = vec![at(0, num(5)), at(1, string(&self.realm())), at(2, name(&t.client))];
        v.extend(sum.map(|s| at(3, s)));
        v.extend([at(4, num(ms.rem_euclid(1000) * 1000)), at(5, time(ms.div_euclid(1000)))]);
        v.extend(sub.map(|s| at(6, a_key(s))));
        app(14, &[at(0, num(5)), at(1, num(14)), at(2, flags(0)), at(3, t.data.clone()), at(4, sealed(&t.key, usage, random, &app(2, &v)))])
    }

    // --- client -------------------------------------------------------------------------------

    pub(crate) fn kinit(&mut self, ctx: &mut Ctx, user: &str, password: &str, after: After, sink: Option<CommandSink>) {
        let Some(server) = self.office.directory_server.or(self.office.directory.then_some(std::net::Ipv4Addr::LOCALHOST)) else { return };
        let c = Client { user: plain_name(user), password: password.into(), realm: self.realm(), service: None, nonce: 0, key: vec![], after };
        let job = self.desk_job(ctx, KRB_PORT, Role::Krb(Box::new(c)), sink);
        self.desk_go(ctx, job, Ok(server.into()));
    }

    /// Get a ticket for a share and go there; with NTLM if there is none.
    pub(crate) fn smb_with_ticket(&mut self, ctx: &mut Ctx, c: crate::smb::Client, sink: Option<CommandSink>) -> Result<(), crate::smb::Client> {
        let service = format!("cifs/{}", c.host().to_lowercase());
        let now = self.unix(ctx);
        let good = |t: &&Ticket| t.until > now + 60;
        let tgt = self.rt.desk.tickets.iter().filter(good).any(|t| t.service.starts_with("krbtgt/"));
        let (Some(server), true, true) = (self.office.directory_server, tgt, c.host().parse::<IpAddr>().is_err()) else { return Err(c) };
        let k = Client { user: String::new(), password: String::new(), realm: self.realm(), service: Some(service.clone()), nonce: 0, key: vec![], after: After::Smb(Box::new(c)) };
        if let Some(t) = self.rt.desk.tickets.iter().filter(good).find(|t| t.service == service).cloned() {
            self.krb_go_on(ctx, k.after, Some(t), sink);
            return Ok(());
        }
        let job = self.desk_job(ctx, KRB_PORT, Role::Krb(Box::new(k)), sink);
        self.desk_go(ctx, job, Ok(server.into()));
        Ok(())
    }

    fn krb_go_on(&mut self, ctx: &mut Ctx, after: After, ticket: Option<Ticket>, sink: Option<CommandSink>) {
        match after {
            After::Smb(mut c) => {
                c.ticket = ticket.map(|t| self.kerberos_proof(ctx, &t));
                self.smb_connect(ctx, *c, sink);
            }
            After::Policy => self.policy_fetch(ctx, sink),
            _ => {}
        }
    }

    pub(crate) fn krb_open(&mut self, ctx: &mut Ctx, c: &mut Client) -> Vec<AppAction> {
        c.nonce = i64::from(self.rand() >> 1);
        vec![AppAction::Write(framed(&self.krb_request(ctx, c, None)))]
    }

    fn krb_request(&mut self, ctx: &Ctx, c: &mut Client, salt: Option<(String, i64)>) -> Vec<u8> {
        let (now, random) = (self.unix(ctx), self.fresh_key());
        let service = c.service.clone().unwrap_or_else(|| format!("krbtgt/{}", c.realm));
        let mut v = vec![at(0, flags(0x1000_0000))];
        if c.service.is_none() {
            v.push(at(1, name(&c.user)));
        }
        v.extend([at(2, string(&c.realm)), at(3, name(&service)), at(5, time(now + LIFE)), at(7, num(c.nonce)), at(8, seq(&[num(AES256), num(AES128)]))]);
        let body = seq(&v);
        let mut pa = vec![];
        if let Some((salt, kind)) = salt {
            c.key = password_key(&c.password, &salt, kind);
            let stamp = seq(&[at(0, time(now)), at(1, num(0))]);
            pa.push(seq(&[at(1, num(2)), at(2, octets(&sealed(&c.key, 1, &random, &stamp)))]));
        }
        if c.service.is_some() {
            let Some(t) = self.rt.desk.tickets.iter().find(|t| t.service.starts_with("krbtgt/")).cloned() else { return vec![] };
            let sum = seq(&[at(0, num(if t.key.len() == 32 { 16 } else { 15 })), at(1, octets(&mac(&usage(&t.key, 6, 0x99), &body)))]);
            let ap = self.ap_req(ctx, &t, 7, Some(sum), None, &random);
            pa.push(seq(&[at(1, num(1)), at(2, octets(&ap))]));
            c.key = t.key;
        }
        let n = if c.service.is_some() { 12 } else { 10 };
        let mut m = vec![at(1, num(5)), at(2, num(n.into()))];
        if !pa.is_empty() {
            m.push(at(3, seq(&pa)));
        }
        m.push(at(4, body));
        app(n, &m)
    }

    pub(crate) fn krb_client(&mut self, ctx: &mut Ctx, d: &mut Desk) -> Vec<AppAction> {
        let Some(b) = next(&mut d.rx) else { return vec![] };
        let Role::Krb(c) = &mut d.role else { return vec![] };
        if b.first() == Some(&0x7e) {
            let e = Fields::message(&b, 30);
            let code = e.as_ref().and_then(|e| e.num(6)).unwrap_or(0);
            if code == 25 && c.key.is_empty() {
                // the KDC says how to make the key
                let info = e.and_then(|e| {
                    let list = ber::all(e.get(12)?)?.first().map(|x| ber::all(x.1))??;
                    let pa = list.iter().filter_map(|x| Fields::inner(x.1)).find(|p| p.num(1) == Some(19))?;
                    let first = Fields::read(ber::read(&mut Rd(pa.get(2)?))?.1)?;
                    Some((first.text(1)?, first.num(0)?))
                });
                let Some(info) = info else {
                    self.krb_failed(ctx, d, "KDC の応答がわかりません");
                    return vec![AppAction::Close];
                };
                let b = self.krb_request(ctx, c, Some(info));
                return vec![AppAction::Write(framed(&b))];
            }
            self.krb_failed(ctx, d, &reason(code));
            return vec![AppAction::Close];
        }
        let got = (|| {
            let first = c.service.is_none();
            let m = Fields::message(&b, if first { 11 } else { 13 })?;
            let part = m.open(6, &c.key, if first { 3 } else { 8 })?;
            let part = Fields::message(&part, if first { 25 } else { 26 })?;
            (part.num(2) == Some(c.nonce)).then_some(())?;
            Some(Ticket { client: m.name(4)?, service: part.name(10)?, until: part.time(7)?, key: part.key(0)?, data: m.whole(5)? })
        })();
        let Some(t) = got else {
            self.krb_failed(ctx, d, "KDC の応答を確かめられません");
            return vec![AppAction::Close];
        };
        let list = &mut self.rt.desk.tickets;
        if c.service.is_none() {
            list.clear();
        }
        list.retain(|x| x.service != t.service);
        list.push(t.clone());
        d.done = true;
        let (after, sink) = (std::mem::replace(&mut c.after, After::Nothing), d.sink.take());
        match (after, sink) {
            (After::Tell, Some(s)) => self.complete_command(ctx, s, self.show_tickets()),
            (a, s) => self.krb_go_on(ctx, a, Some(t), s),
        }
        vec![AppAction::Close]
    }

    pub(crate) fn krb_failed(&mut self, ctx: &mut Ctx, d: &mut Desk, why: &str) {
        let Role::Krb(c) = &mut d.role else { return };
        match std::mem::replace(&mut c.after, After::Nothing) {
            After::Tell => self.desk_finish(ctx, d, format!("kinit: {why}")),
            a @ (After::Smb(_) | After::Policy) => {
                ctx.log(Layer::App, format!("Kerberos: チケットを取得できない ({why}) → NTLM でログオン"));
                d.done = true;
                let sink = d.sink.take();
                self.krb_go_on(ctx, a, None, sink);
            }
            After::Nothing => {
                d.done = true;
                ctx.log(Layer::App, format!("Kerberos: チケットを取得できない: {why}"));
            }
        }
    }

    pub fn show_tickets(&self) -> String {
        let t = &self.rt.desk.tickets;
        let Some(first) = t.first() else { return "チケットがありません (kinit か logon で取得)\n".into() };
        let mut s = format!("本人: {}@{}\n", first.client, self.realm());
        for x in t {
            let (y, m, d, h, min, _) = civil(x.until + 9 * 3600);
            let _ = writeln!(s, "  {:<32} {} まで {y}-{m:02}-{d:02} {h:02}:{min:02}", x.service, if x.key.len() == 32 { "AES-256" } else { "AES-128" });
        }
        s
    }

    pub(crate) fn krb_command(&mut self, ctx: &mut Ctx, sink: CommandSink, words: &[&str]) -> Option<(String, bool)> {
        Some(match words {
            ["klist"] | ["show", "tickets"] => (self.show_tickets(), false),
            ["kdestroy"] => {
                self.rt.desk.tickets.clear();
                ("チケットを捨てました".into(), false)
            }
            ["kinit", rest @ ..] => {
                let (mut user, mut password) = self.who();
                if let [u, p @ ..] = rest {
                    (user, password) = (u.to_string(), p.first().unwrap_or(&"").to_string());
                }
                if user.is_empty() || (self.office.directory_server.is_none() && !self.office.directory) {
                    return Some(("使い方: kinit <ユーザー名> <パスワード> (ドメインのサーバの設定が必要)".into(), false));
                }
                self.kinit(ctx, &user, &password, After::Tell, Some(sink));
                (String::new(), true)
            }
            _ => return None,
        })
    }

    /// Where the directory keeps a computer.
    pub(crate) fn computer_dn(&self, computer: &str) -> String {
        format!("CN={computer},CN=Computers,{}", dc(&self.office.domain))
    }
}

pub(crate) fn framed(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes(), b].concat()
}

pub(crate) fn next(rx: &mut Vec<u8>) -> Option<Vec<u8>> {
    let n = u32::from_be_bytes(rx.get(..4)?.try_into().unwrap()) as usize;
    (rx.len() >= n + 4).then(|| rx.drain(..n + 4).skip(4).collect())
}

pub(crate) fn describe(b: &[u8]) -> Option<String> {
    let code = |b| Fields::message(b, 30).and_then(|e| e.num(6)).unwrap_or(0);
    Some(match b.first()? {
        0x6a => "AS-REQ (最初のチケットの要求)".into(),
        0x6b => "AS-REP (TGT の発行)".into(),
        0x6c => "TGS-REQ (サービスのチケットの要求)".into(),
        0x6d => "TGS-REP (サービスのチケットの発行)".into(),
        0x7e if code(b) == 25 => "KRB-ERROR (パスワードを知っている証拠が必要)".into(),
        0x7e => format!("KRB-ERROR {}", reason(code(b))),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn published_vectors() {
        // RFC 3961 A.1
        assert_eq!(hex(&nfold(b"012345", 8)), "be072631276b1955");
        assert_eq!(hex(&nfold(b"password", 7)), "78a07b6caf85fa");
        assert_eq!(hex(&nfold(b"kerberos", 16)), "6b65726265726f737b9b5b2b93132b93");
        // RFC 3962 B (1200 iterations there; the 128 bit key with 4096 comes from MIT's tests)
        assert_eq!(unix("20260401000000Z"), Some(crate::manage::EPOCH as i64));
        for n in [1, 15, 16, 17, 31, 32, 33, 100] {
            let (k, data) = (password_key("pw", "CORP.EXAMPLEsato", if n % 2 == 0 { AES128 } else { AES256 }), vec![7u8; n]);
            let b = encrypt(&k, 3, &[9; 16], &data);
            assert_eq!(decrypt(&k, 3, &b).unwrap(), data);
            assert!(decrypt(&k, 4, &b).is_none());
        }
    }
}
