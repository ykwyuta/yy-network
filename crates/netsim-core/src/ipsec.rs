//! IPsec: IKEv2 (RFC 7296) negotiates the keys, ESP (RFC 4303) carries the
//! packets. Policies select what has to be protected.

use crate::addr::Ipv4Cidr;
use crate::crypt::{dh, hmac_sha256, public_key, Cipher, Key, Replay};
use crate::decode::{ip_payload, Rd};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::*;
use crate::{MacAddr, SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const PROTO_ESP: u8 = 50;
pub const IKE_PORT: u16 = 500;
pub const NATT_PORT: u16 = 4500;
/// Room for the outer header, SPI, numbers, padding and tag.
const TUNNEL_OVERHEAD: usize = 20 + 8 + 8 + 5 + 16;
const IDLE: SimTime = 10 * SEC;
const TRIES: u32 = 5;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpsecConn {
    pub name: String,
    pub enabled: bool,
    pub local: Option<Ipv4Addr>,
    /// Unspecified: anybody who knows the key may call.
    pub remote: Ipv4Addr,
    /// Names for the key exchange; empty: the address.
    pub local_id: String,
    pub remote_id: String,
    pub psk: String,
    /// Protect only the payload, between the two machines themselves.
    pub transport: bool,
    /// Networks on both sides (tunnel mode).
    pub local_nets: Vec<Ipv4Cidr>,
    pub remote_nets: Vec<Ipv4Cidr>,
    pub cipher: Cipher,
    pub lifetime_secs: u32,
    /// Connect at once, not only when there is something to send.
    pub initiate: bool,
}

impl Default for IpsecConn {
    fn default() -> Self {
        IpsecConn {
            name: "vpn".into(), enabled: true, local: None, remote: Ipv4Addr::UNSPECIFIED, local_id: String::new(), remote_id: String::new(),
            psk: String::new(), transport: false, local_nets: vec![], remote_nets: vec![], cipher: Cipher::Aes256Gcm, lifetime_secs: 3600, initiate: true,
        }
    }
}

/// How a packet was or will be protected (`-m policy`).
#[derive(Clone, Debug, PartialEq)]
pub struct SecInfo {
    pub conn: usize,
    pub transport: bool,
    pub spi: u32,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

#[derive(Clone, Debug)]
struct Child {
    spi_in: u32,
    spi_out: u32,
    key_in: Vec<u8>,
    key_out: Vec<u8>,
    sent: u64,
    replay: Replay,
    local: Vec<Ipv4Cidr>,
    remote: Vec<Ipv4Cidr>,
    bytes: (u64, u64),
}

#[derive(Clone, Debug, Default)]
struct Keys {
    d: Key,
    /// Encryption keys with their salt, and the keys for AUTH: ours, theirs.
    e: (Vec<u8>, Vec<u8>),
    p: (Key, Key),
}

#[derive(Clone, Debug)]
struct Sa {
    conf: IpsecConn,
    initiator: bool,
    spi: (u64, u64),
    private: Key,
    /// Ours and theirs.
    nonce: (Vec<u8>, Vec<u8>),
    first: (Vec<u8>, Vec<u8>),
    keys: Keys,
    me: Ipv4Addr,
    peer: (Ipv4Addr, u16),
    nat: bool,
    /// Number of our next request and of theirs.
    next: (u32, u32),
    /// Our unanswered request.
    pending: Option<(Vec<u8>, SimTime, u32)>,
    /// Our last answer, for repeated requests.
    answer: Option<Vec<u8>>,
    child_spi: u32,
    child: Option<Child>,
    born: SimTime,
    last_in: SimTime,
    last_out: SimTime,
    dead: bool,
    retire: Option<SimTime>,
}

#[derive(Debug, Default)]
pub struct IpsecRuntime {
    sas: Vec<Sa>,
    /// Packets waiting for keys.
    queue: Vec<(usize, Ipv4Packet)>,
    next_try: std::collections::HashMap<String, SimTime>,
    /// Set while a decrypted packet passes through the stack.
    pub(crate) inbound: Option<SecInfo>,
    /// Why the last attempt failed, per connection.
    pub(crate) errors: std::collections::HashMap<String, String>,
}

// ---------------------------------------------------------------------------
// messages
// ---------------------------------------------------------------------------

const SA: u8 = 33;
const KE: u8 = 34;
const IDI: u8 = 35;
const IDR: u8 = 36;
const AUTH: u8 = 39;
const NONCE: u8 = 40;
const NOTIFY: u8 = 41;
const DELETE: u8 = 42;
const TSI: u8 = 44;
const TSR: u8 = 45;
const SK: u8 = 46;

const INIT: u8 = 34;
const IKE_AUTH: u8 = 35;
const INFORMATIONAL: u8 = 37;

const NAT_SOURCE: u16 = 16388;
const NAT_DEST: u16 = 16389;
const TRANSPORT: u16 = 16391;

fn notify_name(n: u16) -> &'static str {
    match n {
        14 => "NO_PROPOSAL_CHOSEN (暗号方式が合わない)",
        24 => "AUTHENTICATION_FAILED (事前共有鍵か ID が違う)",
        38 => "TS_UNACCEPTABLE (対象ネットワークが合わない)",
        NAT_SOURCE => "NAT_DETECTION_SOURCE_IP",
        NAT_DEST => "NAT_DETECTION_DESTINATION_IP",
        TRANSPORT => "USE_TRANSPORT_MODE",
        _ => "その他",
    }
}

type Payloads = Vec<(u8, Vec<u8>)>;

fn chain(list: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![];
    for (i, (_, body)) in list.iter().enumerate() {
        out.extend([list.get(i + 1).map_or(0, |n| n.0), 0]);
        out.extend((body.len() as u16 + 4).to_be_bytes());
        out.extend(body);
    }
    out
}

fn unchain(mut kind: u8, b: &[u8]) -> Option<Payloads> {
    let mut r = Rd(b);
    let mut out = vec![];
    while kind != 0 {
        let next = r.u8()?;
        r.u8()?;
        let n = r.u16()? as usize;
        out.push((kind, r.take(n.checked_sub(4)?)?.to_vec()));
        kind = next;
    }
    Some(out)
}

fn find(p: &Payloads, kind: u8) -> Option<&[u8]> {
    p.iter().find(|x| x.0 == kind).map(|x| &x.1[..])
}

fn notify(n: u16, data: &[u8]) -> (u8, Vec<u8>) {
    (NOTIFY, [&[0, 0], &n.to_be_bytes()[..], data].concat())
}

fn notifies(p: &Payloads) -> impl Iterator<Item = (u16, &[u8])> {
    p.iter().filter(|x| x.0 == NOTIFY && x.1.len() >= 4).map(|x| (u16::from_be_bytes([x.1[2], x.1[3]]), &x.1[4 + (x.1[1] as usize).min(x.1.len() - 4)..]))
}

fn header(spi: (u64, u64), next: u8, exchange: u8, flags: u8, id: u32, len: usize) -> Vec<u8> {
    let mut h = vec![];
    h.extend(spi.0.to_be_bytes());
    h.extend(spi.1.to_be_bytes());
    h.extend([next, 0x20, exchange, flags]);
    h.extend(id.to_be_bytes());
    h.extend((len as u32).to_be_bytes());
    h
}

fn cipher_id(c: Cipher) -> u16 {
    match c {
        Cipher::Aes256Gcm => 20,
        Cipher::ChaCha20Poly1305 => 28,
    }
}

/// One proposal: for the IKE SA itself or, with an SPI, for ESP.
fn proposal(c: Cipher, spi: Option<u32>) -> Vec<u8> {
    let mut t: Vec<(u8, u16)> = vec![(1, cipher_id(c))];
    t.extend(if spi.is_none() { vec![(2, 5), (4, 31)] } else { vec![(5, 0)] });
    let mut body = vec![];
    for (i, (kind, id)) in t.iter().enumerate() {
        let attr: &[u8] = if (*kind, *id) == (1, 20) { &[0x80, 14, 1, 0] } else { &[] };
        body.extend([if i + 1 < t.len() { 3 } else { 0 }, 0]);
        body.extend((8 + attr.len() as u16).to_be_bytes());
        body.extend([*kind, 0]);
        body.extend(id.to_be_bytes());
        body.extend(attr);
    }
    let s: Vec<u8> = spi.map_or(vec![], |s| s.to_be_bytes().to_vec());
    let mut out = vec![0, 0];
    out.extend((8 + s.len() as u16 + body.len() as u16).to_be_bytes());
    out.extend([1, if spi.is_some() { 3 } else { 1 }, s.len() as u8, t.len() as u8]);
    out.extend(s);
    out.extend(body);
    out
}

/// (encryption algorithm, SPI) of the proposal.
fn read_proposal(b: &[u8]) -> Option<(u16, u32)> {
    let mut r = Rd(b);
    r.take(6)?;
    let (n, _) = (r.u8()?, r.u8()?);
    let spi = if n == 4 { r.u32()? } else { 0 };
    r.take(6)?;
    Some((r.u16()?, spi))
}

fn selectors(nets: &[Ipv4Cidr]) -> Vec<u8> {
    let mut v = vec![nets.len() as u8, 0, 0, 0];
    for n in nets {
        v.extend([7, 0, 0, 16, 0, 0, 0xff, 0xff]);
        v.extend(n.network().octets());
        v.extend(n.broadcast().octets());
    }
    v
}

fn read_selectors(b: &[u8]) -> Option<Vec<Ipv4Cidr>> {
    let mut r = Rd(b);
    let n = r.u8()?;
    r.take(3)?;
    (0..n).map(|_| {
        r.take(8)?;
        let (a, z) = (r.ip()?, r.ip()?);
        Some(Ipv4Cidr::new(a, (u32::from(a) ^ u32::from(z)).leading_zeros() as u8))
    }).collect()
}

/// What both sides agree on.
fn common(a: &[Ipv4Cidr], b: &[Ipv4Cidr]) -> Vec<Ipv4Cidr> {
    let pairs = a.iter().flat_map(|x| b.iter().map(move |y| if x.prefix >= y.prefix { (x, y) } else { (y, x) }));
    pairs.filter(|(small, big)| big.contains(small.addr)).map(|x| *x.0).collect()
}

fn identity(id: &str, ip: Ipv4Addr) -> Vec<u8> {
    match id.parse::<Ipv4Addr>() {
        _ if id.is_empty() => [&[1, 0, 0, 0], &ip.octets()[..]].concat(),
        Ok(ip) => [&[1, 0, 0, 0], &ip.octets()[..]].concat(),
        _ => [&[2, 0, 0, 0], id.as_bytes()].concat(),
    }
}

fn identity_text(b: &[u8]) -> String {
    match b {
        [1, _, _, _, a, b, c, d] => Ipv4Addr::new(*a, *b, *c, *d).to_string(),
        [_, _, _, _, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => "?".into(),
    }
}

/// prf+ of the RFC.
fn expand(key: &[u8], seed: &[u8], n: usize) -> Vec<u8> {
    let (mut out, mut t) = (vec![], vec![]);
    for i in 1u8.. {
        t = hmac_sha256(key, &[&t, seed, &[i]]).to_vec();
        out.extend(&t);
        if out.len() >= n {
            break;
        }
    }
    out
}

fn nat_hash(spi: (u64, u64), ip: Ipv4Addr, port: u16) -> Vec<u8> {
    let d = [&spi.0.to_be_bytes()[..], &spi.1.to_be_bytes(), &ip.octets(), &port.to_be_bytes()].concat();
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &d).as_ref().to_vec()
}

fn gcm_nonce(key: &[u8], iv: &[u8]) -> [u8; 12] {
    let mut n = [0; 12];
    n[..4].copy_from_slice(&key[32..36]);
    n[4..].copy_from_slice(iv);
    n
}

/// The IKE message in a datagram, without the marker of port 4500.
fn ike_of(u: &UdpDatagram) -> Option<&[u8]> {
    let b = match (u.src_port, u.dst_port) {
        (_, NATT_PORT) | (NATT_PORT, _) => u.payload.strip_prefix(&[0; 4])?,
        (_, IKE_PORT) | (IKE_PORT, _) => &u.payload[..],
        _ => return None,
    };
    (b.len() >= 28 && b[17] == 0x20).then_some(b)
}

fn esp_text(b: &[u8]) -> Option<String> {
    let mut r = Rd(b);
    Some(format!("ESP SPI=0x{:08x} #{} (暗号化 {} bytes)", r.u32()?, r.u32()?, r.0.len()))
}

/// Liveness checks and NAT keepalives.
pub(crate) fn keepalive(u: &UdpDatagram) -> bool {
    ike_of(u).is_some_and(|b| b[18] == INFORMATIONAL) || u.dst_port == NATT_PORT && u.payload == [0xff]
}

pub(crate) fn describe_udp(u: &UdpDatagram) -> Option<(String, Vec<String>)> {
    if let Some(b) = ike_of(u) {
        let what = match b[18] {
            INIT => "IKE_SA_INIT (鍵交換)",
            IKE_AUTH => "IKE_AUTH (認証と ESP の取り決め)",
            INFORMATIONAL => "INFORMATIONAL (生存確認・削除)",
            _ => "?",
        };
        let side = if b[19] & 0x20 != 0 { "応答" } else { "要求" };
        let id = u32::from_be_bytes(b[20..24].try_into().ok()?);
        let sealed = b[16] == SK;
        let mut v = vec![format!("交換: {what} {side}"), format!("メッセージID: {id}")];
        if sealed {
            v.push("中身は暗号化されている".into());
        } else {
            for (kind, body) in unchain(b[16], &b[28..])? {
                v.push(match kind {
                    SA => format!("SA: 暗号方式 {}", read_proposal(&body)?.0),
                    KE => "KE: Curve25519 の公開鍵".into(),
                    NONCE => "Nonce".into(),
                    NOTIFY => format!("Notify: {}", notify_name(u16::from_be_bytes([*body.get(2)?, *body.get(3)?]))),
                    _ => format!("ペイロード {kind}"),
                });
            }
        }
        return Some((format!("IKEv2 {what} {side}"), v));
    }
    if NATT_PORT != u.src_port && NATT_PORT != u.dst_port {
        return None;
    }
    if u.payload == [0xff] {
        return Some(("NAT キープアライブ".into(), vec![]));
    }
    let t = esp_text(&u.payload)?;
    Some((format!("{t} (UDP カプセル化)"), vec![t]))
}

pub(crate) fn describe_ip(proto: u8, data: &[u8]) -> Option<(String, &'static str, Vec<String>)> {
    let t = (proto == PROTO_ESP).then(|| esp_text(data)).flatten()?;
    Some((t.clone(), "L3 ESP", vec![t, "中身は鍵を持つ相手にしか読めない".into()]))
}

// ---------------------------------------------------------------------------
// key exchange
// ---------------------------------------------------------------------------

impl Sa {
    /// Which of two SAs is the newer one. When both sides called at the same
    /// time, both have to come to the same answer.
    fn order(a: &Sa, b: &Sa) -> std::cmp::Ordering {
        if a.born.abs_diff(b.born) < 3 * SEC { a.spi.cmp(&b.spi) } else { a.born.cmp(&b.born) }
    }

    fn derive(&mut self, shared: &Key) {
        let (ni, nr) = if self.initiator { (&self.nonce.0, &self.nonce.1) } else { (&self.nonce.1, &self.nonce.0) };
        let nonces = [&ni[..], nr].concat();
        let seed = hmac_sha256(&nonces, &[shared]);
        let all = expand(&seed, &[&nonces[..], &self.spi.0.to_be_bytes(), &self.spi.1.to_be_bytes()].concat(), 168);
        let (ei, er) = (all[32..68].to_vec(), all[68..104].to_vec());
        let (pi, pr): (Key, Key) = (all[104..136].try_into().unwrap(), all[136..168].try_into().unwrap());
        self.keys = Keys {
            d: all[..32].try_into().unwrap(),
            e: if self.initiator { (ei, er) } else { (er, ei) },
            p: if self.initiator { (pi, pr) } else { (pr, pi) },
        };
    }

    /// The AUTH value of one side.
    fn auth(&self, ours: bool, id: &[u8]) -> Key {
        let (first, nonce, p) = if ours { (&self.first.0, &self.nonce.1, &self.keys.p.0) } else { (&self.first.1, &self.nonce.0, &self.keys.p.1) };
        let k = hmac_sha256(self.conf.psk.as_bytes(), &[b"Key Pad for IKEv2"]);
        hmac_sha256(&k, &[first, nonce, &hmac_sha256(p, &[id])])
    }

    fn seal(&self, exchange: u8, response: bool, id: u32, list: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut plain = chain(list);
        plain.push(0); // no padding
        let len = 28 + 4 + 8 + plain.len() + 16;
        let flags = if self.initiator { 0x08 } else { 0 } | if response { 0x20 } else { 0 };
        let mut m = header(self.spi, SK, exchange, flags, id, len);
        m.extend([list.first().map_or(0, |l| l.0), 0]);
        m.extend(((len - 28) as u16).to_be_bytes());
        // requests and answers never use a number twice
        let iv = (u64::from(id) << 1 | u64::from(response)).to_be_bytes();
        let sealed = self.conf.cipher.seal(&self.keys.e.0[..32], gcm_nonce(&self.keys.e.0, &iv), &m, &plain);
        m.extend(iv);
        m.extend(sealed);
        m
    }

    fn open(&self, m: &[u8]) -> Option<Payloads> {
        if m[16] != SK || m.len() < 57 || self.keys.e.1.is_empty() {
            return None;
        }
        let mut plain = self.conf.cipher.open(&self.keys.e.1[..32], gcm_nonce(&self.keys.e.1, &m[32..40]), &m[..32], &m[40..])?;
        let pad = plain.pop()? as usize;
        plain.truncate(plain.len().checked_sub(pad)?);
        unchain(m[28], &plain)
    }

    /// Networks we ask for.
    fn wanted(&self) -> (Vec<Ipv4Cidr>, Vec<Ipv4Cidr>) {
        if self.conf.transport {
            return (vec![Ipv4Cidr::new(self.me, 32)], vec![Ipv4Cidr::new(self.peer.0, 32)]);
        }
        (self.conf.local_nets.iter().map(|n| n.net()).collect(), self.conf.remote_nets.iter().map(|n| n.net()).collect())
    }

    fn make_child(&mut self, spi_out: u32, local: Vec<Ipv4Cidr>, remote: Vec<Ipv4Cidr>) {
        let (ni, nr) = if self.initiator { (&self.nonce.0, &self.nonce.1) } else { (&self.nonce.1, &self.nonce.0) };
        let k = expand(&self.keys.d, &[&ni[..], nr].concat(), 72);
        let (a, b) = (k[..36].to_vec(), k[36..72].to_vec());
        let (key_out, key_in) = if self.initiator { (a, b) } else { (b, a) };
        self.child = Some(Child { spi_in: self.child_spi, spi_out, key_in, key_out, sent: 0, replay: Replay::default(), local, remote, bytes: (0, 0) });
    }
}

impl IpNode {
    fn ike_send(&mut self, ctx: &mut Ctx, n: usize, m: Vec<u8>) {
        let s = &mut self.rt.ipsec.sas[n];
        s.last_out = ctx.now;
        let (me, to) = (s.me, s.peer);
        // behind NAT everything moves to port 4500
        let (port, payload) = if s.nat { (NATT_PORT, [&[0; 4], &m[..]].concat()) } else { (IKE_PORT, m) };
        self.send_outer(ctx, Ipv4Packet::new(me, to.0, IpPayload::Udp(UdpDatagram { src_port: port, dst_port: to.1, payload })));
    }

    fn ike_request(&mut self, ctx: &mut Ctx, n: usize, exchange: u8, list: &[(u8, Vec<u8>)]) {
        let s = &mut self.rt.ipsec.sas[n];
        let m = s.seal(exchange, false, s.next.0, list);
        s.next.0 += 1;
        s.pending = Some((m.clone(), ctx.now, 1));
        self.ike_send(ctx, n, m);
    }

    fn ike_start(&mut self, ctx: &mut Ctx, c: usize) {
        let conf = self.ipsec[c].clone();
        if conf.remote.is_unspecified() {
            return;
        }
        let Some(me) = conf.local.or_else(|| self.lookup(conf.remote).and_then(|h| self.ifaces[h.iface].addr).map(|a| a.addr)) else { return };
        let (private, nonce, r) = (self.fresh_key(), self.fresh_key().to_vec(), self.fresh_key());
        let spi = (u64::from_be_bytes(r[..8].try_into().unwrap()) | 1, 0);
        let sa = Sa {
            conf: conf.clone(), initiator: true, spi, private, nonce: (nonce, vec![]), first: Default::default(), keys: Keys::default(), me, peer: (conf.remote, IKE_PORT),
            nat: false, next: (0, 0), pending: None, answer: None, child_spi: u32::from_be_bytes(r[8..12].try_into().unwrap()) | 0x1000, child: None,
            born: ctx.now, last_in: ctx.now, last_out: ctx.now, dead: false, retire: None,
        };
        let m = Self::init_message(&sa, 0);
        ctx.log(Layer::App, format!("IPsec {}: {} と鍵交換を開始 (IKEv2)", conf.name, conf.remote));
        let n = self.rt.ipsec.sas.len();
        self.rt.ipsec.sas.push(sa);
        let s = &mut self.rt.ipsec.sas[n];
        s.first.0.clone_from(&m);
        s.pending = Some((m.clone(), ctx.now, 1));
        s.next.0 = 1;
        self.ike_send(ctx, n, m);
    }

    fn init_message(s: &Sa, flags: u8) -> Vec<u8> {
        let list = vec![
            (SA, proposal(s.conf.cipher, None)),
            (KE, [&[0, 31, 0, 0], &public_key(&s.private)[..]].concat()),
            (NONCE, s.nonce.0.clone()),
            notify(NAT_SOURCE, &nat_hash(s.spi, s.me, IKE_PORT)),
            notify(NAT_DEST, &nat_hash(s.spi, s.peer.0, s.peer.1)),
        ];
        let body = chain(&list);
        let mut m = header(s.spi, SA, INIT, flags | if s.initiator { 8 } else { 0 }, 0, 28 + body.len());
        m.extend(body);
        m
    }

    /// True: the datagram belongs to IPsec.
    pub(crate) fn ipsec_udp(&mut self, ctx: &mut Ctx, ifx: usize, p: &Ipv4Packet, u: &UdpDatagram) -> bool {
        if self.ipsec.is_empty() || !matches!(u.dst_port, IKE_PORT | NATT_PORT) {
            return false;
        }
        if let Some(m) = ike_of(u) {
            let m = m.to_vec();
            if let Err(e) = self.ike_input(ctx, p, u.src_port, &m) {
                ctx.log(Layer::App, format!("IKEv2: {} からのメッセージを破棄: {e}", p.src));
            }
        } else if u.dst_port == NATT_PORT && u.payload.len() > 8 {
            self.esp_input(ctx, ifx, p, &u.payload, Some(u.src_port));
        }
        true
    }

    fn ike_input(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, port: u16, m: &[u8]) -> Result<(), String> {
        let spi = (u64::from_be_bytes(m[..8].try_into().unwrap()), u64::from_be_bytes(m[8..16].try_into().unwrap()));
        let (exchange, response, id) = (m[18], m[19] & 0x20 != 0, u32::from_be_bytes(m[20..24].try_into().unwrap()));
        if exchange == INIT && !response {
            return self.ike_init_request(ctx, p, port, m, spi);
        }
        let n = self.rt.ipsec.sas.iter().position(|s| s.spi.0 == spi.0 && (s.spi.1 == spi.1 || s.spi.1 == 0)).ok_or("知らない SA")?;
        if exchange == INIT {
            return self.ike_init_response(ctx, n, p, m, spi);
        }
        let s = &mut self.rt.ipsec.sas[n];
        let list = s.open(m).ok_or("復号できない")?;
        s.last_in = ctx.now;
        s.peer = (p.src, port); // (NAT may give it another port)
        if response {
            if s.pending.is_none() || id + 1 != s.next.0 {
                return Ok(()); // repeated
            }
            s.pending = None;
            if exchange == IKE_AUTH {
                return self.ike_auth_response(ctx, n, &list);
            }
            return Ok(());
        }
        if id + 1 == s.next.1 {
            if let Some(a) = s.answer.clone() {
                self.ike_send(ctx, n, a);
            }
            return Ok(());
        }
        if id != s.next.1 {
            return Err("順番の違う要求".into());
        }
        s.next.1 += 1;
        let reply = match exchange {
            IKE_AUTH => self.ike_auth_request(ctx, n, &list),
            _ => {
                if find(&list, DELETE).is_some() {
                    s.dead = true;
                    ctx.log(Layer::App, format!("IPsec {}: 相手が SA を削除", s.conf.name));
                }
                vec![]
            }
        };
        let s = &mut self.rt.ipsec.sas[n];
        let a = s.seal(exchange, true, id, &reply);
        s.answer = Some(a.clone());
        self.ike_send(ctx, n, a);
        Ok(())
    }

    fn ike_init_request(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, port: u16, m: &[u8], spi: (u64, u64)) -> Result<(), String> {
        if let Some(n) = self.rt.ipsec.sas.iter().position(|s| !s.initiator && s.spi.0 == spi.0) {
            let a = self.rt.ipsec.sas[n].first.0.clone();
            self.ike_send(ctx, n, a); // our answer was lost
            return Ok(());
        }
        let usable = |c: &&IpsecConn| c.enabled && c.local.is_none_or(|l| l == p.dst);
        let conf = self.ipsec.iter().filter(usable).find(|c| c.remote == p.src)
            .or_else(|| self.ipsec.iter().filter(usable).find(|c| c.remote.is_unspecified())).ok_or("この相手の設定がない")?.clone();
        let list = unchain(m[16], &m[28..]).ok_or("形式が違う")?;
        let theirs = find(&list, KE).and_then(|k| k.get(4..)).ok_or("KE がない")?.to_vec();
        let nonce = find(&list, NONCE).ok_or("Nonce がない")?.to_vec();
        let offered = find(&list, SA).and_then(read_proposal).ok_or("SA がない")?.0;
        let (private, mine, r) = (self.fresh_key(), self.fresh_key().to_vec(), self.fresh_key());
        if offered != cipher_id(conf.cipher) {
            let body = chain(&[notify(14, &[])]);
            let mut a = header(spi, NOTIFY, INIT, 0x20, 0, 28 + body.len());
            a.extend(body);
            self.rt.ipsec.errors.insert(conf.name.clone(), notify_name(14).into());
            self.send_outer(ctx, Ipv4Packet::new(p.dst, p.src, IpPayload::Udp(UdpDatagram { src_port: IKE_PORT, dst_port: port, payload: a })));
            return Err(notify_name(14).into());
        }
        let mut s = Sa {
            conf, initiator: false, spi: (spi.0, u64::from_be_bytes(r[..8].try_into().unwrap()) | 1), private, nonce: (mine, nonce), first: (vec![], m.to_vec()),
            keys: Keys::default(), me: p.dst, peer: (p.src, port), nat: false, next: (0, 1), pending: None, answer: None,
            child_spi: u32::from_be_bytes(r[8..12].try_into().unwrap()) | 0x1000, child: None, born: ctx.now, last_in: ctx.now, last_out: ctx.now, dead: false, retire: None,
        };
        s.derive(&dh(&s.private, &theirs).ok_or("鍵が不正")?);
        let a = Self::init_message(&s, 0x20);
        s.first.0.clone_from(&a);
        ctx.log(Layer::App, format!("IPsec {}: {} からの鍵交換に応答", s.conf.name, p.src));
        self.rt.ipsec.sas.push(s);
        let n = self.rt.ipsec.sas.len() - 1;
        self.ike_send(ctx, n, a);
        let nat = Self::behind_nat(&list, (spi.0, 0), p, port);
        self.rt.ipsec.sas[n].nat = nat; // from the next message on
        Ok(())
    }

    /// Do the addresses in the header differ from those the sender knows?
    fn behind_nat(list: &Payloads, spi: (u64, u64), p: &Ipv4Packet, port: u16) -> bool {
        notifies(list).any(|(n, d)| n == NAT_SOURCE && d != nat_hash(spi, p.src, port) || n == NAT_DEST && d != nat_hash(spi, p.dst, IKE_PORT))
    }

    fn ike_init_response(&mut self, ctx: &mut Ctx, n: usize, p: &Ipv4Packet, m: &[u8], spi: (u64, u64)) -> Result<(), String> {
        let list = unchain(m[16], &m[28..]).ok_or("形式が違う")?;
        if let Some((e, _)) = notifies(&list).find(|x| x.0 < 16384) {
            return self.ike_failed(ctx, n, notify_name(e));
        }
        let s = &mut self.rt.ipsec.sas[n];
        if s.spi.1 != 0 || !s.initiator {
            return Ok(()); // repeated
        }
        let theirs = find(&list, KE).and_then(|k| k.get(4..)).ok_or("KE がない")?;
        s.nonce.1 = find(&list, NONCE).ok_or("Nonce がない")?.to_vec();
        s.spi = spi;
        s.first.1 = m.to_vec();
        s.derive(&dh(&s.private, theirs).ok_or("鍵が不正")?);
        s.nat = Self::behind_nat(&list, spi, p, IKE_PORT);
        if s.nat {
            s.peer.1 = NATT_PORT;
            ctx.log(Layer::App, format!("IPsec {}: 途中に NAT がある → UDP 4500 に切り替え (NAT-T)", s.conf.name));
        }
        let id = identity(&s.conf.local_id, s.me);
        let (local, remote) = s.wanted();
        let mut list = vec![
            (IDI, id.clone()),
            (AUTH, [&[2, 0, 0, 0], &s.auth(true, &id)[..]].concat()),
            (SA, proposal(s.conf.cipher, Some(s.child_spi))),
            (TSI, selectors(&local)),
            (TSR, selectors(&remote)),
        ];
        if s.conf.transport {
            list.push(notify(TRANSPORT, &[]));
        }
        s.pending = None;
        self.ike_request(ctx, n, IKE_AUTH, &list);
        Ok(())
    }

    fn ike_failed(&mut self, ctx: &mut Ctx, n: usize, why: &str) -> Result<(), String> {
        let s = &mut self.rt.ipsec.sas[n];
        s.dead = true;
        self.rt.ipsec.errors.insert(s.conf.name.clone(), why.into());
        ctx.log(Layer::App, format!("IPsec {}: 確立できない: {why}", s.conf.name));
        Ok(())
    }

    fn ike_peer_ok(s: &Sa, list: &Payloads, kind: u8) -> bool {
        let Some(id) = find(list, kind) else { return false };
        let named = s.conf.remote_id.is_empty() || identity_text(id) == s.conf.remote_id;
        named && find(list, AUTH).and_then(|a| a.get(4..)) == Some(&s.auth(false, id)[..])
    }

    fn ike_auth_request(&mut self, ctx: &mut Ctx, n: usize, list: &Payloads) -> Payloads {
        // several callers may share "anybody": the key and the name tell them apart
        let candidates: Vec<IpsecConn> = self.ipsec.iter().filter(|c| c.enabled && (c.remote.is_unspecified() || c.remote == self.rt.ipsec.sas[n].peer.0)).cloned().collect();
        let s = &mut self.rt.ipsec.sas[n];
        for c in candidates {
            if c.cipher == s.conf.cipher && !Self::ike_peer_ok(s, list, IDI) {
                s.conf = c;
            }
        }
        if !Self::ike_peer_ok(s, list, IDI) {
            let _ = self.ike_failed(ctx, n, notify_name(24));
            return vec![notify(24, &[])];
        }
        let (local, remote) = s.wanted();
        let ts = |k| find(list, k).and_then(read_selectors).unwrap_or_default();
        let transport = notifies(list).any(|x| x.0 == TRANSPORT);
        let (mut their, mut our) = (common(&ts(TSI), &remote), common(&ts(TSR), &local));
        if s.conf.transport && s.nat {
            // the addresses inside differ from those outside
            (their, our) = (remote, local);
        }
        let offer = find(list, SA).and_then(read_proposal);
        let Some((_, spi_out)) = offer.filter(|_| !their.is_empty() && !our.is_empty() && transport == s.conf.transport) else {
            let _ = self.ike_failed(ctx, n, notify_name(38));
            return vec![notify(38, &[])];
        };
        let id = identity(&s.conf.local_id, s.me);
        let mut out = vec![
            (IDR, id.clone()),
            (AUTH, [&[2, 0, 0, 0], &s.auth(true, &id)[..]].concat()),
            (SA, proposal(s.conf.cipher, Some(s.child_spi))),
            (TSI, selectors(&their)),
            (TSR, selectors(&our)),
        ];
        if transport {
            out.push(notify(TRANSPORT, &[]));
        }
        s.make_child(spi_out, our, their);
        self.ike_established(ctx, n);
        out
    }

    fn ike_auth_response(&mut self, ctx: &mut Ctx, n: usize, list: &Payloads) -> Result<(), String> {
        if let Some((e, _)) = notifies(list).find(|x| x.0 < 16384) {
            return self.ike_failed(ctx, n, notify_name(e));
        }
        let s = &mut self.rt.ipsec.sas[n];
        if !Self::ike_peer_ok(s, list, IDR) {
            return self.ike_failed(ctx, n, notify_name(24));
        }
        let ts = |k| find(list, k).and_then(read_selectors).unwrap_or_default();
        let (mut our, mut their) = (ts(TSI), ts(TSR));
        if s.conf.transport {
            (our, their) = s.wanted();
        }
        let (_, spi_out) = find(list, SA).and_then(read_proposal).ok_or("SA がない")?;
        s.make_child(spi_out, our, their);
        self.ike_established(ctx, n);
        Ok(())
    }

    fn ike_established(&mut self, ctx: &mut Ctx, n: usize) {
        let s = &self.rt.ipsec.sas[n];
        let (name, peer, c) = (s.conf.name.clone(), s.peer.0, s.child.as_ref().unwrap());
        ctx.log(Layer::App, format!("IPsec {name}: {peer} と確立 (ESP 受信 SPI 0x{:08x} / 送信 SPI 0x{:08x}, {})", c.spi_in, c.spi_out, s.conf.cipher.name()));
        let mut same: Vec<usize> = (0..self.rt.ipsec.sas.len()).filter(|i| {
            // (with "anybody", each caller has its own)
            let o = &self.rt.ipsec.sas[*i];
            o.conf.name == name && o.peer.0 == peer && o.child.is_some() && !o.dead
        }).collect();
        same.sort_by(|a, b| Sa::order(&self.rt.ipsec.sas[*a], &self.rt.ipsec.sas[*b]));
        same.pop();
        for i in same {
            self.rt.ipsec.sas[i].retire.get_or_insert(ctx.now + IDLE);
        }
        self.rt.ipsec.errors.remove(&name);
        for (c, p) in std::mem::take(&mut self.rt.ipsec.queue) {
            self.ipsec_send(ctx, c, p);
        }
    }

    pub(crate) fn ipsec_tick(&mut self, ctx: &mut Ctx) {
        if self.ipsec.is_empty() && self.rt.ipsec.sas.is_empty() {
            return;
        }
        let now = ctx.now;
        for n in 0..self.rt.ipsec.sas.len() {
            let s = &mut self.rt.ipsec.sas[n];
            if !s.dead && !self.ipsec.contains(&s.conf) {
                s.dead = true;
                if s.child.is_some() {
                    ctx.log(Layer::App, format!("IPsec {}: 設定が変わった → SA を削除", s.conf.name));
                    self.ike_request(ctx, n, INFORMATIONAL, &[(DELETE, vec![1, 0, 0, 0])]);
                }
                continue;
            }
            if let Some((m, at, tries)) = &mut s.pending {
                if now - *at >= SEC << (*tries - 1).min(3) {
                    if *tries >= TRIES {
                        let _ = self.ike_failed(ctx, n, "相手が応答しない");
                        continue;
                    }
                    (*at, *tries) = (now, *tries + 1);
                    let m = m.clone();
                    self.ike_send(ctx, n, m);
                }
            } else if s.child.is_some() {
                if now - s.last_in >= IDLE && now - s.last_out >= SEC && s.retire.is_none() {
                    self.ike_request(ctx, n, INFORMATIONAL, &[]); // still there?
                } else if s.nat && now - s.last_out >= 20 * SEC {
                    s.last_out = now;
                    let (me, to) = (s.me, s.peer);
                    self.send_outer(ctx, Ipv4Packet::new(me, to.0, IpPayload::Udp(UdpDatagram { src_port: NATT_PORT, dst_port: to.1, payload: vec![0xff] })));
                }
            } else if now - s.born >= 30 * SEC {
                s.dead = true; // an exchange that stopped half-way
            }
        }
        self.rt.ipsec.sas.retain(|s| !s.dead && s.retire.is_none_or(|t| now < t) && now - s.born < SimTime::from(s.conf.lifetime_secs.max(30)) * SEC);
        for c in 0..self.ipsec.len() {
            let conf = &self.ipsec[c];
            let waiting = self.rt.ipsec.queue.iter().any(|q| q.0 == c);
            // new keys shortly before the old ones end
            let fresh = self.rt.ipsec.sas.iter().any(|s| s.conf == *conf && s.retire.is_none() && now - s.born + IDLE < SimTime::from(conf.lifetime_secs.max(30)) * SEC);
            if fresh || !conf.enabled || !(conf.initiate || waiting) || self.rt.ipsec.next_try.get(&conf.name).is_some_and(|t| now < *t) {
                continue;
            }
            self.rt.ipsec.next_try.insert(conf.name.clone(), now + 3 * SEC);
            self.ike_start(ctx, c);
        }
    }

    // ----------------------------------------------------------------------
    // packets
    // ----------------------------------------------------------------------

    fn is_ipsec(p: &Ipv4Packet) -> bool {
        match &p.payload {
            IpPayload::Raw { proto, .. } => *proto == PROTO_ESP,
            IpPayload::Udp(u) => [u.src_port, u.dst_port].iter().any(|x| matches!(*x, IKE_PORT | NATT_PORT)),
            _ => false,
        }
    }

    /// The policy for packets between these addresses (`out`: that we send).
    fn policy_for(&self, src: Ipv4Addr, dst: Ipv4Addr, out: bool) -> Option<usize> {
        let (near, far) = if out { (src, dst) } else { (dst, src) };
        self.ipsec.iter().position(|c| {
            c.enabled && if c.transport {
                far == c.remote && self.is_my_ip(near) && c.local.is_none_or(|l| l == near)
            } else {
                c.local_nets.iter().any(|n| n.contains(near)) && c.remote_nets.iter().any(|n| n.contains(far))
            }
        })
    }

    /// How a packet will be protected when it leaves.
    pub(crate) fn ipsec_out(&self, p: &Ipv4Packet) -> Option<SecInfo> {
        if self.ipsec.is_empty() || Self::is_ipsec(p) {
            return None;
        }
        let conn = self.policy_for(p.src, p.dst, true)?;
        let conf = &self.ipsec[conn];
        let sa = self.sa_for(conn, p.dst);
        let (src, dst) = sa.map_or((conf.local.unwrap_or(Ipv4Addr::UNSPECIFIED), conf.remote), |s| (s.me, s.peer.0));
        Some(SecInfo { conn, transport: conf.transport, spi: sa.and_then(|s| s.child.as_ref()).map_or(0, |c| c.spi_out), src, dst })
    }

    fn sa_for(&self, conn: usize, dst: Ipv4Addr) -> Option<&Sa> {
        let conf = &self.ipsec[conn];
        self.rt.ipsec.sas.iter().filter(|s| s.conf == *conf && !s.dead).filter(|s| s.child.as_ref().is_some_and(|c| c.remote.iter().any(|n| n.contains(dst)))).max_by(|a, b| a.retire.is_none().cmp(&b.retire.is_none()).then(Sa::order(a, b)))
    }

    /// Should this packet have come encrypted?
    pub(crate) fn ipsec_missing(&self, p: &Ipv4Packet) -> Option<&str> {
        if self.ipsec.is_empty() || self.rt.ipsec.inbound.is_some() || Self::is_ipsec(p) {
            return None;
        }
        self.policy_for(p.src, p.dst, false).map(|c| self.ipsec[c].name.as_str())
    }

    /// Room for a packet on its way through IPsec.
    pub(crate) fn ipsec_mtu(&self, p: &Ipv4Packet, mtu: usize) -> usize {
        match self.ipsec_out(p) {
            Some(s) => {
                let nat = self.sa_for(s.conn, p.dst).is_some_and(|s| s.nat);
                mtu - if s.transport { TUNNEL_OVERHEAD - 20 } else { TUNNEL_OVERHEAD } - if nat { 8 } else { 0 }
            }
            None => mtu,
        }
    }

    /// Protect a packet and send it. Without keys it waits for them.
    pub(crate) fn ipsec_send(&mut self, ctx: &mut Ctx, conn: usize, p: Ipv4Packet) {
        let Some(born) = self.sa_for(conn, p.dst).map(|s| (s.spi, s.born)) else {
            if self.rt.ipsec.queue.len() < 64 {
                ctx.log(Layer::L3, format!("IPsec {}: まだ鍵がない → 鍵交換が終わるまで待つ", self.ipsec[conn].name));
                self.rt.ipsec.queue.push((conn, p));
            }
            return;
        };
        let s = self.rt.ipsec.sas.iter_mut().find(|s| (s.spi, s.born) == born).unwrap();
        let (cipher, transport) = (s.conf.cipher, s.conf.transport);
        let c = s.child.as_mut().unwrap();
        c.sent += 1;
        let (next, mut data) = if transport { (p.payload.proto(), p.payload_bytes()) } else { (crate::tunnel::PROTO_IPIP, p.encode()) };
        c.bytes.1 += data.len() as u64;
        let pad = (4 - (data.len() + 2) % 4) % 4;
        data.extend((1..=pad as u8).chain([pad as u8, next]));
        let mut out = c.spi_out.to_be_bytes().to_vec();
        out.extend((c.sent as u32).to_be_bytes());
        let iv = c.sent.to_be_bytes();
        let sealed = cipher.seal(&c.key_out[..32], gcm_nonce(&c.key_out, &iv), &out, &data);
        out.extend(iv);
        out.extend(sealed);
        s.last_out = ctx.now;
        let (me, to, nat) = (s.me, s.peer, s.nat);
        ctx.log(Layer::L3, format!("IPsec {}: {} → {} を暗号化 (ESP, {}) して {} へ", s.conf.name, p.src, p.dst, cipher.name(), to.0));
        let payload = if nat {
            IpPayload::Udp(UdpDatagram { src_port: NATT_PORT, dst_port: to.1, payload: out })
        } else {
            IpPayload::Raw { proto: PROTO_ESP, data: out }
        };
        self.send_outer(ctx, Ipv4Packet { ttl: 64, ..Ipv4Packet::new(me, to.0, payload) });
    }

    pub(crate) fn esp_input(&mut self, ctx: &mut Ctx, ifx: usize, p: &Ipv4Packet, b: &[u8], port: Option<u16>) {
        let mut r = Rd(b);
        let (Some(spi), Some(_), Some(iv), sealed) = (r.u32(), r.u32(), r.take(8), r.0) else { return };
        let Some((n, c)) = self.rt.ipsec.sas.iter_mut().enumerate().find_map(|(n, s)| Some((n, s.child.as_ref().filter(|c| c.spi_in == spi)?.clone()))) else {
            return ctx.log(Layer::L3, format!("ESP: SPI 0x{spi:08x} の鍵がない → 破棄"));
        };
        let s = &mut self.rt.ipsec.sas[n];
        let Some(mut d) = s.conf.cipher.open(&c.key_in[..32], gcm_nonce(&c.key_in, iv), &b[..8], sealed) else {
            return ctx.log(Layer::L3, format!("ESP: SPI 0x{spi:08x} の改ざん検査に失敗 → 破棄"));
        };
        let live = s.child.as_mut().unwrap();
        if !live.replay.check(u64::from_be_bytes(iv.try_into().unwrap())) {
            return ctx.log(Layer::L3, "ESP: 同じ番号のパケット (リプレイ) → 破棄");
        }
        s.last_in = ctx.now;
        if let Some(port) = port {
            s.peer = (p.src, port);
        }
        let (Some(next), Some(pad)) = (d.pop(), d.pop()) else { return };
        d.truncate(d.len().saturating_sub(pad as usize));
        live.bytes.0 += d.len() as u64;
        let transport = s.conf.transport;
        let inner = if transport {
            ip_payload(next, &d).map(|payload| Ipv4Packet { payload, ..p.clone() })
        } else {
            Ipv4Packet::decode(&d).filter(|q| c.remote.iter().any(|n| n.contains(q.src)) && c.local.iter().any(|n| n.contains(q.dst)))
        };
        let Some(q) = inner else {
            return ctx.log(Layer::L3, format!("IPsec {}: 取り決めにない中身 → 破棄", s.conf.name));
        };
        let conn = self.ipsec.iter().position(|x| *x == s.conf).unwrap_or(0);
        ctx.log(Layer::L3, format!("IPsec {}: 復号 → {} から {} へ", s.conf.name, q.src, q.dst));
        self.rt.ipsec.inbound = Some(SecInfo { conn, transport, spi, src: p.src, dst: p.dst });
        self.handle_ip(ctx, ifx, q, MacAddr::ZERO, Default::default());
        self.rt.ipsec.inbound = None;
    }

    /// (our SPI, the peer's SPI) of a connection that works, for display and
    /// for following packets through the network.
    pub(crate) fn ipsec_spis(&self) -> Vec<(u32, u32)> {
        self.rt.ipsec.sas.iter().filter(|s| !s.dead).filter_map(|s| s.child.as_ref()).map(|c| (c.spi_in, c.spi_out)).collect()
    }

    pub(crate) fn ipsec_conn_spis(&self, conn: usize) -> Vec<(u32, u32)> {
        let Some(c) = self.ipsec.get(conn) else { return vec![] };
        self.rt.ipsec.sas.iter().filter(|s| s.conf == *c).filter_map(|s| s.child.as_ref()).map(|c| (c.spi_in, c.spi_out)).collect()
    }

    pub fn ipsec_up(&self, conn: usize) -> bool {
        self.ipsec.get(conn).is_some_and(|c| self.rt.ipsec.sas.iter().any(|s| s.conf == *c && s.child.is_some() && !s.dead))
    }

    pub fn show_ipsec(&self, now: SimTime) -> String {
        let nets = |n: &[Ipv4Cidr]| n.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ");
        let mut s = String::new();
        for c in &self.ipsec {
            let who = if c.remote.is_unspecified() { "誰でも".to_string() } else { c.remote.to_string() };
            let _ = writeln!(s, "{} ⇔ {who} [{}] {}{}", c.name, if c.transport { "トランスポート" } else { "トンネル" }, c.cipher.name(), if c.enabled { "" } else { " (停止中)" });
            let mut any = false;
            for a in self.rt.ipsec.sas.iter().filter(|a| a.conf == *c) {
                any = true;
                let Some(k) = &a.child else {
                    let _ = writeln!(s, "  {}: 鍵交換中", a.peer.0);
                    continue;
                };
                let _ = writeln!(s, "  {}: 確立 ({} 秒前){}{}", a.peer.0, (now - a.born) / SEC, if a.nat { " NAT-T" } else { "" }, if a.retire.is_some() { " 旧い鍵" } else { "" });
                let _ = writeln!(s, "    {} === {}", nets(&k.local), nets(&k.remote));
                let _ = writeln!(s, "    ESP 受信 0x{:08x} {} bytes / 送信 0x{:08x} {} bytes", k.spi_in, k.bytes.0, k.spi_out, k.bytes.1);
            }
            if !any {
                let why = self.rt.ipsec.errors.get(&c.name).map_or(String::new(), |e| format!(": {e}"));
                let _ = writeln!(s, "  未確立{why}");
            }
        }
        if s.is_empty() { "IPsec は設定されていません\n".into() } else { s }
    }
}
