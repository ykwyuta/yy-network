//! WireGuard: the real handshake (Noise IKpsk2) and packet formats.

use crate::addr::Ipv4Cidr;
use crate::crypt::{dh, from_base64, public_key, random_key, to_base64, Cipher, Key, Replay};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::*;
use crate::tunnel::TunnelKind;
use crate::{SimTime, SEC};
use blake2::digest::{consts::U16, Digest, Mac};
use blake2::{Blake2s256, Blake2sMac};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const WG_PORT: u16 = 51820;
const REKEY: SimTime = 120 * SEC;
const REJECT: SimTime = 180 * SEC;
const RETRY: SimTime = 5 * SEC;
const KEEPALIVE: SimTime = 10 * SEC;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WireGuard {
    /// base64, as in the real configuration files.
    pub private_key: String,
    pub port: u16,
    pub peers: Vec<WgPeer>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WgPeer {
    pub name: String,
    pub public_key: String,
    /// None: the peer calls us.
    pub endpoint: Option<(Ipv4Addr, u16)>,
    pub allowed: Vec<Ipv4Cidr>,
    /// Seconds between keepalives (0 = off), for peers behind NAT.
    pub keepalive: u32,
    pub preshared_key: String,
}

impl Default for WireGuard {
    fn default() -> Self {
        WireGuard { private_key: to_base64(&random_key()), port: WG_PORT, peers: vec![] }
    }
}

impl WireGuard {
    /// A new key for the peer `i`, and the settings file for it. `reach`: where
    /// it finds us, `dns`: server and domain.
    pub fn invite(&mut self, i: usize, reach: &str, networks: &[Ipv4Cidr], dns: Option<(Ipv4Addr, &str)>) -> Option<String> {
        let (key, me) = (random_key(), self.public_key());
        let p = self.peers.get_mut(i)?;
        p.public_key = to_base64(&public_key(&key));
        let address = p.allowed.first()?;
        let mut s = format!("[Interface]\nPrivateKey = {}\nAddress = {address}\nMTU = 1420\n", to_base64(&key));
        if let Some((server, domain)) = dns {
            let _ = writeln!(s, "DNS = {server}, {domain}");
        }
        let _ = writeln!(s, "\n[Peer]\nPublicKey = {me}");
        if !p.preshared_key.is_empty() {
            let _ = writeln!(s, "PresharedKey = {}", p.preshared_key);
        }
        let nets: Vec<String> = networks.iter().map(ToString::to_string).collect();
        let _ = writeln!(s, "AllowedIPs = {}\nEndpoint = {reach}\nPersistentKeepalive = 25", nets.join(", "));
        Some(s)
    }

    pub fn public_key(&self) -> String {
        from_base64(&self.private_key).map_or(String::new(), |k| to_base64(&public_key(&k)))
    }
}

#[derive(Clone, Debug)]
struct Session {
    /// Ours and theirs.
    index: (u32, u32),
    send: Key,
    recv: Key,
    sent: u64,
    replay: Replay,
    born: SimTime,
    initiator: bool,
}

#[derive(Clone, Debug)]
struct Handshake {
    index: u32,
    eph: Key,
    c: Key,
    h: Key,
    started: SimTime,
}

#[derive(Clone, Debug, Default)]
pub struct PeerRt {
    pub endpoint: Option<(Ipv4Addr, u16)>,
    session: Option<Session>,
    /// Packets under the former keys may still arrive.
    old: Option<Session>,
    handshake: Option<Handshake>,
    queue: Vec<Vec<u8>>,
    stamp: [u8; 12],
    last_in: SimTime,
    last_out: SimTime,
    pub last_handshake: Option<SimTime>,
    pub rx: u64,
    pub tx: u64,
    tries: u32,
}

/// (interface, public key) -> state.
pub type WgRuntime = HashMap<(String, String), PeerRt>;

fn hash(parts: &[&[u8]]) -> Key {
    let mut h = Blake2s256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Key {
    let mut k = [0u8; 64];
    k[..key.len()].copy_from_slice(key);
    let (a, b) = (k.map(|x| x ^ 0x36), k.map(|x| x ^ 0x5c));
    let mut all: Vec<&[u8]> = vec![&a];
    all.extend(parts);
    hash(&[&b, &hash(&all)])
}

/// KDF of the protocol: three keys, of which some are used.
fn kdf(c: &Key, input: &[u8]) -> [Key; 3] {
    let t0 = hmac(c, &[input]);
    let t1 = hmac(&t0, &[&[1]]);
    let t2 = hmac(&t0, &[&t1, &[2]]);
    [t1, t2, hmac(&t0, &[&t2, &[3]])]
}

fn mac1(receiver: &Key, msg: &[u8]) -> [u8; 16] {
    let key = hash(&[b"mac1----", receiver]);
    let mut m = <Blake2sMac<U16> as blake2::digest::KeyInit>::new_from_slice(&key).expect("key length");
    Mac::update(&mut m, msg);
    m.finalize().into_bytes().into()
}

fn nonce(n: u64) -> [u8; 12] {
    let mut x = [0; 12];
    x[4..].copy_from_slice(&n.to_le_bytes());
    x
}

const AEAD: Cipher = Cipher::ChaCha20Poly1305;

fn start(receiver: &Key) -> (Key, Key) {
    let c = hash(&[b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"]);
    let h = hash(&[&c, b"WireGuard v1 zx2c4 Jason@zx2c4.com"]);
    (c, hash(&[&h, receiver]))
}

fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}

/// For the packet list.
pub(crate) fn summary(p: &[u8]) -> Option<String> {
    Some(match (p.first()?, p.len()) {
        (1, 148) => "WireGuard ハンドシェイク開始".into(),
        (2, 92) => "WireGuard ハンドシェイク応答".into(),
        (4, 32) => "WireGuard キープアライブ".into(),
        (4, n) if n > 32 && p[1..4] == [0; 3] => format!("WireGuard 暗号化データ #{} ({} bytes)", u64::from_le_bytes(p[8..16].try_into().ok()?), n - 32),
        _ => return None,
    })
}

fn psk(p: &WgPeer) -> Key {
    from_base64(&p.preshared_key).unwrap_or([0; 32])
}

impl IpNode {
    fn wg(&self, iface: &str) -> Option<&WireGuard> {
        self.tunnels.iter().find(|t| t.iface == iface).and_then(|t| match &t.kind {
            TunnelKind::WireGuard(w) => Some(&**w),
            _ => None,
        })
    }

    fn wg_datagram(&mut self, ctx: &mut Ctx, iface: &str, to: (Ipv4Addr, u16), payload: Vec<u8>) {
        let Some(port) = self.wg(iface).map(|w| w.port) else { return };
        let u = UdpDatagram { src_port: port, dst_port: to.1, payload };
        self.send_outer(ctx, Ipv4Packet::new(Ipv4Addr::UNSPECIFIED, to.0, IpPayload::Udp(u)));
    }

    /// A packet for the interface: find the peer that may have it.
    pub(crate) fn wg_send(&mut self, ctx: &mut Ctx, iface: &str, p: &EtherPayload, data: Vec<u8>) {
        let Some(w) = self.wg(iface) else { return };
        let EtherPayload::Ipv4(p) = p else {
            return ctx.log(Layer::L3, format!("{iface}: IPv6 は AllowedIPs にない → 破棄"));
        };
        let peer = w.peers.iter().filter_map(|x| {
            let best = x.allowed.iter().filter(|a| a.contains(p.dst)).map(|a| a.prefix).max()?;
            Some((best, x.public_key.clone()))
        }).max_by_key(|x| x.0);
        let Some((_, key)) = peer else {
            return ctx.log(Layer::L3, format!("{iface}: {} を AllowedIPs に持つピアがない → 破棄", p.dst));
        };
        self.wg_queue(ctx, iface, &key, data);
    }

    fn wg_queue(&mut self, ctx: &mut Ctx, iface: &str, key: &str, data: Vec<u8>) {
        let Some(conf) = self.wg(iface).and_then(|w| w.peers.iter().find(|p| p.public_key == key)).map(|p| p.endpoint) else { return };
        let now = ctx.now;
        let rt = self.rt.wg.entry((iface.into(), key.into())).or_default();
        rt.endpoint = rt.endpoint.or(conf);
        let Some(to) = rt.endpoint else {
            return ctx.log(Layer::L3, format!("{iface}: 相手の場所がまだわからない (Endpoint 未設定) → 破棄"));
        };
        if let Some(s) = rt.session.as_mut().filter(|s| now - s.born < REJECT) {
            let renew = s.initiator && now - s.born >= REKEY;
            let n = s.sent;
            s.sent += 1;
            let mut m = vec![4, 0, 0, 0];
            m.extend(s.index.1.to_le_bytes());
            m.extend(n.to_le_bytes());
            let keepalive = data.is_empty();
            let len = data.len();
            let mut data = data;
            data.resize(len.next_multiple_of(16), 0);
            m.extend(AEAD.seal(&s.send, nonce(n), &[], &data));
            rt.last_out = now;
            rt.tx += m.len() as u64;
            if !keepalive {
                ctx.log(Layer::L3, format!("{iface}: 暗号化 (ChaCha20-Poly1305) して {}:{} へ", to.0, to.1));
            }
            self.wg_datagram(ctx, iface, to, m);
            if renew {
                self.wg_initiate(ctx, iface, key);
            }
            return;
        }
        if rt.queue.len() < 64 && !data.is_empty() {
            rt.queue.push(data);
            (rt.tries, rt.last_out) = (0, now);
        }
        self.wg_initiate(ctx, iface, key);
    }

    fn wg_initiate(&mut self, ctx: &mut Ctx, iface: &str, key: &str) {
        let eph = self.fresh_key();
        let index = self.rand();
        let Some(private) = self.wg(iface).and_then(|w| from_base64(&w.private_key)) else { return };
        let Some(peer) = from_base64(key) else { return };
        let now = ctx.now;
        let Some(rt) = self.rt.wg.get_mut(&(iface.to_string(), key.to_string())) else { return };
        if rt.handshake.as_ref().is_some_and(|h| now - h.started < RETRY) {
            return;
        }
        let Some(to) = rt.endpoint else { return };
        let (Some(d1), Some(d2)) = (dh(&eph, &peer), dh(&private, &peer)) else { return };
        let (c, h) = start(&peer);
        let e = public_key(&eph);
        let [c, ..] = kdf(&c, &e);
        let h = hash(&[&h, &e]);
        let [c, k, _] = kdf(&c, &d1);
        let sealed = AEAD.seal(&k, nonce(0), &h, &public_key(&private));
        let h = hash(&[&h, &sealed]);
        let [c, k, _] = kdf(&c, &d2);
        let mut stamp = [0; 12];
        stamp[..8].copy_from_slice(&((1 << 62) + 10 + now / SEC).to_be_bytes());
        stamp[8..].copy_from_slice(&((now % SEC) as u32 * 1000).to_be_bytes());
        let time = AEAD.seal(&k, nonce(0), &h, &stamp);
        let h = hash(&[&h, &time]);
        let mut m = vec![1, 0, 0, 0];
        m.extend(index.to_le_bytes());
        m.extend(e);
        m.extend(sealed);
        m.extend(time);
        m.extend(mac1(&peer, &m));
        m.extend([0; 16]);
        rt.handshake = Some(Handshake { index, eph, c, h, started: now });
        rt.tries += 1;
        ctx.log(Layer::L3, format!("{iface}: 鍵がない/古い → ハンドシェイク開始を {}:{} へ", to.0, to.1));
        self.wg_datagram(ctx, iface, to, m);
    }

    /// True: the datagram was for a WireGuard interface.
    pub(crate) fn wg_input(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, u: &UdpDatagram) -> bool {
        let found = self.tunnels.iter().find(|t| matches!(&t.kind, TunnelKind::WireGuard(w) if w.port == u.dst_port));
        let Some(iface) = found.map(|t| t.iface.clone()) else { return false };
        let from = (p.src, u.src_port);
        let r = match (u.payload.first(), u.payload.len()) {
            (Some(1), 148) => self.wg_initiation(ctx, &iface, from, &u.payload),
            (Some(2), 92) => self.wg_response(ctx, &iface, from, &u.payload),
            (Some(4), 32..) => self.wg_data(ctx, &iface, from, &u.payload),
            _ => Err("形式が違う"),
        };
        if let Err(e) = r {
            ctx.log(Layer::L3, format!("{iface}: {} からのパケットを黙って破棄: {e}", from.0));
        }
        true
    }

    fn wg_initiation(&mut self, ctx: &mut Ctx, iface: &str, from: (Ipv4Addr, u16), m: &[u8]) -> Result<(), &'static str> {
        let eph = self.fresh_key();
        let index = self.rand();
        let w = self.wg(iface).ok_or("設定がない")?.clone();
        let private = from_base64(&w.private_key).ok_or("秘密鍵が不正")?;
        let me = public_key(&private);
        if mac1(&me, &m[..116]) != m[116..132] {
            return Err("自分の公開鍵宛てではない (mac1 不一致)");
        }
        let (c, h) = start(&me);
        let e = &m[8..40];
        let [c, ..] = kdf(&c, e);
        let h = hash(&[&h, e]);
        let [c, k, _] = kdf(&c, &dh(&private, e).ok_or("鍵が不正")?);
        let them: Key = AEAD.open(&k, nonce(0), &h, &m[40..88]).and_then(|x| x.try_into().ok()).ok_or("復号できない")?;
        let h = hash(&[&h, &m[40..88]]);
        let key = to_base64(&them);
        let peer = w.peers.iter().find(|p| from_base64(&p.public_key) == Some(them)).ok_or("知らない公開鍵")?;
        let [c, k, _] = kdf(&c, &dh(&private, &them).ok_or("鍵が不正")?);
        let stamp: [u8; 12] = AEAD.open(&k, nonce(0), &h, &m[88..116]).and_then(|x| x.try_into().ok()).ok_or("復号できない")?;
        let h = hash(&[&h, &m[88..116]]);
        let rt = self.rt.wg.entry((iface.into(), peer.public_key.clone())).or_default();
        if stamp <= rt.stamp {
            return Err("古いハンドシェイクの再送 (リプレイ)");
        }
        rt.stamp = stamp;
        // the response
        let pe = public_key(&eph);
        let [c, ..] = kdf(&c, &pe);
        let h = hash(&[&h, &pe]);
        let [c, ..] = kdf(&c, &dh(&eph, e).ok_or("鍵が不正")?);
        let [c, ..] = kdf(&c, &dh(&eph, &them).ok_or("鍵が不正")?);
        let [c, t, k] = kdf(&c, &psk(peer));
        let h = hash(&[&h, &t]);
        let mut out = vec![2, 0, 0, 0];
        out.extend(index.to_le_bytes());
        out.extend(&m[4..8]);
        out.extend(pe);
        out.extend(AEAD.seal(&k, nonce(0), &h, &[]));
        out.extend(mac1(&them, &out));
        out.extend([0; 16]);
        let [recv, send, _] = kdf(&c, &[]);
        rt.old = rt.session.replace(Session { index: (index, u32le(&m[4..])), send, recv, sent: 0, replay: Replay::default(), born: ctx.now, initiator: false });
        (rt.endpoint, rt.last_in, rt.last_out, rt.last_handshake, rt.handshake) = (Some(from), ctx.now, ctx.now, Some(ctx.now), None);
        ctx.log(Layer::L3, format!("{iface}: ピア {} を確認 → ハンドシェイク応答", if peer.name.is_empty() { &key[..8] } else { &peer.name }));
        self.wg_datagram(ctx, iface, from, out);
        Ok(())
    }

    fn wg_response(&mut self, ctx: &mut Ctx, iface: &str, from: (Ipv4Addr, u16), m: &[u8]) -> Result<(), &'static str> {
        let w = self.wg(iface).ok_or("設定がない")?.clone();
        let private = from_base64(&w.private_key).ok_or("秘密鍵が不正")?;
        let to = u32le(&m[8..]);
        let peer = w.peers.iter().find(|p| {
            self.rt.wg.get(&(iface.to_string(), p.public_key.clone())).and_then(|r| r.handshake.as_ref()).is_some_and(|h| h.index == to)
        }).ok_or("頼んでいない応答")?;
        let name = (iface.to_string(), peer.public_key.clone());
        let rt = self.rt.wg.get_mut(&name).unwrap();
        let hs = rt.handshake.clone().unwrap();
        let e = &m[12..44];
        let [c, ..] = kdf(&hs.c, e);
        let h = hash(&[&hs.h, e]);
        let [c, ..] = kdf(&c, &dh(&hs.eph, e).ok_or("鍵が不正")?);
        let [c, ..] = kdf(&c, &dh(&private, e).ok_or("鍵が不正")?);
        let [c, t, k] = kdf(&c, &psk(peer));
        let h = hash(&[&h, &t]);
        AEAD.open(&k, nonce(0), &h, &m[44..60]).ok_or("復号できない (事前共有鍵の不一致?)")?;
        let [send, recv, _] = kdf(&c, &[]);
        rt.old = rt.session.replace(Session { index: (hs.index, u32le(&m[4..])), send, recv, sent: 0, replay: Replay::default(), born: ctx.now, initiator: true });
        (rt.endpoint, rt.last_in, rt.last_handshake, rt.handshake, rt.tries) = (Some(from), ctx.now, Some(ctx.now), None, 0);
        ctx.log(Layer::L3, format!("{iface}: ハンドシェイク完了 → 通信を暗号化できる"));
        let mut queue = std::mem::take(&mut rt.queue);
        if queue.is_empty() {
            queue.push(vec![]); // confirm the new keys
        }
        for d in queue {
            self.wg_queue(ctx, iface, &name.1, d);
        }
        Ok(())
    }

    fn wg_data(&mut self, ctx: &mut Ctx, iface: &str, from: (Ipv4Addr, u16), m: &[u8]) -> Result<(), &'static str> {
        let (to, n) = (u32le(&m[4..]), u64::from_le_bytes(m[8..16].try_into().unwrap()));
        let mut hit = None;
        for ((i, key), rt) in &mut self.rt.wg {
            let PeerRt { session, old, .. } = rt;
            if let Some(s) = [session, old].into_iter().flatten().find(|s| i == iface && s.index.0 == to) {
                if ctx.now - s.born >= REJECT {
                    return Err("鍵の期限切れ");
                }
                let d = AEAD.open(&s.recv, nonce(n), &[], &m[16..]).ok_or("復号できない")?;
                if !s.replay.check(n) {
                    return Err("同じ番号のパケット (リプレイ)");
                }
                (rt.endpoint, rt.last_in) = (Some(from), ctx.now);
                rt.rx += m.len() as u64;
                hit = Some((key.clone(), d));
                break;
            }
        }
        let (key, d) = hit.ok_or("知らないセッション")?;
        // whatever waited for the keys
        let queue = self.rt.wg.get_mut(&(iface.to_string(), key.clone())).map(|r| std::mem::take(&mut r.queue)).unwrap_or_default();
        for q in queue {
            self.wg_queue(ctx, iface, &key, q);
        }
        if d.is_empty() {
            return Ok(());
        }
        let p = Ipv4Packet::decode(&d).ok_or("中身を読めない")?;
        let ok = self.wg(iface).and_then(|w| w.peers.iter().find(|p| p.public_key == key)).is_some_and(|x| x.allowed.iter().any(|a| a.contains(p.src)));
        if !ok {
            return Err("中の送信元が AllowedIPs にない");
        }
        ctx.log(Layer::L3, format!("{iface}: 復号 → {} から {} へ", p.src, p.dst));
        self.tunnel_received(ctx, iface, ETHERTYPE_IPV4, &d);
        Ok(())
    }

    pub(crate) fn wg_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        let mut todo = vec![];
        for t in &self.tunnels {
            let TunnelKind::WireGuard(w) = &t.kind else { continue };
            if !self.ifaces.iter().any(|i| i.name == t.iface && i.enabled) {
                continue;
            }
            for p in &w.peers {
                let rt = self.rt.wg.entry((t.iface.clone(), p.public_key.clone())).or_default();
                rt.endpoint = rt.endpoint.or(p.endpoint);
                let persistent = p.keepalive > 0 && rt.endpoint.is_some() && now >= rt.last_out + SimTime::from(p.keepalive) * SEC;
                let first = p.keepalive > 0 && rt.session.is_none() && rt.handshake.is_none();
                let answer = rt.session.is_some() && rt.last_in > rt.last_out && now - rt.last_in >= KEEPALIVE;
                // no answer for long: the peer may have restarted
                let silent = rt.session.as_ref().is_some_and(|s| s.sent > 0) && rt.last_out > rt.last_in + KEEPALIVE + RETRY && now - rt.last_out < SEC;
                let waiting = rt.handshake.as_ref().is_some_and(|h| now - h.started >= RETRY);
                if waiting && rt.tries >= 18 {
                    (rt.handshake, rt.queue, rt.tries) = (None, vec![], 0);
                } else if waiting || silent {
                    todo.push((t.iface.clone(), p.public_key.clone(), false));
                } else if persistent || first || answer {
                    rt.last_out = now;
                    todo.push((t.iface.clone(), p.public_key.clone(), true));
                }
            }
        }
        for (iface, key, keepalive) in todo {
            if keepalive {
                self.wg_queue(ctx, &iface, &key, vec![]);
            } else {
                self.wg_initiate(ctx, &iface, &key);
            }
        }
    }

    pub fn show_wg(&self, now: SimTime) -> String {
        let mut s = String::new();
        for t in &self.tunnels {
            let TunnelKind::WireGuard(w) = &t.kind else { continue };
            let _ = writeln!(s, "interface: {}\n  public key: {}\n  listening port: {}", t.iface, w.public_key(), w.port);
            for p in &w.peers {
                let _ = writeln!(s, "\npeer: {}{}", p.public_key, if p.name.is_empty() { String::new() } else { format!(" ({})", p.name) });
                let rt = self.rt.wg.get(&(t.iface.clone(), p.public_key.clone())).cloned().unwrap_or_default();
                if let Some((ip, port)) = rt.endpoint.or(p.endpoint) {
                    let _ = writeln!(s, "  endpoint: {ip}:{port}");
                }
                let _ = writeln!(s, "  allowed ips: {}", p.allowed.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "));
                match rt.last_handshake {
                    Some(t) => {
                        let _ = writeln!(s, "  latest handshake: {} seconds ago\n  transfer: {} B received, {} B sent", (now.saturating_sub(t)) / SEC, rt.rx, rt.tx);
                    }
                    None => s.push_str("  latest handshake: なし\n"),
                }
            }
        }
        if s.is_empty() { "WireGuard は設定されていません\n".into() } else { s }
    }

    /// Is there a working session with this peer?
    pub fn wg_up(&self, iface: &str, key: &str, now: SimTime) -> bool {
        self.rt.wg.get(&(iface.to_string(), key.to_string())).and_then(|r| r.session.as_ref()).is_some_and(|s| now.saturating_sub(s.born) < REJECT)
    }
}
