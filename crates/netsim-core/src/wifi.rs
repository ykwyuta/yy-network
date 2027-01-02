//! Wireless LAN: access points, stations and the controller. Frames really
//! are encrypted and authenticated (WPA2-PSK four-way handshake, WPA3 SAE);
//! how far they reach depends on the distance between the devices.

use crate::addr::MacAddr;
use crate::crypt::{hmac_sha256, sha256, Cipher, Key};
use crate::device::{Ctx, Device, Port, PortKind};
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::*;
use crate::switch::PortMode;
use crate::{SimTime, MS, SEC};
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::{RistrettoPoint, Scalar};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

/// Experimental ethertype, for frames written to capture files.
pub const ETHERTYPE_WIFI: u16 = 0x88b5;
/// Tells the switches where a station is now (802.11F does it with LLC XID).
pub(crate) const ETHERTYPE_UPDATE: u16 = 0x88b6;
const UPDATE: [u8; 6] = [0, 1, 0xaf, 0x81, 1, 2];
/// "Still here", from a station to its access point.
const NULL: [u8; 1] = [0xff];
pub const CAPWAP_CONTROL: u16 = 5246;
pub const CAPWAP_DATA: u16 = 5247;

/// Below this nothing can be received.
pub const SENSITIVITY: f32 = -82.0;
/// A station does not try to join below this.
pub const JOIN: f32 = -78.0;
/// Canvas units per metre.
pub const SCALE: f32 = 10.0;
const BEACON: SimTime = SEC;
const ANSWER: SimTime = 300 * MS;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Band {
    #[default]
    Ghz2,
    Ghz5,
}

impl Band {
    pub fn name(&self) -> &'static str {
        match self {
            Band::Ghz2 => "2.4GHz",
            Band::Ghz5 => "5GHz",
        }
    }
    pub fn channels(&self) -> &'static [u16] {
        match self {
            Band::Ghz2 => &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
            Band::Ghz5 => &[36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112],
        }
    }
    /// What automatic choice uses: channels that do not overlap.
    fn good(&self) -> &'static [u16] {
        match self {
            Band::Ghz2 => &[1, 6, 11],
            _ => self.channels(),
        }
    }
    pub fn of(channel: u16) -> Band {
        if channel <= 14 { Band::Ghz2 } else { Band::Ghz5 }
    }
}

pub(crate) fn overlap(a: u16, b: u16) -> bool {
    a == b || a <= 14 && b <= 14 && a.abs_diff(b) < 5
}

/// Received power in dBm.
pub fn signal(power: f32, band: Band, a: [f32; 2], b: [f32; 2]) -> f32 {
    let d = ((a[0] - b[0]).hypot(a[1] - b[1]) / SCALE).max(1.0);
    power - if band == Band::Ghz2 { 40.0 } else { 47.0 } - 35.0 * d.log10()
}

/// Distance in canvas units at which the signal falls to `level`.
pub fn range(power: f32, band: Band, level: f32) -> f32 {
    10f32.powf((power - if band == Band::Ghz2 { 40.0 } else { 47.0 } - level) / 35.0) * SCALE
}

/// Link speed in Mbit/s.
pub fn rate(band: Band, signal: f32) -> f64 {
    let n = match signal {
        s if s > -55.0 => 300.0,
        s if s > -65.0 => 150.0,
        s if s > -72.0 => 54.0,
        _ => 12.0,
    };
    if band == Band::Ghz5 { n * 2.5 } else { n }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Security {
    Open,
    #[default]
    Wpa2,
    Wpa3,
}

impl Security {
    pub const ALL: [Security; 3] = [Security::Open, Security::Wpa2, Security::Wpa3];
    pub fn name(&self) -> &'static str {
        match self {
            Security::Open => "なし (オープン)",
            Security::Wpa2 => "WPA2-Personal",
            Security::Wpa3 => "WPA3-Personal (SAE)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ssid {
    pub name: String,
    pub enabled: bool,
    pub security: Security,
    pub passphrase: String,
    pub vlan: u16,
    /// Stations may not talk to each other.
    pub isolation: bool,
    /// Not announced by name.
    pub hidden: bool,
    /// With a controller: carry the traffic to it instead of bridging it
    /// at the access point.
    pub central: bool,
    /// The virtual switch port.
    #[serde(skip)]
    #[doc(hidden)]
    pub port: usize,
}

impl Default for Ssid {
    fn default() -> Self {
        Ssid {
            name: "yy-wifi".into(), enabled: true, security: Security::Wpa2, passphrase: "password".into(), vlan: 1, isolation: false, hidden: false, central: false,
            port: usize::MAX,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Radio {
    pub band: Band,
    pub enabled: bool,
    /// 0: automatic.
    pub channel: u16,
    pub power_dbm: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccessPoint {
    pub ssids: Vec<Ssid>,
    pub radios: [Radio; 2],
    /// Take the settings from this controller.
    #[serde(default)]
    pub controller: Option<Ipv4Addr>,
    #[serde(skip)]
    pub rt: ApRuntime,
}

impl Default for AccessPoint {
    fn default() -> Self {
        let radio = |band| Radio { band, enabled: true, channel: 0, power_dbm: 17 };
        AccessPoint { ssids: vec![Ssid::default()], radios: [radio(Band::Ghz2), radio(Band::Ghz5)], controller: None, rt: ApRuntime::default() }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ApRuntime {
    /// Channel in use per radio (0: still choosing).
    pub channel: [u16; 2],
    pub clients: BTreeMap<MacAddr, Client>,
    group: HashMap<(usize, usize), (Key, u64)>,
    /// Other access points heard: BSSID -> (channel, signal, when).
    pub neighbours: BTreeMap<MacAddr, (u16, f32, SimTime)>,
    started: Option<SimTime>,
    /// The settings the stations connected with.
    applied: Vec<Ssid>,
    next_beacon: SimTime,
    /// Last word from the controller.
    pub joined: Option<SimTime>,
    next_join: SimTime,
}

#[derive(Clone, Debug, PartialEq)]
enum Stage {
    Authenticated,
    /// SAE commit exchanged: confirm key and what was sent.
    Sae { kck: Key, pmk: Key, transcript: Key },
    /// Waiting for message 2 or 4.
    Keys,
    Up,
}

/// An associated (or associating) station.
#[derive(Clone, Debug)]
pub struct Client {
    pub ssid: usize,
    pub radio: usize,
    pub signal: f32,
    pub since: SimTime,
    pub rx: u64,
    pub tx: u64,
    stage: Stage,
    pmk: Key,
    nonce: Key,
    ptk: Vec<u8>,
    sent: u64,
    seen: u64,
    last: SimTime,
    tries: u8,
}

impl Client {
    pub fn up(&self) -> bool {
        self.stage == Stage::Up
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub ssid: String,
    pub passphrase: String,
}

/// The wireless client of a laptop or phone.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Station {
    pub port: usize,
    pub enabled: bool,
    /// Known networks, the preferred one first.
    pub profiles: Vec<Profile>,
    #[serde(skip)]
    pub rt: StationRuntime,
}

#[derive(Clone, Debug)]
pub struct Seen {
    pub ssid: String,
    pub security: Security,
    pub channel: u16,
    pub signal: f32,
    pub last: SimTime,
}

impl Seen {
    /// 5 GHz is faster at the same strength.
    fn score(&self) -> f32 {
        self.signal + if self.channel > 14 { 8.0 } else { 0.0 }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Searching,
    Authenticating,
    Associating,
    Keys,
    Connected,
}

impl Phase {
    pub fn name(&self) -> &'static str {
        match self {
            Phase::Searching => "探索中",
            Phase::Authenticating => "認証中",
            Phase::Associating => "接続要求中",
            Phase::Keys => "鍵交換中",
            Phase::Connected => "接続中",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct StationRuntime {
    pub seen: BTreeMap<MacAddr, Seen>,
    pub phase: Phase,
    pub bssid: MacAddr,
    pub ssid: String,
    pub since: SimTime,
    /// Why the last attempt failed.
    pub error: String,
    /// Access points that refused us, until when.
    avoid: HashMap<MacAddr, SimTime>,
    started: SimTime,
    step: SimTime,
    tries: u8,
    resend: Option<Box<WifiFrame>>,
    sae: Option<(Scalar, Scalar, RistrettoPoint, Vec<u8>)>,
    sae_keys: Option<(Key, Key, Key)>,
    pmk: Key,
    nonce: Key,
    ptk: Vec<u8>,
    gtk: Key,
    sent: u64,
    replay: (u64, u64),
    last_ssid: String,
}

// ---------------------------------------------------------------------------
// frames
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum WifiKind {
    Beacon { ssid: String, channel: u16, security: Security },
    /// 802.11 authentication: open system (0) or SAE (3).
    Auth { algorithm: u8, seq: u8, status: u16, data: Vec<u8> },
    /// A station looks for a hidden network.
    Probe { ssid: String },
    AssocRequest { ssid: String },
    AssocResponse { status: u16 },
    Deauth { reason: String },
    /// Four-way handshake.
    Key { message: u8, nonce: Key, mic: [u8; 16], data: Vec<u8> },
    /// An Ethernet frame, encrypted unless the network is open.
    Data { number: u64, sealed: bool, group: bool, body: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WifiFrame {
    pub bssid: MacAddr,
    pub kind: WifiKind,
    /// Measured by the receiver.
    pub signal: f32,
}

impl WifiFrame {
    pub fn encode(&self) -> Vec<u8> {
        let (kind, body): (u8, Vec<u8>) = match &self.kind {
            WifiKind::Beacon { ssid, channel, security } => (0x80, [&channel.to_be_bytes()[..], &[*security as u8], ssid.as_bytes()].concat()),
            WifiKind::Auth { algorithm, seq, status, data } => (0xb0, [&[*algorithm, 0, *seq, 0], &status.to_le_bytes()[..], data].concat()),
            WifiKind::Probe { ssid } => (0x40, [&[0, ssid.len() as u8], ssid.as_bytes()].concat()),
            WifiKind::AssocRequest { ssid } => (0x00, [&[0x31, 4, 10, 0, 0, ssid.len() as u8], ssid.as_bytes()].concat()),
            WifiKind::AssocResponse { status } => (0x10, [&[0x31, 4], &status.to_le_bytes()[..], &[1, 0xc0]].concat()),
            WifiKind::Deauth { .. } => (0xc0, vec![1, 0]),
            WifiKind::Key { message, nonce, mic, data } => (0x08, [&[2, 3, 0, 95, 2, *message], &nonce[..], mic, data].concat()),
            WifiKind::Data { number, body, .. } => (0x08, [&number.to_le_bytes()[..], body].concat()),
        };
        [&[kind, 0, 0, 0], &self.bssid.0[..], &body].concat()
    }

    pub fn wire_len(&self) -> usize {
        match &self.kind {
            WifiKind::Data { body, .. } => 18 + body.len(),
            _ => self.encode().len(),
        }
    }

    /// Regular traffic that only hides what is interesting.
    pub fn is_keepalive(&self) -> bool {
        matches!(self.kind, WifiKind::Beacon { .. } | WifiKind::Probe { .. })
    }

    pub fn class(&self) -> ProtoClass {
        match &self.kind {
            WifiKind::Data { sealed: false, body, .. } => EthernetFrame::decode(body).map_or(ProtoClass::Wireless, |f| f.class()),
            _ => ProtoClass::Wireless,
        }
    }

    pub fn summary(&self) -> String {
        match &self.kind {
            WifiKind::Beacon { ssid, channel, .. } => format!("802.11 ビーコン {} ch{channel}", if ssid.is_empty() { "(非公開)" } else { ssid }),
            WifiKind::Auth { algorithm: 3, seq, status: 0, .. } => format!("802.11 認証 SAE {}", if *seq == 1 { "Commit" } else { "Confirm" }),
            WifiKind::Auth { status: 0, seq, .. } => format!("802.11 認証 オープン {}", if *seq == 1 { "要求" } else { "応答" }),
            WifiKind::Auth { status, .. } => format!("802.11 認証 拒否 (status {status})"),
            WifiKind::Probe { ssid } => format!("802.11 プローブ要求 {ssid}"),
            WifiKind::AssocRequest { ssid } => format!("802.11 接続要求 {ssid}"),
            WifiKind::AssocResponse { status } => format!("802.11 接続応答 {}", if *status == 0 { "許可" } else { "拒否" }),
            WifiKind::Deauth { reason } => format!("802.11 切断: {reason}"),
            WifiKind::Key { message, .. } => format!("EAPOL-Key 4ウェイハンドシェイク {message}/4"),
            WifiKind::Data { sealed: true, number, group, body } => format!("802.11 データ{} 暗号化 #{number} ({} bytes)", if *group { " (全体宛て)" } else { "" }, body.len()),
            WifiKind::Data { body, .. } => format!("802.11 データ [ {} ]", EthernetFrame::decode(body).map_or("?".into(), |f| f.summary())),
        }
    }

    pub fn describe(&self) -> Vec<String> {
        let mut v = vec![format!("BSSID: {}", self.bssid), format!("受信強度: {:.0} dBm", self.signal), self.summary()];
        match &self.kind {
            WifiKind::Beacon { security, .. } => v.push(format!("暗号化: {}", security.name())),
            WifiKind::Key { message, data, .. } => {
                v.push(match message {
                    1 => "AP の乱数 (ANonce) を渡す",
                    2 => "端末の乱数 (SNonce) と、パスワードを知っている証明 (MIC)",
                    3 => "AP 側の証明と、全体宛て通信の鍵 (GTK)",
                    _ => "鍵を設定したことの確認",
                }.into());
                if !data.is_empty() {
                    v.push(format!("暗号化されたデータ: {} bytes", data.len()));
                }
            }
            WifiKind::Data { sealed: true, .. } => v.push("中身は鍵を持つ端末と AP にしか読めない".into()),
            _ => {}
        }
        v
    }
}

/// A frame to send over the air.
#[derive(Clone, Debug)]
pub struct Air {
    pub port: usize,
    pub channel: u16,
    pub power: f32,
    pub frame: EthernetFrame,
}

// ---------------------------------------------------------------------------
// keys
// ---------------------------------------------------------------------------

fn expand(key: &[u8], label: &str, data: &[&[u8]], n: usize) -> Vec<u8> {
    let data = data.concat();
    (1u16..).flat_map(|i| hmac_sha256(key, &[&i.to_le_bytes(), label.as_bytes(), &data, &((n * 8) as u16).to_le_bytes()])).take(n).collect()
}

/// WPA2: the key that belongs to a passphrase (PBKDF2 with 4096 rounds).
fn psk(ctx: &Ctx, ssid: &str, pass: &str) -> Key {
    let mut cache = ctx.psk.lock().unwrap();
    *cache.entry((ssid.into(), pass.into())).or_insert_with(|| {
        let mut k = [0; 32];
        ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA1, 4096.try_into().unwrap(), ssid.as_bytes(), pass.as_bytes(), &mut k);
        k
    })
}

/// Keys that were derived from a passphrase, shared by the whole network.
pub type PskCache = std::sync::Arc<std::sync::Mutex<HashMap<(String, String), Key>>>;

fn ptk(pmk: &Key, ap: MacAddr, sta: MacAddr, a: &Key, s: &Key) -> Vec<u8> {
    let (m1, m2) = if ap < sta { (ap, sta) } else { (sta, ap) };
    let (n1, n2) = if a < s { (a, s) } else { (s, a) };
    expand(pmk, "Pairwise key expansion", &[&m1.0, &m2.0, n1, n2], 48)
}

fn mic(ptk: &[u8], message: u8, nonce: &Key, data: &[u8]) -> [u8; 16] {
    hmac_sha256(&ptk[..16], &[&[message], nonce, data])[..16].try_into().unwrap()
}

fn nonce(from: MacAddr, n: u64) -> [u8; 12] {
    let mut x = [0; 12];
    x[..6].copy_from_slice(&from.0);
    x[6..].copy_from_slice(&n.to_be_bytes()[2..]);
    x
}

const GCMP: Cipher = Cipher::Aes256Gcm;

/// SAE: the secret point that the passphrase stands for.
fn sae_point(ssid: &str, pass: &str, a: MacAddr, b: MacAddr) -> RistrettoPoint {
    let (a, b) = if a > b { (a, b) } else { (b, a) };
    let d = ring::digest::digest(&ring::digest::SHA512, &[b"SAE", ssid.as_bytes(), b"\0", pass.as_bytes(), b"\0", &a.0, &b.0].concat());
    RistrettoPoint::from_uniform_bytes(d.as_ref().try_into().unwrap())
}

fn wide(a: Key, b: Key) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&[a, b].concat().try_into().unwrap())
}

/// A commit message: (our random number, our scalar, the point, the message).
fn sae_commit(ip: &mut IpNode, pe: RistrettoPoint) -> (Scalar, Scalar, RistrettoPoint, Vec<u8>) {
    let rand = wide(ip.fresh_key(), ip.fresh_key());
    let mask = wide(ip.fresh_key(), ip.fresh_key());
    let scalar = rand + mask;
    let element = -(mask * pe);
    (rand, scalar, pe, [scalar.to_bytes(), element.compress().to_bytes()].concat())
}

/// Both commits are known: (confirm key, pairwise master key, transcript).
fn sae_keys(mine: &(Scalar, Scalar, RistrettoPoint, Vec<u8>), theirs: &[u8]) -> Option<(Key, Key, Key)> {
    let scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(theirs.get(..32)?.try_into().ok()?))?;
    let element = CompressedRistretto::from_slice(theirs.get(32..64)?).ok()?.decompress()?;
    let k = (mine.0 * (scalar * mine.2 + element)).compress().to_bytes();
    let keys = expand(&sha256(&[&k]), "SAE KCK and PMK", &[&(mine.1 + scalar).to_bytes()], 64);
    let (a, b) = if mine.3[..] > *theirs { (&mine.3[..], theirs) } else { (theirs, &mine.3[..]) };
    Some((keys[..32].try_into().unwrap(), keys[32..].try_into().unwrap(), sha256(&[a, b])))
}

fn confirm(kck: &Key, transcript: &Key, who: &str) -> Vec<u8> {
    hmac_sha256(kck, &[who.as_bytes(), transcript]).to_vec()
}

/// Channel with the least noise from the neighbours.
pub(crate) fn quietest(band: Band, heard: &[(u16, f32)]) -> u16 {
    let noise = |c: u16| heard.iter().filter(|(x, _)| overlap(*x, c)).map(|(_, s)| f64::from(s + 100.0).max(0.0)).sum::<f64>();
    *band.good().iter().min_by(|a, b| noise(**a).total_cmp(&noise(**b)).then(a.cmp(b))).unwrap()
}

// ---------------------------------------------------------------------------
// access point
// ---------------------------------------------------------------------------

impl AccessPoint {
    pub fn bssid(&self, device: u32, radio: usize, ssid: usize) -> MacAddr {
        MacAddr::generate(device, 0x8000 + radio as u32 * 64 + ssid as u32)
    }
    /// Is this one of our networks?
    pub fn owns(&self, device: u32, bssid: MacAddr) -> bool {
        self.find(device, bssid).is_some()
    }
    fn find(&self, device: u32, bssid: MacAddr) -> Option<(usize, usize)> {
        (0..2).flat_map(|r| (0..self.ssids.len()).map(move |s| (r, s))).find(|(r, s)| self.bssid(device, *r, *s) == bssid)
    }
}

impl Device {
    /// Give every network its port on the switch.
    fn sync_ssids(&mut self) {
        let (Some(sw), Some(ip)) = (&mut self.switch, &self.ip) else { return };
        let managed = self.ap.as_ref().is_some_and(|a| a.controller.is_some());
        let (ssids, here) = match (&mut self.ap, &mut self.wlc) {
            (Some(a), _) => (&mut a.ssids, false),
            (_, Some(w)) => (&mut w.ssids, true),
            _ => return,
        };
        let ours = |p: &Port, i: usize| p.kind == PortKind::Virtual && !ip.vxlans.iter().any(|v| v.port == i);
        for n in 0..ssids.len() {
            let port = ssids[n].port;
            if !self.ports.get(port).is_some_and(|p| ours(p, port)) || ssids[..n].iter().any(|s| s.port == port) {
                let free = (0..self.ports.len()).find(|i| ours(&self.ports[*i], *i) && !ssids.iter().any(|s| s.port == *i));
                ssids[n].port = free.unwrap_or_else(|| {
                    let i = self.ports.len();
                    self.ports.push(Port { name: String::new(), mac: MacAddr::generate(self.id, i as u32 + 1), enabled: true, kind: PortKind::Virtual, link: None });
                    sw.modes.push(PortMode::default());
                    sw.stp.ports.push(Default::default());
                    i
                });
            }
            let s = &ssids[n];
            let p = &mut self.ports[s.port];
            if p.name != s.name {
                p.name.clone_from(&s.name);
            }
            // centrally switched traffic enters the wired side at the controller
            p.enabled = s.enabled && (s.central && (here || managed)) == here;
            let mode = PortMode::Access { vlan: s.vlan };
            if sw.modes[s.port] != mode {
                sw.modes[s.port] = mode;
                sw.mac_table.retain(|_, e| e.port != s.port);
            }
        }
        for i in 0..self.ports.len() {
            if ours(&self.ports[i], i) && !ssids.iter().any(|s| s.port == i) {
                self.ports[i].enabled = false;
            }
        }
    }

    fn air(&self, ctx: &mut Ctx, radio: usize, dst: MacAddr, src: MacAddr, kind: WifiKind) {
        let Some(ap) = &self.ap else { return };
        let frame = EthernetFrame { dst, src, vlan: None, payload: EtherPayload::Wifi(Box::new(WifiFrame { bssid: src, kind, signal: 0.0 })) };
        ctx.air.push(Air { port: 0, channel: ap.rt.channel[radio], power: f32::from(ap.radios[radio].power_dbm), frame });
    }

    /// Forget a station, and tell it why.
    fn kick(&mut self, ctx: &mut Ctx, sta: MacAddr, reason: &str) {
        let Some(c) = self.ap.as_mut().and_then(|a| a.rt.clients.remove(&sta)) else { return };
        ctx.log(Layer::L2, format!("無線: 端末 {sta} を切断: {reason}"));
        let bssid = self.ap.as_ref().unwrap().bssid(self.id, c.radio, c.ssid);
        self.air(ctx, c.radio, sta, bssid, WifiKind::Deauth { reason: reason.into() });
    }

    fn ap_tick(&mut self, ctx: &mut Ctx) {
        self.sync_ssids();
        let now = ctx.now;
        let Some(ap) = &mut self.ap else { return };
        let started = *ap.rt.started.get_or_insert(now);
        ap.rt.neighbours.retain(|_, n| now - n.2 < 5 * SEC);
        for r in 0..2 {
            let radio = ap.radios[r];
            let want = match radio.channel {
                _ if !radio.enabled => 0,
                0 if ap.rt.channel[r] != 0 && Band::of(ap.rt.channel[r]) == radio.band => ap.rt.channel[r],
                // listen first; not all at the same moment
                0 if now - started < 1500 * MS + SimTime::from(self.id % 16) * 100 * MS => 0,
                0 => quietest(radio.band, &ap.rt.neighbours.values().map(|n| (n.0, n.1)).collect::<Vec<_>>()),
                c => c,
            };
            if want != ap.rt.channel[r] {
                ap.rt.channel[r] = want;
                ap.rt.next_beacon = now;
                if want != 0 {
                    ctx.log(Layer::Phy, format!("無線: {} をチャネル {want} で開始", radio.band.name()));
                }
            }
        }
        let changed: Vec<MacAddr> = if ap.rt.applied != ap.ssids {
            let old = std::mem::replace(&mut ap.rt.applied, ap.ssids.clone());
            ap.rt.clients.iter().filter(|(_, c)| old.get(c.ssid) != ap.ssids.get(c.ssid)).map(|x| *x.0).collect()
        } else {
            vec![]
        };
        for m in changed {
            self.kick(ctx, m, "SSID の設定が変わった");
        }
        let ap = self.ap.as_mut().unwrap();
        let on = |ap: &AccessPoint, c: &Client| ap.radios[c.radio].enabled && ap.ssids.get(c.ssid).is_some_and(|s| s.enabled);
        let gone: Vec<(MacAddr, &str)> = ap.rt.clients.iter().filter_map(|(m, c)| {
            if !on(ap, c) {
                Some((*m, "このネットワークは停止した"))
            } else if c.stage != Stage::Up && now - c.last > 2 * SEC {
                Some((*m, "認証が時間切れ"))
            } else if now - c.last > 15 * SEC {
                Some((*m, "電波が届かなくなった"))
            } else {
                None
            }
        }).collect();
        for (m, why) in gone {
            self.kick(ctx, m, why);
        }
        let ap = self.ap.as_mut().unwrap();
        if now >= ap.rt.next_beacon {
            ap.rt.next_beacon = now + BEACON;
            let ap = self.ap.as_ref().unwrap();
            for r in (0..2).filter(|r| ap.rt.channel[*r] != 0) {
                for (i, s) in ap.ssids.iter().enumerate().filter(|(_, s)| s.enabled) {
                    let ssid = if s.hidden { String::new() } else { s.name.clone() };
                    let kind = WifiKind::Beacon { ssid, channel: ap.rt.channel[r], security: s.security };
                    self.air(ctx, r, MacAddr::BROADCAST, ap.bssid(self.id, r, i), kind);
                }
            }
        }
        // repeat handshake messages that got lost
        let again: Vec<MacAddr> = self.ap.as_ref().unwrap().rt.clients.iter().filter(|(_, c)| c.stage == Stage::Keys && now - c.last >= ANSWER).map(|x| *x.0).collect();
        for m in again {
            let c = self.ap.as_mut().unwrap().rt.clients.get_mut(&m).unwrap();
            c.tries += 1;
            if c.tries > 3 {
                self.kick(ctx, m, "4ウェイハンドシェイクが時間切れ");
            } else {
                c.last = now;
                self.send_key(ctx, m, 1);
            }
        }
        if self.ap.as_ref().is_some_and(|a| a.controller.is_some()) {
            if let Some(ip) = &mut self.ip {
                ip.dhcp_ensure(ctx);
            }
        }
        self.join_controller(ctx);
    }

    fn send_key(&mut self, ctx: &mut Ctx, sta: MacAddr, message: u8) {
        let fresh = self.ip.as_mut().map_or([0; 32], |ip| ip.fresh_key());
        let id = self.id;
        let ap = self.ap.as_mut().unwrap();
        let Some(c) = ap.rt.clients.get(&sta).cloned() else { return };
        let bssid = ap.bssid(id, c.radio, c.ssid);
        let kind = if message == 1 {
            WifiKind::Key { message, nonce: c.nonce, mic: [0; 16], data: vec![] }
        } else {
            let (gtk, _) = ap.rt.group.entry((c.radio, c.ssid)).or_insert((fresh, 0));
            let data = GCMP.seal(&c.ptk[16..32], nonce(bssid, u64::MAX >> 16), &[], &gtk[..16]);
            WifiKind::Key { message, nonce: c.nonce, mic: mic(&c.ptk, message, &c.nonce, &data), data }
        };
        self.air(ctx, c.radio, sta, bssid, kind);
    }

    /// The station may use the network now.
    fn client_up(&mut self, ctx: &mut Ctx, sta: MacAddr) {
        let ap = self.ap.as_mut().unwrap();
        let c = ap.rt.clients.get_mut(&sta).unwrap();
        (c.stage, c.since, c.last) = (Stage::Up, ctx.now, ctx.now);
        let (port, central, name) = ap.ssids.get(c.ssid).map(|s| (s.port, s.central && ap.controller.is_some(), s.name.clone())).unwrap();
        ctx.log(Layer::L2, format!("無線: 端末 {sta} が {name} に接続 ({:.0} dBm)", c.signal));
        // the switches must look for it here from now on
        let f = EthernetFrame { dst: MacAddr::BROADCAST, src: sta, vlan: None, payload: EtherPayload::Raw { ethertype: ETHERTYPE_UPDATE, data: UPDATE.to_vec() } };
        self.station_frame(ctx, port, central, f);
    }

    /// A decrypted frame of a station goes into the wired side.
    fn station_frame(&mut self, ctx: &mut Ctx, port: usize, central: bool, f: EthernetFrame) {
        if central {
            let index = self.ap.as_ref().unwrap().ssids.iter().position(|s| s.port == port).unwrap_or(0);
            let to = self.ap.as_ref().unwrap().controller;
            if let (Some(to), Some(ip)) = (to, &mut self.ip) {
                let data = [&[0, 32, 0, index as u8], &f.encode()[..]].concat();
                ip.capwap(ctx, to, CAPWAP_DATA, data);
            }
            return;
        }
        if let Some(ip) = &mut self.ip {
            ip.rt.tunnel.bridged.push((port, f));
        }
    }

    /// Frames from the wired side (or between stations) for one network.
    pub(crate) fn ssid_out(&mut self, ctx: &mut Ctx, port: usize, f: &EthernetFrame) {
        let id = self.id;
        let Some(ap) = &mut self.ap else { return };
        let Some(n) = ap.ssids.iter().position(|s| s.port == port) else { return };
        if matches!(&f.payload, EtherPayload::Bpdu(_)) {
            return;
        }
        let open = ap.ssids[n].security == Security::Open;
        let mut plain = f.clone();
        plain.vlan = None;
        let plain = plain.encode();
        let mut out = vec![];
        if f.dst.is_multicast() {
            for r in 0..2 {
                if ap.rt.channel[r] == 0 || !ap.rt.clients.values().any(|c| c.radio == r && c.ssid == n && c.stage == Stage::Up) {
                    continue;
                }
                let bssid = ap.bssid(id, r, n);
                let (body, number) = match ap.rt.group.get_mut(&(r, n)) {
                    Some((k, sent)) if !open => {
                        *sent += 1;
                        (GCMP.seal(&k[..16], nonce(bssid, *sent), &bssid.0, &plain), *sent)
                    }
                    _ => (plain.clone(), 0),
                };
                out.push((r, f.dst, bssid, WifiKind::Data { number, sealed: !open, group: true, body }));
            }
        } else if let Some(c) = ap.rt.clients.get_mut(&f.dst).filter(|c| c.ssid == n && c.stage == Stage::Up) {
            c.sent += 1;
            c.tx += plain.len() as u64;
            let (r, sent, key) = (c.radio, c.sent, c.ptk.clone());
            let bssid = ap.bssid(id, r, n);
            let body = if open { plain } else { GCMP.seal(&key[32..48], nonce(bssid, sent), &bssid.0, &plain) };
            out.push((r, f.dst, bssid, WifiKind::Data { number: sent, sealed: !open, group: false, body }));
        }
        for (r, dst, bssid, kind) in out {
            self.air(ctx, r, dst, bssid, kind);
        }
    }

    fn ap_receive(&mut self, ctx: &mut Ctx, sta: MacAddr, w: WifiFrame) {
        let id = self.id;
        let Some(ap) = &mut self.ap else { return };
        if let WifiKind::Beacon { channel, .. } = w.kind {
            ap.rt.neighbours.insert(w.bssid, (channel, w.signal, ctx.now));
            return;
        }
        let Some((r, n)) = ap.find(id, w.bssid).filter(|(r, n)| ap.rt.channel[*r] != 0 && ap.ssids[*n].enabled) else { return };
        let mut net = ap.ssids[n].clone();
        net.central &= ap.controller.is_some();
        if let Some(c) = ap.rt.clients.get_mut(&sta) {
            (c.signal, c.last) = (w.signal, ctx.now);
        }
        let new = |stage| Client {
            ssid: n, radio: r, signal: w.signal, since: ctx.now, rx: 0, tx: 0, stage, pmk: [0; 32], nonce: [0; 32], ptk: vec![0; 48], sent: 0, seen: 0, last: ctx.now, tries: 0,
        };
        match w.kind {
            WifiKind::Auth { algorithm: 3, seq: 1, data, .. } if net.security == Security::Wpa3 => {
                let ip = self.ip.as_mut().unwrap();
                let mine = sae_commit(ip, sae_point(&net.name, &net.passphrase, w.bssid, sta));
                let Some((kck, pmk, transcript)) = sae_keys(&mine, &data) else { return };
                ap.rt.clients.insert(sta, new(Stage::Sae { kck, pmk, transcript }));
                self.air(ctx, r, sta, w.bssid, WifiKind::Auth { algorithm: 3, seq: 1, status: 0, data: mine.3 });
            }
            WifiKind::Auth { algorithm: 3, seq: 2, data, .. } => {
                let Some(c) = ap.rt.clients.get_mut(&sta) else { return };
                let Stage::Sae { kck, pmk, transcript } = c.stage.clone() else { return };
                let ok = data == confirm(&kck, &transcript, "sta");
                let status = if ok { 0 } else { 15 };
                if ok {
                    (c.pmk, c.stage) = (pmk, Stage::Authenticated);
                } else {
                    ap.rt.clients.remove(&sta);
                    ctx.log(Layer::L2, format!("無線: {sta} の SAE 認証に失敗 (パスワードが違う)"));
                }
                self.air(ctx, r, sta, w.bssid, WifiKind::Auth { algorithm: 3, seq: 2, status, data: confirm(&kck, &transcript, "ap") });
            }
            WifiKind::Auth { algorithm, seq: 1, .. } => {
                let ok = algorithm == 0 && net.security != Security::Wpa3;
                if ok {
                    ap.rt.clients.insert(sta, new(Stage::Authenticated));
                }
                self.air(ctx, r, sta, w.bssid, WifiKind::Auth { algorithm, seq: 2, status: if ok { 0 } else { 13 }, data: vec![] });
            }
            WifiKind::Probe { ssid } if ssid == net.name => {
                let channel = ap.rt.channel[r];
                self.air(ctx, r, sta, w.bssid, WifiKind::Beacon { ssid, channel, security: net.security });
            }
            WifiKind::AssocRequest { ssid } => {
                let known = ap.rt.clients.get(&sta).is_some_and(|c| matches!(c.stage, Stage::Authenticated | Stage::Keys));
                let status = u16::from(!known || ssid != net.name);
                self.air(ctx, r, sta, w.bssid, WifiKind::AssocResponse { status });
                if status != 0 {
                    return;
                }
                if net.security == Security::Open {
                    return self.client_up(ctx, sta);
                }
                let fresh = self.ip.as_mut().unwrap().fresh_key();
                let pmk = (net.security == Security::Wpa2).then(|| psk(ctx, &net.name, &net.passphrase));
                let c = self.ap.as_mut().unwrap().rt.clients.get_mut(&sta).unwrap();
                (c.stage, c.nonce, c.tries) = (Stage::Keys, fresh, 0);
                c.pmk = pmk.unwrap_or(c.pmk);
                self.send_key(ctx, sta, 1);
            }
            WifiKind::Key { message: 2, nonce: s, mic: m, .. } => {
                let Some(c) = ap.rt.clients.get_mut(&sta).filter(|c| c.stage == Stage::Keys) else { return };
                let keys = ptk(&c.pmk, w.bssid, sta, &c.nonce, &s);
                if mic(&keys, 2, &s, &[]) != m {
                    return self.kick(ctx, sta, "パスワードが違う (4ウェイハンドシェイクの MIC が合わない)");
                }
                c.ptk = keys;
                self.send_key(ctx, sta, 3);
            }
            WifiKind::Key { message: 4, nonce: s, mic: m, .. } => {
                let Some(c) = ap.rt.clients.get(&sta).filter(|c| c.stage == Stage::Keys) else { return };
                if mic(&c.ptk, 4, &s, &[]) == m {
                    self.client_up(ctx, sta);
                }
            }
            // (not when it has already come back on the other band)
            WifiKind::Deauth { .. } if ap.rt.clients.get(&sta).is_some_and(|c| (c.radio, c.ssid) == (r, n)) => {
                ap.rt.clients.remove(&sta);
                ctx.log(Layer::L2, format!("無線: 端末 {sta} が離れた"));
            }
            WifiKind::Data { number, sealed, body, .. } => {
                let Some(c) = ap.rt.clients.get_mut(&sta).filter(|c| c.stage == Stage::Up) else {
                    // it believes it is connected: make it start again
                    return self.air(ctx, r, sta, w.bssid, WifiKind::Deauth { reason: "接続していない端末".into() });
                };
                let plain = if sealed { GCMP.open(&c.ptk[32..48], nonce(sta, number), &w.bssid.0, &body).filter(|_| number > c.seen) } else { Some(body) };
                let Some(f) = plain.as_ref().and_then(|p| EthernetFrame::decode(p)) else {
                    return ctx.log(Layer::L2, format!("無線: {sta} からのデータを復号できない → 破棄"));
                };
                c.seen = c.seen.max(number);
                c.rx += plain.map_or(0, |p| p.len() as u64);
                if matches!(&f.payload, EtherPayload::Raw { ethertype: ETHERTYPE_UPDATE, data } if data.first() == Some(&NULL[0])) {
                    return; // "still here"
                }
                let peer = ap.rt.clients.get(&f.dst).is_some_and(|c| c.ssid == n && c.stage == Stage::Up);
                if (peer || f.dst.is_multicast()) && !net.central {
                    if !net.isolation {
                        self.ssid_out(ctx, net.port, &f);
                    } else if peer {
                        return ctx.log(Layer::L2, "無線: 端末どうしの通信は禁止 (アイソレーション) → 破棄");
                    }
                    if peer {
                        return;
                    }
                }
                self.station_frame(ctx, net.port, net.central, f);
            }
            _ => {}
        }
    }

    /// A station that we know showed up on the wired side: it has moved.
    pub(crate) fn roamed_away(&mut self, ctx: &mut Ctx, port: usize, f: &EthernetFrame) {
        let wired = self.ports.get(port).is_some_and(|p| p.kind.cabled());
        let Some(ap) = self.ap.as_mut().filter(|_| wired) else { return };
        if !matches!(&f.payload, EtherPayload::Raw { ethertype: ETHERTYPE_UPDATE, .. }) {
            return;
        }
        // (centrally switched: this is the controller passing on our own)
        let central = ap.rt.clients.get(&f.src).and_then(|c| ap.ssids.get(c.ssid)).is_some_and(|s| s.central && ap.controller.is_some());
        if !central && ap.rt.clients.remove(&f.src).is_some() {
            ctx.log(Layer::L2, format!("無線: 端末 {} は別の AP へ移動した", f.src));
        }
    }
}

// ---------------------------------------------------------------------------
// station
// ---------------------------------------------------------------------------

impl Station {
    pub fn new(port: usize) -> Self {
        Station { port, enabled: true, profiles: vec![Profile { ssid: "yy-wifi".into(), passphrase: "password".into() }], rt: StationRuntime::default() }
    }

    /// The best access point among the known networks.
    fn best(&self, now: SimTime) -> Option<(MacAddr, usize)> {
        let ok = |m: &MacAddr, s: &Seen| now - s.last < 3 * SEC && s.signal > JOIN && self.rt.avoid.get(m).is_none_or(|t| now >= *t);
        self.profiles.iter().enumerate().find_map(|(i, p)| {
            self.rt.seen.iter().filter(|(m, s)| s.ssid == p.ssid && ok(m, s)).max_by(|a, b| a.1.score().total_cmp(&b.1.score())).map(|(m, _)| (*m, i))
        })
    }
}

impl Device {
    pub fn wifi_connected(&self) -> bool {
        self.sta.as_ref().is_some_and(|s| s.enabled && s.rt.phase == Phase::Connected)
    }

    fn sta_send(&mut self, ctx: &mut Ctx, kind: WifiKind, wait: bool) {
        let Some(s) = &mut self.sta else { return };
        let w = Box::new(WifiFrame { bssid: s.rt.bssid, kind, signal: 0.0 });
        s.rt.step = ctx.now;
        s.rt.resend = wait.then(|| w.clone());
        self.sta_air(ctx, w);
    }

    fn sta_air(&mut self, ctx: &mut Ctx, w: Box<WifiFrame>) {
        let Some(s) = &self.sta else { return };
        let Some(channel) = s.rt.seen.get(&w.bssid).map(|x| x.channel) else { return };
        let src = self.ports[s.port].mac;
        let frame = EthernetFrame { dst: w.bssid, src, vlan: None, payload: EtherPayload::Wifi(w) };
        ctx.air.push(Air { port: s.port, channel, power: 15.0, frame });
    }

    fn sta_lost(&mut self, ctx: &mut Ctx, why: &str, avoid: SimTime) {
        let Some(s) = &mut self.sta else { return };
        if s.rt.phase == Phase::Connected {
            ctx.log(Layer::L2, format!("無線: {} から切断: {why}", s.rt.ssid));
        } else {
            ctx.log(Layer::L2, format!("無線: {} に接続できない: {why}", s.rt.ssid));
        }
        let bssid = s.rt.bssid;
        if avoid > 0 {
            s.rt.avoid.insert(bssid, ctx.now + avoid);
        }
        s.rt.error = why.into();
        (s.rt.phase, s.rt.resend) = (Phase::Searching, None);
    }

    fn sta_join(&mut self, ctx: &mut Ctx, bssid: MacAddr, profile: usize) {
        let s = self.sta.as_mut().unwrap();
        let p = s.profiles[profile].clone();
        let seen = s.rt.seen[&bssid].clone();
        (s.rt.bssid, s.rt.ssid, s.rt.phase, s.rt.started, s.rt.tries) = (bssid, p.ssid.clone(), Phase::Authenticating, ctx.now, 0);
        (s.rt.sent, s.rt.replay, s.rt.ptk) = (0, (0, 0), vec![0; 48]);
        ctx.log(Layer::L2, format!("無線: {} (ch{}, {:.0} dBm) へ接続を開始 [{}]", p.ssid, seen.channel, seen.signal, seen.security.name()));
        let me = self.ports[s.port].mac;
        let kind = if seen.security == Security::Wpa3 {
            let c = sae_commit(self.ip.as_mut().unwrap(), sae_point(&p.ssid, &p.passphrase, bssid, me));
            let data = c.3.clone();
            s.rt.sae = Some(c);
            WifiKind::Auth { algorithm: 3, seq: 1, status: 0, data }
        } else {
            if seen.security == Security::Wpa2 {
                s.rt.pmk = psk(ctx, &p.ssid, &p.passphrase);
            }
            WifiKind::Auth { algorithm: 0, seq: 1, status: 0, data: vec![] }
        };
        self.sta_send(ctx, kind, true);
    }

    fn sta_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        let Some(s) = &mut self.sta else { return };
        s.rt.seen.retain(|_, x| now - x.last < 5 * SEC);
        if !s.enabled {
            if s.rt.phase != Phase::Searching {
                self.sta_send(ctx, WifiKind::Deauth { reason: "端末が Wi-Fi を切った".into() }, false);
                self.sta_lost(ctx, "Wi-Fi をオフにした", 0);
            }
            return;
        }
        if now.is_multiple_of(SEC) && matches!(s.rt.phase, Phase::Searching | Phase::Connected) {
            // hidden networks have to be asked for by name
            let hidden: Vec<MacAddr> = s.rt.seen.iter().filter(|x| x.1.ssid.is_empty()).map(|x| *x.0).collect();
            let names: Vec<String> = s.profiles.iter().map(|p| p.ssid.clone()).collect();
            for bssid in hidden {
                for ssid in names.clone() {
                    self.sta_air(ctx, Box::new(WifiFrame { bssid, kind: WifiKind::Probe { ssid }, signal: 0.0 }));
                }
            }
        }
        let Some(s) = &mut self.sta else { return };
        match s.rt.phase {
            Phase::Searching => {
                if now.is_multiple_of(200 * MS) {
                    if let Some((m, p)) = s.best(now) {
                        self.sta_join(ctx, m, p);
                    }
                }
            }
            Phase::Connected => {
                if !s.rt.seen.contains_key(&s.rt.bssid) {
                    return self.sta_lost(ctx, "電波が届かなくなった", 0);
                }
                if !s.profiles.iter().any(|p| p.ssid == s.rt.ssid) {
                    self.sta_send(ctx, WifiKind::Deauth { reason: "設定の変更".into() }, false);
                    return self.sta_lost(ctx, "設定が変わった", 0);
                }
                if !now.is_multiple_of(SEC) {
                    return;
                }
                let (signal, score) = (s.rt.seen[&s.rt.bssid].signal, s.rt.seen[&s.rt.bssid].score());
                let better = s.best(now).filter(|(m, p)| *m != s.rt.bssid && s.profiles[*p].ssid == s.rt.ssid && s.rt.seen[m].score() > score + 8.0);
                if let Some((m, p)) = better.filter(|_| signal < -62.0) {
                    ctx.log(Layer::L2, format!("無線: もっと強い AP がある ({signal:.0} → {:.0} dBm) → ローミング", s.rt.seen[&m].signal));
                    self.sta_send(ctx, WifiKind::Deauth { reason: "別の AP へ移動".into() }, false);
                    self.sta_join(ctx, m, p);
                } else if now.is_multiple_of(5 * SEC) {
                    // an empty frame keeps the connection
                    let f = EthernetFrame { dst: s.rt.bssid, src: self.ports[s.port].mac, vlan: None, payload: EtherPayload::Raw { ethertype: ETHERTYPE_UPDATE, data: NULL.to_vec() } };
                    self.radio_out(ctx, &f);
                }
            }
            _ => {
                if now - s.rt.step < ANSWER {
                    return;
                }
                s.rt.tries += 1;
                s.rt.step = now;
                match s.rt.resend.clone().filter(|_| s.rt.tries <= 4) {
                    Some(w) => self.sta_air(ctx, w),
                    None if s.rt.tries <= 4 => {}
                    None => self.sta_lost(ctx, "AP が応答しない", 3 * SEC),
                }
            }
        }
    }

    /// The IP stack sends through the antenna.
    pub(crate) fn radio_out(&mut self, ctx: &mut Ctx, f: &EthernetFrame) {
        let connected = self.wifi_connected();
        if let (Some(s), Some(ip), true) = (&self.sta, &mut self.ip, connected) {
            ip.rt.terminal.capture_frame(ctx.now, s.port, &self.ports[s.port].name, true, f);
        }
        let Some(s) = self.sta.as_mut().filter(|s| s.enabled && s.rt.phase == Phase::Connected) else {
            return ctx.log(Layer::Phy, "無線: どの AP にも接続していない → 送信不可");
        };
        let Some(seen) = s.rt.seen.get(&s.rt.bssid) else { return };
        let sealed = seen.security != Security::Open;
        let src = self.ports[s.port].mac;
        s.rt.sent += 1;
        let plain = f.encode();
        let body = if sealed { GCMP.seal(&s.rt.ptk[32..48], nonce(src, s.rt.sent), &s.rt.bssid.0, &plain) } else { plain };
        let w = WifiFrame { bssid: s.rt.bssid, kind: WifiKind::Data { number: s.rt.sent, sealed, group: false, body }, signal: 0.0 };
        self.sta_air(ctx, Box::new(w));
    }

    fn sta_up(&mut self, ctx: &mut Ctx) {
        let s = self.sta.as_mut().unwrap();
        (s.rt.phase, s.rt.since, s.rt.resend) = (Phase::Connected, ctx.now, None);
        s.rt.error.clear();
        s.rt.avoid.clear();
        ctx.log(Layer::L2, format!("無線: {} に接続した ({} ms)", s.rt.ssid, (ctx.now - s.rt.started) / MS));
        let other = s.rt.last_ssid != s.rt.ssid;
        s.rt.last_ssid.clone_from(&s.rt.ssid);
        ctx.port_up[s.port] = true;
        if let (true, Some(ip)) = (other, &mut self.ip) {
            // another network: the old address is of no use
            if let Some(i) = ip.ifaces.iter().position(|i| i.port == Some(s.port) && i.dhcp_client) {
                ip.dhcp_start(ctx, i);
            }
        }
    }

    fn sta_receive(&mut self, ctx: &mut Ctx, w: WifiFrame) {
        let Some(s) = self.sta.as_mut().filter(|s| s.enabled) else { return };
        let (port, me) = (s.port, self.ports[s.port].mac);
        if let WifiKind::Beacon { mut ssid, channel, security } = w.kind {
            if let Some(x) = s.rt.seen.get(&w.bssid).filter(|_| ssid.is_empty()) {
                ssid.clone_from(&x.ssid);
            }
            s.rt.seen.insert(w.bssid, Seen { ssid, security, channel, signal: w.signal, last: ctx.now });
            return;
        }
        if w.bssid != s.rt.bssid || s.rt.phase == Phase::Searching {
            return;
        }
        match (s.rt.phase, w.kind) {
            (_, WifiKind::Deauth { reason }) => {
                let wait = if s.rt.phase == Phase::Connected { 0 } else { 5 * SEC };
                self.sta_lost(ctx, &reason, wait);
            }
            (Phase::Authenticating, WifiKind::Auth { status, .. }) if status != 0 => {
                self.sta_lost(ctx, if status == 15 { "パスワードが違う (SAE)" } else { "AP が認証を拒否" }, 5 * SEC);
            }
            (Phase::Authenticating, WifiKind::Auth { algorithm: 3, seq: 1, data, .. }) => {
                let Some(keys) = s.rt.sae.as_ref().and_then(|c| sae_keys(c, &data)) else { return };
                s.rt.sae_keys = Some(keys);
                s.rt.pmk = keys.1;
                self.sta_send(ctx, WifiKind::Auth { algorithm: 3, seq: 2, status: 0, data: confirm(&keys.0, &keys.2, "sta") }, true);
            }
            (Phase::Authenticating, WifiKind::Auth { algorithm, data, .. }) => {
                if algorithm == 3 {
                    // the access point has to know the password as well
                    let Some(k) = s.rt.sae_keys else { return };
                    if data != confirm(&k.0, &k.2, "ap") {
                        return self.sta_lost(ctx, "AP がパスワードを知らない (偽の AP?)", 30 * SEC);
                    }
                }
                (s.rt.phase, s.rt.tries) = (Phase::Associating, 0);
                let ssid = s.rt.ssid.clone();
                self.sta_send(ctx, WifiKind::AssocRequest { ssid }, true);
            }
            (Phase::Associating, WifiKind::AssocResponse { status }) => {
                if status != 0 {
                    return self.sta_lost(ctx, "AP が接続を拒否", 5 * SEC);
                }
                if s.rt.seen.get(&w.bssid).is_some_and(|x| x.security == Security::Open) {
                    return self.sta_up(ctx);
                }
                (s.rt.phase, s.rt.tries, s.rt.step, s.rt.resend) = (Phase::Keys, 0, ctx.now, None);
            }
            (Phase::Keys | Phase::Associating, WifiKind::Key { message: 1, nonce: a, .. }) => {
                let fresh = self.ip.as_mut().unwrap().fresh_key();
                s.rt.phase = Phase::Keys;
                s.rt.nonce = fresh;
                s.rt.ptk = ptk(&s.rt.pmk, w.bssid, me, &a, &fresh);
                let m = mic(&s.rt.ptk, 2, &fresh, &[]);
                self.sta_send(ctx, WifiKind::Key { message: 2, nonce: fresh, mic: m, data: vec![] }, false);
            }
            (Phase::Keys, WifiKind::Key { message: 3, nonce: a, mic: m, data }) => {
                let gtk = GCMP.open(&s.rt.ptk[16..32], nonce(w.bssid, u64::MAX >> 16), &[], &data);
                let Some(gtk) = gtk.filter(|_| mic(&s.rt.ptk, 3, &a, &data) == m) else { return };
                s.rt.gtk[..16].copy_from_slice(&gtk);
                let n = s.rt.nonce;
                let m = mic(&s.rt.ptk, 4, &n, &[]);
                self.sta_send(ctx, WifiKind::Key { message: 4, nonce: n, mic: m, data: vec![] }, false);
                self.sta_up(ctx);
            }
            (Phase::Connected, WifiKind::Data { number, sealed, group, body }) => {
                let plain = if !sealed {
                    Some(body)
                } else {
                    let key = if group { &s.rt.gtk[..16] } else { &s.rt.ptk[32..48] };
                    let last = if group { &mut s.rt.replay.1 } else { &mut s.rt.replay.0 };
                    let p = GCMP.open(key, nonce(w.bssid, number), &w.bssid.0, &body).filter(|_| number > *last);
                    if p.is_some() {
                        *last = number;
                    }
                    p
                };
                let Some(f) = plain.and_then(|p| EthernetFrame::decode(&p)) else {
                    return ctx.log(Layer::L2, "無線: 復号できないデータ → 破棄");
                };
                // (our own broadcast comes back from the access point)
                let iface = self.ports[port].name.clone();
                if let Some(ip) = &mut self.ip {
                    ip.rt.terminal.capture_frame(ctx.now, port, &iface, false, &f);
                }
                if f.src != me && (f.dst == me || f.dst.is_multicast()) && !matches!(f.payload, EtherPayload::Raw { ethertype: ETHERTYPE_UPDATE, .. }) {
                    self.receive(ctx, port, f);
                }
            }
            _ => {}
        }
    }

    // ----------------------------------------------------------------------
    // both
    // ----------------------------------------------------------------------

    pub(crate) fn wifi_receive(&mut self, ctx: &mut Ctx, frame: EthernetFrame) {
        let EtherPayload::Wifi(w) = frame.payload else { return };
        if self.ap.is_some() {
            self.ap_receive(ctx, frame.src, *w);
        } else {
            self.sta_receive(ctx, *w);
        }
    }

    pub(crate) fn wifi_tick(&mut self, ctx: &mut Ctx) {
        self.ap_tick(ctx);
        self.sta_tick(ctx);
        self.wlc_tick(ctx);
    }

    /// Does this device listen on a channel?
    pub(crate) fn hears(&self, frame: &EthernetFrame, channel: u16) -> Option<usize> {
        let EtherPayload::Wifi(w) = &frame.payload else { return None };
        let beacon = matches!(w.kind, WifiKind::Beacon { .. });
        if let Some(ap) = &self.ap {
            return (beacon && frame.dst.is_multicast() || ap.find(self.id, w.bssid).is_some_and(|(r, _)| ap.rt.channel[r] == channel)).then_some(0);
        }
        let s = self.sta.as_ref().filter(|s| s.enabled)?;
        let to_me = frame.dst.is_multicast() || frame.dst == self.ports[s.port].mac;
        (to_me && (beacon || w.bssid == s.rt.bssid)).then_some(s.port)
    }

    pub fn show_wifi(&self, now: SimTime) -> String {
        let mut s = String::new();
        if let Some(ap) = &self.ap {
            for (r, x) in ap.radios.iter().enumerate() {
                let c = ap.rt.channel[r];
                let _ = writeln!(s, "{}: {} 出力 {} dBm", x.band.name(), if !x.enabled { "停止".into() } else if c == 0 { "チャネルを選択中".into() } else { format!("チャネル {c}{}", if x.channel == 0 { " (自動)" } else { "" }) }, x.power_dbm);
            }
            if let Some(c) = ap.controller {
                let _ = writeln!(s, "コントローラ {c}: {}", if ap.rt.joined.is_some() { "接続中" } else { "未接続" });
            }
            for n in &ap.ssids {
                let _ = writeln!(s, "SSID {} VLAN {} [{}]{}{}", n.name, n.vlan, n.security.name(), if n.enabled { "" } else { " 停止" }, if n.central { " 集中転送" } else { "" });
            }
            let _ = writeln!(s, "接続中の端末:");
            for (m, c) in &ap.rt.clients {
                let name = ap.ssids.get(c.ssid).map_or("?", |n| &n.name);
                let _ = writeln!(s, "  {m} {name} {} {:.0} dBm {} 受信 {} / 送信 {} bytes", ap.radios[c.radio].band.name(), c.signal, if c.up() { format!("{} 秒", (now - c.since) / SEC) } else { "認証中".into() }, c.rx, c.tx);
            }
            if !ap.rt.neighbours.is_empty() {
                let _ = writeln!(s, "まわりの AP:");
                for (m, (c, x, _)) in &ap.rt.neighbours {
                    let _ = writeln!(s, "  {m} ch{c} {x:.0} dBm");
                }
            }
        } else if let Some(t) = &self.sta {
            let _ = writeln!(s, "Wi-Fi: {}", if t.enabled { t.rt.phase.name() } else { "オフ" });
            if let Some(x) = t.rt.seen.get(&t.rt.bssid).filter(|_| t.rt.phase != Phase::Searching) {
                let _ = writeln!(s, "  {} AP {} ch{} {:.0} dBm {} Mbps", t.rt.ssid, t.rt.bssid, x.channel, x.signal, rate(Band::of(x.channel), x.signal));
            }
            if !t.rt.error.is_empty() {
                let _ = writeln!(s, "  前回の失敗: {}", t.rt.error);
            }
            let _ = writeln!(s, "見つかったネットワーク:");
            for (m, x) in &t.rt.seen {
                let _ = writeln!(s, "  {:<16} {m} ch{:<3} {:.0} dBm {}", if x.ssid.is_empty() { "(非公開)" } else { &x.ssid }, x.channel, x.signal, x.security.name());
            }
        } else if let Some(w) = &self.wlc {
            let _ = writeln!(s, "管理している AP: {} 台", w.rt.aps.len());
            for (ip, a) in &w.rt.aps {
                let _ = writeln!(s, "  {:<14} {ip} ch{}/{} 端末 {} 台", a.name, a.channel[0], a.channel[1], a.clients.len());
                for c in &a.clients {
                    let _ = writeln!(s, "      {} {} {:.0} dBm", c.0, c.1, c.2);
                }
            }
        } else {
            s.push_str("この機器に無線はありません\n");
        }
        s
    }
}

// ---------------------------------------------------------------------------
// controller
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Controller {
    pub ssids: Vec<Ssid>,
    /// Choose the channels of all access points together.
    pub auto_channel: bool,
    pub power_dbm: u8,
    #[serde(skip)]
    pub rt: ControllerRuntime,
}

impl Default for Controller {
    fn default() -> Self {
        Controller { ssids: vec![Ssid::default()], auto_channel: true, power_dbm: 17, rt: ControllerRuntime::default() }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ControllerRuntime {
    pub aps: BTreeMap<Ipv4Addr, Joined>,
    /// Centrally switched stations: where they are.
    stations: HashMap<MacAddr, Ipv4Addr>,
}

/// What an access point reports.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Joined {
    pub name: String,
    pub channel: [u16; 2],
    /// (MAC, SSID, signal)
    pub clients: Vec<(MacAddr, String, f32)>,
    /// First BSSID of each radio, and what it hears.
    own: [MacAddr; 2],
    heard: Vec<(MacAddr, f32)>,
    #[serde(skip)]
    last: SimTime,
}

#[derive(Serialize, Deserialize)]
struct Orders {
    ssids: Vec<Ssid>,
    channel: Option<[u16; 2]>,
    power: u8,
}

pub(crate) fn describe_capwap(u: &UdpDatagram) -> Option<(String, Vec<String>)> {
    match u.dst_port {
        CAPWAP_CONTROL => {}
        CAPWAP_DATA => {
            let f = EthernetFrame::decode(u.payload.get(4..)?)?;
            return Some((format!("CAPWAP データ [ {} ]", f.summary()), vec![]));
        }
        _ => return None,
    }
    let text = if serde_json::from_slice::<Orders>(&u.payload).is_ok() { "CAPWAP 制御: 設定の配布" } else { "CAPWAP 制御: AP の参加・状態報告" };
    Some((text.into(), vec![String::from_utf8_lossy(&u.payload).chars().take(400).collect()]))
}

impl IpNode {
    fn capwap(&mut self, ctx: &mut Ctx, to: Ipv4Addr, port: u16, payload: Vec<u8>) {
        self.send_outer(ctx, Ipv4Packet::new(Ipv4Addr::UNSPECIFIED, to, IpPayload::Udp(UdpDatagram { src_port: port, dst_port: port, payload })));
    }

    pub(crate) fn capwap_input(&mut self, p: &Ipv4Packet, u: &UdpDatagram) -> bool {
        if !self.capwap || !matches!(u.dst_port, CAPWAP_CONTROL | CAPWAP_DATA) {
            return false;
        }
        self.rt.capwap.push((p.src, u.dst_port, u.payload.clone()));
        true
    }
}

impl Device {
    fn join_controller(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        let Some(ap) = self.ap.as_mut() else { return };
        let Some(to) = ap.controller.filter(|_| now >= ap.rt.next_join) else { return };
        ap.rt.next_join = now + 3 * SEC;
        if ap.rt.joined.is_some_and(|t| now - t > 10 * SEC) {
            ap.rt.joined = None;
            ctx.log(Layer::App, format!("無線: コントローラ {to} と連絡が取れない → 今の設定のまま動作"));
        }
        let report = Joined {
            name: self.name.clone(),
            channel: ap.rt.channel,
            clients: ap.rt.clients.iter().filter(|(_, c)| c.up()).map(|(m, c)| (*m, ap.ssids.get(c.ssid).map_or(String::new(), |s| s.name.clone()), c.signal)).collect(),
            own: [ap.bssid(self.id, 0, 0), ap.bssid(self.id, 1, 0)],
            heard: ap.rt.neighbours.iter().map(|(m, n)| (*m, n.1)).collect(),
            last: 0,
        };
        if let Some(ip) = &mut self.ip {
            ip.capwap(ctx, to, CAPWAP_CONTROL, serde_json::to_vec(&report).unwrap_or_default());
        }
    }

    /// CAPWAP messages that arrived.
    pub(crate) fn capwap_process(&mut self, ctx: &mut Ctx) {
        let Some(ip) = self.ip.as_mut().filter(|ip| !ip.rt.capwap.is_empty()) else { return };
        for (from, port, data) in std::mem::take(&mut ip.rt.capwap) {
            match port {
                CAPWAP_DATA if data.len() > 4 => {
                    let Some(f) = EthernetFrame::decode(&data[4..]) else { continue };
                    let n = data[3] as usize;
                    if let Some(w) = &mut self.wlc {
                        w.rt.stations.insert(f.src, from);
                        let Some(port) = w.ssids.get(n).map(|s| s.port) else { continue };
                        // stations of the same network reach each other here
                        if !w.ssids[n].isolation {
                            self.central_out(ctx, port, &f);
                        }
                        self.ip.as_mut().unwrap().rt.tunnel.bridged.push((port, f));
                    } else if let Some(s) = self.ap.as_ref().and_then(|a| a.ssids.get(n)) {
                        let port = s.port;
                        self.ssid_out(ctx, port, &f);
                    }
                }
                _ if self.wlc.is_some() => self.controller_report(ctx, from, &data),
                _ => self.take_orders(ctx, from, &data),
            }
        }
    }

    fn take_orders(&mut self, ctx: &mut Ctx, from: Ipv4Addr, data: &[u8]) {
        let Some(ap) = self.ap.as_mut().filter(|a| a.controller == Some(from)) else { return };
        let Ok(o) = serde_json::from_slice::<Orders>(data) else { return };
        if ap.rt.joined.replace(ctx.now).is_none() {
            ctx.log(Layer::App, format!("無線: コントローラ {from} の管理下に入った"));
        }
        let mut new = o.ssids;
        for (i, s) in new.iter_mut().enumerate() {
            s.port = ap.ssids.get(i).map_or(usize::MAX, |x| x.port);
        }
        if new != ap.ssids {
            ctx.log(Layer::App, "無線: コントローラから SSID の設定を受け取った");
            ap.ssids = new;
        }
        for r in 0..2 {
            ap.radios[r].power_dbm = o.power;
            if let Some(c) = o.channel {
                ap.radios[r].channel = c[r];
            }
        }
    }

    fn controller_report(&mut self, ctx: &mut Ctx, from: Ipv4Addr, data: &[u8]) {
        let Ok(mut r) = serde_json::from_slice::<Joined>(data) else { return };
        let w = self.wlc.as_mut().unwrap();
        r.last = ctx.now;
        let name = r.name.clone();
        if w.rt.aps.insert(from, r).is_none() {
            ctx.log(Layer::App, format!("無線コントローラ: AP {name} ({from}) が参加"));
        }
        let channel = w.auto_channel.then(|| [0, 1].map(|k| w.plan(from, k)));
        let orders = Orders { ssids: w.ssids.clone(), channel, power: w.power_dbm };
        if let Some(ip) = &mut self.ip {
            ip.capwap(ctx, from, CAPWAP_CONTROL, serde_json::to_vec(&orders).unwrap_or_default());
        }
    }

    fn wlc_tick(&mut self, ctx: &mut Ctx) {
        let Some(w) = &mut self.wlc else { return };
        let now = ctx.now;
        w.rt.aps.retain(|ip, a| {
            let ok = now - a.last < 10 * SEC;
            if !ok {
                ctx.log(Layer::App, format!("無線コントローラ: AP {} ({ip}) から連絡がない", a.name));
            }
            ok
        });
        self.sync_ssids();
    }

    /// The controller's switch sends a frame to stations behind some access
    /// point.
    pub(crate) fn central_out(&mut self, ctx: &mut Ctx, port: usize, f: &EthernetFrame) {
        let Some(w) = &self.wlc else { return };
        let Some(n) = w.ssids.iter().position(|s| s.port == port && s.central) else { return };
        if matches!(&f.payload, EtherPayload::Bpdu(_)) {
            return;
        }
        let to: Vec<Ipv4Addr> = match w.rt.stations.get(&f.dst) {
            Some(ip) => vec![*ip],
            None if f.dst.is_multicast() => w.rt.aps.keys().copied().collect(),
            None => return,
        };
        let data = [&[0, 32, 0, n as u8], &f.encode()[..]].concat();
        if let Some(ip) = &mut self.ip {
            for t in to {
                ip.capwap(ctx, t, CAPWAP_DATA, data.clone());
            }
        }
    }
}

impl Controller {
    /// Channel for a radio: the access points take turns, each avoiding
    /// those before it.
    fn plan(&self, ap: Ipv4Addr, radio: usize) -> u16 {
        let band = [Band::Ghz2, Band::Ghz5][radio];
        let mut chosen: Vec<(&Joined, u16)> = vec![];
        for (ip, a) in &self.rt.aps {
            let heard: Vec<(u16, f32)> = chosen.iter().filter_map(|(o, c)| {
                let level = |x: &Joined, y: &Joined| x.heard.iter().find(|h| h.0 == y.own[radio]).map(|h| h.1);
                level(a, o).or(level(o, a)).map(|s| (*c, s))
            }).collect();
            let c = quietest(band, &heard);
            if *ip == ap {
                return c;
            }
            chosen.push((a, c));
        }
        band.good()[0]
    }
}

impl Device {
    /// Stations on this port reach each other.
    pub(crate) fn stations_talk(&self, port: usize) -> bool {
        let ssids = self.ap.as_ref().map(|a| &a.ssids).or(self.wlc.as_ref().map(|w| &w.ssids));
        ssids.and_then(|s| s.iter().find(|s| s.port == port)).is_some_and(|s| !s.isolation)
    }
}

impl crate::network::Network {
    /// Who is at the other end of an antenna or of a wireless network.
    pub(crate) fn wireless_peers(&self, dev: u32, port: usize) -> Vec<(u32, usize)> {
        // (station, access point, its network)
        let joined = || {
            self.devices.values().filter_map(|d| {
                let s = d.sta.as_ref().filter(|_| d.wifi_connected())?;
                let ap = self.devices.values().find(|a| a.ap.as_ref().is_some_and(|x| x.find(a.id, s.rt.bssid).is_some()))?;
                let n = ap.ap.as_ref()?.find(ap.id, s.rt.bssid)?.1;
                let ssid = ap.ap.as_ref()?.ssids.get(n)?;
                let central = ap.ap.as_ref()?.controller.filter(|_| ssid.central);
                let home = match central {
                    None => (ap.id, ssid.port),
                    Some(c) => {
                        let w = self.devices.values().find(|w| w.wlc.is_some() && w.ip.as_ref().is_some_and(|ip| ip.is_my_ip(c)))?;
                        (w.id, w.wlc.as_ref()?.ssids.get(n)?.port)
                    }
                };
                Some(((d.id, s.port), home))
            })
        };
        if self.devices.get(&dev).is_some_and(|d| d.sta.is_some()) {
            joined().filter(|x| x.0 == (dev, port)).map(|x| x.1).collect()
        } else {
            joined().filter(|x| x.1 == (dev, port)).map(|x| x.0).collect()
        }
    }
}
