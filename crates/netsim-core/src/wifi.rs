//! Wireless LAN: access points, stations and the controller. The frames are
//! those of IEEE 802.11 (see `dot11`) and really are encrypted; how far they
//! reach depends on the distance between the devices and the walls.

use crate::addr::MacAddr;
use crate::crypt::{sha256, Cipher, Key};
use crate::device::{Ctx, Device, Port, PortKind};
use crate::dot11::*;
pub use crate::dot11::{WifiFrame, WifiKind};
use crate::dot11crypt::*;
use crate::eap::{self, Login, PeerStep};
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::*;
use crate::portal::{self, Portal, PortalMode};
use crate::radius::{Answer, Asker, Question, RadiusClient, RadiusTarget};
use crate::switch::PortMode;
use crate::{SimTime, MS, SEC};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

/// Tells the switches where a station is now (802.11F does it with LLC XID).
pub(crate) const ETHERTYPE_UPDATE: u16 = 0x88b6;
const UPDATE: [u8; 6] = [0, 1, 0xaf, 0x81, 1, 2];
/// Messages between access points (802.11r uses this one for its own).
pub(crate) const ETHERTYPE_AP: u16 = 0x890d;
/// How long a key from an earlier login is good for.
const LIFETIME: SimTime = 12 * 3600 * SEC;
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Material {
    Glass,
    /// Plasterboard on a frame.
    #[default]
    Board,
    Brick,
    Concrete,
    /// Lift shafts, fire doors, racks.
    Metal,
}

impl Material {
    pub const ALL: [Material; 5] = [Material::Glass, Material::Board, Material::Brick, Material::Concrete, Material::Metal];
    pub fn name(&self) -> &'static str {
        match self {
            Material::Glass => "ガラス",
            Material::Board => "石膏ボード",
            Material::Brick => "れんが",
            Material::Concrete => "コンクリート",
            Material::Metal => "金属",
        }
    }
    /// Loss in dB (rounded textbook values).
    pub fn loss(&self, band: Band) -> f32 {
        let (low, high) = match self {
            Material::Glass => (2.0, 4.0),
            Material::Board => (3.0, 4.0),
            Material::Brick => (6.0, 10.0),
            Material::Concrete => (12.0, 20.0),
            Material::Metal => (25.0, 30.0),
        };
        if band == Band::Ghz2 { low } else { high }
    }
}

/// A wall on the plan, seen from above.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Wall {
    pub a: [f32; 2],
    pub b: [f32; 2],
    #[serde(default)]
    pub material: Material,
}

impl Wall {
    /// Does the straight line from `p` to `q` go through it?
    pub fn between(&self, p: [f32; 2], q: [f32; 2]) -> bool {
        let side = |a: [f32; 2], b: [f32; 2], c: [f32; 2]| (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0]) > 0.0;
        side(self.a, self.b, p) != side(self.a, self.b, q) && side(p, q, self.a) != side(p, q, self.b)
    }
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
    /// Encrypted without a password (Enhanced Open).
    Owe,
    #[default]
    Wpa2,
    /// Both, for devices that do not know WPA3 yet.
    Wpa2Wpa3,
    Wpa3,
    /// Every user has a login of their own (802.1X).
    Wpa2Enterprise,
    Wpa3Enterprise,
}

impl Security {
    pub const ALL: [Security; 7] = [Security::Open, Security::Owe, Security::Wpa2, Security::Wpa2Wpa3, Security::Wpa3, Security::Wpa2Enterprise, Security::Wpa3Enterprise];
    pub fn name(&self) -> &'static str {
        match self {
            Security::Open => "なし (オープン)",
            Security::Owe => "OWE (パスワードなしで暗号化)",
            Security::Wpa2 => "WPA2-Personal",
            Security::Wpa2Wpa3 => "WPA2/WPA3-Personal (混在)",
            Security::Wpa3 => "WPA3-Personal (SAE)",
            Security::Wpa2Enterprise => "WPA2-Enterprise (802.1X)",
            Security::Wpa3Enterprise => "WPA3-Enterprise (802.1X)",
        }
    }
    /// One password for everybody.
    pub fn password(&self) -> bool {
        matches!(self, Security::Wpa2 | Security::Wpa2Wpa3 | Security::Wpa3)
    }
    pub fn enterprise(&self) -> bool {
        matches!(self, Security::Wpa2Enterprise | Security::Wpa3Enterprise)
    }

    /// What a station may choose from, the best first.
    pub(crate) fn akms(&self, ft: bool) -> Vec<Akm> {
        let (fast, plain): (&[Akm], &[Akm]) = match self {
            Security::Open => (&[], &[]),
            Security::Owe => (&[], &[Akm::Owe]),
            Security::Wpa2 => (&[Akm::FtPsk], &[Akm::Psk]),
            Security::Wpa2Wpa3 => (&[Akm::FtSae, Akm::FtPsk], &[Akm::Sae, Akm::Psk]),
            Security::Wpa3 => (&[Akm::FtSae], &[Akm::Sae]),
            Security::Wpa2Enterprise => (&[Akm::FtDot1x], &[Akm::Dot1x]),
            Security::Wpa3Enterprise => (&[Akm::FtDot1x], &[Akm::Dot1xSha256]),
        };
        if ft { [fast, plain].concat() } else { plain.to_vec() }
    }

    /// The element that announces it.
    pub(crate) fn rsn(&self, ft: bool) -> Option<Rsn> {
        let required = matches!(self, Security::Owe | Security::Wpa3 | Security::Wpa3Enterprise);
        (*self != Security::Open).then(|| Rsn { akms: self.akms(ft), pmf_capable: required || *self == Security::Wpa2Wpa3, pmf_required: required, pmkid: None })
    }
}

/// Who may connect, going by the address of the device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MacAuth {
    #[default]
    Off,
    List,
    Radius,
}

impl MacAuth {
    pub const ALL: [MacAuth; 3] = [MacAuth::Off, MacAuth::List, MacAuth::Radius];
    pub fn name(&self) -> &'static str {
        match self {
            MacAuth::Off => "しない",
            MacAuth::List => "ここに登録した端末だけ",
            MacAuth::Radius => "RADIUS サーバに問い合わせる",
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
    /// 802.11r: moving to another access point takes four frames.
    pub fast_roaming: bool,
    pub mac_auth: MacAuth,
    pub macs: Vec<MacAddr>,
    /// Web login for guests.
    #[serde(skip_serializing_if = "Portal::is_default")]
    pub portal: Portal,
    /// The virtual switch port.
    #[serde(skip)]
    #[doc(hidden)]
    pub port: usize,
}

impl Default for Ssid {
    fn default() -> Self {
        Ssid {
            name: "yy-wifi".into(), enabled: true, security: Security::Wpa2, passphrase: "password".into(), vlan: 1, isolation: false, hidden: false, central: false,
            fast_roaming: false, mac_auth: MacAuth::Off, macs: vec![], portal: Portal::default(), port: usize::MAX,
        }
    }
}

impl Ssid {
    fn beacon(&self, ssid: String, channel: u16) -> WifiKind {
        let ft = self.fast_roaming && !matches!(self.security, Security::Open | Security::Owe);
        WifiKind::Beacon { ssid, channel, security: self.security, mobility: ft.then(|| domain(&self.name)) }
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
    /// Servers that know the users; the second one is asked when the first
    /// does not answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub radius: Vec<RadiusTarget>,
    #[serde(skip)]
    pub rt: ApRuntime,
}

impl Default for AccessPoint {
    fn default() -> Self {
        let radio = |band| Radio { band, enabled: true, channel: 0, power_dbm: 17 };
        AccessPoint { ssids: vec![Ssid::default()], radios: [radio(Band::Ghz2), radio(Band::Ghz5)], controller: None, radius: vec![], rt: ApRuntime::default() }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ApRuntime {
    /// Channel in use per radio (0: still choosing).
    pub channel: [u16; 2],
    pub clients: BTreeMap<MacAddr, Client>,
    /// Group keys per radio, network and VLAN.
    group: HashMap<(usize, usize, u16), (Key, u64)>,
    seq: u16,
    /// Keys from earlier logins: (station, BSSID).
    cache: HashMap<(MacAddr, MacAddr), Cached>,
    /// 802.11r: stations that logged in here first.
    holders: HashMap<(MacAddr, Name), Held>,
    /// ... and keys other access points gave us, for one BSSID.
    pulled: HashMap<(MacAddr, Name, MacAddr), (FtKey, Option<u16>, String, Option<SimTime>)>,
    /// Waiting for such a key: BSSID, request, until when.
    transitions: HashMap<MacAddr, (MacAddr, Vec<u8>, SimTime)>,
    /// Stations of other access points: (network, when).
    elsewhere: HashMap<MacAddr, ([u8; 4], SimTime)>,
    pub(crate) radius: RadiusClient,
    pub(crate) portal: portal::PortalRuntime,
    /// Who has logged in on the web page: until when, name.
    pub guests: HashMap<(MacAddr, String), (SimTime, String)>,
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

/// First key of a fast transition, VLAN, user, end of the session.
type Held = (FtKey, Option<u16>, String, Option<SimTime>);

/// The result of a login, kept for the next time.
#[derive(Clone, Debug)]
struct Cached {
    pmk: Key,
    xx: Key,
    pmkid: Name,
    vlan: Option<u16>,
    user: String,
    until: SimTime,
}

#[derive(Clone, Debug, Default, PartialEq)]
enum Stage {
    #[default]
    Authenticated,
    /// SAE commit exchanged.
    Sae(SaeKeys),
    /// The RADIUS server is looking up the address.
    Mac,
    /// 802.1X: the station and the RADIUS server are talking.
    Dot1x,
    /// Fast transition: the first two messages are done.
    Ft { anonce: Key, snonce: Key, r0_holder: Vec<u8> },
    /// Waiting for message 2 or 4.
    Keys,
    Up,
}

/// An associated (or associating) station.
#[derive(Clone, Debug, Default)]
pub struct Client {
    pub ssid: usize,
    pub radio: usize,
    pub signal: f32,
    pub since: SimTime,
    pub rx: u64,
    pub tx: u64,
    pub akm: Akm,
    /// Name from 802.1X (or the address, from MAC authentication).
    pub user: String,
    /// VLAN the RADIUS server wants.
    pub vlan: Option<u16>,
    joined: SimTime,
    stage: Stage,
    pmf: bool,
    pmk: Key,
    /// Root of the fast transition keys.
    xx: Key,
    pmkid: Name,
    r1: FtKey,
    nonce: Key,
    ptk: Vec<u8>,
    replay: u64,
    sent: u64,
    seen: Window,
    last: SimTime,
    asked: SimTime,
    tries: u8,
    /// Last EAP packet sent, until it is answered.
    eap: Option<Vec<u8>>,
    ies: Vec<u8>,
    again: bool,
    mac_ok: bool,
    cached: bool,
    /// End of the session.
    until: Option<SimTime>,
}

impl Client {
    pub fn up(&self) -> bool {
        self.stage == Stage::Up
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub ssid: String,
    pub passphrase: String,
    /// For networks where every user has their own login.
    pub login: Login,
}

/// The wireless client of a laptop or phone.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Station {
    pub port: usize,
    pub enabled: bool,
    /// Knows WPA3 (older devices do not).
    #[serde(default = "yes")]
    pub wpa3: bool,
    /// Known networks, the preferred one first.
    pub profiles: Vec<Profile>,
    #[serde(skip)]
    pub rt: StationRuntime,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug)]
pub struct Seen {
    pub ssid: String,
    pub security: Security,
    pub mobility: Option<u16>,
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
    /// 802.1X
    Eap,
    Keys,
    Connected,
}

impl Phase {
    pub fn name(&self) -> &'static str {
        match self {
            Phase::Searching => "探索中",
            Phase::Authenticating => "認証中",
            Phase::Associating => "接続要求中",
            Phase::Eap => "ユーザー認証中 (802.1X)",
            Phase::Keys => "鍵交換中",
            Phase::Connected => "接続中",
        }
    }
}

/// Something that a copy of the device does not take along.
#[derive(Debug)]
struct Fresh<T>(Option<T>);

impl<T> Default for Fresh<T> {
    fn default() -> Self {
        Fresh(None)
    }
}

impl<T> Clone for Fresh<T> {
    fn clone(&self) -> Self {
        Fresh(None)
    }
}

/// What a station needs to change to another access point quickly.
#[derive(Clone, Debug)]
struct Transition {
    r0: FtKey,
    r1: FtKey,
    domain: u16,
    holder: Vec<u8>,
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
    /// Protected management frames.
    pmf: bool,
    pub akm: Akm,
    /// How long the last connection took.
    pub took: SimTime,
    /// Settings the connection was made with.
    profile: Profile,
    from: Option<MacAddr>,
    /// Without a complete login.
    pub quick: bool,
    sae: Option<Sae>,
    sae_keys: Option<SaeKeys>,
    peer: Fresh<eap::Peer>,
    /// Keys from earlier logins.
    kept: HashMap<MacAddr, (Akm, Cached)>,
    ft: Option<Transition>,
    pmk: Key,
    xx: Key,
    pmkid: Option<Name>,
    nonce: Key,
    ptk: Vec<u8>,
    gtk: Vec<u8>,
    sent: u64,
    seq: u16,
    replay: (Window, Window),
    /// An access point was asked whether we are still connected.
    query: Option<SimTime>,
    last_ssid: String,
}

impl StationRuntime {
    fn rsn(&self, pmkid: Option<Name>) -> Rsn {
        Rsn { akms: vec![self.akm], pmf_capable: self.pmf, pmf_required: false, pmkid }
    }
}

/// A frame to send over the air.
#[derive(Clone, Debug)]
pub struct Air {
    pub port: usize,
    pub channel: u16,
    pub power: f32,
    pub frame: EthernetFrame,
    /// How often it has collided.
    pub attempt: u8,
}

// ---------------------------------------------------------------------------
// keys
// ---------------------------------------------------------------------------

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

/// Encrypt the contents of a frame.
fn protect(mut w: WifiFrame, dst: MacAddr, src: MacAddr, tk: &[u8], plain: &[u8]) -> WifiFrame {
    if let WifiKind::Deauth { sealed, .. } = &mut w.kind {
        *sealed = vec![0]; // (the header says so)
    }
    let header = w.header(dst, src);
    match &mut w.kind {
        WifiKind::Deauth { number, sealed, .. } | WifiKind::SaQuery { number, sealed, .. } | WifiKind::Data { number, body: sealed, .. } => {
            *sealed = ccmp_seal(tk, &header, *number, plain);
        }
        _ => {}
    }
    w
}

/// Decrypt the contents of a frame.
fn disclose(w: &WifiFrame, dst: MacAddr, src: MacAddr, tk: &[u8]) -> Option<(u64, Vec<u8>)> {
    let (WifiKind::Deauth { number, sealed, .. } | WifiKind::SaQuery { number, sealed, .. } | WifiKind::Data { number, body: sealed, .. }) = &w.kind else { return None };
    Some((*number, ccmp_open(tk, &w.header(dst, src), *number, sealed)?))
}

/// Which packet numbers have been here: repeated frames may be late, but
/// nothing counts twice.
#[derive(Clone, Copy, Debug, Default)]
struct Window {
    last: u64,
    seen: u64,
}

impl Window {
    fn fresh(&mut self, n: u64) -> bool {
        if n > self.last {
            self.seen = self.seen.checked_shl((n - self.last) as u32).unwrap_or(0) | 1;
            self.last = n;
            return true;
        }
        let bit = 1u64.checked_shl((self.last - n) as u32).unwrap_or(0);
        let new = bit != 0 && n > 0 && self.seen & bit == 0;
        self.seen |= bit;
        new
    }
}

/// Put the integrity code into a handshake message.
fn sign(mut k: EapolKey, akm: Akm, kck: &[u8]) -> EapolKey {
    k.mic = [0; 16];
    k.mic = eapol_mic(akm, kck, &k.encode());
    k
}

fn signed(k: &EapolKey, akm: Akm, kck: &[u8]) -> bool {
    sign(k.clone(), akm, kck).mic == k.mic
}

/// All access points with a network of the same name form a mobility domain.
fn domain(ssid: &str) -> u16 {
    let h = sha256(&[b"mobility", ssid.as_bytes()]);
    u16::from_le_bytes([h[0], h[1]])
}

/// Goes along with the notice that a station has moved.
fn network_mark(ssid: &str) -> [u8; 4] {
    sha256(&[b"ssid", ssid.as_bytes()])[..4].try_into().unwrap()
}

/// Channel with the least noise from the neighbours.
pub(crate) fn quietest(band: Band, heard: &[(u16, f32)]) -> u16 {
    let noise = |c: u16| heard.iter().filter(|(x, _)| overlap(*x, c)).map(|(_, s)| f64::from(s + 100.0).max(0.0)).sum::<f64>();
    *band.good().iter().min_by(|a, b| noise(**a).total_cmp(&noise(**b)).then(a.cmp(b))).unwrap()
}

// ---------------------------------------------------------------------------
// access point
// ---------------------------------------------------------------------------

/// What access points tell each other on the wire (encrypted).
#[derive(Serialize, Deserialize)]
enum Between {
    /// "You know this station: give me its key for my BSSID" (802.11r).
    Pull { sta: MacAddr, name: Name, bssid: MacAddr },
    Push { sta: MacAddr, name: Name, bssid: MacAddr, r1: Key, r1_name: Name, vlan: Option<u16>, user: String, until: Option<SimTime> },
    /// Somebody has logged in on the web page.
    Portal { sta: MacAddr, user: String, until: SimTime },
}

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
    /// Key for messages between the access points with this network.
    fn between(&self, n: usize) -> Key {
        let s = &self.ssids[n];
        sha256(&[b"between access points", s.name.as_bytes(), s.passphrase.as_bytes(), self.radius.first().map_or(b"", |r| r.secret.as_bytes())])
    }
    /// VLAN of a station.
    fn vlan_of(&self, c: &Client) -> u16 {
        c.vlan.unwrap_or_else(|| self.ssids.get(c.ssid).map_or(1, |s| s.vlan))
    }
    /// May a station use the network, web login included?
    pub fn allowed(&self, sta: MacAddr) -> bool {
        let Some(s) = self.rt.clients.get(&sta).and_then(|c| self.ssids.get(c.ssid)) else { return false };
        !s.portal.enabled || self.rt.guests.contains_key(&(sta, s.name.clone()))
    }
}

impl Device {
    /// Give every network its port on the switch.
    fn sync_ssids(&mut self) {
        let (Some(sw), Some(ip)) = (&mut self.switch, &self.ip) else { return };
        let managed = self.ap.as_ref().is_some_and(|a| a.controller.is_some());
        // VLANs that the RADIUS server has put stations into
        let extra: Vec<(usize, u16)> = match (&self.ap, &self.wlc) {
            (Some(a), _) => a.rt.clients.values().filter_map(|c| Some((c.ssid, c.vlan?))).collect(),
            (_, Some(w)) => w.rt.vlans.iter().copied().collect(),
            _ => return,
        };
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
                    self.ports.push(Port { name: String::new(), mac: MacAddr::generate(self.id, i as u32 + 1), enabled: true, kind: PortKind::Virtual, fault: None, count: Default::default(), link: None });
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
            let mut allowed: Vec<u16> = extra.iter().filter(|x| x.0 == n && x.1 != s.vlan).map(|x| x.1).collect();
            let mode = if allowed.is_empty() {
                PortMode::Access { vlan: s.vlan }
            } else {
                allowed.push(s.vlan);
                allowed.sort_unstable();
                allowed.dedup();
                PortMode::Trunk { native: s.vlan, allowed }
            };
            if sw.modes[s.port] != mode {
                sw.mac_table.retain(|(v, _), e| e.port != s.port || mode.carries(*v));
                sw.modes[s.port] = mode;
            }
        }
        for i in 0..self.ports.len() {
            if ours(&self.ports[i], i) && !ssids.iter().any(|s| s.port == i) {
                self.ports[i].enabled = false;
            }
        }
    }

    fn air(&mut self, ctx: &mut Ctx, radio: usize, dst: MacAddr, src: MacAddr, kind: WifiKind) {
        self.air_frame(ctx, radio, dst, WifiFrame::new(src, kind));
    }

    fn air_frame(&mut self, ctx: &mut Ctx, radio: usize, dst: MacAddr, mut w: WifiFrame) {
        let Some(ap) = &mut self.ap else { return };
        ap.rt.seq = (ap.rt.seq + 1) & 0xfff;
        (w.seq, w.signal) = (ap.rt.seq, 0.0);
        let frame = EthernetFrame { dst, src: w.bssid, vlan: None, payload: EtherPayload::Wifi(Box::new(w)) };
        ctx.air.push(Air { port: 0, channel: ap.rt.channel[radio], power: f32::from(ap.radios[radio].power_dbm), frame, attempt: 0 });
    }

    /// A station is gone. Tells the RADIUS server.
    fn forget(&mut self, ctx: &mut Ctx, sta: MacAddr) -> Option<Client> {
        let c = self.ap.as_mut()?.rt.clients.remove(&sta)?;
        if c.up() && !c.user.is_empty() {
            self.ask_radius(ctx, sta, &c, Question::Stop(((ctx.now - c.since) / SEC) as u32, c.rx, c.tx));
        }
        Some(c)
    }

    /// Forget a station, and tell it why.
    fn kick(&mut self, ctx: &mut Ctx, sta: MacAddr, reason: &str) {
        let Some(mut c) = self.forget(ctx, sta) else { return };
        ctx.log(Layer::L2, format!("無線: 端末 {sta} を切断: {reason}"));
        let bssid = self.ap.as_ref().unwrap().bssid(self.id, c.radio, c.ssid);
        c.sent += 1;
        let w = WifiFrame::new(bssid, WifiKind::Deauth { reason: reason.into(), number: c.sent, sealed: vec![] });
        let w = if c.pmf && c.up() { protect(w, sta, bssid, &c.ptk[32..48], &[1, 0]) } else { w };
        self.air_frame(ctx, c.radio, sta, w);
    }

    fn ask_radius(&mut self, ctx: &mut Ctx, sta: MacAddr, c: &Client, q: Question) {
        let (id, name) = (self.id, self.name.clone());
        let (Some(ap), Some(ip)) = (&mut self.ap, &mut self.ip) else { return };
        let Some(s) = ap.ssids.get(c.ssid).filter(|_| !ap.radius.is_empty()).cloned() else { return };
        let who = Asker { nas: &name, bssid: ap.bssid(id, c.radio, c.ssid), ssid: &s.name, sta, user: &c.user, session: format!("{id:x}-{}-{:x}", sta.to_string().replace(':', ""), c.joined) };
        let servers = ap.radius.clone();
        ap.rt.radius.ask(ip, ctx, &servers, &who, q);
    }

    fn ap_tick(&mut self, ctx: &mut Ctx) {
        self.sync_ssids();
        let now = ctx.now;
        let Some(ap) = &mut self.ap else { return };
        let started = *ap.rt.started.get_or_insert(now);
        ap.rt.neighbours.retain(|_, n| now - n.2 < 5 * SEC);
        ap.rt.elsewhere.retain(|_, x| now - x.1 < 300 * SEC);
        ap.rt.guests.retain(|_, g| now < g.0);
        ap.rt.cache.retain(|_, c| now < c.until);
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
            ap.rt.cache.clear();
            ap.rt.next_beacon = now;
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
            let patience = if matches!(c.stage, Stage::Dot1x | Stage::Mac) { 12 * SEC } else { 2 * SEC };
            if !on(ap, c) {
                Some((*m, "このネットワークは停止した"))
            } else if c.stage != Stage::Up && now - c.last > patience {
                Some((*m, "認証が時間切れ"))
            } else if now - c.last > 15 * SEC {
                Some((*m, "電波が届かなくなった"))
            } else if c.up() && c.until.is_some_and(|t| now >= t) {
                Some((*m, "利用時間が終わった (もう一度認証が必要)"))
            } else {
                None
            }
        }).collect();
        for (m, why) in gone {
            self.ap.as_mut().unwrap().rt.cache.retain(|k, _| k.0 != m);
            self.kick(ctx, m, why);
        }
        if now >= self.ap.as_ref().unwrap().rt.next_beacon {
            let ap = self.ap.as_mut().unwrap();
            ap.rt.next_beacon = now + BEACON;
            let mut all = vec![];
            for r in (0..2).filter(|r| ap.rt.channel[*r] != 0) {
                for (i, s) in ap.ssids.iter().enumerate().filter(|(_, s)| s.enabled) {
                    let ssid = if s.hidden { String::new() } else { s.name.clone() };
                    all.push((r, ap.bssid(self.id, r, i), s.beacon(ssid, ap.rt.channel[r])));
                }
            }
            for (r, bssid, kind) in all {
                self.air(ctx, r, MacAddr::BROADCAST, bssid, kind);
            }
        }
        // repeat messages that got lost
        let again: Vec<MacAddr> = self.ap.as_ref().unwrap().rt.clients.iter().filter(|(_, c)| {
            c.stage == Stage::Keys && now - c.asked >= ANSWER || c.stage == Stage::Dot1x && c.eap.is_some() && now - c.asked >= 3 * ANSWER
        }).map(|x| *x.0).collect();
        for m in again {
            let c = self.ap.as_mut().unwrap().rt.clients.get_mut(&m).unwrap();
            c.tries += 1;
            c.asked = now;
            if c.tries > 4 {
                self.kick(ctx, m, "端末が応答しない");
            } else if c.stage == Stage::Keys {
                self.send_key(ctx, m, 1);
            } else if let Some(p) = c.eap.clone() {
                self.send_eap(ctx, m, p);
            }
        }
        // the others have to know whom they must not let through
        let ap = self.ap.as_ref().unwrap();
        let here: Vec<(MacAddr, Ssid, u16)> = ap.rt.clients.iter().filter(|(_, c)| c.up() && (now / (10 * MS)).wrapping_sub(c.since / (10 * MS)) % 1000 == 999).map(|(m, c)| (*m, ap.ssids[c.ssid].clone(), ap.vlan_of(c))).filter(|x| x.1.isolation && !x.1.central).collect();
        for (m, s, vlan) in here {
            self.announce(ctx, m, &s, vlan, false, true);
        }
        // transitions whose old access point does not answer
        let late: Vec<MacAddr> = self.ap.as_ref().unwrap().rt.transitions.iter().filter(|(_, t)| now >= t.2).map(|x| *x.0).collect();
        for m in late {
            let (bssid, _, _) = self.ap.as_mut().unwrap().rt.transitions.remove(&m).unwrap();
            let Some((r, _)) = self.ap.as_ref().unwrap().find(self.id, bssid) else { continue };
            ctx.log(Layer::L2, format!("無線: {m} の前の AP から鍵をもらえない → 最初から認証"));
            self.air(ctx, r, m, bssid, WifiKind::Auth { algorithm: 2, seq: 2, status: BAD_PMKID, data: vec![] });
        }
        let ap = self.ap.as_mut().unwrap();
        let (managed, servers) = (ap.controller.is_some(), ap.radius.clone());
        let out = ap.rt.portal.tick(now);
        self.portal_out(ctx, out, None);
        if let Some(ip) = &mut self.ip {
            if managed || !servers.is_empty() {
                ip.dhcp_ensure(ctx);
            }
            let lost = self.ap.as_mut().unwrap().rt.radius.tick(ip, ctx, &servers);
            for (sta, q, a) in lost {
                self.radius_says(ctx, sta, q, a);
            }
        }
        self.join_controller(ctx);
    }

    fn send_eap(&mut self, ctx: &mut Ctx, sta: MacAddr, p: Vec<u8>) {
        let id = self.id;
        let Some(ap) = &mut self.ap else { return };
        let Some(c) = ap.rt.clients.get_mut(&sta) else { return };
        (c.asked, c.eap) = (ctx.now, Some(p.clone()));
        let (r, n) = (c.radio, c.ssid);
        let bssid = ap.bssid(id, r, n);
        self.air(ctx, r, sta, bssid, WifiKind::Eapol(eapol(0, &p)));
    }

    /// The pairwise master key is known: make the others from it.
    fn begin_keys(&mut self, ctx: &mut Ctx, sta: MacAddr) {
        let id = self.id;
        let (Some(ap), Some(ip)) = (&mut self.ap, &mut self.ip) else { return };
        let fresh = ip.fresh_key();
        let Some(c) = ap.rt.clients.get(&sta) else { return };
        let (r, n) = (c.radio, c.ssid);
        let (bssid, name) = (ap.bssid(id, r, n), ap.ssids[n].name.clone());
        let holder = self_holder(id);
        let c = ap.rt.clients.get_mut(&sta).unwrap();
        (c.stage, c.nonce, c.tries, c.eap, c.last) = (Stage::Keys, fresh, 0, None, ctx.now);
        if c.akm.ft() {
            let r0 = FtKey::r0(&c.xx, &name, domain(&name), &holder, sta);
            c.r1 = r0.r1(bssid, sta);
            ap.rt.holders.insert((sta, r0.name), (r0, c.vlan, c.user.clone(), c.until));
        } else if c.akm.dot1x() {
            let pmkid = pmkid(c.akm, &c.pmk, bssid, sta);
            ap.rt.cache.insert((sta, bssid), Cached { pmk: c.pmk, xx: c.xx, pmkid, vlan: c.vlan, user: c.user.clone(), until: c.until.unwrap_or(ctx.now + LIFETIME) });
        }
        self.send_key(ctx, sta, 1);
    }

    fn send_key(&mut self, ctx: &mut Ctx, sta: MacAddr, message: u8) {
        let fresh = self.ip.as_mut().map_or([0; 32], |ip| ip.fresh_key());
        let id = self.id;
        let ap = self.ap.as_mut().unwrap();
        let Some(c) = ap.rt.clients.get_mut(&sta) else { return };
        c.replay += 1;
        c.asked = ctx.now;
        let c = c.clone();
        let (bssid, vlan) = (ap.bssid(id, c.radio, c.ssid), ap.vlan_of(&c));
        let net = &ap.ssids[c.ssid];
        let mut k = EapolKey { message, version: c.akm.version() as u8, replay: c.replay, nonce: c.nonce, mic: [0; 16], data: vec![] };
        if message == 1 {
            if c.akm.sae() && !c.akm.ft() {
                k.data = pmkid_kde(&c.pmkid);
            }
        } else {
            let mut rsn = net.security.rsn(net.fast_roaming).unwrap_or_default();
            let (gtk, _) = ap.rt.group.entry((c.radio, c.ssid, vlan)).or_insert((fresh, 0));
            let mut d = vec![];
            if c.akm.ft() {
                rsn.pmkid = Some(c.r1.name);
            }
            d.extend(rsn.encode());
            d.extend(gtk_kde(gtk));
            if c.akm.ft() {
                d.extend(mobility_ie(domain(&net.name)));
                d.extend(Fte { r1_holder: Some(bssid), r0_holder: self_holder(id), ..Default::default() }.encode());
            }
            k.data = wrap(&c.ptk[16..32], &d);
            k = sign(k, c.akm, &c.ptk[..16]);
        }
        self.air(ctx, c.radio, sta, bssid, WifiKind::Key(k));
    }

    /// The station may use the network now.
    fn client_up(&mut self, ctx: &mut Ctx, sta: MacAddr) {
        let ap = self.ap.as_mut().unwrap();
        let c = ap.rt.clients.get_mut(&sta).unwrap();
        (c.stage, c.since, c.last, c.eap) = (Stage::Up, ctx.now, ctx.now, None);
        let c = c.clone();
        let Some(s) = ap.ssids.get(c.ssid).cloned() else { return };
        let (central, vlan) = (s.central && ap.controller.is_some(), ap.vlan_of(&c));
        ap.rt.elsewhere.remove(&sta);
        let who = if c.user.is_empty() { String::new() } else { format!(" ユーザー {}", c.user) };
        let into = if vlan == s.vlan { String::new() } else { format!(" → VLAN {vlan}") };
        ctx.log(Layer::L2, format!("無線: 端末 {sta} が {} に接続 ({:.0} dBm, {}){who}{into}", s.name, c.signal, c.akm.name()));
        self.sync_ssids();
        if !c.user.is_empty() {
            self.ask_radius(ctx, sta, &c, Question::Start);
        }
        // the switches must look for it here from now on
        self.announce(ctx, sta, &s, vlan, central, false);
    }

    /// Tell the wired side that a station is here (`again`: still).
    fn announce(&mut self, ctx: &mut Ctx, sta: MacAddr, s: &Ssid, vlan: u16, central: bool, again: bool) {
        let data = [&UPDATE[..], &network_mark(&s.name), &[again as u8]].concat();
        let f = EthernetFrame { dst: MacAddr::BROADCAST, src: sta, vlan: (vlan != s.vlan).then_some(vlan), payload: EtherPayload::Raw { ethertype: ETHERTYPE_UPDATE, data } };
        self.station_frame(ctx, s.port, central, f);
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
        let Some(ap) = &self.ap else { return };
        let Some(n) = ap.ssids.iter().position(|s| s.port == port) else { return };
        if matches!(&f.payload, EtherPayload::Bpdu(_) | EtherPayload::Raw { ethertype: ETHERTYPE_UPDATE, .. }) {
            return;
        }
        // another station of this network, on another access point
        if ap.ssids[n].isolation && ap.rt.elsewhere.get(&f.src).is_some_and(|x| x.0 == network_mark(&ap.ssids[n].name)) {
            return ctx.log(Layer::L2, "無線: 別の AP の端末からの通信も禁止 (アイソレーション) → 破棄");
        }
        if !f.dst.is_multicast() && !ap.allowed(f.dst) && !portal::always(f) {
            return;
        }
        self.send_to_stations(ctx, n, f);
    }

    fn send_to_stations(&mut self, ctx: &mut Ctx, n: usize, f: &EthernetFrame) {
        let id = self.id;
        let Some(ap) = &mut self.ap else { return };
        let open = ap.ssids[n].security == Security::Open;
        let vlan = f.vlan.unwrap_or(ap.ssids[n].vlan);
        let plain = to_body(f);
        let mut out = vec![];
        if f.dst.is_multicast() {
            for r in 0..2 {
                let bssid = ap.bssid(id, r, n);
                if ap.rt.channel[r] == 0 || !ap.rt.clients.values().any(|c| c.radio == r && c.ssid == n && c.up() && ap.vlan_of(c) == vlan) {
                    continue;
                }
                let (key, number) = match ap.rt.group.get_mut(&(r, n, vlan)) {
                    Some((k, sent)) if !open => {
                        *sent += 1;
                        (*k, *sent)
                    }
                    _ => ([0; 32], 0),
                };
                out.push((r, key, WifiFrame::new(bssid, WifiKind::Data { number, sealed: !open, group: true, peer: f.src, body: vec![] })));
            }
        } else if ap.rt.clients.get(&f.dst).is_some_and(|c| c.ssid == n && c.up() && ap.vlan_of(c) == vlan) {
            let c = ap.rt.clients.get_mut(&f.dst).unwrap();
            c.sent += 1;
            c.tx += plain.len() as u64;
            let (r, number, mut key) = (c.radio, c.sent, [0; 32]);
            key[..16].copy_from_slice(&c.ptk[32..48]);
            out.push((r, key, WifiFrame::new(ap.bssid(id, r, n), WifiKind::Data { number, sealed: !open, group: false, peer: f.src, body: vec![] })));
        }
        for (r, key, mut w) in out {
            if open {
                if let WifiKind::Data { body, .. } = &mut w.kind {
                    body.clone_from(&plain);
                }
            } else {
                let from = w.bssid;
                w = protect(w, f.dst, from, &key[..16], &plain);
            }
            self.air_frame(ctx, r, f.dst, w);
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
        let bssid = w.bssid;
        let now = ctx.now;
        let new = |stage| Client { ssid: n, radio: r, signal: w.signal, since: now, joined: now, last: now, stage, ptk: vec![0; 48], ..Default::default() };
        let sae = net.security.akms(net.fast_roaming).iter().any(|a| a.sae());
        match &w.kind {
            WifiKind::Auth { algorithm: 3, seq: 1, data, .. } if sae => {
                let ip = self.ip.as_mut().unwrap();
                let mine = Sae::new(&net.passphrase, bssid, sta, &ip.fresh_key(), &ip.fresh_key());
                let Some(keys) = mine.keys(data) else { return };
                self.forget(ctx, sta);
                self.ap.as_mut().unwrap().rt.clients.insert(sta, new(Stage::Sae(keys)));
                self.air(ctx, r, sta, bssid, WifiKind::Auth { algorithm: 3, seq: 1, status: 0, data: mine.commit });
            }
            WifiKind::Auth { algorithm: 3, seq: 2, data, .. } => {
                let Some(c) = ap.rt.clients.get_mut(&sta) else { return };
                let Stage::Sae(keys) = c.stage.clone() else { return };
                let ok = keys.check(data);
                if ok {
                    (c.pmk, c.xx, c.pmkid, c.stage) = (keys.pmk, keys.pmk, keys.pmkid, Stage::Authenticated);
                    ap.rt.cache.insert((sta, bssid), Cached { pmk: keys.pmk, xx: keys.pmk, pmkid: keys.pmkid, vlan: None, user: String::new(), until: ctx.now + LIFETIME });
                } else {
                    ap.rt.clients.remove(&sta);
                    ctx.log(Layer::L2, format!("無線: {sta} の SAE 認証に失敗 (パスワードが違う)"));
                }
                self.air(ctx, r, sta, bssid, WifiKind::Auth { algorithm: 3, seq: 2, status: if ok { 0 } else { CHALLENGE_FAILURE }, data: keys.confirm() });
            }
            WifiKind::Auth { algorithm: 2, seq: 1, data, .. } => self.transition(ctx, sta, bssid, data.clone()),
            WifiKind::Auth { algorithm, seq: 1, .. } => {
                // (a station with a key from before does not repeat SAE)
                let ok = *algorithm == 0 && (!net.security.akms(false).iter().all(|a| a.sae()) || net.security == Security::Open || ap.rt.cache.contains_key(&(sta, bssid)));
                if ok {
                    self.forget(ctx, sta);
                    self.ap.as_mut().unwrap().rt.clients.insert(sta, new(Stage::Authenticated));
                }
                self.air(ctx, r, sta, bssid, WifiKind::Auth { algorithm: *algorithm, seq: 2, status: if ok { 0 } else { BAD_ALGORITHM }, data: vec![] });
            }
            WifiKind::Probe { ssid } if *ssid == net.name => {
                let kind = net.beacon(ssid.clone(), ap.rt.channel[r]);
                self.air(ctx, r, sta, bssid, kind);
            }
            WifiKind::AssocRequest { ssid, ies, .. } => {
                let Some(c) = ap.rt.clients.get_mut(&sta).filter(|c| c.ssid == n && c.radio == r && *ssid == net.name) else {
                    return self.air(ctx, r, sta, bssid, WifiKind::AssocResponse { status: REFUSED, again: false, ies: vec![] });
                };
                c.again = matches!(w.kind, WifiKind::AssocRequest { from: Some(_), .. });
                match &c.stage {
                    Stage::Ft { .. } => return self.transition_end(ctx, sta, ies),
                    Stage::Authenticated | Stage::Keys | Stage::Dot1x => {}
                    _ => return,
                }
                c.ies.clone_from(ies);
                let refused = match net.mac_auth {
                    MacAuth::List if !net.macs.contains(&sta) => true,
                    MacAuth::Radius if !c.mac_ok => {
                        c.stage = Stage::Mac;
                        let c = c.clone();
                        ctx.log(Layer::L2, format!("無線: {sta} の MAC アドレスを RADIUS サーバに問い合わせる"));
                        if ap.radius.is_empty() {
                            true
                        } else {
                            return self.ask_radius(ctx, sta, &c, Question::Mac);
                        }
                    }
                    _ => false,
                };
                if refused {
                    return self.refuse(ctx, sta, REFUSED, "MAC アドレスが登録されていない");
                }
                self.associate(ctx, sta);
            }
            WifiKind::Eapol(b) => {
                let Some(c) = ap.rt.clients.get_mut(&sta).filter(|c| c.stage == Stage::Dot1x) else { return };
                let Some(p) = eap_of(b) else { return self.send_eap(ctx, sta, eap::identity_request(1)) };
                // not an answer to what was asked last: a repetition
                if c.eap.as_ref().is_none_or(|e| e.get(1) != p.get(1)) {
                    return;
                }
                if let Some(name) = eap::identity(p) {
                    c.user = name;
                }
                (c.eap, c.tries) = (None, 0);
                let c = c.clone();
                self.ask_radius(ctx, sta, &c, Question::Eap(p.to_vec()));
            }
            WifiKind::Key(k) => self.key_answer(ctx, sta, bssid, k),
            WifiKind::Deauth { sealed, .. } => {
                let Some(c) = ap.rt.clients.get(&sta).filter(|c| (c.radio, c.ssid) == (r, n)) else { return };
                // (protected: nobody else can end the connection)
                if c.pmf && c.up() && (sealed.is_empty() || disclose(&w, bssid, sta, &c.ptk[32..48]).is_none()) {
                    return ctx.log(Layer::L2, format!("無線: 保護されていない切断要求 ({sta}) → 無視 (PMF)"));
                }
                self.forget(ctx, sta);
                ctx.log(Layer::L2, format!("無線: 端末 {sta} が離れた"));
            }
            WifiKind::SaQuery { response: false, .. } => {
                let Some(c) = ap.rt.clients.get_mut(&sta).filter(|c| c.up()) else { return };
                let Some((_, body)) = disclose(&w, bssid, sta, &c.ptk[32..48]) else { return };
                c.sent += 1;
                let q = WifiFrame::new(bssid, WifiKind::SaQuery { response: true, number: c.sent, sealed: vec![] });
                let q = protect(q, sta, bssid, &c.ptk[32..48], &[&[8, 1], body.get(2..4).unwrap_or(&[0, 0])].concat());
                self.air_frame(ctx, r, sta, q);
            }
            WifiKind::Null if ap.rt.clients.get(&sta).is_some_and(|c| c.up() && (c.radio, c.ssid) == (r, n)) => {}
            WifiKind::Null | WifiKind::Data { .. } => {
                let Some(c) = ap.rt.clients.get_mut(&sta).filter(|c| c.up() && (c.radio, c.ssid) == (r, n)) else {
                    // it believes it is connected: make it start again
                    return self.air(ctx, r, sta, bssid, WifiKind::Deauth { reason: "接続していない端末".into(), number: 0, sealed: vec![] });
                };
                let WifiKind::Data { sealed, body, peer, .. } = &w.kind else { return };
                let plain = if *sealed {
                    disclose(&w, bssid, sta, &c.ptk[32..48]).filter(|x| c.seen.fresh(x.0)).map(|x| x.1)
                } else {
                    (net.security == Security::Open).then(|| body.clone())
                };
                let Some(mut f) = plain.as_ref().and_then(|p| from_body(*peer, sta, p)) else {
                    return ctx.log(Layer::L2, format!("無線: {sta} からのデータを復号できない → 破棄"));
                };
                c.rx += plain.map_or(0, |p| p.len() as u64);
                let c = c.clone();
                let vlan = ap.vlan_of(&c);
                f.vlan = (vlan != net.vlan).then_some(vlan);
                if net.portal.enabled && self.portal_in(ctx, n, sta, &f) {
                    return;
                }
                let ap = self.ap.as_ref().unwrap();
                let peer = ap.rt.clients.get(&f.dst).is_some_and(|c| c.ssid == n && c.up() && ap.vlan_of(c) == vlan);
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

    fn refuse(&mut self, ctx: &mut Ctx, sta: MacAddr, status: u16, why: &str) {
        let Some(c) = self.forget(ctx, sta) else { return };
        ctx.log(Layer::L2, format!("無線: {sta} の接続を拒否: {why}"));
        let bssid = self.ap.as_ref().unwrap().bssid(self.id, c.radio, c.ssid);
        self.air(ctx, c.radio, sta, bssid, WifiKind::AssocResponse { status, again: c.again, ies: vec![] });
    }

    /// The station wants in, and its address is in order: what now?
    fn associate(&mut self, ctx: &mut Ctx, sta: MacAddr) {
        let id = self.id;
        let Some(ap) = &mut self.ap else { return };
        let Some(c) = ap.rt.clients.get_mut(&sta) else { return };
        let (r, n) = (c.radio, c.ssid);
        let net = ap.ssids[n].clone();
        let bssid = MacAddr::generate(id, 0x8000 + r as u32 * 64 + n as u32);
        let offered = net.security.akms(net.fast_roaming);
        let mut ies = vec![];
        if net.security != Security::Open {
            let Some((rsn, akm)) = Rsn::find(&c.ies).and_then(|x| Some((x.clone(), *x.akms.first()?))).filter(|(_, a)| offered.contains(a)) else {
                return self.refuse(ctx, sta, BAD_AKM, "この SSID で使えない認証方式");
            };
            if net.security.rsn(false).is_some_and(|s| s.pmf_required) && !rsn.pmf_capable {
                return self.refuse(ctx, sta, NEEDS_PMF, "管理フレームの保護 (PMF) に対応していない");
            }
            (c.akm, c.pmf) = (akm, rsn.pmf_capable && net.security.rsn(false).is_some_and(|s| s.pmf_capable));
            let kept = ap.rt.cache.get(&(sta, bssid)).filter(|k| rsn.pmkid == Some(k.pmkid)).cloned();
            match akm {
                Akm::Psk | Akm::FtPsk => {
                    c.pmk = psk(ctx, &net.name, &net.passphrase);
                    c.xx = c.pmk;
                }
                Akm::Owe => {
                    let private = self.ip.as_mut().unwrap().fresh_key();
                    let public = owe_public(&private);
                    let Some((k, name)) = dh_public(&c.ies).and_then(|p| owe_keys(&private, p, p, &public)) else {
                        return self.refuse(ctx, sta, REFUSED, "Diffie-Hellman の値がない");
                    };
                    (c.pmk, c.xx, c.pmkid) = (k, k, name);
                    ies.extend(Rsn { akms: vec![Akm::Owe], pmf_capable: true, pmf_required: true, pmkid: None }.encode());
                    ies.extend(dh_ie(&public));
                }
                _ => {
                    if let Some(k) = kept {
                        ctx.log(Layer::L2, format!("無線: {sta} は前に認証済み (PMKSA キャッシュ) → 認証を省略"));
                        (c.pmk, c.xx, c.pmkid, c.vlan, c.user, c.cached) = (k.pmk, k.xx, k.pmkid, k.vlan, k.user, true);
                    } else if akm.sae() && c.pmk == [0; 32] {
                        return self.refuse(ctx, sta, BAD_PMKID, "SAE 認証をしていない");
                    }
                }
            }
            if akm.ft() {
                ies.extend(mobility_ie(domain(&net.name)));
                ies.extend(Fte { r1_holder: Some(bssid), r0_holder: self_holder(id), ..Default::default() }.encode());
            }
        }
        let c = self.ap.as_mut().unwrap().rt.clients.get_mut(&sta).unwrap();
        let (akm, cached, again) = (c.akm, c.cached, c.again);
        if akm.dot1x() && !cached {
            (c.stage, c.tries) = (Stage::Dot1x, 0);
        }
        self.air(ctx, r, sta, bssid, WifiKind::AssocResponse { status: 0, again, ies });
        if net.security == Security::Open {
            self.client_up(ctx, sta);
        } else if akm.dot1x() && !cached {
            self.send_eap(ctx, sta, eap::identity_request(1));
        } else {
            self.begin_keys(ctx, sta);
        }
    }

    fn key_answer(&mut self, ctx: &mut Ctx, sta: MacAddr, bssid: MacAddr, k: &EapolKey) {
        let ap = self.ap.as_mut().unwrap();
        let Some(c) = ap.rt.clients.get_mut(&sta).filter(|c| c.stage == Stage::Keys && c.replay == k.replay) else { return };
        match k.message {
            2 => {
                let keys = if c.akm.ft() { c.r1.ptk(bssid, sta, &c.nonce, &k.nonce) } else { ptk(c.akm, &c.pmk, bssid, sta, &c.nonce, &k.nonce) };
                if !signed(k, c.akm, &keys[..16]) {
                    return self.kick(ctx, sta, "パスワードが違う (4ウェイハンドシェイクの MIC が合わない)");
                }
                if Rsn::find(&k.data).map(|r| r.akms) != Some(vec![c.akm]) {
                    return self.kick(ctx, sta, "接続要求と違う認証方式 (改ざんの可能性)");
                }
                c.ptk = keys;
                self.send_key(ctx, sta, 3);
            }
            4 if signed(k, c.akm, &c.ptk[..16]) => self.client_up(ctx, sta),
            _ => {}
        }
    }

    /// The RADIUS server has answered (or has not).
    fn radius_says(&mut self, ctx: &mut Ctx, sta: MacAddr, q: Question, a: Answer) {
        let now = ctx.now;
        let Some(ap) = &mut self.ap else { return };
        match (q, a) {
            (Question::Eap(_), a) => {
                let Some(c) = ap.rt.clients.get_mut(&sta).filter(|c| c.stage == Stage::Dot1x) else { return };
                match a {
                    Answer::Challenge(p) => self.send_eap(ctx, sta, p),
                    Answer::Accept { eap, msk: Some(msk), vlan, user, secs } => {
                        c.pmk.copy_from_slice(&msk[..32]);
                        c.xx.copy_from_slice(&msk[32..]);
                        // (an address may already have brought a VLAN)
                        (c.vlan, c.user, c.until) = (vlan.or(c.vlan), user, (secs > 0).then(|| now + SimTime::from(secs) * SEC));
                        self.send_eap(ctx, sta, eap.unwrap_or_default());
                        self.begin_keys(ctx, sta);
                    }
                    Answer::Reject(e) => {
                        self.send_eap(ctx, sta, e.unwrap_or_else(|| eap::failure(0)));
                        self.kick(ctx, sta, "RADIUS サーバが認証を拒否した");
                    }
                    _ => self.kick(ctx, sta, "RADIUS サーバが応答しない"),
                }
            }
            (Question::Mac, a) => {
                let Some(c) = ap.rt.clients.get_mut(&sta).filter(|c| c.stage == Stage::Mac) else { return };
                match a {
                    Answer::Accept { vlan, user, .. } => {
                        (c.stage, c.mac_ok, c.vlan, c.user, c.last) = (Stage::Authenticated, true, vlan, user, now);
                        self.associate(ctx, sta);
                    }
                    Answer::Silence => self.refuse(ctx, sta, REFUSED, "RADIUS サーバが応答しない"),
                    _ => self.refuse(ctx, sta, REFUSED, "MAC アドレスが登録されていない"),
                }
            }
            (Question::Password(user, _), a) => self.guest_answer(ctx, sta, user, matches!(a, Answer::Accept { .. })),
            _ => {}
        }
    }

    // --- web login ------------------------------------------------------------

    /// A frame of a station in a network with web login. True: dealt with.
    fn portal_in(&mut self, ctx: &mut Ctx, n: usize, sta: MacAddr, f: &EthernetFrame) -> bool {
        let (Some(ap), Some(ip)) = (&mut self.ap, &mut self.ip) else { return false };
        let ok = ap.allowed(sta);
        if !ap.rt.portal.mine(sta, f, ok) {
            if !ok && !portal::always(f) {
                ctx.log(Layer::App, format!("無線: {sta} は Web ログインがまだ → {} を破棄", f.summary()));
                return true;
            }
            return false;
        }
        let conf = ap.ssids[n].portal.clone();
        let out = ap.rt.portal.input(ctx.now, ip.rand(), sta, f, &conf);
        let login = out.login.clone();
        self.portal_out(ctx, out, Some(n));
        let Some((user, password)) = login else { return true };
        match conf.mode {
            PortalMode::Accept => self.guest_answer(ctx, sta, "同意".into(), true),
            PortalMode::Local => {
                let ok = conf.users.contains(&format!("{user}:{password}"));
                self.guest_answer(ctx, sta, user, ok);
            }
            PortalMode::Radius => {
                let ap = self.ap.as_ref().unwrap();
                match ap.rt.clients.get(&sta).filter(|_| !ap.radius.is_empty()).cloned() {
                    Some(c) => self.ask_radius(ctx, sta, &c, Question::Password(user, password)),
                    None => self.guest_answer(ctx, sta, user, false),
                }
            }
        }
        true
    }

    fn portal_out(&mut self, ctx: &mut Ctx, out: portal::Out, network: Option<usize>) {
        for (sta, mut f) in out.frames {
            let Some(ap) = &self.ap else { return };
            let Some(c) = ap.rt.clients.get(&sta) else { continue };
            let (n, vlan) = (network.unwrap_or(c.ssid), ap.vlan_of(c));
            f.vlan = (Some(vlan) != ap.ssids.get(n).map(|s| s.vlan)).then_some(vlan);
            if n < ap.ssids.len() {
                self.send_to_stations(ctx, n, &f);
            }
        }
    }

    fn guest_answer(&mut self, ctx: &mut Ctx, sta: MacAddr, user: String, ok: bool) {
        let Some(ap) = &mut self.ap else { return };
        let Some(c) = ap.rt.clients.get(&sta) else { return };
        let (n, s) = (c.ssid, ap.ssids[c.ssid].clone());
        ctx.log(Layer::App, format!("無線: {sta} の Web ログイン {}: {user}", if ok { "成功" } else { "失敗" }));
        if ok {
            let until = ctx.now + SimTime::from(s.portal.minutes.max(1)) * 60 * SEC;
            ap.rt.guests.insert((sta, s.name.clone()), (until, user.clone()));
            self.tell_others(ctx, n, MacAddr::BROADCAST, &Between::Portal { sta, user, until });
        }
        let out = self.ap.as_mut().unwrap().rt.portal.answer(ctx.now, sta, &s.portal, ok);
        self.portal_out(ctx, out, Some(n));
    }

    // --- fast transition --------------------------------------------------------

    /// Send something to the other access points, encrypted.
    fn tell_others(&mut self, ctx: &mut Ctx, n: usize, to: MacAddr, m: &Between) {
        let (Some(ap), Some(ip)) = (&self.ap, &mut self.ip) else { return };
        let Some(ifx) = ip.ifaces.iter().position(|i| i.port.is_none() && i.vlan.is_some() && i.enabled) else { return };
        let nonce: [u8; 12] = ip.fresh_key()[..12].try_into().unwrap();
        let data = Cipher::Aes256Gcm.seal(&ap.between(n), nonce, &[], &serde_json::to_vec(m).unwrap_or_default());
        ip.emit(ctx, ifx, to, EtherPayload::Raw { ethertype: ETHERTYPE_AP, data: [&(data.len() as u16).to_be_bytes()[..], &nonce, &data].concat() });
    }

    fn told(&mut self, ctx: &mut Ctx, from: MacAddr, data: &[u8]) {
        let Some(ap) = &mut self.ap else { return };
        let Some(len) = data.get(..2).map(|l| u16::from_be_bytes([l[0], l[1]]) as usize).filter(|l| data.len() >= 14 + l) else { return };
        let nonce = data[2..14].try_into().unwrap();
        let open = |n: usize| Cipher::Aes256Gcm.open(&ap.between(n), nonce, &[], &data[14..14 + len]);
        let Some((n, m)) = (0..ap.ssids.len()).find_map(|n| Some((n, serde_json::from_slice::<Between>(&open(n)?).ok()?))) else { return };
        match m {
            Between::Pull { sta, name, bssid } => {
                let Some((r0, vlan, user, until)) = ap.rt.holders.get(&(sta, name)).cloned() else { return };
                let r1 = r0.r1(bssid, sta);
                ctx.log(Layer::L2, format!("無線: {sta} が移った AP に鍵を渡す (802.11r)"));
                self.tell_others(ctx, n, from, &Between::Push { sta, name, bssid, r1: r1.key, r1_name: r1.name, vlan, user, until });
            }
            Between::Push { sta, name, bssid, r1, r1_name, vlan, user, until } => {
                ap.rt.pulled.insert((sta, name, bssid), (FtKey { key: r1, name: r1_name }, vlan, user, until));
                if let Some((b, ies, _)) = ap.rt.transitions.remove(&sta) {
                    self.transition(ctx, sta, b, ies);
                }
            }
            Between::Portal { sta, user, until } => {
                let name = ap.ssids[n].name.clone();
                ap.rt.guests.insert((sta, name), (until, user));
            }
        }
    }

    /// A station comes over from another access point, with a key it already
    /// has.
    fn transition(&mut self, ctx: &mut Ctx, sta: MacAddr, bssid: MacAddr, ies: Vec<u8>) {
        let id = self.id;
        let Some(ap) = &mut self.ap else { return };
        let Some((r, n)) = ap.find(id, bssid) else { return };
        let net = ap.ssids[n].clone();
        let asked = Rsn::find(&ies).and_then(|x| Some((*x.akms.first()?, x.pmkid?, x.pmf_capable))).zip(Fte::find(&ies));
        let status = |status| WifiKind::Auth { algorithm: 2, seq: 2, status, data: vec![] };
        let Some(((akm, name, pmf), fte)) = asked.filter(|((a, ..), _)| a.ft() && net.security.akms(net.fast_roaming).contains(a) && mobility(&ies) == Some(domain(&net.name))) else {
            return self.air(ctx, r, sta, bssid, status(BAD_AKM));
        };
        let found = if akm == Akm::FtPsk {
            // anybody with the password can work it out
            let r0 = FtKey::r0(&psk(ctx, &net.name, &net.passphrase), &net.name, domain(&net.name), &fte.r0_holder, sta);
            (r0.name == name).then(|| (r0.r1(bssid, sta), None, String::new(), None))
        } else if let Some((r0, vlan, user, until)) = ap.rt.holders.get(&(sta, name)) {
            Some((r0.r1(bssid, sta), *vlan, user.clone(), *until))
        } else {
            ap.rt.pulled.get(&(sta, name, bssid)).cloned()
        };
        let Some((r1, vlan, user, until)) = found.filter(|f| f.3.is_none_or(|t| ctx.now < t)) else {
            let to = holder_mac(&fte.r0_holder).filter(|m| *m != MacAddr::generate(id, 0) && akm != Akm::FtPsk);
            let Some(to) = to else { return self.air(ctx, r, sta, bssid, status(BAD_PMKID)) };
            ap.rt.transitions.insert(sta, (bssid, ies, ctx.now + ANSWER * 2 / 3));
            ctx.log(Layer::L2, format!("無線: {sta} の鍵を前の AP ({to}) に有線側で問い合わせる (802.11r)"));
            return self.tell_others(ctx, n, to, &Between::Pull { sta, name, bssid });
        };
        let anonce = self.ip.as_mut().unwrap().fresh_key();
        self.forget(ctx, sta);
        let c = Client {
            ssid: n, radio: r, signal: -60.0, since: ctx.now, joined: ctx.now, last: ctx.now, stage: Stage::Ft { anonce, snonce: fte.snonce, r0_holder: fte.r0_holder.clone() },
            akm, pmf, r1, vlan, user, until, ptk: r1.ptk(bssid, sta, &anonce, &fte.snonce), again: true, ..Default::default()
        };
        self.ap.as_mut().unwrap().rt.clients.insert(sta, c);
        let data = [
            Rsn { pmkid: Some(name), ..net.security.rsn(true).unwrap_or_default() }.encode(),
            mobility_ie(domain(&net.name)),
            Fte { anonce, snonce: fte.snonce, r1_holder: Some(bssid), r0_holder: fte.r0_holder, ..Default::default() }.encode(),
        ].concat();
        self.air(ctx, r, sta, bssid, WifiKind::Auth { algorithm: 2, seq: 2, status: 0, data });
    }

    fn transition_end(&mut self, ctx: &mut Ctx, sta: MacAddr, ies: &[u8]) {
        let fresh = self.ip.as_mut().unwrap().fresh_key();
        let id = self.id;
        let ap = self.ap.as_mut().unwrap();
        let Some(c) = ap.rt.clients.get(&sta).cloned() else { return };
        let Stage::Ft { anonce, snonce, r0_holder } = c.stage.clone() else { return };
        let (bssid, net) = (ap.bssid(id, c.radio, c.ssid), ap.ssids[c.ssid].clone());
        let mde = mobility_ie(domain(&net.name));
        let good = Rsn::find(ies).zip(Fte::find(ies)).is_some_and(|(rsn, f)| rsn.pmkid == Some(c.r1.name) && f.mic == f.sign(&c.ptk[..16], sta, bssid, 5, &rsn.encode(), &mde));
        if !good {
            return self.refuse(ctx, sta, BAD_PMKID, "高速ローミングの MIC が合わない");
        }
        let vlan = ap.vlan_of(&c);
        let (gtk, _) = ap.rt.group.entry((c.radio, c.ssid, vlan)).or_insert((fresh, 0));
        let rsn = Rsn { pmkid: Some(c.r1.name), ..net.security.rsn(true).unwrap_or_default() }.encode();
        let mut f = Fte {
            count: 3, mic: [0; 16], anonce, snonce, r1_holder: Some(bssid), r0_holder,
            gtk: [&[1, 0, 16][..], &[0; 8], &wrap_exact(&c.ptk[16..32], &gtk[..16])].concat(),
        };
        f.mic = f.sign(&c.ptk[..16], sta, bssid, 6, &rsn, &mde);
        self.air(ctx, c.radio, sta, bssid, WifiKind::AssocResponse { status: 0, again: true, ies: [rsn, mde, f.encode()].concat() });
        self.client_up(ctx, sta);
    }

    /// A station that we know showed up on the wired side: it has moved.
    pub(crate) fn roamed_away(&mut self, ctx: &mut Ctx, port: usize, f: &EthernetFrame) {
        let wired = self.ports.get(port).is_some_and(|p| p.kind.cabled());
        let Some(ap) = self.ap.as_mut().filter(|_| wired) else { return };
        let EtherPayload::Raw { ethertype: ETHERTYPE_UPDATE, data } = &f.payload else { return };
        // (centrally switched: this is the controller passing on our own)
        let central = ap.rt.clients.get(&f.src).and_then(|c| ap.ssids.get(c.ssid)).is_some_and(|s| s.central && ap.controller.is_some());
        if central {
            return;
        }
        if let Some(mark) = data.get(6..10) {
            if ap.rt.clients.contains_key(&f.src) && data.get(10) == Some(&1) {
                return;
            }
            ap.rt.elsewhere.insert(f.src, (mark.try_into().unwrap(), ctx.now));
        }
        if self.forget(ctx, f.src).is_some() {
            ctx.log(Layer::L2, format!("無線: 端末 {} は別の AP へ移動した", f.src));
        }
    }
}

/// Name of an access point as key holder: its address on the wire.
fn self_holder(device: u32) -> Vec<u8> {
    MacAddr::generate(device, 0).to_string().replace(':', "").into_bytes()
}

fn holder_mac(h: &[u8]) -> Option<MacAddr> {
    let s = std::str::from_utf8(h).ok().filter(|s| s.len() == 12)?;
    let b: Option<Vec<u8>> = (0..6).map(|i| u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()).collect();
    Some(MacAddr(b?.try_into().ok()?))
}

// ---------------------------------------------------------------------------
// station
// ---------------------------------------------------------------------------

impl Station {
    pub fn new(port: usize) -> Self {
        Station { port, enabled: true, wpa3: true, profiles: vec![Profile { ssid: "yy-wifi".into(), passphrase: "password".into(), ..Default::default() }], rt: StationRuntime::default() }
    }

    /// The best access point among the known networks.
    fn best(&self, now: SimTime) -> Option<(MacAddr, usize)> {
        let ok = |m: &MacAddr, s: &Seen| now - s.last < 3 * SEC && s.signal > JOIN && self.rt.avoid.get(m).is_none_or(|t| now >= *t);
        self.profiles.iter().enumerate().find_map(|(i, p)| {
            self.rt.seen.iter().filter(|(m, s)| s.ssid == p.ssid && ok(m, s)).max_by(|a, b| a.1.score().total_cmp(&b.1.score())).map(|(m, _)| (*m, i))
        })
    }

    /// How to log in there. None: this device cannot.
    fn choose(&self, s: &Seen) -> Option<Akm> {
        if s.security == Security::Open {
            return Some(Akm::None);
        }
        // the strongest comes first
        s.security.akms(s.mobility.is_some()).into_iter().find(|a| self.wpa3 || !matches!(a, Akm::Sae | Akm::FtSae | Akm::Owe) && s.security != Security::Wpa3Enterprise)
    }
}

impl Device {
    pub fn wifi_connected(&self) -> bool {
        self.sta.as_ref().is_some_and(|s| s.enabled && s.rt.phase == Phase::Connected)
    }

    fn sta_send(&mut self, ctx: &mut Ctx, kind: WifiKind, wait: bool) {
        let Some(s) = &mut self.sta else { return };
        let w = Box::new(WifiFrame::new(s.rt.bssid, kind));
        s.rt.step = ctx.now;
        s.rt.resend = wait.then(|| w.clone());
        self.sta_air(ctx, w);
    }

    fn sta_air(&mut self, ctx: &mut Ctx, mut w: Box<WifiFrame>) {
        let Some(s) = &mut self.sta else { return };
        let Some(channel) = s.rt.seen.get(&w.bssid).map(|x| x.channel) else { return };
        s.rt.seq = (s.rt.seq + 1) & 0xfff;
        w.seq = s.rt.seq;
        let src = self.ports[s.port].mac;
        let frame = EthernetFrame { dst: w.bssid, src, vlan: None, payload: EtherPayload::Wifi(w) };
        ctx.air.push(Air { port: s.port, channel, power: 15.0, frame, attempt: 0 });
    }

    /// Send a protected management frame (or a plain one, without PMF).
    fn sta_manage(&mut self, ctx: &mut Ctx, kind: impl FnOnce(u64) -> WifiKind, plain: &[u8]) {
        let Some(s) = &mut self.sta else { return };
        s.rt.sent += 1;
        let (bssid, src) = (s.rt.bssid, self.ports[s.port].mac);
        let w = WifiFrame::new(bssid, kind(s.rt.sent));
        let w = if s.rt.pmf { protect(w, bssid, src, &s.rt.ptk[32..48], plain) } else { w };
        self.sta_air(ctx, Box::new(w));
    }

    fn sta_leave(&mut self, ctx: &mut Ctx, reason: &str) {
        self.sta_manage(ctx, |number| WifiKind::Deauth { reason: reason.into(), number, sealed: vec![] }, &[3, 0]);
    }

    fn sta_lost(&mut self, ctx: &mut Ctx, why: &str, avoid: SimTime) {
        let Some(s) = &mut self.sta else { return };
        if s.rt.phase == Phase::Connected {
            ctx.log(Layer::L2, format!("無線: {} から切断: {why}", s.rt.ssid));
        } else {
            ctx.log(Layer::L2, format!("無線: {} に接続できない: {why}", s.rt.ssid));
            // what we remembered may be wrong
            s.rt.kept.remove(&s.rt.bssid);
        }
        let bssid = s.rt.bssid;
        if avoid > 0 {
            s.rt.avoid.insert(bssid, ctx.now + avoid);
        }
        s.rt.error = why.into();
        (s.rt.phase, s.rt.resend, s.rt.query, s.rt.peer) = (Phase::Searching, None, None, Fresh(None));
    }

    fn sta_join(&mut self, ctx: &mut Ctx, bssid: MacAddr, profile: usize, roaming: bool) {
        let s = self.sta.as_mut().unwrap();
        let p = s.profiles[profile].clone();
        let seen = s.rt.seen[&bssid].clone();
        let Some(akm) = s.choose(&seen) else {
            (s.rt.ssid, s.rt.bssid) = (p.ssid, bssid);
            return self.sta_lost(ctx, &format!("この端末は {} に対応していない", seen.security.name()), 30 * SEC);
        };
        let me = self.ports[s.port].mac;
        let before = std::mem::replace(&mut s.rt.bssid, bssid);
        if s.rt.profile != p {
            s.rt.kept.clear();
            s.rt.ft = None;
        }
        s.rt.from = roaming.then_some(before);
        // a key from the first access point is good for the others as well
        let fast = roaming && akm.ft() && s.rt.akm == akm && s.rt.ft.as_ref().is_some_and(|f| seen.mobility == Some(f.domain));
        s.rt.ft = s.rt.ft.take().filter(|_| fast);
        (s.rt.ssid, s.rt.phase, s.rt.started, s.rt.tries, s.rt.step) = (p.ssid.clone(), Phase::Authenticating, ctx.now, 0, ctx.now);
        (s.rt.sent, s.rt.replay, s.rt.ptk, s.rt.query) = (0, Default::default(), vec![0; 48], None);
        (s.rt.akm, s.rt.pmf, s.rt.quick, s.rt.peer) = (akm, seen.security.rsn(false).is_some_and(|r| r.pmf_capable), fast, Fresh(None));
        s.rt.profile = p.clone();
        ctx.log(Layer::L2, format!("無線: {} (ch{}, {:.0} dBm) へ接続を開始 [{} / {}]", p.ssid, seen.channel, seen.signal, seen.security.name(), akm.name()));
        if fast {
            let ip = self.ip.as_mut().unwrap();
            s.rt.nonce = ip.fresh_key();
            let f = s.rt.ft.as_ref().unwrap();
            let data = [
                Rsn { akms: vec![akm], pmf_capable: s.rt.pmf, pmf_required: false, pmkid: Some(f.r0.name) }.encode(),
                mobility_ie(f.domain),
                Fte { snonce: s.rt.nonce, r0_holder: f.holder.clone(), ..Default::default() }.encode(),
            ].concat();
            return self.sta_send(ctx, WifiKind::Auth { algorithm: 2, seq: 1, status: 0, data }, true);
        }
        let kept = s.rt.kept.get(&bssid).filter(|k| k.0 == akm).cloned();
        if let Some((_, k)) = &kept {
            (s.rt.pmk, s.rt.xx, s.rt.pmkid, s.rt.quick) = (k.pmk, k.xx, Some(k.pmkid), true);
        } else {
            s.rt.pmkid = None;
        }
        let kind = if akm.sae() && kept.is_none() {
            let ip = self.ip.as_mut().unwrap();
            let c = Sae::new(&p.passphrase, bssid, me, &ip.fresh_key(), &ip.fresh_key());
            let data = c.commit.clone();
            (s.rt.sae, s.rt.sae_keys) = (Some(c), None);
            WifiKind::Auth { algorithm: 3, seq: 1, status: 0, data }
        } else {
            if matches!(akm, Akm::Psk | Akm::FtPsk) {
                s.rt.pmk = psk(ctx, &p.ssid, &p.passphrase);
                s.rt.xx = s.rt.pmk;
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
                self.sta_leave(ctx, "端末が Wi-Fi を切った");
                self.sta_lost(ctx, "Wi-Fi をオフにした", 0);
            }
            let s = self.sta.as_mut().unwrap();
            s.rt.kept.clear();
            s.rt.avoid.clear();
            return;
        }
        if now.is_multiple_of(SEC) && matches!(s.rt.phase, Phase::Searching | Phase::Connected) {
            // hidden networks have to be asked for by name
            let hidden: Vec<MacAddr> = s.rt.seen.iter().filter(|x| x.1.ssid.is_empty()).map(|x| *x.0).collect();
            let names: Vec<String> = s.profiles.iter().map(|p| p.ssid.clone()).collect();
            for bssid in hidden {
                for ssid in names.clone() {
                    self.sta_air(ctx, Box::new(WifiFrame::new(bssid, WifiKind::Probe { ssid })));
                }
            }
        }
        let Some(s) = &mut self.sta else { return };
        match s.rt.phase {
            Phase::Searching => {
                if !s.profiles.contains(&s.rt.profile) {
                    s.rt.avoid.clear(); // the password may be right now
                }
                if now.is_multiple_of(200 * MS) {
                    if let Some((m, p)) = s.best(now) {
                        self.sta_join(ctx, m, p, false);
                    }
                }
            }
            Phase::Connected => {
                if !s.rt.seen.contains_key(&s.rt.bssid) {
                    return self.sta_lost(ctx, "電波が届かなくなった", 0);
                }
                if !s.profiles.contains(&s.rt.profile) {
                    self.sta_leave(ctx, "設定の変更");
                    return self.sta_lost(ctx, "設定が変わった", 0);
                }
                if s.rt.query.is_some_and(|t| now - t > SEC) {
                    return self.sta_lost(ctx, "AP が SA Query に答えない (接続は失われていた)", 0);
                }
                if !now.is_multiple_of(SEC) {
                    return;
                }
                let (signal, score) = (s.rt.seen[&s.rt.bssid].signal, s.rt.seen[&s.rt.bssid].score());
                let better = s.best(now).filter(|(m, p)| *m != s.rt.bssid && s.profiles[*p].ssid == s.rt.ssid && s.rt.seen[m].score() > score + 8.0);
                if let Some((m, p)) = better.filter(|_| signal < -62.0) {
                    ctx.log(Layer::L2, format!("無線: もっと強い AP がある ({signal:.0} → {:.0} dBm) → ローミング", s.rt.seen[&m].signal));
                    self.sta_leave(ctx, "別の AP へ移動");
                    self.sta_join(ctx, m, p, true);
                } else if now.is_multiple_of(5 * SEC) {
                    // an empty frame keeps the connection
                    let bssid = s.rt.bssid;
                    self.sta_air(ctx, Box::new(WifiFrame::new(bssid, WifiKind::Null)));
                }
            }
            Phase::Eap => {
                if now - s.rt.step > 12 * SEC {
                    self.sta_lost(ctx, "ユーザー認証 (802.1X) が進まない", 5 * SEC);
                }
            }
            _ => {
                if now - s.rt.step < ANSWER {
                    return;
                }
                s.rt.tries += 1;
                s.rt.step = now;
                // (an address may have to be looked up by the RADIUS server)
                let limit = if s.rt.phase == Phase::Associating { 30 } else { 4 };
                match s.rt.resend.clone().filter(|_| s.rt.tries <= limit) {
                    Some(w) if s.rt.tries <= 4 => self.sta_air(ctx, w),
                    _ if s.rt.tries <= limit => {}
                    _ => self.sta_lost(ctx, "AP が応答しない", 3 * SEC),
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
        let src = self.ports[s.port].mac;
        s.rt.sent += 1;
        let (bssid, sealed, plain) = (s.rt.bssid, s.rt.akm != Akm::None, to_body(f));
        let kind = |body| WifiKind::Data { number: s.rt.sent, sealed, group: false, peer: f.dst, body };
        let w = if sealed { protect(WifiFrame::new(bssid, kind(vec![])), bssid, src, &s.rt.ptk[32..48], &plain) } else { WifiFrame::new(bssid, kind(plain)) };
        self.sta_air(ctx, Box::new(w));
    }

    fn sta_up(&mut self, ctx: &mut Ctx) {
        let me = self.ports[self.sta.as_ref().unwrap().port].mac;
        let s = self.sta.as_mut().unwrap();
        (s.rt.phase, s.rt.since, s.rt.resend, s.rt.peer) = (Phase::Connected, ctx.now, None, Fresh(None));
        s.rt.error.clear();
        s.rt.avoid.clear();
        if (s.rt.akm.dot1x() || s.rt.akm.sae()) && !s.rt.akm.ft() {
            let name = if s.rt.akm.sae() { s.rt.sae_keys.as_ref().map(|k| k.pmkid).or(s.rt.pmkid) } else { Some(pmkid(s.rt.akm, &s.rt.pmk, s.rt.bssid, me)) };
            if let Some(pmkid) = name {
                s.rt.kept.insert(s.rt.bssid, (s.rt.akm, Cached { pmk: s.rt.pmk, xx: s.rt.xx, pmkid, vlan: None, user: String::new(), until: 0 }));
            }
        }
        s.rt.took = ctx.now - s.rt.started;
        ctx.log(Layer::L2, format!("無線: {} に接続した ({:.1} ms{})", s.rt.ssid, s.rt.took as f64 / 1000.0, if s.rt.quick { ", 認証を省略" } else { "" }));
        // another network or another login: the old address is of no use
        let other = s.rt.last_ssid != s.rt.ssid || s.rt.akm.dot1x() && !s.rt.quick;
        s.rt.last_ssid.clone_from(&s.rt.ssid);
        ctx.port_up[s.port] = true;
        if let (true, Some(ip)) = (other, &mut self.ip) {
            if let Some(i) = ip.ifaces.iter().position(|i| i.port == Some(s.port) && i.dhcp_client) {
                ip.dhcp_start(ctx, i);
            }
        }
    }

    fn sta_receive(&mut self, ctx: &mut Ctx, w: WifiFrame, dst: MacAddr) {
        let Some(s) = self.sta.as_mut().filter(|s| s.enabled) else { return };
        let (port, me) = (s.port, self.ports[s.port].mac);
        if let WifiKind::Beacon { mut ssid, channel, security, mobility } = w.kind {
            if let Some(x) = s.rt.seen.get(&w.bssid).filter(|_| ssid.is_empty()) {
                ssid.clone_from(&x.ssid);
            }
            s.rt.seen.insert(w.bssid, Seen { ssid, security, mobility, channel, signal: w.signal, last: ctx.now });
            return;
        }
        if w.bssid != s.rt.bssid || s.rt.phase == Phase::Searching {
            return;
        }
        match (s.rt.phase, &w.kind) {
            (Phase::Connected, WifiKind::Deauth { sealed, .. }) if s.rt.pmf && sealed.is_empty() => {
                // anybody could have sent this: ask the access point
                if s.rt.query.is_none() {
                    s.rt.query = Some(ctx.now);
                    ctx.log(Layer::L2, "無線: 保護されていない切断通知 → 偽物かもしれないので AP に確認 (SA Query)");
                    self.sta_manage(ctx, |number| WifiKind::SaQuery { response: false, number, sealed: vec![] }, &[8, 0, 0x12, 0x34]);
                }
            }
            (_, WifiKind::Deauth { reason, sealed, .. }) => {
                if !sealed.is_empty() && disclose(&w, me, w.bssid, &s.rt.ptk[32..48]).is_none() {
                    return;
                }
                let wait = if s.rt.phase == Phase::Connected { 0 } else { 5 * SEC };
                // (the RADIUS server's reason is the better one)
                let why = s.rt.peer.0.as_ref().and_then(|p| p.error.clone()).unwrap_or_else(|| reason.clone());
                self.sta_lost(ctx, &why, wait);
            }
            (Phase::Connected, WifiKind::SaQuery { response: true, .. }) => {
                if disclose(&w, me, w.bssid, &s.rt.ptk[32..48]).is_some() {
                    s.rt.query = None;
                    ctx.log(Layer::L2, "無線: AP は接続中と答えた → 切断通知は偽物だったので無視");
                }
            }
            (Phase::Authenticating, WifiKind::Auth { algorithm, status, .. }) if *status != 0 => {
                let (a, had_key) = (*algorithm, s.rt.quick);
                if a == 2 || had_key {
                    // start from the beginning
                    ctx.log(Layer::L2, format!("無線: 鍵の再利用を断られた ({}) → 最初から認証", status_text(*status)));
                    s.rt.kept.remove(&w.bssid);
                    s.rt.ft = None;
                    if let Some(p) = s.profiles.iter().position(|p| *p == s.rt.profile) {
                        let from = s.rt.from;
                        self.sta_join(ctx, w.bssid, p, false);
                        self.sta.as_mut().unwrap().rt.from = from;
                    }
                    return;
                }
                self.sta_lost(ctx, if *status == CHALLENGE_FAILURE { "パスワードが違う (SAE)" } else { status_text(*status) }, 5 * SEC);
            }
            (Phase::Authenticating, WifiKind::Auth { algorithm: 3, seq: 1, data, .. }) => {
                let Some(keys) = s.rt.sae.as_ref().and_then(|c| c.keys(data)) else { return };
                (s.rt.pmk, s.rt.xx) = (keys.pmk, keys.pmk);
                let data = keys.confirm();
                s.rt.sae_keys = Some(keys);
                self.sta_send(ctx, WifiKind::Auth { algorithm: 3, seq: 2, status: 0, data }, true);
            }
            (Phase::Authenticating, WifiKind::Auth { algorithm: 2, data, .. }) => self.sta_transition(ctx, w.bssid, data),
            (Phase::Authenticating, WifiKind::Auth { algorithm, data, .. }) => {
                if *algorithm == 3 && !s.rt.sae_keys.as_ref().is_some_and(|k| k.check(data)) {
                    // the access point has to know the password as well
                    return self.sta_lost(ctx, "AP がパスワードを知らない (偽の AP?)", 30 * SEC);
                }
                (s.rt.phase, s.rt.tries) = (Phase::Associating, 0);
                let mut ies = vec![];
                if s.rt.akm != Akm::None {
                    ies.extend(s.rt.rsn(s.rt.pmkid).encode());
                }
                if s.rt.akm.ft() {
                    ies.extend(mobility_ie(domain(&s.rt.ssid)));
                }
                if s.rt.akm == Akm::Owe {
                    s.rt.nonce = self.ip.as_mut().unwrap().fresh_key();
                    ies.extend(dh_ie(&owe_public(&s.rt.nonce)));
                }
                let (ssid, from) = (s.rt.ssid.clone(), s.rt.from);
                self.sta_send(ctx, WifiKind::AssocRequest { ssid, from, ies }, true);
            }
            (Phase::Associating, WifiKind::AssocResponse { status, ies, .. }) => {
                if *status != 0 {
                    return self.sta_lost(ctx, &format!("AP が接続を拒否: {}", if *status == REFUSED { "この端末は許可されていない" } else { status_text(*status) }), 10 * SEC);
                }
                if s.rt.quick && s.rt.akm.ft() && s.rt.ft.is_some() {
                    return self.sta_transition_end(ctx, w.bssid, ies);
                }
                (s.rt.tries, s.rt.step, s.rt.resend) = (0, ctx.now, None);
                match s.rt.akm {
                    Akm::None => return self.sta_up(ctx),
                    Akm::Owe => {
                        let Some((k, name)) = dh_public(ies).and_then(|p| owe_keys(&s.rt.nonce, p, &owe_public(&s.rt.nonce), p)) else { return };
                        (s.rt.pmk, s.rt.pmkid) = (k, Some(name));
                    }
                    _ => {}
                }
                if s.rt.akm.ft() {
                    let Some(f) = Fte::find(ies) else { return };
                    s.rt.ft = Some(Transition { r0: FtKey::default(), r1: FtKey::default(), domain: domain(&s.rt.ssid), holder: f.r0_holder });
                }
                s.rt.phase = if s.rt.akm.dot1x() && !s.rt.quick { Phase::Eap } else { Phase::Keys };
                if s.rt.phase == Phase::Eap {
                    s.rt.peer = Fresh(Some(eap::Peer::new(s.rt.profile.login.clone())));
                }
            }
            (Phase::Eap | Phase::Keys, WifiKind::Eapol(b)) => {
                let Some(p) = eap_of(b) else { return };
                let random = self.ip.as_mut().unwrap().fresh_key();
                s.rt.phase = Phase::Eap; // (it may have forgotten our key)
                s.rt.quick = false;
                let login = s.rt.profile.login.clone();
                let peer = s.rt.peer.0.get_or_insert_with(|| eap::Peer::new(login));
                let step = peer.input(p, &ctx.tls.clone(), &random);
                match step {
                    PeerStep::Reply(r) => self.sta_send(ctx, WifiKind::Eapol(eapol(0, &r)), false),
                    PeerStep::Done(msk) => {
                        s.rt.pmk.copy_from_slice(&msk[..32]);
                        s.rt.xx.copy_from_slice(&msk[32..]);
                        (s.rt.phase, s.rt.tries, s.rt.step) = (Phase::Keys, 0, ctx.now);
                        ctx.log(Layer::L2, "無線: ユーザー認証 (802.1X) に成功");
                    }
                    PeerStep::Failed(why) => self.sta_lost(ctx, &why, 10 * SEC),
                    PeerStep::Ignore => {}
                }
            }
            (Phase::Keys | Phase::Eap, WifiKind::Key(k)) if k.message == 1 => {
                let fresh = self.ip.as_mut().unwrap().fresh_key();
                (s.rt.phase, s.rt.step, s.rt.nonce) = (Phase::Keys, ctx.now, fresh);
                let name = s.rt.ssid.clone();
                let mut ies;
                if let Some(f) = s.rt.ft.as_mut().filter(|_| s.rt.akm.ft()) {
                    f.r0 = FtKey::r0(&s.rt.xx, &name, f.domain, &f.holder, me);
                    f.r1 = f.r0.r1(w.bssid, me);
                    s.rt.ptk = f.r1.ptk(w.bssid, me, &k.nonce, &fresh);
                    let (r1, domain, holder) = (f.r1.name, f.domain, f.holder.clone());
                    ies = s.rt.rsn(Some(r1)).encode();
                    ies.extend(mobility_ie(domain));
                    ies.extend(Fte { r1_holder: Some(w.bssid), r0_holder: holder, ..Default::default() }.encode());
                } else {
                    s.rt.ptk = ptk(s.rt.akm, &s.rt.pmk, w.bssid, me, &k.nonce, &fresh);
                    ies = s.rt.rsn(s.rt.pmkid.filter(|_| s.rt.quick)).encode();
                }
                let m = EapolKey { message: 2, version: k.version, replay: k.replay, nonce: fresh, mic: [0; 16], data: ies };
                let m = sign(m, s.rt.akm, &s.rt.ptk[..16]);
                self.sta_send(ctx, WifiKind::Key(m), false);
            }
            (Phase::Keys, WifiKind::Key(k)) if k.message == 3 => {
                if !signed(k, s.rt.akm, &s.rt.ptk[..16]) {
                    return;
                }
                let Some(data) = unwrap(&s.rt.ptk[16..32], &k.data) else { return };
                let offered = s.rt.seen.get(&w.bssid).and_then(|x| x.security.rsn(x.mobility.is_some()));
                if Rsn::find(&data).map(|r| r.akms) != offered.map(|r| r.akms) {
                    return self.sta_lost(ctx, "ビーコンと違うセキュリティ設定 (偽のビーコン?)", 5 * SEC);
                }
                let Some(gtk) = find_kde(&data, 1).filter(|g| g.len() == 18) else { return };
                s.rt.gtk = gtk[2..].to_vec();
                let m = EapolKey { message: 4, version: k.version, replay: k.replay, nonce: [0; 32], mic: [0; 16], data: vec![] };
                let m = sign(m, s.rt.akm, &s.rt.ptk[..16]);
                self.sta_send(ctx, WifiKind::Key(m), false);
                self.sta_up(ctx);
            }
            (Phase::Connected, WifiKind::Data { sealed, group, body, peer, .. }) => {
                let plain = if !sealed {
                    (s.rt.akm == Akm::None).then(|| body.clone())
                } else {
                    let (key, last) = if *group { (&s.rt.gtk[..], &mut s.rt.replay.1) } else { (&s.rt.ptk[32..48], &mut s.rt.replay.0) };
                    disclose(&w, dst, w.bssid, key).filter(|x| last.fresh(x.0)).map(|x| x.1)
                };
                let Some(f) = plain.and_then(|p| from_body(dst, *peer, &p)) else {
                    return ctx.log(Layer::L2, if *group { "無線: 別の VLAN の端末に宛てた全体宛て通信 (鍵が違うので読めない)" } else { "無線: 復号できないデータ → 破棄" });
                };
                // (our own broadcast comes back from the access point)
                let iface = self.ports[port].name.clone();
                if let Some(ip) = &mut self.ip {
                    ip.rt.terminal.capture_frame(ctx.now, port, &iface, false, &f);
                }
                if f.src != me && (f.dst == me || f.dst.is_multicast()) {
                    self.receive(ctx, port, f);
                }
            }
            _ => {}
        }
    }

    /// The new access point knows our key: prove that we have it.
    fn sta_transition(&mut self, ctx: &mut Ctx, bssid: MacAddr, ies: &[u8]) {
        let s = self.sta.as_mut().unwrap();
        let me = self.ports[s.port].mac;
        let (Some(fte), Some(f)) = (Fte::find(ies), &mut s.rt.ft) else { return };
        if fte.snonce != s.rt.nonce || fte.r1_holder != Some(bssid) {
            return;
        }
        f.r1 = f.r0.r1(bssid, me);
        s.rt.ptk = f.r1.ptk(bssid, me, &fte.anonce, &s.rt.nonce);
        let (name, mde) = (f.r1.name, mobility_ie(f.domain));
        let rsn = s.rt.rsn(Some(name)).encode();
        let mut mine = Fte { count: 3, mic: [0; 16], ..fte };
        mine.mic = mine.sign(&s.rt.ptk[..16], me, bssid, 5, &rsn, &mde);
        (s.rt.phase, s.rt.tries) = (Phase::Associating, 0);
        let (ssid, from) = (s.rt.ssid.clone(), s.rt.from);
        self.sta_send(ctx, WifiKind::AssocRequest { ssid, from, ies: [rsn, mde, mine.encode()].concat() }, true);
    }

    fn sta_transition_end(&mut self, ctx: &mut Ctx, bssid: MacAddr, ies: &[u8]) {
        let s = self.sta.as_mut().unwrap();
        let me = self.ports[s.port].mac;
        let (Some(f), Some(rsn), Some(t)) = (Fte::find(ies), Rsn::find(ies), &s.rt.ft) else { return };
        if f.mic != f.sign(&s.rt.ptk[..16], me, bssid, 6, &rsn.encode(), &mobility_ie(t.domain)) {
            return;
        }
        let Some(gtk) = f.gtk.get(11..).and_then(|g| unwrap(&s.rt.ptk[16..32], g)) else { return };
        s.rt.gtk = gtk;
        self.sta_up(ctx);
    }

    // ----------------------------------------------------------------------
    // both
    // ----------------------------------------------------------------------

    pub(crate) fn wifi_receive(&mut self, ctx: &mut Ctx, frame: EthernetFrame) {
        let EtherPayload::Wifi(w) = frame.payload else { return };
        if self.ap.is_some() {
            self.ap_receive(ctx, frame.src, *w);
        } else {
            self.sta_receive(ctx, *w, frame.dst);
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
            for t in &ap.radius {
                let _ = writeln!(s, "RADIUS サーバ {}", t.server);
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
                let guest = ap.ssids.get(c.ssid).filter(|s| s.portal.enabled).map(|s| ap.rt.guests.get(&(*m, s.name.clone())).map_or("Web ログイン待ち".into(), |g| format!("Web ログイン済み ({})", g.1)));
                let _ = writeln!(s, "      認証 {} VLAN {}{}{}", c.akm.name(), ap.vlan_of(c), if c.user.is_empty() { String::new() } else { format!(" ユーザー {}", c.user) }, guest.map(|g| format!(" {g}")).unwrap_or_default());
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
            if t.rt.phase == Phase::Connected {
                let _ = writeln!(s, "  認証 {} ({:.1} ms{})", t.rt.akm.name(), t.rt.took as f64 / 1000.0, if t.rt.quick { ", 認証を省略" } else { "" });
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
    /// RADIUS servers for all access points.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub radius: Vec<RadiusTarget>,
    #[serde(skip)]
    pub rt: ControllerRuntime,
}

impl Default for Controller {
    fn default() -> Self {
        Controller { ssids: vec![Ssid::default()], auto_channel: true, power_dbm: 17, radius: vec![], rt: ControllerRuntime::default() }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ControllerRuntime {
    pub aps: BTreeMap<Ipv4Addr, Joined>,
    /// Centrally switched stations: where they are.
    stations: HashMap<MacAddr, Ipv4Addr>,
    /// Further VLANs in use: (network, VLAN).
    vlans: BTreeSet<(usize, u16)>,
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
    radius: Vec<RadiusTarget>,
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
        let Some(ip) = &mut self.ip else { return };
        for (from, data) in std::mem::take(&mut ip.rt.ap_peers) {
            self.told(ctx, from, &data);
        }
        let Some(ip) = &mut self.ip else { return };
        // (a switch reads its own answers)
        let inbox = if self.ap.is_some() { std::mem::take(&mut ip.rt.radius.inbox) } else { vec![] };
        for (from, data) in inbox {
            let Some(ap) = &mut self.ap else { break };
            let servers = ap.radius.clone();
            if let Some((sta, q, a)) = ap.rt.radius.receive(ctx, &servers, from, &data) {
                self.radius_says(ctx, sta, q, a);
            }
        }
        let Some(ip) = self.ip.as_mut().filter(|ip| !ip.rt.capwap.is_empty()) else { return };
        for (from, port, data) in std::mem::take(&mut ip.rt.capwap) {
            match port {
                CAPWAP_DATA if data.len() > 4 => {
                    let Some(f) = EthernetFrame::decode(&data[4..]) else { continue };
                    let n = data[3] as usize;
                    if let Some(w) = &mut self.wlc {
                        w.rt.stations.insert(f.src, from);
                        let added = f.vlan.is_some_and(|v| w.rt.vlans.insert((n, v)));
                        if added {
                            self.sync_ssids();
                        }
                        let Some(w) = &mut self.wlc else { continue };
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
        ap.radius = o.radius;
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
        let orders = Orders { ssids: w.ssids.clone(), channel, power: w.power_dbm, radius: w.radius.clone() };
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
    /// Who is at the other end of an antenna or of a wireless network, and
    /// the VLAN tag that a frame with `tag` has there.
    pub(crate) fn wireless_peers(&self, dev: u32, port: usize, tag: Option<u16>) -> Vec<(u32, usize, Option<u16>)> {
        // (station, access point, its network, VLAN tag there)
        let joined = || {
            self.devices.values().filter_map(|d| {
                let s = d.sta.as_ref().filter(|_| d.wifi_connected())?;
                let a = self.devices.values().find(|a| a.ap.as_ref().is_some_and(|x| x.find(a.id, s.rt.bssid).is_some()))?;
                let ap = a.ap.as_ref()?;
                let n = ap.find(a.id, s.rt.bssid)?.1;
                let ssid = ap.ssids.get(n)?;
                let mac = d.ports[s.port].mac;
                let vlan = ap.vlan_of(ap.rt.clients.get(&mac).filter(|_| ap.allowed(mac))?);
                let central = ap.controller.filter(|_| ssid.central);
                let home = match central {
                    None => (a.id, ssid.port),
                    Some(c) => {
                        let w = self.devices.values().find(|w| w.wlc.is_some() && w.ip.as_ref().is_some_and(|ip| ip.is_my_ip(c)))?;
                        (w.id, w.wlc.as_ref()?.ssids.get(n)?.port)
                    }
                };
                Some(((d.id, s.port), home, (vlan != ssid.vlan).then_some(vlan)))
            })
        };
        if self.devices.get(&dev).is_some_and(|d| d.sta.is_some()) {
            joined().filter(|x| x.0 == (dev, port)).map(|x| (x.1.0, x.1.1, x.2)).collect()
        } else {
            joined().filter(|x| x.1 == (dev, port) && x.2 == tag).map(|x| (x.0.0, x.0.1, None)).collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceType, Network};

    #[test]
    fn replay_window() {
        let mut w = Window::default();
        assert!(w.fresh(1) && w.fresh(3) && w.fresh(2));
        assert!(!w.fresh(2) && !w.fresh(1) && !w.fresh(3));
        assert!(w.fresh(200) && !w.fresh(100) && w.fresh(199));
    }

    /// Anybody can send a deauthentication frame. Only WPA3 is safe from it.
    #[test]
    fn forged_deauthentication() {
        for (security, holds) in [(Security::Wpa2, false), (Security::Wpa3, true)] {
            let mut n = Network::new();
            let ap = n.add_device(DeviceType::AccessPoint, [0.0, 0.0]);
            let sta = n.add_device(DeviceType::Smartphone, [30.0, 0.0]);
            let x = &mut n.devices.get_mut(&ap).unwrap().ap.as_mut().unwrap().ssids;
            *x = vec![Ssid { name: "yy-wifi".into(), passphrase: "password".into(), security, ..Default::default() }];
            n.advance_to(8 * SEC);
            assert!(n.devices[&sta].wifi_connected());
            let (since, bssid) = (|n: &Network| n.devices[&sta].sta.as_ref().unwrap().rt.since, n.devices[&sta].sta.as_ref().unwrap().rt.bssid);
            let before = since(&n);
            let mac = n.devices[&sta].ports[0].mac;
            let forged = |dst, src| EthernetFrame { dst, src, vlan: None, payload: EtherPayload::Wifi(Box::new(WifiFrame::new(bssid, WifiKind::Deauth { reason: "x".into(), number: 0, sealed: vec![] }))) };
            n.run_device(sta, None, |d, ctx| d.wifi_receive(ctx, forged(mac, bssid)));
            n.run_device(ap, None, |d, ctx| d.wifi_receive(ctx, forged(bssid, mac)));
            assert_eq!(n.devices[&sta].wifi_connected(), holds);
            n.advance_to(15 * SEC);
            assert!(n.devices[&sta].wifi_connected(), "{}", n.devices[&sta].show_wifi(n.rt.now));
            assert_eq!(since(&n) == before, holds);
        }
    }
}
