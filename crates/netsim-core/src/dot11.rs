//! IEEE 802.11 frames: what they carry, their bytes, and how they read in the
//! packet list.

use crate::addr::MacAddr;
use crate::crypt::Key;
use crate::dot11crypt::{Akm, Name};
use crate::packet::*;
use crate::wifi::Security;
use serde::{Deserialize, Serialize};

pub(crate) const IE_SSID: u8 = 0;
pub(crate) const IE_RSN: u8 = 48;
pub(crate) const IE_MOBILITY: u8 = 54;
pub(crate) const IE_FT: u8 = 55;
const IE_EXTENSION: u8 = 255;
const IE_EXT_DH: u8 = 32;

pub(crate) const ETHERTYPE_EAPOL: u16 = 0x888e;

// 802.11 status codes
pub(crate) const REFUSED: u16 = 1;
pub(crate) const BAD_ALGORITHM: u16 = 13;
pub(crate) const CHALLENGE_FAILURE: u16 = 15;
pub(crate) const NEEDS_PMF: u16 = 31;
pub(crate) const BAD_AKM: u16 = 43;
pub(crate) const BAD_PMKID: u16 = 53;

pub(crate) fn status_text(s: u16) -> &'static str {
    match s {
        0 => "成功",
        BAD_ALGORITHM => "この認証方式は使えない",
        CHALLENGE_FAILURE => "パスワードが違う",
        NEEDS_PMF => "管理フレームの保護 (PMF) が必要",
        BAD_AKM => "この鍵管理方式は使えない",
        BAD_PMKID => "知らない鍵 (PMKID)",
        _ => "拒否",
    }
}

// --- information elements --------------------------------------------------

pub(crate) fn ie(id: u8, data: &[u8]) -> Vec<u8> {
    [&[id, data.len() as u8], data].concat()
}

pub(crate) fn elements(mut b: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (id, n) = (*b.first()?, *b.get(1)? as usize);
        let data = b.get(2..2 + n)?;
        b = &b[2 + n..];
        Some((id, data))
    })
}

pub(crate) fn find_ie(b: &[u8], id: u8) -> Option<&[u8]> {
    elements(b).find(|x| x.0 == id).map(|x| x.1)
}

/// The security a network offers or a station has chosen.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Rsn {
    pub akms: Vec<Akm>,
    pub pmf_capable: bool,
    pub pmf_required: bool,
    pub pmkid: Option<Name>,
}

const OUI: [u8; 3] = [0, 0x0f, 0xac];
const CCMP: [u8; 4] = [0, 0x0f, 0xac, 4];

impl Rsn {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = [&[1, 0][..], &CCMP, &[1, 0], &CCMP, &(self.akms.len() as u16).to_le_bytes()].concat();
        for a in &self.akms {
            b.extend(OUI);
            b.push(a.suite());
        }
        b.extend([u8::from(self.pmf_required) << 6 | u8::from(self.pmf_capable) << 7, 0]);
        if let Some(id) = &self.pmkid {
            b.extend([1, 0]);
            b.extend(id);
        }
        ie(IE_RSN, &b)
    }

    /// From a list of elements.
    pub fn find(ies: &[u8]) -> Option<Rsn> {
        let b = find_ie(ies, IE_RSN)?;
        let n = u16::from_le_bytes(b.get(12..14)?.try_into().ok()?) as usize;
        let akms = b.get(14..14 + 4 * n)?.chunks(4).map(|c| Akm::of(c[3])).collect();
        let rest = &b[14 + 4 * n..];
        let caps = rest.first().copied().unwrap_or(0);
        let pmkid = rest.get(4..20).filter(|_| rest[2] > 0).map(|x| x.try_into().unwrap());
        Some(Rsn { akms, pmf_capable: caps & 0x80 != 0, pmf_required: caps & 0x40 != 0, pmkid })
    }
}

/// Mobility domain (fast transition over the air).
pub(crate) fn mobility_ie(domain: u16) -> Vec<u8> {
    ie(IE_MOBILITY, &[&domain.to_le_bytes()[..], &[0]].concat())
}

pub(crate) fn mobility(ies: &[u8]) -> Option<u16> {
    find_ie(ies, IE_MOBILITY).filter(|b| b.len() == 3).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

/// The fast transition element.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Fte {
    /// How many elements the integrity code covers.
    pub count: u8,
    pub mic: Name,
    pub anonce: Key,
    pub snonce: Key,
    pub r1_holder: Option<MacAddr>,
    pub r0_holder: Vec<u8>,
    /// Group key: key info, length, sequence, wrapped key.
    pub gtk: Vec<u8>,
}

impl Fte {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = [&[0, self.count][..], &self.mic, &self.anonce, &self.snonce].concat();
        if let Some(m) = self.r1_holder {
            b.extend(ie(1, &m.0));
        }
        if !self.gtk.is_empty() {
            b.extend(ie(2, &self.gtk));
        }
        if !self.r0_holder.is_empty() {
            b.extend(ie(3, &self.r0_holder));
        }
        ie(IE_FT, &b)
    }

    pub fn find(ies: &[u8]) -> Option<Fte> {
        let b = find_ie(ies, IE_FT).filter(|b| b.len() >= 82)?;
        let sub = |id| find_ie(&b[82..], id).unwrap_or_default();
        Some(Fte {
            count: b[1],
            mic: b[2..18].try_into().unwrap(),
            anonce: b[18..50].try_into().unwrap(),
            snonce: b[50..82].try_into().unwrap(),
            r1_holder: sub(1).try_into().ok().map(MacAddr),
            r0_holder: sub(3).into(),
            gtk: sub(2).into(),
        })
    }

    /// Integrity code for messages 3 (`seq` 5) and 4 (`seq` 6) of a
    /// transition.
    pub fn sign(&self, kck: &[u8], sta: MacAddr, ap: MacAddr, seq: u8, rsn: &[u8], mobility: &[u8]) -> Name {
        let blank = Fte { mic: [0; 16], ..self.clone() }.encode();
        crate::dot11crypt::aes_cmac(kck, &[&sta.0, &ap.0, &[seq], rsn, mobility, &blank])
    }
}

/// Diffie-Hellman parameter element (OWE).
pub(crate) fn dh_ie(public: &[u8]) -> Vec<u8> {
    ie(IE_EXTENSION, &[&[IE_EXT_DH, 19, 0], public].concat())
}

pub(crate) fn dh_public(ies: &[u8]) -> Option<&[u8]> {
    elements(ies).find(|(id, d)| *id == IE_EXTENSION && d.first() == Some(&IE_EXT_DH)).and_then(|x| x.1.get(3..))
}

// --- EAPOL -------------------------------------------------------------------

/// An EAPOL-Key frame of the four-way handshake.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EapolKey {
    pub message: u8,
    /// Key descriptor version.
    pub version: u8,
    pub replay: u64,
    pub nonce: Key,
    pub mic: [u8; 16],
    /// Elements; encrypted in message 3.
    pub data: Vec<u8>,
}

impl EapolKey {
    pub fn encode(&self) -> Vec<u8> {
        let info = [0x0088, 0x0108, 0x13c8, 0x0308][usize::from(self.message.clamp(1, 4)) - 1] | u16::from(self.version);
        let key_len = if self.message % 2 == 1 { 16u16 } else { 0 };
        let mut b = [&[2][..], &info.to_be_bytes(), &key_len.to_be_bytes(), &self.replay.to_be_bytes(), &self.nonce, &[0; 32], &self.mic].concat();
        b.extend((self.data.len() as u16).to_be_bytes());
        b.extend(&self.data);
        eapol(3, &b)
    }
}

pub(crate) fn eapol(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[2, kind][..], &(body.len() as u16).to_be_bytes(), body].concat()
}

/// The EAP packet inside an EAPOL frame.
pub(crate) fn eap_of(b: &[u8]) -> Option<&[u8]> {
    (*b.get(1)? == 0).then(|| b.get(4..4 + u16::from_be_bytes([*b.get(2)?, *b.get(3)?]) as usize)).flatten()
}

/// Group key as key data of message 3.
pub(crate) fn gtk_kde(key: &[u8]) -> Vec<u8> {
    ie(0xdd, &[&OUI[..], &[1, 1, 0], &key[..16]].concat())
}

pub(crate) fn pmkid_kde(id: &Name) -> Vec<u8> {
    ie(0xdd, &[&OUI[..], &[4], id].concat())
}

pub(crate) fn find_kde(data: &[u8], kind: u8) -> Option<&[u8]> {
    elements(data).find(|(id, d)| *id == 0xdd && d.len() >= 4 && d[..3] == OUI && d[3] == kind).map(|x| &x.1[4..])
}

// --- frames --------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum WifiKind {
    Beacon { ssid: String, channel: u16, security: Security, mobility: Option<u16> },
    /// Open system (0), fast transition (2) or SAE (3).
    Auth { algorithm: u8, seq: u8, status: u16, data: Vec<u8> },
    /// A station looks for a hidden network.
    Probe { ssid: String },
    /// `from`: the access point it comes from (reassociation).
    AssocRequest { ssid: String, from: Option<MacAddr>, ies: Vec<u8> },
    AssocResponse { status: u16, again: bool, ies: Vec<u8> },
    /// `sealed`: encrypted contents (protected management frames).
    Deauth { reason: String, number: u64, sealed: Vec<u8> },
    /// "Are we still connected?" Always protected.
    SaQuery { response: bool, number: u64, sealed: Vec<u8> },
    /// Four-way handshake.
    Key(EapolKey),
    /// Any other EAPOL frame: 802.1X authentication.
    Eapol(Vec<u8>),
    /// "Still here".
    Null,
    /// Data, encrypted unless the network is open. `peer` is the third
    /// address: the real destination or sender.
    Data { number: u64, sealed: bool, group: bool, peer: MacAddr, body: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WifiFrame {
    pub bssid: MacAddr,
    pub kind: WifiKind,
    /// Sequence number.
    pub seq: u16,
    /// Measured by the receiver.
    pub signal: f32,
    /// Where it was sent.
    #[serde(default)]
    pub channel: u16,
}

/// LLC/SNAP header in front of everything a data frame carries.
pub(crate) fn llc(ethertype: u16) -> [u8; 8] {
    let t = ethertype.to_be_bytes();
    [0xaa, 0xaa, 3, 0, 0, 0, t[0], t[1]]
}

/// What a data frame carries for an Ethernet frame (without VLAN tag).
pub(crate) fn to_body(f: &EthernetFrame) -> Vec<u8> {
    let b = EthernetFrame { vlan: None, ..f.clone() }.encode_unpadded();
    [&[0xaa, 0xaa, 3, 0, 0, 0], &b[12..]].concat()
}

pub(crate) fn from_body(dst: MacAddr, src: MacAddr, body: &[u8]) -> Option<EthernetFrame> {
    EthernetFrame::decode(&[&dst.0[..], &src.0, body.get(6..)?].concat())
}

impl WifiFrame {
    pub fn new(bssid: MacAddr, kind: WifiKind) -> Self {
        WifiFrame { bssid, kind, seq: 0, signal: 0.0, channel: 0 }
    }

    /// The MAC header.
    pub(crate) fn header(&self, dst: MacAddr, src: MacAddr) -> Vec<u8> {
        let (ty, protected, third) = match &self.kind {
            WifiKind::AssocRequest { from: None, .. } => (0x00, false, None),
            WifiKind::AssocRequest { .. } => (0x20, false, None),
            WifiKind::AssocResponse { again, .. } => (if *again { 0x30 } else { 0x10 }, false, None),
            WifiKind::Probe { .. } => (0x40, false, None),
            WifiKind::Beacon { .. } => (if dst.is_multicast() { 0x80 } else { 0x50 }, false, None),
            WifiKind::Auth { .. } => (0xb0, false, None),
            WifiKind::Deauth { sealed, .. } => (0xc0, !sealed.is_empty(), None),
            WifiKind::SaQuery { .. } => (0xd0, true, None),
            WifiKind::Key(_) | WifiKind::Eapol(_) => (0x08, false, Some(self.bssid)),
            WifiKind::Null => (0x48, false, Some(self.bssid)),
            WifiKind::Data { sealed, peer, .. } => (0x08, *sealed, Some(*peer)),
        };
        let down = src == self.bssid;
        let direction = if third.is_none() { 0 } else if down { 2 } else { 1 };
        [&[ty, direction | u8::from(protected) << 6, 0, 0][..], &dst.0, &src.0, &third.unwrap_or(self.bssid).0, &(self.seq << 4).to_le_bytes()].concat()
    }

    fn body(&self) -> Vec<u8> {
        let ccmp = |n: u64, group: bool, b: &[u8]| {
            let p = n.to_le_bytes();
            [&[p[0], p[1], 0, 0x20 | u8::from(group) << 6, p[2], p[3], p[4], p[5]], b].concat()
        };
        let rates = |channel: u16| ie(1, if channel <= 14 { &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x18, 0x30, 0x6c] } else { &[0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c] });
        match &self.kind {
            WifiKind::Beacon { ssid, channel, security, mobility } => {
                // (one a second: 977 time units)
                let mut b = [&[0; 8][..], &977u16.to_le_bytes(), &[if *security == Security::Open { 1 } else { 0x11 }, 0]].concat();
                b.extend(ie(IE_SSID, ssid.as_bytes()));
                b.extend(rates(*channel));
                b.extend(ie(3, &[*channel as u8]));
                if let Some(r) = security.rsn(mobility.is_some()) {
                    b.extend(r.encode());
                }
                b.extend(mobility.iter().flat_map(|d| mobility_ie(*d)));
                b
            }
            WifiKind::Auth { algorithm, seq, status, data } => [&[*algorithm, 0, *seq, 0][..], &status.to_le_bytes(), data].concat(),
            WifiKind::Probe { ssid } => [ie(IE_SSID, ssid.as_bytes()), rates(1)].concat(),
            WifiKind::AssocRequest { ssid, from, ies } => {
                let from = from.map_or(vec![], |m| m.0.to_vec());
                [&[0x11, 0, 10, 0][..], &from, &ie(IE_SSID, ssid.as_bytes()), &rates(1), ies].concat()
            }
            WifiKind::AssocResponse { status, ies, .. } => [&[0x11, 0][..], &status.to_le_bytes(), &[1, 0xc0], &rates(1), ies].concat(),
            WifiKind::Deauth { number, sealed, .. } if !sealed.is_empty() => ccmp(*number, false, sealed),
            WifiKind::Deauth { .. } => vec![1, 0],
            WifiKind::SaQuery { number, sealed, .. } => ccmp(*number, false, sealed),
            WifiKind::Key(k) => [&llc(ETHERTYPE_EAPOL)[..], &k.encode()].concat(),
            WifiKind::Eapol(b) => [&llc(ETHERTYPE_EAPOL)[..], b].concat(),
            WifiKind::Null => vec![],
            WifiKind::Data { number, sealed: true, group, body, .. } => ccmp(*number, *group, body),
            WifiKind::Data { body, .. } => body.clone(),
        }
    }

    /// The bytes in the air (without frame check sequence).
    pub fn encode(&self, dst: MacAddr, src: MacAddr) -> Vec<u8> {
        [self.header(dst, src), self.body()].concat()
    }

    /// The same with what a capture adds in front: channel and strength.
    pub fn radiotap(&self, dst: MacAddr, src: MacAddr, channel: u16) -> Vec<u8> {
        let (mhz, flags) = if channel <= 14 { (2407 + 5 * channel, 0x00c0u16) } else { (5000 + 5 * channel, 0x0140) };
        let mut b = vec![0, 0, 13, 0, 0x28, 0, 0, 0];
        b.extend(mhz.to_le_bytes());
        b.extend(flags.to_le_bytes());
        b.push(self.signal.round() as i8 as u8);
        b.extend(self.encode(dst, src));
        b
    }

    pub fn wire_len(&self) -> usize {
        28 + match &self.kind {
            WifiKind::Data { body, sealed, .. } => body.len() + if *sealed { 8 } else { 0 },
            _ => self.body().len(),
        }
    }

    /// Regular traffic that only hides what is interesting.
    pub fn is_keepalive(&self) -> bool {
        matches!(self.kind, WifiKind::Beacon { .. } | WifiKind::Probe { .. } | WifiKind::Null)
    }

    fn inner(&self) -> Option<EthernetFrame> {
        match &self.kind {
            WifiKind::Data { sealed: false, peer, body, .. } => from_body(*peer, *peer, body),
            _ => None,
        }
    }

    pub fn class(&self) -> ProtoClass {
        self.inner().map_or(ProtoClass::Wireless, |f| f.class())
    }

    pub fn summary(&self) -> String {
        match &self.kind {
            WifiKind::Beacon { ssid, channel, .. } => format!("802.11 ビーコン {} ch{channel}", if ssid.is_empty() { "(非公開)" } else { ssid }),
            WifiKind::Auth { status, .. } if *status != 0 => format!("802.11 認証 拒否: {} (status {status})", status_text(*status)),
            WifiKind::Auth { algorithm: 3, seq, .. } => format!("802.11 認証 SAE {}", if *seq == 1 { "Commit" } else { "Confirm" }),
            WifiKind::Auth { algorithm: 2, seq, .. } => format!("802.11 認証 高速ローミング (FT) {}", if *seq == 1 { "要求" } else { "応答" }),
            WifiKind::Auth { seq, .. } => format!("802.11 認証 オープン {}", if *seq == 1 { "要求" } else { "応答" }),
            WifiKind::Probe { ssid } => format!("802.11 プローブ要求 {ssid}"),
            WifiKind::AssocRequest { ssid, from, .. } => format!("802.11 {}要求 {ssid}", if from.is_some() { "再接続" } else { "接続" }),
            WifiKind::AssocResponse { status: 0, .. } => "802.11 接続応答 許可".into(),
            WifiKind::AssocResponse { status, .. } => format!("802.11 接続応答 拒否: {} (status {status})", status_text(*status)),
            WifiKind::Deauth { reason, sealed, .. } => format!("802.11 切断{}: {reason}", if sealed.is_empty() { "" } else { " (保護あり)" }),
            WifiKind::SaQuery { response, .. } => format!("802.11 SA Query {}", if *response { "応答" } else { "要求" }),
            WifiKind::Key(k) => format!("EAPOL-Key 4ウェイハンドシェイク {}/4", k.message),
            WifiKind::Eapol(b) => eap_of(b).map_or("EAPOL-Start".into(), crate::eap::summary),
            WifiKind::Null => "802.11 Null (まだいる)".into(),
            WifiKind::Data { sealed: true, number, group, body, .. } => format!("802.11 データ{} 暗号化 #{number} ({} bytes)", if *group { " (全体宛て)" } else { "" }, body.len()),
            WifiKind::Data { .. } => format!("802.11 データ [ {} ]", self.inner().map_or("?".into(), |f| f.summary())),
        }
    }

    pub fn describe(&self) -> Vec<String> {
        let mut v = vec![format!("BSSID: {}", self.bssid), format!("受信強度: {:.0} dBm", self.signal), self.summary()];
        let ies = match &self.kind {
            WifiKind::AssocRequest { ies, .. } | WifiKind::AssocResponse { ies, .. } => &ies[..],
            WifiKind::Auth { algorithm: 2, data, .. } => &data[..],
            WifiKind::Key(k) if k.message == 2 => &k.data[..],
            _ => &[],
        };
        if let Some(r) = Rsn::find(ies) {
            v.push(format!("鍵管理: {}  暗号: CCMP  PMF: {}", r.akms.iter().map(|a| a.name()).collect::<Vec<_>>().join(", "), if r.pmf_required { "必須" } else if r.pmf_capable { "対応" } else { "なし" }));
            if let Some(id) = r.pmkid {
                v.push(format!("PMKID: {} (すでに持っている鍵の名前)", hex(&id)));
            }
        }
        if let Some(d) = mobility(ies) {
            v.push(format!("モビリティドメイン: {d:04x}"));
        }
        if dh_public(ies).is_some() {
            v.push("Diffie-Hellman の公開値 (OWE): パスワードなしで暗号鍵を作る".into());
        }
        match &self.kind {
            WifiKind::Beacon { security, mobility, .. } => {
                v.push(format!("暗号化: {}", security.name()));
                if let Some(d) = mobility {
                    v.push(format!("高速ローミング (802.11r): モビリティドメイン {d:04x}"));
                }
            }
            WifiKind::Auth { algorithm: 3, seq: 1, status: 0, .. } => v.push("楕円曲線 P-256 の値とスカラー。パスワードそのものは分からない".into()),
            WifiKind::Auth { algorithm: 3, seq: 2, status: 0, .. } => v.push("同じパスワードから同じ鍵ができたことの証明".into()),
            WifiKind::Key(k) => {
                v.push(match k.message {
                    1 => "AP の乱数 (ANonce) を渡す",
                    2 => "端末の乱数 (SNonce) と、同じ鍵を持っている証明 (MIC)",
                    3 => "AP 側の証明と、全体宛て通信の鍵 (GTK)",
                    _ => "鍵を設定したことの確認",
                }.into());
                v.push(format!("乱数: {}…", hex(&k.nonce[..8])));
                if k.message > 1 {
                    v.push(format!("MIC: {}", hex(&k.mic)));
                }
                if k.message == 3 {
                    v.push(format!("暗号化された鍵データ: {} bytes", k.data.len()));
                }
            }
            WifiKind::Eapol(b) => v.extend(eap_of(b).map(crate::eap::describe).unwrap_or_default()),
            WifiKind::Data { sealed: true, .. } => v.push("CCMP (AES-128): 中身は鍵を持つ端末と AP にしか読めない".into()),
            WifiKind::Data { peer, .. } => v.push(format!("アドレス3: {peer}")),
            _ => {}
        }
        v
    }
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
