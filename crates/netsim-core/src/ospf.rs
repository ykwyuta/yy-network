//! OSPFv2 (RFC 2328) — multi-area link-state routing.
//!
//! * Hello to 224.0.0.5 discovers neighbours and checks parameters (area,
//!   mask, hello/dead interval). On broadcast networks the routers elect a
//!   DR and BDR (Wait timer, BackupSeen, priority / router ID); only the DR
//!   and BDR become adjacent with everybody else. Point-to-point interfaces
//!   skip the election.
//! * Full neighbour state machine: Down → Init → 2-Way → ExStart (master /
//!   slave negotiation) → Exchange (Database Description) → Loading (Link
//!   State Request) → Full.
//! * Reliable flooding with LS Update / LS Ack, retransmission lists and the
//!   AllDRouters (224.0.0.6) / AllSPFRouters rules of broadcast networks.
//! * LSAs: Router (1), Network (2, by the DR), Summary (3) and ASBR-Summary
//!   (4) by area border routers, AS-External (5, E1/E2) for redistributed
//!   static routes and default-information originate. LSAs age, are
//!   refreshed every 30 minutes and are flushed with MaxAge.
//! * Per-area SPF (Dijkstra over routers and transit networks), inter-area
//!   routes through ABRs, external routes through ASBRs; preference
//!   intra-area > inter-area > E1 > E2.
//!
//! Packets are encoded in the real OSPFv2 wire format (with checksums), so
//! the pcap export opens cleanly in Wireshark.

use crate::addr::{prefix_mask, Ipv4Cidr, MacAddr};
use crate::decode::Rd;
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::{checksum, EtherPayload, IpPayload, Ipv4Packet};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const PROTO_OSPF: u8 = 89;
pub const ALL_SPF_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
pub const ALL_D_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 6);
pub const ALL_SPF_MAC: MacAddr = MacAddr([0x01, 0x00, 0x5e, 0x00, 0x00, 0x05]);
pub const ALL_DR_MAC: MacAddr = MacAddr([0x01, 0x00, 0x5e, 0x00, 0x00, 0x06]);
const INITIAL_SEQ: u32 = 0x8000_0001;
pub const MAX_AGE: u16 = 3600;
const LS_REFRESH: u16 = 1800;
const MAX_AGE_DIFF: u16 = 900;
const RXMT: SimTime = 5 * SEC;
const LS_INFINITY: u32 = 0xff_ffff;
/// Flooding scope key of AS-external LSAs.
pub const AS_SCOPE: u32 = u32::MAX;
const ZERO: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

fn mask_of(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(prefix_mask(prefix))
}
fn prefix_of(mask: Ipv4Addr) -> u8 {
    u32::from(mask).count_ones() as u8
}
pub fn area_str(a: u32) -> String {
    Ipv4Addr::from(a).to_string()
}
fn scope_name(s: u32) -> String {
    if s == AS_SCOPE {
        "AS全体".into()
    } else {
        format!("エリア {}", area_str(s))
    }
}

// ---------------------------------------------------------------------------
// LSAs
// ---------------------------------------------------------------------------

/// (LS type, Link State ID, Advertising Router)
pub type LsaKey = (u8, Ipv4Addr, Ipv4Addr);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkType {
    P2p,
    Transit,
    Stub,
    /// Virtual link through a transit area (backbone only).
    Virtual,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterLink {
    pub kind: LinkType,
    /// P2p: neighbour router ID; Transit: DR address; Stub: network.
    pub id: Ipv4Addr,
    /// P2p / Transit: own interface address; Stub: mask.
    pub data: Ipv4Addr,
    pub metric: u16,
}

impl RouterLink {
    pub fn describe(&self) -> String {
        match self.kind {
            LinkType::P2p => format!("ポイントツーポイント: 隣接ルータ {} (自IF {}) コスト {}", self.id, self.data, self.metric),
            LinkType::Transit => format!("トランジット網: DR {} (自IF {}) コスト {}", self.id, self.data, self.metric),
            LinkType::Stub => format!("スタブ網: {}/{} コスト {}", self.id, prefix_of(self.data), self.metric),
            LinkType::Virtual => format!("仮想リンク: ABR {} (自IF {}) コスト {}", self.id, self.data, self.metric),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LsaBody {
    Router { abr: bool, asbr: bool, links: Vec<RouterLink> },
    Network { mask: Ipv4Addr, routers: Vec<Ipv4Addr> },
    Summary { mask: Ipv4Addr, metric: u32 },
    AsbrSummary { metric: u32 },
    External { mask: Ipv4Addr, e2: bool, metric: u32 },
    /// NSSA external (type 7), flooded only inside its NSSA.
    Nssa { mask: Ipv4Addr, e2: bool, metric: u32, fwd: Ipv4Addr },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lsa {
    pub age: u16,
    pub id: Ipv4Addr,
    pub adv: Ipv4Addr,
    pub seq: u32,
    pub body: LsaBody,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsaHeader {
    pub age: u16,
    pub ls_type: u8,
    pub id: Ipv4Addr,
    pub adv: Ipv4Addr,
    pub seq: u32,
    pub checksum: u16,
    pub length: u16,
}

pub fn type_name(t: u8) -> &'static str {
    match t {
        1 => "Router-LSA",
        2 => "Network-LSA",
        3 => "Summary-LSA",
        4 => "ASBR-Summary-LSA",
        5 => "AS-External-LSA",
        7 => "NSSA-External-LSA",
        _ => "不明なLSA",
    }
}

/// Which instance is more recent (RFC 2328 13.1, without the checksum rule).
fn compare(a_seq: u32, a_age: u16, b_seq: u32, b_age: u16) -> Ordering {
    let (a, b) = (a_seq as i32, b_seq as i32);
    if a != b {
        return a.cmp(&b);
    }
    match (a_age >= MAX_AGE, b_age >= MAX_AGE) {
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        _ => {}
    }
    if a_age.abs_diff(b_age) > MAX_AGE_DIFF {
        return b_age.cmp(&a_age);
    }
    Ordering::Equal
}

impl LsaHeader {
    pub fn key(&self) -> LsaKey {
        (self.ls_type, self.id, self.adv)
    }
    pub fn cmp_with(&self, o: &LsaHeader) -> Ordering {
        compare(self.seq, self.age, o.seq, o.age)
    }
    fn encode(&self, b: &mut Vec<u8>) {
        b.extend_from_slice(&self.age.to_be_bytes());
        b.push(0x02);
        b.push(self.ls_type);
        b.extend_from_slice(&self.id.octets());
        b.extend_from_slice(&self.adv.octets());
        b.extend_from_slice(&self.seq.to_be_bytes());
        b.extend_from_slice(&self.checksum.to_be_bytes());
        b.extend_from_slice(&self.length.to_be_bytes());
    }
    pub fn line(&self) -> String {
        format!("{} ID {} 広告 {} seq 0x{:08x} age {}", type_name(self.ls_type), self.id, self.adv, self.seq, self.age)
    }
}

impl LsaHeader {
    fn decode(r: &mut Rd) -> Option<Self> {
        let age = r.u16()?;
        r.u8()?;
        Some(LsaHeader { age, ls_type: r.u8()?, id: r.ip()?, adv: r.ip()?, seq: r.u32()?, checksum: r.u16()?, length: r.u16()? })
    }
}

impl Lsa {
    fn decode(r: &mut Rd) -> Option<Self> {
        let h = LsaHeader::decode(r)?;
        let mut r = Rd(r.take(usize::from(h.length).checked_sub(20)?)?);
        let external = |x: u32| (x >> 31 == 1, x & LS_INFINITY);
        let body = match h.ls_type {
            1 => {
                let flags = r.u8()?;
                r.u8()?;
                let n = r.u16()?;
                let mut links = vec![];
                for _ in 0..n {
                    let (id, data, kind) = (r.ip()?, r.ip()?, r.u8()?);
                    r.u8()?;
                    let kind = match kind {
                        1 => LinkType::P2p,
                        2 => LinkType::Transit,
                        3 => LinkType::Stub,
                        _ => LinkType::Virtual,
                    };
                    links.push(RouterLink { kind, id, data, metric: r.u16()? });
                }
                LsaBody::Router { abr: flags & 1 != 0, asbr: flags & 2 != 0, links }
            }
            2 => LsaBody::Network { mask: r.ip()?, routers: std::iter::from_fn(|| r.ip()).collect() },
            3 => LsaBody::Summary { mask: r.ip()?, metric: r.u32()? },
            4 => {
                r.u32()?;
                LsaBody::AsbrSummary { metric: r.u32()? }
            }
            5 => {
                let (mask, (e2, metric)) = (r.ip()?, external(r.u32()?));
                LsaBody::External { mask, e2, metric }
            }
            7 => {
                let (mask, (e2, metric)) = (r.ip()?, external(r.u32()?));
                LsaBody::Nssa { mask, e2, metric, fwd: r.ip()? }
            }
            _ => return None,
        };
        Some(Lsa { age: h.age, id: h.id, adv: h.adv, seq: h.seq, body })
    }
    pub fn ls_type(&self) -> u8 {
        match self.body {
            LsaBody::Router { .. } => 1,
            LsaBody::Network { .. } => 2,
            LsaBody::Summary { .. } => 3,
            LsaBody::AsbrSummary { .. } => 4,
            LsaBody::External { .. } => 5,
            LsaBody::Nssa { .. } => 7,
        }
    }
    pub fn key(&self) -> LsaKey {
        (self.ls_type(), self.id, self.adv)
    }
    pub fn header(&self) -> LsaHeader {
        let b = self.encode();
        LsaHeader {
            age: self.age,
            ls_type: self.ls_type(),
            id: self.id,
            adv: self.adv,
            seq: self.seq,
            checksum: u16::from_be_bytes([b[16], b[17]]),
            length: b.len() as u16,
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        match &self.body {
            LsaBody::Router { abr, asbr, links } => {
                body.push(u8::from(*abr) | (u8::from(*asbr) << 1));
                body.push(0);
                body.extend_from_slice(&(links.len() as u16).to_be_bytes());
                for l in links {
                    body.extend_from_slice(&l.id.octets());
                    body.extend_from_slice(&l.data.octets());
                    body.push(match l.kind {
                        LinkType::P2p => 1,
                        LinkType::Transit => 2,
                        LinkType::Stub => 3,
                        LinkType::Virtual => 4,
                    });
                    body.push(0);
                    body.extend_from_slice(&l.metric.to_be_bytes());
                }
            }
            LsaBody::Network { mask, routers } => {
                body.extend_from_slice(&mask.octets());
                for r in routers {
                    body.extend_from_slice(&r.octets());
                }
            }
            LsaBody::Summary { mask, metric } => {
                body.extend_from_slice(&mask.octets());
                body.extend_from_slice(&(*metric).min(LS_INFINITY).to_be_bytes());
            }
            LsaBody::AsbrSummary { metric } => {
                body.extend_from_slice(&[0; 4]);
                body.extend_from_slice(&(*metric).min(LS_INFINITY).to_be_bytes());
            }
            LsaBody::External { mask, e2, metric } => {
                body.extend_from_slice(&mask.octets());
                let m = (*metric).min(LS_INFINITY).to_be_bytes();
                body.push(if *e2 { 0x80 } else { 0 });
                body.extend_from_slice(&m[1..]);
                body.extend_from_slice(&[0; 8]); // forwarding address, route tag
            }
            LsaBody::Nssa { mask, e2, metric, fwd } => {
                body.extend_from_slice(&mask.octets());
                let m = (*metric).min(LS_INFINITY).to_be_bytes();
                body.push(if *e2 { 0x80 } else { 0 });
                body.extend_from_slice(&m[1..]);
                body.extend_from_slice(&fwd.octets());
                body.extend_from_slice(&[0; 4]);
            }
        }
        let len = 20 + body.len();
        let mut b = Vec::with_capacity(len);
        LsaHeader { age: self.age, ls_type: self.ls_type(), id: self.id, adv: self.adv, seq: self.seq, checksum: 0, length: len as u16 }
            .encode(&mut b);
        b.extend_from_slice(&body);
        fletcher_lsa(&mut b);
        b
    }
    pub fn title(&self) -> String {
        format!("{} ID {} 広告ルータ {} seq 0x{:08x} age {}", type_name(self.ls_type()), self.id, self.adv, self.seq, self.age)
    }
    pub fn details(&self) -> Vec<String> {
        match &self.body {
            LsaBody::Router { abr, asbr, links } => {
                let mut v = Vec::new();
                if *abr || *asbr {
                    let mut f = Vec::new();
                    if *abr {
                        f.push("ABR (エリア境界ルータ)");
                    }
                    if *asbr {
                        f.push("ASBR (AS境界ルータ)");
                    }
                    v.push(f.join(" / "));
                }
                v.extend(links.iter().map(|l| l.describe()));
                v
            }
            LsaBody::Network { mask, routers } => {
                let p = prefix_of(*mask);
                let r: Vec<String> = routers.iter().map(|r| r.to_string()).collect();
                vec![format!("ネットワーク {}/{p} 接続ルータ [{}]", Ipv4Cidr::new(self.id, p).network(), r.join(", "))]
            }
            LsaBody::Summary { mask, metric } => vec![format!("エリア間経路 {}/{} コスト {metric}", self.id, prefix_of(*mask))],
            LsaBody::AsbrSummary { metric } => vec![format!("ASBR {} までのコスト {metric}", self.id)],
            LsaBody::External { mask, e2, metric } => {
                vec![format!("外部経路 {}/{} {} メトリック {metric}", self.id, prefix_of(*mask), if *e2 { "E2" } else { "E1" })]
            }
            LsaBody::Nssa { mask, e2, metric, fwd } => vec![format!(
                "NSSA外部経路 {}/{} {} メトリック {metric} 転送アドレス {fwd} (ABRがType-5に変換)",
                self.id,
                prefix_of(*mask),
                if *e2 { "N2" } else { "N1" }
            )],
        }
    }
}

/// ISO 8473 Fletcher checksum used for LSAs (computed from byte 2, i.e.
/// excluding the age field; checksum stored at bytes 16..18).
fn fletcher_lsa(lsa: &mut [u8]) {
    let data = &mut lsa[2..];
    data[14] = 0;
    data[15] = 0;
    let (mut c0, mut c1) = (0i32, 0i32);
    for &b in data.iter() {
        c0 = (c0 + b as i32) % 255;
        c1 = (c1 + c0) % 255;
    }
    let len = data.len() as i32;
    let mut x = ((len - 15) * c0 - c1) % 255;
    if x <= 0 {
        x += 255;
    }
    let mut y = 510 - c0 - x;
    if y > 255 {
        y -= 255;
    }
    data[14] = x as u8;
    data[15] = y as u8;
}

// ---------------------------------------------------------------------------
// Packets
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OspfPacket {
    pub router_id: Ipv4Addr,
    pub area: u32,
    pub body: OspfBody,
    #[serde(default)]
    pub auth: OspfAuthData,
}

/// Authentication field of the OSPF header (RFC 2328 D).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub enum OspfAuthData {
    #[default]
    None,
    /// AuType 1: clear-text password (8 bytes).
    Simple([u8; 8]),
    /// AuType 2: keyed MD5 digest appended to the packet.
    Md5 { key_id: u8, seq: u32, digest: [u8; 16] },
}

/// Area / interface authentication setting.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub enum OspfAuth {
    #[default]
    None,
    Simple(String),
    Md5 { key_id: u8, key: String },
}

impl OspfAuth {
    pub fn name(&self) -> &'static str {
        match self {
            OspfAuth::None => "なし",
            OspfAuth::Simple(_) => "平文パスワード",
            OspfAuth::Md5 { .. } => "MD5",
        }
    }
}

fn pad8(k: &str) -> [u8; 8] {
    let mut a = [0u8; 8];
    for (d, s) in a.iter_mut().zip(k.bytes()) {
        *d = s;
    }
    a
}

fn md5_digest(pkt: &[u8], key: &str) -> [u8; 16] {
    use md5::{Digest, Md5};
    let mut k = [0u8; 16];
    for (d, s) in k.iter_mut().zip(key.bytes()) {
        *d = s;
    }
    let mut h = Md5::new();
    h.update(pkt);
    h.update(k);
    h.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum OspfBody {
    Hello(OspfHello),
    Dbd(OspfDbd),
    Lsr(Vec<LsaKey>),
    Lsu(Vec<Lsa>),
    Ack(Vec<LsaHeader>),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OspfHello {
    /// Options: E (0x02) = external routing capable, N (0x08) = NSSA.
    #[serde(default = "default_options")]
    pub options: u8,
    pub mask: Ipv4Addr,
    pub hello: u16,
    pub priority: u8,
    pub dead: u32,
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
    pub neighbors: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OspfDbd {
    #[serde(default = "default_dbd_mtu")]
    pub mtu: u16,
    #[serde(default = "default_options")]
    pub options: u8,
    pub init: bool,
    pub more: bool,
    pub master: bool,
    pub seq: u32,
    pub headers: Vec<LsaHeader>,
}

fn default_dbd_mtu() -> u16 {
    1500
}

fn default_options() -> u8 {
    0x02
}

impl OspfDbd {
    fn flags(&self) -> String {
        let mut f = Vec::new();
        if self.init {
            f.push("I");
        }
        if self.more {
            f.push("M");
        }
        if self.master {
            f.push("MS");
        }
        f.join("|")
    }
}

impl OspfPacket {
    pub fn is_hello(&self) -> bool {
        matches!(self.body, OspfBody::Hello(_))
    }
    pub fn type_code(&self) -> u8 {
        match self.body {
            OspfBody::Hello(_) => 1,
            OspfBody::Dbd(_) => 2,
            OspfBody::Lsr(_) => 3,
            OspfBody::Lsu(_) => 4,
            OspfBody::Ack(_) => 5,
        }
    }

    pub fn summary(&self) -> String {
        let rid = self.router_id;
        match &self.body {
            OspfBody::Hello(h) => {
                let dr = if h.dr == ZERO { String::new() } else { format!(" DR={}", h.dr) };
                format!("OSPF Hello RID={rid} 隣接={}{dr}", h.neighbors.len())
            }
            OspfBody::Dbd(d) => format!("OSPF DBD RID={rid} [{}] seq={} LSA={}", d.flags(), d.seq, d.headers.len()),
            OspfBody::Lsr(r) => format!("OSPF LS Request RID={rid} 要求 {}", r.len()),
            OspfBody::Lsu(u) => {
                let l: Vec<String> = u.iter().map(|l| format!("T{}:{}#{:x}", l.ls_type(), l.id, l.seq)).collect();
                format!("OSPF LS Update RID={rid} [{}]", l.join(" "))
            }
            OspfBody::Ack(a) => format!("OSPF LS Ack RID={rid} 確認 {}", a.len()),
        }
    }

    pub fn describe(&self) -> Vec<String> {
        let mut v = vec![
            format!("ルータID: {}", self.router_id),
            format!("エリア: {}{}", area_str(self.area), if self.area == 0 { " (バックボーン)" } else { "" }),
            match &self.auth {
                OspfAuthData::None => "認証: なし (AuType 0)".to_string(),
                OspfAuthData::Simple(p) => format!("認証: 平文パスワード (AuType 1) \"{}\"", String::from_utf8_lossy(p).trim_end_matches('\0')),
                OspfAuthData::Md5 { key_id, seq, .. } => format!("認証: MD5 (AuType 2) キーID {key_id} 暗号シーケンス {seq} (ダイジェスト16バイトを末尾に付加)"),
            },
        ];
        match &self.body {
            OspfBody::Hello(h) => {
                v.push("タイプ: 1 (Hello)".into());
                v.push(format!("ネットワークマスク: {}", h.mask));
                v.push(format!("Hello間隔: {} 秒 / Dead間隔: {} 秒 / 優先度: {}", h.hello, h.dead, h.priority));
                v.push(format!("DR: {} / BDR: {}", h.dr, h.bdr));
                v.push(format!(
                    "オプション: 0x{:02x} (E={} 外部経路可, N={} NSSA) ※エリア種別が一致しないと隣接しない",
                    h.options,
                    (h.options & 0x02 != 0) as u8,
                    (h.options & 0x08 != 0) as u8
                ));
                if h.neighbors.is_empty() {
                    v.push("認識済み隣接ルータ: なし".into());
                }
                for n in &h.neighbors {
                    v.push(format!("認識済み隣接ルータ: {n}"));
                }
            }
            OspfBody::Dbd(d) => {
                v.push("タイプ: 2 (Database Description)".into());
                v.push(format!("インターフェースMTU: {}", d.mtu));
                v.push(format!(
                    "フラグ: {} ({}{}{}) / DDシーケンス番号: {}",
                    if d.flags().is_empty() { "なし".into() } else { d.flags() },
                    if d.init { "初期 " } else { "" },
                    if d.more { "続きあり " } else { "最後 " },
                    if d.master { "マスタ" } else { "スレーブ" },
                    d.seq
                ));
                for h in &d.headers {
                    v.push(format!("LSAヘッダ: {}", h.line()));
                }
            }
            OspfBody::Lsr(r) => {
                v.push("タイプ: 3 (Link State Request)".into());
                for (t, id, adv) in r {
                    v.push(format!("要求: {} ID {id} 広告 {adv}", type_name(*t)));
                }
            }
            OspfBody::Lsu(u) => {
                v.push(format!("タイプ: 4 (LS Update) LSA数 {}", u.len()));
                for l in u {
                    v.push(l.title());
                    for d in l.details() {
                        v.push(format!("   {d}"));
                    }
                }
            }
            OspfBody::Ack(a) => {
                v.push("タイプ: 5 (LS Acknowledgment)".into());
                for h in a {
                    v.push(format!("確認: {}", h.line()));
                }
            }
        }
        v
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.encode_unsigned();
        if let OspfAuthData::Md5 { digest, .. } = &self.auth {
            v.extend_from_slice(digest);
        }
        v
    }

    pub(crate) fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd(b);
        r.u8()?;
        let (kind, len) = (r.u8()?, r.u16()? as usize);
        let (router_id, area) = (r.ip()?, r.u32()?);
        r.u16()?;
        let autype = r.u16()?;
        let field: [u8; 8] = r.take(8)?.try_into().ok()?;
        let auth = match autype {
            1 => OspfAuthData::Simple(field),
            2 => OspfAuthData::Md5 {
                key_id: field[2],
                seq: u32::from_be_bytes(field[4..].try_into().ok()?),
                digest: b.get(len..len + 16)?.try_into().ok()?,
            },
            _ => OspfAuthData::None,
        };
        let mut r = Rd(b.get(24..len)?);
        let headers = |r: &mut Rd| std::iter::from_fn(|| LsaHeader::decode(r)).collect();
        let body = match kind {
            1 => {
                let (mask, hello, options, priority) = (r.ip()?, r.u16()?, r.u8()?, r.u8()?);
                let (dead, dr, bdr) = (r.u32()?, r.ip()?, r.ip()?);
                let neighbors = std::iter::from_fn(|| r.ip()).collect();
                OspfBody::Hello(OspfHello { options, mask, hello, priority, dead, dr, bdr, neighbors })
            }
            2 => {
                let (mtu, options, f, seq) = (r.u16()?, r.u8()?, r.u8()?, r.u32()?);
                OspfBody::Dbd(OspfDbd { mtu, options, init: f & 4 != 0, more: f & 2 != 0, master: f & 1 != 0, seq, headers: headers(&mut r) })
            }
            3 => OspfBody::Lsr(std::iter::from_fn(|| Some((r.u32()? as u8, r.ip()?, r.ip()?))).collect()),
            4 => {
                let n = r.u32()?;
                OspfBody::Lsu((0..n).map(|_| Lsa::decode(&mut r)).collect::<Option<_>>()?)
            }
            5 => OspfBody::Ack(headers(&mut r)),
            _ => return None,
        };
        Some(OspfPacket { router_id, area, body, auth })
    }

    /// The packet without the MD5 digest (what the digest is computed over).
    pub fn encode_unsigned(&self) -> Vec<u8> {
        let mut b = Vec::new();
        match &self.body {
            OspfBody::Hello(h) => {
                b.extend_from_slice(&h.mask.octets());
                b.extend_from_slice(&h.hello.to_be_bytes());
                b.push(h.options);
                b.push(h.priority);
                b.extend_from_slice(&h.dead.to_be_bytes());
                b.extend_from_slice(&h.dr.octets());
                b.extend_from_slice(&h.bdr.octets());
                for n in &h.neighbors {
                    b.extend_from_slice(&n.octets());
                }
            }
            OspfBody::Dbd(d) => {
                b.extend_from_slice(&d.mtu.to_be_bytes());
                b.push(d.options);
                b.push((u8::from(d.init) << 2) | (u8::from(d.more) << 1) | u8::from(d.master));
                b.extend_from_slice(&d.seq.to_be_bytes());
                for h in &d.headers {
                    h.encode(&mut b);
                }
            }
            OspfBody::Lsr(r) => {
                for (t, id, adv) in r {
                    b.extend_from_slice(&(*t as u32).to_be_bytes());
                    b.extend_from_slice(&id.octets());
                    b.extend_from_slice(&adv.octets());
                }
            }
            OspfBody::Lsu(u) => {
                b.extend_from_slice(&(u.len() as u32).to_be_bytes());
                for l in u {
                    b.extend_from_slice(&l.encode());
                }
            }
            OspfBody::Ack(a) => {
                for h in a {
                    h.encode(&mut b);
                }
            }
        }
        let len = 24 + b.len();
        let mut h = Vec::with_capacity(len);
        h.push(2);
        h.push(self.type_code());
        h.extend_from_slice(&(len as u16).to_be_bytes());
        h.extend_from_slice(&self.router_id.octets());
        h.extend_from_slice(&self.area.to_be_bytes());
        h.extend_from_slice(&[0, 0]); // checksum
        let autype: u16 = match self.auth {
            OspfAuthData::None => 0,
            OspfAuthData::Simple(_) => 1,
            OspfAuthData::Md5 { .. } => 2,
        };
        h.extend_from_slice(&autype.to_be_bytes());
        if !matches!(self.auth, OspfAuthData::Md5 { .. }) {
            // checksum over the packet excluding the 8-byte authentication field
            let mut ck = h.clone();
            ck.extend_from_slice(&b);
            let c = checksum(&ck, 0);
            h[12..14].copy_from_slice(&c.to_be_bytes());
        }
        match &self.auth {
            OspfAuthData::None => h.extend_from_slice(&[0; 8]),
            OspfAuthData::Simple(p) => h.extend_from_slice(p),
            OspfAuthData::Md5 { key_id, seq, .. } => {
                h.extend_from_slice(&[0, 0, *key_id, 16]);
                h.extend_from_slice(&seq.to_be_bytes());
            }
        }
        h.extend_from_slice(&b);
        h
    }
}

// ---------------------------------------------------------------------------
// Configuration & runtime
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OspfConfig {
    pub enabled: bool,
    pub router_id: Option<Ipv4Addr>,
    pub hello: u16,
    pub dead: u16,
    /// Advertise a default route as an E2 external (default-information originate).
    pub default_originate: bool,
    /// Redistribute static routes as E2 externals (metric 20).
    pub redistribute_static: bool,
    /// Per-area settings (type, ranges, authentication).
    pub areas: Vec<OspfArea>,
    /// ASBR: summary-address for redistributed routes.
    pub summary_addresses: Vec<Ipv4Cidr>,
    /// Virtual links: (transit area, peer ABR router ID).
    pub virtual_links: Vec<VirtualLink>,
}

impl Default for OspfConfig {
    fn default() -> Self {
        OspfConfig {
            enabled: false,
            router_id: None,
            hello: 10,
            dead: 40,
            default_originate: false,
            redistribute_static: false,
            areas: vec![],
            summary_addresses: vec![],
            virtual_links: vec![],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AreaKind {
    #[default]
    Normal,
    /// No AS-external LSAs; the ABR injects a default route.
    Stub,
    /// Stub + no inter-area summaries except the default.
    TotallyStub,
    /// Not-so-stubby: externals enter as type 7 and leave translated to type 5.
    Nssa,
    /// NSSA without inter-area summaries (default only).
    TotallyNssa,
}

impl AreaKind {
    pub fn name(&self) -> &'static str {
        match self {
            AreaKind::Normal => "通常エリア",
            AreaKind::Stub => "スタブエリア",
            AreaKind::TotallyStub => "トータリースタブエリア",
            AreaKind::Nssa => "NSSA",
            AreaKind::TotallyNssa => "トータリーNSSA",
        }
    }
    /// No type 5 / type 4 LSAs inside.
    pub fn stubby(&self) -> bool {
        *self != AreaKind::Normal
    }
    pub fn nssa(&self) -> bool {
        matches!(self, AreaKind::Nssa | AreaKind::TotallyNssa)
    }
    pub fn totally(&self) -> bool {
        matches!(self, AreaKind::TotallyStub | AreaKind::TotallyNssa)
    }
    /// Hello option bits this area requires.
    pub fn options(&self) -> u8 {
        match self {
            AreaKind::Normal => 0x02,
            AreaKind::Stub | AreaKind::TotallyStub => 0x00,
            AreaKind::Nssa | AreaKind::TotallyNssa => 0x08,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AreaRange {
    pub prefix: Ipv4Cidr,
    /// false = not-advertise (hide the component routes)
    pub advertise: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OspfArea {
    pub id: u32,
    pub kind: AreaKind,
    /// ABR: summarise these prefixes of this area into other areas.
    pub ranges: Vec<AreaRange>,
    /// Cost of the default route injected into a stub area.
    pub default_cost: u32,
    pub auth: OspfAuth,
}

impl Default for OspfArea {
    fn default() -> Self {
        OspfArea { id: 0, kind: AreaKind::Normal, ranges: vec![], default_cost: 1, auth: OspfAuth::None }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VirtualLink {
    pub transit_area: u32,
    pub peer: Ipv4Addr,
}

impl OspfConfig {
    pub fn area(&self, id: u32) -> OspfArea {
        self.areas.iter().find(|a| a.id == id).cloned().unwrap_or(OspfArea { id, ..Default::default() })
    }
    pub fn area_kind(&self, id: u32) -> AreaKind {
        self.areas.iter().find(|a| a.id == id).map(|a| a.kind).unwrap_or_default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NbrState {
    Down,
    Init,
    TwoWay,
    ExStart,
    Exchange,
    Loading,
    Full,
}

impl NbrState {
    pub fn name(&self) -> &'static str {
        match self {
            NbrState::Down => "DOWN",
            NbrState::Init => "INIT",
            NbrState::TwoWay => "2WAY",
            NbrState::ExStart => "EXSTART",
            NbrState::Exchange => "EXCHANGE",
            NbrState::Loading => "LOADING",
            NbrState::Full => "FULL",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum IfState {
    #[default]
    Down,
    Waiting,
    P2p,
    DrOther,
    Backup,
    Dr,
}

impl IfState {
    pub fn name(&self) -> &'static str {
        match self {
            IfState::Down => "DOWN",
            IfState::Waiting => "WAITING",
            IfState::P2p => "P2P",
            IfState::DrOther => "DROTHER",
            IfState::Backup => "BDR",
            IfState::Dr => "DR",
        }
    }
}

#[derive(Clone, Debug)]
pub struct OspfIface {
    pub state: IfState,
    pub area: u32,
    pub addr: Option<Ipv4Cidr>,
    pub p2p: bool,
    pub priority: u8,
    pub cost: u16,
    /// Interface addresses of the DR / BDR (0.0.0.0 = none).
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
    wait_until: SimTime,
    /// Virtual link: (transit area, peer router ID, peer address).
    pub virt: Option<(u32, Ipv4Addr, Ipv4Addr)>,
}

impl Default for OspfIface {
    fn default() -> Self {
        OspfIface {
            state: IfState::Down,
            area: 0,
            addr: None,
            p2p: false,
            priority: 1,
            cost: 10,
            dr: ZERO,
            bdr: ZERO,
            wait_until: 0,
            virt: None,
        }
    }
}

impl OspfIface {
    fn up(&self) -> bool {
        self.state != IfState::Down
    }
    fn my_ip(&self) -> Ipv4Addr {
        self.addr.map(|a| a.addr).unwrap_or(ZERO)
    }
    fn is_dr_or_bdr(&self) -> bool {
        matches!(self.state, IfState::Dr | IfState::Backup)
    }
}

#[derive(Clone, Debug)]
pub struct Neighbor {
    pub rid: Ipv4Addr,
    pub ip: Ipv4Addr,
    pub state: NbrState,
    pub last_hello: SimTime,
    pub priority: u8,
    /// DR / BDR the neighbour declares in its Hello.
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
    /// This router is the master of the database exchange.
    pub master: bool,
    dd_seq: u32,
    summary: std::collections::VecDeque<LsaHeader>,
    last_dbd: Option<OspfDbd>,
    last_dbd_at: SimTime,
    pub requests: BTreeMap<LsaKey, LsaHeader>,
    lsr_at: SimTime,
    /// LSAs flooded to this neighbour and not acknowledged yet (sent at).
    pub retrans: BTreeMap<LsaKey, SimTime>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RouteKind {
    Intra,
    Inter,
    E1,
    N1,
    E2,
    N2,
}

impl RouteKind {
    pub fn code(&self) -> &'static str {
        match self {
            RouteKind::Intra => "O",
            RouteKind::Inter => "O IA",
            RouteKind::E1 => "O E1",
            RouteKind::E2 => "O E2",
            RouteKind::N1 => "O N1",
            RouteKind::N2 => "O N2",
        }
    }
    pub fn note(&self) -> &'static str {
        match self {
            RouteKind::Intra => "",
            RouteKind::Inter => ", エリア間",
            RouteKind::E1 => ", 外部タイプ1",
            RouteKind::E2 => ", 外部タイプ2",
            RouteKind::N1 => ", NSSA外部タイプ1",
            RouteKind::N2 => ", NSSA外部タイプ2",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct OspfRoute {
    pub dest: Ipv4Cidr,
    /// Equal-cost next hops (ECMP), sorted.
    pub next_hops: Vec<Ipv4Addr>,
    pub cost: u32,
    /// Router that advertised the destination (or the ABR / ASBR).
    pub via_router: Ipv4Addr,
    pub kind: RouteKind,
    pub area: u32,
}

#[derive(Clone, Debug)]
pub struct LsaEntry {
    pub lsa: Lsa,
    installed: SimTime,
}

impl LsaEntry {
    pub fn age(&self, now: SimTime) -> u16 {
        let add = (now.saturating_sub(self.installed) / SEC).min(MAX_AGE as SimTime) as u16;
        self.lsa.age.saturating_add(add).min(MAX_AGE)
    }
    fn header(&self, now: SimTime) -> LsaHeader {
        let mut h = self.lsa.header();
        h.age = self.age(now);
        h
    }
    /// Copy for transmission (age + InfTransDelay).
    fn to_send(&self, now: SimTime) -> Lsa {
        let mut l = self.lsa.clone();
        l.age = (self.age(now) + 1).min(MAX_AGE);
        l
    }
}

#[derive(Clone, Debug, Default)]
pub struct OspfRuntime {
    /// (interface index, neighbour router id)
    pub neighbors: BTreeMap<(usize, Ipv4Addr), Neighbor>,
    /// (flooding scope = area or AS_SCOPE, key) → LSA
    pub lsdb: BTreeMap<(u32, LsaKey), LsaEntry>,
    pub ifaces: Vec<OspfIface>,
    pub routes: Vec<OspfRoute>,
    pub router_id: Option<Ipv4Addr>,
    last_seq: HashMap<LsaKey, u32>,
    next_hello: SimTime,
    next_age: SimTime,
    originate_pending: bool,
    spf_pending: bool,
    active: bool,
    /// Virtual link endpoints found by the last SPF: (cost, my address, peer address).
    pub vlink_info: Vec<Option<(u32, Ipv4Addr, Ipv4Addr)>>,
    /// Type-5 LSAs we originate by translating type 7 (NSSA ABR).
    translated: BTreeSet<Ipv4Addr>,
    md5_seq: u32,
    /// Configuration seen last tick: a change re-runs origination and SPF.
    last_cfg: Option<OspfConfig>,
}

impl OspfRuntime {
    pub fn is_abr(&self) -> bool {
        self.areas().len() >= 2
    }
    pub fn areas(&self) -> BTreeSet<u32> {
        self.ifaces.iter().filter(|f| f.up()).map(|f| f.area).collect()
    }
}

fn scope_of(area: u32, ls_type: u8) -> u32 {
    if ls_type == 5 {
        AS_SCOPE
    } else {
        area
    }
}

// ---------------------------------------------------------------------------
// Protocol machinery
// ---------------------------------------------------------------------------

impl IpNode {
    fn ospf_rid(&self) -> Option<Ipv4Addr> {
        self.ospf.router_id.or_else(|| self.ifaces.iter().filter_map(|i| i.addr.map(|a| a.addr)).max())
    }

    fn ospf_iface_up(&self, ctx: &Ctx, i: usize) -> bool {
        let f = &self.ifaces[i];
        let carrier = match f.port {
            Some(p) => ctx.port_up.get(p).copied().unwrap_or(true),
            None => true,
        };
        f.enabled && f.ospf && f.addr.is_some() && carrier
    }

    pub(crate) fn ospf_tick(&mut self, ctx: &mut Ctx) {
        if !self.ospf.enabled {
            if self.rt.ospf.active {
                self.rt.ospf = OspfRuntime::default();
                ctx.log(Layer::L3, "OSPF: 無効化 → 隣接・LSDB・OSPFルートを削除");
            }
            return;
        }
        let Some(rid) = self.ospf_rid() else { return };
        let now = ctx.now;
        if !self.rt.ospf.active || self.rt.ospf.router_id != Some(rid) {
            self.rt.ospf = OspfRuntime { active: true, router_id: Some(rid), next_age: now + SEC, ..Default::default() };
            ctx.log(Layer::L3, format!("OSPF: プロセス開始 ルータID {rid}"));
        }
        if self.rt.ospf.last_cfg.as_ref() != Some(&self.ospf) {
            if self.rt.ospf.last_cfg.is_some() {
                ctx.log(Layer::L3, "OSPF: 設定変更 → LSAを再生成してSPFを再計算");
            }
            self.rt.ospf.last_cfg = Some(self.ospf.clone());
            self.rt.ospf.originate_pending = true;
            self.rt.ospf.spf_pending = true;
        }
        let n = self.ifaces.len();
        let nv = self.ospf.virtual_links.len();
        if self.rt.ospf.ifaces.len() != n + nv {
            // interfaces changed: drop every virtual link and start again
            for i in n.min(self.rt.ospf.ifaces.len())..self.rt.ospf.ifaces.len() {
                if self.rt.ospf.ifaces[i].up() {
                    self.ospf_iface_down(ctx, i, "設定変更");
                }
            }
            self.rt.ospf.ifaces.truncate(n);
            self.rt.ospf.ifaces.resize(n + nv, OspfIface::default());
        }
        self.ospf_vlink_update(ctx, n);
        for i in 0..n {
            let up = self.ospf_iface_up(ctx, i);
            let f = &self.ifaces[i];
            let o = &self.rt.ospf.ifaces[i];
            let was_up = o.up();
            let changed = was_up
                && (o.area != f.ospf_area || o.p2p != f.ospf_p2p || o.priority != f.ospf_priority || o.addr != f.addr);
            let cost_changed = o.cost != f.ospf_cost;
            if was_up && (!up || changed) {
                self.ospf_iface_down(ctx, i, if up { "設定変更" } else { "ダウン" });
            }
            if up && cost_changed && self.rt.ospf.ifaces[i].up() {
                self.rt.ospf.ifaces[i].cost = self.ifaces[i].ospf_cost;
                self.rt.ospf.originate_pending = true;
            }
            if up && !self.rt.ospf.ifaces[i].up() {
                self.ospf_iface_start(ctx, i, rid);
            }
        }
        // dead interval
        let dead = self.ospf.dead as SimTime * SEC;
        let expired: Vec<_> = self
            .rt
            .ospf
            .neighbors
            .iter()
            .filter(|(_, nb)| now.saturating_sub(nb.last_hello) > dead)
            .map(|(k, _)| *k)
            .collect();
        for k in expired {
            ctx.log(Layer::L3, format!("OSPF: 隣接 {} から Dead間隔({}秒) Helloが届かない → DOWN", k.1, self.ospf.dead));
            self.ospf_kill_nbr(ctx, k);
        }
        // Wait timer
        for i in 0..n {
            let f = &self.rt.ospf.ifaces[i];
            if f.state == IfState::Waiting && now >= f.wait_until {
                ctx.log(
                    Layer::L3,
                    format!("OSPF: {} の Wait タイマ満了 ({}秒) → DR/BDR 選出", self.ospf_ifname(i), self.ospf.dead),
                );
                self.ospf_elect(ctx, i);
            }
        }
        if now >= self.rt.ospf.next_hello {
            self.rt.ospf.next_hello = now + self.ospf.hello.max(1) as SimTime * SEC;
            for i in 0..self.rt.ospf.ifaces.len() {
                if self.rt.ospf.ifaces[i].up() {
                    self.ospf_send_hello(ctx, i);
                }
            }
        }
        self.ospf_retransmit(ctx);
        if now >= self.rt.ospf.next_age {
            self.rt.ospf.next_age = now + SEC;
            self.ospf_age(ctx);
        }
        if self.rt.ospf.originate_pending {
            self.rt.ospf.originate_pending = false;
            self.ospf_originate(ctx);
        }
        if self.rt.ospf.spf_pending {
            self.rt.ospf.spf_pending = false;
            self.ospf_spf(ctx);
            self.ospf_originate_summaries(ctx);
        }
    }

    fn ospf_iface_start(&mut self, ctx: &mut Ctx, i: usize, _rid: Ipv4Addr) {
        let f = &self.ifaces[i];
        let mut o = OspfIface {
            state: IfState::Waiting,
            area: f.ospf_area,
            addr: f.addr,
            p2p: f.ospf_p2p,
            priority: f.ospf_priority,
            cost: f.ospf_cost,
            dr: ZERO,
            bdr: ZERO,
            wait_until: ctx.now + self.ospf.dead as SimTime * SEC,
            virt: None,
        };
        let what = if o.p2p {
            o.state = IfState::P2p;
            "ポイントツーポイント (DR選出なし)".to_string()
        } else if o.priority == 0 {
            o.state = IfState::DrOther;
            "ブロードキャスト 優先度0 → DROTHER (DR/BDRにならない)".to_string()
        } else {
            format!("ブロードキャスト → WAITING ({}秒待ってDR/BDRを選出)", self.ospf.dead)
        };
        ctx.log(
            Layer::L3,
            format!("OSPF: {} をエリア {} で開始 コスト {} / {what}", f.name, area_str(o.area), o.cost),
        );
        self.rt.ospf.ifaces[i] = o;
        self.rt.ospf.originate_pending = true;
        self.ospf_send_hello(ctx, i);
    }

    fn ospf_iface_down(&mut self, ctx: &mut Ctx, i: usize, why: &str) {
        let gone: Vec<_> = self.rt.ospf.neighbors.keys().filter(|(f, _)| *f == i).copied().collect();
        ctx.log(Layer::L3, format!("OSPF: {} が{why} → 隣接 {} 件を削除", self.ospf_ifname(i), gone.len()));
        for k in gone {
            self.rt.ospf.neighbors.remove(&k);
        }
        self.rt.ospf.ifaces[i] = OspfIface::default();
        self.rt.ospf.originate_pending = true;
        self.rt.ospf.spf_pending = true;
    }

    fn ospf_kill_nbr(&mut self, ctx: &mut Ctx, k: (usize, Ipv4Addr)) {
        let Some(nb) = self.rt.ospf.neighbors.remove(&k) else { return };
        if nb.state == NbrState::Full {
            self.rt.ospf.originate_pending = true;
        }
        if !self.rt.ospf.ifaces[k.0].p2p && self.rt.ospf.ifaces[k.0].state != IfState::Waiting {
            self.ospf_elect(ctx, k.0);
        }
    }

    // ------------------------------------------------------------------
    // sending
    // ------------------------------------------------------------------

    fn ospf_send(&mut self, ctx: &mut Ctx, i: usize, dst: Ipv4Addr, body: OspfBody) {
        let Some(a) = self.ospf_my_addr(i) else { return };
        let Some(rid) = self.rt.ospf.router_id else { return };
        let area = self.rt.ospf.ifaces[i].area;
        let mut pkt = OspfPacket { router_id: rid, area, body, auth: OspfAuthData::None };
        match self.ospf.area(area).auth {
            OspfAuth::None => {}
            OspfAuth::Simple(pw) => pkt.auth = OspfAuthData::Simple(pad8(&pw)),
            OspfAuth::Md5 { key_id, key } => {
                self.rt.ospf.md5_seq = self.rt.ospf.md5_seq.max((ctx.now / SEC) as u32) + 1;
                pkt.auth = OspfAuthData::Md5 { key_id, seq: self.rt.ospf.md5_seq, digest: [0; 16] };
                let d = md5_digest(&pkt.encode_unsigned(), &key);
                pkt.auth = OspfAuthData::Md5 { key_id, seq: self.rt.ospf.md5_seq, digest: d };
            }
        }
        if let Some((_, _, peer_ip)) = self.rt.ospf.ifaces[i].virt {
            // virtual link: unicast across the transit area
            let mut p = Ipv4Packet::new(a.addr, peer_ip, IpPayload::Ospf(pkt));
            p.dscp = 48;
            self.send_ip(ctx, p);
            return;
        }
        let mut p = Ipv4Packet::new(a.addr, dst, IpPayload::Ospf(pkt));
        p.ttl = 1;
        p.dscp = 48; // CS6, network control
        p.id = self.next_ip_id();
        let Some(p) = self.nf_originate(ctx, i, p).map(crate::netfilter::Pkt::into_v4) else { return };
        if dst == ALL_SPF_ROUTERS {
            self.emit(ctx, i, ALL_SPF_MAC, EtherPayload::Ipv4(p));
        } else if dst == ALL_D_ROUTERS {
            self.emit(ctx, i, ALL_DR_MAC, EtherPayload::Ipv4(p));
        } else {
            self.output(ctx, i, dst, p, false);
        }
    }

    fn ospf_send_hello(&mut self, ctx: &mut Ctx, i: usize) {
        let Some(a) = self.ospf_my_addr(i) else { return };
        let o = &self.rt.ospf.ifaces[i];
        let neighbors = self
            .rt
            .ospf
            .neighbors
            .iter()
            .filter(|((f, _), nb)| *f == i && nb.state >= NbrState::Init)
            .map(|((_, r), _)| *r)
            .collect();
        let h = OspfHello {
            options: self.ospf.area_kind(o.area).options(),
            mask: if o.virt.is_some() { ZERO } else { mask_of(a.prefix) },
            hello: self.ospf.hello,
            priority: o.priority,
            dead: self.ospf.dead as u32,
            dr: o.dr,
            bdr: o.bdr,
            neighbors,
        };
        self.ospf_send(ctx, i, ALL_SPF_ROUTERS, OspfBody::Hello(h));
    }

    fn ospf_send_dbd(&mut self, ctx: &mut Ctx, k: (usize, Ipv4Addr), d: OspfDbd) {
        let Some(nb) = self.rt.ospf.neighbors.get_mut(&k) else { return };
        nb.last_dbd = Some(d.clone());
        nb.last_dbd_at = ctx.now;
        let ip = nb.ip;
        self.ospf_send(ctx, k.0, ip, OspfBody::Dbd(d));
    }

    fn ospf_send_lsr(&mut self, ctx: &mut Ctx, k: (usize, Ipv4Addr)) {
        let Some(nb) = self.rt.ospf.neighbors.get_mut(&k) else { return };
        nb.lsr_at = ctx.now;
        let keys: Vec<LsaKey> = nb.requests.keys().copied().collect();
        let ip = nb.ip;
        self.ospf_send(ctx, k.0, ip, OspfBody::Lsr(keys));
    }

    /// Destination for flooding on an interface.
    fn ospf_flood_dst(&self, i: usize) -> Ipv4Addr {
        let o = &self.rt.ospf.ifaces[i];
        if o.p2p || o.is_dr_or_bdr() {
            ALL_SPF_ROUTERS
        } else {
            ALL_D_ROUTERS
        }
    }

    // ------------------------------------------------------------------
    // receiving
    // ------------------------------------------------------------------

    pub(crate) fn ospf_input(&mut self, ctx: &mut Ctx, ifx: usize, src: Ipv4Addr, dst: Ipv4Addr, pkt: OspfPacket) {
        if !self.ospf.enabled || !self.ifaces[ifx].ospf {
            ctx.log(Layer::L3, format!("OSPFパケット受信: {} ではOSPFが無効 → 無視", self.ifaces[ifx].name));
            return;
        }
        let Some(rid) = self.rt.ospf.router_id else { return };
        let Some(mut o) = self.rt.ospf.ifaces.get(ifx).cloned() else { return };
        if !o.up() || pkt.router_id == rid {
            return;
        }
        let mut ifx = ifx;
        if pkt.area == 0 && o.area != 0 {
            // backbone packet arriving through a transit area: a virtual link?
            if let Some(v) = self.rt.ospf.ifaces.iter().position(|f| f.up() && f.virt.map(|x| x.1) == Some(pkt.router_id)) {
                ifx = v;
                o = self.rt.ospf.ifaces[v].clone();
            }
        }
        if let Err(why) = self.ospf_check_auth(o.area, &pkt) {
            ctx.log(
                Layer::L3,
                format!("OSPF: {} からのパケットの認証に失敗 ({why}) → 破棄 (隣接を形成できない)", pkt.router_id),
            );
            return;
        }
        if pkt.area != o.area {
            ctx.log(
                Layer::L3,
                format!(
                    "OSPF: {} からのパケットのエリア {} が {} のエリア {} と一致しない → 破棄",
                    pkt.router_id,
                    area_str(pkt.area),
                    self.ospf_ifname(ifx),
                    area_str(o.area)
                ),
            );
            return;
        }
        if dst == ALL_D_ROUTERS && !o.is_dr_or_bdr() {
            return; // AllDRouters is only for the DR and BDR
        }
        let key = (ifx, pkt.router_id);
        match pkt.body {
            OspfBody::Hello(h) => self.ospf_hello_input(ctx, ifx, src, pkt.router_id, h),
            body => {
                let Some(state) = self.rt.ospf.neighbors.get(&key).map(|n| n.state) else {
                    ctx.log(Layer::L3, format!("OSPF: 未知のルータ {} からのパケット → 無視", pkt.router_id));
                    return;
                };
                match body {
                    OspfBody::Dbd(d) => self.ospf_dbd_input(ctx, key, d),
                    OspfBody::Lsr(r) if state >= NbrState::Exchange => self.ospf_lsr_input(ctx, key, r),
                    OspfBody::Lsu(u) if state >= NbrState::Exchange => self.ospf_lsu_input(ctx, key, u),
                    OspfBody::Ack(a) if state >= NbrState::Exchange => {
                        let now = ctx.now;
                        let scope_area = o.area;
                        let hdrs: Vec<(LsaKey, Option<LsaHeader>, LsaHeader)> = a
                            .iter()
                            .map(|h| {
                                let s = scope_of(scope_area, h.ls_type);
                                (h.key(), self.rt.ospf.lsdb.get(&(s, h.key())).map(|e| e.header(now)), *h)
                            })
                            .collect();
                        if let Some(nb) = self.rt.ospf.neighbors.get_mut(&key) {
                            for (k, db, h) in hdrs {
                                if nb.retrans.contains_key(&k) && db.map(|d| h.cmp_with(&d) != Ordering::Less).unwrap_or(true) {
                                    nb.retrans.remove(&k);
                                }
                            }
                        }
                    }
                    _ => ctx.log(Layer::L3, format!("OSPF: 隣接 {} が {} 状態なので無視", pkt.router_id, state.name())),
                }
            }
        }
    }

    fn ospf_should_adjacent(&self, ifx: usize, nb_ip: Ipv4Addr) -> bool {
        let o = &self.rt.ospf.ifaces[ifx];
        o.p2p || o.is_dr_or_bdr() || (nb_ip != ZERO && (nb_ip == o.dr || nb_ip == o.bdr))
    }

    fn ospf_hello_input(&mut self, ctx: &mut Ctx, ifx: usize, src: Ipv4Addr, nrid: Ipv4Addr, h: OspfHello) {
        let Some(rid) = self.rt.ospf.router_id else { return };
        let o = self.rt.ospf.ifaces[ifx].clone();
        let Some(my) = self.ospf_my_addr(ifx) else { return };
        let want = self.ospf.area_kind(o.area);
        if (h.options & 0x0a) != (want.options() & 0x0a) {
            let what = |opt: u8| {
                if opt & 0x08 != 0 {
                    "NSSA"
                } else if opt & 0x02 != 0 {
                    "通常エリア"
                } else {
                    "スタブ"
                }
            };
            ctx.log(
                Layer::L3,
                format!(
                    "OSPF: {nrid} のHelloのエリア種別フラグ不一致 (相手 {} / 自分 {}: {}) → 隣接を形成しない",
                    what(h.options),
                    what(want.options()),
                    want.name()
                ),
            );
            return;
        }
        let mask_bad = !o.p2p && h.mask != mask_of(my.prefix);
        if mask_bad || h.hello != self.ospf.hello || h.dead != self.ospf.dead as u32 {
            ctx.log(
                Layer::L3,
                format!(
                    "OSPF: {nrid} からのHelloのパラメータ不一致 (マスク {} / Hello {} / Dead {}、自分は {} / {} / {}) → 隣接を形成しない",
                    h.mask, h.hello, h.dead, mask_of(my.prefix), self.ospf.hello, self.ospf.dead
                ),
            );
            return;
        }
        if o.virt.is_none() && !my.contains(src) {
            ctx.log(Layer::L3, format!("OSPF: Hello送信元 {src} が {} のサブネット外 → 無視", my.net()));
            return;
        }
        let now = ctx.now;
        let key = (ifx, nrid);
        let ifname = self.ospf_ifname(ifx);
        let mut new = false;
        let nb = self.rt.ospf.neighbors.entry(key).or_insert_with(|| {
            new = true;
            Neighbor {
                rid: nrid,
                ip: src,
                state: NbrState::Init,
                last_hello: now,
                priority: h.priority,
                dr: h.dr,
                bdr: h.bdr,
                master: false,
                dd_seq: 0,
                summary: Default::default(),
                last_dbd: None,
                last_dbd_at: 0,
                requests: BTreeMap::new(),
                lsr_at: 0,
                retrans: BTreeMap::new(),
            }
        });
        let (old_prio, old_dr, old_bdr) = (nb.priority, nb.dr, nb.bdr);
        nb.last_hello = now;
        nb.ip = src;
        nb.priority = h.priority;
        nb.dr = h.dr;
        nb.bdr = h.bdr;
        if new {
            ctx.log(Layer::L3, format!("OSPF: {ifname} で新しい隣接ルータ {nrid} ({src}) を検出 DOWN → INIT"));
        }
        let sees_me = h.neighbors.contains(&rid);
        let state = nb.state;
        let mut nbr_change = !new && (old_prio != h.priority || (old_dr == src) != (h.dr == src) || (old_bdr == src) != (h.bdr == src));
        if sees_me && state == NbrState::Init {
            nbr_change = true;
            if self.ospf_should_adjacent(ifx, src) {
                ctx.log(Layer::L3, format!("OSPF: {nrid} のHelloに自分のルータIDがある → INIT → 2WAY → EXSTART (隣接を形成)"));
                self.ospf_start_exstart(ctx, key);
            } else {
                self.rt.ospf.neighbors.get_mut(&key).unwrap().state = NbrState::TwoWay;
                let why = if o.state == IfState::Waiting { "DR選出待ち" } else { "どちらもDR/BDRではない" };
                ctx.log(Layer::L3, format!("OSPF: {nrid} と双方向を確認 INIT → 2WAY ({why}のため 2WAY に留まる)"));
            }
        } else if !sees_me && state >= NbrState::TwoWay {
            nbr_change = true;
            let nb = self.rt.ospf.neighbors.get_mut(&key).unwrap();
            let was_full = nb.state == NbrState::Full;
            nb.state = NbrState::Init;
            nb.requests.clear();
            nb.retrans.clear();
            nb.last_dbd = None;
            ctx.log(Layer::L3, format!("OSPF: {nrid} のHelloに自分が含まれない (1-Way) → INIT"));
            if was_full {
                self.rt.ospf.originate_pending = true;
            }
        }
        if !o.p2p {
            if o.state == IfState::Waiting {
                // BackupSeen: the network already has a DR/BDR
                if h.bdr == src || (h.dr == src && h.bdr == ZERO) {
                    ctx.log(
                        Layer::L3,
                        format!("OSPF: {nrid} が既に{}を名乗っている (BackupSeen) → 待たずにDR/BDR選出", if h.bdr == src { "BDR" } else { "DR" }),
                    );
                    self.ospf_elect(ctx, ifx);
                }
            } else if nbr_change {
                self.ospf_elect(ctx, ifx);
            }
        }
        if new {
            // triggered hello so the neighbour sees us without waiting
            self.ospf_send_hello(ctx, ifx);
        }
    }

    /// DR/BDR election (RFC 2328 9.4).
    fn ospf_elect(&mut self, ctx: &mut Ctx, ifx: usize) {
        let Some(rid) = self.rt.ospf.router_id else { return };
        let o = self.rt.ospf.ifaces[ifx].clone();
        if o.p2p || !o.up() {
            return;
        }
        let me = o.my_ip();
        #[derive(Clone, Copy)]
        struct C {
            rid: Ipv4Addr,
            ip: Ipv4Addr,
            prio: u8,
            dr: Ipv4Addr,
            bdr: Ipv4Addr,
        }
        let mut cands: Vec<C> = self
            .rt
            .ospf
            .neighbors
            .iter()
            .filter(|((f, _), nb)| *f == ifx && nb.state >= NbrState::TwoWay && nb.priority > 0)
            .map(|(_, nb)| C { rid: nb.rid, ip: nb.ip, prio: nb.priority, dr: nb.dr, bdr: nb.bdr })
            .collect();
        let mine = C { rid, ip: me, prio: o.priority, dr: o.dr, bdr: o.bdr };
        let run = |cands: &[C]| -> (Ipv4Addr, Ipv4Addr) {
            let best = |v: Vec<&C>| v.into_iter().max_by_key(|c| (c.prio, c.rid)).map(|c| c.ip).unwrap_or(ZERO);
            let not_dr: Vec<&C> = cands.iter().filter(|c| c.dr != c.ip).collect();
            let decl_bdr: Vec<&C> = not_dr.iter().copied().filter(|c| c.bdr == c.ip).collect();
            let bdr = if decl_bdr.is_empty() { best(not_dr) } else { best(decl_bdr) };
            let decl_dr: Vec<&C> = cands.iter().filter(|c| c.dr == c.ip).collect();
            let dr = if decl_dr.is_empty() { bdr } else { best(decl_dr) };
            (dr, bdr)
        };
        let with_me = |m: C, mut c: Vec<C>| {
            if m.prio > 0 {
                c.push(m);
            }
            c
        };
        let (mut dr, mut bdr) = run(&with_me(mine, cands.clone()));
        let was = (o.dr == me, o.bdr == me);
        if (dr == me, bdr == me) != was {
            let m2 = C { dr, bdr, ..mine };
            cands = with_me(m2, cands);
            (dr, bdr) = run(&cands);
        }
        let state = if dr == me {
            IfState::Dr
        } else if bdr == me {
            IfState::Backup
        } else {
            IfState::DrOther
        };
        let f = &mut self.rt.ospf.ifaces[ifx];
        let changed = f.dr != dr || f.bdr != bdr || f.state != state;
        f.dr = dr;
        f.bdr = bdr;
        let old_state = f.state;
        f.state = state;
        if !changed {
            return;
        }
        let name_of = |ip: Ipv4Addr| -> String {
            if ip == ZERO {
                "なし".into()
            } else if ip == me {
                format!("{ip} (自分)")
            } else {
                ip.to_string()
            }
        };
        ctx.log(
            Layer::L3,
            format!(
                "OSPF: {} のDR/BDR選出 → DR {} / BDR {} ({} → {})",
                self.ospf_ifname(ifx),
                name_of(dr),
                name_of(bdr),
                old_state.name(),
                state.name()
            ),
        );
        self.rt.ospf.originate_pending = true;
        // AdjOK?: form or tear down adjacencies
        let keys: Vec<_> = self.rt.ospf.neighbors.keys().filter(|(f, _)| *f == ifx).copied().collect();
        for k in keys {
            let nb = &self.rt.ospf.neighbors[&k];
            let should = self.ospf_should_adjacent(ifx, nb.ip);
            if nb.state == NbrState::TwoWay && should {
                ctx.log(Layer::L3, format!("OSPF: {} と隣接を形成する (DR/BDRが関係) 2WAY → EXSTART", k.1));
                self.ospf_start_exstart(ctx, k);
            } else if nb.state > NbrState::TwoWay && !should {
                let nb = self.rt.ospf.neighbors.get_mut(&k).unwrap();
                nb.state = NbrState::TwoWay;
                nb.requests.clear();
                nb.retrans.clear();
                nb.last_dbd = None;
                ctx.log(Layer::L3, format!("OSPF: {} とは隣接不要になった → 2WAY", k.1));
            }
        }
        self.ospf_send_hello(ctx, ifx);
    }

    fn ospf_start_exstart(&mut self, ctx: &mut Ctx, k: (usize, Ipv4Addr)) {
        let seq = (self.rand() & 0x7fff_ffff) | 1;
        let Some(nb) = self.rt.ospf.neighbors.get_mut(&k) else { return };
        nb.state = NbrState::ExStart;
        nb.master = true;
        nb.dd_seq = seq;
        nb.summary.clear();
        nb.requests.clear();
        nb.retrans.clear();
        let mtu = self.ospf_dbd_mtu(k.0);
        let options = self.ospf.area_kind(self.rt.ospf.ifaces[k.0].area).options();
        self.ospf_send_dbd(ctx, k, OspfDbd { mtu, options, init: true, more: true, master: true, seq, headers: vec![] });
    }

    fn ospf_dbd_mtu(&self, iface: usize) -> u16 {
        if self.rt.ospf.ifaces[iface].virt.is_some() { 0 } else { self.ifaces[iface].mtu }
    }

    fn ospf_next_dbd(&mut self, ctx: &mut Ctx, k: (usize, Ipv4Addr)) -> bool {
        let mtu = self.ospf_dbd_mtu(k.0);
        let area = self.rt.ospf.ifaces[k.0].area;
        let options = self.ospf.area_kind(area).options();
        let link_mtu = if mtu == 0 { 576 } else { usize::from(mtu) };
        // IPv4 header, OSPF header, DBD fixed fields, and an optional MD5 trailer.
        let auth_len = if matches!(self.ospf.area(area).auth, OspfAuth::Md5 { .. }) { 16 } else { 0 };
        let max_headers = link_mtu.saturating_sub(20 + 24 + 8 + auth_len) / 20;
        let nb = self.rt.ospf.neighbors.get_mut(&k).unwrap();
        let headers = nb.summary.drain(..max_headers.max(1).min(nb.summary.len())).collect();
        let more = !nb.summary.is_empty();
        let d = OspfDbd { mtu, options, init: false, more, master: nb.master, seq: nb.dd_seq, headers };
        self.ospf_send_dbd(ctx, k, d);
        more
    }

    fn ospf_summary_list(&self, area: u32, now: SimTime) -> Vec<LsaHeader> {
        let ext = !self.ospf.area_kind(area).stubby();
        self.rt
            .ospf
            .lsdb
            .iter()
            .filter(|((s, _), _)| *s == area || (*s == AS_SCOPE && ext))
            .map(|(_, e)| e.header(now))
            .collect()
    }

    fn ospf_seq_mismatch(&mut self, ctx: &mut Ctx, k: (usize, Ipv4Addr), why: &str) {
        ctx.log(Layer::L3, format!("OSPF: {} とのDBD交換で不整合 ({why}) → EXSTART からやり直し", k.1));
        let was_full = self.rt.ospf.neighbors.get(&k).map(|n| n.state == NbrState::Full).unwrap_or(false);
        self.ospf_start_exstart(ctx, k);
        if was_full {
            self.rt.ospf.originate_pending = true;
        }
    }

    /// Add LSAs the neighbour has and we lack (or are older) to the request list.
    fn ospf_dbd_headers(&mut self, k: (usize, Ipv4Addr), hdrs: &[LsaHeader], now: SimTime) -> usize {
        let area = self.rt.ospf.ifaces[k.0].area;
        let mut want = Vec::new();
        for h in hdrs {
            let s = scope_of(area, h.ls_type);
            let newer = match self.rt.ospf.lsdb.get(&(s, h.key())) {
                None => true,
                Some(e) => h.cmp_with(&e.header(now)) == Ordering::Greater,
            };
            if newer {
                want.push(*h);
            }
        }
        let n = want.len();
        if let Some(nb) = self.rt.ospf.neighbors.get_mut(&k) {
            for h in want {
                nb.requests.insert(h.key(), h);
            }
        }
        n
    }

    fn ospf_dbd_input(&mut self, ctx: &mut Ctx, k: (usize, Ipv4Addr), d: OspfDbd) {
        let Some(rid) = self.rt.ospf.router_id else { return };
        let now = ctx.now;
        let area = self.rt.ospf.ifaces[k.0].area;
        let Some(nb) = self.rt.ospf.neighbors.get(&k) else { return };
        let mtu = self.ospf_dbd_mtu(k.0);
        if (mtu != 0 && d.mtu > mtu) || d.options != self.ospf.area_kind(area).options() {
            ctx.log(Layer::L3, format!("OSPF: {} のDBDを破棄 (MTU またはオプション不一致)", k.1));
            return;
        }
        let (state, master, dd_seq, ip) = (nb.state, nb.master, nb.dd_seq, nb.ip);
        let sent_more = nb.last_dbd.as_ref().is_some_and(|x| x.more);
        match state {
            NbrState::Down | NbrState::TwoWay => {}
            NbrState::Init => {
                // a DBD means the neighbour sees us: treat as 2-Way received
                if self.ospf_should_adjacent(k.0, ip) {
                    self.ospf_start_exstart(ctx, k);
                    self.ospf_dbd_input(ctx, k, d);
                }
            }
            NbrState::ExStart => {
                if d.init && d.more && d.master && d.headers.is_empty() && k.1 > rid {
                    // the neighbour has the higher router ID: we are the slave
                    let summary = self.ospf_summary_list(area, now);
                    let n = summary.len();
                    let nb = self.rt.ospf.neighbors.get_mut(&k).unwrap();
                    nb.master = false;
                    nb.dd_seq = d.seq;
                    nb.state = NbrState::Exchange;
                    nb.summary = summary.into();
                    ctx.log(
                        Layer::L3,
                        format!("OSPF: {} のルータIDが大きい → 相手がマスタ、自分はスレーブ EXSTART → EXCHANGE (LSAヘッダ {n} 件を送信)", k.1),
                    );
                    self.ospf_next_dbd(ctx, k);
                } else if !d.init && !d.master && d.seq == dd_seq && k.1 < rid {
                    // the slave answered our initial DBD: we are the master
                    let got = self.ospf_dbd_headers(k, &d.headers, now);
                    let summary = self.ospf_summary_list(area, now);
                    let n = summary.len();
                    let nb = self.rt.ospf.neighbors.get_mut(&k).unwrap();
                    nb.master = true;
                    nb.state = NbrState::Exchange;
                    nb.dd_seq = dd_seq.wrapping_add(1);
                    nb.summary = summary.into();
                    ctx.log(
                        Layer::L3,
                        format!(
                            "OSPF: 自分のルータIDが大きい → 自分がマスタ EXSTART → EXCHANGE (相手のLSAヘッダ {} 件、うち要求 {got} 件 / 自分のヘッダ {n} 件を送信)",
                            d.headers.len()
                        ),
                    );
                    self.ospf_next_dbd(ctx, k);
                }
            }
            NbrState::Exchange | NbrState::Loading | NbrState::Full => {
                if master {
                    if d.master || d.init {
                        if !(d.init && k.1 < rid) {
                            self.ospf_seq_mismatch(ctx, k, "マスタ/スレーブの不一致");
                        }
                        return;
                    }
                    if d.seq.wrapping_add(1) == dd_seq || state != NbrState::Exchange {
                        return; // duplicate
                    }
                    if d.seq != dd_seq {
                        return self.ospf_seq_mismatch(ctx, k, "シーケンス番号の不一致");
                    }
                    let got = self.ospf_dbd_headers(k, &d.headers, now);
                    if !d.more && !sent_more {
                        if got > 0 {
                            ctx.log(Layer::L3, format!("OSPF: {} から追加のLSAヘッダ (要求 {got} 件)", k.1));
                        }
                        self.ospf_exchange_done(ctx, k);
                    } else {
                        self.rt.ospf.neighbors.get_mut(&k).unwrap().dd_seq = dd_seq.wrapping_add(1);
                        self.ospf_next_dbd(ctx, k);
                    }
                } else {
                    if !d.master || d.init {
                        if !(d.init && d.master && state == NbrState::Exchange && d.seq == dd_seq) {
                            self.ospf_seq_mismatch(ctx, k, "マスタ/スレーブの不一致");
                        } else if let Some(last) = nb.last_dbd.clone() {
                            self.ospf_send(ctx, k.0, ip, OspfBody::Dbd(last));
                        }
                        return;
                    }
                    if d.seq == dd_seq {
                        // duplicate from the master: repeat our last answer
                        if let Some(last) = nb.last_dbd.clone() {
                            self.ospf_send(ctx, k.0, ip, OspfBody::Dbd(last));
                        }
                        return;
                    }
                    if state != NbrState::Exchange || d.seq != dd_seq.wrapping_add(1) {
                        return self.ospf_seq_mismatch(ctx, k, "シーケンス番号の不一致");
                    }
                    let got = self.ospf_dbd_headers(k, &d.headers, now);
                    ctx.log(
                        Layer::L3,
                        format!("OSPF: マスタ {} のLSAヘッダ {} 件を受信 (うち要求 {got} 件) → 確認のDBDを返す", k.1, d.headers.len()),
                    );
                    let nb = self.rt.ospf.neighbors.get_mut(&k).unwrap();
                    nb.dd_seq = d.seq;
                    let more = self.ospf_next_dbd(ctx, k);
                    if !d.more && !more {
                        self.ospf_exchange_done(ctx, k);
                    }
                }
            }
        }
    }

    fn ospf_exchange_done(&mut self, ctx: &mut Ctx, k: (usize, Ipv4Addr)) {
        let Some(nb) = self.rt.ospf.neighbors.get_mut(&k) else { return };
        if nb.requests.is_empty() {
            nb.state = NbrState::Full;
            ctx.log(Layer::L3, format!("OSPF: {} とDBD交換完了、不足LSAなし EXCHANGE → FULL (隣接関係確立)", k.1));
            self.rt.ospf.originate_pending = true;
        } else {
            nb.state = NbrState::Loading;
            let n = nb.requests.len();
            ctx.log(Layer::L3, format!("OSPF: {} とDBD交換完了 EXCHANGE → LOADING (LS Request で {n} 件を要求)", k.1));
            self.ospf_send_lsr(ctx, k);
        }
    }

    fn ospf_lsr_input(&mut self, ctx: &mut Ctx, k: (usize, Ipv4Addr), r: Vec<LsaKey>) {
        let now = ctx.now;
        let area = self.rt.ospf.ifaces[k.0].area;
        let mut out = Vec::new();
        for key in &r {
            match self.rt.ospf.lsdb.get(&(scope_of(area, key.0), *key)) {
                Some(e) => out.push(e.to_send(now)),
                None => return self.ospf_seq_mismatch(ctx, k, "要求されたLSAが無い (BadLSReq)"),
            }
        }
        ctx.log(Layer::L3, format!("OSPF: {} から LS Request {} 件 → LS Update で返す", k.1, r.len()));
        let ip = self.rt.ospf.neighbors[&k].ip;
        self.ospf_send(ctx, k.0, ip, OspfBody::Lsu(out));
    }

    fn ospf_any_exchanging(&self) -> bool {
        self.rt.ospf.neighbors.values().any(|n| matches!(n.state, NbrState::Exchange | NbrState::Loading))
    }

    fn ospf_install(&mut self, scope: u32, lsa: Lsa, now: SimTime) {
        let key = lsa.key();
        for nb in self.rt.ospf.neighbors.values_mut() {
            nb.retrans.remove(&key);
        }
        self.rt.ospf.lsdb.insert((scope, key), LsaEntry { lsa, installed: now });
        self.rt.ospf.spf_pending = true;
    }

    fn ospf_lsu_input(&mut self, ctx: &mut Ctx, k: (usize, Ipv4Addr), lsas: Vec<Lsa>) {
        let Some(rid) = self.rt.ospf.router_id else { return };
        let now = ctx.now;
        let area = self.rt.ospf.ifaces[k.0].area;
        let mut acks = Vec::new();
        let mut send_back = Vec::new();
        for lsa in lsas {
            let t = lsa.ls_type();
            let kind = self.ospf.area_kind(area);
            if !matches!(t, 1..=5 | 7) || (t == 5 && kind.stubby()) || (t == 4 && kind.stubby()) || (t == 7 && !kind.nssa()) {
                continue;
            }
            let scope = scope_of(area, t);
            let key = lsa.key();
            let hdr = lsa.header();
            if let Some(nb) = self.rt.ospf.neighbors.get_mut(&k) {
                nb.requests.remove(&key);
            }
            let db = self.rt.ospf.lsdb.get(&(scope, key)).map(|e| e.header(now));
            if lsa.age >= MAX_AGE && db.is_none() && !self.ospf_any_exchanging() {
                acks.push(hdr);
                continue;
            }
            match db.map(|d| hdr.cmp_with(&d)) {
                None | Some(Ordering::Greater) => {
                    if lsa.adv == rid {
                        // an old instance of our own LSA: jump ahead of it
                        ctx.log(
                            Layer::L3,
                            format!("OSPF: 自分が以前に生成した {} (seq 0x{:08x}) を受信 → 新しいシーケンス番号で再生成", type_name(t), lsa.seq),
                        );
                        let e = self.rt.ospf.last_seq.entry(key).or_insert(0);
                        if (lsa.seq as i32) > (*e as i32) || *e == 0 {
                            *e = lsa.seq;
                        }
                        self.ospf_install(scope, lsa, now);
                        self.rt.ospf.originate_pending = true;
                        acks.push(hdr);
                        continue;
                    }
                    let flushing = lsa.age >= MAX_AGE;
                    ctx.log(
                        Layer::L3,
                        format!(
                            "OSPF: {} ID {} (広告 {}) seq 0x{:08x} を受信{} → LSDBに格納しフラッディング",
                            type_name(t),
                            lsa.id,
                            lsa.adv,
                            lsa.seq,
                            if flushing { " (MaxAge: 削除要求)" } else { " (新しい)" }
                        ),
                    );
                    self.ospf_install(scope, lsa.clone(), now);
                    let back = self.ospf_flood(ctx, scope, &lsa, Some(k));
                    if !back {
                        acks.push(hdr);
                    }
                }
                Some(Ordering::Equal) => {
                    let nb = self.rt.ospf.neighbors.get_mut(&k).unwrap();
                    if nb.retrans.remove(&key).is_none() {
                        acks.push(hdr); // duplicate: acknowledge
                    }
                }
                Some(Ordering::Less) => {
                    // we have a newer copy: send it back
                    if let Some(e) = self.rt.ospf.lsdb.get(&(scope, key)) {
                        send_back.push(e.to_send(now));
                    }
                }
            }
        }
        let ip = self.rt.ospf.neighbors.get(&k).map(|n| n.ip).unwrap_or(ZERO);
        if !acks.is_empty() {
            // multicast like the flooding itself, so that DR/BDR acks also
            // reach the DROTHERs that hold the LSA on a retransmission list
            let dst = self.ospf_flood_dst(k.0);
            self.ospf_send(ctx, k.0, dst, OspfBody::Ack(acks));
        }
        if !send_back.is_empty() {
            self.ospf_send(ctx, k.0, ip, OspfBody::Lsu(send_back));
        }
        if let Some(nb) = self.rt.ospf.neighbors.get_mut(&k) {
            if nb.state == NbrState::Loading && nb.requests.is_empty() {
                nb.state = NbrState::Full;
                ctx.log(Layer::L3, format!("OSPF: {} から要求したLSAがすべて届いた LOADING → FULL (隣接関係確立)", k.1));
                self.rt.ospf.originate_pending = true;
            }
        }
    }

    /// Flood `lsa` (RFC 2328 13.3). Returns true when it was sent back out
    /// of the interface it arrived on.
    fn ospf_flood(&mut self, ctx: &mut Ctx, scope: u32, lsa: &Lsa, from: Option<(usize, Ipv4Addr)>) -> bool {
        let now = ctx.now;
        let key = lsa.key();
        let hdr = lsa.header();
        let mut back = false;
        let n = self.rt.ospf.ifaces.len();
        for i in 0..n {
            let o = &self.rt.ospf.ifaces[i];
            if !o.up() || (scope != AS_SCOPE && o.area != scope) {
                continue;
            }
            if scope == AS_SCOPE && (o.virt.is_some() || self.ospf.area_kind(o.area).stubby()) {
                continue; // no AS-external LSAs in stub areas / NSSAs or over virtual links
            }
            let (dr, bdr, is_bdr) = (o.dr, o.bdr, o.state == IfState::Backup);
            let mut targets = Vec::new();
            let mut sender_ip = None;
            for ((fi, r), nb) in self.rt.ospf.neighbors.iter_mut() {
                if *fi != i || nb.state < NbrState::Exchange {
                    continue;
                }
                if Some((*fi, *r)) == from {
                    sender_ip = Some(nb.ip);
                    continue;
                }
                if nb.state < NbrState::Full {
                    if let Some(req) = nb.requests.get(&key) {
                        match hdr.cmp_with(req) {
                            Ordering::Less => continue,
                            Ordering::Equal => {
                                nb.requests.remove(&key);
                                continue;
                            }
                            Ordering::Greater => {
                                nb.requests.remove(&key);
                            }
                        }
                    }
                }
                targets.push((*fi, *r));
            }
            if targets.is_empty() {
                continue;
            }
            if let Some((fi, _)) = from {
                if fi == i {
                    // the DR/BDR already flooded it to everybody here
                    let sip = sender_ip.unwrap_or(ZERO);
                    if sip == dr || sip == bdr || is_bdr {
                        continue;
                    }
                    back = true;
                }
            }
            for t in targets {
                if let Some(nb) = self.rt.ospf.neighbors.get_mut(&t) {
                    nb.retrans.insert(key, now);
                }
            }
            let dst = self.ospf_flood_dst(i);
            let mut l = lsa.clone();
            l.age = (lsa.age + 1).min(MAX_AGE);
            self.ospf_send(ctx, i, dst, OspfBody::Lsu(vec![l]));
        }
        back
    }

    fn ospf_retransmit(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        let keys: Vec<(usize, Ipv4Addr)> = self.rt.ospf.neighbors.keys().copied().collect();
        for k in keys {
            let nb = &self.rt.ospf.neighbors[&k];
            let ip = nb.ip;
            let due = |t: SimTime| now.saturating_sub(t) >= RXMT;
            let resend_dbd = (nb.state == NbrState::ExStart || (nb.state == NbrState::Exchange && nb.master)) && due(nb.last_dbd_at);
            if resend_dbd {
                if let Some(d) = nb.last_dbd.clone() {
                    ctx.log(Layer::L3, format!("OSPF: {} からDBDの応答がない → 再送", k.1));
                    self.ospf_send_dbd(ctx, k, d);
                }
            }
            let nb = &self.rt.ospf.neighbors[&k];
            if nb.state == NbrState::Loading && due(nb.lsr_at) && !nb.requests.is_empty() {
                ctx.log(Layer::L3, format!("OSPF: {} へのLS Requestの応答がない → 再送", k.1));
                self.ospf_send_lsr(ctx, k);
            }
            let nb = &self.rt.ospf.neighbors[&k];
            let area = self.rt.ospf.ifaces[k.0].area;
            let due_keys: Vec<LsaKey> = nb.retrans.iter().filter(|(_, t)| due(**t)).map(|(k, _)| *k).collect();
            if due_keys.is_empty() {
                continue;
            }
            let mut out = Vec::new();
            for key in &due_keys {
                if let Some(e) = self.rt.ospf.lsdb.get(&(scope_of(area, key.0), *key)) {
                    out.push(e.to_send(now));
                }
            }
            let nb = self.rt.ospf.neighbors.get_mut(&k).unwrap();
            for key in &due_keys {
                if out.iter().any(|l| l.key() == *key) {
                    nb.retrans.insert(*key, now);
                } else {
                    nb.retrans.remove(key);
                }
            }
            if !out.is_empty() {
                let what: Vec<String> = out.iter().map(|l| format!("{} {}", type_name(l.ls_type()), l.id)).collect();
                ctx.log(Layer::L3, format!("OSPF: {} から確認応答がない → 再送 [{}]", k.1, what.join(", ")));
                self.ospf_send(ctx, k.0, ip, OspfBody::Lsu(out));
            }
        }
    }

    /// LSA aging: refresh our own LSAs, flush those reaching MaxAge, and
    /// drop MaxAge copies once everybody acknowledged them.
    fn ospf_age(&mut self, ctx: &mut Ctx) {
        let Some(rid) = self.rt.ospf.router_id else { return };
        let now = ctx.now;
        let mut refresh = Vec::new();
        let mut expired = Vec::new();
        let mut remove = Vec::new();
        let exchanging = self.ospf_any_exchanging();
        for ((s, k), e) in &self.rt.ospf.lsdb {
            let age = e.age(now);
            if age >= MAX_AGE {
                let pending = self.rt.ospf.neighbors.values().any(|n| n.retrans.contains_key(k));
                if e.lsa.age >= MAX_AGE {
                    if !pending && !exchanging {
                        remove.push((*s, *k));
                    }
                } else {
                    expired.push((*s, *k));
                }
            } else if e.lsa.adv == rid && age >= LS_REFRESH {
                refresh.push((*s, *k));
            }
        }
        for (s, k) in remove {
            self.rt.ospf.lsdb.remove(&(s, k));
        }
        for (s, k) in expired {
            let Some(e) = self.rt.ospf.lsdb.get_mut(&(s, k)) else { continue };
            e.lsa.age = MAX_AGE;
            e.installed = now;
            let lsa = e.lsa.clone();
            ctx.log(Layer::L3, format!("OSPF: {} ID {} が MaxAge (3600秒) に達した → 削除をフラッディング", type_name(k.0), k.1));
            self.ospf_flood(ctx, s, &lsa, None);
            self.rt.ospf.spf_pending = true;
        }
        for (s, k) in refresh {
            if let Some(e) = self.rt.ospf.lsdb.get(&(s, k)) {
                let body = e.lsa.body.clone();
                ctx.log(Layer::L3, format!("OSPF: 自分の {} ID {} を定期リフレッシュ (30分)", type_name(k.0), k.1));
                self.ospf_install_self(ctx, s, k.1, body, true);
            }
        }
    }

    // ------------------------------------------------------------------
    // origination
    // ------------------------------------------------------------------

    /// Install and flood one of our own LSAs if its contents changed.
    fn ospf_install_self(&mut self, ctx: &mut Ctx, scope: u32, id: Ipv4Addr, body: LsaBody, force: bool) {
        let Some(rid) = self.rt.ospf.router_id else { return };
        let now = ctx.now;
        let probe = Lsa { age: 0, id, adv: rid, seq: 0, body };
        let key = probe.key();
        if let Some(e) = self.rt.ospf.lsdb.get(&(scope, key)) {
            if !force && e.lsa.body == probe.body && e.age(now) < MAX_AGE {
                return;
            }
        }
        let last = self.rt.ospf.last_seq.get(&key).copied();
        let db = self.rt.ospf.lsdb.get(&(scope, key)).map(|e| e.lsa.seq);
        let base = [last, db].into_iter().flatten().max_by_key(|s| *s as i32);
        let seq = match base {
            Some(s) if (s as i32) >= (INITIAL_SEQ as i32) => s.wrapping_add(1),
            _ => INITIAL_SEQ,
        };
        self.rt.ospf.last_seq.insert(key, seq);
        let lsa = Lsa { seq, ..probe };
        if !force {
            let detail = lsa.details().join(" / ");
            ctx.log(
                Layer::L3,
                format!(
                    "OSPF: 自分の {} ID {} を生成 seq 0x{seq:08x} ({}) [{}] → フラッディング",
                    type_name(key.0),
                    id,
                    scope_name(scope),
                    if detail.is_empty() { "リンクなし".into() } else { detail }
                ),
            );
        }
        self.ospf_install(scope, lsa.clone(), now);
        self.ospf_flood(ctx, scope, &lsa, None);
    }

    fn ospf_flush_self(&mut self, ctx: &mut Ctx, scope: u32, key: LsaKey) {
        let now = ctx.now;
        let Some(e) = self.rt.ospf.lsdb.get_mut(&(scope, key)) else { return };
        if e.lsa.age >= MAX_AGE {
            return;
        }
        e.lsa.age = MAX_AGE;
        e.installed = now;
        let lsa = e.lsa.clone();
        ctx.log(Layer::L3, format!("OSPF: 不要になった自分の {} ID {} を MaxAge で削除 (フラッシュ)", type_name(key.0), key.1));
        for nb in self.rt.ospf.neighbors.values_mut() {
            nb.retrans.remove(&key);
        }
        self.rt.ospf.spf_pending = true;
        self.ospf_flood(ctx, scope, &lsa, None);
    }

    fn ospf_is_asbr(&self) -> bool {
        self.ospf.default_originate || (self.ospf.redistribute_static && self.routes.iter().any(|r| r.dest.prefix > 0))
    }

    /// Redistributed prefixes, after summary-address aggregation: (prefix, metric).
    fn ospf_externals(&self) -> Vec<(Ipv4Cidr, u32)> {
        let mut v: Vec<(Ipv4Cidr, u32)> = Vec::new();
        if self.ospf.default_originate {
            v.push((Ipv4Cidr::new(ZERO, 0), 1));
        }
        if self.ospf.redistribute_static {
            for r in self.routes.iter().filter(|r| r.dest.prefix > 0) {
                let d = r.dest.net();
                let d = self
                    .ospf
                    .summary_addresses
                    .iter()
                    .find(|sa| sa.prefix <= d.prefix && sa.contains(d.network()))
                    .map(|sa| sa.net())
                    .unwrap_or(d);
                if !v.iter().any(|x| x.0 == d) {
                    v.push((d, 20));
                }
            }
        }
        v
    }

    fn ospf_ifname(&self, i: usize) -> String {
        if i < self.ifaces.len() {
            return self.ifaces[i].name.clone();
        }
        match self.rt.ospf.ifaces.get(i).and_then(|o| o.virt) {
            Some((t, peer, _)) => format!("仮想リンク{} (→{peer} 経由エリア {})", i - self.ifaces.len(), area_str(t)),
            None => format!("仮想リンク{}", i - self.ifaces.len()),
        }
    }

    fn ospf_my_addr(&self, i: usize) -> Option<Ipv4Cidr> {
        if i < self.ifaces.len() {
            self.ifaces[i].addr
        } else {
            self.rt.ospf.ifaces.get(i).and_then(|o| o.addr)
        }
    }

    fn ospf_check_auth(&self, area: u32, pkt: &OspfPacket) -> Result<(), String> {
        let got = match &pkt.auth {
            OspfAuthData::None => "認証なし".to_string(),
            OspfAuthData::Simple(_) => "平文パスワード".to_string(),
            OspfAuthData::Md5 { key_id, .. } => format!("MD5 キーID {key_id}"),
        };
        match (self.ospf.area(area).auth, &pkt.auth) {
            (OspfAuth::None, OspfAuthData::None) => Ok(()),
            (OspfAuth::Simple(pw), OspfAuthData::Simple(p)) => {
                if pad8(&pw) == *p {
                    Ok(())
                } else {
                    Err("パスワード不一致".into())
                }
            }
            (OspfAuth::Md5 { key_id, key }, OspfAuthData::Md5 { key_id: k, digest, .. }) => {
                if *k != key_id {
                    return Err(format!("キーID不一致: 受信 {k} / 自分 {key_id}"));
                }
                if md5_digest(&pkt.encode_unsigned(), &key) != *digest {
                    return Err("MD5ダイジェスト不一致 (鍵が違う)".into());
                }
                Ok(())
            }
            (mine, _) => Err(format!("認証方式の不一致: 受信 {got} / 自分 {}", mine.name())),
        }
    }

    /// Bring virtual links up / down from the last SPF result.
    fn ospf_vlink_update(&mut self, ctx: &mut Ctx, n: usize) {
        let vls = self.ospf.virtual_links.clone();
        self.rt.ospf.vlink_info.resize(vls.len(), None);
        for (k, vl) in vls.iter().enumerate() {
            let i = n + k;
            let want = self.rt.ospf.vlink_info[k];
            let o = self.rt.ospf.ifaces[i].clone();
            match (o.up(), want) {
                (false, Some((cost, my, peer_ip))) => {
                    ctx.log(
                        Layer::L3,
                        format!(
                            "OSPF: 仮想リンク → {} をエリア {} 経由で確立 (コスト {cost}, {my} → {peer_ip}): バックボーン(エリア0)の一部として動作",
                            vl.peer,
                            area_str(vl.transit_area)
                        ),
                    );
                    self.rt.ospf.ifaces[i] = OspfIface {
                        state: IfState::P2p,
                        area: 0,
                        addr: Some(Ipv4Cidr::new(my, 32)),
                        p2p: true,
                        priority: 0,
                        cost: cost.min(u16::MAX as u32) as u16,
                        virt: Some((vl.transit_area, vl.peer, peer_ip)),
                        ..Default::default()
                    };
                    self.rt.ospf.originate_pending = true;
                    self.ospf_send_hello(ctx, i);
                }
                (true, None) => self.ospf_iface_down(ctx, i, "仮想リンクの相手に到達できなくなった"),
                (true, Some((cost, my, peer_ip))) => {
                    let f = &mut self.rt.ospf.ifaces[i];
                    if f.virt.map(|v| v.2) != Some(peer_ip) || f.addr.map(|a| a.addr) != Some(my) {
                        f.virt = Some((vl.transit_area, vl.peer, peer_ip));
                        f.addr = Some(Ipv4Cidr::new(my, 32));
                    }
                    if f.cost as u32 != cost {
                        f.cost = cost.min(u16::MAX as u32) as u16;
                        self.rt.ospf.originate_pending = true;
                    }
                }
                _ => {}
            }
        }
    }

    /// Router-LSAs, Network-LSAs and AS-External-LSAs.
    fn ospf_originate(&mut self, ctx: &mut Ctx) {
        let Some(rid) = self.rt.ospf.router_id else { return };
        let areas = self.rt.ospf.areas();
        let abr = areas.len() >= 2;
        // an NSSA translator originates type 5 LSAs: it is an ASBR too
        let asbr = self.ospf_is_asbr() || !self.rt.ospf.translated.is_empty();
        let mut want: BTreeSet<(u32, LsaKey)> = BTreeSet::new();
        let mut todo: Vec<(u32, Ipv4Addr, LsaBody)> = Vec::new();
        for &area in &areas {
            let mut links = Vec::new();
            for (i, o) in self.rt.ospf.ifaces.iter().enumerate() {
                if !o.up() || o.area != area {
                    continue;
                }
                let Some(a) = o.addr else { continue };
                let full: Vec<&Neighbor> =
                    self.rt.ospf.neighbors.iter().filter(|((f, _), nb)| *f == i && nb.state == NbrState::Full).map(|(_, nb)| nb).collect();
                let stub = RouterLink { kind: LinkType::Stub, id: a.network(), data: a.mask(), metric: o.cost };
                if o.virt.is_some() {
                    for nb in &full {
                        links.push(RouterLink { kind: LinkType::Virtual, id: nb.rid, data: a.addr, metric: o.cost });
                    }
                } else if o.p2p {
                    for nb in &full {
                        links.push(RouterLink { kind: LinkType::P2p, id: nb.rid, data: a.addr, metric: o.cost });
                    }
                    links.push(stub);
                } else {
                    let transit = o.state != IfState::Waiting
                        && o.dr != ZERO
                        && ((o.state == IfState::Dr && !full.is_empty()) || full.iter().any(|nb| nb.ip == o.dr));
                    if transit {
                        links.push(RouterLink { kind: LinkType::Transit, id: o.dr, data: a.addr, metric: o.cost });
                    } else {
                        links.push(stub);
                    }
                    if o.state == IfState::Dr && !full.is_empty() {
                        let mut routers = vec![rid];
                        routers.extend(full.iter().map(|nb| nb.rid));
                        want.insert((area, (2, a.addr, rid)));
                        todo.push((area, a.addr, LsaBody::Network { mask: a.mask(), routers }));
                    }
                }
            }
            want.insert((area, (1, rid, rid)));
            todo.insert(0, (area, rid, LsaBody::Router { abr, asbr, links }));
        }
        if !areas.is_empty() {
            let ext = self.ospf_externals();
            // type 5 needs a normal area; inside an NSSA an ASBR uses type 7
            let normal = areas.iter().any(|a| !self.ospf.area_kind(*a).stubby());
            if normal {
                for (dest, metric) in &ext {
                    let id = dest.network();
                    if want.insert((AS_SCOPE, (5, id, rid))) {
                        todo.push((AS_SCOPE, id, LsaBody::External { mask: dest.mask(), e2: true, metric: *metric }));
                    }
                }
            }
            if !abr {
                for &a in areas.iter().filter(|a| self.ospf.area_kind(**a).nssa()) {
                    let fwd = self.rt.ospf.ifaces.iter().find(|o| o.up() && o.area == a).map(|o| o.my_ip()).unwrap_or(ZERO);
                    for (dest, metric) in &ext {
                        let id = dest.network();
                        want.insert((a, (7, id, rid)));
                        todo.push((a, id, LsaBody::Nssa { mask: dest.mask(), e2: true, metric: *metric, fwd }));
                    }
                }
            }
        }
        let translated = self.rt.ospf.translated.clone();
        for (scope, id, body) in todo {
            self.ospf_install_self(ctx, scope, id, body, false);
        }
        let stale: Vec<(u32, LsaKey)> = self
            .rt
            .ospf
            .lsdb
            .keys()
            .filter(|(_, k)| k.2 == rid && matches!(k.0, 1 | 2 | 5 | 7))
            .filter(|(s, k)| !(*s == AS_SCOPE && k.0 == 5 && translated.contains(&k.1)))
            .filter(|sk| !want.contains(sk))
            .copied()
            .collect();
        for (s, k) in stale {
            self.ospf_flush_self(ctx, s, k);
        }
    }

    /// Summary-LSAs (type 3 / 4) of an area border router.
    fn ospf_originate_summaries(&mut self, ctx: &mut Ctx) {
        let Some(rid) = self.rt.ospf.router_id else { return };
        let areas = self.rt.ospf.areas();
        let mut want: BTreeSet<(u32, LsaKey)> = BTreeSet::new();
        let mut todo: Vec<(u32, Ipv4Addr, LsaBody)> = Vec::new();
        let mut translated: BTreeSet<Ipv4Addr> = BTreeSet::new();
        if areas.len() >= 2 {
            let spf = self.ospf_compute(ctx.now);
            let now = ctx.now;
            for &a in &areas {
                let kind = self.ospf.area_kind(a);
                if kind.nssa() {
                    // NSSA translator: the ABR with the highest router ID
                    let top = self
                        .rt
                        .ospf
                        .lsdb
                        .iter()
                        .filter(|((s, k), e)| *s == a && k.0 == 1 && e.age(now) < MAX_AGE)
                        .filter(|(_, e)| matches!(e.lsa.body, LsaBody::Router { abr: true, .. }))
                        .map(|((_, k), _)| k.2)
                        .chain(std::iter::once(rid))
                        .max();
                    if top == Some(rid) {
                        for ((_, k), e) in self.rt.ospf.lsdb.iter().filter(|((s, k), _)| *s == a && k.0 == 7 && k.2 != rid) {
                            if e.age(now) >= MAX_AGE {
                                continue;
                            }
                            if let LsaBody::Nssa { mask, e2, metric, .. } = e.lsa.body {
                                if metric < LS_INFINITY && translated.insert(k.1) {
                                    want.insert((AS_SCOPE, (5, k.1, rid)));
                                    todo.push((AS_SCOPE, k.1, LsaBody::External { mask, e2, metric }));
                                }
                            }
                        }
                    }
                }
                let mut nets: BTreeMap<(u32, u8), u32> = BTreeMap::new();
                for ((net, p), (cost, area)) in &spf.area_nets {
                    if *area != a {
                        let e = nets.entry((*net, *p)).or_insert(u32::MAX);
                        *e = (*e).min(*cost);
                    }
                }
                if a != 0 {
                    for r in spf.routes.iter().filter(|r| r.kind == RouteKind::Inter) {
                        let e = nets.entry((u32::from(r.dest.network()), r.dest.prefix)).or_insert(u32::MAX);
                        *e = (*e).min(r.cost);
                    }
                }
                // a prefix that also lives in this area is reached inside it
                for ((net, p), (_, area)) in &spf.area_nets {
                    if *area == a {
                        nets.remove(&(*net, *p));
                    }
                }
                // area ranges: replace the components by one summary (cost = largest)
                let mut ranged: BTreeMap<(u32, u8), u32> = BTreeMap::new();
                for ((net, p), cost) in std::mem::take(&mut nets) {
                    let src_area = spf.area_nets.get(&(net, p)).map(|x| x.1);
                    let range = src_area.and_then(|sa| {
                        self.ospf.area(sa).ranges.into_iter().find(|r| r.prefix.prefix <= p && r.prefix.contains(Ipv4Addr::from(net)))
                    });
                    match range {
                        Some(r) if r.advertise => {
                            let k = (u32::from(r.prefix.network()), r.prefix.prefix);
                            let e = ranged.entry(k).or_insert(0);
                            *e = (*e).max(cost);
                        }
                        Some(_) => {} // not-advertise
                        None => {
                            nets.insert((net, p), cost);
                        }
                    }
                }
                nets.extend(ranged);
                if kind.stubby() && kind != AreaKind::Nssa {
                    let dc = self.ospf.area(a).default_cost;
                    want.insert((a, (3, ZERO, rid)));
                    todo.push((a, ZERO, LsaBody::Summary { mask: ZERO, metric: dc }));
                }
                if !kind.totally() {
                    for ((net, p), cost) in nets {
                        let id = Ipv4Addr::from(net);
                        want.insert((a, (3, id, rid)));
                        todo.push((a, id, LsaBody::Summary { mask: mask_of(p), metric: cost }));
                    }
                }
                for (asbr, (cost, area)) in &spf.asbrs {
                    if kind.stubby() {
                        break; // no ASBR summaries into stub areas / NSSAs
                    }
                    if *area != a && *asbr != rid {
                        want.insert((a, (4, *asbr, rid)));
                        todo.push((a, *asbr, LsaBody::AsbrSummary { metric: *cost }));
                    }
                }
            }
        }
        for (scope, id, body) in todo {
            self.ospf_install_self(ctx, scope, id, body, false);
        }
        let own_ext: BTreeSet<Ipv4Addr> = self.ospf_externals().iter().map(|(d, _)| d.network()).collect();
        let old_tr = std::mem::replace(&mut self.rt.ospf.translated, translated);
        if old_tr.is_empty() != self.rt.ospf.translated.is_empty() {
            self.rt.ospf.originate_pending = true; // ASBR bit changes
        }
        let stale: Vec<(u32, LsaKey)> = self
            .rt
            .ospf
            .lsdb
            .iter()
            .filter(|((s, k), e)| {
                k.2 == rid
                    && e.lsa.age < MAX_AGE
                    && (matches!(k.0, 3 | 4) || (*s == AS_SCOPE && k.0 == 5 && old_tr.contains(&k.1) && !own_ext.contains(&k.1)))
            })
            .map(|(sk, _)| *sk)
            .filter(|sk| !want.contains(sk))
            .collect();
        for (s, k) in stale {
            self.ospf_flush_self(ctx, s, k);
        }
    }

    // ------------------------------------------------------------------
    // SPF
    // ------------------------------------------------------------------

    fn ospf_compute(&self, now: SimTime) -> SpfResult {
        let mut res = SpfResult::default();
        let Some(me) = self.rt.ospf.router_id else { return res };
        let live = |e: &LsaEntry| e.age(now) < MAX_AGE;
        let connected: Vec<Ipv4Cidr> = self.ifaces.iter().filter_map(|f| f.addr.map(|a| a.net())).collect();
        let areas = self.rt.ospf.areas();
        let abr = areas.len() >= 2;
        // border routers reachable inside each area: (area, rid) → (cost, next hop)
        let mut borders: HashMap<(u32, Ipv4Addr), (u32, Vec<Ipv4Addr>, bool, bool)> = HashMap::new();
        // every router reached in each area: (area, rid) → (cost, first hops)
        let mut reach: HashMap<(u32, Ipv4Addr), (u32, Vec<(usize, Ipv4Addr)>)> = HashMap::new();
        let mut intra: BTreeMap<(u32, u8), OspfRoute> = BTreeMap::new();
        for o in self.rt.ospf.ifaces.iter().filter(|o| o.up() && o.virt.is_none()) {
            if let Some(a) = o.addr {
                let e = res.area_nets.entry((u32::from(a.network()), a.prefix)).or_insert((u32::MAX, o.area));
                if (o.cost as u32) < e.0 {
                    *e = (o.cost as u32, o.area);
                }
            }
        }

        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        enum V {
            R(Ipv4Addr),
            N(Ipv4Addr),
        }
        // transit areas first: the backbone needs them for virtual links
        let order: Vec<u32> = areas.iter().copied().filter(|a| *a != 0).chain(areas.iter().copied().filter(|a| *a == 0)).collect();
        for &area in &order {
            let mut routers: HashMap<Ipv4Addr, &Lsa> = HashMap::new();
            let mut networks: HashMap<Ipv4Addr, &Lsa> = HashMap::new();
            for ((s, k), e) in &self.rt.ospf.lsdb {
                if *s != area || !live(e) {
                    continue;
                }
                match k.0 {
                    1 => {
                        routers.insert(k.1, &e.lsa);
                    }
                    2 => {
                        networks.insert(k.1, &e.lsa);
                    }
                    _ => {}
                }
            }
            let rlinks = |r: Ipv4Addr| -> &[RouterLink] {
                match routers.get(&r).map(|l| &l.body) {
                    Some(LsaBody::Router { links, .. }) => links,
                    _ => &[],
                }
            };
            // next hop: (interface, gateway) — gateway 0.0.0.0 = directly attached
            // Each vertex keeps the set of equal-cost first hops (ECMP).
            let mut dist: HashMap<V, (u32, Vec<(usize, Ipv4Addr)>)> = HashMap::new();
            let mut done: BTreeSet<V> = BTreeSet::new();
            let mut heap = BinaryHeap::new();
            dist.insert(V::R(me), (0, vec![]));
            heap.push(Reverse((0u32, V::R(me))));
            while let Some(Reverse((d, u))) = heap.pop() {
                if !done.insert(u) {
                    continue;
                }
                let nh_u = dist[&u].1.clone();
                let mut relax = |v: V, nd: u32, nh: Vec<(usize, Ipv4Addr)>, heap: &mut BinaryHeap<Reverse<(u32, V)>>| {
                    if nh.is_empty() || done.contains(&v) {
                        return;
                    }
                    match dist.get_mut(&v) {
                        Some(x) if nd == x.0 => {
                            for h in nh {
                                if !x.1.contains(&h) {
                                    x.1.push(h);
                                }
                            }
                        }
                        Some(x) if nd > x.0 => {}
                        _ => {
                            dist.insert(v, (nd, nh));
                            heap.push(Reverse((nd, v)));
                        }
                    }
                };
                match u {
                    V::R(r) => {
                        for l in rlinks(r) {
                            let nd = d + l.metric as u32;
                            match l.kind {
                                LinkType::P2p => {
                                    if !rlinks(l.id).iter().any(|b| b.kind == LinkType::P2p && b.id == r) {
                                        continue; // two-way check
                                    }
                                    let nh = if r == me {
                                        self.rt.ospf.ifaces.iter().position(|o| o.up() && o.my_ip() == l.data).and_then(|i| {
                                            self.rt.ospf.neighbors.get(&(i, l.id)).filter(|n| n.state == NbrState::Full).map(|n| (i, n.ip))
                                        }).into_iter().collect()
                                    } else {
                                        nh_u.clone()
                                    };
                                    relax(V::R(l.id), nd, nh, &mut heap);
                                }
                                LinkType::Transit => {
                                    let ok = matches!(networks.get(&l.id).map(|n| &n.body), Some(LsaBody::Network { routers, .. }) if routers.contains(&r));
                                    if !ok {
                                        continue;
                                    }
                                    let nh = if r == me {
                                        self.rt.ospf.ifaces.iter().position(|o| o.up() && o.my_ip() == l.data).map(|i| (i, ZERO)).into_iter().collect()
                                    } else {
                                        nh_u.clone()
                                    };
                                    relax(V::N(l.id), nd, nh, &mut heap);
                                }
                                LinkType::Virtual => {
                                    if !rlinks(l.id).iter().any(|b| b.kind == LinkType::Virtual && b.id == r) {
                                        continue;
                                    }
                                    let nh = if r == me {
                                        self.rt
                                            .ospf
                                            .ifaces
                                            .iter()
                                            .find(|o| o.up() && o.virt.map(|v| v.1) == Some(l.id))
                                            .and_then(|o| reach.get(&(o.virt.unwrap().0, l.id)))
                                            .map(|x| x.1.clone())
                                            .unwrap_or_default()
                                    } else {
                                        nh_u.clone()
                                    };
                                    relax(V::R(l.id), nd, nh, &mut heap);
                                }
                                LinkType::Stub => {}
                            }
                        }
                    }
                    V::N(n) => {
                        let Some(LsaBody::Network { routers: att, .. }) = networks.get(&n).map(|l| &l.body) else { continue };
                        for &r in att {
                            if r == me {
                                continue;
                            }
                            let Some(back) = rlinks(r).iter().find(|b| b.kind == LinkType::Transit && b.id == n) else { continue };
                            let nh = nh_u.iter().map(|&(i, gw)| if gw == ZERO { (i, back.data) } else { (i, gw) }).collect();
                            relax(V::R(r), d, nh, &mut heap);
                        }
                    }
                }
            }
            let mut add = |res: &mut SpfResult, dest: Ipv4Cidr, cost: u32, nh: &[(usize, Ipv4Addr)], adv: Ipv4Addr| {
                let key = (u32::from(dest.network()), dest.prefix);
                let e = res.area_nets.entry(key).or_insert((u32::MAX, area));
                if cost < e.0 {
                    *e = (cost, area);
                }
                let gws = gw_list(nh);
                if gws.is_empty() || nh.iter().any(|h| h.1 == ZERO) || connected.contains(&dest) {
                    return;
                }
                match intra.get_mut(&key) {
                    Some(o) if cost == o.cost => {
                        for g in gws {
                            if !o.next_hops.contains(&g) {
                                o.next_hops.push(g);
                            }
                        }
                        o.next_hops.sort();
                    }
                    Some(o) if cost > o.cost => {}
                    _ => {
                        intra.insert(key, OspfRoute { dest, next_hops: gws, cost, via_router: adv, kind: RouteKind::Intra, area });
                    }
                }
            };
            let mut order: Vec<_> = dist.iter().filter(|(v, _)| done.contains(v)).collect();
            order.sort_by_key(|(v, (d, _))| (*d, **v));
            for (v, (d, nh)) in order {
                match v {
                    V::N(n) => {
                        if let Some(l) = networks.get(n) {
                            if let LsaBody::Network { mask, .. } = &l.body {
                                let dest = Ipv4Cidr::new(*n, prefix_of(*mask)).net();
                                add(&mut res, dest, *d, nh, l.adv);
                            }
                        }
                    }
                    V::R(r) => {
                        if *r != me {
                            reach.insert((area, *r), (*d, nh.clone()));
                        }
                        for l in rlinks(*r).iter().filter(|l| l.kind == LinkType::Stub) {
                            let dest = Ipv4Cidr::new(l.id, prefix_of(l.data)).net();
                            let nh: Vec<(usize, Ipv4Addr)> = if *r == me { vec![(0, ZERO)] } else { nh.clone() };
                            add(&mut res, dest, d + l.metric as u32, &nh, *r);
                        }
                        if *r != me {
                            let gws = gw_list(nh);
                            if let (Some(LsaBody::Router { abr, asbr, .. }), false) = (routers.get(r).map(|l| &l.body), gws.is_empty()) {
                                if *abr || *asbr {
                                    borders.insert((area, *r), (*d, gws, *abr, *asbr));
                                }
                                if *asbr {
                                    let e = res.asbrs.entry(*r).or_insert((u32::MAX, area));
                                    if *d < e.0 {
                                        *e = (*d, area);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // virtual link endpoints: the peer ABR reached inside the transit area
        res.vlinks = self
            .ospf
            .virtual_links
            .iter()
            .map(|vl| {
                let (cost, nh) = reach.get(&(vl.transit_area, vl.peer))?;
                let &(ifx, _) = nh.first()?;
                let my = self.ifaces.get(ifx)?.addr?.addr;
                let peer_lsa = self.rt.ospf.lsdb.get(&(vl.transit_area, (1, vl.peer, vl.peer)))?;
                let LsaBody::Router { links, .. } = &peer_lsa.lsa.body else { return None };
                let peer_ip = links.iter().find(|l| matches!(l.kind, LinkType::P2p | LinkType::Transit)).map(|l| l.data)?;
                Some((*cost, my, peer_ip))
            })
            .collect();
        // inter-area routes (an ABR only looks at the backbone's summaries)
        let examine: Vec<u32> = if abr { areas.iter().copied().filter(|a| *a == 0).collect() } else { areas.iter().copied().collect() };
        let mut inter: BTreeMap<(u32, u8), OspfRoute> = BTreeMap::new();
        let mut asbr_inter: HashMap<Ipv4Addr, (u32, Vec<Ipv4Addr>)> = HashMap::new();
        for ((s, k), e) in &self.rt.ospf.lsdb {
            if !examine.contains(s) || !live(e) || k.2 == me {
                continue;
            }
            let Some((bc, gw, is_abr, _)) = borders.get(&(*s, k.2)).cloned() else { continue };
            if !is_abr {
                continue;
            }
            match &e.lsa.body {
                LsaBody::Summary { mask, metric } if *metric < LS_INFINITY => {
                    let dest = Ipv4Cidr::new(k.1, prefix_of(*mask)).net();
                    let key = (u32::from(dest.network()), dest.prefix);
                    if intra.contains_key(&key) || connected.contains(&dest) {
                        continue;
                    }
                    let cost = bc + metric;
                    match inter.get_mut(&key) {
                        Some(o) if o.cost == cost => {
                            for g in &gw {
                                if !o.next_hops.contains(g) {
                                    o.next_hops.push(*g);
                                }
                            }
                            o.next_hops.sort();
                        }
                        Some(o) if o.cost < cost => {}
                        _ => {
                            inter.insert(key, OspfRoute { dest, next_hops: gw, cost, via_router: k.2, kind: RouteKind::Inter, area: *s });
                        }
                    }
                }
                LsaBody::AsbrSummary { metric } if *metric < LS_INFINITY => {
                    if res.asbrs.contains_key(&k.1) || k.1 == me {
                        continue;
                    }
                    let cost = bc + metric;
                    if asbr_inter.get(&k.1).map(|o| cost < o.0).unwrap_or(true) {
                        asbr_inter.insert(k.1, (cost, gw));
                    }
                }
                _ => {}
            }
        }
        // external routes
        let mut ext: BTreeMap<(u32, u8), (OspfRoute, u32)> = BTreeMap::new();
        for ((s, k), e) in &self.rt.ospf.lsdb {
            if !live(e) || k.2 == me {
                continue;
            }
            let (mask, e2, metric, nssa) = match &e.lsa.body {
                LsaBody::External { mask, e2, metric } if *s == AS_SCOPE => (mask, e2, metric, false),
                LsaBody::Nssa { mask, e2, metric, .. } if areas.contains(s) => (mask, e2, metric, true),
                _ => continue,
            };
            if *metric >= LS_INFINITY {
                continue;
            }
            let reach = borders
                .iter()
                .filter(|((ar, r), v)| *r == k.2 && v.3 && (!nssa || ar == s))
                .map(|(_, v)| (v.0, v.1.clone()))
                .min_by_key(|x| x.0)
                .or_else(|| asbr_inter.get(&k.2).cloned());
            let Some((ac, gw)) = reach else { continue };
            let dest = Ipv4Cidr::new(k.1, prefix_of(*mask)).net();
            let key = (u32::from(dest.network()), dest.prefix);
            if intra.contains_key(&key) || inter.contains_key(&key) || connected.contains(&dest) {
                continue;
            }
            let (kind, cost) = match (*e2, nssa) {
                (true, false) => (RouteKind::E2, *metric),
                (false, false) => (RouteKind::E1, ac + metric),
                (true, true) => (RouteKind::N2, *metric),
                (false, true) => (RouteKind::N1, ac + metric),
            };
            let cand = (OspfRoute { dest, next_hops: gw, cost, via_router: k.2, kind, area: 0 }, ac);
            let better = match ext.get(&key) {
                None => true,
                Some((o, oac)) => (cand.0.kind, cand.0.cost, cand.1) < (o.kind, o.cost, *oac),
            };
            if better {
                ext.insert(key, cand);
            }
        }
        res.routes = intra.into_values().chain(inter.into_values()).chain(ext.into_values().map(|x| x.0)).collect();
        res.routes.sort_by_key(|r| (u32::from(r.dest.network()), r.dest.prefix));
        res
    }

    fn ospf_spf(&mut self, ctx: &mut Ctx) {
        let res = self.ospf_compute(ctx.now);
        self.rt.ospf.vlink_info = res.vlinks;
        let routes = res.routes;
        if routes == self.rt.ospf.routes {
            return;
        }
        let old = &self.rt.ospf.routes;
        let mut diff = Vec::new();
        for r in &routes {
            match old.iter().find(|o| o.dest == r.dest) {
                None => diff.push(format!("+{} {} via {} (コスト {})", r.kind.code(), r.dest, join_ips(&r.next_hops), r.cost)),
                Some(o) if o != r => diff.push(format!("~{} {} via {} (コスト {})", r.kind.code(), r.dest, join_ips(&r.next_hops), r.cost)),
                _ => {}
            }
        }
        for o in old {
            if !routes.iter().any(|r| r.dest == o.dest) {
                diff.push(format!("-{}", o.dest));
            }
        }
        ctx.log(Layer::L3, format!("OSPF: SPF(ダイクストラ)計算 → OSPFルート {} 本 [{}]", routes.len(), diff.join(", ")));
        self.rt.ospf.routes = routes;
    }

    // ------------------------------------------------------------------
    // show commands
    // ------------------------------------------------------------------

    pub fn show_ospf_neighbors(&self, now: SimTime) -> String {
        if !self.ospf.enabled {
            return "OSPF 無効\n".into();
        }
        let mut s = format!(
            "ルータID {}\n隣接ルータID     Pri 状態             Dead残り  アドレス         インターフェース\n",
            self.rt.ospf.router_id.map(|r| r.to_string()).unwrap_or("-".into())
        );
        for ((i, r), nb) in &self.rt.ospf.neighbors {
            let dead = (self.ospf.dead as SimTime * SEC).saturating_sub(now.saturating_sub(nb.last_hello)) / SEC;
            let o = &self.rt.ospf.ifaces[*i];
            let role = if o.p2p {
                "-"
            } else if nb.ip == o.dr {
                "DR"
            } else if nb.ip == o.bdr {
                "BDR"
            } else {
                "DROTHER"
            };
            let _ = writeln!(
                s,
                "{:<16} {:>3} {:<16} {:>6}s  {:<16} {}",
                r.to_string(),
                nb.priority,
                format!("{}/{role}", nb.state.name()),
                dead,
                nb.ip.to_string(),
                self.ifaces.get(*i).map(|f| f.name.as_str()).unwrap_or("?")
            );
        }
        s
    }

    pub fn show_ospf_interfaces(&self) -> String {
        if !self.ospf.enabled {
            return "OSPF 無効\n".into();
        }
        let mut s = String::new();
        for (i, o) in self.rt.ospf.ifaces.iter().enumerate() {
            if !o.up() {
                continue;
            }
            let nbrs: Vec<_> = self.rt.ospf.neighbors.iter().filter(|((fi, _), _)| *fi == i).collect();
            let adj = nbrs.iter().filter(|(_, n)| n.state == NbrState::Full).count();
            let ak = self.ospf.area(o.area);
            let _ = writeln!(
                s,
                "{} {} エリア {} ({}{}) / {} / コスト {} / 状態 {} / 優先度 {}",
                self.ospf_ifname(i),
                self.ospf_my_addr(i).map(|a| a.to_string()).unwrap_or_default(),
                area_str(o.area),
                ak.kind.name(),
                if ak.auth == OspfAuth::None { String::new() } else { format!(", 認証 {}", ak.auth.name()) },
                if o.virt.is_some() { "VIRTUAL_LINK" } else if o.p2p { "POINT_TO_POINT" } else { "BROADCAST" },
                o.cost,
                o.state.name(),
                o.priority
            );
            if !o.p2p {
                let _ = writeln!(s, "    DR {} / BDR {}", o.dr, o.bdr);
            }
            let _ = writeln!(s, "    隣接ルータ {} 台 / うち FULL {adj} 台", nbrs.len());
        }
        if self.rt.ospf.is_abr() {
            let _ = writeln!(s, "このルータは ABR (エリア境界ルータ)");
        }
        if self.ospf_is_asbr() {
            let _ = writeln!(s, "このルータは ASBR (AS境界ルータ)");
        }
        s
    }

    pub fn show_ospf_database(&self, now: SimTime) -> String {
        if !self.ospf.enabled {
            return "OSPF 無効\n".into();
        }
        let mut s = format!("OSPF ルータID {}\n", self.rt.ospf.router_id.map(|r| r.to_string()).unwrap_or("-".into()));
        let mut scopes: Vec<u32> = self.rt.ospf.lsdb.keys().map(|(s, _)| *s).collect();
        scopes.dedup();
        for sc in scopes {
            for t in [1u8, 2, 3, 4, 5, 7] {
                let v: Vec<&LsaEntry> = self.rt.ospf.lsdb.iter().filter(|((s, k), _)| *s == sc && k.0 == t).map(|(_, e)| e).collect();
                if v.is_empty() {
                    continue;
                }
                let title = match t {
                    1 => "Router Link States",
                    2 => "Net Link States",
                    3 => "Summary Net Link States",
                    4 => "Summary ASB Link States",
                    7 => "Type-7 AS External Link States (NSSA)",
                    _ => "Type-5 AS External Link States",
                };
                if sc == AS_SCOPE {
                    let _ = writeln!(s, "\n{title}");
                } else {
                    let _ = writeln!(s, "\n{title} (Area {})", area_str(sc));
                }
                for e in v {
                    let age = e.age(now);
                    let _ = writeln!(
                        s,
                        "  ID {:<15} 広告 {:<15} age {:>4}{} seq 0x{:08x}",
                        e.lsa.id.to_string(),
                        e.lsa.adv.to_string(),
                        age,
                        if age >= MAX_AGE { " (MaxAge)" } else { "" },
                        e.lsa.seq
                    );
                    for d in e.lsa.details() {
                        let _ = writeln!(s, "      {d}");
                    }
                }
            }
        }
        s
    }
}

#[derive(Default)]
struct SpfResult {
    routes: Vec<OspfRoute>,
    vlinks: Vec<Option<(u32, Ipv4Addr, Ipv4Addr)>>,
    /// every prefix reachable inside an area (connected ones included):
    /// (network, prefix) → (cost, area)
    area_nets: BTreeMap<(u32, u8), (u32, u32)>,
    /// ASBRs reachable inside an area: rid → (cost, area)
    asbrs: BTreeMap<Ipv4Addr, (u32, u32)>,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn verify(b: &[u8]) {
        // Fletcher verification: sums over the checksummed range are 0 mod 255
        let (mut c0, mut c1) = (0u32, 0u32);
        for &x in &b[2..] {
            c0 = (c0 + x as u32) % 255;
            c1 = (c1 + c0) % 255;
        }
        assert_eq!((c0, c1), (0, 0));
    }
    #[test]
    fn lsa_checksum_verifies() {
        let r = Ipv4Addr::new(1, 1, 1, 1);
        for body in [
            LsaBody::Router {
                abr: true,
                asbr: false,
                links: vec![RouterLink { kind: LinkType::Stub, id: Ipv4Addr::new(10, 0, 0, 0), data: Ipv4Addr::new(255, 0, 0, 0), metric: 10 }],
            },
            LsaBody::Network { mask: Ipv4Addr::new(255, 255, 255, 0), routers: vec![r, Ipv4Addr::new(2, 2, 2, 2)] },
            LsaBody::Summary { mask: Ipv4Addr::new(255, 255, 255, 0), metric: 20 },
            LsaBody::AsbrSummary { metric: 5 },
            LsaBody::External { mask: ZERO, e2: true, metric: 1 },
        ] {
            let l = Lsa { age: 1, id: r, adv: r, seq: INITIAL_SEQ, body };
            let b = l.encode();
            verify(&b);
            assert_eq!(l.header().length as usize, b.len());
        }
    }
    #[test]
    fn newer_instance_rules() {
        assert_eq!(compare(INITIAL_SEQ + 1, 10, INITIAL_SEQ, 0), Ordering::Greater);
        assert_eq!(compare(INITIAL_SEQ, MAX_AGE, INITIAL_SEQ, 100), Ordering::Greater);
        assert_eq!(compare(INITIAL_SEQ, 10, INITIAL_SEQ, 2000), Ordering::Greater);
        assert_eq!(compare(INITIAL_SEQ, 10, INITIAL_SEQ, 20), Ordering::Equal);
    }
}

fn gw_list(nh: &[(usize, Ipv4Addr)]) -> Vec<Ipv4Addr> {
    let mut v: Vec<Ipv4Addr> = nh.iter().map(|h| h.1).filter(|g| *g != ZERO).collect();
    v.sort();
    v.dedup();
    v
}

pub(crate) fn join_ips(v: &[Ipv4Addr]) -> String {
    v.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(" / ")
}
