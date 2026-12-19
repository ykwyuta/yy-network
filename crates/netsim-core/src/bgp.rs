//! BGP-4 (RFC 4271) over the simulated TCP (port 179).
//!
//! * Finite state machine Idle → Connect/Active → OpenSent → OpenConfirm →
//!   Established, with hold / keepalive timers and NOTIFICATION on errors.
//! * OPEN, UPDATE, KEEPALIVE and NOTIFICATION in their real wire format.
//! * Path attributes ORIGIN, AS_PATH, NEXT_HOP, MED and LOCAL_PREF.
//! * eBGP and iBGP (no re-advertising between iBGP peers, next-hop-self),
//!   AS-path loop prevention, the best path decision process, `network`
//!   statements and redistribution of connected / static routes.

use crate::addr::{prefix_mask, Ipv4Cidr};
use crate::apps::{App, AppAction};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::rib::{RibRoute, AD_EBGP, AD_IBGP};
use crate::tcp::ConnKey;
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

pub const BGP_PORT: u16 = 179;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BgpNeighbor {
    pub addr: Ipv4Addr,
    pub remote_as: u32,
    /// iBGP: advertise ourselves as the next hop.
    #[serde(default)]
    pub next_hop_self: bool,
    /// Inbound policy: LOCAL_PREF given to routes from this neighbour.
    #[serde(default)]
    pub local_pref: Option<u32>,
    /// Outbound policy: MED sent to this neighbour.
    #[serde(default)]
    pub med_out: Option<u32>,
    /// Outbound policy: prepend our AS this many extra times.
    #[serde(default)]
    pub prepend: u8,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

impl BgpNeighbor {
    pub fn new(addr: Ipv4Addr, remote_as: u32) -> Self {
        BgpNeighbor { addr, remote_as, next_hop_self: false, local_pref: None, med_out: None, prepend: 0, enabled: true }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BgpConfig {
    pub enabled: bool,
    pub asn: u32,
    pub router_id: Option<Ipv4Addr>,
    pub neighbors: Vec<BgpNeighbor>,
    /// `network` statements: advertised when present in the routing table.
    pub networks: Vec<Ipv4Cidr>,
    pub redistribute_connected: bool,
    pub redistribute_static: bool,
    /// Hold time we propose (s). Keepalives go every hold/3.
    pub hold: u16,
    /// Seconds between connection attempts.
    pub connect_retry: u16,
}

impl Default for BgpConfig {
    fn default() -> Self {
        BgpConfig {
            enabled: false,
            asn: 65001,
            router_id: None,
            neighbors: vec![],
            networks: vec![],
            redistribute_connected: false,
            redistribute_static: false,
            hold: 180,
            connect_retry: 10,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BgpState {
    Idle,
    Connect,
    Active,
    OpenSent,
    OpenConfirm,
    Established,
}

impl BgpState {
    pub fn name(&self) -> &'static str {
        match self {
            BgpState::Idle => "Idle",
            BgpState::Connect => "Connect",
            BgpState::Active => "Active",
            BgpState::OpenSent => "OpenSent",
            BgpState::OpenConfirm => "OpenConfirm",
            BgpState::Established => "Established",
        }
    }
}

pub const ORIGIN_IGP: u8 = 0;
pub const ORIGIN_EGP: u8 = 1;
pub const ORIGIN_INCOMPLETE: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathAttrs {
    pub origin: u8,
    pub as_path: Vec<u32>,
    pub next_hop: Ipv4Addr,
    pub med: Option<u32>,
    pub local_pref: Option<u32>,
}

impl PathAttrs {
    pub fn origin_code(&self) -> &'static str {
        match self.origin {
            ORIGIN_IGP => "i",
            ORIGIN_EGP => "e",
            _ => "?",
        }
    }
    pub fn path_str(&self) -> String {
        self.as_path.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum BgpMessage {
    Open { version: u8, asn: u16, hold: u16, id: Ipv4Addr },
    Update { withdrawn: Vec<Ipv4Cidr>, attrs: Option<PathAttrs>, nlri: Vec<Ipv4Cidr> },
    Notification { code: u8, subcode: u8 },
    Keepalive,
}

fn put_prefix(b: &mut Vec<u8>, c: &Ipv4Cidr) {
    b.push(c.prefix);
    let o = c.network().octets();
    b.extend_from_slice(&o[..(c.prefix as usize).div_ceil(8)]);
}

fn get_prefixes(mut b: &[u8]) -> Option<Vec<Ipv4Cidr>> {
    let mut v = Vec::new();
    while !b.is_empty() {
        let p = b[0];
        let n = (p as usize).div_ceil(8);
        if p > 32 || b.len() < 1 + n {
            return None;
        }
        let mut o = [0u8; 4];
        o[..n].copy_from_slice(&b[1..1 + n]);
        v.push(Ipv4Cidr::new(Ipv4Addr::from(o), p));
        b = &b[1 + n..];
    }
    Some(v)
}

pub fn notification_text(code: u8, subcode: u8) -> String {
    let c = match code {
        1 => "メッセージヘッダエラー",
        2 => match subcode {
            2 => "OPENエラー: AS番号が設定と違う (Bad Peer AS)",
            6 => "OPENエラー: ホールドタイム不正",
            _ => "OPENメッセージエラー",
        },
        3 => "UPDATEメッセージエラー",
        4 => "ホールドタイマー満了",
        5 => "FSMエラー",
        6 => "Cease (管理上の停止)",
        _ => "不明",
    };
    format!("{c} (コード {code}/{subcode})")
}

impl BgpMessage {
    pub fn type_name(&self) -> &'static str {
        match self {
            BgpMessage::Open { .. } => "OPEN",
            BgpMessage::Update { .. } => "UPDATE",
            BgpMessage::Notification { .. } => "NOTIFICATION",
            BgpMessage::Keepalive => "KEEPALIVE",
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        let t = match self {
            BgpMessage::Open { version, asn, hold, id } => {
                body.push(*version);
                body.extend_from_slice(&asn.to_be_bytes());
                body.extend_from_slice(&hold.to_be_bytes());
                body.extend_from_slice(&id.octets());
                body.push(0);
                1
            }
            BgpMessage::Update { withdrawn, attrs, nlri } => {
                let mut w = Vec::new();
                for c in withdrawn {
                    put_prefix(&mut w, c);
                }
                body.extend_from_slice(&(w.len() as u16).to_be_bytes());
                body.extend_from_slice(&w);
                let mut a = Vec::new();
                if let Some(pa) = attrs {
                    a.extend_from_slice(&[0x40, 1, 1, pa.origin]);
                    let mut seg = vec![2, pa.as_path.len() as u8];
                    for asn in &pa.as_path {
                        seg.extend_from_slice(&(*asn as u16).to_be_bytes());
                    }
                    if pa.as_path.is_empty() {
                        seg.clear();
                    }
                    a.extend_from_slice(&[0x40, 2, seg.len() as u8]);
                    a.extend_from_slice(&seg);
                    a.extend_from_slice(&[0x40, 3, 4]);
                    a.extend_from_slice(&pa.next_hop.octets());
                    if let Some(m) = pa.med {
                        a.extend_from_slice(&[0x80, 4, 4]);
                        a.extend_from_slice(&m.to_be_bytes());
                    }
                    if let Some(l) = pa.local_pref {
                        a.extend_from_slice(&[0x40, 5, 4]);
                        a.extend_from_slice(&l.to_be_bytes());
                    }
                }
                body.extend_from_slice(&(a.len() as u16).to_be_bytes());
                body.extend_from_slice(&a);
                for c in nlri {
                    put_prefix(&mut body, c);
                }
                2
            }
            BgpMessage::Notification { code, subcode } => {
                body.push(*code);
                body.push(*subcode);
                3
            }
            BgpMessage::Keepalive => 4,
        };
        let mut b = vec![0xff; 16];
        b.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
        b.push(t);
        b.extend_from_slice(&body);
        b
    }

    /// Decode one message from the front of `b`: (message, bytes used).
    /// Ok(None): need more bytes.
    pub fn decode(b: &[u8]) -> Result<Option<(BgpMessage, usize)>, ()> {
        if b.len() < 19 {
            return Ok(None);
        }
        if b[..16].iter().any(|x| *x != 0xff) {
            return Err(());
        }
        let len = u16::from_be_bytes([b[16], b[17]]) as usize;
        if !(19..=4096).contains(&len) {
            return Err(());
        }
        if b.len() < len {
            return Ok(None);
        }
        let body = &b[19..len];
        let m = match b[18] {
            1 if body.len() >= 10 => BgpMessage::Open {
                version: body[0],
                asn: u16::from_be_bytes([body[1], body[2]]),
                hold: u16::from_be_bytes([body[3], body[4]]),
                id: Ipv4Addr::new(body[5], body[6], body[7], body[8]),
            },
            2 if body.len() >= 4 => {
                let wl = u16::from_be_bytes([body[0], body[1]]) as usize;
                let withdrawn = get_prefixes(body.get(2..2 + wl).ok_or(())?).ok_or(())?;
                let rest = &body[2 + wl..];
                let al = u16::from_be_bytes([*rest.first().ok_or(())?, *rest.get(1).ok_or(())?]) as usize;
                let mut a = rest.get(2..2 + al).ok_or(())?;
                let nlri = get_prefixes(&rest[2 + al..]).ok_or(())?;
                let mut pa = PathAttrs { origin: 0, as_path: vec![], next_hop: Ipv4Addr::UNSPECIFIED, med: None, local_pref: None };
                let mut any = false;
                while a.len() >= 3 {
                    let flags = a[0];
                    let code = a[1];
                    let (l, h) = if flags & 0x10 != 0 {
                        (u16::from_be_bytes([a[2], *a.get(3).ok_or(())?]) as usize, 4)
                    } else {
                        (a[2] as usize, 3)
                    };
                    let v = a.get(h..h + l).ok_or(())?;
                    any = true;
                    let u32v = |v: &[u8]| if v.len() == 4 { u32::from_be_bytes([v[0], v[1], v[2], v[3]]) } else { 0 };
                    match code {
                        1 => pa.origin = *v.first().unwrap_or(&2),
                        2 => {
                            let mut s = v;
                            while s.len() >= 2 {
                                let n = s[1] as usize;
                                for k in 0..n {
                                    if let Some(x) = s.get(2 + 2 * k..4 + 2 * k) {
                                        pa.as_path.push(u16::from_be_bytes([x[0], x[1]]) as u32);
                                    }
                                }
                                s = s.get(2 + 2 * n..).unwrap_or(&[]);
                            }
                        }
                        3 if l == 4 => pa.next_hop = Ipv4Addr::new(v[0], v[1], v[2], v[3]),
                        4 => pa.med = Some(u32v(v)),
                        5 => pa.local_pref = Some(u32v(v)),
                        _ => {}
                    }
                    a = &a[h + l..];
                }
                BgpMessage::Update { withdrawn, attrs: any.then_some(pa), nlri }
            }
            3 if body.len() >= 2 => BgpMessage::Notification { code: body[0], subcode: body[1] },
            4 => BgpMessage::Keepalive,
            _ => return Err(()),
        };
        Ok(Some((m, len)))
    }

    pub fn summary(&self) -> String {
        match self {
            BgpMessage::Open { asn, hold, id, .. } => format!("BGP OPEN AS{asn} hold={hold}s ID={id}"),
            BgpMessage::Update { withdrawn, attrs, nlri } => {
                let mut s = String::from("BGP UPDATE");
                if !nlri.is_empty() {
                    let _ = write!(s, " 広告 {}", nlri.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(","));
                }
                if let Some(a) = attrs {
                    let _ = write!(s, " path [{}] nh {}", a.path_str(), a.next_hop);
                }
                if !withdrawn.is_empty() {
                    let _ = write!(s, " 取消 {}", withdrawn.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(","));
                }
                s
            }
            BgpMessage::Notification { code, subcode } => format!("BGP NOTIFICATION {}", notification_text(*code, *subcode)),
            BgpMessage::Keepalive => "BGP KEEPALIVE".into(),
        }
    }

    pub fn describe(&self) -> Vec<String> {
        let mut v = vec![format!("タイプ: {}", self.type_name())];
        match self {
            BgpMessage::Open { version, asn, hold, id } => {
                v.push(format!("バージョン: {version}"));
                v.push(format!("自AS: {asn}"));
                v.push(format!("ホールドタイム: {hold} 秒"));
                v.push(format!("BGP識別子 (ルータID): {id}"));
            }
            BgpMessage::Update { withdrawn, attrs, nlri } => {
                for w in withdrawn {
                    v.push(format!("取り消し経路: {w}"));
                }
                if let Some(a) = attrs {
                    v.push(format!("ORIGIN: {} ({})", a.origin, ["IGP", "EGP", "INCOMPLETE"][a.origin.min(2) as usize]));
                    v.push(format!("AS_PATH: [{}]", a.path_str()));
                    v.push(format!("NEXT_HOP: {}", a.next_hop));
                    if let Some(m) = a.med {
                        v.push(format!("MED: {m}"));
                    }
                    if let Some(l) = a.local_pref {
                        v.push(format!("LOCAL_PREF: {l}"));
                    }
                }
                for n in nlri {
                    v.push(format!("NLRI (到達可能な経路): {n}"));
                }
            }
            BgpMessage::Notification { code, subcode } => v.push(notification_text(*code, *subcode)),
            BgpMessage::Keepalive => v.push("セッション維持 (ホールドタイマーをリセット)".into()),
        }
        v
    }
}

/// Decode every complete BGP message in a TCP payload (for the packet view).
pub fn decode_all(mut b: &[u8]) -> Vec<BgpMessage> {
    let mut v = Vec::new();
    while let Ok(Some((m, n))) = BgpMessage::decode(b) {
        v.push(m);
        b = &b[n..];
    }
    v
}

#[derive(Clone, Debug)]
pub struct BgpPeer {
    pub addr: Ipv4Addr,
    pub state: BgpState,
    pub key: Option<ConnKey>,
    pub remote_id: Option<Ipv4Addr>,
    pub hold: u16,
    next_keepalive: SimTime,
    hold_deadline: SimTime,
    retry_at: SimTime,
    pub rib_in: BTreeMap<(u32, u8), (Ipv4Cidr, PathAttrs)>,
    out: BTreeMap<(u32, u8), (Ipv4Cidr, PathAttrs)>,
    pub up_since: SimTime,
    pub msgs_in: u32,
    pub msgs_out: u32,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct BgpPath {
    pub dest: Ipv4Cidr,
    pub attrs: PathAttrs,
    /// None: originated here.
    pub from: Option<Ipv4Addr>,
    pub ebgp: bool,
    pub peer_id: Ipv4Addr,
    pub best: bool,
    /// Why the best path won over this one (or why it is best).
    pub reason: String,
}

#[derive(Clone, Debug, Default)]
pub struct BgpRuntime {
    pub active: bool,
    pub peers: BTreeMap<Ipv4Addr, BgpPeer>,
    pub loc_rib: BTreeMap<(u32, u8), Vec<BgpPath>>,
    dirty: bool,
    next_scan: SimTime,
}

fn key_of(c: &Ipv4Cidr) -> (u32, u8) {
    (u32::from(c.network()), c.prefix)
}

impl IpNode {
    pub fn bgp_router_id(&self) -> Ipv4Addr {
        self.bgp
            .router_id
            .or_else(|| self.ifaces.iter().filter_map(|i| i.addr.map(|a| a.addr)).max())
            .unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    fn bgp_nbr(&self, addr: Ipv4Addr) -> Option<&BgpNeighbor> {
        self.bgp.neighbors.iter().find(|n| n.addr == addr && n.enabled)
    }

    fn bgp_is_ebgp(&self, addr: Ipv4Addr) -> bool {
        self.bgp_nbr(addr).map(|n| n.remote_as != self.bgp.asn).unwrap_or(true)
    }

    pub(crate) fn bgp_rib(&self) -> Vec<RibRoute> {
        let mut v = Vec::new();
        for paths in self.rt.bgp.loc_rib.values() {
            let Some(b) = paths.iter().find(|p| p.best) else { continue };
            if b.from.is_none() {
                continue; // our own: already in the table from its source
            }
            v.push(RibRoute {
                dest: b.dest,
                code: "B",
                ad: if b.ebgp { AD_EBGP } else { AD_IBGP },
                metric: b.attrs.med.unwrap_or(0),
                next_hops: vec![b.attrs.next_hop],
                iface: None,
                note: format!("AS_PATH [{}]{}", b.attrs.path_str(), if b.ebgp { ", eBGP" } else { ", iBGP" }),
                recursive: true,
            });
        }
        v
    }

    /// An inbound TCP SYN to port 179: accept only configured neighbours.
    pub(crate) fn bgp_accept(&mut self, ctx: &mut Ctx, remote: IpAddr) -> Option<App> {
        if !self.bgp.enabled {
            return None;
        }
        let IpAddr::V4(r) = remote else { return None };
        self.bgp_nbr(r)?;
        let my_id = self.bgp_router_id();
        let peer = self.rt.bgp.peers.get_mut(&r)?;
        if let (Some(k), true) = (peer.key, peer.state >= BgpState::Connect) {
            // connection collision (RFC 4271 6.8): keep the one opened by the higher BGP ID
            let peer_id = peer.remote_id.unwrap_or(r);
            if u32::from(my_id) > u32::from(peer_id) {
                ctx.log(Layer::App, format!("BGP {r}: 接続の衝突 → ルータIDが大きい自分側の接続を残し、着信は拒否"));
                return None;
            }
            ctx.log(Layer::App, format!("BGP {r}: 接続の衝突 → 相手側の接続を採用し、自分の発信接続を閉じる"));
            peer.key = None;
            if let Some((c, _)) = self.rt.conns.get_mut(&k) {
                c.close();
            }
            self.rt.conns.remove(&k);
        }
        Some(App::Bgp { peer: r, rx: Vec::new() })
    }

    fn bgp_set_state(&mut self, ctx: &mut Ctx, addr: Ipv4Addr, st: BgpState, why: &str) {
        let Some(p) = self.rt.bgp.peers.get_mut(&addr) else { return };
        if p.state == st {
            return;
        }
        let old = p.state;
        p.state = st;
        if st == BgpState::Established {
            p.up_since = ctx.now;
        }
        if old == BgpState::Established {
            let n = p.rib_in.len();
            p.rib_in.clear();
            p.out.clear();
            self.rt.bgp.dirty = true;
            ctx.log(Layer::App, format!("BGP {addr}: セッション断 → このピアから学習した {n} 経路を削除"));
        }
        let rid = p.remote_id.map(|r| format!(" (ルータID {r})")).unwrap_or_default();
        ctx.log(Layer::App, format!("BGP ネイバー {addr}{rid}: {} → {} {why}", old.name(), st.name()));
    }

    fn bgp_write(&mut self, ctx: &mut Ctx, addr: Ipv4Addr, m: &BgpMessage) {
        let Some(p) = self.rt.bgp.peers.get_mut(&addr) else { return };
        let Some(k) = p.key else { return };
        p.msgs_out += 1;
        if let Some((c, _)) = self.rt.conns.get_mut(&k) {
            c.write(&m.encode());
        }
        self.poll_conn(ctx, k);
    }

    pub(crate) fn bgp_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        if !self.bgp.enabled {
            if self.rt.bgp.active {
                let keys: Vec<ConnKey> = self.rt.bgp.peers.values().filter_map(|p| p.key).collect();
                for k in keys {
                    if let Some((c, _)) = self.rt.conns.get_mut(&k) {
                        c.close();
                    }
                    self.poll_conn(ctx, k);
                }
                self.rt.bgp = BgpRuntime::default();
                ctx.log(Layer::App, "BGP: 無効化 → 全セッションを閉じ、BGP経路を削除");
            }
            return;
        }
        if !self.rt.bgp.active {
            self.rt.bgp.active = true;
            self.rt.bgp.dirty = true;
            ctx.log(Layer::App, format!("BGP: 起動 AS{} ルータID {}", self.bgp.asn, self.bgp_router_id()));
        }
        // peers added / removed in the configuration
        let cfg: Vec<Ipv4Addr> = self.bgp.neighbors.iter().filter(|n| n.enabled).map(|n| n.addr).collect();
        let gone: Vec<Ipv4Addr> = self.rt.bgp.peers.keys().filter(|a| !cfg.contains(a)).copied().collect();
        for a in gone {
            if let Some(k) = self.rt.bgp.peers[&a].key {
                self.bgp_write(ctx, a, &BgpMessage::Notification { code: 6, subcode: 3 });
                if let Some((c, _)) = self.rt.conns.get_mut(&k) {
                    c.close();
                }
            }
            self.bgp_set_state(ctx, a, BgpState::Idle, "(ネイバー設定削除)");
            self.rt.bgp.peers.remove(&a);
            self.rt.bgp.dirty = true;
        }
        for a in &cfg {
            let jitter = (self.rand() % 2000) as SimTime * 1000;
            self.rt.bgp.peers.entry(*a).or_insert_with(|| BgpPeer {
                addr: *a,
                state: BgpState::Idle,
                key: None,
                remote_id: None,
                hold: 0,
                next_keepalive: 0,
                hold_deadline: 0,
                retry_at: now + jitter,
                rib_in: BTreeMap::new(),
                out: BTreeMap::new(),
                up_since: 0,
                msgs_in: 0,
                msgs_out: 0,
                last_error: None,
            });
        }
        // per-peer timers
        for a in cfg {
            let Some(p) = self.rt.bgp.peers.get(&a) else { continue };
            let (st, retry_at, key, ka, hd) = (p.state, p.retry_at, p.key, p.next_keepalive, p.hold_deadline);
            match st {
                BgpState::Idle | BgpState::Active if now >= retry_at => {
                    let retry = self.bgp.connect_retry.max(1) as SimTime * SEC;
                    self.rt.bgp.peers.get_mut(&a).unwrap().retry_at = now + retry;
                    match self.open_conn(ctx, a, BGP_PORT, App::Bgp { peer: a, rx: Vec::new() }) {
                        Some(k) => {
                            self.rt.bgp.peers.get_mut(&a).unwrap().key = Some(k);
                            self.bgp_set_state(ctx, a, BgpState::Connect, "(TCP 179番へ接続開始)");
                        }
                        None => self.bgp_set_state(ctx, a, BgpState::Active, "(ネイバーへのルートなし → 待機)"),
                    }
                }
                BgpState::Connect if now >= retry_at => {
                    // TCP did not come up within ConnectRetry: try again
                    if let Some(k) = key {
                        self.rt.conns.remove(&k);
                    }
                    self.rt.bgp.peers.get_mut(&a).unwrap().key = None;
                    self.bgp_set_state(ctx, a, BgpState::Active, "(ConnectRetryタイマー満了)");
                    self.rt.bgp.peers.get_mut(&a).unwrap().retry_at = now;
                }
                BgpState::OpenSent | BgpState::OpenConfirm | BgpState::Established => {
                    if now >= hd && hd > 0 {
                        ctx.log(Layer::App, format!("BGP {a}: ホールドタイマー満了 (KEEPALIVEが届かない) → NOTIFICATION を送ってセッション切断"));
                        self.bgp_write(ctx, a, &BgpMessage::Notification { code: 4, subcode: 0 });
                        self.bgp_drop(ctx, a, "ホールドタイマー満了");
                    } else if st >= BgpState::OpenConfirm && now >= ka && ka > 0 {
                        let p = self.rt.bgp.peers.get_mut(&a).unwrap();
                        p.next_keepalive = now + (p.hold as SimTime * SEC / 3).max(SEC);
                        self.bgp_write(ctx, a, &BgpMessage::Keepalive);
                    }
                }
                _ => {}
            }
        }
        // decision process + updates (also rescans once a second for IGP changes)
        if self.rt.bgp.dirty || now >= self.rt.bgp.next_scan {
            self.rt.bgp.dirty = false;
            self.rt.bgp.next_scan = now + SEC;
            self.bgp_decide(ctx);
            self.bgp_advertise(ctx);
        }
    }

    fn bgp_drop(&mut self, ctx: &mut Ctx, a: Ipv4Addr, why: &str) {
        let Some(p) = self.rt.bgp.peers.get_mut(&a) else { return };
        let key = p.key.take();
        p.hold_deadline = 0;
        p.next_keepalive = 0;
        p.last_error = Some(why.to_string());
        p.retry_at = ctx.now + self.bgp.connect_retry.max(1) as SimTime * SEC;
        if let Some(k) = key {
            if let Some((c, _)) = self.rt.conns.get_mut(&k) {
                c.close();
            }
            self.poll_conn(ctx, k);
        }
        self.bgp_set_state(ctx, a, BgpState::Idle, &format!("({why})"));
    }

    /// TCP came up (either direction).
    pub(crate) fn bgp_on_open(&mut self, ctx: &mut Ctx, key: ConnKey, peer: Ipv4Addr) -> Vec<AppAction> {
        let hold = self.bgp.hold;
        let id = self.bgp_router_id();
        let asn = self.bgp.asn as u16;
        let Some(p) = self.rt.bgp.peers.get_mut(&peer) else { return vec![AppAction::Close] };
        p.key = Some(key);
        p.msgs_out += 1;
        p.hold_deadline = ctx.now + 240 * SEC; // large hold timer until OPEN is received
        self.bgp_set_state(ctx, peer, BgpState::OpenSent, "(TCP確立 → OPEN送信)");
        let m = BgpMessage::Open { version: 4, asn, hold, id };
        vec![AppAction::Write(m.encode())]
    }

    pub(crate) fn bgp_on_data(&mut self, ctx: &mut Ctx, key: ConnKey, peer: Ipv4Addr, rx: &mut Vec<u8>, d: &[u8]) -> Vec<AppAction> {
        rx.extend_from_slice(d);
        let mut out = Vec::new();
        loop {
            match BgpMessage::decode(rx) {
                Ok(Some((m, n))) => {
                    rx.drain(..n);
                    out.extend(self.bgp_on_msg(ctx, key, peer, m));
                }
                Ok(None) => break,
                Err(()) => {
                    ctx.log(Layer::App, format!("BGP {peer}: 不正なメッセージ → NOTIFICATION"));
                    out.push(AppAction::Write(BgpMessage::Notification { code: 1, subcode: 1 }.encode()));
                    out.push(AppAction::Close);
                    rx.clear();
                    break;
                }
            }
        }
        out
    }

    fn bgp_on_msg(&mut self, ctx: &mut Ctx, key: ConnKey, peer: Ipv4Addr, m: BgpMessage) -> Vec<AppAction> {
        let now = ctx.now;
        let Some(st) = self.rt.bgp.peers.get(&peer).map(|p| p.state) else { return vec![AppAction::Close] };
        if self.rt.bgp.peers[&peer].key != Some(key) {
            return vec![AppAction::Close];
        }
        self.rt.bgp.peers.get_mut(&peer).unwrap().msgs_in += 1;
        let ebgp = self.bgp_is_ebgp(peer);
        match m {
            BgpMessage::Open { asn, hold, id, .. } => {
                let want = self.bgp_nbr(peer).map(|n| n.remote_as).unwrap_or(0);
                if st != BgpState::OpenSent {
                    return self.bgp_fail(ctx, peer, 5, 0, "想定外のOPEN");
                }
                if asn as u32 != want {
                    ctx.log(Layer::App, format!("BGP {peer}: OPEN の AS{asn} が設定 (remote-as {want}) と違う"));
                    return self.bgp_fail(ctx, peer, 2, 2, "AS番号不一致");
                }
                if hold != 0 && hold < 3 {
                    return self.bgp_fail(ctx, peer, 2, 6, "ホールドタイム不正");
                }
                let neg = self.bgp.hold.min(hold);
                let p = self.rt.bgp.peers.get_mut(&peer).unwrap();
                p.remote_id = Some(id);
                p.hold = neg;
                p.hold_deadline = if neg == 0 { 0 } else { now + neg as SimTime * SEC };
                p.next_keepalive = now + (neg as SimTime * SEC / 3).max(SEC);
                p.msgs_out += 1;
                ctx.log(
                    Layer::App,
                    format!(
                        "BGP {peer}: OPEN受信 AS{asn} ID {id} ({}) → ホールドタイム {neg}s で合意、KEEPALIVE を返す",
                        if ebgp { "eBGP: 別AS" } else { "iBGP: 同じAS" }
                    ),
                );
                self.bgp_set_state(ctx, peer, BgpState::OpenConfirm, "");
                vec![AppAction::Write(BgpMessage::Keepalive.encode())]
            }
            BgpMessage::Keepalive => {
                let p = self.rt.bgp.peers.get_mut(&peer).unwrap();
                if p.hold > 0 {
                    p.hold_deadline = now + p.hold as SimTime * SEC;
                }
                match st {
                    BgpState::OpenConfirm => {
                        self.bgp_set_state(ctx, peer, BgpState::Established, "(経路交換を開始)");
                        self.rt.bgp.dirty = true;
                    }
                    BgpState::Established => {}
                    _ => return self.bgp_fail(ctx, peer, 5, 0, "想定外のKEEPALIVE"),
                }
                vec![]
            }
            BgpMessage::Update { withdrawn, attrs, nlri } => {
                if st != BgpState::Established {
                    return self.bgp_fail(ctx, peer, 5, 0, "想定外のUPDATE");
                }
                let my_as = self.bgp.asn;
                let lp_in = self.bgp_nbr(peer).and_then(|n| n.local_pref);
                let p = self.rt.bgp.peers.get_mut(&peer).unwrap();
                if p.hold > 0 {
                    p.hold_deadline = now + p.hold as SimTime * SEC;
                }
                let mut notes = Vec::new();
                for w in &withdrawn {
                    if p.rib_in.remove(&key_of(w)).is_some() {
                        notes.push(format!("-{w}"));
                    }
                }
                if let Some(mut a) = attrs {
                    if a.as_path.contains(&my_as) {
                        notes.push(format!(
                            "{} はAS_PATH [{}] に自AS {my_as} を含む → ループ防止のため破棄",
                            nlri.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(","),
                            a.path_str()
                        ));
                    } else {
                        if ebgp {
                            a.local_pref = None; // LOCAL_PREF is not carried over eBGP
                        }
                        if let Some(lp) = lp_in {
                            a.local_pref = Some(lp);
                        }
                        for c in &nlri {
                            p.rib_in.insert(key_of(c), (c.net(), a.clone()));
                            notes.push(format!("+{c} [{}] nh {}", a.path_str(), a.next_hop));
                        }
                    }
                }
                if notes.is_empty() {
                    notes.push("(このピアから学習していない経路の取り消し: 変化なし)".into());
                }
                ctx.log(Layer::App, format!("BGP {peer}: UPDATE受信 {}", notes.join(", ")));
                self.rt.bgp.dirty = true;
                vec![]
            }
            BgpMessage::Notification { code, subcode } => {
                ctx.log(Layer::App, format!("BGP {peer}: NOTIFICATION受信 {}", notification_text(code, subcode)));
                let p = self.rt.bgp.peers.get_mut(&peer).unwrap();
                p.key = None;
                p.last_error = Some(notification_text(code, subcode));
                p.retry_at = now + self.bgp.connect_retry.max(1) as SimTime * SEC;
                self.bgp_set_state(ctx, peer, BgpState::Idle, "(NOTIFICATION受信)");
                vec![AppAction::Close]
            }
        }
    }

    fn bgp_fail(&mut self, ctx: &mut Ctx, peer: Ipv4Addr, code: u8, sub: u8, why: &str) -> Vec<AppAction> {
        ctx.log(Layer::App, format!("BGP {peer}: {why} → NOTIFICATION {} を送って切断", notification_text(code, sub)));
        let p = self.rt.bgp.peers.get_mut(&peer).unwrap();
        p.key = None;
        p.last_error = Some(notification_text(code, sub));
        p.retry_at = ctx.now + self.bgp.connect_retry.max(1) as SimTime * SEC;
        self.bgp_set_state(ctx, peer, BgpState::Idle, &format!("({why})"));
        vec![AppAction::Write(BgpMessage::Notification { code, subcode: sub }.encode()), AppAction::Close]
    }

    /// The TCP connection went away.
    pub(crate) fn bgp_conn_down(&mut self, ctx: &mut Ctx, key: ConnKey, peer: Ipv4Addr) {
        let Some(p) = self.rt.bgp.peers.get_mut(&peer) else { return };
        if p.key != Some(key) {
            return;
        }
        p.key = None;
        p.retry_at = ctx.now + self.bgp.connect_retry.max(1) as SimTime * SEC;
        let st = if p.state == BgpState::Connect { BgpState::Active } else { BgpState::Idle };
        self.bgp_set_state(ctx, peer, st, "(TCP接続が切れた)");
    }

    // ------------------------------------------------------------------
    // decision process
    // ------------------------------------------------------------------

    fn bgp_local_paths(&self) -> Vec<BgpPath> {
        let id = self.bgp_router_id();
        let mut v: Vec<BgpPath> = Vec::new();
        let add = |dest: Ipv4Cidr, origin: u8, v: &mut Vec<BgpPath>| {
            if v.iter().any(|p| p.dest == dest) {
                return;
            }
            v.push(BgpPath {
                dest,
                attrs: PathAttrs { origin, as_path: vec![], next_hop: Ipv4Addr::UNSPECIFIED, med: Some(0), local_pref: Some(100) },
                from: None,
                ebgp: false,
                peer_id: id,
                best: false,
                reason: String::new(),
            });
        };
        let table: Vec<Ipv4Cidr> = self.rib().into_iter().filter(|(r, _)| r.code != "B").map(|(r, _)| r.dest).collect();
        for n in &self.bgp.networks {
            if table.contains(&n.net()) {
                add(n.net(), ORIGIN_IGP, &mut v);
            }
        }
        if self.bgp.redistribute_connected {
            for f in self.ifaces.iter().filter(|f| f.enabled) {
                if let Some(a) = f.addr {
                    add(a.net(), ORIGIN_INCOMPLETE, &mut v);
                }
            }
        }
        if self.bgp.redistribute_static {
            for r in &self.routes {
                add(r.dest.net(), ORIGIN_INCOMPLETE, &mut v);
            }
        }
        v
    }

    /// Compare two paths: Less = `a` is better. Returns the deciding rule.
    fn bgp_compare(&self, a: &BgpPath, b: &BgpPath) -> (std::cmp::Ordering, &'static str) {
        use std::cmp::Ordering::*;
        let lp = |p: &BgpPath| p.attrs.local_pref.unwrap_or(100);
        let igp = |p: &BgpPath| -> u32 {
            if p.from.is_none() {
                return 0;
            }
            self.rib_candidates()
                .into_iter()
                .filter(|r| !r.recursive && r.dest.contains(p.attrs.next_hop))
                .max_by_key(|r| (r.dest.prefix, std::cmp::Reverse(r.ad)))
                .map(|r| r.metric)
                .unwrap_or(u32::MAX)
        };
        let steps: [(&'static str, std::cmp::Ordering); 8] = [
            ("自ルータで生成した経路を優先", (a.from.is_some()).cmp(&b.from.is_some())),
            ("LOCAL_PREF が大きい", lp(b).cmp(&lp(a))),
            ("AS_PATH が短い", a.attrs.as_path.len().cmp(&b.attrs.as_path.len())),
            ("ORIGIN が優先 (IGP < EGP < INCOMPLETE)", a.attrs.origin.cmp(&b.attrs.origin)),
            (
                "MED が小さい (同じ隣接ASから)",
                if a.attrs.as_path.first() == b.attrs.as_path.first() {
                    a.attrs.med.unwrap_or(0).cmp(&b.attrs.med.unwrap_or(0))
                } else {
                    Equal
                },
            ),
            ("eBGP を iBGP より優先", b.ebgp.cmp(&a.ebgp)),
            ("ネクストホップまでのIGPメトリックが小さい", igp(a).cmp(&igp(b))),
            ("ルータIDが小さい", u32::from(a.peer_id).cmp(&u32::from(b.peer_id))),
        ];
        for (why, o) in steps {
            if o != Equal {
                return (o, why);
            }
        }
        let pa = a.from.map(u32::from).unwrap_or(0);
        let pb = b.from.map(u32::from).unwrap_or(0);
        (pa.cmp(&pb), "ネイバーアドレスが小さい")
    }

    fn bgp_decide(&mut self, ctx: &mut Ctx) {
        let mut all: BTreeMap<(u32, u8), Vec<BgpPath>> = BTreeMap::new();
        for p in self.bgp_local_paths() {
            all.entry(key_of(&p.dest)).or_default().push(p);
        }
        for (addr, peer) in &self.rt.bgp.peers {
            if peer.state != BgpState::Established {
                continue;
            }
            let ebgp = self.bgp_is_ebgp(*addr);
            for (k, (dest, a)) in &peer.rib_in {
                all.entry(*k).or_default().push(BgpPath {
                    dest: *dest,
                    attrs: a.clone(),
                    from: Some(*addr),
                    ebgp,
                    peer_id: peer.remote_id.unwrap_or(*addr),
                    best: false,
                    reason: String::new(),
                });
            }
        }
        let mut changes = Vec::new();
        for (k, paths) in all.iter_mut() {
            // unreachable next hops cannot be used
            let usable: Vec<usize> = (0..paths.len())
                .filter(|&i| {
                    let p = &paths[i];
                    p.from.is_none() || self.bgp_nh_reachable(p.attrs.next_hop)
                })
                .collect();
            for i in 0..paths.len() {
                if !usable.contains(&i) {
                    paths[i].reason = "ネクストホップに到達できない".into();
                }
            }
            let mut best: Option<usize> = None;
            for &i in &usable {
                best = match best {
                    None => Some(i),
                    Some(b) => {
                        if self.bgp_compare(&paths[i], &paths[b]).0 == std::cmp::Ordering::Less {
                            Some(i)
                        } else {
                            Some(b)
                        }
                    }
                };
            }
            if let Some(b) = best {
                for &i in &usable {
                    if i != b {
                        let why = self.bgp_compare(&paths[b], &paths[i]).1;
                        paths[i].reason = format!("最適経路に負け: {why}");
                    }
                }
                paths[b].best = true;
                paths[b].reason = if usable.len() > 1 {
                    let other = usable.iter().find(|&&i| i != b).copied().unwrap();
                    format!("最適 ({})", self.bgp_compare(&paths[b], &paths[other]).1)
                } else {
                    "最適 (唯一の経路)".into()
                };
            }
            let old_best = self.rt.bgp.loc_rib.get(k).and_then(|v| v.iter().find(|p| p.best)).map(|p| (p.from, p.attrs.clone()));
            let new_best = best.map(|b| (paths[b].from, paths[b].attrs.clone()));
            if old_best != new_best {
                if let Some(b) = best {
                    let p = &paths[b];
                    changes.push(format!(
                        "{} → {} [{}]",
                        p.dest,
                        p.from.map(|f| format!("via {f}")).unwrap_or("自身で生成".into()),
                        p.attrs.path_str()
                    ));
                } else {
                    changes.push(format!("{} 到達不能", Ipv4Cidr::new(Ipv4Addr::from(k.0), k.1)));
                }
            }
        }
        for k in self.rt.bgp.loc_rib.keys() {
            if !all.contains_key(k) {
                changes.push(format!("{} 削除", Ipv4Cidr::new(Ipv4Addr::from(k.0), k.1)));
            }
        }
        if !changes.is_empty() {
            ctx.log(Layer::App, format!("BGP 最適経路選択: {}", changes.join(", ")));
        }
        self.rt.bgp.loc_rib = all;
    }

    fn bgp_nh_reachable(&self, nh: Ipv4Addr) -> bool {
        self.rib_candidates()
            .into_iter()
            .filter(|r| !r.recursive)
            .any(|r| r.dest.contains(nh) && (r.iface.is_some() || !r.next_hops.is_empty()))
    }

    fn bgp_advertise(&mut self, ctx: &mut Ctx) {
        let my_as = self.bgp.asn;
        let peers: Vec<Ipv4Addr> =
            self.rt.bgp.peers.iter().filter(|(_, p)| p.state == BgpState::Established).map(|(a, _)| *a).collect();
        for addr in peers {
            let Some(nbr) = self.bgp_nbr(addr).cloned() else { continue };
            let ebgp = nbr.remote_as != my_as;
            let local = match self.rt.bgp.peers[&addr].key.map(|k| k.0) {
                Some(IpAddr::V4(l)) => l,
                _ => continue,
            };
            let mut want: BTreeMap<(u32, u8), (Ipv4Cidr, PathAttrs)> = BTreeMap::new();
            for (k, paths) in &self.rt.bgp.loc_rib {
                let Some(b) = paths.iter().find(|p| p.best) else { continue };
                if b.from == Some(addr) {
                    continue; // never send a route back to where it came from
                }
                if !ebgp && b.from.is_some() && !b.ebgp {
                    continue; // iBGP split horizon: iBGP routes are not passed to iBGP peers
                }
                let mut a = b.attrs.clone();
                if ebgp {
                    let mut path = vec![my_as; 1 + nbr.prepend as usize];
                    path.extend_from_slice(&a.as_path);
                    a.as_path = path;
                    a.next_hop = local;
                    a.local_pref = None;
                    a.med = nbr.med_out;
                } else {
                    if b.from.is_none() || nbr.next_hop_self {
                        a.next_hop = local;
                    }
                    a.local_pref = Some(a.local_pref.unwrap_or(100));
                    if let Some(m) = nbr.med_out {
                        a.med = Some(m);
                    }
                }
                want.insert(*k, (b.dest, a));
            }
            let old = self.rt.bgp.peers[&addr].out.clone();
            let withdrawn: Vec<Ipv4Cidr> = old.iter().filter(|(k, _)| !want.contains_key(k)).map(|(_, (c, _))| *c).collect();
            // group new / changed prefixes by identical attributes
            let mut groups: Vec<(PathAttrs, Vec<Ipv4Cidr>)> = Vec::new();
            for (k, (c, a)) in &want {
                if old.get(k).map(|o| &o.1) == Some(a) {
                    continue;
                }
                match groups.iter_mut().find(|g| &g.0 == a) {
                    Some(g) => g.1.push(*c),
                    None => groups.push((a.clone(), vec![*c])),
                }
            }
            if withdrawn.is_empty() && groups.is_empty() {
                continue;
            }
            self.rt.bgp.peers.get_mut(&addr).unwrap().out = want;
            if !withdrawn.is_empty() {
                let m = BgpMessage::Update { withdrawn: withdrawn.clone(), attrs: None, nlri: vec![] };
                ctx.log(Layer::App, format!("BGP {addr}: UPDATE送信 (取り消し {})", withdrawn.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(",")));
                self.bgp_write(ctx, addr, &m);
            }
            for (a, nlri) in groups {
                ctx.log(
                    Layer::App,
                    format!(
                        "BGP {addr}: UPDATE送信 {} AS_PATH [{}] NEXT_HOP {}{}",
                        nlri.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(","),
                        a.path_str(),
                        a.next_hop,
                        a.local_pref.map(|l| format!(" LOCAL_PREF {l}")).unwrap_or_default()
                    ),
                );
                let m = BgpMessage::Update { withdrawn: vec![], attrs: Some(a), nlri };
                self.bgp_write(ctx, addr, &m);
            }
        }
    }

    // ------------------------------------------------------------------
    // show
    // ------------------------------------------------------------------

    pub fn show_bgp_summary(&self, now: SimTime) -> String {
        if !self.bgp.enabled {
            return "BGP 無効\n".into();
        }
        let mut s = format!("BGP ルータID {}, ローカルAS {}\n", self.bgp_router_id(), self.bgp.asn);
        s.push_str("ネイバー          AS      受信  送信  状態/受信経路数   確立から  種別\n");
        for n in &self.bgp.neighbors {
            let p = self.rt.bgp.peers.get(&n.addr);
            let st = match p {
                Some(p) if p.state == BgpState::Established => p.rib_in.len().to_string(),
                Some(p) => p.state.name().to_string(),
                None => if n.enabled { "Idle" } else { "Idle (Admin)" }.to_string(),
            };
            let up = p.filter(|p| p.state == BgpState::Established).map(|p| format!("{}s", now.saturating_sub(p.up_since) / SEC)).unwrap_or("-".into());
            let _ = writeln!(
                s,
                "{:<17} {:<7} {:<5} {:<5} {:<17} {:<9} {}",
                n.addr.to_string(),
                n.remote_as,
                p.map(|p| p.msgs_in).unwrap_or(0),
                p.map(|p| p.msgs_out).unwrap_or(0),
                st,
                up,
                if n.remote_as == self.bgp.asn { "iBGP" } else { "eBGP" }
            );
            if let Some(e) = p.and_then(|p| p.last_error.as_ref()) {
                let _ = writeln!(s, "    最後のエラー: {e}");
            }
        }
        s
    }

    pub fn show_bgp(&self) -> String {
        if !self.bgp.enabled {
            return "BGP 無効\n".into();
        }
        let mut s = format!(
            "BGP テーブル (ルータID {}, AS {})\n状態: * 有効, > 最適, i 内部(iBGP)   ORIGIN: i IGP, e EGP, ? 不完全\n   宛先                ネクストホップ    MED  LocPrf  AS_PATH\n",
            self.bgp_router_id(),
            self.bgp.asn
        );
        for paths in self.rt.bgp.loc_rib.values() {
            for p in paths {
                let valid = !p.reason.starts_with("ネクストホップ");
                let _ = writeln!(
                    s,
                    "{}{}{} {:<19} {:<17} {:<4} {:<7} {} {}   ← {}",
                    if valid { "*" } else { " " },
                    if p.best { ">" } else { " " },
                    if p.from.is_some() && !p.ebgp { "i" } else { " " },
                    p.dest.to_string(),
                    if p.from.is_none() { "0.0.0.0".to_string() } else { p.attrs.next_hop.to_string() },
                    p.attrs.med.map(|m| m.to_string()).unwrap_or_default(),
                    p.attrs.local_pref.map(|m| m.to_string()).unwrap_or_default(),
                    p.attrs.path_str(),
                    p.attrs.origin_code(),
                    p.reason
                );
            }
        }
        s
    }
}

/// Mask helper used by the GUI.
pub fn cidr_mask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(prefix_mask(prefix))
}
