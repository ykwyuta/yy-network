//! OSPFv2 (single area 0) — a compact link-state routing implementation.
//!
//! * Hello packets to 224.0.0.5 discover neighbours and check parameters
//!   (mask, hello/dead interval); the neighbour state machine runs
//!   Down → Init → 2-Way → ExStart → Exchange → Loading → Full.
//! * Database exchange is simplified: instead of DBD/LSR the routers send
//!   their whole LSDB in an LS Update when the adjacency comes up.
//! * Each router originates a Router-LSA (point-to-point links to its full
//!   neighbours + stub networks), LSAs are flooded with sequence numbers,
//!   and Dijkstra's SPF computes the routing table (two-way check).
//! * Interface carrier loss and the dead interval tear adjacencies down.
//!
//! Packets are encoded in the real OSPFv2 wire format (with checksums), so
//! the pcap export opens cleanly in Wireshark.

use crate::addr::{prefix_mask, Ipv4Cidr, MacAddr};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::{checksum, EtherPayload, IpPayload, Ipv4Packet};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::cmp::Reverse;
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const PROTO_OSPF: u8 = 89;
pub const ALL_SPF_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
pub const ALL_SPF_MAC: MacAddr = MacAddr([0x01, 0x00, 0x5e, 0x00, 0x00, 0x05]);
const INITIAL_SEQ: u32 = 0x8000_0001;

// ---------------------------------------------------------------------------
// Packets
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum OspfPacket {
    Hello(OspfHello),
    Update(OspfUpdate),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OspfHello {
    pub router_id: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub hello: u16,
    pub dead: u32,
    pub neighbors: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OspfUpdate {
    pub router_id: Ipv4Addr,
    pub lsas: Vec<RouterLsa>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RouterLsa {
    pub adv_router: Ipv4Addr,
    pub seq: u32,
    pub links: Vec<LsaLink>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LsaLink {
    /// Point-to-point connection to a neighbouring router.
    P2p { neighbor: Ipv4Addr, iface_ip: Ipv4Addr, metric: u16 },
    /// A network (prefix) attached to the router.
    Stub { network: Ipv4Addr, mask: Ipv4Addr, metric: u16 },
}

impl LsaLink {
    pub fn describe(&self) -> String {
        match self {
            LsaLink::P2p { neighbor, iface_ip, metric } => {
                format!("ルータ接続: 隣接 {neighbor} (自IF {iface_ip}) コスト {metric}")
            }
            LsaLink::Stub { network, mask, metric } => {
                let p = u32::from(*mask).count_ones();
                format!("スタブ網: {network}/{p} コスト {metric}")
            }
        }
    }
}

impl RouterLsa {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(24 + 12 * self.links.len());
        b.extend_from_slice(&1u16.to_be_bytes()); // age
        b.push(0x02); // options: E
        b.push(1); // Router-LSA
        b.extend_from_slice(&self.adv_router.octets()); // link state id
        b.extend_from_slice(&self.adv_router.octets());
        b.extend_from_slice(&self.seq.to_be_bytes());
        b.extend_from_slice(&[0, 0]); // checksum
        let len = 24 + 12 * self.links.len();
        b.extend_from_slice(&(len as u16).to_be_bytes());
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(&(self.links.len() as u16).to_be_bytes());
        for l in &self.links {
            let (id, data, t, m) = match l {
                LsaLink::P2p { neighbor, iface_ip, metric } => (*neighbor, *iface_ip, 1u8, *metric),
                LsaLink::Stub { network, mask, metric } => (*network, *mask, 3u8, *metric),
            };
            b.extend_from_slice(&id.octets());
            b.extend_from_slice(&data.octets());
            b.push(t);
            b.push(0);
            b.extend_from_slice(&m.to_be_bytes());
        }
        fletcher_lsa(&mut b);
        b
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

impl OspfPacket {
    pub fn router_id(&self) -> Ipv4Addr {
        match self {
            OspfPacket::Hello(h) => h.router_id,
            OspfPacket::Update(u) => u.router_id,
        }
    }

    pub fn summary(&self) -> String {
        match self {
            OspfPacket::Hello(h) => format!("OSPF Hello RID={} 隣接={}", h.router_id, h.neighbors.len()),
            OspfPacket::Update(u) => {
                let l: Vec<String> = u.lsas.iter().map(|l| format!("{}#{:x}", l.adv_router, l.seq)).collect();
                format!("OSPF LS Update RID={} LSA=[{}]", u.router_id, l.join(" "))
            }
        }
    }

    pub fn describe(&self) -> Vec<String> {
        let mut v = vec![format!("ルータID: {}", self.router_id()), "エリア: 0.0.0.0 (バックボーン)".into()];
        match self {
            OspfPacket::Hello(h) => {
                v.push("タイプ: 1 (Hello)".into());
                v.push(format!("ネットワークマスク: {}", h.mask));
                v.push(format!("Hello間隔: {} 秒 / Dead間隔: {} 秒", h.hello, h.dead));
                if h.neighbors.is_empty() {
                    v.push("認識済み隣接ルータ: なし".into());
                }
                for n in &h.neighbors {
                    v.push(format!("認識済み隣接ルータ: {n}"));
                }
            }
            OspfPacket::Update(u) => {
                v.push(format!("タイプ: 4 (LS Update) LSA数 {}", u.lsas.len()));
                for l in &u.lsas {
                    v.push(format!("Router-LSA 広告ルータ {} seq 0x{:08x}", l.adv_router, l.seq));
                    for k in &l.links {
                        v.push(format!("   {}", k.describe()));
                    }
                }
            }
        }
        v
    }

    pub fn encode(&self) -> Vec<u8> {
        let (t, body) = match self {
            OspfPacket::Hello(h) => {
                let mut b = Vec::new();
                b.extend_from_slice(&h.mask.octets());
                b.extend_from_slice(&h.hello.to_be_bytes());
                b.push(0x02);
                b.push(1); // priority
                b.extend_from_slice(&h.dead.to_be_bytes());
                b.extend_from_slice(&[0; 8]); // DR, BDR
                for n in &h.neighbors {
                    b.extend_from_slice(&n.octets());
                }
                (1u8, b)
            }
            OspfPacket::Update(u) => {
                let mut b = Vec::new();
                b.extend_from_slice(&(u.lsas.len() as u32).to_be_bytes());
                for l in &u.lsas {
                    b.extend_from_slice(&l.encode());
                }
                (4u8, b)
            }
        };
        let len = 24 + body.len();
        let mut h = Vec::with_capacity(len);
        h.push(2);
        h.push(t);
        h.extend_from_slice(&(len as u16).to_be_bytes());
        h.extend_from_slice(&self.router_id().octets());
        h.extend_from_slice(&[0; 4]); // area
        h.extend_from_slice(&[0, 0]); // checksum
        h.extend_from_slice(&[0, 0]); // autype
        // checksum over the packet excluding the 8-byte authentication field
        let mut ck = h.clone();
        ck.extend_from_slice(&body);
        let c = checksum(&ck, 0);
        h[12..14].copy_from_slice(&c.to_be_bytes());
        h.extend_from_slice(&[0; 8]);
        h.extend_from_slice(&body);
        h
    }
}

// ---------------------------------------------------------------------------
// Configuration & runtime
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OspfConfig {
    pub enabled: bool,
    pub router_id: Option<Ipv4Addr>,
    pub hello: u16,
    pub dead: u16,
    /// Advertise a default route (default-information originate).
    pub default_originate: bool,
}

impl Default for OspfConfig {
    fn default() -> Self {
        OspfConfig { enabled: false, router_id: None, hello: 10, dead: 40, default_originate: false }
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

#[derive(Clone, Debug)]
pub struct Neighbor {
    pub ip: Ipv4Addr,
    pub state: NbrState,
    pub last_hello: SimTime,
    got_db: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OspfRoute {
    pub dest: Ipv4Cidr,
    pub next_hop: Ipv4Addr,
    pub cost: u32,
    pub via_router: Ipv4Addr,
}

#[derive(Clone, Debug, Default)]
pub struct OspfRuntime {
    /// (interface index, neighbour router id)
    pub neighbors: BTreeMap<(usize, Ipv4Addr), Neighbor>,
    pub lsdb: BTreeMap<Ipv4Addr, (RouterLsa, SimTime)>,
    pub routes: Vec<OspfRoute>,
    pub router_id: Option<Ipv4Addr>,
    my_seq: u32,
    next_hello: SimTime,
    iface_up: Vec<bool>,
    active: bool,
}

fn mask_of(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(prefix_mask(prefix))
}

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
        let mut changed = false;
        if !self.rt.ospf.active || self.rt.ospf.router_id != Some(rid) {
            self.rt.ospf = OspfRuntime { active: true, router_id: Some(rid), ..Default::default() };
            ctx.log(Layer::L3, format!("OSPF: プロセス開始 ルータID {rid} (エリア 0)"));
            changed = true;
        }
        let n = self.ifaces.len();
        self.rt.ospf.iface_up.resize(n, false);
        let mut hello_now = Vec::new();
        for i in 0..n {
            let up = self.ospf_iface_up(ctx, i);
            let was = self.rt.ospf.iface_up[i];
            if was && !up {
                let gone: Vec<_> = self.rt.ospf.neighbors.keys().filter(|(f, _)| *f == i).copied().collect();
                for k in gone {
                    self.rt.ospf.neighbors.remove(&k);
                    ctx.log(
                        Layer::L3,
                        format!("OSPF: {} がダウン → 隣接 {} を削除 (FULL → DOWN)", self.ifaces[i].name, k.1),
                    );
                }
                changed = true;
            }
            if up && !was {
                hello_now.push(i);
                changed = true;
            }
            self.rt.ospf.iface_up[i] = up;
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
            self.rt.ospf.neighbors.remove(&k);
            ctx.log(Layer::L3, format!("OSPF: 隣接 {} から Dead間隔({}秒) Helloが届かない → DOWN", k.1, self.ospf.dead));
            changed = true;
        }
        if now >= self.rt.ospf.next_hello {
            self.rt.ospf.next_hello = now + self.ospf.hello.max(1) as SimTime * SEC;
            hello_now = (0..n).filter(|i| self.rt.ospf.iface_up[*i]).collect();
        }
        for i in hello_now {
            self.ospf_send_hello(ctx, i, rid);
        }
        if changed {
            self.ospf_originate(ctx);
        }
    }

    fn ospf_send(&mut self, ctx: &mut Ctx, i: usize, pkt: OspfPacket) {
        let Some(a) = self.ifaces[i].addr else { return };
        let mut p = Ipv4Packet::new(a.addr, ALL_SPF_ROUTERS, IpPayload::Ospf(pkt));
        p.ttl = 1;
        p.dscp = 48; // CS6, network control
        p.id = self.next_ip_id();
        self.emit(ctx, i, ALL_SPF_MAC, EtherPayload::Ipv4(p));
    }

    fn ospf_send_hello(&mut self, ctx: &mut Ctx, i: usize, rid: Ipv4Addr) {
        let Some(a) = self.ifaces[i].addr else { return };
        let neighbors = self
            .rt
            .ospf
            .neighbors
            .iter()
            .filter(|((f, _), nb)| *f == i && nb.state >= NbrState::Init)
            .map(|((_, r), _)| *r)
            .collect();
        let h = OspfHello { router_id: rid, mask: mask_of(a.prefix), hello: self.ospf.hello, dead: self.ospf.dead as u32, neighbors };
        self.ospf_send(ctx, i, OspfPacket::Hello(h));
    }

    pub(crate) fn ospf_input(&mut self, ctx: &mut Ctx, ifx: usize, src: Ipv4Addr, pkt: OspfPacket) {
        if !self.ospf.enabled || !self.ifaces[ifx].ospf {
            ctx.log(Layer::L3, format!("OSPFパケット受信: {} ではOSPFが無効 → 無視", self.ifaces[ifx].name));
            return;
        }
        let Some(rid) = self.rt.ospf.router_id else { return };
        let Some(my) = self.ifaces[ifx].addr else { return };
        let now = ctx.now;
        match pkt {
            OspfPacket::Hello(h) => {
                if h.router_id == rid {
                    return;
                }
                if h.mask != mask_of(my.prefix) || h.hello != self.ospf.hello || h.dead != self.ospf.dead as u32 {
                    ctx.log(
                        Layer::L3,
                        format!(
                            "OSPF: {} からのHelloのパラメータ不一致 (マスク {} / Hello {} / Dead {}、自分は {} / {} / {}) → 隣接を形成しない",
                            h.router_id, h.mask, h.hello, h.dead, mask_of(my.prefix), self.ospf.hello, self.ospf.dead
                        ),
                    );
                    return;
                }
                if !my.contains(src) {
                    ctx.log(Layer::L3, format!("OSPF: Hello送信元 {src} が {} のサブネット外 → 無視", my.net()));
                    return;
                }
                let key = (ifx, h.router_id);
                let ifname = self.ifaces[ifx].name.clone();
                let mut new = false;
                let nb = self.rt.ospf.neighbors.entry(key).or_insert_with(|| {
                    new = true;
                    Neighbor { ip: src, state: NbrState::Init, last_hello: now, got_db: false }
                });
                nb.last_hello = now;
                nb.ip = src;
                if new {
                    ctx.log(Layer::L3, format!("OSPF: {ifname} で新しい隣接ルータ {} ({src}) を検出 DOWN → INIT", h.router_id));
                }
                let sees_me = h.neighbors.contains(&rid);
                let state = nb.state;
                if sees_me && state == NbrState::Init {
                    nb.state = NbrState::Loading;
                    let got_db = nb.got_db;
                    ctx.log(
                        Layer::L3,
                        format!("OSPF: {} のHelloに自分のルータIDがある → INIT → 2WAY → EXSTART → EXCHANGE (LSDBを送信) → LOADING", h.router_id),
                    );
                    let lsas: Vec<RouterLsa> = self.rt.ospf.lsdb.values().map(|(l, _)| l.clone()).collect();
                    self.ospf_send(ctx, ifx, OspfPacket::Update(OspfUpdate { router_id: rid, lsas }));
                    if got_db {
                        self.ospf_full(ctx, key);
                    }
                } else if !sees_me && state >= NbrState::TwoWay {
                    nb.state = NbrState::Init;
                    nb.got_db = false;
                    ctx.log(Layer::L3, format!("OSPF: {} のHelloに自分が含まれない (1-Way) → INIT", h.router_id));
                    self.ospf_originate(ctx);
                }
                if new {
                    // triggered hello so the neighbour sees us without waiting
                    self.ospf_send_hello(ctx, ifx, rid);
                }
            }
            OspfPacket::Update(u) => {
                let key = (ifx, u.router_id);
                if !self.rt.ospf.neighbors.contains_key(&key) {
                    ctx.log(Layer::L3, format!("OSPF: 未知のルータ {} からのLS Update → 無視", u.router_id));
                    return;
                }
                let mut installed = Vec::new();
                for lsa in u.lsas {
                    if lsa.adv_router == rid {
                        if lsa.seq >= self.rt.ospf.my_seq {
                            // our own old LSA from a previous life: jump ahead
                            self.rt.ospf.my_seq = lsa.seq;
                            self.rt.ospf.lsdb.remove(&rid);
                            self.ospf_originate(ctx);
                        }
                        continue;
                    }
                    let newer = self.rt.ospf.lsdb.get(&lsa.adv_router).map(|(o, _)| lsa.seq > o.seq).unwrap_or(true);
                    if newer {
                        ctx.log(
                            Layer::L3,
                            format!(
                                "OSPF: Router-LSA {} seq 0x{:08x} を受信 (新しい) → LSDBに格納し他の隣接へフラッディング",
                                lsa.adv_router, lsa.seq
                            ),
                        );
                        self.rt.ospf.lsdb.insert(lsa.adv_router, (lsa.clone(), now));
                        installed.push(lsa);
                    }
                }
                if let Some(nb) = self.rt.ospf.neighbors.get_mut(&key) {
                    nb.got_db = true;
                    if nb.state == NbrState::Loading {
                        self.ospf_full(ctx, key);
                    }
                }
                if !installed.is_empty() {
                    self.ospf_flood(ctx, installed, Some(ifx));
                    self.ospf_spf(ctx);
                }
            }
        }
    }

    fn ospf_full(&mut self, ctx: &mut Ctx, key: (usize, Ipv4Addr)) {
        if let Some(nb) = self.rt.ospf.neighbors.get_mut(&key) {
            nb.state = NbrState::Full;
            ctx.log(Layer::L3, format!("OSPF: 隣接 {} と LSDB の同期完了 LOADING → FULL (隣接関係確立)", key.1));
        }
        self.ospf_originate(ctx);
    }

    fn ospf_flood(&mut self, ctx: &mut Ctx, lsas: Vec<RouterLsa>, except: Option<usize>) {
        let Some(rid) = self.rt.ospf.router_id else { return };
        let mut ifs: Vec<usize> = self
            .rt
            .ospf
            .neighbors
            .iter()
            .filter(|((f, _), nb)| Some(*f) != except && nb.state >= NbrState::Loading)
            .map(|((f, _), _)| *f)
            .collect();
        ifs.sort();
        ifs.dedup();
        for i in ifs {
            self.ospf_send(ctx, i, OspfPacket::Update(OspfUpdate { router_id: rid, lsas: lsas.clone() }));
        }
    }

    /// Build our Router-LSA; when it changed, flood it and rerun SPF.
    fn ospf_originate(&mut self, ctx: &mut Ctx) {
        let Some(rid) = self.rt.ospf.router_id else { return };
        let mut links = Vec::new();
        for (i, f) in self.ifaces.iter().enumerate() {
            if !self.rt.ospf.iface_up.get(i).copied().unwrap_or(false) {
                continue;
            }
            let Some(a) = f.addr else { continue };
            for ((fi, nrid), nb) in &self.rt.ospf.neighbors {
                if *fi == i && nb.state == NbrState::Full {
                    links.push(LsaLink::P2p { neighbor: *nrid, iface_ip: a.addr, metric: f.ospf_cost });
                }
            }
            links.push(LsaLink::Stub { network: a.network(), mask: a.mask(), metric: f.ospf_cost });
        }
        if self.ospf.default_originate {
            links.push(LsaLink::Stub { network: Ipv4Addr::UNSPECIFIED, mask: Ipv4Addr::UNSPECIFIED, metric: 1 });
        }
        if self.rt.ospf.lsdb.get(&rid).map(|(l, _)| l.links == links).unwrap_or(false) {
            return;
        }
        self.rt.ospf.my_seq = if self.rt.ospf.my_seq < INITIAL_SEQ { INITIAL_SEQ } else { self.rt.ospf.my_seq + 1 };
        let lsa = RouterLsa { adv_router: rid, seq: self.rt.ospf.my_seq, links };
        ctx.log(
            Layer::L3,
            format!("OSPF: 自分の Router-LSA を生成 seq 0x{:08x} (リンク {} 本) → フラッディング", lsa.seq, lsa.links.len()),
        );
        self.rt.ospf.lsdb.insert(rid, (lsa.clone(), ctx.now));
        self.ospf_flood(ctx, vec![lsa], None);
        self.ospf_spf(ctx);
    }

    /// Dijkstra over the LSDB.
    fn ospf_spf(&mut self, ctx: &mut Ctx) {
        let Some(me) = self.rt.ospf.router_id else { return };
        let lsdb = &self.rt.ospf.lsdb;
        let links_to = |u: Ipv4Addr, v: Ipv4Addr| -> bool {
            lsdb.get(&v)
                .map(|(l, _)| l.links.iter().any(|k| matches!(k, LsaLink::P2p { neighbor, .. } if *neighbor == u)))
                .unwrap_or(false)
        };
        // first-hop address for directly adjacent routers
        let mut adj_ip: HashMap<Ipv4Addr, Ipv4Addr> = HashMap::new();
        for ((_, r), nb) in &self.rt.ospf.neighbors {
            if nb.state == NbrState::Full {
                adj_ip.entry(*r).or_insert(nb.ip);
            }
        }
        let mut dist: HashMap<Ipv4Addr, (u32, Option<Ipv4Addr>)> = HashMap::new();
        let mut heap = BinaryHeap::new();
        dist.insert(me, (0, None));
        heap.push(Reverse((0u32, me)));
        while let Some(Reverse((d, u))) = heap.pop() {
            if dist.get(&u).map(|x| x.0 < d).unwrap_or(false) {
                continue;
            }
            let nh_u = dist[&u].1;
            let Some((lsa, _)) = lsdb.get(&u) else { continue };
            for k in &lsa.links {
                let LsaLink::P2p { neighbor: v, metric, .. } = k else { continue };
                if !links_to(u, *v) {
                    continue; // two-way check
                }
                let nd = d + *metric as u32;
                let nh = if u == me { adj_ip.get(v).copied() } else { nh_u };
                if nh.is_none() {
                    continue;
                }
                if dist.get(v).map(|x| nd < x.0).unwrap_or(true) {
                    dist.insert(*v, (nd, nh));
                    heap.push(Reverse((nd, *v)));
                }
            }
        }
        let connected: Vec<Ipv4Cidr> = self.ifaces.iter().filter_map(|f| f.addr.map(|a| a.net())).collect();
        let mut best: BTreeMap<(u32, u8), OspfRoute> = BTreeMap::new();
        for (r, (d, nh)) in &dist {
            if *r == me {
                continue;
            }
            let (Some(nh), Some((lsa, _))) = (nh, lsdb.get(r)) else { continue };
            for k in &lsa.links {
                let LsaLink::Stub { network, mask, metric } = k else { continue };
                let prefix = u32::from(*mask).count_ones() as u8;
                let dest = Ipv4Cidr::new(*network, prefix);
                if connected.contains(&dest) {
                    continue;
                }
                let cost = d + *metric as u32;
                let key = (u32::from(*network), prefix);
                if best.get(&key).map(|b| cost < b.cost).unwrap_or(true) {
                    best.insert(key, OspfRoute { dest, next_hop: *nh, cost, via_router: *r });
                }
            }
        }
        let routes: Vec<OspfRoute> = best.into_values().collect();
        if routes != self.rt.ospf.routes {
            let old = &self.rt.ospf.routes;
            let mut diff = Vec::new();
            for r in &routes {
                match old.iter().find(|o| o.dest == r.dest) {
                    None => diff.push(format!("+{} via {} (コスト {})", r.dest, r.next_hop, r.cost)),
                    Some(o) if o != r => diff.push(format!("~{} via {} (コスト {})", r.dest, r.next_hop, r.cost)),
                    _ => {}
                }
            }
            for o in old {
                if !routes.iter().any(|r| r.dest == o.dest) {
                    diff.push(format!("-{}", o.dest));
                }
            }
            ctx.log(
                Layer::L3,
                format!("OSPF: SPF(ダイクストラ)計算 → OSPFルート {} 本 [{}]", routes.len(), diff.join(", ")),
            );
            self.rt.ospf.routes = routes;
        }
    }

    pub fn show_ospf_neighbors(&self, now: SimTime) -> String {
        if !self.ospf.enabled {
            return "OSPF 無効\n".into();
        }
        let mut s = format!(
            "ルータID {}\n隣接ルータID     状態       Dead残り  アドレス         インターフェース\n",
            self.rt.ospf.router_id.map(|r| r.to_string()).unwrap_or("-".into())
        );
        for ((i, r), nb) in &self.rt.ospf.neighbors {
            let dead = (self.ospf.dead as SimTime * SEC).saturating_sub(now.saturating_sub(nb.last_hello)) / SEC;
            let _ = writeln!(
                s,
                "{:<16} {:<10} {:>6}s  {:<16} {}",
                r.to_string(),
                nb.state.name(),
                dead,
                nb.ip.to_string(),
                self.ifaces.get(*i).map(|f| f.name.as_str()).unwrap_or("?")
            );
        }
        s
    }

    pub fn show_ospf_database(&self) -> String {
        if !self.ospf.enabled {
            return "OSPF 無効\n".into();
        }
        let mut s = String::from("Router Link States (Area 0)\n");
        for (r, (l, _)) in &self.rt.ospf.lsdb {
            let _ = writeln!(s, "広告ルータ {r}  seq 0x{:08x}  リンク {}", l.seq, l.links.len());
            for k in &l.links {
                let _ = writeln!(s, "    {}", k.describe());
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lsa_checksum_verifies() {
        let l = RouterLsa {
            adv_router: Ipv4Addr::new(1, 1, 1, 1),
            seq: INITIAL_SEQ,
            links: vec![LsaLink::Stub { network: Ipv4Addr::new(10, 0, 0, 0), mask: Ipv4Addr::new(255, 0, 0, 0), metric: 10 }],
        };
        let b = l.encode();
        // Fletcher verification: sums over the checksummed range are 0 mod 255
        let (mut c0, mut c1) = (0u32, 0u32);
        for &x in &b[2..] {
            c0 = (c0 + x as u32) % 255;
            c1 = (c1 + c0) % 255;
        }
        assert_eq!((c0, c1), (0, 0));
    }
}
