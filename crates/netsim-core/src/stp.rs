//! IEEE 802.1D Spanning Tree Protocol.
//!
//! Implements root bridge election, root/designated/alternate port roles,
//! the Blocking → Listening → Learning → Forwarding state machine with the
//! standard timers, BPDU aging (max age), topology change notification via
//! the TC flag (MAC table flush) and automatic edge-port detection (ports
//! that never receive a BPDU forward immediately, like PortFast).

use crate::addr::MacAddr;
use crate::device::Ctx;
use crate::network::Layer;
use crate::packet::{EtherPayload, EthernetFrame};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::fmt;

/// 01:80:c2:00:00:00 — the STP multicast address.
pub const STP_MAC: MacAddr = MacAddr([0x01, 0x80, 0xc2, 0, 0, 0]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BridgeId {
    pub priority: u16,
    pub mac: MacAddr,
}

impl fmt::Display for BridgeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.priority, self.mac)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Bpdu {
    /// Topology change flag.
    pub tc: bool,
    pub root: BridgeId,
    pub root_cost: u32,
    pub bridge: BridgeId,
    pub port_id: u16,
    pub message_age: u16,
    pub max_age: u16,
    pub hello: u16,
    pub fwd_delay: u16,
}

impl Bpdu {
    /// Priority vector: lower is better.
    pub fn vector(&self) -> (BridgeId, u32, BridgeId, u16) {
        (self.root, self.root_cost, self.bridge, self.port_id)
    }

    pub fn summary(&self) -> String {
        format!(
            "STP Conf. Root={} Cost={} Bridge={} Port=0x{:04x}{}",
            self.root,
            self.root_cost,
            self.bridge,
            self.port_id,
            if self.tc { " [TC]" } else { "" }
        )
    }

    pub fn describe(&self) -> Vec<String> {
        vec![
            "プロトコル: IEEE 802.1D STP (Configuration BPDU)".into(),
            format!("フラグ: {}", if self.tc { "Topology Change" } else { "なし" }),
            format!("ルートブリッジID: {}", self.root),
            format!("ルートパスコスト: {}", self.root_cost),
            format!("送信ブリッジID: {}", self.bridge),
            format!("ポートID: 0x{:04x} (優先度 {} / 番号 {})", self.port_id, self.port_id >> 8, self.port_id & 0xff),
            format!("Message Age: {} 秒", self.message_age),
            format!("Max Age: {} 秒 / Hello: {} 秒 / Forward Delay: {} 秒", self.max_age, self.hello, self.fwd_delay),
        ]
    }

    /// The BPDU itself (after the LLC header).
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![0, 0, 0, 0]; // protocol id, version, type=config
        b.push(if self.tc { 0x01 } else { 0 });
        let bid = |b: &mut Vec<u8>, id: &BridgeId| {
            b.extend_from_slice(&id.priority.to_be_bytes());
            b.extend_from_slice(&id.mac.0);
        };
        bid(&mut b, &self.root);
        b.extend_from_slice(&self.root_cost.to_be_bytes());
        bid(&mut b, &self.bridge);
        b.extend_from_slice(&self.port_id.to_be_bytes());
        for t in [self.message_age, self.max_age, self.hello, self.fwd_delay] {
            b.extend_from_slice(&(t.saturating_mul(256)).to_be_bytes());
        }
        b
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PortRole {
    #[default]
    Disabled,
    Root,
    Designated,
    Alternate,
}

impl PortRole {
    pub fn name(&self) -> &'static str {
        match self {
            PortRole::Disabled => "Disabled",
            PortRole::Root => "Root",
            PortRole::Designated => "Designated",
            PortRole::Alternate => "Alternate",
        }
    }
    pub fn short(&self) -> &'static str {
        match self {
            PortRole::Disabled => "",
            PortRole::Root => "RP",
            PortRole::Designated => "DP",
            PortRole::Alternate => "ALT",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PortState {
    #[default]
    Disabled,
    Blocking,
    Listening,
    Learning,
    Forwarding,
}

impl PortState {
    pub fn name(&self) -> &'static str {
        match self {
            PortState::Disabled => "Disabled",
            PortState::Blocking => "Blocking",
            PortState::Listening => "Listening",
            PortState::Learning => "Learning",
            PortState::Forwarding => "Forwarding",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StpPortConfig {
    pub cost: u32,
    pub priority: u8,
}

impl Default for StpPortConfig {
    fn default() -> Self {
        StpPortConfig { cost: 19, priority: 128 }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StpConfig {
    pub enabled: bool,
    pub priority: u16,
    pub hello: u16,
    pub max_age: u16,
    pub fwd_delay: u16,
    pub ports: Vec<StpPortConfig>,
}

impl StpConfig {
    pub fn new(ports: usize) -> Self {
        StpConfig {
            enabled: true,
            priority: 32768,
            hello: 2,
            max_age: 20,
            fwd_delay: 15,
            ports: vec![StpPortConfig::default(); ports],
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct StpPort {
    pub role: PortRole,
    pub state: PortState,
    /// No BPDU has been seen on this port: treat it as an edge (host) port.
    pub edge: bool,
    /// Best BPDU received on this port and when.
    pub info: Option<(Bpdu, SimTime)>,
    pub timer: SimTime,
    pub up: bool,
}

#[derive(Clone, Debug, Default)]
pub struct StpRuntime {
    pub ports: Vec<StpPort>,
    pub root: Option<BridgeId>,
    pub root_cost: u32,
    pub root_port: Option<usize>,
    next_hello: SimTime,
    tc_until: SimTime,
    last_flush: SimTime,
    /// Send TC BPDUs on every active port at the next tick.
    tc_announce: bool,
}

/// Information the STP engine needs about the device's physical ports.
pub struct PortView<'a> {
    pub names: &'a [String],
    pub macs: &'a [MacAddr],
    pub up: &'a [bool],
}

/// Result of STP processing that the switch must act on.
#[derive(Default)]
pub struct StpEffects {
    pub flush_mac_table: bool,
}

pub struct Stp<'a> {
    pub cfg: &'a mut StpConfig,
    pub rt: &'a mut StpRuntime,
    pub bridge_mac: MacAddr,
}

impl Stp<'_> {
    pub fn my_id(&self) -> BridgeId {
        BridgeId { priority: self.cfg.priority, mac: self.bridge_mac }
    }

    fn port_id(&self, p: usize) -> u16 {
        let prio = self.cfg.ports.get(p).map(|c| c.priority).unwrap_or(128) as u16;
        (prio << 8) | ((p as u16 + 1) & 0xff)
    }

    fn cost(&self, p: usize) -> u32 {
        self.cfg.ports.get(p).map(|c| c.cost).unwrap_or(19).max(1)
    }

    fn ensure(&mut self, n: usize) {
        while self.cfg.ports.len() < n {
            self.cfg.ports.push(StpPortConfig::default());
        }
        while self.rt.ports.len() < n {
            self.rt.ports.push(StpPort::default());
        }
    }

    pub fn tick(&mut self, ctx: &mut Ctx, pv: &PortView) -> StpEffects {
        let n = pv.up.len();
        self.ensure(n);
        let now = ctx.now;
        let mut fx = StpEffects::default();
        if !self.cfg.enabled {
            for (p, sp) in self.rt.ports.iter_mut().enumerate() {
                sp.up = pv.up[p];
                sp.role = if sp.up { PortRole::Designated } else { PortRole::Disabled };
                sp.state = if sp.up { PortState::Forwarding } else { PortState::Disabled };
                sp.info = None;
            }
            self.rt.root = None;
            self.rt.root_port = None;
            return fx;
        }
        let mut changed = self.rt.root.is_none();
        let mut tc = false;
        let mut send_now = Vec::new();
        let max_age = self.cfg.max_age as SimTime * SEC;
        for p in 0..n {
            let up = pv.up[p];
            let sp = &mut self.rt.ports[p];
            if !up && sp.up {
                if !sp.edge && sp.state == PortState::Forwarding {
                    tc = true;
                }
                sp.up = false;
                sp.role = PortRole::Disabled;
                sp.state = PortState::Disabled;
                sp.info = None;
                sp.edge = false;
                changed = true;
                ctx.log(Layer::L2, format!("STP: {} リンクダウン → Disabled", pv.names[p]));
            } else if up && !sp.up {
                sp.up = true;
                sp.edge = true;
                sp.info = None;
                sp.role = PortRole::Designated;
                sp.state = PortState::Forwarding;
                changed = true;
                send_now.push(p);
                ctx.log(
                    Layer::L2,
                    format!("STP: {} リンクアップ → BPDUを送信 (BPDUを受信しなければエッジポートとして即時Forwarding)", pv.names[p]),
                );
            }
            if let Some((_, at)) = &sp.info {
                if now.saturating_sub(*at) >= max_age {
                    sp.info = None;
                    changed = true;
                    ctx.log(Layer::L2, format!("STP: {} でBPDUが Max Age ({}秒) 途絶 → 情報を破棄して再計算", pv.names[p], self.cfg.max_age));
                }
            }
        }
        // state machine timers
        let fwd = self.cfg.fwd_delay as SimTime * SEC;
        for p in 0..n {
            let sp = &mut self.rt.ports[p];
            if now < sp.timer {
                continue;
            }
            match sp.state {
                PortState::Listening => {
                    sp.state = PortState::Learning;
                    sp.timer = now + fwd;
                    ctx.log(Layer::L2, format!("STP: {} Listening → Learning (MAC学習を開始, まだ転送しない)", pv.names[p]));
                }
                PortState::Learning => {
                    sp.state = PortState::Forwarding;
                    ctx.log(Layer::L2, format!("STP: {} Learning → Forwarding (転送開始)", pv.names[p]));
                    if !sp.edge {
                        tc = true;
                    }
                }
                _ => {}
            }
        }
        if tc {
            self.topology_change(ctx, &mut fx, "ポートの転送状態が変化");
        }
        if changed {
            self.recompute(ctx, pv, &mut fx);
        }
        if std::mem::take(&mut self.rt.tc_announce) {
            // like a TCN toward the root plus TC on designated ports
            for p in 0..n {
                let sp = &self.rt.ports[p];
                if sp.up && !sp.edge && matches!(sp.role, PortRole::Root | PortRole::Designated) && !send_now.contains(&p) {
                    send_now.push(p);
                }
            }
        }
        if now >= self.rt.next_hello {
            self.rt.next_hello = now + self.cfg.hello.max(1) as SimTime * SEC;
            for p in 0..n {
                let sp = &self.rt.ports[p];
                if sp.up && sp.role == PortRole::Designated && !send_now.contains(&p) {
                    send_now.push(p);
                }
            }
        }
        for p in send_now {
            self.send_bpdu(ctx, pv, p);
        }
        fx
    }

    fn topology_change(&mut self, ctx: &mut Ctx, fx: &mut StpEffects, why: &str) {
        let now = ctx.now;
        self.rt.tc_announce = true;
        self.rt.tc_until = now + (self.cfg.max_age + self.cfg.fwd_delay) as SimTime * SEC;
        if now.saturating_sub(self.rt.last_flush) >= SEC || self.rt.last_flush == 0 {
            self.rt.last_flush = now.max(1);
            fx.flush_mac_table = true;
            ctx.log(Layer::L2, format!("STP: トポロジ変更 ({why}) → MACアドレステーブルをフラッシュし、TCフラグ付きBPDUで通知"));
        }
    }

    fn make_bpdu(&self, ctx: &Ctx, p: usize) -> Bpdu {
        let me = self.my_id();
        Bpdu {
            tc: ctx.now < self.rt.tc_until,
            root: self.rt.root.unwrap_or(me),
            root_cost: self.rt.root_cost,
            bridge: me,
            port_id: self.port_id(p),
            message_age: if self.rt.root_port.is_some() { 1 } else { 0 },
            max_age: self.cfg.max_age,
            hello: self.cfg.hello,
            fwd_delay: self.cfg.fwd_delay,
        }
    }

    fn send_bpdu(&self, ctx: &mut Ctx, pv: &PortView, p: usize) {
        let b = self.make_bpdu(ctx, p);
        ctx.out.push((p, EthernetFrame { dst: STP_MAC, src: pv.macs[p], vlan: None, payload: EtherPayload::Bpdu(b) }));
    }

    /// A BPDU arrived on port `p`.
    pub fn receive(&mut self, ctx: &mut Ctx, pv: &PortView, p: usize, b: Bpdu) -> StpEffects {
        self.ensure(pv.up.len());
        let mut fx = StpEffects::default();
        if !self.cfg.enabled {
            return fx;
        }
        let now = ctx.now;
        {
            let sp = &mut self.rt.ports[p];
            if sp.edge {
                sp.edge = false;
                ctx.log(Layer::L2, format!("STP: {} でBPDUを受信 → スイッチ間リンクと判断しエッジポートを解除", pv.names[p]));
                // a former edge port that keeps a forwarding role must go
                // through Listening/Learning again
                if sp.state == PortState::Forwarding {
                    sp.state = PortState::Blocking;
                }
            }
            let me = BridgeId { priority: self.cfg.priority, mac: self.bridge_mac };
            let prio = self.cfg.ports.get(p).map(|c| c.priority).unwrap_or(128) as u16;
            let my_vec = (self.rt.root.unwrap_or(me), self.rt.root_cost, me, (prio << 8) | ((p as u16 + 1) & 0xff));
            let inferior = sp.role == PortRole::Designated && b.vector() > my_vec;
            let replace = match &sp.info {
                _ if inferior => {
                    // we stay designated on this segment: do not keep worse info
                    sp.info = None;
                    false
                }
                None => true,
                Some((old, _)) => {
                    b.vector() <= old.vector() || (old.bridge == b.bridge && old.port_id == b.port_id)
                }
            };
            if replace {
                sp.info = Some((b.clone(), now));
            }
        }
        if b.tc && now >= self.rt.tc_until {
            // a new topology change: flush and pass it on once
            self.rt.last_flush = now.max(1);
            fx.flush_mac_table = true;
            self.rt.tc_announce = true;
            self.rt.tc_until = now + (self.cfg.max_age + self.cfg.fwd_delay) as SimTime * SEC;
            ctx.log(Layer::L2, format!("STP: TCフラグ付きBPDUを受信 ({}) → MACアドレステーブルをフラッシュし、他のポートへも通知", pv.names[p]));
        }
        else if b.tc && now.saturating_sub(self.rt.last_flush) >= self.cfg.fwd_delay as SimTime * SEC {
            // during a topology change entries age out after Forward Delay
            self.rt.last_flush = now.max(1);
            fx.flush_mac_table = true;
            ctx.log(Layer::L2, format!("STP: トポロジ変更中 (TCフラグ継続, {}) → MACアドレステーブルを再フラッシュ", pv.names[p]));
        }
        self.recompute(ctx, pv, &mut fx);
        // relay the root's information immediately on designated ports
        if Some(p) == self.rt.root_port {
            for q in 0..pv.up.len() {
                let sq = &self.rt.ports[q];
                if q != p && sq.up && sq.role == PortRole::Designated && !sq.edge {
                    self.send_bpdu(ctx, pv, q);
                }
            }
        }
        fx
    }

    fn recompute(&mut self, ctx: &mut Ctx, pv: &PortView, fx: &mut StpEffects) {
        let me = self.my_id();
        let n = pv.up.len();
        // 1. root bridge and root port
        type Cand = ((BridgeId, u32, BridgeId, u16, u16), usize);
        let mut best: Option<Cand> = None;
        for p in 0..n {
            let sp = &self.rt.ports[p];
            if !sp.up {
                continue;
            }
            if let Some((b, _)) = &sp.info {
                if b.root >= me || b.bridge == me {
                    continue;
                }
                let v = (b.root, b.root_cost + self.cost(p), b.bridge, b.port_id, self.port_id(p));
                if best.as_ref().map(|(bv, _)| v < *bv).unwrap_or(true) {
                    best = Some((v, p));
                }
            }
        }
        let (root, root_cost, root_port) = match best {
            Some((v, p)) => (v.0, v.1, Some(p)),
            None => (me, 0, None),
        };
        if self.rt.root != Some(root) {
            if root == me {
                ctx.log(Layer::L2, format!("STP: 自分 ({me}) がルートブリッジ (より小さいブリッジIDが見つからない)"));
            } else {
                ctx.log(Layer::L2, format!("STP: ルートブリッジ = {root} (自分 {me} より小さいブリッジID)"));
            }
        }
        let old_root_port = self.rt.root_port;
        if old_root_port != root_port {
            if let Some(rp) = root_port {
                ctx.log(
                    Layer::L2,
                    format!("STP: ルートポート = {} (ルートまでのコスト {root_cost} が最小)", pv.names[rp]),
                );
            }
            if old_root_port.is_some() {
                self.topology_change(ctx, fx, "ルートポートが変化");
            }
        }
        self.rt.root = Some(root);
        self.rt.root_cost = root_cost;
        self.rt.root_port = root_port;

        // 2. roles
        let fwd = self.cfg.fwd_delay as SimTime * SEC;
        let mut tc = false;
        for p in 0..n {
            let my_vec = (root, root_cost, me, self.port_id(p));
            let pid = self.port_id(p);
            let sp = &mut self.rt.ports[p];
            if !sp.up {
                continue;
            }
            let role = if Some(p) == root_port {
                PortRole::Root
            } else if sp.edge {
                PortRole::Designated
            } else {
                match &sp.info {
                    None => PortRole::Designated,
                    Some((b, _)) => {
                        if my_vec < b.vector() || (b.bridge == me && b.port_id == pid) {
                            PortRole::Designated
                        } else {
                            PortRole::Alternate
                        }
                    }
                }
            };
            let old_role = sp.role;
            let old_state = sp.state;
            sp.role = role;
            match role {
                PortRole::Root | PortRole::Designated => {
                    if sp.edge {
                        sp.state = PortState::Forwarding;
                    } else if matches!(sp.state, PortState::Blocking | PortState::Disabled) {
                        sp.state = PortState::Listening;
                        sp.timer = ctx.now + fwd;
                    }
                }
                PortRole::Alternate => sp.state = PortState::Blocking,
                PortRole::Disabled => sp.state = PortState::Disabled,
            }
            if old_role != role || old_state != sp.state {
                let why = match role {
                    PortRole::Root => "ルートへの最短経路".to_string(),
                    PortRole::Designated => "このセグメントで最良のBPDUを送る".to_string(),
                    PortRole::Alternate => "より良いBPDUを受信 → ループ防止のためブロック".to_string(),
                    PortRole::Disabled => String::new(),
                };
                ctx.log(
                    Layer::L2,
                    format!("STP: {} 役割 {} → {} / 状態 {} → {} ({why})", pv.names[p], old_role.name(), role.name(), old_state.name(), sp.state.name()),
                );
                if old_state == PortState::Forwarding && sp.state == PortState::Blocking {
                    tc = true;
                }
            }
        }
        if tc {
            self.topology_change(ctx, fx, "ポートがブロックされた");
        }
    }
}
