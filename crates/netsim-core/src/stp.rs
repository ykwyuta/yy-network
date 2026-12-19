//! Spanning tree protocols.
//!
//! * IEEE 802.1D STP: root bridge election, root/designated/alternate/backup
//!   port roles, Blocking → Listening → Learning → Forwarding with the
//!   standard timers, BPDU aging (Max Age), topology change (TC flag → MAC
//!   table flush).
//! * IEEE 802.1w RSTP: Discarding/Learning/Forwarding, RST BPDUs with role
//!   and state flags, proposal/agreement handshake with sync (sub-second
//!   convergence on point-to-point links), immediate alternate → root port
//!   fail-over, 3×Hello information aging, TC propagation, and automatic
//!   fallback to 802.1D on ports that receive legacy BPDUs.
//! * Per-VLAN spanning tree (PVST+ / Rapid-PVST+): one independent instance
//!   per VLAN with its own bridge priority (extended system id = VLAN),
//!   BPDUs sent to 01:00:0c:cc:cc:cd with the VLAN tag on trunks.
//!
//! Ports that never receive a BPDU are treated as edge ports (like
//! PortFast) and forward immediately.

use crate::addr::MacAddr;
use crate::device::Ctx;
use crate::network::Layer;
use crate::packet::{EtherPayload, EthernetFrame};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// 01:80:c2:00:00:00 — the IEEE STP multicast address.
pub const STP_MAC: MacAddr = MacAddr([0x01, 0x80, 0xc2, 0, 0, 0]);
/// 01:00:0c:cc:cc:cd — the PVST+ (SSTP) multicast address.
pub const PVST_MAC: MacAddr = MacAddr([0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd]);

pub const F_TC: u8 = 0x01;
pub const F_PROPOSAL: u8 = 0x02;
pub const F_LEARNING: u8 = 0x10;
pub const F_FORWARDING: u8 = 0x20;
pub const F_AGREEMENT: u8 = 0x40;
pub const F_TCA: u8 = 0x80;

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
    /// Protocol version: 0 = 802.1D configuration BPDU, 2 = RST BPDU.
    #[serde(default)]
    pub version: u8,
    /// Flag byte (TC, proposal, role, learning, forwarding, agreement, TCA).
    #[serde(default)]
    pub flags: u8,
    pub root: BridgeId,
    pub root_cost: u32,
    pub bridge: BridgeId,
    pub port_id: u16,
    pub message_age: u16,
    pub max_age: u16,
    pub hello: u16,
    pub fwd_delay: u16,
    /// PVST+: the VLAN this BPDU belongs to.
    #[serde(default)]
    pub vlan: Option<u16>,
}

impl Bpdu {
    pub fn tc(&self) -> bool {
        self.flags & F_TC != 0
    }
    pub fn proposal(&self) -> bool {
        self.version >= 2 && self.flags & F_PROPOSAL != 0
    }
    pub fn agreement(&self) -> bool {
        self.version >= 2 && self.flags & F_AGREEMENT != 0
    }

    fn role_name(&self) -> &'static str {
        match (self.flags >> 2) & 3 {
            1 => "Alternate/Backup",
            2 => "Root",
            3 => "Designated",
            _ => "Unknown",
        }
    }

    /// Priority vector: lower is better.
    pub fn vector(&self) -> (BridgeId, u32, BridgeId, u16) {
        (self.root, self.root_cost, self.bridge, self.port_id)
    }

    pub fn summary(&self) -> String {
        let kind = match (self.version, self.vlan) {
            (0, None) => "STP Conf.".to_string(),
            (_, None) => "RST BPDU".to_string(),
            (0, Some(v)) => format!("PVST+ VLAN{v}"),
            (_, Some(v)) => format!("Rapid-PVST+ VLAN{v}"),
        };
        let mut f = String::new();
        if self.version >= 2 {
            f.push_str(&format!(" {}", self.role_name()));
            if self.flags & F_PROPOSAL != 0 {
                f.push_str(" [Proposal]");
            }
            if self.flags & F_AGREEMENT != 0 {
                f.push_str(" [Agreement]");
            }
        }
        if self.tc() {
            f.push_str(" [TC]");
        }
        format!("{kind} Root={} Cost={} Bridge={} Port=0x{:04x}{f}", self.root, self.root_cost, self.bridge, self.port_id)
    }

    pub fn describe(&self) -> Vec<String> {
        let mut v = vec![match self.version {
            0 => "プロトコル: IEEE 802.1D STP (Configuration BPDU, バージョン 0)".to_string(),
            _ => "プロトコル: IEEE 802.1w RSTP (RST BPDU, バージョン 2, タイプ 0x02)".to_string(),
        }];
        if let Some(vl) = self.vlan {
            v.push(format!("PVST+: VLAN {vl} のインスタンス (宛先 01:00:0c:cc:cc:cd, SNAP)"));
        }
        let mut fl = Vec::new();
        if self.tc() {
            fl.push("Topology Change".to_string());
        }
        if self.version >= 2 {
            if self.flags & F_PROPOSAL != 0 {
                fl.push("Proposal".into());
            }
            fl.push(format!("ポート役割={}", self.role_name()));
            if self.flags & F_LEARNING != 0 {
                fl.push("Learning".into());
            }
            if self.flags & F_FORWARDING != 0 {
                fl.push("Forwarding".into());
            }
            if self.flags & F_AGREEMENT != 0 {
                fl.push("Agreement".into());
            }
        }
        if self.flags & F_TCA != 0 {
            fl.push("TC Ack".into());
        }
        v.push(format!("フラグ: 0x{:02x} {}", self.flags, if fl.is_empty() { "(なし)".into() } else { fl.join(", ") }));
        v.extend([
            format!("ルートブリッジID: {}", self.root),
            format!("ルートパスコスト: {}", self.root_cost),
            format!("送信ブリッジID: {}", self.bridge),
            format!("ポートID: 0x{:04x} (優先度 {} / 番号 {})", self.port_id, self.port_id >> 8, self.port_id & 0xff),
            format!("Message Age: {} 秒", self.message_age),
            format!("Max Age: {} 秒 / Hello: {} 秒 / Forward Delay: {} 秒", self.max_age, self.hello, self.fwd_delay),
        ]);
        v
    }

    /// The BPDU itself (after the LLC/SNAP header).
    pub fn encode(&self) -> Vec<u8> {
        let rst = self.version >= 2;
        let mut b = vec![0, 0, self.version, if rst { 0x02 } else { 0x00 }];
        b.push(if rst { self.flags } else { self.flags & (F_TC | F_TCA) });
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
        if rst {
            b.push(0); // version 1 length
        }
        if let Some(v) = self.vlan {
            // PVST+ originating VLAN TLV
            b.extend_from_slice(&[0, 0, 0, 2]);
            b.extend_from_slice(&v.to_be_bytes());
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
    Backup,
}

impl PortRole {
    pub fn name(&self) -> &'static str {
        match self {
            PortRole::Disabled => "Disabled",
            PortRole::Root => "Root",
            PortRole::Designated => "Designated",
            PortRole::Alternate => "Alternate",
            PortRole::Backup => "Backup",
        }
    }
    pub fn short(&self) -> &'static str {
        match self {
            PortRole::Disabled => "",
            PortRole::Root => "RP",
            PortRole::Designated => "DP",
            PortRole::Alternate => "ALT",
            PortRole::Backup => "BK",
        }
    }
    fn bits(&self) -> u8 {
        match self {
            PortRole::Alternate | PortRole::Backup => 1 << 2,
            PortRole::Root => 2 << 2,
            PortRole::Designated => 3 << 2,
            PortRole::Disabled => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PortState {
    #[default]
    Disabled,
    /// 802.1D
    Blocking,
    /// 802.1D
    Listening,
    /// 802.1w (replaces Disabled/Blocking/Listening)
    Discarding,
    Learning,
    Forwarding,
}

impl PortState {
    pub fn name(&self) -> &'static str {
        match self {
            PortState::Disabled => "Disabled",
            PortState::Blocking => "Blocking",
            PortState::Listening => "Listening",
            PortState::Discarding => "Discarding",
            PortState::Learning => "Learning",
            PortState::Forwarding => "Forwarding",
        }
    }
    /// Data frames are neither learned nor forwarded.
    pub fn drops(&self) -> bool {
        matches!(self, PortState::Disabled | PortState::Blocking | PortState::Listening | PortState::Discarding)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum StpMode {
    /// IEEE 802.1D
    #[default]
    Stp,
    /// IEEE 802.1w
    Rstp,
}

impl StpMode {
    pub fn name(&self) -> &'static str {
        match self {
            StpMode::Stp => "STP (IEEE 802.1D)",
            StpMode::Rstp => "RSTP (IEEE 802.1w)",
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
    #[serde(default)]
    pub mode: StpMode,
    /// One spanning tree per VLAN (PVST+ / Rapid-PVST+).
    #[serde(default)]
    pub per_vlan: bool,
    pub priority: u16,
    /// Per-VLAN bridge priority overrides (PVST).
    #[serde(default)]
    pub vlan_priority: Vec<(u16, u16)>,
    pub hello: u16,
    pub max_age: u16,
    pub fwd_delay: u16,
    pub ports: Vec<StpPortConfig>,
}

impl StpConfig {
    pub fn new(ports: usize) -> Self {
        StpConfig {
            enabled: true,
            mode: StpMode::Stp,
            per_vlan: false,
            priority: 32768,
            vlan_priority: Vec::new(),
            hello: 2,
            max_age: 20,
            fwd_delay: 15,
            ports: vec![StpPortConfig::default(); ports],
        }
    }

    /// Configured priority for an instance (0 = the common tree).
    pub fn priority_for(&self, vlan: u16) -> u16 {
        self.vlan_priority.iter().find(|(v, _)| *v == vlan).map(|(_, p)| *p).unwrap_or(self.priority)
    }

    /// Bridge ID of an instance: with PVST the VLAN is added as the
    /// extended system ID (e.g. 32768 + VLAN 10 = 32778).
    pub fn bridge_id(&self, mac: MacAddr, vlan: u16) -> BridgeId {
        let ext = if self.per_vlan { vlan } else { 0 };
        BridgeId { priority: self.priority_for(vlan).saturating_add(ext), mac }
    }

    pub fn name(&self) -> String {
        match (self.mode, self.per_vlan) {
            (StpMode::Stp, false) => "STP (IEEE 802.1D, 全VLAN共通)".into(),
            (StpMode::Rstp, false) => "RSTP (IEEE 802.1w, 全VLAN共通)".into(),
            (StpMode::Stp, true) => "PVST+ (VLANごとの 802.1D)".into(),
            (StpMode::Rstp, true) => "Rapid-PVST+ (VLANごとの 802.1w)".into(),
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
    /// RSTP port talking to an 802.1D bridge (timer-based transitions).
    pub legacy: bool,
}

/// One spanning tree instance (the common tree, or one VLAN with PVST).
#[derive(Clone, Debug, Default)]
pub struct StpInstance {
    /// VLAN of a PVST instance; 0 for the common spanning tree.
    pub vlan: u16,
    pub ports: Vec<StpPort>,
    pub root: Option<BridgeId>,
    pub root_cost: u32,
    pub root_port: Option<usize>,
    next_hello: SimTime,
    tc_until: SimTime,
    last_flush: SimTime,
    /// Send TC BPDUs on every active port at the next tick.
    tc_announce: bool,
    /// Ports that must send a BPDU as soon as possible.
    send: Vec<usize>,
}

impl StpInstance {
    pub fn new(vlan: u16) -> Self {
        StpInstance { vlan, ..Default::default() }
    }
    pub fn is_root(&self) -> bool {
        self.root.is_some() && self.root_port.is_none()
    }
    /// The bridge takes part in a tree with other bridges (some port
    /// receives BPDUs).
    pub fn has_peers(&self) -> bool {
        self.ports.iter().any(|p| p.up && !p.edge)
    }
}

#[derive(Clone, Debug, Default)]
pub struct StpRuntime {
    /// Instances by VLAN (0 = common spanning tree).
    pub instances: BTreeMap<u16, StpInstance>,
    /// VLANs seen in frames / BPDUs on trunks (PVST creates instances for them).
    pub known_vlans: std::collections::BTreeSet<u16>,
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
    /// Flush the MAC addresses of this instance.
    pub flush_mac_table: bool,
}

pub struct Stp<'a> {
    pub cfg: &'a StpConfig,
    pub inst: &'a mut StpInstance,
    pub bridge_mac: MacAddr,
    /// Ports that carry this instance's VLAN.
    pub members: &'a [bool],
    /// VLAN tag to use when sending this instance's BPDUs on each port.
    pub tags: &'a [Option<u16>],
}

impl Stp<'_> {
    pub fn my_id(&self) -> BridgeId {
        self.cfg.bridge_id(self.bridge_mac, self.inst.vlan)
    }

    fn tag(&self) -> String {
        if self.cfg.per_vlan {
            format!("STP[VLAN{}]", self.inst.vlan)
        } else if self.cfg.mode == StpMode::Rstp {
            "RSTP".into()
        } else {
            "STP".into()
        }
    }

    fn port_id(&self, p: usize) -> u16 {
        let prio = self.cfg.ports.get(p).map(|c| c.priority).unwrap_or(128) as u16;
        (prio << 8) | ((p as u16 + 1) & 0xff)
    }

    fn cost(&self, p: usize) -> u32 {
        self.cfg.ports.get(p).map(|c| c.cost).unwrap_or(19).max(1)
    }

    /// The port runs the rapid (802.1w) state machine.
    fn rapid(&self, p: usize) -> bool {
        self.cfg.mode == StpMode::Rstp && !self.inst.ports.get(p).map(|x| x.legacy).unwrap_or(false)
    }

    fn member_up(&self, pv: &PortView, p: usize) -> bool {
        pv.up.get(p).copied().unwrap_or(false) && self.members.get(p).copied().unwrap_or(false)
    }

    fn ensure(&mut self, n: usize) {
        while self.inst.ports.len() < n {
            self.inst.ports.push(StpPort::default());
        }
    }

    fn tc_window(&self) -> SimTime {
        match self.cfg.mode {
            StpMode::Rstp => 2 * self.cfg.hello.max(1) as SimTime * SEC,
            StpMode::Stp => (self.cfg.max_age + self.cfg.fwd_delay) as SimTime * SEC,
        }
    }

    pub fn tick(&mut self, ctx: &mut Ctx, pv: &PortView) -> StpEffects {
        let n = pv.up.len();
        self.ensure(n);
        let now = ctx.now;
        let mut fx = StpEffects::default();
        let tag = self.tag();
        if !self.cfg.enabled {
            for p in 0..n {
                let up = self.member_up(pv, p);
                let sp = &mut self.inst.ports[p];
                sp.up = up;
                sp.role = if up { PortRole::Designated } else { PortRole::Disabled };
                sp.state = if up { PortState::Forwarding } else { PortState::Disabled };
                sp.info = None;
            }
            self.inst.root = None;
            self.inst.root_port = None;
            return fx;
        }
        let mut changed = self.inst.root.is_none();
        let mut tc = false;
        let mut send_now = Vec::new();
        for p in 0..n {
            let up = self.member_up(pv, p);
            let rapid = self.rapid(p);
            let limit = if rapid { 3 * self.cfg.hello.max(1) } else { self.cfg.max_age } as SimTime * SEC;
            let link = pv.up.get(p).copied().unwrap_or(false);
            let sp = &mut self.inst.ports[p];
            if !up && sp.up {
                if !sp.edge && sp.state == PortState::Forwarding {
                    tc = true;
                }
                sp.up = false;
                sp.role = PortRole::Disabled;
                sp.state = PortState::Disabled;
                sp.info = None;
                sp.edge = false;
                sp.legacy = false;
                changed = true;
                let why = if link { "VLANがポートから外れた" } else { "リンクダウン" };
                ctx.log(Layer::L2, format!("{tag}: {} {why} → Disabled", pv.names[p]));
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
                    format!("{tag}: {} リンクアップ → BPDUを送信 (BPDUを受信しなければエッジポートとして即時Forwarding)", pv.names[p]),
                );
            }
            if let Some((_, at)) = &sp.info {
                if now.saturating_sub(*at) >= limit {
                    sp.info = None;
                    changed = true;
                    let what = if rapid {
                        format!("3×Hello ({}秒)", limit / SEC)
                    } else {
                        format!("Max Age ({}秒)", limit / SEC)
                    };
                    ctx.log(Layer::L2, format!("{tag}: {} でBPDUが {what} 途絶 → 情報を破棄して再計算", pv.names[p]));
                }
            }
        }
        // state machine timers
        let fwd = self.cfg.fwd_delay as SimTime * SEC;
        for p in 0..n {
            let sp = &mut self.inst.ports[p];
            if !sp.up || now < sp.timer {
                continue;
            }
            let active = matches!(sp.role, PortRole::Root | PortRole::Designated);
            match sp.state {
                PortState::Listening if active => {
                    sp.state = PortState::Learning;
                    sp.timer = now + fwd;
                    ctx.log(Layer::L2, format!("{tag}: {} Listening → Learning (MAC学習を開始, まだ転送しない)", pv.names[p]));
                }
                PortState::Discarding if active && !sp.edge => {
                    sp.state = PortState::Learning;
                    sp.timer = now + fwd;
                    ctx.log(
                        Layer::L2,
                        format!("{tag}: {} Agreement が返ってこない → Forward Delay 経過で Discarding → Learning (タイマーによる遷移)", pv.names[p]),
                    );
                }
                PortState::Learning if active => {
                    sp.state = PortState::Forwarding;
                    ctx.log(Layer::L2, format!("{tag}: {} Learning → Forwarding (転送開始)", pv.names[p]));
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
        if std::mem::take(&mut self.inst.tc_announce) {
            // like a TCN toward the root plus TC on designated ports
            for p in 0..n {
                let sp = &self.inst.ports[p];
                if sp.up && !sp.edge && matches!(sp.role, PortRole::Root | PortRole::Designated) && !send_now.contains(&p) {
                    send_now.push(p);
                }
            }
        }
        if now >= self.inst.next_hello {
            self.inst.next_hello = now + self.cfg.hello.max(1) as SimTime * SEC;
            for p in 0..n {
                let sp = &self.inst.ports[p];
                if sp.up && sp.role == PortRole::Designated && !send_now.contains(&p) {
                    send_now.push(p);
                }
            }
        }
        for p in std::mem::take(&mut self.inst.send) {
            if !send_now.contains(&p) {
                send_now.push(p);
            }
        }
        for p in send_now {
            self.send_bpdu(ctx, pv, p, false);
        }
        fx
    }

    fn topology_change(&mut self, ctx: &mut Ctx, fx: &mut StpEffects, why: &str) {
        let now = ctx.now;
        self.inst.tc_announce = true;
        self.inst.tc_until = now + self.tc_window();
        if now.saturating_sub(self.inst.last_flush) >= SEC || self.inst.last_flush == 0 {
            self.inst.last_flush = now.max(1);
            fx.flush_mac_table = true;
            ctx.log(
                Layer::L2,
                format!("{}: トポロジ変更 ({why}) → MACアドレステーブルをフラッシュし、TCフラグ付きBPDUで通知", self.tag()),
            );
        }
    }

    fn make_bpdu(&self, ctx: &Ctx, p: usize, agreement: bool) -> Bpdu {
        let me = self.my_id();
        let sp = &self.inst.ports[p];
        let rapid = self.rapid(p);
        let mut flags = if ctx.now < self.inst.tc_until { F_TC } else { 0 };
        if rapid {
            flags |= sp.role.bits();
            if sp.role == PortRole::Designated && sp.state != PortState::Forwarding && !sp.edge {
                flags |= F_PROPOSAL;
            }
            if matches!(sp.state, PortState::Learning | PortState::Forwarding) {
                flags |= F_LEARNING;
            }
            if sp.state == PortState::Forwarding {
                flags |= F_FORWARDING;
            }
            if agreement {
                flags |= F_AGREEMENT;
            }
        }
        Bpdu {
            version: if rapid { 2 } else { 0 },
            flags,
            root: self.inst.root.unwrap_or(me),
            root_cost: self.inst.root_cost,
            bridge: me,
            port_id: self.port_id(p),
            message_age: if self.inst.root_port.is_some() { 1 } else { 0 },
            max_age: self.cfg.max_age,
            hello: self.cfg.hello,
            fwd_delay: self.cfg.fwd_delay,
            vlan: self.cfg.per_vlan.then_some(self.inst.vlan),
        }
    }

    fn send_bpdu(&self, ctx: &mut Ctx, pv: &PortView, p: usize, agreement: bool) {
        if !self.member_up(pv, p) {
            return;
        }
        let b = self.make_bpdu(ctx, p, agreement);
        let dst = if self.cfg.per_vlan { PVST_MAC } else { STP_MAC };
        let vlan = self.tags.get(p).copied().flatten();
        ctx.out.push((p, EthernetFrame { dst, src: pv.macs[p], vlan, payload: EtherPayload::Bpdu(b) }));
    }

    /// A BPDU arrived on port `p`.
    pub fn receive(&mut self, ctx: &mut Ctx, pv: &PortView, p: usize, b: Bpdu) -> StpEffects {
        self.ensure(pv.up.len());
        let mut fx = StpEffects::default();
        if !self.cfg.enabled || !self.member_up(pv, p) || !self.inst.ports[p].up {
            return fx;
        }
        let now = ctx.now;
        let tag = self.tag();
        let me = self.my_id();
        let pid = self.port_id(p);
        let rstp_mode = self.cfg.mode == StpMode::Rstp;
        if rstp_mode && b.version < 2 && !self.inst.ports[p].legacy {
            self.inst.ports[p].legacy = true;
            ctx.log(
                Layer::L2,
                format!("{tag}: {} で 802.1D (旧STP) のBPDUを受信 → このポートはSTP互換モード (タイマーによる遷移) で動作", pv.names[p]),
            );
        }
        let rapid = self.rapid(p);
        let my_vec = (self.inst.root.unwrap_or(me), self.inst.root_cost, me, pid);
        let mut replaced = false;
        {
            let sp = &mut self.inst.ports[p];
            if sp.edge {
                sp.edge = false;
                ctx.log(Layer::L2, format!("{tag}: {} でBPDUを受信 → スイッチ間リンクと判断しエッジポートを解除", pv.names[p]));
                // a former edge port that keeps a forwarding role must
                // first be synchronised again
                if sp.state == PortState::Forwarding {
                    sp.state = if rapid { PortState::Discarding } else { PortState::Blocking };
                }
            }
        }
        // RSTP: the downstream bridge agreed to our proposal
        if rapid && b.agreement() {
            let sp = &mut self.inst.ports[p];
            if sp.role == PortRole::Designated && sp.state != PortState::Forwarding && b.root == my_vec.0 {
                let old = sp.state;
                sp.state = PortState::Forwarding;
                ctx.log(
                    Layer::L2,
                    format!(
                        "{tag}: {} で Agreement を受信 → 下流と合意できたので {} → Forwarding (タイマー待ちなし)",
                        pv.names[p],
                        old.name()
                    ),
                );
                self.topology_change(ctx, &mut fx, "ポートがForwardingに遷移");
            }
            self.drain(ctx, pv);
            return fx;
        }
        {
            let sp = &mut self.inst.ports[p];
            let inferior = sp.role == PortRole::Designated && b.vector() > my_vec;
            if inferior {
                // we stay designated on this segment: do not keep worse info
                // and answer at once with our better BPDU
                sp.info = None;
                if !self.inst.send.contains(&p) {
                    self.inst.send.push(p);
                }
            } else {
                let replace = match &sp.info {
                    None => true,
                    Some((old, _)) => b.vector() <= old.vector() || (old.bridge == b.bridge && old.port_id == b.port_id),
                };
                if replace {
                    sp.info = Some((b.clone(), now));
                    replaced = true;
                }
            }
        }
        if b.tc() && now >= self.inst.tc_until {
            // a new topology change: flush and pass it on once
            self.inst.last_flush = now.max(1);
            fx.flush_mac_table = true;
            self.inst.tc_announce = true;
            self.inst.tc_until = now + self.tc_window();
            ctx.log(Layer::L2, format!("{tag}: TCフラグ付きBPDUを受信 ({}) → MACアドレステーブルをフラッシュし、他のポートへも通知", pv.names[p]));
        } else if b.tc() && now.saturating_sub(self.inst.last_flush) >= self.cfg.fwd_delay as SimTime * SEC {
            // during a topology change entries age out after Forward Delay
            self.inst.last_flush = now.max(1);
            fx.flush_mac_table = true;
            ctx.log(Layer::L2, format!("{tag}: トポロジ変更中 (TCフラグ継続, {}) → MACアドレステーブルを再フラッシュ", pv.names[p]));
        }
        self.recompute(ctx, pv, &mut fx);
        // RSTP proposal on our root port: sync and agree
        if rapid && replaced && b.proposal() && Some(p) == self.inst.root_port {
            let fwd = self.cfg.fwd_delay as SimTime * SEC;
            let mut synced = Vec::new();
            for q in 0..self.inst.ports.len() {
                let sq = &mut self.inst.ports[q];
                if q != p && sq.up && !sq.edge && sq.role == PortRole::Designated && sq.state != PortState::Discarding {
                    sq.state = PortState::Discarding;
                    sq.timer = now + fwd;
                    synced.push(pv.names[q].clone());
                }
            }
            let sp = &mut self.inst.ports[p];
            let was = sp.state;
            sp.state = PortState::Forwarding;
            ctx.log(
                Layer::L2,
                format!(
                    "{tag}: {} (ルートポート) で Proposal を受信 → sync{} → Agreement を返して {} → Forwarding",
                    pv.names[p],
                    if synced.is_empty() {
                        String::new()
                    } else {
                        format!(" (下流の指定ポート {} を一旦Discardingにしてループを防ぐ)", synced.join(", "))
                    },
                    was.name()
                ),
            );
            if was != PortState::Forwarding {
                self.topology_change(ctx, &mut fx, "ルートポートがForwardingに遷移");
            }
            self.send_bpdu(ctx, pv, p, true);
            for q in 0..self.inst.ports.len() {
                let sq = &self.inst.ports[q];
                if q != p && sq.up && !sq.edge && sq.role == PortRole::Designated && !self.inst.send.contains(&q) {
                    self.inst.send.push(q); // proposals downstream
                }
            }
        }
        // an alternate/backup port is already discarding: it agrees at once
        if rapid
            && b.proposal()
            && matches!(self.inst.ports[p].role, PortRole::Alternate | PortRole::Backup)
        {
            ctx.log(
                Layer::L2,
                format!("{tag}: {} ({}) で Proposal を受信 → 既に Discarding なので即座に Agreement を返す", pv.names[p], self.inst.ports[p].role.name()),
            );
            self.send_bpdu(ctx, pv, p, true);
        }
        // relay the root's information immediately on designated ports
        if Some(p) == self.inst.root_port {
            for q in 0..pv.up.len() {
                let sq = &self.inst.ports[q];
                if q != p && sq.up && sq.role == PortRole::Designated && !sq.edge && !self.inst.send.contains(&q) {
                    self.inst.send.push(q);
                }
            }
        }
        self.drain(ctx, pv);
        fx
    }

    fn drain(&mut self, ctx: &mut Ctx, pv: &PortView) {
        for q in std::mem::take(&mut self.inst.send) {
            self.send_bpdu(ctx, pv, q, false);
        }
    }

    fn recompute(&mut self, ctx: &mut Ctx, pv: &PortView, fx: &mut StpEffects) {
        let me = self.my_id();
        let n = pv.up.len();
        let tag = self.tag();
        // 1. root bridge and root port
        type Cand = ((BridgeId, u32, BridgeId, u16, u16), usize);
        let mut best: Option<Cand> = None;
        for p in 0..n {
            let sp = &self.inst.ports[p];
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
        if self.inst.root != Some(root) {
            if root == me {
                ctx.log(Layer::L2, format!("{tag}: 自分 ({me}) がルートブリッジ (より小さいブリッジIDが見つからない)"));
            } else {
                ctx.log(Layer::L2, format!("{tag}: ルートブリッジ = {root} (自分 {me} より小さいブリッジID)"));
            }
        }
        let old_root_port = self.inst.root_port;
        if old_root_port != root_port {
            if let Some(rp) = root_port {
                ctx.log(Layer::L2, format!("{tag}: ルートポート = {} (ルートまでのコスト {root_cost} が最小)", pv.names[rp]));
            }
            if old_root_port.is_some() && self.cfg.mode == StpMode::Stp {
                self.topology_change(ctx, fx, "ルートポートが変化");
            }
        }
        self.inst.root = Some(root);
        self.inst.root_cost = root_cost;
        self.inst.root_port = root_port;

        // 2. roles and states
        let fwd = self.cfg.fwd_delay as SimTime * SEC;
        let mut tc_block = false;
        let mut tc_fwd = false;
        for p in 0..n {
            let my_vec = (root, root_cost, me, self.port_id(p));
            let pid = self.port_id(p);
            let rapid = self.rapid(p);
            let sp = &mut self.inst.ports[p];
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
                    Some((b, _)) if b.bridge == me => {
                        // our own BPDU came back (shared segment / hub)
                        if b.port_id < pid {
                            PortRole::Backup
                        } else {
                            PortRole::Designated
                        }
                    }
                    Some((b, _)) => {
                        if my_vec < b.vector() {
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
            let mut queue_send = false;
            match role {
                PortRole::Root if rapid => {
                    // RSTP: the new root port forwards at once (an
                    // alternate port takes over without timers)
                    sp.state = PortState::Forwarding;
                }
                PortRole::Designated if sp.edge => sp.state = PortState::Forwarding,
                PortRole::Root | PortRole::Designated if rapid => {
                    if matches!(sp.state, PortState::Blocking | PortState::Listening | PortState::Disabled) {
                        sp.state = PortState::Discarding;
                    }
                    if sp.state == PortState::Discarding && (old_role != role || old_state != sp.state) {
                        sp.timer = ctx.now + fwd;
                        queue_send = true; // send a proposal now
                    }
                }
                PortRole::Root | PortRole::Designated => {
                    if matches!(sp.state, PortState::Blocking | PortState::Disabled | PortState::Discarding) {
                        sp.state = PortState::Listening;
                        sp.timer = ctx.now + fwd;
                    }
                }
                PortRole::Alternate | PortRole::Backup => {
                    sp.state = if rapid { PortState::Discarding } else { PortState::Blocking };
                }
                PortRole::Disabled => sp.state = PortState::Disabled,
            }
            if old_role != role || old_state != sp.state {
                let why = match role {
                    PortRole::Root if rapid && old_role == PortRole::Alternate => {
                        "ルートへの最短経路 (RSTP: Alternate が即座に昇格)".to_string()
                    }
                    PortRole::Root => "ルートへの最短経路".to_string(),
                    PortRole::Designated if rapid && sp.state == PortState::Discarding => {
                        "このセグメントで最良のBPDUを送る → Proposal で下流に合意を求める".to_string()
                    }
                    PortRole::Designated => "このセグメントで最良のBPDUを送る".to_string(),
                    PortRole::Alternate => "より良いBPDUを受信 → ループ防止のためブロック (ルートポートの予備)".to_string(),
                    PortRole::Backup => "自分のBPDUが戻ってきた (共有セグメント) → 予備としてブロック".to_string(),
                    PortRole::Disabled => String::new(),
                };
                ctx.log(
                    Layer::L2,
                    format!(
                        "{tag}: {} 役割 {} → {} / 状態 {} → {} ({why})",
                        pv.names[p],
                        old_role.name(),
                        role.name(),
                        old_state.name(),
                        sp.state.name()
                    ),
                );
                if old_state == PortState::Forwarding && sp.state == PortState::Blocking {
                    tc_block = true;
                }
                if rapid && old_state != PortState::Forwarding && sp.state == PortState::Forwarding && !sp.edge {
                    tc_fwd = true;
                }
            }
            if queue_send && !self.inst.send.contains(&p) {
                self.inst.send.push(p);
            }
        }
        if tc_block {
            self.topology_change(ctx, fx, "ポートがブロックされた");
        }
        if tc_fwd {
            self.topology_change(ctx, fx, "ポートがForwardingに遷移");
        }
    }
}
