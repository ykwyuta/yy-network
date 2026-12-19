//! Layer 2 switching: MAC learning, aging, flooding and 802.1Q VLANs.

use crate::addr::MacAddr;
use crate::device::Ctx;
use crate::network::Layer;
use crate::packet::{EtherPayload, EthernetFrame};
use crate::stp::{PortState, PortView, Stp, StpConfig, StpEffects, StpRuntime};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortMode {
    /// Untagged port belonging to a single VLAN.
    Access { vlan: u16 },
    /// 802.1Q trunk. `allowed` empty means all VLANs.
    Trunk { native: u16, allowed: Vec<u16> },
}

impl Default for PortMode {
    fn default() -> Self {
        PortMode::Access { vlan: 1 }
    }
}

impl PortMode {
    pub fn carries(&self, vlan: u16) -> bool {
        match self {
            PortMode::Access { vlan: v } => *v == vlan,
            PortMode::Trunk { allowed, .. } => allowed.is_empty() || allowed.contains(&vlan),
        }
    }
    pub fn describe(&self) -> String {
        match self {
            PortMode::Access { vlan } => format!("access vlan {vlan}"),
            PortMode::Trunk { native, allowed } => {
                if allowed.is_empty() {
                    format!("trunk native {native} allowed all")
                } else {
                    let a: Vec<String> = allowed.iter().map(|v| v.to_string()).collect();
                    format!("trunk native {native} allowed {}", a.join(","))
                }
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MacEntry {
    pub port: usize,
    pub last_seen: SimTime,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Switch {
    /// One mode per physical port of the device.
    pub modes: Vec<PortMode>,
    pub aging_secs: u64,
    #[serde(skip)]
    pub mac_table: HashMap<(u16, MacAddr), MacEntry>,
    /// Bridge MAC address (used in the STP bridge id).
    #[serde(default)]
    pub bridge_mac: MacAddr,
    #[serde(default = "default_stp")]
    pub stp: StpConfig,
    #[serde(skip)]
    pub stp_rt: StpRuntime,
}

fn default_stp() -> StpConfig {
    StpConfig::new(0)
}

impl Switch {
    pub fn new(ports: usize) -> Self {
        Switch {
            modes: vec![PortMode::default(); ports],
            aging_secs: 300,
            mac_table: HashMap::new(),
            bridge_mac: MacAddr::ZERO,
            stp: StpConfig::new(ports),
            stp_rt: StpRuntime::default(),
        }
    }

    pub fn mode(&self, port: usize) -> PortMode {
        self.modes.get(port).cloned().unwrap_or_default()
    }

    /// Sorted MAC address table for display.
    pub fn table(&self) -> Vec<(u16, MacAddr, usize, SimTime)> {
        let mut v: Vec<_> =
            self.mac_table.iter().map(|((vl, m), e)| (*vl, *m, e.port, e.last_seen)).collect();
        v.sort();
        v
    }

    fn stp(&mut self) -> Stp<'_> {
        Stp { cfg: &mut self.stp, rt: &mut self.stp_rt, bridge_mac: self.bridge_mac }
    }

    fn apply(&mut self, ctx: &mut Ctx, fx: StpEffects) {
        if fx.flush_mac_table && !self.mac_table.is_empty() {
            let n = self.mac_table.len();
            self.mac_table.clear();
            ctx.log(Layer::L2, format!("MACテーブル: {n} エントリをフラッシュ"));
        }
    }

    /// STP state of a port (Forwarding when STP is disabled).
    pub fn port_state(&self, p: usize) -> PortState {
        if !self.stp.enabled {
            return PortState::Forwarding;
        }
        self.stp_rt.ports.get(p).map(|x| x.state).unwrap_or(PortState::Forwarding)
    }

    /// Bridge id string "priority.mac".
    pub fn bridge_id(&self) -> crate::stp::BridgeId {
        crate::stp::BridgeId { priority: self.stp.priority, mac: self.bridge_mac }
    }

    /// Text view of the spanning tree (like `show spanning-tree`).
    pub fn show_stp(&self, port_names: &[String]) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        if !self.stp.enabled {
            return "STP: 無効 (ループがあるとブロードキャストストームになります)\n".into();
        }
        let me = self.bridge_id();
        let root = self.stp_rt.root.unwrap_or(me);
        let _ = writeln!(s, "ルートブリッジ: {root}{}", if root == me { "  ← このスイッチ" } else { "" });
        let _ = writeln!(s, "自ブリッジID  : {me}");
        let _ = writeln!(s, "ルートまでのコスト: {}", self.stp_rt.root_cost);
        let _ = writeln!(
            s,
            "タイマー: Hello {}s / Max Age {}s / Forward Delay {}s",
            self.stp.hello, self.stp.max_age, self.stp.fwd_delay
        );
        let _ = writeln!(s, "ポート     役割        状態        コスト  備考");
        for (i, p) in self.stp_rt.ports.iter().enumerate() {
            if !p.up {
                continue;
            }
            let cost = self.stp.ports.get(i).map(|c| c.cost).unwrap_or(19);
            let note = if p.edge { "エッジ(BPDUなし)".to_string() } else {
                p.info.as_ref().map(|(b, _)| format!("相手 {} root {} cost {}", b.bridge, b.root, b.root_cost)).unwrap_or_default()
            };
            let _ = writeln!(
                s,
                "{:<10} {:<11} {:<11} {:<7} {note}",
                port_names.get(i).cloned().unwrap_or_default(),
                p.role.name(),
                p.state.name(),
                cost
            );
        }
        s
    }

    pub fn is_root_bridge(&self) -> bool {
        self.stp.enabled && self.stp_rt.root.is_some() && self.stp_rt.root_port.is_none()
    }

    pub fn tick(&mut self, ctx: &mut Ctx, pv: &PortView) {
        let fx = self.stp().tick(ctx, pv);
        self.apply(ctx, fx);
        let age = self.aging_secs * SEC;
        let now = ctx.now;
        let before = self.mac_table.len();
        self.mac_table.retain(|_, e| now.saturating_sub(e.last_seen) < age);
        let n = before - self.mac_table.len();
        if n > 0 {
            ctx.log(Layer::L2, format!("MACテーブル: {n} エントリがエージングで削除"));
        }
    }

    /// Classify the VLAN of an incoming frame. Returns None when the frame
    /// must be dropped at ingress.
    fn ingress_vlan(&self, ctx: &mut Ctx, port: usize, port_name: &str, f: &EthernetFrame) -> Option<u16> {
        match self.mode(port) {
            PortMode::Access { vlan } => {
                if let Some(tag) = f.vlan {
                    ctx.log(
                        Layer::L2,
                        format!("{port_name}: アクセスポートにタグ付きフレーム(VLAN {tag})を受信 → 破棄"),
                    );
                    return None;
                }
                Some(vlan)
            }
            PortMode::Trunk { native, allowed } => {
                let v = f.vlan.unwrap_or(native);
                if !allowed.is_empty() && !allowed.contains(&v) {
                    ctx.log(Layer::L2, format!("{port_name}: VLAN {v} はトランクで許可されていない → 破棄"));
                    return None;
                }
                Some(v)
            }
        }
    }

    /// Build the copy of `f` to send out of `port` for `vlan` (tagging as needed).
    fn egress(&self, port: usize, vlan: u16, f: &EthernetFrame) -> Option<EthernetFrame> {
        let mode = self.mode(port);
        if !mode.carries(vlan) {
            return None;
        }
        let mut out = f.clone();
        out.vlan = match mode {
            PortMode::Access { .. } => None,
            PortMode::Trunk { native, .. } => (vlan != native).then_some(vlan),
        };
        Some(out)
    }

    /// Handle a frame arriving on a physical port.
    ///
    /// `svis` lists (vlan, mac) of the switch's own L3 interfaces. When the
    /// frame is for the switch itself (unicast to an SVI MAC, or a broadcast in
    /// a VLAN with an SVI) it is returned so the caller can hand it to the IP
    /// stack.
    pub fn receive(
        &mut self,
        ctx: &mut Ctx,
        in_port: usize,
        pv: &PortView,
        svis: &[(u16, MacAddr)],
        frame: EthernetFrame,
    ) -> Option<(u16, EthernetFrame)> {
        let port_names = pv.names;
        let pname = port_names.get(in_port).cloned().unwrap_or_default();
        if let EtherPayload::Bpdu(b) = &frame.payload {
            if self.stp.enabled {
                let fx = self.stp().receive(ctx, pv, in_port, b.clone());
                self.apply(ctx, fx);
                return None;
            }
        }
        let st = self.port_state(in_port);
        if matches!(st, PortState::Blocking | PortState::Listening | PortState::Disabled) {
            ctx.log(Layer::L2, format!("STP: {pname} は {} 状態のためデータフレームを破棄 (ループ防止)", st.name()));
            return None;
        }
        let vlan = self.ingress_vlan(ctx, in_port, &pname, &frame)?;

        // Learning
        if !frame.src.is_multicast() {
            let key = (vlan, frame.src);
            let prev = self.mac_table.insert(key, MacEntry { port: in_port, last_seen: ctx.now });
            match prev {
                None => ctx.log(
                    Layer::L2,
                    format!("MAC学習: {} を VLAN {vlan} / {pname} に登録", frame.src),
                ),
                Some(p) if p.port != in_port => ctx.log(
                    Layer::L2,
                    format!(
                        "MAC移動: {} が {} から {pname} へ移動",
                        frame.src,
                        port_names.get(p.port).cloned().unwrap_or_default()
                    ),
                ),
                _ => {}
            }
        }

        let mut to_cpu = None;
        let svi = svis.iter().find(|(v, _)| *v == vlan);
        if let Some((_, svi_mac)) = svi {
            if frame.dst == *svi_mac {
                let mut f = frame;
                f.vlan = None;
                return Some((vlan, f));
            }
            if frame.dst.is_multicast() {
                let mut f = frame.clone();
                f.vlan = None;
                to_cpu = Some((vlan, f));
            }
        }
        if st == PortState::Learning {
            ctx.log(Layer::L2, format!("STP: {pname} は Learning 状態 → MAC学習のみ行い転送しない"));
            return None;
        }
        self.forward(ctx, Some(in_port), vlan, &frame, pv);
        to_cpu
    }

    /// Forward a frame within `vlan`. `in_port` is None for frames generated
    /// by the switch itself (from an SVI).
    pub fn forward(
        &mut self,
        ctx: &mut Ctx,
        in_port: Option<usize>,
        vlan: u16,
        frame: &EthernetFrame,
        pv: &PortView,
    ) {
        let port_names = pv.names;
        let port_up = pv.up;
        let known = if frame.dst.is_multicast() {
            None
        } else {
            self.mac_table.get(&(vlan, frame.dst)).map(|e| e.port)
        };
        match known {
            Some(p) if Some(p) == in_port => {
                ctx.log(Layer::L2, format!("フィルタリング: 宛先 {} は受信ポートと同じ → 破棄", frame.dst));
            }
            Some(p) if self.port_state(p) != PortState::Forwarding => {
                ctx.log(Layer::L2, format!("STP: 出力ポート {} が Forwarding でないため破棄", port_names.get(p).cloned().unwrap_or_default()));
            }
            Some(p) => {
                if let Some(f) = self.egress(p, vlan, frame) {
                    ctx.log(
                        Layer::L2,
                        format!(
                            "転送: 宛先 {} → {} (MACテーブル一致, VLAN {vlan}{})",
                            frame.dst,
                            port_names.get(p).cloned().unwrap_or_default(),
                            if f.vlan.is_some() { ", タグ付与" } else { "" }
                        ),
                    );
                    ctx.out.push((p, f));
                }
            }
            None => {
                let mut sent = Vec::new();
                for p in 0..self.modes.len() {
                    if Some(p) == in_port
                        || !port_up.get(p).copied().unwrap_or(false)
                        || self.port_state(p) != PortState::Forwarding
                    {
                        continue;
                    }
                    if let Some(f) = self.egress(p, vlan, frame) {
                        sent.push(port_names.get(p).cloned().unwrap_or_default());
                        ctx.out.push((p, f));
                    }
                }
                let why = if frame.dst.is_broadcast() {
                    "ブロードキャスト"
                } else if frame.dst.is_multicast() {
                    "マルチキャスト"
                } else {
                    "未知ユニキャスト"
                };
                ctx.log(
                    Layer::L2,
                    format!("フラッディング ({why}, VLAN {vlan}): {}", if sent.is_empty() { "出力ポートなし".into() } else { sent.join(", ") }),
                );
            }
        }
    }
}
