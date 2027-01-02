//! Layer 2 switching: MAC learning, aging, flooding and 802.1Q VLANs.

use crate::addr::MacAddr;
use crate::device::Ctx;
use crate::network::Layer;
use crate::packet::{EtherPayload, EthernetFrame};
use crate::stp::{Bpdu, MstiRecord, PortState, PortView, Stp, StpConfig, StpEffects, StpInstance, StpMode, StpRuntime, STP_MAC};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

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
    /// What the ports check.
    #[serde(default)]
    pub guard: crate::guard::Guard,
    /// Send multicast only where somebody listens.
    #[serde(default)]
    pub igmp_snooping: bool,
    #[serde(skip)]
    pub snooping: crate::mcast::Snooping,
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
            guard: Default::default(),
            igmp_snooping: false,
            snooping: Default::default(),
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

    /// Spanning tree instances to run: one per VLAN with PVST, otherwise
    /// the single common tree (key 0).
    pub fn stp_vlans(&self) -> Vec<u16> {
        if self.stp.mode == StpMode::Mstp {
            let mut v = vec![0u16];
            v.extend(self.stp.mst.instances.iter().map(|i| i.id).filter(|i| *i > 0));
            v.sort();
            v.dedup();
            return v;
        }
        if !self.stp.per_vlan {
            return vec![0];
        }
        let mut v = vec![1u16];
        for m in &self.modes {
            match m {
                PortMode::Access { vlan } => v.push(*vlan),
                PortMode::Trunk { native, allowed } => {
                    v.push(*native);
                    v.extend(allowed.iter().copied());
                }
            }
        }
        v.extend(self.stp_rt.known_vlans.iter().copied());
        v.sort();
        v.dedup();
        v
    }

    /// PVST: start the instance for a VLAN the first time it is seen.
    fn ensure_instance(&mut self, ctx: &mut Ctx, pv: &PortView, vlan: u16) {
        if !self.stp.enabled || !self.stp.pvst() || self.stp_rt.instances.contains_key(&vlan) {
            return;
        }
        self.stp_rt.known_vlans.insert(vlan);
        ctx.log(Layer::L2, format!("STP: VLAN {vlan} を検出 → このVLAN用のスパニングツリーインスタンスを開始"));
        let fx = self.run_stp(vlan, pv.up.len(), |s| s.tick(ctx, pv));
        self.apply(ctx, vlan, fx);
    }

    fn inst_key(&self, vlan: u16) -> u16 {
        if self.stp.mode == StpMode::Mstp {
            self.stp.mst.msti_of(vlan)
        } else if self.stp.per_vlan {
            vlan
        } else {
            0
        }
    }

    /// Ports in an instance and the VLAN tag its BPDUs carry on each port.
    fn inst_ports(&self, key: u16, n: usize) -> (Vec<bool>, Vec<Option<u16>>) {
        if key == 0 {
            return (vec![true; n], vec![None; n]);
        }
        if self.stp.mode == StpMode::Mstp {
            // an MSTI runs on the internal ports that carry one of its VLANs;
            // its information rides untagged inside the CIST BPDU
            let vlans = self.stp.mst.vlans_of(key);
            let m = (0..n)
                .map(|p| !self.stp_rt.boundary.contains(&p) && vlans.iter().any(|v| self.mode(p).carries(*v)))
                .collect();
            return (m, vec![None; n]);
        }
        let mut m = Vec::with_capacity(n);
        let mut t = Vec::with_capacity(n);
        for p in 0..n {
            let mode = self.mode(p);
            m.push(mode.carries(key));
            t.push(match mode {
                PortMode::Trunk { native, .. } if native != key => Some(key),
                _ => None,
            });
        }
        (m, t)
    }

    fn run_stp<R>(
        &mut self,
        key: u16,
        n: usize,
        f: impl FnOnce(&mut Stp<'_>) -> R,
    ) -> R {
        let (members, tags) = self.inst_ports(key, n);
        let inst = self.stp_rt.instances.entry(key).or_insert_with(|| StpInstance::new(key));
        let mut stp = Stp { cfg: &self.stp, inst, bridge_mac: self.bridge_mac, members: &members, tags: &tags };
        f(&mut stp)
    }

    fn apply(&mut self, ctx: &mut Ctx, key: u16, fx: StpEffects) {
        if !fx.flush_mac_table {
            return;
        }
        let before = self.mac_table.len();
        if self.stp.mode == StpMode::Mstp {
            let mst = &self.stp.mst;
            self.mac_table.retain(|(v, _), _| mst.msti_of(*v) != key);
        } else if key == 0 {
            self.mac_table.clear();
        } else {
            self.mac_table.retain(|(v, _), _| *v != key);
        }
        let n = before - self.mac_table.len();
        if n > 0 {
            let scope = if self.stp.mode == StpMode::Mstp {
                if key == 0 { "CIST(IST) の VLAN の ".to_string() } else { format!("MSTI {key} の VLAN の ") }
            } else if key == 0 {
                String::new()
            } else {
                format!("VLAN {key} の ")
            };
            ctx.log(Layer::L2, format!("MACテーブル: {scope}{n} エントリをフラッシュ"));
        }
    }

    /// STP state of a port for a VLAN (Forwarding when STP is disabled).
    pub fn port_state(&self, p: usize, vlan: u16) -> PortState {
        if self.guard.rt.inconsistent.contains_key(&p) {
            return PortState::Blocking;
        }
        // (a VLAN given by 802.1X or for voice follows the one of the port)
        let vlan = match self.modes.get(p) {
            Some(PortMode::Access { vlan: v }) => *v,
            _ => vlan,
        };
        if !self.stp.enabled {
            return PortState::Forwarding;
        }
        if self.stp.mode == StpMode::Mstp && self.stp_rt.boundary.contains(&p) {
            // at the region boundary every MSTI follows the CIST
            return self.stp_rt.instances.get(&0).and_then(|i| i.ports.get(p)).map(|x| x.state).unwrap_or(PortState::Forwarding);
        }
        self.stp_instance(vlan).and_then(|i| i.ports.get(p)).map(|x| x.state).unwrap_or(PortState::Forwarding)
    }

    /// The spanning tree instance that handles `vlan`.
    pub fn stp_instance(&self, vlan: u16) -> Option<&StpInstance> {
        self.stp_rt.instances.get(&self.inst_key(vlan))
    }

    /// Bridge ID of the instance that handles `vlan`.
    pub fn bridge_id(&self, vlan: u16) -> crate::stp::BridgeId {
        self.stp.bridge_id(self.bridge_mac, self.inst_key(vlan))
    }

    /// Text view of the spanning tree (like `show spanning-tree`).
    pub fn show_stp(&self, port_names: &[String]) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        if !self.stp.enabled {
            return "STP: 無効 (ループがあるとブロードキャストストームになります)\n".into();
        }
        let _ = writeln!(s, "モード: {}", self.stp.name());
        let mstp = self.stp.mode == StpMode::Mstp;
        if mstp {
            let d = self.stp.mst.digest();
            let _ = writeln!(s, "MST構成ダイジェスト: {}", d.iter().map(|b| format!("{b:02x}")).collect::<String>());
            for i in &self.stp.mst.instances {
                let _ = writeln!(s, "  MSTI {} ← VLAN {:?} (優先度 {})", i.id, i.vlans, i.priority);
            }
            let _ = writeln!(s, "  CIST(IST) ← その他のVLAN");
            if !self.stp_rt.boundary.is_empty() {
                let names: Vec<String> =
                    self.stp_rt.boundary.iter().map(|p| port_names.get(*p).cloned().unwrap_or_default()).collect();
                let _ = writeln!(s, "リージョン境界ポート: {} (全MSTIがCISTの状態に従う)", names.join(", "));
            }
        }
        let _ = writeln!(
            s,
            "タイマー: Hello {}s / Max Age {}s / Forward Delay {}s",
            self.stp.hello, self.stp.max_age, self.stp.fwd_delay
        );
        for (key, inst) in &self.stp_rt.instances {
            let me = self.stp.bridge_id(self.bridge_mac, *key);
            let root = inst.root.unwrap_or(me);
            let _ = writeln!(s);
            if mstp {
                if *key == 0 {
                    let _ = writeln!(s, "■ CIST (MSTI 0 / IST)");
                } else {
                    let _ = writeln!(s, "■ MSTI {key} (VLAN {:?})", self.stp.mst.vlans_of(*key));
                }
            } else if *key != 0 {
                let _ = writeln!(s, "■ VLAN {key}");
            }
            let _ = writeln!(s, "ルートブリッジ: {root}{}", if root == me { "  ← このスイッチ" } else { "" });
            let _ = writeln!(s, "自ブリッジID  : {me}");
            let _ = writeln!(s, "ルートまでのコスト: {}", inst.root_cost);
            let _ = writeln!(s, "ポート     役割        状態        コスト  備考");
            for (i, p) in inst.ports.iter().enumerate() {
                if !p.up {
                    continue;
                }
                let cost = self.stp.ports.get(i).map(|c| c.cost).unwrap_or(19);
                let mut note = if p.edge {
                    "エッジ(BPDUなし)".to_string()
                } else {
                    p.info
                        .as_ref()
                        .map(|(b, _)| format!("相手 {} root {} cost {}", b.bridge, b.root, b.root_cost))
                        .unwrap_or_default()
                };
                if p.legacy {
                    note.push_str(" [802.1D互換]");
                }
                if mstp && *key == 0 && self.stp_rt.boundary.contains(&i) {
                    note.push_str(" [リージョン境界]");
                }
                let _ = writeln!(
                    s,
                    "{:<10} {:<11} {:<11} {:<7} {note}",
                    port_names.get(i).cloned().unwrap_or_default(),
                    p.role.name(),
                    p.state.name(),
                    cost
                );
            }
        }
        s
    }

    /// Root bridge of the tree that carries VLAN 1 (or the common tree).
    pub fn is_root_bridge(&self) -> bool {
        self.stp.enabled && self.stp_instance(1).map(|i| i.is_root()).unwrap_or(false)
    }

    pub fn tick(&mut self, ctx: &mut Ctx, pv: &PortView) {
        self.snooping_tick(ctx.now);
        let vlans = self.stp_vlans();
        self.stp_rt.instances.retain(|k, _| vlans.contains(k));
        let n = pv.up.len();
        self.stp_rt.boundary.retain(|p| pv.up.get(*p).copied().unwrap_or(false));
        let start = ctx.out.len();
        for key in vlans {
            let fx = self.run_stp(key, n, |s| s.tick(ctx, pv));
            self.apply(ctx, key, fx);
        }
        self.mst_merge(ctx, pv, start);
        let age = self.aging_secs * SEC;
        let now = ctx.now;
        let before = self.mac_table.len();
        self.mac_table.retain(|_, e| now.saturating_sub(e.last_seen) < age);
        let n = before - self.mac_table.len();
        if n > 0 {
            ctx.log(Layer::L2, format!("MACテーブル: {n} エントリがエージングで削除"));
        }
    }

    /// MSTP: fold the per-MSTI BPDUs produced since `start` into one MST BPDU
    /// per port (the CIST part plus one record per MSTI).
    fn mst_merge(&mut self, ctx: &mut Ctx, pv: &PortView, start: usize) {
        if self.stp.mode != StpMode::Mstp || ctx.out.len() <= start {
            return;
        }
        let mut recs: BTreeMap<usize, Vec<MstiRecord>> = BTreeMap::new();
        let mut cist: BTreeMap<usize, usize> = BTreeMap::new();
        let tail: Vec<(usize, EthernetFrame)> = ctx.out.drain(start..).collect();
        let mut keep = Vec::new();
        for (p, f) in tail {
            if let EtherPayload::Bpdu(b) = &f.payload {
                if b.msti_of != 0 {
                    if let Some(m) = &b.mst {
                        recs.entry(p).or_default().extend(m.msti.iter().cloned());
                    }
                    continue;
                }
                if b.version == 3 {
                    cist.insert(p, keep.len());
                }
            }
            keep.push((p, f));
        }
        for (p, rs) in recs {
            let idx = match cist.get(&p) {
                Some(i) => *i,
                None => {
                    let n = pv.up.len();
                    let b = self.run_stp(0, n, |s| s.make_bpdu(ctx, p, false));
                    if b.version != 3 {
                        continue; // legacy neighbour: no MSTI information
                    }
                    keep.push((p, EthernetFrame { dst: STP_MAC, src: pv.macs[p], vlan: None, payload: EtherPayload::Bpdu(b) }));
                    keep.len() - 1
                }
            };
            if let EtherPayload::Bpdu(b) = &mut keep[idx].1.payload {
                if let Some(m) = &mut b.mst {
                    for r in rs {
                        m.msti.retain(|x| x.id != r.id);
                        m.msti.push(r);
                    }
                    m.msti.sort_by_key(|x| x.id);
                }
            }
        }
        ctx.out.extend(keep);
    }

    /// MSTP: an MST / RST / STP BPDU arrived.
    fn mst_receive(&mut self, ctx: &mut Ctx, pv: &PortView, p: usize, b: Bpdu) {
        let n = pv.up.len();
        let pname = pv.names.get(p).cloned().unwrap_or_default();
        let digest = self.stp.mst.digest();
        let same_region = b.version == 3
            && b.mst.as_ref().map(|m| m.region == self.stp.mst.region && m.revision == self.stp.mst.revision && m.digest == digest).unwrap_or(false);
        let was_boundary = self.stp_rt.boundary.contains(&p);
        if !same_region && !was_boundary {
            self.stp_rt.boundary.insert(p);
            let why = match &b.mst {
                None => format!("相手は {} (MSTPではない)", if b.version == 2 { "RSTP" } else { "STP" }),
                Some(m) if m.region != self.stp.mst.region => format!("リージョン名が違う (\"{}\")", m.region),
                Some(m) if m.revision != self.stp.mst.revision => format!("リビジョンが違う ({})", m.revision),
                Some(_) => "VLAN→インスタンス対応表 (ダイジェスト) が違う".into(),
            };
            ctx.log(Layer::L2, format!("MSTP: {pname} は別リージョンとの境界 — {why} → MSTIはこのポートでCISTに従う"));
        } else if same_region && was_boundary {
            self.stp_rt.boundary.remove(&p);
            ctx.log(Layer::L2, format!("MSTP: {pname} で同じリージョンのMST BPDUを受信 → 境界ポートを解除"));
        }
        let start = ctx.out.len();
        let fx = self.run_stp(0, n, |s| s.receive(ctx, pv, p, b.clone()));
        self.apply(ctx, 0, fx);
        if same_region {
            let m = b.mst.clone().unwrap();
            for r in m.msti {
                if !self.stp_rt.instances.contains_key(&r.id) {
                    continue;
                }
                let sub = Bpdu {
                    version: 3,
                    flags: r.flags,
                    root: r.root,
                    root_cost: r.cost,
                    bridge: crate::stp::BridgeId { priority: ((r.bridge_prio as u16) << 8) | r.id, mac: b.bridge.mac },
                    port_id: ((r.port_prio as u16) << 8) | (b.port_id & 0xff),
                    message_age: 0,
                    max_age: b.max_age,
                    hello: b.hello,
                    fwd_delay: b.fwd_delay,
                    vlan: None,
                    mst: None,
                    msti_of: r.id,
                };
                let fx = self.run_stp(r.id, n, |s| s.receive(ctx, pv, p, sub));
                self.apply(ctx, r.id, fx);
            }
        }
        self.mst_merge(ctx, pv, start);
    }

    /// Build the copy of `f` to send out of `port` for `vlan` (tagging as needed).
    fn egress(&self, port: usize, vlan: u16, f: &EthernetFrame) -> Option<EthernetFrame> {
        let mut out = f.clone();
        out.vlan = self.member(port, vlan)?;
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
            if self.stp.enabled && !self.root_guard(ctx, in_port, &pname, b.root, if self.stp.pvst() { b.vlan.unwrap_or(1) } else { 0 }) {
                return None;
            }
            if self.stp.enabled && self.stp.mode == StpMode::Mstp {
                self.mst_receive(ctx, pv, in_port, b.clone());
                return None;
            }
            if self.stp.enabled {
                let key = if self.stp.per_vlan {
                    // PVST+ BPDUs name their VLAN; IEEE BPDUs belong to the
                    // port's access / native VLAN
                    let native = match self.mode(in_port) {
                        PortMode::Access { vlan } => vlan,
                        PortMode::Trunk { native, .. } => native,
                    };
                    let v = b.vlan.unwrap_or(frame.vlan.unwrap_or(native));
                    if !self.mode(in_port).carries(v) {
                        ctx.log(Layer::L2, format!("STP: {pname} で VLAN {v} のBPDUを受信したがこのポートのVLANではない → 破棄"));
                        return None;
                    }
                    self.ensure_instance(ctx, pv, v);
                    v
                } else {
                    if b.vlan.is_some() && frame.vlan.is_some() {
                        ctx.log(Layer::L2, format!("STP: {pname} でタグ付きの PVST+ BPDU を受信 → 単一ツリーのスイッチでは使わない → 破棄"));
                        return None;
                    }
                    0
                };
                let n = pv.up.len();
                let fx = self.run_stp(key, n, |s| s.receive(ctx, pv, in_port, b.clone()));
                self.apply(ctx, key, fx);
                return None;
            }
        }
        let vlan = match self.vlan_in(in_port, frame.src, frame.vlan) {
            Ok(v) => v,
            Err(why) => {
                ctx.log(Layer::L2, format!("{pname}: {why} → 破棄"));
                return None;
            }
        };
        self.ensure_instance(ctx, pv, vlan);
        let st = self.port_state(in_port, vlan);
        if st.drops() {
            let v = if self.stp.pvst() {
                format!(" (VLAN {vlan})")
            } else if self.stp.mode == StpMode::Mstp {
                format!(" (VLAN {vlan} / MSTI {})", self.inst_key(vlan))
            } else {
                String::new()
            };
            ctx.log(Layer::L2, format!("STP: {pname}{v} は {} 状態のためデータフレームを破棄 (ループ防止)", st.name()));
            return None;
        }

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

        self.snoop_igmp(ctx, in_port, vlan, &frame, &pname);
        let mut to_cpu = None;
        if svis.iter().any(|(v, _)| *v == vlan) {
            if svis.contains(&(vlan, frame.dst)) {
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
        if in_port.is_none_or(|p| self.guard.port(p).trusted) {
            self.snoop(ctx, vlan, frame, port_names);
        }
        let isolated = in_port.is_some_and(|p| self.guard.port(p).isolated);
        let apart = |s: &Self, p: usize| isolated && s.guard.port(p).isolated;
        let known = if frame.dst.is_multicast() {
            None
        } else {
            self.mac_table.get(&(vlan, frame.dst)).map(|e| e.port)
        };
        match known {
            Some(p) if Some(p) == in_port => {
                ctx.log(Layer::L2, format!("フィルタリング: 宛先 {} は受信ポートと同じ → 破棄", frame.dst));
            }
            Some(p) if apart(self, p) => {
                ctx.log(Layer::L2, format!("分離ポート: {} への転送は許可されていない → 破棄", port_names.get(p).cloned().unwrap_or_default()));
            }
            Some(p) if self.port_state(p, vlan) != PortState::Forwarding => {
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
                let only = self.multicast_ports(vlan, frame);
                for p in 0..self.modes.len() {
                    if Some(p) == in_port
                        || only.as_ref().is_some_and(|o| !o.contains(&p))
                        || apart(self, p)
                        || !port_up.get(p).copied().unwrap_or(false)
                        || self.port_state(p, vlan) != PortState::Forwarding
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
                    if only.is_some() { "マルチキャスト, 受信者のいるポートだけ" } else { "マルチキャスト" }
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
