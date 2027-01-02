//! RIP version 2 (RFC 2453): a distance-vector protocol.
//!
//! Every 30 s each router multicasts its whole table to 224.0.0.9 (UDP 520).
//! A neighbour adds one hop; 16 means unreachable. Split horizon with poison
//! reverse, triggered updates, and the invalid / flush timers are modelled.

use crate::addr::{prefix_mask, Ipv4Cidr, MacAddr};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::{EtherPayload, IpPayload, Ipv4Packet, UdpDatagram};
use crate::rib::{RibRoute, AD_RIP};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const RIP_PORT: u16 = 520;
pub const RIP_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 9);
pub const RIP_MAC: MacAddr = MacAddr([0x01, 0x00, 0x5e, 0x00, 0x00, 0x09]);
pub const INFINITY: u8 = 16;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RipConfig {
    pub enabled: bool,
    /// Seconds between periodic updates.
    pub update: u16,
    /// Seconds without an update before a route is marked unreachable.
    pub invalid: u16,
    /// Seconds without an update before the route is removed.
    pub flush: u16,
    /// Split horizon with poison reverse (advertise routes back to where
    /// they came from with metric 16).
    pub poison_reverse: bool,
    /// default-information originate
    pub default_originate: bool,
    /// redistribute static (metric 1)
    pub redistribute_static: bool,
}

impl Default for RipConfig {
    fn default() -> Self {
        RipConfig {
            enabled: false,
            update: 30,
            invalid: 180,
            flush: 240,
            poison_reverse: true,
            default_originate: false,
            redistribute_static: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RipRoute {
    pub dest: Ipv4Cidr,
    pub next_hop: Ipv4Addr,
    pub iface: usize,
    pub metric: u8,
    pub updated: SimTime,
    /// Set once the route became unreachable (garbage collection).
    pub garbage_since: Option<SimTime>,
}

#[derive(Clone, Debug, Default)]
pub struct RipRuntime {
    pub active: bool,
    pub routes: BTreeMap<(u32, u8), RipRoute>,
    next_update: SimTime,
    triggered_at: Option<SimTime>,
    iface_up: Vec<bool>,
}

/// One route entry of a RIPv2 message.
#[derive(Clone, Debug, PartialEq)]
pub struct RipEntry {
    pub afi: u16,
    pub tag: u16,
    pub addr: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub next_hop: Ipv4Addr,
    pub metric: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RipMessage {
    /// 1 = request, 2 = response
    pub command: u8,
    pub entries: Vec<RipEntry>,
}

impl RipMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![self.command, 2, 0, 0];
        for e in &self.entries {
            b.extend_from_slice(&e.afi.to_be_bytes());
            b.extend_from_slice(&e.tag.to_be_bytes());
            b.extend_from_slice(&e.addr.octets());
            b.extend_from_slice(&e.mask.octets());
            b.extend_from_slice(&e.next_hop.octets());
            b.extend_from_slice(&e.metric.to_be_bytes());
        }
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 4 || !matches!(b[0], 1 | 2) || b[1] != 2 || !(b.len() - 4).is_multiple_of(20) {
            return None;
        }
        let ip = |o: usize| Ipv4Addr::new(b[o], b[o + 1], b[o + 2], b[o + 3]);
        let entries = b[4..]
            .chunks(20)
            .enumerate()
            .map(|(k, _)| {
                let o = 4 + k * 20;
                RipEntry {
                    afi: u16::from_be_bytes([b[o], b[o + 1]]),
                    tag: u16::from_be_bytes([b[o + 2], b[o + 3]]),
                    addr: ip(o + 4),
                    mask: ip(o + 8),
                    next_hop: ip(o + 12),
                    metric: u32::from_be_bytes([b[o + 16], b[o + 17], b[o + 18], b[o + 19]]),
                }
            })
            .collect();
        Some(RipMessage { command: b[0], entries })
    }

    pub fn of(u: &UdpDatagram) -> Option<Self> {
        if u.dst_port == RIP_PORT || u.src_port == RIP_PORT {
            Self::decode(&u.payload)
        } else {
            None
        }
    }

    pub fn summary(&self) -> String {
        match self.command {
            1 => "RIPv2 Request (全経路を要求)".into(),
            _ => {
                let unreach = self.entries.iter().filter(|e| e.metric >= INFINITY as u32).count();
                if unreach > 0 {
                    format!("RIPv2 Response {} 経路 (うち到達不能 {unreach})", self.entries.len())
                } else {
                    format!("RIPv2 Response {} 経路", self.entries.len())
                }
            }
        }
    }

    pub fn describe(&self) -> Vec<String> {
        let mut v = vec![
            format!("コマンド: {} ({})", self.command, if self.command == 1 { "Request" } else { "Response" }),
            "バージョン: 2".into(),
        ];
        for e in &self.entries {
            if e.afi == 0 && e.metric == 16 {
                v.push("全経路の要求 (AFI 0, メトリック 16)".into());
                continue;
            }
            let prefix = u32::from(e.mask).count_ones() as u8;
            let nh = if e.next_hop.is_unspecified() { String::new() } else { format!(" ネクストホップ {}", e.next_hop) };
            let m = if e.metric >= INFINITY as u32 { "16 (到達不能)".to_string() } else { e.metric.to_string() };
            v.push(format!("{}/{prefix} メトリック {m}{nh}", e.addr));
        }
        v
    }
}

impl IpNode {
    fn rip_iface_up(&self, ctx: &Ctx, i: usize) -> bool {
        let f = &self.ifaces[i];
        let carrier = match f.port {
            Some(p) => ctx.port_up.get(p).copied().unwrap_or(true),
            None => true,
        };
        f.enabled && f.rip && f.addr.is_some() && carrier
    }

    pub(crate) fn rip_rib(&self) -> Vec<RibRoute> {
        self.rt
            .rip
            .routes
            .values()
            .filter(|r| r.metric < INFINITY)
            .map(|r| RibRoute {
                dest: r.dest,
                code: "R",
                ad: AD_RIP,
                metric: r.metric as u32,
                next_hops: vec![r.next_hop],
                iface: None,
                note: String::new(),
                recursive: false,
            })
            .collect()
    }

    fn rip_trigger(&mut self, now: SimTime) {
        if self.rt.rip.triggered_at.is_none() {
            self.rt.rip.triggered_at = Some(now + SEC);
        }
    }

    pub(crate) fn rip_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        if !self.rip.enabled {
            if self.rt.rip.active {
                self.rt.rip = RipRuntime::default();
                ctx.log(Layer::L3, "RIP: 無効化 → RIPルートを削除");
            }
            return;
        }
        let n = self.ifaces.len();
        if !self.rt.rip.active {
            self.rt.rip.active = true;
            self.rt.rip.iface_up = vec![false; n];
            self.rt.rip.next_update = now + self.rip.update as SimTime * SEC;
            ctx.log(Layer::L3, "RIP: 起動 → 隣接ルータに全経路を要求 (Request)");
        }
        self.rt.rip.iface_up.resize(n, false);
        // interface state changes
        for i in 0..n {
            let up = self.rip_iface_up(ctx, i);
            if up == self.rt.rip.iface_up[i] {
                continue;
            }
            self.rt.rip.iface_up[i] = up;
            if up {
                self.rip_send(ctx, i, 1, RIP_GROUP);
                self.rip_send(ctx, i, 2, RIP_GROUP);
            } else {
                let mut lost = Vec::new();
                for r in self.rt.rip.routes.values_mut().filter(|r| r.iface == i && r.metric < INFINITY) {
                    r.metric = INFINITY;
                    r.garbage_since = Some(now);
                    lost.push(r.dest.to_string());
                }
                ctx.log(
                    Layer::L3,
                    format!("RIP: {} がダウン → 経由する経路を到達不能に [{}]", self.ifaces[i].name, lost.join(", ")),
                );
                self.rip_trigger(now);
            }
        }
        // timers
        let invalid = self.rip.invalid as SimTime * SEC;
        let flush = self.rip.flush.max(self.rip.invalid) as SimTime * SEC;
        let mut changed = false;
        let mut removed = Vec::new();
        for (k, r) in self.rt.rip.routes.iter_mut() {
            match r.garbage_since {
                None if now.saturating_sub(r.updated) >= invalid => {
                    r.metric = INFINITY;
                    r.garbage_since = Some(now);
                    ctx.logs.push((
                        Layer::L3,
                        format!(
                            "RIP: {} は {}秒間更新なし (invalidタイマー) → メトリック16 (到達不能) にして周知",
                            r.dest, self.rip.invalid
                        ),
                    ));
                    changed = true;
                }
                _ if now.saturating_sub(r.updated) >= flush => removed.push(*k),
                _ => {}
            }
        }
        for k in removed {
            if let Some(r) = self.rt.rip.routes.remove(&k) {
                ctx.log(Layer::L3, format!("RIP: {} をテーブルから削除 (flushタイマー {}秒)", r.dest, self.rip.flush));
            }
        }
        if changed {
            self.rip_trigger(now);
        }
        if now >= self.rt.rip.next_update {
            self.rt.rip.next_update = now + self.rip.update as SimTime * SEC;
            self.rt.rip.triggered_at = None;
            for i in 0..n {
                if self.rt.rip.iface_up[i] {
                    self.rip_send(ctx, i, 2, RIP_GROUP);
                }
            }
        } else if self.rt.rip.triggered_at.is_some_and(|t| now >= t) {
            self.rt.rip.triggered_at = None;
            ctx.log(Layer::L3, "RIP: 経路が変化 → トリガードアップデートを即時送信 (定期更新を待たない)");
            for i in 0..n {
                if self.rt.rip.iface_up[i] {
                    self.rip_send(ctx, i, 2, RIP_GROUP);
                }
            }
        }
    }

    /// Routes advertised out of interface `out`.
    fn rip_entries(&self, out: usize) -> Vec<RipEntry> {
        let mut v: BTreeMap<(u32, u8), (u8, Ipv4Addr)> = BTreeMap::new();
        let mut put = |c: Ipv4Cidr, m: u8| {
            let k = (u32::from(c.network()), c.prefix);
            let e = v.entry(k).or_insert((m, c.network()));
            if m < e.0 {
                e.0 = m;
            }
        };
        for (i, f) in self.ifaces.iter().enumerate() {
            if i == out || !f.rip || !f.enabled || !self.rt.rip.iface_up.get(i).copied().unwrap_or(false) {
                continue;
            }
            if let Some(a) = f.addr {
                put(a.net(), 1);
            }
        }
        if self.rip.redistribute_static {
            for r in &self.routes {
                put(r.dest.net(), 1);
            }
        }
        if self.rip.default_originate {
            put(Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0), 1);
        }
        for r in self.rt.rip.routes.values() {
            let m = if r.iface == out {
                if !self.rip.poison_reverse {
                    continue; // simple split horizon
                }
                INFINITY
            } else {
                (r.metric + 1).min(INFINITY)
            };
            put(r.dest, m);
        }
        v.into_iter()
            .map(|((_, pfx), (m, addr))| RipEntry {
                afi: 2,
                tag: 0,
                addr,
                mask: Ipv4Addr::from(prefix_mask(pfx)),
                next_hop: Ipv4Addr::UNSPECIFIED,
                metric: m as u32,
            })
            .collect()
    }

    fn rip_send(&mut self, ctx: &mut Ctx, i: usize, command: u8, dst: Ipv4Addr) {
        let Some(a) = self.ifaces[i].addr else { return };
        let entries = if command == 1 {
            vec![RipEntry { afi: 0, tag: 0, addr: Ipv4Addr::UNSPECIFIED, mask: Ipv4Addr::UNSPECIFIED, next_hop: Ipv4Addr::UNSPECIFIED, metric: 16 }]
        } else {
            self.rip_entries(i)
        };
        for chunk in entries.chunks(25) {
            let msg = RipMessage { command, entries: chunk.to_vec() };
            let u = UdpDatagram { src_port: RIP_PORT, dst_port: RIP_PORT, payload: msg.encode() };
            let mut p = Ipv4Packet::new(a.addr, dst, IpPayload::Udp(u));
            p.ttl = if dst == RIP_GROUP { 1 } else { 64 };
            p.dscp = 48;
            p.id = self.next_ip_id();
            let Some(p) = self.nf_originate(ctx, i, p).map(crate::netfilter::Pkt::into_v4) else { continue };
            if dst == RIP_GROUP {
                self.emit(ctx, i, RIP_MAC, EtherPayload::Ipv4(p));
            } else {
                self.output(ctx, i, dst, p, false);
            }
        }
    }

    /// UDP 520 arrived. Returns true when consumed.
    pub(crate) fn rip_input(&mut self, ctx: &mut Ctx, ifx: usize, p: &Ipv4Packet, u: &UdpDatagram) -> bool {
        if u.dst_port != RIP_PORT {
            return false;
        }
        if !self.rip.enabled || !self.ifaces[ifx].rip {
            ctx.log(Layer::L3, format!("RIPパケット受信: {} ではRIPが無効 → 無視", self.ifaces[ifx].name));
            return true;
        }
        let Some(msg) = RipMessage::decode(&u.payload) else { return true };
        let Some(my) = self.ifaces[ifx].addr else { return true };
        if !my.contains(p.src) || my.addr == p.src {
            return true;
        }
        if msg.command == 1 {
            ctx.log(Layer::L3, format!("RIP: {} から Request → 全経路を応答", p.src));
            let dst = if p.dst == RIP_GROUP { RIP_GROUP } else { p.src };
            self.rip_send(ctx, ifx, 2, dst);
            return true;
        }
        let now = ctx.now;
        let connected: Vec<Ipv4Cidr> = self.ifaces.iter().filter_map(|f| f.addr.map(|a| a.net())).collect();
        let mut changes = Vec::new();
        for e in msg.entries.iter().filter(|e| e.afi == 2) {
            let prefix = u32::from(e.mask).count_ones() as u8;
            let dest = Ipv4Cidr::new(e.addr, prefix).net();
            if connected.contains(&dest) || (prefix == 0 && self.rip.default_originate) {
                continue;
            }
            let metric = e.metric.clamp(1, INFINITY as u32) as u8;
            let nh = if !e.next_hop.is_unspecified() && my.contains(e.next_hop) { e.next_hop } else { p.src };
            let k = (u32::from(dest.network()), dest.prefix);
            match self.rt.rip.routes.get_mut(&k) {
                None => {
                    if metric < INFINITY {
                        self.rt.rip.routes.insert(
                            k,
                            RipRoute { dest, next_hop: nh, iface: ifx, metric, updated: now, garbage_since: None },
                        );
                        changes.push(format!("+R {dest} via {nh} [120/{metric}]"));
                    }
                }
                Some(r) if r.next_hop == nh => {
                    if metric < INFINITY {
                        r.updated = now;
                        if r.metric != metric || r.garbage_since.is_some() {
                            r.metric = metric;
                            r.garbage_since = None;
                            changes.push(format!("~R {dest} [120/{metric}]"));
                        }
                    } else if r.metric < INFINITY {
                        r.metric = INFINITY;
                        r.garbage_since = Some(now);
                        changes.push(format!("-R {dest} (メトリック16: 到達不能の通知)"));
                    }
                }
                Some(r) => {
                    if metric < r.metric {
                        *r = RipRoute { dest, next_hop: nh, iface: ifx, metric, updated: now, garbage_since: None };
                        changes.push(format!("~R {dest} via {nh} [120/{metric}] (より短い経路)"));
                    }
                }
            }
        }
        if changes.is_empty() {
            ctx.log(Layer::L3, format!("RIP: {} から Response ({} 経路, 変化なし)", p.src, msg.entries.len()));
        } else {
            ctx.log(
                Layer::L3,
                format!("RIP: {} から Response ({} 経路) → ルーティングテーブル更新 [{}]", p.src, msg.entries.len(), changes.join(", ")),
            );
            self.rip_trigger(now);
        }
        true
    }

    pub fn show_rip(&self, now: SimTime) -> String {
        if !self.rip.enabled {
            return "RIP 無効\n".into();
        }
        let mut s = format!(
            "RIPv2  タイマー: 更新 {}s / invalid {}s / flush {}s  次の定期更新まで {}s  {}\n",
            self.rip.update,
            self.rip.invalid,
            self.rip.flush,
            self.rt.rip.next_update.saturating_sub(now) / SEC,
            if self.rip.poison_reverse { "スプリットホライズン+ポイズンリバース" } else { "スプリットホライズン" }
        );
        let ifs: Vec<&str> = self.ifaces.iter().filter(|f| f.rip).map(|f| f.name.as_str()).collect();
        let _ = writeln!(s, "RIPインターフェース: {}", ifs.join(", "));
        s.push_str("宛先                ネクストホップ    メトリック 最終更新  インターフェース\n");
        for r in self.rt.rip.routes.values() {
            let m = if r.metric >= INFINITY { "16(到達不能)".to_string() } else { r.metric.to_string() };
            let _ = writeln!(
                s,
                "{:<19} {:<17} {:<10} {:>4}s前  {}",
                r.dest.to_string(),
                r.next_hop.to_string(),
                m,
                now.saturating_sub(r.updated) / SEC,
                self.ifaces[r.iface].name
            );
        }
        s
    }
}
