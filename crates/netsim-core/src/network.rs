//! The discrete-event simulation engine: devices, links, event queue, packet
//! trace and event log.

use crate::bridge::{BridgeIn, BridgeOut, BridgeRuntime};
use crate::device::{Ctx, Device, DeviceId, DeviceType};
use crate::resolver::AfterResolve;
use crate::ipnode::IpNode;
use crate::packet::EthernetFrame;
use crate::{SimTime, MS};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};

pub type LinkId = u32;

const TICK: SimTime = 10 * MS;
const MAX_TRACE: usize = 30_000;
const MAX_LOG: usize = 30_000;
const MAX_QUEUE: usize = 20_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Layer {
    Phy,
    L2,
    L3,
    L4,
    App,
    Nat,
    Acl,
    Sys,
}

impl Layer {
    pub const ALL: [Layer; 8] =
        [Layer::Phy, Layer::L2, Layer::L3, Layer::L4, Layer::App, Layer::Nat, Layer::Acl, Layer::Sys];
    pub fn name(&self) -> &'static str {
        match self {
            Layer::Phy => "L1",
            Layer::L2 => "L2",
            Layer::L3 => "L3",
            Layer::L4 => "L4",
            Layer::App => "App",
            Layer::Nat => "NAT",
            Layer::Acl => "ACL",
            Layer::Sys => "SYS",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Link {
    pub id: LinkId,
    pub a: (DeviceId, usize),
    pub b: (DeviceId, usize),
    /// One-way propagation delay in microseconds.
    pub delay_us: u64,
    pub bandwidth_mbps: f64,
    pub up: bool,
    /// Transmit queue limit per direction (frames); excess is tail-dropped.
    #[serde(default = "default_queue")]
    pub queue_frames: u32,
    /// Random loss rate in percent.
    #[serde(default)]
    pub loss_percent: f64,
    #[serde(skip)]
    busy_until: [SimTime; 2],
}

fn default_queue() -> u32 {
    100
}

impl Link {
    pub fn other(&self, dev: DeviceId, port: usize) -> Option<(DeviceId, usize)> {
        if self.a == (dev, port) {
            Some(self.b)
        } else if self.b == (dev, port) {
            Some(self.a)
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum TraceStatus {
    InFlight,
    Delivered,
    Dropped(String),
}

/// One frame transmission over one link.
#[derive(Clone, Debug)]
pub struct TraceRecord {
    pub id: u64,
    pub link: LinkId,
    pub from: (DeviceId, usize),
    pub to: (DeviceId, usize),
    pub t_start: SimTime,
    pub t_end: SimTime,
    pub frame: EthernetFrame,
    pub status: TraceStatus,
    /// The trace record whose processing produced this frame.
    pub cause: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub time: SimTime,
    pub device: Option<DeviceId>,
    pub layer: Layer,
    pub text: String,
    /// Trace record being processed when this was logged.
    pub trace: Option<u64>,
}

struct Arrival {
    trace_id: u64,
    to: (DeviceId, usize),
    frame: EthernetFrame,
    lost: bool,
}

#[derive(Default)]
pub struct NetRuntime {
    pub now: SimTime,
    queue: BinaryHeap<Reverse<(SimTime, u64)>>,
    events: HashMap<u64, Arrival>,
    seq: u64,
    pub trace: VecDeque<TraceRecord>,
    pub logs: VecDeque<LogEntry>,
    next_trace: u64,
    next_tick: SimTime,
    pub bridge: BridgeRuntime,
    bridge_out: Vec<BridgeOut>,
    bridge_conns: HashMap<u64, DeviceId>,
    pub frames_sent: u64,
    pub frames_dropped: u64,
    overload_logged: SimTime,
    rng: u64,
    /// Incremented every time the topology/config changes (for the GUI).
    pub revision: u64,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Network {
    pub devices: BTreeMap<DeviceId, Device>,
    pub links: BTreeMap<LinkId, Link>,
    next_id: u32,
    #[serde(skip)]
    pub rt: NetRuntime,
}

impl Network {
    pub fn new() -> Self {
        Network { next_id: 1, ..Default::default() }
    }

    // ------------------------------------------------------------------
    // topology editing
    // ------------------------------------------------------------------

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        id
    }

    pub fn add_device(&mut self, dtype: DeviceType, pos: [f32; 2]) -> DeviceId {
        let id = self.alloc_id();
        let n = self.devices.values().filter(|d| d.dtype == dtype).count() + 1;
        let mut name = format!("{}{}", dtype.prefix(), n);
        let mut k = n;
        while self.devices.values().any(|d| d.name == name) {
            k += 1;
            name = format!("{}{}", dtype.prefix(), k);
        }
        self.devices.insert(id, Device::new(id, dtype, name, pos));
        self.rt.revision += 1;
        id
    }

    pub fn remove_device(&mut self, id: DeviceId) {
        let links: Vec<LinkId> =
            self.links.values().filter(|l| l.a.0 == id || l.b.0 == id).map(|l| l.id).collect();
        for l in links {
            self.remove_link(l);
        }
        self.devices.remove(&id);
        self.rt.revision += 1;
    }

    pub fn connect(&mut self, a: (DeviceId, usize), b: (DeviceId, usize)) -> Result<LinkId, String> {
        if a.0 == b.0 {
            return Err("同じ機器同士は接続できません".into());
        }
        for (d, p) in [a, b] {
            let dev = self.devices.get(&d).ok_or("機器が存在しません")?;
            let port = dev.ports.get(p).ok_or("ポートが存在しません")?;
            if port.link.is_some() {
                return Err(format!("{} の {} は既に接続済みです", dev.name, port.name));
            }
        }
        let id = self.alloc_id();
        let (da, db) = (self.devices[&a.0].dtype, self.devices[&b.0].dtype);
        let delay_us = if da == DeviceType::Internet || db == DeviceType::Internet { 2 * MS } else { MS };
        self.links.insert(id, Link { id, a, b, delay_us, bandwidth_mbps: 100.0, up: true, queue_frames: 100, loss_percent: 0.0, busy_until: [0; 2] });
        self.devices.get_mut(&a.0).unwrap().ports[a.1].link = Some(id);
        self.devices.get_mut(&b.0).unwrap().ports[b.1].link = Some(id);
        self.rt.revision += 1;
        Ok(id)
    }

    /// Connect two devices using the first free port on each (adding a port
    /// to switches/routers when all are in use).
    pub fn auto_connect(&mut self, a: DeviceId, b: DeviceId) -> Result<LinkId, String> {
        let pa = self.free_port(a)?;
        let pb = self.free_port(b)?;
        self.connect((a, pa), (b, pb))
    }

    fn free_port(&mut self, d: DeviceId) -> Result<usize, String> {
        let dev = self.devices.get_mut(&d).ok_or("機器が存在しません")?;
        if let Some(i) = dev.ports.iter().position(|p| p.link.is_none()) {
            return Ok(i);
        }
        if matches!(dev.dtype, DeviceType::Pc | DeviceType::Server) {
            return Err(format!("{} に空きポートがありません", dev.name));
        }
        Ok(dev.add_port())
    }

    pub fn remove_link(&mut self, id: LinkId) {
        if let Some(l) = self.links.remove(&id) {
            for (d, p) in [l.a, l.b] {
                if let Some(dev) = self.devices.get_mut(&d) {
                    if let Some(port) = dev.ports.get_mut(p) {
                        port.link = None;
                    }
                }
            }
        }
        self.rt.revision += 1;
    }

    /// Restore runtime port→link references after deserialisation.
    pub fn rebuild(&mut self) {
        for d in self.devices.values_mut() {
            for p in &mut d.ports {
                p.link = None;
            }
        }
        let links: Vec<_> = self.links.values().map(|l| (l.id, l.a, l.b)).collect();
        for (id, a, b) in links {
            for (d, p) in [a, b] {
                if let Some(port) = self.devices.get_mut(&d).and_then(|d| d.ports.get_mut(p)) {
                    port.link = Some(id);
                }
            }
        }
        for d in self.devices.values_mut() {
            let id = d.id;
            let n = d.ports.len();
            if let Some(sw) = &mut d.switch {
                if sw.bridge_mac == crate::addr::MacAddr::ZERO {
                    sw.bridge_mac = crate::addr::MacAddr::generate(id, 0);
                }
                while sw.stp.ports.len() < n {
                    sw.stp.ports.push(Default::default());
                }
            }
        }
        let max = self.devices.keys().chain(self.links.keys()).copied().max().unwrap_or(0);
        self.next_id = self.next_id.max(max + 1);
        self.rt.revision += 1;
    }

    pub fn device_by_name(&self, name: &str) -> Option<DeviceId> {
        self.devices.values().find(|d| d.name == name).map(|d| d.id)
    }

    pub fn ip_mut(&mut self, id: DeviceId) -> Option<&mut IpNode> {
        self.devices.get_mut(&id).and_then(|d| d.ip.as_mut())
    }

    // ------------------------------------------------------------------
    // persistence
    // ------------------------------------------------------------------

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    pub fn from_json(s: &str) -> Result<Network, String> {
        let mut n: Network = serde_json::from_str(s).map_err(|e| e.to_string())?;
        n.rebuild();
        Ok(n)
    }

    /// Clear all dynamic state (tables, connections, trace) but keep config.
    pub fn reset_runtime(&mut self) {
        let bridge = std::mem::take(&mut self.rt.bridge);
        let rev = self.rt.revision;
        self.rt = NetRuntime { bridge, revision: rev + 1, ..Default::default() };
        for d in self.devices.values_mut() {
            if let Some(sw) = &mut d.switch {
                sw.mac_table.clear();
                sw.stp_rt = Default::default();
            }
            if let Some(ip) = &mut d.ip {
                ip.rt = Default::default();
                for i in &mut ip.ifaces {
                    if i.dhcp_client {
                        i.addr = None;
                    }
                }
            }
        }
        for l in self.links.values_mut() {
            l.busy_until = [0; 2];
        }
        self.bridge_out_flush();
    }

    // ------------------------------------------------------------------
    // logging & trace
    // ------------------------------------------------------------------

    pub fn log(&mut self, device: Option<DeviceId>, layer: Layer, text: impl Into<String>) {
        self.rt.logs.push_back(LogEntry { time: self.rt.now, device, layer, text: text.into(), trace: None });
        while self.rt.logs.len() > MAX_LOG {
            self.rt.logs.pop_front();
        }
    }

    pub fn trace_get(&self, id: u64) -> Option<&TraceRecord> {
        let first = self.rt.trace.front()?.id;
        if id < first {
            return None;
        }
        self.rt.trace.get((id - first) as usize)
    }

    fn trace_get_mut(&mut self, id: u64) -> Option<&mut TraceRecord> {
        let first = self.rt.trace.front()?.id;
        if id < first {
            return None;
        }
        self.rt.trace.get_mut((id - first) as usize)
    }

    pub fn clear_trace(&mut self) {
        // keep records from the first in-flight frame on, so that pending
        // events still resolve and ids stay contiguous
        match self.rt.trace.iter().position(|t| t.status == TraceStatus::InFlight) {
            Some(pos) => {
                self.rt.trace.drain(..pos);
            }
            None => self.rt.trace.clear(),
        }
        self.rt.logs.clear();
    }

    /// Frames currently travelling on a wire.
    pub fn in_flight(&self) -> impl Iterator<Item = &TraceRecord> {
        let now = self.rt.now;
        self.rt.trace.iter().rev().take_while(move |t| t.t_end + 5 * crate::SEC > now).filter(|t| t.status == TraceStatus::InFlight)
    }

    pub fn pending_events(&self) -> usize {
        self.rt.events.len()
    }

    /// Follow the chain of causes for a trace record (oldest first).
    pub fn trace_path(&self, id: u64) -> Vec<u64> {
        let mut v = vec![id];
        let mut cur = id;
        while let Some(c) = self.trace_get(cur).and_then(|t| t.cause) {
            if v.len() > 64 {
                break;
            }
            v.push(c);
            cur = c;
        }
        v.reverse();
        v
    }

    // ------------------------------------------------------------------
    // simulation core
    // ------------------------------------------------------------------

    fn transmit(&mut self, dev: DeviceId, port: usize, frame: EthernetFrame, cause: Option<u64>) {
        let now = self.rt.now;
        let Some(d) = self.devices.get(&dev) else { return };
        let Some(p) = d.ports.get(port) else { return };
        let dname = d.name.clone();
        let pname = p.name.clone();
        if !p.enabled {
            self.rt.frames_dropped += 1;
            self.push_log(Some(dev), Layer::Phy, format!("{pname} は shutdown → 送信不可"), cause);
            return;
        }
        let Some(lid) = p.link else {
            self.rt.frames_dropped += 1;
            self.push_log(Some(dev), Layer::Phy, format!("{pname} にケーブルが接続されていない → 送信不可"), cause);
            return;
        };
        let Some(link) = self.links.get_mut(&lid) else { return };
        let Some(to) = link.other(dev, port) else { return };
        if !link.up {
            self.rt.frames_dropped += 1;
            self.push_log(Some(dev), Layer::Phy, format!("{dname} {pname}: リンクダウン → 送信不可"), cause);
            return;
        }
        if self.rt.events.len() >= MAX_QUEUE {
            self.rt.frames_dropped += 1;
            if now >= self.rt.overload_logged {
                self.rt.overload_logged = now + 1000 * MS;
                self.push_log(
                    None,
                    Layer::Sys,
                    "過負荷: 送信待ちフレームが多すぎるため破棄しています (L2ループによるブロードキャストストームの可能性)",
                    cause,
                );
            }
            return;
        }
        let dir = if link.a == (dev, port) { 0 } else { 1 };
        let bits = frame.wire_len() as f64 * 8.0 + 160.0; // preamble + IFG
        let tx = (bits / link.bandwidth_mbps.max(0.001)) as SimTime; // µs
        let backlog = link.busy_until[dir].saturating_sub(now);
        let (qf, loss) = (link.queue_frames, link.loss_percent);
        if qf > 0 && backlog > tx.max(1) * qf as SimTime {
            self.rt.frames_dropped += 1;
            self.push_log(Some(dev), Layer::Phy, format!("{pname}: 送信キューが満杯 ({qf} フレーム) → テールドロップ (輻輳)"), cause);
            return;
        }
        let lost = loss > 0.0 && {
            self.rt.rng = self.rt.rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((self.rt.rng >> 33) as f64 / (1u64 << 31) as f64) * 100.0 < loss
        };
        let link = self.links.get_mut(&lid).unwrap();
        let start = now.max(link.busy_until[dir]);
        link.busy_until[dir] = start + tx;
        let t_end = start + tx + link.delay_us;
        let id = self.rt.next_trace;
        self.rt.next_trace += 1;
        if self.rt.trace.back().map(|t| t.id + 1 != id).unwrap_or(false) {
            self.rt.trace.clear();
        }
        self.rt.trace.push_back(TraceRecord {
            id,
            link: lid,
            from: (dev, port),
            to,
            t_start: start,
            t_end,
            frame: frame.clone(),
            status: TraceStatus::InFlight,
            cause,
        });
        while self.rt.trace.len() > MAX_TRACE {
            if self.rt.trace.front().map(|t| t.status == TraceStatus::InFlight).unwrap_or(false) {
                break;
            }
            self.rt.trace.pop_front();
        }
        self.rt.seq += 1;
        let seq = self.rt.seq;
        self.rt.events.insert(seq, Arrival { trace_id: id, to, frame, lost });
        self.rt.queue.push(Reverse((t_end, seq)));
        self.rt.frames_sent += 1;
    }

    fn push_log(&mut self, device: Option<DeviceId>, layer: Layer, text: impl Into<String>, trace: Option<u64>) {
        self.rt.logs.push_back(LogEntry { time: self.rt.now, device, layer, text: text.into(), trace });
        while self.rt.logs.len() > MAX_LOG {
            self.rt.logs.pop_front();
        }
    }

    /// Run `f` on a device and commit everything it produced.
    pub fn run_device<R>(
        &mut self,
        id: DeviceId,
        cause: Option<u64>,
        f: impl FnOnce(&mut Device, &mut Ctx) -> R,
    ) -> Option<R> {
        let dev = self.devices.get_mut(&id)?;
        let mut ctx = Ctx::new(self.rt.now);
        ctx.dev_name = dev.name.clone();
        ctx.port_up = dev
            .ports
            .iter()
            .map(|p| p.enabled && p.link.and_then(|l| self.links.get(&l)).map(|l| l.up).unwrap_or(false))
            .collect();
        let r = f(dev, &mut ctx);
        dev.flush_ip(&mut ctx);
        for (layer, text) in ctx.logs {
            self.push_log(Some(id), layer, text, cause);
        }
        for (port, frame) in ctx.out {
            self.transmit(id, port, frame, cause);
        }
        self.rt.bridge_out.extend(ctx.bridge_out);
        Some(r)
    }

    /// Run a closure against a device's IP stack (ping, http, dhcp…).
    pub fn run_ip<R>(&mut self, id: DeviceId, f: impl FnOnce(&mut IpNode, &mut Ctx) -> R) -> Option<R> {
        self.run_device(id, None, |d, ctx| d.with_ip(ctx, f)).flatten()
    }

    fn deliver(&mut self, seq: u64) {
        let Some(ev) = self.rt.events.remove(&seq) else { return };
        let (dev, port) = ev.to;
        // the link may have been removed or taken down while in flight
        let link_ok = self
            .trace_get(ev.trace_id)
            .map(|t| self.links.get(&t.link).map(|l| l.up).unwrap_or(false))
            .unwrap_or(true);
        if !link_ok || !self.devices.contains_key(&dev) {
            if let Some(t) = self.trace_get_mut(ev.trace_id) {
                t.status = TraceStatus::Dropped("リンク断".into());
            }
            self.rt.frames_dropped += 1;
            return;
        }
        if ev.lost {
            if let Some(t) = self.trace_get_mut(ev.trace_id) {
                t.status = TraceStatus::Dropped("回線エラーで消失 (ロス率設定)".into());
            }
            self.rt.frames_dropped += 1;
            return;
        }
        if let Some(t) = self.trace_get_mut(ev.trace_id) {
            t.status = TraceStatus::Delivered;
        }
        let tid = Some(ev.trace_id);
        self.run_device(dev, tid, |d, ctx| d.receive(ctx, port, ev.frame));
    }

    fn tick_all(&mut self) {
        let ids: Vec<DeviceId> = self.devices.keys().copied().collect();
        for id in ids {
            self.run_device(id, None, |d, ctx| d.tick(ctx));
        }
    }

    /// Advance simulation time to `t`, processing every event on the way.
    pub fn advance_to(&mut self, t: SimTime) {
        self.poll_bridge();
        let mut budget = 200_000usize;
        loop {
            let next_ev = self.rt.queue.peek().map(|Reverse((tt, _))| *tt);
            let next_tick = self.rt.next_tick;
            match next_ev {
                Some(te) if te <= t && te <= next_tick => {
                    let Reverse((te, seq)) = self.rt.queue.pop().unwrap();
                    self.rt.now = self.rt.now.max(te);
                    self.deliver(seq);
                }
                _ if next_tick <= t => {
                    self.rt.now = self.rt.now.max(next_tick);
                    self.rt.next_tick = next_tick + TICK;
                    self.tick_all();
                }
                _ => break,
            }
            budget -= 1;
            if budget == 0 {
                break;
            }
        }
        self.rt.now = self.rt.now.max(t);
        self.bridge_out_flush();
    }

    /// Process exactly one frame arrival (single-step mode). Returns false
    /// when nothing is queued.
    pub fn step_event(&mut self) -> bool {
        self.poll_bridge();
        let Some(Reverse((te, _))) = self.rt.queue.peek().copied() else {
            return false;
        };
        // run timers up to the event first
        while self.rt.next_tick <= te {
            self.rt.now = self.rt.now.max(self.rt.next_tick);
            self.rt.next_tick += TICK;
            self.tick_all();
        }
        if let Some(Reverse((te, seq))) = self.rt.queue.pop() {
            self.rt.now = self.rt.now.max(te);
            self.deliver(seq);
        }
        self.bridge_out_flush();
        true
    }

    pub fn next_event_time(&self) -> Option<SimTime> {
        self.rt.queue.peek().map(|Reverse((t, _))| *t)
    }

    // ------------------------------------------------------------------
    // user actions
    // ------------------------------------------------------------------

    /// Ping `target` (IP address or host name) from `dev`.
    pub fn ping(&mut self, dev: DeviceId, target: impl std::fmt::Display, count: u16) {
        self.ping_ex(dev, target, count, 32, false);
    }

    /// Ping with a payload size and the Don't Fragment flag.
    pub fn ping_ex(&mut self, dev: DeviceId, target: impl std::fmt::Display, count: u16, size: usize, df: bool) {
        let t = target.to_string();
        self.run_ip(dev, |ip, ctx| {
            ip.run_target(ctx, &t, AfterResolve::Ping { count, size, df, notify: None });
        });
    }

    pub fn traceroute(&mut self, dev: DeviceId, target: impl std::fmt::Display) {
        let t = target.to_string();
        self.run_ip(dev, |ip, ctx| {
            ip.run_target(ctx, &t, AfterResolve::Trace { notify: None });
        });
    }

    pub fn http_get(&mut self, dev: DeviceId, target: impl std::fmt::Display, port: u16) {
        let t = target.to_string();
        self.run_ip(dev, |ip, ctx| {
            ip.run_target(ctx, &t, AfterResolve::Http { port, path: "/".into() });
        });
    }

    /// HTTP GET of a given path (e.g. "/download/100000" for bulk data).
    pub fn http_get_path(&mut self, dev: DeviceId, target: impl std::fmt::Display, port: u16, path: &str) {
        let t = target.to_string();
        let path = path.to_string();
        self.run_ip(dev, |ip, ctx| {
            ip.run_target(ctx, &t, AfterResolve::Http { port, path });
        });
    }

    /// Resolve a name through DNS (result appears in the log).
    pub fn nslookup(&mut self, dev: DeviceId, name: impl std::fmt::Display) {
        let t = name.to_string();
        self.run_ip(dev, |ip, ctx| {
            ip.run_target(ctx, &t, AfterResolve::Lookup { notify: None, qtype: crate::dns::TYPE_A });
        });
    }

    /// Look up a record of type `qtype` (e.g. "MX"; an IP address does a
    /// reverse PTR lookup). The result appears in the log.
    pub fn nslookup_type(&mut self, dev: DeviceId, name: impl std::fmt::Display, qtype: &str) {
        let t = name.to_string();
        let q = crate::dns::type_from_name(qtype).unwrap_or(crate::dns::TYPE_A);
        self.run_ip(dev, |ip, ctx| {
            ip.run_target(ctx, &t, AfterResolve::Lookup { notify: None, qtype: q });
        });
    }

    pub fn dhcp_renew(&mut self, dev: DeviceId, iface: usize) {
        self.run_ip(dev, |ip, ctx| ip.dhcp_start(ctx, iface));
    }

    /// Start DHCP on every interface configured as a DHCP client.
    pub fn start_dhcp_clients(&mut self) {
        let todo: Vec<(DeviceId, usize)> = self
            .devices
            .values()
            .filter_map(|d| d.ip.as_ref().map(|ip| (d.id, ip)))
            .flat_map(|(id, ip)| {
                ip.ifaces
                    .iter()
                    .enumerate()
                    .filter(|(_, i)| i.dhcp_client && i.addr.is_none())
                    .map(move |(n, _)| (id, n))
                    .collect::<Vec<_>>()
            })
            .collect();
        for (d, i) in todo {
            self.dhcp_renew(d, i);
        }
    }

    // ------------------------------------------------------------------
    // bridge to the real world
    // ------------------------------------------------------------------

    /// All bridge mappings configured on Internet devices.
    pub fn bridge_mappings(&self) -> Vec<(DeviceId, usize, crate::bridge::BridgeMapping)> {
        self.devices
            .values()
            .filter_map(|d| d.ip.as_ref().map(|ip| (d.id, ip)))
            .flat_map(|(id, ip)| ip.bridge.iter().enumerate().map(move |(i, m)| (id, i, m.clone())))
            .collect()
    }

    /// Start/stop real listeners to match the configuration.
    pub fn sync_bridge(&mut self, enabled: bool) {
        let wanted = if enabled { self.bridge_mappings() } else { vec![] };
        self.rt.bridge.sync(&wanted);
    }

    fn poll_bridge(&mut self) {
        for ev in self.rt.bridge.poll() {
            match ev {
                BridgeIn::Accepted { conn_id, device, mapping, peer, stream } => {
                    self.rt.bridge.add_writer(conn_id, stream);
                    self.rt.bridge_conns.insert(conn_id, device);
                    let m = self
                        .devices
                        .get(&device)
                        .and_then(|d| d.ip.as_ref())
                        .and_then(|ip| ip.bridge.get(mapping))
                        .cloned();
                    match m {
                        Some(m) => {
                            let peer = peer.to_string();
                            self.run_ip(device, |ip, ctx| {
                                ip.bridge_open(ctx, conn_id, m.target_ip, m.target_port, &peer)
                            });
                        }
                        None => self.rt.bridge_out.push(BridgeOut::Close { conn_id }),
                    }
                }
                BridgeIn::Data { conn_id, data } => {
                    if let Some(&id) = self.rt.bridge_conns.get(&conn_id) {
                        self.run_ip(id, |ip, ctx| ip.bridge_data(ctx, conn_id, &data));
                    }
                }
                BridgeIn::Closed { conn_id } => {
                    if let Some(id) = self.rt.bridge_conns.remove(&conn_id) {
                        self.run_ip(id, |ip, ctx| ip.bridge_close(ctx, conn_id));
                    }
                }
                BridgeIn::ListenError { device, error, .. } => {
                    self.log(Some(device), Layer::Sys, format!("外部接続の待受エラー: {error}"));
                }
            }
        }
    }

    fn bridge_out_flush(&mut self) {
        let out = std::mem::take(&mut self.rt.bridge_out);
        if !out.is_empty() {
            self.rt.bridge.deliver(out);
        }
    }
}
