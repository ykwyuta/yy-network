//! The discrete-event simulation engine: devices, links, event queue, packet
//! trace and event log.

use crate::bridge::{BoundPrivateEndpoint, BridgeIn, BridgeOut, BridgeRuntime, UdpTarget};
use crate::device::{Ctx, Device, DeviceId, DeviceType, PortKind};
use crate::resolver::AfterResolve;
use crate::ipnode::IpNode;
use crate::packet::{EtherPayload, EthernetFrame};
use crate::wifi::{self, Air, WifiKind};
use crate::{SimTime, MS};
use crate::nat::NatProto;
use crate::observability::{CommandTrace, ExternalFlow, ExternalKey, ExternalMonitor};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, VecDeque};
use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type LinkId = u32;

const CLASSES: [&str; 4] = ["背景 (CS1)", "標準", "映像・制御 (CS3〜)", "音声 (EF)"];

/// The queue of a frame, from its DSCP.
fn importance(f: &EthernetFrame) -> usize {
    let dscp = match &f.payload {
        EtherPayload::Ipv4(p) => p.dscp,
        EtherPayload::Ipv6(p) => p.dscp,
        // (what keeps the network running)
        EtherPayload::Bpdu(_) | EtherPayload::Raw { .. } | EtherPayload::Arp(_) => 48,
        EtherPayload::Wifi(_) => 0,
    };
    match dscp {
        40..=47 => 3,
        24.. => 2,
        8 => 0,
        _ => 1,
    }
}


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

/// Frames waiting for a busy cable, by importance (the last one is the most important).
type Waiting = [VecDeque<(EthernetFrame, Option<u64>)>; 4];

struct Arrival {
    trace_id: u64,
    to: (DeviceId, usize),
    frame: EthernetFrame,
    lost: bool,
    /// For the air: how it was sent, in case it has to be sent again.
    sent: Option<Sent>,
}

struct Sent {
    from: DeviceId,
    port: usize,
    channel: u16,
    power: f32,
    signal: f32,
    start: SimTime,
    attempt: u8,
    cause: Option<u64>,
}

/// A wireless transmission that keeps its channel busy.
struct Sending {
    from: DeviceId,
    channel: u16,
    pos: [f32; 2],
    power: f32,
    start: SimTime,
    end: SimTime,
}

/// The "link" of frames that travel through the air.
pub const AIR: LinkId = LinkId::MAX;

#[derive(Default)]
pub struct NetRuntime {
    tls: std::sync::Arc<crate::tls::LabTls>,
    psk: crate::wifi::PskCache,
    /// Transmissions in the air.
    air: Vec<Sending>,
    pub now: SimTime,
    queue: BinaryHeap<Reverse<(SimTime, u64)>>,
    events: HashMap<u64, Arrival>,
    /// Senders with priorities: (link, direction).
    waiting: HashMap<(LinkId, usize), Waiting>,
    /// When the frames lined up for a cable start to leave.
    line: HashMap<(LinkId, usize), VecDeque<SimTime>>,
    /// The moments when such a cable becomes free.
    wakes: HashMap<u64, (LinkId, usize)>,
    /// What they sent and dropped, by importance.
    pub qos: BTreeMap<(LinkId, usize), [(u64, u64); 4]>,
    seq: u64,
    pub trace: VecDeque<TraceRecord>,
    pub logs: VecDeque<LogEntry>,
    next_trace: u64,
    in_flight: BTreeSet<u64>,
    next_tick: SimTime,
    pub bridge: BridgeRuntime,
    pub external_monitor: ExternalMonitor,
    pub(crate) command_traces: HashMap<DeviceId, CommandTrace>,
    bridge_out: Vec<BridgeOut>,
    bridge_conns: HashMap<u64, DeviceId>,
    private_endpoints: HashMap<DeviceId, Arc<[BoundPrivateEndpoint]>>,
    pub frames_sent: u64,
    pub frames_dropped: u64,
    /// Wireless receptions spoiled by a sender the other one cannot hear.
    pub collisions: u64,
    overload_logged: SimTime,
    rng: u64,
    /// Incremented every time the topology/config changes (for the GUI).
    pub revision: u64,
}

impl NetRuntime {
    /// The secrets of all TLS connections in the simulation.
    pub fn keys(&self) -> std::sync::Arc<crate::analyze::KeyStore> {
        self.tls.keys.clone()
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct Network {
    pub devices: BTreeMap<DeviceId, Device>,
    pub links: BTreeMap<LinkId, Link>,
    next_id: u32,
    /// What is in the way of the radio waves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub walls: Vec<wifi::Wall>,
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
        self.rt.command_traces.remove(&id);
        if let Some(bindings) = self.rt.private_endpoints.remove(&id) {
            for &bind in bindings.iter() {
                self.disconnect_private_endpoint(id, bind);
            }
            self.bridge_out_flush();
        }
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
            let port = dev.ports.get(p).filter(|p| p.kind.cabled()).ok_or("ポートが存在しません")?;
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
        if let Some(i) = dev.ports.iter().position(|p| p.link.is_none() && p.kind.cabled()) {
            return Ok(i);
        }
        if dev.dtype == DeviceType::Smartphone {
            return Err(format!("{} は無線でつなぐ機器です (電波の届く場所にアクセスポイントを置いてください)", dev.name));
        }
        if matches!(dev.dtype, DeviceType::Pc | DeviceType::Server | DeviceType::Laptop) {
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
            if d.ip.is_none() && d.dtype == DeviceType::Switch {
                d.ip = Device::new(id, d.dtype, String::new(), d.pos).ip; // (from before they had one)
            }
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

    /// Clear all dynamic state (tables, connections, trace) but keep config.
    pub fn reset_runtime(&mut self) {
        let mut bridge = std::mem::take(&mut self.rt.bridge);
        bridge.close_connections();
        let rev = self.rt.revision;
        let (tls, psk) = (self.rt.tls.clone(), self.rt.psk.clone());
        self.rt = NetRuntime { bridge, tls, psk, revision: rev + 1, ..Default::default() };
        for d in self.devices.values_mut() {
            d.restart();
            if let Some(ip) = &mut d.ip {
                ip.rt.restarted = false;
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
        let drop_count = self.rt.trace.front().and_then(|front| {
            self.rt.in_flight.range(front.id..).next().map(|first| (first - front.id) as usize)
        }).unwrap_or(self.rt.trace.len());
        self.rt.trace.drain(..drop_count);
        self.rt.logs.clear();
    }

    /// Frames currently travelling on a wire.
    pub fn in_flight(&self) -> impl Iterator<Item = &TraceRecord> {
        self.rt.in_flight.iter().rev().filter_map(|&id| self.trace_get(id))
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
        if !p.live() {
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
            self.record_trace(TraceRecord {
                id: 0, link: lid, from: (dev, port), to,
                t_start: now, t_end: now, frame, cause,
                status: TraceStatus::Dropped("リンク断".into()),
            });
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
        if d.qos {
            let (limit, class) = (link.queue_frames as usize, importance(&frame));
            let q = &mut self.rt.waiting.entry((lid, dir)).or_default()[class];
            let count = &mut self.rt.qos.entry((lid, dir)).or_default()[class];
            if limit > 0 && q.len() >= limit {
                count.1 += 1;
                self.rt.frames_dropped += 1;
                self.push_log(Some(dev), Layer::Phy, format!("{pname}: {} のキューが満杯 → テールドロップ", CLASSES[class]), cause);
                return;
            }
            count.0 += 1;
            q.push_back((frame, cause));
            return self.send_waiting(lid, dir);
        }
        let qf = link.queue_frames;
        let line = self.rt.line.entry((lid, dir)).or_default();
        while line.front().is_some_and(|t| *t <= now) {
            line.pop_front();
        }
        if qf > 0 && line.len() >= qf as usize {
            self.rt.frames_dropped += 1;
            self.push_log(Some(dev), Layer::Phy, format!("{pname}: 送信キューが満杯 ({qf} フレーム) → テールドロップ (輻輳)"), cause);
            return;
        }
        self.put_on_wire(lid, dir, frame, cause);
    }

    /// The most important frame goes first, as soon as the cable is free.
    fn send_waiting(&mut self, lid: LinkId, dir: usize) {
        let Some(link) = self.links.get(&lid) else {
            self.rt.waiting.remove(&(lid, dir));
            return;
        };
        let free = link.busy_until[dir];
        let Some(q) = self.rt.waiting.get_mut(&(lid, dir)) else { return };
        if free <= self.rt.now {
            let Some((frame, cause)) = q.iter_mut().rev().find_map(VecDeque::pop_front) else { return };
            self.put_on_wire(lid, dir, frame, cause);
        }
        let left = self.rt.waiting[&(lid, dir)].iter().any(|q| !q.is_empty());
        if left && !self.rt.wakes.values().any(|w| *w == (lid, dir)) {
            let free = self.links[&lid].busy_until[dir];
            self.rt.seq += 1;
            self.rt.wakes.insert(self.rt.seq, (lid, dir));
            self.rt.queue.push(Reverse((free, self.rt.seq)));
        }
    }

    fn put_on_wire(&mut self, lid: LinkId, dir: usize, frame: EthernetFrame, cause: Option<u64>) {
        let now = self.rt.now;
        let Some(link) = self.links.get(&lid) else { return };
        let ((dev, port), to) = if dir == 0 { (link.a, link.b) } else { (link.b, link.a) };
        let bits = frame.wire_len() as f64 * 8.0 + 160.0; // preamble + IFG
        let tx = (bits / link.bandwidth_mbps.max(0.001)) as SimTime;
        let loss = link.loss_percent;
        if let Some(p) = self.devices.get_mut(&dev).and_then(|d| d.ports.get_mut(port)) {
            (p.count.tx, p.count.tx_bytes) = (p.count.tx + 1, p.count.tx_bytes + frame.wire_len() as u64);
        }
        let lost = loss > 0.0 && {
            (self.random() as f64 / (1u64 << 31) as f64) * 100.0 < loss
        };
        let link = self.links.get_mut(&lid).unwrap();
        let start = now.max(link.busy_until[dir]);
        link.busy_until[dir] = start + tx;
        let t_end = start + tx + link.delay_us;
        if start > now {
            self.rt.line.entry((lid, dir)).or_default().push_back(start);
        }
        let id = self.record_trace(TraceRecord {
            id: 0,
            link: lid,
            from: (dev, port),
            to,
            t_start: start,
            t_end,
            frame: frame.clone(),
            status: TraceStatus::InFlight,
            cause,
        });
        self.rt.in_flight.insert(id);
        self.rt.seq += 1;
        let seq = self.rt.seq;
        self.terminal_capture(dev, port, true, &frame);
        self.rt.events.insert(seq, Arrival { trace_id: id, to, frame, lost, sent: None });
        self.rt.queue.push(Reverse((t_end, seq)));
        self.rt.frames_sent += 1;
    }

    /// Send over the air: everybody in reach who listens gets it. Senders
    /// that hear each other on overlapping channels take turns.
    fn transmit_air(&mut self, dev: DeviceId, a: Air, cause: Option<u64>) {
        let now = self.rt.now;
        let pos = self.devices[&dev].pos;
        let EtherPayload::Wifi(w) = &a.frame.payload else { return };
        let beacon = matches!(w.kind, WifiKind::Beacon { .. }) && a.frame.dst.is_multicast();
        let band = wifi::Band::of(a.channel);
        let heard: Vec<(DeviceId, usize, f32)> = self.devices.values().filter(|d| d.id != dev && !d.dead()).filter_map(|d| {
            let port = d.hears(&a.frame, a.channel)?;
            Some((d.id, port, self.signal(a.power, band, pos, d.pos))).filter(|x| x.2 >= wifi::SENSITIVITY)
        }).collect();
        if self.rt.events.len() >= MAX_QUEUE {
            self.rt.frames_dropped += 1;
            return;
        }
        let Some(worst) = heard.iter().map(|h| h.2).reduce(f32::min) else {
            if !beacon && !a.frame.dst.is_multicast() {
                self.rt.frames_dropped += 1;
                self.push_log(Some(dev), Layer::Phy, format!("無線: {} まで電波が届かない → 消失", a.frame.dst), cause);
            }
            return;
        };
        let rate = if matches!(w.kind, WifiKind::Data { group: false, .. }) { wifi::rate(band, worst) } else { 6.0 };
        let time = 50 + (w.wire_len() as f64 * 8.0 / rate) as SimTime;
        // (the finished ones may have disturbed something that is still to arrive)
        self.rt.air.retain(|s| s.end + 250 * MS > now);
        let busy = self.rt.air.iter().filter(|s| wifi::overlap(s.channel, a.channel) && self.signal(s.power, band, s.pos, pos) >= wifi::SENSITIVITY);
        let mut start = busy.map(|s| s.end).max().unwrap_or(now).max(now);
        if a.attempt > 0 {
            // wait a random time, longer after every collision
            start += self.random() % (9 * (16 << a.attempt.min(6)));
        }
        if start - now > 200 * MS {
            self.rt.frames_dropped += 1;
            self.push_log(Some(dev), Layer::Phy, format!("無線: チャネル {} が混雑 → 送信をあきらめた", a.channel), cause);
            return;
        }
        let t_end = start + time;
        self.rt.air.push(Sending { from: dev, channel: a.channel, pos, power: a.power, start, end: t_end });
        let mut shared = None;
        for (id, port, signal) in heard {
            let mut frame = a.frame.clone();
            if let EtherPayload::Wifi(w) = &mut frame.payload {
                (w.signal, w.channel) = (signal, a.channel);
            }
            let trace_id = shared.unwrap_or_else(|| {
                let to = if beacon { (dev, a.port) } else { (id, port) };
                self.record_trace(TraceRecord { id: 0, link: AIR, from: (dev, a.port), to, t_start: start, t_end, frame: frame.clone(), status: TraceStatus::InFlight, cause })
            });
            if beacon {
                shared = Some(trace_id);
            }
            self.rt.in_flight.insert(trace_id);
            self.rt.seq += 1;
            let seq = self.rt.seq;
            self.rt.events.insert(seq, Arrival { trace_id, to: (id, port), frame, lost: false, sent: Some(Sent { from: dev, port: a.port, channel: a.channel, power: a.power, signal, start, attempt: a.attempt, cause }) });
            self.rt.queue.push(Reverse((t_end, seq)));
            self.rt.frames_sent += 1;
        }
    }

    fn random(&mut self) -> u64 {
        self.rt.rng = self.rt.rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.rt.rng >> 33
    }

    /// Received power in dBm, walls included.
    pub fn signal(&self, power: f32, band: wifi::Band, a: [f32; 2], b: [f32; 2]) -> f32 {
        wifi::signal(power, band, a, b) - self.walls.iter().filter(|w| w.between(a, b)).map(|w| w.material.loss(band)).sum::<f32>()
    }

    /// How far a signal reaches in a direction before it falls to `level`.
    pub fn reach(&self, power: f32, band: wifi::Band, level: f32, from: [f32; 2], angle: f32) -> f32 {
        let (dx, dy) = (angle.cos(), angle.sin());
        let free = wifi::range(power, band, level);
        // where the ray meets the walls: (distance, loss)
        let mut hits: Vec<(f32, f32)> = self.walls.iter().filter_map(|w| {
            let (ex, ey) = (w.b[0] - w.a[0], w.b[1] - w.a[1]);
            let (ox, oy) = (w.a[0] - from[0], w.a[1] - from[1]);
            let det = dx * ey - dy * ex;
            let (t, u) = ((ox * ey - oy * ex) / det, (ox * dy - oy * dx) / det);
            (det.abs() > 1e-6 && t > 0.0 && t < free && (0.0..=1.0).contains(&u)).then(|| (t, w.material.loss(band)))
        }).collect();
        hits.sort_by(|a, b| a.0.total_cmp(&b.0));
        let (mut lost, mut reach) = (0.0, free);
        for (t, loss) in hits {
            if t >= reach {
                break;
            }
            lost += loss;
            reach = wifi::range(power - lost, band, level).max(t);
        }
        reach
    }

    /// Did somebody whom the sender cannot hear disturb this transmission?
    fn collided(&self, to: DeviceId, s: &Sent, end: SimTime) -> Option<DeviceId> {
        let (band, pos) = (wifi::Band::of(s.channel), self.devices[&to].pos);
        self.rt.air.iter().find(|o| {
            o.from != s.from && o.from != to && o.start < end && o.end > s.start && wifi::overlap(o.channel, s.channel)
                // (a much stronger signal gets through)
                && self.signal(o.power, band, o.pos, pos) > (s.signal - 10.0).max(wifi::SENSITIVITY)
        }).map(|o| o.from)
    }

    fn record_trace(&mut self, mut trace: TraceRecord) -> u64 {
        let id = self.rt.next_trace;
        self.rt.next_trace += 1;
        trace.id = id;
        if self.rt.trace.back().is_some_and(|t| t.id + 1 != id) {
            self.rt.trace.clear();
        }
        self.rt.trace.push_back(trace);
        while self.rt.trace.len() > MAX_TRACE {
            if self.rt.trace.front().map(|t| t.status == TraceStatus::InFlight).unwrap_or(false) {
                break;
            }
            self.rt.trace.pop_front();
        }
        id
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
        let cables: Vec<bool> = self.devices.get(&id)?.ports.iter().map(|p| p.link.is_some_and(|l| self.carrier(l))).collect();
        let dev = self.devices.get_mut(&id)?;
        let mut ctx = Ctx::new(self.rt.now);
        ctx.trace_cause = cause;
        ctx.tls = self.rt.tls.clone();
        ctx.psk = self.rt.psk.clone();
        if self.rt.bridge.enabled {
            ctx.private_endpoints = self.rt.private_endpoints.get(&id).cloned();
            ctx.internet_egress = dev.dtype == DeviceType::Internet
                && dev.ip.as_ref().is_some_and(|ip| ip.bridge_egress);
            if dev.dtype == DeviceType::Internet || ctx.private_endpoints.is_some() {
                ctx.bridge_device = Some(id);
                ctx.bridge_ids = Some(self.rt.bridge.ids());
            }
        }
        ctx.dev_name = dev.name.clone();
        ctx.phys_up = dev
            .ports
            .iter()
            .zip(cables)
            .map(|(p, cable)| p.live() && (p.kind == PortKind::Virtual || p.kind == PortKind::Radio && dev.wifi_connected() || cable))
            .collect();
        ctx.port_up = dev.logical_up(&ctx.phys_up);
        let r = f(dev, &mut ctx);
        dev.report(&mut ctx);
        dev.flush_ip(&mut ctx);
        dev.pump(&mut ctx);
        if let Some(m) = &dev.mirror {
            m.copy(&mut ctx.out);
        }
        for i in 0..ctx.out.len() {
            let (port, frame) = &ctx.out[i];
            let name = || dev.lag_of(*port).map_or("", |l| l.name.as_str());
            let real = dev.lag_egress(*port, frame, &ctx.phys_up);
            if real.is_none() {
                let text = format!("{}: 使えるリンクがない → 送信不可", name());
                ctx.log(Layer::L2, text);
            }
            ctx.out[i].0 = real.unwrap_or(usize::MAX);
        }
        for (layer, text) in ctx.logs {
            self.push_log(Some(id), layer, text, cause);
        }
        let mut overrides = ctx.output_causes.into_iter().peekable();
        for (index, (port, frame)) in ctx.out.into_iter().enumerate() {
            while overrides.peek().is_some_and(|(range, _)| range.end <= index) {
                overrides.next();
            }
            let parent = overrides.peek().filter(|(range, _)| range.contains(&index))
                .map_or(cause, |(_, parent)| *parent);
            self.transmit(id, port, frame, parent);
        }
        for a in ctx.air {
            self.transmit_air(id, a, cause);
        }
        for event in &ctx.bridge_out {
            let info = match event {
                BridgeOut::Connect { conn_id, device, client, target, .. } => Some((
                    ExternalKey::Tcp(*conn_id), *device, *client, *target, false,
                )),
                BridgeOut::Udp { target: UdpTarget::Outside(flow), .. } => Some((
                    ExternalKey::Udp(UdpTarget::Outside(*flow)), flow.device, flow.client, flow.target, true,
                )),
                _ => None,
            };
            if let Some((key, gateway, client, target, udp)) = info {
                if !self.rt.external_monitor.contains(key) {
                    let (device, addr) = self.external_origin(cause, gateway, client);
                    self.rt.external_monitor.open(key, self.rt.now, ExternalFlow::new(device, Some(addr), target.into(), true, udp));
                }
            }
        }
        self.rt.bridge_out.extend(ctx.bridge_out);
        if let Some(trace) = self.rt.command_traces.get_mut(&id) {
            if trace.end.is_none() && self.devices.get(&id)
                .and_then(|d| d.ip.as_ref()).is_some_and(|ip| !ip.rt.terminal.busy) {
                trace.end = Some(self.rt.next_trace);
            }
        }
        Some(r)
    }

    /// Priorities of what a device sends, like `show policy-map interface`.
    pub fn show_qos(&self, id: DeviceId) -> String {
        use std::fmt::Write as _;
        let Some(d) = self.devices.get(&id) else { return String::new() };
        if !d.qos {
            return "優先制御 (QoS) は無効です: 届いた順に送ります\n".into();
        }
        let mut s = String::new();
        for (i, p) in d.ports.iter().enumerate() {
            let Some(l) = p.link.and_then(|l| self.links.get(&l)) else { continue };
            let Some(c) = self.rt.qos.get(&(l.id, usize::from(l.a != (id, i)))) else { continue };
            let _ = writeln!(s, "{}", p.name);
            for (k, (sent, lost)) in c.iter().enumerate().rev() {
                let _ = writeln!(s, "  {:<22} 送信 {sent:>8}  破棄 {lost:>6}", CLASSES[k]);
            }
        }
        if s.is_empty() { "まだ何も送っていません\n".into() } else { s }
    }

    /// Is there light on the cable? (Both ends must be on.)
    pub fn carrier(&self, link: LinkId) -> bool {
        self.links.get(&link).is_some_and(|l| l.up && [l.a, l.b].iter().all(|(d, p)| {
            self.devices.get(d).is_some_and(|d| !d.starved && (!d.off || d.wake_on_lan) && d.ports.get(*p).is_some_and(|p| p.live()))
        }))
    }

    /// The network whose web login a station still has to pass.
    pub fn waiting_portal(&self, id: DeviceId) -> Option<&wifi::Ssid> {
        let d = self.devices.get(&id).filter(|d| d.wifi_connected())?;
        let s = d.sta.as_ref()?;
        let mac = d.ports[s.port].mac;
        self.devices.values().filter_map(|a| a.ap.as_ref()).find_map(|a| {
            let c = a.rt.clients.get(&mac).filter(|c| c.up() && !a.allowed(mac))?;
            a.ssids.get(c.ssid)
        })
    }

    /// Send the form of the web login, as a browser would.
    pub fn portal_login(&mut self, id: DeviceId, user: &str, password: &str) {
        let form: String = url::form_urlencoded::Serializer::new(String::new()).append_pair("user", user).append_pair("password", password).finish();
        self.terminal_command(id, &format!("curl -d {form} http://{}/login", crate::portal::ADDRESS));
    }

    /// Run a closure against a device's IP stack (ping, http, dhcp…).
    pub fn run_ip<R>(&mut self, id: DeviceId, f: impl FnOnce(&mut IpNode, &mut Ctx) -> R) -> Option<R> {
        self.run_device(id, None, |d, ctx| d.with_ip(ctx, f)).flatten()
    }

    fn deliver(&mut self, seq: u64) {
        if let Some((link, dir)) = self.rt.wakes.remove(&seq) {
            return self.send_waiting(link, dir);
        }
        let Some(ev) = self.rt.events.remove(&seq) else { return };
        self.rt.in_flight.remove(&ev.trace_id);
        let (dev, port) = ev.to;
        // the link may have been removed or taken down while in flight
        let link_ok = self
            .trace_get(ev.trace_id)
            .map(|t| t.link == AIR || self.links.get(&t.link).is_some_and(|l| l.up))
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
        if let Some(s) = &ev.sent {
            if let Some(other) = self.collided(dev, s, self.rt.now) {
                let who = self.devices.get(&other).map_or(String::new(), |d| d.name.clone());
                let again = !ev.frame.dst.is_multicast() && s.attempt < 7;
                // (the record of a beacon is about all who hear it)
                let beacon = ev.frame.dst.is_multicast() && matches!(&ev.frame.payload, EtherPayload::Wifi(w) if matches!(w.kind, WifiKind::Beacon { .. }));
                if let Some(t) = self.trace_get_mut(ev.trace_id).filter(|_| !beacon) {
                    t.status = TraceStatus::Dropped(format!("無線の衝突 ({who} と同時に送信){}", if again { " → 再送" } else { "" }));
                }
                self.rt.collisions += 1;
                if !beacon {
                    self.push_log(Some(dev), Layer::Phy, format!("無線: {} からの受信が {who} の電波と衝突{}", ev.frame.src, if again { " → 再送を待つ" } else { " → 消失" }), Some(ev.trace_id));
                }
                if again {
                    let a = Air { port: s.port, channel: s.channel, power: s.power, frame: ev.frame, attempt: s.attempt + 1 };
                    if self.devices.contains_key(&s.from) {
                        self.transmit_air(s.from, a, s.cause);
                    }
                } else {
                    self.rt.frames_dropped += 1;
                }
                return;
            }
        }
        if self.devices[&dev].woken_by(&ev.frame) {
            self.switch_power(dev, true);
            self.push_log(Some(dev), Layer::L2, "Wake-on-LAN: 自分宛てのマジックパケット → 起動", Some(ev.trace_id));
        }
        if self.devices[&dev].dead() {
            if let Some(t) = self.trace_get_mut(ev.trace_id) {
                t.status = TraceStatus::Dropped("電源が入っていない".into());
            }
            return;
        }
        if let Some(t) = self.trace_get_mut(ev.trace_id) {
            t.status = TraceStatus::Delivered;
        }
        self.terminal_capture(dev, port, false, &ev.frame);
        if let Some(p) = self.devices.get_mut(&dev).and_then(|d| d.ports.get_mut(port)) {
            (p.count.rx, p.count.rx_bytes) = (p.count.rx + 1, p.count.rx_bytes + ev.frame.wire_len() as u64);
        }
        let tid = Some(ev.trace_id);
        self.run_device(dev, tid, |d, ctx| d.receive(ctx, port, ev.frame));
    }

    fn terminal_capture(&mut self, device: DeviceId, port: usize, outbound: bool, frame: &EthernetFrame) {
        let Some(device) = self.devices.get_mut(&device) else { return };
        if matches!(frame.payload, EtherPayload::Wifi(_)) {
            return; // the station shows what was inside
        }
        let Some(iface) = device.ports.get(port).filter(|p| p.enabled) else { return };
        if let Some(ip) = &mut device.ip {
            ip.rt.terminal.capture_frame(self.rt.now, port, &iface.name, outbound, frame);
        }
    }

    fn tick_all(&mut self) {
        self.power();
        let ids: Vec<DeviceId> = self.devices.values().filter(|d| !d.dead()).map(|d| d.id).collect();
        for id in ids {
            self.run_device(id, None, |d, ctx| d.tick(ctx));
        }
    }

    /// Tell the devices whose clock shows the real time what it is.
    pub fn set_real_time(&mut self, unix_ms: i64) {
        let ours = (crate::manage::EPOCH * 1000) as i64 + (self.rt.now / crate::MS) as i64;
        for d in self.devices.values_mut() {
            if let Some(ip) = d.ip.as_mut().filter(|i| i.manage.real_time) {
                ip.rt.manage.real = Some(unix_ms - ours);
            }
        }
    }

    /// Advance simulation time to `t`, processing every event on the way.
    pub fn advance_to(&mut self, t: SimTime) {
        self.advance(t, None);
    }

    /// Yield between events when the GUI's simulation slice expires.
    pub fn advance_slice(&mut self, t: SimTime, duration: Duration) {
        self.advance(t, Some(Instant::now() + duration));
    }

    fn advance(&mut self, t: SimTime, deadline: Option<Instant>) {
        let bridge_deadline = deadline.map(|end| end.min(Instant::now() + Duration::from_millis(1)));
        self.poll_bridge(bridge_deadline);
        let mut budget = 200_000usize;
        loop {
            let next_ev = self.rt.queue.peek().map(|Reverse((tt, _))| *tt);
            let next_tick = self.rt.next_tick;
            if next_tick > t && next_ev.is_none_or(|event| event > t) {
                self.rt.now = self.rt.now.max(t);
                break;
            }
            if budget == 0 || deadline.is_some_and(|time| Instant::now() >= time) {
                break;
            }
            match next_ev {
                Some(te) if te <= next_tick => {
                    let Reverse((te, seq)) = self.rt.queue.pop().unwrap();
                    self.rt.now = self.rt.now.max(te);
                    self.deliver(seq);
                }
                _ => {
                    self.rt.now = self.rt.now.max(next_tick);
                    self.rt.next_tick = next_tick + TICK;
                    self.tick_all();
                }
            }
            budget -= 1;
        }
        self.bridge_out_flush();
    }

    /// Process exactly one frame arrival (single-step mode). Returns false
    /// when nothing is queued.
    pub fn step_event(&mut self) -> bool {
        // no clock (and no bridge) in the browser
        let deadline = if cfg!(target_arch = "wasm32") { None } else { Some(Instant::now() + Duration::from_millis(1)) };
        self.poll_bridge(deadline);
        while let Some(Reverse((te, seq))) = self.rt.queue.peek().copied().filter(|x| self.rt.wakes.contains_key(&x.0 .1)) {
            self.rt.queue.pop();
            self.rt.now = self.rt.now.max(te);
            self.deliver(seq);
        }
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
            ip.run_target(ctx, &t, AfterResolve::Ping { count, size, df, family: None, notify: None });
        });
    }

    pub fn traceroute(&mut self, dev: DeviceId, target: impl std::fmt::Display) {
        let t = target.to_string();
        self.run_ip(dev, |ip, ctx| {
            ip.run_target(ctx, &t, AfterResolve::Trace { notify: None });
        });
    }

    pub fn http_get(&mut self, dev: DeviceId, target: impl std::fmt::Display, port: u16) {
        self.http_get_path(dev, target, port, "/");
    }

    /// HTTP GET of a given path (e.g. "/download/100000" for bulk data).
    pub fn http_get_path(&mut self, dev: DeviceId, target: impl std::fmt::Display, port: u16, path: &str) {
        let t = target.to_string();
        let path = path.to_string();
        self.run_ip(dev, |ip, ctx| {
            if let Some(proxy) = ip.http_proxy.as_deref().and_then(crate::web::parse_proxy) {
                let to = proxy.0.clone();
                let request = crate::web::WebRequest { host: t, port, path, proxy: Some(proxy), ..Default::default() };
                ip.run_target(ctx, &to, AfterResolve::Web { request, notify: None });
                return;
            }
            ip.run_target(ctx, &t, AfterResolve::Http { port, path });
        });
    }

    /// Request a URL using the simulated DNS, TCP and optional TLS stacks.
    pub fn web_get(&mut self, dev: DeviceId, url: &str) -> Result<(), String> {
        let request = crate::web::WebRequest::parse(url)?;
        self.run_ip(dev, |ip, ctx| {
            let mut request = request;
            request.proxy = ip.http_proxy.as_deref().and_then(crate::web::parse_proxy);
            let host = request.connect_to().0;
            ip.run_target(ctx, &host, AfterResolve::Web { request, notify: None });
        }).ok_or_else(|| "IP スタックを持つ機器を選んでください".to_string())
    }

    /// Public CA certificate for clients connected through the bridge.
    pub fn https_ca_pem(&self) -> Result<String, String> {
        self.rt.tls.ca_pem()
    }

    pub fn terminal_command(&mut self, dev: DeviceId, line: &str) {
        let line = line.trim();
        if line.is_empty() || !self.devices.get(&dev).and_then(|d| d.ip.as_ref())
            .is_some_and(|ip| !ip.rt.terminal.busy) {
            return;
        }
        if line != "clear" {
            self.rt.command_traces.insert(dev, CommandTrace {
                command: line.into(), start: self.rt.next_trace, end: None,
            });
        }
        let d = &self.devices[&dev];
        let words: Vec<&str> = line.split_whitespace().collect();
        let output = match words[..] {
            ["show", "qos", ..] => Some(self.show_qos(dev)),
            _ => d.device_show(&words, self.rt.now),
        };
        self.run_ip(dev, |ip, ctx| match output {
            Some(text) => {
                ip.rt.terminal.push(&format!("{} $ {line}", ctx.dev_name));
                ip.rt.terminal.push(&text);
            }
            None => ip.terminal_command(ctx, line),
        });
    }

    /// Open an address in the browser of a device.
    pub fn browse(&mut self, dev: DeviceId, address: &str) {
        self.run_ip(dev, |ip, ctx| {
            ip.browse(ctx, address, None);
            ip.cloud_run(ctx);
        });
    }

    /// Follow a link of the page.
    pub fn browser_open(&mut self, dev: DeviceId, link: &str) {
        self.run_ip(dev, |ip, ctx| ip.browser_open(ctx, link));
    }

    /// Send a form of the page.
    pub fn browser_submit(&mut self, dev: DeviceId, form: usize, values: &[(String, String)]) {
        self.run_ip(dev, |ip, ctx| ip.browser_submit(ctx, form, values));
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
            .filter_map(|d| d.ip.as_ref().map(|ip| (d, ip)))
            .flat_map(|(d, ip)| {
                let id = d.id;
                // (a wireless client asks once it is connected)
                let radio = |i: &crate::ipnode::L3Iface| i.port.and_then(|p| d.ports.get(p)).is_some_and(|p| p.kind == PortKind::Radio);
                ip.ifaces
                    .iter()
                    .enumerate()
                    .filter(|(_, i)| i.dhcp_client && i.addr.is_none() && !radio(i))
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
            .filter(|d| d.dtype == DeviceType::Internet)
            .filter_map(|d| d.ip.as_ref().map(|ip| (d.id, ip)))
            .flat_map(|(id, ip)| ip.bridge.iter().enumerate().map(move |(i, m)| (id, i, m.clone())))
            .collect()
    }

    /// Start/stop the OS relay and its listeners.
    pub fn sync_bridge(&mut self, enabled: bool) {
        if enabled {
            let mappings = self.bridge_mappings();
            self.rt.bridge.enabled = true;
            self.rt.bridge.sync(&mappings);
            self.sync_private_endpoints();
        } else {
            let was_enabled = self.rt.bridge.enabled;
            self.rt.bridge.stop_all();
            self.rt.bridge_conns.clear();
            self.rt.bridge_out.clear();
            let bindings = std::mem::take(&mut self.rt.private_endpoints);
            if was_enabled {
                self.rt.external_monitor.stop(self.rt.now);
                let gateways: Vec<_> = self.devices.values()
                    .filter(|d| d.dtype == DeviceType::Internet || bindings.contains_key(&d.id))
                    .map(|d| d.id)
                    .collect();
                for gateway in gateways {
                    self.run_ip(gateway, |ip, ctx| ip.disconnect_bridge(ctx));
                }
            }
        }
    }

    fn disconnect_private_endpoint(&mut self, id: DeviceId, bind: BoundPrivateEndpoint) {
        let server = bind.socket();
        let protocol = bind.service.protocol;
        self.rt.bridge_out.retain(|event| match event {
            BridgeOut::Connect { device, server, .. } => *device != id || !bind.matches(*server, NatProto::Tcp),
            BridgeOut::Udp { target: UdpTarget::Outside(flow), .. } => {
                flow.device != id || !bind.matches(flow.server, NatProto::Udp)
            }
            _ => true,
        });
        match protocol {
            NatProto::Tcp => { self.run_ip(id, |ip, ctx| ip.disconnect_private_tcp(ctx, server)); }
            NatProto::Udp => self.rt.bridge.close_udp_for(id, server),
        }
    }

    fn sync_private_endpoints(&mut self) {
        if !self.rt.bridge.enabled {
            return;
        }
        let current: HashMap<_, Arc<[_]>> = self.devices.values()
            .filter_map(|d| {
                let binds = d.active_private_endpoints();
                (!binds.is_empty()).then(|| (d.id, binds.into()))
            })
            .collect();
        let previous = std::mem::replace(&mut self.rt.private_endpoints, current);
        let mut changed = false;
        for (id, bindings) in previous {
            let current = self.rt.private_endpoints.get(&id).cloned();
            for &bind in bindings.iter() {
                if !current.as_deref().unwrap_or_default().contains(&bind) {
                    self.disconnect_private_endpoint(id, bind);
                    changed = true;
                }
            }
        }
        if changed {
            self.bridge_out_flush();
        }
    }

    fn poll_bridge(&mut self, deadline: Option<Instant>) {
        self.sync_private_endpoints();
        self.rt.bridge.poll_sockets(deadline);
        while deadline.is_none_or(|time| Instant::now() < time) {
            let Some(ev) = self.rt.bridge.try_event() else { break };
            match ev {
                BridgeIn::Accepted { conn_id, device, mapping, config, peer, stream } => {
                    if !self.bridge_mapping_current(device, mapping, &config) {
                        continue;
                    }
                    let (published, endpoint) = self.published_endpoint(device, &config);
                    self.rt.external_monitor.open(ExternalKey::Tcp(conn_id), self.rt.now,
                        ExternalFlow::new(published, Some(endpoint), peer, false, false));
                    if let Err(e) = self.rt.bridge.attach(conn_id, stream) {
                        self.external_status(ExternalKey::Tcp(conn_id), format!("実OS: {e}"));
                        self.log(Some(device), Layer::App, format!("外部公開TCP: {e}"));
                        continue;
                    }
                    self.external_status(ExternalKey::Tcp(conn_id), "実OS TCP 受付済み".into());
                    self.rt.bridge_conns.insert(conn_id, device);
                    self.run_ip(device, |ip, ctx| {
                        ip.bridge_open(ctx, conn_id, config.target_ip, config.target_port, &peer.to_string())
                    });
                }
                BridgeIn::Connected { conn_id, device, server, result } => {
                    if !self.rt.bridge.complete_connect(conn_id, device) {
                        continue;
                    }
                    let result = if self.bridge_egress_current(device, server, NatProto::Tcp) {
                        result.and_then(|stream| self.rt.bridge.attach(conn_id, stream)).map_err(|e| e.to_string())
                    } else {
                        Err("外向き接続は無効です".into())
                    };
                    let status = match &result {
                        Ok(()) => "実OS TCP 接続済み".into(),
                        Err(e) => format!("TCP 接続失敗: {e}"),
                    };
                    self.external_status(ExternalKey::Tcp(conn_id), status);
                    if self.run_ip(device, |ip, ctx| ip.internet_connected(ctx, conn_id, result)) == Some(true) {
                        self.rt.bridge_conns.insert(conn_id, device);
                    } else {
                        self.rt.bridge_out.push(BridgeOut::Close { conn_id });
                    }
                }
                BridgeIn::Data { conn_id, data } => {
                    if let Some(&id) = self.rt.bridge_conns.get(&conn_id) {
                        self.rt.external_monitor.update(ExternalKey::Tcp(conn_id), self.rt.now, |flow| flow.traffic(false, data.len()));
                        self.run_ip(id, |ip, ctx| ip.bridge_data(ctx, conn_id, &data));
                    }
                }
                BridgeIn::Closed { conn_id } => {
                    if let Some(&id) = self.rt.bridge_conns.get(&conn_id) {
                        self.run_ip(id, |ip, ctx| ip.bridge_close(ctx, conn_id));
                    }
                }
                BridgeIn::TcpWritten { conn_id, bytes } => {
                    self.rt.external_monitor.update(ExternalKey::Tcp(conn_id), self.rt.now, |flow| flow.traffic(true, bytes));
                }
                BridgeIn::TcpError { conn_id, error } => {
                    self.external_status(ExternalKey::Tcp(conn_id), format!("実OS: {error}"));
                }
                BridgeIn::UdpIncoming { device, mapping, config, listener, peer, data } => {
                    if self.bridge_mapping_current(device, mapping, &config)
                        && self.rt.bridge.is_current_listener(device, mapping, listener)
                    {
                        let target = std::net::SocketAddrV4::new(config.target_ip, config.target_port);
                        let key = ExternalKey::Udp(UdpTarget::Peer { device, listener, peer });
                        if !self.rt.external_monitor.contains(key) {
                            let (published, endpoint) = self.published_endpoint(device, &config);
                            self.rt.external_monitor.open(key, self.rt.now,
                                ExternalFlow::new(published, Some(endpoint), peer, false, true));
                        }
                        self.rt.external_monitor.update(key, self.rt.now, |flow| {
                            flow.traffic(false, data.len());
                            flow.status = "実OS UDP 受信".into();
                        });
                        self.run_ip(device, |ip, ctx| ip.udp_from_peer(ctx, listener, peer, target, data));
                    }
                }
                BridgeIn::UdpReturning { flow, data } => {
                    if self.bridge_egress_current(flow.device, flow.server, NatProto::Udp) {
                        self.rt.external_monitor.update(ExternalKey::Udp(UdpTarget::Outside(flow)), self.rt.now, |entry| {
                            entry.traffic(false, data.len());
                            entry.status = "実OS UDP 応答あり".into();
                        });
                        self.run_ip(flow.device, |ip, ctx| ip.udp_from_outside(ctx, flow, data));
                    }
                }
                BridgeIn::UdpReadError { flow, error } => {
                    self.external_status(ExternalKey::Udp(UdpTarget::Outside(flow)), format!("実OS UDP 受信: {error}"));
                    self.log(Some(flow.device), Layer::App, format!("外部UDP: {error}"));
                }
                BridgeIn::ListenError { device, error, .. } => {
                    self.log(Some(device), Layer::Sys, format!("外部接続の待受エラー: {error}"));
                }
                BridgeIn::UdpSent { target, result } => {
                    let key = ExternalKey::Udp(target);
                    match result {
                        Ok(bytes) => self.rt.external_monitor.update(key, self.rt.now, |flow| {
                            flow.traffic(true, bytes);
                            flow.status = "実OS UDP 送信済み".into();
                        }),
                        Err(error) => {
                            self.external_status(key, format!("実OS UDP: {error}"));
                            self.log(Some(target.device()), Layer::App, format!("外部UDP: {error}"));
                        }
                    }
                }
            }
        }
    }

    fn external_status(&mut self, key: ExternalKey, status: String) {
        self.rt.external_monitor.update(key, self.rt.now, |flow| flow.status = status);
    }

    fn bridge_mapping_current(&self, device: DeviceId, index: usize, config: &crate::bridge::BridgeMapping) -> bool {
        self.rt.bridge.enabled && self.devices.get(&device)
            .filter(|d| d.dtype == DeviceType::Internet).and_then(|d| d.ip.as_ref())
            .and_then(|ip| ip.bridge.get(index)).is_some_and(|m| m.enabled && m == config)
    }

    fn bridge_egress_current(&self, device: DeviceId, server: SocketAddrV4, protocol: NatProto) -> bool {
        self.rt.bridge.enabled && self.devices.get(&device).is_some_and(|d| {
            self.rt.private_endpoints.get(&device).is_some_and(|binds| {
                binds.iter().any(|bind| bind.matches(server, protocol))
            })
                || (d.dtype == DeviceType::Internet && d.ip.as_ref().is_some_and(|ip| ip.bridge_egress))
        })
    }

    fn bridge_out_flush(&mut self) {
        let out = std::mem::take(&mut self.rt.bridge_out);
        if !out.is_empty() {
            for event in &out {
                if let BridgeOut::Close { conn_id } = event {
                    self.rt.bridge_conns.remove(conn_id);
                    self.rt.external_monitor.finish_tcp(*conn_id, self.rt.now);
                }
            }
            self.rt.bridge.deliver(out);
        }
    }
}
