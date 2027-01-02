//! Packet analysis as in Wireshark, for what is captured in the simulated
//! network: a session copies frames from the network, follows the
//! connections in them, and takes each frame apart.

mod apps;
pub mod dissect;
pub mod filter;
mod follow;
mod keys;
pub mod stats;

pub use dissect::{Buffer, Dissection, Field, Level, Notes, Value};
pub use filter::{equals, suggest, Filter};
pub use keys::KeyStore;

use crate::addr::MacAddr;
use crate::network::{LinkId, Network, TraceRecord, TraceStatus, AIR};
use crate::packet::EtherPayload;
use crate::SimTime;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

pub type DeviceId = u32;

/// Where to listen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Point {
    #[default]
    All,
    /// Every port of a device.
    Device(DeviceId),
    Port(DeviceId, usize),
    Link(LinkId),
    Air,
}

impl Point {
    /// Frames come in here (and are not seen when they get lost before).
    fn inbound(self, t: &TraceRecord) -> bool {
        match self {
            Point::Device(d) => t.from.0 != d,
            Point::Port(d, p) => t.from != (d, p),
            _ => false,
        }
    }

    fn takes(self, t: &TraceRecord) -> bool {
        match self {
            Point::All => true,
            Point::Device(d) => t.from.0 == d || t.to.0 == d,
            Point::Port(d, p) => t.from == (d, p) || t.to == (d, p),
            Point::Link(l) => t.link == l,
            Point::Air => t.link == AIR,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub proto: &'static str,
    pub src: String,
    pub dst: String,
    pub info: String,
    /// The worst thing about it.
    pub level: Option<Level>,
    pub layers: Vec<&'static str>,
    pub eth: Option<(MacAddr, MacAddr)>,
    pub ip: Option<(IpAddr, IpAddr)>,
    pub ports: Option<(bool, u16, u16)>,
    pub expert: Vec<(Level, &'static str, String)>,
}

#[derive(Clone, Debug)]
pub struct Packet {
    pub no: usize,
    /// In the trace of the network.
    pub id: u64,
    pub time: SimTime,
    pub link: LinkId,
    pub from: (DeviceId, usize),
    pub to: (DeviceId, usize),
    pub wireless: bool,
    /// Regular traffic of switches and routers.
    pub routine: bool,
    pub data: Vec<u8>,
    pub notes: Notes,
    pub sum: Summary,
}

/// So much is kept; then the capture ends.
const MAX_PACKETS: usize = 300_000;
const MAX_BYTES: usize = 192 << 20;

#[derive(Default)]
pub struct Session {
    pub packets: Vec<Packet>,
    pub point: Point,
    pub running: bool,
    /// No room for more.
    pub full: bool,
    /// The network forgot them before we looked.
    pub missed: u64,
    /// Read TLS with the secrets of the simulation.
    decrypt: bool,
    next: u64,
    /// Packets that were followed and taken apart.
    done: usize,
    bytes: usize,
    last: Option<((DeviceId, usize), SimTime)>,
    /// Seen in the trace, but not at our place yet: (time, record).
    coming: BTreeSet<(SimTime, u64)>,
    state: follow::Follow,
    keys: Arc<KeyStore>,
    names: BTreeMap<(DeviceId, usize), String>,
    cables: BTreeMap<LinkId, String>,
    /// Changes when earlier packets get another meaning.
    pub generation: u64,
}

impl Session {
    /// `past`: also what the network still remembers.
    pub fn start(&mut self, net: &Network, point: Point, past: bool) {
        let (decrypt, generation) = (self.decrypt, self.generation);
        *self = Session { point, decrypt, generation: generation + 1, running: true, keys: net.rt.keys(), ..Default::default() };
        let end = net.rt.trace.back().map_or(0, |t| t.id + 1);
        self.next = if past { net.rt.trace.front().map_or(end, |t| t.id) } else { end };
    }

    pub fn stop(&mut self) {
        self.running = false;
    }

    /// Go on with the same capture.
    pub fn resume(&mut self, net: &Network) {
        if !self.full && Arc::ptr_eq(&self.keys, &net.rt.keys()) {
            self.running = true;
            self.next = net.rt.trace.back().map_or(0, |t| t.id + 1);
        }
    }

    /// Was this captured in this network? (Another file may be open by now.)
    pub fn belongs(&self, net: &Network) -> bool {
        Arc::ptr_eq(&self.keys, &net.rt.keys())
    }

    /// Copy what is new. True: there is more.
    pub fn pull(&mut self, net: &Network, max: usize) -> bool {
        if !self.running {
            return false;
        }
        let (Some(first), Some(last)) = (net.rt.trace.front(), net.rt.trace.back()) else { return false };
        if !self.belongs(net) || last.id + 1 < self.next {
            self.running = false;
            return false;
        }
        self.missed += first.id.saturating_sub(self.next);
        self.next = self.next.max(first.id);
        let stop = (self.next + max as u64).min(last.id + 1);
        for t in (self.next..stop).filter_map(|id| net.trace_get(id)).filter(|t| t.link != 0 && self.point.takes(t)) {
            self.coming.insert((if self.point.inbound(t) { t.t_end } else { t.t_start }, t.id));
        }
        self.next = stop;
        // what is still to come has a later time
        let until = net.trace_get(stop).map_or(net.rt.now + 1, |t| t.t_start.min(net.rt.now + 1));
        while let Some(&(time, id)) = self.coming.first().filter(|c| c.0 < until) {
            let t = net.trace_get(id);
            if let Some(t) = t.filter(|t| self.point.inbound(t)) {
                if t.status == TraceStatus::InFlight {
                    break;
                }
                if matches!(t.status, TraceStatus::Dropped(_)) {
                    self.coming.pop_first();
                    continue;
                }
            }
            self.coming.pop_first();
            let Some(t) = t else { continue };
            if t.link == AIR && self.last.replace((t.from, t.t_start)) == Some((t.from, t.t_start)) {
                // everybody in reach has a record of the same transmission
                continue;
            }
            if self.packets.len() >= MAX_PACKETS || self.bytes >= MAX_BYTES {
                self.running = false;
                self.full = true;
                break;
            }
            let (wireless, data) = match &t.frame.payload {
                EtherPayload::Wifi(f) => (true, f.radiotap(t.frame.dst, t.frame.src, f.channel)),
                _ => (false, t.frame.encode()),
            };
            for (d, p) in [t.from, t.to] {
                self.names.entry((d, p)).or_insert_with(|| net.devices.get(&d).map_or("?".into(), |x| format!("{}:{}", x.name, x.ports.get(p).map_or("?", |p| p.name.as_str()))));
            }
            if !self.cables.contains_key(&t.link) {
                let mut ends = [self.name(t.from).to_string(), self.name(t.to).to_string()];
                ends.sort();
                self.cables.insert(t.link, if t.link == AIR { "無線".into() } else { ends.join(" ― ") });
            }
            self.bytes += data.len();
            self.packets.push(Packet { no: self.packets.len() + 1, id, time, link: t.link, from: t.from, to: t.to, wireless, routine: t.frame.is_keepalive(), data, notes: Notes::default(), sum: Summary::default() });
        }
        self.running && stop <= last.id
    }

    /// Follow and take apart some of them. True: there are more.
    pub fn analyze(&mut self, max: usize) -> bool {
        let stop = (self.done + max).min(self.packets.len());
        let keys = self.keys.clone();
        for p in &mut self.packets[self.done..stop] {
            p.notes = self.state.frame(&p.data, p.wireless, p.link, p.no, p.time, self.decrypt.then_some(&keys));
            let d = dissect::dissect(&p.data, p.wireless, &p.notes);
            p.sum = Summary {
                level: d.expert.iter().map(|e| e.0).max(),
                layers: d.layers.iter().map(|l| l.name).collect(),
                proto: d.proto,
                src: d.src,
                dst: d.dst,
                info: d.info,
                eth: d.eth,
                ip: d.ip,
                ports: d.ports,
                expert: d.expert,
            };
        }
        self.done = stop;
        self.done < self.packets.len()
    }

    /// The packets that are ready to be shown.
    pub fn ready(&self) -> &[Packet] {
        &self.packets[..self.done]
    }

    pub fn get(&self, no: usize) -> Option<&Packet> {
        self.ready().get(no.checked_sub(1)?)
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn decrypting(&self) -> bool {
        self.decrypt
    }

    /// Everything has to be read again.
    pub fn set_decrypt(&mut self, on: bool) {
        if self.decrypt != on {
            self.decrypt = on;
            self.done = 0;
            self.state = Default::default();
            self.generation += 1;
        }
    }

    pub fn name(&self, at: (DeviceId, usize)) -> &str {
        self.names.get(&at).map_or("?", String::as_str)
    }

    pub fn cable(&self, l: LinkId) -> &str {
        self.cables.get(&l).map_or("?", String::as_str)
    }

    pub fn dissect(&self, p: &Packet) -> Dissection {
        dissect::dissect(&p.data, p.wireless, &p.notes)
    }

    pub fn passes(&self, f: &Filter, p: &Packet) -> bool {
        if f.is_all() {
            return true;
        }
        let d = self.dissect(p);
        let start = self.packets.first().map_or(0, |x| x.time);
        let before = p.no.checked_sub(2).and_then(|i| self.packets.get(i)).map_or(p.time, |x| x.time);
        let device = |at| self.name(at).split(':').next().unwrap_or("").to_string();
        f.test(&filter::View { p, d: &d, delta: p.time.saturating_sub(before), since: p.time.saturating_sub(start), devices: [device(p.from), device(p.to)], cable: self.cable(p.link).into() })
    }

    /// Write packets as pcapng, one interface for each place.
    pub fn write_pcapng<'a>(&self, w: &mut impl std::io::Write, packets: impl Iterator<Item = &'a Packet> + Clone) -> std::io::Result<usize> {
        let mut links: Vec<(LinkId, bool)> = packets.clone().map(|p| (p.link, p.wireless)).collect();
        links.sort_unstable();
        links.dedup();
        let names: Vec<_> = links.iter().map(|l| (if l.1 { 127 } else { 1 }, self.cable(l.0))).collect();
        crate::pcap::write(w, &names, self.decrypt.then(|| self.keys.export()).as_deref(), packets.map(|p| (links.binary_search(&(p.link, p.wireless)).unwrap_or(0), p.time, &p.data[..])))
    }
}

#[cfg(test)]
mod tests;
