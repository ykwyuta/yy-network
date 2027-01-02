//! Follow a simulated packet from device to device, and its answer back.
//! Every device applies everything it has: iptables, ACLs, the stateful
//! firewall, NAPT and routing. Nothing is sent.

use super::engine::{Skb, Traversal, Verdict};
use super::sim::{answer, culprit, verdict, End, Lab, SimPacket};
use super::{Host, Pkt};
use crate::device::{Device, DeviceId, DeviceType};
use crate::network::Network;
use crate::stp::PortState;
use crate::switch::PortMode;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::IpAddr;

const MAX_HOPS: usize = 40;

/// One device on the way.
#[derive(Clone, Debug)]
pub struct Hop {
    pub device: DeviceId,
    pub name: String,
    /// Switches and hubs crossed before it.
    pub wire: Vec<String>,
    pub packet: Traversal,
    /// What it did in a few words.
    pub result: String,
}

#[derive(Clone, Debug)]
pub struct PathResult {
    pub request: Vec<Hop>,
    /// The answer's way back; empty when the packet was not delivered.
    pub reply: Vec<Hop>,
    pub summary: String,
    /// Request and answer both arrive.
    pub works: bool,
}

/// Where a walk ended.
enum Stop {
    Arrived(DeviceId, Pkt),
    Outside,
    /// The device and the reason.
    Lost(String),
}

/// Where a packet starts or arrives.
struct Arrival {
    device: DeviceId,
    /// None: the device sends it itself.
    iif: Option<String>,
    mac: crate::MacAddr,
    physin: Option<String>,
    wire: Vec<String>,
}

fn vlan_in(mode: &PortMode, tag: Option<u16>) -> Option<u16> {
    match mode {
        PortMode::Access { vlan } => tag.is_none().then_some(*vlan),
        PortMode::Trunk { native, .. } => Some(tag.unwrap_or(*native)).filter(|v| mode.carries(*v)),
    }
}

fn tag_out(mode: &PortMode, vlan: u16) -> Option<Option<u16>> {
    mode.carries(vlan).then_some(match mode {
        PortMode::Trunk { native, .. } if *native != vlan => Some(vlan),
        _ => None,
    })
}

fn owns(i: &crate::ipnode::L3Iface, ip: IpAddr) -> bool {
    i.enabled && (i.addr.is_some_and(|a| a.addr == ip) || i.addr6.is_some_and(|a| a.addr == ip))
}

/// Ports of the switch that a frame in `vlan` leaves through.
fn ports_out(d: &Device, vlan: u16, except: Option<usize>) -> Vec<(usize, Option<u16>)> {
    let Some(sw) = &d.switch else { return vec![] };
    (0..d.ports.len())
        .filter(|p| Some(*p) != except && sw.port_state(*p, vlan) == PortState::Forwarding)
        .filter_map(|p| tag_out(&sw.mode(p), vlan).map(|t| (p, t)))
        .collect()
}

impl Network {
    /// Find the owner of `next` on the link behind an interface, through
    /// switches (VLANs and spanning tree included) and hubs.
    fn neighbour(&self, from: DeviceId, ifx: usize, next: IpAddr) -> Result<Arrival, String> {
        let d = &self.devices[&from];
        let i = &d.ip.as_ref().unwrap().ifaces[ifx];
        let mut queue: VecDeque<(DeviceId, usize, Option<u16>, Vec<String>)> = VecDeque::new();
        match (i.port, i.vlan) {
            (Some(p), tag) => queue.push_back((from, p, tag, vec![])),
            (None, Some(v)) => queue.extend(ports_out(d, v, None).into_iter().map(|(p, t)| (from, p, t, vec![]))),
            _ => {}
        }
        let mut seen = HashSet::new();
        let mut dead = None;
        while let Some((dev, port, tag, wire)) = queue.pop_front() {
            if !seen.insert((dev, port, tag)) {
                continue;
            }
            let Some(p) = self.devices[&dev].ports.get(port) else { continue };
            let link = p.link.and_then(|l| self.links.get(&l));
            let Some((peer, pin)) = link.filter(|l| l.up && p.enabled).and_then(|l| l.other(dev, port)) else {
                dead.get_or_insert_with(|| format!("{} の {} はリンクダウン", self.devices[&dev].name, p.name));
                continue;
            };
            let Some(d) = self.devices.get(&peer).filter(|d| d.ports.get(pin).is_some_and(|p| p.enabled)) else { continue };
            let arrived = |iif: &str, physin: Option<String>, wire: Vec<String>| Arrival { device: peer, iif: Some(iif.into()), mac: i.mac, physin, wire };
            let mut on = wire.clone();
            on.push(d.name.clone());
            if d.dtype == DeviceType::Hub {
                queue.extend((0..d.ports.len()).filter(|p| *p != pin).map(|p| (peer, p, tag, on.clone())));
            } else if let Some(sw) = &d.switch {
                let Some(v) = vlan_in(&sw.mode(pin), tag) else { continue };
                if sw.port_state(pin, v) != PortState::Forwarding {
                    continue;
                }
                let svi = d.ip.iter().flat_map(|ip| &ip.ifaces).find(|i| i.port.is_none() && i.vlan == Some(v) && owns(i, next));
                if let Some(s) = svi {
                    return Ok(arrived(&s.name, Some(d.ports[pin].name.clone()), wire));
                }
                queue.extend(ports_out(d, v, Some(pin)).into_iter().map(|(p, t)| (peer, p, t, on.clone())));
            } else if let Some(x) = d.ip.iter().flat_map(|ip| &ip.ifaces).find(|i| i.port == Some(pin) && i.vlan == tag && owns(i, next)) {
                return Ok(arrived(&x.name, None, wire));
            }
        }
        let why = dead.map(|d| format!(" ({d})")).unwrap_or_default();
        Err(format!("{} の先に {next} を持つ機器が見つからない{why}", i.name))
    }

    /// Try a packet through the whole network. `edited` replaces the settings
    /// of some devices, `live` starts from the current connections.
    pub fn nf_path(&self, from: DeviceId, edited: &BTreeMap<DeviceId, Host>, pkt: &SimPacket, live: bool) -> Result<PathResult, String> {
        let mut labs: BTreeMap<DeviceId, Lab> = BTreeMap::new();
        let mut walk = |mut skb: Skb, mut at: Arrival| -> (Vec<Hop>, Stop) {
            let mut hops: Vec<Hop> = vec![];
            loop {
                let Some((d, node)) = self.devices.get(&at.device).and_then(|d| Some((d, d.ip.as_ref()?))) else {
                    return (hops, Stop::Lost("IP を持たない機器です".into()));
                };
                let lab = labs.entry(d.id).or_insert_with(|| {
                    let host = edited.get(&d.id).cloned().unwrap_or_else(|| node.firewall());
                    let mut lab = Lab::new(node, &host, self.rt.now, live);
                    lab.outside &= self.rt.bridge.enabled && d.dtype == DeviceType::Internet;
                    lab
                });
                let end = match &at.iif {
                    None => lab.sent(&mut skb),
                    Some(i) => {
                        (skb.iif, skb.mac, skb.physin) = (Some(i.clone()), Some(at.mac), at.physin.take());
                        lab.received(&mut skb)
                    }
                };
                let p = skb.p.clone();
                let packet = skb.finish(self.rt.now, verdict(&end));
                let mut next = None;
                let (result, stop) = match &end {
                    End::Stopped(Verdict::Reject(w)) => {
                        let why = format!("{} が {} を返して拒否", culprit(&packet), w.name());
                        (why.clone(), Some(Stop::Lost(why)))
                    }
                    End::Stopped(_) => (culprit(&packet), Some(Stop::Lost(culprit(&packet)))),
                    End::Local if lab.listens(&p) => ("届いた".into(), Some(Stop::Arrived(d.id, p.clone()))),
                    End::Local => {
                        let why = format!("届いたが、{} 番ポートは待ち受けていない", p.ports().map_or(0, |x| x.1));
                        (why.clone(), Some(Stop::Lost(why)))
                    }
                    End::Outside => ("実際のネットワークへ".into(), Some(Stop::Outside)),
                    End::Sent(out, hop) => match self.neighbour(d.id, *out, *hop) {
                        Ok(a) => {
                            next = Some(a);
                            (format!("{} から送信", node.ifaces[*out].name), None)
                        }
                        Err(e) => (e.clone(), Some(Stop::Lost(e))),
                    },
                };
                hops.push(Hop { device: d.id, name: d.name.clone(), wire: std::mem::take(&mut at.wire), packet, result });
                if let Some(s) = stop {
                    return (hops, s);
                }
                if hops.len() >= MAX_HOPS {
                    return (hops, Stop::Lost("経路がループしています".into()));
                }
                at = next.unwrap();
                skb = Skb { full: true, ..Skb::new(p) };
            }
        };
        let first = pkt.build()?;
        let mac = first.mac.unwrap_or(crate::MacAddr::ZERO);
        let start = Arrival { device: from, iif: pkt.iif.clone(), mac, physin: None, wire: vec![] };
        let (request, stop) = walk(first, start);
        let last = request.last().map_or(String::new(), |h| h.name.clone());
        let (to, p) = match stop {
            Stop::Arrived(d, p) => (d, p),
            Stop::Outside => {
                let summary = format!("{last} から実際のネットワークへ出ます (応答はシミュレーションできません)");
                return Ok(PathResult { request, reply: vec![], summary, works: true });
            }
            Stop::Lost(why) => {
                return Ok(PathResult { summary: format!("届きません: {last} で {why}"), request, reply: vec![], works: false });
            }
        };
        let Some(a) = answer(&p) else {
            return Ok(PathResult { summary: format!("{last} に届きます (応答はありません)"), request, reply: vec![], works: true });
        };
        let back = Arrival { device: to, iif: None, mac, physin: None, wire: vec![] };
        let (reply, stop) = walk(Skb { full: true, ..Skb::new(a) }, back);
        let end = reply.last().map_or(String::new(), |h| h.name.clone());
        // the sender has no socket in the simulation, and a packet that came
        // from outside goes back there
        let home = reply.last().is_some_and(|h| h.device == from && h.packet.verdict == Verdict::Accept);
        let (works, summary) = match stop {
            _ if home => (true, format!("{last} に届き、応答も {end} に戻ります")),
            Stop::Arrived(..) | Stop::Outside => (false, format!("{last} に届きますが、応答は {end} へ行ってしまいます")),
            Stop::Lost(why) => (false, format!("{last} に届きますが、応答は {end} で止まります: {why}")),
        };
        Ok(PathResult { request, reply, summary, works })
    }
}
