//! Follow a simulated packet from device to device, and its answer back.
//! Every device applies everything it has: iptables, ACLs, the stateful
//! firewall, NAPT and routing. Nothing is sent.

use super::engine::{Skb, Traversal, Verdict};
use super::sim::{answer, culprit, verdict, End, Lab, SimPacket};
use super::{Host, Pkt};
use crate::device::{Device, DeviceId, DeviceType, PortKind};
use crate::ipnode::{IpNode, L3Iface};
use crate::ipsec::SecInfo;
use crate::tunnel::TunnelKind;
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
    /// It came out of IPsec.
    sec: Option<SecInfo>,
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

/// The interface of `node` among `here` that answers for `ip`.
fn owner(node: &IpNode, ip: IpAddr, here: impl Fn(&L3Iface) -> bool) -> Option<&L3Iface> {
    let extra: Vec<usize> = node.extra_ips().filter(|x| ip == x.1).map(|x| x.0).collect();
    node.ifaces.iter().enumerate().find(|(n, i)| {
        i.enabled && here(i) && (extra.contains(n) || i.addr.is_some_and(|a| a.addr == ip) || i.addr6.is_some_and(|a| a.addr == ip))
    }).map(|x| x.1)
}

/// Ports of the switch that a frame in `vlan` leaves through.
fn ports_out(d: &Device, vlan: u16, except: Option<usize>) -> Vec<(usize, Option<u16>)> {
    let Some(sw) = &d.switch else { return vec![] };
    (0..d.ports.len())
        .filter(|p| d.ports[*p].kind == PortKind::Cable && d.logical_port(*p) == *p || d.ports[*p].kind == PortKind::Virtual && d.ports[*p].enabled)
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
            let from = &self.devices[&dev];
            let port = from.lag_of(port).and_then(|l| l.active_ports().first().copied()).unwrap_or(port);
            let Some(p) = from.ports.get(port) else { continue };
            if let Some(v) = from.ip.as_ref().and_then(|ip| ip.vxlans.iter().find(|v| v.port == port)) {
                // a VXLAN: on to the same segment of the other ends
                for r in &v.remotes {
                    let Some((id, ip)) = self.machine_at((*r).into()) else { continue };
                    let (Some(far), Some(sw)) = (ip.vxlans.iter().find(|x| x.vni == v.vni), &self.devices[&id].switch) else { continue };
                    let Some(vlan) = vlan_in(&sw.mode(far.port), tag) else { continue };
                    let mut on = wire.clone();
                    on.push(format!("{} (VXLAN {})", self.devices[&id].name, v.vni));
                    if let Some(s) = owner(ip, next, |i| i.port.is_none() && i.vlan == Some(vlan)) {
                        return Ok(Arrival { device: id, iif: Some(s.name.clone()), mac: i.mac, physin: None, wire: on, sec: None });
                    }
                    queue.extend(ports_out(&self.devices[&id], vlan, Some(far.port)).into_iter().map(|(p, t)| (id, p, t, on.clone())));
                }
                continue;
            }
            let link = p.link.and_then(|l| self.links.get(&l));
            let cable = link.filter(|l| l.up && p.enabled).and_then(|l| l.other(dev, port));
            let peers = if p.kind.cabled() { cable.into_iter().map(|(d, p)| (d, p, tag)).collect() } else { self.wireless_peers(dev, port, tag) };
            if peers.is_empty() {
                let why = if p.kind == PortKind::Radio { "AP に接続していないか、Web ログインがまだ" } else { "リンクダウン" };
                if p.kind != PortKind::Virtual {
                    dead.get_or_insert_with(|| format!("{} の {} は{why}", self.devices[&dev].name, p.name));
                }
                continue;
            }
            for (peer, pin, tag) in peers {
            let Some(d) = self.devices.get(&peer).filter(|d| d.ports.get(pin).is_some_and(|p| p.enabled)) else { continue };
            let pin = d.logical_port(pin);
            let arrived = |iif: &str, physin: Option<String>, wire: Vec<String>| Arrival { device: peer, iif: Some(iif.into()), mac: i.mac, physin, wire, sec: None };
            let mut on = wire.clone();
            on.push(d.name.clone());
            if d.dtype == DeviceType::Hub {
                queue.extend((0..d.ports.len()).filter(|p| *p != pin).map(|p| (peer, p, tag, on.clone())));
            } else if let Some(sw) = d.switch.as_ref().filter(|_| matches!(d.ports[pin].kind, PortKind::Cable | PortKind::Virtual)) {
                let Some(v) = vlan_in(&sw.mode(pin), tag) else { continue };
                if sw.port_state(pin, v) != PortState::Forwarding {
                    continue;
                }
                let svi = d.ip.as_ref().and_then(|ip| owner(ip, next, |i| i.port.is_none() && i.vlan == Some(v)));
                if let Some(s) = svi {
                    return Ok(arrived(&s.name, Some(d.ports[pin].name.clone()), wire));
                }
                queue.extend(ports_out(d, v, Some(pin)).into_iter().map(|(p, t)| (peer, p, t, on.clone())));
                if d.stations_talk(pin) {
                    queue.push_back((peer, pin, tag, on.clone()));
                }
            } else if let Some(x) = d.ip.as_ref().and_then(|ip| owner(ip, next, |i| i.port == Some(pin) && i.vlan == tag)) {
                return Ok(arrived(&x.name, None, wire));
            }
            }
        }
        let why = dead.map(|d| format!(" ({d})")).unwrap_or_default();
        Err(format!("{} の先に {next} を持つ機器が見つからない{why}", i.name))
    }

    /// The device that has an address.
    fn machine_at(&self, ip: IpAddr) -> Option<(DeviceId, &IpNode)> {
        self.devices.values().filter_map(|d| Some((d.id, d.ip.as_ref()?))).find(|(_, n)| owner(n, ip, |_| true).is_some())
    }

    /// A packet that leaves through a tunnel comes out at its other end.
    /// None: it leaves as it is. (The outer packet's way is not followed.)
    fn through_tunnel(&self, from: DeviceId, ifx: usize, p: &Pkt, sec: Option<SecInfo>) -> Option<Result<Arrival, String>> {
        let node = self.devices[&from].ip.as_ref()?;
        let arrive = |device: DeviceId, iif: String, how: String, sec| {
            Some(Ok(Arrival { device, iif: Some(iif), mac: crate::MacAddr::ZERO, physin: None, wire: vec![how], sec }))
        };
        if let Some(s) = sec {
            let name = &node.ipsec.get(s.conn)?.name;
            let far = self.devices.values().filter_map(|d| Some((d.id, d.ip.as_ref()?))).find(|(_, n)| s.spi != 0 && n.ipsec_spis().iter().any(|x| x.0 == s.spi));
            let Some((id, n)) = far else { return Some(Err(format!("IPsec {name} が確立していない"))) };
            let spi = |x: &(u32, u32)| x.0 == s.spi;
            let conn = (0..n.ipsec.len()).find(|c| n.ipsec_conn_spis(*c).iter().any(spi)).unwrap_or(0);
            let iif = n.ifaces.iter().find(|i| i.addr.is_some_and(|a| a.addr == s.dst)).or_else(|| n.ifaces.iter().find(|i| i.port.is_some())).or(n.ifaces.first())?;
            return arrive(id, iif.name.clone(), format!("IPsec {name}"), Some(SecInfo { conn, ..s }));
        }
        let t = node.tunnel_of(ifx)?;
        let how = format!("{} {}", t.kind.name(), t.iface);
        if let TunnelKind::WireGuard(w) = &t.kind {
            let Pkt::V4(p) = p else { return Some(Err("WireGuard の AllowedIPs にない".into())) };
            let peer = w.peers.iter().filter_map(|x| Some((x.allowed.iter().filter(|a| a.contains(p.dst)).map(|a| a.prefix).max()?, x))).max_by_key(|x| x.0);
            let Some((_, peer)) = peer else { return Some(Err(format!("{}: {} を AllowedIPs に持つピアがない", t.iface, p.dst))) };
            if !node.wg_up(&t.iface, &peer.public_key, self.rt.now) && peer.endpoint.is_none() {
                return Some(Err(format!("{}: 相手がまだ接続していない", t.iface)));
            }
            for d in self.devices.values() {
                let Some(n) = &d.ip else { continue };
                for x in &n.tunnels {
                    let TunnelKind::WireGuard(far) = &x.kind else { continue };
                    if far.public_key() == peer.public_key {
                        let ok = far.peers.iter().any(|q| q.public_key == w.public_key() && q.allowed.iter().any(|a| a.contains(p.src)));
                        if !ok {
                            return Some(Err(format!("{} の AllowedIPs に {} がない", d.name, p.src)));
                        }
                        return arrive(d.id, x.iface.clone(), how, None);
                    }
                }
            }
            return Some(Err(format!("{}: この公開鍵を持つ機器がない", t.iface)));
        }
        let Some((id, n)) = self.machine_at(t.remote.into()) else { return Some(Err(format!("{}: 相手 {} を持つ機器がない", t.iface, t.remote))) };
        let far = n.tunnels.iter().find(|x| x.kind == t.kind && node.is_my_ip(x.remote));
        match far {
            Some(x) => arrive(id, x.iface.clone(), how, None),
            None => Some(Err(format!("{} に {} の相手側の設定がない", self.devices[&id].name, t.iface))),
        }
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
                        skb.sec_in = at.sec.take();
                        lab.received(&mut skb)
                    }
                };
                let p = skb.p.clone();
                let sec = skb.sec_out.clone();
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
                    End::Sent(out, hop) => match self.through_tunnel(d.id, *out, &p, sec).unwrap_or_else(|| self.neighbour(d.id, *out, *hop)) {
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
        let start = Arrival { device: from, iif: pkt.iif.clone(), mac, physin: None, wire: vec![], sec: None };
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
        let back = Arrival { device: to, iif: None, mac, physin: None, wire: vec![], sec: None };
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
