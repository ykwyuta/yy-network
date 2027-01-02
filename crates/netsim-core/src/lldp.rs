//! LLDP (IEEE 802.1AB) with LLDP-MED: neighbours introduce themselves, and a
//! switch tells an IP phone which VLAN to use. Also power: PoE and Wake-on-LAN.

use crate::addr::MacAddr;
use crate::decode::Rd;
use crate::device::{Ctx, Device, DeviceType};
use crate::network::{Layer, Network};
use crate::packet::*;
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const ETHERTYPE_LLDP: u16 = 0x88cc;
const LLDP_GROUP: MacAddr = MacAddr([0x01, 0x80, 0xc2, 0, 0, 0x0e]);
const ETHERTYPE_WOL: u16 = 0x0842;
const EVERY: SimTime = 30 * SEC;
const TTL: u16 = 120;
const MED: [u8; 3] = [0x00, 0x12, 0xbb];
/// DSCP for voice (expedited forwarding).
pub const DSCP_VOICE: u8 = 46;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Neighbor {
    pub chassis: MacAddr,
    pub name: String,
    pub port: String,
    pub desc: String,
    pub addr: Option<Ipv4Addr>,
    /// Bits of the capabilities TLV.
    pub caps: u16,
    pub voice_vlan: Option<u16>,
    pub expires: SimTime,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Lldp {
    pub enabled: bool,
    #[serde(skip)]
    pub neighbors: BTreeMap<usize, Neighbor>,
    #[serde(skip)]
    next: SimTime,
    #[serde(skip)]
    sent: u32,
    #[serde(skip)]
    up: Vec<bool>,
}

impl Lldp {
    pub fn new(enabled: bool) -> Self {
        Lldp { enabled, ..Default::default() }
    }
}

/// Where a device gets its power from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Power {
    /// A socket in the wall.
    #[default]
    Ac,
    /// The switch, through the network cable.
    Poe,
}

const CAPS: [(u16, &str); 6] = [(2, "リピータ"), (4, "スイッチ"), (8, "AP"), (16, "ルータ"), (32, "電話"), (128, "端末")];

fn decode(b: &[u8]) -> Option<(Neighbor, u16)> {
    let (mut n, mut ttl, mut r) = (Neighbor::default(), 0, Rd(b));
    let text = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
    loop {
        let head = r.u16()?;
        let v = r.take(usize::from(head & 0x1ff))?;
        match (head >> 9, v) {
            (0, _) => return Some((n, ttl)),
            (1, [4, mac @ ..]) => n.chassis = MacAddr(mac.try_into().ok()?),
            (2, [5, name @ ..]) => n.port = text(name),
            (3, [a, b]) => ttl = u16::from_be_bytes([*a, *b]),
            (5, v) => n.name = text(v),
            (6, v) => n.desc = text(v),
            (7, [_, _, a, b]) => n.caps = u16::from_be_bytes([*a, *b]),
            (8, [5, 1, a, b, c, d, ..]) => n.addr = Some(Ipv4Addr::new(*a, *b, *c, *d)),
            (127, [0x00, 0x12, 0xbb, 2, 1, x, y, _]) => n.voice_vlan = Some((u16::from_be_bytes([*x, *y]) >> 1) & 0xfff),
            _ => {}
        }
    }
}

pub(crate) fn describe(ethertype: u16, data: &[u8]) -> Option<(String, &'static str, Vec<String>)> {
    if ethertype == ETHERTYPE_WOL {
        return Some(("Wake-on-LAN マジックパケット".into(), "L2 Wake-on-LAN", vec![format!("起こす機器: {}", magic(data)?)]));
    }
    let (n, ttl) = decode(data).filter(|_| ethertype == ETHERTYPE_LLDP)?;
    let mut v = vec![format!("機器: {} ({})", n.name, n.chassis), format!("ポート: {}", n.port), format!("有効期間: {ttl} 秒"), format!("種類: {} / {}", n.desc, n.capabilities())];
    v.extend(n.addr.map(|a| format!("管理アドレス: {a}")));
    v.extend(n.voice_vlan.map(|x| format!("LLDP-MED ネットワークポリシー: 音声は VLAN {x}, DSCP {DSCP_VOICE}")));
    Some((format!("LLDP {} {}", n.name, n.port), "L2 LLDP", v))
}

impl Neighbor {
    pub fn capabilities(&self) -> String {
        CAPS.iter().filter(|c| self.caps & c.0 != 0).map(|c| c.1).collect::<Vec<_>>().join("・")
    }
}

/// The address a magic packet is for.
pub(crate) fn magic(d: &[u8]) -> Option<MacAddr> {
    let at = d.windows(6).position(|w| w == [0xff; 6])? + 6;
    let mac = d.get(at..at + 6)?;
    d.get(at..at + 96)?.chunks(6).all(|c| c == mac).then(|| MacAddr(mac.try_into().unwrap()))
}

pub(crate) fn magic_packet(mac: MacAddr) -> Vec<u8> {
    [vec![0xff; 6], mac.0.repeat(16)].concat()
}

impl DeviceType {
    /// What the device draws from a PoE port, in watts.
    pub fn poe_watts(&self) -> Option<u16> {
        match self {
            DeviceType::IpPhone => Some(7),
            DeviceType::Camera => Some(8),
            DeviceType::AccessPoint => Some(15),
            _ => None,
        }
    }
}

impl Device {
    /// Nothing happens in it: switched off, or no power on the cable.
    pub fn dead(&self) -> bool {
        self.off || self.starved
    }

    pub(crate) fn lldp_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        self.lldp.neighbors.retain(|p, n| n.expires > now && ctx.phys_up.get(*p) == Some(&true));
        if !self.lldp.enabled {
            return;
        }
        let came_up = ctx.phys_up.iter().enumerate().any(|(i, u)| *u && self.lldp.up.get(i) != Some(&true));
        if came_up {
            self.lldp.sent = 0;
        }
        self.lldp.up.clone_from(&ctx.phys_up);
        if now < self.lldp.next && !came_up {
            return;
        }
        // (a few quick ones for newcomers)
        self.lldp.next = now + if self.lldp.sent < 3 { SEC } else { EVERY };
        self.lldp.sent += 1;
        let caps: u16 = match self.dtype {
            DeviceType::Switch | DeviceType::Hub => 4,
            DeviceType::L3Switch => 4 | 16,
            DeviceType::Router | DeviceType::Firewall | DeviceType::VpnGateway => 16,
            DeviceType::AccessPoint => 4 | 8,
            DeviceType::IpPhone => 4 | 32,
            _ => 128,
        };
        let chassis = MacAddr::generate(self.id, 0);
        for (i, p) in self.ports.iter().enumerate() {
            if !p.kind.cabled() || ctx.phys_up.get(i) != Some(&true) {
                continue;
            }
            let mut b = vec![];
            let mut tlv = |t: u16, v: &[u8]| {
                b.extend((t << 9 | v.len() as u16).to_be_bytes());
                b.extend(v);
            };
            tlv(1, &[&[4][..], &chassis.0].concat());
            tlv(2, &[&[5][..], p.name.as_bytes()].concat());
            tlv(3, &TTL.to_be_bytes());
            tlv(5, &self.name.as_bytes()[..self.name.len().min(255)]);
            tlv(6, self.dtype.label().as_bytes());
            tlv(7, &[caps.to_be_bytes(), caps.to_be_bytes()].concat());
            if let Some(a) = self.ip.as_ref().and_then(|ip| ip.primary_ip()) {
                tlv(8, &[&[5, 1][..], &a.octets(), &[2, 0, 0, 0, i as u8, 0]].concat());
            }
            if let Some(v) = self.switch.as_ref().and_then(|s| s.guard.port(i).voice_vlan) {
                // voice, tagged, priority 5
                let x = (0x4000 | v << 1 | 1).to_be_bytes();
                tlv(127, &[&MED[..], &[2, 1], &x, &[0x40 | DSCP_VOICE]].concat());
            }
            tlv(0, &[]);
            ctx.out.push((i, EthernetFrame { dst: LLDP_GROUP, src: p.mac, vlan: None, payload: EtherPayload::Raw { ethertype: ETHERTYPE_LLDP, data: b } }));
        }
    }

    /// True: it was LLDP (which never goes any further).
    pub(crate) fn lldp_receive(&mut self, ctx: &mut Ctx, port: usize, f: &EthernetFrame) -> bool {
        let EtherPayload::Raw { ethertype: ETHERTYPE_LLDP, data } = &f.payload else { return false };
        let Some((mut n, ttl)) = decode(data).filter(|_| self.lldp.enabled) else { return true };
        n.expires = ctx.now + SimTime::from(ttl) * SEC;
        if self.lldp.neighbors.get(&port).is_none_or(|o| (o.chassis, &o.port) != (n.chassis, &n.port)) {
            ctx.log(Layer::L2, format!("LLDP: {} の先は {} の {}", self.ports[port].name, n.name, n.port));
        }
        let voice = n.voice_vlan;
        self.lldp.neighbors.insert(port, n);
        if self.dtype == DeviceType::IpPhone && port == 0 {
            let Some(ip) = &mut self.ip else { return true };
            let vlan = voice.unwrap_or(1);
            if ip.ifaces.first().is_some_and(|i| i.vlan != Some(vlan)) {
                ctx.log(Layer::L2, format!("LLDP-MED: 音声用 VLAN {vlan} に移る"));
                ip.ifaces[0].vlan = Some(vlan);
                ip.ifaces[0].name = format!("Vlan{vlan}");
                if ip.ifaces[0].dhcp_client {
                    ip.dhcp_start(ctx, 0);
                }
            }
        }
        true
    }

    /// A sleeping device looks for its magic packet.
    pub(crate) fn woken_by(&self, f: &EthernetFrame) -> bool {
        let data = match &f.payload {
            EtherPayload::Raw { ethertype: ETHERTYPE_WOL, data } => data,
            EtherPayload::Ipv4(p) => match &p.payload {
                IpPayload::Udp(u) => &u.payload,
                _ => return false,
            },
            _ => return false,
        };
        self.off && !self.starved && self.wake_on_lan && magic(data).is_some_and(|m| self.ports.iter().any(|p| p.mac == m))
    }

    pub fn show_lldp(&self) -> String {
        if !self.lldp.enabled {
            return "LLDP は無効です\n".into();
        }
        let mut s = String::from("自ポート   相手              相手のポート  種類\n");
        for (p, n) in &self.lldp.neighbors {
            let _ = writeln!(s, "{:<10} {:<17} {:<13} {} {}", self.ports.get(*p).map_or("?", |p| p.name.as_str()), n.name, n.port, n.capabilities(), n.addr.map_or(String::new(), |a| a.to_string()));
        }
        s
    }
}

impl Network {
    /// Share out the power of the PoE switches, in the order of their ports.
    pub(crate) fn power(&mut self) {
        let wants = |d: &Device| d.power == Power::Poe && d.dtype.poe_watts().is_some();
        if !self.devices.values().any(|d| wants(d) || d.starved) {
            return;
        }
        let mut fed = BTreeSet::new();
        for d in self.devices.values().filter(|d| !d.dead()) {
            let Some(g) = d.switch.as_ref().map(|s| &s.guard).filter(|g| g.poe_watts > 0) else { continue };
            let mut left = g.poe_watts;
            for (i, p) in d.ports.iter().enumerate().filter(|(i, p)| p.live() && !g.port(*i).no_poe) {
                let Some((other, _)) = p.link.and_then(|l| self.links.get(&l)).filter(|l| l.up).and_then(|l| l.other(d.id, i)) else { continue };
                let Some(w) = self.devices.get(&other).filter(|o| wants(o)).and_then(|o| o.dtype.poe_watts()) else { continue };
                if w <= left {
                    left -= w;
                    fed.insert(other);
                }
            }
        }
        let change: Vec<_> = self.devices.values().filter(|d| d.starved == (!wants(d) || fed.contains(&d.id))).map(|d| d.id).collect();
        for id in change {
            let d = self.devices.get_mut(&id).unwrap();
            d.starved = !d.starved;
            d.restart();
            let text = if d.starved { "電源が来ていない: PoE の電力が届かないか足りない" } else { "PoE で給電開始 → 起動" };
            self.log(Some(id), Layer::Phy, text);
        }
    }

    /// The power button.
    pub fn switch_power(&mut self, id: crate::DeviceId, on: bool) {
        let Some(d) = self.devices.get_mut(&id).filter(|d| d.off == on) else { return };
        d.off = !on;
        d.restart();
        self.log(Some(id), Layer::Phy, if on { "電源オン" } else { "電源オフ" });
        self.rt.revision += 1;
    }
}
