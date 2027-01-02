//! Multicast: IGMPv2 on hosts and routers, routing between networks, IGMP
//! snooping in switches, and streams to watch it with.

use crate::addr::MacAddr;
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::*;
use crate::switch::Switch;
use crate::{SimTime, MS, SEC};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const PROTO_IGMP: u8 = 2;
const ALL_HOSTS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);
const ALL_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);
const QUERY: u8 = 0x11;
const REPORT: u8 = 0x16;
const LEAVE: u8 = 0x17;
const QUERY_EVERY: SimTime = 60 * SEC;
const MEMBER_LIFE: SimTime = 130 * SEC;

pub fn group_mac(g: Ipv4Addr) -> MacAddr {
    let o = g.octets();
    MacAddr([1, 0, 0x5e, o[1] & 0x7f, o[2], o[3]])
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Stream {
    pub group: Ipv4Addr,
    pub port: u16,
    pub kbps: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Mcast {
    /// Pass multicast on to the networks that want it, and ask who does.
    pub routing: bool,
    /// Only ask, for the switches that listen (no router around).
    pub querier: bool,
    /// Groups this host listens to.
    pub join: Vec<Ipv4Addr>,
    /// What this host sends (a camera).
    pub stream: Option<Stream>,
}

impl Mcast {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Received {
    pub packets: u64,
    pub bytes: u64,
    pub lost: u64,
    pub last: SimTime,
    seq: Option<u16>,
}

#[derive(Debug, Default)]
pub struct McastRuntime {
    joined: BTreeSet<Ipv4Addr>,
    /// Who wants what: (interface, group) -> until.
    pub members: BTreeMap<(usize, Ipv4Addr), SimTime>,
    next_query: SimTime,
    next_packet: SimTime,
    seq: u16,
    pub received: BTreeMap<(Ipv4Addr, Ipv4Addr), Received>,
}

/// IGMP snooping in a switch: (VLAN, group) -> port -> until.
#[derive(Clone, Debug, Default)]
pub struct Snooping {
    pub groups: BTreeMap<(u16, Ipv4Addr), BTreeMap<usize, SimTime>>,
    pub routers: BTreeMap<(u16, usize), SimTime>,
}

fn igmp(kind: u8, group: Ipv4Addr) -> Vec<u8> {
    let mut b = vec![kind, if kind == QUERY { 100 } else { 0 }, 0, 0];
    b.extend(group.octets());
    let c = checksum(&b, 0);
    b[2..4].copy_from_slice(&c.to_be_bytes());
    b
}

fn parse(b: &[u8]) -> Option<(u8, Ipv4Addr)> {
    let [kind, _, _, _, a, c, d, e, ..] = b else { return None };
    Some((*kind, Ipv4Addr::new(*a, *c, *d, *e)))
}

pub(crate) fn describe_igmp(b: &[u8]) -> Option<(String, &'static str, Vec<String>)> {
    let (kind, group) = parse(b)?;
    let s = match kind {
        QUERY => "IGMPv2 Query (受け取りたい人はいますか)".into(),
        REPORT => format!("IGMPv2 Report {group} を受け取りたい"),
        LEAVE => format!("IGMPv2 Leave {group} はもう要らない"),
        _ => format!("IGMP 0x{kind:02x}"),
    };
    Some((s.clone(), "L3 IGMP", vec![s, format!("グループ: {group}")]))
}

/// 224.0.0.x stays on the link and always reaches everybody.
fn link_scope(g: Ipv4Addr) -> bool {
    g.octets()[..3] == [224, 0, 0]
}

impl Switch {
    /// Learn from IGMP who is where.
    pub(crate) fn snoop_igmp(&mut self, ctx: &mut Ctx, port: usize, vlan: u16, f: &EthernetFrame, name: &str) {
        let Some(IpPayload::Raw { proto: PROTO_IGMP, data }) = f.ipv4().filter(|_| self.igmp_snooping).map(|p| &p.payload) else { return };
        match parse(data) {
            Some((QUERY, _)) => _ = self.snooping.routers.insert((vlan, port), ctx.now + MEMBER_LIFE),
            Some((REPORT, g)) => {
                if self.snooping.groups.entry((vlan, g)).or_default().insert(port, ctx.now + MEMBER_LIFE).is_none() {
                    ctx.log(Layer::L2, format!("IGMPスヌーピング: VLAN {vlan} の {g} を受け取る端末が {name} にいる"));
                }
            }
            Some((LEAVE, g)) => {
                if let Some(m) = self.snooping.groups.get_mut(&(vlan, g)) {
                    m.remove(&port);
                }
            }
            _ => {}
        }
    }

    /// The only ports for a multicast frame. None: all of them.
    pub(crate) fn multicast_ports(&self, vlan: u16, f: &EthernetFrame) -> Option<BTreeSet<usize>> {
        let p = f.ipv4().filter(|p| self.igmp_snooping && p.dst.is_multicast())?;
        let routers = || self.snooping.routers.keys().filter(|r| r.0 == vlan).map(|r| r.1);
        if let IpPayload::Raw { proto: PROTO_IGMP, data } = &p.payload {
            // reports only go to who asks
            return matches!(parse(data), Some((REPORT | LEAVE, _))).then(|| routers().collect());
        }
        if link_scope(p.dst) {
            return None;
        }
        let members = self.snooping.groups.get(&(vlan, p.dst));
        Some(members.into_iter().flat_map(|m| m.keys().copied()).chain(routers()).collect())
    }

    pub(crate) fn snooping_tick(&mut self, now: SimTime) {
        for m in self.snooping.groups.values_mut() {
            m.retain(|_, t| *t > now);
        }
        self.snooping.groups.retain(|_, m| !m.is_empty());
        self.snooping.routers.retain(|_, t| *t > now);
    }

    pub fn show_snooping(&self, names: &[String]) -> String {
        let name = |p: &usize| names.get(*p).cloned().unwrap_or_default();
        let mut s = format!("IGMPスヌーピング: {}\n", if self.igmp_snooping { "有効" } else { "無効 (マルチキャストは全ポートへ)" });
        for ((v, g), m) in &self.snooping.groups {
            let _ = writeln!(s, "VLAN {v} {g} → {}", m.keys().map(name).collect::<Vec<_>>().join(", "));
        }
        for (v, p) in self.snooping.routers.keys() {
            let _ = writeln!(s, "VLAN {v} クエリアのいるポート: {}", name(p));
        }
        s
    }
}

impl IpNode {
    /// Send to a group (or otherwise straight to a link).
    pub(crate) fn send_group(&mut self, ctx: &mut Ctx, ifx: usize, mut p: Ipv4Packet) {
        p.id = self.next_ip_id();
        let dst = p.dst;
        if let Some(p) = self.nf_originate(ctx, ifx, p) {
            self.emit(ctx, ifx, group_mac(dst), EtherPayload::Ipv4(p.into_v4()));
        }
    }

    fn send_igmp(&mut self, ctx: &mut Ctx, ifx: usize, kind: u8, group: Ipv4Addr) {
        let Some(a) = self.ifaces[ifx].addr else { return };
        let dst = match kind {
            QUERY => ALL_HOSTS,
            LEAVE => ALL_ROUTERS,
            _ => group,
        };
        let p = Ipv4Packet { ttl: 1, ..Ipv4Packet::new(a.addr, dst, IpPayload::Raw { proto: PROTO_IGMP, data: igmp(kind, group) }) };
        self.send_group(ctx, ifx, p);
    }

    /// Does the network card let this address through?
    pub(crate) fn wants_group(&self, mac: MacAddr) -> bool {
        mac.0[..3] == [1, 0, 0x5e]
            && (self.mcast.routing || self.rt.mcast.joined.iter().any(|g| group_mac(*g) == mac) || self.mdns_listens() && mac == group_mac(Ipv4Addr::new(224, 0, 0, 251))
                || (self.mcast.querier || !self.rt.mcast.joined.is_empty()) && mac.0[3..5] == [0, 0])
    }

    /// Something for a group. True: nobody else needs to look at it.
    pub(crate) fn multicast_input(&mut self, ctx: &mut Ctx, ifx: usize, p: &Ipv4Packet) -> bool {
        if let IpPayload::Raw { proto: PROTO_IGMP, data } = &p.payload {
            let Some((kind, g)) = parse(data) else { return true };
            match kind {
                QUERY => {
                    for g in self.rt.mcast.joined.clone() {
                        self.send_igmp(ctx, ifx, REPORT, g);
                    }
                }
                REPORT if self.mcast.routing => {
                    if self.rt.mcast.members.insert((ifx, g), ctx.now + MEMBER_LIFE).is_none() {
                        ctx.log(Layer::L3, format!("IGMP: {} に {g} を受け取る端末がいる", self.ifaces[ifx].name));
                    }
                }
                LEAVE if self.mcast.routing => {
                    // (ask whether anybody else is still listening)
                    self.rt.mcast.members.insert((ifx, g), ctx.now + 2 * SEC);
                    self.send_igmp(ctx, ifx, QUERY, g);
                }
                _ => {}
            }
            return true;
        }
        if let IpPayload::Udp(u) = &p.payload {
            if p.dst == Ipv4Addr::new(224, 0, 0, 251) {
                self.mdns_input(ctx, ifx, u);
                return true;
            }
            if self.rt.mcast.joined.contains(&p.dst) {
                self.stream_input(ctx, p, u);
            }
        }
        if !self.mcast.routing || link_scope(p.dst) {
            return false;
        }
        if p.ttl <= 1 || self.lookup(p.src).is_none_or(|r| r.iface != ifx) {
            ctx.log(Layer::L3, format!("マルチキャスト: {} は送信元への経路と違う側から届いた (RPF) か TTL 切れ → 破棄", p.src));
            return true;
        }
        let to: Vec<usize> = self.rt.mcast.members.keys().filter(|(i, g)| *g == p.dst && *i != ifx).map(|k| k.0).collect();
        for i in to {
            ctx.log(Layer::L3, format!("マルチキャスト転送: {} を {} へ複製", p.dst, self.ifaces[i].name));
            self.emit(ctx, i, group_mac(p.dst), EtherPayload::Ipv4(Ipv4Packet { ttl: p.ttl - 1, ..p.clone() }));
        }
        true
    }

    fn stream_input(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, u: &UdpDatagram) {
        let r = self.rt.mcast.received.entry((p.dst, p.src)).or_default();
        let seq = crate::voice::rtp_seq(&u.payload);
        if let (Some(a), Some(b)) = (r.seq, seq) {
            r.lost += u64::from(b.wrapping_sub(a).wrapping_sub(1)).min(1000);
        }
        r.seq = seq;
        (r.packets, r.bytes, r.last) = (r.packets + 1, r.bytes + u.payload.len() as u64, ctx.now);
        if seq.is_none() {
            ctx.log(Layer::App, format!("マルチキャスト {} を受信: {}", p.dst, String::from_utf8_lossy(&u.payload)));
        }
    }

    pub(crate) fn mcast_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        if self.mcast.is_default() && self.rt.mcast.joined.is_empty() {
            return;
        }
        self.rt.mcast.members.retain(|_, t| *t > now);
        let ready = self.primary_ip().is_some() && (self.ifaces[0].port.is_none_or(|p| ctx.port_up.get(p) == Some(&true)));
        for g in self.mcast.join.clone() {
            if ready && g.is_multicast() && self.rt.mcast.joined.insert(g) {
                self.send_igmp(ctx, 0, REPORT, g);
            }
        }
        for g in self.rt.mcast.joined.clone() {
            if !self.mcast.join.contains(&g) {
                self.rt.mcast.joined.remove(&g);
                self.send_igmp(ctx, 0, LEAVE, g);
            }
        }
        if (self.mcast.routing || self.mcast.querier) && now >= self.rt.mcast.next_query {
            // (soon again at the start, when links are still coming up)
            self.rt.mcast.next_query = now + if now < 60 * SEC { 10 * SEC } else { QUERY_EVERY };
            for i in 0..self.ifaces.len() {
                self.send_igmp(ctx, i, QUERY, Ipv4Addr::UNSPECIFIED);
            }
        }
        let Some(s) = self.mcast.stream.clone().filter(|_| ready && now >= self.rt.mcast.next_packet) else { return };
        // 25 pictures a second
        self.rt.mcast.next_packet = now + 40 * MS;
        self.rt.mcast.seq = self.rt.mcast.seq.wrapping_add(1);
        let size = (s.kbps as usize * 5).clamp(40, 1400);
        let payload = crate::voice::rtp(96, self.rt.mcast.seq, (now / MS * 90) as u32, 0xca3e_4a01, &vec![0x80; size]);
        let p = Ipv4Packet { ttl: 16, dscp: 34, ..Ipv4Packet::new(self.primary_ip().unwrap(), s.group, IpPayload::Udp(UdpDatagram { src_port: s.port, dst_port: s.port, payload })) };
        if s.group.is_multicast() {
            self.send_group(ctx, 0, p);
        } else {
            self.send_ip(ctx, p);
        }
    }

    pub(crate) fn mcast_command(&mut self, ctx: &mut Ctx, words: &[&str]) -> Option<String> {
        let group = |g: &str| g.parse::<Ipv4Addr>().ok().filter(|g| g.is_multicast());
        Some(match words {
            ["mcast", "join", g] if group(g).is_some() => {
                let g = group(g).unwrap();
                if !self.mcast.join.contains(&g) {
                    self.mcast.join.push(g);
                }
                format!("{g} に参加しました")
            }
            ["mcast", "leave", g] if group(g).is_some() => {
                self.mcast.join.retain(|x| Some(*x) != group(g));
                format!("{g} から抜けました")
            }
            ["mcast", "send", g, text @ ..] if group(g).is_some() && !text.is_empty() && self.primary_ip().is_some() => {
                let u = UdpDatagram { src_port: 5000, dst_port: 5000, payload: text.join(" ").into_bytes() };
                let p = Ipv4Packet { ttl: 16, ..Ipv4Packet::new(self.primary_ip().unwrap(), group(g).unwrap(), IpPayload::Udp(u)) };
                self.send_group(ctx, 0, p);
                "送信しました".into()
            }
            ["mcast", "show"] | ["show", "ip", "igmp", ..] | ["show", "multicast", ..] => self.show_mcast(ctx.now),
            ["mcast", ..] => "使い方: mcast join|leave <グループ> / mcast send <グループ> <文字列> / mcast show".into(),
            _ => return None,
        })
    }

    pub fn show_mcast(&self, now: SimTime) -> String {
        let mut s = String::new();
        for g in &self.rt.mcast.joined {
            let _ = writeln!(s, "参加中: {g}");
        }
        for ((i, g), t) in &self.rt.mcast.members {
            let _ = writeln!(s, "{} に {g} の受信者 (あと {} 秒)", self.ifaces.get(*i).map_or("?", |i| i.name.as_str()), t.saturating_sub(now) / SEC);
        }
        for ((g, from), r) in &self.rt.mcast.received {
            let _ = writeln!(s, "{from} → {g}: {} 個 {} KB 欠落 {} 最後の受信 {} 秒前", r.packets, r.bytes / 1000, r.lost, (now - r.last) / SEC);
        }
        if s.is_empty() { "マルチキャストの記録はありません\n".into() } else { s }
    }
}
