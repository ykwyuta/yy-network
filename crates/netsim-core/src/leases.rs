//! DHCP in the IP stack: clients that renew what they got and notice when
//! somebody else uses it, servers with fixed addresses and options, relay
//! agents between networks, and the names of the clients in DNS.

use crate::addr::{Ipv4Cidr, MacAddr};
use crate::device::Ctx;
use crate::dhcp::{self, DhcpMessage};
use crate::dns::{in_zone, norm, DnsMessage, RData, Rr, OPCODE_UPDATE, TYPE_SOA};
use crate::ipnode::{DhcpPool, IpNode};
use crate::network::Layer;
use crate::packet::*;
use crate::resolver::{DnsRecord, RecordType};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

const NONE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
/// A server does not give out an address again that turned out to be in use.
const REFUSED: SimTime = 300 * SEC;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) enum State {
    Selecting,
    Requesting { offered: Ipv4Addr },
    Bound,
    /// Asking the same server to go on, later any server.
    Renewing,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Client {
    state: State,
    xid: u32,
    next_retry: SimTime,
    server: Ipv4Addr,
    since: SimTime,
    lease: SimTime,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub expires: SimTime,
    pub iface: usize,
    pub name: String,
}

impl Client {
    /// Has an address.
    pub(crate) fn holds(&self) -> bool {
        matches!(self.state, State::Bound | State::Renewing)
    }
}

impl DhcpPool {
    fn holds(&self, ip: Ipv4Addr) -> bool {
        (u32::from(self.start)..=u32::from(self.end)).contains(&u32::from(ip)) || self.reserved.iter().any(|r| r.1 == ip)
    }
}

impl IpNode {
    /// Start asking for an address unless that is already going on.
    pub(crate) fn dhcp_ensure(&mut self, ctx: &mut Ctx) {
        let i = self.ifaces.iter().position(|i| i.dhcp_client && i.addr.is_none());
        if let Some(i) = i.filter(|i| !self.rt.dhcp_clients.contains_key(i)) {
            self.dhcp_start(ctx, i);
        }
    }

    pub fn dhcp_start(&mut self, ctx: &mut Ctx, ifx: usize) {
        if ifx >= self.ifaces.len() {
            return;
        }
        self.ifaces[ifx].dhcp_client = true;
        self.ifaces[ifx].addr = None;
        let xid = self.rand();
        self.rt.dhcp_clients.insert(ifx, Client { state: State::Selecting, xid, next_retry: ctx.now + 4 * SEC, server: NONE, since: 0, lease: 0 });
        ctx.log(Layer::App, format!("DHCP: {} でアドレス取得を開始 → DHCPDISCOVER をブロードキャスト", self.ifaces[ifx].name));
        let m = self.dhcp_message(ctx, ifx, dhcp::DISCOVER, xid);
        self.dhcp_broadcast(ctx, ifx, m);
    }

    /// Give the address back.
    pub fn dhcp_release(&mut self, ctx: &mut Ctx, ifx: usize) {
        let Some(c) = self.rt.dhcp_clients.remove(&ifx) else { return };
        if let Some(a) = self.ifaces[ifx].addr {
            let mut m = self.dhcp_message(ctx, ifx, dhcp::RELEASE, c.xid);
            (m.ciaddr, m.server_id) = (a.addr, Some(c.server));
            self.dhcp_unicast(ctx, a.addr, c.server, 68, 67, m);
            ctx.log(Layer::App, format!("DHCP: {} を返却", a.addr));
        }
        self.ifaces[ifx].addr = None;
    }

    fn dhcp_message(&self, ctx: &Ctx, ifx: usize, kind: u8, xid: u32) -> DhcpMessage {
        let mut m = DhcpMessage::new(1, kind, xid, self.ifaces[ifx].mac);
        m.host_name = ctx.dev_name.replace(' ', "-");
        m
    }

    fn dhcp_broadcast(&mut self, ctx: &mut Ctx, ifx: usize, m: DhcpMessage) {
        let u = UdpDatagram { src_port: 68, dst_port: 67, payload: m.encode() };
        let mut p = Ipv4Packet::new(m.ciaddr, Ipv4Addr::BROADCAST, IpPayload::Udp(u));
        p.id = self.next_ip_id();
        self.emit(ctx, ifx, MacAddr::BROADCAST, EtherPayload::Ipv4(p));
    }

    fn dhcp_unicast(&mut self, ctx: &mut Ctx, src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, m: DhcpMessage) {
        self.send_outer(ctx, Ipv4Packet::new(src, dst, IpPayload::Udp(UdpDatagram { src_port, dst_port, payload: m.encode() })));
    }

    pub(crate) fn dhcp_client_input(&mut self, ctx: &mut Ctx, ifx: usize, m: DhcpMessage) {
        let Some(cl) = self.rt.dhcp_clients.get(&ifx).cloned() else { return };
        if m.xid != cl.xid || m.chaddr != self.ifaces[ifx].mac {
            return;
        }
        match (&cl.state, m.msg_type) {
            (State::Selecting, dhcp::OFFER) => {
                let server = m.server_id.unwrap_or(NONE);
                ctx.log(Layer::App, format!("DHCPOFFER受信: {} (サーバ {server}) → DHCPREQUEST を送信", m.yiaddr));
                let mut r = self.dhcp_message(ctx, ifx, dhcp::REQUEST, cl.xid);
                r.requested_ip = Some(m.yiaddr);
                r.server_id = m.server_id;
                self.rt.dhcp_clients.insert(ifx, Client { state: State::Requesting { offered: m.yiaddr }, next_retry: ctx.now + 4 * SEC, server, ..cl });
                self.dhcp_broadcast(ctx, ifx, r);
            }
            (State::Requesting { .. } | State::Renewing, dhcp::ACK) => {
                let prefix = m.subnet_mask.map(|mk| u32::from(mk).count_ones() as u8).unwrap_or(24);
                let new = self.ifaces[ifx].addr.map(|a| a.addr) != Some(m.yiaddr);
                self.ifaces[ifx].addr = Some(Ipv4Cidr::new(m.yiaddr, prefix));
                if let Some(gw) = m.router {
                    self.set_default_gateway(Some(gw));
                }
                if m.dns.is_some() {
                    self.dns_server = m.dns;
                }
                let r = &mut self.rt.manage;
                (r.ntp, r.sip) = (m.ntp, m.sip);
                r.domain.clone_from(&m.domain);
                let lease = SimTime::from(m.lease_secs.unwrap_or(86400)) * SEC;
                if new {
                    ctx.log(Layer::App, format!("DHCPACK受信: {} を {}/{prefix} に設定, ゲートウェイ {}", self.ifaces[ifx].name, m.yiaddr, m.router.map(|g| g.to_string()).unwrap_or("-".into())));
                } else {
                    ctx.log(Layer::App, format!("DHCP: {} の貸出を更新 (あと {} 秒)", m.yiaddr, lease / SEC));
                }
                self.rt.dhcp_clients.insert(ifx, Client { state: State::Bound, since: ctx.now, lease, next_retry: ctx.now + lease / 2, server: m.server_id.unwrap_or(cl.server), ..cl });
                if new {
                    // does anybody else use it already?
                    self.send_arp_probe(ctx, ifx, m.yiaddr);
                }
            }
            (_, dhcp::NAK) => {
                ctx.log(Layer::App, "DHCPNAK受信 → 再取得");
                self.dhcp_start(ctx, ifx);
            }
            _ => {}
        }
    }

    fn send_arp_probe(&mut self, ctx: &mut Ctx, ifx: usize, ip: Ipv4Addr) {
        let a = ArpPacket { op: ArpOp::Request, sender_mac: self.ifaces[ifx].mac, sender_ip: NONE, target_mac: MacAddr::ZERO, target_ip: ip };
        self.emit(ctx, ifx, MacAddr::BROADCAST, EtherPayload::Arp(a));
    }

    /// Somebody else has our address.
    pub(crate) fn address_conflict(&mut self, ctx: &mut Ctx, ifx: usize, mac: MacAddr) {
        let Some(a) = self.ifaces[ifx].addr else { return };
        let fresh = self.rt.conflicts.insert(a.addr, ctx.now).is_none_or(|t| ctx.now > t + 10 * SEC);
        if fresh {
            ctx.notice(3, "DUPADDR", format!("IPアドレスの重複: {} は {mac} も使っている", a.addr));
        }
        let Some(c) = self.rt.dhcp_clients.get(&ifx).cloned().filter(|c| c.state == State::Bound && ctx.now < c.since + 2 * SEC) else { return };
        let mut m = self.dhcp_message(ctx, ifx, dhcp::DECLINE, c.xid);
        (m.requested_ip, m.server_id) = (Some(a.addr), Some(c.server));
        ctx.log(Layer::App, format!("DHCP: {} は使用中 → DHCPDECLINE で断って取り直す", a.addr));
        self.ifaces[ifx].addr = None;
        self.dhcp_broadcast(ctx, ifx, m);
        self.dhcp_start(ctx, ifx);
    }

    pub(crate) fn dhcp_server_input(&mut self, ctx: &mut Ctx, ifx: usize, m: DhcpMessage) {
        if m.op == 2 {
            return self.dhcp_relay_back(ctx, m);
        }
        let Some(my) = self.ifaces[ifx].addr else { return };
        let ifname = self.ifaces[ifx].name.clone();
        let net = |p: &DhcpPool| p.subnet.or_else(|| self.ifaces.iter().find(|i| i.name == p.iface && !p.iface.is_empty()).and_then(|i| i.addr));
        let relayed = !m.giaddr.is_unspecified();
        let pool = self.dhcp_pools.iter().find(|p| match () {
            _ if relayed => net(p).is_some_and(|n| n.contains(m.giaddr)),
            _ if !m.ciaddr.is_unspecified() => p.holds(m.ciaddr) || p.iface == ifname,
            _ => p.iface == ifname,
        });
        let Some(pool) = pool.cloned() else {
            if !relayed && m.ciaddr.is_unspecified() {
                self.dhcp_relay(ctx, ifx, m);
            } else if relayed && !self.dhcp_pools.is_empty() {
                ctx.log(Layer::App, format!("DHCPサーバ: 中継元 {} のネットワーク用のプールがない", m.giaddr));
            }
            return;
        };
        let cidr = net(&pool).unwrap_or(my);
        let gateway = pool.gateway.or(if relayed { Some(m.giaddr) } else if cidr == my { Some(my.addr) } else { None });
        let reply = |t: u8, ip: Ipv4Addr| DhcpMessage {
            yiaddr: ip,
            ciaddr: if t == dhcp::ACK { m.ciaddr } else { NONE },
            giaddr: m.giaddr,
            siaddr: my.addr,
            server_id: Some(my.addr),
            subnet_mask: Some(cidr.mask()),
            router: gateway,
            dns: pool.dns,
            lease_secs: Some(pool.lease_secs),
            domain: pool.domain.clone(),
            ntp: pool.ntp,
            sip: pool.sip,
            tftp: pool.tftp.clone(),
            ..DhcpMessage::new(2, t, m.xid, m.chaddr)
        };
        let via = if relayed { format!("{} 経由", m.giaddr) } else { ifname };
        match m.msg_type {
            dhcp::DISCOVER => {
                let Some(ip) = self.dhcp_allocate(ctx.now, &pool, m.chaddr) else {
                    ctx.notice(4, "DHCP", format!("DHCPサーバ({via}): プールが枯渇"));
                    return;
                };
                ctx.log(Layer::App, format!("DHCPサーバ({via}): DISCOVER from {} → OFFER {ip}", m.chaddr));
                self.dhcp_answer(ctx, ifx, my.addr, reply(dhcp::OFFER, ip));
            }
            dhcp::REQUEST => {
                if m.server_id.is_some_and(|s| s != my.addr) {
                    ctx.log(Layer::App, format!("DHCPサーバ({via}): 他サーバ宛のREQUEST → 無視"));
                    return;
                }
                let Some(req) = m.requested_ip.or((!m.ciaddr.is_unspecified()).then_some(m.ciaddr)) else { return };
                let taken = self.rt.leases.iter().any(|(mac, l)| l.ip == req && *mac != m.chaddr)
                    || pool.excluded.contains(&req)
                    || pool.reserved.iter().any(|(mac, ip)| (*ip == req) != (*mac == m.chaddr) && (*ip == req || *mac == m.chaddr));
                if !pool.holds(req) || taken {
                    ctx.log(Layer::App, format!("DHCPサーバ({via}): {req} は割当不可 → NAK"));
                    return self.dhcp_answer(ctx, ifx, my.addr, reply(dhcp::NAK, NONE));
                }
                let old = self.rt.leases.insert(m.chaddr, Lease { ip: req, expires: ctx.now + SimTime::from(pool.lease_secs) * SEC, iface: ifx, name: m.host_name.clone() });
                let renewed = old.as_ref().is_some_and(|o| o.ip == req);
                ctx.log(Layer::App, format!("DHCPサーバ({via}): REQUEST {req} from {} → ACK (リース{})", m.chaddr, if renewed { "更新" } else { "登録" }));
                self.dhcp_answer(ctx, ifx, my.addr, reply(dhcp::ACK, req));
                if pool.register_dns && !renewed && !pool.domain.is_empty() && !m.host_name.is_empty() {
                    self.register_name(ctx, &pool, &m.host_name, req);
                }
            }
            dhcp::RELEASE => {
                if let Some(l) = self.rt.leases.remove(&m.chaddr) {
                    ctx.log(Layer::App, format!("DHCPサーバ({via}): {} が返却された", l.ip));
                }
            }
            dhcp::DECLINE => {
                if let Some(ip) = m.requested_ip {
                    self.rt.leases.remove(&m.chaddr);
                    self.rt.declined.insert(ip, ctx.now + REFUSED);
                    ctx.notice(4, "DHCP", format!("DHCPサーバ: {ip} は別の機器が使用中 → しばらく貸し出さない"));
                }
            }
            _ => {}
        }
    }

    fn dhcp_allocate(&self, now: SimTime, pool: &DhcpPool, mac: MacAddr) -> Option<Ipv4Addr> {
        if let Some(r) = pool.reserved.iter().find(|r| r.0 == mac) {
            return Some(r.1);
        }
        if let Some(l) = self.rt.leases.get(&mac).filter(|l| pool.holds(l.ip)) {
            return Some(l.ip);
        }
        (u32::from(pool.start)..=u32::from(pool.end)).map(Ipv4Addr::from).find(|ip| {
            !self.rt.leases.values().any(|l| l.ip == *ip)
                && !self.is_my_ip(*ip)
                && Some(*ip) != pool.gateway
                && !pool.excluded.contains(ip)
                && !pool.reserved.iter().any(|r| r.1 == *ip)
                && self.rt.declined.get(ip).is_none_or(|t| *t <= now)
        })
    }

    fn dhcp_answer(&mut self, ctx: &mut Ctx, ifx: usize, src: Ipv4Addr, m: DhcpMessage) {
        if !m.giaddr.is_unspecified() {
            return self.dhcp_unicast(ctx, src, m.giaddr, 67, 67, m);
        }
        if !m.ciaddr.is_unspecified() {
            return self.dhcp_unicast(ctx, src, m.ciaddr, 67, 68, m);
        }
        let u = UdpDatagram { src_port: 67, dst_port: 68, payload: m.encode() };
        let mut p = Ipv4Packet::new(src, Ipv4Addr::BROADCAST, IpPayload::Udp(u));
        p.id = self.next_ip_id();
        self.emit(ctx, ifx, MacAddr::BROADCAST, EtherPayload::Ipv4(p));
    }

    /// Pass a request on to the servers in other networks (`ip helper-address`).
    fn dhcp_relay(&mut self, ctx: &mut Ctx, ifx: usize, mut m: DhcpMessage) {
        let Some(my) = self.ifaces[ifx].addr else { return };
        m.giaddr = my.addr;
        for to in self.ifaces[ifx].dhcp_relay.clone() {
            ctx.log(Layer::App, format!("DHCPリレー: {} からの {} を {to} へ中継 (giaddr {})", m.chaddr, m.msg_type_name(), my.addr));
            self.dhcp_unicast(ctx, my.addr, to, 67, 67, m.clone());
        }
    }

    fn dhcp_relay_back(&mut self, ctx: &mut Ctx, mut m: DhcpMessage) {
        let Some(i) = self.ifaces.iter().position(|i| i.addr.is_some_and(|a| a.addr == m.giaddr) && !i.dhcp_relay.is_empty()) else { return };
        ctx.log(Layer::App, format!("DHCPリレー: サーバの {} を {} の端末へ", m.msg_type_name(), self.ifaces[i].name));
        let src = std::mem::replace(&mut m.giaddr, NONE);
        m.ciaddr = NONE;
        self.dhcp_answer(ctx, i, src, m);
    }

    pub(crate) fn dhcp_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        self.rt.leases.retain(|_, l| l.expires > now);
        let due: Vec<(usize, Client)> = self.rt.dhcp_clients.iter().filter(|(i, c)| {
            let cable = self.ifaces.get(**i).and_then(|x| x.port).is_none_or(|p| ctx.port_up.get(p).copied().unwrap_or(true));
            now >= c.next_retry && cable
        }).map(|(i, c)| (*i, c.clone())).collect();
        for (ifx, c) in due {
            let addr = self.ifaces.get(ifx).filter(|i| i.dhcp_client).and_then(|i| i.addr);
            match (&c.state, addr) {
                (State::Bound | State::Renewing, None) => _ = self.rt.dhcp_clients.remove(&ifx), // (changed by hand)
                (State::Bound | State::Renewing, Some(a)) if now < c.since + c.lease => {
                    let (rebind, xid) = (now >= c.since + c.lease * 7 / 8, self.rand());
                    let mut m = self.dhcp_message(ctx, ifx, dhcp::REQUEST, xid);
                    m.ciaddr = a.addr;
                    let wait = (c.lease / 16).clamp(SEC, 60 * SEC);
                    self.rt.dhcp_clients.insert(ifx, Client { state: State::Renewing, xid, next_retry: now + wait, ..c.clone() });
                    if rebind {
                        ctx.log(Layer::App, format!("DHCP: サーバ {} が応答しない → どのサーバでもよいので更新を依頼", c.server));
                        self.dhcp_broadcast(ctx, ifx, m);
                    } else {
                        ctx.log(Layer::App, format!("DHCP: {} の貸出の更新をサーバ {} に依頼", a.addr, c.server));
                        self.dhcp_unicast(ctx, a.addr, c.server, 68, 67, m);
                    }
                }
                (State::Bound | State::Renewing, Some(a)) => {
                    ctx.notice(4, "DHCP", format!("{} の貸出期限が切れた → アドレスを手放す", a.addr));
                    self.dhcp_start(ctx, ifx);
                }
                _ => {
                    ctx.log(Layer::App, "DHCP: 応答なし → 再試行");
                    self.dhcp_start(ctx, ifx);
                }
            }
        }
    }

    // --- names -------------------------------------------------------------------------

    fn register_name(&mut self, ctx: &mut Ctx, pool: &DhcpPool, host: &str, ip: Ipv4Addr) {
        let zone = norm(&pool.domain);
        let name = format!("{}.{zone}", norm(host));
        if self.services.dns {
            return self.set_dynamic(ctx, &name, ip);
        }
        let Some(server) = pool.dns.or(self.dns_server) else { return };
        let mut q = DnsMessage::query((self.rand() & 0xffff) as u16, &zone, TYPE_SOA);
        (q.opcode, q.recursion_desired) = (OPCODE_UPDATE, false);
        q.authority.push(Rr::new(&name, 300, RData::A(ip)));
        let port = self.ephemeral_port();
        ctx.log(Layer::App, format!("動的DNS: {name} = {ip} を {server} に登録"));
        self.send_outer(ctx, Ipv4Packet::new(NONE, server, IpPayload::Udp(UdpDatagram { src_port: port, dst_port: 53, payload: q.encode() })));
        self.rt.updates.insert(port);
    }

    fn set_dynamic(&mut self, ctx: &mut Ctx, name: &str, ip: Ipv4Addr) {
        ctx.log(Layer::App, format!("DNSサーバ: {name} = {ip} を動的に登録"));
        self.rt.dns.dynamic.retain(|r| norm(&r.name) != norm(name) || r.rtype != RecordType::A);
        self.rt.dns.dynamic.push(DnsRecord::a(name, ip));
        self.rt.dns.cache.clear();
    }

    /// RFC 2136. Returns the response code.
    pub(crate) fn dns_update(&mut self, ctx: &mut Ctx, from: std::net::IpAddr, q: &DnsMessage) -> u8 {
        let zone = norm(&q.question);
        if !self.dns_zone_list().contains(&zone) {
            return 9; // NOTAUTH
        }
        if !self.dns_updates {
            ctx.log(Layer::App, format!("DNSサーバ: {from} からの動的更新は許可していない → REFUSED"));
            return 5;
        }
        // what has to be true before: names and types that exist, or do not
        let (all, found) = (self.zone_rrs(), |all: &[Rr], r: &Rr| {
            all.iter().any(|x| x.name == r.name && (r.rtype() == 255 || x.rtype() == r.rtype() && (r.class != 1 || x.data == r.data)))
        });
        for r in &q.answers {
            let (has, any) = (found(&all, r), r.rtype() == 255);
            match r.class {
                254 if has => return if any { 6 } else { 7 }, // YXDOMAIN, YXRRSET
                255 | 1 if !has => return if any { 3 } else { 8 }, // NXDOMAIN, NXRRSET
                _ => {}
            }
        }
        if q.authority.iter().any(|r| !in_zone(&r.name, &zone)) {
            return 10; // NOTZONE
        }
        for r in &q.authority {
            let t = r.rtype();
            // (what was written by hand stays)
            if self.dns_records.iter().chain(&self.rt.dns.domain).any(|x| norm(&x.name) == r.name && x.to_rr().is_ok_and(|x| x.rtype() == t || t == 255)) {
                if r.class == 1 && !found(&all, r) {
                    return 5;
                }
                continue;
            }
            if r.class != 1 {
                self.rt.dns.dynamic.retain(|x| norm(&x.name) != r.name || x.to_rr().is_ok_and(|x| t != 255 && x.rtype() != t || r.class == 254 && x.data != r.data));
                self.rt.dns.cache.clear();
                continue;
            }
            match &r.data {
                RData::A(ip) => self.set_dynamic(ctx, &r.name, *ip),
                d => {
                    let kind = match d {
                        RData::Aaaa(_) => RecordType::Aaaa,
                        RData::Ptr(_) => RecordType::Ptr,
                        RData::Cname(_) => RecordType::Cname,
                        RData::Srv(..) => RecordType::Srv,
                        _ => return 5,
                    };
                    ctx.log(Layer::App, format!("DNSサーバ: {} = {} を動的に登録", r.name, d.text()));
                    let new = DnsRecord::new(&r.name, kind, &d.text());
                    self.rt.dns.dynamic.retain(|x| *x != new);
                    self.rt.dns.dynamic.push(new);
                    self.rt.dns.cache.clear();
                }
            }
        }
        0
    }

    pub fn show_dhcp(&self, now: SimTime) -> String {
        let mut s = String::new();
        for p in &self.dhcp_pools {
            let at = p.subnet.map_or_else(|| p.iface.clone(), |n| format!("{n} (リレー経由)"));
            let _ = writeln!(s, "プール {at}: {} - {} GW {}", p.start, p.end, p.gateway.map(|g| g.to_string()).unwrap_or("(自IF)".into()));
            for (mac, ip) in &p.reserved {
                let _ = writeln!(s, "  固定 {mac} → {ip}");
            }
        }
        let mut v: Vec<_> = self.rt.leases.iter().collect();
        v.sort_by_key(|(_, l)| l.ip);
        for (mac, l) in v {
            let _ = writeln!(s, "  {mac} → {} {} (残り {}s)", l.ip, l.name, l.expires.saturating_sub(now) / SEC);
        }
        for i in self.ifaces.iter().filter(|i| !i.dhcp_relay.is_empty()) {
            let to: Vec<String> = i.dhcp_relay.iter().map(ToString::to_string).collect();
            let _ = writeln!(s, "リレー {} → {}", i.name, to.join(", "));
        }
        for (ifx, c) in &self.rt.dhcp_clients {
            let st = match &c.state {
                State::Selecting => "SELECTING".to_string(),
                State::Requesting { offered, .. } => format!("REQUESTING {offered}"),
                State::Bound => format!("BOUND サーバ {} (残り {}s)", c.server, (c.since + c.lease).saturating_sub(now) / SEC),
                State::Renewing => format!("RENEWING サーバ {} (残り {}s)", c.server, (c.since + c.lease).saturating_sub(now) / SEC),
            };
            let _ = writeln!(s, "クライアント {}: {st}", self.ifaces.get(*ifx).map(|i| i.name.as_str()).unwrap_or("?"));
        }
        if s.is_empty() {
            s.push_str("DHCP設定なし\n");
        }
        s
    }
}
