//! Load balancing. Layer 4 rewrites or forwards packets (the servers see the
//! client's address); layer 7 is a proxy ([`crate::proxy`]) that reads HTTP.

use crate::apps::{App, AppAction};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::nat;
use crate::network::Layer;
use crate::packet::*;
use crate::tcp::ConnKey;
use crate::waf::WafConfig;
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

const FLOW_IDLE: SimTime = 300 * SEC;
const STICKY: SimTime = 1800 * SEC;
pub(crate) const COOKIE: &str = "YYSRV";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LbMode {
    /// Rewrite the destination of each packet.
    #[default]
    L4Nat,
    /// Hand the packet to the server unchanged; it answers the client itself.
    L4Dsr,
    /// End the connection here and read HTTP.
    L7Http,
}

impl LbMode {
    pub const ALL: [LbMode; 3] = [LbMode::L4Nat, LbMode::L4Dsr, LbMode::L7Http];
    pub fn name(&self) -> &'static str {
        match self {
            LbMode::L4Nat => "L4 NAT",
            LbMode::L4Dsr => "L4 DSR",
            LbMode::L7Http => "L7 HTTP",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LbAlgorithm {
    #[default]
    RoundRobin,
    LeastConnections,
    SourceHash,
}

impl LbAlgorithm {
    pub const ALL: [LbAlgorithm; 3] = [LbAlgorithm::RoundRobin, LbAlgorithm::LeastConnections, LbAlgorithm::SourceHash];
    pub fn name(&self) -> &'static str {
        match self {
            LbAlgorithm::RoundRobin => "ラウンドロビン",
            LbAlgorithm::LeastConnections => "最小接続数",
            LbAlgorithm::SourceHash => "送信元IPハッシュ",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LbPersistence {
    #[default]
    None,
    SourceIp,
    /// Layer 7 only.
    Cookie,
}

impl LbPersistence {
    pub const ALL: [LbPersistence; 3] = [LbPersistence::None, LbPersistence::SourceIp, LbPersistence::Cookie];
    pub fn name(&self) -> &'static str {
        match self {
            LbPersistence::None => "なし",
            LbPersistence::SourceIp => "送信元IP",
            LbPersistence::Cookie => "Cookie (L7のみ)",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthCheck {
    None,
    /// The port accepts a connection.
    #[default]
    Tcp,
    /// GET of this path gives 2xx or 3xx.
    Http(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LbMember {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub weight: u32,
    pub enabled: bool,
    /// Layer 7: only requests for this host / below this path ("" = any).
    pub host: String,
    pub path: String,
}

impl Default for LbMember {
    fn default() -> Self {
        LbMember { ip: Ipv4Addr::UNSPECIFIED, port: 80, weight: 1, enabled: true, host: String::new(), path: String::new() }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VirtualServer {
    pub name: String,
    pub enabled: bool,
    /// Unspecified: every address of this device.
    pub vip: Ipv4Addr,
    pub port: u16,
    pub udp: bool,
    pub mode: LbMode,
    pub algorithm: LbAlgorithm,
    pub persistence: LbPersistence,
    /// L4 NAT: use our own address towards the servers, so that answers come
    /// back even when we are not their gateway.
    pub snat: bool,
    pub members: Vec<LbMember>,
    pub health: HealthCheck,
    pub interval_secs: u32,
    /// Failures in a row before a server is taken out, successes to return.
    pub fall: u32,
    pub rise: u32,
    /// Layer 7: clients speak HTTPS, the servers plain HTTP.
    pub tls: bool,
    pub tls_names: Vec<String>,
    /// Layer 7: tell the server the client's address.
    pub forwarded_for: bool,
    pub cache: bool,
    pub waf: WafConfig,
}

impl Default for VirtualServer {
    fn default() -> Self {
        VirtualServer {
            name: "web".into(),
            enabled: true,
            vip: Ipv4Addr::UNSPECIFIED,
            port: 80,
            udp: false,
            mode: LbMode::L4Nat,
            algorithm: LbAlgorithm::RoundRobin,
            persistence: LbPersistence::None,
            snat: true,
            members: vec![],
            health: HealthCheck::Tcp,
            interval_secs: 2,
            fall: 2,
            rise: 2,
            tls: false,
            tls_names: vec![],
            forwarded_for: true,
            cache: false,
            waf: WafConfig::default(),
        }
    }
}

/// Runtime of one server.
#[derive(Clone, Debug, Default)]
pub struct MemberRt {
    /// None: not checked yet.
    pub up: Option<bool>,
    streak: u32,
    next_check: SimTime,
    checking: bool,
    /// Smooth weighted round robin.
    current: i64,
    pub total: u64,
    pub why: String,
}

type End = (IpAddr, u16);

#[derive(Clone, Debug)]
struct Flow {
    vs: usize,
    member: usize,
    client: End,
    vip: End,
    server: End,
    /// What the server sees as the client.
    seen: End,
    last: SimTime,
    fins: u8,
}

#[derive(Clone, Debug, Default)]
pub struct LbRuntime {
    pub members: Vec<Vec<MemberRt>>,
    flows: HashMap<(u8, End, End), Flow>,
    /// (proto, server, seen) -> key in `flows`.
    back: HashMap<(u8, End, End), (u8, End, End)>,
    sticky: HashMap<(usize, Ipv4Addr), (usize, SimTime)>,
    next_port: u16,
}

/// What to do with a packet that belongs to a layer 4 virtual server.
#[derive(Debug, PartialEq)]
pub(crate) enum Lb4 {
    /// Rewritten: route it on.
    Rewritten(String),
    /// Send it as it is to this server.
    Direct(Ipv4Addr, String),
    Refused(String),
}

impl VirtualServer {
    pub(crate) fn proto(&self) -> u8 {
        if self.udp && self.mode != LbMode::L7Http { PROTO_UDP } else { PROTO_TCP }
    }
}

impl LbRuntime {
    fn fit(&mut self, cfg: &[VirtualServer]) {
        self.members.resize(cfg.len(), vec![]);
        for (m, v) in self.members.iter_mut().zip(cfg) {
            m.resize(v.members.len(), MemberRt::default());
        }
    }

    /// Choose a server. `skip`: already tried for this request.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn pick(&mut self, cfg: &[VirtualServer], vs: usize, client: Ipv4Addr, req: Option<(&str, &str, Option<usize>)>, skip: &[usize], active: &[usize], now: SimTime) -> Option<usize> {
        self.fit(cfg);
        let v = &cfg[vs];
        let fits = |m: &LbMember| match req {
            Some((host, path, _)) => {
                (m.host.is_empty() || m.host.eq_ignore_ascii_case(host)) && (m.path.is_empty() || path.starts_with(&m.path))
            }
            None => true,
        };
        // the most specific rule that matches the request wins
        let rank = |m: &LbMember| (!m.host.is_empty(), m.path.len());
        let best = v.members.iter().filter(|m| m.enabled && fits(m)).map(rank).max()?;
        let rt = &mut self.members[vs];
        let usable: Vec<usize> = (0..v.members.len())
            .filter(|i| {
                let m = &v.members[*i];
                m.enabled && m.weight > 0 && fits(m) && rank(m) == best && rt[*i].up != Some(false) && !skip.contains(i)
            })
            .collect();
        let sticky = match v.persistence {
            LbPersistence::None => None,
            LbPersistence::SourceIp => self.sticky.get(&(vs, client)).filter(|s| now.saturating_sub(s.1) < STICKY).map(|s| s.0),
            LbPersistence::Cookie => req.and_then(|r| r.2),
        };
        let choice = match sticky.filter(|m| usable.contains(m)) {
            Some(m) => m,
            None => match v.algorithm {
                LbAlgorithm::RoundRobin => {
                    let total: i64 = usable.iter().map(|i| i64::from(v.members[*i].weight)).sum();
                    for &i in &usable {
                        rt[i].current += i64::from(v.members[i].weight);
                    }
                    let i = *usable.iter().max_by_key(|i| (rt[**i].current, std::cmp::Reverse(**i)))?;
                    rt[i].current -= total;
                    i
                }
                LbAlgorithm::LeastConnections => *usable
                    .iter()
                    .min_by_key(|i| (active.get(**i).copied().unwrap_or(0) as u64 * 1000 / u64::from(v.members[**i].weight), rt[**i].total, **i))?,
                LbAlgorithm::SourceHash => {
                    let slots: Vec<usize> = usable.iter().flat_map(|i| vec![*i; v.members[*i].weight.min(100) as usize]).collect();
                    let h = client.octets().iter().fold(0x811c_9dc5u32, |h, b| (h ^ u32::from(*b)).wrapping_mul(0x0100_0193));
                    *slots.get((h ^ h >> 15) as usize % slots.len().max(1))?
                }
            },
        };
        rt[choice].total += 1;
        self.sticky.insert((vs, client), (choice, now));
        Some(choice)
    }

    /// For a simulation: what is known about the servers, and the
    /// connections if `live`.
    pub(crate) fn snapshot(&self, live: bool) -> Self {
        if live { self.clone() } else { LbRuntime { members: self.members.clone(), ..Default::default() } }
    }

    fn active4(&self, vs: usize, n: usize) -> Vec<usize> {
        let mut v = vec![0; n];
        for f in self.flows.values().filter(|f| f.vs == vs && f.fins < 2) {
            if let Some(x) = v.get_mut(f.member) {
                *x += 1;
            }
        }
        v
    }

    /// Translate a packet, either way. `mine`: our addresses; `source`: our
    /// address towards a server.
    pub(crate) fn packet(
        &mut self,
        cfg: &[VirtualServer],
        p: &mut Ipv4Packet,
        now: SimTime,
        mine: impl Fn(Ipv4Addr) -> bool,
        source: impl Fn(Ipv4Addr) -> Option<Ipv4Addr>,
    ) -> Option<Lb4> {
        let proto = p.payload.proto();
        if !matches!(proto, PROTO_TCP | PROTO_UDP) {
            return None;
        }
        let (sport, dport) = p.ports()?;
        let (src, dst): (End, End) = ((p.src.into(), sport), (p.dst.into(), dport));
        let (fin, rst, syn) = match &p.payload {
            IpPayload::Tcp(t) => (t.flags.has(TcpFlags::FIN), t.flags.has(TcpFlags::RST), t.flags.has(TcpFlags::SYN)),
            _ => (false, false, false),
        };
        let v4 = |e: End| match e.0 {
            IpAddr::V4(a) => a,
            _ => Ipv4Addr::UNSPECIFIED,
        };
        if let Some(f) = self.back.get(&(proto, src, dst)).copied().and_then(|k| self.flows.get_mut(&k)) {
            f.last = now;
            f.fins = f.fins.saturating_add(u8::from(fin) + 2 * u8::from(rst));
            (p.src, p.dst) = (v4(f.vip), v4(f.client));
            nat::set_src_port(p, f.vip.1);
            nat::set_dst_port(p, f.client.1);
            return Some(Lb4::Rewritten(format!("ロードバランサ: サーバ {} の応答の送信元を仮想IP {}:{} に戻す", f.server.0, f.vip.0, f.vip.1)));
        }
        let vs = cfg.iter().position(|v| {
            v.enabled && v.mode != LbMode::L7Http && v.proto() == proto && v.port == dport && if v.vip.is_unspecified() { mine(p.dst) } else { v.vip == p.dst }
        })?;
        let v = &cfg[vs];
        let key = (proto, src, dst);
        let usable = |f: &Flow, rt: &Self| !(syn && f.fins >= 2) && f.vs == vs && v.members.get(f.member).is_some() && rt.members.get(vs).and_then(|m| m.get(f.member)).is_none_or(|m| m.up != Some(false));
        let known = self.flows.get(&key).filter(|f| usable(f, self)).cloned();
        let mut text = String::new();
        let flow = match known {
            Some(f) => f,
            None => {
                let active = self.active4(vs, v.members.len());
                let Some(m) = self.pick(cfg, vs, p.src, None, &[], &active, now) else {
                    return Some(Lb4::Refused(format!("ロードバランサ {}: 使えるサーバがない", v.name)));
                };
                let to = &v.members[m];
                let server: End = (to.ip.into(), if v.mode == LbMode::L4Dsr { dport } else { to.port });
                let seen = match source(to.ip).filter(|_| v.snat && v.mode == LbMode::L4Nat) {
                    Some(me) => {
                        self.next_port = if self.next_port < 30_000 || self.next_port >= 39_999 { 30_000 } else { self.next_port + 1 };
                        (me.into(), self.next_port)
                    }
                    None => src,
                };
                let f = Flow { vs, member: m, client: src, vip: dst, server, seen, last: now, fins: 0 };
                if let Some(old) = self.flows.insert(key, f.clone()) {
                    self.back.remove(&(proto, old.server, old.seen));
                }
                if v.mode == LbMode::L4Nat {
                    self.back.insert((proto, server, seen), key);
                }
                let _ = write!(text, "ロードバランサ {} ({}): {} からの新しい通信をサーバ {} に割り当て", v.name, v.algorithm.name(), p.src, to.ip);
                f
            }
        };
        if let Some(f) = self.flows.get_mut(&key) {
            f.last = now;
            f.fins = f.fins.saturating_add(u8::from(fin) + 2 * u8::from(rst));
        }
        if v.mode == LbMode::L4Dsr {
            if text.is_empty() {
                text = format!("ロードバランサ {}: サーバ {} へそのまま渡す (DSR)", v.name, flow.server.0);
            }
            return Some(Lb4::Direct(v4(flow.server), text));
        }
        (p.src, p.dst) = (v4(flow.seen), v4(flow.server));
        nat::set_src_port(p, flow.seen.1);
        nat::set_dst_port(p, flow.server.1);
        if text.is_empty() {
            text = format!("ロードバランサ {}: 宛先を {}:{} に変換", v.name, flow.server.0, flow.server.1);
        } else if flow.seen != flow.client {
            let _ = write!(text, " (送信元も自分のアドレス {} に変換)", flow.seen.0);
        }
        Some(Lb4::Rewritten(text))
    }

    fn expire(&mut self, now: SimTime) {
        let dead: Vec<_> = self
            .flows
            .iter()
            .filter(|(_, f)| now.saturating_sub(f.last) >= if f.fins >= 2 { 10 * SEC } else { FLOW_IDLE })
            .map(|(k, f)| (*k, (k.0, f.server, f.seen)))
            .collect();
        for (k, b) in dead {
            self.flows.remove(&k);
            self.back.remove(&b);
        }
        self.sticky.retain(|_, s| now.saturating_sub(s.1) < STICKY);
    }
}

/// A health check connection.
#[derive(Debug)]
pub struct Probe {
    vs: usize,
    member: usize,
    path: Option<String>,
    started: SimTime,
    rx: Vec<u8>,
}

impl Probe {
    pub(crate) fn timed_out(&self, now: SimTime) -> bool {
        now.saturating_sub(self.started) >= 2 * SEC
    }
    pub(crate) fn open(&self) -> Vec<AppAction> {
        match &self.path {
            Some(p) => vec![AppAction::Write(format!("GET {p} HTTP/1.1\r\nHost: health\r\nUser-Agent: yy-network-health\r\nConnection: close\r\n\r\n").into_bytes())],
            None => vec![AppAction::Close],
        }
    }
}

impl IpNode {
    /// (active, per member) connections of a virtual server.
    pub fn lb_active(&self, vs: usize) -> Vec<usize> {
        let n = self.lb.get(vs).map_or(0, |v| v.members.len());
        let mut v = self.rt.lb.active4(vs, n);
        for (_, app) in self.rt.conns.values() {
            if let App::ProxyBack(b) = app {
                if let Some(x) = b.member.filter(|m| m.0 == vs).and_then(|m| v.get_mut(m.1)) {
                    *x += 1;
                }
            }
        }
        v
    }

    /// Returns None when the packet was handed on or dropped here.
    pub(crate) fn lb_input(&mut self, ctx: &mut Ctx, ifx: usize, mut p: Ipv4Packet) -> Option<Ipv4Packet> {
        if self.lb.iter().all(|v| v.mode == LbMode::L7Http) {
            return Some(p);
        }
        let mut rt = std::mem::take(&mut self.rt.lb);
        let source = |d| self.lookup(d).and_then(|h| self.ifaces[h.iface].addr).map(|a| a.addr);
        let r = rt.packet(&self.lb, &mut p, ctx.now, |a| self.is_my_ip(a), source);
        self.rt.lb = rt;
        match r {
            None => Some(p),
            Some(Lb4::Rewritten(t)) => {
                ctx.log(Layer::Nat, t);
                Some(p)
            }
            Some(Lb4::Direct(to, t)) => {
                ctx.log(Layer::Nat, t);
                match self.lookup(to) {
                    Some(h) if h.next_hop == to => self.output(ctx, h.iface, to, p, true),
                    _ => ctx.log(Layer::L3, format!("DSR: サーバ {to} が同じネットワークにない → 破棄")),
                }
                None
            }
            Some(Lb4::Refused(t)) => {
                ctx.log(Layer::Nat, t);
                if let IpPayload::Tcp(s) = &p.payload {
                    if let Some(r) = crate::tcp::reset_for(s) {
                        let key: ConnKey = (p.dst.into(), s.dst_port, p.src.into(), s.src_port);
                        self.send_tcp(ctx, key, r);
                    }
                } else {
                    self.send_icmp_error(ctx, ifx, &p, IcmpPacket::DestUnreachable { code: 3, original: vec![], mtu: 0 });
                }
                None
            }
        }
    }

    pub(crate) fn lb_tick(&mut self, ctx: &mut Ctx) {
        if self.lb.is_empty() {
            return;
        }
        self.rt.lb.fit(&self.lb);
        self.rt.lb.expire(ctx.now);
        for vs in 0..self.lb.len() {
            for member in 0..self.lb[vs].members.len() {
                let v = &self.lb[vs];
                let m = &v.members[member];
                let rt = &mut self.rt.lb.members[vs][member];
                let path = match &v.health {
                    HealthCheck::None => {
                        rt.up = None;
                        continue;
                    }
                    HealthCheck::Tcp => None,
                    HealthCheck::Http(p) => Some(if p.starts_with('/') { p.clone() } else { format!("/{p}") }),
                };
                if !v.enabled || !m.enabled || rt.checking || ctx.now < rt.next_check {
                    continue;
                }
                rt.checking = true;
                rt.next_check = ctx.now + SimTime::from(v.interval_secs.max(1)) * SEC;
                let (ip, port) = (m.ip, m.port);
                let probe = Probe { vs, member, path, started: ctx.now, rx: vec![] };
                if self.open_conn(ctx, ip, port, App::LbProbe(probe)).is_none() {
                    self.lb_checked(ctx, vs, member, Err("経路がない".into()));
                }
            }
        }
    }

    /// A health check ended.
    pub(crate) fn lb_probe_done(&mut self, ctx: &mut Ctx, p: &mut Probe, error: Option<&str>) {
        if std::mem::replace(&mut p.started, SimTime::MAX) == SimTime::MAX {
            return;
        }
        let result = match (error, &p.path) {
            (Some(e), _) => Err(e.to_string()),
            (None, None) => Ok(()),
            (None, Some(_)) => {
                let text = String::from_utf8_lossy(&p.rx);
                let status = text.split_whitespace().nth(1).unwrap_or("応答なし").to_string();
                if status.starts_with(['2', '3']) { Ok(()) } else { Err(format!("HTTP {status}")) }
            }
        };
        self.lb_checked(ctx, p.vs, p.member, result);
    }

    pub(crate) fn lb_probe_data(&mut self, p: &mut Probe, d: &[u8]) {
        p.rx.extend_from_slice(&d[..d.len().min(256usize.saturating_sub(p.rx.len()))]);
    }

    pub(crate) fn lb_checked(&mut self, ctx: &mut Ctx, vs: usize, member: usize, result: Result<(), String>) {
        let Some(v) = self.lb.get(vs) else { return };
        let Some(rt) = self.rt.lb.members.get_mut(vs).and_then(|m| m.get_mut(member)) else { return };
        let Some(m) = v.members.get(member) else { return };
        rt.checking = false;
        let ok = result.is_ok();
        rt.why = result.err().unwrap_or_default();
        if rt.up == Some(ok) {
            rt.streak = 0;
            return;
        }
        rt.streak += 1;
        if rt.up.is_none() && ok || rt.streak >= if ok { v.rise } else { v.fall }.max(1) {
            (rt.up, rt.streak) = (Some(ok), 0);
            let text = if ok { "復帰 → 振り分けに加える".to_string() } else { format!("応答なし ({}) → 振り分けから外す", rt.why) };
            ctx.log(Layer::App, format!("ヘルスチェック {}: サーバ {}:{} {text}", v.name, m.ip, m.port));
        }
    }

    pub fn show_lb(&self) -> String {
        if self.lb.is_empty() {
            return "仮想サーバは設定されていません\n".into();
        }
        let mut s = String::new();
        for (i, v) in self.lb.iter().enumerate() {
            let vip = if v.vip.is_unspecified() { "*".to_string() } else { v.vip.to_string() };
            let _ = writeln!(
                s, "{} {vip}:{}/{} [{}] {} / セッション維持: {}{}{}", v.name, v.port, proto_name(v.proto()), v.mode.name(),
                v.algorithm.name(), v.persistence.name(), if v.tls && v.mode == LbMode::L7Http { " / TLS終端" } else { "" }, if v.enabled { "" } else { " (停止中)" }
            );
            let active = self.lb_active(i);
            for (k, m) in v.members.iter().enumerate() {
                let rt = self.rt.lb.members.get(i).and_then(|x| x.get(k)).cloned().unwrap_or_default();
                let state = match (m.enabled, rt.up) {
                    (false, _) => "停止".to_string(),
                    (_, Some(true)) => "UP".into(),
                    (_, Some(false)) => format!("DOWN ({})", rt.why),
                    _ => "未確認".into(),
                };
                let rule = format!("{}{}", m.host, m.path);
                let _ = writeln!(s, "  {:<21} 重み {:<3} 接続 {:<4} 累計 {:<5} {state}{}", format!("{}:{}", m.ip, m.port), m.weight, active.get(k).unwrap_or(&0), rt.total, if rule.is_empty() { rule } else { format!("  条件 {rule}") });
            }
        }
        s
    }
}
