//! Link aggregation (802.3ad / 802.1AX): several cables work as one port.
//! The bundle uses the index of its first member, so switching, spanning tree
//! and the IP stack only ever see one port.

use crate::addr::MacAddr;
use crate::decode::Rd;
use crate::device::{Ctx, Device};
use crate::network::Layer;
use crate::packet::{EtherPayload, EthernetFrame, IpPayload};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub const ETHERTYPE_SLOW: u16 = 0x8809;
const LACP_MAC: MacAddr = MacAddr([0x01, 0x80, 0xc2, 0, 0, 2]);
/// Fast rate: one LACPDU a second, gone after three.
const PERIOD: SimTime = SEC;
const TIMEOUT: SimTime = 3 * SEC;

const ACTIVITY: u8 = 1;
const SHORT_TIMEOUT: u8 = 2;
const AGGREGATION: u8 = 4;
const SYNC: u8 = 8;
const COLLECTING: u8 = 16;
const DISTRIBUTING: u8 = 32;
const DEFAULTED: u8 = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LagMode {
    /// LACP, starts the conversation.
    #[default]
    Active,
    /// LACP, only answers.
    Passive,
    /// No protocol: every cable with a link is used.
    Static,
}

impl LagMode {
    pub const ALL: [LagMode; 3] = [LagMode::Active, LagMode::Passive, LagMode::Static];
    pub fn name(&self) -> &'static str {
        match self {
            LagMode::Active => "LACP active",
            LagMode::Passive => "LACP passive",
            LagMode::Static => "静的 (on)",
        }
    }
}

/// What picks the cable for a frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LagHash {
    Mac,
    Ip,
    #[default]
    IpPort,
}

impl LagHash {
    pub const ALL: [LagHash; 3] = [LagHash::Mac, LagHash::Ip, LagHash::IpPort];
    pub fn name(&self) -> &'static str {
        match self {
            LagHash::Mac => "MACアドレス",
            LagHash::Ip => "IPアドレス",
            LagHash::IpPort => "IP + ポート番号",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Lag {
    pub name: String,
    /// Member ports, ascending; the first one stands for the bundle.
    pub ports: Vec<usize>,
    pub mode: LagMode,
    pub hash: LagHash,
    #[serde(skip)]
    pub rt: BTreeMap<usize, Member>,
}

/// Runtime of one cable.
#[derive(Clone, Debug, Default)]
pub struct Member {
    pub partner: Option<Partner>,
    heard: SimTime,
    next_tx: SimTime,
    /// Frames may use it.
    pub active: bool,
    sync: bool,
    told: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Partner {
    pub system: MacAddr,
    pub key: u16,
    pub port: u16,
    state: u8,
}

fn info(b: &mut Vec<u8>, kind: u8, system: MacAddr, key: u16, port: u16, state: u8) {
    b.extend([kind, 20, 0x80, 0]);
    b.extend(system.0);
    b.extend(key.to_be_bytes());
    b.extend([0x80, 0]);
    b.extend(port.to_be_bytes());
    b.extend([state, 0, 0, 0]);
}

/// (actor, partner) of a LACPDU.
fn decode(b: &[u8]) -> Option<(Partner, Partner)> {
    let mut r = Rd(b);
    if r.take(2)? != [1, 1] {
        return None;
    }
    let mut one = || {
        r.take(4)?;
        let (system, key) = (r.mac()?, r.u16()?);
        r.u16()?;
        let (port, state) = (r.u16()?, r.u8()?);
        r.take(3)?;
        Some(Partner { system, key, port, state })
    };
    Some((one()?, one()?))
}

fn state_text(s: u8) -> String {
    let all = [
        (ACTIVITY, "Active"),
        (SHORT_TIMEOUT, "Short"),
        (AGGREGATION, "Agg"),
        (SYNC, "Sync"),
        (COLLECTING, "Coll"),
        (DISTRIBUTING, "Dist"),
        (DEFAULTED, "Default"),
    ];
    all.iter().filter(|x| s & x.0 != 0).map(|x| x.1).collect::<Vec<_>>().join(",")
}

pub(crate) fn summary(b: &[u8]) -> Option<String> {
    let (a, _) = decode(b)?;
    Some(format!("LACP {} キー={} ポート={} [{}]", a.system, a.key, a.port, state_text(a.state)))
}

pub(crate) fn describe(b: &[u8]) -> Option<Vec<String>> {
    let (a, p) = decode(b)?;
    let side = |n: &str, x: &Partner| {
        [format!("{n}: システム {} / キー {} / ポート {}", x.system, x.key, x.port), format!("{n}の状態: {}", state_text(x.state))]
    };
    Some(side("アクタ (送信側)", &a).into_iter().chain(side("パートナ (相手として見えている側)", &p)).collect())
}

impl Lag {
    pub fn lead(&self) -> usize {
        self.ports.first().copied().unwrap_or(usize::MAX)
    }
    pub fn active_ports(&self) -> Vec<usize> {
        self.ports.iter().copied().filter(|p| self.rt.get(p).is_some_and(|m| m.active)).collect()
    }

    /// The cable for a frame: always the same one for one conversation.
    pub(crate) fn pick(&self, f: &EthernetFrame, link: &[bool]) -> Option<usize> {
        let ports: Vec<usize> = self.active_ports().into_iter().filter(|p| link.get(*p) == Some(&true)).collect();
        let mut h: u32 = 0x811c_9dc5;
        let mut add = |b: &[u8]| b.iter().for_each(|x| h = (h ^ u32::from(*x)).wrapping_mul(0x0100_0193));
        let ip = match (&f.payload, self.hash) {
            (_, LagHash::Mac) => None,
            (EtherPayload::Ipv4(p), _) => Some((p.src.into(), p.dst.into(), p.ports().filter(|_| !matches!(p.payload, IpPayload::Icmp(_))))),
            (EtherPayload::Ipv6(p), _) => {
                let p = crate::netfilter::Pkt::V6(p.clone());
                Some((p.src(), p.dst(), p.ports()))
            }
            _ => None,
        };
        match ip {
            Some((s, d, ports)) => {
                add(s.to_string().as_bytes());
                add(d.to_string().as_bytes());
                if let Some((s, d)) = ports.filter(|_| self.hash == LagHash::IpPort) {
                    add(&s.to_be_bytes());
                    add(&d.to_be_bytes());
                }
            }
            None => {
                add(&f.src.0);
                add(&f.dst.0);
            }
        }
        (!ports.is_empty()).then(|| ports[(h ^ h >> 15) as usize % ports.len()])
    }
}

impl Device {
    pub fn lag_of(&self, port: usize) -> Option<&Lag> {
        self.lags.iter().find(|l| l.ports.contains(&port))
    }

    /// The port the rest of the device sees for a cable.
    pub(crate) fn logical_port(&self, port: usize) -> usize {
        self.lag_of(port).map_or(port, Lag::lead)
    }

    /// Put ports into a bundle (at least two; they leave other bundles).
    pub fn set_lag(&mut self, name: &str, ports: &[usize], mode: LagMode) {
        let mut ports: Vec<usize> = ports.iter().copied().filter(|p| *p < self.ports.len()).collect();
        ports.sort_unstable();
        ports.dedup();
        for l in &mut self.lags {
            l.ports.retain(|p| !ports.contains(p));
        }
        let hash = self.lags.iter().find(|l| l.name == name).map(|l| l.hash).unwrap_or_default();
        self.lags.retain(|l| l.name != name && !l.ports.is_empty());
        if !ports.is_empty() {
            self.lags.push(Lag { name: name.into(), ports, mode, hash, rt: Default::default() });
            self.lags.sort_by(|a, b| a.name.cmp(&b.name));
        }
    }

    /// Carrier as seen behind the bundles.
    pub(crate) fn logical_up(&self, physical: &[bool]) -> Vec<bool> {
        let mut up = physical.to_vec();
        for l in &self.lags {
            for &p in &l.ports {
                if let Some(u) = up.get_mut(p) {
                    *u = false;
                }
            }
            if let Some(u) = up.get_mut(l.lead()) {
                *u = l.active_ports().iter().any(|p| physical.get(*p) == Some(&true));
            }
        }
        up
    }

    /// Returns None when the frame was for LACP or its cable is not in use.
    pub(crate) fn lag_receive(&mut self, ctx: &mut Ctx, port: usize, frame: &EthernetFrame) -> Option<usize> {
        let pdu = match &frame.payload {
            EtherPayload::Raw { ethertype: ETHERTYPE_SLOW, data } => Some(data),
            _ => None,
        };
        let pname = self.ports[port].name.clone();
        let Some(i) = self.lags.iter().position(|l| l.ports.contains(&port)) else {
            return pdu.is_none().then_some(port); // LACPDUs are never forwarded
        };
        let l = &mut self.lags[i];
        let Some(data) = pdu else {
            if l.rt.get(&port).is_some_and(|m| m.active) {
                return Some(l.lead());
            }
            ctx.log(Layer::L2, format!("{}: {pname} はまだ束に参加していない → 破棄", l.name));
            return None;
        };
        if l.mode != LagMode::Static {
            if let Some((actor, _)) = decode(data) {
                let m = l.rt.entry(port).or_default();
                if m.partner.as_ref().is_none_or(|p| (p.system, p.key) != (actor.system, actor.key)) {
                    ctx.log(Layer::L2, format!("LACP {}: {pname} の相手は {} (キー {})", l.name, actor.system, actor.key));
                }
                (m.heard, m.partner) = (ctx.now, Some(actor));
                self.lag_update(ctx, i);
            }
        }
        None
    }

    pub(crate) fn lag_tick(&mut self, ctx: &mut Ctx) {
        for i in 0..self.lags.len() {
            self.lag_update(ctx, i);
        }
    }

    fn lag_update(&mut self, ctx: &mut Ctx, i: usize) {
        let system = self.ports.first().map_or(MacAddr::ZERO, |p| MacAddr::generate(self.id, 0).min(p.mac));
        let Lag { name, ports, mode, rt, .. } = &mut self.lags[i];
        let (mode, lacp) = (*mode, *mode != LagMode::Static);
        rt.retain(|p, _| ports.contains(p));
        let mut group = None;
        let mut changed = false;
        for &p in ports.iter() {
            let m = rt.entry(p).or_default();
            let link = ctx.phys_up.get(p).copied().unwrap_or(false);
            if m.partner.is_some() && (!link || ctx.now.saturating_sub(m.heard) >= TIMEOUT) {
                m.partner = None;
                if link {
                    ctx.log(Layer::L2, format!("LACP {name}: {} で相手の LACPDU が途絶えた", self.ports[p].name));
                }
            }
            // every cable must lead to the same device
            let who = m.partner.as_ref().map(|x| (x.system, x.key));
            group = group.or(who);
            m.sync = link && (!lacp || who.is_some() && group == who);
            let theirs = m.partner.as_ref().is_some_and(|x| x.state & SYNC != 0);
            let active = m.sync && (!lacp || theirs);
            if active != m.active {
                changed = true;
                m.active = active;
                ctx.log(Layer::L2, format!("{name}: {} を束{}", self.ports[p].name, if active { "に追加" } else { "から外した" }));
            }
            if !lacp || !link || mode == LagMode::Passive && who.is_none() {
                continue;
            }
            if ctx.now >= m.next_tx || m.told != m.sync {
                (m.next_tx, m.told) = (ctx.now + PERIOD, m.sync);
                let mut state = SHORT_TIMEOUT | AGGREGATION;
                for (on, bit) in [(mode == LagMode::Active, ACTIVITY), (m.sync, SYNC), (m.sync, COLLECTING), (active, DISTRIBUTING), (who.is_none(), DEFAULTED)] {
                    state |= if on { bit } else { 0 };
                }
                let key = ports[0] as u16 + 1;
                let mut data = vec![1, 1];
                info(&mut data, 1, system, key, p as u16 + 1, state);
                match &m.partner {
                    Some(x) => info(&mut data, 2, x.system, x.key, x.port, x.state),
                    None => info(&mut data, 2, MacAddr::ZERO, 0, 0, 0),
                }
                data.extend([3, 16]);
                data.resize(110, 0);
                let payload = EtherPayload::Raw { ethertype: ETHERTYPE_SLOW, data };
                ctx.out.push((p, EthernetFrame { dst: LACP_MAC, src: self.ports[p].mac, vlan: None, payload }));
            }
        }
        if changed {
            ctx.port_up = self.logical_up(&ctx.phys_up);
        }
    }

    /// The real port for a frame leaving through a logical one. None: no
    /// cable of the bundle is usable.
    pub(crate) fn lag_egress(&self, port: usize, f: &EthernetFrame, link: &[bool]) -> Option<usize> {
        match (&f.payload, self.lag_of(port)) {
            (EtherPayload::Raw { ethertype: ETHERTYPE_SLOW, .. }, _) | (_, None) => Some(port),
            (_, Some(l)) => l.pick(f, link),
        }
    }

    /// Like `show etherchannel summary`.
    pub fn show_lag(&self) -> String {
        if self.lags.is_empty() {
            return "リンク集約は設定されていません\n".into();
        }
        let mut s = String::new();
        for l in &self.lags {
            let n = l.active_ports().len();
            let _ = writeln!(s, "{} [{}] {} / 振り分け: {}", l.name, l.mode.name(), if n > 0 { format!("稼働中 ({n}/{} 本)", l.ports.len()) } else { "ダウン".into() }, l.hash.name());
            for p in &l.ports {
                let Some(port) = self.ports.get(*p) else { continue };
                let m = l.rt.get(p).cloned().unwrap_or_default();
                let who = match &m.partner {
                    Some(x) => format!("相手 {} ポート {}", x.system, x.port),
                    None if l.mode == LagMode::Static => String::new(),
                    None => "相手から LACPDU が届いていない".into(),
                };
                let _ = writeln!(s, "  {:<8} {:<8} {who}", port.name, if m.active { "使用中" } else { "停止" });
            }
        }
        s
    }
}
