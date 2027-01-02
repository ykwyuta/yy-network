//! VRRPv3 (RFC 5798) for IPv4: routers share a virtual address, and one of
//! them answers for it with a virtual MAC.

use crate::addr::MacAddr;
use crate::decode::Rd;
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::{checksum, ArpOp, ArpPacket, EtherPayload, IpPayload, Ipv4Packet};
use crate::{SimTime, MS};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const PROTO_VRRP: u8 = 112;
pub const VRRP_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 18);
pub const VRRP_MAC: MacAddr = MacAddr([0x01, 0, 0x5e, 0, 0, 18]);

pub fn virtual_mac(vrid: u8) -> MacAddr {
    MacAddr([0, 0, 0x5e, 0, 1, vrid])
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VrrpGroup {
    pub iface: String,
    pub vrid: u8,
    pub vip: Ipv4Addr,
    pub priority: u8,
    pub preempt: bool,
    pub advert_ms: u32,
    /// Lower the priority while this interface has no link.
    pub track: Option<String>,
    pub decrement: u8,
    #[serde(skip)]
    pub rt: VrrpRt,
}

impl Default for VrrpGroup {
    fn default() -> Self {
        VrrpGroup {
            iface: String::new(),
            vrid: 1,
            vip: Ipv4Addr::UNSPECIFIED,
            priority: 100,
            preempt: true,
            advert_ms: 1000,
            track: None,
            decrement: 20,
            rt: VrrpRt::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VrrpState {
    #[default]
    Init,
    Backup,
    Master,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct VrrpRt {
    pub state: VrrpState,
    /// Next advertisement (master) or takeover (backup).
    timer: SimTime,
    pub master: Option<(Ipv4Addr, u8)>,
}

struct Advert {
    vrid: u8,
    priority: u8,
    centisecs: u16,
    vips: Vec<Ipv4Addr>,
}

fn decode(b: &[u8]) -> Option<Advert> {
    let mut r = Rd(b);
    if r.u8()? != 0x31 {
        return None;
    }
    let (vrid, priority, _, centisecs, _) = (r.u8()?, r.u8()?, r.u8()?, r.u16()?, r.u16()?);
    Some(Advert { vrid, priority, centisecs, vips: std::iter::from_fn(|| r.ip()).collect() })
}

pub(crate) fn summary(b: &[u8]) -> Option<String> {
    let a = decode(b)?;
    let end = if a.priority == 0 { " (マスタを降りる)" } else { "" };
    Some(format!("VRRP 広告 VRID={} 優先度={}{end} 仮想IP={}", a.vrid, a.priority, list(&a.vips)))
}

pub(crate) fn describe(b: &[u8]) -> Option<Vec<String>> {
    let a = decode(b)?;
    Some(vec![
        "バージョン: 3 / タイプ: 1 (広告)".into(),
        format!("VRID: {} (仮想MAC {})", a.vrid, virtual_mac(a.vrid)),
        format!("優先度: {}", a.priority),
        format!("広告間隔: {} ms", u32::from(a.centisecs) * 10),
        format!("仮想IP: {}", list(&a.vips)),
    ])
}

fn list(v: &[Ipv4Addr]) -> String {
    v.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ")
}

impl VrrpGroup {
    fn skew(&self, priority: u8) -> SimTime {
        let adv = self.interval();
        3 * adv + (256 - SimTime::from(priority)) * adv / 256
    }
    fn interval(&self) -> SimTime {
        SimTime::from(self.advert_ms.clamp(10, 40_000)) * MS
    }
}

impl IpNode {
    /// Virtual addresses we answer for right now.
    pub(crate) fn virtual_ips(&self) -> impl Iterator<Item = (&VrrpGroup, Ipv4Addr)> {
        self.vrrp.iter().filter(|g| g.rt.state == VrrpState::Master).map(|g| (g, g.vip))
    }

    /// The virtual MAC for an address on an interface.
    pub(crate) fn vrrp_mac_for(&self, ifx: usize, ip: Ipv4Addr) -> Option<MacAddr> {
        self.virtual_ips().find(|(g, v)| *v == ip && g.iface == self.ifaces[ifx].name).map(|(g, _)| virtual_mac(g.vrid))
    }

    /// Does this interface take frames for `mac` because of VRRP?
    pub(crate) fn vrrp_accepts(&self, ifx: usize, mac: MacAddr) -> bool {
        if self.vrrp.is_empty() {
            return false;
        }
        let mut here = self.vrrp.iter().filter(|g| g.iface == self.ifaces[ifx].name);
        here.any(|g| mac == VRRP_MAC || g.rt.state == VrrpState::Master && mac == virtual_mac(g.vrid))
    }

    /// Is the interface up, its port included?
    pub(crate) fn carrier(&self, ctx: &Ctx, name: &str) -> bool {
        self.ifaces.iter().find(|i| i.name == name).is_some_and(|i| {
            i.enabled && i.port.map_or(ctx.port_up.iter().any(|u| *u), |p| ctx.port_up.get(p) == Some(&true))
        })
    }

    fn vrrp_priority(&self, ctx: &Ctx, g: &VrrpGroup) -> u8 {
        let lost = g.track.as_deref().is_some_and(|t| !self.carrier(ctx, t));
        g.priority.saturating_sub(if lost { g.decrement } else { 0 }).max(1)
    }

    fn vrrp_send(&mut self, ctx: &mut Ctx, n: usize, priority: u8) {
        let g = &self.vrrp[n];
        let Some(ifx) = self.iface_by_name(&g.iface) else { return };
        let Some(me) = self.ifaces[ifx].addr else { return };
        let (vrid, cs) = (g.vrid, (g.interval() / (10 * MS)) as u16);
        let mut data = vec![0x31, vrid, priority, 1];
        data.extend(cs.to_be_bytes());
        data.extend([0, 0]);
        data.extend(g.vip.octets());
        let mut pseudo = me.addr.octets().to_vec();
        pseudo.extend(VRRP_GROUP.octets());
        pseudo.extend([0, PROTO_VRRP, 0, data.len() as u8]);
        let sum = checksum(&data, u32::from(!checksum(&pseudo, 0)));
        data[6..8].copy_from_slice(&sum.to_be_bytes());
        let mut p = Ipv4Packet::new(me.addr, VRRP_GROUP, IpPayload::Raw { proto: PROTO_VRRP, data });
        (p.ttl, p.id) = (255, self.next_ip_id());
        if let Some(p) = self.nf_originate(ctx, ifx, p) {
            self.emit_from(ctx, ifx, virtual_mac(vrid), VRRP_MAC, EtherPayload::Ipv4(p.into_v4()));
        }
    }

    fn vrrp_become(&mut self, ctx: &mut Ctx, n: usize, state: VrrpState, why: &str) {
        let g = &mut self.vrrp[n];
        let (vrid, vip, old) = (g.vrid, g.vip, g.rt.state);
        g.rt.state = state;
        let priority = self.vrrp_priority(ctx, &self.vrrp[n]);
        let g = &mut self.vrrp[n];
        g.rt.timer = ctx.now + if state == VrrpState::Master { g.interval() } else { g.skew(priority) };
        if old == state {
            return;
        }
        ctx.log(Layer::L3, format!("VRRP グループ {vrid}: {old:?} → {state:?} ({why})"));
        if state != VrrpState::Master {
            g.rt.master = None;
            return;
        }
        let Some(ifx) = self.iface_by_name(&self.vrrp[n].iface) else { return };
        self.vrrp[n].rt.master = self.ifaces[ifx].addr.map(|a| (a.addr, priority));
        self.vrrp_send(ctx, n, priority);
        ctx.log(Layer::L2, format!("Gratuitous ARP: {vip} は {} と通知 (スイッチの MAC テーブルも切り替わる)", virtual_mac(vrid)));
        let mac = virtual_mac(vrid);
        let arp = ArpPacket { op: ArpOp::Request, sender_mac: mac, sender_ip: vip, target_mac: MacAddr::ZERO, target_ip: vip };
        self.emit_from(ctx, ifx, mac, MacAddr::BROADCAST, EtherPayload::Arp(arp));
    }

    pub(crate) fn vrrp_input(&mut self, ctx: &mut Ctx, ifx: usize, p: &Ipv4Packet, data: &[u8]) {
        let Some(a) = decode(data).filter(|_| p.ttl == 255) else { return };
        let name = &self.ifaces[ifx].name;
        let Some(n) = self.vrrp.iter().position(|g| g.vrid == a.vrid && g.iface == *name) else { return };
        let me = self.ifaces[ifx].addr.map_or(Ipv4Addr::UNSPECIFIED, |x| x.addr);
        let mine = self.vrrp_priority(ctx, &self.vrrp[n]);
        let g = &self.vrrp[n];
        if !a.vips.contains(&g.vip) {
            ctx.log(Layer::L3, format!("VRRP グループ {}: {} の仮想IP {} が自分の設定 {} と違う → 無視", g.vrid, p.src, list(&a.vips), g.vip));
            return;
        }
        match g.rt.state {
            VrrpState::Master if (a.priority, p.src) > (mine, me) => {
                self.vrrp_become(ctx, n, VrrpState::Backup, &format!("{} の優先度 {} のほうが高い", p.src, a.priority));
                self.vrrp[n].rt.master = Some((p.src, a.priority));
            }
            VrrpState::Backup if a.priority == 0 => {
                // the master says goodbye: only wait the skew time
                let g = &mut self.vrrp[n];
                g.rt.timer = ctx.now + g.skew(mine) - 3 * g.interval();
            }
            VrrpState::Backup if !g.preempt || a.priority >= mine => {
                let g = &mut self.vrrp[n];
                g.rt.timer = ctx.now + g.skew(mine);
                g.rt.master = Some((p.src, a.priority));
            }
            _ => {}
        }
    }

    pub(crate) fn vrrp_tick(&mut self, ctx: &mut Ctx) {
        for n in 0..self.vrrp.len() {
            let g = &self.vrrp[n];
            let usable = !g.vip.is_unspecified()
                && self.carrier(ctx, &g.iface)
                && self.iface_by_name(&g.iface).is_some_and(|i| self.ifaces[i].addr.is_some());
            match g.rt.state {
                _ if !usable => {
                    if g.rt.state != VrrpState::Init {
                        self.vrrp_become(ctx, n, VrrpState::Init, "インターフェースがダウン");
                    }
                }
                VrrpState::Init => self.vrrp_become(ctx, n, VrrpState::Backup, "開始"),
                VrrpState::Backup if ctx.now >= g.rt.timer => {
                    self.vrrp_become(ctx, n, VrrpState::Master, "より優先度の高いマスタの広告がない");
                }
                VrrpState::Master if ctx.now >= g.rt.timer => {
                    let priority = self.vrrp_priority(ctx, g);
                    self.vrrp_send(ctx, n, priority);
                    self.vrrp_become(ctx, n, VrrpState::Master, "");
                }
                _ => {}
            }
        }
    }

    pub fn show_vrrp(&self) -> String {
        if self.vrrp.is_empty() {
            return "VRRP は設定されていません\n".into();
        }
        let mut s = String::from("IF          グループ 優先度 状態    仮想IP           仮想MAC            マスタ\n");
        for g in &self.vrrp {
            let master = g.rt.master.map_or("-".into(), |(ip, p)| format!("{ip} (優先度 {p})"));
            let _ = writeln!(
                s,
                "{:<11} {:<8} {:<6} {:<7} {:<16} {}  {master}{}",
                g.iface, g.vrid, g.priority, format!("{:?}", g.rt.state), g.vip, virtual_mac(g.vrid),
                g.track.as_ref().map(|t| format!("  追跡 {t} (-{})", g.decrement)).unwrap_or_default()
            );
        }
        s
    }
}
