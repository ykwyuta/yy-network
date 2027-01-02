//! What the ports of a managed switch check before anybody may use them:
//! 802.1X and MAC authentication, port security, DHCP snooping with dynamic
//! ARP inspection and IP source guard, BPDU and root guard, loop detection,
//! storm control, isolated ports and the voice VLAN.

use crate::addr::MacAddr;
use crate::device::{Ctx, Device, Fault};
use crate::dhcp::{self, DhcpMessage};
use crate::dot11::{eap_of, eapol};
use crate::eap::{self, Login, Peer, PeerStep};
use crate::ipv6::{Icmp6, Ipv6Payload};
use crate::network::Layer;
use crate::packet::*;
use crate::radius::{Answer, Asker, Question, RadiusClient, RadiusTarget};
use crate::stp::BridgeId;
use crate::switch::{PortMode, Switch};
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const ETHERTYPE_EAPOL: u16 = 0x888e;
/// Loop detection frames (Ethernet configuration test protocol).
pub const ETHERTYPE_LOOP: u16 = 0x9000;
pub const PAE_GROUP: MacAddr = MacAddr([0x01, 0x80, 0xc2, 0, 0, 3]);
const LOOP_GROUP: MacAddr = MacAddr([0x03, 0, 0, 0, 0, 1]);
const LOOP_EVERY: SimTime = 2 * SEC;
/// Between two identity requests, and how many of them.
const ASK_EVERY: SimTime = 2 * SEC;
const ASK_TIMES: u8 = 3;
/// Before a refused device may try again.
const HOLD: SimTime = 30 * SEC;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Violation {
    /// Drop silently.
    Protect,
    /// Drop and report.
    Restrict,
    /// Shut the port.
    #[default]
    Shutdown,
}

impl Violation {
    pub const ALL: [Violation; 3] = [Violation::Shutdown, Violation::Restrict, Violation::Protect];
    pub fn name(&self) -> &'static str {
        match self {
            Violation::Protect => "破棄のみ (protect)",
            Violation::Restrict => "破棄して通知 (restrict)",
            Violation::Shutdown => "ポート停止 (shutdown)",
        }
    }
}

/// Settings of one port.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortGuard {
    /// Users have to log in (802.1X) …
    pub dot1x: bool,
    /// … or devices are known by their address.
    pub mab: bool,
    /// Network for devices that cannot do 802.1X.
    pub guest_vlan: Option<u16>,
    /// Network after a failed login.
    pub fail_vlan: Option<u16>,
    /// Network while no RADIUS server answers.
    pub critical_vlan: Option<u16>,
    /// Port security: how many addresses may be behind the port (0: off).
    pub max_macs: u16,
    /// Remember learned addresses in the configuration.
    pub sticky: bool,
    pub macs: Vec<MacAddr>,
    pub violation: Violation,
    /// DHCP servers and routers are behind this port.
    pub trusted: bool,
    /// Priority given to everything that comes in here.
    pub dscp: Option<u8>,
    pub bpdu_guard: bool,
    pub root_guard: bool,
    /// Broadcast and multicast frames per second (0: no limit).
    pub storm_pps: u32,
    pub storm_shutdown: bool,
    /// Isolated ports cannot reach each other.
    pub isolated: bool,
    /// Tagged network for an IP phone, next to the untagged one for the PC.
    pub voice_vlan: Option<u16>,
    pub no_poe: bool,
}

/// A device allowed to use an address.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Binding {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
    pub vlan: u16,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Learned {
    pub binding: Binding,
    pub port: usize,
    pub expires: SimTime,
}

/// Settings of a switch.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Guard {
    pub ports: Vec<PortGuard>,
    pub radius: Vec<RadiusTarget>,
    pub dhcp_snooping: bool,
    /// ARP must match what DHCP gave out.
    pub arp_inspection: bool,
    /// IPv4 packets too.
    pub source_guard: bool,
    /// Router advertisements only from trusted ports.
    pub ra_guard: bool,
    /// For devices with a fixed address.
    pub bindings: Vec<Binding>,
    pub loop_detect: bool,
    /// Open a shut port again after this time (0: by hand).
    pub recovery_secs: u32,
    /// Power for all PoE ports together (0: no PoE).
    pub poe_watts: u16,
    /// The switch of an IP phone: lets the PC behind it log in.
    pub(crate) passes_eapol: bool,
    #[serde(skip)]
    pub rt: GuardRuntime,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AuthState {
    /// Waiting for a user name: (requests sent, next).
    Asking(u8, SimTime),
    Eap,
    /// The RADIUS server looks up the address.
    Mac,
    Open(Access),
    /// Refused until then.
    Denied(SimTime),
}

/// Why a device may use the port.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Access {
    User,
    Address,
    Guest,
    Failed,
    Critical,
}

#[derive(Clone, Debug)]
pub struct Session {
    pub state: AuthState,
    pub vlan: Option<u16>,
    pub user: String,
    pub since: SimTime,
    again: Option<SimTime>,
}

#[derive(Clone, Debug, Default)]
pub struct GuardRuntime {
    pub sessions: BTreeMap<(usize, MacAddr), Session>,
    pub(crate) radius: RadiusClient,
    pub secure: BTreeMap<usize, BTreeSet<MacAddr>>,
    pub violations: BTreeMap<usize, u32>,
    pub leases: Vec<Learned>,
    /// Ports where somebody wants to become the root bridge.
    pub(crate) inconsistent: BTreeMap<usize, SimTime>,
    storm: HashMap<usize, (SimTime, u32)>,
    next_loop: SimTime,
}

static PLAIN: PortGuard = PortGuard {
    dot1x: false, mab: false, guest_vlan: None, fail_vlan: None, critical_vlan: None, max_macs: 0, sticky: false, macs: vec![], violation: Violation::Shutdown,
    trusted: false, dscp: None, bpdu_guard: false, root_guard: false, storm_pps: 0, storm_shutdown: false, isolated: false, voice_vlan: None, no_poe: false,
};

impl Guard {
    pub fn port(&self, p: usize) -> &PortGuard {
        self.ports.get(p).unwrap_or(&PLAIN)
    }
    pub fn port_mut(&mut self, p: usize) -> &mut PortGuard {
        if self.ports.len() <= p {
            self.ports.resize(p + 1, PortGuard::default());
        }
        &mut self.ports[p]
    }

    /// May `ip` be used by this device here?
    fn bound(&self, mac: MacAddr, ip: Ipv4Addr, vlan: u16) -> bool {
        self.bindings.iter().chain(self.rt.leases.iter().map(|l| &l.binding)).any(|b| b.mac == mac && b.ip == ip && b.vlan == vlan)
    }

    /// The network a device behind an access port was put into.
    /// None: 802.1X is off; Some(None): nothing may pass.
    fn assigned(&self, port: usize, mac: MacAddr, normal: u16) -> Option<Option<u16>> {
        self.port(port).dot1x.then(|| {
            let s = self.rt.sessions.get(&(port, mac))?;
            matches!(s.state, AuthState::Open(_)).then_some(s.vlan.unwrap_or(normal))
        })
    }
}

impl Switch {
    /// Is the port in this VLAN? With the tag its frames carry there.
    pub fn member(&self, port: usize, vlan: u16) -> Option<Option<u16>> {
        let (mode, g) = (self.mode(port), self.guard.port(port));
        match mode {
            PortMode::Access { .. } if g.voice_vlan == Some(vlan) => Some(Some(vlan)),
            PortMode::Access { vlan: normal } if g.dot1x => {
                let here = self.guard.rt.sessions.range((port, MacAddr::ZERO)..=(port, MacAddr::BROADCAST));
                here.into_iter().any(|(_, s)| matches!(s.state, AuthState::Open(_)) && s.vlan.unwrap_or(normal) == vlan).then_some(None)
            }
            PortMode::Access { vlan: v } => (v == vlan).then_some(None),
            PortMode::Trunk { native, .. } => mode.carries(vlan).then_some((vlan != native).then_some(vlan)),
        }
    }

    /// The VLAN of a frame that comes in, or why it may not.
    pub fn vlan_in(&self, port: usize, src: MacAddr, tag: Option<u16>) -> Result<u16, String> {
        let mode = self.mode(port);
        match (&mode, tag) {
            (PortMode::Access { .. }, Some(t)) if self.guard.port(port).voice_vlan == Some(t) => Ok(t),
            (PortMode::Access { .. }, Some(t)) => Err(format!("アクセスポートにタグ付きフレーム(VLAN {t})を受信")),
            (PortMode::Access { vlan }, None) => match self.guard.assigned(port, src, *vlan) {
                Some(v) => v.ok_or_else(|| format!("802.1X: {src} は認証されていない")),
                None => Ok(*vlan),
            },
            (PortMode::Trunk { native, .. }, _) => {
                let v = tag.unwrap_or(*native);
                if mode.carries(v) { Ok(v) } else { Err(format!("VLAN {v} はトランクで許可されていない")) }
            }
        }
    }

    /// DHCP gives an address to somebody behind one of our ports.
    pub(crate) fn snoop(&mut self, ctx: &mut Ctx, vlan: u16, f: &EthernetFrame, names: &[String]) {
        let Some((IpPayload::Udp(u), true)) = f.ipv4().map(|p| (&p.payload, self.guard.dhcp_snooping)) else { return };
        let Some(m) = (u.src_port == 67).then(|| DhcpMessage::decode(&u.payload)).flatten() else { return };
        if m.msg_type != dhcp::ACK || m.yiaddr.is_unspecified() {
            return;
        }
        let Some(port) = self.mac_table.get(&(vlan, m.chaddr)).map(|e| e.port) else { return };
        if self.guard.port(port).trusted {
            return;
        }
        let binding = Binding { mac: m.chaddr, ip: m.yiaddr, vlan };
        let leases = &mut self.guard.rt.leases;
        if !leases.iter().any(|l| l.binding == binding) {
            ctx.log(Layer::L2, format!("DHCPスヌーピング: {} = {} を {} に登録", m.yiaddr, m.chaddr, names.get(port).map_or("?", String::as_str)));
        }
        leases.retain(|l| l.binding.mac != m.chaddr || l.binding.vlan != vlan);
        leases.push(Learned { binding, port, expires: ctx.now + u64::from(m.lease_secs.unwrap_or(3600)) * SEC });
    }

    /// Does root guard accept this BPDU?
    pub(crate) fn root_guard(&mut self, ctx: &mut Ctx, port: usize, name: &str, root: BridgeId, key: u16) -> bool {
        if !self.guard.port(port).root_guard {
            return true;
        }
        let mine = self.stp.bridge_id(self.bridge_mac, key);
        let known = self.stp_rt.instances.get(&key).filter(|i| i.root_port != Some(port)).and_then(|i| i.root).unwrap_or(mine);
        if root >= known {
            return true;
        }
        if self.guard.rt.inconsistent.insert(port, ctx.now + u64::from(self.stp.max_age) * SEC).is_none() {
            ctx.notice(4, "STP", format!("ルートガード: {name} の先の {root} がルートブリッジになろうとした → ポートをブロック"));
        }
        false
    }
}

/// The side of a PC in 802.1X on a cable.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Supplicant {
    pub login: Login,
    #[serde(skip)]
    rt: SupplicantRt,
}

#[derive(Debug, Default)]
struct SupplicantRt {
    peer: Option<Peer>,
    up: bool,
    sent: u8,
    next: SimTime,
    done: Option<Result<(), String>>,
}

impl Supplicant {
    pub fn new(login: Login) -> Self {
        Supplicant { login, rt: Default::default() }
    }
    pub(crate) fn reset(&mut self) {
        self.rt = Default::default();
    }
    pub fn status(&self) -> String {
        match &self.rt.done {
            _ if !self.rt.up => "リンクなし".into(),
            Some(Ok(())) => "認証済み".into(),
            Some(Err(e)) => format!("失敗: {e}"),
            None if self.rt.peer.is_some() => "認証中".into(),
            None if self.rt.sent >= ASK_TIMES => "スイッチは認証を求めていない".into(),
            None => "開始".into(),
        }
    }
}

fn control(src: MacAddr, dst: MacAddr, ethertype: u16, data: Vec<u8>) -> EthernetFrame {
    EthernetFrame { dst, src, vlan: None, payload: EtherPayload::Raw { ethertype, data } }
}

impl Device {
    // --- a PC that logs in --------------------------------------------------------

    fn cable(&self) -> Option<usize> {
        self.ports.iter().position(|p| p.kind.cabled() && p.link.is_some())
    }

    pub(crate) fn supplicant_tick(&mut self, ctx: &mut Ctx) {
        let Some(port) = self.cable() else { return };
        let Some(s) = &mut self.dot1x else { return };
        let up = ctx.port_up.get(port).copied().unwrap_or(false);
        if up != s.rt.up {
            s.rt = SupplicantRt { up, ..Default::default() };
        }
        if up && s.rt.peer.is_none() && s.rt.done.is_none() && s.rt.sent < ASK_TIMES && ctx.now >= s.rt.next {
            (s.rt.sent, s.rt.next) = (s.rt.sent + 1, ctx.now + ASK_EVERY);
            ctx.log(Layer::L2, "802.1X: EAPOL-Start を送信");
            ctx.out.push((port, control(self.ports[port].mac, PAE_GROUP, ETHERTYPE_EAPOL, vec![1, 1, 0, 0])));
        }
    }

    fn supplicant_input(&mut self, ctx: &mut Ctx, port: usize, data: &[u8]) {
        let (Some(s), Some(ip), Some(p)) = (&mut self.dot1x, &mut self.ip, eap_of(data)) else { return };
        let random = ip.fresh_key();
        if s.rt.peer.is_none() || eap::is_identity_request(p) {
            s.rt.peer = Some(Peer::new(s.login.clone()));
        }
        match s.rt.peer.as_mut().unwrap().input(p, &ctx.tls.clone(), &random) {
            PeerStep::Reply(r) => ctx.out.push((port, control(self.ports[port].mac, PAE_GROUP, ETHERTYPE_EAPOL, eapol(0, &r)))),
            PeerStep::Done(_) => {
                s.rt.done = Some(Ok(()));
                ctx.log(Layer::L2, "802.1X: 認証に成功 → ポートが使える");
                // we may be in another network now
                if let Some(i) = ip.ifaces.iter().position(|i| i.port == Some(port) && i.dhcp_client) {
                    ip.dhcp_start(ctx, i);
                }
            }
            PeerStep::Failed(why) => {
                ctx.log(Layer::L2, format!("802.1X: 認証に失敗: {why}"));
                s.rt.done = Some(Err(why));
            }
            PeerStep::Ignore => {}
        }
    }

    // --- the switch ---------------------------------------------------------------

    /// Shut a port because of what came in there.
    pub(crate) fn shut(&mut self, ctx: &mut Ctx, port: usize, why: &str) {
        let members = self.lag_of(port).map_or(vec![port], |l| l.ports.clone());
        for p in members {
            self.ports[p].fault = Some(Fault { why: why.into(), since: ctx.now });
        }
        if let Some(sw) = &mut self.switch {
            sw.mac_table.retain(|_, e| e.port != port);
        }
        ctx.notice(3, "ERRDISABLE", format!("{}: {why} → ポートを停止 (err-disabled)", self.ports[port].name));
    }

    /// Look at a frame before it is switched. False: it ends here.
    pub(crate) fn guard_receive(&mut self, ctx: &mut Ctx, port: usize, f: &EthernetFrame) -> bool {
        let eapol = matches!(f.payload, EtherPayload::Raw { ethertype: ETHERTYPE_EAPOL, .. });
        let Some(sw) = &mut self.switch else {
            if let EtherPayload::Raw { ethertype: ETHERTYPE_EAPOL, data } = &f.payload {
                self.supplicant_input(ctx, port, data);
            }
            return !eapol;
        };
        let g = sw.guard.port(port).clone();
        let name = self.ports[port].name.clone();
        if g.storm_pps > 0 && f.dst.is_multicast() && !matches!(f.payload, EtherPayload::Bpdu(_)) {
            let s = sw.guard.rt.storm.entry(port).or_default();
            if ctx.now - s.0 >= SEC {
                *s = (ctx.now, 0);
            }
            s.1 += 1;
            if s.1 == g.storm_pps + 1 {
                let text = format!("ストーム制御: ブロードキャスト/マルチキャストが毎秒 {} 個を超えた", g.storm_pps);
                if g.storm_shutdown {
                    self.shut(ctx, port, &text);
                    return false;
                }
                ctx.notice(4, "STORM", format!("{name}: {text} → 超過分を破棄"));
            }
            if s.1 > g.storm_pps {
                return false;
            }
        }
        match &f.payload {
            EtherPayload::Bpdu(_) => {
                if g.bpdu_guard {
                    self.shut(ctx, port, "BPDUガード: 端末用のポートでBPDUを受信 (スイッチがつながれた)");
                }
                return !g.bpdu_guard;
            }
            EtherPayload::Raw { ethertype: ETHERTYPE_LOOP, .. } if f.src == sw.bridge_mac => {
                let mode = sw.mode(port);
                let vlan = match mode {
                    PortMode::Access { vlan } => vlan,
                    PortMode::Trunk { native, .. } => native,
                };
                if sw.guard.loop_detect && sw.port_state(port, vlan) == crate::stp::PortState::Forwarding {
                    self.shut(ctx, port, "ループ検知: 自分が送った検査フレームが戻ってきた");
                }
                return false;
            }
            EtherPayload::Raw { ethertype: ETHERTYPE_EAPOL, data } if !sw.guard.passes_eapol => {
                if g.dot1x {
                    self.authenticate(ctx, port, f.src, data);
                }
                return false;
            }
            _ => {}
        }
        if g.max_macs > 0 && !f.src.is_multicast() {
            let known = sw.guard.rt.secure.entry(port).or_default();
            if !known.contains(&f.src) && !g.macs.contains(&f.src) {
                if known.iter().filter(|m| !g.macs.contains(m)).count() + g.macs.len() < usize::from(g.max_macs) {
                    known.insert(f.src);
                    if g.sticky {
                        sw.guard.port_mut(port).macs.push(f.src);
                    }
                    ctx.log(Layer::L2, format!("ポートセキュリティ: {name} に {} を登録", f.src));
                } else {
                    let n = sw.guard.rt.violations.entry(port).or_default();
                    *n += 1;
                    let text = format!("ポートセキュリティ違反: {} は許可されていない (上限 {} 台)", f.src, g.max_macs);
                    match g.violation {
                        Violation::Shutdown => self.shut(ctx, port, &text),
                        Violation::Restrict if *n == 1 || *n % 100 == 0 => ctx.notice(4, "PORT_SECURITY", format!("{name}: {text} → 破棄")),
                        _ => ctx.log(Layer::L2, format!("{name}: {text} → 破棄")),
                    }
                    return false;
                }
            }
        }
        if g.dot1x && f.vlan.is_none() && !f.src.is_multicast() && !sw.guard.rt.sessions.contains_key(&(port, f.src)) {
            self.ask_who(ctx, port, f.src);
            return false;
        }
        self.inspect(ctx, port, f, &name)
    }

    /// Addresses must be the ones DHCP gave out.
    fn inspect(&mut self, ctx: &mut Ctx, port: usize, f: &EthernetFrame, name: &str) -> bool {
        let sw = self.switch.as_mut().unwrap();
        let conf = &sw.guard;
        if conf.port(port).trusted || !(conf.dhcp_snooping || conf.arp_inspection || conf.source_guard || conf.ra_guard) {
            return true;
        }
        let Ok(vlan) = sw.vlan_in(port, f.src, f.vlan) else { return true };
        let bad = match &f.payload {
            EtherPayload::Ipv4(p) => match &p.payload {
                IpPayload::Udp(u) if conf.dhcp_snooping && matches!(u.dst_port, 67 | 68) => {
                    let m = DhcpMessage::decode(&u.payload);
                    if u.src_port == 67 && u.dst_port == 68 || m.as_ref().is_some_and(|m| m.op == 2) {
                        Some(("DHCP_SNOOPING", format!("信頼されていないポートにDHCPサーバがいる ({} {})", p.src, f.src)))
                    } else {
                        m.filter(|m| m.chaddr != f.src).map(|m| ("DHCP_SNOOPING", format!("DHCPの申告MAC {} が送信元 {} と違う", m.chaddr, f.src)))
                    }
                }
                _ if conf.source_guard && !p.src.is_unspecified() && !conf.bound(f.src, p.src, vlan) => Some(("SOURCE_GUARD", format!("{} は {} に割り当てられていない", p.src, f.src))),
                _ => None,
            },
            EtherPayload::Arp(a) if conf.arp_inspection && !a.sender_ip.is_unspecified() => {
                (a.sender_mac != f.src || !conf.bound(a.sender_mac, a.sender_ip, vlan)).then(|| ("DAI", format!("ARPの {} = {} は登録と合わない (なりすましの疑い)", a.sender_ip, a.sender_mac)))
            }
            EtherPayload::Ipv6(p) if conf.ra_guard => matches!(p.payload, Ipv6Payload::Icmp(Icmp6::RouterAdvertisement { .. })).then(|| ("RA_GUARD", format!("信頼されていないポートからのルータ広告 ({})", p.src))),
            _ => None,
        };
        let Some((tag, text)) = bad else { return true };
        let n = sw.guard.rt.violations.entry(port).or_default();
        *n += 1;
        if *n == 1 || n.is_multiple_of(100) {
            ctx.notice(4, tag, format!("{name}: {text} → 破棄"));
        } else {
            ctx.log(Layer::L2, format!("{tag} {name}: {text} → 破棄"));
        }
        false
    }

    // --- 802.1X ---------------------------------------------------------------------

    fn session(&mut self, port: usize, mac: MacAddr) -> Option<&mut Session> {
        self.switch.as_mut()?.guard.rt.sessions.get_mut(&(port, mac))
    }

    fn ask_who(&mut self, ctx: &mut Ctx, port: usize, mac: MacAddr) {
        let s = Session { state: AuthState::Asking(1, ctx.now + ASK_EVERY), vlan: None, user: String::new(), since: ctx.now, again: None };
        self.switch.as_mut().unwrap().guard.rt.sessions.insert((port, mac), s);
        ctx.log(Layer::L2, format!("802.1X: {} の {mac} に身元を尋ねる", self.ports[port].name));
        self.send_wired(ctx, port, mac, eap::identity_request(1));
    }

    fn send_wired(&mut self, ctx: &mut Ctx, port: usize, mac: MacAddr, p: Vec<u8>) {
        ctx.out.push((port, control(self.ports[port].mac, mac, ETHERTYPE_EAPOL, eapol(0, &p))));
    }

    /// Something from a device that wants to log in.
    fn authenticate(&mut self, ctx: &mut Ctx, port: usize, mac: MacAddr, data: &[u8]) {
        match (data.get(1), eap_of(data)) {
            (Some(1), _) => {
                // (again from the start, unless it has just been asked)
                if !self.session(port, mac).is_some_and(|s| matches!(s.state, AuthState::Asking(1, _) | AuthState::Denied(_))) {
                    self.end_session(ctx, port, mac);
                    self.ask_who(ctx, port, mac);
                }
            }
            (Some(2), _) => self.end_session(ctx, port, mac),
            (_, Some(p)) => {
                let Some(s) = self.session(port, mac) else { return };
                if let Some(name) = eap::identity(p) {
                    s.user = name;
                } else if s.state != AuthState::Eap {
                    return;
                }
                if !matches!(s.state, AuthState::Open(_)) {
                    s.state = AuthState::Eap;
                }
                self.ask_wired(ctx, port, mac, Question::Eap(p.to_vec()));
            }
            _ => {}
        }
    }

    fn ask_wired(&mut self, ctx: &mut Ctx, port: usize, mac: MacAddr, q: Question) {
        let (id, name, own) = (self.id, self.name.clone(), self.ports[port].mac);
        let (Some(sw), Some(ip)) = (&mut self.switch, &mut self.ip) else { return };
        let Some(s) = sw.guard.rt.sessions.get(&(port, mac)) else { return };
        let who = Asker { nas: &name, bssid: own, ssid: "", sta: mac, user: &s.user, session: format!("{id:x}-{port}-{}-{:x}", mac.to_string().replace(':', ""), s.since) };
        ip.rt.radius.client = true;
        sw.guard.rt.radius.ask(ip, ctx, &sw.guard.radius.clone(), &who, q);
    }

    fn end_session(&mut self, ctx: &mut Ctx, port: usize, mac: MacAddr) {
        let Some(s) = self.session(port, mac).cloned() else { return };
        if matches!(s.state, AuthState::Open(Access::User | Access::Address)) {
            self.ask_wired(ctx, port, mac, Question::Stop(((ctx.now - s.since) / SEC) as u32, 0, 0));
        }
        if let Some(sw) = &mut self.switch {
            sw.guard.rt.sessions.remove(&(port, mac));
            sw.mac_table.retain(|(_, m), e| *m != mac || e.port != port);
        }
    }

    fn let_in(&mut self, ctx: &mut Ctx, port: usize, mac: MacAddr, access: Access, vlan: Option<u16>, secs: u32) {
        let now = ctx.now;
        let Some(s) = self.session(port, mac) else { return };
        let before = s.state;
        (s.state, s.vlan, s.since) = (AuthState::Open(access), vlan, now);
        s.again = (secs > 0).then(|| now + u64::from(secs) * SEC);
        let user = s.user.clone();
        let how = match access {
            Access::User => format!("{user} を認証"),
            Access::Address => "登録済みの機器 (MAC認証)".into(),
            Access::Guest => "802.1X に応答しない → ゲスト用".into(),
            Access::Failed => "認証失敗 → 隔離用".into(),
            Access::Critical => "RADIUS サーバが応答しない → 緊急用".into(),
        };
        let to = vlan.map_or(String::new(), |v| format!(" → VLAN {v}"));
        ctx.notice(6, "DOT1X", format!("{} {mac}: {how}{to}", self.ports[port].name));
        if matches!(access, Access::User | Access::Address) && before != AuthState::Open(access) {
            self.ask_wired(ctx, port, mac, Question::Start);
        }
    }

    fn refuse_wired(&mut self, ctx: &mut Ctx, port: usize, mac: MacAddr, why: &str) {
        let g = self.switch.as_ref().unwrap().guard.port(port).clone();
        if g.fail_vlan.is_some() {
            return self.let_in(ctx, port, mac, Access::Failed, g.fail_vlan, 60);
        }
        ctx.notice(4, "DOT1X", format!("{} {mac}: 拒否 ({why})", self.ports[port].name));
        if let Some(s) = self.session(port, mac) {
            s.state = AuthState::Denied(ctx.now + HOLD);
        }
    }

    fn wired_answer(&mut self, ctx: &mut Ctx, mac: MacAddr, q: Question, a: Answer) {
        let Some(port) = self.switch.as_ref().and_then(|s| s.guard.rt.sessions.keys().find(|k| k.1 == mac).map(|k| k.0)) else { return };
        let g = self.switch.as_ref().unwrap().guard.port(port).clone();
        match (q, a) {
            (Question::Start | Question::Stop(..), _) => {}
            (_, Answer::Silence) => {
                if g.critical_vlan.is_some() {
                    return self.let_in(ctx, port, mac, Access::Critical, g.critical_vlan, 30);
                }
                self.refuse_wired(ctx, port, mac, "RADIUS サーバが応答しない");
            }
            (Question::Eap(_), Answer::Challenge(p)) => self.send_wired(ctx, port, mac, p),
            (Question::Eap(_), Answer::Accept { eap, vlan, user, secs, .. }) => {
                if let Some(s) = self.session(port, mac) {
                    s.user = user;
                }
                self.let_in(ctx, port, mac, Access::User, vlan, secs);
                if let Some(p) = eap {
                    self.send_wired(ctx, port, mac, p);
                }
            }
            (Question::Mac, Answer::Accept { vlan, secs, .. }) => {
                if let Some(s) = self.session(port, mac) {
                    s.user = mac.to_string();
                }
                self.let_in(ctx, port, mac, Access::Address, vlan, secs);
            }
            (Question::Eap(_), Answer::Reject(p)) => {
                self.send_wired(ctx, port, mac, p.unwrap_or_else(|| eap::failure(0)));
                self.refuse_wired(ctx, port, mac, "ユーザー名かパスワードが違う");
            }
            (_, _) if g.guest_vlan.is_some() => self.let_in(ctx, port, mac, Access::Guest, g.guest_vlan, 0),
            _ => self.refuse_wired(ctx, port, mac, "登録されていない機器"),
        }
    }

    pub(crate) fn guard_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        self.supplicant_tick(ctx);
        let up = ctx.port_up.clone();
        let Some(sw) = &mut self.switch else { return };
        let wait = u64::from(sw.guard.recovery_secs) * SEC;
        for p in &mut self.ports {
            if wait > 0 && p.fault.as_ref().is_some_and(|f| now >= f.since + wait) {
                p.fault = None;
                ctx.notice(5, "ERRDISABLE", format!("{}: 停止していたポートを自動復旧", p.name));
            }
        }
        sw.guard.rt.leases.retain(|l| l.expires > now);
        let back: Vec<usize> = sw.guard.rt.inconsistent.iter().filter(|x| now >= *x.1).map(|x| *x.0).collect();
        for p in back {
            sw.guard.rt.inconsistent.remove(&p);
            ctx.notice(5, "STP", format!("ルートガード: {} のブロックを解除", self.ports[p].name));
        }
        // addresses behind a port without a link are forgotten
        sw.guard.rt.secure.retain(|p, _| up.get(*p) == Some(&true));
        if sw.guard.loop_detect && now >= sw.guard.rt.next_loop {
            sw.guard.rt.next_loop = now + LOOP_EVERY;
            for (p, port) in self.ports.iter().enumerate() {
                if port.kind == crate::device::PortKind::Cable && up.get(p) == Some(&true) {
                    let data = [&[0, 0, 1, 0][..], &(p as u16).to_be_bytes()].concat();
                    ctx.out.push((p, control(sw.bridge_mac, LOOP_GROUP, ETHERTYPE_LOOP, data)));
                }
            }
        }
        if self.ap.is_some() || sw.guard.rt.sessions.is_empty() && !sw.guard.ports.iter().any(|p| p.dot1x) {
            return;
        }
        let servers = sw.guard.radius.clone();
        let Some(ip) = &mut self.ip else { return };
        let mut answers = sw.guard.rt.radius.tick(ip, ctx, &servers);
        for (from, data) in std::mem::take(&mut ip.rt.radius.inbox) {
            answers.extend(sw.guard.rt.radius.receive(ctx, &servers, from, &data));
        }
        for (mac, q, a) in answers {
            self.wired_answer(ctx, mac, q, a);
        }
        let sessions: Vec<_> = self.switch.as_ref().unwrap().guard.rt.sessions.iter().map(|(k, s)| (*k, s.state, s.again)).collect();
        for ((port, mac), state, again) in sessions {
            let g = self.switch.as_ref().unwrap().guard.port(port).clone();
            if up.get(port) != Some(&true) || !g.dot1x {
                self.end_session(ctx, port, mac);
                continue;
            }
            match state {
                AuthState::Asking(n, next) if now >= next => {
                    if n < ASK_TIMES {
                        self.session(port, mac).unwrap().state = AuthState::Asking(n + 1, now + ASK_EVERY);
                        self.send_wired(ctx, port, mac, eap::identity_request(1));
                    } else if g.mab {
                        ctx.log(Layer::L2, format!("802.1X: {mac} は応答しない → MAC アドレスで認証"));
                        self.session(port, mac).unwrap().state = AuthState::Mac;
                        self.ask_wired(ctx, port, mac, Question::Mac);
                    } else if g.guest_vlan.is_some() {
                        self.let_in(ctx, port, mac, Access::Guest, g.guest_vlan, 0);
                    } else {
                        self.refuse_wired(ctx, port, mac, "802.1X に応答しない");
                    }
                }
                AuthState::Denied(t) if now >= t => self.end_session(ctx, port, mac),
                AuthState::Open(Access::Failed | Access::Critical) if again.is_some_and(|t| now >= t) => self.ask_who(ctx, port, mac),
                AuthState::Open(_) if again.is_some_and(|t| now >= t) => {
                    // (stays connected meanwhile)
                    self.session(port, mac).unwrap().again = Some(now + HOLD);
                    self.send_wired(ctx, port, mac, eap::identity_request(1));
                }
                _ => {}
            }
        }
    }

    /// Like `show dot1x all`, `show port-security`, `show ip dhcp snooping binding`.
    pub fn show_guard(&self, now: SimTime) -> String {
        let mut s = String::new();
        let Some(sw) = &self.switch else { return s };
        let name = |p: usize| self.ports.get(p).map_or("?", |p| p.name.as_str());
        for p in &self.ports {
            if let Some(f) = &p.fault {
                let _ = writeln!(s, "{} 停止中: {}", p.name, f.why);
            }
        }
        if sw.guard.ports.iter().any(|p| p.dot1x) {
            let _ = writeln!(s, "802.1X の端末:");
            for ((p, mac), x) in &sw.guard.rt.sessions {
                let state = match x.state {
                    AuthState::Asking(..) => "身元を確認中".into(),
                    AuthState::Eap => "認証中".into(),
                    AuthState::Mac => "MAC アドレスを照会中".into(),
                    AuthState::Denied(t) => format!("拒否 (あと {} 秒)", t.saturating_sub(now) / SEC),
                    AuthState::Open(a) => match a {
                        Access::User => "許可 (802.1X)",
                        Access::Address => "許可 (MAC認証)",
                        Access::Guest => "ゲスト",
                        Access::Failed => "隔離",
                        Access::Critical => "緊急用",
                    }.into(),
                };
                let _ = writeln!(s, "  {:<8} {mac} {state} {} {}", name(*p), x.user, x.vlan.map_or(String::new(), |v| format!("VLAN {v}")));
            }
        }
        for (p, macs) in &sw.guard.rt.secure {
            let list: Vec<String> = macs.iter().map(|m| m.to_string()).collect();
            let _ = writeln!(s, "ポートセキュリティ {}: {} 台 {} 違反 {} 回", name(*p), macs.len(), list.join(", "), sw.guard.rt.violations.get(p).unwrap_or(&0));
        }
        if sw.guard.dhcp_snooping {
            let _ = writeln!(s, "DHCPスヌーピングの登録:");
            for l in &sw.guard.rt.leases {
                let _ = writeln!(s, "  {} {} VLAN {} {} あと {} 秒", l.binding.mac, l.binding.ip, l.binding.vlan, name(l.port), l.expires.saturating_sub(now) / SEC);
            }
        }
        for b in &sw.guard.bindings {
            let _ = writeln!(s, "  {} {} VLAN {} (手動)", b.mac, b.ip, b.vlan);
        }
        for p in sw.guard.rt.inconsistent.keys() {
            let _ = writeln!(s, "ルートガードでブロック中: {}", name(*p));
        }
        if s.is_empty() { "保護機能の記録はありません\n".into() } else { s }
    }
}

pub(crate) fn describe(ethertype: u16, data: &[u8]) -> Option<(String, &'static str, Vec<String>)> {
    Some(match ethertype {
        ETHERTYPE_EAPOL => {
            let s = match (data.get(1)?, eap_of(data)) {
                (1, _) => "EAPOL-Start".into(),
                (2, _) => "EAPOL-Logoff".into(),
                (_, Some(p)) => eap::summary(p),
                _ => "EAPOL".into(),
            };
            (format!("802.1X {s}"), "L2 802.1X (EAPOL)", eap_of(data).map(eap::describe).unwrap_or_default())
        }
        ETHERTYPE_LOOP => ("ループ検知フレーム".into(), "L2 ループ検知", vec!["送った機器に戻ってきたら、そこにループがある".into()]),
        _ => return None,
    })
}
