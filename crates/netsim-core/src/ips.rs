//! Intrusion detection and prevention: a bump in the wire that looks into
//! every packet, or a sensor fed by a switch's mirror port.

use crate::device::{Ctx, Device};
use crate::netfilter::Pkt;
use crate::network::Layer;
use crate::packet::{proto_name, EtherPayload, EthernetFrame, TcpFlags};
use crate::waf::WafConfig;
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

type Stream = (IpAddr, u16, IpAddr, u16);

/// Ports of the device: 0 and 1 are the wire, 2 is for management and for
/// mirrored traffic.
pub const MONITOR: usize = 2;
const TAIL: usize = 128;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Signature {
    pub name: String,
    pub enabled: bool,
    /// 0: any.
    pub proto: u8,
    /// Destination port, 0: any.
    pub port: u16,
    /// Text in the payload (case ignored); empty: the first packet of a
    /// connection is enough.
    pub pattern: String,
}

impl Default for Signature {
    fn default() -> Self {
        Signature { name: String::new(), enabled: true, proto: 0, port: 0, pattern: String::new() }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpsConfig {
    /// Drop what is found (IPS); otherwise only report (IDS).
    pub prevent: bool,
    /// Web attack patterns, as in the web application firewall.
    pub web: bool,
    /// Different ports one source tries in 10 seconds (0 = off).
    pub scan_ports: u32,
    /// Connection attempts to one server in a second (0 = off).
    pub syn_flood: u32,
    /// Connections to a login service in a minute (0 = off).
    pub brute_force: u32,
    /// Refuse a source for this long after a hit (0 = only that packet).
    pub block_secs: u32,
    pub signatures: Vec<Signature>,
}

impl Default for IpsConfig {
    fn default() -> Self {
        let s = |name: &str, proto, port, pattern: &str| Signature { name: name.into(), enabled: true, proto, port, pattern: pattern.into() };
        IpsConfig {
            prevent: true,
            web: true,
            scan_ports: 15,
            syn_flood: 100,
            brute_force: 20,
            block_secs: 30,
            signatures: vec![
                s("マルウェア検査用ファイル (EICAR)", 0, 0, "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"),
                s("Log4Shell (CVE-2021-44228)", 6, 0, "${jndi:"),
                s("パスワードファイルの取得", 6, 0, "/etc/passwd"),
                Signature { enabled: false, ..s("平文の Telnet", 6, 23, "") },
            ],
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct IpsRuntime {
    pub blocked: HashMap<IpAddr, SimTime>,
    pub inspected: u64,
    pub dropped: u64,
    scan: HashMap<IpAddr, VecDeque<(SimTime, IpAddr, u16)>>,
    syn: HashMap<IpAddr, VecDeque<SimTime>>,
    login: HashMap<(IpAddr, IpAddr, u16), VecDeque<SimTime>>,
    /// End of each stream, for patterns split over segments.
    tail: HashMap<Stream, (Vec<u8>, SimTime)>,
    /// (rule, source) -> last report, to report each attack once.
    told: HashMap<(String, IpAddr), SimTime>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ips {
    pub cfg: IpsConfig,
    #[serde(skip)]
    pub rt: IpsRuntime,
}

fn recent(q: &mut VecDeque<SimTime>, now: SimTime, window: SimTime) -> usize {
    q.push_back(now);
    while q.front().is_some_and(|t| now.saturating_sub(*t) >= window) {
        q.pop_front();
    }
    q.len()
}

impl Ips {
    /// The rule a packet breaks: (rule, details).
    fn check(&mut self, p: &Pkt, now: SimTime) -> Option<(String, String)> {
        let (cfg, rt) = (&self.cfg, &mut self.rt);
        let (src, dst) = (p.src(), p.dst());
        let (sport, dport) = p.ports().unwrap_or((0, 0));
        let syn = p.tcp().is_some_and(|t| t.flags.has(TcpFlags::SYN) && !t.flags.has(TcpFlags::ACK));
        if syn {
            let seen = rt.scan.entry(src).or_default();
            seen.retain(|s| now.saturating_sub(s.0) < 10 * SEC);
            if !seen.iter().any(|s| (s.1, s.2) == (dst, dport)) {
                seen.push_back((now, dst, dport));
            }
            let ports = seen.iter().filter(|s| s.1 == dst).map(|s| s.2).collect::<HashSet<_>>().len();
            if cfg.scan_ports > 0 && ports >= cfg.scan_ports as usize {
                return Some(("ポートスキャン".into(), format!("→ {dst} の {ports} 個のポート")));
            }
            let n = recent(rt.syn.entry(dst).or_default(), now, SEC);
            if cfg.syn_flood > 0 && n > cfg.syn_flood as usize {
                return Some(("SYN フラッド".into(), format!("→ {dst} に毎秒 {n} 回")));
            }
            if matches!(dport, 21..=23 | 3389) {
                let n = recent(rt.login.entry((src, dst, dport)).or_default(), now, 60 * SEC);
                if cfg.brute_force > 0 && n > cfg.brute_force as usize {
                    return Some(("ログインの総当たり".into(), format!("→ {dst}:{dport} に1分間で {n} 回")));
                }
            }
        }
        let data = p.tcp().map(|t| &t.payload).or(p.udp().map(|u| &u.payload));
        let fits = |s: &&Signature| s.enabled && (s.proto == 0 || s.proto == p.proto()) && (s.port == 0 || s.port == dport);
        if let Some(s) = cfg.signatures.iter().filter(fits).find(|s| s.pattern.is_empty() && syn) {
            return Some((s.name.clone(), format!("→ {dst}:{dport}")));
        }
        let data = data.filter(|d| !d.is_empty())?;
        let (tail, last) = rt.tail.entry((src, sport, dst, dport)).or_default();
        *last = now;
        let text = [&tail[..], data].concat();
        let keep = text.len().saturating_sub(TAIL);
        *tail = text[keep..].to_vec();
        let lower = text.to_ascii_lowercase();
        let found = cfg.signatures.iter().filter(fits).find(|s| {
            let pat = s.pattern.to_ascii_lowercase();
            !pat.is_empty() && lower.windows(pat.len()).any(|w| w == pat.as_bytes())
        });
        if let Some(s) = found {
            return Some((s.name.clone(), format!("→ {dst}:{dport}")));
        }
        let text = String::from_utf8_lossy(data);
        if cfg.web && [" HTTP/1.1\r\n", " HTTP/1.0\r\n"].iter().any(|h| text.contains(h)) && !text.starts_with("HTTP/") {
            let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
            let mut lines = head.lines();
            let path = lines.next().and_then(|l| l.split_once(' ')).and_then(|l| l.1.rsplit_once(" HTTP/")).map_or("", |x| x.0);
            let headers: Vec<String> = lines.map(str::to_string).collect();
            let hit = WafConfig::default().inspect(path, &headers, body.as_bytes());
            return hit.map(|(r, d)| (format!("Web攻撃: {r}"), format!("→ {dst}:{dport} {d}")));
        }
        None
    }
}

impl Device {
    /// A frame on the wire ports or the monitor port. Returns the frame when
    /// the management interface should see it.
    pub(crate) fn ips_receive(&mut self, ctx: &mut Ctx, port: usize, frame: EthernetFrame) -> Option<EthernetFrame> {
        let ips = self.ips.as_mut()?;
        let inline = port < MONITOR;
        let p = match &frame.payload {
            EtherPayload::Ipv4(p) => Some(Pkt::V4(p.clone())),
            EtherPayload::Ipv6(p) => Some(Pkt::V6(p.clone())),
            _ => None,
        };
        let own = !inline && self.ports[port].mac == frame.dst;
        let mut pass = true;
        if let Some(p) = p.filter(|_| !own) {
            ips.rt.inspected += 1;
            let (src, now) = (p.src(), ctx.now);
            let blocked = inline && ips.rt.blocked.get(&src).is_some_and(|t| *t > now);
            if blocked {
                pass = false;
                ctx.log(Layer::Acl, format!("IPS: {src} は遮断中の送信元 → 破棄"));
            } else if let Some((rule, detail)) = ips.check(&p, now) {
                let stop = inline && ips.cfg.prevent;
                pass = !stop;
                if stop && ips.cfg.block_secs > 0 {
                    ips.rt.blocked.insert(src, now + SimTime::from(ips.cfg.block_secs) * SEC);
                }
                let last = ips.rt.told.insert((rule.clone(), src), now);
                if last.is_none_or(|t| now.saturating_sub(t) >= 5 * SEC) {
                    if let Some(ip) = &mut self.ip {
                        ip.alert(ctx, if stop { "IPS" } else { "IDS" }, &rule, src, detail, stop);
                    }
                }
            } else {
                ctx.log(Layer::L4, format!("検査: {} {} → {} 問題なし", proto_name(p.proto()), src, p.dst()));
            }
            if !pass {
                ips.rt.dropped += 1;
            }
        }
        if inline {
            if pass {
                ctx.out.push((1 - port, frame));
            }
            return None;
        }
        Some(frame)
    }

    pub(crate) fn ips_tick(&mut self, now: SimTime) {
        let Some(Ips { rt, .. }) = &mut self.ips else { return };
        if !now.is_multiple_of(SEC) {
            return;
        }
        rt.blocked.retain(|_, t| *t > now);
        rt.tail.retain(|_, t| now.saturating_sub(t.1) < 60 * SEC);
        rt.told.retain(|_, t| now.saturating_sub(*t) < 60 * SEC);
        rt.scan.retain(|_, q| q.back().is_some_and(|s| now.saturating_sub(s.0) < 10 * SEC));
        rt.syn.retain(|_, q| q.back().is_some_and(|t| now.saturating_sub(*t) < SEC));
        rt.login.retain(|_, q| q.back().is_some_and(|t| now.saturating_sub(*t) < 60 * SEC));
    }
}

/// Copy the traffic of some switch ports to another (SPAN).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Mirror {
    pub sources: Vec<usize>,
    pub to: usize,
}

impl Mirror {
    /// Add copies of what leaves through the watched ports.
    pub(crate) fn copy(&self, out: &mut Vec<(usize, EthernetFrame)>) {
        for i in 0..out.len() {
            if self.sources.contains(&out[i].0) {
                out.push((self.to, out[i].1.clone()));
            }
        }
    }
}
