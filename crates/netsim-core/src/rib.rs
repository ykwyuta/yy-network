//! The routing table (RIB): routes from every source, chosen by longest
//! prefix, then administrative distance, then metric. Routes that tie on all
//! three are installed together and traffic is spread over them per flow
//! (equal-cost multipath).

use crate::addr::Ipv4Cidr;
use crate::ipnode::{IpNode, RouteHit};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const AD_CONNECTED: u8 = 0;
pub const AD_STATIC: u8 = 1;
pub const AD_EBGP: u8 = 20;
pub const AD_OSPF: u8 = 110;
pub const AD_RIP: u8 = 120;
pub const AD_IBGP: u8 = 200;

#[derive(Clone, Debug)]
pub struct RibRoute {
    pub dest: Ipv4Cidr,
    /// Route code shown in `show ip route` ("C", "S", "O IA", "R", "B" ...).
    pub code: &'static str,
    pub ad: u8,
    pub metric: u32,
    /// Next hops. Empty for connected routes.
    pub next_hops: Vec<Ipv4Addr>,
    /// Connected interface (connected routes only).
    pub iface: Option<usize>,
    /// Extra text for `show ip route`.
    pub note: String,
    /// BGP next hops may be several hops away and are resolved through the
    /// IGP (recursive lookup).
    pub recursive: bool,
}

impl RibRoute {
    fn key(&self) -> (u8, std::cmp::Reverse<u8>, std::cmp::Reverse<u32>) {
        (self.dest.prefix, std::cmp::Reverse(self.ad), std::cmp::Reverse(self.metric))
    }
}

fn flow_hash(src: Option<Ipv4Addr>, dst: Ipv4Addr) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for b in src.map(|s| s.octets()).unwrap_or([0; 4]).iter().chain(dst.octets().iter()) {
        h ^= *b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h ^ (h >> 16)
}

impl IpNode {
    /// Every candidate route from every source (not only the best ones).
    pub fn rib_candidates(&self) -> Vec<RibRoute> {
        let mut v = Vec::new();
        for (i, ifc) in self.ifaces.iter().enumerate() {
            if let (Some(a), true) = (ifc.addr, ifc.enabled) {
                v.push(RibRoute {
                    dest: a.net(),
                    code: "C",
                    ad: AD_CONNECTED,
                    metric: 0,
                    next_hops: vec![],
                    iface: Some(i),
                    note: format!("直接接続 {}", ifc.name),
                    recursive: false,
                });
            }
        }
        for r in &self.routes {
            v.push(RibRoute {
                dest: r.dest.net(),
                code: if r.dest.prefix == 0 { "S*" } else { "S" },
                ad: AD_STATIC,
                metric: 0,
                next_hops: vec![r.next_hop],
                iface: None,
                note: String::new(),
                recursive: false,
            });
        }
        for r in &self.rt.ospf.routes {
            v.push(RibRoute {
                dest: r.dest.net(),
                code: r.kind.code(),
                ad: AD_OSPF,
                metric: r.cost,
                next_hops: r.next_hops.clone(),
                iface: None,
                note: format!("広告元 {}{}", r.via_router, r.kind.note()),
                recursive: false,
            });
        }
        v.extend(self.rip_rib());
        v.extend(self.bgp_rib());
        v
    }

    /// Resolve a next hop to (interface, on-link neighbour).
    fn resolve_nh(&self, nh: Ipv4Addr, recursive: bool) -> Option<(usize, Ipv4Addr)> {
        let direct = self
            .ifaces
            .iter()
            .enumerate()
            .filter(|(_, i)| i.enabled)
            .find_map(|(i, ifc)| ifc.addr.filter(|a| a.contains(nh)).map(|_| i));
        if let Some(i) = direct {
            return Some((i, nh));
        }
        if !recursive {
            return None;
        }
        let cands: Vec<RibRoute> = self.rib_candidates().into_iter().filter(|r| !r.recursive).collect();
        let hit = self.select(&cands, None, nh)?;
        Some((hit.iface, hit.next_hop))
    }

    fn usable(&self, r: &RibRoute) -> Vec<(usize, Ipv4Addr)> {
        if let Some(i) = r.iface {
            return vec![(i, Ipv4Addr::UNSPECIFIED)];
        }
        r.next_hops.iter().filter_map(|nh| self.resolve_nh(*nh, r.recursive)).collect()
    }

    /// The best routes for each destination (what is installed).
    pub fn rib(&self) -> Vec<(RibRoute, Vec<(usize, Ipv4Addr)>)> {
        let cands = self.rib_candidates();
        let mut best: std::collections::BTreeMap<(u32, u8), (RibRoute, Vec<(usize, Ipv4Addr)>)> = Default::default();
        for r in cands {
            let hops = self.usable(&r);
            if hops.is_empty() {
                continue;
            }
            let k = (u32::from(r.dest.addr), r.dest.prefix);
            match best.get_mut(&k) {
                None => {
                    best.insert(k, (r, hops));
                }
                Some(b) => {
                    if r.key() > b.0.key() {
                        *b = (r, hops);
                    } else if r.key() == b.0.key() && r.iface.is_none() && b.0.iface.is_none() {
                        for h in hops {
                            if !b.1.contains(&h) {
                                b.1.push(h);
                            }
                        }
                        for nh in r.next_hops {
                            if !b.0.next_hops.contains(&nh) {
                                b.0.next_hops.push(nh);
                            }
                        }
                    }
                }
            }
        }
        best.into_values().collect()
    }

    fn select(&self, cands: &[RibRoute], src: Option<Ipv4Addr>, dst: Ipv4Addr) -> Option<RouteHit> {
        let mut best: Option<(&RibRoute, Vec<(usize, Ipv4Addr)>)> = None;
        for r in cands.iter().filter(|r| r.dest.contains(dst)) {
            let hops = self.usable(r);
            if hops.is_empty() {
                continue;
            }
            match &mut best {
                None => best = Some((r, hops)),
                Some((b, bh)) => {
                    if r.key() > b.key() {
                        best = Some((r, hops));
                    } else if r.key() == b.key() && r.iface.is_none() && b.iface.is_none() {
                        for h in hops {
                            if !bh.contains(&h) {
                                bh.push(h);
                            }
                        }
                    }
                }
            }
        }
        let (r, hops) = best?;
        let n = hops.len();
        let pick = if n > 1 { (flow_hash(src, dst) as usize) % n } else { 0 };
        let (iface, nh) = hops[pick];
        let ecmp = if n > 1 { format!(" (ECMP: {n} 経路のうち {} 番目)", pick + 1) } else { String::new() };
        let desc = match r.code {
            "C" => format!("C {} 直接接続 {}", r.dest, self.ifaces[iface].name),
            "S*" => format!("S* デフォルト {} via {nh}{ecmp}", r.dest),
            "S" => format!("S スタティック {} via {nh}{ecmp}", r.dest),
            code => format!("{code} {} via {nh} [{}/{}]{ecmp}", r.dest, r.ad, r.metric),
        };
        let next_hop = if r.iface.is_some() { dst } else { nh };
        Some(RouteHit { iface, next_hop, desc })
    }

    /// Longest-prefix-match route lookup.
    pub fn lookup(&self, dst: Ipv4Addr) -> Option<RouteHit> {
        self.lookup_from(None, dst)
    }

    /// Route lookup for a flow: equal-cost paths are picked by hashing
    /// source and destination, so one flow always takes the same path.
    pub fn lookup_from(&self, src: Option<Ipv4Addr>, dst: Ipv4Addr) -> Option<RouteHit> {
        self.select(&self.rib_candidates(), src, dst)
    }

    pub fn show_routes(&self) -> String {
        let mut s = String::from(
            "コード: C 直接接続, S スタティック, * デフォルト, O OSPF (IA エリア間, E1/E2 外部, N1/N2 NSSA外部), R RIP, B BGP\n[AD/メトリック]: AD が小さいほど信頼される経路源 (C 0, S 1, eBGP 20, OSPF 110, RIP 120, iBGP 200)\n",
        );
        for (r, hops) in self.rib() {
            if r.iface.is_some() {
                let _ = writeln!(s, "{:<5}{:<18} {}", r.code, r.dest.to_string(), r.note);
                continue;
            }
            for (k, nh) in r.next_hops.iter().enumerate() {
                let Some((ifx, _)) = self.resolve_nh(*nh, r.recursive) else { continue };
                let _ = &hops;
                let head = if k == 0 {
                    format!("{:<5}{:<18}", r.code, r.dest.to_string())
                } else {
                    format!("{:<5}{:<18}", "", "")
                };
                let am = if r.ad == AD_STATIC { String::new() } else { format!(" [{}/{}]", r.ad, r.metric) };
                let note = if r.note.is_empty() { String::new() } else { format!(", {}", r.note) };
                let _ = writeln!(s, "{head} via {nh}{am} ({}{note})", self.ifaces[ifx].name);
            }
            if r.next_hops.len() > 1 {
                let _ = writeln!(s, "{:<23} ↑ 等コスト {} 経路 (ECMP: フローごとに分散)", "", r.next_hops.len());
            }
        }
        s
    }
}
