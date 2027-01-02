//! Linux netfilter: iptables (IPv4), ip6tables (IPv6), ipset and conntrack.
//!
//! * [`Netfilter`] is the configuration: the five tables with their chains.
//!   It is saved with the network as `iptables-save` text.
//! * [`NfRuntime`] is the state: connection tracking, rate-limit buckets,
//!   `recent` lists, the kernel log and the recently seen packets.
//! * [`engine::Engine`] moves a packet through the hooks in the kernel's
//!   order: raw → conntrack → mangle → nat → filter → security.
//! * [`sim`] runs the very same engine on a copy of both, so that a rule set
//!   can be tried without sending a packet.

mod code;
pub mod conntrack;
pub mod engine;
pub mod ipset;
pub mod parse;
pub mod path;
mod pkt;
pub mod route;
mod rule;
pub mod shell;
pub mod sim;
mod stack;

pub(crate) use stack::Way;
pub use conntrack::{CtConfig, CtEntry, CtInfo, CtTemplate, CtTimeout, Dir, Expect, Tuple};
pub use engine::{NfEnv, Skb, Step, StepKind, Traversal, Verdict};
pub use ipset::{IpSet, IpSets, SetRef};
pub use pkt::{Pkt, PROTO_ICMPV6};
pub use shell::{Host, Linux};
pub use rule::*;
pub(crate) use parse::service_name;

use crate::addr::MacAddr;
use crate::SimTime;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;

/// The points where the kernel hands a packet to the tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Hook {
    Prerouting,
    Input,
    Forward,
    Output,
    Postrouting,
}

impl Hook {
    pub const ALL: [Hook; 5] = [Hook::Prerouting, Hook::Input, Hook::Forward, Hook::Output, Hook::Postrouting];
    pub fn name(self) -> &'static str {
        match self {
            Hook::Prerouting => "PREROUTING",
            Hook::Input => "INPUT",
            Hook::Forward => "FORWARD",
            Hook::Output => "OUTPUT",
            Hook::Postrouting => "POSTROUTING",
        }
    }
    /// Tables consulted at this hook, in the kernel's priority order.
    pub fn tables(self) -> &'static [&'static str] {
        match self {
            Hook::Prerouting => &["raw", "mangle", "nat"],
            Hook::Input => &["mangle", "filter", "security", "nat"],
            Hook::Forward => &["mangle", "filter", "security"],
            Hook::Output => &["raw", "mangle", "nat", "filter", "security"],
            Hook::Postrouting => &["mangle", "nat"],
        }
    }
}

pub const TABLES: [&str; 5] = ["raw", "mangle", "nat", "filter", "security"];

#[derive(Clone, Debug)]
pub struct Chain {
    pub name: String,
    /// Built-in chains: true = ACCEPT. None: user-defined chain.
    pub policy: Option<bool>,
    pub pkts: u64,
    pub bytes: u64,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug)]
pub struct Table {
    pub name: &'static str,
    pub chains: Vec<Chain>,
}

impl Table {
    fn new(name: &'static str) -> Self {
        let chains = Hook::ALL
            .iter()
            .filter(|h| h.tables().contains(&name))
            .map(|h| Chain { name: h.name().into(), policy: Some(true), pkts: 0, bytes: 0, rules: vec![] })
            .collect();
        Table { name, chains }
    }
    pub fn chain(&self, name: &str) -> Option<&Chain> {
        self.chains.iter().find(|c| c.name == name)
    }
    pub fn chain_mut(&mut self, name: &str) -> Option<&mut Chain> {
        self.chains.iter_mut().find(|c| c.name == name)
    }
    /// Rules that jump or go to `name`.
    pub fn references(&self, name: &str) -> usize {
        self.chains.iter().flat_map(|c| &c.rules).filter(|r| r.spec.target.chain() == Some(name)).count()
    }
    fn untouched(&self) -> bool {
        self.chains.iter().all(|c| c.policy == Some(true) && c.rules.is_empty())
    }
}

/// The configured rule set of one device.
#[derive(Clone, Debug)]
pub struct Netfilter {
    /// Rules of ip6tables.
    pub v6: bool,
    pub tables: Vec<Table>,
}

impl Default for Netfilter {
    fn default() -> Self {
        Netfilter { v6: false, tables: TABLES.iter().map(|t| Table::new(t)).collect() }
    }
}

impl PartialEq for Netfilter {
    fn eq(&self, other: &Self) -> bool {
        self.save(None, false) == other.save(None, false)
    }
}

impl Netfilter {
    pub fn new(v6: bool) -> Self {
        Netfilter { v6, ..Default::default() }
    }
    fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.tables.iter().flat_map(|t| &t.chains).flat_map(|c| &c.rules)
    }
    /// How many rules name this ipset.
    pub fn set_references(&self, name: &str) -> usize {
        self.rules().map(|r| r.spec.sets().iter().filter(|s| **s == name).count()).sum()
    }
    /// A rule looks at the local sockets.
    pub(crate) fn uses_sockets(&self) -> bool {
        self.rules().any(|r| {
            matches!(r.spec.target, Target::TProxy { .. }) || r.spec.matches.iter().any(|m| matches!(m, Match::Socket { .. }))
        })
    }
    pub fn table(&self, name: &str) -> Option<&Table> {
        self.tables.iter().find(|t| t.name == name)
    }
    pub fn table_mut(&mut self, name: &str) -> Option<&mut Table> {
        self.tables.iter_mut().find(|t| t.name == name)
    }
    /// No rule, no user chain and every policy is ACCEPT.
    pub fn is_empty(&self) -> bool {
        self.tables.iter().all(Table::untouched)
    }
    pub fn rule_count(&self) -> usize {
        self.tables.iter().flat_map(|t| &t.chains).map(|c| c.rules.len()).sum()
    }
    /// Connection tracking is loaded once something needs it.
    pub fn uses_conntrack(&self) -> bool {
        self.table("nat").is_some_and(|t| !t.untouched())
            || self.rules().any(|r| r.spec.needs_conntrack())
    }
    pub fn zero(&mut self) {
        for c in self.tables.iter_mut().flat_map(|t| &mut t.chains) {
            c.zero();
        }
    }
    /// Forget counters and per-rule state (limit, quota, nth).
    pub fn reset_runtime(&mut self) {
        for c in self.tables.iter_mut().flat_map(|t| &mut t.chains) {
            c.zero();
            for r in &mut c.rules {
                r.st = RuleState::default();
            }
        }
    }
    /// `iptables-save` output.
    pub fn save(&self, only: Option<&str>, counters: bool) -> String {
        let mut s = String::new();
        for t in &self.tables {
            if only.map_or(t.untouched(), |o| o != t.name) {
                continue;
            }
            s.push_str(&format!("*{}\n", t.name));
            for c in &t.chains {
                let policy = match c.policy {
                    Some(true) => "ACCEPT",
                    Some(false) => "DROP",
                    None => "-",
                };
                let (p, b) = if counters { (c.pkts, c.bytes) } else { (0, 0) };
                s.push_str(&format!(":{} {policy} [{p}:{b}]\n", c.name));
            }
            for c in &t.chains {
                for r in &c.rules {
                    if counters {
                        s.push_str(&format!("[{}:{}] ", r.pkts, r.bytes));
                    }
                    s.push_str(&format!("-A {}{}\n", c.name, r.spec.args()));
                }
            }
            s.push_str("COMMIT\n");
        }
        s
    }
}

impl Chain {
    pub fn zero(&mut self) {
        (self.pkts, self.bytes) = (0, 0);
        for r in &mut self.rules {
            (r.pkts, r.bytes) = (0, 0);
        }
    }
}

// Saved as iptables-save lines: readable, and independent of our own types.
impl Serialize for Netfilter {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.save(None, false).lines().collect::<Vec<_>>().serialize(s)
    }
}

impl<'de> Deserialize<'de> for Netfilter {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let lines = Vec::<String>::deserialize(d)?;
        let mut nf = Netfilter::default();
        parse::restore(&mut nf, &lines.join("\n"), false, false).map_err(serde::de::Error::custom)?;
        Ok(nf)
    }
}

/// For `serde(deserialize_with)`: ip6tables rules.
pub(crate) fn restore6<'de, D: Deserializer<'de>>(d: D) -> Result<Netfilter, D::Error> {
    let lines = Vec::<String>::deserialize(d)?;
    let mut nf = Netfilter::new(true);
    parse::restore(&mut nf, &lines.join("\n"), false, false).map_err(serde::de::Error::custom)?;
    Ok(nf)
}

#[derive(Clone, Debug, Default)]
pub struct Bucket {
    pub tokens: f64,
    pub last: SimTime,
}

#[derive(Clone, Debug, Default)]
pub struct RecentEntry {
    pub ttl: u8,
    pub stamps: VecDeque<SimTime>,
}

/// Dynamic state of netfilter on one device.
#[derive(Clone, Debug, Default)]
pub struct NfRuntime {
    pub ct: conntrack::Conntrack,
    pub hashlimit: HashMap<(String, [u128; 4]), Bucket>,
    pub recent: BTreeMap<String, BTreeMap<IpAddr, RecentEntry>>,
    /// Kernel log (`dmesg`): LOG and TRACE targets.
    pub klog: VecDeque<(SimTime, String)>,
    /// The last packets that went through the tables.
    pub recent_packets: VecDeque<Traversal>,
    pub(crate) next_id: u64,
    pub(crate) rng: u64,
    /// Connection a locally generated error or reset belongs to.
    pub(crate) attach: Option<(u64, Dir)>,
    /// Errors about our own rejected packets, delivered on the next tick.
    pub(crate) local_in: Vec<Pkt>,
    /// Port a TPROXY rule redirected the packet being delivered to.
    pub(crate) tproxy: Option<u16>,
    /// Switch port of the frame being received.
    pub(crate) physin: Option<String>,
    pub(crate) heredocs: Vec<(crate::terminal::CommandSink, stack::HereDoc)>,
    /// NFQUEUE listeners and what they answer.
    pub queues: BTreeMap<u16, bool>,
    pub queued: BTreeMap<u16, u64>,
    /// Traffic seen per hook and table.
    pub seen: BTreeMap<(Hook, &'static str), u64>,
}

impl NfRuntime {
    const KEEP: usize = 100;
    pub(crate) fn remember(&mut self, mut t: Traversal) {
        self.next_id += 1;
        t.id = self.next_id;
        self.recent_packets.push_back(t);
        while self.recent_packets.len() > Self::KEEP {
            self.recent_packets.pop_front();
        }
    }
    pub(crate) fn kernel_log(&mut self, now: SimTime, text: String) {
        self.klog.push_back((now, text));
        while self.klog.len() > 200 {
            self.klog.pop_front();
        }
    }
    pub(crate) fn rand(&mut self) -> u32 {
        let mut x = self.rng | 0x9e37_79b9_0000_0001;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        (x >> 24) as u32
    }
}

/// How a packet was addressed on the wire (`-m pkttype`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PktType {
    #[default]
    Unicast,
    Broadcast,
    Multicast,
}

impl PktType {
    pub fn name(self) -> &'static str {
        match self {
            PktType::Unicast => "unicast",
            PktType::Broadcast => "broadcast",
            PktType::Multicast => "multicast",
        }
    }
    pub fn of(mac: MacAddr) -> Self {
        if mac.is_broadcast() {
            PktType::Broadcast
        } else if mac.is_multicast() {
            PktType::Multicast
        } else {
            PktType::Unicast
        }
    }
}
