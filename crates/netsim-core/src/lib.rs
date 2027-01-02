//! # netsim-core
//!
//! A discrete-event emulator of network devices. Unlike a drawing tool, every
//! device actually implements the behaviour of its layer:
//!
//! * **L1** – hubs repeat frames, links have propagation delay and bandwidth.
//! * **L2** – switches learn MAC addresses, age them, flood unknown unicast,
//!   and implement 802.1Q access/trunk ports with VLAN isolation.
//! * **L3** – hosts and routers run ARP, IPv4 forwarding with longest prefix
//!   match, TTL handling, ICMP (echo / unreachable / time exceeded), DHCP,
//!   static NAT (port forwarding) / PAT, ACLs and a stateful firewall.
//!   L3 switches combine VLAN switching with SVIs.
//! * **STP** – IEEE 802.1D spanning tree prevents L2 loops.
//! * **OSPF** – link-state dynamic routing (Hello, LSA flooding, SPF).
//! * **DNS** – authoritative/forwarding DNS servers and a stub resolver.
//! * **L4/L7** – a small TCP implementation (3‑way handshake, sequence /
//!   acknowledgement numbers, retransmission, FIN/RST) with echo, HTTP and a
//!   telnet-style device console running on top.
//!
//! The [`bridge`] module connects real TCP sockets on the host OS to the
//! "Internet" device inside the simulation so that outside clients (a web
//! browser, `telnet`, `curl`…) can reach simulated servers through a
//! simulated NAT router.

pub mod acl;
pub mod analyze;
pub(crate) mod ad;
pub(crate) mod adrpc;
pub(crate) mod gss;
pub(crate) mod ldap;
pub(crate) mod ndr;
pub mod rpc;
pub mod addr;
pub mod apps;
pub mod bridge;
mod decode;
pub mod desk;
pub mod device;
pub mod dhcp;
pub mod dns;
pub mod dnssec;
pub mod frag;
pub mod guard;
pub mod krb5;
pub mod lldp;
pub mod policy;
pub mod mail;
pub mod manage;
pub mod usm;
pub mod mcast;
pub mod voice;
pub mod ftp;
mod internet;
pub mod ipnode;
pub mod leases;
pub mod lacp;
pub mod crypt;
pub mod ips;
pub mod ipsec;
pub mod lb;
pub mod nat;
pub mod netfilter;
pub mod network;
pub mod observability;
pub mod exercises;
pub mod ospf;
pub mod ipv6;
pub mod packet;
pub mod pcap;
pub mod presets;
mod presets_equipment;
pub mod printing;
pub mod proxy;
pub mod resolver;
pub mod rib;
pub mod rip;
pub mod bgp;
pub mod blob;
pub mod cloud;
mod saved;
pub mod smb;
pub(crate) mod smb3;
pub(crate) mod sftp;
pub mod ssh;
pub mod stp;
pub mod swg;
pub mod switch;
pub mod dot11;
pub mod dot11crypt;
pub mod eap;
pub mod portal;
pub mod radius;
pub mod wifi;
pub mod tcp;
pub mod terminal;
mod tls;
pub mod vrrp;
pub mod scan;
pub mod tftp;
pub mod tunnel;
pub mod waf;
pub mod web;
pub mod wg;

pub use addr::{Ipv4Cidr, MacAddr};
pub use device::{Device, DeviceId, DeviceType, Port};
pub use network::{Layer, Link, LinkId, LogEntry, Network, TraceRecord, TraceStatus};
pub use packet::EthernetFrame;

/// Simulation time in microseconds.
pub type SimTime = u64;

pub const MS: SimTime = 1_000;
pub const SEC: SimTime = 1_000_000;

pub fn fmt_time(t: SimTime) -> String {
    format!("{}.{:06}", t / SEC, t % SEC)
}
