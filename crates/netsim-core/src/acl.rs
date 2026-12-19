//! Access control lists (first match wins, implicit deny at the end).

use crate::addr::Ipv4Cidr;
use crate::packet::{IcmpPacket, IpPayload, Ipv4Packet};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AclAction {
    Permit,
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AclProto {
    Any,
    Icmp,
    Tcp,
    Udp,
}

impl AclProto {
    pub const ALL: [AclProto; 4] = [AclProto::Any, AclProto::Icmp, AclProto::Tcp, AclProto::Udp];
    pub fn name(&self) -> &'static str {
        match self {
            AclProto::Any => "ip",
            AclProto::Icmp => "icmp",
            AclProto::Tcp => "tcp",
            AclProto::Udp => "udp",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AclRule {
    pub action: AclAction,
    pub proto: AclProto,
    pub src: Ipv4Cidr,
    pub dst: Ipv4Cidr,
    /// Destination port range (TCP/UDP only). None = any.
    pub dst_ports: Option<(u16, u16)>,
}

impl AclRule {
    pub fn any(action: AclAction) -> Self {
        let any = Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0);
        AclRule { action, proto: AclProto::Any, src: any, dst: any, dst_ports: None }
    }

    pub fn matches(&self, p: &Ipv4Packet) -> bool {
        let proto_ok = matches!(
            (self.proto, p.payload.proto()),
            (AclProto::Any, _)
                | (AclProto::Icmp, crate::packet::PROTO_ICMP)
                | (AclProto::Tcp, crate::packet::PROTO_TCP)
                | (AclProto::Udp, crate::packet::PROTO_UDP)
        );
        if !proto_ok || !self.src.contains(p.src) || !self.dst.contains(p.dst) {
            return false;
        }
        if let Some((lo, hi)) = self.dst_ports {
            let port = match p.l4() {
                Some(IpPayload::Tcp(t)) => t.dst_port,
                Some(IpPayload::Udp(u)) => u.dst_port,
                // non-initial fragment: no ports to check. Like IOS, a
                // permit rule lets it through on its L3 fields alone.
                None => return self.action == AclAction::Permit,
                _ => return false,
            };
            return port >= lo && port <= hi;
        }
        true
    }

    pub fn describe(&self) -> String {
        let a = match self.action {
            AclAction::Permit => "permit",
            AclAction::Deny => "deny",
        };
        let fmt = |c: &Ipv4Cidr| {
            if c.prefix == 0 {
                "any".to_string()
            } else if c.prefix == 32 {
                format!("host {}", c.addr)
            } else {
                c.to_string()
            }
        };
        let ports = match self.dst_ports {
            Some((l, h)) if l == h => format!(" eq {l}"),
            Some((l, h)) => format!(" range {l} {h}"),
            None => String::new(),
        };
        format!("{a} {} {} {}{ports}", self.proto.name(), fmt(&self.src), fmt(&self.dst))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Acl {
    pub name: String,
    pub rules: Vec<AclRule>,
}

impl Acl {
    /// Evaluate: returns (permitted, description of the matching rule).
    pub fn evaluate(&self, p: &Ipv4Packet) -> (bool, String) {
        for (i, r) in self.rules.iter().enumerate() {
            if r.matches(p) {
                return (r.action == AclAction::Permit, format!("#{} {}", i + 1, r.describe()));
            }
        }
        (false, "暗黙の deny any".into())
    }
}

/// Identifies a flow for the stateful firewall: (proto, src, sport, dst, dport).
pub type FlowKey = (u8, Ipv4Addr, u16, Ipv4Addr, u16);

pub fn flow_key(p: &Ipv4Packet) -> Option<FlowKey> {
    let proto = p.payload.proto();
    match p.l4()? {
        IpPayload::Tcp(t) => Some((proto, p.src, t.src_port, p.dst, t.dst_port)),
        IpPayload::Udp(u) => Some((proto, p.src, u.src_port, p.dst, u.dst_port)),
        IpPayload::Icmp(IcmpPacket::EchoRequest { id, .. }) => Some((proto, p.src, *id, p.dst, 0)),
        IpPayload::Icmp(IcmpPacket::EchoReply { id, .. }) => Some((proto, p.src, 0, p.dst, *id)),
        _ => None,
    }
}

pub fn reverse(k: FlowKey) -> FlowKey {
    (k.0, k.3, k.4, k.1, k.2)
}
