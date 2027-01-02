//! IPv4 fragmentation (RFC 791) and Path MTU Discovery (RFC 1191).
//!
//! * Output: a datagram longer than the interface MTU is split into
//!   fragments, or, when DF is set, dropped with ICMP "fragmentation needed"
//!   carrying the next-hop MTU.
//! * Input: the destination reassembles fragments (30 s timeout). Routers
//!   that translate addresses or inspect state reassemble too ("virtual
//!   reassembly"), because only the first fragment carries port numbers.

use crate::device::Ctx;
use crate::network::Layer;
use crate::ipnode::IpNode;
use crate::nat::NatSide;
use crate::packet::{proto_name, IcmpPacket, IpPayload, Ipv4Packet};
use crate::{SimTime, SEC};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

pub const REASSEMBLY_TIMEOUT: SimTime = 30 * SEC;

/// (src, dst, IP id, protocol)
pub type FragKey = (Ipv4Addr, Ipv4Addr, u16, u8);

#[derive(Clone, Debug)]
pub struct FragBuf {
    pieces: BTreeMap<usize, Vec<u8>>,
    total: Option<usize>,
    whole: Option<IpPayload>,
    since: SimTime,
}

impl IpNode {
    pub(crate) fn needs_reassembly(&self, ifx: usize, p: &Ipv4Packet) -> bool {
        p.is_fragment()
            && (self.is_my_ip(p.dst)
                || self.ifaces[ifx].addr.map(|a| a.broadcast()) == Some(p.dst)
                || self.ifaces.iter().any(|i| i.nat != NatSide::None)
                || self.nf_defrag()
                || !self.lb.is_empty()
                || self.stateful_firewall)
    }

    /// Store a fragment. Returns the rebuilt datagram once every byte is here.
    pub(crate) fn reassemble(&mut self, ctx: &mut Ctx, p: Ipv4Packet) -> Option<Ipv4Packet> {
        let IpPayload::Fragment(f) = &p.payload else { return Some(p) };
        let key: FragKey = (p.src, p.dst, p.id, f.proto);
        let now = ctx.now;
        let e = self.rt.frags.entry(key).or_insert_with(|| FragBuf {
            pieces: BTreeMap::new(),
            total: None,
            whole: None,
            since: now,
        });
        e.pieces.insert(f.offset as usize, f.data.clone());
        if !f.more {
            e.total = Some(f.offset as usize + f.data.len());
        }
        if let Some(w) = &f.whole {
            e.whole = Some((**w).clone());
        }
        // contiguous coverage from 0?
        let mut bytes = vec![];
        for (&off, data) in &e.pieces {
            if off > bytes.len() {
                break;
            }
            bytes.extend_from_slice(data.get(bytes.len() - off..).unwrap_or_default());
        }
        let complete = e.total.is_some_and(|t| bytes.len() >= t);
        if complete && e.whole.is_none() {
            // the fragments came out of a tunnel as bytes
            e.whole = crate::decode::ip_payload(f.proto, &bytes);
        }
        let done = complete && e.whole.is_some();
        if !done {
            ctx.log(
                Layer::L3,
                format!(
                    "フラグメント受信 ID=0x{:04x} offset={} len={}{} → 再構築待ち ({} 個受信)",
                    p.id,
                    f.offset,
                    f.data.len(),
                    if f.more { " MF" } else { " (最後)" },
                    e.pieces.len()
                ),
            );
            return None;
        }
        let e = self.rt.frags.remove(&key).unwrap();
        let total = e.total.unwrap_or(0);
        ctx.log(
            Layer::L3,
            format!(
                "フラグメント再構築完了 ID=0x{:04x}: {} 個の断片 → {} bytes の {} データグラム",
                p.id,
                e.pieces.len(),
                total,
                proto_name(key.3)
            ),
        );
        let mut q = p;
        q.payload = e.whole.unwrap();
        Some(q)
    }

    pub(crate) fn frag_tick(&mut self, ctx: &mut Ctx) {
        let now = ctx.now;
        let expired: Vec<FragKey> = self
            .rt
            .frags
            .iter()
            .filter(|(_, b)| now.saturating_sub(b.since) >= REASSEMBLY_TIMEOUT)
            .map(|(k, _)| *k)
            .collect();
        for k in expired {
            let b = self.rt.frags.remove(&k).unwrap();
            ctx.log(
                Layer::L3,
                format!(
                    "フラグメント再構築タイムアウト ({}s): {} → {} ID=0x{:04x} の断片 {} 個を破棄",
                    REASSEMBLY_TIMEOUT / SEC,
                    k.0,
                    k.1,
                    k.2,
                    b.pieces.len()
                ),
            );
        }
    }

    /// MTU check on output. Returns the packets to send (empty: dropped).
    pub(crate) fn fit_mtu(&mut self, ctx: &mut Ctx, ifx: usize, p: Ipv4Packet, forwarded: bool) -> Vec<Ipv4Packet> {
        let mtu = self.ipsec_mtu(&p, self.ifaces[ifx].mtu as usize);
        let len = p.total_len();
        if len <= mtu {
            return vec![p];
        }
        let name = self.ifaces[ifx].name.clone();
        if p.df {
            ctx.log(
                Layer::L3,
                format!(
                    "パケット長 {len} > {name} の MTU {mtu} だが DF=1 (分割禁止) → 破棄し ICMP Fragmentation Needed (MTU {mtu}) を {} へ",
                    p.src
                ),
            );
            let bytes = p.encode();
            let original = bytes[..bytes.len().min(28)].to_vec();
            let icmp = IcmpPacket::DestUnreachable { code: 4, original, mtu: mtu as u16 };
            if forwarded {
                self.send_icmp_error(ctx, ifx, &p, icmp);
            } else {
                // our own packet: tell the local sender directly
                let me = self.ifaces[ifx].addr.map(|a| a.addr).unwrap_or(p.src);
                let err = Ipv4Packet::new(me, p.src, IpPayload::Icmp(icmp));
                self.local_deliver(ctx, ifx, err);
            }
            return vec![];
        }
        let frags = p.fragment(mtu);
        ctx.log(
            Layer::L3,
            format!(
                "パケット長 {len} > {name} の MTU {mtu} → {} 個のフラグメントに分割 (ID=0x{:04x}, 各データ最大 {} bytes)",
                frags.len(),
                p.id,
                ((mtu - 20) / 8) * 8
            ),
        );
        frags
    }
}
