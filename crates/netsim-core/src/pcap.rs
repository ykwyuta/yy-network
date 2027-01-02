//! Export captured frames as a pcapng file readable by Wireshark/tcpdump.
//! Cables are one interface (Ethernet), the air is another (IEEE 802.11 with
//! a radiotap header).

use crate::network::{LinkId, TraceRecord, TraceStatus, AIR};
use crate::packet::EtherPayload;
use std::io::Write;

fn block<W: Write>(w: &mut W, kind: u32, body: &[u8]) -> std::io::Result<()> {
    let pad = body.len().next_multiple_of(4) - body.len();
    let len = ((12 + body.len() + pad) as u32).to_le_bytes();
    w.write_all(&kind.to_le_bytes())?;
    w.write_all(&len)?;
    w.write_all(body)?;
    w.write_all(&[0; 4][..pad])?;
    w.write_all(&len)
}

/// Write frames to `w` in pcapng format. When `link` is Some only frames on
/// that link are written. Timestamps are simulation time.
pub fn write_pcap<'a, W: Write>(
    w: &mut W,
    records: impl Iterator<Item = &'a TraceRecord>,
    link: Option<LinkId>,
) -> std::io::Result<usize> {
    // section header: byte order, version 1.0, unknown length
    block(w, 0x0a0d0d0a, &[&0x1a2b3c4du32.to_le_bytes()[..], &[1, 0, 0, 0], &[0xff; 8]].concat())?;
    for linktype in [1u16, 127] {
        block(w, 1, &[&linktype.to_le_bytes()[..], &[0; 2], &262144u32.to_le_bytes()].concat())?;
    }
    let mut n = 0;
    let mut last = None;
    for r in records {
        if link.is_some_and(|l| l != r.link) {
            continue;
        }
        if matches!(r.status, TraceStatus::Dropped(_)) && r.link == 0 {
            continue;
        }
        let (interface, data) = match &r.frame.payload {
            EtherPayload::Wifi(f) => {
                // everybody in reach has a record of the same transmission
                if r.link == AIR && last.replace((r.from, r.t_start)) == Some((r.from, r.t_start)) {
                    continue;
                }
                (1u32, f.radiotap(r.frame.dst, r.frame.src, f.channel))
            }
            _ => (0, r.frame.encode()),
        };
        let len = (data.len() as u32).to_le_bytes();
        let head = [interface.to_le_bytes(), ((r.t_start >> 32) as u32).to_le_bytes(), (r.t_start as u32).to_le_bytes(), len, len].concat();
        block(w, 6, &[head, data].concat())?;
        n += 1;
    }
    Ok(n)
}

/// Write frames with the names of their interfaces, and the secrets to read
/// TLS with.
pub(crate) fn write<'a, W: Write>(w: &mut W, interfaces: &[(u16, &str)], secrets: Option<&str>, packets: impl Iterator<Item = (usize, u64, &'a [u8])>) -> std::io::Result<usize> {
    block(w, 0x0a0d0d0a, &[&0x1a2b3c4du32.to_le_bytes()[..], &[1, 0, 0, 0], &[0xff; 8]].concat())?;
    for (linktype, name) in interfaces {
        let name = name.as_bytes();
        let mut body = [&linktype.to_le_bytes()[..], &[0; 2], &262144u32.to_le_bytes(), &2u16.to_le_bytes(), &(name.len() as u16).to_le_bytes(), name].concat();
        body.resize(body.len().next_multiple_of(4) + 4, 0);
        block(w, 1, &body)?;
    }
    if let Some(s) = secrets.filter(|s| !s.is_empty()) {
        // decryption secrets block, in the format of SSLKEYLOGFILE
        block(w, 10, &[&0x544c_534bu32.to_le_bytes()[..], &(s.len() as u32).to_le_bytes(), s.as_bytes()].concat())?;
    }
    let mut n = 0;
    for (i, time, data) in packets {
        let len = (data.len() as u32).to_le_bytes();
        let head = [(i as u32).to_le_bytes(), ((time >> 32) as u32).to_le_bytes(), (time as u32).to_le_bytes(), len, len].concat();
        block(w, 6, &[&head, data].concat())?;
        n += 1;
    }
    Ok(n)
}
