//! Export captured frames as a libpcap file readable by Wireshark/tcpdump.

use crate::network::{LinkId, TraceRecord, TraceStatus};
use std::io::Write;

/// Write frames to `w` in pcap format. When `link` is Some only frames on
/// that link are written. Timestamps are simulation time.
pub fn write_pcap<'a, W: Write>(
    w: &mut W,
    records: impl Iterator<Item = &'a TraceRecord>,
    link: Option<LinkId>,
) -> std::io::Result<usize> {
    w.write_all(&0xa1b2c3d4u32.to_le_bytes())?;
    w.write_all(&2u16.to_le_bytes())?;
    w.write_all(&4u16.to_le_bytes())?;
    w.write_all(&0i32.to_le_bytes())?;
    w.write_all(&0u32.to_le_bytes())?;
    w.write_all(&65535u32.to_le_bytes())?;
    w.write_all(&1u32.to_le_bytes())?; // LINKTYPE_ETHERNET
    let mut n = 0;
    for r in records {
        if link.map(|l| l != r.link).unwrap_or(false) {
            continue;
        }
        if matches!(r.status, TraceStatus::Dropped(_)) && r.link == 0 {
            continue;
        }
        let data = r.frame.encode();
        let t = r.t_start;
        w.write_all(&((t / 1_000_000) as u32).to_le_bytes())?;
        w.write_all(&((t % 1_000_000) as u32).to_le_bytes())?;
        w.write_all(&(data.len() as u32).to_le_bytes())?;
        w.write_all(&(data.len() as u32).to_le_bytes())?;
        w.write_all(&data)?;
        n += 1;
    }
    Ok(n)
}
