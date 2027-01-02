//! Address types: MAC addresses and IPv4 prefixes.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const BROADCAST: MacAddr = MacAddr([0xff; 6]);
    pub const ZERO: MacAddr = MacAddr([0; 6]);

    pub fn is_broadcast(&self) -> bool {
        *self == Self::BROADCAST
    }
    pub fn is_multicast(&self) -> bool {
        self.0[0] & 1 == 1
    }
    /// Locally administered MAC derived from a device id and port index.
    pub fn generate(device: u32, port: u32) -> MacAddr {
        let d = device.to_be_bytes();
        MacAddr([0x02, 0x00, d[2], d[3], (port >> 8) as u8, port as u8])
    }
}

impl FromStr for MacAddr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let b: Option<Vec<u8>> = s.split([':', '-']).map(|x| u8::from_str_radix(x, 16).ok().filter(|_| x.len() == 2)).collect();
        b.and_then(|b| b.try_into().ok()).map(MacAddr).ok_or_else(|| format!("MAC アドレスが不正です: {s}"))
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}
impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// An IPv4 address with prefix length, e.g. `192.168.1.1/24`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ipv4Cidr {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl Ipv4Cidr {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Self {
        Self { addr, prefix: prefix.min(32) }
    }
    pub fn mask(&self) -> Ipv4Addr {
        Ipv4Addr::from(prefix_mask(self.prefix))
    }
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & prefix_mask(self.prefix))
    }
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) | !prefix_mask(self.prefix))
    }
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let m = prefix_mask(self.prefix);
        u32::from(ip) & m == u32::from(self.addr) & m
    }
    /// The network this address belongs to (host bits cleared).
    pub fn net(&self) -> Ipv4Cidr {
        Ipv4Cidr::new(self.network(), self.prefix)
    }
}

pub fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32) as u32)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}
impl fmt::Debug for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, p),
            None => (s, "32"),
        };
        let addr: Ipv4Addr = a.trim().parse().map_err(|_| format!("不正なIPアドレス: {a}"))?;
        let prefix: u8 = if p.contains('.') {
            // dotted mask
            let m: Ipv4Addr = p.parse().map_err(|_| format!("不正なマスク: {p}"))?;
            u32::from(m).count_ones() as u8
        } else {
            p.trim().parse().map_err(|_| format!("不正なプレフィックス長: {p}"))?
        };
        if prefix > 32 {
            return Err(format!("プレフィックス長が範囲外: {prefix}"));
        }
        Ok(Ipv4Cidr::new(addr, prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cidr() {
        let c: Ipv4Cidr = "192.168.1.10/24".parse().unwrap();
        assert_eq!(c.network(), Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(c.broadcast(), Ipv4Addr::new(192, 168, 1, 255));
        assert!(c.contains(Ipv4Addr::new(192, 168, 1, 77)));
        assert!(!c.contains(Ipv4Addr::new(192, 168, 2, 1)));
        let d: Ipv4Cidr = "10.0.0.1/255.255.0.0".parse().unwrap();
        assert_eq!(d.prefix, 16);
        let z: Ipv4Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(z.contains(Ipv4Addr::new(8, 8, 8, 8)));
    }
}
