//! DHCP (RFC 2131) message encoding/decoding. Messages travel as real
//! BOOTP-formatted UDP payloads inside the simulator.

use crate::addr::MacAddr;
use std::net::Ipv4Addr;

pub const DISCOVER: u8 = 1;
pub const OFFER: u8 = 2;
pub const REQUEST: u8 = 3;
pub const DECLINE: u8 = 4;
pub const ACK: u8 = 5;
pub const NAK: u8 = 6;
pub const RELEASE: u8 = 7;

const MAGIC: [u8; 4] = [99, 130, 83, 99];

#[derive(Clone, Debug, PartialEq)]
pub struct DhcpMessage {
    /// 1 = BOOTREQUEST, 2 = BOOTREPLY
    pub op: u8,
    pub xid: u32,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: MacAddr,
    pub msg_type: u8,
    pub requested_ip: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub lease_secs: Option<u32>,
    pub host_name: String,
    pub domain: String,
    pub ntp: Option<Ipv4Addr>,
    /// SIP server (option 120).
    pub sip: Option<Ipv4Addr>,
    pub tftp: String,
}

impl DhcpMessage {
    pub fn new(op: u8, msg_type: u8, xid: u32, chaddr: MacAddr) -> Self {
        DhcpMessage {
            op,
            xid,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr,
            msg_type,
            requested_ip: None,
            server_id: None,
            subnet_mask: None,
            router: None,
            dns: None,
            lease_secs: None,
            host_name: String::new(),
            domain: String::new(),
            ntp: None,
            sip: None,
            tftp: String::new(),
        }
    }

    pub fn msg_type_name(&self) -> &'static str {
        match self.msg_type {
            DISCOVER => "Discover",
            OFFER => "Offer",
            REQUEST => "Request",
            DECLINE => "Decline",
            ACK => "ACK",
            NAK => "NAK",
            RELEASE => "Release",
            _ => "?",
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; 236];
        b[0] = self.op;
        b[1] = 1; // ethernet
        b[2] = 6;
        b[4..8].copy_from_slice(&self.xid.to_be_bytes());
        b[10] = 0x80; // broadcast flag
        b[12..16].copy_from_slice(&self.ciaddr.octets());
        b[16..20].copy_from_slice(&self.yiaddr.octets());
        b[20..24].copy_from_slice(&self.siaddr.octets());
        b[24..28].copy_from_slice(&self.giaddr.octets());
        b[28..34].copy_from_slice(&self.chaddr.0);
        b.extend_from_slice(&MAGIC);
        b.extend_from_slice(&[53, 1, self.msg_type]);
        let ip_opt = |b: &mut Vec<u8>, code: u8, ip: Option<Ipv4Addr>| {
            if let Some(ip) = ip {
                b.extend_from_slice(&[code, 4]);
                b.extend_from_slice(&ip.octets());
            }
        };
        ip_opt(&mut b, 1, self.subnet_mask);
        ip_opt(&mut b, 3, self.router);
        ip_opt(&mut b, 6, self.dns);
        ip_opt(&mut b, 50, self.requested_ip);
        ip_opt(&mut b, 54, self.server_id);
        ip_opt(&mut b, 42, self.ntp);
        for (code, s) in [(12, &self.host_name), (15, &self.domain), (66, &self.tftp)] {
            if !s.is_empty() && s.len() < 256 {
                b.extend([code, s.len() as u8]);
                b.extend(s.as_bytes());
            }
        }
        if let Some(a) = self.sip {
            b.extend([120, 5, 1]);
            b.extend(a.octets());
        }
        if let Some(l) = self.lease_secs {
            b.extend_from_slice(&[51, 4]);
            b.extend_from_slice(&l.to_be_bytes());
        }
        b.push(255);
        b
    }

    pub fn decode(b: &[u8]) -> Option<DhcpMessage> {
        if b.len() < 240 || b[236..240] != MAGIC || !(b[0] == 1 || b[0] == 2) {
            return None;
        }
        let ip = |o: usize| Ipv4Addr::new(b[o], b[o + 1], b[o + 2], b[o + 3]);
        let mut chaddr = [0u8; 6];
        chaddr.copy_from_slice(&b[28..34]);
        let mut m = DhcpMessage::new(
            b[0],
            0,
            u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            MacAddr(chaddr),
        );
        m.ciaddr = ip(12);
        m.yiaddr = ip(16);
        m.siaddr = ip(20);
        m.giaddr = ip(24);
        let mut i = 240;
        while i < b.len() {
            let code = b[i];
            if code == 255 {
                break;
            }
            if code == 0 {
                i += 1;
                continue;
            }
            let len = *b.get(i + 1)? as usize;
            let v = b.get(i + 2..i + 2 + len)?;
            let ipv = || (len == 4).then(|| Ipv4Addr::new(v[0], v[1], v[2], v[3]));
            match code {
                53 if len == 1 => m.msg_type = v[0],
                1 => m.subnet_mask = ipv(),
                3 => m.router = ipv(),
                6 => m.dns = ipv(),
                50 => m.requested_ip = ipv(),
                54 => m.server_id = ipv(),
                42 => m.ntp = ipv(),
                12 => m.host_name = String::from_utf8_lossy(v).into(),
                15 => m.domain = String::from_utf8_lossy(v).into(),
                66 => m.tftp = String::from_utf8_lossy(v).into(),
                120 if len == 5 && v[0] == 1 => m.sip = Some(Ipv4Addr::new(v[1], v[2], v[3], v[4])),
                51 if len == 4 => m.lease_secs = Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]])),
                _ => {}
            }
            i += 2 + len;
        }
        if m.msg_type == 0 {
            return None;
        }
        Some(m)
    }

    pub fn describe(&self) -> Vec<String> {
        let mut v = vec![
            format!("メッセージ: DHCP{}", self.msg_type_name()),
            format!("トランザクションID: 0x{:08x}", self.xid),
            format!("クライアントMAC: {}", self.chaddr),
        ];
        if !self.yiaddr.is_unspecified() {
            v.push(format!("割当IP (yiaddr): {}", self.yiaddr));
        }
        if let Some(x) = self.requested_ip {
            v.push(format!("要求IP: {x}"));
        }
        if let Some(x) = self.server_id {
            v.push(format!("サーバID: {x}"));
        }
        if let Some(x) = self.subnet_mask {
            v.push(format!("サブネットマスク: {x}"));
        }
        if let Some(x) = self.router {
            v.push(format!("デフォルトゲートウェイ: {x}"));
        }
        if let Some(x) = self.dns {
            v.push(format!("DNS: {x}"));
        }
        for (name, x) in [("中継元 (giaddr)", (!self.giaddr.is_unspecified()).then_some(self.giaddr)), ("時刻サーバ", self.ntp), ("SIPサーバ", self.sip)] {
            v.extend(x.map(|x| format!("{name}: {x}")));
        }
        for (name, x) in [("ホスト名", &self.host_name), ("ドメイン名", &self.domain), ("TFTPサーバ", &self.tftp)] {
            if !x.is_empty() {
                v.push(format!("{name}: {x}"));
            }
        }
        if let Some(x) = self.lease_secs {
            v.push(format!("リース時間: {x} 秒"));
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let mut m = DhcpMessage::new(2, OFFER, 0xdeadbeef, MacAddr([2, 0, 0, 0, 0, 1]));
        m.yiaddr = Ipv4Addr::new(192, 168, 1, 100);
        m.router = Some(Ipv4Addr::new(192, 168, 1, 1));
        m.subnet_mask = Some(Ipv4Addr::new(255, 255, 255, 0));
        m.lease_secs = Some(3600);
        let d = DhcpMessage::decode(&m.encode()).unwrap();
        assert_eq!(d, m);
    }
}
