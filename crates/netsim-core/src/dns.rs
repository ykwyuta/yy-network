//! DNS (RFC 1035) messages: A-record queries and responses in real wire
//! format, carried over UDP port 53.

use std::net::Ipv4Addr;

pub const TYPE_A: u16 = 1;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_SERVFAIL: u8 = 2;

#[derive(Clone, Debug, PartialEq)]
pub struct DnsMessage {
    pub id: u16,
    pub response: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub authoritative: bool,
    pub rcode: u8,
    pub question: String,
    pub qtype: u16,
    /// (name, address, ttl)
    pub answers: Vec<(String, Ipv4Addr, u32)>,
}

impl DnsMessage {
    pub fn query(id: u16, name: &str) -> Self {
        DnsMessage {
            id,
            response: false,
            recursion_desired: true,
            recursion_available: false,
            authoritative: false,
            rcode: 0,
            question: name.to_string(),
            qtype: TYPE_A,
            answers: vec![],
        }
    }

    pub fn answer_to(q: &DnsMessage) -> Self {
        DnsMessage {
            id: q.id,
            response: true,
            recursion_desired: q.recursion_desired,
            recursion_available: true,
            authoritative: false,
            rcode: 0,
            question: q.question.clone(),
            qtype: q.qtype,
            answers: vec![],
        }
    }

    pub fn rcode_name(&self) -> &'static str {
        match self.rcode {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            5 => "REFUSED",
            _ => "?",
        }
    }

    pub fn summary(&self) -> String {
        if !self.response {
            format!("DNS Query 0x{:04x} A {}", self.id, self.question)
        } else if self.answers.is_empty() {
            format!("DNS Response 0x{:04x} {} {}", self.id, self.question, self.rcode_name())
        } else {
            let a: Vec<String> = self.answers.iter().map(|(_, ip, _)| ip.to_string()).collect();
            format!("DNS Response 0x{:04x} {} A {}", self.id, self.question, a.join(", "))
        }
    }

    pub fn describe(&self) -> Vec<String> {
        let mut v = vec![
            format!("ID: 0x{:04x}", self.id),
            format!(
                "種別: {}{}",
                if self.response { "応答" } else { "問い合わせ" },
                if self.authoritative { " (権威あり)" } else { "" }
            ),
            format!("再帰要求(RD): {} / 再帰可能(RA): {}", self.recursion_desired, self.recursion_available),
            format!("質問: {} (タイプ A, クラス IN)", self.question),
        ];
        if self.response {
            v.push(format!("応答コード: {}", self.rcode_name()));
        }
        for (n, ip, ttl) in &self.answers {
            v.push(format!("回答: {n} A {ip} (TTL {ttl})"));
        }
        v
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(&self.id.to_be_bytes());
        let mut f1 = 0u8;
        if self.response {
            f1 |= 0x80;
        }
        if self.authoritative {
            f1 |= 0x04;
        }
        if self.recursion_desired {
            f1 |= 0x01;
        }
        let mut f2 = self.rcode & 0x0f;
        if self.recursion_available {
            f2 |= 0x80;
        }
        b.push(f1);
        b.push(f2);
        b.extend_from_slice(&1u16.to_be_bytes());
        b.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        b.extend_from_slice(&[0, 0, 0, 0]);
        encode_name(&mut b, &self.question);
        b.extend_from_slice(&self.qtype.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
        for (_, ip, ttl) in &self.answers {
            b.extend_from_slice(&[0xc0, 12]); // pointer to the question name
            b.extend_from_slice(&TYPE_A.to_be_bytes());
            b.extend_from_slice(&1u16.to_be_bytes());
            b.extend_from_slice(&ttl.to_be_bytes());
            b.extend_from_slice(&4u16.to_be_bytes());
            b.extend_from_slice(&ip.octets());
        }
        b
    }

    pub fn decode(b: &[u8]) -> Option<DnsMessage> {
        if b.len() < 12 {
            return None;
        }
        let id = u16::from_be_bytes([b[0], b[1]]);
        let qd = u16::from_be_bytes([b[4], b[5]]);
        let an = u16::from_be_bytes([b[6], b[7]]);
        if qd != 1 {
            return None;
        }
        let (question, mut i) = decode_name(b, 12)?;
        let qtype = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]);
        i += 4;
        let mut answers = Vec::new();
        for _ in 0..an {
            let (name, j) = decode_name(b, i)?;
            let t = u16::from_be_bytes([*b.get(j)?, *b.get(j + 1)?]);
            let ttl = u32::from_be_bytes([*b.get(j + 4)?, *b.get(j + 5)?, *b.get(j + 6)?, *b.get(j + 7)?]);
            let len = u16::from_be_bytes([*b.get(j + 8)?, *b.get(j + 9)?]) as usize;
            let data = b.get(j + 10..j + 10 + len)?;
            if t == TYPE_A && len == 4 {
                answers.push((name, Ipv4Addr::new(data[0], data[1], data[2], data[3]), ttl));
            }
            i = j + 10 + len;
        }
        Some(DnsMessage {
            id,
            response: b[2] & 0x80 != 0,
            authoritative: b[2] & 0x04 != 0,
            recursion_desired: b[2] & 0x01 != 0,
            recursion_available: b[3] & 0x80 != 0,
            rcode: b[3] & 0x0f,
            question,
            qtype,
            answers,
        })
    }
}

fn encode_name(b: &mut Vec<u8>, name: &str) {
    for label in name.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
        let l = &label.as_bytes()[..label.len().min(63)];
        b.push(l.len() as u8);
        b.extend_from_slice(l);
    }
    b.push(0);
}

fn decode_name(b: &[u8], mut i: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *b.get(i)? as usize;
        if len == 0 {
            i += 1;
            break;
        }
        if len & 0xc0 == 0xc0 {
            let ptr = ((len & 0x3f) << 8) | *b.get(i + 1)? as usize;
            if end.is_none() {
                end = Some(i + 2);
            }
            i = ptr;
            continue;
        }
        labels.push(String::from_utf8_lossy(b.get(i + 1..i + 1 + len)?).to_string());
        i += 1 + len;
    }
    Some((labels.join("."), end.unwrap_or(i)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let q = DnsMessage::query(0x1234, "www.example.test");
        assert_eq!(DnsMessage::decode(&q.encode()).unwrap(), q);
        let mut r = DnsMessage::answer_to(&q);
        r.answers.push(("www.example.test".into(), Ipv4Addr::new(192, 0, 2, 1), 300));
        assert_eq!(DnsMessage::decode(&r.encode()).unwrap(), r);
    }
}
