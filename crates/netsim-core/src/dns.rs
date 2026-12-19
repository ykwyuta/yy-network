//! DNS (RFC 1035) messages in real wire format, carried over UDP port 53:
//! header flags, question, answer / authority / additional sections, name
//! compression, and the record types A, AAAA, NS, CNAME, SOA, PTR, MX, TXT.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_ANY: u16 = 255;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

pub fn type_name(t: u16) -> String {
    match t {
        TYPE_A => "A".into(),
        TYPE_NS => "NS".into(),
        TYPE_CNAME => "CNAME".into(),
        TYPE_SOA => "SOA".into(),
        TYPE_PTR => "PTR".into(),
        TYPE_MX => "MX".into(),
        TYPE_TXT => "TXT".into(),
        TYPE_AAAA => "AAAA".into(),
        TYPE_ANY => "ANY".into(),
        x => format!("TYPE{x}"),
    }
}

pub fn type_from_name(s: &str) -> Option<u16> {
    Some(match s.to_ascii_uppercase().as_str() {
        "A" => TYPE_A,
        "NS" => TYPE_NS,
        "CNAME" => TYPE_CNAME,
        "SOA" => TYPE_SOA,
        "PTR" => TYPE_PTR,
        "MX" => TYPE_MX,
        "TXT" => TYPE_TXT,
        "AAAA" => TYPE_AAAA,
        "ANY" => TYPE_ANY,
        _ => return None,
    })
}

/// Lower-case, without the trailing dot ("" is the root).
pub fn norm(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// `name` is `zone` or below it.
pub fn in_zone(name: &str, zone: &str) -> bool {
    let (name, zone) = (norm(name), norm(zone));
    zone.is_empty() || name == zone || name.ends_with(&format!(".{zone}"))
}

/// d.c.b.a.in-addr.arpa for a reverse lookup.
pub fn reverse_name(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(String),
    Cname(String),
    Ptr(String),
    Mx(u16, String),
    Txt(String),
    Soa { mname: String, rname: String, serial: u32, minimum: u32 },
    Other(u16, Vec<u8>),
}

impl RData {
    pub fn rtype(&self) -> u16 {
        match self {
            RData::A(_) => TYPE_A,
            RData::Aaaa(_) => TYPE_AAAA,
            RData::Ns(_) => TYPE_NS,
            RData::Cname(_) => TYPE_CNAME,
            RData::Ptr(_) => TYPE_PTR,
            RData::Mx(..) => TYPE_MX,
            RData::Txt(_) => TYPE_TXT,
            RData::Soa { .. } => TYPE_SOA,
            RData::Other(t, _) => *t,
        }
    }

    /// Target host name for NS / CNAME / PTR / MX.
    pub fn target(&self) -> Option<&str> {
        match self {
            RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) | RData::Mx(_, n) => Some(n),
            _ => None,
        }
    }

    pub fn text(&self) -> String {
        match self {
            RData::A(a) => a.to_string(),
            RData::Aaaa(a) => a.to_string(),
            RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) => n.clone(),
            RData::Mx(p, n) => format!("{p} {n}"),
            RData::Txt(t) => format!("\"{t}\""),
            RData::Soa { mname, rname, serial, minimum } => format!("{mname} {rname} {serial} (negative TTL {minimum})"),
            RData::Other(_, d) => format!("{} bytes", d.len()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rr {
    pub name: String,
    pub ttl: u32,
    pub data: RData,
}

impl Rr {
    pub fn new(name: &str, ttl: u32, data: RData) -> Self {
        Rr { name: norm(name), ttl, data }
    }
    pub fn rtype(&self) -> u16 {
        self.data.rtype()
    }
    pub fn line(&self) -> String {
        format!("{} {} {} {}", if self.name.is_empty() { "." } else { &self.name }, self.ttl, type_name(self.rtype()), self.data.text())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DnsMessage {
    pub id: u16,
    pub response: bool,
    pub authoritative: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub rcode: u8,
    pub question: String,
    pub qtype: u16,
    pub answers: Vec<Rr>,
    pub authority: Vec<Rr>,
    pub additional: Vec<Rr>,
}

impl DnsMessage {
    pub fn query(id: u16, name: &str, qtype: u16) -> Self {
        DnsMessage {
            id,
            response: false,
            authoritative: false,
            recursion_desired: true,
            recursion_available: false,
            rcode: 0,
            question: norm(name),
            qtype,
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }
    }

    pub fn answer_to(q: &DnsMessage) -> Self {
        DnsMessage {
            id: q.id,
            response: true,
            authoritative: false,
            recursion_desired: q.recursion_desired,
            recursion_available: false,
            rcode: 0,
            question: q.question.clone(),
            qtype: q.qtype,
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }
    }

    pub fn rcode_name(&self) -> &'static str {
        match self.rcode {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            _ => "?",
        }
    }

    /// A referral: no answer, NS records in the authority section.
    pub fn is_referral(&self) -> bool {
        self.rcode == RCODE_NOERROR
            && self.answers.is_empty()
            && !self.authoritative
            && self.authority.iter().any(|r| r.rtype() == TYPE_NS)
    }

    pub fn summary(&self) -> String {
        let q = if self.question.is_empty() { "." } else { &self.question };
        if !self.response {
            return format!("DNS Query 0x{:04x} {} {q}", self.id, type_name(self.qtype));
        }
        if self.rcode != 0 {
            return format!("DNS Response 0x{:04x} {q} {}", self.id, self.rcode_name());
        }
        if self.answers.is_empty() {
            if self.is_referral() {
                let ns: Vec<String> = self.authority.iter().filter_map(|r| r.data.target().map(|t| t.to_string())).collect();
                return format!("DNS Response 0x{:04x} {q} 委任 NS {}", self.id, ns.join(", "));
            }
            return format!("DNS Response 0x{:04x} {q} (データなし)", self.id);
        }
        let a: Vec<String> = self.answers.iter().map(|r| format!("{} {}", type_name(r.rtype()), r.data.text())).collect();
        format!("DNS Response 0x{:04x} {q} {}", self.id, a.join(", "))
    }

    pub fn describe(&self) -> Vec<String> {
        let q = if self.question.is_empty() { "." } else { &self.question };
        let mut v = vec![
            format!("ID: 0x{:04x}", self.id),
            format!(
                "種別: {}{}",
                if self.response { "応答" } else { "問い合わせ" },
                if self.authoritative { " (AA: 権威あり)" } else { "" }
            ),
            format!("再帰要求(RD): {} / 再帰可能(RA): {}", self.recursion_desired, self.recursion_available),
            format!("質問: {q} (タイプ {}, クラス IN)", type_name(self.qtype)),
        ];
        if self.response {
            v.push(format!("応答コード: {}", self.rcode_name()));
        }
        for (title, sec) in [("回答", &self.answers), ("権威", &self.authority), ("追加", &self.additional)] {
            for r in sec {
                v.push(format!("{title}: {}", r.line()));
            }
        }
        v
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(128);
        let mut comp: HashMap<String, usize> = HashMap::new();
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
        for n in [1, self.answers.len(), self.authority.len(), self.additional.len()] {
            b.extend_from_slice(&(n as u16).to_be_bytes());
        }
        encode_name(&mut b, &self.question, &mut comp);
        b.extend_from_slice(&self.qtype.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
        for r in self.answers.iter().chain(&self.authority).chain(&self.additional) {
            encode_name(&mut b, &r.name, &mut comp);
            b.extend_from_slice(&r.rtype().to_be_bytes());
            b.extend_from_slice(&1u16.to_be_bytes());
            b.extend_from_slice(&r.ttl.to_be_bytes());
            let len_at = b.len();
            b.extend_from_slice(&[0, 0]);
            match &r.data {
                RData::A(a) => b.extend_from_slice(&a.octets()),
                RData::Aaaa(a) => b.extend_from_slice(&a.octets()),
                RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) => encode_name(&mut b, n, &mut comp),
                RData::Mx(p, n) => {
                    b.extend_from_slice(&p.to_be_bytes());
                    encode_name(&mut b, n, &mut comp);
                }
                RData::Txt(t) => {
                    for chunk in t.as_bytes().chunks(255) {
                        b.push(chunk.len() as u8);
                        b.extend_from_slice(chunk);
                    }
                    if t.is_empty() {
                        b.push(0);
                    }
                }
                RData::Soa { mname, rname, serial, minimum } => {
                    encode_name(&mut b, mname, &mut comp);
                    encode_name(&mut b, rname, &mut comp);
                    for x in [*serial, 3600, 600, 86400, *minimum] {
                        b.extend_from_slice(&x.to_be_bytes());
                    }
                }
                RData::Other(_, d) => b.extend_from_slice(d),
            }
            let len = (b.len() - len_at - 2) as u16;
            b[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
        }
        b
    }

    pub fn decode(b: &[u8]) -> Option<DnsMessage> {
        if b.len() < 12 {
            return None;
        }
        let id = u16::from_be_bytes([b[0], b[1]]);
        let cnt = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]) as usize;
        let (qd, an, ns, ar) = (cnt(4), cnt(6), cnt(8), cnt(10));
        if qd != 1 {
            return None;
        }
        let (question, mut i) = decode_name(b, 12)?;
        let qtype = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]);
        i += 4;
        let mut secs = [Vec::new(), Vec::new(), Vec::new()];
        for (k, n) in [an, ns, ar].into_iter().enumerate() {
            for _ in 0..n {
                let (name, j) = decode_name(b, i)?;
                let t = u16::from_be_bytes([*b.get(j)?, *b.get(j + 1)?]);
                let ttl = u32::from_be_bytes([*b.get(j + 4)?, *b.get(j + 5)?, *b.get(j + 6)?, *b.get(j + 7)?]);
                let len = u16::from_be_bytes([*b.get(j + 8)?, *b.get(j + 9)?]) as usize;
                let s = j + 10;
                let data = b.get(s..s + len)?;
                let rd = match t {
                    TYPE_A if len == 4 => RData::A(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
                    TYPE_AAAA if len == 16 => {
                        let mut o = [0u8; 16];
                        o.copy_from_slice(data);
                        RData::Aaaa(Ipv6Addr::from(o))
                    }
                    TYPE_NS => RData::Ns(decode_name(b, s)?.0),
                    TYPE_CNAME => RData::Cname(decode_name(b, s)?.0),
                    TYPE_PTR => RData::Ptr(decode_name(b, s)?.0),
                    TYPE_MX if len >= 3 => RData::Mx(u16::from_be_bytes([data[0], data[1]]), decode_name(b, s + 2)?.0),
                    TYPE_TXT => {
                        let mut t = Vec::new();
                        let mut k = 0;
                        while k < data.len() {
                            let l = data[k] as usize;
                            t.extend_from_slice(data.get(k + 1..k + 1 + l)?);
                            k += 1 + l;
                        }
                        RData::Txt(String::from_utf8_lossy(&t).to_string())
                    }
                    TYPE_SOA => {
                        let (mname, x) = decode_name(b, s)?;
                        let (rname, y) = decode_name(b, x)?;
                        let u = |o: usize| -> Option<u32> {
                            Some(u32::from_be_bytes([*b.get(o)?, *b.get(o + 1)?, *b.get(o + 2)?, *b.get(o + 3)?]))
                        };
                        RData::Soa { mname, rname, serial: u(y)?, minimum: u(y + 16)? }
                    }
                    _ => RData::Other(t, data.to_vec()),
                };
                secs[k].push(Rr { name, ttl, data: rd });
                i = s + len;
            }
        }
        let [answers, authority, additional] = secs;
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
            authority,
            additional,
        })
    }
}

/// Encode a name, reusing earlier suffixes with compression pointers.
fn encode_name(b: &mut Vec<u8>, name: &str, comp: &mut HashMap<String, usize>) {
    let n = norm(name);
    let labels: Vec<&str> = n.split('.').filter(|l| !l.is_empty()).collect();
    for k in 0..labels.len() {
        let suffix = labels[k..].join(".");
        if let Some(&off) = comp.get(&suffix) {
            b.extend_from_slice(&(0xc000 | off as u16).to_be_bytes());
            return;
        }
        if b.len() < 0x3fff {
            comp.insert(suffix, b.len());
        }
        let l = &labels[k].as_bytes()[..labels[k].len().min(63)];
        b.push(l.len() as u8);
        b.extend_from_slice(l);
    }
    b.push(0);
}

fn decode_name(b: &[u8], mut i: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    for _ in 0..128 {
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
        labels.push(String::from_utf8_lossy(b.get(i + 1..i + 1 + len)?).to_ascii_lowercase());
        i += 1 + len;
    }
    Some((labels.join("."), end.unwrap_or(i)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_all_sections_and_types() {
        let q = DnsMessage::query(0x1234, "www.example.test", TYPE_A);
        assert_eq!(DnsMessage::decode(&q.encode()).unwrap(), q);
        let mut r = DnsMessage::answer_to(&q);
        r.authoritative = true;
        r.answers.push(Rr::new("www.example.test", 300, RData::Cname("web.example.test".into())));
        r.answers.push(Rr::new("web.example.test", 300, RData::A(Ipv4Addr::new(192, 0, 2, 1))));
        r.authority.push(Rr::new("example.test", 300, RData::Ns("ns1.example.test".into())));
        r.authority.push(Rr::new(
            "example.test",
            300,
            RData::Soa { mname: "ns1.example.test".into(), rname: "hostmaster.example.test".into(), serial: 7, minimum: 60 },
        ));
        r.additional.push(Rr::new("ns1.example.test", 300, RData::A(Ipv4Addr::new(192, 0, 2, 53))));
        r.additional.push(Rr::new("example.test", 300, RData::Mx(10, "mail.example.test".into())));
        r.additional.push(Rr::new("example.test", 300, RData::Txt("v=spf1 -all".into())));
        r.additional.push(Rr::new("v6.example.test", 300, RData::Aaaa("2001:db8::1".parse().unwrap())));
        r.additional.push(Rr::new("1.2.0.192.in-addr.arpa", 300, RData::Ptr("web.example.test".into())));
        let enc = r.encode();
        assert_eq!(DnsMessage::decode(&enc).unwrap(), r);
        // compression keeps the message short
        assert!(enc.len() < 330, "{}", enc.len());
    }
}
