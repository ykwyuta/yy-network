//! DNS (RFC 1035) messages in real wire format, carried over UDP or TCP
//! port 53: header flags (incl. TC / AD / CD and the NOTIFY opcode),
//! question, answer / authority / additional sections, name compression,
//! EDNS(0) with the DO bit, and the record types A, AAAA, NS, CNAME, SOA,
//! PTR, MX, TXT plus the DNSSEC types DNSKEY, DS, RRSIG and NSEC.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_DS: u16 = 43;
pub const TYPE_RRSIG: u16 = 46;
pub const TYPE_NSEC: u16 = 47;
pub const TYPE_DNSKEY: u16 = 48;
pub const TYPE_AXFR: u16 = 252;
pub const TYPE_ANY: u16 = 255;

pub const OPCODE_QUERY: u8 = 0;
pub const OPCODE_UPDATE: u8 = 5;
pub const OPCODE_NOTIFY: u8 = 4;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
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
        TYPE_SRV => "SRV".into(),
        TYPE_TXT => "TXT".into(),
        TYPE_AAAA => "AAAA".into(),
        TYPE_OPT => "OPT".into(),
        TYPE_DS => "DS".into(),
        TYPE_RRSIG => "RRSIG".into(),
        TYPE_NSEC => "NSEC".into(),
        TYPE_DNSKEY => "DNSKEY".into(),
        TYPE_AXFR => "AXFR".into(),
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
        "SRV" => TYPE_SRV,
        "TXT" => TYPE_TXT,
        "AAAA" => TYPE_AAAA,
        "DS" => TYPE_DS,
        "RRSIG" => TYPE_RRSIG,
        "NSEC" => TYPE_NSEC,
        "DNSKEY" => TYPE_DNSKEY,
        "AXFR" => TYPE_AXFR,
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
    /// Priority, weight, port, host.
    Srv(u16, u16, u16, String),
    Txt(String),
    Soa { mname: String, rname: String, serial: u32, refresh: u32, minimum: u32 },
    Dnskey { flags: u16, alg: u8, key: Vec<u8> },
    Ds { tag: u16, alg: u8, dtype: u8, digest: Vec<u8> },
    Rrsig(Box<Rrsig>),
    Nsec { next: String, types: Vec<u16> },
    Other(u16, Vec<u8>),
}

/// RRSIG record data (RFC 4034 3.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rrsig {
    pub covered: u16,
    pub alg: u8,
    pub labels: u8,
    pub orig_ttl: u32,
    pub expire: u32,
    pub incept: u32,
    pub tag: u16,
    pub signer: String,
    pub sig: Vec<u8>,
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn short_hex(b: &[u8]) -> String {
    if b.len() <= 12 {
        hex(b)
    } else {
        format!("{}…({} bytes)", hex(&b[..8]), b.len())
    }
}

/// NSEC type bitmap (RFC 4034 4.1.2).
pub fn encode_types(types: &[u16]) -> Vec<u8> {
    let mut t = types.to_vec();
    t.sort();
    t.dedup();
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        let win = (t[i] >> 8) as u8;
        let mut bm = [0u8; 32];
        let mut len = 0;
        while i < t.len() && (t[i] >> 8) as u8 == win {
            let lo = (t[i] & 0xff) as usize;
            bm[lo / 8] |= 0x80 >> (lo % 8);
            len = len.max(lo / 8 + 1);
            i += 1;
        }
        out.push(win);
        out.push(len as u8);
        out.extend_from_slice(&bm[..len]);
    }
    out
}

pub fn decode_types(mut b: &[u8]) -> Vec<u16> {
    let mut v = Vec::new();
    while b.len() >= 2 {
        let (win, len) = (b[0] as u16, b[1] as usize);
        let Some(bm) = b.get(2..2 + len) else { break };
        for (k, byte) in bm.iter().enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    v.push((win << 8) | (k * 8 + bit) as u16);
                }
            }
        }
        b = &b[2 + len..];
    }
    v
}

/// Owner name in uncompressed, lower-case wire format.
pub fn name_wire(name: &str) -> Vec<u8> {
    let mut b = Vec::new();
    put_name(&mut b, name, None);
    b
}

/// Number of labels of a name (RRSIG "labels").
pub fn label_count(name: &str) -> u8 {
    norm(name).split('.').filter(|l| !l.is_empty()).count() as u8
}

/// Canonical DNS name order (RFC 4034 6.1): compare labels right to left.
pub fn canonical_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let (a, b) = (norm(a), norm(b));
    let la: Vec<&str> = a.split('.').filter(|l| !l.is_empty()).rev().collect();
    let lb: Vec<&str> = b.split('.').filter(|l| !l.is_empty()).rev().collect();
    for (x, y) in la.iter().zip(&lb) {
        match x.as_bytes().cmp(y.as_bytes()) {
            std::cmp::Ordering::Equal => continue,
            o => return o,
        }
    }
    la.len().cmp(&lb.len())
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
            RData::Srv(..) => TYPE_SRV,
            RData::Txt(_) => TYPE_TXT,
            RData::Soa { .. } => TYPE_SOA,
            RData::Dnskey { .. } => TYPE_DNSKEY,
            RData::Ds { .. } => TYPE_DS,
            RData::Rrsig(_) => TYPE_RRSIG,
            RData::Nsec { .. } => TYPE_NSEC,
            RData::Other(t, _) => *t,
        }
    }

    /// Target host name for NS / CNAME / PTR / MX.
    pub fn target(&self) -> Option<&str> {
        match self {
            RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) | RData::Mx(_, n) | RData::Srv(_, _, _, n) => Some(n),
            _ => None,
        }
    }

    pub fn text(&self) -> String {
        match self {
            RData::A(a) => a.to_string(),
            RData::Aaaa(a) => a.to_string(),
            RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) => n.clone(),
            RData::Mx(p, n) => format!("{p} {n}"),
            RData::Srv(p, w, port, n) => format!("{p} {w} {port} {n}"),
            RData::Txt(t) => format!("\"{t}\""),
            RData::Soa { mname, rname, serial, refresh, minimum } => {
                format!("{mname} {rname} serial {serial} (refresh {refresh}s, negative TTL {minimum})")
            }
            RData::Dnskey { flags, alg, key } => format!(
                "{flags} 3 {alg} {} ({}, 鍵タグ {})",
                short_hex(key),
                if flags & 1 != 0 { "KSK/SEP" } else { "ZSK" },
                crate::dnssec::key_tag(*flags, *alg, key)
            ),
            RData::Ds { tag, alg, dtype, digest } => format!("{tag} {alg} {dtype} {}", short_hex(digest)),
            RData::Rrsig(r) => format!(
                "{} {} {} {} 鍵タグ {} 署名者 {} 署名 {}",
                type_name(r.covered),
                r.alg,
                r.labels,
                r.orig_ttl,
                r.tag,
                if r.signer.is_empty() { "." } else { &r.signer },
                short_hex(&r.sig)
            ),
            RData::Nsec { next, types } => format!(
                "{} {}",
                if next.is_empty() { "." } else { next },
                types.iter().map(|t| type_name(*t)).collect::<Vec<_>>().join(" ")
            ),
            RData::Other(_, d) => format!("{} bytes", d.len()),
        }
    }

    /// RDATA in canonical form (uncompressed, lower-case names).
    pub fn canonical(&self) -> Vec<u8> {
        let mut b = Vec::new();
        put_rdata(&mut b, self, None);
        b
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rr {
    pub name: String,
    pub ttl: u32,
    pub data: RData,
    /// 1, or ANY (255) and NONE (254) in updates.
    pub class: u16,
}

impl Rr {
    pub fn new(name: &str, ttl: u32, data: RData) -> Self {
        Rr { name: norm(name), ttl, data, class: 1 }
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
    pub opcode: u8,
    pub authoritative: bool,
    /// TC: the answer did not fit (retry over TCP).
    pub truncated: bool,
    /// AD: the resolver validated the answer with DNSSEC.
    pub authentic_data: bool,
    /// CD: the client does not want the resolver to validate.
    pub checking_disabled: bool,
    /// EDNS(0) UDP payload size (OPT record present).
    pub edns: Option<u16>,
    /// EDNS DO bit: send DNSSEC records.
    pub dnssec_ok: bool,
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
            opcode: OPCODE_QUERY,
            authoritative: false,
            truncated: false,
            authentic_data: false,
            checking_disabled: false,
            edns: None,
            dnssec_ok: false,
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
            opcode: q.opcode,
            authoritative: false,
            truncated: false,
            authentic_data: false,
            checking_disabled: q.checking_disabled,
            edns: q.edns.map(|_| 1232),
            dnssec_ok: q.dnssec_ok,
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

    /// Largest UDP response the asker accepts.
    pub fn udp_limit(&self) -> usize {
        self.edns.map(|s| s.max(512) as usize).unwrap_or(512)
    }

    /// Flags worth showing in a one-line summary.
    fn flag_text(&self) -> String {
        let mut f = Vec::new();
        if self.truncated {
            f.push("TC");
        }
        if self.authentic_data {
            f.push("AD");
        }
        if self.dnssec_ok {
            f.push("DO");
        }
        if f.is_empty() {
            String::new()
        } else {
            format!(" [{}]", f.join(" "))
        }
    }

    pub fn summary(&self) -> String {
        format!("{}{}", self.summary_inner(), self.flag_text())
    }

    fn summary_inner(&self) -> String {
        let q = if self.question.is_empty() { "." } else { &self.question };
        if self.opcode == OPCODE_NOTIFY {
            return format!("DNS NOTIFY{} 0x{:04x} {q} SOA", if self.response { " 応答" } else { "" }, self.id);
        }
        if !self.response {
            return format!("DNS Query 0x{:04x} {} {q}", self.id, type_name(self.qtype));
        }
        if self.truncated && self.answers.is_empty() {
            return format!("DNS Response 0x{:04x} {q} (切り詰め → TCPで再問い合わせが必要)", self.id);
        }
        if self.qtype == TYPE_AXFR && self.rcode == 0 {
            return format!("DNS AXFR 0x{:04x} {q} ゾーン転送 {} レコード", self.id, self.answers.len());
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
        let a: Vec<String> = self
            .answers
            .iter()
            .filter(|r| r.rtype() != TYPE_RRSIG)
            .map(|r| format!("{} {}", type_name(r.rtype()), r.data.text()))
            .collect();
        let sigs = self.answers.iter().filter(|r| r.rtype() == TYPE_RRSIG).count();
        format!(
            "DNS Response 0x{:04x} {q} {}{}",
            self.id,
            a.join(", "),
            if sigs > 0 { format!(" +RRSIG×{sigs}") } else { String::new() }
        )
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
        if self.opcode == OPCODE_NOTIFY {
            v.insert(1, "オペコード: NOTIFY (RFC 1996) — マスタがゾーン更新をセカンダリへ通知".into());
        }
        if self.truncated {
            v.push("TC (切り詰め): UDPに収まらない → クライアントはTCPで問い合わせ直す".into());
        }
        if self.authentic_data {
            v.push("AD (認証済みデータ): リゾルバがDNSSECで検証した".into());
        }
        if self.checking_disabled {
            v.push("CD (検証無効)".into());
        }
        if let Some(sz) = self.edns {
            v.push(format!("EDNS(0): UDPペイロード {sz} bytes / DO (DNSSEC OK) {}", self.dnssec_ok));
        }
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
        f1 |= (self.opcode & 0x0f) << 3;
        if self.authoritative {
            f1 |= 0x04;
        }
        if self.truncated {
            f1 |= 0x02;
        }
        if self.recursion_desired {
            f1 |= 0x01;
        }
        let mut f2 = self.rcode & 0x0f;
        if self.recursion_available {
            f2 |= 0x80;
        }
        if self.authentic_data {
            f2 |= 0x20;
        }
        if self.checking_disabled {
            f2 |= 0x10;
        }
        b.push(f1);
        b.push(f2);
        let ar = self.additional.len() + self.edns.is_some() as usize;
        for n in [1, self.answers.len(), self.authority.len(), ar] {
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
            put_rdata(&mut b, &r.data, Some(&mut comp));
            let len = (b.len() - len_at - 2) as u16;
            b[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
        }
        if let Some(size) = self.edns {
            b.push(0); // root
            b.extend_from_slice(&TYPE_OPT.to_be_bytes());
            b.extend_from_slice(&size.to_be_bytes());
            b.extend_from_slice(&(if self.dnssec_ok { 0x8000u32 } else { 0 }).to_be_bytes());
            b.extend_from_slice(&[0, 0]);
        }
        b
    }

    /// The same message cut down to fit `limit` bytes: TC set and the
    /// record sections dropped (RFC 2181 9).
    pub fn truncate_to(&self, limit: usize) -> Option<DnsMessage> {
        if self.encode().len() <= limit {
            return None;
        }
        let mut t = self.clone();
        t.truncated = true;
        t.answers.clear();
        t.authority.clear();
        t.additional.clear();
        Some(t)
    }

    pub(crate) fn tcp_frame(&self) -> Option<Vec<u8>> {
        let data = self.encode();
        let len = u16::try_from(data.len()).ok()?;
        let mut frame = Vec::with_capacity(data.len() + 2);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&data);
        Some(frame)
    }

    pub fn decode(b: &[u8]) -> Option<DnsMessage> {
        Self::decode_axfr(b, None)
    }

    pub(crate) fn decode_axfr(b: &[u8], continuation: Option<&str>) -> Option<DnsMessage> {
        if b.len() < 12 {
            return None;
        }
        let id = u16::from_be_bytes([b[0], b[1]]);
        let cnt = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]) as usize;
        let (qd, an, ns, ar) = (cnt(4), cnt(6), cnt(8), cnt(10));
        let (question, qtype, mut i) = match qd {
            1 => {
                let (question, i) = decode_name(b, 12)?;
                let qtype = u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?);
                let class = u16::from_be_bytes(b.get(i + 2..i + 4)?.try_into().ok()?);
                if class != 1 {
                    return None;
                }
                (question, qtype, i + 4)
            }
            0 if b[2] & 0x80 != 0 && b[3] & 0x0f == RCODE_NOERROR => {
                (continuation?.to_string(), TYPE_AXFR, 12)
            }
            _ => return None,
        };
        let mut secs = [Vec::new(), Vec::new(), Vec::new()];
        let mut edns = None;
        let mut dnssec_ok = false;
        for (k, n) in [an, ns, ar].into_iter().enumerate() {
            for _ in 0..n {
                let (name, j) = decode_name(b, i)?;
                let t = u16::from_be_bytes([*b.get(j)?, *b.get(j + 1)?]);
                let ttl = u32::from_be_bytes([*b.get(j + 4)?, *b.get(j + 5)?, *b.get(j + 6)?, *b.get(j + 7)?]);
                let len = u16::from_be_bytes([*b.get(j + 8)?, *b.get(j + 9)?]) as usize;
                let s = j + 10;
                let data = b.get(s..s + len)?;
                if t == TYPE_OPT {
                    edns = Some(u16::from_be_bytes([b[j + 2], b[j + 3]]));
                    dnssec_ok = ttl & 0x8000 != 0;
                    i = s + len;
                    continue;
                }
                let u16at = |o: usize| -> Option<u16> { Some(u16::from_be_bytes([*data.get(o)?, *data.get(o + 1)?])) };
                let u32at = |o: usize| -> Option<u32> {
                    Some(u32::from_be_bytes([*data.get(o)?, *data.get(o + 1)?, *data.get(o + 2)?, *data.get(o + 3)?]))
                };
                let rd = match t {
                    _ if len == 0 => RData::Other(t, vec![]),
                    TYPE_DNSKEY if len >= 4 => RData::Dnskey { flags: u16at(0)?, alg: data[3], key: data[4..].to_vec() },
                    TYPE_DS if len >= 4 => RData::Ds { tag: u16at(0)?, alg: data[2], dtype: data[3], digest: data[4..].to_vec() },
                    TYPE_RRSIG if len >= 18 => {
                        let (signer, e) = decode_name(b, s + 18)?;
                        RData::Rrsig(Box::new(Rrsig {
                            covered: u16at(0)?,
                            alg: data[2],
                            labels: data[3],
                            orig_ttl: u32at(4)?,
                            expire: u32at(8)?,
                            incept: u32at(12)?,
                            tag: u16at(16)?,
                            signer,
                            sig: b.get(e..s + len)?.to_vec(),
                        }))
                    }
                    TYPE_NSEC => {
                        let (next, e) = decode_name(b, s)?;
                        RData::Nsec { next, types: decode_types(b.get(e..s + len)?) }
                    }
                    TYPE_A if len == 4 => RData::A(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
                    TYPE_AAAA if len == 16 => {
                        let mut o = [0u8; 16];
                        o.copy_from_slice(data);
                        RData::Aaaa(Ipv6Addr::from(o))
                    }
                    TYPE_NS => RData::Ns(decode_name(b, s)?.0),
                    TYPE_CNAME => RData::Cname(decode_name(b, s)?.0),
                    TYPE_PTR => RData::Ptr(decode_name(b, s)?.0),
                    TYPE_SRV if len >= 7 => RData::Srv(u16at(0)?, u16at(2)?, u16at(4)?, decode_name(b, s + 6)?.0),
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
                        RData::Soa { mname, rname, serial: u(y)?, refresh: u(y + 4)?, minimum: u(y + 16)? }
                    }
                    _ => RData::Other(t, data.to_vec()),
                };
                let class = u16::from_be_bytes([b[j + 2], b[j + 3]]);
                secs[k].push(Rr { name, ttl, data: rd, class: if class >= 254 && class <= 255 { class } else { 1 } });
                i = s + len;
            }
        }
        let [answers, authority, additional] = secs;
        Some(DnsMessage {
            id,
            response: b[2] & 0x80 != 0,
            opcode: (b[2] >> 3) & 0x0f,
            authoritative: b[2] & 0x04 != 0,
            truncated: b[2] & 0x02 != 0,
            authentic_data: b[3] & 0x20 != 0,
            checking_disabled: b[3] & 0x10 != 0,
            edns,
            dnssec_ok,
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
    put_name(b, name, Some(comp))
}

/// Record data; names are compressed only where RFC 3597 allows it and a
/// compression table is given.
fn put_rdata(b: &mut Vec<u8>, d: &RData, mut comp: Option<&mut HashMap<String, usize>>) {
    match d {
        RData::A(a) => b.extend_from_slice(&a.octets()),
        RData::Aaaa(a) => b.extend_from_slice(&a.octets()),
        RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) => put_name(b, n, comp),
        RData::Mx(p, n) => {
            b.extend_from_slice(&p.to_be_bytes());
            put_name(b, n, comp);
        }
        RData::Srv(p, w, port, n) => {
            b.extend([p, w, port].iter().flat_map(|x| x.to_be_bytes()));
            put_name(b, n, None);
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
        RData::Soa { mname, rname, serial, refresh, minimum } => {
            put_name(b, mname, comp.as_deref_mut());
            put_name(b, rname, comp);
            for x in [*serial, *refresh, 600, 86400, *minimum] {
                b.extend_from_slice(&x.to_be_bytes());
            }
        }
        RData::Dnskey { flags, alg, key } => {
            b.extend_from_slice(&flags.to_be_bytes());
            b.push(3);
            b.push(*alg);
            b.extend_from_slice(key);
        }
        RData::Ds { tag, alg, dtype, digest } => {
            b.extend_from_slice(&tag.to_be_bytes());
            b.push(*alg);
            b.push(*dtype);
            b.extend_from_slice(digest);
        }
        RData::Rrsig(r) => {
            b.extend_from_slice(&r.covered.to_be_bytes());
            b.push(r.alg);
            b.push(r.labels);
            for x in [r.orig_ttl, r.expire, r.incept] {
                b.extend_from_slice(&x.to_be_bytes());
            }
            b.extend_from_slice(&r.tag.to_be_bytes());
            put_name(b, &r.signer, None);
            b.extend_from_slice(&r.sig);
        }
        RData::Nsec { next, types } => {
            put_name(b, next, None);
            b.extend_from_slice(&encode_types(types));
        }
        RData::Other(_, d) => b.extend_from_slice(d),
    }
}

fn put_name(b: &mut Vec<u8>, name: &str, mut comp: Option<&mut HashMap<String, usize>>) {
    let n = norm(name);
    let labels: Vec<&str> = n.split('.').filter(|l| !l.is_empty()).collect();
    for k in 0..labels.len() {
        let suffix = labels[k..].join(".");
        if let Some(c) = comp.as_deref_mut() {
            if let Some(&off) = c.get(&suffix) {
                b.extend_from_slice(&(0xc000 | off as u16).to_be_bytes());
                return;
            }
            if b.len() < 0x3fff {
                c.insert(suffix, b.len());
            }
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
            RData::Soa { mname: "ns1.example.test".into(), rname: "hostmaster.example.test".into(), serial: 7, refresh: 60, minimum: 60 },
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

    #[test]
    fn dnssec_types_edns_and_flags_roundtrip() {
        let mut q = DnsMessage::query(7, "example.test", TYPE_DNSKEY);
        q.edns = Some(1232);
        q.dnssec_ok = true;
        q.checking_disabled = true;
        assert_eq!(DnsMessage::decode(&q.encode()).unwrap(), q);
        let mut r = DnsMessage::answer_to(&q);
        r.authentic_data = true;
        r.opcode = OPCODE_NOTIFY;
        r.answers.push(Rr::new("example.test", 300, RData::Dnskey { flags: 257, alg: 15, key: vec![7; 32] }));
        r.answers.push(Rr::new(
            "example.test",
            300,
            RData::Rrsig(Box::new(Rrsig {
                covered: TYPE_DNSKEY,
                alg: 15,
                labels: 2,
                orig_ttl: 300,
                expire: 2,
                incept: 1,
                tag: 1234,
                signer: "example.test".into(),
                sig: vec![9; 64],
            })),
        ));
        r.authority.push(Rr::new("a.example.test", 300, RData::Nsec { next: "www.example.test".into(), types: vec![1, 46, 47, 257] }));
        r.authority.push(Rr::new("sub.example.test", 300, RData::Ds { tag: 1, alg: 15, dtype: 2, digest: vec![1; 32] }));
        assert_eq!(DnsMessage::decode(&r.encode()).unwrap(), r);
        assert_eq!(decode_types(&encode_types(&[1, 2, 46, 47, 257])), vec![1, 2, 46, 47, 257]);
        assert!(canonical_cmp("example.test", "a.example.test").is_lt());
        assert!(canonical_cmp("z.example.test", "a.b.example.test").is_gt());
    }
}
