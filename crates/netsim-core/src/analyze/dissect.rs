//! Bytes of a frame to a tree of fields, as in a packet analyser. The names
//! of the fields are the ones Wireshark uses.

use super::apps;
use crate::addr::MacAddr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    None,
    Num(u64),
    Real(f64),
    Text(String),
    Bytes(Vec<u8>),
    Ip(IpAddr),
    Mac(MacAddr),
}

#[derive(Clone, Debug)]
pub struct Field {
    /// For filters; empty: cannot be asked for.
    pub name: &'static str,
    pub text: String,
    pub value: Value,
    /// Which buffer, and where in it.
    pub at: (usize, usize, usize),
    pub children: Vec<Field>,
}

impl Field {
    pub fn all<'a>(&'a self, out: &mut Vec<&'a Field>) {
        out.push(self);
        self.children.iter().for_each(|c| c.all(out));
    }
}

/// Bytes that are in no single frame: put together or decrypted.
#[derive(Clone, Debug, PartialEq)]
pub struct Buffer {
    pub title: &'static str,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Place {
    /// In the payload of this segment.
    Segment(usize, usize),
    Buffer(usize),
}

/// A message of an application that this frame completes.
#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub proto: &'static str,
    pub place: Place,
    /// TLS: the kind of the record inside after decryption.
    pub kind: u8,
}

/// What only the frames before this one tell.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Notes {
    pub buffers: Vec<Buffer>,
    /// The datagram this last fragment completes.
    pub datagram: Option<usize>,
    pub messages: Vec<Message>,
    /// Data waits for more to come.
    pub partial: bool,
    pub stream: Option<u32>,
    /// Sequence numbers at the start of the connection: of this side, and the other.
    pub base: Option<(u32, u32)>,
    pub scale: u8,
    pub tcp: Vec<(Level, &'static str, String)>,
    /// (time since the segment it acknowledges, its packet)
    pub acks: Option<(u64, usize)>,
    /// Bytes on their way.
    pub in_flight: u32,
    /// An answer: to which packet, and the time it took.
    pub answers: Option<(usize, u64)>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    #[default]
    Chat,
    Note,
    Warn,
    Error,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Chat => "情報",
            Level::Note => "注意",
            Level::Warn => "警告",
            Level::Error => "エラー",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Dissection {
    pub layers: Vec<Field>,
    pub proto: &'static str,
    pub src: String,
    pub dst: String,
    pub info: String,
    pub eth: Option<(MacAddr, MacAddr)>,
    pub ip: Option<(IpAddr, IpAddr)>,
    /// (TCP?, ports)
    pub ports: Option<(bool, u16, u16)>,
    pub expert: Vec<(Level, &'static str, String)>,
}

/// Reads one buffer and notes what is where.
pub(crate) struct Cur<'a> {
    pub b: &'a [u8],
    pub buf: usize,
    /// Where `b` starts in the buffer.
    pub base: usize,
    pub pos: usize,
    pub out: Vec<Field>,
}

impl<'a> Cur<'a> {
    pub fn new(b: &'a [u8], buf: usize, base: usize) -> Cur<'a> {
        Cur { b, buf, base, pos: 0, out: vec![] }
    }
    pub fn rest(&self) -> &'a [u8] {
        &self.b[self.pos.min(self.b.len())..]
    }
    pub fn peek(&self, at: usize, n: usize) -> Option<u64> {
        Some(self.b.get(at..at + n)?.iter().fold(0, |v, b| v << 8 | u64::from(*b)))
    }
    pub fn peek_le(&self, at: usize, n: usize) -> Option<u64> {
        Some(self.b.get(at..at + n)?.iter().rev().fold(0, |v, b| v << 8 | u64::from(*b)))
    }
    pub fn field(&mut self, name: &'static str, n: usize, value: Value, text: impl Into<String>) -> &mut Field {
        let at = (self.buf, self.base + self.pos, (self.base + self.pos + n).min(self.base + self.b.len()));
        self.pos += n;
        self.out.push(Field { name, text: text.into(), value, at, children: vec![] });
        self.out.last_mut().unwrap()
    }
    /// A number in network byte order.
    pub fn num(&mut self, name: &'static str, n: usize, label: &str) -> Option<u64> {
        let v = self.peek(self.pos, n)?;
        self.field(name, n, Value::Num(v), format!("{label}: {v}"));
        Some(v)
    }
    pub fn num_as(&mut self, name: &'static str, n: usize, text: impl FnOnce(u64) -> String) -> Option<u64> {
        let v = self.peek(self.pos, n)?;
        self.field(name, n, Value::Num(v), text(v));
        Some(v)
    }
    /// The same for the protocols that start with the smallest byte.
    pub fn le_as(&mut self, name: &'static str, n: usize, text: impl FnOnce(u64) -> String) -> Option<u64> {
        let v = self.peek_le(self.pos, n)?;
        self.field(name, n, Value::Num(v), text(v));
        Some(v)
    }
    pub fn mac(&mut self, name: &'static str, label: &str) -> Option<MacAddr> {
        let m = MacAddr(self.b.get(self.pos..self.pos + 6)?.try_into().ok()?);
        self.field(name, 6, Value::Mac(m), format!("{label}: {m}"));
        Some(m)
    }
    pub fn ip(&mut self, name: &'static str, label: &str) -> Option<Ipv4Addr> {
        let a = Ipv4Addr::from(self.peek(self.pos, 4)? as u32);
        self.field(name, 4, Value::Ip(a.into()), format!("{label}: {a}"));
        Some(a)
    }
    pub fn ip6(&mut self, name: &'static str, label: &str) -> Option<Ipv6Addr> {
        let a = Ipv6Addr::from(<[u8; 16]>::try_from(self.b.get(self.pos..self.pos + 16)?).ok()?);
        self.field(name, 16, Value::Ip(a.into()), format!("{label}: {a}"));
        Some(a)
    }
    pub fn text(&mut self, name: &'static str, n: usize, label: &str) -> Option<String> {
        let t = String::from_utf8_lossy(self.b.get(self.pos..self.pos + n)?).into_owned();
        self.field(name, n, Value::Text(t.clone()), format!("{label}: {t}"));
        Some(t)
    }
    pub fn bytes(&mut self, name: &'static str, n: usize, label: &str) -> Option<&'a [u8]> {
        let b = self.b.get(self.pos..self.pos + n)?;
        let short: String = b.iter().take(24).map(|x| format!("{x:02x}")).collect();
        self.field(name, n, Value::Bytes(b.to_vec()), format!("{label}: {short}{}", if n > 24 { format!("… ({n} バイト)") } else { String::new() }));
        Some(b)
    }
    /// Bits of the last number: (name, mask, label).
    pub fn bits(&mut self, v: u64, list: &[(&'static str, u64, &str)]) {
        let Some(f) = self.out.last_mut() else { return };
        for (name, mask, label) in list {
            let x = (v & mask) >> mask.trailing_zeros();
            f.children.push(Field { name, text: format!("{label}: {x}"), value: Value::Num(x), at: f.at, children: vec![] });
        }
    }
    /// Put the fields since `from` under one heading.
    pub fn group(&mut self, from: usize, start: usize, name: &'static str, text: impl Into<String>) {
        let children = self.out.split_off(from);
        self.out.push(Field { name, text: text.into(), value: Value::None, at: (self.buf, self.base + start, self.base + self.pos.min(self.b.len())), children });
    }
    pub fn note(&mut self, name: &'static str, value: Value, text: impl Into<String>) {
        // (not in the bytes: what we found out)
        self.out.push(Field { name, text: format!("[{}]", text.into()), value, at: (self.buf, 0, 0), children: vec![] });
    }
}

pub(crate) struct Dis<'a> {
    pub d: Dissection,
    pub notes: &'a Notes,
    pub depth: u8,
}

type Step = Option<()>;

fn nothing() -> &'static Notes {
    static N: std::sync::OnceLock<Notes> = std::sync::OnceLock::new();
    N.get_or_init(Notes::default)
}

impl<'a> Dis<'a> {
    /// A whole protocol: its fields are made by `f`, which also gives the heading.
    pub fn layer(&mut self, name: &'static str, c: &mut Cur, f: impl FnOnce(&mut Self, &mut Cur) -> Option<String>) -> bool {
        let (from, start) = (c.out.len(), c.pos);
        let mut r = f(self, c);
        let good = r.is_some();
        if !good {
            c.note("_ws.malformed", Value::None, "途中で切れているか、形式が正しくありません");
            self.d.expert.push((Level::Error, "形式", format!("{name}: 形式が正しくありません")));
            r = Some(format!("{} (不完全)", name.to_uppercase()));
        }
        let children = c.out.split_off(from);
        let end = c.pos.min(c.b.len()).max(start);
        self.d.layers.push(Field { name, text: r.unwrap(), value: Value::None, at: (c.buf, c.base + start, c.base + end), children });
        good
    }

    pub fn info(&mut self, proto: &'static str, info: impl Into<String>) {
        self.d.proto = proto;
        self.d.info = info.into();
    }

    pub fn ethernet(&mut self, c: &mut Cur) -> Step {
        let mut kind = 0;
        let good = self.layer("eth", c, |s, c| {
            let dst = c.mac("eth.dst", "宛先")?;
            let src = c.mac("eth.src", "送信元")?;
            s.d.eth = Some((src, dst));
            (s.d.src, s.d.dst) = (src.to_string(), if dst == MacAddr([255; 6]) { "Broadcast".into() } else { dst.to_string() });
            kind = c.peek(c.pos, 2)?;
            if kind < 1536 {
                c.num("eth.len", 2, "長さ")?;
            } else {
                c.num_as("eth.type", 2, |t| format!("種類: {} (0x{t:04x})", ethertype(t as u16)))?;
            }
            Some(format!("Ethernet II, {src} → {dst}"))
        });
        good.then_some(())?;
        self.after_ether(c, kind)
    }

    fn after_ether(&mut self, c: &mut Cur, kind: u64) -> Step {
        match kind {
            0x8100 | 0x88a8 => {
                let mut next = 0;
                let good = self.layer("vlan", c, |_, c| {
                    let v = c.peek(c.pos, 2)?;
                    c.num_as("vlan.tci", 2, |v| format!("優先度 {}, VLAN {}", v >> 13, v & 0xfff))?;
                    c.bits(v, &[("vlan.priority", 0xe000, "優先度"), ("vlan.dei", 0x1000, "DEI"), ("vlan.id", 0xfff, "VLAN ID")]);
                    next = c.num_as("vlan.etype", 2, |t| format!("種類: {} (0x{t:04x})", ethertype(t as u16)))?;
                    Some(format!("802.1Q VLAN, 優先度 {}, ID {}", v >> 13, v & 0xfff))
                });
                good.then_some(())?;
                self.after_ether(c, next)
            }
            0x0800 => self.ipv4(c),
            0x86dd => self.ipv6(c),
            0x0806 => self.arp(c),
            0x888e => apps::eapol(self, c),
            0x88cc => apps::lldp(self, c),
            0x8809 => apps::lacp(self, c),
            0x9000 => apps::looped(self, c),
            k if k < 1536 && c.rest().starts_with(&[0x42, 0x42, 3]) => apps::stp(self, c),
            _ => self.data(c, "データ"),
        }
    }

    pub fn data(&mut self, c: &mut Cur, label: &str) -> Step {
        let n = c.rest().len();
        if n > 0 {
            self.layer("data", c, |_, c| {
                c.bytes("data.data", n, label)?;
                Some(format!("{label} ({n} バイト)"))
            });
        }
        Some(())
    }

    pub fn arp(&mut self, c: &mut Cur) -> Step {
        self.layer("arp", c, |s, c| {
            c.num("arp.hw.type", 2, "ハードウェア")?;
            c.num_as("arp.proto.type", 2, |v| format!("プロトコル: 0x{v:04x}"))?;
            c.num("arp.hw.size", 1, "ハードウェアアドレス長")?;
            c.num("arp.proto.size", 1, "プロトコルアドレス長")?;
            let op = c.num_as("arp.opcode", 2, |v| format!("操作: {} ({v})", if v == 1 { "要求" } else { "応答" }))?;
            let m = c.mac("arp.src.hw_mac", "送信元 MAC")?;
            let a = c.ip("arp.src.proto_ipv4", "送信元 IP")?;
            c.mac("arp.dst.hw_mac", "対象の MAC")?;
            let b = c.ip("arp.dst.proto_ipv4", "対象の IP")?;
            let t = match op {
                1 if a == b => format!("Gratuitous ARP for {a}"),
                1 if a.is_unspecified() => format!("Who has {b}? (ARP Probe)"),
                1 => format!("Who has {b}? Tell {a}"),
                _ => format!("{a} is at {m}"),
            };
            s.info("ARP", t);
            Some(format!("ARP ({})", if op == 1 { "要求" } else { "応答" }))
        });
        Some(())
    }

    pub fn ipv4(&mut self, c: &mut Cur) -> Step {
        let (mut proto, mut end, mut fragment) = (0, 0, None);
        let good = self.layer("ip", c, |s, c| {
            let start = c.pos;
            let v = c.peek(c.pos, 1)?;
            c.num_as("ip.hdr_len", 1, |v| format!("バージョン {}, ヘッダ長 {} バイト", v >> 4, (v & 15) * 4))?;
            c.out.last_mut()?.value = Value::Num((v & 15) * 4);
            let d = c.num_as("ip.dsfield", 1, |v| format!("優先度: DSCP {}, ECN {}", v >> 2, v & 3))?;
            c.bits(d, &[("ip.dsfield.dscp", 0xfc, "DSCP"), ("ip.dsfield.ecn", 3, "ECN")]);
            let len = c.num("ip.len", 2, "全体の長さ")? as usize;
            let id = c.num_as("ip.id", 2, |v| format!("識別子: 0x{v:04x} ({v})"))?;
            let f = c.num_as("ip.flags", 2, |f| {
                let mut t = vec![];
                if f & 0x4000 != 0 {
                    t.push("DF (分割禁止)".to_string());
                }
                if f & 0x2000 != 0 {
                    t.push("MF (続きあり)".to_string());
                }
                format!("フラグ: {}, 分割位置 {}", if t.is_empty() { "なし".into() } else { t.join(" ") }, (f & 0x1fff) * 8)
            })?;
            c.bits(f, &[("ip.flags.df", 0x4000, "Don't fragment"), ("ip.flags.mf", 0x2000, "More fragments"), ("ip.frag_offset", 0x1fff, "分割位置 (8 バイト単位)")]);
            let ttl = c.num("ip.ttl", 1, "TTL")?;
            if ttl == 1 {
                s.d.expert.push((Level::Note, "経路", "TTL が残り 1 です".into()));
            }
            proto = c.num_as("ip.proto", 1, |p| format!("プロトコル: {} ({p})", ip_proto(p as u8)))?;
            let bad = crate::packet::checksum(c.b.get(start..start + (v as usize & 15) * 4)?, 0) != 0;
            c.num_as("ip.checksum", 2, |v| format!("チェックサム: 0x{v:04x} [{}]", if bad { "不正" } else { "正しい" }))?;
            if bad {
                s.d.expert.push((Level::Error, "チェックサム", "IP ヘッダのチェックサムが正しくありません".into()));
            }
            let a = c.ip("ip.src", "送信元")?;
            let b = c.ip("ip.dst", "宛先")?;
            s.d.ip = Some((a.into(), b.into()));
            (s.d.src, s.d.dst) = (a.to_string(), b.to_string());
            let header = (v as usize & 15) * 4;
            if header > 20 {
                c.bytes("ip.options", header - 20, "オプション")?;
            }
            end = (start + len).min(c.b.len());
            (f & 0x3fff != 0).then(|| fragment = Some((f & 0x1fff) * 8));
            s.info("IPv4", format!("{} ({proto})", ip_proto(proto as u8)));
            if let (Some(at), None) = (fragment, s.notes.datagram) {
                s.d.info = format!("Fragmented IP protocol (proto={}, off={at}, ID={id:04x})", ip_proto(proto as u8));
            }
            Some(format!("Internet Protocol Version 4, {a} → {b}"))
        });
        good.then_some(())?;
        let notes = self.notes;
        let b = c.b;
        if let (Some(_), 0) = (fragment, self.depth) {
            return match notes.datagram.and_then(|d| Some((d, notes.buffers.get(d)?))) {
                Some((d, whole)) => {
                    self.d.layers.last_mut()?.children.push(Field { name: "ip.reassembled", text: format!("[分割を組み立て直しました: {} バイト]", whole.data.len()), value: Value::None, at: (d + 1, 0, whole.data.len()), children: vec![] });
                    self.transport(proto as u8, &mut Cur::new(&whole.data, d + 1, 0))
                }
                None => self.data(c, "分割されたデータ"),
            };
        }
        let at = c.pos.min(end);
        let mut inner = Cur::new(b.get(at..end)?, c.buf, c.base + at);
        self.transport(proto as u8, &mut inner)
    }

    pub fn ipv6(&mut self, c: &mut Cur) -> Step {
        let mut next = 0;
        let good = self.layer("ipv6", c, |s, c| {
            let v = c.num_as("ipv6.flow", 4, |v| format!("優先度 {}, フロー 0x{:05x}", v >> 20 & 0xff, v & 0xfffff))?;
            c.bits(v, &[("ipv6.version", 0xf000_0000, "バージョン"), ("ipv6.tclass", 0x0ff0_0000, "トラフィッククラス")]);
            c.num("ipv6.plen", 2, "データの長さ")?;
            next = c.num_as("ipv6.nxt", 1, |p| format!("次のヘッダ: {} ({p})", ip_proto(p as u8)))?;
            c.num("ipv6.hlim", 1, "ホップリミット")?;
            let a = c.ip6("ipv6.src", "送信元")?;
            let b = c.ip6("ipv6.dst", "宛先")?;
            s.d.ip = Some((a.into(), b.into()));
            (s.d.src, s.d.dst) = (a.to_string(), b.to_string());
            while matches!(next, 0 | 43 | 60) {
                let (n, l) = (c.peek(c.pos, 1)?, c.peek(c.pos + 1, 1)? as usize * 8 + 8);
                c.bytes("ipv6.ext", l, "拡張ヘッダ")?;
                next = n;
            }
            s.info("IPv6", ip_proto(next as u8));
            Some(format!("Internet Protocol Version 6, {a} → {b}"))
        });
        good.then_some(())?;
        let mut inner = Cur::new(c.rest(), c.buf, c.base + c.pos);
        self.transport(next as u8, &mut inner)
    }

    fn transport(&mut self, proto: u8, c: &mut Cur) -> Step {
        match proto {
            1 => self.icmp(c),
            6 => self.tcp(c),
            17 => self.udp(c),
            58 => self.icmpv6(c),
            2 => apps::igmp(self, c),
            47 => self.gre(c),
            4 => self.inner_ip(c),
            50 => apps::esp(self, c),
            89 => apps::ospf(self, c),
            112 => apps::vrrp(self, c),
            _ => self.data(c, "データ"),
        }
    }

    pub fn inner_ip(&mut self, c: &mut Cur) -> Step {
        self.depth += 1;
        (self.depth < 6).then_some(())?;
        // nobody followed what is inside a tunnel
        let notes = std::mem::replace(&mut self.notes, nothing());
        let r = if c.rest().first()? >> 4 == 6 { self.ipv6(c) } else { self.ipv4(c) };
        self.notes = notes;
        self.depth -= 1;
        r
    }

    pub fn inner_ethernet(&mut self, c: &mut Cur) -> Step {
        self.depth += 1;
        (self.depth < 6).then_some(())?;
        // nobody followed what is inside a tunnel
        let notes = std::mem::replace(&mut self.notes, nothing());
        let r = self.ethernet(c);
        self.notes = notes;
        self.depth -= 1;
        r
    }

    fn gre(&mut self, c: &mut Cur) -> Step {
        let mut kind = 0;
        self.layer("gre", c, |s, c| {
            let f = c.num_as("gre.flags_and_version", 2, |v| format!("フラグ: 0x{v:04x}"))?;
            kind = c.num_as("gre.proto", 2, |v| format!("中身: {} (0x{v:04x})", ethertype(v as u16)))?;
            if f & 0x8000 != 0 {
                c.num_as("gre.checksum", 4, |v| format!("チェックサム: 0x{:04x}", v >> 16))?;
            }
            if f & 0x2000 != 0 {
                c.num("gre.key", 4, "キー")?;
            }
            if f & 0x1000 != 0 {
                c.num("gre.sequence_number", 4, "順序番号")?;
            }
            s.info("GRE", format!("Encapsulated {}", ethertype(kind as u16)));
            Some(format!("GRE ({})", ethertype(kind as u16)))
        }).then_some(())?;
        match kind {
            0x0800 | 0x86dd => self.inner_ip(&mut Cur::new(c.rest(), c.buf, c.base + c.pos)),
            _ => self.data(c, "データ"),
        }
    }

    fn icmp(&mut self, c: &mut Cur) -> Step {
        let mut quoted = false;
        self.layer("icmp", c, |s, c| {
            let (t, code) = (c.peek(c.pos, 1)?, c.peek(c.pos + 1, 1)?);
            let what = match (t, code) {
                (0, _) => "Echo (ping) reply",
                (8, _) => "Echo (ping) request",
                (3, 0) => "Destination unreachable (Network unreachable)",
                (3, 1) => "Destination unreachable (Host unreachable)",
                (3, 3) => "Destination unreachable (Port unreachable)",
                (3, 4) => "Destination unreachable (Fragmentation needed)",
                (3, 9 | 10 | 13) => "Destination unreachable (Administratively prohibited)",
                (3, _) => "Destination unreachable",
                (5, _) => "Redirect",
                (11, 0) => "Time-to-live exceeded in transit",
                (11, _) => "Time exceeded",
                _ => "ICMP",
            };
            c.num_as("icmp.type", 1, |v| format!("種類: {v} ({what})"))?;
            c.num("icmp.code", 1, "コード")?;
            let bad = crate::packet::checksum(&c.b[c.pos - 2..], 0) != 0;
            c.num_as("icmp.checksum", 2, |v| format!("チェックサム: 0x{v:04x} [{}]", if bad { "不正" } else { "正しい" }))?;
            let mut info = what.to_string();
            if matches!(t, 0 | 8) {
                let id = c.num_as("icmp.ident", 2, |v| format!("識別子: {v} (0x{v:04x})"))?;
                let seq = c.num("icmp.seq", 2, "順序番号")?;
                info = format!("{what} id=0x{id:04x}, seq={seq}");
                if let Some((no, us)) = s.notes.answers {
                    c.note("icmp.resp_to", Value::Num(no as u64), format!("要求のパケット: #{no}"));
                    c.note("icmp.resptime", Value::Real(us as f64 / 1e3), format!("応答時間: {:.3} ms", us as f64 / 1e3));
                    info += &format!(" (request in {no})");
                }
                let n = c.rest().len();
                c.bytes("data.data", n, "データ")?;
            } else {
                if (t, code) == (3, 4) {
                    c.field("", 2, Value::None, "未使用");
                    c.num("icmp.mtu", 2, "次のホップの MTU")?;
                } else if t == 5 {
                    c.ip("icmp.redir_gw", "使うべきゲートウェイ")?;
                } else {
                    c.field("", 4, Value::None, "未使用");
                }
                quoted = true;
                s.d.expert.push((Level::Note, "応答", what.into()));
            }
            s.info("ICMP", info);
            Some(format!("ICMP, {what}"))
        }).then_some(())?;
        if quoted && c.rest().len() >= 20 {
            self.quoted(c)?;
        }
        Some(())
    }

    /// The start of the packet an error is about: its fields, but not its summary.
    fn quoted(&mut self, c: &mut Cur) -> Step {
        let keep = (self.d.proto, self.d.info.clone(), self.d.src.clone(), self.d.dst.clone(), self.d.ip, self.d.ports, self.d.expert.len());
        let empty = Notes::default();
        let mut inner = Dis { d: Dissection::default(), notes: &empty, depth: self.depth + 1 };
        inner.inner_ip(&mut Cur::new(c.rest(), c.buf, c.base + c.pos));
        self.d.layers.extend(inner.d.layers.into_iter().take(2));
        (self.d.proto, self.d.info, self.d.src, self.d.dst, self.d.ip, self.d.ports) = (keep.0, keep.1, keep.2, keep.3, keep.4, keep.5);
        self.d.expert.truncate(keep.6);
        Some(())
    }

    fn icmpv6(&mut self, c: &mut Cur) -> Step {
        self.layer("icmpv6", c, |s, c| {
            let t = c.peek(c.pos, 1)?;
            let what = match t {
                1 => "Destination Unreachable",
                2 => "Packet Too Big",
                3 => "Time Exceeded",
                128 => "Echo (ping) request",
                129 => "Echo (ping) reply",
                130 => "Multicast Listener Query",
                131 | 143 => "Multicast Listener Report",
                133 => "Router Solicitation",
                134 => "Router Advertisement",
                135 => "Neighbor Solicitation",
                136 => "Neighbor Advertisement",
                _ => "ICMPv6",
            };
            c.num_as("icmpv6.type", 1, |v| format!("種類: {v} ({what})"))?;
            c.num("icmpv6.code", 1, "コード")?;
            c.num_as("icmpv6.checksum", 2, |v| format!("チェックサム: 0x{v:04x}"))?;
            let mut info = what.to_string();
            match t {
                128 | 129 => {
                    let id = c.num("icmpv6.echo.identifier", 2, "識別子")?;
                    let seq = c.num("icmpv6.echo.sequence_number", 2, "順序番号")?;
                    info += &format!(" id=0x{id:04x}, seq={seq}");
                    if let Some((no, us)) = s.notes.answers {
                        c.note("icmpv6.resptime", Value::Real(us as f64 / 1e3), format!("#{no} への応答、{:.3} ms", us as f64 / 1e3));
                    }
                }
                135 | 136 => {
                    c.num_as("icmpv6.nd.na.flag", 4, |v| format!("フラグ: 0x{:x}", v >> 29))?;
                    let a = c.ip6("icmpv6.nd.ns.target_address", "対象のアドレス")?;
                    info = if t == 135 { format!("{what} for {a}") } else { format!("{what} {a}") };
                }
                134 => {
                    c.num("icmpv6.nd.ra.cur_hop_limit", 1, "ホップリミット")?;
                    c.num_as("icmpv6.nd.ra.flag", 1, |v| format!("フラグ: M={} O={}", v >> 7, v >> 6 & 1))?;
                    c.num("icmpv6.nd.ra.router_lifetime", 2, "ルータの有効時間 (秒)")?;
                    c.num("icmpv6.nd.ra.reachable_time", 4, "到達可能時間 (ミリ秒)")?;
                    c.num("icmpv6.nd.ra.retrans_timer", 4, "再送間隔 (ミリ秒)")?;
                }
                2 => _ = c.num("icmpv6.mtu", 4, "MTU")?,
                _ => c.field("", 4.min(c.rest().len()), Value::None, "予約").children.clear(),
            }
            while matches!(t, 133..=136) && c.rest().len() >= 8 {
                let (k, n) = (c.peek(c.pos, 1)?, c.peek(c.pos + 1, 1)? as usize * 8);
                if n == 0 {
                    return None;
                }
                let at = c.pos;
                match k {
                    1 | 2 => {
                        c.field("icmpv6.opt.type", 2, Value::Num(k), format!("種類: {k}"));
                        c.mac("icmpv6.opt.linkaddr", "リンク層アドレス")?;
                    }
                    3 => {
                        c.field("icmpv6.opt.type", 2, Value::Num(k), "種類: 3 (プレフィックス)");
                        c.num("icmpv6.opt.prefix.length", 1, "プレフィックス長")?;
                        c.field("", 13, Value::None, "フラグと有効時間");
                        c.ip6("icmpv6.opt.prefix", "プレフィックス")?;
                    }
                    _ => _ = c.bytes("icmpv6.opt", n, "オプション")?,
                }
                c.pos = at + n;
            }
            let n = c.rest().len();
            if n > 0 {
                c.bytes("data.data", n, "データ")?;
            }
            s.info("ICMPv6", info);
            Some(format!("ICMPv6, {what}"))
        });
        Some(())
    }

    fn udp(&mut self, c: &mut Cur) -> Step {
        let (mut a, mut b) = (0, 0);
        self.layer("udp", c, |s, c| {
            a = c.num("udp.srcport", 2, "送信元ポート")? as u16;
            b = c.num("udp.dstport", 2, "宛先ポート")? as u16;
            let n = c.num("udp.length", 2, "長さ")?;
            c.num_as("udp.checksum", 2, |v| format!("チェックサム: 0x{v:04x}"))?;
            if let Some(i) = s.notes.stream {
                c.note("udp.stream", Value::Num(i.into()), format!("ストリーム番号: {i}"));
            }
            s.d.ports = Some((false, a, b));
            s.info("UDP", format!("{a} → {b} Len={}", n.saturating_sub(8)));
            Some(format!("User Datagram Protocol, ポート {a} → {b}"))
        }).then_some(())?;
        let mut inner = Cur::new(c.rest(), c.buf, c.base + c.pos);
        if inner.b.is_empty() {
            return Some(());
        }
        apps::udp(self, &mut inner, a, b)
    }

    fn tcp(&mut self, c: &mut Cur) -> Step {
        let notes = self.notes;
        let (mut a, mut b) = (0, 0);
        self.layer("tcp", c, |s, c| {
            let start = c.pos;
            a = c.num("tcp.srcport", 2, "送信元ポート")? as u16;
            b = c.num("tcp.dstport", 2, "宛先ポート")? as u16;
            s.d.ports = Some((true, a, b));
            if let Some(i) = notes.stream {
                c.note("tcp.stream", Value::Num(i.into()), format!("ストリーム番号: {i}"));
            }
            let (raw, raw_ack) = (c.peek(c.pos, 4)? as u32, c.peek(c.pos + 4, 4)? as u32);
            let base = notes.base.unwrap_or((0, 0));
            let seq = raw.wrapping_sub(base.0);
            let flags = c.peek(start + 12, 2)?;
            let ack = if flags & 0x10 != 0 { raw_ack.wrapping_sub(base.1) } else { 0 };
            let header = (flags >> 12) as usize * 4;
            let len = (c.b.len() - start).checked_sub(header)?;
            c.field("tcp.seq", 4, Value::Num(seq.into()), format!("順序番号: {seq} (相対)"));
            c.out.last_mut()?.children.push(Field { name: "tcp.seq_raw", text: format!("実際の値: {raw}"), value: Value::Num(raw.into()), at: (c.buf, c.base + c.pos - 4, c.base + c.pos), children: vec![] });
            c.field("tcp.ack", 4, Value::Num(ack.into()), format!("確認応答番号: {ack} (相対)"));
            c.out.last_mut()?.children.push(Field { name: "tcp.ack_raw", text: format!("実際の値: {raw_ack}"), value: Value::Num(raw_ack.into()), at: (c.buf, c.base + c.pos - 4, c.base + c.pos), children: vec![] });
            let names: Vec<&str> = [(0x80, "CWR"), (0x40, "ECE"), (0x20, "URG"), (1, "FIN"), (2, "SYN"), (4, "RST"), (8, "PSH"), (0x10, "ACK")].iter().filter(|x| flags & x.0 != 0).map(|x| x.1).collect();
            let names = names.join(", ");
            c.field("tcp.flags", 2, Value::Num(flags & 0xfff), format!("ヘッダ長 {header} バイト, フラグ: 0x{:03x} ({names})", flags & 0xfff));
            c.bits(flags, &[("tcp.hdr_len", 0xf000, "ヘッダ長 (4 バイト単位)"), ("tcp.flags.cwr", 0x80, "CWR"), ("tcp.flags.ece", 0x40, "ECE"), ("tcp.flags.urg", 0x20, "URG"), ("tcp.flags.ack", 0x10, "ACK"), ("tcp.flags.push", 8, "PSH"), ("tcp.flags.reset", 4, "RST"), ("tcp.flags.syn", 2, "SYN"), ("tcp.flags.fin", 1, "FIN")]);
            let win = c.num("tcp.window_size_value", 2, "ウィンドウ")?;
            let real = if flags & 2 != 0 { win } else { win << notes.scale };
            c.note("tcp.window_size", Value::Num(real), format!("計算したウィンドウ: {real}"));
            c.num_as("tcp.checksum", 2, |v| format!("チェックサム: 0x{v:04x}"))?;
            c.num("tcp.urgent_pointer", 2, "緊急ポインタ")?;
            let mut more = String::new();
            let (from, at) = (c.out.len(), c.pos);
            while c.pos < start + header {
                let k = c.peek(c.pos, 1)?;
                if k < 2 {
                    c.field("", 1, Value::None, if k == 0 { "終わり" } else { "NOP" });
                    continue;
                }
                let n = c.peek(c.pos + 1, 1)? as usize;
                if n < 2 {
                    return None;
                }
                match (k, n) {
                    (2, 4) => {
                        let v = c.peek(c.pos + 2, 2)?;
                        c.field("tcp.options.mss_val", 4, Value::Num(v), format!("MSS: {v}"));
                        more += &format!(" MSS={v}");
                    }
                    (3, 3) => {
                        let v = c.peek(c.pos + 2, 1)?;
                        c.field("tcp.options.wscale.shift", 3, Value::Num(v), format!("ウィンドウ拡大: {v} (×{})", 1u64 << v.min(14)));
                        more += &format!(" WS={}", 1u64 << v.min(14));
                    }
                    (4, 2) => {
                        c.field("tcp.options.sack_perm", 2, Value::None, "SACK を使える");
                        more += " SACK_PERM";
                    }
                    _ => _ = c.bytes("tcp.options", n, "オプション")?,
                }
            }
            if c.out.len() > from {
                c.group(from, at, "", "オプション");
            }
            c.note("tcp.len", Value::Num(len as u64), format!("データの長さ: {len}"));
            let from = c.out.len();
            if let Some((us, no)) = notes.acks {
                c.note("tcp.analysis.acks_frame", Value::Num(no as u64), format!("#{no} への確認応答"));
                c.note("tcp.analysis.ack_rtt", Value::Real(us as f64 / 1e6), format!("往復時間 (RTT): {:.6} 秒", us as f64 / 1e6));
            }
            if notes.in_flight > 0 {
                c.note("tcp.analysis.bytes_in_flight", Value::Num(notes.in_flight.into()), format!("確認待ちのデータ: {} バイト", notes.in_flight));
            }
            let mut mark = String::new();
            for (level, name, text) in &notes.tcp {
                c.note(name, Value::None, text.clone());
                s.d.expert.push((*level, "TCP", text.clone()));
                if mark.is_empty() && *level != Level::Chat {
                    mark = format!("[{}] ", tcp_mark(name));
                }
            }
            if c.out.len() > from {
                c.group(from, c.pos, "tcp.analysis.flags", "[前後のパケットから分かったこと]");
                if notes.tcp.is_empty() {
                    c.out.last_mut()?.name = "";
                }
            }
            for (bit, level, t) in [(2, Level::Chat, "接続の開始 (SYN)"), (1, Level::Chat, "接続の終了 (FIN)"), (4, Level::Warn, "接続の中断 (RST)")] {
                if flags & bit != 0 {
                    s.d.expert.push((level, "TCP", t.into()));
                }
            }
            let ack_text = if flags & 0x10 != 0 { format!(" Ack={ack}") } else { String::new() };
            s.info("TCP", format!("{mark}{a} → {b} [{names}] Seq={seq}{ack_text} Win={real} Len={len}{more}"));
            Some(format!("Transmission Control Protocol, ポート {a} → {b}, Seq {seq}, Len {len}"))
        }).then_some(())?;
        let (data, at) = (c.rest(), c.base + c.pos);
        if data.is_empty() {
            return Some(());
        }
        if notes.stream.is_none() {
            // (inside a tunnel: nobody followed this connection)
            return apps::tcp_data(self, &mut Cur::new(data, c.buf, at), a, b);
        }
        let mark = self.d.info.split_once("] ").filter(|_| self.d.info.starts_with('[')).map(|x| format!("{}] ", x.0));
        let plain = std::mem::take(&mut self.d.info);
        let mut infos: Vec<String> = vec![];
        let mut proto = "";
        for m in &notes.messages {
            let (bytes, buf, base) = match m.place {
                Place::Segment(x, y) => (data.get(x..y)?, c.buf, at + x),
                Place::Buffer(i) => (&notes.buffers.get(i)?.data[..], i + 1, 0),
            };
            if m.proto == "tls.inner" {
                // (say what was in it, not that there was something)
                infos.pop();
            }
            self.d.info.clear();
            apps::message(self, m.proto, &mut Cur::new(bytes, buf, base), m.kind);
            if proto.is_empty() || self.d.proto != "TLS" {
                proto = self.d.proto;
            }
            if !self.d.info.is_empty() && infos.last() != Some(&self.d.info) {
                infos.push(std::mem::take(&mut self.d.info));
            }
        }
        // several messages in one segment
        let more = infos.len().saturating_sub(4);
        infos.truncate(4);
        self.d.info = infos.join(", ");
        if !proto.is_empty() {
            self.d.proto = proto;
        }
        if more > 0 {
            self.d.info += &format!(" … ほか {more}");
        }
        if self.d.info.is_empty() {
            self.d.info = plain;
        }
        if let (Some(m), false) = (mark, self.d.info.starts_with('[')) {
            self.d.info = m + &self.d.info;
        }
        if notes.partial {
            if notes.messages.is_empty() {
                self.d.info += " [続きのあるメッセージの一部]";
            }
            self.d.layers.push(Field { name: "tcp.segment", text: format!("メッセージの一部 ({} バイトのうち続きを待つ分)", data.len()), value: Value::None, at: (c.buf, at, at + data.len()), children: vec![] });
        }
        Some(())
    }
}

fn tcp_mark(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or("") {
        "retransmission" => "TCP Retransmission",
        "fast_retransmission" => "TCP Fast Retransmission",
        "spurious_retransmission" => "TCP Spurious Retransmission",
        "out_of_order" => "TCP Out-Of-Order",
        "duplicate_ack" => "TCP Dup ACK",
        "lost_segment" => "TCP Previous segment not captured",
        "zero_window" => "TCP ZeroWindow",
        "window_update" => "TCP Window Update",
        "window_full" => "TCP Window Full",
        "keep_alive" => "TCP Keep-Alive",
        "zero_window_probe" => "TCP ZeroWindowProbe",
        _ => "TCP",
    }
}

pub(crate) fn ethertype(t: u16) -> &'static str {
    match t {
        0x0800 => "IPv4",
        0x0806 => "ARP",
        0x86dd => "IPv6",
        0x8100 => "802.1Q VLAN",
        0x88a8 => "802.1ad",
        0x888e => "802.1X (EAPOL)",
        0x88cc => "LLDP",
        0x8809 => "LACP",
        0x0842 => "Wake-on-LAN",
        0x6558 => "Ethernet",
        0x9000 => "ループ検知",
        0x88b6 => "実験用 (AP どうしの連絡)",
        _ => "不明",
    }
}

pub(crate) fn ip_proto(p: u8) -> &'static str {
    match p {
        1 => "ICMP",
        2 => "IGMP",
        4 => "IPIP",
        6 => "TCP",
        17 => "UDP",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        89 => "OSPF",
        112 => "VRRP",
        0 => "ホップバイホップ",
        43 => "ルーティング",
        44 => "フラグメント",
        59 => "なし",
        _ => "不明",
    }
}

/// `wireless`: the bytes start with a radiotap header.
pub fn dissect(data: &[u8], wireless: bool, notes: &Notes) -> Dissection {
    let mut s = Dis { d: Dissection::default(), notes, depth: 0 };
    let mut c = Cur::new(data, 0, 0);
    if wireless {
        apps::wireless(&mut s, &mut c);
    } else {
        s.ethernet(&mut c);
    }
    if s.d.proto.is_empty() {
        s.d.proto = "Ethernet";
        s.d.info = format!("{} バイト", data.len());
    }
    s.d
}
