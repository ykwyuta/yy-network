//! Display filters in the language of Wireshark.

use super::dissect::{Dissection, Field, Level, Value};
use super::Packet;
use crate::addr::MacAddr;
use regex_lite::Regex;
use std::net::IpAddr;

/// Names that stand for several fields.
const ALIASES: &[(&str, &[&str])] = &[
    ("ip.addr", &["ip.src", "ip.dst"]),
    ("ip.host", &["ip.src", "ip.dst"]),
    ("ipv6.addr", &["ipv6.src", "ipv6.dst"]),
    ("eth.addr", &["eth.src", "eth.dst"]),
    ("wlan.addr", &["wlan.ra", "wlan.ta", "wlan.bssid"]),
    ("wlan.sa", &["wlan.ta"]),
    ("wlan.da", &["wlan.ra"]),
    ("tcp.port", &["tcp.srcport", "tcp.dstport"]),
    ("udp.port", &["udp.srcport", "udp.dstport"]),
    ("http.request", &["http.request.method"]),
    ("http.response", &["http.response.code"]),
    ("tls.handshake.extension_server_name", &["tls.handshake.extensions_server_name"]),
    ("tcp.analysis.retransmission", &["tcp.analysis.retransmission", "tcp.analysis.fast_retransmission", "tcp.analysis.spurious_retransmission"]),
    ("ssl", &["tls"]),
    ("bootp", &["dhcp"]),
    ("smb", &["smb2"]),
    ("mldv2", &["icmpv6"]),
    ("eapol.key", &["wlan_rsna_eapol.keydes.key_info"]),
];

/// Fields of the frame itself, and what belongs to the simulation.
const FRAME: &[&str] = &["frame", "frame.number", "frame.len", "frame.time_relative", "frame.time_delta", "frame.protocols", "frame.interface_name", "_ws.col.info", "_ws.col.protocol", "_ws.expert", "_ws.expert.severity", "_ws.expert.message", "sim.device", "sim.cable"];

include!("fields.rs");

/// Every name a filter can use.
pub fn fields() -> Vec<&'static str> {
    let mut v: Vec<&str> = FIELDS.iter().chain(FRAME).copied().chain(ALIASES.iter().map(|a| a.0)).collect();
    v.sort_unstable();
    v.dedup();
    v
}

fn known(name: &str) -> Option<&'static str> {
    FIELDS.iter().chain(FRAME).copied().chain(ALIASES.iter().map(|a| a.0)).find(|n| *n == name)
}

#[derive(Clone, Debug)]
pub struct Filter(Expr);

#[derive(Clone, Debug)]
enum Expr {
    All,
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Has(Operand),
    Test(Operand, Op, Vec<(Literal, Option<Literal>)>),
    Match(Operand, Regex),
}

#[derive(Clone, Debug)]
struct Operand {
    name: &'static str,
    func: Option<Func>,
    /// Bytes from and how many.
    slice: Option<(usize, usize)>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Func {
    Lower,
    Upper,
    Len,
    Count,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    Eq,
    /// None of them is equal.
    Ne,
    /// One of them is different.
    AnyNe,
    Gt,
    Lt,
    Ge,
    Le,
    Contains,
    In,
}

#[derive(Clone, Debug, PartialEq)]
enum Literal {
    Num(f64),
    Text(String),
    Net(IpAddr, u8),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Word(String),
    Quoted(String),
    Sign(&'static str),
}

fn tokens(s: &str) -> Result<Vec<Token>, String> {
    let mut v = vec![];
    let mut rest = s;
    'next: while let Some(c) = rest.chars().next() {
        if c.is_whitespace() {
            rest = &rest[c.len_utf8()..];
            continue;
        }
        if c == '"' {
            let mut t = String::new();
            let mut it = rest.char_indices().skip(1);
            while let Some((i, c)) = it.next() {
                match c {
                    '"' => {
                        v.push(Token::Quoted(t));
                        rest = &rest[i + 1..];
                        continue 'next;
                    }
                    // (a pattern keeps its own escapes)
                    '\\' => match it.next().map(|x| x.1) {
                        Some('"') => t.push('"'),
                        Some('\\') => t.push_str("\\\\"),
                        Some(c) => t.extend(['\\', c]),
                        None => break,
                    },
                    c => t.push(c),
                }
            }
            return Err("文字列の終わりの \" がありません".into());
        }
        for sign in ["==", "!=", "~=", ">=", "<=", "&&", "||", "(", ")", "{", "}", "[", "]", ">", "<", "!", "~", ",", "="] {
            if let Some(r) = rest.strip_prefix(sign) {
                v.push(Token::Sign(sign));
                rest = r;
                continue 'next;
            }
        }
        let n = rest.find(|c: char| c.is_whitespace() || "=!<>&|(){}[]~,\"".contains(c)).unwrap_or(rest.len());
        if n == 0 {
            return Err(format!("「{c}」は使えません"));
        }
        v.push(Token::Word(rest[..n].into()));
        rest = &rest[n..];
    }
    Ok(v)
}

struct Parser {
    t: Vec<Token>,
    at: usize,
    depth: u32,
}

impl Parser {
    fn sign(&mut self, s: &[&str]) -> bool {
        let yes = match self.t.get(self.at) {
            Some(Token::Sign(x)) => s.contains(x),
            Some(Token::Word(w)) => s.contains(&w.as_str()),
            _ => false,
        };
        self.at += usize::from(yes);
        yes
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut a = self.and()?;
        while self.sign(&["||", "or"]) {
            a = Expr::Or(a.into(), self.and()?.into());
        }
        Ok(a)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut a = self.one()?;
        while self.sign(&["&&", "and"]) {
            a = Expr::And(a.into(), self.one()?.into());
        }
        Ok(a)
    }

    fn one(&mut self) -> Result<Expr, String> {
        self.depth += 1;
        if self.depth > 200 {
            return Err("かっこが深すぎます".into());
        }
        let r = self.inner();
        self.depth -= 1;
        r
    }

    fn inner(&mut self) -> Result<Expr, String> {
        if self.sign(&["!", "not"]) {
            return Ok(Expr::Not(self.one()?.into()));
        }
        if self.sign(&["("]) {
            let e = self.or()?;
            return if self.sign(&[")"]) { Ok(e) } else { Err("「)」が足りません".into()) };
        }
        let a = self.operand()?;
        let op = match self.t.get(self.at) {
            Some(Token::Sign(s)) => match *s {
                "==" => Op::Eq,
                "!=" => Op::Ne,
                "~=" => Op::AnyNe,
                ">" => Op::Gt,
                "<" => Op::Lt,
                ">=" => Op::Ge,
                "<=" => Op::Le,
                "=" => return Err("比べるときは「==」と 2 つ書きます".into()),
                "~" => return self.regex(a),
                _ => return Ok(Expr::Has(a)),
            },
            Some(Token::Word(w)) => match w.as_str() {
                "eq" => Op::Eq,
                "ne" => Op::Ne,
                "gt" => Op::Gt,
                "lt" => Op::Lt,
                "ge" => Op::Ge,
                "le" => Op::Le,
                "contains" => Op::Contains,
                "in" => Op::In,
                "matches" => return self.regex(a),
                _ => return Ok(Expr::Has(a)),
            },
            _ => return Ok(Expr::Has(a)),
        };
        self.at += 1;
        let mut list = vec![];
        if op == Op::In {
            if !self.sign(&["{"]) {
                return Err("in のあとは { 80, 443, 8000..8100 } のように書きます".into());
            }
            while !self.sign(&["}"]) {
                let t = self.literal(&a)?;
                list.push(t);
                self.sign(&[","]);
            }
        } else {
            list.push(self.literal(&a)?);
        }
        Ok(Expr::Test(a, op, list))
    }

    fn regex(&mut self, a: Operand) -> Result<Expr, String> {
        self.at += 1;
        let Some(Token::Quoted(s) | Token::Word(s)) = self.t.get(self.at) else { return Err("matches のあとに \"…\" で式を書いてください".into()) };
        self.at += 1;
        Regex::new(&format!("(?i){s}")).map(|r| Expr::Match(a, r)).map_err(|_| format!("正規表現「{s}」が正しくありません"))
    }

    fn operand(&mut self) -> Result<Operand, String> {
        let Some(t) = self.t.get(self.at).cloned() else { return Err("続きがありません".into()) };
        self.at += 1;
        let Token::Word(w) = t else { return Err(match t {
            Token::Quoted(s) => format!("「\"{s}\"」の前に項目の名前が必要です"),
            Token::Sign(s) => format!("「{s}」の前に項目の名前が必要です"),
            Token::Word(_) => unreachable!(),
        }) };
        let func = match w.as_str() {
            "lower" => Some(Func::Lower),
            "upper" => Some(Func::Upper),
            "len" => Some(Func::Len),
            "count" => Some(Func::Count),
            _ => None,
        };
        if let Some(f) = func.filter(|_| self.sign(&["("])) {
            let mut a = self.operand()?;
            if !self.sign(&[")"]) {
                return Err("「)」が足りません".into());
            }
            a.func = Some(f);
            return Ok(a);
        }
        let name = known(&w).ok_or_else(|| match closest(&w) {
            Some(n) => format!("「{w}」という項目はありません。「{n}」ではありませんか?"),
            None => format!("「{w}」という項目はありません"),
        })?;
        let mut slice = None;
        if self.sign(&["["]) {
            // [from:count], [from-to], [from]
            let Some(Token::Word(s)) = self.t.get(self.at).cloned() else { return Err("[0:3] のように範囲を書いてください".into()) };
            self.at += 1;
            let n = |s: &str| s.parse::<usize>().map_err(|_| "[0:3] のように範囲を書いてください".to_string());
            slice = Some(if let Some((a, b)) = s.split_once(':') {
                (if a.is_empty() { 0 } else { n(a)? }, if b.is_empty() { usize::MAX } else { n(b)? })
            } else if let Some((a, b)) = s.split_once('-') {
                (n(a)?, (n(b)? + 1).saturating_sub(n(a)?))
            } else {
                (n(&s)?, 1)
            });
            if !self.sign(&["]"]) {
                return Err("「]」が足りません".into());
            }
        }
        Ok(Operand { name, func: None, slice })
    }

    fn literal(&mut self, a: &Operand) -> Result<(Literal, Option<Literal>), String> {
        let t = self.t.get(self.at).cloned();
        self.at += 1;
        match t {
            Some(Token::Quoted(s)) => Ok((Literal::Text(s.replace("\\\\", "\\")), None)),
            Some(Token::Word(w)) => {
                if let Some((a, b)) = w.split_once("..").filter(|x| !x.0.is_empty() && !x.1.is_empty()) {
                    return Ok((literal(a), Some(literal(b))));
                }
                if a.slice.is_some() {
                    if let Some(b) = bytes(&w) {
                        return Ok((Literal::Bytes(b), None));
                    }
                }
                Ok((literal(&w), None))
            }
            _ => Err(format!("{} と比べる値がありません", a.name)),
        }
    }
}

fn bytes(s: &str) -> Option<Vec<u8>> {
    s.split([':', '-']).map(|x| (x.len() == 2).then(|| u8::from_str_radix(x, 16).ok())?).collect()
}

fn literal(w: &str) -> Literal {
    if let Some(n) = w.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()) {
        return Literal::Num(n as f64);
    }
    if let Ok(n) = w.parse::<f64>() {
        return Literal::Num(n);
    }
    if let Some(b) = bytes(w).filter(|b| b.len() > 1) {
        return Literal::Bytes(b);
    }
    let (a, n) = w.split_once('/').map_or((w, None), |(a, n)| (a, n.parse().ok()));
    if let Ok(a) = a.parse::<IpAddr>() {
        return Literal::Net(a, n.unwrap_or(128));
    }
    match w.to_lowercase().as_str() {
        "true" => Literal::Num(1.0),
        "false" => Literal::Num(0.0),
        _ => Literal::Text(w.into()),
    }
}

/// The known name that looks most like this one.
fn closest(w: &str) -> Option<&'static str> {
    let distance = |a: &str, b: &str| {
        let b: Vec<char> = b.chars().collect();
        let mut row: Vec<usize> = (0..=b.len()).collect();
        for (i, x) in a.chars().enumerate() {
            let mut last = i;
            row[0] = i + 1;
            for (j, y) in b.iter().enumerate() {
                let n = (last + usize::from(x != *y)).min(row[j] + 1).min(row[j + 1] + 1);
                last = row[j + 1];
                row[j + 1] = n;
            }
        }
        row[b.len()]
    };
    let w = w.to_lowercase();
    fields().into_iter().map(|n| (distance(&w, n), n)).min().filter(|x| x.0 <= 1 + w.len() / 4).map(|x| x.1)
}

/// What somebody who typed this probably wanted.
pub fn suggest(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() || Filter::parse(t).is_ok() {
        return None;
    }
    let (a, n) = t.split_once('/').unwrap_or((t, ""));
    if n.parse::<u8>().is_ok() || n.is_empty() {
        match a.parse() {
            Ok(IpAddr::V4(_)) => return Some(format!("ip.addr == {t}")),
            Ok(IpAddr::V6(_)) => return Some(format!("ipv6.addr == {t}")),
            _ => {}
        }
    }
    if let Ok(p) = t.parse::<u16>() {
        return Some(format!("tcp.port == {p} or udp.port == {p}"));
    }
    if t.parse::<MacAddr>().is_ok() {
        return Some(format!("eth.addr == {t}"));
    }
    let lower = t.to_lowercase();
    if Filter::parse(&lower).is_ok() {
        return Some(lower);
    }
    (!t.contains(['=', '"', '<', '>', '(', '&', '|'])).then(|| format!("_ws.col.info contains \"{t}\""))
}

/// A filter for packets where this field is the same.
pub fn equals(f: &Field) -> Option<String> {
    let name = known(f.name)?;
    Some(match &f.value {
        Value::Num(n) => format!("{name} == {n}"),
        Value::Real(n) => format!("{name} == {n}"),
        Value::Ip(a) => format!("{name} == {a}"),
        Value::Mac(m) => format!("{name} == {m}"),
        Value::Text(t) if !t.contains(['\n', '\r', '\0']) && t.len() < 200 => format!("{name} == \"{}\"", t.replace('\\', "\\\\").replace('"', "\\\"")),
        Value::Bytes(b) if (2..=32).contains(&b.len()) => format!("{name} == {}", b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")),
        _ => name.into(),
    })
}

/// What a filter looks at.
pub(crate) struct View<'a> {
    pub p: &'a Packet,
    pub d: &'a Dissection,
    /// Since the packet before, and since the start of the capture.
    pub delta: u64,
    pub since: u64,
    pub devices: [String; 2],
    pub cable: String,
}

enum Found<'a> {
    Field(&'a Field),
    Value(Value),
}

impl View<'_> {
    fn bytes(&self, f: &Field) -> &[u8] {
        let b = match f.at.0 {
            0 => &self.p.data,
            n => match self.p.notes.buffers.get(n - 1) {
                Some(b) => &b.data,
                None => return &[],
            },
        };
        // (a protocol reaches to the end: with what it carries)
        let layer = f.value == Value::None && !f.name.contains('.');
        b.get(f.at.1..if layer { b.len() } else { f.at.2 }).unwrap_or(&[])
    }

    fn find<'b>(&'b self, all: &[&'b Field], name: &str) -> Vec<Found<'b>> {
        let text = |s: &str| vec![Found::Value(Value::Text(s.into()))];
        let num = |n: usize| vec![Found::Value(Value::Num(n as u64))];
        match name {
            "frame" => return vec![Found::Value(Value::Bytes(self.p.data.clone()))],
            "frame.number" => return num(self.p.no),
            "frame.len" => return num(self.p.data.len()),
            "frame.time_relative" => return vec![Found::Value(Value::Real(self.since as f64 / 1e6))],
            "frame.time_delta" => return vec![Found::Value(Value::Real(self.delta as f64 / 1e6))],
            "frame.protocols" => return text(&self.d.layers.iter().map(|l| l.name).collect::<Vec<_>>().join(":")),
            "frame.interface_name" | "sim.cable" => return text(&self.cable),
            "_ws.col.info" => return text(&self.d.info),
            "_ws.col.protocol" => return text(self.d.proto),
            "_ws.expert" | "_ws.expert.message" => return self.d.expert.iter().filter(|e| name.len() > 10 || e.0 > Level::Chat).map(|e| Found::Value(Value::Text(e.2.clone()))).collect(),
            "_ws.expert.severity" => return self.d.expert.iter().map(|e| Found::Value(Value::Num(e.0 as u64))).collect(),
            "sim.device" => return self.devices.iter().map(|d| Found::Value(Value::Text(d.clone()))).collect(),
            _ => {}
        }
        let list = ALIASES.iter().find(|a| a.0 == name).map(|a| a.1);
        all.iter().filter(|f| !f.name.is_empty() && list.map_or(f.name == name, |l| l.contains(&f.name))).map(|f| Found::Field(f)).collect()
    }
}

impl Filter {
    /// An empty filter lets everything pass.
    pub fn parse(text: &str) -> Result<Filter, String> {
        let t = tokens(text)?;
        if t.is_empty() {
            return Ok(Filter(Expr::All));
        }
        let mut p = Parser { t, at: 0, depth: 0 };
        let e = p.or()?;
        match p.t.get(p.at) {
            None => Ok(Filter(e)),
            Some(Token::Sign(s)) => Err(format!("「{s}」の位置がおかしいようです")),
            Some(Token::Word(s) | Token::Quoted(s)) => Err(format!("「{s}」の前に and や or が必要です")),
        }
    }

    pub fn is_all(&self) -> bool {
        matches!(self.0, Expr::All)
    }

    pub(crate) fn test(&self, v: &View) -> bool {
        let mut all = vec![];
        v.d.layers.iter().for_each(|l| l.all(&mut all));
        eval(&self.0, v, &all)
    }
}

fn eval(e: &Expr, v: &View, all: &[&Field]) -> bool {
    match e {
        Expr::All => true,
        Expr::Or(a, b) => eval(a, v, all) || eval(b, v, all),
        Expr::And(a, b) => eval(a, v, all) && eval(b, v, all),
        Expr::Not(a) => !eval(a, v, all),
        Expr::Has(a) => {
            let f = v.find(all, a.name);
            // (a yes/no field alone asks for yes)
            let flag = a.name.contains(".flags.") || a.name.contains(".fc.");
            f.iter().any(|f| !flag || !matches!(f, Found::Field(Field { value: Value::Num(0), .. })))
        }
        Expr::Match(a, r) => values(a, v, all).iter().any(|x| r.is_match(&text(x))),
        Expr::Test(a, op, list) => {
            let x = values(a, v, all);
            let (l, to) = match list.first() {
                Some(l) => l,
                None => return false,
            };
            match op {
                Op::Eq => x.iter().any(|x| equal(x, l, to.as_ref())),
                Op::Ne => !x.is_empty() && !x.iter().any(|x| equal(x, l, to.as_ref())),
                Op::AnyNe => x.iter().any(|x| !equal(x, l, to.as_ref())),
                Op::In => x.iter().any(|x| list.iter().any(|(a, b)| equal(x, a, b.as_ref()))),
                Op::Contains => x.iter().any(|x| contains(x, l)),
                Op::Gt => x.iter().any(|x| order(x, l).is_some_and(|o| o.is_gt())),
                Op::Lt => x.iter().any(|x| order(x, l).is_some_and(|o| o.is_lt())),
                Op::Ge => x.iter().any(|x| order(x, l).is_some_and(|o| o.is_ge())),
                Op::Le => x.iter().any(|x| order(x, l).is_some_and(|o| o.is_le())),
            }
        }
    }
}

fn values(a: &Operand, v: &View, all: &[&Field]) -> Vec<Value> {
    let found = v.find(all, a.name);
    if a.func == Some(Func::Count) {
        return vec![Value::Num(found.len() as u64)];
    }
    found.into_iter().map(|f| {
        let mut x = match &f {
            Found::Field(f) if a.slice.is_some() || f.value == Value::None => Value::Bytes(v.bytes(f).to_vec()),
            Found::Field(f) => f.value.clone(),
            Found::Value(v) => v.clone(),
        };
        if let Some((at, n)) = a.slice {
            let b = match x {
                Value::Bytes(b) => b,
                Value::Text(t) => t.into_bytes(),
                x => return x,
            };
            x = Value::Bytes(b.into_iter().skip(at).take(n).collect());
        }
        match a.func {
            Some(Func::Lower) => Value::Text(text(&x).to_lowercase()),
            Some(Func::Upper) => Value::Text(text(&x).to_uppercase()),
            Some(Func::Len) => Value::Num(match &x {
                Value::Bytes(b) => b.len(),
                x => text(x).len(),
            } as u64),
            _ => x,
        }
    }).collect()
}

fn text(v: &Value) -> String {
    match v {
        Value::None => String::new(),
        Value::Num(n) => n.to_string(),
        Value::Real(n) => n.to_string(),
        Value::Text(t) => t.clone(),
        Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        Value::Ip(a) => a.to_string(),
        Value::Mac(m) => m.to_string(),
    }
}

fn within(a: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (a, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let m = u32::MAX.checked_shl(32 - u32::from(bits.min(32))).unwrap_or(0);
            u32::from(a) & m == u32::from(n) & m
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let m = u128::MAX.checked_shl(128 - u32::from(bits.min(128))).unwrap_or(0);
            u128::from(a) & m == u128::from(n) & m
        }
        _ => false,
    }
}

fn equal(v: &Value, l: &Literal, to: Option<&Literal>) -> bool {
    if let Some(to) = to {
        return order(v, l).is_some_and(|o| o.is_ge()) && order(v, to).is_some_and(|o| o.is_le());
    }
    match (v, l) {
        (Value::Ip(a), Literal::Net(n, bits)) => within(*a, *n, *bits),
        (Value::Mac(m), Literal::Bytes(b)) => m.0[..] == b[..],
        (Value::Bytes(x), Literal::Bytes(b)) => x == b,
        (Value::Bytes(x), Literal::Num(n)) => x.len() == 1 && f64::from(x[0]) == *n,
        (Value::Text(t), Literal::Net(..)) => match (t.parse(), l) {
            (Ok(a), Literal::Net(n, b)) => within(a, *n, *b),
            _ => false,
        },
        (Value::Mac(m), Literal::Text(t)) => m.to_string().eq_ignore_ascii_case(t),
        (v, Literal::Text(t)) => text(v) == *t,
        (v, l) => order(v, l).is_some_and(|o| o.is_eq()),
    }
}

fn order(v: &Value, l: &Literal) -> Option<std::cmp::Ordering> {
    match (v, l) {
        (Value::Ip(a), Literal::Net(b, _)) => Some(a.cmp(b)),
        (Value::Text(t), Literal::Text(x)) => Some(t.cmp(x)),
        (Value::Mac(m), Literal::Bytes(b)) => Some(m.0[..].cmp(b)),
        (Value::Bytes(m), Literal::Bytes(b)) => Some(m.cmp(b)),
        _ => {
            let a = match v {
                Value::Num(n) => *n as f64,
                Value::Real(n) => *n,
                Value::Text(t) => t.parse().ok()?,
                _ => return None,
            };
            let b = match l {
                Literal::Num(n) => *n,
                Literal::Text(t) => t.parse().ok()?,
                _ => return None,
            };
            a.partial_cmp(&b)
        }
    }
}

fn contains(v: &Value, l: &Literal) -> bool {
    let want = match l {
        Literal::Bytes(b) => b.clone(),
        Literal::Text(t) => t.clone().into_bytes(),
        Literal::Num(n) => n.to_string().into_bytes(),
        Literal::Net(a, _) => a.to_string().into_bytes(),
    };
    let have = match v {
        Value::Bytes(b) => b.clone(),
        Value::Mac(m) => m.0.to_vec(),
        v => text(v).into_bytes(),
    };
    want.is_empty() || have.windows(want.len()).any(|w| w == want)
}
