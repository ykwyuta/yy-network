//! Policy routing: `ip rule` and the routing tables beside `main`. It makes
//! packet marks useful for choosing a way out, and TPROXY needs it to bring
//! packets for other hosts to the local sockets.

use super::parse::{net, num, Result};
use super::rule::{IfName, Net};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::Write as _;
use std::net::IpAddr;

const MAIN: u32 = 254;

#[derive(Clone, Debug, PartialEq)]
pub struct IpRule {
    pub v6: bool,
    pub pref: u32,
    pub mark: Option<(u32, u32)>,
    pub from: Option<Net>,
    pub to: Option<Net>,
    pub iif: Option<String>,
    pub table: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TableRoute {
    pub table: u32,
    /// `ip route add local …`: for our own sockets.
    pub local: bool,
    pub dest: Net,
    pub via: Option<IpAddr>,
    pub dev: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Policy {
    pub rules: Vec<IpRule>,
    pub routes: Vec<TableRoute>,
}

fn table_name(t: u32) -> String {
    match t {
        253 => "default".into(),
        MAIN => "main".into(),
        255 => "local".into(),
        n => n.to_string(),
    }
}

fn table(s: &str) -> Result<u32> {
    Ok(match s {
        "default" => 253,
        "main" => MAIN,
        "local" => 255,
        n => num(n, "table")?,
    })
}

fn show(n: &Net) -> String {
    if n.mask == 0 {
        "default".into()
    } else if n.is_host() {
        n.addr.to_string()
    } else {
        n.to_string()
    }
}

impl IpRule {
    fn selector(&self) -> String {
        let mut s = format!("from {}", self.from.as_ref().map_or("all".into(), show));
        if let Some(t) = &self.to {
            let _ = write!(s, " to {}", show(t));
        }
        if let Some((v, m)) = self.mark {
            let _ = write!(s, " fwmark {v:#x}");
            if m != u32::MAX {
                let _ = write!(s, "/{m:#x}");
            }
        }
        if let Some(i) = &self.iif {
            let _ = write!(s, " iif {i}");
        }
        s
    }
    fn hit(&self, mark: u32, src: IpAddr, dst: IpAddr, iif: Option<&str>) -> bool {
        self.v6 == dst.is_ipv6()
            && self.mark.is_none_or(|(v, m)| mark & m == v & m)
            && self.from.is_none_or(|n| n.contains(src))
            && self.to.is_none_or(|n| n.contains(dst))
            && self.iif.as_ref().is_none_or(|i| IfName(i.clone()).hit(iif))
    }
}

impl TableRoute {
    fn text(&self) -> String {
        let mut s = format!("{}{}", if self.local { "local " } else { "" }, show(&self.dest));
        if let Some(v) = self.via {
            let _ = write!(s, " via {v}");
        }
        if let Some(d) = &self.dev {
            let _ = write!(s, " dev {d}");
        }
        s
    }
}

impl Policy {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.routes.is_empty()
    }

    /// The route that the rules before `main` choose, if any.
    pub fn lookup(&self, mark: u32, src: IpAddr, dst: IpAddr, iif: Option<&str>) -> Option<(&IpRule, &TableRoute)> {
        for r in self.rules.iter().filter(|r| r.hit(mark, src, dst, iif)) {
            if r.table == MAIN {
                return None;
            }
            let best = self.routes.iter().filter(|t| t.table == r.table && t.dest.contains(dst)).max_by_key(|t| t.dest.mask.count_ones());
            if let Some(t) = best {
                return Some((r, t));
            }
        }
        None
    }

    /// The `ip` commands (without `ip`) that make all of this.
    pub fn lines(&self) -> Vec<String> {
        let six = |v6: bool| if v6 { "-6 " } else { "" };
        let rules = self.rules.iter().map(|r| format!("{}rule add pref {} {} lookup {}", six(r.v6), r.pref, r.selector(), table_name(r.table)));
        rules
            .chain(self.routes.iter().map(|t| format!("{}route add {} table {}", six(t.dest.addr.is_ipv6()), t.text(), t.table)))
            .collect()
    }

    /// `ip rule …` and `ip route … table N`. None: not about policy routing.
    pub fn command(&mut self, args: &[String]) -> Option<Result<String>> {
        let mut w: Vec<&str> = args.iter().map(String::as_str).collect();
        let v6 = w.iter().position(|a| *a == "-6").map(|i| w.remove(i)).is_some();
        w.retain(|a| *a != "-4");
        let (object, rest) = w.split_first()?;
        let rest = rest.to_vec();
        match *object {
            "rule" | "ru" => Some(self.rule(v6, &rest)),
            "route" | "r" | "ro" if rest.contains(&"table") => Some(self.route(v6, &rest)),
            _ => None,
        }
    }

    fn rule(&mut self, v6: bool, w: &[&str]) -> Result<String> {
        let (op, rest) = w.split_first().unwrap_or((&"list", &[]));
        if matches!(*op, "list" | "show" | "ls" | "lst") {
            let mut all: Vec<(u32, String)> = vec![(0, "from all lookup local".into()), (32766, "from all lookup main".into())];
            if !v6 {
                all.push((32767, "from all lookup default".into()));
            }
            all.extend(self.rules.iter().filter(|r| r.v6 == v6).map(|r| (r.pref, format!("{} lookup {}", r.selector(), table_name(r.table)))));
            all.sort_by_key(|r| r.0);
            return Ok(all.iter().map(|(p, t)| format!("{p}:\t{t}")).collect::<Vec<_>>().join("\n"));
        }
        if *op == "flush" {
            self.rules.retain(|r| r.v6 != v6);
            return Ok(String::new());
        }
        let (mut r, mut pref) = (IpRule { v6, pref: 0, mark: None, from: None, to: None, iif: None, table: 0 }, None);
        let mut it = rest.iter();
        let any = |s: &str| if s == "all" || s == "default" { Ok(None) } else { net(s, v6).map(Some) };
        while let Some(o) = it.next() {
            let v = it.next().ok_or_else(|| format!("ip rule: {o} の値がありません"))?;
            match *o {
                "fwmark" => {
                    let (a, m) = v.split_once('/').unwrap_or((v, "0xffffffff"));
                    r.mark = Some((num(a, "fwmark")?, num(m, "fwmark")?));
                }
                "from" => r.from = any(v)?,
                "to" => r.to = any(v)?,
                "iif" | "dev" => r.iif = Some(v.to_string()),
                "table" | "lookup" => r.table = table(v)?,
                "pref" | "priority" | "preference" | "order" => pref = Some(num(v, "pref")?),
                x => return Err(format!("ip rule: 未対応の条件 {x} (fwmark / from / to / iif / table / pref)")),
            }
        }
        match *op {
            "add" | "a" => {
                if r.table == 0 {
                    return Err("ip rule: table (lookup) を指定してください".into());
                }
                let lowest = self.rules.iter().filter(|x| x.v6 == v6).map(|x| x.pref).min().unwrap_or(32766);
                r.pref = pref.unwrap_or(lowest.saturating_sub(1)).min(32765);
                if self.rules.contains(&r) {
                    return Err("RTNETLINK answers: File exists".into());
                }
                self.rules.push(r);
                self.rules.sort_by_key(|r| r.pref);
            }
            "del" | "delete" | "d" => {
                let same = |x: &IpRule| {
                    x.v6 == v6
                        && pref.is_none_or(|p| p == x.pref)
                        && (r.table == 0 || r.table == x.table)
                        && (r.mark.is_none() || r.mark == x.mark)
                        && (r.from.is_none() || r.from == x.from)
                        && (r.to.is_none() || r.to == x.to)
                        && (r.iif.is_none() || r.iif == x.iif)
                };
                let i = self.rules.iter().position(same).ok_or("RTNETLINK answers: No such file or directory")?;
                self.rules.remove(i);
            }
            x => return Err(format!("ip rule: 不明な操作 {x} (add / del / list / flush)")),
        }
        Ok(String::new())
    }

    fn route(&mut self, v6: bool, w: &[&str]) -> Result<String> {
        let (op, rest) = w.split_first().unwrap_or((&"list", &[]));
        let at = rest.iter().position(|x| *x == "table").ok_or("ip route: table がありません")?;
        let t = table(rest.get(at + 1).ok_or("ip route: table の番号がありません")?)?;
        let rest: Vec<&str> = rest[..at].iter().chain(&rest[at + 2..]).copied().collect();
        let family = |r: &TableRoute| r.table == t && (r.dest.addr.is_ipv6() == v6);
        if matches!(*op, "list" | "show" | "ls") {
            return Ok(self.routes.iter().filter(|r| family(r)).map(TableRoute::text).collect::<Vec<_>>().join("\n"));
        }
        if *op == "flush" {
            self.routes.retain(|r| !family(r));
            return Ok(String::new());
        }
        if t >= 253 {
            return Err("ip route: main / local / default テーブルの経路は「L3/IP」の静的ルートで設定してください".into());
        }
        let mut it = rest.iter().peekable();
        let local = it.next_if(|x| matches!(**x, "local" | "unicast")).is_some_and(|x| *x == "local");
        let dest = it.next().ok_or("ip route: 宛先がありません")?;
        let v6 = v6 || dest.contains(':');
        let everything = if v6 { "::/0" } else { "0.0.0.0/0" };
        let dest = net(if matches!(*dest, "default" | "all") { everything } else { dest }, v6)?;
        let mut r = TableRoute { table: t, local, dest, via: None, dev: None };
        while let Some(o) = it.next() {
            let v = it.next().ok_or_else(|| format!("ip route: {o} の値がありません"))?;
            match *o {
                "via" => {
                    let ip: IpAddr = v.parse().map_err(|_| format!("ip route: 不正なアドレス {v}"))?;
                    if ip.is_ipv6() != v6 {
                        return Err("ip route: 宛先とゲートウェイのアドレスファミリが違います".into());
                    }
                    r.via = Some(ip);
                }
                "dev" => r.dev = Some(v.to_string()),
                "metric" | "proto" | "scope" | "src" => {}
                x => return Err(format!("ip route: 未対応の指定 {x}")),
            }
        }
        match *op {
            "add" | "a" | "replace" => {
                if !local && r.via.is_none() && r.dev.is_none() {
                    return Err("ip route: via か dev を指定してください".into());
                }
                if let Some(i) = self.routes.iter().position(|x| x.table == t && x.dest == r.dest) {
                    if *op != "replace" {
                        return Err("RTNETLINK answers: File exists".into());
                    }
                    self.routes.remove(i);
                }
                self.routes.push(r);
            }
            "del" | "delete" | "d" => {
                let i = self.routes.iter().position(|x| x.table == t && x.dest == r.dest).ok_or("RTNETLINK answers: No such process")?;
                self.routes.remove(i);
            }
            x => return Err(format!("ip route: 不明な操作 {x}")),
        }
        Ok(String::new())
    }
}

// Saved as the `ip` commands.
impl Serialize for Policy {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        self.lines().serialize(s)
    }
}

impl<'de> Deserialize<'de> for Policy {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let mut p = Policy::default();
        for line in Vec::<String>::deserialize(d)? {
            let args: Vec<String> = line.split_whitespace().map(String::from).collect();
            p.command(&args).unwrap_or(Err("ip: 不明な設定".into())).map_err(serde::de::Error::custom)?;
        }
        Ok(p)
    }
}

