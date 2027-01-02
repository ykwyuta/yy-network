//! Web application firewall rules, and the alert list shared with the
//! intrusion detection sensor.

use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::{fmt_time, SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WafConfig {
    pub enabled: bool,
    /// Off: only report.
    pub block: bool,
    pub sql_injection: bool,
    pub xss: bool,
    pub traversal: bool,
    pub command: bool,
    /// Requests per client in ten seconds (0 = no limit).
    pub rate_limit: u32,
    /// Extra words to refuse.
    pub words: Vec<String>,
    pub deny: Vec<Ipv4Addr>,
}

impl Default for WafConfig {
    fn default() -> Self {
        WafConfig {
            enabled: false,
            block: true,
            sql_injection: true,
            xss: true,
            traversal: true,
            command: true,
            rate_limit: 0,
            words: vec![],
            deny: vec![],
        }
    }
}

#[derive(Clone, Debug)]
pub struct Alert {
    pub time: SimTime,
    /// "WAF" or "IPS".
    pub source: &'static str,
    pub rule: String,
    pub from: IpAddr,
    pub detail: String,
    pub blocked: bool,
}

#[derive(Clone, Debug, Default)]
pub struct SecurityRuntime {
    pub alerts: VecDeque<Alert>,
    pub blocked: u64,
    pub detected: u64,
    rate: HashMap<(usize, IpAddr), VecDeque<SimTime>>,
}

const SQL: &[&str] = &[
    "' or ", "\" or ", "' and ", "' union ", "union select", "union all select", " or 1=1", " or '1'='1", "'--", "' --", "'#", "'; ", "; drop ", "drop table",
    "insert into ", "sleep(", "benchmark(", "information_schema", "waitfor delay",
];
const XSS: &[&str] = &["<script", "</script", "javascript:", "onerror=", "onload=", "onclick=", "onmouseover=", "<iframe", "<svg", "document.cookie"];
const TRAVERSAL: &[&str] = &["../", "..\\", "/etc/passwd", "/etc/shadow", "boot.ini", "\0", "php://", "file://"];
const COMMAND: &[&str] = &["; cat ", ";cat ", "| cat ", "|cat ", "$(", "`", "&& ", "; ls", ";ls", "; wget ", "; curl ", "/bin/sh", "/bin/bash", "${jndi:"];

/// Undo %XX and '+' (twice: double encoding is a common way around a WAF),
/// SQL comments and odd spacing.
fn normalise(text: &str) -> String {
    let mut s = text.to_string();
    for _ in 0..2 {
        let b = s.as_bytes();
        let mut out = vec![];
        let mut i = 0;
        while i < b.len() {
            let hex = (b[i] == b'%').then(|| std::str::from_utf8(b.get(i + 1..i + 3)?).ok().and_then(|h| u8::from_str_radix(h, 16).ok())).flatten();
            match hex {
                Some(x) => {
                    out.push(x);
                    i += 3;
                }
                None => {
                    out.push(if b[i] == b'+' { b' ' } else { b[i] });
                    i += 1;
                }
            }
        }
        s = String::from_utf8_lossy(&out).into_owned();
    }
    while let Some(a) = s.find("/*") {
        let end = s[a..].find("*/").map_or(s.len(), |e| a + e + 2);
        s.replace_range(a..end, " ");
    }
    let mut last = ' ';
    s.to_lowercase().chars().filter_map(|c| {
        let c = if matches!(c, '\t' | '\r' | '\n') { ' ' } else { c };
        let keep = !(c == ' ' && last == ' ');
        last = c;
        keep.then_some(c)
    }).collect()
}

impl WafConfig {
    /// The rule a request (path, headers and body) breaks: (rule, what).
    pub fn inspect(&self, path: &str, headers: &[String], body: &[u8]) -> Option<(String, String)> {
        let sets = [
            (self.sql_injection, "SQLインジェクション", SQL),
            (self.xss, "クロスサイトスクリプティング (XSS)", XSS),
            (self.traversal, "ディレクトリトラバーサル", TRAVERSAL),
            (self.command, "コマンドインジェクション", COMMAND),
        ];
        // Host, Accept and the like are not where attacks hide
        let headers = headers.iter().filter(|h| {
            let h = h.to_ascii_lowercase();
            ["cookie:", "user-agent:", "referer:", "x-"].iter().any(|n| h.starts_with(n))
        });
        let parts = std::iter::once(("URL", path.to_string()))
            .chain(headers.map(|h| ("ヘッダ", h.clone())))
            .chain((!body.is_empty()).then(|| ("本文", String::from_utf8_lossy(body).into_owned())));
        for (place, raw) in parts {
            let text = normalise(&raw);
            for (on, name, words) in sets {
                if let Some(w) = words.iter().find(|w| on && text.contains(**w)) {
                    return Some((name.into(), format!("{place}に「{}」", w.trim().replace('\0', "%00"))));
                }
            }
            if let Some(w) = self.words.iter().find(|w| !w.is_empty() && text.contains(&w.to_lowercase())) {
                return Some(("禁止語".into(), format!("{place}に「{w}」")));
            }
        }
        None
    }
}

impl IpNode {
    pub(crate) fn alert(&mut self, ctx: &mut Ctx, source: &'static str, rule: &str, from: IpAddr, detail: String, blocked: bool) {
        ctx.log(Layer::Acl, format!("{source} {}: {rule} {from} {detail}", if blocked { "遮断" } else { "検知" }));
        let s = &mut self.rt.security;
        if blocked {
            s.blocked += 1;
        } else {
            s.detected += 1;
        }
        s.alerts.push_back(Alert { time: ctx.now, source, rule: rule.into(), from, detail, blocked });
        if s.alerts.len() > 500 {
            s.alerts.pop_front();
        }
    }

    /// May the request pass the virtual server's firewall?
    pub(crate) fn waf_check(&mut self, ctx: &mut Ctx, vs: usize, from: IpAddr, path: &str, headers: &[String], body: &[u8]) -> Result<(), &'static str> {
        let w = self.lb[vs].waf.clone();
        if !w.enabled {
            return Ok(());
        }
        let found = if w.deny.iter().any(|d| from == *d) {
            Some(("拒否リスト".to_string(), "のアドレス".to_string(), "403 Forbidden"))
        } else {
            let hits = self.rt.security.rate.entry((vs, from)).or_default();
            hits.retain(|t| ctx.now.saturating_sub(*t) < 10 * SEC);
            hits.push_back(ctx.now);
            if w.rate_limit > 0 && hits.len() > w.rate_limit as usize {
                Some(("レート制限".into(), format!("10秒間に {} 回", hits.len()), "429 Too Many Requests"))
            } else {
                w.inspect(path, headers, body).map(|(r, d)| (r, d, "403 Forbidden"))
            }
        };
        let Some((rule, detail, status)) = found else { return Ok(()) };
        self.alert(ctx, "WAF", &rule, from, detail, w.block);
        if w.block { Err(status) } else { Ok(()) }
    }

    pub fn show_alerts(&self) -> String {
        let r = &self.rt.security;
        let mut s = format!("遮断 {} 件 / 検知のみ {} 件\n", r.blocked, r.detected);
        for a in r.alerts.iter().rev().take(50) {
            let _ = writeln!(s, "{:>12} {} {} {} {} {}", fmt_time(a.time), a.source, if a.blocked { "遮断" } else { "検知" }, a.rule, a.from, a.detail);
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attacks_and_normal_requests() {
        let w = WafConfig::default();
        let bad = |p: &str| w.inspect(p, &[], b"").map(|x| x.0);
        assert!(bad("/?id=1%27%20OR%201=1--").unwrap().contains("SQL"));
        assert!(bad("/?id=1+un/**/ion").is_none());
        assert!(bad("/?id=1+UNION/**/SELECT+pass").unwrap().contains("SQL"));
        assert!(bad("/?q=%253Cscript%253E").unwrap().contains("XSS"));
        assert!(bad("/a/..%2f..%2fetc/passwd").unwrap().contains("トラバーサル"));
        assert!(bad("/?h=1;cat%20/x").unwrap().contains("コマンド"));
        for ok in ["/", "/index.html?name=O%27Reilly&page=2", "/select/union?x=script", "/a/b.c?d=e&f=g"] {
            assert_eq!(bad(ok), None, "{ok}");
        }
    }
}
