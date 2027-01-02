//! The commands that configure the packet path (`iptables`, `ip6tables`,
//! `ipset`, `sysctl`, `ip rule`, `nfct`), and just enough of a shell around
//! them: files, redirection, pipes and here-documents. Terminals and the
//! script editor run the same code.

use super::conntrack::{CtTimeout, HELPERS};
use super::parse::{self, num, Result};
use super::route::Policy;
use super::{IpSets, Netfilter, Target};
use crate::SimTime;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The Linux settings of a device besides the IPv4 rules.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Linux {
    /// ip6tables.
    #[serde(skip_serializing_if = "Netfilter::is_empty", deserialize_with = "super::restore6")]
    pub v6: Netfilter,
    #[serde(skip_serializing_if = "IpSets::is_empty")]
    pub sets: IpSets,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub sysctl: BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub timeouts: Vec<CtTimeout>,
    #[serde(skip_serializing_if = "Policy::is_empty")]
    pub policy: Policy,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, String>,
}

impl Default for Linux {
    fn default() -> Self {
        Linux {
            v6: Netfilter::new(true),
            sets: IpSets::default(),
            sysctl: BTreeMap::new(),
            timeouts: vec![],
            policy: Policy::default(),
            files: BTreeMap::new(),
        }
    }
}

impl Linux {
    pub fn is_default(&self) -> bool {
        self.v6.is_empty()
            && self.sets.is_empty()
            && self.sysctl.is_empty()
            && self.timeouts.is_empty()
            && self.policy.is_empty()
            && self.files.is_empty()
    }
    pub(crate) fn flag(&self, key: &str) -> u64 {
        self.sysctl.get(key).copied().unwrap_or(0)
    }
}

/// Everything the commands can change.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Host {
    pub v4: Netfilter,
    pub linux: Linux,
    pub forwarding: bool,
}

pub const ROUTE_LOCALNET: &str = "net.ipv4.conf.all.route_localnet";
pub const RP_FILTER: &str = "net.ipv4.conf.all.rp_filter";
const FORWARD: [&str; 2] = ["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"];

/// Settings besides forwarding, and their defaults.
const SYSCTLS: [(&str, u64); 21] = [
    (ROUTE_LOCALNET, 0),
    (RP_FILTER, 0),
    ("net.netfilter.nf_conntrack_helper", 0),
    ("net.netfilter.nf_conntrack_tcp_be_liberal", 0),
    ("net.netfilter.nf_conntrack_tcp_loose", 1),
    ("net.netfilter.nf_conntrack_generic_timeout", 600),
    ("net.netfilter.nf_conntrack_icmp_timeout", 30),
    ("net.netfilter.nf_conntrack_icmpv6_timeout", 30),
    ("net.netfilter.nf_conntrack_udp_timeout", 30),
    ("net.netfilter.nf_conntrack_udp_timeout_stream", 120),
    ("net.netfilter.nf_conntrack_tcp_timeout_syn_sent", 120),
    ("net.netfilter.nf_conntrack_tcp_timeout_syn_recv", 60),
    ("net.netfilter.nf_conntrack_tcp_timeout_established", 432_000),
    ("net.netfilter.nf_conntrack_tcp_timeout_fin_wait", 120),
    ("net.netfilter.nf_conntrack_tcp_timeout_close_wait", 60),
    ("net.netfilter.nf_conntrack_tcp_timeout_last_ack", 30),
    ("net.netfilter.nf_conntrack_tcp_timeout_time_wait", 120),
    ("net.netfilter.nf_conntrack_tcp_timeout_close", 10),
    // (the emulator keeps these fixed)
    ("net.netfilter.nf_conntrack_acct", 1),
    ("net.netfilter.nf_conntrack_checksum", 1),
    ("net.bridge.bridge-nf-call-iptables", 0),
];
const FIXED: usize = 18;

/// How one command ends, and what it reads and writes.
#[derive(Clone, Debug, Default, PartialEq)]
struct Stage {
    words: Vec<String>,
    input: Option<String>,
    output: Option<(String, bool)>,
}

/// Split a command line into the stages of a pipe. The flag says whether it
/// used any shell syntax at all.
fn stages(line: &str) -> Result<(Vec<Stage>, bool)> {
    let mut out = vec![Stage::default()];
    let mut cur: Option<String> = None;
    let mut target: Option<char> = None; // where the next word goes
    let mut syntax = false;
    let mut it = line.chars().peekable();
    fn push(out: &mut [Stage], cur: &mut Option<String>, target: &mut Option<char>) {
        let Some(w) = cur.take() else { return };
        let s = out.last_mut().unwrap();
        match target.take() {
            Some('<') => s.input = Some(w),
            Some('h') => {}
            Some('>') => s.output = Some((w, false)),
            Some(_) => s.output = Some((w, true)),
            None => s.words.push(w),
        }
    }
    while let Some(c) = it.next() {
        match c {
            '\'' | '"' => {
                let s = cur.get_or_insert_default();
                loop {
                    match it.next() {
                        Some(x) if x == c => break,
                        Some('\\') if c == '"' => s.extend(it.next()),
                        Some(x) => s.push(x),
                        None => return Err(format!("引用符 {c} が閉じていません")),
                    }
                }
            }
            '\\' => cur.get_or_insert_default().extend(it.next()),
            '#' if cur.is_none() => break,
            '|' | '<' | '>' => {
                // "2>&1" and "2>/dev/null": errors are shown in the output anyway
                let errors = c == '>' && cur.as_deref() == Some("2");
                if errors {
                    cur = None;
                }
                push(&mut out, &mut cur, &mut target);
                syntax = true;
                if c == '|' {
                    out.push(Stage::default());
                    continue;
                }
                let twice = it.next_if_eq(&c).is_some();
                target = Some(match (c, twice) {
                    _ if errors => 'h',
                    ('<', true) => 'h',
                    ('>', true) => 'a',
                    _ => c,
                });
            }
            c if c.is_whitespace() => push(&mut out, &mut cur, &mut target),
            c => cur.get_or_insert_default().push(c),
        }
    }
    push(&mut out, &mut cur, &mut target);
    if target.is_some() {
        return Err("リダイレクト先がありません".into());
    }
    if out.len() > 1 && out.iter().any(|s| s.words.is_empty()) {
        return Err("パイプの前後にコマンドがありません".into());
    }
    for s in &mut out {
        if s.words.first().is_some_and(|w| w == "sudo") {
            s.words.remove(0);
        }
    }
    Ok((out, syntax))
}

/// The word that ends a here-document started on this line.
pub(crate) fn heredoc(line: &str) -> Option<String> {
    let i = line.find("<<")?;
    let quotes = |c| line[..i].matches(c).count() % 2 == 1;
    if quotes('\'') || quotes('"') || line[i..].starts_with("<<<") {
        return None;
    }
    let w: String = line[i + 2..].trim_start_matches('-').split_whitespace().next()?.trim_matches(['\'', '"']).into();
    (!w.is_empty()).then_some(w)
}

fn path(name: &str) -> &str {
    name.trim_start_matches("./")
}

fn sysctl_path(name: &str) -> Option<String> {
    Some(name.strip_prefix("/proc/sys/")?.replace('/', "."))
}

impl Host {
    pub fn rules(&self, v6: bool) -> &Netfilter {
        if v6 { &self.linux.v6 } else { &self.v4 }
    }
    pub fn rules_mut(&mut self, v6: bool) -> &mut Netfilter {
        if v6 { &mut self.linux.v6 } else { &mut self.v4 }
    }

    /// A shell script that sets all of this up (files and the forwarding
    /// switch aside). Plain `iptables-save` text if that says everything.
    pub fn script(&self) -> String {
        let l = &self.linux;
        let v4 = self.v4.save(None, false);
        if (Linux { files: BTreeMap::new(), ..l.clone() }).is_default() {
            return v4;
        }
        let mut s = String::from("#!/bin/sh\n");
        for (k, v) in &l.sysctl {
            s.push_str(&format!("sysctl -w {k}={v}\n"));
        }
        for t in &l.timeouts {
            let proto = match t.proto {
                58 => "inet6 icmpv6".to_string(),
                255 => "inet generic".into(),
                p => format!("inet {}", crate::packet::proto_name(p).to_lowercase()),
            };
            s.push_str(&format!("nfct timeout add {} {proto}", t.name));
            for (k, v) in &t.values {
                s.push_str(&format!(" {k} {v}"));
            }
            s.push('\n');
        }
        for r in l.policy.lines() {
            s.push_str(&format!("ip {r}\n"));
        }
        for (cmd, text) in [("ipset restore", l.sets.save(None, None)), ("iptables-restore", v4), ("ip6tables-restore", l.v6.save(None, false))] {
            if !text.is_empty() {
                s.push_str(&format!("\n{cmd} <<'EOF'\n{}\nEOF\n", text.trim_end()));
            }
        }
        s
    }

    fn read(&self, name: &str) -> Result<String> {
        if let Some(key) = sysctl_path(name) {
            return self.sysctl(&key).map(|v| format!("{v}\n"));
        }
        self.linux.files.get(path(name)).map(|f| crate::blob::show(f)).ok_or_else(|| format!("{name}: No such file or directory"))
    }

    fn write(&mut self, name: &str, text: String, append: bool) -> Result<()> {
        if name == "/dev/null" {
            return Ok(());
        }
        if let Some(key) = sysctl_path(name) {
            return self.set_sysctl(&key, text.trim());
        }
        let size: usize = self.linux.files.values().map(String::len).sum();
        if size + text.len() > 512 * 1024 {
            return Err(format!("{name}: No space left on device (合計 512 KB まで)"));
        }
        let f = self.linux.files.entry(path(name).into()).or_default();
        if !append {
            f.clear();
        }
        f.push_str(&text);
        if !text.is_empty() && !text.ends_with('\n') {
            f.push('\n');
        }
        Ok(())
    }

    fn sysctl(&self, key: &str) -> Result<u64> {
        if FORWARD.contains(&key) {
            return Ok(self.forwarding.into());
        }
        let d = SYSCTLS.iter().find(|s| s.0 == key).ok_or_else(|| format!("sysctl: cannot stat {key}: No such file or directory"))?;
        Ok(self.linux.sysctl.get(key).copied().unwrap_or(d.1))
    }

    fn set_sysctl(&mut self, key: &str, value: &str) -> Result<()> {
        let old = self.sysctl(key)?;
        let v: u64 = num(value, key)?;
        if FORWARD.contains(&key) {
            if v > 1 {
                return Err(format!("{key}: 0 か 1 を指定してください ({value})"));
            }
            self.forwarding = v == 1;
            return Ok(());
        }
        let i = SYSCTLS.iter().position(|s| s.0 == key).unwrap();
        if i >= FIXED && v != old {
            return Err(format!("sysctl: {key} はこのエミュレータでは {old} に固定です"));
        }
        if v == SYSCTLS[i].1 {
            self.linux.sysctl.remove(key);
        } else {
            self.linux.sysctl.insert(key.into(), v);
        }
        Ok(())
    }

    /// Rules may only name sets and timeout policies that exist.
    fn check(&self, v6: bool) -> Result<()> {
        for r in self.rules(v6).tables.iter().flat_map(|t| &t.chains).flat_map(|c| &c.rules) {
            for s in r.spec.sets() {
                let Some(set) = self.linux.sets.get(s) else { return Err(format!("Set {s} doesn't exist. (ipset create {s} …)")) };
                let ip = set.dims.iter().any(|d| matches!(d, super::ipset::Dim::Ip | super::ipset::Dim::Net));
                if ip && set.v6 != v6 {
                    return Err(format!("The protocol family of set {s} is {}, which is not applicable.", if set.v6 { "IPv6" } else { "IPv4" }));
                }
            }
            if let Target::Ct(c) = &r.spec.target {
                let missing = c.timeout.as_ref().filter(|t| !self.linux.timeouts.iter().any(|x| x.name == **t));
                if let Some(t) = missing {
                    return Err(format!("CT: No such timeout policy \"{t}\" (nfct timeout add {t} …)"));
                }
            }
        }
        Ok(())
    }

    /// Run one command. None: not one of these.
    pub fn command(&mut self, words: &[String], stdin: Option<&str>, now: SimTime) -> Option<Result<String>> {
        let name = words.first()?.rsplit('/').next()?.to_string();
        let args = &words[1..];
        let name = name.replace("-legacy", "").replace("-nft", "");
        let v6 = name.starts_with("ip6");
        Some(match name.as_str() {
            "iptables" | "ip6tables" => {
                let old = self.rules(v6).clone();
                parse::iptables(self.rules_mut(v6), args.to_vec()).and_then(|out| match self.check(v6) {
                    Ok(()) => Ok(out),
                    Err(e) => {
                        *self.rules_mut(v6) = old;
                        Err(format!("{name}: {e}"))
                    }
                })
            }
            "iptables-save" | "ip6tables-save" => {
                let mut table = None;
                let mut file = None;
                let mut counters = false;
                let mut it = args.iter();
                while let Some(a) = it.next() {
                    match a.as_str() {
                        "-t" | "--table" => table = it.next().map(String::as_str),
                        "-c" | "--counters" => counters = true,
                        "-f" | "--file" => file = it.next().cloned(),
                        x => return Some(Err(format!("{name}: 不明なオプション {x}"))),
                    }
                }
                if let Some(t) = table.filter(|t| !super::TABLES.contains(t)) {
                    return Some(Err(format!("{name}: テーブル {t} はありません")));
                }
                let text = format!("# Generated by {name} (yy-network)\n{}", self.rules(v6).save(table, counters));
                match file {
                    Some(f) => self.write(&f, text, false).map(|_| String::new()),
                    None => Ok(text),
                }
            }
            "iptables-restore" | "ip6tables-restore" => self.restore(&name, args, stdin, v6),
            "iptables-apply" | "ip6tables-apply" => self.restore(&name, args, stdin, v6),
            "ipset" => {
                let Host { v4, linux, .. } = self;
                let used = |n: &str| v4.set_references(n) + linux.v6.set_references(n);
                linux.sets.command(args, stdin, now, &used).map_err(|e| format!("ipset: {e}"))
            }
            "ip" => return self.linux.policy.command(args),
            "nfct" => self.nfct(args),
            "sysctl" => self.sysctl_command(args),
            "echo" | "printf" => {
                let skip = usize::from(args.first().is_some_and(|a| matches!(a.as_str(), "-n" | "-e" | "-ne" | "-en")));
                let text = args[skip..].join(" ");
                Ok(if name == "printf" || args.first().is_some_and(|a| a.contains('e') && a.starts_with('-') && skip == 1) {
                    text.replace("\\n", "\n").replace("\\t", "\t")
                } else {
                    text
                })
            }
            "modprobe" => Ok(String::new()),
            "ls" => {
                let dir = args.iter().find(|a| !a.starts_with('-')).map_or("", |a| path(a));
                let v: Vec<&str> = self.linux.files.keys().filter(|f| f.starts_with(dir)).map(String::as_str).collect();
                Ok(v.join("\n"))
            }
            "rm" => {
                let mut r = Ok(String::new());
                for f in args.iter().filter(|a| !a.starts_with('-')) {
                    if self.linux.files.remove(path(f)).is_none() && !args.iter().any(|a| a.starts_with('-') && a.contains('f')) {
                        r = Err(format!("rm: cannot remove '{f}': No such file or directory"));
                    }
                }
                r
            }
            "mkdir" | "chmod" | "touch" | "set" | "true" | ":" => Ok(String::new()),
            "cat" | "grep" | "egrep" | "head" | "tail" | "wc" | "sort" | "uniq" | "tee" | "less" | "more" => self.filter(&name, args, stdin),
            _ => return None,
        })
    }

    fn restore(&mut self, name: &str, args: &[String], stdin: Option<&str>, v6: bool) -> Result<String> {
        let (mut noflush, mut counters, mut test, mut file, mut only) = (false, false, false, None, None);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "-n" | "--noflush" => noflush = true,
                "-c" | "--counters" => counters = true,
                "-t" | "--test" => test = true,
                "-T" | "--table" => only = it.next().cloned(),
                "-w" | "--wait" | "-v" | "--verbose" => {}
                x if x.starts_with('-') => return Err(format!("{name}: 不明なオプション {x}")),
                x => file = Some(x.to_string()),
            }
        }
        let text = match (file, stdin) {
            (Some(f), _) => self.read(&f)?,
            (None, Some(t)) => t.to_string(),
            _ => return Err(format!("{name}: 標準入力がありません。「{name} < ファイル」か「{name} <<EOF」で渡してください")),
        };
        let old = self.rules(v6).clone();
        let mut new = old.clone();
        parse::restore(&mut new, &text, noflush, counters).map_err(|e| e.replacen("iptables-restore", name, 1))?;
        if let Some(t) = only {
            let Some(table) = new.table(&t).cloned() else { return Err(format!("{name}: テーブル {t} はありません")) };
            new = old.clone();
            *new.table_mut(&t).unwrap() = table;
        }
        *self.rules_mut(v6) = new;
        let result = self.check(v6).map_err(|e| format!("{name}: {e}"));
        if test || result.is_err() {
            *self.rules_mut(v6) = old;
        }
        result.map(|_| String::new())
    }

    fn sysctl_command(&mut self, args: &[String]) -> Result<String> {
        let flag = |f: &str| args.iter().any(|a| a == f);
        let show = |s: &Host, k: &str| s.sysctl(k).map(|v| format!("{k} = {v}"));
        if flag("-a") || flag("--all") {
            let keys = FORWARD.iter().copied().chain(SYSCTLS.iter().map(|s| s.0));
            return Ok(keys.filter_map(|k| show(self, k).ok()).collect::<Vec<_>>().join("\n"));
        }
        if flag("-p") || flag("--load") {
            let file = args.iter().find(|a| !a.starts_with('-')).map_or("/etc/sysctl.conf", String::as_str);
            let text = self.read(file)?;
            let mut out = vec![];
            for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(['#', ';'])) {
                let (k, v) = l.split_once('=').ok_or_else(|| format!("sysctl: {file}: 不正な行: {l}"))?;
                self.set_sysctl(k.trim(), v.trim())?;
                out.push(show(self, k.trim())?);
            }
            return Ok(out.join("\n"));
        }
        let words: Vec<&str> = args.iter().filter(|a| !a.starts_with('-')).map(String::as_str).collect();
        if words.is_empty() {
            return Err("使い方: sysctl [-w] 名前[=値] | -a | -p [ファイル]".into());
        }
        // "a=1 b=2", and the spelling "a = 1"
        let joined = words.join(" ").replace(" = ", "=");
        let mut out = vec![];
        for w in joined.split(' ') {
            let (k, v) = w.split_once('=').map_or((w, None), |(k, v)| (k, Some(v)));
            let k = k.replace('/', ".");
            if let Some(v) = v {
                self.set_sysctl(&k, v)?;
            }
            out.push(show(self, &k)?);
        }
        Ok(out.join("\n"))
    }

    /// `nfct timeout add NAME inet tcp established 120 …` (or `nfct add timeout …`).
    fn nfct(&mut self, args: &[String]) -> Result<String> {
        const USAGE: &str = "使い方: nfct timeout add 名前 inet|inet6 tcp|udp|icmp|generic 状態 秒 … | list | delete 名前";
        let mut w: Vec<&str> = args.iter().map(String::as_str).collect();
        let i = w.iter().position(|x| *x == "timeout").ok_or(USAGE)?;
        w.remove(i);
        let list = &mut self.linux.timeouts;
        match &w[..] {
            ["add", name, "inet" | "inet6", proto, values @ ..] => {
                let proto_num = if *proto == "generic" { 255 } else { parse::proto(proto)? };
                let allowed: &[&str] = match proto_num {
                    6 => &["syn_sent", "syn_recv", "established", "fin_wait", "close_wait", "last_ack", "time_wait", "close", "syn_sent2"],
                    17 => &["unreplied", "replied"],
                    1 | 58 | 255 => &["timeout"],
                    _ => return Err(format!("nfct: {proto} は未対応です")),
                };
                if list.iter().any(|t| t.name == *name) {
                    return Err("nfct: error: File exists".into());
                }
                let mut v = BTreeMap::new();
                for pair in values.chunks(2) {
                    let [k, s] = pair else { return Err(USAGE.into()) };
                    let k = k.to_lowercase();
                    if !allowed.contains(&k.as_str()) {
                        return Err(format!("nfct: {proto} に状態 {k} はありません ({})", allowed.join(" ")));
                    }
                    v.insert(k, num(s, "nfct")?);
                }
                if v.is_empty() {
                    return Err(USAGE.into());
                }
                list.push(CtTimeout { name: name.to_string(), proto: proto_num, values: v });
            }
            ["list", ..] => {
                let show = |t: &CtTimeout| {
                    let v: Vec<String> = t.values.iter().map(|(k, v)| format!("\t{k} = {v},\n")).collect();
                    format!(".{} = {{\n\t.l4proto = {},\n{}}};", t.name, t.proto, v.concat())
                };
                return Ok(list.iter().map(show).collect::<Vec<_>>().join("\n"));
            }
            ["delete" | "del", name] => {
                let used = [&self.v4, &self.linux.v6].iter().any(|n| {
                    n.tables.iter().flat_map(|t| &t.chains).flat_map(|c| &c.rules).any(
                        |r| matches!(&r.spec.target, Target::Ct(c) if c.timeout.as_deref() == Some(*name)),
                    )
                });
                if used {
                    return Err("nfct: error: Device or resource busy (iptables の規則が使用中)".into());
                }
                let list = &mut self.linux.timeouts;
                let i = list.iter().position(|t| t.name == *name).ok_or("nfct: error: No such file or directory")?;
                list.remove(i);
            }
            _ => return Err(USAGE.into()),
        }
        Ok(String::new())
    }

    /// Text tools for the end of a pipe.
    fn filter(&mut self, name: &str, args: &[String], stdin: Option<&str>) -> Result<String> {
        let mut flags = String::new();
        let mut number = None;
        let mut words: Vec<String> = vec![];
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.strip_prefix('-').filter(|x| !x.is_empty()) {
                Some("e") if name == "grep" => words.insert(0, it.next().cloned().unwrap_or_default()),
                Some("n") if matches!(name, "head" | "tail") => number = it.next().and_then(|n| n.parse::<usize>().ok()),
                Some(x) if x.chars().all(|c| c.is_ascii_digit()) => number = x.parse().ok(),
                Some(x) => flags.push_str(x),
                None => words.push(a.clone()),
            }
        }
        if name == "tee" {
            let text = stdin.unwrap_or_default().to_string();
            for f in &words {
                self.write(f, text.clone(), flags.contains('a'))?;
            }
            return Ok(text);
        }
        let pattern = matches!(name, "grep" | "egrep").then(|| if words.is_empty() { None } else { Some(words.remove(0)) }).flatten();
        let text = if words.is_empty() {
            stdin.ok_or_else(|| format!("{name}: 標準入力がありません"))?.to_string()
        } else {
            words.iter().map(|f| self.read(f).map_err(|e| format!("{name}: {e}"))).collect::<Result<String>>()?
        };
        let lines: Vec<&str> = text.lines().collect();
        let n = number.unwrap_or(10).min(lines.len());
        let picked: Vec<&str> = match name {
            "grep" | "egrep" => {
                let p = pattern.ok_or("使い方: grep [-i] [-v] [-c] [-n] 文字列")?;
                let fold = |s: &str| if flags.contains('i') { s.to_lowercase() } else { s.to_string() };
                // "a|b" with -E; otherwise the text itself
                let alts: Vec<String> = if flags.contains('E') || name == "egrep" || p.contains("\\|") {
                    p.replace("\\|", "|").split('|').map(fold).collect()
                } else {
                    vec![fold(&p)]
                };
                let hit = |l: &str| {
                    let l = fold(l);
                    alts.iter().any(|a| {
                        let (head, body) = a.strip_prefix('^').map_or((false, a.as_str()), |b| (true, b));
                        let (tail, body) = body.strip_suffix('$').map_or((false, body), |b| (true, b));
                        match (head, tail) {
                            (true, true) => l == body,
                            (true, _) => l.starts_with(body),
                            (_, true) => l.ends_with(body),
                            _ => l.contains(body),
                        }
                    })
                };
                let v: Vec<&str> = lines.into_iter().filter(|l| hit(l) != flags.contains('v')).collect();
                if flags.contains('c') {
                    return Ok(v.len().to_string());
                }
                v
            }
            "head" => lines[..n].to_vec(),
            "tail" => lines[lines.len() - n..].to_vec(),
            "sort" => {
                let mut v = lines;
                v.sort_unstable();
                if flags.contains('r') {
                    v.reverse();
                }
                if flags.contains('u') {
                    v.dedup();
                }
                v
            }
            "uniq" => {
                let mut v = lines;
                v.dedup();
                v
            }
            "wc" => {
                return Ok(if flags.contains('l') {
                    lines.len().to_string()
                } else {
                    format!("{} {} {}", lines.len(), text.split_whitespace().count(), text.len())
                });
            }
            _ => lines,
        };
        Ok(picked.join("\n"))
    }
}

/// Run a command line with its pipes and redirections. `run` executes the
/// commands that [`Host::command`] does not know. None: nobody knows the
/// command, and it used no shell syntax.
#[allow(clippy::type_complexity)]
pub(crate) fn line(
    host: &mut Host,
    text: &str,
    document: Option<&str>,
    now: SimTime,
    run: &mut dyn FnMut(&mut Host, &[String], Option<&str>) -> Option<Result<String>>,
) -> Option<Result<String>> {
    let (stages, syntax) = match stages(text) {
        Ok(s) => s,
        Err(e) => return Some(Err(e)),
    };
    let mut carry: Option<String> = document.map(String::from);
    let count = stages.len();
    for (i, s) in stages.into_iter().enumerate() {
        if let Some(f) = &s.input {
            match host.read(f) {
                Ok(t) => carry = Some(t),
                Err(e) => return Some(Err(e)),
            }
        }
        let result = if s.words.is_empty() && syntax {
            Ok(String::new()) // "> file" empties the file
        } else {
            match host.command(&s.words, carry.as_deref(), now).or_else(|| run(host, &s.words, carry.as_deref())) {
                Some(r) => r,
                None if syntax => {
                    return Some(Err(format!("{}: パイプやリダイレクトでは使えないコマンドです", s.words[0])));
                }
                None => return None,
            }
        };
        let mut out = match result {
            Ok(o) => o,
            Err(e) => return Some(Err(e)),
        };
        if let Some((f, append)) = &s.output {
            if let Err(e) = host.write(f, std::mem::take(&mut out), *append) {
                return Some(Err(e));
            }
        }
        if i + 1 == count {
            return Some(Ok(out));
        }
        carry = Some(out);
    }
    None
}

/// Protocol a helper name belongs to.
pub(crate) fn helper_proto(name: &str) -> Option<u8> {
    HELPERS.iter().find(|h| h.0 == name).map(|h| h.1)
}
