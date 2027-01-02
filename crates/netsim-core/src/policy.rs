//! Settings a domain makes for the people who log in (group policies). Like
//! in a real domain they lie in the SYSVOL share of its server, and every
//! computer fetches them after the logon.

use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::terminal::CommandSink;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub name: String,
    /// Groups it is for; empty: everybody.
    pub groups: Vec<String>,
    /// "S: //fs/sales"
    pub drives: Vec<String>,
    pub mail_server: String,
    /// "proxy.corp.example:3128"
    pub proxy: String,
    pub ntp: Option<Ipv4Addr>,
    /// Encrypt connections to the directory and the mail server.
    pub secure: bool,
    /// Shown at the logon.
    pub message: String,
}

impl Policy {
    fn lines(&self) -> Vec<(&'static str, String)> {
        let mut v: Vec<(&str, String)> = self.drives.iter().map(|d| ("drive", d.clone())).collect();
        v.extend([("mail-server", self.mail_server.clone()), ("proxy", self.proxy.clone()), ("ntp", self.ntp.map_or(String::new(), |a| a.to_string())),
            ("encrypt", if self.secure { "yes".into() } else { String::new() }), ("message", self.message.replace('\n', " "))]);
        v.retain(|x| !x.1.is_empty());
        v
    }
}

/// The file in the share.
fn text(list: &[Policy]) -> String {
    let mut s = String::from("; グループポリシー\n");
    for p in list {
        let _ = write!(s, "[{}]\ngroups = {}\n", p.name.replace(['[', ']', '\n'], ""), p.groups.join(", "));
        for (k, v) in p.lines() {
            let _ = writeln!(s, "{k} = {v}");
        }
    }
    s
}

fn parse(s: &str) -> Vec<Policy> {
    let mut v: Vec<Policy> = vec![];
    for l in s.lines().map(str::trim).filter(|l| !l.starts_with(';')) {
        if let Some(n) = l.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            v.push(Policy { name: n.into(), ..Default::default() });
        }
        let (Some((k, x)), Some(p)) = (l.split_once('='), v.last_mut()) else { continue };
        let x = x.trim().to_string();
        match k.trim() {
            "groups" => p.groups = x.split(',').map(|g| g.trim().to_string()).filter(|g| !g.is_empty()).collect(),
            "drive" => p.drives.push(x),
            "mail-server" => p.mail_server = x,
            "proxy" => p.proxy = x,
            "ntp" => p.ntp = x.parse().ok(),
            "encrypt" => p.secure = x == "yes",
            "message" => p.message = x,
            _ => {}
        }
    }
    v
}

impl IpNode {
    /// Keep the file in the share up to date.
    pub(crate) fn policy_tick(&mut self) {
        if !self.office.directory || (self.office.policies.is_empty() && self.rt.desk.published.is_empty()) || self.rt.desk.published == self.office.policies {
            return;
        }
        self.rt.desk.published = self.office.policies.clone();
        self.linux.files.insert(format!("sysvol/{}/policies.ini", self.office.domain), text(&self.office.policies));
    }

    pub(crate) fn policy_apply(&mut self, ctx: &mut Ctx, file: &str) {
        let groups = self.rt.desk.login.as_ref().map_or(vec![], |l| l.groups.clone());
        let mut applied = vec![];
        self.rt.desk.drives.clear();
        for p in parse(file) {
            if !p.groups.is_empty() && !p.groups.iter().any(|g| groups.iter().any(|x| x.eq_ignore_ascii_case(g))) {
                applied.push(format!("{}: 対象外 ({} のみ)", p.name, p.groups.join(", ")));
                continue;
            }
            applied.push(format!("{}: {}", p.name, p.lines().iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", ")));
            for d in &p.drives {
                if let Some((letter, path)) = d.split_once(char::is_whitespace) {
                    self.rt.desk.drives.insert(letter.to_uppercase(), path.trim().replace('\\', "/"));
                }
            }
            if !p.mail_server.is_empty() {
                self.office.mail_server = p.mail_server;
            }
            if !p.proxy.is_empty() {
                self.http_proxy = Some(p.proxy);
            }
            if p.ntp.is_some() {
                self.manage.ntp_from = p.ntp;
            }
            self.office.secure |= p.secure;
            if !p.message.is_empty() {
                ctx.notice(6, "POLICY", p.message);
            }
        }
        ctx.log(Layer::App, format!("グループポリシーを適用: {} 件", applied.len()));
        self.rt.desk.applied = applied;
    }

    pub fn show_policy(&self) -> String {
        let mut s = String::new();
        for l in &self.rt.desk.applied {
            let _ = writeln!(s, "{l}");
        }
        for (a, b) in &self.rt.desk.drives {
            let _ = writeln!(s, "ドライブ {a} → {b}");
        }
        if s.is_empty() { "ドメインから届いた設定はありません\n".into() } else { s }
    }

    pub(crate) fn policy_command(&mut self, ctx: &mut Ctx, sink: CommandSink, words: &[&str]) -> Option<(String, bool)> {
        Some(match words {
            ["gpresult", ..] | ["show", "policy"] => (self.show_policy(), false),
            ["gpupdate", ..] => match self.rt.desk.login.as_ref().is_some_and(|l| l.domain) {
                true => {
                    self.policy_fetch(ctx, Some(sink));
                    (String::new(), true)
                }
                false => ("ドメインにログオンしていません".into(), false),
            },
            ["net", "use"] => {
                let d = &self.rt.desk.drives;
                (if d.is_empty() { "ドライブの割り当てはありません".into() } else { d.iter().map(|(a, b)| format!("{a}  {b}")).collect::<Vec<_>>().join("\n") }, false)
            }
            ["net", "use", letter, "/delete"] => {
                self.rt.desk.drives.remove(&letter.to_uppercase());
                ("割り当てを外しました".into(), false)
            }
            ["net", "use", letter, path] => {
                self.rt.desk.drives.insert(letter.to_uppercase(), path.replace('\\', "/"));
                (format!("{letter} → {path}  (smbclient {letter} -c ls で開けます)"), false)
            }
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policies_as_text() {
        let p = vec![Policy { name: "営業".into(), groups: vec!["sales".into(), "boss".into()], drives: vec!["S: //fs/sales".into()], mail_server: "mail.corp.example".into(), ntp: "10.0.0.1".parse().ok(), secure: true, message: "ようこそ".into(), ..Default::default() }, Policy { name: "all".into(), ..Default::default() }];
        assert_eq!(parse(&text(&p)), p);
    }
}
