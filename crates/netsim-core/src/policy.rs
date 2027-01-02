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
    /// Trust the authority of the gateway that opens HTTPS.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub corporate_ca: bool,
    /// Shown at the logon.
    pub message: String,
}

impl Policy {
    fn lines(&self) -> Vec<(&'static str, String)> {
        let mut v: Vec<(&str, String)> = self.drives.iter().map(|d| ("drive", d.clone())).collect();
        v.extend([("mail-server", self.mail_server.clone()), ("proxy", self.proxy.clone()), ("ntp", self.ntp.map_or(String::new(), |a| a.to_string())),
            ("encrypt", if self.secure { "yes".into() } else { String::new() }), ("trust-gateway", if self.corporate_ca { "yes".into() } else { String::new() }), ("message", self.message.replace('\n', " "))]);
        v.retain(|x| !x.1.is_empty());
        v
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Target {
    User,
    Computer,
}

/// A file with values for the registry (MS-GPREG).
fn registry(list: &[(&str, &str, Result<&str, u32>)]) -> Vec<u8> {
    use crate::smb::ntlm::wide;
    let mut b = b"PReg\x01\0\0\0".to_vec();
    for (key, name, value) in list {
        let (kind, data) = match value {
            Ok(s) => (1u32, wide(&format!("{s}\0"))),
            Err(n) => (4, n.to_le_bytes().to_vec()),
        };
        b.extend(wide(&format!("[{key}\0;{name}\0;")));
        b.extend(kind.to_le_bytes());
        b.extend(wide(";"));
        b.extend((data.len() as u32).to_le_bytes());
        b.extend(wide(";"));
        b.extend(data);
        b.extend(wide("]"));
    }
    b
}

impl Policy {
    /// What Windows can use of it. Messages and clocks belong to the computer,
    /// so they are only there if the policy is for everybody.
    fn registry_of(&self, target: Target) -> Vec<(&'static str, &'static str, Result<String, u32>)> {
        const SYSTEM: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
        const INTERNET: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
        const TIME: &str = "Software\\Policies\\Microsoft\\W32time\\Parameters";
        let mut v = vec![];
        match target {
            Target::User if !self.proxy.is_empty() => v.extend([(INTERNET, "ProxyEnable", Err(1)), (INTERNET, "ProxyServer", Ok(self.proxy.clone())), (INTERNET, "ProxyOverride", Ok("<local>".into()))]),
            Target::Computer if self.groups.is_empty() => {
                if !self.message.is_empty() {
                    v.extend([(SYSTEM, "legalnoticecaption", Ok(self.name.clone())), (SYSTEM, "legalnoticetext", Ok(self.message.replace('\n', "\r\n")))]);
                }
                if let Some(n) = self.ntp {
                    v.extend([(TIME, "NtpServer", Ok(format!("{n},0x9"))), (TIME, "Type", Ok("NTP".into()))]);
                }
            }
            _ => {}
        }
        v
    }

    /// Which parts of Windows have to look at it.
    pub(crate) fn extensions(&self, target: Target) -> String {
        const DRIVES: &str = "{2EA1A81B-48E5-45E9-8BB7-A6E3AC170006}";
        let (drives, registry) = (target == Target::User && !self.drives.is_empty(), !self.registry_of(target).is_empty());
        let mut s = String::new();
        if drives {
            s += &format!("[{{00000000-0000-0000-0000-000000000000}}{DRIVES}]");
        }
        if registry {
            s += if target == Target::User { "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F73-3407-48AE-BA88-E8213C6761F1}]" } else { "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]" };
        }
        if drives {
            s += &format!("[{{5794DAFD-BE60-433F-88A2-1A31939AC01F}}{DRIVES}]");
        }
        s
    }

    fn windows_files(&self) -> Vec<(&'static str, Vec<u8>)> {
        let mut v = vec![];
        for (target, file) in [(Target::User, "User/Registry.pol"), (Target::Computer, "Machine/Registry.pol")] {
            let list = self.registry_of(target);
            if !list.is_empty() {
                let list: Vec<_> = list.iter().map(|(k, n, x)| (*k, *n, x.as_deref().map_err(|e| *e))).collect();
                v.push((file, registry(&list)));
            }
        }
        if !self.drives.is_empty() {
            let clean = |s: &str| s.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;");
            let mut x = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Drives clsid=\"{8FDDCC1A-0C3C-43cd-A6B4-71A6DF20DA8C}\">");
            for (letter, path) in self.drives.iter().filter_map(|d| d.split_once(char::is_whitespace)) {
                let (l, path) = (letter.trim_end_matches(':').to_uppercase(), clean(&path.trim().replace('/', "\\")));
                let h = crate::crypt::sha256(&[l.as_bytes(), self.name.as_bytes()]);
                let id = crate::ad::guid_text(&h[..16].try_into().unwrap()).to_uppercase();
                let _ = write!(x, "<Drive clsid=\"{{935D1B74-9CB8-4e3c-9914-7DD559B7A417}}\" name=\"{l}:\" status=\"{l}:\" image=\"2\" changed=\"2026-04-01 00:00:00\" uid=\"{{{id}}}\" userContext=\"1\" bypassErrors=\"1\"><Properties action=\"U\" thisDrive=\"NOCHANGE\" allDrives=\"NOCHANGE\" userName=\"\" path=\"{path}\" label=\"\" persistent=\"0\" useLetter=\"1\" letter=\"{l}\"/></Drive>");
            }
            x += "</Drives>\r\n";
            v.push(("User/Preferences/Drives/Drives.xml", x.into_bytes()));
        }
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
            "trust-gateway" => p.corporate_ca = x == "yes",
            "message" => p.message = x,
            _ => {}
        }
    }
    v
}

impl IpNode {
    /// Keep the files in the share up to date.
    pub(crate) fn policy_tick(&mut self) {
        if !self.is_dc() && self.rt.desk.published.is_none() {
            return;
        }
        let now = self.is_dc().then(|| (self.office.domain.clone(), self.office.policies.clone()));
        if self.rt.desk.published == now {
            return;
        }
        if let Some((old, _)) = std::mem::replace(&mut self.rt.desk.published, now) {
            self.linux.files.retain(|f, _| !f.starts_with(&format!("sysvol/{old}/Policies/")) && *f != format!("sysvol/{old}/policies.ini"));
        }
        if !self.is_dc() {
            return;
        }
        let at = format!("sysvol/{}", self.office.domain);
        self.linux.files.retain(|f, _| !f.starts_with(&format!("{at}/Policies/")));
        self.linux.files.insert(format!("{at}/scripts/.folder"), String::new());
        if !self.office.policies.is_empty() {
            self.linux.files.insert(format!("{at}/policies.ini"), text(&self.office.policies));
        }
        for (id, p, version) in self.policy_objects() {
            let dir = format!("{at}/Policies/{id}");
            self.linux.files.insert(format!("{dir}/GPT.INI"), format!("[General]\r\nVersion={version}\r\ndisplayName={}\r\n", p.name));
            for (name, b) in p.windows_files() {
                self.linux.files.insert(format!("{dir}/{name}"), crate::blob::pack(&b));
            }
        }
    }

    /// The policies as Windows sees them: identifier and version.
    pub(crate) fn policy_objects(&self) -> Vec<(String, Policy, u32)> {
        self.office.policies.iter().map(|p| {
            let h = crate::crypt::sha256(&[format!("{p:?}").as_bytes()]);
            // (another number whenever something changes)
            let n = u32::from(u16::from_be_bytes([h[0], h[1]]) & 0x7fff) + 1;
            let version = if p.extensions(Target::User).is_empty() { 0 } else { n << 16 } | if p.extensions(Target::Computer).is_empty() { 0 } else { n };
            (format!("{{{}}}", crate::ad::guid_text(&self.guid(&format!("policy {}", p.name))).to_uppercase()), p.clone(), version)
        }).collect()
    }

    /// Who may read a policy, and for whom it is.
    pub(crate) fn policy_rights(&self, p: &Policy) -> Vec<u8> {
        use crate::ad::{guid_parse, sid};
        let apply = guid_parse("edacfd8f-ffb3-11d1-b41d-00a0c968f939");
        let (admins, all) = (sid(5, &[32, 544]), sid(5, &[11]));
        let mut list = vec![(0xf_01ff, admins.clone(), None), (0x2_0094, all.clone(), None)];
        match p.groups.is_empty() {
            true => list.push((0x100, all, apply)),
            false => list.extend(p.groups.iter().filter_map(|g| self.group_rid(g)).map(|r| (0x100, self.rid_sid(r), apply))),
        }
        crate::ad::security(&admins, &list)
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
            self.corporate_ca |= p.corporate_ca;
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
