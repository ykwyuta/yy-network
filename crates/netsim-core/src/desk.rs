//! The services people use at their desks: this module has the accounts, the
//! directory (LDAP v3, RFC 4511) that checks them for everybody, and what the
//! connections of the others (`mail`, `printing`, `smb`, `ssh`) share.

use crate::apps::{App, AppAction};
use crate::decode::Rd;
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::manage::ber;
use crate::network::Layer;
use crate::resolver::AfterResolve;
use crate::smb::ntlm;
use crate::tcp::ConnKey;
use crate::terminal::CommandSink;
use crate::{mail, printing, smb, ssh, SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

pub const LDAP_PORT: u16 = 389;
const WAIT: SimTime = 10 * SEC;
/// How long an account stays locked.
const LOCKED: SimTime = 300 * SEC;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Account {
    pub name: String,
    pub password: String,
    pub full_name: String,
    pub groups: Vec<String>,
    /// For RADIUS on the same device.
    pub vlan: Option<u16>,
    pub disabled: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Office {
    /// Users of this device; of the whole domain if it is the directory.
    pub accounts: Vec<Account>,
    /// LDAP server.
    pub directory: bool,
    /// The domain it keeps, or that this device belongs to.
    pub domain: String,
    /// Who checks the passwords for this device.
    pub directory_server: Option<Ipv4Addr>,
    /// Wrong passwords until an account gets locked; 0: never.
    pub lockout: u8,
    /// Who works at this device.
    pub user: String,
    pub password: String,
    pub smb: bool,
    pub shares: Vec<smb::Share>,
    pub printer: Option<printing::Printer>,
    /// SMTP and POP3 server for the addresses of `mail_domain`.
    pub mail: bool,
    pub mail_domain: String,
    /// Where the mail program sends and fetches mail.
    pub mail_server: String,
    pub ssh: bool,
}

impl Default for Office {
    fn default() -> Self {
        Office {
            accounts: vec![], directory: false, domain: String::new(), directory_server: None, lockout: 5, user: String::new(), password: String::new(), smb: false, shares: vec![],
            printer: None, mail: false, mail_domain: String::new(), mail_server: String::new(), ssh: false,
        }
    }
}

impl Office {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
    pub(crate) fn ports(&self) -> Vec<(u16, &'static str)> {
        let p = self.printer.is_some();
        [(self.ssh, ssh::SSH_PORT, "ssh"), (self.mail, mail::SMTP_PORT, "smtp"), (self.mail, mail::SUBMISSION_PORT, "smtp"), (self.mail, mail::POP_PORT, "pop3"),
            (self.directory, LDAP_PORT, "ldap"), (self.smb, smb::SMB_PORT, "smb"), (p, printing::IPP_PORT, "ipp"), (p, printing::RAW_PORT, "jetdirect")]
            .into_iter().filter(|x| x.0).map(|x| (x.1, x.2)).collect()
    }
}

/// Somebody logged in here.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Login {
    pub user: String,
    pub password: String,
    pub full_name: String,
    pub groups: Vec<String>,
    /// Confirmed by the directory.
    pub domain: bool,
}

pub(crate) type Verdict = Result<Identity, String>;

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Identity {
    pub name: String,
    pub full_name: String,
    pub groups: Vec<String>,
    /// NTLM: signs the packets of the session.
    pub key: [u8; 16],
}

#[derive(Debug)]
pub(crate) enum Answer {
    Verdict(Verdict),
    /// What the directory answered to the first part of an NTLM login.
    Challenge(Vec<u8>),
}

#[derive(Debug, Default)]
pub struct DeskRuntime {
    pub login: Option<Login>,
    pub(crate) answers: Vec<(ConnKey, Answer)>,
    jobs: BTreeMap<u32, (Box<Desk>, u16)>,
    next_job: u32,
    failures: BTreeMap<String, (u8, SimTime)>,
    pub(crate) relays: BTreeMap<ConnKey, ConnKey>,
    /// `show` commands that the device answers, not its IP stack.
    pub(crate) shows: Vec<(CommandSink, String)>,
    pub printing: printing::PrintRuntime,
    pub mail: mail::MailRuntime,
    pub ssh_known: BTreeMap<IpAddr, [u8; 32]>,
}

/// One connection of an office service, or the plan to make it.
#[derive(Debug)]
pub struct Desk {
    pub(crate) role: Role,
    pub(crate) rx: Vec<u8>,
    pub(crate) sink: Option<CommandSink>,
    pub(crate) touched: SimTime,
    pub(crate) done: bool,
}

#[derive(Debug)]
pub(crate) enum Role {
    LdapServer { user: Option<String>, challenge: Option<[u8; 8]> },
    Ldap(Box<LdapClient>),
    Smtp(Box<mail::SmtpServer>),
    Send(Box<mail::Sending>),
    Pop(mail::PopServer),
    Fetch(mail::Fetching),
    RawPrinter,
    Ipp,
    Print(Box<printing::Printing>),
    Smb(Box<smb::Server>),
    SmbClient(Box<smb::Client>),
    Ssh(Box<ssh::Server>),
    SshClient(Box<ssh::Client>),
}

#[derive(Debug)]
pub(crate) struct LdapClient {
    job: LdapJob,
    user: String,
    password: String,
    step: u8,
    found: Vec<Entry>,
    key: [u8; 16],
}

#[derive(Debug)]
enum LdapJob {
    Logon,
    Check(ConnKey),
    /// Pass an NTLM login on.
    Relay(ConnKey, Vec<u8>),
    Search(String),
}

type Entry = (String, Vec<(String, Vec<String>)>);

impl Desk {
    pub(crate) fn new(role: Role, sink: Option<CommandSink>, now: SimTime) -> Desk {
        Desk { role, rx: vec![], sink, touched: now, done: false }
    }
    pub(crate) fn timed_out(&self, now: SimTime) -> bool {
        let client = matches!(self.role, Role::Ldap(_) | Role::Send(_) | Role::Fetch(_) | Role::Print(_) | Role::SmbClient(_) | Role::SshClient(_));
        client && !self.done && now.saturating_sub(self.touched) >= WAIT
    }
    pub(crate) fn label(&self) -> &'static str {
        match self.role {
            Role::LdapServer { .. } => "ldap",
            Role::Ldap(_) => "ldap-client",
            Role::Smtp(_) => "smtp",
            Role::Send(_) => "smtp-client",
            Role::Pop(_) => "pop3",
            Role::Fetch(_) => "pop3-client",
            Role::RawPrinter => "jetdirect",
            Role::Ipp => "ipp",
            Role::Print(_) => "print-client",
            Role::Smb(_) => "smb",
            Role::SmbClient(_) => "smb-client",
            Role::Ssh(_) => "ssh",
            Role::SshClient(_) => "ssh-client",
        }
    }
    /// The next complete line.
    pub(crate) fn line(&mut self) -> Option<String> {
        let n = self.rx.iter().position(|b| *b == b'\n')?;
        let l: Vec<u8> = self.rx.drain(..=n).collect();
        Some(String::from_utf8_lossy(&l).trim_end_matches(['\r', '\n']).to_string())
    }
}

/// "DOMAIN\name", "name@domain" and "CN=name,CN=Users,…" mean the same.
pub(crate) fn plain_name(s: &str) -> String {
    let s = s.rsplit('\\').next().unwrap_or(s);
    let s = s.split('@').next().unwrap_or(s);
    let first = s.split(',').next().unwrap_or(s);
    first.split_once('=').map_or(first, |x| x.1).trim().to_string()
}

fn dc(domain: &str) -> String {
    domain.split('.').filter(|p| !p.is_empty()).map(|p| format!("DC={p}")).collect::<Vec<_>>().join(",")
}

// --- filters ------------------------------------------------------------------------

fn filter(s: &str) -> Option<Vec<u8>> {
    fn one<'a>(s: &'a str) -> Option<(Vec<u8>, &'a str)> {
        let s = s.trim_start().strip_prefix('(')?;
        let many = |mut s: &'a str| {
            let mut v = vec![];
            while s.starts_with('(') {
                let (f, rest) = one(s)?;
                v.extend(f);
                s = rest;
            }
            Some((v, s.strip_prefix(')')?))
        };
        match s.chars().next()? {
            '&' => many(&s[1..]).map(|(v, r)| (ber::tlv(0xa0, &v), r)),
            '|' => many(&s[1..]).map(|(v, r)| (ber::tlv(0xa1, &v), r)),
            '!' => many(&s[1..]).map(|(v, r)| (ber::tlv(0xa2, &v), r)),
            _ => {
                let (x, rest) = s.split_once(')')?;
                let (a, v) = x.split_once('=')?;
                let f = if v == "*" {
                    ber::tlv(0x87, a.as_bytes())
                } else if v.contains('*') {
                    let parts: Vec<&str> = v.split('*').collect();
                    let list = parts.iter().enumerate().filter(|p| !p.1.is_empty())
                        .map(|(i, p)| ber::tlv(if i == 0 { 0x80 } else if i + 1 == parts.len() { 0x82 } else { 0x81 }, p.as_bytes())).collect::<Vec<_>>();
                    ber::seq(0xa4, &[ber::text(a), ber::seq(0x30, &list)])
                } else {
                    ber::seq(0xa3, &[ber::text(a), ber::text(v)])
                };
                Some((f, rest))
            }
        }
    }
    one(s).filter(|x| x.1.trim().is_empty()).map(|x| x.0)
}

fn matches(e: &Entry, tag: u8, body: &[u8]) -> bool {
    let low = |b: &[u8]| String::from_utf8_lossy(b).to_lowercase();
    let values = |name: &[u8]| -> Vec<String> {
        e.1.iter().filter(|a| a.0.to_lowercase() == low(name)).flat_map(|a| a.1.iter().map(|v| v.to_lowercase())).collect()
    };
    let parts = || ber::all(body).unwrap_or_default();
    match tag {
        0xa0 => parts().iter().all(|(t, b)| matches(e, *t, b)),
        0xa1 => parts().iter().any(|(t, b)| matches(e, *t, b)),
        0xa2 => !parts().iter().any(|(t, b)| matches(e, *t, b)),
        0xa3 | 0xa8 => matches!(parts()[..], [(_, a), (_, v)] if values(a).contains(&low(v))),
        0xa4 => {
            let p = parts();
            let [(_, a), (_, list)] = p[..] else { return false };
            let subs = ber::all(list).unwrap_or_default();
            values(a).iter().any(|v| {
                let mut rest = v.as_str();
                subs.iter().all(|(t, s)| {
                    let s = low(s);
                    match t {
                        0x80 => rest.strip_prefix(s.as_str()).map(|r| rest = r).is_some(),
                        0x82 => rest.ends_with(&s),
                        _ => rest.split_once(s.as_str()).map(|r| rest = r.1).is_some(),
                    }
                })
            })
        }
        0x87 => !values(body).is_empty(),
        _ => false,
    }
}

fn message(id: i64, op: Vec<u8>) -> Vec<u8> {
    ber::seq(0x30, &[ber::int(2, id), op])
}

fn result(tag: u8, code: i64, text: &str, creds: Option<&[u8]>) -> Vec<u8> {
    let mut v = vec![ber::int(10, code), ber::text(""), ber::text(text)];
    v.extend(creds.map(|c| ber::tlv(0x87, c)));
    ber::seq(tag, &v)
}

/// One message from the front of `rx`.
fn next_message(rx: &mut Vec<u8>) -> Option<(i64, u8, Vec<u8>)> {
    let mut r = Rd(rx);
    let (_, body) = ber::read(&mut r)?;
    let mut b = Rd(body);
    let (id, (tag, op)) = (ber::number(ber::read(&mut b)?.1), ber::read(&mut b)?);
    let out = (id, tag, op.to_vec());
    let used = rx.len() - r.0.len();
    rx.drain(..used);
    Some(out)
}

/// What the directory says about a failed login, the way AD does.
fn failure(data: &str) -> String {
    format!("80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data {data}, v4563")
}

fn explain(text: &str) -> &'static str {
    let data = text.split("data ").nth(1).unwrap_or("").split(',').next().unwrap_or("");
    match data {
        "525" => "そのユーザーはいません",
        "52e" => "パスワードが違います",
        "533" => "アカウントは無効にされています",
        "775" => "アカウントはロックされています (間違いが続いたため)",
        _ => "ログオンできません",
    }
}

pub(crate) fn describe(op: u8, body: &[u8]) -> Option<String> {
    let all = ber::all(body).unwrap_or_default();
    let text = |i: usize| all.get(i).map_or(String::new(), |x| String::from_utf8_lossy(x.1).into());
    Some(match op {
        0x60 => format!("BindRequest {} ({})", text(1), if all.get(2)?.0 == 0x80 { "パスワードは平文" } else { "SASL" }),
        0x61 | 0x65 => format!("{} 結果={}", if op == 0x61 { "BindResponse" } else { "SearchResultDone" }, ber::number(all.first()?.1)),
        0x63 => format!("SearchRequest {}", text(0)),
        0x64 => format!("SearchResultEntry {}", text(0)),
        0x42 => "UnbindRequest".into(),
        _ => return None,
    })
}

/// The office protocols on TCP: (summary, lines).
pub(crate) fn describe_tcp(t: &crate::packet::TcpSegment) -> Option<(String, Vec<String>)> {
    if t.payload.is_empty() {
        return None;
    }
    let on = |p: u16| t.src_port == p || t.dst_port == p;
    if on(LDAP_PORT) {
        let (_, op, body) = next_message(&mut t.payload.clone())?;
        return describe(op, &body).map(|s| (format!("LDAP {s}"), vec![s]));
    }
    if on(smb::SMB_PORT) {
        return smb::describe(&t.payload);
    }
    if on(ssh::SSH_PORT) {
        let plain = t.payload.starts_with(b"SSH-");
        return Some((if plain { format!("SSH {}", String::from_utf8_lossy(&t.payload).lines().next()?) } else { format!("SSH {} bytes (鍵交換または暗号化)", t.payload.len()) }, vec![]));
    }
    let name = [(mail::SMTP_PORT, "SMTP"), (mail::SUBMISSION_PORT, "SMTP"), (mail::POP_PORT, "POP3"), (printing::IPP_PORT, "IPP"), (printing::RAW_PORT, "印刷データ")].iter().find(|p| on(p.0))?.1;
    let text = String::from_utf8_lossy(&t.payload);
    let lines: Vec<String> = text.lines().take(40).map(|l| l.chars().filter(|c| !c.is_control()).collect()).collect();
    let first: String = lines.first()?.chars().take(60).collect();
    Some((format!("{name} {first}"), lines))
}

impl IpNode {
    pub(crate) fn desk_listen(&self, ctx: &Ctx, port: u16) -> Option<Desk> {
        let name = self.office.ports().into_iter().find(|p| p.0 == port)?.1;
        let role = match name {
            "ssh" => Role::Ssh(Box::new(ssh::Server::new(&ctx.dev_name))),
            "smtp" => Role::Smtp(Default::default()),
            "pop3" => Role::Pop(Default::default()),
            "ldap" => Role::LdapServer { user: None, challenge: None },
            "smb" => Role::Smb(Default::default()),
            "ipp" => Role::Ipp,
            _ => Role::RawPrinter,
        };
        Some(Desk::new(role, None, ctx.now))
    }

    /// Find `host` and connect to it.
    pub(crate) fn desk_connect(&mut self, ctx: &mut Ctx, host: &str, port: u16, role: Role, sink: Option<CommandSink>) -> String {
        let job = self.desk_job(ctx, port, role, sink);
        self.run_target(ctx, host, AfterResolve::Desk { job, mail: false, notify: sink })
    }

    pub(crate) fn desk_job(&mut self, ctx: &mut Ctx, port: u16, role: Role, sink: Option<CommandSink>) -> u32 {
        let rt = &mut self.rt.desk;
        rt.next_job += 1;
        rt.jobs.insert(rt.next_job, (Box::new(Desk::new(role, sink, ctx.now)), port));
        rt.next_job
    }

    /// The address of a job is known now.
    pub(crate) fn desk_go(&mut self, ctx: &mut Ctx, job: u32, to: Result<IpAddr, String>) {
        let Some((mut desk, port)) = self.rt.desk.jobs.remove(&job) else { return };
        desk.touched = ctx.now;
        match to {
            Ok(ip) => {
                let app = match ctx.now {
                    _ if self.open_possible(ip) => App::Desk(desk),
                    _ => return self.desk_closed(ctx, &mut desk, Some("宛先への経路がありません")),
                };
                self.open_conn(ctx, ip, port, app);
            }
            // (the one who waits was told by the resolver)
            Err(e) => {
                desk.sink = None;
                self.desk_closed(ctx, &mut desk, Some(&e));
            }
        }
    }

    fn open_possible(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(d) => self.is_my_ip(d) || d.is_loopback() || self.lookup(d).is_some_and(|h| self.ifaces[h.iface].addr.is_some()),
            IpAddr::V6(d) => self.source6(d).is_some(),
        }
    }

    pub(crate) fn desk_finish(&mut self, ctx: &mut Ctx, d: &mut Desk, text: impl Into<String>) {
        if !std::mem::replace(&mut d.done, true) {
            let text = text.into();
            match d.sink.take() {
                Some(s) => self.complete_command(ctx, s, text),
                None => ctx.log(Layer::App, text),
            }
        }
    }

    pub(crate) fn desk_open(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        d.touched = ctx.now;
        match &mut d.role {
            Role::Ldap(c) => vec![AppAction::Write(c.bind(None))],
            Role::Smtp(_) => vec![AppAction::Write(format!("220 {} ESMTP yy-network\r\n", ctx.dev_name).into_bytes())],
            Role::Pop(_) => vec![AppAction::Write(b"+OK yy-network POP3\r\n".to_vec())],
            Role::Ssh(_) | Role::SshClient(_) => self.ssh_open(ctx, key, d),
            Role::SmbClient(c) => c.start(),
            Role::Print(_) => self.print_open(ctx, key, d),
            _ => vec![],
        }
    }

    pub(crate) fn desk_data(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk, data: &[u8]) -> Vec<AppAction> {
        d.touched = ctx.now;
        d.rx.extend_from_slice(data);
        match &d.role {
            Role::LdapServer { .. } => self.ldap_serve(ctx, key, d),
            Role::Ldap(_) => self.ldap_client(ctx, key, d),
            Role::Smtp(_) => self.smtp_serve(ctx, key, d),
            Role::Send(_) => self.smtp_client(ctx, d),
            Role::Pop(_) => self.pop_serve(ctx, key, d),
            Role::Fetch(_) => self.pop_client(ctx, d),
            Role::RawPrinter => vec![],
            Role::Ipp => self.ipp_serve(ctx, key, d),
            Role::Print(_) => self.print_reply(ctx, d),
            Role::Smb(_) => self.smb_serve(ctx, key, d),
            Role::SmbClient(_) => self.smb_client(ctx, d),
            Role::Ssh(_) => self.ssh_serve(ctx, key, d),
            Role::SshClient(_) => self.ssh_client(ctx, key, d),
        }
    }

    /// The connection is over (or never came about).
    pub(crate) fn desk_closed(&mut self, ctx: &mut Ctx, d: &mut Desk, error: Option<&str>) {
        if d.done {
            return;
        }
        let why = error.unwrap_or("接続が切れました").to_string();
        match &mut d.role {
            Role::Ldap(c) => match &c.job {
                LdapJob::Check(k) | LdapJob::Relay(k, _) => {
                    let k = *k;
                    self.rt.desk.answers.push((k, Answer::Verdict(Err(format!("ディレクトリサーバに確認できません ({why})")))));
                    d.done = true;
                }
                LdapJob::Logon => self.desk_finish(ctx, d, format!("ログオンできません: ディレクトリサーバ: {why}")),
                LdapJob::Search(_) => self.desk_finish(ctx, d, format!("ldapsearch: {why}")),
            },
            Role::RawPrinter => {
                d.done = true;
                let data = std::mem::take(&mut d.rx);
                if !data.is_empty() && error.is_none() {
                    self.print_job(ctx, "-", "生データ (9100)", data, 1);
                }
            }
            Role::Send(_) => self.sending_failed(ctx, d, &why, false),
            Role::Fetch(_) => self.desk_finish(ctx, d, format!("メールを受信できません: {why}")),
            Role::Print(p) => {
                let text = if p.raw && error.is_none() { "送りました".into() } else { format!("印刷できません: {why}") };
                self.desk_finish(ctx, d, text);
            }
            Role::SmbClient(_) => self.desk_finish(ctx, d, format!("ファイル共有: {why}")),
            Role::SshClient(c) => {
                let text = if c.finished { c.output() } else { format!("{}ssh: {why}", c.output()) };
                self.desk_finish(ctx, d, text);
            }
            _ => d.done = true,
        }
    }

    pub(crate) fn with_desk(&mut self, ctx: &mut Ctx, key: ConnKey, run: impl FnOnce(&mut Self, &mut Ctx, &mut Desk) -> Vec<AppAction>) {
        let Some((mut conn, mut app)) = self.rt.conns.remove(&key) else { return };
        if let App::Desk(d) = &mut app {
            for a in run(self, ctx, d) {
                match a {
                    AppAction::Write(b) => conn.write(&b),
                    AppAction::Close => conn.close(),
                    AppAction::Log(t) => ctx.log(Layer::App, t),
                    AppAction::Command(_) => {}
                }
            }
        }
        self.rt.conns.insert(key, (conn, app));
        self.poll_conn(ctx, key);
    }

    pub(crate) fn desk_tick(&mut self, ctx: &mut Ctx) {
        for (key, a) in std::mem::take(&mut self.rt.desk.answers) {
            self.with_desk(ctx, key, |me, ctx, d| match (&d.role, a) {
                (Role::Smtp(_), Answer::Verdict(v)) => me.smtp_login(ctx, d, v),
                (Role::Pop(_), Answer::Verdict(v)) => me.pop_login(ctx, d, v),
                (Role::Ssh(_), Answer::Verdict(v)) => me.ssh_login(ctx, key, d, v),
                (Role::Smb(_), a) => me.smb_login(ctx, d, a),
                _ => vec![],
            });
        }
        if self.office.printer.is_some() {
            self.printer_tick(ctx);
        }
        if self.office.mail {
            self.mail_tick(ctx);
        }
        // whoever works here logs in first thing in the morning
        if self.rt.desk.login.is_none() && !self.office.user.is_empty() && self.office.directory_server.is_none() {
            let o = &self.office;
            self.rt.desk.login = Some(Login { user: o.user.clone(), password: o.password.clone(), ..Default::default() });
        }
    }

    // --- accounts -------------------------------------------------------------------

    fn check_account(&mut self, ctx: &mut Ctx, user: &str, good: impl Fn(&Account) -> bool) -> Result<Identity, &'static str> {
        let name = plain_name(user);
        let Some(a) = self.office.accounts.iter().find(|a| a.name.eq_ignore_ascii_case(&name)).cloned() else { return Err("525") };
        if a.disabled {
            return Err("533");
        }
        let (limit, now) = (self.office.lockout, ctx.now);
        let f = self.rt.desk.failures.entry(a.name.clone()).or_default();
        if now >= f.1 + LOCKED {
            f.0 = 0;
        }
        if limit > 0 && f.0 >= limit {
            return Err("775");
        }
        if good(&a) {
            f.0 = 0;
            return Ok(Identity { name: a.name, full_name: a.full_name, groups: a.groups, key: [0; 16] });
        }
        *f = (f.0 + 1, now);
        if f.0 == limit {
            ctx.notice(4, "AUTH", format!("アカウント {} をロック: パスワードの間違いが {limit} 回続いた", a.name));
        }
        Err("52e")
    }

    /// Check a password. None: the directory was asked, `answers` tells.
    pub(crate) fn verify(&mut self, ctx: &mut Ctx, key: ConnKey, user: &str, password: &str) -> Option<Verdict> {
        let local = self.office.accounts.iter().any(|a| a.name.eq_ignore_ascii_case(&plain_name(user)));
        match self.office.directory_server.filter(|_| !self.office.directory && !local) {
            Some(s) => {
                self.ldap_start(ctx, s, LdapJob::Check(key), user, password, None);
                None
            }
            None if self.office.accounts.is_empty() => Some(Ok(Identity { name: plain_name(user), ..Default::default() })),
            None => Some(self.check_account(ctx, user, |a| a.password == password).map_err(|d| explain(&failure(d)).to_string())),
        }
    }

    /// Check an NTLM login, like `verify`.
    pub(crate) fn verify_ntlm(&mut self, ctx: &mut Ctx, challenge: &[u8; 8], token: &[u8]) -> Result<Identity, &'static str> {
        let a = ntlm::Login::decode(token).ok_or("52e")?;
        if self.office.accounts.is_empty() && !self.office.directory {
            return Ok(Identity { name: a.user.clone(), ..Default::default() });
        }
        let found = std::cell::Cell::new([0; 16]);
        let who = self.check_account(ctx, &a.user, |x| a.check(challenge, &x.password).map(|k| found.set(k)).is_some())?;
        Ok(Identity { key: found.get(), ..who })
    }

    /// An NTLM login that the directory has to check: pass it on.
    pub(crate) fn relay_ntlm(&mut self, ctx: &mut Ctx, key: ConnKey, token: &[u8], first: bool) -> bool {
        let Some(s) = self.office.directory_server.filter(|_| !self.office.directory) else { return false };
        if first {
            self.ldap_start(ctx, s, LdapJob::Relay(key, token.to_vec()), "", "", None);
        } else if let Some(k) = self.rt.desk.relays.get(&key).copied() {
            let token = token.to_vec();
            self.with_desk(ctx, k, |_, _, d| match &mut d.role {
                Role::Ldap(c) => {
                    c.user = ntlm::Login::decode(&token).map_or(String::new(), |l| l.user);
                    vec![AppAction::Write(c.bind(Some(&token)))]
                }
                _ => vec![],
            });
        }
        true
    }

    // --- directory: client ------------------------------------------------------------

    fn ldap_start(&mut self, ctx: &mut Ctx, server: Ipv4Addr, job: LdapJob, user: &str, password: &str, sink: Option<CommandSink>) {
        let full = if user.contains(['@', '\\']) || self.office.domain.is_empty() || user.is_empty() { user.into() } else { format!("{user}@{}", self.office.domain) };
        let c = LdapClient { job, user: full, password: password.into(), step: 0, found: vec![], key: [0; 16] };
        let job = self.desk_job(ctx, LDAP_PORT, Role::Ldap(Box::new(c)), sink);
        self.desk_go(ctx, job, Ok(server.into()));
    }

    fn ldap_client(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        while let Some((_, op, body)) = next_message(&mut d.rx) {
            let Role::Ldap(c) = &mut d.role else { break };
            let all = ber::all(&body).unwrap_or_default();
            let text = |i: usize| all.get(i).map_or(String::new(), |x: &(u8, &[u8])| String::from_utf8_lossy(x.1).into_owned());
            match op {
                0x61 => {
                    let code = all.first().map_or(-1, |x| ber::number(x.1));
                    match (&c.job, code) {
                        (LdapJob::Relay(k, _), 14) => {
                            self.rt.desk.relays.insert(*k, key);
                            let creds = all.iter().find(|x| x.0 == 0x87).map_or(vec![], |x| x.1.to_vec());
                            self.rt.desk.answers.push((*k, Answer::Challenge(creds)));
                        }
                        (_, 0) => {
                            c.step = 2;
                            if let Some(k) = all.iter().find(|x| x.0 == 0x87).and_then(|x| x.1.try_into().ok()) {
                                c.key = k;
                            }
                            let f = match &c.job {
                                LdapJob::Search(f) => f.clone(),
                                _ => format!("(sAMAccountName={})", plain_name(&c.user)),
                            };
                            out.push(AppAction::Write(c.search(&f, &self.office.domain)));
                        }
                        _ => {
                            let why = explain(&text(2));
                            out.push(AppAction::Close);
                            match &c.job {
                                LdapJob::Check(k) | LdapJob::Relay(k, _) => {
                                    self.rt.desk.answers.push((*k, Answer::Verdict(Err(why.into()))));
                                    self.rt.desk.relays.remove(k);
                                    d.done = true;
                                }
                                LdapJob::Logon => {
                                    ctx.notice(4, "AUTH", format!("{} のログオン失敗: {why}", c.user));
                                    self.desk_finish(ctx, d, format!("ログオンできません: {why}"));
                                }
                                LdapJob::Search(_) => self.desk_finish(ctx, d, format!("ldapsearch: {why}")),
                            }
                        }
                    }
                }
                0x64 => {
                    let attrs = all.get(1).and_then(|x| ber::all(x.1)).unwrap_or_default();
                    let attrs = attrs.iter().filter_map(|a| {
                        let p = ber::all(a.1)?;
                        let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
                        Some((s(p.first()?.1), ber::all(p.get(1)?.1)?.iter().map(|v| s(v.1)).collect()))
                    }).collect();
                    c.found.push((text(0), attrs));
                }
                0x65 => {
                    out.extend([AppAction::Write(message(9, ber::tlv(0x42, &[]))), AppAction::Close]);
                    let get = |n: &str| c.found.first().and_then(|e| e.1.iter().find(|a| a.0 == n)).map_or(vec![], |a| a.1.clone());
                    let who = Identity {
                        name: get("sAMAccountName").first().cloned().unwrap_or(plain_name(&c.user)),
                        full_name: get("displayName").first().cloned().unwrap_or_default(),
                        groups: get("memberOf").iter().map(|g| plain_name(g)).collect(),
                        key: c.key,
                    };
                    match &c.job {
                        LdapJob::Check(k) | LdapJob::Relay(k, _) => {
                            self.rt.desk.answers.push((*k, Answer::Verdict(Ok(who))));
                            self.rt.desk.relays.remove(k);
                            d.done = true;
                        }
                        LdapJob::Logon => {
                            let text = format!("{} ({}) としてドメイン {} にログオンしました。グループ: {}", who.name, who.full_name, self.office.domain, who.groups.join(", "));
                            self.rt.desk.login = Some(Login { user: who.name, password: c.password.clone(), full_name: who.full_name, groups: who.groups, domain: true });
                            self.desk_finish(ctx, d, text);
                        }
                        LdapJob::Search(_) => {
                            let mut s = String::new();
                            for (dn, attrs) in &c.found {
                                let _ = writeln!(s, "dn: {dn}");
                                for (a, v) in attrs.iter().flat_map(|(a, v)| v.iter().map(move |v| (a, v))) {
                                    let _ = writeln!(s, "{a}: {v}");
                                }
                                s.push('\n');
                            }
                            let _ = write!(s, "# {} 件", c.found.len());
                            self.desk_finish(ctx, d, s);
                        }
                    }
                }
                _ => {}
            }
        }
        out
    }

    // --- directory: server --------------------------------------------------------------

    fn entries(&self) -> Vec<Entry> {
        let (dom, base) = (&self.office.domain, dc(&self.office.domain));
        let one = |s: &str| vec![s.to_string()];
        let many = |s: &[&str]| s.iter().map(ToString::to_string).collect::<Vec<_>>();
        let group_dn = |g: &str| format!("CN={g},CN=Users,{base}");
        let mut v: Vec<Entry> = vec![(base.clone(), vec![("objectClass".into(), many(&["top", "domain", "domainDNS"])), ("dc".into(), one(dom.split('.').next().unwrap_or("")))])];
        let mut groups: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for a in &self.office.accounts {
            let dn = group_dn(&a.name);
            let mut at = vec![
                ("objectClass".to_string(), many(&["top", "person", "organizationalPerson", "user"])), ("cn".into(), one(&a.name)), ("uid".into(), one(&a.name)), ("sAMAccountName".into(), one(&a.name)),
                ("userPrincipalName".into(), one(&format!("{}@{dom}", a.name))), ("displayName".into(), one(&a.full_name)), ("mail".into(), one(&format!("{}@{dom}", a.name))),
                ("userAccountControl".into(), one(if a.disabled { "514" } else { "512" })), ("memberOf".into(), a.groups.iter().map(|g| group_dn(g)).collect()),
            ];
            at.retain(|x| x.1.iter().any(|v| !v.is_empty()));
            a.groups.iter().for_each(|g| groups.entry(g).or_default().push(dn.clone()));
            v.push((dn, at));
        }
        for (g, members) in groups {
            v.push((group_dn(g), vec![("objectClass".into(), many(&["top", "group"])), ("cn".into(), one(g)), ("sAMAccountName".into(), one(g)), ("member".into(), members)]));
        }
        v
    }

    fn ldap_serve(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        while let Some((id, op, body)) = next_message(&mut d.rx) {
            let Role::LdapServer { user, challenge } = &mut d.role else { break };
            let all = ber::all(&body).unwrap_or_default();
            let mut send = |op: Vec<u8>| out.push(AppAction::Write(message(id, op)));
            match op {
                0x60 => {
                    let name = all.get(1).map_or(String::new(), |x| String::from_utf8_lossy(x.1).into_owned());
                    let verdict = match all.get(2) {
                        Some((0x80, [])) if name.is_empty() => {
                            *user = None;
                            send(result(0x61, 0, "", None));
                            continue;
                        }
                        Some((0x80, pw)) => {
                            let pw = String::from_utf8_lossy(pw).into_owned();
                            self.check_account(ctx, &name, |a| a.password == pw && !pw.is_empty())
                        }
                        Some((0xa3, sasl)) => {
                            let token = ber::all(sasl).and_then(|p| p.get(1).map(|x| x.1.to_vec())).unwrap_or_default();
                            match (ntlm::find(&token), challenge.take()) {
                                (Some((1, _)), _) => {
                                    let c: [u8; 8] = std::array::from_fn(|_| self.rand() as u8);
                                    *challenge = Some(c);
                                    send(result(0x61, 14, "", Some(&ntlm::challenge(&c, &ctx.dev_name, &self.office.domain))));
                                    continue;
                                }
                                (Some((3, t)), Some(c)) => self.verify_ntlm(ctx, &c, t),
                                _ => {
                                    send(result(0x61, 7, "authMethodNotSupported", None));
                                    continue;
                                }
                            }
                        }
                        _ => Err("52e"),
                    };
                    match verdict {
                        Ok(who) => {
                            ctx.log(Layer::App, format!("ディレクトリ: {} ({}) を確認: 正しい", who.name, key.2));
                            *user = Some(who.name);
                            // (a real member server gets the key through its Netlogon channel)
                            send(result(0x61, 0, "", (who.key != [0; 16]).then_some(&who.key[..])));
                        }
                        Err(e) => {
                            ctx.log(Layer::App, format!("ディレクトリ: {name} ({}) を拒否: {}", key.2, explain(&failure(e))));
                            *user = None;
                            send(result(0x61, 49, &failure(e), None));
                        }
                    }
                }
                0x63 => {
                    let [(_, base), (_, scope), _, _, _, _, (ftag, f), attrs @ ..] = &all[..] else { continue };
                    let base = String::from_utf8_lossy(base).to_lowercase();
                    let scope = ber::number(scope);
                    let root = base.is_empty() && scope == 0;
                    if user.is_none() && !root {
                        send(result(0x65, 1, "000004DC: LdapErr: In order to perform this operation a successful bind must be completed on the connection.", None));
                        continue;
                    }
                    let want: Vec<String> = attrs.first().and_then(|a| ber::all(a.1)).unwrap_or_default().iter().map(|a| String::from_utf8_lossy(a.1).to_lowercase()).collect();
                    let list = if root {
                        let d = &self.office.domain;
                        vec![(String::new(), vec![("defaultNamingContext".to_string(), vec![dc(d)]), ("namingContexts".into(), vec![dc(d)]), ("dnsHostName".into(), vec![format!("{}.{d}", ctx.dev_name)]), ("supportedLDAPVersion".into(), vec!["3".into()]), ("supportedSASLMechanisms".into(), vec!["GSS-SPNEGO".into()])])]
                    } else {
                        self.entries().into_iter().filter(|e| {
                            let dn = e.0.to_lowercase();
                            let parent = dn.split_once(',').map_or("", |x| x.1);
                            (match scope {
                                0 => dn == base,
                                1 => parent == base,
                                _ => dn == base || dn.ends_with(&format!(",{base}")) || base.is_empty(),
                            }) && matches(e, *ftag, f)
                        }).collect()
                    };
                    for (dn, at) in list {
                        let at: Vec<Vec<u8>> = at.iter().filter(|a| want.is_empty() || want.iter().any(|w| w == "*" || *w == a.0.to_lowercase()))
                            .map(|(a, v)| ber::seq(0x30, &[ber::text(a), ber::seq(0x31, &v.iter().map(|x| ber::text(x)).collect::<Vec<_>>())])).collect();
                        send(ber::seq(0x64, &[ber::text(&dn), ber::seq(0x30, &at)]));
                    }
                    send(result(0x65, 0, "", None));
                }
                0x42 => out.push(AppAction::Close),
                0x77 => send(result(0x78, 2, "unsupported extended operation", None)),
                0x50 => {}
                // (the directory is changed in its settings)
                0x66 => send(result(0x67, 53, "", None)),
                0x68 => send(result(0x69, 53, "", None)),
                0x4a => send(result(0x6b, 53, "", None)),
                _ => out.push(AppAction::Close),
            }
        }
        out
    }

    // --- commands ---------------------------------------------------------------------

    /// Who works here: the one who logged in, or the one from the settings.
    pub(crate) fn who(&self) -> (String, String) {
        match &self.rt.desk.login {
            Some(l) => (l.user.clone(), l.password.clone()),
            None => (self.office.user.clone(), self.office.password.clone()),
        }
    }

    pub(crate) fn desk_command(&mut self, ctx: &mut Ctx, sink: CommandSink, words: &[&str]) -> Option<(String, bool)> {
        // (commands that connect end when the connection does)
        let busy = |s: String| (s, true);
        Some(match words {
            ["logon" | "login" | "runas", rest @ ..] if rest.len() != 1 && rest.len() < 3 => {
                let (user, password) = match rest {
                    [u, p] => (u.to_string(), p.to_string()),
                    _ => (self.office.user.clone(), self.office.password.clone()),
                };
                self.rt.desk.login = None;
                match self.office.directory_server {
                    _ if user.is_empty() => ("使い方: logon <ユーザー名> <パスワード>".into(), false),
                    Some(s) => {
                        self.ldap_start(ctx, s, LdapJob::Logon, &user, &password, Some(sink));
                        busy(String::new())
                    }
                    None => {
                        self.rt.desk.login = Some(Login { user: user.clone(), password, ..Default::default() });
                        (format!("{user} としてログオンしました (ドメインには参加していません)"), false)
                    }
                }
            }
            ["logoff" | "logout"] if self.rt.desk.login.is_some() => {
                self.rt.desk.login = None;
                ("ログオフしました".into(), false)
            }
            ["whoami", ..] => (match &self.rt.desk.login {
                Some(l) if l.domain => format!("{}\\{} ({})\nグループ: {}", self.office.domain.split('.').next().unwrap_or(""), l.user, l.full_name, l.groups.join(", ")),
                Some(l) => l.user.clone(),
                None => "ログオンしていません".into(),
            }, false),
            ["ldapsearch", rest @ ..] => {
                let (server, rest) = match rest {
                    [s, r @ ..] if !s.starts_with('(') => (s.parse().ok(), r),
                    r => (self.office.directory_server, r),
                };
                let text = rest.join(" ").replace(['"', '\''], "");
                let f = if text.is_empty() { "(objectClass=*)".into() } else if text.starts_with('(') { text } else { format!("({text})") };
                let (user, password) = self.who();
                match server {
                    Some(s) if filter(&f).is_some() => {
                        self.ldap_start(ctx, s, LdapJob::Search(f), &user, &password, Some(sink));
                        busy(String::new())
                    }
                    _ => ("使い方: ldapsearch [サーバのIPv4] [フィルタ]  例: ldapsearch (memberOf=*) / ldapsearch (&(objectClass=user)(cn=s*))".into(), false),
                }
            }
            _ => return self.mail_command(ctx, sink, words).or_else(|| self.print_command(ctx, sink, words)).or_else(|| self.smb_command(ctx, sink, words)).or_else(|| self.ssh_command(ctx, sink, words)),
        })
    }
}

impl LdapClient {
    fn bind(&mut self, token: Option<&[u8]>) -> Vec<u8> {
        self.step += 1;
        let first = match &self.job {
            LdapJob::Relay(_, t) => Some(token.unwrap_or(t)),
            _ => None,
        };
        let auth = match first {
            Some(t) => ber::seq(0xa3, &[ber::text("GSS-SPNEGO"), ber::tlv(4, t)]),
            None => ber::tlv(0x80, self.password.as_bytes()),
        };
        let name = if first.is_some() { "" } else { self.user.as_str() };
        message(i64::from(self.step), ber::seq(0x60, &[ber::int(2, 3), ber::text(name), auth]))
    }

    fn search(&self, f: &str, domain: &str) -> Vec<u8> {
        let op = ber::seq(0x63, &[
            ber::text(&dc(domain)), ber::int(10, 2), ber::int(10, 0), ber::int(2, 0), ber::int(2, 0), ber::tlv(1, &[0]), filter(f).unwrap_or(ber::tlv(0x87, b"objectClass")), ber::tlv(0x30, &[]),
        ]);
        message(5, op)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_find_entries() {
        let e: Entry = ("CN=sato".into(), vec![("cn".into(), vec!["sato".into()]), ("objectClass".into(), vec!["top".into(), "user".into()])]);
        let hit = |s: &str| {
            let f = filter(s).unwrap();
            let (t, b) = ber::read(&mut Rd(&f)).map(|(t, b)| (t, b.to_vec())).unwrap();
            matches(&e, t, &b)
        };
        assert!(hit("(cn=SATO)") && hit("(cn=*)") && hit("(cn=s*o)") && hit("(&(objectClass=user)(!(cn=x)))") && hit("(|(cn=x)(cn=*at*))"));
        assert!(!hit("(mail=*)") && !hit("(cn=a*)") && !hit("(&(objectClass=user)(cn=x))"));
        assert!(filter("(cn=a").is_none());
        assert_eq!(plain_name("CORP\\sato"), "sato");
        assert_eq!(plain_name("CN=sato,CN=Users,DC=corp"), "sato");
    }
}
