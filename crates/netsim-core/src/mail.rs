//! Mail: SMTP (RFC 5321) to send and pass on, POP3 (RFC 1939) and IMAP
//! (RFC 3501) to read; all of them with STARTTLS or on ports of their own.

use crate::apps::AppAction;
use crate::desk::{plain_name, Desk, Role, Verdict};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::resolver::AfterResolve;
use crate::tcp::ConnKey;
use crate::terminal::CommandSink;
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;

pub const SMTP_PORT: u16 = 25;
pub const SUBMISSION_PORT: u16 = 587;
pub const POP_PORT: u16 = 110;
pub const IMAP_PORT: u16 = 143;
pub const SMTPS_PORT: u16 = 465;
pub const IMAPS_PORT: u16 = 993;
pub const POPS_PORT: u16 = 995;
const TRIES: u8 = 4;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Mail {
    pub from: String,
    pub to: Vec<String>,
    pub text: String,
    /// For IMAP; an empty folder is the inbox.
    pub folder: String,
    pub uid: u32,
    /// "\\Seen" and so on
    pub flags: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Queued {
    id: u32,
    pub mail: Mail,
    pub to: String,
    tries: u8,
    #[serde(skip)]
    next: SimTime,
    pub problem: String,
    #[serde(skip)]
    busy: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MailRuntime {
    /// user → mails
    pub boxes: BTreeMap<String, Vec<Mail>>,
    pub queue: Vec<Queued>,
    next: u32,
    uid: u32,
    pub log: VecDeque<(SimTime, String)>,
}

impl MailRuntime {
    pub(crate) fn is_empty(&self) -> bool {
        self.boxes.is_empty() && self.queue.is_empty() && self.log.is_empty()
    }
}

#[derive(Debug, Default)]
pub(crate) struct SmtpServer {
    user: Option<String>,
    /// AUTH is being checked.
    waiting: bool,
    from: Option<String>,
    to: Vec<String>,
    data: Option<String>,
}

#[derive(Debug)]
pub(crate) struct Sending {
    mail: Mail,
    login: Option<(String, String)>,
    step: u8,
    /// Recipients answered so far.
    asked: usize,
    /// The other side knows STARTTLS.
    tls: bool,
    /// Passing it on from our queue.
    queued: Option<u32>,
    refused: Vec<String>,
}

#[derive(Debug, Default)]
pub(crate) struct PopServer {
    user: String,
    ok: bool,
    waiting: bool,
    deleted: Vec<usize>,
}

#[derive(Debug, Default)]
pub(crate) struct Fetching {
    user: String,
    password: String,
    step: u8,
    count: usize,
    delete: bool,
    text: String,
}

pub(crate) fn base64(b: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    b.chunks(3).flat_map(|c| {
        let n = c.iter().fold(0u32, |n, x| n << 8 | u32::from(*x)) << (8 * (3 - c.len()));
        (0..4).map(move |i| if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' })
    }).collect()
}

pub(crate) fn unbase64(s: &str) -> Option<Vec<u8>> {
    let mut out = vec![];
    let (mut n, mut bits) = (0u32, 0);
    for c in s.trim().trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        n = n << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
        }
    }
    Some(out)
}

fn address(s: &str) -> String {
    let s = s.split_once(':').map_or(s, |x| x.1).trim();
    s.strip_prefix('<').and_then(|x| x.split('>').next()).unwrap_or(s.split(' ').next().unwrap_or("")).to_string()
}

fn domain(a: &str) -> &str {
    a.rsplit_once('@').map_or("", |x| x.1)
}

/// Lines that begin with a dot get another one.
fn dotted(text: &str) -> String {
    let mut s: String = text.lines().map(|l| format!("{}{l}\r\n", if l.starts_with('.') { "." } else { "" })).collect();
    s.push_str(".\r\n");
    s
}

fn say(s: &str) -> AppAction {
    AppAction::Write(format!("{s}\r\n").into_bytes())
}

impl IpNode {
    fn mail_log(&mut self, ctx: &mut Ctx, text: String) {
        ctx.log(Layer::App, format!("メール: {text}"));
        let log = &mut self.rt.desk.mail.log;
        log.push_back((ctx.now, text));
        while log.len() > 100 {
            log.pop_front();
        }
    }

    fn mail_user(&self, a: &str) -> Option<String> {
        let name = plain_name(a);
        let known = self.office.accounts.is_empty() || self.office.accounts.iter().any(|x| x.name.eq_ignore_ascii_case(&name));
        // (the directory knows the others)
        (known || self.office.directory_server.is_some()).then(|| name.to_lowercase())
    }

    fn accept_mail(&mut self, ctx: &mut Ctx, mail: Mail, to: &str) {
        if domain(to).eq_ignore_ascii_case(&self.office.mail_domain) {
            if let Some(u) = self.mail_user(to) {
                self.mail_log(ctx, format!("{} → {to}: 受信箱に入れた", mail.from));
                self.put_mail(&u, mail);
            }
            return;
        }
        let m = &mut self.rt.desk.mail;
        m.next += 1;
        m.queue.push(Queued { id: m.next, mail, to: to.into(), tries: 0, next: ctx.now, problem: String::new(), busy: false });
    }

    fn put_mail(&mut self, user: &str, mail: Mail) -> u32 {
        let m = &mut self.rt.desk.mail;
        m.uid += 1;
        m.boxes.entry(user.into()).or_default().push(Mail { uid: m.uid, ..mail });
        m.uid
    }

    pub(crate) fn smtp_serve(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        loop {
            if matches!(&d.role, Role::Smtp(s) if s.waiting) {
                break;
            }
            let Some(line) = d.line() else { break };
            let (encrypted, strict) = (d.encrypted(), self.office.require_tls);
            let Role::Smtp(s) = &mut d.role else { break };
            if let Some(data) = &mut s.data {
                if line != "." {
                    data.push_str(line.strip_prefix('.').unwrap_or(&line));
                    data.push('\n');
                    continue;
                }
                let text = format!("Received: from {} by {}; {}\n{}", key.2, ctx.dev_name, self.clock_text(ctx.now), s.data.take().unwrap_or_default());
                let mail = Mail { from: s.from.take().unwrap_or_default(), to: std::mem::take(&mut s.to), text, ..Default::default() };
                for to in mail.to.clone() {
                    self.accept_mail(ctx, mail.clone(), &to);
                }
                out.push(say("250 2.0.0 Ok: queued"));
                continue;
            }
            let upper = line.to_uppercase();
            let reply = match upper.split(' ').next().unwrap_or("") {
                "EHLO" => format!("250-{}\r\n250-SIZE 10485760\r\n250-8BITMIME{}{}\r\n250 ENHANCEDSTATUSCODES", ctx.dev_name,
                    if encrypted { "" } else { "\r\n250-STARTTLS" }, if strict && !encrypted { "" } else { "\r\n250-AUTH PLAIN" }),
                "STARTTLS" if !encrypted => {
                    **s = Default::default();
                    return [out, vec![say("220 2.0.0 Ready to start TLS"), AppAction::StartTls]].concat();
                }
                "AUTH" if strict && !encrypted => "538 5.7.11 Encryption required for requested authentication mechanism".into(),
                "HELO" => format!("250 {}", ctx.dev_name),
                "AUTH" if upper.starts_with("AUTH PLAIN ") => {
                    let b = unbase64(&line[11..]).unwrap_or_default();
                    let text = String::from_utf8_lossy(&b).into_owned();
                    let mut p = text.split('\0').skip(1);
                    let (u, pw) = (p.next().unwrap_or("").to_string(), p.next().unwrap_or("").to_string());
                    s.waiting = true;
                    if let Some(v) = self.verify(ctx, key, &u, &pw) {
                        out.extend(self.smtp_login(ctx, d, v));
                    }
                    continue;
                }
                "AUTH" => "504 5.5.4 Unrecognized authentication type".into(),
                "MAIL" => {
                    s.from = Some(address(&line));
                    s.to.clear();
                    "250 2.1.0 Ok".into()
                }
                "RCPT" if s.from.is_none() => "503 5.5.1 Error: need MAIL command".into(),
                "RCPT" => {
                    let to = address(&line);
                    let here = domain(&to).eq_ignore_ascii_case(&self.office.mail_domain);
                    if here && self.mail_user(&to).is_none() {
                        let text = format!("{to} という宛先はない ({} から)", key.2);
                        self.mail_log(ctx, text);
                        format!("550 5.1.1 <{to}>: Recipient address rejected: User unknown")
                    } else if !here && s.user.is_none() {
                        let text = format!("{} からの中継を拒否: {to} (ログインしていない)", key.2);
                        self.mail_log(ctx, text);
                        format!("554 5.7.1 <{to}>: Relay access denied")
                    } else {
                        s.to.push(to);
                        "250 2.1.5 Ok".into()
                    }
                }
                "DATA" if s.to.is_empty() => "503 5.5.1 Error: need RCPT command".into(),
                "DATA" => {
                    s.data = Some(String::new());
                    "354 End data with <CR><LF>.<CR><LF>".into()
                }
                "RSET" => {
                    (s.from, s.to) = (None, vec![]);
                    "250 2.0.0 Ok".into()
                }
                "NOOP" => "250 2.0.0 Ok".into(),
                "QUIT" => {
                    out.extend([say("221 2.0.0 Bye"), AppAction::Close]);
                    break;
                }
                _ => "502 5.5.2 Error: command not recognized".into(),
            };
            out.push(say(&reply));
        }
        out
    }

    pub(crate) fn smtp_login(&mut self, ctx: &mut Ctx, d: &mut Desk, v: Verdict) -> Vec<AppAction> {
        let Role::Smtp(s) = &mut d.role else { return vec![] };
        s.waiting = false;
        vec![match v {
            Ok(w) => {
                s.user = Some(w.name);
                say("235 2.7.0 Authentication successful")
            }
            Err(e) => {
                self.mail_log(ctx, format!("SMTP のログイン失敗: {e}"));
                say("535 5.7.8 Error: authentication failed")
            }
        }]
    }

    pub(crate) fn smtp_client(&mut self, ctx: &mut Ctx, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        while let Some(line) = d.line() {
            let encrypted = d.encrypted();
            let Role::Send(s) = &mut d.role else { break };
            s.tls |= s.step == 1 && line[3.min(line.len())..].trim_start_matches(['-', ' ']).eq_ignore_ascii_case("STARTTLS");
            if line.as_bytes().get(3) == Some(&b'-') {
                continue;
            }
            let good = line.starts_with(['2', '3']);
            if !good && s.step != 4 {
                out.extend([say("QUIT"), AppAction::Close]);
                let forever = line.starts_with('5');
                let why = if line.starts_with("538") { "サーバが暗号化していないログインを受け付けません".into() } else if s.step == 2 { "メールサーバにログインできません: ユーザー名かパスワードが違う".into() } else { format!("相手のサーバ: {line}") };
                self.sending_failed(ctx, d, &why, forever);
                return out;
            }
            // 0 greeting, 1 EHLO, 2 AUTH, 3 MAIL, 4 RCPT…, 5 DATA, 6 text
            match s.step {
                // (between servers: encrypted if the other one can)
                1 if s.tls && !encrypted && s.queued.is_some() => {
                    out.push(say("STARTTLS"));
                    s.step = 10;
                    continue;
                }
                10 => {
                    out.extend([AppAction::StartTls, say(&format!("EHLO {}", ctx.dev_name))]);
                    s.step = 1;
                    return out;
                }
                0 => out.push(say(&format!("EHLO {}", ctx.dev_name))),
                1 | 2 => match s.login.take().filter(|_| s.step == 1) {
                    Some((u, p)) => out.push(say(&format!("AUTH PLAIN {}", base64(format!("\0{u}\0{p}").as_bytes())))),
                    None => {
                        out.push(say(&format!("MAIL FROM:<{}>", s.mail.from)));
                        s.step = 2;
                    }
                },
                3 => out.push(say(&format!("RCPT TO:<{}>", s.mail.to[0]))),
                4 => {
                    if !good {
                        s.refused.push(line.clone());
                    }
                    s.asked += 1;
                    match s.mail.to.get(s.asked) {
                        Some(t) => {
                            out.push(say(&format!("RCPT TO:<{t}>")));
                            continue;
                        }
                        None if s.refused.len() >= s.mail.to.len() => {
                            out.extend([say("QUIT"), AppAction::Close]);
                            let why = s.refused.join(" / ");
                            self.sending_failed(ctx, d, &why, true);
                            return out;
                        }
                        None => out.push(say("DATA")),
                    }
                }
                5 => out.push(AppAction::Write(dotted(&s.mail.text).into_bytes())),
                _ => {
                    out.extend([say("QUIT"), AppAction::Close]);
                    let (q, to, refused) = (s.queued, s.mail.to.join(", "), s.refused.clone());
                    if let Some(id) = q {
                        self.rt.desk.mail.queue.retain(|x| x.id != id);
                        self.mail_log(ctx, format!("{to}: 相手のサーバに渡した"));
                        d.done = true;
                    } else {
                        let note = if refused.is_empty() { String::new() } else { format!("\n断られた宛先: {}", refused.join(" / ")) };
                        self.desk_finish(ctx, d, format!("{to} に送信しました{note}"));
                    }
                    return out;
                }
            }
            s.step += 1;
        }
        out
    }

    pub(crate) fn sending_failed(&mut self, ctx: &mut Ctx, d: &mut Desk, why: &str, forever: bool) {
        let Role::Send(s) = &d.role else { return };
        let Some(id) = s.queued else {
            return self.desk_finish(ctx, d, format!("送信できません: {why}"));
        };
        d.done = true;
        let Some(q) = self.rt.desk.mail.queue.iter_mut().find(|q| q.id == id) else { return };
        q.busy = false;
        q.tries += 1;
        q.next = ctx.now + ((5 * SEC) << q.tries.min(6));
        q.problem = why.into();
        let give_up = forever || q.tries >= TRIES;
        let (to, mail) = (q.to.clone(), q.mail.clone());
        self.mail_log(ctx, format!("{to}: 送れない ({why}){}", if give_up { " → 差出人に返送" } else { " → 後でもう一度" }));
        if !give_up {
            return;
        }
        self.rt.desk.mail.queue.retain(|q| q.id != id);
        if mail.from.is_empty() {
            return; // (never answer a bounce)
        }
        let text = format!("From: MAILER-DAEMON@{}\nTo: {}\nSubject: 配達できませんでした\n\n{to} に届けられませんでした。\n理由: {why}\n", self.office.mail_domain, mail.from);
        self.accept_mail(ctx, Mail { to: vec![mail.from.clone()], text, ..Default::default() }, &mail.from);
    }

    pub(crate) fn mail_tick(&mut self, ctx: &mut Ctx) {
        let due: Vec<Queued> = self.rt.desk.mail.queue.iter().filter(|q| !q.busy && q.next <= ctx.now).cloned().collect();
        self.imap_idle(ctx);
        for q in due {
            if let Some(x) = self.rt.desk.mail.queue.iter_mut().find(|x| x.id == q.id) {
                x.busy = true;
            }
            let s = Sending { mail: Mail { to: vec![q.to.clone()], ..q.mail }, login: None, step: 0, asked: 0, tls: false, queued: Some(q.id), refused: vec![] };
            let job = self.desk_job(ctx, SMTP_PORT, Role::Send(Box::new(s)), None);
            self.run_target(ctx, domain(&q.to), AfterResolve::Desk { job, mail: true, notify: None });
        }
    }

    // --- POP3 -------------------------------------------------------------------------

    pub(crate) fn pop_serve(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        loop {
            if matches!(&d.role, Role::Pop(p) if p.waiting) {
                break;
            }
            let Some(line) = d.line() else { break };
            let (encrypted, strict) = (d.encrypted(), self.office.require_tls);
            let Role::Pop(p) = &mut d.role else { break };
            let (cmd, arg) = line.split_once(' ').unwrap_or((&line, ""));
            let mails = self.rt.desk.mail.boxes.get(&p.user).filter(|_| p.ok);
            let n = arg.split(' ').next().and_then(|a| a.parse::<usize>().ok()).unwrap_or(0);
            let one = mails.and_then(|m| m.get(n.wrapping_sub(1))).filter(|_| !p.deleted.contains(&n));
            let size = |m: &Mail| m.text.len() + m.text.lines().count();
            let reply = match cmd.to_uppercase().as_str() {
                "CAPA" => format!("+OK\r\nUSER\r\nUIDL\r\n{}.", if encrypted { "" } else { "STLS\r\n" }),
                "STLS" if !encrypted && !p.ok => return [out, vec![say("+OK Begin TLS"), AppAction::StartTls]].concat(),
                "USER" | "PASS" if strict && !encrypted => "-ERR [SYS/PERM] encryption required".into(),
                "USER" if !p.ok => {
                    p.user = plain_name(arg).to_lowercase();
                    "+OK".into()
                }
                "PASS" if !p.ok => {
                    p.waiting = true;
                    let user = p.user.clone();
                    if let Some(v) = self.verify(ctx, key, &user, arg) {
                        out.extend(self.pop_login(ctx, d, v));
                    }
                    continue;
                }
                "QUIT" => {
                    let (user, mut gone) = (p.user.clone(), std::mem::take(&mut p.deleted));
                    gone.sort_unstable();
                    if let Some(m) = self.rt.desk.mail.boxes.get_mut(&user) {
                        for i in gone.into_iter().rev().filter(|i| *i <= m.len()).collect::<Vec<_>>() {
                            m.remove(i - 1);
                        }
                    }
                    out.extend([say("+OK Bye"), AppAction::Close]);
                    break;
                }
                _ if !p.ok => "-ERR login first".into(),
                "STAT" => format!("+OK {} {}", mails.map_or(0, |m| m.len() - p.deleted.len()), mails.map_or(0, |m| m.iter().map(size).sum())),
                "LIST" | "UIDL" if arg.is_empty() => {
                    let mut s = String::from("+OK\r\n");
                    for (i, m) in mails.into_iter().flatten().enumerate().filter(|(i, _)| !p.deleted.contains(&(i + 1))) {
                        let _ = if cmd.eq_ignore_ascii_case("LIST") { write!(s, "{} {}\r\n", i + 1, size(m)) } else { write!(s, "{} yy{:x}\r\n", i + 1, i * 7919 + m.text.len()) };
                    }
                    s + "."
                }
                "LIST" => one.map_or("-ERR no such message".into(), |m| format!("+OK {n} {}", size(m))),
                "RETR" => one.map_or("-ERR no such message".into(), |m| format!("+OK\r\n{}", dotted(&m.text).trim_end())),
                "DELE" if one.is_some() => {
                    p.deleted.push(n);
                    "+OK".into()
                }
                "RSET" => {
                    p.deleted.clear();
                    "+OK".into()
                }
                "NOOP" => "+OK".into(),
                _ => "-ERR unknown command".into(),
            };
            out.push(say(&reply));
        }
        out
    }

    pub(crate) fn pop_login(&mut self, ctx: &mut Ctx, d: &mut Desk, v: Verdict) -> Vec<AppAction> {
        let Role::Pop(p) = &mut d.role else { return vec![] };
        (p.waiting, p.ok) = (false, v.is_ok());
        vec![match v {
            Ok(_) => say("+OK logged in"),
            Err(e) => {
                let text = format!("{} は受信箱を開けない: {e}", p.user);
                self.mail_log(ctx, text);
                say("-ERR [AUTH] authentication failed")
            }
        }]
    }

    pub(crate) fn pop_client(&mut self, ctx: &mut Ctx, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        while let Role::Fetch(f) = &mut d.role {
            // steps: 0 greeting, 1 USER, 2 PASS, 3 STAT, 4 RETR…, 5 DELE…, 6 QUIT
            if f.step == 4 && f.count > 0 {
                // (an answer of many lines)
                let Some(n) = d.rx.windows(5).position(|w| w == b"\r\n.\r\n") else { break };
                let all: Vec<u8> = d.rx.drain(..n + 5).collect();
                let all = String::from_utf8_lossy(&all[..n]).replace('\r', "");
                let body: Vec<&str> = all.lines().skip(1).map(|l| l.strip_prefix('.').unwrap_or(l)).collect();
                let Role::Fetch(f) = &mut d.role else { break };
                let _ = writeln!(f.text, "--- {} ---\n{}", f.count, body.join("\n"));
                let n = f.count;
                f.count -= 1;
                if f.delete {
                    f.step = 5;
                    out.push(say(&format!("DELE {n}")));
                } else {
                    out.push(say(&if f.count > 0 { format!("RETR {}", f.count) } else { "QUIT".into() }));
                }
                continue;
            }
            let Some(line) = d.line() else { break };
            let Role::Fetch(f) = &mut d.role else { break };
            if line.starts_with("-ERR") {
                out.extend([say("QUIT"), AppAction::Close]);
                let why = if line.contains("encryption") { "サーバが暗号化していないログインを受け付けません" } else if f.step <= 2 { "ユーザー名かパスワードが違います" } else { &line };
                self.desk_finish(ctx, d, format!("メールを受信できません: {why}"));
                return out;
            }
            match f.step {
                0 => out.push(say(&format!("USER {}", f.user))),
                1 => out.push(say(&format!("PASS {}", f.password))),
                2 => out.push(say("STAT")),
                3 => {
                    f.count = line.split(' ').nth(1).and_then(|n| n.parse().ok()).unwrap_or(0);
                    f.text = format!("{} 通あります\n", f.count);
                    out.push(say(&if f.count > 0 { format!("RETR {}", f.count) } else { "QUIT".into() }));
                }
                5 if f.count > 0 => {
                    out.push(say(&format!("RETR {}", f.count)));
                    f.step = 4;
                    continue;
                }
                5 => {
                    out.push(say("QUIT"));
                    f.step = 6;
                    continue;
                }
                _ => {
                    out.push(AppAction::Close);
                    let text = std::mem::take(&mut f.text);
                    self.desk_finish(ctx, d, text);
                    return out;
                }
            }
            f.step += 1;
        }
        out
    }

    pub(crate) fn mail_command(&mut self, ctx: &mut Ctx, sink: CommandSink, words: &[&str]) -> Option<(String, bool)> {
        let no_server = || Some(("メールサーバが設定されていません".to_string(), false));
        Some(match words {
            ["mailq"] | ["show", "mail", ..] => (self.show_mail(), false),
            ["mail", to, rest @ ..] if to.contains('@') => {
                let host = self.office.mail_server.clone();
                if host.is_empty() {
                    return no_server();
                }
                let (subject, body) = rest.split_first().unwrap_or((&"(件名なし)", &[]));
                let (user, password) = self.who();
                let dom = [&self.office.mail_domain, &self.office.domain, &self.rt.manage.domain].into_iter().find(|d| !d.is_empty()).cloned().unwrap_or_else(|| domain(to).into());
                let from = format!("{}@{dom}", if user.is_empty() { ctx.dev_name.replace(' ', "-") } else { user.clone() });
                let to: Vec<String> = to.split(',').map(str::to_string).collect();
                let text = format!("Date: {}\nFrom: {from}\nTo: {}\nSubject: {subject}\n\n{}\n", self.clock_text(ctx.now), to.join(", "), body.join(" "));
                let s = Sending { mail: Mail { from, to, text, ..Default::default() }, login: (!user.is_empty()).then_some((user, password)), step: 0, asked: 0, tls: false, queued: None, refused: vec![] };
                (self.desk_connect(ctx, &host, if self.office.secure { SMTPS_PORT } else if s.login.is_some() { SUBMISSION_PORT } else { SMTP_PORT }, Role::Send(Box::new(s)), Some(sink)), true)
            }
            ["mail"] | ["mail", "-d"] | ["mail", "-f", _] => {
                let host = self.office.mail_server.clone();
                if host.is_empty() {
                    return no_server();
                }
                let (user, password) = self.who();
                if user.is_empty() {
                    return Some(("先に logon <ユーザー名> <パスワード> をしてください".into(), false));
                }
                if self.office.imap {
                    let folder = words.get(2).copied().unwrap_or("INBOX").to_string();
                    let c = ImapClient { user, password, folder, delete: words.get(1) == Some(&"-d"), step: 0, text: String::new() };
                    return Some((self.desk_connect(ctx, &host, if self.office.secure { IMAPS_PORT } else { IMAP_PORT }, Role::ImapClient(Box::new(c)), Some(sink)), true));
                }
                let f = Fetching { user, password, delete: words.get(1) == Some(&"-d"), ..Default::default() };
                (self.desk_connect(ctx, &host, if self.office.secure { POPS_PORT } else { POP_PORT }, Role::Fetch(f), Some(sink)), true)
            }
            ["mail", ..] => ("使い方: mail <宛先@ドメイン>[,…] <件名> [本文]  /  mail (受信箱を読む)  /  mail -d (読んで消す)  /  mail -f <フォルダ> (IMAP)".into(), false),
            _ => return None,
        })
    }

    pub fn show_mail(&self) -> String {
        let m = &self.rt.desk.mail;
        let mut s = String::new();
        for (u, b) in &m.boxes {
            let _ = writeln!(s, "{u:<12} {} 通 (未読 {})", b.len(), b.iter().filter(|m| !m.flags.iter().any(|f| f == "\\Seen")).count());
        }
        for q in &m.queue {
            let _ = writeln!(s, "送信待ち {} → {} ({} 回目) {}", q.mail.from, q.to, q.tries + 1, q.problem);
        }
        for (t, x) in m.log.iter().rev().take(20) {
            let _ = writeln!(s, "{} {x}", crate::fmt_time(*t));
        }
        if s.is_empty() { "メールはまだありません\n".into() } else { s }
    }
}

// --- IMAP -----------------------------------------------------------------------------

#[derive(Debug, Default)]
pub(crate) struct ImapServer {
    user: Option<String>,
    /// The login being checked: (name, tag).
    asking: Option<(String, String)>,
    folder: Option<String>,
    read_only: bool,
    /// The mails of the folder as this client knows them, by uid.
    known: Vec<u32>,
    /// "+" was sent for this many literals of the command.
    asked: usize,
    idle: Option<String>,
    plain: Option<String>,
}

#[derive(Debug)]
pub(crate) struct ImapClient {
    user: String,
    password: String,
    folder: String,
    delete: bool,
    step: u8,
    text: String,
}

#[derive(Clone, Debug, PartialEq)]
enum Word {
    Atom(String),
    Text(Vec<u8>),
    List(Vec<Word>),
}

impl Word {
    fn text(&self) -> String {
        match self {
            Word::Atom(s) => s.clone(),
            Word::Text(b) => String::from_utf8_lossy(b).into_owned(),
            Word::List(_) => String::new(),
        }
    }
    fn upper(&self) -> String {
        self.text().to_uppercase()
    }
}

/// Length of the literal a line announces, and whether it comes unasked.
fn literal(line: &[u8]) -> Option<(usize, bool)> {
    let s = std::str::from_utf8(line.strip_suffix(b"}")?.rsplit(|b| *b == b'{').next()?).ok()?;
    Some((s.trim_end_matches('+').parse().ok()?, s.ends_with('+')))
}

/// Ok: the length of the first command. Err: literals that wait for a "+".
fn command_length(rx: &[u8], asked: usize) -> Result<usize, bool> {
    let (mut at, mut n) = (0, 0);
    loop {
        let end = at + rx[at..].windows(2).position(|w| w == b"\r\n").ok_or(false)?;
        let Some((len, free)) = literal(&rx[at..end]) else { return Ok(end + 2) };
        if !free {
            n += 1;
            if n > asked {
                return Err(true);
            }
        }
        at = end + 2 + len;
        if rx.len() < at {
            return Err(false);
        }
    }
}

fn imap_words(s: &mut &[u8]) -> Vec<Word> {
    let mut v = vec![];
    while let Some(&c) = s.first() {
        match c {
            b' ' | b'\r' | b'\n' => *s = &s[1..],
            b')' => {
                *s = &s[1..];
                break;
            }
            b'(' => {
                *s = &s[1..];
                v.push(Word::List(imap_words(s)));
            }
            b'"' => {
                let (mut t, mut i) = (vec![], 1);
                while i < s.len() && s[i] != b'"' {
                    i += usize::from(s[i] == b'\\' && i + 1 < s.len());
                    t.push(s[i]);
                    i += 1;
                }
                *s = &s[(i + 1).min(s.len())..];
                v.push(Word::Text(t));
            }
            _ => {
                let (mut i, mut depth) = (0, 0);
                while i < s.len() && (depth > 0 || !matches!(s[i], b' ' | b'(' | b')' | b'\r')) {
                    depth += i32::from(s[i] == b'[') - i32::from(s[i] == b']');
                    i += 1;
                }
                let atom = &s[..i];
                match literal(atom).filter(|_| atom[0] == b'{') {
                    Some((n, _)) => {
                        let t = s.get(i + 2..i + 2 + n).unwrap_or(&[]).to_vec();
                        *s = &s[(i + 2 + n).min(s.len())..];
                        v.push(Word::Text(t));
                    }
                    None => {
                        v.push(Word::Atom(String::from_utf8_lossy(atom).into_owned()));
                        *s = &s[i.max(1)..];
                    }
                }
            }
        }
    }
    v
}

/// "1:3,7,9:*"
fn in_set(set: &str, n: u32, last: u32) -> bool {
    set.split(',').any(|p| {
        let num = |s: &str| if s == "*" { Some(last) } else { s.parse().ok() };
        match p.split_once(':') {
            Some((a, b)) => num(a).zip(num(b)).is_some_and(|(a, b)| (a.min(b)..=a.max(b)).contains(&n)),
            None => num(p) == Some(n),
        }
    })
}

pub(crate) fn capabilities(encrypted: bool) -> &'static str {
    if encrypted { "IMAP4rev1 LITERAL+ IDLE AUTH=PLAIN" } else { "IMAP4rev1 LITERAL+ IDLE STARTTLS AUTH=PLAIN" }
}

fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn wire(text: &str) -> String {
    text.lines().map(|l| format!("{l}\r\n")).collect()
}

/// (header with the empty line, body)
fn halves(wire: &str) -> (&str, &str) {
    wire.split_once("\r\n\r\n").map_or((wire, ""), |(h, _)| wire.split_at(h.len() + 4))
}

fn header<'a>(wire: &'a str, name: &str) -> Option<&'a str> {
    halves(wire).0.lines().find_map(|l| l.split_once(':').filter(|x| x.0.eq_ignore_ascii_case(name)).map(|x| x.1.trim()))
}

/// "2026-04-01 09:00:00 JST" → "01-Apr-2026 09:00:00 +0900"
fn internal_date(wire: &str) -> String {
    let d = header(wire, "Date").unwrap_or("");
    let m = d.get(5..7).and_then(|m| m.parse::<usize>().ok()).filter(|m| (1..=12).contains(m)).unwrap_or(1);
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][m - 1];
    format!("\"{}-{month}-{} {} +0900\"", d.get(8..10).unwrap_or("01"), d.get(..4).unwrap_or("2026"), d.get(11..19).unwrap_or("00:00:00"))
}

fn envelope(w: &str) -> String {
    let one = |n: &str| header(w, n).map_or("NIL".into(), quoted);
    let people = |n: &str| header(w, n).map_or("NIL".into(), |l| {
        let each = l.split(',').map(|a| {
            let a = a.trim().trim_matches(['<', '>']);
            let (u, h) = a.split_once('@').unwrap_or((a, ""));
            format!("(NIL NIL {} {})", quoted(u), quoted(h))
        });
        format!("({})", each.collect::<String>())
    });
    let from = people("From");
    format!("({} {} {from} {from} {from} {} NIL NIL {} {})", one("Date"), one("Subject"), people("To"), one("In-Reply-To"), one("Message-ID"))
}

/// One item of FETCH; also whether it makes the mail a read one.
fn fetch_item(item: &str, m: &Mail) -> Option<(Vec<u8>, bool)> {
    let w = wire(&m.text);
    let up = item.to_uppercase();
    let plain = |s: String| Some((s.into_bytes(), false));
    Some(match up.as_str() {
        "FLAGS" => return plain(format!("FLAGS ({})", m.flags.join(" "))),
        "UID" => return plain(format!("UID {}", m.uid)),
        "RFC822.SIZE" => return plain(format!("RFC822.SIZE {}", w.len())),
        "INTERNALDATE" => return plain(format!("INTERNALDATE {}", internal_date(&w))),
        "ENVELOPE" => return plain(format!("ENVELOPE {}", envelope(&w))),
        "BODYSTRUCTURE" | "BODY" => {
            let b = halves(&w).1;
            return plain(format!("{up} (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {} {}{})", b.len(), b.lines().count(), if up == "BODY" { "" } else { " NIL NIL NIL" }));
        }
        "RFC822" => ([format!("RFC822 {{{}}}\r\n", w.len()).into_bytes(), w.into_bytes()].concat(), true),
        "RFC822.HEADER" => ([format!("RFC822.HEADER {{{}}}\r\n", halves(&w).0.len()).into_bytes(), halves(&w).0.into()].concat(), false),
        "RFC822.TEXT" => ([format!("RFC822.TEXT {{{}}}\r\n", halves(&w).1.len()).into_bytes(), halves(&w).1.into()].concat(), true),
        _ => {
            let (peek, rest) = match up.strip_prefix("BODY.PEEK[") {
                Some(r) => (true, r),
                None => (false, up.strip_prefix("BODY[")?),
            };
            let (section, part) = rest.split_once(']')?;
            let (head, body) = halves(&w);
            let data: Vec<u8> = match section {
                "" => w.clone().into(),
                "HEADER" | "1.MIME" => head.into(),
                "TEXT" | "1" => body.into(),
                _ => {
                    let (kind, names) = section.split_once(" (")?;
                    let names: Vec<&str> = names.trim_end_matches(')').split(' ').collect();
                    let mut s: String = head.split_inclusive("\r\n").filter(|l| {
                        let known = l.split_once(':').is_some_and(|x| names.iter().any(|n| n.trim_matches('"').eq_ignore_ascii_case(x.0)));
                        *l != "\r\n" && known != kind.ends_with(".NOT")
                    }).collect();
                    s.push_str("\r\n");
                    s.into()
                }
            };
            let (mut from, mut data) = (String::new(), data);
            if let Some((a, n)) = part.trim_matches(['<', '>']).split_once('.').and_then(|(a, n)| Some((a.parse::<usize>().ok()?, n.parse::<usize>().ok()?))) {
                from = format!("<{a}>");
                data = data.into_iter().skip(a).take(n).collect();
            }
            ([format!("BODY[{section}]{from} {{{}}}\r\n", data.len()).into_bytes(), data].concat(), !peek)
        }
    })
}

fn found(keys: &[Word], n: u32, m: &Mail, last: (u32, u32)) -> bool {
    let w = wire(&m.text).to_lowercase();
    let flag = |f: &str| m.flags.iter().any(|x| x.eq_ignore_ascii_case(f));
    let mut it = keys.iter().peekable();
    let mut good = true;
    // (one key, with what belongs to it)
    fn one<'a>(it: &mut impl Iterator<Item = &'a Word>, test: &mut dyn FnMut(&str, &mut dyn FnMut() -> String) -> Option<bool>, whole: &dyn Fn(&[Word]) -> bool) -> Option<bool> {
        match it.next()? {
            Word::List(l) => Some(whole(l)),
            k => {
                let k = k.upper();
                match k.as_str() {
                    "NOT" => one(it, test, whole).map(|x| !x),
                    "OR" => {
                        let (a, b) = (one(it, test, whole)?, one(it, test, whole)?);
                        Some(a || b)
                    }
                    _ => test(&k, &mut || it.next().map_or(String::new(), Word::text)),
                }
            }
        }
    }
    while it.peek().is_some() {
        let mut test = |k: &str, arg: &mut dyn FnMut() -> String| -> Option<bool> {
            let has = |n: &str, v: String| header(&w, n).is_some_and(|h| h.contains(&v.to_lowercase()));
            Some(match k {
                "ALL" | "CHARSET" | "UTF-8" | "US-ASCII" => true,
                "SEEN" | "DELETED" | "FLAGGED" | "ANSWERED" | "DRAFT" => flag(&format!("\\{k}")),
                "UNSEEN" | "UNDELETED" | "UNFLAGGED" | "UNANSWERED" | "UNDRAFT" => !flag(&format!("\\{}", &k[2..])),
                "NEW" | "RECENT" => !flag("\\Seen"),
                "OLD" => flag("\\Seen"),
                "FROM" | "TO" | "SUBJECT" | "CC" | "BCC" => has(k, arg()),
                "HEADER" => {
                    let n = arg();
                    has(&n, arg())
                }
                "BODY" => halves(&w).1.contains(&arg().to_lowercase()),
                "TEXT" => w.contains(&arg().to_lowercase()),
                "UID" => in_set(&arg(), m.uid, last.1),
                "LARGER" => arg().parse().is_ok_and(|n: usize| w.len() > n),
                "SMALLER" => arg().parse().is_ok_and(|n: usize| w.len() < n),
                _ => in_set(k, n, last.0),
            })
        };
        match one(&mut it, &mut test, &|l| found(l, n, m, last)) {
            Some(x) => good &= x,
            None => return false,
        }
    }
    good
}

impl IpNode {
    fn folder(&self, user: &str, folder: &str) -> Vec<&Mail> {
        self.rt.desk.mail.boxes.get(user).into_iter().flatten().filter(|m| m.folder == folder).collect()
    }

    /// Tell the client what changed in its folder.
    fn imap_news(&self, s: &mut ImapServer) -> String {
        let (Some(u), Some(f)) = (&s.user, &s.folder) else { return String::new() };
        let now: Vec<u32> = self.folder(u, f).iter().map(|m| m.uid).collect();
        let mut out = String::new();
        for i in (0..s.known.len()).rev() {
            if !now.contains(&s.known[i]) {
                s.known.remove(i);
                let _ = write!(out, "* {} EXPUNGE\r\n", i + 1);
            }
        }
        if now.len() > s.known.len() {
            let _ = write!(out, "* {} EXISTS\r\n", now.len());
        }
        s.known = now;
        out
    }

    /// Clients that wait (IDLE) hear about new mail at once.
    pub(crate) fn imap_idle(&mut self, ctx: &mut Ctx) {
        let waiting: Vec<ConnKey> = self.rt.conns.iter().filter(|c| matches!(&c.1.1, crate::apps::App::Desk(d) if matches!(&d.role, Role::Imap(s) if s.idle.is_some()))).map(|c| *c.0).collect();
        for k in waiting {
            self.with_desk(ctx, k, |me, _, d| {
                let Role::Imap(s) = &mut d.role else { return vec![] };
                let t = me.imap_news(s);
                if t.is_empty() { vec![] } else { vec![AppAction::Write(t.into_bytes())] }
            });
        }
    }

    pub(crate) fn imap_serve(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        loop {
            let encrypted = d.encrypted();
            let Role::Imap(s) = &mut d.role else { break };
            if s.asking.is_some() {
                break;
            }
            let n = match command_length(&d.rx, s.asked) {
                Ok(n) => n,
                Err(true) => {
                    s.asked += 1;
                    out.push(say("+ OK"));
                    continue;
                }
                Err(false) => break,
            };
            s.asked = 0;
            let line: Vec<u8> = d.rx.drain(..n).collect();
            if let Some(tag) = s.idle.take() {
                let _ = self.imap_news(s);
                out.push(say(&format!("{tag} OK IDLE terminated")));
                continue;
            }
            if let Some(tag) = s.plain.take() {
                let b = unbase64(&String::from_utf8_lossy(&line)).unwrap_or_default();
                let text = String::from_utf8_lossy(&b).into_owned();
                let mut p = text.split('\0').skip(1).map(str::to_string);
                let (u, pw) = (p.next().unwrap_or_default(), p.next().unwrap_or_default());
                out.extend(self.imap_check(ctx, key, d, tag, &u, &pw));
                continue;
            }
            let words = imap_words(&mut &line[..]);
            let [tag, command, args @ ..] = &words[..] else {
                out.push(say("* BAD empty command"));
                continue;
            };
            let (tag, mut command, mut args) = (tag.text(), command.upper(), args);
            let uid = command == "UID" && !args.is_empty();
            if uid {
                (command, args) = (args[0].upper(), &args[1..]);
            }
            let arg = |i: usize| args.get(i).map_or(String::new(), Word::text);
            let folder = |i: usize| Some(arg(i)).filter(|f| !f.eq_ignore_ascii_case("INBOX")).unwrap_or_default();
            let strict = self.office.require_tls && !encrypted;
            let mut text: Vec<u8> = vec![];
            let done = match command.as_str() {
                "CAPABILITY" => {
                    text = format!("* CAPABILITY {}\r\n", capabilities(encrypted)).into();
                    "OK done".to_string()
                }
                "STARTTLS" if !encrypted => return [out, vec![say(&format!("{tag} OK Begin TLS")), AppAction::StartTls]].concat(),
                "LOGIN" | "AUTHENTICATE" if strict => "NO [PRIVACYREQUIRED] encryption required".into(),
                "LOGIN" => {
                    out.extend(self.imap_check(ctx, key, d, tag, &arg(0), &arg(1)));
                    continue;
                }
                "AUTHENTICATE" if arg(0).eq_ignore_ascii_case("PLAIN") => {
                    s.plain = Some(tag);
                    out.push(say("+ "));
                    continue;
                }
                "LOGOUT" => {
                    out.extend([say("* BYE"), say(&format!("{tag} OK bye")), AppAction::Close]);
                    return out;
                }
                "ID" => {
                    text = b"* ID NIL\r\n".to_vec();
                    "OK done".into()
                }
                "NOOP" | "CHECK" => {
                    text = self.imap_news(s).into();
                    "OK done".into()
                }
                _ if s.user.is_none() => "NO login first".into(),
                _ => {
                    let user = s.user.clone().unwrap_or_default();
                    match command.as_str() {
                        "LIST" | "LSUB" => {
                            let mut names: Vec<String> = self.rt.desk.mail.boxes.get(&user).into_iter().flatten().map(|m| m.folder.clone()).filter(|f| !f.is_empty()).collect();
                            names.sort();
                            names.dedup();
                            names.insert(0, "INBOX".into());
                            if arg(1).is_empty() {
                                names = vec![String::new()];
                            }
                            text = names.iter().map(|n| format!("* {command} () \"/\" {}\r\n", quoted(n))).collect::<String>().into();
                            "OK done".into()
                        }
                        "SELECT" | "EXAMINE" => {
                            s.folder = Some(folder(0));
                            s.read_only = command == "EXAMINE";
                            let m = self.folder(&user, &folder(0));
                            s.known = m.iter().map(|m| m.uid).collect();
                            text = format!("* {} EXISTS\r\n* 0 RECENT\r\n* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)] ok\r\n* OK [UIDVALIDITY 1] ok\r\n* OK [UIDNEXT {}] ok\r\n", m.len(), self.rt.desk.mail.uid + 1).into();
                            format!("OK [READ-{}] selected", if s.read_only { "ONLY" } else { "WRITE" })
                        }
                        "STATUS" => {
                            let m = self.folder(&user, &folder(0));
                            let Some(Word::List(what)) = args.get(1) else { continue };
                            let v: Vec<String> = what.iter().map(|w| {
                                let n = match w.upper().as_str() {
                                    "MESSAGES" => m.len() as u32,
                                    "UNSEEN" => m.iter().filter(|m| !m.flags.iter().any(|f| f == "\\Seen")).count() as u32,
                                    "UIDNEXT" => self.rt.desk.mail.uid + 1,
                                    "UIDVALIDITY" => 1,
                                    _ => 0,
                                };
                                format!("{} {n}", w.upper())
                            }).collect();
                            text = format!("* STATUS {} ({})\r\n", quoted(&arg(0)), v.join(" ")).into();
                            "OK done".into()
                        }
                        // (a folder is there when a mail is in it)
                        "CREATE" | "SUBSCRIBE" | "UNSUBSCRIBE" => "OK done".into(),
                        "DELETE" => {
                            let f = folder(0);
                            if let Some(b) = self.rt.desk.mail.boxes.get_mut(&user).filter(|_| !f.is_empty()) {
                                b.retain(|m| m.folder != f);
                            }
                            "OK done".into()
                        }
                        "RENAME" => {
                            let (from, to) = (folder(0), folder(1));
                            self.rt.desk.mail.boxes.entry(user).or_default().iter_mut().filter(|m| m.folder == from).for_each(|m| m.folder = to.clone());
                            "OK done".into()
                        }
                        "APPEND" => {
                            let flags = args.iter().find_map(|w| if let Word::List(l) = w { Some(l.iter().map(Word::text).collect()) } else { None }).unwrap_or_default();
                            let body = String::from_utf8_lossy(match args.last() { Some(Word::Text(b)) => b, _ => &[] }).replace('\r', "");
                            let id = self.put_mail(&user, Mail { text: body, folder: folder(0), flags, ..Default::default() });
                            let Role::Imap(s) = &mut d.role else { break };
                            text = self.imap_news(s).into();
                            format!("OK [APPENDUID 1 {id}] done")
                        }
                        "IDLE" => {
                            s.idle = Some(tag);
                            out.push(say("+ idling"));
                            continue;
                        }
                        _ if s.folder.is_none() => "BAD select a folder first".into(),
                        "CLOSE" | "EXPUNGE" | "UNSELECT" => {
                            let f = s.folder.clone().unwrap_or_default();
                            if command != "UNSELECT" && !s.read_only {
                                self.rt.desk.mail.boxes.entry(user).or_default().retain(|m| m.folder != f || !m.flags.iter().any(|x| x == "\\Deleted"));
                            }
                            if command == "EXPUNGE" {
                                text = self.imap_news(s).into();
                            } else {
                                s.folder = None;
                            }
                            "OK done".into()
                        }
                        "SEARCH" => {
                            let all = self.folder(&user, s.folder.as_deref().unwrap_or(""));
                            let last = (all.len() as u32, all.last().map_or(0, |m| m.uid));
                            let hits: String = all.iter().enumerate().filter(|(i, m)| found(args, *i as u32 + 1, m, last)).map(|(i, m)| format!(" {}", if uid { m.uid } else { i as u32 + 1 })).collect();
                            text = format!("* SEARCH{hits}\r\n").into();
                            "OK done".into()
                        }
                        "FETCH" | "STORE" | "COPY" | "MOVE" => {
                            let (f, ro) = (s.folder.clone().unwrap_or_default(), s.read_only);
                            let known = s.known.clone();
                            let last = (known.len() as u32, known.last().copied().unwrap_or(0));
                            let all = self.rt.desk.mail.boxes.entry(user.clone()).or_default();
                            let mut copies = vec![];
                            let silent = arg(1).to_uppercase().ends_with(".SILENT");
                            let mut items: Vec<String> = match args.get(1) {
                                Some(Word::List(l)) => l.iter().map(Word::text).collect(),
                                Some(w) => vec![w.text()],
                                None => vec![],
                            };
                            match items.first().map(|i| i.to_uppercase()).as_deref() {
                                Some("ALL") => items = ["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE"].map(String::from).into(),
                                Some("FAST") => items = ["FLAGS", "INTERNALDATE", "RFC822.SIZE"].map(String::from).into(),
                                Some("FULL") => items = ["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY"].map(String::from).into(),
                                _ => {}
                            }
                            if uid && !items.iter().any(|i| i.eq_ignore_ascii_case("UID")) {
                                items.insert(0, "UID".into());
                            }
                            for m in all.iter_mut().filter(|m| m.folder == f) {
                                let Some(n) = known.iter().position(|u| *u == m.uid).map(|i| i as u32 + 1) else { continue };
                                if !in_set(&arg(0), if uid { m.uid } else { n }, if uid { last.1 } else { last.0 }) {
                                    continue;
                                }
                                match command.as_str() {
                                    "FETCH" => {
                                        let parts: Vec<(Vec<u8>, bool)> = items.iter().filter_map(|i| fetch_item(i, m)).collect();
                                        text.extend(format!("* {n} FETCH (").bytes());
                                        text.extend(parts.iter().map(|p| p.0.clone()).collect::<Vec<_>>().join(&b' '));
                                        if parts.iter().any(|p| p.1) && !ro && !m.flags.iter().any(|f| f == "\\Seen") {
                                            m.flags.push("\\Seen".into());
                                            text.extend(format!(" FLAGS ({})", m.flags.join(" ")).bytes());
                                        }
                                        text.extend(b")\r\n");
                                    }
                                    "STORE" => {
                                        let new: Vec<String> = match args.get(2) {
                                            Some(Word::List(l)) => l.iter().map(Word::text).collect(),
                                            _ => args[2.min(args.len())..].iter().map(Word::text).collect(),
                                        };
                                        match arg(1).as_bytes().first() {
                                            _ if ro => {}
                                            Some(b'-') => m.flags.retain(|f| !new.contains(f)),
                                            Some(b'+') => new.into_iter().for_each(|f| if !m.flags.contains(&f) { m.flags.push(f) }),
                                            _ => m.flags = new,
                                        }
                                        if !silent {
                                            text.extend(format!("* {n} FETCH ({}FLAGS ({}))\r\n", if uid { format!("UID {} ", m.uid) } else { String::new() }, m.flags.join(" ")).bytes());
                                        }
                                    }
                                    _ => {
                                        copies.push(Mail { folder: folder(1), ..m.clone() });
                                        if command == "MOVE" && !ro {
                                            m.folder = "\0".into();
                                        }
                                    }
                                }
                            }
                            all.retain(|m| m.folder != "\0");
                            for c in copies {
                                self.put_mail(&user, c);
                            }
                            if command == "MOVE" {
                                text = self.imap_news(s).into();
                            }
                            "OK done".into()
                        }
                        _ => "BAD unknown command".into(),
                    }
                }
            };
            text.extend(format!("{tag} {done}\r\n").bytes());
            out.push(AppAction::Write(text));
        }
        out
    }

    fn imap_check(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk, tag: String, user: &str, password: &str) -> Vec<AppAction> {
        let Role::Imap(s) = &mut d.role else { return vec![] };
        s.asking = Some((plain_name(user).to_lowercase(), tag));
        match self.verify(ctx, key, user, password) {
            Some(v) => self.imap_answer(ctx, d, v),
            None => vec![],
        }
    }

    fn imap_answer(&mut self, ctx: &mut Ctx, d: &mut Desk, v: Verdict) -> Vec<AppAction> {
        let Role::Imap(s) = &mut d.role else { return vec![] };
        let Some((user, tag)) = s.asking.take() else { return vec![] };
        vec![say(&match v {
            Ok(_) => {
                s.user = Some(user);
                format!("{tag} OK logged in")
            }
            Err(e) => {
                self.mail_log(ctx, format!("{user} は受信箱を開けない (IMAP): {e}"));
                format!("{tag} NO [AUTHENTICATIONFAILED] wrong name or password")
            }
        })]
    }

    pub(crate) fn imap_login(&mut self, ctx: &mut Ctx, d: &mut Desk, v: Verdict) -> Vec<AppAction> {
        self.imap_answer(ctx, d, v)
    }

    pub(crate) fn imap_client(&mut self, ctx: &mut Ctx, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        loop {
            let Role::ImapClient(c) = &mut d.role else { break };
            // steps: 0 greeting, 1 LOGIN, 2 SELECT, 3 FETCH, 4 STORE, 5 EXPUNGE, 6 LOGOUT
            let end = if c.step == 0 {
                d.rx.windows(2).position(|w| w == b"\r\n").map(|n| (0, n))
            } else {
                let tag = format!("a{} ", c.step).into_bytes();
                let at = if d.rx.starts_with(&tag) { Some(0) } else { d.rx.windows(tag.len() + 2).position(|w| w.starts_with(b"\r\n") && w.ends_with(&tag)).map(|n| n + 2) };
                at.and_then(|a| Some((a, a + d.rx[a..].windows(2).position(|w| w == b"\r\n")?)))
            };
            let Some((at, end)) = end else { break };
            let all: Vec<u8> = d.rx.drain(..end + 2).collect();
            let answer = String::from_utf8_lossy(&all[at..end]).into_owned();
            let data = &all[..at];
            if c.step > 0 && !answer.contains(" OK") {
                let why = match c.step {
                    _ if answer.contains("PRIVACYREQUIRED") => "サーバが暗号化していないログインを受け付けません".to_string(),
                    1 => "ユーザー名かパスワードが違います".into(),
                    _ => answer,
                };
                out.extend([say("z LOGOUT"), AppAction::Close]);
                self.desk_finish(ctx, d, format!("メールを受信できません: {why}"));
                return out;
            }
            c.step += 1;
            let next = match c.step {
                1 => format!("LOGIN {} {}", quoted(&c.user), quoted(&c.password)),
                2 => format!("SELECT {}", quoted(&c.folder)),
                3 => {
                    let n: u32 = String::from_utf8_lossy(data).lines().find_map(|l| l.strip_prefix("* ")?.strip_suffix(" EXISTS")?.parse().ok()).unwrap_or(0);
                    c.text = format!("{n} 通あります\n");
                    if n == 0 {
                        c.step = 6;
                        "LOGOUT".into()
                    } else {
                        "FETCH 1:* (FLAGS BODY.PEEK[])".into()
                    }
                }
                4 => {
                    for w in imap_words(&mut &data[..]) {
                        let Word::List(l) = w else { continue };
                        let seen = l.iter().any(|w| matches!(w, Word::List(f) if f.iter().any(|f| f.text() == "\\Seen")));
                        if let Some(Word::Text(b)) = l.last() {
                            let _ = writeln!(c.text, "--- {} ---\n{}", if seen { "既読" } else { "未読" }, String::from_utf8_lossy(b).replace('\r', "").trim_end());
                        }
                    }
                    format!("STORE 1:* +FLAGS.SILENT ({})", if c.delete { "\\Deleted" } else { "\\Seen" })
                }
                5 if c.delete => "EXPUNGE".into(),
                5 | 6 => {
                    c.step = 6;
                    "LOGOUT".into()
                }
                _ => {
                    out.push(AppAction::Close);
                    let text = std::mem::take(&mut c.text);
                    self.desk_finish(ctx, d, text);
                    return out;
                }
            };
            out.push(say(&format!("a{} {next}", c.step)));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base64_round_trip() {
        for s in ["", "a", "ab", "abc", "\0sato\0pw"] {
            assert_eq!(unbase64(&base64(s.as_bytes())).unwrap(), s.as_bytes());
        }
        assert_eq!(base64(b"ab"), "YWI=");
    }
}
