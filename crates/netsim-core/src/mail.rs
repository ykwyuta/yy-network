//! Mail: SMTP (RFC 5321) to send and pass on, POP3 (RFC 1939) to fetch.

use crate::apps::AppAction;
use crate::desk::{plain_name, Desk, Role, Verdict};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::resolver::AfterResolve;
use crate::tcp::ConnKey;
use crate::terminal::CommandSink;
use crate::{SimTime, SEC};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;

pub const SMTP_PORT: u16 = 25;
pub const SUBMISSION_PORT: u16 = 587;
pub const POP_PORT: u16 = 110;
const TRIES: u8 = 4;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mail {
    pub from: String,
    pub to: Vec<String>,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct Queued {
    id: u32,
    pub mail: Mail,
    pub to: String,
    tries: u8,
    next: SimTime,
    pub problem: String,
    busy: bool,
}

#[derive(Debug, Default)]
pub struct MailRuntime {
    /// user → mails
    pub boxes: BTreeMap<String, Vec<Mail>>,
    pub queue: Vec<Queued>,
    next: u32,
    pub log: VecDeque<(SimTime, String)>,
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

fn unbase64(s: &str) -> Option<Vec<u8>> {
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
                self.rt.desk.mail.boxes.entry(u).or_default().push(mail);
            }
            return;
        }
        let m = &mut self.rt.desk.mail;
        m.next += 1;
        m.queue.push(Queued { id: m.next, mail, to: to.into(), tries: 0, next: ctx.now, problem: String::new(), busy: false });
    }

    pub(crate) fn smtp_serve(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        loop {
            if matches!(&d.role, Role::Smtp(s) if s.waiting) {
                break;
            }
            let Some(line) = d.line() else { break };
            let Role::Smtp(s) = &mut d.role else { break };
            if let Some(data) = &mut s.data {
                if line != "." {
                    data.push_str(line.strip_prefix('.').unwrap_or(&line));
                    data.push('\n');
                    continue;
                }
                let text = format!("Received: from {} by {}; {}\n{}", key.2, ctx.dev_name, self.clock_text(ctx.now), s.data.take().unwrap_or_default());
                let mail = Mail { from: s.from.take().unwrap_or_default(), to: std::mem::take(&mut s.to), text };
                for to in mail.to.clone() {
                    self.accept_mail(ctx, mail.clone(), &to);
                }
                out.push(say("250 2.0.0 Ok: queued"));
                continue;
            }
            let upper = line.to_uppercase();
            let reply = match upper.split(' ').next().unwrap_or("") {
                "EHLO" => format!("250-{}\r\n250-SIZE 10485760\r\n250-8BITMIME\r\n250 AUTH PLAIN", ctx.dev_name),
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
            let Role::Send(s) = &mut d.role else { break };
            if line.as_bytes().get(3) == Some(&b'-') {
                continue;
            }
            let good = line.starts_with(['2', '3']);
            if !good && s.step != 4 {
                out.extend([say("QUIT"), AppAction::Close]);
                let forever = line.starts_with('5');
                let why = if s.step == 2 { "メールサーバにログインできません: ユーザー名かパスワードが違う".into() } else { format!("相手のサーバ: {line}") };
                self.sending_failed(ctx, d, &why, forever);
                return out;
            }
            // 0 greeting, 1 EHLO, 2 AUTH, 3 MAIL, 4 RCPT…, 5 DATA, 6 text
            match s.step {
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
        q.next = ctx.now + (5 * SEC << q.tries.min(6));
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
        self.accept_mail(ctx, Mail { from: String::new(), to: vec![mail.from.clone()], text }, &mail.from);
    }

    pub(crate) fn mail_tick(&mut self, ctx: &mut Ctx) {
        let due: Vec<Queued> = self.rt.desk.mail.queue.iter().filter(|q| !q.busy && q.next <= ctx.now).cloned().collect();
        for q in due {
            if let Some(x) = self.rt.desk.mail.queue.iter_mut().find(|x| x.id == q.id) {
                x.busy = true;
            }
            let s = Sending { mail: Mail { to: vec![q.to.clone()], ..q.mail }, login: None, step: 0, asked: 0, queued: Some(q.id), refused: vec![] };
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
            let Role::Pop(p) = &mut d.role else { break };
            let (cmd, arg) = line.split_once(' ').unwrap_or((&line, ""));
            let mails = self.rt.desk.mail.boxes.get(&p.user).filter(|_| p.ok);
            let n = arg.split(' ').next().and_then(|a| a.parse::<usize>().ok()).unwrap_or(0);
            let one = mails.and_then(|m| m.get(n.wrapping_sub(1))).filter(|_| !p.deleted.contains(&n));
            let size = |m: &Mail| m.text.len() + m.text.lines().count();
            let reply = match cmd.to_uppercase().as_str() {
                "CAPA" => "+OK\r\nUSER\r\nUIDL\r\n.".into(),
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
        loop {
            let Role::Fetch(f) = &mut d.role else { break };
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
                let why = if f.step <= 2 { "ユーザー名かパスワードが違います" } else { &line };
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
                let s = Sending { mail: Mail { from, to, text }, login: (!user.is_empty()).then_some((user, password)), step: 0, asked: 0, queued: None, refused: vec![] };
                (self.desk_connect(ctx, &host, if s.login.is_some() { SUBMISSION_PORT } else { SMTP_PORT }, Role::Send(Box::new(s)), Some(sink)), true)
            }
            ["mail"] | ["mail", "-d"] => {
                let host = self.office.mail_server.clone();
                if host.is_empty() {
                    return no_server();
                }
                let (user, password) = self.who();
                if user.is_empty() {
                    return Some(("先に logon <ユーザー名> <パスワード> をしてください".into(), false));
                }
                let f = Fetching { user, password, delete: words.len() > 1, ..Default::default() };
                (self.desk_connect(ctx, &host, POP_PORT, Role::Fetch(f), Some(sink)), true)
            }
            ["mail", ..] => ("使い方: mail <宛先@ドメイン>[,…] <件名> [本文]  /  mail (受信箱を読む)  /  mail -d (読んで消す)".into(), false),
            _ => return None,
        })
    }

    pub fn show_mail(&self) -> String {
        let m = &self.rt.desk.mail;
        let mut s = String::new();
        for (u, b) in &m.boxes {
            let _ = writeln!(s, "{u:<12} {} 通", b.len());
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
