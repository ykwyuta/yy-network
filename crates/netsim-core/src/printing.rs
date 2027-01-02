//! Printers: raw data on port 9100 and IPP (RFC 8010/8011) over HTTP.

use crate::apps::AppAction;
use crate::decode::Rd;
use crate::desk::{Desk, Role};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::tcp::ConnKey;
use crate::terminal::CommandSink;
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

pub const IPP_PORT: u16 = 631;
pub const RAW_PORT: u16 = 9100;
const LINES: usize = 60;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Printer {
    pub pages_per_minute: u32,
    /// Sheets in the tray.
    pub paper: u32,
}

impl Default for Printer {
    fn default() -> Self {
        Printer { pages_per_minute: 30, paper: 250 }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Job {
    pub id: u32,
    pub user: String,
    pub name: String,
    pub pages: u32,
    pub printed: u32,
    pub text: String,
    pub since: SimTime,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PrintRuntime {
    pub queue: Vec<Job>,
    /// What lies in the tray, newest last.
    pub done: Vec<Job>,
    next: u32,
    next_page: SimTime,
    empty: bool,
}

#[derive(Debug)]
pub(crate) struct Printing {
    pub raw: bool,
    host: String,
    user: String,
    name: String,
    /// None: only ask for the state.
    data: Option<Vec<u8>>,
    copies: u32,
}

fn attr(b: &mut Vec<u8>, tag: u8, name: &str, v: &[u8]) {
    b.push(tag);
    b.extend((name.len() as u16).to_be_bytes());
    b.extend(name.as_bytes());
    b.extend((v.len() as u16).to_be_bytes());
    b.extend(v);
}

/// (operation or status, attributes, data)
fn ipp(b: &[u8]) -> Option<(u16, Vec<(String, Vec<u8>)>, &[u8])> {
    let mut r = Rd(b);
    r.u16()?;
    let op = r.u16()?;
    r.u32()?;
    let mut v = vec![];
    loop {
        match r.u8()? {
            3 => return Some((op, v, r.0)),
            0..=15 => {}
            _ => {
                let n = usize::from(r.u16()?);
                let name = String::from_utf8_lossy(r.take(n)?).into_owned();
                let n = usize::from(r.u16()?);
                v.push((name, r.take(n)?.to_vec()));
            }
        }
    }
}

fn http_body(rx: &[u8]) -> Option<(String, Vec<u8>)> {
    let n = rx.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&rx[..n]).into_owned();
    let len = head.lines().find_map(|l| l.split_once(':').filter(|x| x.0.eq_ignore_ascii_case("content-length"))?.1.trim().parse().ok()).unwrap_or(0usize);
    Some((head, rx.get(n + 4..n + 4 + len)?.to_vec()))
}

impl IpNode {
    pub(crate) fn print_job(&mut self, ctx: &mut Ctx, user: &str, name: &str, data: Vec<u8>, copies: u32) -> u32 {
        let text = String::from_utf8_lossy(&data).into_owned();
        let pages = (text.lines().count().div_ceil(LINES).max(1) as u32).saturating_mul(copies.clamp(1, 999));
        let rt = &mut self.rt.desk.printing;
        rt.next += 1;
        let id = rt.next;
        if rt.queue.is_empty() {
            rt.next_page = ctx.now + SEC;
        }
        rt.queue.push(Job { id, user: user.into(), name: name.into(), pages, printed: 0, text, since: ctx.now });
        ctx.log(Layer::App, format!("プリンタ: ジョブ {id} 「{name}」 ({user}, {pages} ページ) を受け付け"));
        id
    }

    pub(crate) fn printer_tick(&mut self, ctx: &mut Ctx) {
        let Some(p) = &mut self.office.printer else { return };
        let rt = &mut self.rt.desk.printing;
        let Some(job) = rt.queue.first_mut().filter(|_| ctx.now >= rt.next_page) else { return };
        if p.paper == 0 {
            if !std::mem::replace(&mut rt.empty, true) {
                ctx.notice(4, "PRINTER", "用紙切れ: 補給するまで印刷が止まる");
            }
            return;
        }
        if std::mem::take(&mut rt.empty) {
            ctx.notice(5, "PRINTER", "用紙が補給された → 印刷を再開");
        }
        p.paper -= 1;
        job.printed += 1;
        rt.next_page = ctx.now + 60 * SEC / SimTime::from(p.pages_per_minute.max(1));
        if job.printed >= job.pages {
            let j = rt.queue.remove(0);
            ctx.log(Layer::App, format!("プリンタ: ジョブ {} 「{}」 を印刷完了 ({} ページ, 残りの用紙 {})", j.id, j.name, j.pages, p.paper));
            rt.done.push(j);
            if rt.done.len() > 50 {
                rt.done.remove(0);
            }
        }
    }

    pub(crate) fn ipp_serve(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let Some((head, body)) = http_body(&d.rx) else {
            return if d.rx.len() > 4 << 20 { vec![AppAction::Close] } else { vec![] };
        };
        d.rx.clear();
        let Some((op, attrs, data)) = ipp(&body).filter(|_| head.starts_with("POST ")) else {
            return vec![AppAction::Write(crate::apps::http_error("400 Bad Request")), AppAction::Close];
        };
        let get = |n: &str| attrs.iter().find(|a| a.0 == n).map(|a| String::from_utf8_lossy(&a.1).into_owned());
        let request = Rd(&body[4..8]).u32().unwrap_or(0);
        let mut b = vec![1, 1];
        let mut group = vec![1];
        attr(&mut group, 0x47, "attributes-charset", b"utf-8");
        attr(&mut group, 0x48, "attributes-natural-language", b"ja");
        let status: u16 = match op {
            // Print-Job
            2 => {
                let copies = attrs.iter().find(|a| a.0 == "copies").and_then(|a| Rd(&a.1).u32()).unwrap_or(1);
                let id = self.print_job(ctx, &get("requesting-user-name").unwrap_or(key.2.to_string()), &get("job-name").unwrap_or("無題".into()), data.to_vec(), copies);
                group.push(2);
                attr(&mut group, 0x21, "job-id", &id.to_be_bytes());
                attr(&mut group, 0x45, "job-uri", format!("ipp://{}/jobs/{id}", key.0).as_bytes());
                attr(&mut group, 0x23, "job-state", &3u32.to_be_bytes());
                0
            }
            // Validate-Job
            4 => 0,
            // Get-Jobs
            10 => {
                for j in &self.rt.desk.printing.queue {
                    group.push(2);
                    attr(&mut group, 0x21, "job-id", &j.id.to_be_bytes());
                    attr(&mut group, 0x42, "job-name", j.name.as_bytes());
                    attr(&mut group, 0x42, "job-originating-user-name", j.user.as_bytes());
                    attr(&mut group, 0x21, "job-media-sheets", &j.pages.to_be_bytes());
                    attr(&mut group, 0x21, "job-media-sheets-completed", &j.printed.to_be_bytes());
                }
                0
            }
            // Get-Printer-Attributes
            11 => {
                let (rt, paper) = (&self.rt.desk.printing, self.office.printer.as_ref().map_or(0, |p| p.paper));
                group.push(4);
                attr(&mut group, 0x42, "printer-name", ctx.dev_name.as_bytes());
                attr(&mut group, 0x45, "printer-uri-supported", format!("ipp://{}:{IPP_PORT}/ipp/print", key.0).as_bytes());
                attr(&mut group, 0x23, "printer-state", &(if rt.queue.is_empty() { 3u32 } else if paper == 0 { 5 } else { 4 }).to_be_bytes());
                attr(&mut group, 0x44, "printer-state-reasons", if paper == 0 { b"media-empty" } else { b"none" });
                attr(&mut group, 0x21, "queued-job-count", &(rt.queue.len() as u32).to_be_bytes());
                attr(&mut group, 0x22, "printer-is-accepting-jobs", &[1]);
                attr(&mut group, 0x49, "document-format-supported", b"text/plain");
                attr(&mut group, 0x44, "ipp-versions-supported", b"1.1");
                for (i, o) in [2u32, 4, 10, 11].iter().enumerate() {
                    attr(&mut group, 0x23, if i == 0 { "operations-supported" } else { "" }, &o.to_be_bytes());
                }
                0
            }
            _ => 0x501,
        };
        b.extend(status.to_be_bytes());
        b.extend(request.to_be_bytes());
        b.extend(group);
        b.push(3);
        let mut r = format!("HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len()).into_bytes();
        r.extend(b);
        vec![AppAction::Write(r), AppAction::Close]
    }

    pub(crate) fn print_open(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let Role::Print(p) = &mut d.role else { return vec![] };
        if p.raw {
            let data = p.data.take().unwrap_or_default();
            let text = format!("{} バイトを {}:{RAW_PORT} に送りました", data.len(), key.2);
            self.desk_finish(ctx, d, text);
            return vec![AppAction::Write(data), AppAction::Close];
        }
        let op: u16 = if p.data.is_some() { 2 } else { 10 };
        let mut b = vec![1, 1];
        b.extend(op.to_be_bytes());
        b.extend(1u32.to_be_bytes());
        b.push(1);
        attr(&mut b, 0x47, "attributes-charset", b"utf-8");
        attr(&mut b, 0x48, "attributes-natural-language", b"ja");
        attr(&mut b, 0x45, "printer-uri", format!("ipp://{}/ipp/print", p.host).as_bytes());
        attr(&mut b, 0x42, "requesting-user-name", p.user.as_bytes());
        if p.data.is_some() {
            attr(&mut b, 0x42, "job-name", p.name.as_bytes());
            attr(&mut b, 0x49, "document-format", b"text/plain");
            b.push(2);
            attr(&mut b, 0x21, "copies", &p.copies.to_be_bytes());
        }
        b.push(3);
        b.extend(p.data.iter().flatten());
        let mut r = format!("POST /ipp/print HTTP/1.1\r\nHost: {}:{IPP_PORT}\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n", p.host, b.len()).into_bytes();
        r.extend(b);
        vec![AppAction::Write(r)]
    }

    pub(crate) fn print_reply(&mut self, ctx: &mut Ctx, d: &mut Desk) -> Vec<AppAction> {
        let Some((_, body)) = http_body(&d.rx) else { return vec![] };
        let Role::Print(p) = &d.role else { return vec![] };
        let text = match ipp(&body) {
            Some((0..=0xff, attrs, _)) => {
                let list = |n: &str| attrs.iter().filter(|a| a.0 == n).map(|a| a.1.clone()).collect::<Vec<_>>();
                let num = |b: &[u8]| Rd(b).u32().unwrap_or(0);
                let ids = list("job-id");
                if p.data.is_some() {
                    format!("ジョブ {} として受け付けられました", ids.first().map_or(0, |b| num(b)))
                } else if ids.is_empty() {
                    "印刷待ちのジョブはありません".into()
                } else {
                    let (names, users, all, now) = (list("job-name"), list("job-originating-user-name"), list("job-media-sheets"), list("job-media-sheets-completed"));
                    let s = |v: &Vec<Vec<u8>>, i: usize| v.get(i).map_or(String::new(), |b| String::from_utf8_lossy(b).into_owned());
                    let n = |v: &Vec<Vec<u8>>, i: usize| v.get(i).map_or(0, |b| num(b));
                    ids.iter().enumerate().map(|(i, b)| format!("{:>4} {:<10} {} ({}/{} ページ)", num(b), s(&users, i), s(&names, i), n(&now, i), n(&all, i))).collect::<Vec<_>>().join("\n")
                }
            }
            _ => "プリンタに断られました".into(),
        };
        self.desk_finish(ctx, d, text);
        vec![AppAction::Close]
    }

    pub(crate) fn print_command(&mut self, ctx: &mut Ctx, sink: CommandSink, words: &[&str]) -> Option<(String, bool)> {
        let usage = "使い方: lp -h <プリンタ> [-n 部数] [--raw] <ファイル>  /  lpstat -h <プリンタ>";
        let (cmd, mut rest) = words.split_first()?;
        if !matches!(*cmd, "lp" | "lpr" | "lpstat" | "lpq") {
            return match words {
                ["show", "printer" | "print", ..] if self.office.printer.is_some() => Some((self.show_printer(), false)),
                _ => None,
            };
        }
        let (mut host, mut copies, mut raw, mut file) = ("", 1, false, "");
        while let Some((w, r)) = rest.split_first() {
            rest = r;
            match (*w, r.first()) {
                ("-h" | "-H" | "-d", Some(h)) => (host, rest) = (h, &r[1..]),
                ("-n", Some(n)) => (copies, rest) = (n.parse().unwrap_or(1), &r[1..]),
                ("--raw", _) => raw = true,
                _ => file = w,
            }
        }
        let job = matches!(*cmd, "lp" | "lpr");
        if host.is_empty() || (job && file.is_empty()) {
            return Some((usage.into(), false));
        }
        let data = if job {
            match self.file(file) {
                Some(t) => Some(crate::blob::unpack(&t)),
                None => return Some((format!("{file} というファイルはありません"), false)),
            }
        } else {
            None
        };
        let user = Some(self.who().0).filter(|u| !u.is_empty()).unwrap_or(ctx.dev_name.clone());
        let p = Printing { raw, host: host.into(), user, name: file.into(), data, copies };
        Some((self.desk_connect(ctx, host, if raw { RAW_PORT } else { IPP_PORT }, Role::Print(Box::new(p)), Some(sink)), true))
    }

    pub fn show_printer(&self) -> String {
        let Some(p) = &self.office.printer else { return "プリンタではありません\n".into() };
        let rt = &self.rt.desk.printing;
        let mut s = format!("用紙 {} 枚 / {} ページ毎分{}\n", p.paper, p.pages_per_minute, if p.paper == 0 { " ★用紙切れ" } else { "" });
        for j in &rt.queue {
            let _ = writeln!(s, "待ち   {:>4} {:<10} {} ({}/{} ページ)", j.id, j.user, j.name, j.printed, j.pages);
        }
        for j in rt.done.iter().rev().take(20) {
            let _ = writeln!(s, "印刷済 {:>4} {:<10} {} ({} ページ)", j.id, j.user, j.name, j.pages);
        }
        s
    }
}
