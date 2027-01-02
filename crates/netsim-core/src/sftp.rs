//! Files over SSH: SFTP version 3 (draft-ietf-secsh-filexfer-02), which is
//! also what today's `scp` speaks.

use crate::blob;
use crate::decode::Rd;
use crate::ssh::{string, text, word};
use std::collections::BTreeMap;

const OK: u32 = 0;
const EOF: u32 = 1;
const NO_FILE: u32 = 2;
const FAILURE: u32 = 4;
const UNSUPPORTED: u32 = 8;
const BLOCK: usize = 30_000;
const LIMIT: usize = 4 << 20;

type Files = BTreeMap<String, String>;

#[derive(Debug)]
enum Handle {
    File { name: String, data: Vec<u8>, changed: bool },
    Folder { list: Vec<(String, Option<usize>)>, done: bool },
}

#[derive(Debug, Default)]
pub(crate) struct Server {
    rx: Vec<u8>,
    handles: BTreeMap<u32, Handle>,
    next: u32,
}

fn packet(body: Vec<u8>) -> Vec<u8> {
    let mut b = vec![];
    text(&mut b, &body);
    b
}

fn next(rx: &mut Vec<u8>) -> Option<Vec<u8>> {
    let n = u32::from_be_bytes(rx.get(..4)?.try_into().unwrap()) as usize;
    (rx.len() >= n + 4 && n > 0).then(|| rx.drain(..n + 4).skip(4).collect())
}

fn attributes(size: Option<usize>) -> Vec<u8> {
    let mode: u32 = if size.is_some() { 0o100_644 } else { 0o40_755 };
    [&13u32.to_be_bytes()[..], &(size.unwrap_or(0) as u64).to_be_bytes(), &mode.to_be_bytes(), &1_735_500_000u32.to_be_bytes(), &1_735_500_000u32.to_be_bytes()].concat()
}

/// Without "." and "..", and without slashes around it.
fn clean(path: &str) -> String {
    let mut v: Vec<&str> = vec![];
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => _ = v.pop(),
            p => v.push(p),
        }
    }
    v.join("/")
}

/// The key under which a file is kept, if it is there.
fn key(files: &Files, name: &str) -> Option<String> {
    [name.to_string(), format!("/{name}")].into_iter().find(|n| files.contains_key(n))
}

fn folder(files: &Files, name: &str) -> Vec<(String, Option<usize>)> {
    let mut v: BTreeMap<String, Option<usize>> = BTreeMap::new();
    let here = if name.is_empty() { String::new() } else { format!("{name}/") };
    for (f, t) in files {
        let Some(rest) = f.trim_start_matches('/').strip_prefix(&here) else { continue };
        match rest.split_once('/') {
            Some((d, _)) => _ = v.insert(d.into(), None),
            None if rest != ".folder" => _ = v.insert(rest.into(), Some(blob::size(t))),
            None => {}
        }
    }
    v.into_iter().collect()
}

/// Some(None): a folder.
fn look(files: &Files, name: &str) -> Option<Option<usize>> {
    match key(files, name) {
        Some(k) => Some(Some(blob::size(&files[&k]))),
        None => (name.is_empty() || files.keys().any(|f| f.trim_start_matches('/').starts_with(&format!("{name}/")))).then_some(None),
    }
}

impl Server {
    /// What to send back, and lines for the log.
    pub fn feed(&mut self, data: &[u8], files: &mut Files) -> (Vec<u8>, Vec<String>) {
        self.rx.extend(data);
        let (mut out, mut log) = (vec![], vec![]);
        while let Some(p) = next(&mut self.rx) {
            out.extend(packet(self.answer(&p, files, &mut log).unwrap_or_else(|| status(&p, FAILURE))));
        }
        (out, log)
    }

    fn open(&mut self, id: &[u8], h: Handle) -> Vec<u8> {
        self.next += 1;
        self.handles.insert(self.next, h);
        let mut b = [&[102], id].concat();
        text(&mut b, &self.next.to_be_bytes());
        b
    }

    fn answer(&mut self, p: &[u8], files: &mut Files, log: &mut Vec<String>) -> Option<Vec<u8>> {
        if p[0] == 1 {
            return Some([&[2][..], &3u32.to_be_bytes()].concat());
        }
        let id = p.get(1..5)?;
        let mut r = Rd(&p[5..]);
        let say = |code| Some(status(p, code));
        // (requests about an open file come with its handle)
        let mut handle = 0;
        let mut name = String::new();
        if matches!(p[0], 4..=6 | 8 | 10 | 12) {
            handle = u32::from_be_bytes(string(&mut r)?.try_into().ok()?);
        } else {
            name = clean(&word(&mut r)?);
        }
        let names = |list: &[(String, Option<usize>)]| {
            let mut b = [&[104], id, &(list.len() as u32).to_be_bytes()].concat();
            for (n, size) in list {
                text(&mut b, n.as_bytes());
                text(&mut b, format!("{} 1 user user {:>8} Dec 30 2024 {n}", if size.is_some() { "-rw-r--r--" } else { "drwxr-xr-x" }, size.unwrap_or(0)).as_bytes());
                b.extend(attributes(*size));
            }
            b
        };
        match p[0] {
            3 => {
                // 1 read, 2 write, 4 append, 8 create, 16 truncate, 32 only if new
                let flags = r.u32()?;
                let old = key(files, &name);
                if (old.is_none() && flags & 8 == 0) || matches!(look(files, &name), Some(None)) {
                    return say(NO_FILE);
                }
                if old.is_some() && flags & 32 != 0 {
                    return say(FAILURE);
                }
                let data = old.as_ref().filter(|_| flags & 16 == 0).map_or(vec![], |k| blob::unpack(&files[k]));
                let changed = flags & 16 != 0 || old.is_none();
                Some(self.open(id, Handle::File { name: old.unwrap_or(name), data, changed }))
            }
            4 => {
                if let Some(Handle::File { name, data, changed: true }) = self.handles.remove(&handle) {
                    log.push(format!("{name} を保存 ({} バイト)", data.len()));
                    files.insert(name, blob::pack(&data));
                }
                say(OK)
            }
            5 => {
                let (from, n) = ((u64::from(r.u32()?) << 32 | u64::from(r.u32()?)) as usize, r.u32()? as usize);
                let Some(Handle::File { data, .. }) = self.handles.get(&handle) else { return say(FAILURE) };
                match data.get(from..).filter(|d| !d.is_empty()) {
                    Some(d) => {
                        let mut b = [&[103], id].concat();
                        text(&mut b, &d[..n.min(d.len()).min(BLOCK)]);
                        Some(b)
                    }
                    None => say(EOF),
                }
            }
            6 => {
                let from = (u64::from(r.u32()?) << 32 | u64::from(r.u32()?)) as usize;
                let new = string(&mut r)?;
                let Some(Handle::File { data, changed, .. }) = self.handles.get_mut(&handle) else { return say(FAILURE) };
                if from.saturating_add(new.len()) > LIMIT {
                    return say(FAILURE);
                }
                data.resize(data.len().max(from + new.len()), 0);
                data[from..from + new.len()].copy_from_slice(new);
                *changed = true;
                say(OK)
            }
            7 | 17 => match look(files, &name) {
                Some(size) => Some([&[105], id, &attributes(size)].concat()),
                None => say(NO_FILE),
            },
            8 => match self.handles.get(&handle) {
                Some(Handle::File { data, .. }) => Some([&[105], id, &attributes(Some(data.len()))].concat()),
                _ => Some([&[105], id, &attributes(None)].concat()),
            },
            9 | 10 => say(OK),
            11 => match look(files, &name) {
                Some(None) => {
                    let list = folder(files, &name);
                    Some(self.open(id, Handle::Folder { list, done: false }))
                }
                _ => say(NO_FILE),
            },
            12 => match self.handles.get_mut(&handle) {
                Some(Handle::Folder { list, done }) if !*done && !list.is_empty() => {
                    *done = true;
                    Some(names(list))
                }
                _ => say(EOF),
            },
            13 => match key(files, &name) {
                Some(k) => {
                    files.remove(&k);
                    log.push(format!("{k} を削除"));
                    say(OK)
                }
                None => say(NO_FILE),
            },
            14 if look(files, &name).is_none() => {
                files.insert(format!("{name}/.folder"), String::new());
                say(OK)
            }
            15 if folder(files, &name).is_empty() => say(if files.remove(&format!("{name}/.folder")).is_some() { OK } else { NO_FILE }),
            14 | 15 => say(FAILURE),
            16 => Some(names(&[(format!("/{name}"), None)])),
            18 => {
                let to = clean(&word(&mut r)?);
                let moved: Vec<String> = files.keys().filter(|f| f.trim_start_matches('/') == name || f.trim_start_matches('/').starts_with(&format!("{name}/"))).cloned().collect();
                if moved.is_empty() || look(files, &to).is_some() {
                    return say(FAILURE);
                }
                for f in moved {
                    let rest = f.trim_start_matches('/')[name.len()..].to_string();
                    if let Some(t) = files.remove(&f) {
                        files.insert(format!("{to}{rest}"), t);
                    }
                }
                log.push(format!("{name} → {to}"));
                say(OK)
            }
            _ => say(UNSUPPORTED),
        }
    }
}

fn status(p: &[u8], code: u32) -> Vec<u8> {
    let mut b = [&[101], p.get(1..5).unwrap_or(&[0; 4]), &code.to_be_bytes()].concat();
    text(&mut b, match code { OK => b"Success", EOF => b"End of file", NO_FILE => b"No such file", UNSUPPORTED => b"Operation unsupported", _ => b"Failure" });
    text(&mut b, b"");
    b
}

// --- client -------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Goal {
    List(String),
    /// (there, here)
    Get(String, String),
    Put(String, Vec<u8>),
}

#[derive(Debug)]
pub(crate) struct Client {
    goal: Goal,
    rx: Vec<u8>,
    handle: Vec<u8>,
    data: Vec<u8>,
    sent: usize,
    /// The file was opened.
    open: bool,
}

pub(crate) enum Step {
    Send(Vec<u8>),
    /// A file came.
    Done(String, Option<(String, Vec<u8>)>),
}

impl Client {
    pub fn new(goal: Goal) -> Client {
        Client { goal, rx: vec![], handle: vec![], data: vec![], sent: 0, open: false }
    }
    pub fn start() -> Vec<u8> {
        packet([&[1][..], &3u32.to_be_bytes()].concat())
    }
    fn ask(&self, kind: u8, rest: &[u8]) -> Step {
        let mut b = vec![kind, 0, 0, 0, 1];
        text(&mut b, &self.handle);
        b.extend(rest);
        Step::Send(packet(b))
    }
    fn more(&mut self) -> Step {
        match &self.goal {
            Goal::List(_) => self.ask(12, &[]),
            Goal::Get(..) => self.ask(5, &[&(self.data.len() as u64).to_be_bytes()[..], &(BLOCK as u32).to_be_bytes()].concat()),
            Goal::Put(_, d) if self.sent < d.len() => {
                let part = &d[self.sent..(self.sent + BLOCK).min(d.len())];
                let mut b = (self.sent as u64).to_be_bytes().to_vec();
                text(&mut b, part);
                let s = self.ask(6, &b);
                self.sent += part.len();
                s
            }
            Goal::Put(..) => {
                self.sent = usize::MAX;
                self.ask(4, &[])
            }
        }
    }
    pub fn feed(&mut self, data: &[u8]) -> Option<Step> {
        self.rx.extend(data);
        let p = next(&mut self.rx)?;
        let done = |s: String| Some(Step::Done(s, None));
        Some(match p[0] {
            2 => {
                let mut b = vec![if matches!(self.goal, Goal::List(_)) { 11 } else { 3 }, 0, 0, 0, 1];
                match &self.goal {
                    Goal::List(n) => text(&mut b, if n.is_empty() { b"." } else { n.as_bytes() }),
                    Goal::Get(n, _) => {
                        text(&mut b, n.as_bytes());
                        b.extend([1u32.to_be_bytes(), [0; 4]].concat());
                    }
                    Goal::Put(n, _) => {
                        text(&mut b, n.as_bytes());
                        b.extend([0x1au32.to_be_bytes(), [0; 4]].concat());
                    }
                }
                Step::Send(packet(b))
            }
            102 => {
                self.handle = string(&mut Rd(&p[5..]))?.to_vec();
                self.open = true;
                self.more()
            }
            103 => {
                self.data.extend(string(&mut Rd(&p[5..]))?);
                self.more()
            }
            104 => {
                let mut r = Rd(&p[5..]);
                let mut s = String::new();
                for _ in 0..r.u32()? {
                    string(&mut r)?;
                    s.push_str(&word(&mut r)?);
                    s.push('\n');
                    let flags = r.u32()?;
                    r.take([8, 8, 4, 8].iter().enumerate().filter(|(i, _)| flags & 1 << i != 0).map(|x| x.1).sum())?;
                }
                return done(s);
            }
            101 => {
                let code = Rd(&p[5..]).u32()?;
                match (code, &self.goal) {
                    (OK, Goal::Put(n, d)) if self.sent == usize::MAX => return done(format!("{n} に送りました ({} バイト)", d.len())),
                    (OK, _) => self.more(),
                    (EOF, Goal::Get(from, to)) if self.open => return Some(Step::Done(format!("{from} を取得 ({} バイト) → {to}", self.data.len()), Some((to.clone(), std::mem::take(&mut self.data))))),
                    (EOF, _) => return done("(空のフォルダ)".into()),
                    (NO_FILE, _) => return done("そのようなファイルはありません".into()),
                    _ => return done("サーバに断られました".into()),
                }
            }
            _ => return done("sftp: わからない応答".into()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(goal: Goal, files: &mut Files) -> (String, Option<(String, Vec<u8>)>) {
        let (mut s, mut c) = (Server::default(), Client::new(goal));
        let mut m = Client::start();
        for _ in 0..50 {
            match c.feed(&s.feed(&m, files).0).unwrap() {
                Step::Send(b) => m = b,
                Step::Done(t, f) => return (t, f),
            }
        }
        panic!()
    }

    #[test]
    fn files_go_both_ways() {
        let mut files = Files::new();
        let data: Vec<u8> = (0..100_000u32).map(|i| (i * 7) as u8).collect();
        assert!(run(Goal::Put("a/b.bin".into(), data.clone()), &mut files).0.contains("100000"));
        assert_eq!(run(Goal::Get("/a/../a/b.bin".into(), "x".into()), &mut files).1, Some(("x".into(), data)));
        assert!(run(Goal::List("a".into()), &mut files).0.contains("b.bin"));
        assert!(run(Goal::Get("none".into(), "x".into()), &mut files).0.contains("ありません"));
    }
}
