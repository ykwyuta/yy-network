//! A small FTP server and client. FTP opens its data connections on ports
//! that only the control connection mentions, so it shows what the conntrack
//! helper and RELATED are for.

use crate::apps::{App, AppAction};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::resolver::AfterResolve;
use crate::tcp::ConnKey;
use crate::terminal::CommandSink;
use crate::{SimTime, SEC};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

pub const FTP_PORT: u16 = 21;
const DATA_PORT: u16 = 20;
const TIMEOUT: SimTime = 15 * SEC;
pub(crate) const README: &str = "yy-network の FTP サーバです。端末で「echo こんにちは > hello.txt」とするとファイルが増えます。\n";

/// Ports waiting for a data connection, with the control connection.
#[derive(Debug, Default)]
pub(crate) struct FtpRuntime {
    waiting: HashMap<u16, ConnKey>,
}

impl FtpRuntime {
    pub(crate) fn ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.waiting.keys().copied()
    }
    pub(crate) fn forget(&mut self, control: ConnKey) {
        self.waiting.retain(|_, c| *c != control);
    }
}

#[derive(Debug, Default)]
pub struct FtpServer {
    rx: Vec<u8>,
    /// Where the client waits (PORT / EPRT).
    port: Option<(IpAddr, u16)>,
    /// PASV / EPSV came and its data connection was not used yet.
    passive: bool,
    /// The open passive data connection.
    data: Option<ConnKey>,
    /// What to send once the data connection is there.
    outgoing: Option<Vec<u8>>,
    /// STOR: the file being received.
    storing: Option<String>,
    user: String,
    ready: bool,
    /// With a slash at the end, "" at the top.
    dir: String,
}

/// A data connection, on either side.
#[derive(Debug)]
pub struct FtpData {
    control: ConnKey,
    server: bool,
    pub(crate) data: Vec<u8>,
    done: bool,
}

/// What a client is asked to do.
#[derive(Clone, Debug, Default)]
pub struct FtpJob {
    pub path: String,
    pub active: bool,
    /// Name and contents of the file to send.
    pub upload: Option<(String, Vec<u8>)>,
    /// Commands to give first.
    pub quote: Vec<String>,
    pub user: String,
    pub password: String,
}

#[derive(Debug)]
pub struct FtpClient {
    job: FtpJob,
    /// Upload: the data connection, and whether the server said 150.
    data_conn: Option<ConnKey>,
    go: bool,
    sink: Option<CommandSink>,
    started: SimTime,
    rx: Vec<u8>,
    step: Step,
    data: Option<Vec<u8>>,
    /// 226 received.
    complete: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Greeting,
    User,
    Pass,
    Quote,
    Port,
    Transfer,
}

impl FtpClient {
    pub(crate) fn timed_out(&self, now: SimTime) -> bool {
        self.sink.is_some() && now.saturating_sub(self.started) >= TIMEOUT
    }
}

/// Complete lines received so far.
fn lines(rx: &mut Vec<u8>, d: &[u8]) -> Vec<String> {
    rx.extend_from_slice(d);
    let mut v = vec![];
    while let Some(i) = rx.iter().position(|b| *b == b'\n') {
        let l: Vec<u8> = rx.drain(..=i).collect();
        v.push(String::from_utf8_lossy(&l).trim_end().to_string());
    }
    v
}

/// "192,168,1,2,195,80"
fn host_port(s: &str) -> Option<(IpAddr, u16)> {
    let n: Vec<u8> = s.split(',').map(|x| x.trim().parse().ok()).collect::<Option<_>>()?;
    let [a, b, c, d, hi, lo] = n[..] else { return None };
    Some((Ipv4Addr::new(a, b, c, d).into(), u16::from_be_bytes([hi, lo])))
}

fn host_port_text(ip: IpAddr, port: u16) -> String {
    let [hi, lo] = port.to_be_bytes();
    format!("{},{hi},{lo}", ip.to_string().replace('.', ","))
}

/// "|2|2001:db8::1|5282|"
fn extended(s: &str) -> Option<(IpAddr, u16)> {
    let mut p = s.trim().split('|').skip(2);
    Some((p.next()?.parse().ok()?, p.next()?.parse().ok()?))
}

fn write(s: impl Into<String>) -> AppAction {
    AppAction::Write((s.into() + "\r\n").into_bytes())
}

/// The whole name of a file.
fn full(s: &FtpServer, name: &str) -> String {
    match name.strip_prefix('/') {
        Some(n) => n.into(),
        None => format!("{}{name}", s.dir),
    }
}

impl IpNode {
    fn ftp_list(&self, dir: &str) -> String {
        let mut s = String::new();
        if dir.is_empty() && !self.linux.files.contains_key("readme.txt") {
            s = format!("-rw-r--r--  {:>8}  readme.txt\r\n", README.len());
        }
        let mut last = "";
        for (name, text) in &self.linux.files {
            let Some(rest) = name.trim_start_matches('/').strip_prefix(dir) else { continue };
            match rest.split_once('/') {
                Some((d, _)) if d == last => {}
                Some((d, _)) => {
                    last = d;
                    s.push_str(&format!("drwxr-xr-x  {:>8}  {d}\r\n", "-"));
                }
                None => s.push_str(&format!("-rw-r--r--  {:>8}  {rest}\r\n", crate::blob::size(text))),
            }
        }
        s
    }

    pub(crate) fn ftp_file(&self, path: &str) -> Option<String> {
        let name = path.trim_start_matches('/');
        let files = &self.linux.files;
        files.get(name).or_else(|| files.get(path)).cloned().or_else(|| (name == "readme.txt").then(|| README.into()))
    }

    /// Is this port waiting for a data connection?
    pub(crate) fn ftp_accept(&mut self, ctx: &mut Ctx, port: u16) -> Option<App> {
        let control = self.rt.ftp.waiting.remove(&port)?;
        let server = matches!(self.rt.conns.get(&control), Some((_, App::Ftp(_))));
        ctx.log(Layer::App, format!("FTP: ポート {port} でデータ接続を受け付け"));
        Some(App::FtpData(FtpData { control, server, data: vec![], done: false }))
    }

    pub(crate) fn ftp_server(&mut self, ctx: &mut Ctx, key: ConnKey, s: &mut FtpServer, d: &[u8]) -> Vec<AppAction> {
        let mut out = vec![];
        for line in lines(&mut s.rx, d) {
            ctx.log(Layer::App, format!("FTPサーバ ← {line}"));
            let (cmd, arg) = line.split_once(' ').unwrap_or((&line, ""));
            let reply = match cmd.to_ascii_uppercase().as_str() {
                "USER" => {
                    (s.user, s.ready) = (arg.into(), false);
                    write("331 Please specify the password.")
                }
                "PASS" => {
                    let users = &self.services.ftp_users;
                    s.ready = users.is_empty() || users.iter().any(|u| u.split_once(':') == Some((&s.user, arg)));
                    write(if s.ready { "230 Login successful." } else { "530 Login incorrect." })
                }
                "QUIT" => {
                    out.push(write("221 Goodbye."));
                    AppAction::Close
                }
                _ if !s.ready => write("530 Please login with USER and PASS."),
                "SYST" => write("215 UNIX Type: L8"),
                "TYPE" | "NOOP" | "MODE" | "STRU" => write("200 OK."),
                "PWD" => write(format!("257 \"/{}\"", s.dir.trim_end_matches('/'))),
                "CWD" | "CDUP" => {
                    s.dir = match arg {
                        "" | ".." => s.dir.trim_end_matches('/').rsplit_once('/').map_or(String::new(), |x| format!("{}/", x.0)),
                        _ => full(s, &format!("{}/", arg.trim_end_matches('/'))),
                    };
                    s.dir = s.dir.trim_start_matches('/').into();
                    write("250 Directory successfully changed.")
                }
                "SIZE" => match self.ftp_file(&full(s, arg)) {
                    Some(f) => write(format!("213 {}", crate::blob::size(&f))),
                    None => write("550 Could not get file size."),
                },
                "STOR" | "DELE" | "MKD" | "RMD" | "RNFR" | "APPE" if !self.services.file_upload => write("550 Permission denied."),
                "MKD" => write("257 Directory created."), // (directories are part of the names)
                "DELE" => {
                    let gone = self.linux.files.remove(&full(s, arg)).is_some();
                    write(if gone { "250 Delete operation successful." } else { "550 Delete operation failed." })
                }
                "STOR" if arg.is_empty() => write("501 No file name."),
                "STOR" => {
                    s.storing = Some(full(s, arg));
                    if let Some(to) = s.port.take() {
                        let data = FtpData { control: key, server: true, data: vec![], done: false };
                        self.connect_from(ctx, (key.0, DATA_PORT), to, App::FtpData(data));
                        write("150 Ok to send data.")
                    } else if std::mem::take(&mut s.passive) {
                        write("150 Ok to send data.")
                    } else {
                        s.storing = None;
                        write("425 Use PORT or PASV first.")
                    }
                }
                c @ ("PASV" | "EPSV") => {
                    self.rt.ftp.forget(key);
                    (s.port, s.passive, s.data) = (None, true, None);
                    let port = self.ephemeral_port();
                    self.rt.ftp.waiting.insert(port, key);
                    match (c, key.0) {
                        ("PASV", IpAddr::V4(_)) => write(format!("227 Entering Passive Mode ({}).", host_port_text(key.0, port))),
                        ("PASV", _) => write("522 Use EPSV."),
                        _ => write(format!("229 Entering Extended Passive Mode (|||{port}|)")),
                    }
                }
                c @ ("PORT" | "EPRT") => {
                    self.rt.ftp.forget(key);
                    s.passive = false;
                    s.port = if c == "PORT" { host_port(arg) } else { extended(arg) };
                    // (only back to the client itself: no FTP bounce)
                    s.port = s.port.filter(|p| p.0 == key.2 && p.1 >= 1024);
                    write(if s.port.is_some() { format!("200 {c} command successful.") } else { format!("500 Illegal {c} command.") })
                }
                c @ ("RETR" | "LIST" | "NLST") => {
                    let body = if c == "RETR" {
                        self.ftp_file(&full(s, arg))
                    } else {
                        let arg = if arg.is_empty() || arg.starts_with('-') { String::new() } else { format!("{}/", arg.trim_end_matches('/')) };
                        Some(self.ftp_list(&full(s, &arg)))
                    };
                    match body {
                        None => write("550 Failed to open file."),
                        Some(b) => {
                            s.outgoing = Some(crate::blob::unpack(&b));
                            if let Some(to) = s.port.take() {
                                let data = FtpData { control: key, server: true, data: vec![], done: false };
                                ctx.log(Layer::App, format!("FTP: アクティブモード → {}:{} へデータ接続", to.0, to.1));
                                self.connect_from(ctx, (key.0, DATA_PORT), to, App::FtpData(data));
                                write("150 Opening data connection.")
                            } else if std::mem::take(&mut s.passive) {
                                self.ftp_send(s);
                                write("150 Opening data connection.")
                            } else {
                                s.outgoing = None;
                                write("425 Use PORT or PASV first.")
                            }
                        }
                    }
                }
                _ => write("502 Command not implemented."),
            };
            out.push(reply);
        }
        out
    }

    /// Send the file when both it and the passive data connection are ready.
    fn ftp_send(&mut self, s: &mut FtpServer) {
        let Some(data) = s.data.filter(|_| s.outgoing.is_some()) else { return };
        if let Some((conn, _)) = self.rt.conns.get_mut(&data) {
            conn.write(&s.outgoing.take().unwrap());
            conn.close();
        }
        s.data = None;
    }

    pub(crate) fn ftp_data_open(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut FtpData) -> Vec<AppAction> {
        ctx.log(Layer::App, format!("FTP: データ接続 {}:{} ⇄ {}:{} が確立", key.0, key.1, key.2, key.3));
        let mut out = vec![];
        if !d.server {
            if let Some((_, App::FtpClient(c))) = self.rt.conns.get_mut(&d.control) {
                c.data_conn = Some(key);
                if let (true, Some((_, data))) = (c.go, &c.job.upload) {
                    out.extend([AppAction::Write(data.clone()), AppAction::Close]);
                }
            }
            return out;
        }
        if let Some((_, App::Ftp(s))) = self.rt.conns.get_mut(&d.control) {
            match s.outgoing.take() {
                Some(b) => out.push(AppAction::Write(b)),
                None => {
                    s.data = Some(key); // the command comes later
                    return out;
                }
            }
        }
        out.push(AppAction::Close);
        out
    }

    /// The data connection ended: tell the control connection.
    pub(crate) fn ftp_data_done(&mut self, ctx: &mut Ctx, d: &mut FtpData, error: Option<&str>) {
        if std::mem::replace(&mut d.done, true) {
            return;
        }
        let Some((conn, app)) = self.rt.conns.get_mut(&d.control) else { return };
        match app {
            App::Ftp(s) => {
                s.data = None;
                if let (Some(name), None) = (s.storing.take(), error) {
                    ctx.log(Layer::App, format!("FTPサーバ: {name} を保存 ({} bytes)", d.data.len()));
                    self.linux.files.insert(name, crate::blob::pack(&d.data));
                }
                conn.write(if error.is_some() { b"425 Failed to establish connection.\r\n" } else { b"226 Transfer complete.\r\n" });
            }
            App::FtpClient(c) => {
                if let Some(e) = error {
                    let (mut conn, App::FtpClient(mut c)) = self.rt.conns.remove(&d.control).unwrap() else { return };
                    self.ftp_finish(ctx, &mut c, &format!("データ接続: {e}"));
                    conn.close();
                    self.rt.conns.insert(d.control, (conn, App::FtpClient(c)));
                    return;
                }
                c.data = Some(std::mem::take(&mut d.data));
                if c.complete {
                    conn.write(b"QUIT\r\n");
                    self.ftp_done(ctx, d.control);
                }
            }
            _ => {}
        }
    }

    fn ftp_done(&mut self, ctx: &mut Ctx, control: ConnKey) {
        let Some((conn, App::FtpClient(mut c))) = self.rt.conns.remove(&control) else { return };
        self.ftp_finish(ctx, &mut c, "");
        self.rt.conns.insert(control, (conn, App::FtpClient(c)));
    }

    /// Show the result, once.
    pub(crate) fn ftp_finish(&mut self, ctx: &mut Ctx, c: &mut FtpClient, error: &str) {
        self.rt.ftp.waiting.retain(|_, k| self.rt.conns.get(k).is_some_and(|(_, a)| matches!(a, App::Ftp(_))));
        let Some(sink) = c.sink.take() else { return };
        let sent = c.job.upload.as_ref().map(|u| format!("{} を送信しました ({} bytes)", u.0, u.1.len()));
        let text = match c.data.take().filter(|_| c.complete || error.is_empty()) {
            Some(_) if sent.is_some() => sent.unwrap(),
            Some(d) => String::from_utf8_lossy(&d).trim_end().to_string(),
            None => format!("curl: FTP: {error}"),
        };
        self.complete_command(ctx, sink, text);
    }

    /// `curl [-P -] ftp://host[:port]/path`
    pub(crate) fn ftp_start(&mut self, ctx: &mut Ctx, sink: CommandSink, rest: &str, mut job: FtpJob, login: Option<String>) -> (String, bool) {
        let (login, rest) = match rest.rsplit_once('@') {
            Some((l, r)) => (Some(l.to_string()), r),
            None => (login, rest),
        };
        let login = login.unwrap_or_else(|| "anonymous:guest@example.com".into());
        let (user, password) = login.split_once(':').unwrap_or((&login, ""));
        (job.user, job.password) = (user.into(), password.into());
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = match host.strip_prefix('[').and_then(|h| h.split_once(']')) {
            Some((h, p)) => (h, p.strip_prefix(':')),
            None => host.split_once(':').map_or((host, None), |(h, p)| (h, Some(p))),
        };
        let port = port.map_or(Ok(FTP_PORT), str::parse);
        let (Ok(port), false) = (port, host.is_empty()) else {
            return ("使い方: curl [-P -] ftp://<IP|名前>[:ポート]/<ファイル>".into(), false);
        };
        job.path = path.into();
        if let Some((name, _)) = job.upload.as_ref().filter(|_| path.is_empty() || path.ends_with('/')) {
            job.path.push_str(name.trim_start_matches('/'));
        }
        job.quote.reverse();
        let then = AfterResolve::Ftp { port, job, notify: Some(sink) };
        (self.run_target(ctx, host, then), true)
    }

    pub(crate) fn open_ftp(&mut self, ctx: &mut Ctx, dst: IpAddr, port: u16, job: FtpJob, sink: Option<CommandSink>) {
        let client = FtpClient {
            job, data_conn: None, go: false, sink, started: ctx.now, rx: vec![], step: Step::Greeting, data: None, complete: false,
        };
        if self.open_conn(ctx, dst, port, App::FtpClient(Box::new(client))).is_none() {
            if let Some(s) = sink {
                self.complete_command(ctx, s, format!("{dst}:{port}: 宛先への経路がありません"));
            }
        }
    }

    pub(crate) fn ftp_client(&mut self, ctx: &mut Ctx, key: ConnKey, c: &mut FtpClient, d: &[u8]) -> Vec<AppAction> {
        let mut out = vec![];
        let say = |ctx: &mut Ctx, out: &mut Vec<AppAction>, s: String| {
            ctx.log(Layer::App, format!("FTPクライアント → {s}"));
            out.push(write(s));
        };
        for line in lines(&mut c.rx, d) {
            ctx.log(Layer::App, format!("FTPクライアント ← {line}"));
            let code: u16 = line.get(..3).and_then(|x| x.parse().ok()).unwrap_or(0);
            if code >= 400 {
                self.ftp_finish(ctx, c, &line);
                say(ctx, &mut out, "QUIT".into());
                out.push(AppAction::Close);
                return out;
            }
            let path = &c.job.path;
            let fetch = match &c.job.upload {
                Some(_) => format!("STOR {path}"),
                None if path.is_empty() => "LIST".to_string(),
                None if path.ends_with('/') => format!("LIST {path}"),
                None => format!("RETR {path}"),
            };
            match (c.step, code) {
                (Step::Greeting, 220) => {
                    c.step = Step::User;
                    say(ctx, &mut out, format!("USER {}", c.job.user));
                }
                (Step::User, 331) => {
                    c.step = Step::Pass;
                    say(ctx, &mut out, format!("PASS {}", c.job.password));
                }
                (Step::Pass | Step::User | Step::Quote, 200..=299) if !c.job.quote.is_empty() => {
                    c.step = Step::Quote;
                    say(ctx, &mut out, c.job.quote.pop().unwrap());
                }
                (Step::Pass | Step::User | Step::Quote, 200..=299) => {
                    c.step = Step::Port;
                    let cmd = if c.job.active {
                        let port = self.ephemeral_port();
                        self.rt.ftp.waiting.insert(port, key);
                        match key.0 {
                            IpAddr::V4(_) => format!("PORT {}", host_port_text(key.0, port)),
                            _ => format!("EPRT |2|{}|{port}|", key.0),
                        }
                    } else if key.0.is_ipv4() {
                        "PASV".into()
                    } else {
                        "EPSV".into()
                    };
                    say(ctx, &mut out, cmd);
                }
                (Step::Port, 200 | 227 | 229) => {
                    if code != 200 {
                        let inner = line.split_once('(').and_then(|x| x.1.split_once(')')).map_or("", |x| x.0);
                        let to = if code == 227 {
                            host_port(inner)
                        } else {
                            inner.split('|').nth(3).and_then(|p| p.parse().ok()).map(|p| (key.2, p))
                        };
                        let data = FtpData { control: key, server: false, data: vec![], done: false };
                        if to.and_then(|(ip, port)| self.open_conn(ctx, ip, port, App::FtpData(data))).is_none() {
                            self.ftp_finish(ctx, c, &format!("データ接続を開けません: {line}"));
                            out.push(AppAction::Close);
                            return out;
                        }
                    }
                    c.step = Step::Transfer;
                    say(ctx, &mut out, fetch);
                }
                (Step::Transfer, 150) => {
                    c.go = true;
                    let Some((_, data)) = &c.job.upload else { continue };
                    if let Some((conn, _)) = c.data_conn.and_then(|k| self.rt.conns.get_mut(&k)) {
                        conn.write(data);
                        conn.close();
                        self.poll_conn(ctx, c.data_conn.unwrap());
                    }
                }
                (Step::Transfer, 226) => {
                    c.complete = true;
                    if c.data.is_some() {
                        self.ftp_finish(ctx, c, "");
                        say(ctx, &mut out, "QUIT".into());
                    }
                }
                (_, 221) => out.push(AppAction::Close),
                _ => {}
            }
        }
        out
    }
}
