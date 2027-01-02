//! HTTP/1.1 over the simulated TCP stack, optionally protected by rustls.

use crate::apps::{self, AppAction};
use crate::device::Ctx;
use crate::network::Layer;
use crate::tcp::ConnKey;
use crate::terminal::CommandSink;
use crate::{fmt_time, SimTime, SEC};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, Connection, ServerConnection};
use std::io::{Cursor, ErrorKind, Read, Write};
use std::net::IpAddr;
use std::sync::Arc;

pub const HTTP_PORT: u16 = 80;
pub const HTTPS_PORT: u16 = 443;
const HEADER_LIMIT: usize = 16 * 1024;
const OUTPUT_LIMIT: usize = 16 * 1024;
const FETCH_LIMIT: usize = 4 * 1024 * 1024;
const TIMEOUT: SimTime = 30 * SEC;

#[derive(Clone, Debug, Default)]
pub struct WebRequest {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub https: bool,
    pub head: bool,
    pub include_headers: bool,
    /// Sent with POST.
    pub body: Option<Vec<u8>>,
    /// Extra header lines.
    pub headers: Vec<String>,
    /// Ask this proxy (host, port) instead of the server.
    pub proxy: Option<(String, u16)>,
    /// "name:password" for the proxy.
    pub proxy_user: Option<String>,
    /// Who wants the whole answer.
    pub(crate) then: Option<crate::cloud::Then>,
    /// Also trust the authority of the company's gateway.
    pub(crate) corporate_ca: bool,
    /// Trust anybody.
    pub insecure: bool,
}

/// "host:port" of a proxy, with or without "http://".
pub fn parse_proxy(s: &str) -> Option<(String, u16)> {
    let s = s.trim().trim_start_matches("http://").trim_end_matches('/');
    let (host, port) = s.rsplit_once(':').map_or(Some((s, crate::proxy::PROXY_PORT)), |(h, p)| Some((h, p.parse().ok()?)))?;
    (!host.is_empty()).then(|| (host.to_string(), port))
}

impl WebRequest {
    /// The machine to connect to: the proxy or the server itself.
    pub(crate) fn connect_to(&self) -> (String, u16) {
        self.proxy.clone().unwrap_or_else(|| (self.host.clone(), self.port))
    }

    fn proxy_auth(&self) -> String {
        self.proxy_user.as_ref().map(|u| format!("Proxy-Authorization: Basic {}\r\n", crate::proxy::base64(u.as_bytes()))).unwrap_or_default()
    }

    fn connect_request(&self) -> Vec<u8> {
        format!("CONNECT {0}:{1} HTTP/1.1\r\nHost: {0}:{1}\r\n{2}\r\n", self.host, self.port, self.proxy_auth()).into_bytes()
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        if value.bytes().any(|b| b.is_ascii_control()) {
            return Err("URL に制御文字が含まれています".into());
        }
        let url = url::Url::parse(value).map_err(|e| format!("URL: {e}"))?;
        let (https, default_port) = match url.scheme() {
            "http" => (false, HTTP_PORT),
            "https" => (true, HTTPS_PORT),
            _ => return Err("URL は http:// または https:// で指定してください".into()),
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err("URL のユーザー情報には対応していません".into());
        }
        let host = match url.host() {
            Some(url::Host::Domain(name)) => name.trim_end_matches('.').to_string(),
            Some(url::Host::Ipv4(ip)) => ip.to_string(),
            Some(url::Host::Ipv6(ip)) => ip.to_string(),
            None => return Err("URL にホストがありません".into()),
        };
        let mut path = url.path().to_string();
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        Ok(Self {
            host,
            path,
            https,
            port: url.port().unwrap_or(default_port),
            ..Default::default()
        })
    }

    pub(crate) fn protocol(&self) -> &'static str {
        protocol(self.https)
    }

    fn encode(&self) -> Vec<u8> {
        let method = self.method();
        let mut authority = match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(a)) => format!("[{a}]"),
            _ => self.host.clone(),
        };
        if self.port != if self.https { HTTPS_PORT } else { HTTP_PORT } {
            authority.push_str(&format!(":{}", self.port));
        }
        let plain_proxy = self.proxy.is_some() && !self.https;
        let target = if plain_proxy { format!("http://{authority}{}", self.path) } else { self.path.clone() };
        let mut h = format!("{method} {target} HTTP/1.1\r\nHost: {authority}\r\n");
        let given = |n: &str| self.headers.iter().any(|h| h.to_ascii_lowercase().starts_with(n));
        if !given("user-agent:") {
            h.push_str("User-Agent: yy-network\r\n");
        }
        for x in &self.headers {
            h.push_str(&format!("{x}\r\n"));
        }
        if plain_proxy {
            h.push_str(&self.proxy_auth());
        }
        if let Some(b) = &self.body {
            h.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        h.push_str("Connection: close\r\n\r\n");
        let mut h = h.into_bytes();
        h.extend_from_slice(self.body.as_deref().unwrap_or_default());
        h
    }

    fn method(&self) -> &'static str {
        if self.head {
            "HEAD"
        } else if self.body.is_some() {
            "POST"
        } else {
            "GET"
        }
    }
}

fn protocol(https: bool) -> &'static str {
    if https {
        "HTTPS"
    } else {
        "HTTP"
    }
}

#[derive(Debug)]
enum Role {
    Server {
        header: Vec<u8>,
    },
    Client {
        request: WebRequest,
        output: Option<CommandSink>,
        received: usize,
        response: Vec<u8>,
    },
}

#[derive(Debug)]
pub struct WebConnection {
    role: Role,
    tls: Option<Connection>,
    last_progress: SimTime,
    tls_ready: bool,
    tls_peer_closed: bool,
    finished: bool,
    /// Bytes of the proxy's answer to CONNECT, until it is complete.
    connecting: Option<Vec<u8>>,
    /// Server: somebody else answers the requests.
    pub(crate) hold: bool,
    pub(crate) asked: Option<crate::proxy::Request>,
    pub(crate) fetched: Option<(crate::cloud::Then, Result<Vec<u8>, String>)>,
}

impl WebConnection {
    pub(crate) fn server(
        config: Option<Arc<rustls::ServerConfig>>,
        now: SimTime,
    ) -> Result<Self, String> {
        let tls = config
            .map(ServerConnection::new)
            .transpose()
            .map_err(|e| e.to_string())?
            .map(Connection::Server);
        Ok(Self::new(Role::Server { header: vec![] }, tls, now))
    }

    pub(crate) fn client(
        ctx: &Ctx,
        mut request: WebRequest,
        output: Option<CommandSink>,
    ) -> Result<Self, String> {
        if !request.path.starts_with('/')
            || request
                .path
                .bytes()
                .any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err("HTTP パスが不正です".into());
        }
        if request.port == 0
            || request.host.is_empty()
            || request
                .host
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err("HTTP ホストまたはポートが不正です".into());
        }
        request.host = request.host.trim_end_matches('.').to_string();
        let tls = if request.https {
            let name = ServerName::try_from(request.host.clone()).map_err(|e| e.to_string())?;
            Some(Connection::Client(
                ClientConnection::new(ctx.tls.client_config_for(request.corporate_ca, request.insecure)?, name).map_err(|e| e.to_string())?,
            ))
        } else {
            None
        };
        let connecting = (request.https && request.proxy.is_some()).then(Vec::new);
        let mut web = Self::new(
            Role::Client {
                request,
                output,
                received: 0,
                response: vec![],
            },
            tls,
            ctx.now,
        );
        web.connecting = connecting;
        Ok(web)
    }

    fn new(role: Role, mut tls: Option<Connection>, now: SimTime) -> Self {
        if let Some(tls) = &mut tls {
            // The HTTP server bounds each response (including simulated downloads).
            tls.set_buffer_limit(None);
        }
        Self {
            role,
            tls,
            last_progress: now,
            tls_ready: false,
            tls_peer_closed: false,
            finished: false,
            connecting: None,
            hold: false,
            asked: None,
            fetched: None,
        }
    }

    pub(crate) fn label(&self) -> &'static str {
        match (&self.role, self.tls.is_some()) {
            (Role::Server { .. }, false) => "http",
            (Role::Server { .. }, true) => "https",
            (Role::Client { .. }, false) => "http-client",
            (Role::Client { .. }, true) => "https-client",
        }
    }

    pub(crate) fn timed_out(&self, now: SimTime) -> bool {
        !self.finished && now.saturating_sub(self.last_progress) >= TIMEOUT
    }

    pub(crate) fn open(&mut self, ctx: &mut Ctx, key: ConnKey) -> Result<Vec<AppAction>, String> {
        self.last_progress = ctx.now;
        if let (Role::Client { request, .. }, true) = (&self.role, self.connecting.is_some()) {
            let log = AppAction::Log(format!("プロキシ {} に CONNECT {}:{} を依頼", key.2, request.host, request.port));
            return Ok(vec![log, AppAction::Write(request.connect_request())]);
        }
        if let Some(tls) = &mut self.tls {
            return tls_output(tls);
        }
        Ok(self.request_actions(key))
    }

    fn request_actions(&self, key: ConnKey) -> Vec<AppAction> {
        let Role::Client { request, .. } = &self.role else {
            return vec![];
        };
        let method = request.method();
        vec![
            AppAction::Log(format!(
                "{} {method} {} を {}:{} へ送信 (Host {})",
                request.protocol(),
                request.path,
                key.2,
                key.3,
                request.host
            )),
            AppAction::Write(request.encode()),
        ]
    }

    pub(crate) fn data(
        &mut self,
        ctx: &mut Ctx,
        key: ConnKey,
        data: &[u8],
        message: &str,
    ) -> Result<Vec<AppAction>, String> {
        if self.finished {
            return Ok(vec![]);
        }
        self.last_progress = ctx.now;
        if let Some(rx) = &mut self.connecting {
            rx.extend_from_slice(data);
            let Some(end) = rx.windows(4).position(|w| w == b"\r\n\r\n") else { return Ok(vec![]) };
            let rest = rx.split_off(end + 4);
            let status = status_line(rx).unwrap_or("応答なし").to_string();
            self.connecting = None;
            if status.split_whitespace().nth(1) != Some("200") {
                return Err(format!("プロキシが CONNECT を拒否: {status}"));
            }
            let mut out = tls_output(self.tls.as_mut().expect("TLS connection"))?;
            if !rest.is_empty() {
                out.extend(self.data(ctx, key, &rest, message)?);
            }
            return Ok(out);
        }
        let mut actions = Vec::new();
        if self.tls.is_some() {
            let mut plaintext = Vec::new();
            let tls = self.tls.as_mut().expect("TLS connection");
            let mut input = Cursor::new(data);
            while (input.position() as usize) < data.len() {
                if tls.read_tls(&mut input).map_err(|e| e.to_string())? == 0 {
                    break;
                }
                let state = tls.process_new_packets().map_err(|e| e.to_string())?;
                self.tls_peer_closed |= state.peer_has_closed();
                let mut buffer = [0; 4096];
                loop {
                    match tls.reader().read(&mut buffer) {
                        Ok(0) => break,
                        Ok(n) => plaintext.extend_from_slice(&buffer[..n]),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e.to_string()),
                    }
                }
            }
            if !self.tls_ready && !tls.is_handshaking() {
                self.tls_ready = true;
                ctx.log(
                    Layer::App,
                    format!(
                        "HTTPS: TLS ハンドシェイク完了 ({:?})",
                        tls.protocol_version()
                    ),
                );
                actions.extend(self.request_actions(key));
            }
            actions.extend(self.plaintext(ctx, key, &plaintext, message));
            let tls = self.tls.as_mut().expect("TLS connection");
            let mut control = Vec::new();
            for action in actions {
                match action {
                    AppAction::Write(data) => {
                        tls.writer().write_all(&data).map_err(|e| e.to_string())?
                    }
                    AppAction::Close => {
                        tls.send_close_notify();
                        control.push(AppAction::Close);
                    }
                    _ => control.push(action),
                }
            }
            let mut wire = tls_output(tls)?;
            wire.extend(control);
            return Ok(wire);
        }
        Ok(self.plaintext(ctx, key, data, message))
    }

    fn plaintext(&mut self, ctx: &Ctx, key: ConnKey, data: &[u8], message: &str) -> Vec<AppAction> {
        if data.is_empty() {
            return vec![];
        }
        let scheme = protocol(self.tls.is_some());
        match &mut self.role {
            Role::Server { header } if self.hold => {
                header.extend_from_slice(data);
                match crate::proxy::parse(header, key.1) {
                    None => vec![],
                    Some(Ok(r)) => {
                        self.asked = Some(r);
                        vec![]
                    }
                    Some(Err(status)) => {
                        self.finished = true;
                        vec![AppAction::Write(apps::http_error(status)), AppAction::Close]
                    }
                }
            }
            Role::Server { header } => {
                header.extend_from_slice(
                    &data[..data.len().min(HEADER_LIMIT.saturating_sub(header.len()))],
                );
                let line = apps::http_request_complete(header);
                let end = header.windows(4).position(|w| w == b"\r\n\r\n").map_or(header.len(), |p| p + 4);
                let (head, body) = header.split_at(end);
                let wanted = content_length(head).unwrap_or(0);
                if line.is_some() && body.len() < wanted.min(HEADER_LIMIT - head.len().min(HEADER_LIMIT)) {
                    return vec![]; // the rest of a POST
                }
                let text = String::from_utf8_lossy(head);
                let mut extra: Vec<(&str, String)> = text.lines().filter_map(|l| l.split_once(':'))
                    .filter(|h| ["x-forwarded-for", "via"].contains(&h.0.to_ascii_lowercase().as_str()))
                    .map(|h| (if h.0.len() == 3 { "Via (経由したプロキシ)" } else { "X-Forwarded-For (元のクライアント)" }, h.1.trim().to_string()))
                    .collect();
                if !body.is_empty() {
                    extra.push(("受け取った本文", String::from_utf8_lossy(body).into_owned()));
                }
                let (description, response) = if let Some(line) = line {
                    let response = apps::http_response(
                        &ctx.dev_name,
                        key.0,
                        key.2,
                        &line,
                        message,
                        &fmt_time(ctx.now),
                        &extra,
                    );
                    (line, response)
                } else if header.len() >= HEADER_LIMIT {
                    (
                        "ヘッダ上限超過".into(),
                        apps::http_error("431 Request Header Fields Too Large"),
                    )
                } else {
                    return vec![];
                };
                self.finished = true;
                let status = status_line(&response).unwrap_or("HTTP 応答");
                vec![
                    AppAction::Log(format!(
                        "{scheme}サーバ: {description} from {} → {status} ({} bytes)",
                        key.2,
                        response.len()
                    )),
                    AppAction::Write(response),
                    AppAction::Close,
                ]
            }
            Role::Client {
                response, received, request, ..
            } => {
                *received += data.len();
                let limit = if request.then.is_some() { FETCH_LIMIT } else { OUTPUT_LIMIT };
                response.extend_from_slice(
                    &data[..data.len().min(limit.saturating_sub(response.len()))],
                );
                vec![]
            }
        }
    }

    /// Server: the answer to what was asked.
    pub(crate) fn respond(&mut self, key: ConnKey, response: Vec<u8>) -> Vec<AppAction> {
        self.finished = true;
        let status = status_line(&response).unwrap_or("HTTP 応答");
        let mut out = vec![AppAction::Log(format!("{}サーバ: {} へ {status} ({} bytes)", protocol(self.tls.is_some()), key.2, response.len()))];
        match &mut self.tls {
            Some(tls) => {
                let _ = tls.writer().write_all(&response);
                tls.send_close_notify();
                out.extend(tls_output(tls).unwrap_or_default());
            }
            None => out.push(AppAction::Write(response)),
        }
        out.push(AppAction::Close);
        out
    }

    pub(crate) fn encrypted(&self) -> bool {
        self.tls.is_some()
    }

    pub(crate) fn close(&mut self) -> Vec<AppAction> {
        let mut actions = Vec::new();
        if let Some(tls) = &mut self.tls {
            if !tls.is_handshaking() {
                tls.send_close_notify();
            }
            actions.extend(tls_output(tls).unwrap_or_default());
        }
        actions.push(AppAction::Close);
        actions
    }

    pub(crate) fn finish(
        &mut self,
        ctx: &mut Ctx,
        error: Option<&str>,
    ) -> Option<(CommandSink, String)> {
        if self.finished {
            return None;
        }
        self.finished = true;
        let Role::Client {
            request,
            output,
            received,
            response,
        } = &mut self.role
        else {
            if let Some(error) = error {
                ctx.log(
                    Layer::App,
                    format!("{}サーバ: {error}", protocol(self.tls.is_some())),
                );
            }
            return None;
        };
        let header_length = response
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .map(|pos| pos + 4);
        let expected = header_length.and_then(|end| content_length(&response[..end]));
        let incomplete = expected
            .zip(header_length)
            .is_some_and(|(len, end)| !request.head && received.saturating_sub(end) < len);
        let error = error.or_else(|| {
            if status_line(response).is_none() || header_length.is_none() {
                Some("有効な HTTP 応答がありません")
            } else if incomplete {
                Some("HTTP 応答が途中で切断されました")
            } else if self.tls.is_some() && !self.tls_peer_closed && expected.is_none() {
                Some("TLS 接続が正常に終了しませんでした")
            } else {
                None
            }
        });
        if let Some(error) = error {
            let line = format!("{}: {error}", request.protocol());
            ctx.log(Layer::App, line.clone());
            self.fetched = request.then.take().map(|t| (t, Err(error.to_string())));
            return output.take().map(|out| (out, line));
        }
        let status = status_line(response).unwrap_or_default();
        ctx.log(
            Layer::App,
            format!(
                "{}応答受信: {status} ({received} bytes)",
                request.protocol()
            ),
        );
        self.fetched = request.then.take().map(|t| (t, Ok(std::mem::take(response))));
        output.take().map(|out| {
            let body = header_length;
            let data = if request.include_headers || request.head {
                response.as_slice()
            } else {
                body.map_or(&[][..], |pos| &response[pos..])
            };
            let mut text = String::from_utf8_lossy(data).into_owned();
            if *received > response.len() {
                text.push_str("\n… 表示上限に達しました");
            }
            (out, text)
        })
    }
}

fn content_length(header: &[u8]) -> Option<usize> {
    let header = std::str::from_utf8(header).ok()?;
    header
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("Content-Length"))
        .and_then(|(_, value)| value.trim().parse().ok())
}

fn status_line(data: &[u8]) -> Option<&str> {
    let end = data.iter().position(|&b| b == b'\n')?;
    let line = std::str::from_utf8(&data[..end]).ok()?.trim_end();
    line.starts_with("HTTP/").then_some(line)
}

fn tls_output(tls: &mut Connection) -> Result<Vec<AppAction>, String> {
    let mut bytes = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut bytes).map_err(|e| e.to_string())?;
    }
    Ok(if bytes.is_empty() {
        vec![]
    } else {
        vec![AppAction::Write(bytes)]
    })
}
