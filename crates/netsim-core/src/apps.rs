//! Application-layer programs that run on top of the simulated TCP stack.



#[derive(Debug)]
pub enum App {
    DnsServer { rx: Vec<u8> },
    DnsClient {
        rx: Vec<u8>,
        query: crate::dns::DnsMessage,
        transaction: crate::resolver::DnsTransaction,
        transfer: Vec<crate::dns::Rr>,
    },
    /// RFC 862 echo server (TCP 7).
    Echo,
    Web(Box<crate::web::WebConnection>),
    TcpProbe { output: Option<crate::terminal::CommandSink>, started: crate::SimTime },
    Ftp(crate::ftp::FtpServer),
    FtpClient(Box<crate::ftp::FtpClient>),
    FtpData(crate::ftp::FtpData),
    /// Telnet-style device console (TCP 23).
    Cli(CliState),
    /// Socket bridged to a real OS TCP connection.
    Bridge { conn_id: u64, outbound: bool },
    /// BGP session (TCP 179) with a neighbour.
    Bgp { peer: std::net::Ipv4Addr, rx: Vec<u8> },
    ProxyFront(Box<crate::proxy::ProxyFront>),
    ProxyBack(Box<crate::proxy::ProxyBack>),
    LbProbe(crate::lb::Probe),
    Scan { started: crate::SimTime, done: bool },
    /// Directory, files, printing, mail, SSH.
    Desk(Box<crate::desk::Desk>),
}

#[derive(Clone, Debug, Default)]
pub struct CliState {
    line: Vec<u8>,
    iac: IacState,
    last_cr: bool,
    pub busy: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
enum IacState {
    #[default]
    Normal,
    Iac,
    Opt,
    Sub,
    SubIac,
}

/// What an application wants the stack to do.
#[derive(Clone, Debug, PartialEq)]
pub enum AppAction {
    Write(Vec<u8>),
    Close,
    /// Everything after this is protected by TLS.
    StartTls,
    Log(String),
    Command(String),
}

pub const TELNET_GREETING: &[u8] = &[255, 251, 1, 255, 251, 3]; // IAC WILL ECHO, IAC WILL SGA

impl CliState {
    /// Feed raw bytes; returns echo bytes and completed command lines.
    pub fn feed(&mut self, data: &[u8]) -> (Vec<u8>, Vec<String>) {
        let mut echo = Vec::new();
        let mut lines = Vec::new();
        for &b in data {
            match self.iac {
                IacState::Iac => {
                    self.iac = match b {
                        251..=254 => IacState::Opt,
                        250 => IacState::Sub,
                        _ => IacState::Normal,
                    };
                    continue;
                }
                IacState::Opt => {
                    self.iac = IacState::Normal;
                    continue;
                }
                IacState::Sub => {
                    if b == 255 {
                        self.iac = IacState::SubIac;
                    }
                    continue;
                }
                IacState::SubIac => {
                    self.iac = if b == 240 { IacState::Normal } else { IacState::Sub };
                    continue;
                }
                IacState::Normal => {}
            }
            match b {
                255 => self.iac = IacState::Iac,
                b'\r' | b'\n' => {
                    if b == b'\n' && self.last_cr {
                        self.last_cr = false;
                        continue;
                    }
                    self.last_cr = b == b'\r';
                    echo.extend_from_slice(b"\r\n");
                    lines.push(String::from_utf8_lossy(&self.line).trim().to_string());
                    self.line.clear();
                }
                0 => {}
                8 | 127 => {
                    self.last_cr = false;
                    if self.line.pop().is_some() {
                        echo.extend_from_slice(b"\x08 \x08");
                    }
                }
                3 => {
                    // Ctrl-C
                    self.line.clear();
                    echo.extend_from_slice(b"^C\r\n");
                    lines.push(String::new());
                }
                4 => lines.push("exit".into()),
                b if b >= 0x20 => {
                    self.last_cr = false;
                    self.line.push(b);
                    echo.push(b);
                }
                _ => {}
            }
        }
        (echo, lines)
    }
}

/// Bytes accumulated by the HTTP server; returns the request line once the
/// header block is complete.
pub fn http_request_complete(req: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(req);
    if s.contains("\r\n\r\n") || s.contains("\n\n") {
        Some(s.lines().next().unwrap_or("").to_string())
    } else {
        None
    }
}

pub fn http_response(device: &str, server_ip: std::net::IpAddr, client_ip: std::net::IpAddr, request_line: &str, message: &str, now: &str, extra: &[(&str, String)]) -> Vec<u8> {
    let words: Vec<_> = request_line.split_whitespace().collect();
    let [method, path, "HTTP/1.0" | "HTTP/1.1"] = words.as_slice() else {
        return http_error("400 Bad Request");
    };
    if !path.starts_with('/') {
        return http_error("400 Bad Request");
    }
    let head = match *method {
        "GET" | "POST" => false,
        "HEAD" => true,
        _ => return http_error("405 Method Not Allowed"),
    };
    let server: String = device.chars().filter(|c| !c.is_control()).collect();
    if let Some(n) = path.strip_prefix("/download/").and_then(|n| n.parse::<usize>().ok()) {
        // bulk data for watching TCP flow / congestion control
        let n = n.min(20_000_000);
        let mut r = format!(
            "HTTP/1.1 200 OK\r\nServer: yy-network/{server}\r\nContent-Type: application/octet-stream\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        if !head {
            r.extend((0..n).map(|i| b'a' + (i % 26) as u8));
        }
        return r;
    }
    if let Some(code) = path.strip_prefix("/status/").and_then(|c| c.parse::<u16>().ok()).filter(|c| (200..600).contains(c)) {
        return http_error(&format!("{code} Test"));
    }
    let extra: String = extra.iter().map(|(k, v)| format!("<tr><td>{k}</td><td>{}</td></tr>", html_escape(v))).collect();
    let msg = if message.is_empty() {
        String::new()
    } else {
        format!("<p class=\"msg\">{}</p>", html_escape(message))
    };
    let body = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{dev}</title>\
<style>body{{font-family:sans-serif;margin:2em;background:#f4f6fa}}\
.card{{background:#fff;border-radius:8px;padding:1.5em;box-shadow:0 1px 4px #0002;max-width:40em}}\
td{{padding:.2em 1em .2em 0}}.msg{{font-size:1.2em}}</style></head><body><div class=\"card\">\
<h1>{dev}</h1><p>このページは yy-network のシミュレーション内の仮想サーバが応答しました。</p>{msg}\
<table><tr><td>サーバIP</td><td>{server_ip}</td></tr>\
<tr><td>クライアントIP (サーバから見た送信元)</td><td>{client_ip}</td></tr>\
<tr><td>リクエスト</td><td>{req}</td></tr>\
<tr><td>パス</td><td>{path}</td></tr>{extra}\
<tr><td>シミュレーション時刻</td><td>{now} s</td></tr></table></div></body></html>",
        dev = html_escape(device),
        req = html_escape(request_line),
        path = html_escape(path),
    );
    let mut r = format!(
        "HTTP/1.1 200 OK\r\nServer: yy-network/{server}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    if !head {
        r.extend_from_slice(body.as_bytes());
    }
    r
}

pub(crate) fn http_error(status: &str) -> Vec<u8> {
    let allow = if status.starts_with("405") { "Allow: GET, HEAD, POST\r\n" } else { "" };
    format!("HTTP/1.1 {status}\r\n{allow}Content-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cli_feed() {
        let mut c = CliState::default();
        let (_, l) = c.feed(&[255, 253, 1, b's', b'h', 8, b'h', b'o', b'w', b'\r', 0]);
        assert_eq!(l, vec!["show".to_string()]);
        let (_, l) = c.feed(b"ping 1.2.3.4\r\n");
        assert_eq!(l, vec!["ping 1.2.3.4".to_string()]);
    }
}
