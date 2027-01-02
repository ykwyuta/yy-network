//! The protocols above (and beside) TCP, UDP and IP.

use super::dissect::{Cur, Dis, Field, Level, Value};
use std::net::{Ipv4Addr, Ipv6Addr};

type Step = Option<()>;

/// The protocol of a TCP connection, by its ports.
pub(crate) fn by_port(a: u16, b: u16) -> &'static str {
    let one = |p: u16| {
        Some(match p {
            21 => "ftp",
            22 => "ssh",
            23 => "telnet",
            25 | 587 | 465 => "smtp",
            53 => "dns",
            80 | 443 | 8080 | 8000 | 8443 | 3128 => "http",
            631 => "http",
            88 | 464 => "kerberos",
            110 | 995 => "pop",
            135 | 49664 => "dcerpc",
            143 | 993 => "imap",
            179 => "bgp",
            389 | 636 | 3268 | 3269 => "ldap",
            445 => "smb2",
            5060 => "sip",
            _ => return None,
        })
    };
    // (the server has the smaller number)
    one(a.min(b)).or(one(a.max(b))).unwrap_or("data")
}

/// What the first bytes say, whatever the ports are.
pub(crate) fn guess(b: &[u8], port: &'static str) -> &'static str {
    let http = ["GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "CONNECT ", "PATCH ", "HTTP/1."];
    match b {
        [20..=23, 3, 0..=4, ..] if b.len() >= 5 => "tls",
        _ if http.iter().any(|m| b.starts_with(m.as_bytes())) => "http",
        _ if b.starts_with(b"SSH-") => "ssh",
        _ if b.get(4..8) == Some(b"\xfeSMB") || b.get(4..8) == Some(b"\xfdSMB") || b.get(4..8) == Some(b"\xffSMB") => "smb2",
        _ if b.starts_with(b"REGISTER sip:") || b.starts_with(b"INVITE sip:") || b.starts_with(b"SIP/2.0") => "sip",
        _ => port,
    }
}

/// How many bytes the first message of the stream has. Err: more are needed.
/// `closed`: nothing more will come.
pub(crate) fn length(proto: &str, b: &[u8]) -> Result<usize, ()> {
    let be = |at: usize, n: usize| b.get(at..at + n).map(|x| x.iter().fold(0usize, |v, b| v << 8 | *b as usize)).ok_or(());
    let n = match proto {
        "tls" => 5 + be(3, 2)?,
        "dns" => 2 + be(0, 2)?,
        "smb2" => 4 + (be(0, 4)? & 0xff_ffff),
        "kerberos" => 4 + (be(0, 4)? & 0x7fff_ffff),
        "bgp" => be(16, 2)?.max(19),
        "dcerpc" => usize::from(u16::from_le_bytes(b.get(8..10).ok_or(())?.try_into().unwrap())).max(16),
        "ldap" if b.first() == Some(&0x30) => {
            let (_, start, end) = tlv_size(b, 0)?;
            let _ = start;
            end
        }
        // (signed or sealed: the length comes first)
        "ldap" => 4 + be(0, 4)?,
        "http" => return http_length(b),
        "ftp" | "smtp" | "pop" | "imap" | "telnet" => b.iter().rposition(|x| *x == b'\n').map_or(b.len(), |n| n + 1),
        "ssh" if b.starts_with(b"SSH-") => b.iter().position(|x| *x == b'\n').ok_or(())? + 1,
        _ => b.len(),
    };
    // (nonsense: do not wait for it for ever)
    if n > 1 << 24 {
        return Ok(b.len());
    }
    if n <= b.len() { Ok(n) } else { Err(()) }
}

fn http_length(b: &[u8]) -> Result<usize, ()> {
    let first = b.split(|x| *x == b'\r').next().unwrap_or(b"");
    let text = String::from_utf8_lossy(first);
    if !text.contains("HTTP/") {
        // the rest of a body, or what goes through a tunnel
        return Ok(b.len());
    }
    let head = b.windows(4).position(|w| w == b"\r\n\r\n").ok_or(())? + 4;
    let t = String::from_utf8_lossy(&b[..head]).to_lowercase();
    let get = |name: &str| t.split("\r\n").find_map(|l| l.strip_prefix(name)?.strip_prefix(':')).map(str::trim);
    if get("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        let mut at = head;
        loop {
            let line = b[at..].windows(2).position(|w| w == b"\r\n").ok_or(())?;
            let size = std::str::from_utf8(&b[at..at + line]).ok().and_then(|s| usize::from_str_radix(s.split(';').next()?.trim(), 16).ok());
            let Some(size) = size else { return Ok(b.len()) };
            at += line + 2 + size + 2;
            if at > b.len() {
                return Err(());
            }
            if size == 0 {
                return Ok(at);
            }
        }
    }
    let code = text.split(' ').nth(1).unwrap_or("");
    if text.starts_with("HTTP/") && (code == "204" || code == "304" || code.starts_with('1')) {
        return Ok(head);
    }
    let n = head + get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    if n <= b.len() { Ok(n) } else { Err(()) }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn guid(b: &[u8]) -> String {
    format!("{:08x}-{:04x}-{:04x}-{}-{}", u32::from_le_bytes(b[..4].try_into().unwrap()), u16::from_le_bytes([b[4], b[5]]), u16::from_le_bytes([b[6], b[7]]), hex(&b[8..10]), hex(&b[10..16]))
}

// --- TCP -------------------------------------------------------------------

/// Data of a connection nobody followed.
pub(crate) fn tcp_data(s: &mut Dis, c: &mut Cur, a: u16, b: u16) -> Step {
    let p = guess(c.b, by_port(a, b));
    match length(p, c.b) {
        Ok(_) if p != "data" => message(s, p, c, 0),
        _ => s.data(c, "TCP のデータ"),
    }
}

pub(crate) fn message(s: &mut Dis, proto: &str, c: &mut Cur, kind: u8) -> Step {
    match proto {
        "tls" => tls(s, c),
        "tls.inner" => tls_inner(s, c, kind),
        "http" => http(s, c),
        "dns" => dns(s, c, true, "dns"),
        "smb2" => smb(s, c),
        "ldap" => ldap(s, c),
        "kerberos" => {
            c.num("kerberos.rm.length", 4, "長さ")?;
            kerberos(s, c)
        }
        "dcerpc" => dcerpc(s, c),
        "bgp" => bgp(s, c),
        "ftp" => lines(s, c, "ftp", "FTP"),
        "smtp" => lines(s, c, "smtp", "SMTP"),
        "pop" => lines(s, c, "pop", "POP"),
        "imap" => lines(s, c, "imap", "IMAP"),
        "telnet" => lines(s, c, "telnet", "TELNET"),
        "ssh" => ssh(s, c),
        "sip" => sip(s, c),
        _ => s.data(c, "TCP のデータ"),
    }
}

fn lines(s: &mut Dis, c: &mut Cur, name: &'static str, title: &'static str) -> Step {
    s.layer(name, c, |s, c| {
        let (request, arg, line) = match name {
            "ftp" => ("ftp.request.command", "ftp.response.code", "ftp.line"),
            "smtp" => ("smtp.req.command", "smtp.response.code", "smtp.line"),
            "pop" => ("pop.request.command", "pop.response.indicator", "pop.line"),
            "imap" => ("imap.request", "imap.response", "imap.line"),
            _ => ("telnet.data", "telnet.data", "telnet.line"),
        };
        let text = String::from_utf8_lossy(c.b).into_owned();
        let first = text.lines().next().unwrap_or("").trim_end().to_string();
        let mut left = c.b;
        let mut n = 0;
        while !left.is_empty() && n < 200 {
            let k = left.iter().position(|x| *x == b'\n').map_or(left.len(), |k| k + 1);
            let t = String::from_utf8_lossy(&left[..k]).trim_end().to_string();
            c.field(line, k, Value::Text(t.clone()), if t.is_empty() { "(空行)".to_string() } else { t });
            left = &left[k..];
            n += 1;
        }
        let word = first.split(' ').next().unwrap_or("").to_string();
        // (a server answers with a number, or with + and *)
        let answer = word.len() == 3 && word.bytes().all(|b| b.is_ascii_digit()) || word.starts_with(['+', '*', '-']);
        let value = word.parse().map_or(Value::Text(word.clone()), Value::Num);
        c.note(if answer { arg } else { request }, value, format!("{}: {word}", if answer { "応答" } else { "コマンド" }));
        s.info(title, format!("{}{first}", if name == "telnet" { "" } else if answer { "S: " } else { "C: " }));
        Some(format!("{title}, {}", if answer { "応答" } else { "要求" }))
    });
    Some(())
}

fn http(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("http", c, |s, c| {
        let head = c.b.windows(4).position(|w| w == b"\r\n\r\n").map(|n| n + 2);
        let Some(head) = head.filter(|_| String::from_utf8_lossy(c.b.split(|x| *x == b'\r').next().unwrap_or(b"")).contains("HTTP/")) else {
            let n = c.b.len();
            c.bytes("http.file_data", n, "データ")?;
            s.info("HTTP", format!("Continuation ({n} バイト)"));
            return Some("HTTP (データの続き)".into());
        };
        let text = String::from_utf8_lossy(&c.b[..head]).into_owned();
        let mut it = text.split_inclusive("\r\n");
        let first = it.next()?;
        let line = first.trim_end().to_string();
        let w: Vec<&str> = line.splitn(3, ' ').collect();
        let response = line.starts_with("HTTP/");
        c.field("http.request.line", first.len(), Value::Text(line.clone()), line.clone());
        let (buf, at) = (c.buf, (c.buf, c.base, c.base + first.len()));
        let top = c.out.last_mut()?;
        let _ = buf;
        let mut child = |name: &'static str, label: &str, v: Value, t: &str| top.children.push(Field { name, text: format!("{label}: {t}"), value: v, at, children: vec![] });
        if response {
            let code = w.get(1)?.parse().ok()?;
            child("http.response.code", "状態", Value::Num(code), w[1]);
            child("http.response.phrase", "意味", Value::Text(w.get(2).unwrap_or(&"").to_string()), w.get(2).unwrap_or(&""));
            top.name = "http.response.line";
            if code >= 400 {
                s.d.expert.push((if code >= 500 { Level::Warn } else { Level::Note }, "HTTP", format!("HTTP {code}")));
            }
        } else {
            child("http.request.method", "メソッド", Value::Text(w[0].into()), w[0]);
            child("http.request.uri", "URI", Value::Text(w.get(1)?.to_string()), w[1]);
            child("http.request.version", "版", Value::Text(w.get(2).unwrap_or(&"").to_string()), w.get(2).unwrap_or(&""));
        }
        let mut host = String::new();
        let mut kind = String::new();
        for h in it {
            let (k, v) = h.trim_end().split_once(':').unwrap_or((h.trim_end(), ""));
            let v = v.trim();
            let name = match k.to_lowercase().as_str() {
                "host" => {
                    host = v.into();
                    "http.host"
                }
                "content-type" => {
                    kind = v.into();
                    "http.content_type"
                }
                "content-length" => "http.content_length",
                "user-agent" => "http.user_agent",
                "server" => "http.server",
                "location" => "http.location",
                "cookie" => "http.cookie",
                "set-cookie" => "http.set_cookie",
                "referer" => "http.referer",
                "authorization" => "http.authorization",
                "proxy-authorization" => "http.proxy_authorization",
                "x-forwarded-for" => "http.x_forwarded_for",
                _ => "http.header",
            };
            let value = if name == "http.content_length" { v.parse().map_or(Value::None, Value::Num) } else { Value::Text(if name == "http.header" { h.trim_end().into() } else { v.into() }) };
            c.field(name, h.len(), value, h.trim_end());
        }
        c.field("", 2, Value::None, "(ヘッダの終わり)");
        if !response && !host.is_empty() {
            let url = format!("http://{host}{}", w[1]);
            c.note("http.request.full_uri", Value::Text(url.clone()), format!("完全な URI: {url}"));
        }
        if let Some((no, us)) = s.notes.answers.filter(|_| response) {
            c.note("http.request_in", Value::Num(no as u64), format!("要求のパケット: #{no}"));
            c.note("http.time", Value::Real(us as f64 / 1e6), format!("要求からの時間: {:.6} 秒", us as f64 / 1e6));
        }
        let n = c.rest().len();
        if n > 0 {
            let b = c.bytes("http.file_data", n, &format!("本文 ({n} バイト)"))?;
            if let Ok(t) = std::str::from_utf8(b) {
                let t: String = t.chars().take(2000).collect();
                c.out.last_mut()?.children.extend(t.lines().take(40).map(|l| Field { name: "", text: l.to_string(), value: Value::None, at: (0, 0, 0), children: vec![] }));
            }
        }
        s.info("HTTP", if kind.is_empty() { format!("{line} ") } else { format!("{line}  ({kind})") }.trim_end().to_string());
        Some(format!("Hypertext Transfer Protocol, {}", if response { "応答" } else { "要求" }))
    });
    Some(())
}

fn ssh(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("ssh", c, |s, c| {
        let n = c.b.len();
        if c.b.starts_with(b"SSH-") {
            let t = c.text("ssh.protocol", n, "版")?;
            s.info("SSH", format!("Protocol ({})", t.trim_end()));
        } else {
            let kind = c.peek(5, 1).filter(|_| c.peek(0, 4).is_some_and(|l| l as usize + 4 <= n)).unwrap_or(0);
            let what = match kind {
                20 => "Key Exchange Init",
                21 => "New Keys",
                30 => "Elliptic Curve Diffie-Hellman Key Exchange Init",
                31 => "Elliptic Curve Diffie-Hellman Key Exchange Reply",
                _ => "Encrypted packet",
            };
            c.bytes("ssh.encrypted_packet", n, "データ")?;
            s.info("SSH", format!("{what} (len={n})"));
        }
        Some("SSH Protocol".into())
    });
    Some(())
}

// --- TLS -------------------------------------------------------------------

fn tls_version(v: u64) -> String {
    match v {
        0x0301 => "TLS 1.0".into(),
        0x0302 => "TLS 1.1".into(),
        0x0303 => "TLS 1.2".into(),
        0x0304 => "TLS 1.3".into(),
        _ => format!("0x{v:04x}"),
    }
}

pub(crate) fn suite_name(v: u16) -> String {
    match v {
        0x1301 => "TLS_AES_128_GCM_SHA256".into(),
        0x1302 => "TLS_AES_256_GCM_SHA384".into(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".into(),
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".into(),
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into(),
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into(),
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".into(),
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".into(),
        0x00ff => "TLS_EMPTY_RENEGOTIATION_INFO_SCSV".into(),
        v => format!("0x{v:04x}"),
    }
}

fn handshake_name(t: u64) -> &'static str {
    match t {
        1 => "Client Hello",
        2 => "Server Hello",
        4 => "New Session Ticket",
        8 => "Encrypted Extensions",
        11 => "Certificate",
        12 => "Server Key Exchange",
        13 => "Certificate Request",
        14 => "Server Hello Done",
        15 => "Certificate Verify",
        16 => "Client Key Exchange",
        20 => "Finished",
        22 => "Certificate Status",
        24 => "Key Update",
        _ => "Handshake",
    }
}

fn hello(s: &mut Dis, c: &mut Cur, client: bool, info: &mut String) -> Step {
    c.num_as("tls.handshake.version", 2, |v| format!("版: {}", tls_version(v)))?;
    c.bytes("tls.handshake.random", 32, "乱数")?;
    let n = c.num("tls.handshake.session_id_length", 1, "セッション ID の長さ")? as usize;
    c.bytes("tls.handshake.session_id", n, "セッション ID")?;
    if client {
        let n = c.num("tls.handshake.cipher_suites_length", 2, "暗号スイートの長さ")? as usize;
        let (from, at) = (c.out.len(), c.pos);
        for _ in 0..n / 2 {
            c.num_as("tls.handshake.ciphersuite", 2, |v| suite_name(v as u16))?;
        }
        c.group(from, at, "tls.handshake.ciphersuites", format!("暗号スイートの候補 ({})", n / 2));
        let n = c.num("tls.handshake.comp_methods_length", 1, "圧縮方式の長さ")? as usize;
        c.field("", n, Value::None, "圧縮方式");
    } else {
        c.num_as("tls.handshake.ciphersuite", 2, |v| format!("選んだ暗号スイート: {}", suite_name(v as u16)))?;
        c.num("tls.handshake.comp_method", 1, "圧縮方式")?;
    }
    if c.rest().len() < 2 {
        return Some(());
    }
    let end = c.num("tls.handshake.extensions_length", 2, "拡張の長さ")? as usize + c.pos;
    while c.pos + 4 <= end.min(c.b.len()) {
        let (from, at) = (c.out.len(), c.pos);
        let t = c.num("tls.handshake.extension.type", 2, "種類")?;
        let n = c.num("tls.handshake.extension.len", 2, "長さ")? as usize;
        let stop = c.pos + n;
        let name = match t {
            0 if n > 5 => {
                c.field("", 3, Value::None, "名前の種類");
                let k = c.num("tls.handshake.extensions_server_name_len", 2, "長さ")? as usize;
                let name = c.text("tls.handshake.extensions_server_name", k, "サーバ名")?;
                *info += &format!(" (SNI={name})");
                "server_name"
            }
            10 => "supported_groups",
            11 => "ec_point_formats",
            13 => "signature_algorithms",
            16 => {
                c.field("", 2, Value::None, "長さ");
                while c.pos < stop {
                    let k = c.peek(c.pos, 1)? as usize;
                    c.field("", 1, Value::None, "長さ");
                    c.text("tls.handshake.extensions_alpn_str", k, "プロトコル")?;
                }
                "application_layer_protocol_negotiation"
            }
            23 => "extended_master_secret",
            35 => "session_ticket",
            41 => "pre_shared_key",
            43 => {
                if client {
                    c.field("", 1, Value::None, "長さ");
                }
                while c.pos + 1 < stop {
                    c.num_as("tls.handshake.extensions.supported_version", 2, |v| format!("使える版: {}", tls_version(v)))?;
                }
                "supported_versions"
            }
            45 => "psk_key_exchange_modes",
            51 => "key_share",
            _ => "拡張",
        };
        if c.pos < stop {
            c.bytes("tls.handshake.extension.data", stop - c.pos, "データ")?;
        }
        c.pos = stop;
        c.group(from, at, "tls.handshake.extension", format!("拡張: {name} ({n} バイト)"));
    }
    let _ = s;
    Some(())
}

fn handshakes(s: &mut Dis, c: &mut Cur, out: &mut Vec<String>) -> Step {
    while !c.rest().is_empty() {
        let (t, n) = (c.peek(c.pos, 1)?, c.peek(c.pos + 1, 3)? as usize);
        let (from, at) = (c.out.len(), c.pos);
        let name = handshake_name(t);
        c.field("tls.handshake.type", 1, Value::Num(t), format!("種類: {name} ({t})"));
        c.num("tls.handshake.length", 3, "長さ")?;
        let end = c.pos + n;
        let mut info = name.to_string();
        if end > c.b.len() {
            let k = c.rest().len();
            c.bytes("", k, "データ (続きは次のレコード)")?;
            out.push(format!("{name} (一部)"));
            c.group(from, at, "tls.handshake", format!("ハンドシェイク: {name}"));
            break;
        }
        match t {
            1 | 2 => hello(s, c, t == 1, &mut info)?,
            _ => _ = c.bytes("tls.handshake.data", n, "データ")?,
        }
        c.pos = end;
        c.group(from, at, "tls.handshake", format!("ハンドシェイク: {name}"));
        out.push(info);
    }
    Some(())
}

fn alert(c: &mut Cur) -> Option<String> {
    let l = c.num_as("tls.alert_message.level", 1, |v| format!("重さ: {}", if v == 2 { "致命的" } else { "警告" }))?;
    let d = c.num_as("tls.alert_message.desc", 1, |v| format!("内容: {} ({v})", alert_name(v)))?;
    Some(format!("Alert (Level: {}, Description: {})", if l == 2 { "Fatal" } else { "Warning" }, alert_name(d)))
}

fn alert_name(v: u64) -> &'static str {
    match v {
        0 => "Close Notify",
        10 => "Unexpected Message",
        20 => "Bad Record MAC",
        40 => "Handshake Failure",
        42 => "Bad Certificate",
        45 => "Certificate Expired",
        46 => "Certificate Unknown",
        48 => "Unknown CA",
        50 => "Decode Error",
        70 => "Protocol Version",
        80 => "Internal Error",
        112 => "Unrecognized Name",
        116 => "Certificate Required",
        120 => "No Application Protocol",
        _ => "その他",
    }
}

fn tls(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("tls", c, |s, c| {
        let t = c.num_as("tls.record.content_type", 1, |v| format!("種類: {} ({v})", match v {
            20 => "Change Cipher Spec",
            21 => "Alert",
            22 => "Handshake",
            23 => "Application Data",
            _ => "不明",
        }))?;
        let v = c.num_as("tls.record.version", 2, |v| format!("版: {}", tls_version(v)))?;
        let n = c.num("tls.record.length", 2, "長さ")? as usize;
        let mut names = vec![];
        match t {
            20 => {
                c.field("tls.change_cipher_spec", n, Value::None, "ここから暗号化する");
                names.push("Change Cipher Spec".into());
            }
            21 if n == 2 => names.push(alert(c)?),
            // (encrypted ones have no sensible length inside)
            22 if c.peek(c.pos + 1, 3).is_some_and(|k| k as usize + 4 <= n) && c.peek(c.pos, 1)? <= 24 => handshakes(s, c, &mut names)?,
            _ => {
                c.bytes("tls.app_data", n, "暗号化されたデータ")?;
                names.push(match t {
                    21 => "Encrypted Alert".into(),
                    22 => "Encrypted Handshake Message".into(),
                    _ => "Application Data".into(),
                });
            }
        }
        if names.iter().any(|n| n.contains("Alert (Level: Fatal")) {
            s.d.expert.push((Level::Warn, "TLS", names.join(", ")));
        }
        s.info(if v >= 0x0303 && t == 23 { "TLS" } else { "TLSv1.2" }, names.join(", "));
        s.d.proto = "TLS";
        Some(format!("Transport Layer Security, {}", names.join(", ")))
    });
    Some(())
}

/// What was in an encrypted record.
fn tls_inner(s: &mut Dis, c: &mut Cur, kind: u8) -> Step {
    s.layer("tls", c, |s, c| {
        let mut names = vec![];
        match kind {
            22 => handshakes(s, c, &mut names)?,
            21 => names.push(alert(c)?),
            _ => {
                let n = c.b.len();
                c.bytes("tls.app_data_plain", n, "復号したデータ")?;
                names.push("Application Data".into());
            }
        }
        if kind != 23 {
            s.info("TLS", names.join(", "));
        } else {
            s.d.info.clear();
        }
        Some(format!("Transport Layer Security (復号済み), {}", names.join(", ")))
    });
    Some(())
}

// --- DNS -------------------------------------------------------------------

fn dns_type(t: u64) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        41 => "OPT".into(),
        43 => "DS".into(),
        46 => "RRSIG".into(),
        47 => "NSEC".into(),
        48 => "DNSKEY".into(),
        251 => "IXFR".into(),
        252 => "AXFR".into(),
        255 => "ANY".into(),
        v => format!("TYPE{v}"),
    }
}

/// A name, and where it ends.
fn dns_name(b: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut out, mut end, mut hops) = (String::new(), None, 0);
    loop {
        let n = *b.get(at)? as usize;
        if n >= 0xc0 {
            end = end.or(Some(at + 2));
            at = (n & 0x3f) << 8 | *b.get(at + 1)? as usize;
            hops += 1;
            if hops > 20 {
                return None;
            }
            continue;
        }
        at += 1;
        if n == 0 {
            return Some((if out.is_empty() { "<Root>".into() } else { out }, end.unwrap_or(at)));
        }
        if !out.is_empty() {
            out.push('.');
        }
        out += &String::from_utf8_lossy(b.get(at..at + n)?);
        at += n;
    }
}

fn dns_data(c: &mut Cur, body: &[u8], skip: usize, t: u64, n: usize) -> Option<String> {
    let at = c.pos;
    let name = |p: usize| dns_name(body, p - skip).map(|x| x.0);
    Some(match t {
        1 if n == 4 => c.ip("dns.a", "アドレス")?.to_string(),
        28 if n == 16 => c.ip6("dns.aaaa", "アドレス")?.to_string(),
        2 | 5 | 12 => {
            let v = name(at)?;
            let key = match t {
                2 => "dns.ns",
                5 => "dns.cname",
                _ => "dns.ptr.domain_name",
            };
            c.field(key, n, Value::Text(v.clone()), format!("名前: {v}"));
            v
        }
        15 => {
            let p = c.num("dns.mx.preference", 2, "優先度")?;
            let v = name(at + 2)?;
            c.field("dns.mx.mail_exchange", n - 2, Value::Text(v.clone()), format!("メールサーバ: {v}"));
            format!("{p} {v}")
        }
        33 => {
            let p = c.num("dns.srv.priority", 2, "優先度")?;
            let w = c.num("dns.srv.weight", 2, "重み")?;
            let port = c.num("dns.srv.port", 2, "ポート")?;
            let v = name(at + 6)?;
            c.field("dns.srv.target", n - 6, Value::Text(v.clone()), format!("サーバ: {v}"));
            format!("{p} {w} {port} {v}")
        }
        16 => {
            let v = String::from_utf8_lossy(c.b.get(at + 1..at + n).unwrap_or(b"")).into_owned();
            c.field("dns.txt", n, Value::Text(v.clone()), format!("文字列: {v}"));
            v
        }
        6 => {
            let v = name(at)?;
            c.field("dns.soa.mname", n, Value::Text(v.clone()), format!("元になるサーバ: {v}"));
            v
        }
        _ => {
            c.bytes("dns.resp.data", n, "データ")?;
            String::new()
        }
    })
}

fn dns(s: &mut Dis, c: &mut Cur, tcp: bool, name: &'static str) -> Step {
    s.layer(name, c, |s, c| {
        if tcp {
            c.num("dns.length", 2, "長さ")?;
        }
        let skip = c.pos;
        let body = &c.b[skip..];
        let id = c.num_as("dns.id", 2, |v| format!("番号: 0x{v:04x}"))?;
        let f = c.num_as("dns.flags", 2, |v| format!("フラグ: 0x{v:04x}"))?;
        c.bits(f, &[("dns.flags.response", 0x8000, "応答"), ("dns.flags.opcode", 0x7800, "操作"), ("dns.flags.authoritative", 0x400, "権威のある応答"), ("dns.flags.truncated", 0x200, "切り詰め"), ("dns.flags.recdesired", 0x100, "再帰を希望"), ("dns.flags.recavail", 0x80, "再帰に対応"), ("dns.flags.authenticated", 0x20, "検証済み"), ("dns.flags.rcode", 15, "応答コード")]);
        let (response, rcode, opcode) = (f & 0x8000 != 0, f & 15, f >> 11 & 15);
        let update = opcode == 5;
        let counts = [
            c.num("dns.count.queries", 2, if update { "ゾーン" } else { "質問の数" })?,
            c.num("dns.count.answers", 2, if update { "前提の数" } else { "回答の数" })?,
            c.num("dns.count.auth_rr", 2, if update { "更新の数" } else { "権威の数" })?,
            c.num("dns.count.add_rr", 2, "追加の数")?,
        ];
        let kind = match opcode {
            5 => "Dynamic update",
            4 => "Zone change notification",
            _ => "Standard query",
        };
        let mut info = format!("{kind}{} 0x{id:04x}", if response { " response" } else { "" });
        if response && rcode != 0 {
            let r = match rcode {
                1 => "Format error",
                2 => "Server failure",
                3 => "No such name",
                4 => "Not implemented",
                5 => "Refused",
                _ => "Error",
            };
            info += &format!(" {r}");
            s.d.expert.push((Level::Note, "DNS", format!("DNS: {r}")));
        }
        let (from, at) = (c.out.len(), c.pos);
        for _ in 0..counts[0] {
            let (n, end) = dns_name(body, c.pos - skip)?;
            let (from, at) = (c.out.len(), c.pos);
            c.field("dns.qry.name", end + skip - c.pos, Value::Text(n.clone()), format!("名前: {n}"));
            let t = c.num_as("dns.qry.type", 2, |t| format!("種類: {} ({t})", dns_type(t)))?;
            c.num("dns.qry.class", 2, "クラス")?;
            info += &format!(" {} {n}", dns_type(t));
            c.group(from, at, "", format!("{n}: 種類 {}", dns_type(t)));
        }
        if counts[0] > 0 {
            c.group(from, at, "dns.queries", if update { "ゾーン" } else { "質問" });
        }
        for (count, label) in counts[1..].iter().zip(if update { ["前提", "更新", "追加"] } else { ["回答", "権威", "追加"] }) {
            let (from, at) = (c.out.len(), c.pos);
            for _ in 0..*count {
                let (from, at) = (c.out.len(), c.pos);
                let (n, end) = dns_name(body, c.pos - skip)?;
                c.field("dns.resp.name", end + skip - c.pos, Value::Text(n.clone()), format!("名前: {n}"));
                let t = c.num_as("dns.resp.type", 2, |t| format!("種類: {} ({t})", dns_type(t)))?;
                c.num("dns.resp.class", 2, "クラス")?;
                c.num("dns.resp.ttl", 4, "TTL (秒)")?;
                let len = c.num("dns.resp.len", 2, "長さ")? as usize;
                let stop = c.pos + len;
                let v = if len == 0 { String::new() } else { dns_data(c, body, skip, t, len)? };
                c.pos = stop;
                c.group(from, at, "", format!("{n}: {} {v}", dns_type(t)));
                if label == "回答" {
                    info += &format!(" {} {v}", dns_type(t));
                }
            }
            if *count > 0 {
                c.group(from, at, "dns.answers", label);
            }
        }
        if let Some((no, us)) = s.notes.answers.filter(|_| response) {
            c.note("dns.response_to", Value::Num(no as u64), format!("要求のパケット: #{no}"));
            c.note("dns.time", Value::Real(us as f64 / 1e6), format!("要求からの時間: {:.6} 秒", us as f64 / 1e6));
        }
        let title = if name == "mdns" { "MDNS" } else { "DNS" };
        s.info(title, info);
        Some(format!("Domain Name System ({})", if response { "応答" } else { "問い合わせ" }))
    });
    Some(())
}

// --- ASN.1: LDAP, Kerberos, SNMP --------------------------------------------

/// (tag, start of the value, end)
fn tlv_size(b: &[u8], at: usize) -> Result<(u8, usize, usize), ()> {
    let t = *b.get(at).ok_or(())?;
    let l = *b.get(at + 1).ok_or(())? as usize;
    if l < 128 {
        return Ok((t, at + 2, at + 2 + l));
    }
    let k = l & 127;
    let n = b.get(at + 2..at + 2 + k).ok_or(())?.iter().fold(0usize, |v, x| (v << 8 | *x as usize) & 0xffff_ffff);
    Ok((t, at + 2 + k, at + 2 + k + n))
}

fn tlv(b: &[u8], at: usize) -> Option<(u8, usize, usize)> {
    tlv_size(b, at).ok().filter(|x| x.2 <= b.len())
}

fn int(b: &[u8]) -> u64 {
    b.iter().take(8).fold(0, |v, x| v << 8 | u64::from(*x))
}

fn oid(b: &[u8]) -> String {
    let mut v: Vec<u64> = vec![];
    let mut n = 0u64;
    for x in b {
        n = n << 7 | u64::from(x & 127);
        if x & 128 == 0 {
            if v.is_empty() {
                let a = (n / 40).min(2);
                v.extend([a, n - a * 40]);
            } else {
                v.push(n);
            }
            n = 0;
        }
    }
    v.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}

/// The fields of any ASN.1 value.
fn asn(b: &[u8], buf: usize, base: usize, mut at: usize, end: usize, depth: u8) -> Vec<Field> {
    let mut v = vec![];
    while at < end && v.len() < 300 {
        let Some((t, start, stop)) = tlv(b, at).filter(|x| x.2 <= end) else { break };
        let x = &b[start..stop];
        let printable = !x.is_empty() && std::str::from_utf8(x).is_ok_and(|s| s.chars().all(|c| !c.is_control()));
        let nested = t & 0x20 != 0 && depth < 24;
        let (name, text) = match t {
            2 => ("整数", int(x).to_string()),
            10 => ("列挙", int(x).to_string()),
            1 => ("真偽", if x == [0] { "いいえ".into() } else { "はい".into() }),
            5 => ("空", String::new()),
            6 => ("OID", oid(x)),
            0x30 => ("並び", String::new()),
            0x31 => ("集合", String::new()),
            0x1b | 0x0c | 0x16 | 0x13 | 0x18 => ("文字列", String::from_utf8_lossy(x).into_owned()),
            _ if nested => ("", format!("[{}]", t & 31)),
            4 if printable => ("データ", String::from_utf8_lossy(x).into_owned()),
            _ if printable && t & 0xc0 == 0x80 => ("", format!("[{}] {}", t & 31, String::from_utf8_lossy(x))),
            _ => ("データ", format!("{}{}", hex(&x[..x.len().min(24)]), if x.len() > 24 { "…" } else { "" })),
        };
        let children = if nested { asn(b, buf, base, start, stop, depth + 1) } else { vec![] };
        let value = match t {
            2 | 10 => Value::Num(int(x)),
            _ if printable && !nested => Value::Text(String::from_utf8_lossy(x).into_owned()),
            _ => Value::Bytes(x.to_vec()),
        };
        v.push(Field { name: "ber.value", text: [name, &text].iter().filter(|x| !x.is_empty()).copied().collect::<Vec<_>>().join(": "), value, at: (buf, base + at, base + stop), children });
        at = stop;
    }
    v
}

fn ldap_filter(b: &[u8], at: usize) -> Option<(String, usize)> {
    let (t, s, e) = tlv(b, at)?;
    let text = |a: usize, z: usize| String::from_utf8_lossy(&b[a..z]).into_owned();
    let list = |mut p: usize| {
        let mut out = String::new();
        while p < e {
            let Some((x, next)) = ldap_filter(b, p) else { break };
            out += &x;
            p = next;
        }
        out
    };
    let pair = || {
        let (_, a, z) = tlv(b, s)?;
        let (_, c, d) = tlv(b, z)?;
        Some((text(a, z), text(c, d)))
    };
    Some((match t {
        0xa0 => format!("(&{})", list(s)),
        0xa1 => format!("(|{})", list(s)),
        0xa2 => format!("(!{})", list(s)),
        0xa3 => format!("({}={})", pair()?.0, pair()?.1),
        0xa5 => format!("({}>={})", pair()?.0, pair()?.1),
        0xa6 => format!("({}<={})", pair()?.0, pair()?.1),
        0xa4 => {
            let (_, a, z) = tlv(b, s)?;
            let (_, mut p, _) = tlv(b, z)?;
            let mut v = text(a, z) + "=";
            while p < e {
                let (k, c, d) = tlv(b, p)?;
                v += &match k & 3 {
                    0 => text(c, d) + "*",
                    1 => format!("{}{}*", if v.ends_with('*') { "" } else { "*" }, text(c, d)),
                    _ => format!("{}{}", if v.ends_with('*') { "" } else { "*" }, text(c, d)),
                };
                p = d;
            }
            format!("({v})")
        }
        0x87 => format!("({}=*)", text(s, e)),
        _ => "(…)".into(),
    }, e))
}

fn ldap(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("ldap", c, |s, c| {
        if c.b.first() != Some(&0x30) {
            let n = c.num("ldap.sasl_buffer_length", 4, "長さ")? as usize;
            c.bytes("ldap.sasl", n, "署名または暗号化されたデータ")?;
            s.info("LDAP", format!("SASL GSS-API Privacy/Integrity: payload ({n} bytes)"));
            return Some("LDAP (SASL で保護)".into());
        }
        let b = c.b;
        let (_, at, end) = tlv(b, 0)?;
        let (_, ids, op) = tlv(b, at)?;
        let id = int(&b[ids..op]);
        let (t, start, stop) = tlv(b, op)?;
        c.field("", at, Value::None, "LDAPMessage");
        c.field("ldap.messageID", op - at, Value::Num(id), format!("番号: {id}"));
        let names = ["bindRequest", "bindResponse", "unbindRequest", "searchRequest", "searchResEntry", "searchResDone", "modifyRequest", "modifyResponse", "addRequest", "addResponse", "delRequest", "delResponse", "modDNRequest", "modDNResponse", "compareRequest", "compareResponse", "abandonRequest", "", "", "searchResRef", "", "", "", "extendedReq", "extendedResp"];
        let kind = names.get(usize::from(t & 31)).copied().unwrap_or("");
        c.field("ldap.protocolOp", 0, Value::Num(u64::from(t & 31)), format!("操作: {kind}"));
        let mut info = format!("{kind}({id})");
        let text = |x: (u8, usize, usize)| String::from_utf8_lossy(&b[x.1..x.2]).into_owned();
        let put = |c: &mut Cur, x: (u8, usize, usize), name, label: &str| {
            let keep = c.pos;
            c.pos = x.1;
            let t = text(x);
            c.field(name, x.2 - x.1, Value::Text(t.clone()), format!("{label}: {t}"));
            c.pos = keep;
        };
        match t & 31 {
            0 => {
                let v = tlv(b, start)?;
                let n = tlv(b, v.2)?;
                let a = tlv(b, n.2)?;
                put(c, n, "ldap.name", "名前");
                info += &format!(" \"{}\" {}", if text(n).is_empty() { "<ROOT>".into() } else { text(n) }, if a.0 == 0xa3 { "sasl" } else { "simple" });
                if a.0 == 0x80 && a.2 > a.1 {
                    put(c, a, "ldap.simple", "パスワード");
                    if !s.d.layers.iter().any(|l| l.name == "tls") {
                        s.d.expert.push((Level::Warn, "安全", "パスワードが暗号化されずに流れています".into()));
                    }
                }
            }
            3 => {
                let base = tlv(b, start)?;
                let scope = tlv(b, base.2)?;
                put(c, base, "ldap.baseObject", "検索の起点");
                let sc = ["baseObject", "singleLevel", "wholeSubtree"][int(&b[scope.1..scope.2]).min(2) as usize];
                c.note("ldap.scope", Value::Text(sc.into()), format!("範囲: {sc}"));
                let mut p = scope.2;
                for _ in 0..4 {
                    p = tlv(b, p)?.2;
                }
                let (f, next) = ldap_filter(b, p)?;
                c.field("ldap.filter", 0, Value::Text(f.clone()), format!("条件: {f}"));
                let f = c.out.last_mut()?;
                f.at = (c.buf, c.base + p, c.base + next);
                info += &format!(" \"{}\" {sc}", if text(base).is_empty() { "<ROOT>".into() } else { text(base) });
            }
            4 | 6 | 8 => {
                let n = tlv(b, start)?;
                put(c, n, "ldap.objectName", "対象");
                info += &format!(" \"{}\"", text(n));
            }
            10 => info += &format!(" \"{}\"", String::from_utf8_lossy(&b[start..stop])),
            1 | 5 | 7 | 9 | 11 | 24 => {
                let r = tlv(b, start)?;
                let code = int(&b[r.1..r.2]);
                let what = match code {
                    0 => "success".into(),
                    14 => "saslBindInProgress".into(),
                    32 => "noSuchObject".into(),
                    49 => "invalidCredentials".into(),
                    50 => "insufficientAccessRights".into(),
                    68 => "entryAlreadyExists".into(),
                    v => format!("{v}"),
                };
                c.note("ldap.resultCode", Value::Num(code), format!("結果: {what} ({code})"));
                info += &format!(" {what}");
                if !matches!(code, 0 | 14) {
                    s.d.expert.push((Level::Note, "LDAP", format!("LDAP: {what}")));
                }
            }
            _ => {}
        }
        let children = asn(b, c.buf, c.base, op, end, 0);
        c.out.push(Field { name: "", text: "すべての項目 (ASN.1)".into(), value: Value::None, at: (c.buf, c.base + op, c.base + end), children });
        c.pos = end;
        s.info("LDAP", info);
        Some(format!("Lightweight Directory Access Protocol, {kind}"))
    });
    Some(())
}

/// Follow context tags: the value with this number in a sequence.
fn tagged(b: &[u8], seq: (usize, usize), n: u8) -> Option<(u8, usize, usize)> {
    let mut p = seq.0;
    while p < seq.1 {
        let (t, s, e) = tlv(b, p)?;
        if t == 0xa0 | n {
            return tlv(b, s);
        }
        p = e;
    }
    None
}

fn kerberos(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("kerberos", c, |s, c| {
        let (b, at) = (c.b, c.pos);
        let (t, start, end) = tlv(b, at)?;
        let kind = match t & 31 {
            10 => "AS-REQ",
            11 => "AS-REP",
            12 => "TGS-REQ",
            13 => "TGS-REP",
            14 => "AP-REQ",
            15 => "AP-REP",
            30 => "KRB-ERROR",
            _ => "KRB",
        };
        let inner = tlv(b, start)?;
        let seq = (inner.1, inner.2);
        c.field("kerberos.msg_type", 0, Value::Num(u64::from(t & 31)), format!("種類: {kind} ({})", t & 31));
        let name = |x: (u8, usize, usize)| -> Option<String> {
            let list = tagged(b, (x.1, x.2), 1)?;
            let (mut p, mut v) = (list.1, vec![]);
            while p < list.2 {
                let (_, a, z) = tlv(b, p)?;
                v.push(String::from_utf8_lossy(&b[a..z]).into_owned());
                p = z;
            }
            Some(v.join("/"))
        };
        let (mut who, mut server, mut realm) = (None, None, None);
        match t & 31 {
            10 | 12 => {
                let body = tagged(b, seq, 4)?;
                who = tagged(b, (body.1, body.2), 1).and_then(name);
                realm = tagged(b, (body.1, body.2), 2);
                server = tagged(b, (body.1, body.2), 3).and_then(name);
            }
            11 | 13 => {
                realm = tagged(b, seq, 3);
                who = tagged(b, seq, 4).and_then(name);
                let ticket = tagged(b, seq, 5).and_then(|x| tlv(b, x.1));
                server = ticket.and_then(|x| tagged(b, (x.1, x.2), 2)).and_then(name);
            }
            30 => {
                realm = tagged(b, seq, 9);
                server = tagged(b, seq, 10).and_then(name);
            }
            _ => {}
        }
        let mut info = kind.to_string();
        for (v, key, label) in [(&who, "kerberos.CNameString", "利用者"), (&server, "kerberos.SNameString", "サービス")] {
            if let Some(v) = v {
                c.note(key, Value::Text(v.clone()), format!("{label}: {v}"));
                info += &format!(" {v}");
            }
        }
        if let Some(r) = realm {
            let v = String::from_utf8_lossy(&b[r.1..r.2]).into_owned();
            c.note("kerberos.realm", Value::Text(v.clone()), format!("領域: {v}"));
        }
        if t & 31 == 30 {
            let e = tagged(b, seq, 6)?;
            let code = int(&b[e.1..e.2]);
            let what = match code {
                6 => "KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN",
                7 => "KRB5KDC_ERR_S_PRINCIPAL_UNKNOWN",
                14 => "KRB5KDC_ERR_ETYPE_NOSUPP",
                18 => "KRB5KDC_ERR_CLIENT_REVOKED",
                24 => "KRB5KDC_ERR_PREAUTH_FAILED",
                25 => "KRB5KDC_ERR_PREAUTH_REQUIRED",
                32 => "KRB5KRB_AP_ERR_TKT_EXPIRED",
                37 => "KRB5KRB_AP_ERR_SKEW",
                52 => "KRB5KRB_ERR_RESPONSE_TOO_BIG",
                _ => "エラー",
            };
            c.note("kerberos.error_code", Value::Num(code), format!("エラー: {what} ({code})"));
            info = format!("KRB Error: {what}");
            s.d.expert.push((if code == 25 { Level::Chat } else { Level::Note }, "Kerberos", what.into()));
        }
        let children = asn(b, c.buf, c.base, at, end, 0);
        c.out.push(Field { name: "", text: "すべての項目 (ASN.1)".into(), value: Value::None, at: (c.buf, c.base + at, c.base + end), children });
        c.pos = end;
        s.info("KRB5", info);
        Some(format!("Kerberos, {kind}"))
    });
    Some(())
}

fn snmp(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("snmp", c, |s, c| {
        let b = c.b;
        let (_, at, end) = tlv(b, 0)?;
        let (_, v, next) = tlv(b, at)?;
        let version = int(&b[v..next]);
        c.note("snmp.version", Value::Num(version), format!("版: {}", match version {
            0 => "v1",
            1 => "v2c",
            _ => "v3",
        }));
        let mut info = "SNMPv3".to_string();
        if version < 3 {
            let (_, x, y) = tlv(b, next)?;
            let t = String::from_utf8_lossy(&b[x..y]).into_owned();
            c.pos = x;
            c.field("snmp.community", y - x, Value::Text(t.clone()), format!("コミュニティ: {t}"));
            let (t, p, _) = tlv(b, y)?;
            let kind = ["get-request", "get-next-request", "get-response", "set-request", "trap", "getBulkRequest", "informRequest", "snmpV2-trap"].get(usize::from(t & 31)).copied().unwrap_or("?");
            c.note("snmp.data", Value::Num(u64::from(t & 31)), format!("操作: {kind}"));
            info = kind.into();
            // request id, error, index, and the list
            let mut q = p;
            for _ in 0..3 {
                q = tlv(b, q)?.2;
            }
            let (_, mut q, stop) = tlv(b, q)?;
            while q < stop {
                let (_, one, two) = tlv(b, q)?;
                let (_, a, z) = tlv(b, one)?;
                let o = oid(&b[a..z]);
                c.note("snmp.name", Value::Text(o.clone()), format!("項目: {o}"));
                info += &format!(" {o}");
                q = two;
            }
        }
        let children = asn(b, c.buf, c.base, 0, end, 0);
        c.out.push(Field { name: "", text: "すべての項目 (ASN.1)".into(), value: Value::None, at: (c.buf, c.base, c.base + end), children });
        c.pos = end;
        s.info("SNMP", info);
        Some("Simple Network Management Protocol".into())
    });
    Some(())
}

// --- Windows ----------------------------------------------------------------

fn utf16(b: &[u8]) -> String {
    String::from_utf16_lossy(&b.chunks_exact(2).map(|x| u16::from_le_bytes([x[0], x[1]])).collect::<Vec<_>>())
}

fn status_name(v: u64) -> String {
    match v {
        0 => "STATUS_SUCCESS".into(),
        0x103 => "STATUS_PENDING".into(),
        0x8000_0005 => "STATUS_BUFFER_OVERFLOW".into(),
        0x8000_0006 => "STATUS_NO_MORE_FILES".into(),
        0xc000_000d => "STATUS_INVALID_PARAMETER".into(),
        0xc000_0011 => "STATUS_END_OF_FILE".into(),
        0xc000_0016 => "STATUS_MORE_PROCESSING_REQUIRED".into(),
        0xc000_0022 => "STATUS_ACCESS_DENIED".into(),
        0xc000_0034 => "STATUS_OBJECT_NAME_NOT_FOUND".into(),
        0xc000_006d => "STATUS_LOGON_FAILURE".into(),
        0xc000_00bb => "STATUS_NOT_SUPPORTED".into(),
        0xc000_00cc => "STATUS_BAD_NETWORK_NAME".into(),
        v => format!("0x{v:08x}"),
    }
}

fn smb(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("smb2", c, |s, c| {
        c.num("nbss.length", 4, "長さ (NetBIOS)")?;
        if c.rest().starts_with(b"\xfdSMB") {
            c.field("smb2.server_component_smb2_transform", 4, Value::None, "暗号化された SMB 3");
            c.bytes("smb2.header.transform.signature", 16, "認証コード")?;
            c.bytes("smb2.header.transform.nonce", 16, "使い捨ての数")?;
            c.le_as("smb2.header.transform.msg_size", 4, |v| format!("元の長さ: {v}"))?;
            c.field("", 4, Value::None, "方式");
            c.le_as("smb2.sesid", 8, |v| format!("セッション: 0x{v:016x}"))?;
            let n = c.rest().len();
            c.bytes("smb2.header.transform.enc_data", n, "暗号化されたデータ")?;
            s.info("SMB2", "Encrypted SMB3");
            return Some("SMB 3 (暗号化)".into());
        }
        let mut infos = vec![];
        loop {
            let at = c.pos;
            let b = c.rest();
            if b.len() < 64 || !b.starts_with(b"\xfeSMB") {
                let n = b.len();
                c.bytes("smb2.data", n, "データ")?;
                break;
            }
            let from = c.out.len();
            c.field("smb2.server_component", 4, Value::None, "SMB 2 / 3");
            c.field("", 4, Value::None, "ヘッダ長・消費クレジット");
            let status = c.peek_le(c.pos, 4)?;
            let flags = c.peek_le(at + 16, 4)?;
            let response = flags & 1 != 0;
            c.le_as("smb2.nt_status", 4, |v| if response { format!("結果: {}", status_name(v)) } else { format!("チャネル: {v}") })?;
            let cmd = c.peek_le(c.pos, 2)?;
            let names = ["Negotiate Protocol", "Session Setup", "Session Logoff", "Tree Connect", "Tree Disconnect", "Create", "Close", "Flush", "Read", "Write", "Lock", "Ioctl", "Cancel", "KeepAlive", "Find", "Notify", "GetInfo", "SetInfo", "Break"];
            let name = names.get(cmd as usize).copied().unwrap_or("?");
            c.le_as("smb2.cmd", 2, |v| format!("操作: {name} ({v})"))?;
            c.le_as("smb2.credits", 2, |v| format!("クレジット: {v}"))?;
            c.le_as("smb2.flags", 4, |v| format!("フラグ: 0x{v:08x}{}{}", if v & 1 != 0 { " 応答" } else { " 要求" }, if v & 8 != 0 { " 署名あり" } else { "" }))?;
            let v = c.peek_le(c.pos - 4, 4)?;
            c.bits(v, &[("smb2.flags.response", 1, "応答"), ("smb2.flags.signature", 8, "署名")]);
            let next = c.le_as("smb2.chain_offset", 4, |v| format!("次のメッセージまで: {v}"))? as usize;
            c.le_as("smb2.msg_id", 8, |v| format!("番号: {v}"))?;
            c.field("", 4, Value::None, "予約");
            c.le_as("smb2.tid", 4, |v| format!("接続した共有: 0x{v:08x}"))?;
            c.le_as("smb2.sesid", 8, |v| format!("セッション: 0x{v:016x}"))?;
            c.bytes("smb2.signature", 16, "署名")?;
            let mut info = format!("{name} {}", if response { "Response" } else { "Request" });
            let msg = c.b;
            let slice = |off: usize, n: usize| msg.get(at + off..at + off + n);
            if !response {
                let le = |p: usize, n: usize| Some(msg.get(at + 64 + p..at + 64 + p + n)?.iter().rev().fold(0usize, |v, b| v << 8 | usize::from(*b)));
                let (key, x) = match cmd {
                    3 => ("smb2.tree", slice(le(4, 2)?, le(6, 2)?)),
                    5 => ("smb2.filename", slice(le(44, 2)?, le(46, 2)?)),
                    14 => ("smb2.search", slice(le(24, 2)?, le(26, 2)?)),
                    _ => ("", None),
                };
                if let Some(x) = x {
                    let t = utf16(x);
                    c.note(key, Value::Text(t.clone()), format!("名前: {}", if t.is_empty() { "(共有の一番上)" } else { &t }));
                    info += &format!(" {}: {t}", if cmd == 3 { "Tree" } else { "File" });
                }
                if matches!(cmd, 8 | 9) {
                    let (n, off) = (le(4, 4)?, le(8, 8)?);
                    info += &format!(" Len:{n} Off:{off}");
                }
            } else if status != 0 {
                info += &format!(", Error: {}", status_name(status));
                if !matches!(status, 0xc000_0016 | 0x103 | 0x8000_0006 | 0x8000_0005) {
                    s.d.expert.push((Level::Note, "SMB", format!("SMB: {}", status_name(status))));
                }
            }
            let end = if next > 0 { at + next } else { c.b.len() };
            let n = end.checked_sub(c.pos)?;
            c.bytes("smb2.data", n, "中身")?;
            c.group(from, at, "", info.clone());
            infos.push(info);
            if next == 0 {
                break;
            }
        }
        s.info("SMB2", infos.join(";"));
        Some("SMB2 (Server Message Block 2 / 3)".into())
    });
    Some(())
}

fn dcerpc(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("dcerpc", c, |s, c| {
        c.num("dcerpc.ver", 1, "版")?;
        c.num("dcerpc.ver_minor", 1, "小さい版")?;
        let t = c.peek(c.pos, 1)?;
        let name = match t {
            0 => "Request",
            2 => "Response",
            3 => "Fault",
            11 => "Bind",
            12 => "Bind_ack",
            13 => "Bind_nak",
            14 => "Alter_context",
            15 => "Alter_context_resp",
            16 => "AUTH3",
            _ => "PDU",
        };
        c.num_as("dcerpc.pkt_type", 1, |v| format!("種類: {name} ({v})"))?;
        c.num_as("dcerpc.cn_flags", 1, |v| format!("フラグ: 0x{v:02x}"))?;
        c.field("dcerpc.drep", 4, Value::None, "数の並べ方");
        let n = c.le_as("dcerpc.cn_frag_len", 2, |v| format!("長さ: {v}"))? as usize;
        let auth = c.le_as("dcerpc.cn_auth_len", 2, |v| format!("認証部分の長さ: {v}"))? as usize;
        let id = c.le_as("dcerpc.cn_call_id", 4, |v| format!("呼び出し番号: {v}"))?;
        let mut info = format!("{name}: call_id: {id}");
        match t {
            0 => {
                c.le_as("dcerpc.cn_alloc_hint", 4, |v| format!("データの長さの目安: {v}"))?;
                let x = c.le_as("dcerpc.cn_ctx_id", 2, |v| format!("文脈: {v}"))?;
                let op = c.le_as("dcerpc.opnum", 2, |v| format!("操作番号: {v}"))?;
                info += &format!(", opnum: {op}, Ctx: {x}");
            }
            11 | 14 => {
                c.field("", 8, Value::None, "最大の長さ・グループ");
                let k = c.le_as("dcerpc.cn_num_ctx_items", 1, |v| format!("文脈の数: {v}"))?;
                c.field("", 3, Value::None, "予約");
                for _ in 0..k {
                    c.le_as("dcerpc.cn_ctx_id", 2, |v| format!("文脈: {v}"))?;
                    let m = c.le_as("", 2, |v| format!("表現の数: {}", v & 255))? as usize & 255;
                    let g = guid(c.b.get(c.pos..c.pos + 16)?);
                    let known = match &g[..8] {
                        "e1af8308" => "EPM",
                        "12345778" if g.ends_with("ab") => "LSARPC",
                        "12345778" => "SAMR",
                        "12345678" => "NETLOGON",
                        "e3514235" => "DRSUAPI",
                        "3919286a" => "DSSETUP",
                        "4b324fc8" => "SRVSVC",
                        "6bffd098" => "WKSSVC",
                        _ => "",
                    };
                    c.field("dcerpc.cn_bind_to_uuid", 20, Value::Text(g.clone()), format!("相手の機能: {known} {g}"));
                    c.field("", 20 * m, Value::None, "データの表し方");
                    if !info.contains(known) {
                        info += &format!(", {known}");
                    }
                }
            }
            3 => {
                c.field("", 8, Value::None, "予約");
                c.le_as("dcerpc.cn_status", 4, |v| format!("エラー: 0x{v:08x}"))?;
                s.d.expert.push((Level::Note, "RPC", "RPC の呼び出しが失敗しました".into()));
            }
            _ => {}
        }
        let stop = n.min(c.b.len());
        let tail = if auth > 0 { auth + 8 } else { 0 };
        if let Some(k) = stop.checked_sub(c.pos + tail).filter(|k| *k > 0) {
            c.bytes("dcerpc.stub_data", k, "中身")?;
        }
        if auth > 0 {
            c.num_as("dcerpc.auth_type", 1, |v| format!("認証: {}", match v {
                9 => "SPNEGO",
                10 => "NTLMSSP",
                16 => "Kerberos",
                68 => "NETLOGON Secure Channel",
                _ => "その他",
            }))?;
            c.num_as("dcerpc.auth_level", 1, |v| format!("保護: {}", match v {
                5 => "署名",
                6 => "暗号化",
                _ => "接続時だけ",
            }))?;
            c.field("", 6, Value::None, "詰め物と番号");
            c.bytes("dcerpc.auth_credentials", auth, "認証データ")?;
        }
        s.info("DCERPC", info);
        Some(format!("DCE/RPC {name}"))
    });
    Some(())
}

// --- routing ------------------------------------------------------------------

fn bgp(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("bgp", c, |s, c| {
        c.bytes("bgp.marker", 16, "目印")?;
        let n = c.num("bgp.length", 2, "長さ")? as usize;
        let t = c.peek(c.pos, 1)?;
        let name = ["", "OPEN", "UPDATE", "NOTIFICATION", "KEEPALIVE", "ROUTE-REFRESH"].get(t as usize).copied().unwrap_or("?");
        c.num_as("bgp.type", 1, |v| format!("種類: {name} ({v})"))?;
        let mut info = format!("{name} Message");
        let prefix = |c: &mut Cur, key: &'static str| -> Option<String> {
            let l = c.peek(c.pos, 1)? as usize;
            let k = l.div_ceil(8);
            let mut a = [0; 4];
            a.get_mut(..k)?.copy_from_slice(c.b.get(c.pos + 1..c.pos + 1 + k)?);
            let p = format!("{}/{l}", Ipv4Addr::from(a));
            c.field(key, 1 + k, Value::Text(p.clone()), format!("経路: {p}"));
            Some(p)
        };
        match t {
            1 => {
                c.num("bgp.open.version", 1, "版")?;
                let a = c.num("bgp.open.myas", 2, "AS 番号")?;
                c.num("bgp.open.holdtime", 2, "保持時間 (秒)")?;
                c.ip("bgp.open.identifier", "ルータ ID")?;
                info += &format!(" AS {a}");
            }
            2 => {
                let w = c.num("bgp.update.withdrawn_routes.length", 2, "取り消しの長さ")? as usize + c.pos;
                while c.pos < w {
                    info += &format!(" withdraw {}", prefix(c, "bgp.withdrawn_prefix")?);
                }
                let e = c.num("bgp.update.path_attributes.length", 2, "属性の長さ")? as usize + c.pos;
                while c.pos < e {
                    let f = c.peek(c.pos, 1)?;
                    let k = c.peek(c.pos + 1, 1)?;
                    let (h, l) = if f & 0x10 != 0 { (4, c.peek(c.pos + 2, 2)?) } else { (3, c.peek(c.pos + 2, 1)?) };
                    let v = c.b.get(c.pos + h..c.pos + h + l as usize)?;
                    let text = match (k, v.len()) {
                        (1, 1) => format!("ORIGIN: {}", ["IGP", "EGP", "INCOMPLETE"][usize::from(v[0]).min(2)]),
                        (3, 4) => format!("NEXT_HOP: {}.{}.{}.{}", v[0], v[1], v[2], v[3]),
                        (4, 4) => format!("MED: {}", int(v)),
                        (5, 4) => format!("LOCAL_PREF: {}", int(v)),
                        (2, _) => {
                            let size = if v.len() >= 2 && v.len() == 2 + usize::from(v[1]) * 4 { 4 } else { 2 };
                            format!("AS_PATH: {}", v.get(2..).unwrap_or(&[]).chunks(size).map(|x| int(x).to_string()).collect::<Vec<_>>().join(" "))
                        }
                        _ => format!("属性 {k}: {}", hex(v)),
                    };
                    c.field("bgp.update.path_attribute", h + l as usize, Value::Text(text.clone()), text);
                }
                while c.pos < n.min(c.b.len()) {
                    info += &format!(" {}", prefix(c, "bgp.nlri_prefix")?);
                }
            }
            3 => {
                c.num("bgp.notify.major_error", 1, "エラー")?;
                c.num("bgp.notify.minor_error", 1, "細かいエラー")?;
                s.d.expert.push((Level::Warn, "BGP", "BGP の接続がエラーで終わりました".into()));
            }
            _ => {}
        }
        if let Some(k) = n.checked_sub(c.pos).filter(|k| *k > 0) {
            c.bytes("", k, "残り")?;
        }
        s.info("BGP", info);
        Some(format!("Border Gateway Protocol, {name}"))
    });
    Some(())
}

pub(crate) fn ospf(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("ospf", c, |s, c| {
        c.num("ospf.version", 1, "版")?;
        let t = c.peek(c.pos, 1)?;
        let name = ["", "Hello Packet", "DB Description", "LS Request", "LS Update", "LS Acknowledge"].get(t as usize).copied().unwrap_or("?");
        c.num_as("ospf.msg", 1, |v| format!("種類: {name} ({v})"))?;
        c.num("ospf.packet_length", 2, "長さ")?;
        let id = c.ip("ospf.srcrouter", "ルータ ID")?;
        c.ip("ospf.area_id", "エリア")?;
        c.num_as("ospf.checksum", 2, |v| format!("チェックサム: 0x{v:04x}"))?;
        c.num("ospf.auth.type", 2, "認証の種類")?;
        c.bytes("ospf.auth.data", 8, "認証データ")?;
        if t == 1 {
            c.ip("ospf.hello.network_mask", "マスク")?;
            c.num("ospf.hello.hello_interval", 2, "Hello の間隔 (秒)")?;
            c.num_as("ospf.hello.options", 1, |v| format!("オプション: 0x{v:02x}"))?;
            c.num("ospf.hello.router_priority", 1, "優先度")?;
            c.num("ospf.hello.router_dead_interval", 4, "切断とみなす時間 (秒)")?;
            c.ip("ospf.hello.designated_router", "代表ルータ")?;
            c.ip("ospf.hello.backup_designated_router", "予備の代表ルータ")?;
            while c.rest().len() >= 4 {
                c.ip("ospf.hello.active_neighbor", "見えている隣")?;
            }
        } else {
            let n = c.rest().len();
            c.bytes("ospf.data", n, "中身")?;
        }
        s.info("OSPF", name);
        let _ = id;
        Some(format!("Open Shortest Path First, {name}"))
    });
    Some(())
}

fn rip(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("rip", c, |s, c| {
        let op = c.num_as("rip.command", 1, |v| format!("操作: {}", if v == 1 { "要求" } else { "応答" }))?;
        c.num("rip.version", 1, "版")?;
        c.field("", 2, Value::None, "予約");
        while c.rest().len() >= 20 {
            let (from, at) = (c.out.len(), c.pos);
            c.num("rip.family", 2, "種類")?;
            c.num("rip.route_tag", 2, "タグ")?;
            let a = c.ip("rip.ip", "ネットワーク")?;
            let m = c.ip("rip.netmask", "マスク")?;
            c.ip("rip.next_hop", "次のホップ")?;
            let k = c.num("rip.metric", 4, "距離")?;
            c.group(from, at, "", format!("{a}/{} 距離 {k}", u32::from(m).count_ones()));
        }
        s.info("RIPv2", if op == 1 { "Request" } else { "Response" });
        Some("Routing Information Protocol".into())
    });
    Some(())
}

pub(crate) fn igmp(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("igmp", c, |s, c| {
        let t = c.peek(c.pos, 1)?;
        let name = match t {
            0x11 => "Membership Query",
            0x12 | 0x16 | 0x22 => "Membership Report",
            0x17 => "Leave Group",
            _ => "IGMP",
        };
        c.num_as("igmp.type", 1, |v| format!("種類: {name} (0x{v:02x})"))?;
        c.num("igmp.max_resp", 1, "応答を待つ時間 (0.1 秒単位)")?;
        c.num_as("igmp.checksum", 2, |v| format!("チェックサム: 0x{v:04x}"))?;
        let mut info = name.to_string();
        if t == 0x22 {
            c.field("", 2, Value::None, "予約");
            let n = c.num("igmp.num_grp_recs", 2, "グループの数")?;
            for _ in 0..n {
                c.num("igmp.record_type", 1, "記録の種類")?;
                let aux = c.num("igmp.aux_data_len", 1, "追加データ")? as usize * 4;
                let k = c.num("igmp.num_src", 2, "送信元の数")? as usize * 4;
                info += &format!(" {}", c.ip("igmp.maddr", "グループ")?);
                c.field("", k + aux, Value::None, "送信元");
            }
        } else {
            let a = c.ip("igmp.maddr", "グループ")?;
            if !a.is_unspecified() {
                info += &format!(" {a}");
            }
            let n = c.rest().len();
            if n > 0 {
                c.field("", n, Value::None, "追加の項目");
            }
        }
        s.info("IGMP", info);
        Some(format!("IGMP, {name}"))
    });
    Some(())
}

pub(crate) fn vrrp(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("vrrp", c, |s, c| {
        c.num_as("vrrp.typever", 1, |v| format!("版 {}, 種類 {}", v >> 4, v & 15))?;
        let id = c.num("vrrp.virt_rtr_id", 1, "グループ")?;
        let p = c.num("vrrp.prio", 1, "優先度")?;
        let n = c.num("vrrp.addr_count", 1, "アドレスの数")?;
        c.num_as("vrrp.adver_int", 2, |v| format!("通知の間隔: {} ms", (v & 0xfff) * 10))?;
        c.num_as("vrrp.checksum", 2, |v| format!("チェックサム: 0x{v:04x}"))?;
        for _ in 0..n {
            c.ip("vrrp.ip_addr", "仮想アドレス")?;
        }
        s.info("VRRP", format!("Announcement (v3) VRID {id} 優先度 {p}"));
        Some("Virtual Router Redundancy Protocol".into())
    });
    Some(())
}

pub(crate) fn esp(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("esp", c, |s, c| {
        let spi = c.num_as("esp.spi", 4, |v| format!("SPI: 0x{v:08x}"))?;
        let q = c.num("esp.sequence", 4, "順序番号")?;
        let n = c.rest().len();
        c.bytes("esp.encrypted_data", n, "暗号化されたデータ")?;
        s.info("ESP", format!("ESP (SPI=0x{spi:08x}) 順序番号 {q}"));
        Some("Encapsulating Security Payload".into())
    });
    Some(())
}

// --- Ethernet -------------------------------------------------------------------

pub(crate) fn stp(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("stp", c, |s, c| {
        c.field("llc", 3, Value::None, "LLC");
        c.num("stp.protocol", 2, "プロトコル")?;
        let v = c.num_as("stp.version", 1, |v| format!("版: {}", ["STP", "", "RSTP", "MSTP"].get(v as usize).unwrap_or(&"?")))?;
        let t = c.num_as("stp.type", 1, |v| format!("種類: 0x{v:02x}"))?;
        if t == 0x80 {
            s.info("STP", "Topology Change Notification");
            return Some("Spanning Tree Protocol".into());
        }
        let f = c.num_as("stp.flags", 1, |v| format!("フラグ: 0x{v:02x}"))?;
        c.bits(f, &[("stp.flags.tc", 1, "構成の変化"), ("stp.flags.proposal", 2, "提案"), ("stp.flags.port_role", 12, "ポートの役割"), ("stp.flags.learning", 16, "学習中"), ("stp.flags.forwarding", 32, "転送中"), ("stp.flags.agreement", 64, "同意"), ("stp.flags.tcack", 128, "変化の確認")]);
        let p = c.num("stp.root.prio", 2, "ルートの優先度")?;
        let m = c.mac("stp.root.hw", "ルート")?;
        let cost = c.num("stp.root.cost", 4, "ルートまでのコスト")?;
        c.num("stp.bridge.prio", 2, "このスイッチの優先度")?;
        c.mac("stp.bridge.hw", "このスイッチ")?;
        let port = c.num_as("stp.port", 2, |v| format!("ポート: 0x{v:04x}"))?;
        for (name, label) in [("stp.msg_age", "経過時間"), ("stp.max_age", "最大の経過時間"), ("stp.hello", "Hello の間隔"), ("stp.forward", "転送までの遅れ")] {
            c.num_as(name, 2, |v| format!("{label}: {} 秒", v as f64 / 256.0))?;
        }
        let n = c.rest().len();
        if n > 0 {
            c.field("", n, Value::None, "追加の項目");
        }
        s.info("STP", format!("{}{} Root = {p}/{m} Cost = {cost} Port = 0x{port:04x}", if v >= 2 { "RST" } else { "Conf" }, if f & 1 != 0 { ". TC +" } else { "." }));
        Some("Spanning Tree Protocol".into())
    });
    Some(())
}

pub(crate) fn lldp(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("lldp", c, |s, c| {
        let mut info = vec![];
        while c.rest().len() >= 2 {
            let h = c.peek(c.pos, 2)?;
            let (t, n) = (h >> 9, (h & 511) as usize);
            if t == 0 {
                c.field("", 2, Value::None, "終わり");
                break;
            }
            let v = c.b.get(c.pos + 2..c.pos + 2 + n)?;
            let text = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
            let (name, label, value) = match t {
                1 => ("lldp.chassis.id", "機器", if v.first() == Some(&4) { hex(&v[1..]) } else { text(v.get(1..)?) }),
                2 => ("lldp.port.id", "ポート", text(v.get(1..)?)),
                3 => ("lldp.time_to_live", "有効時間 (秒)", int(v).to_string()),
                4 => ("lldp.port.desc", "ポートの説明", text(v)),
                5 => ("lldp.tlv.system.name", "機器の名前", text(v)),
                6 => ("lldp.tlv.system.desc", "機器の説明", text(v)),
                7 => ("lldp.tlv.system_cap", "機能", hex(v)),
                8 => ("lldp.mgn.addr", "管理アドレス", v.get(2..6).map_or(String::new(), |a| format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]))),
                _ => ("lldp.orgtlv", "独自の項目", hex(v)),
            };
            if matches!(t, 2 | 5) {
                info.push(value.clone());
            }
            c.field(name, 2 + n, Value::Text(value.clone()), format!("{label}: {value}"));
        }
        info.reverse();
        s.info("LLDP", info.join(" "));
        Some("Link Layer Discovery Protocol".into())
    });
    Some(())
}

pub(crate) fn looped(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("loop", c, |s, c| {
        c.num("loop.skipcount", 2, "読み飛ばす数")?;
        c.le_as("loop.function", 2, |v| format!("機能: {v}"))?;
        let n = c.rest().len();
        c.bytes("data.data", n, "データ")?;
        s.info("LOOP", "Reply");
        Some("Configuration Test Protocol (ループ検知)".into())
    });
    Some(())
}

pub(crate) fn lacp(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("lacp", c, |s, c| {
        c.num("slow.subtype", 1, "種類")?;
        c.num("lacp.version", 1, "版")?;
        for (who, sys, key, port, state) in [("自分", "lacp.actor.sysid", "lacp.actor.key", "lacp.actor.port", "lacp.flags.a"), ("相手", "lacp.partner.sysid", "lacp.partner.key", "lacp.partner.port", "lacp.flags.p")] {
            c.field("", 2, Value::None, format!("{who}の情報"));
            c.num("", 2, "優先度")?;
            c.mac(sys, &format!("{who}の機器"))?;
            c.num(key, 2, &format!("{who}のキー"))?;
            c.num("", 2, "ポートの優先度")?;
            c.num(port, 2, &format!("{who}のポート"))?;
            c.num_as(state, 1, |v| format!("{who}の状態: 0x{v:02x}{}", if v & 0x38 == 0x38 { " (集約中)" } else { "" }))?;
            c.field("", 3, Value::None, "予約");
        }
        let n = c.rest().len();
        c.field("", n, Value::None, "残り");
        s.info("LACP", "Link Aggregation Control Protocol");
        Some("Link Aggregation Control Protocol".into())
    });
    Some(())
}

pub(crate) fn eapol(s: &mut Dis, c: &mut Cur) -> Step {
    let mut inside = false;
    s.layer("eapol", c, |s, c| {
        c.num("eapol.version", 1, "版")?;
        let t = c.num_as("eapol.type", 1, |v| format!("種類: {}", ["EAP Packet", "Start", "Logoff", "Key"].get(v as usize).unwrap_or(&"?")))?;
        let n = c.num("eapol.len", 2, "長さ")? as usize;
        match t {
            1 => s.info("EAPOL", "Start"),
            2 => s.info("EAPOL", "Logoff"),
            3 => {
                c.num("eapol.keydes.type", 1, "鍵の種類")?;
                let i = c.num_as("wlan_rsna_eapol.keydes.key_info", 2, |v| format!("鍵の情報: 0x{v:04x}"))?;
                let k = c.rest().len().min(n.checked_sub(3)?);
                c.bytes("eapol.keydes.data", k, "鍵のデータ")?;
                // pairwise, ack, mic, secure
                let m = match (i & 8 != 0, i & 0x80 != 0, i & 0x100 != 0, i & 0x200 != 0) {
                    (true, true, false, _) => "Key (Message 1 of 4)",
                    (true, false, true, false) => "Key (Message 2 of 4)",
                    (true, true, true, _) => "Key (Message 3 of 4)",
                    (true, false, true, true) => "Key (Message 4 of 4)",
                    (false, true, ..) => "Key (Group Message 1 of 2)",
                    _ => "Key (Group Message 2 of 2)",
                };
                s.info("EAPOL", m);
            }
            _ => inside = true,
        }
        Some("802.1X Authentication".into())
    }).then_some(())?;
    if inside {
        eap(s, &mut Cur::new(c.rest(), c.buf, c.base + c.pos))?;
    }
    Some(())
}

fn eap(s: &mut Dis, c: &mut Cur) -> Step {
    let mut inside = None;
    s.layer("eap", c, |s, c| {
        let k = c.peek(c.pos, 1)?;
        let name = ["", "Request", "Response", "Success", "Failure"].get(k as usize).copied().unwrap_or("?");
        c.num_as("eap.code", 1, |v| format!("種類: {name} ({v})"))?;
        c.num("eap.id", 1, "番号")?;
        let n = c.num("eap.len", 2, "長さ")? as usize;
        let mut info = name.to_string();
        if n > 4 {
            let t = c.peek(c.pos, 1)?;
            let m = match t {
                1 => "Identity",
                3 => "Legacy Nak",
                4 => "MD5-Challenge",
                13 => "TLS EAP (EAP-TLS)",
                25 => "Protected EAP (EAP-PEAP)",
                26 => "MS-CHAP-V2",
                _ => "EAP",
            };
            c.num_as("eap.type", 1, |v| format!("方式: {m} ({v})"))?;
            info += &format!(", {m}");
            let k = c.rest().len().min(n - 5);
            if t == 1 {
                let who = c.text("eap.identity", k, "名前")?;
                if !who.is_empty() {
                    info += &format!(" {who}");
                }
            } else if matches!(t, 13 | 25) && k > 0 {
                let f = c.num_as("eap.tls.flags", 1, |v| format!("フラグ: 0x{v:02x}{}{}{}", if v & 0x80 != 0 { " 長さあり" } else { "" }, if v & 0x40 != 0 { " 続きあり" } else { "" }, if v & 0x20 != 0 { " 開始" } else { "" }))?;
                let mut k = k - 1;
                if f & 0x80 != 0 {
                    c.num("eap.tls.len", 4, "TLS の長さ")?;
                    k = k.checked_sub(4)?;
                }
                let b = c.b.get(c.pos..c.pos + k)?;
                if k > 0 && matches!(b[0], 20..=23) && f & 0x40 == 0 && length("tls", b).is_ok() {
                    inside = Some((c.pos, k));
                } else if k > 0 {
                    c.bytes("eap.tls.fragment", k, "TLS の一部")?;
                }
                if f & 0x20 != 0 {
                    info += " Start";
                }
            } else {
                c.bytes("eap.data", k, "データ")?;
            }
        }
        if k == 4 {
            s.d.expert.push((Level::Warn, "認証", "EAP の認証に失敗しました".into()));
        }
        s.info("EAP", info);
        Some("Extensible Authentication Protocol".into())
    });
    if let Some((at, n)) = inside {
        let info = std::mem::take(&mut s.d.info);
        let (mut at, end, mut all) = (at, at + n, vec![]);
        while let Ok(n) = length("tls", &c.b[at..end]) {
            s.d.info.clear();
            tls(s, &mut Cur::new(&c.b[at..at + n], c.buf, c.base + at));
            all.push(std::mem::take(&mut s.d.info));
            at += n;
            if at >= end {
                break;
            }
        }
        s.info("EAP", format!("{info}: {}", all.join(", ")));
    }
    Some(())
}

pub(crate) fn wireless(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("radiotap", c, |_, c| {
        c.field("", 2, Value::None, "版");
        let n = c.le_as("radiotap.length", 2, |v| format!("長さ: {v}"))? as usize;
        let p = c.le_as("radiotap.present", 4, |v| format!("項目: 0x{v:08x}"))?;
        if p & 8 != 0 {
            c.le_as("radiotap.channel.freq", 2, |v| format!("周波数: {v} MHz"))?;
            c.field("", 2, Value::None, "チャネルの種類");
        }
        if p & 0x20 != 0 {
            let v = c.peek(c.pos, 1)? as u8 as i8;
            c.field("radiotap.dbm_antsignal", 1, Value::Real(v.into()), format!("信号の強さ: {v} dBm"));
        }
        c.pos = n;
        Some(format!("Radiotap Header, {n} バイト"))
    }).then_some(())?;
    let mut body = 0;
    let mut open = false;
    s.layer("wlan", c, |s, c| {
        let fc = c.peek_le(c.pos, 2)?;
        let (t, sub, flags) = (fc >> 2 & 3, fc >> 4 & 15, fc >> 8);
        let name = match (t, sub) {
            (0, 0) => "Association Request",
            (0, 1) => "Association Response",
            (0, 2) => "Reassociation Request",
            (0, 3) => "Reassociation Response",
            (0, 4) => "Probe Request",
            (0, 5) => "Probe Response",
            (0, 8) => "Beacon frame",
            (0, 10) => "Disassociate",
            (0, 11) => "Authentication",
            (0, 12) => "Deauthentication",
            (0, 13) => "Action",
            (1, 11) => "Request-to-send",
            (1, 12) => "Clear-to-send",
            (1, 13) => "Acknowledgement",
            (2, 4) => "Null function",
            (2, 8) => "QoS Data",
            (2, _) => "Data",
            _ => "802.11",
        };
        c.field("wlan.fc.type_subtype", 2, Value::Num(t << 4 | sub), format!("種類: {name}"));
        c.bits(flags, &[("wlan.fc.tods", 1, "AP へ"), ("wlan.fc.fromds", 2, "AP から"), ("wlan.fc.retry", 8, "再送"), ("wlan.fc.protected", 0x40, "保護 (暗号化)")]);
        c.le_as("wlan.duration", 2, |v| format!("占有時間: {v} µs"))?;
        let to = c.mac("wlan.ra", "受信")?;
        let mut from = to;
        if t != 1 || sub == 11 {
            from = c.mac("wlan.ta", "送信")?;
        }
        (s.d.src, s.d.dst) = (from.to_string(), if to.0 == [255; 6] { "Broadcast".into() } else { to.to_string() });
        s.d.eth = Some((from, to));
        let mut info = name.to_string();
        if t != 1 {
            c.mac("wlan.bssid", "もう一つのアドレス")?;
            let q = c.le_as("wlan.seq", 2, |v| format!("順序番号: {}", v >> 4))?;
            info += &format!(", SN={}", q >> 4);
            if t == 2 && sub & 8 != 0 {
                c.le_as("wlan.qos", 2, |v| format!("優先度: {}", v & 7))?;
            }
        }
        if flags & 8 != 0 {
            s.d.expert.push((Level::Note, "無線", "無線での再送".into()));
        }
        if t == 0 && flags & 0x40 == 0 {
            let fixed = match sub {
                5 | 8 => 12,
                0 => 4,
                1 | 3 => 6,
                2 => 10,
                11 => 6,
                10 | 12 => 2,
                _ => 0,
            };
            if sub == 11 {
                let (a, st) = (c.peek_le(c.pos, 2)?, c.peek_le(c.pos + 4, 2)?);
                c.field("wlan.fixed.auth.alg", 6, Value::Num(a), format!("認証方式: {}, 結果 {st}", ["Open System", "", "FT", "SAE"].get(a as usize).unwrap_or(&"?")));
            } else if matches!(sub, 10 | 12) {
                let r = c.le_as("wlan.fixed.reason_code", 2, |v| format!("理由: {v}"))?;
                info += &format!(", 理由 {r}");
            } else if fixed > 0 {
                c.field("", fixed, Value::None, "決まった項目");
            }
            while matches!(sub, 0..=5 | 8) && c.rest().len() >= 2 {
                let (k, n) = (c.peek(c.pos, 1)?, c.peek(c.pos + 1, 1)? as usize);
                if k == 0 {
                    let t = String::from_utf8_lossy(c.b.get(c.pos + 2..c.pos + 2 + n)?).into_owned();
                    c.field("wlan.ssid", 2 + n, Value::Text(t.clone()), format!("SSID: {t}"));
                    info += &format!(", SSID={}", if t.is_empty() { "ワイルドカード".into() } else { format!("\"{t}\"") });
                } else {
                    c.bytes("wlan.tag", 2 + n, &format!("項目 {k}{}", match k {
                        1 => " (速度)",
                        3 => " (チャネル)",
                        48 => " (RSN: 暗号と認証)",
                        54 => " (高速ローミング)",
                        _ => "",
                    }))?;
                }
            }
        }
        body = t * u64::from(sub & 4 == 0);
        open = flags & 0x40 == 0;
        if t == 2 && !open {
            let n = c.rest().len();
            c.bytes("wlan.ccmp", n, "暗号化されたデータ")?;
        }
        s.info("802.11", info);
        Some(format!("IEEE 802.11 {name}"))
    }).then_some(())?;
    if body == 2 && open && c.rest().len() > 8 {
        let kind = c.peek(c.pos + 6, 2)?;
        s.layer("llc", c, |_, c| {
            c.field("", 6, Value::None, "LLC / SNAP");
            c.num_as("llc.type", 2, |v| format!("種類: 0x{v:04x}"))?;
            Some("Logical-Link Control".into())
        });
        let mut inner = Cur::new(c.rest(), c.buf, c.base + c.pos);
        return match kind {
            0x888e => eapol(s, &mut inner),
            0x0800 => s.ipv4(&mut inner),
            0x86dd => s.ipv6(&mut inner),
            0x0806 => s.arp(&mut inner),
            _ => s.data(&mut inner, "データ"),
        };
    }
    s.data(c, "データ")
}

// --- UDP -----------------------------------------------------------------------

pub(crate) fn udp(s: &mut Dis, c: &mut Cur, a: u16, b: u16) -> Step {
    let has = |p: u16| a == p || b == p;
    if has(53) {
        return dns(s, c, false, "dns");
    }
    if has(5353) {
        return dns(s, c, false, "mdns");
    }
    if has(67) || has(68) {
        return dhcp(s, c);
    }
    if has(4789) {
        s.layer("vxlan", c, |s, c| {
            c.num_as("vxlan.flags", 4, |v| format!("フラグ: 0x{v:08x}"))?;
            let v = c.peek(c.pos, 3)?;
            c.num("vxlan.vni", 3, "ネットワーク番号 (VNI)")?;
            c.field("", 1, Value::None, "予約");
            s.info("VXLAN", format!("VNI {v}"));
            Some(format!("Virtual eXtensible Local Area Network, VNI {v}"))
        }).then_some(())?;
        return s.inner_ethernet(&mut Cur::new(c.rest(), c.buf, c.base + c.pos));
    }
    if has(5247) {
        s.layer("capwap", c, |_, c| {
            c.field("", 3, Value::None, "先頭");
            let n = c.num("capwap.header.wbid", 1, "無線ネットワークの番号")?;
            Some(format!("CAPWAP (データ), 無線ネットワーク {n}"))
        }).then_some(())?;
        return s.inner_ethernet(&mut Cur::new(c.rest(), c.buf, c.base + c.pos));
    }
    if has(5246) {
        s.layer("capwap", c, |s, c| {
            let n = c.b.len();
            let t = c.text("capwap.control.message_element", n, "内容 (このシミュレータの形式)")?;
            s.info("CAPWAP", format!("CAPWAP-Control {}", t.chars().take(80).collect::<String>()));
            Some("CAPWAP (制御)".into())
        });
        return Some(());
    }
    if has(51820) || matches!(c.b, [1..=4, 0, 0, 0, ..]) && (a.max(b) > 50000) && matches!((c.b[0], c.b.len()), (1, 148) | (2, 92) | (3, 64) | (4, 32..)) {
        return wireguard(s, c);
    }
    if has(500) || has(4500) {
        return ike(s, c, has(4500));
    }
    if has(88) || has(464) && c.b.first().is_some_and(|x| x & 0xe0 == 0x60) {
        return kerberos(s, c);
    }
    if has(389) {
        return ldap(s, c);
    }
    if has(123) {
        return ntp(s, c);
    }
    if has(161) || has(162) {
        return snmp(s, c);
    }
    if has(514) {
        return syslog(s, c);
    }
    if has(520) {
        return rip(s, c);
    }
    if has(69) || matches!(c.b, [0, 1..=6, ..]) && c.b.len() <= 516 && a.min(b) > 1023 && a.max(b) >= 49152 {
        return tftp(s, c);
    }
    if has(1812) || has(1813) || has(3799) {
        return radius(s, c);
    }
    if has(5060) {
        return sip(s, c);
    }
    if (16384..32768).contains(&a.min(b)) && c.b.len() > 12 && c.b[0] >> 6 == 2 || (5004..=5005).contains(&b) && c.b[0] >> 6 == 2 {
        return rtp(s, c);
    }
    s.data(c, "UDP のデータ")
}

fn dhcp(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("dhcp", c, |s, c| {
        c.num_as("dhcp.type", 1, |v| format!("向き: {}", if v == 1 { "要求" } else { "応答" }))?;
        c.num("dhcp.hw.type", 1, "ハードウェア")?;
        c.num("dhcp.hw.len", 1, "アドレス長")?;
        c.num("dhcp.hops", 1, "中継の数")?;
        let id = c.num_as("dhcp.id", 4, |v| format!("取引番号: 0x{v:08x}"))?;
        c.num("dhcp.secs", 2, "経過秒数")?;
        c.num_as("dhcp.flags", 2, |v| format!("フラグ: 0x{v:04x}{}", if v & 0x8000 != 0 { " (ブロードキャストで返す)" } else { "" }))?;
        c.ip("dhcp.ip.client", "いまのアドレス")?;
        c.ip("dhcp.ip.your", "割り当てるアドレス")?;
        c.ip("dhcp.ip.server", "次のサーバ")?;
        c.ip("dhcp.ip.relay", "中継した機器")?;
        c.mac("dhcp.hw.mac_addr", "端末の MAC")?;
        c.field("", 10 + 64 + 128, Value::None, "サーバ名とファイル名");
        c.num_as("dhcp.cookie", 4, |_| "目印".into())?;
        let mut kind = "BOOTP";
        while let Some(&k) = c.rest().first() {
            if k == 255 {
                c.field("dhcp.option.end", 1, Value::None, "終わり");
                break;
            }
            if k == 0 {
                c.pos += 1;
                continue;
            }
            let n = c.peek(c.pos + 1, 1)? as usize;
            let v = c.b.get(c.pos + 2..c.pos + 2 + n)?;
            let ips = || v.chunks_exact(4).map(|x| format!("{}.{}.{}.{}", x[0], x[1], x[2], x[3])).collect::<Vec<_>>().join(" ");
            let t = || String::from_utf8_lossy(v).into_owned();
            let (name, label, text): (&'static str, &str, String) = match k {
                53 => {
                    kind = ["", "Discover", "Offer", "Request", "Decline", "ACK", "NAK", "Release", "Inform"].get(int(v) as usize).copied().unwrap_or("?");
                    ("dhcp.option.dhcp", "種類", kind.into())
                }
                1 => ("dhcp.option.subnet_mask", "サブネットマスク", ips()),
                3 => ("dhcp.option.router", "ルータ", ips()),
                6 => ("dhcp.option.domain_name_server", "DNS サーバ", ips()),
                12 => ("dhcp.option.hostname", "ホスト名", t()),
                15 => ("dhcp.option.domain_name", "ドメイン名", t()),
                42 => ("dhcp.option.ntp_server", "NTP サーバ", ips()),
                50 => ("dhcp.option.requested_ip_address", "希望するアドレス", ips()),
                51 => ("dhcp.option.ip_address_lease_time", "貸し出す時間 (秒)", int(v).to_string()),
                54 => ("dhcp.option.dhcp_server_id", "DHCP サーバ", ips()),
                66 => ("dhcp.option.tftp_server_name", "TFTP サーバ", t()),
                _ => ("dhcp.option.value", "オプション", hex(v)),
            };
            let value = if matches!(k, 51 | 53) { Value::Num(int(v)) } else if let (4, Ok(a)) = (n, text.parse::<Ipv4Addr>()) { Value::Ip(a.into()) } else { Value::Text(text.clone()) };
            c.field(name, 2 + n, value, format!("({k}) {label}: {text}"));
        }
        if kind == "NAK" {
            s.d.expert.push((Level::Warn, "DHCP", "DHCP サーバが断りました (NAK)".into()));
        }
        let n = c.rest().len();
        c.pos += n;
        s.info("DHCP", format!("DHCP {kind} - Transaction ID 0x{id:x}"));
        Some(format!("Dynamic Host Configuration Protocol ({kind})"))
    });
    Some(())
}

fn wireguard(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("wg", c, |s, c| {
        let t = c.peek(c.pos, 1)?;
        let name = ["", "Handshake Initiation", "Handshake Response", "Cookie Reply", "Transport Data"].get(t as usize).copied().filter(|n| !n.is_empty())?;
        c.num_as("wg.type", 1, |v| format!("種類: {name} ({v})"))?;
        c.field("", 3, Value::None, "予約");
        let mut info = name.to_string();
        if t < 3 {
            let a = c.le_as("wg.sender", 4, |v| format!("送信側の番号: 0x{v:08x}"))?;
            info += &format!(", sender=0x{a:08X}");
        }
        if t > 1 {
            let a = c.le_as("wg.receiver", 4, |v| format!("受信側の番号: 0x{v:08x}"))?;
            info += &format!(", receiver=0x{a:08X}");
        }
        if t == 4 {
            let k = c.le_as("wg.counter", 8, |v| format!("カウンタ: {v}"))?;
            let n = c.rest().len();
            info += &format!(", counter={k}, datalen={}", n.saturating_sub(16));
            if n == 16 {
                info = info.replace("Transport Data", "Keepalive");
            }
        }
        let n = c.rest().len();
        c.bytes("wg.encrypted_packet", n, "暗号化されたデータ")?;
        s.info("WireGuard", info);
        Some("WireGuard Protocol".into())
    });
    Some(())
}

fn ike(s: &mut Dis, c: &mut Cur, natt: bool) -> Step {
    if natt {
        if c.b == [255] {
            s.layer("udpencap", c, |s, c| {
                c.field("udpencap.nat_keepalive", 1, Value::None, "NAT を開いたままにする");
                s.info("UDPENCAP", "NAT-keepalive");
                Some("NAT-keepalive".into())
            });
            return Some(());
        }
        if c.peek(0, 4)? != 0 {
            return esp(s, c);
        }
        c.pos = 4;
    }
    s.layer("isakmp", c, |s, c| {
        c.bytes("isakmp.ispi", 8, "開始側の番号")?;
        c.bytes("isakmp.rspi", 8, "応答側の番号")?;
        c.num("isakmp.nextpayload", 1, "次の項目")?;
        c.num_as("isakmp.version", 1, |v| format!("版: {}.{}", v >> 4, v & 15))?;
        let t = c.peek(c.pos, 1)?;
        let name = match t {
            34 => "IKE_SA_INIT",
            35 => "IKE_AUTH",
            36 => "CREATE_CHILD_SA",
            37 => "INFORMATIONAL",
            _ => "IKE",
        };
        c.num_as("isakmp.exchangetype", 1, |v| format!("交換: {name} ({v})"))?;
        let f = c.num_as("isakmp.flags", 1, |v| format!("フラグ: 0x{v:02x} ({}, {})", if v & 8 != 0 { "開始側" } else { "応答側" }, if v & 0x20 != 0 { "応答" } else { "要求" }))?;
        let id = c.num("isakmp.messageid", 4, "番号")?;
        c.num("isakmp.length", 4, "長さ")?;
        let n = c.rest().len();
        c.bytes("isakmp.payload", n, "中身")?;
        s.info("ISAKMP", format!("{name} MID={id:02} {} {}", if f & 8 != 0 { "Initiator" } else { "Responder" }, if f & 0x20 != 0 { "Response" } else { "Request" }));
        Some("Internet Key Exchange (IKEv2)".into())
    });
    Some(())
}

fn ntp(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("ntp", c, |s, c| {
        let f = c.num_as("ntp.flags", 1, |v| format!("フラグ: 版 {}, モード {}", v >> 3 & 7, v & 7))?;
        let m = ["", "symmetric active", "symmetric passive", "client", "server", "broadcast"].get(f as usize & 7).copied().unwrap_or("?");
        c.bits(f, &[("ntp.flags.li", 0xc0, "うるう秒"), ("ntp.flags.vn", 0x38, "版"), ("ntp.flags.mode", 7, "モード")]);
        c.num("ntp.stratum", 1, "階層")?;
        c.num("ntp.ppoll", 1, "問い合わせの間隔 (2 の累乗秒)")?;
        c.num("ntp.precision", 1, "精度")?;
        c.num("ntp.rootdelay", 4, "元までの遅れ")?;
        c.num("ntp.rootdispersion", 4, "元までのばらつき")?;
        c.bytes("ntp.refid", 4, "元の時計")?;
        for (name, label) in [("ntp.reftime", "最後に合わせた時刻"), ("ntp.org", "相手が送った時刻"), ("ntp.rec", "受け取った時刻"), ("ntp.xmt", "送った時刻")] {
            c.num_as(name, 8, |v| if v == 0 { format!("{label}: なし") } else { format!("{label}: {}", clock((v >> 32) as i64 - 2_208_988_800)) })?;
        }
        let n = c.rest().len();
        if n > 0 {
            c.bytes("ntp.mac", n, "署名")?;
        }
        s.info("NTP", format!("NTP Version {}, {m}", f >> 3 & 7));
        Some(format!("Network Time Protocol ({m})"))
    });
    Some(())
}

/// Seconds since 1970 as date and time (UTC).
pub(crate) fn clock(t: i64) -> String {
    let (days, s) = (t.div_euclid(86400), t.rem_euclid(86400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    format!("{}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", yoe + era * 400 + i64::from(m <= 2), s / 3600, s / 60 % 60, s % 60)
}

fn syslog(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("syslog", c, |s, c| {
        let t = String::from_utf8_lossy(c.b).into_owned();
        let p: Option<u64> = t.strip_prefix('<').and_then(|x| x.split_once('>')).and_then(|x| x.0.parse().ok());
        let n = c.b.len();
        if let Some(p) = p {
            let k = p.to_string().len() + 2;
            c.field("syslog.level", k, Value::Num(p & 7), format!("重さ: {} ({})", ["EMERG", "ALERT", "CRIT", "ERR", "WARNING", "NOTICE", "INFO", "DEBUG"][p as usize & 7], p & 7));
            c.note("syslog.facility", Value::Num(p >> 3), format!("分類: {}", p >> 3));
            c.text("syslog.msg", n - k, "内容")?;
        } else {
            c.text("syslog.msg", n, "内容")?;
        }
        s.info("Syslog", t);
        Some("Syslog message".into())
    });
    Some(())
}

fn tftp(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("tftp", c, |s, c| {
        let op = c.peek(0, 2)?;
        let name = ["", "Read Request", "Write Request", "Data Packet", "Acknowledgement", "Error Code", "Option Acknowledgement"].get(op as usize).copied()?;
        c.num_as("tftp.opcode", 2, |v| format!("操作: {name} ({v})"))?;
        let info = match op {
            1 | 2 => {
                let n = c.rest().iter().position(|b| *b == 0)?;
                let f = c.text(if op == 1 { "tftp.source_file" } else { "tftp.destination_file" }, n, "ファイル")?;
                let n = c.rest().len();
                c.bytes("tftp.options", n, "モードなど")?;
                format!("{name}, File: {f}")
            }
            3 | 4 => {
                let b = c.num("tftp.block", 2, "ブロック")?;
                let n = c.rest().len();
                if n > 0 {
                    c.bytes("tftp.data", n, "データ")?;
                }
                format!("{name}, Block: {b}")
            }
            5 => {
                let e = c.num("tftp.error.code", 2, "エラー")?;
                let n = c.rest().len();
                let t = c.text("tftp.error.message", n, "内容")?;
                s.d.expert.push((Level::Note, "TFTP", "TFTP のエラー".into()));
                format!("{name} {e}, {}", t.trim_end_matches('\0'))
            }
            _ => name.into(),
        };
        s.info("TFTP", info);
        Some("Trivial File Transfer Protocol".into())
    });
    Some(())
}

fn radius(s: &mut Dis, c: &mut Cur) -> Step {
    let mut whole = vec![];
    let mut first = 0;
    s.layer("radius", c, |s, c| {
        let k = c.peek(0, 1)?;
        let name = match k {
            1 => "Access-Request",
            2 => "Access-Accept",
            3 => "Access-Reject",
            4 => "Accounting-Request",
            5 => "Accounting-Response",
            11 => "Access-Challenge",
            40 => "Disconnect-Request",
            41 => "Disconnect-ACK",
            42 => "Disconnect-NAK",
            43 => "CoA-Request",
            44 => "CoA-ACK",
            45 => "CoA-NAK",
            _ => "RADIUS",
        };
        c.num_as("radius.code", 1, |v| format!("種類: {name} ({v})"))?;
        let id = c.num("radius.id", 1, "番号")?;
        c.num("radius.length", 2, "長さ")?;
        c.bytes("radius.authenticator", 16, "認証子")?;
        while c.rest().len() >= 2 {
            let (t, n) = (c.peek(c.pos, 1)?, c.peek(c.pos + 1, 1)? as usize);
            let v = c.b.get(c.pos + 2..c.pos + n.max(2))?;
            let text = || String::from_utf8_lossy(v).into_owned();
            let (name, label, value): (&'static str, &str, String) = match t {
                1 => ("radius.User_Name", "利用者", text()),
                2 => ("radius.User_Password", "パスワード (保護済み)", hex(v)),
                4 => ("radius.NAS_IP_Address", "中継する機器", v.iter().map(u8::to_string).collect::<Vec<_>>().join(".")),
                5 => ("radius.NAS_Port", "ポート", int(v).to_string()),
                30 => ("radius.Called_Station_Id", "つなぎ先", text()),
                31 => ("radius.Calling_Station_Id", "端末", text()),
                32 => ("radius.NAS_Identifier", "中継する機器の名前", text()),
                64 => ("radius.Tunnel_Type", "VLAN の種類", hex(v)),
                79 => {
                    if whole.is_empty() {
                        first = c.pos + 2;
                    }
                    whole.extend(v);
                    ("radius.EAP_Message", "EAP", format!("{} バイト", v.len()))
                }
                80 => ("radius.Message_Authenticator", "メッセージの認証コード", hex(v)),
                81 => ("radius.Tunnel_Private_Group_Id", "VLAN", text().trim_start_matches(char::is_control).into()),
                _ => ("radius.avp", "属性", hex(v)),
            };
            c.field(name, n.max(2), Value::Text(value.clone()), format!("({t}) {label}: {value}"));
        }
        if k == 3 {
            s.d.expert.push((Level::Warn, "認証", "RADIUS サーバが拒否しました".into()));
        }
        s.info("RADIUS", format!("{name} id={id}"));
        Some(format!("RADIUS Protocol, {name}"))
    }).then_some(())?;
    if whole.len() >= 4 {
        let keep = (s.d.proto, s.d.info.clone());
        eap(s, &mut Cur::new(&whole, c.buf, c.base + first));
        s.d.proto = keep.0;
        s.d.info = keep.1;
    }
    Some(())
}

fn sip(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("sip", c, |s, c| {
        let t = String::from_utf8_lossy(c.b).into_owned();
        let mut first = String::new();
        let mut body = false;
        for l in t.split_inclusive('\n') {
            let x = l.trim_end();
            if first.is_empty() {
                first = x.into();
                let w: Vec<&str> = x.split(' ').collect();
                if x.starts_with("SIP/") {
                    let code = w.get(1)?.parse().ok()?;
                    c.field("sip.Status-Code", l.len(), Value::Num(code), x);
                    if code >= 400 {
                        s.d.expert.push((Level::Note, "SIP", format!("SIP: {x}")));
                    }
                } else {
                    c.field("sip.Method", l.len(), Value::Text(w[0].into()), x);
                }
                continue;
            }
            body |= x.is_empty();
            let (k, v) = x.split_once(if body { '=' } else { ':' }).unwrap_or((x, ""));
            let name = match (body, k) {
                (true, "m") => "sdp.media",
                (true, "c") => "sdp.connection_info",
                (true, _) => "sdp.line",
                (_, "From") => "sip.From",
                (_, "To") => "sip.To",
                (_, "Call-ID") => "sip.Call-ID",
                (_, "CSeq") => "sip.CSeq",
                (_, "Contact") => "sip.Contact",
                _ => "sip.header",
            };
            c.field(name, l.len(), Value::Text(v.trim().into()), if x.is_empty() { "(空行)" } else { x });
        }
        s.info("SIP", if first.starts_with("SIP/") { format!("Status: {}", &first[first.find(' ')? + 1..]) } else { format!("Request: {first}") });
        Some("Session Initiation Protocol".into())
    });
    Some(())
}

fn rtp(s: &mut Dis, c: &mut Cur) -> Step {
    s.layer("rtp", c, |s, c| {
        c.num_as("rtp.version", 1, |v| format!("版: {}", v >> 6))?;
        let p = c.num_as("rtp.p_type", 1, |v| format!("種類: {}", v & 127))? & 127;
        let q = c.num("rtp.seq", 2, "順序番号")?;
        let t = c.num("rtp.timestamp", 4, "時刻")?;
        let x = c.num_as("rtp.ssrc", 4, |v| format!("送信元の番号: 0x{v:08x}"))?;
        let n = c.rest().len();
        c.bytes("rtp.payload", n, "音声・映像")?;
        s.info("RTP", format!("PT={} SSRC=0x{x:X}, Seq={q}, Time={t}", match p {
            0 => "ITU-T G.711 PCMU".into(),
            8 => "ITU-T G.711 PCMA".into(),
            v => format!("DynamicRTP-Type-{v}"),
        }));
        Some("Real-Time Transport Protocol".into())
    });
    let _ = Ipv6Addr::UNSPECIFIED;
    Some(())
}
