//! Command input and output for local terminals and the simulated Telnet app.

use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::packet::EthernetFrame;
use crate::resolver::AfterResolve;
use crate::tcp::ConnKey;
use crate::web::WebRequest;
use crate::{fmt_time, SimTime};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandSink {
    Telnet(ConnKey),
    Terminal,
}

#[derive(Debug, Default)]
pub struct Terminal {
    lines: VecDeque<String>,
    output_revision: u64,
    pub busy: bool,
    capture: Option<Capture>,
}

#[derive(Debug)]
struct Capture {
    port: Option<usize>,
    count: usize,
    limit: Option<usize>,
}

impl Terminal {
    pub fn transcript(&self) -> String {
        self.lines
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn output_revision(&self) -> u64 {
        self.output_revision
    }

    pub fn clear(&mut self) {
        self.lines.clear();
        self.output_revision = self.output_revision.wrapping_add(1);
    }

    pub fn capturing(&self) -> bool {
        self.capture.is_some()
    }

    pub fn stop_capture(&mut self) {
        if let Some(capture) = self.capture.take() {
            self.push(&format!("{} フレームをキャプチャしました", capture.count));
            self.busy = false;
        }
    }

    pub(crate) fn capture_frame(
        &mut self,
        now: SimTime,
        port: usize,
        iface: &str,
        outbound: bool,
        frame: &EthernetFrame,
    ) {
        let Some(capture) = &mut self.capture else {
            return;
        };
        if capture.port.is_some_and(|filter| filter != port) {
            return;
        }
        capture.count += 1;
        let complete = capture.limit == Some(capture.count);
        self.push(&format!(
            "{} {iface} {} {}",
            fmt_time(now),
            if outbound { "Out" } else { "In" },
            frame.summary()
        ));
        if complete {
            self.stop_capture();
        }
    }

    pub(crate) fn push(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.output_revision = self.output_revision.wrapping_add(1);
        for line in text.lines() {
            let line: String = line
                .chars()
                .take(2048)
                .filter(|ch| !ch.is_control() || *ch == '\t')
                .collect();
            self.lines.push_back(line);
        }
        while self.lines.len() > 300 {
            self.lines.pop_front();
        }
    }
}

/// Put words split at spaces back together where they were quoted.
pub(crate) fn unquote(words: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let mut open: Option<char> = None;
    for w in words {
        if open.is_some() {
            out.last_mut().unwrap().push(' ');
        } else {
            out.push(String::new());
        }
        for c in w.chars() {
            match open {
                Some(q) if c == q => open = None,
                None if c == '\'' || c == '"' => open = Some(c),
                _ => out.last_mut().unwrap().push(c),
            }
        }
    }
    out
}

pub(crate) const HELP: &str = "Linux ネットワークコマンド\n\
  hostname | ip addr | ip link | ifconfig\n\
  ip [-4|-6] route | ip route get <IP> | route -n\n\
  ip [-4|-6] neigh | arp -n | ss [-lnt] | netstat [-lnt]\n\
  ping [-4|-6] [-c 回数] [-s サイズ] <IP|名前> | traceroute [-n] <IP|名前> | tracepath <IP|名前>\n\
  dig [@IPv4] <名前> [種別] | dig -x <IP> | nslookup <名前|IP> | host <名前|IP>\n\
  curl [-I|-i] <http(s)://URL> | wget -O - <http(s)://URL>\n\
  nc -zv <IP|名前> <ポート> | udp <IP> <ポート> <文字列> | tcpdump [-n] [-i IF] [-c 件数] | clear\n\
  curl [-d 本文] [-H ヘッダ] [-b Cookie] [-x プロキシ:3128 [-U 名前:パスワード]] <URL>\n\
  curl [-u 名前:パスワード] [-T 送るファイル] [-Q 'DELE ファイル'] ftp://<IP>/<ファイル>\n\
  tftp <IP> get|put <ファイル>\n\
  nmap [-p 1-100] <IP>\n\
  curl ftp://<IP|名前>/<ファイル> (-P - でアクティブモード)\n\
  logon [名前 パスワード] | logoff | whoami | ldapsearch [フィルタ] | join <ドメイン> <名前> <パスワード> [IP]\n\
  kinit [名前 パスワード] | klist | kdestroy | gpupdate | gpresult | net use [S: //サーバ/共有]\n\
  smbclient //<サーバ>/<共有> [-U 名前%パスワード] -c \"ls; get ファイル; put ファイル\" [-e] | smbclient -L <サーバ>\n\
  lp -h <プリンタ> [-n 部数] <ファイル> | lpstat -h <プリンタ> | show printer\n\
  mail <宛先> <件名> [本文] | mail (受信箱) | mail -f <フォルダ> | mailq | ssh 名前:パスワード@<IP> <コマンド>\n\
  call <内線番号> [秒数] | answer | hangup | show voice\n\
  date | ntpq -p | logger <文字列> | show syslog | show monitor | snmpget | snmpwalk -v2c -c <コミュニティ> <IP> [項目]\n\
  snmpget -v3 -u <名前> -a SHA -A <認証> -x AES -X <暗号> <IP> <項目>\n\
  ssh-keygen | ssh-copy-id 名前:パスワード@<IP> | scp <ファイル> 名前@<IP>:<ファイル> | sftp 名前@<IP> ls [フォルダ]\n\
  browser [-u 名前@ドメイン:パスワード] <URL> | browser submit 項目=値 | browser open <番号> | browser show|cookies|clear\n\
  entra join 名前@ドメイン パスワード [IdP] | entra status|leave | authenticator | show signin | show sync | show swg\n\
  wakeonlan <MAC> | mcast join|leave|send <グループ> | show lldp | show guard | show qos\n\
  iptables | ip6tables (-h で使い方) | iptables-save | iptables-restore (< ファイル または <<EOF) | ipset | nfqueue\n\
  conntrack -L [expect] | dmesg | sysctl [-a] [-w] 名前[=値] | nfct timeout | ip rule | ip route add … table N\n\
  パイプ (| grep など)・リダイレクト (> ファイル)・cat / ls / rm も使えます\n";

impl IpNode {
    pub fn terminal_command(&mut self, ctx: &mut Ctx, command: &str) {
        let command = command.trim();
        if self.rt.terminal.busy || command.is_empty() {
            return;
        }
        if command == "clear" {
            self.rt.terminal.clear();
            return;
        }
        self.rt
            .terminal
            .push(&if self.in_heredoc(CommandSink::Terminal) {
                format!("> {command}")
            } else {
                format!("{} $ {command}", ctx.dev_name)
            });
        let mut words = command.split_whitespace();
        if words.next() == Some("tcpdump") {
            let result = self.start_capture(words);
            if let Err(e) = result {
                self.rt.terminal.push(e);
            }
            return;
        }
        let (output, _, busy) = self.exec_command(ctx, CommandSink::Terminal, command);
        self.rt.terminal.push(&output);
        self.rt.terminal.busy = busy;
    }

    /// Linux command spellings shared by the local terminal and Telnet.
    pub(crate) fn linux_command(
        &mut self,
        ctx: &mut Ctx,
        sink: CommandSink,
        words: &[&str],
    ) -> Option<(String, bool)> {
        let now = ctx.now;
        let (out, busy) = match words {
            ["hostname"] => (ctx.dev_name.clone(), false),
            ["ip", "a" | "addr" | "address", ..] | ["ifconfig", ..] => {
                (self.linux_interfaces(ctx, false, None), false)
            }
            ["ip", "-4", "a" | "addr" | "address", ..] => {
                (self.linux_interfaces(ctx, false, Some(false)), false)
            }
            ["ip", "-6", "a" | "addr" | "address", ..] => {
                (self.linux_interfaces(ctx, false, Some(true)), false)
            }
            ["ip", "link" | "l", ..] => (self.linux_interfaces(ctx, true, None), false),
            ["ip", "route" | "r", "get", addr] => (self.route_get(addr), false),
            ["ip", "-6", "route" | "r", ..] => (self.show_routes6(), false),
            ["ip", "route" | "r", ..] | ["ip", "-4", "route" | "r", ..] | ["route", "-n"] => {
                (self.show_routes(), false)
            }
            ["ip", "-6", "neigh" | "neighbor" | "n", ..] => (self.show_neighbors6(now), false),
            ["ip", "-4", "neigh" | "neighbor" | "n", ..] => (self.show_arp(now), false),
            ["ip", "neigh" | "neighbor" | "n", ..] => {
                (self.show_arp(now) + &self.show_neighbors6(now), false)
            }
            ["ss" | "netstat", args @ ..]
                if args
                    .iter()
                    .all(|a| a.starts_with('-') && a[1..].chars().all(|c| "talnu".contains(c))) =>
            {
                let listening = args.iter().any(|a| a.contains('l') || a.contains('a'));
                let mut text = if args.iter().any(|a| a.contains('l')) {
                    String::new()
                } else {
                    self.show_tcp()
                };
                if listening {
                    text.push_str(&self.listening_sockets());
                }
                (text, false)
            }
            ["dig", server, target, qtypes @ ..] if server.starts_with('@') => {
                let ipv4 = server[1..].parse().ok();
                let qtype = match qtypes {
                    [] => Some(crate::dns::TYPE_A),
                    [name] => crate::dns::type_from_name(name),
                    _ => None,
                };
                let (Some(ipv4), Some(qtype)) = (ipv4, qtype) else {
                    return Some(("使い方: dig @IPv4 <名前> [種別]".into(), false));
                };
                (
                    self.run_target_via(
                        ctx,
                        target,
                        AfterResolve::Lookup {
                            notify: Some(sink),
                            qtype,
                        },
                        Some(ipv4),
                    ),
                    true,
                )
            }
            ["dig", "-x", addr] if addr.parse::<IpAddr>().is_ok() => (
                self.run_target(
                    ctx,
                    addr,
                    AfterResolve::Lookup {
                        notify: Some(sink),
                        qtype: crate::dns::TYPE_PTR,
                    },
                ),
                true,
            ),
            ["tracepath", target] | ["traceroute", "-n", target] => (
                self.run_target(ctx, target, AfterResolve::Trace { notify: Some(sink) }),
                true,
            ),
            ["curl", args @ ..] => self.terminal_curl(ctx, sink, args),
            ["nmap", args @ ..] => self.scan_command(ctx, sink, args),
            ["tftp", host, op @ ("get" | "put"), file] => self.tftp_command(ctx, sink, host, *op == "get", file),
            ["tftp", ..] => ("使い方: tftp <IP|名前> get|put <ファイル>".into(), false),
            ["wget", "-O", "-", url] => self.terminal_curl(ctx, sink, &[*url]),
            ["wget", ..] => ("使い方: wget -O - <http(s)://URL>".into(), false),
            ["nc" | "netcat", "-zv" | "-vz" | "-z", host, port]
            | ["nc" | "netcat", "-z", "-v", host, port] => {
                let Ok(port) = port.parse::<u16>() else {
                    return Some(("ポート番号が不正です".into(), false));
                };
                if port == 0 {
                    return Some(("ポート番号が不正です".into(), false));
                }
                (
                    self.run_target(
                        ctx,
                        host,
                        AfterResolve::Connect {
                            port,
                            notify: Some(sink),
                        },
                    ),
                    true,
                )
            }
            ["udp", address, port, data @ ..] if !data.is_empty() => {
                let target = address.parse::<IpAddr>().ok().zip(port.parse::<u16>().ok());
                let Some((address, port)) = target.filter(|(_, p)| *p > 0) else {
                    return Some(("使い方: udp <IP> <ポート> <文字列>".into(), false));
                };
                let data = data.join(" ").into_bytes();
                if data.len() > 65_507 {
                    return Some(("UDPペイロードが長すぎます".into(), false));
                }
                self.udp_probe(ctx, std::net::SocketAddr::new(address, port), data, sink);
                (String::new(), true)
            }
            ["udp", ..] => ("使い方: udp <IP> <ポート> <文字列>".into(), false),
            ["nc" | "netcat", ..] => ("使い方: nc -zv <IP|名前> <ポート>".into(), false),
            _ => return None,
        };
        Some((out, busy))
    }

    fn start_capture<'a>(
        &mut self,
        mut args: impl Iterator<Item = &'a str>,
    ) -> Result<(), &'static str> {
        let (mut port, mut limit, mut name) = (None, None, "any");
        while let Some(arg) = args.next() {
            match arg {
                "-n" | "-nn" => {}
                "-i" => {
                    name = args
                        .next()
                        .ok_or("tcpdump: -i の後にインターフェース名を指定してください")?;
                    port = if name == "any" {
                        None
                    } else {
                        let iface = self.iface_by_name(name).and_then(|i| self.ifaces[i].port);
                        Some(iface.ok_or("tcpdump: 指定した物理インターフェースがありません")?)
                    };
                }
                "-c" => {
                    limit = Some(
                        args.next()
                            .and_then(|arg| arg.parse::<usize>().ok())
                            .filter(|&n| n > 0)
                            .ok_or("tcpdump: -c の後に正の件数を指定してください")?,
                    );
                }
                _ => return Err("使い方: tcpdump [-n] [-i IF] [-c 件数]"),
            }
        }
        self.rt.terminal.capture = Some(Capture {
            port,
            limit,
            count: 0,
        });
        self.rt.terminal.busy = true;
        self.rt
            .terminal
            .push(&format!("tcpdump: {name} でキャプチャを開始"));
        Ok(())
    }

    fn linux_interfaces(&self, ctx: &Ctx, link_only: bool, ipv6: Option<bool>) -> String {
        let mut output = String::from("1: lo: <UP> mtu 65536\n    link/loopback 00:00:00:00:00:00\n");
        if !link_only && ipv6 != Some(true) {
            output.push_str("    inet 127.0.0.1/8\n");
        }
        if !link_only && ipv6 != Some(false) {
            output.push_str("    inet6 ::1/128\n");
        }
        for (i, iface) in self.ifaces.iter().enumerate() {
            let carrier = iface.port.and_then(|port| ctx.port_up.get(port)).copied();
            let state = if !iface.enabled {
                "DOWN"
            } else if carrier == Some(false) {
                "NO-CARRIER"
            } else {
                "UP"
            };
            let _ = writeln!(
                output,
                "{}: {}: <{state}> mtu {}",
                i + 2,
                iface.name,
                iface.mtu
            );
            let _ = writeln!(output, "    link/ether {}", iface.mac);
            if !link_only && ipv6 != Some(true) {
                if let Some(addr) = iface.addr {
                    let _ = writeln!(output, "    inet {addr}");
                }
            }
            if !link_only && ipv6 != Some(false) {
                if let Some(addr) = iface.addr6 {
                    let _ = writeln!(output, "    inet6 {addr}");
                }
            }
        }
        output
    }

    fn terminal_curl(&mut self, ctx: &mut Ctx, sink: CommandSink, args: &[&str]) -> (String, bool) {
        let (mut head, mut headers, mut target) = (false, false, None);
        let (mut job, mut login) = (crate::ftp::FtpJob::default(), None);
        let mut extra = WebRequest { proxy: self.http_proxy.as_deref().and_then(crate::web::parse_proxy), ..Default::default() };
        // the words come split at spaces: join what was quoted
        let args = crate::terminal::unquote(args);
        let mut args = args.iter().map(String::as_str);
        const USAGE: &str = "使い方: curl [-I|-i|-k] [-d 本文] [-H ヘッダ] [-b Cookie] [-x プロキシ:ポート [-U 名前:パスワード]] <http(s)://URL>";
        while let Some(arg) = args.next() {
            match arg {
                "-P" | "--ftp-port" => {
                    args.next();
                    job.active = true;
                }
                "-d" | "--data" | "-H" | "--header" | "-b" | "--cookie" | "-A" | "--user-agent" | "-x" | "--proxy" | "-U" | "--proxy-user" | "-u" | "--user" | "-T" | "--upload-file" | "-Q" | "--quote" => {
                    let Some(v) = args.next() else { return (USAGE.into(), false) };
                    match arg {
                        "-d" | "--data" => extra.body = Some(v.as_bytes().to_vec()),
                        "-H" | "--header" => extra.headers.push(v.into()),
                        "-b" | "--cookie" => extra.headers.push(format!("Cookie: {v}")),
                        "-A" | "--user-agent" => extra.headers.push(format!("User-Agent: {v}")),
                        "-U" | "--proxy-user" => extra.proxy_user = Some(v.into()),
                        "-u" | "--user" => login = Some(v.to_string()),
                        "-Q" | "--quote" => job.quote.push(v.into()),
                        "-T" | "--upload-file" => match self.linux.files.get(v) {
                            Some(text) => job.upload = Some((v.into(), crate::blob::unpack(text))),
                            None => return (format!("curl: {v}: そのようなファイルはありません"), false),
                        },
                        _ => {
                            extra.proxy = crate::web::parse_proxy(v);
                            if extra.proxy.is_none() {
                                return (USAGE.into(), false);
                            }
                        }
                    }
                }
                "--noproxy" => {
                    args.next();
                    extra.proxy = None;
                }
                "-k" | "--insecure" => extra.insecure = true,
                "-I" | "--head" => head = true,
                "-i" | "--include" => headers = true,
                "-s" | "--silent" | "-S" | "--show-error" => {}
                value if !value.starts_with('-') && target.is_none() => target = Some(value),
                _ => return (USAGE.into(), false),
            }
        }
        let Some(target) = target else {
            return (USAGE.into(), false);
        };
        if let Some(rest) = target.strip_prefix("ftp://") {
            return self.ftp_start(ctx, sink, rest, job, login);
        }
        match WebRequest::parse(target) {
            Ok(mut request) => {
                request.head = head;
                request.include_headers = headers;
                if let Some(u) = login {
                    extra.headers.push(format!("Authorization: Basic {}", crate::proxy::base64(u.as_bytes())));
                }
                if let Some((_, data)) = job.upload {
                    extra.body = Some(data);
                }
                (request.body, request.headers) = (extra.body, extra.headers);
                (request.proxy, request.proxy_user, request.insecure) = (extra.proxy, extra.proxy_user, extra.insecure);
                let host = request.connect_to().0;
                (
                    self.run_target(
                        ctx,
                        &host,
                        AfterResolve::Web {
                            request,
                            notify: Some(sink),
                        },
                    ),
                    true,
                )
            }
            Err(e) => (e, false),
        }
    }

    fn route_get(&self, addr: &str) -> String {
        let Ok(addr) = addr.parse::<IpAddr>() else {
            return "使い方: ip route get <IP>".into();
        };
        let details = match addr {
            IpAddr::V4(a) => self.lookup(a).map(|hit| {
                (
                    hit.iface,
                    IpAddr::from(hit.next_hop),
                    self.ifaces[hit.iface].addr.map(|a| IpAddr::from(a.addr)),
                )
            }),
            IpAddr::V6(a) => self.lookup6(a).map(|hit| {
                (
                    hit.iface,
                    IpAddr::from(hit.next_hop),
                    self.ifaces[hit.iface].addr6.map(|a| IpAddr::from(a.addr)),
                )
            }),
        };
        let Some((iface, via, src)) = details else {
            return format!("{addr}: 到達可能な経路がありません");
        };
        let via = if via == addr {
            String::new()
        } else {
            format!(" via {via}")
        };
        let src = src.map(|a| format!(" src {a}")).unwrap_or_default();
        format!("{addr}{via} dev {}{src}", self.ifaces[iface].name)
    }

    fn listening_sockets(&self) -> String {
        let mut result = String::from("プロトコル  状態    ローカルアドレス\n");
        for (enabled, port, name) in [
            (self.services.echo, 7, "echo"),
            (self.services.ftp, crate::ftp::FTP_PORT, "ftp"),
            (self.services.telnet, 23, "telnet"),
            (self.services.dns, 53, "dns"),
            (self.services.http, crate::web::HTTP_PORT, "http"),
            (self.services.https, crate::web::HTTPS_PORT, "https"),
            (self.bgp.enabled, crate::bgp::BGP_PORT, "bgp"),
        ] {
            if enabled {
                result.push_str(&format!("tcp          LISTEN  *:{port}  {name}\n"));
            }
        }
        for (proto, port) in self.proxy_ports() {
            let p = if proto == crate::packet::PROTO_TCP { "tcp          LISTEN " } else { "udp          UNCONN " };
            result.push_str(&format!("{p} *:{port}  proxy/lb\n"));
        }
        for (port, name) in self.office.ports() {
            result.push_str(&format!("tcp          LISTEN  *:{port}  {name}\n"));
        }
        if self.services.tftp {
            result.push_str("udp          UNCONN  *:69  tftp\n");
        }
        if self.services.dns {
            result.push_str("udp          UNCONN  *:53  dns\n");
        }
        if self.services.echo {
            result.push_str("udp          UNCONN  *:7   echo\n");
        }
        result
    }
}
