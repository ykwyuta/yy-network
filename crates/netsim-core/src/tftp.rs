//! TFTP (RFC 1350): files in blocks of 512 bytes over UDP, no login. Network
//! devices fetch their settings and images this way.

use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::packet::{IpPayload, Ipv4Packet, UdpDatagram};
use crate::resolver::AfterResolve;
use crate::terminal::CommandSink;
use crate::{SimTime, SEC};
use std::net::Ipv4Addr;

pub const TFTP_PORT: u16 = 69;
const BLOCK: usize = 512;
const TRIES: u8 = 5;

#[derive(Debug)]
pub struct Transfer {
    me: (Ipv4Addr, u16),
    /// The port changes with the first answer.
    peer: (Ipv4Addr, u16),
    answered: bool,
    /// We send the file.
    sending: bool,
    file: String,
    data: Vec<u8>,
    /// Last block sent or received.
    block: u16,
    /// The packet to repeat.
    last: Vec<u8>,
    sent: SimTime,
    tries: u8,
    /// Client only.
    sink: Option<CommandSink>,
    server: bool,
    done: bool,
}

fn packet(op: u16, n: u16, rest: &[u8]) -> Vec<u8> {
    [&op.to_be_bytes()[..], &n.to_be_bytes(), rest].concat()
}

/// For the packet list.
pub(crate) fn summary(u: &UdpDatagram) -> Option<String> {
    let (op, rest) = u.payload.split_first_chunk::<2>()?;
    let n = || rest.first_chunk::<2>().map(|b| u16::from_be_bytes(*b));
    let text = || String::from_utf8_lossy(rest).split('\0').next().unwrap_or("").to_string();
    Some(match u16::from_be_bytes(*op) {
        1 if u.dst_port == TFTP_PORT => format!("TFTP 読み出し要求 {}", text()),
        2 if u.dst_port == TFTP_PORT => format!("TFTP 書き込み要求 {}", text()),
        3 if u.src_port >= 49152 && u.dst_port >= 49152 => format!("TFTP データ ブロック {} ({} bytes)", n()?, rest.len() - 2),
        4 if rest.len() == 2 && u.dst_port >= 49152 => format!("TFTP 確認応答 ブロック {}", n()?),
        5 if rest.len() > 2 && u.dst_port >= 49152 => format!("TFTP エラー {}", String::from_utf8_lossy(&rest[2..]).trim_end_matches('\0')),
        _ => return None,
    })
}

impl Transfer {
    fn chunk(&self) -> &[u8] {
        let at = (self.block as usize - 1) * BLOCK;
        &self.data[at.min(self.data.len())..(at + BLOCK).min(self.data.len())]
    }
}

impl IpNode {
    fn tftp_send(&mut self, ctx: &mut Ctx, t: &mut Transfer, data: Vec<u8>) {
        t.last.clone_from(&data);
        t.sent = ctx.now;
        let u = UdpDatagram { src_port: t.me.1, dst_port: t.peer.1, payload: data };
        self.send_ip(ctx, Ipv4Packet::new(t.me.0, t.peer.0, IpPayload::Udp(u)));
    }

    fn tftp_end(&mut self, ctx: &mut Ctx, t: &mut Transfer, result: Result<String, String>) {
        t.done = true;
        let text = match result {
            Ok(s) => s,
            Err(e) => format!("tftp: {}: {e}", t.file),
        };
        match t.sink.take() {
            Some(s) => self.complete_command(ctx, s, text),
            None => ctx.log(Layer::App, format!("TFTP: {text}")),
        }
    }

    pub(crate) fn tftp_command(&mut self, ctx: &mut Ctx, sink: CommandSink, host: &str, get: bool, file: &str) -> (String, bool) {
        let data = if get { None } else { self.linux.files.get(file).cloned().map(String::into_bytes) };
        if !get && data.is_none() {
            return (format!("{file}: そのようなファイルはありません"), false);
        }
        (self.run_target(ctx, host, AfterResolve::Tftp { file: file.into(), upload: data, notify: Some(sink) }), true)
    }

    pub(crate) fn tftp_start(&mut self, ctx: &mut Ctx, to: Ipv4Addr, file: String, upload: Option<Vec<u8>>, sink: Option<CommandSink>) {
        let port = self.ephemeral_port();
        let op: u16 = if upload.is_some() { 2 } else { 1 };
        let request = [&op.to_be_bytes()[..], file.as_bytes(), b"\0octet\0"].concat();
        let mut t = Transfer {
            me: (Ipv4Addr::UNSPECIFIED, port), peer: (to, TFTP_PORT), answered: false, sending: upload.is_some(), file,
            data: upload.unwrap_or_default(), block: 0, last: vec![], sent: ctx.now, tries: 0, sink, server: false, done: false,
        };
        self.tftp_send(ctx, &mut t, request);
        self.rt.tftp.push(t);
    }

    /// Returns true when the datagram was for a transfer or the server.
    pub(crate) fn tftp_input(&mut self, ctx: &mut Ctx, p: &Ipv4Packet, u: &UdpDatagram) -> bool {
        if let Some(i) = self.rt.tftp.iter().position(|t| {
            t.me.1 == u.dst_port && t.peer.0 == p.src && (t.peer.1 == u.src_port || !t.answered)
        }) {
            let mut t = self.rt.tftp.swap_remove(i);
            (t.peer.1, t.answered) = (u.src_port, true);
            self.tftp_step(ctx, &mut t, &u.payload);
            if !t.done {
                self.rt.tftp.push(t);
            }
            return true;
        }
        if u.dst_port != TFTP_PORT || !self.services.tftp {
            return false;
        }
        let Some((op, rest)) = u.payload.split_first_chunk::<2>() else { return true };
        let op = u16::from_be_bytes(*op);
        let file = String::from_utf8_lossy(rest).split('\0').next().unwrap_or("").trim_start_matches('/').to_string();
        let mut t = Transfer {
            me: (p.dst, self.ephemeral_port()), peer: (p.src, u.src_port), answered: true, sending: op == 1, file: file.clone(),
            data: vec![], block: 0, last: vec![], sent: ctx.now, tries: 0, sink: None, server: true, done: false,
        };
        ctx.log(Layer::App, format!("TFTPサーバ: {} {file} from {}", if op == 1 { "読み出し" } else { "書き込み" }, p.src));
        let refuse = match op {
            1 => match self.ftp_file(&file) {
                Some(d) => {
                    (t.data, t.block) = (d.into_bytes(), 1);
                    let d = packet(3, 1, t.chunk());
                    self.tftp_send(ctx, &mut t, d);
                    None
                }
                None => Some((1, "File not found")),
            },
            2 if self.services.file_upload => {
                self.tftp_send(ctx, &mut t, packet(4, 0, &[]));
                None
            }
            2 => Some((2, "Access violation")),
            _ => return true,
        };
        match refuse {
            Some((code, why)) => self.tftp_send(ctx, &mut t, packet(5, code, format!("{why}\0").as_bytes())),
            None => self.rt.tftp.push(t),
        }
        true
    }

    fn tftp_step(&mut self, ctx: &mut Ctx, t: &mut Transfer, b: &[u8]) {
        let Some((head, rest)) = b.split_first_chunk::<4>() else { return };
        let (op, n) = (u16::from_be_bytes([head[0], head[1]]), u16::from_be_bytes([head[2], head[3]]));
        match op {
            5 => self.tftp_end(ctx, t, Err(String::from_utf8_lossy(rest).trim_end_matches('\0').to_string())),
            4 if t.sending && n == t.block => {
                if n > 0 && t.chunk().len() < BLOCK {
                    let text = format!("{} を送信しました ({} bytes)", t.file, t.data.len());
                    return self.tftp_end(ctx, t, Ok(text));
                }
                (t.block, t.tries) = (n + 1, 0);
                let d = packet(3, t.block, t.chunk());
                self.tftp_send(ctx, t, d);
            }
            3 if !t.sending && (n == t.block + 1 || n == t.block) => {
                if n > t.block {
                    t.data.extend_from_slice(rest);
                    (t.block, t.tries) = (n, 0);
                }
                self.tftp_send(ctx, t, packet(4, n, &[]));
                if rest.len() < BLOCK {
                    let body = String::from_utf8_lossy(&t.data).into_owned();
                    let text = format!("{} を受信しました ({} bytes)", t.file, t.data.len());
                    self.linux.files.insert(t.file.clone(), body);
                    self.tftp_end(ctx, t, Ok(text));
                }
            }
            _ => {}
        }
    }

    pub(crate) fn tftp_tick(&mut self, ctx: &mut Ctx) {
        for mut t in std::mem::take(&mut self.rt.tftp) {
            if ctx.now.saturating_sub(t.sent) >= SEC {
                t.tries += 1;
                if t.tries >= TRIES {
                    self.tftp_end(ctx, &mut t, Err("応答がありません (タイムアウト)".into()));
                    continue;
                }
                ctx.log(Layer::App, format!("TFTP: 応答なし → ブロック {} を再送", t.block));
                let again = t.last.clone();
                self.tftp_send(ctx, &mut t, again);
            }
            self.rt.tftp.push(t);
        }
    }

    /// An ICMP error: nobody listens there.
    pub(crate) fn tftp_refused(&mut self, ctx: &mut Ctx, port: u16, why: &str) {
        if let Some(i) = self.rt.tftp.iter().position(|t| t.me.1 == port && !t.server) {
            let mut t = self.rt.tftp.swap_remove(i);
            self.tftp_end(ctx, &mut t, Err(why.to_string()));
        }
    }
}
