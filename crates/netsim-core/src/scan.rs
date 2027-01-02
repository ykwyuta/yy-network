//! `nmap`: try a range of TCP ports of a simulated machine.

use crate::apps::App;
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::tcp::ConnKey;
use crate::terminal::CommandSink;
use crate::{SimTime, MS, SEC};
use std::net::{IpAddr, Ipv4Addr};

const TOGETHER: usize = 20;

#[derive(Debug)]
pub struct Scan {
    sink: CommandSink,
    to: Ipv4Addr,
    todo: Vec<u16>,
    running: usize,
    open: Vec<u16>,
    closed: usize,
    filtered: usize,
}

/// Only addresses a simulation uses: never machines on the real Internet.
fn lab_address(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_private() || matches!((a, b, c), (100, 64..=127, _) | (192, 0, 2) | (198, 51, 100) | (203, 0, 113) | (198, 18..=19, _))
}

impl IpNode {
    pub(crate) fn scan_command(&mut self, ctx: &mut Ctx, sink: CommandSink, args: &[&str]) -> (String, bool) {
        const USAGE: &str = "使い方: nmap [-p 1-100|22,80,443] <IPv4アドレス>";
        let (ports, to) = match args {
            ["-p", p, to] | [to, "-p", p] => (*p, *to),
            [to] => ("20-25,53,69,80,110,143,179,443,3128,3389,8080", *to),
            _ => return (USAGE.into(), false),
        };
        let mut todo = vec![];
        for part in ports.split(',') {
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            let (Ok(a), Ok(b)) = (a.parse::<u16>(), b.parse::<u16>()) else { return (USAGE.into(), false) };
            todo.extend(a.max(1)..=b);
        }
        let Ok(to) = to.parse::<Ipv4Addr>() else { return (USAGE.into(), false) };
        if !lab_address(to) {
            return ("nmap: 仮想ネットワークで使うアドレス (プライベートまたは文書用) だけを調べられます".into(), false);
        }
        if todo.is_empty() || todo.len() > 1024 {
            return ("nmap: 調べるポートは 1〜1024 個にしてください".into(), false);
        }
        if self.rt.scan.is_some() {
            return ("nmap: 実行中です".into(), false);
        }
        todo.reverse();
        let n = todo.len();
        self.rt.scan = Some(Scan { sink, to, todo, running: 0, open: vec![], closed: 0, filtered: 0 });
        self.scan_more(ctx);
        (format!("{to} の {n} 個のポートを調べます"), true)
    }

    fn scan_more(&mut self, ctx: &mut Ctx) {
        while let Some((to, port)) = self.rt.scan.as_mut().filter(|s| s.running < TOGETHER).and_then(|s| {
            let port = s.todo.pop()?;
            s.running += 1;
            Some((s.to, port))
        }) {
            if self.open_conn(ctx, to, port, App::Scan { started: ctx.now, done: false }).is_none() {
                self.scan_count(port, None);
            }
        }
        if let Some(s) = self.rt.scan.take_if(|s| s.running == 0 && s.todo.is_empty()) {
            let mut text = String::from("ポート      状態    サービス\n");
            for p in &s.open {
                let name = crate::netfilter::service_name(*p).unwrap_or("?");
                text.push_str(&format!("{:<11} open    {name}\n", format!("{p}/tcp")));
            }
            text.push_str(&format!("open {} / closed {} / filtered {} (応答なし)", s.open.len(), s.closed, s.filtered));
            self.complete_command(ctx, s.sink, text);
        }
    }

    fn scan_count(&mut self, port: u16, open: Option<bool>) {
        let Some(s) = &mut self.rt.scan else { return };
        s.running -= 1;
        match open {
            Some(true) => s.open.push(port),
            Some(false) => s.closed += 1,
            None => s.filtered += 1,
        }
    }

    /// The connection opened, or ended.
    pub(crate) fn scan_result(&mut self, ctx: &mut Ctx, key: ConnKey, started: SimTime, error: Option<&str>) {
        let timeout = ctx.now.saturating_sub(started) >= Self::SCAN_WAIT;
        let open = match error {
            None => Some(true),
            Some(_) if timeout => None,
            // (an ICMP "prohibited" is a firewall, too)
            Some(e) if e.contains("禁止") => None,
            Some(_) => Some(false),
        };
        debug_assert!(matches!(key.2, IpAddr::V4(_)));
        self.scan_count(key.3, open);
    }

    pub(crate) const SCAN_WAIT: SimTime = 2 * SEC - 10 * MS;

    pub(crate) fn scan_tick(&mut self, ctx: &mut Ctx) {
        if self.rt.scan.is_some() {
            self.scan_more(ctx);
        }
    }
}
