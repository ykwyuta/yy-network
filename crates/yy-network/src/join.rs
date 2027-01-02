//! Step by step: a real Windows PC becomes a member of a domain in the
//! simulated network. Everything that can be checked from here is checked.

use crate::equipment::{code, hint, row};
use crate::office::WARN;
use crate::{lock, YyApp};
use eframe::egui::{self, Color32, RichText};
use netsim_core::addr::Ipv4Cidr;
use netsim_core::bridge::BridgeMapping;
use netsim_core::device::{DeviceId, DeviceType};
use netsim_core::ipnode::IpNode;
use netsim_core::nat::NatProto;
use netsim_core::network::Network;
use netsim_core::tunnel::TunnelKind;
use netsim_core::wg::{WgPeer, WireGuard};
use std::net::Ipv4Addr;

const GREEN: Color32 = Color32::from_rgb(30, 130, 60);

#[derive(Default)]
pub(crate) struct JoinWindow {
    open: bool,
    dc: Option<DeviceId>,
    gateway: Option<DeviceId>,
    /// The step the user looks at; None: the first that is not done.
    step: Option<usize>,
    reach: Option<String>,
    name: String,
    /// The last file made: its name and text. It holds a private key and is
    /// kept nowhere else.
    file: Option<(String, String)>,
    save: bool,
}

pub(crate) fn domain_ready(ip: &IpNode) -> bool {
    let d = ip.office.domain.trim();
    ip.office.directory && d.contains('.') && ip.services.dns && ip.dns_updates && ip.dns_zones.iter().any(|z| z.trim_end_matches('.').eq_ignore_ascii_case(d))
}

/// The server of a domain has to answer for its names.
pub(crate) fn prepare_domain(ip: &mut IpNode) {
    let o = &mut ip.office;
    o.directory = true;
    o.domain = o.domain.trim().to_lowercase();
    if !o.domain.contains('.') {
        o.domain = if o.domain.is_empty() { "corp.example".into() } else { format!("{}.example", o.domain) };
    }
    let d = o.domain.clone();
    ip.services.dns = true;
    ip.dns_updates = true;
    if !ip.dns_zones.iter().any(|z| z.trim_end_matches('.').eq_ignore_ascii_case(&d)) {
        ip.dns_zones.push(d);
    }
}

/// The WireGuard interface of a device with its address.
fn tunnel(net: &Network, id: DeviceId) -> Option<(String, Ipv4Cidr, &WireGuard)> {
    let ip = net.devices.get(&id)?.ip.as_ref()?;
    ip.tunnels.iter().find_map(|t| {
        let TunnelKind::WireGuard(w) = &t.kind else { return None };
        let a = ip.ifaces.iter().find(|i| i.name == t.iface)?.addr?;
        Some((t.iface.clone(), a, &**w))
    })
}

fn addresses(net: &Network, id: DeviceId) -> Vec<Ipv4Addr> {
    let Some(ip) = net.devices.get(&id).and_then(|d| d.ip.as_ref()) else { return vec![] };
    ip.ifaces.iter().filter(|i| i.port.is_some()).filter_map(|i| i.addr).map(|a| a.addr).collect()
}

/// The port of the real machine that leads to this gateway.
fn entrance(net: &Network, gateway: DeviceId, port: u16) -> Option<(DeviceId, usize, BridgeMapping)> {
    let at = addresses(net, gateway);
    net.bridge_mappings().into_iter().find(|(_, _, m)| m.protocol == NatProto::Udp && at.contains(&m.target_ip) && m.target_port == port)
}

/// Networks a member of the domain wants to reach.
fn networks(net: &Network, dc: DeviceId, inside: Ipv4Cidr) -> Vec<Ipv4Cidr> {
    let servers = addresses(net, dc);
    let mut v = vec![inside.net()];
    for ip in net.devices.values().filter_map(|d| d.ip.as_ref()) {
        let member = ip.office.directory_server.is_some_and(|s| servers.contains(&s));
        for a in ip.ifaces.iter().filter_map(|i| i.addr) {
            if (member || servers.contains(&a.addr)) && !v.contains(&a.net()) {
                v.push(a.net());
            }
        }
    }
    v
}

#[derive(Clone, Copy)]
enum Fix {
    Domain,
    Clocks,
    Entrance,
}

struct Check {
    good: bool,
    text: String,
    fix: Option<Fix>,
}

fn checks(net: &Network, dc: DeviceId, gateway: DeviceId) -> Vec<Check> {
    let ip = net.devices[&dc].ip.as_ref().unwrap();
    let (dc_name, gw_name) = (&net.devices[&dc].name, &net.devices[&gateway].name);
    let mut v = vec![
        Check { good: domain_ready(ip), text: format!("{dc_name} がドメイン {} の利用者と名前 (DNS) を管理している", ip.office.domain), fix: Some(Fix::Domain) },
        Check { good: ip.manage.real_time, text: format!("{dc_name} の時計が現実の時刻に合っている (5分以上違うと参加できません)"), fix: Some(Fix::Clocks) },
        Check { good: ip.office.accounts.iter().any(|a| !a.disabled), text: format!("{dc_name} に利用者が登録されている"), fix: None },
    ];
    match tunnel(net, gateway) {
        None => v.push(Check { good: false, text: format!("{gw_name} に WireGuard のトンネルとその IP アドレスがある"), fix: None }),
        Some((name, a, w)) => {
            v.push(Check { good: true, text: format!("{gw_name} が WireGuard で待っている ({name} {a})"), fix: None });
            // a way from the server to the PC, and back
            let pc = free_address(a, w);
            let there = pc.is_none_or(|p| ip.lookup(p).is_some());
            let back = addresses(net, dc).first().is_some_and(|s| net.devices[&gateway].ip.as_ref().unwrap().lookup(*s).is_some());
            v.push(Check { good: there && back, text: format!("{dc_name} と PC の間に経路がある ({dc_name} のデフォルトゲートウェイなど)"), fix: None });
            let e = entrance(net, gateway, w.port);
            v.push(Check { good: e.is_some_and(|e| e.2.enabled && e.2.bind_all), text: format!("実機からの UDP {} が {gw_name} に届く (外部公開)", w.port), fix: Some(Fix::Entrance) });
        }
    }
    v
}

fn repair(net: &mut Network, fix: Fix, dc: DeviceId, gateway: DeviceId) -> Result<(), &'static str> {
    match fix {
        Fix::Domain => prepare_domain(net.ip_mut(dc).unwrap()),
        Fix::Clocks => {
            // (the other servers of the domain as well)
            let at = addresses(net, dc);
            for ip in net.devices.values_mut().filter_map(|d| d.ip.as_mut()) {
                if ip.office.directory_server.is_some_and(|s| at.contains(&s)) {
                    ip.manage.real_time = true;
                }
            }
            net.ip_mut(dc).unwrap().manage.real_time = true;
        }
        Fix::Entrance => {
            let port = tunnel(net, gateway).ok_or("トンネルがありません")?.2.port;
            if let Some((d, i, _)) = entrance(net, gateway, port) {
                let m = &mut net.ip_mut(d).unwrap().bridge[i];
                (m.enabled, m.bind_all) = (true, true);
                return Ok(());
            }
            let outside = net.devices.values().find(|d| d.dtype == DeviceType::Internet).ok_or("「インターネット(外部)」の機器を置いて、ゲートウェイとつないでください")?;
            let ip = outside.ip.as_ref().unwrap();
            let target = addresses(net, gateway).into_iter().find(|a| ip.ifaces.iter().any(|i| i.addr.is_some_and(|n| n.contains(*a)))).ok_or("ゲートウェイが「インターネット(外部)」とつながっていません")?;
            let used: Vec<u16> = net.bridge_mappings().iter().map(|m| m.2.listen_port).collect();
            let listen_port = (port..=65535).find(|p| !used.contains(p)).unwrap_or(port);
            let id = outside.id;
            net.ip_mut(id).unwrap().bridge.push(BridgeMapping { protocol: NatProto::Udp, bind_all: true, listen_port, target_ip: target, target_port: port, enabled: true });
        }
    }
    Ok(())
}

/// An address in the tunnel nobody has.
fn free_address(inside: Ipv4Cidr, w: &WireGuard) -> Option<Ipv4Addr> {
    let (first, last) = (u32::from(inside.network()) + 1, u32::from(inside.broadcast()));
    (first..last).map(Ipv4Addr::from).find(|a| *a != inside.addr && !w.peers.iter().any(|p| p.allowed.iter().any(|n| n.contains(*a))))
}

/// Is this peer a PC outside (and no other gateway)?
fn is_pc(p: &WgPeer) -> bool {
    p.endpoint.is_none() && !p.public_key.is_empty()
}

/// A new PC: the peer on the gateway and the file for the PC.
fn invite(net: &mut Network, dc: DeviceId, gateway: DeviceId, name: &str, reach: &str) -> Result<(String, String), &'static str> {
    let (_, inside, w) = tunnel(net, gateway).ok_or("ゲートウェイに WireGuard がありません")?;
    let nets = networks(net, dc, inside);
    // one that was prepared without a key, or a new one
    let empty = w.peers.iter().position(|p| p.public_key.is_empty() && p.endpoint.is_none() && p.allowed.len() == 1);
    let free = free_address(inside, w);
    let server = *addresses(net, dc).first().ok_or("ドメインのサーバに IP アドレスがありません")?;
    let domain = net.devices[&dc].ip.as_ref().unwrap().office.domain.clone();
    let node = net.ip_mut(gateway).unwrap();
    let w = node.tunnels.iter_mut().find_map(|t| match &mut t.kind {
        TunnelKind::WireGuard(w) => Some(w),
        _ => None,
    }).unwrap();
    let i = match empty {
        Some(i) => i,
        None => {
            w.peers.push(WgPeer { allowed: vec![Ipv4Cidr::new(free.ok_or("トンネルのアドレスが足りません")?, 32)], ..Default::default() });
            w.peers.len() - 1
        }
    };
    w.peers[i].name = name.into();
    let text = w.invite(i, reach, &nets, Some((server, &domain))).ok_or("アドレスがありません")?;
    let file: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(15).collect();
    Ok((format!("{}.conf", if file.is_empty() { "yynet-pc" } else { &file }), text))
}

struct Progress {
    done: [bool; 5],
}

fn progress(net: &Network, dc: DeviceId, gateway: DeviceId, outside: bool) -> Progress {
    let now = net.rt.now;
    let (mut made, mut up) = (false, false);
    if let Some((iface, _, w)) = tunnel(net, gateway) {
        let ip = net.devices[&gateway].ip.as_ref().unwrap();
        made = w.peers.iter().any(is_pc);
        up = w.peers.iter().any(|p| is_pc(p) && ip.wg_up(&iface, &p.public_key, now));
    }
    let joined = !real_members(net, dc).is_empty();
    Progress { done: [checks(net, dc, gateway).iter().all(|c| c.good), made, outside, up, joined] }
}

/// Members of the domain that are no devices of this network.
fn real_members(net: &Network, dc: DeviceId) -> Vec<String> {
    let all = &net.devices[&dc].ip.as_ref().unwrap().office.computers;
    all.iter().filter(|c| !net.devices.values().any(|d| d.name.eq_ignore_ascii_case(&c.name))).map(|c| c.name.clone()).collect()
}

impl JoinWindow {
    pub(crate) fn open(&mut self, dc: Option<DeviceId>) {
        self.open = true;
        self.step = None;
        if dc.is_some() {
            self.dc = dc;
        }
    }

    /// Close the window; true if it was open.
    pub(crate) fn close(&mut self) -> bool {
        std::mem::take(&mut self.open)
    }

    pub(crate) fn show(&mut self, root: &mut egui::Ui, app: &mut YyApp) {
        if !self.open {
            return;
        }
        let mut open = true;
        let screen = root.ctx().content_rect();
        let window = egui::Window::new("実機の PC をドメインに参加させる").id(egui::Id::unique("join-window")).open(&mut open).default_pos([190.0, 50.0]).default_size([600.0, 560.0]).max_width(screen.width() * 0.9).max_height(screen.height() * 0.85);
        crate::util::phone_window(window, root.ctx()).show(root.ctx(), |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, true]).show(ui, |ui| self.content(ui, app));
        });
        if !open {
            self.close();
        }
    }

    fn content(&mut self, ui: &mut egui::Ui, app: &mut YyApp) {
        ui.label("本物の Windows PC を VPN (WireGuard) でこの仮想ネットワークにつなぎ、仮想のドメインコントローラで管理します。");
        if crate::WEB {
            ui.colored_label(WARN, "⚠ Web 版は実機と通信できません。手順は見られますが、実行はデスクトップ版か Android 版で行ってください。");
        }
        let shared = app.shared.clone();
        let mut s = lock(&shared);
        let choices = |net: &Network, f: &dyn Fn(&netsim_core::Device) -> bool| -> Vec<(DeviceId, String)> {
            let mut v: Vec<_> = net.devices.values().filter(|d| d.ip.is_some() && f(d)).map(|d| (d.id, d.name.clone())).collect();
            v.sort_by_key(|x| x.0);
            v
        };
        let dcs = choices(&s.net, &|d| d.ip.as_ref().unwrap().office.directory);
        let gateways = choices(&s.net, &|d| d.ip.as_ref().unwrap().tunnels.iter().any(|t| matches!(t.kind, TunnelKind::WireGuard(_))));
        if dcs.is_empty() || gateways.is_empty() {
            ui.add_space(6.0);
            ui.colored_label(WARN, "いまの構成には、次の機器が足りません。");
            if dcs.is_empty() {
                ui.label("• ドメインコントローラ (「この機器でドメインを管理する」を有効にした機器)");
            }
            if gateways.is_empty() {
                ui.label("• WireGuard のトンネルがある機器 (VPN ゲートウェイ)");
            }
            ui.label("そろったサンプルから始めるのが簡単です。");
            drop(s);
            if ui.button("サンプル「実機のドメイン参加」を開く").on_hover_text("いまの構成は閉じます。必要なら先に保存してください。").clicked() {
                app.replace_network(netsim_core::presets::build("domain"));
                self.open(None);
            }
            return;
        }
        let valid = |v: Option<DeviceId>, all: &[(DeviceId, String)]| v.filter(|d| all.iter().any(|x| x.0 == *d)).unwrap_or(all[0].0);
        let (mut dc, mut gateway) = (valid(self.dc, &dcs), valid(self.gateway, &gateways));
        for (label, v, all) in [("ドメインのサーバ", &mut dc, &dcs), ("VPN の入口", &mut gateway, &gateways)] {
            if all.len() > 1 {
                row(ui, label, |ui| crate::equipment::choose(ui, ("join", label), v, &all.iter().map(|x| x.0).collect::<Vec<_>>(), |id| all.iter().find(|x| x.0 == *id).map_or(String::new(), |x| x.1.clone())));
            }
        }
        (self.dc, self.gateway) = (Some(dc), Some(gateway));
        let p = progress(&s.net, dc, gateway, s.bridge_on);
        let current = p.done.iter().position(|d| !d).unwrap_or(5);
        let shown = self.step.unwrap_or(current);
        ui.add_space(4.0);
        let titles = ["仮想ネットワークの準備を確かめる", "PC 用の接続ファイルを作る", "外部接続を ON にする", "PC を VPN でつなぐ", "PC をドメインに参加させる", "使ってみる・元に戻す"];
        for (i, title) in titles.into_iter().enumerate() {
            let done = p.done.get(i).copied().unwrap_or(false);
            ui.group(|ui| {
                ui.set_min_width(ui.available_width());
                let mark = if done { "✔".to_string() } else { format!("{}", i + 1) };
                let mut t = RichText::new(format!("{mark}  {title}")).size(ui.text_style_height(&egui::TextStyle::Body) * 1.05);
                if done {
                    t = t.color(GREEN);
                }
                if i == current {
                    t = t.strong();
                }
                let arrow = if i == shown { "▾" } else { "▸" };
                let r = ui.horizontal_wrapped(|ui| {
                    ui.label(arrow);
                    let r = ui.add(egui::Label::new(t).sense(egui::Sense::click())).on_hover_cursor(egui::CursorIcon::PointingHand);
                    if i == current && i < 5 {
                        ui.colored_label(WARN, "← 次はここ");
                    }
                    r
                });
                if r.inner.clicked() {
                    self.step = Some(if i == shown { usize::MAX } else { i });
                }
                if i != shown {
                    return;
                }
                ui.separator();
                match i {
                    0 => prepare(ui, app, &mut s.net, dc, gateway),
                    1 => self.file_step(ui, app, &mut s.net, dc, gateway),
                    2 => outside(ui, app, &mut s, gateway),
                    3 => connect(ui, &s.net, dc, gateway),
                    4 => join(ui, &s.net, dc, p.done[3]),
                    _ => after(ui, &s.net, dc),
                }
                if i == shown && done && self.step == Some(i) && i < 4 && ui.button("次へ").clicked() {
                    self.step = Some(i + 1);
                }
            });
        }
        // (the simulation goes on while the dialog is open)
        drop(s);
        if let (true, Some((name, text))) = (std::mem::take(&mut self.save), &self.file) {
            match app.files.save(name, ("WireGuard", "conf"), text.as_bytes(), None, true) {
                Some(Ok((to, _))) => app.status = format!("{to} に保存しました"),
                Some(Err(e)) => app.status = format!("保存失敗: {e}"),
                None => {}
            }
        }
    }

    fn file_step(&mut self, ui: &mut egui::Ui, app: &mut YyApp, net: &mut Network, dc: DeviceId, gateway: DeviceId) {
        ui.label("PC が VPN につなぐための設定ファイルです。PC 1 台ごとに作ります。");
        let Some((_, inside, w)) = tunnel(net, gateway) else {
            ui.colored_label(WARN, "先に 1 を済ませてください。");
            return;
        };
        for p in w.peers.iter().filter(|p| is_pc(p)) {
            let a = p.allowed.first().map_or(String::new(), |a| a.addr.to_string());
            ui.label(format!("・作成済み: {}  {a}", if p.name.is_empty() { "(名前なし)" } else { &p.name }));
        }
        let port = entrance(net, gateway, w.port).map_or(w.port, |e| e.2.listen_port);
        let mine = crate::local_ip();
        let auto = format!("{}:{port}", mine.map_or("192.168.1.10".into(), |a| a.to_string()));
        if self.name.is_empty() {
            self.name = "WIN-PC1".into();
        }
        crate::equipment::entry(ui, "PC の名前 (目印)", &mut self.name, 130.0, "WIN-PC1");
        let mut reach = self.reach.clone().unwrap_or(auto.clone());
        row(ui, "つなぎ先", |ui| {
            if ui.add(egui::TextEdit::singleline(&mut reach).desired_width(170.0)).changed() {
                self.reach = Some(reach.clone()).filter(|r| *r != auto);
            }
        });
        hint(ui, "つなぎ先は、PC から見た「このツールを動かしている機械」の IP アドレスとポートです。ふつうは自動で入ったままで使えます。");
        let nets = networks(net, dc, inside);
        if let Some(n) = mine.and_then(|m| nets.iter().find(|n| n.contains(m))) {
            ui.colored_label(WARN, format!("⚠ 仮想ネットワークの {n} が、実際の LAN と同じ範囲です。PC が両方を区別できないので、仮想側のアドレスを変えてください。"));
        }
        let good = reach.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && !h.contains(char::is_whitespace) && p.parse::<u16>().is_ok());
        if ui.add_enabled(good, egui::Button::new("接続ファイルを作る")).clicked() {
            match invite(net, dc, gateway, self.name.trim(), &reach) {
                Ok(f) => {
                    self.file = Some(f);
                    self.step = Some(1);
                    app.edits.clear();
                }
                Err(e) => app.status = e.into(),
            }
        }
        if let Some((name, text)) = &self.file {
            ui.colored_label(WARN, "このファイルには秘密の鍵が入っています。ほかの人に渡さず、PC に移したら消してください。この画面を閉じる前に保存します (あとから同じものは出せません)。");
            ui.horizontal_wrapped(|ui| {
                if ui.button(format!("💾 {name} を保存")).clicked() {
                    self.save = true;
                }
                if ui.button("📋 中身をコピー").clicked() {
                    ui.ctx().copy_text(text.clone());
                }
            });
            egui::CollapsingHeader::new("中身を見る").show(ui, |ui| code(ui, text));
        }
    }
}

fn prepare(ui: &mut egui::Ui, app: &mut YyApp, net: &mut Network, dc: DeviceId, gateway: DeviceId) {
    let list = checks(net, dc, gateway);
    let mut fixes = vec![];
    for c in &list {
        ui.horizontal_wrapped(|ui| {
            let (mark, color) = if c.good { ("✔", GREEN) } else { ("✖", Color32::from_rgb(200, 50, 50)) };
            ui.colored_label(color, mark);
            ui.label(&c.text);
            if let (false, Some(f)) = (c.good, c.fix) {
                if ui.button("直す").clicked() {
                    fixes.push(f);
                }
            }
        });
    }
    if list.iter().filter(|c| !c.good && c.fix.is_some()).count() > 1 && ui.button("まとめて直す").clicked() {
        fixes = list.iter().filter(|c| !c.good).filter_map(|c| c.fix).collect();
    }
    for f in fixes {
        if let Err(e) = repair(net, f, dc, gateway) {
            app.status = e.into();
        }
        app.edits.clear();
    }
}

fn outside(ui: &mut egui::Ui, app: &mut YyApp, s: &mut crate::Shared, gateway: DeviceId) {
    if s.bridge_on {
        ui.colored_label(GREEN, "● 外部接続は ON です。PC を使う間、このツールを動かしたままにします。");
        let port = tunnel(&s.net, gateway).map_or(0, |t| t.2.port);
        if let Some((d, i, _)) = entrance(&s.net, gateway, port) {
            if let Some(t) = s.net.rt.bridge.status.get(&(d, i)) {
                hint(ui, t);
            }
        }
    } else {
        ui.label("この機械のポートを開き、PC からの VPN を仮想ネットワークへ通します。");
        if ui.add_enabled(!crate::WEB, egui::Button::new("🌐 外部接続を ON にする")).clicked() {
            (s.bridge_on, s.running, s.speed, s.skip_idle) = (true, true, 1.0, true);
            app.status = "外部接続を ON にし、速度を実時間にしました".into();
        }
    }
    if s.speed < 0.99 || !s.running || !s.skip_idle {
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(WARN, "⚠ 仮想ネットワークが実時間より遅く動いています。PC からは応答がないように見えます。");
            if ui.button("実時間にする").clicked() {
                (s.running, s.speed, s.skip_idle) = (true, 1.0, true);
            }
        });
    }
    hint(ui, "Windows でこのツールを動かしている場合、初回にファイアウォールの確認が出ます。「プライベート ネットワーク」の通信を許可してください。");
    if crate::ANDROID {
        hint(ui, "Android では、アプリが前面にある間だけ通信できます。");
    }
}

fn connect(ui: &mut egui::Ui, net: &Network, dc: DeviceId, gateway: DeviceId) {
    ui.label("ここからは実機の PC での作業です。");
    ui.colored_label(WARN, "⚠ ふだん使う PC ではなく、試験用の PC か仮想マシンを使ってください。ドメインに参加すると設定が変わります。Windows の Pro / Enterprise / Education が必要です (Home は参加できません)。");
    ui.label("1. WireGuard for Windows (公式サイト wireguard.com) を入れます。");
    ui.label("2.「ファイルからトンネルをインポート」で、作った .conf ファイルを選びます。");
    ui.label("3.「有効化」を押します。");
    let now = net.rt.now;
    if let Some((iface, _, w)) = tunnel(net, gateway) {
        let ip = net.devices[&gateway].ip.as_ref().unwrap();
        for p in w.peers.iter().filter(|p| is_pc(p)) {
            let a = p.allowed.first().map_or(String::new(), |a| a.addr.to_string());
            let up = ip.wg_up(&iface, &p.public_key, now);
            ui.colored_label(if up { GREEN } else { Color32::GRAY }, format!("{} {} {a}", if up { "● つながっています:" } else { "○ 待っています:" }, p.name));
        }
    }
    ui.label("つながったら、PC の PowerShell でサーバまで届くか確かめます。TcpTestSucceeded が True なら成功です。");
    if let Some(a) = addresses(net, dc).first() {
        code(ui, &format!("Test-NetConnection {a} -Port 389"));
    }
    egui::CollapsingHeader::new("つながらないとき").show(ui, |ui| {
        ui.label("• ファイルの Endpoint が、このツールを動かしている機械の IP アドレスか (手順 2 の「つなぎ先」)");
        ui.label("• その機械のファイアウォールが UDP の着信を許可しているか");
        ui.label("• 外部接続が ON で、仮想ネットワークが実時間で動いているか (手順 3)");
        ui.label("• 接続ファイルを作り直したときは、PC にも新しいファイルを入れ直したか");
    });
}

fn join(ui: &mut egui::Ui, net: &Network, dc: DeviceId, up: bool) {
    if !up {
        ui.colored_label(WARN, "PC がまだ VPN でつながっていません。先に 4 を済ませてください。");
    }
    let o = &net.devices[&dc].ip.as_ref().unwrap().office;
    let Some(server) = addresses(net, dc).first().copied() else { return };
    let domain = &o.domain;
    let short = domain.split('.').next().unwrap_or("").to_uppercase();
    let admin = o.accounts.iter().filter(|a| !a.disabled).max_by_key(|a| a.groups.iter().any(|g| g.eq_ignore_ascii_case("Domain Admins")));
    ui.label("PC で PowerShell を「管理者として実行」し、順に入力します。");
    ui.strong("1. ドメインのサーバが見つかるか確かめる");
    code(ui, &format!("nltest /dsgetdc:{domain}"));
    egui::CollapsingHeader::new("見つからないとき").show(ui, |ui| {
        ui.label("PC がほかの DNS サーバに問い合わせています。このドメインの名前だけを仮想のサーバに聞くようにします。");
        code(ui, &format!("Add-DnsClientNrptRule -Namespace \".{domain}\",\"{domain}\" -NameServers \"{server}\"\nClear-DnsClientCache"));
    });
    ui.strong("2. 参加する (PC が再起動します)");
    let user = admin.map_or("administrator".into(), |a| a.name.clone());
    code(ui, &format!("Add-Computer -DomainName \"{domain}\" -Credential \"{short}\\{user}\" -Restart"));
    if let Some(a) = admin {
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("聞かれるパスワード ({}):", a.name));
            ui.monospace(&a.password);
            if ui.button("📋").on_hover_text("コピー").clicked() {
                ui.ctx().copy_text(a.password.clone());
            }
        });
    }
    hint(ui, "参加する前に、PC にもともとある管理者アカウントでサインインできることを確かめてください。ドメインから外すときに使います。");
    for c in real_members(net, dc) {
        ui.colored_label(GREEN, format!("✔ {c} が参加しました"));
    }
}

fn after(ui: &mut egui::Ui, net: &Network, dc: DeviceId) {
    let o = &net.devices[&dc].ip.as_ref().unwrap().office;
    let short = o.domain.split('.').next().unwrap_or("").to_uppercase();
    ui.strong("ドメインの利用者でサインインする");
    ui.label("再起動した PC で「他のユーザー」を選び、次の名前で入ります。WireGuard は再起動後も自動でつながります。このツールと外部接続は動かしたままにしてください。");
    egui::Grid::new("join users").num_columns(3).striped(true).show(ui, |ui| {
        ui.label("名前");
        ui.label("パスワード");
        ui.label("グループ");
        ui.end_row();
        for a in o.accounts.iter().filter(|a| !a.disabled).take(8) {
            ui.monospace(format!("{short}\\{}", a.name));
            ui.monospace(&a.password);
            ui.label(a.groups.join("・"));
            ui.end_row();
        }
    });
    ui.label("ポリシーで配ったドライブと知らせが届いたかは、次で確かめられます。");
    code(ui, "gpupdate /force\ngpresult /r");
    ui.add_space(4.0);
    ui.strong("元に戻す");
    ui.label("PC にもともとある管理者アカウントで、PowerShell を「管理者として実行」します。");
    let admin = o.accounts.iter().find(|a| a.groups.iter().any(|g| g.eq_ignore_ascii_case("Domain Admins"))).map_or("administrator", |a| &a.name);
    code(ui, &format!("Get-DnsClientNrptRule | Where-Object {{ $_.Namespace -contains \".{}\" }} | Remove-DnsClientNrptRule -Force\nRemove-Computer -UnjoinDomainCredential \"{short}\\{admin}\" -Restart", o.domain));
    ui.label("そのあと WireGuard のトンネルを削除します。");
    hint(ui, "この機能は Samba・adcli・impacket で確かめたもので、本物の Windows PC ではまだ確かめていません。うまくいかないときは、サーバの「操作 / ログ」タブに理由が出ます。");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_network_gets_ready_for_a_real_pc() {
        let mut net = netsim_core::presets::build("domain");
        let (dc, gw) = (net.device_by_name("DC1").unwrap(), net.device_by_name("VPN-GW").unwrap());
        assert!(progress(&net, dc, gw, false).done == [true, false, false, false, false]);
        let ip = net.ip_mut(dc).unwrap();
        ip.dns_zones.clear();
        ip.manage.real_time = false;
        let out = net.device_by_name("インターネット").unwrap();
        net.ip_mut(out).unwrap().bridge.clear();
        for c in checks(&net, dc, gw) {
            if !c.good {
                repair(&mut net, c.fix.expect(&c.text), dc, gw).unwrap();
            }
        }
        assert!(checks(&net, dc, gw).iter().all(|c| c.good));
        // the prepared place is used first, then new ones
        for (name, address) in [("PC-1", "10.9.0.2/32"), ("営業 2", "10.9.0.3/32")] {
            let (file, text) = invite(&mut net, dc, gw, name, "192.0.2.1:51820").unwrap();
            assert!(file.ends_with(".conf") && text.contains(&format!("Address = {address}")), "{file} {text}");
            assert!(text.contains("192.168.10.0/24") && text.contains("DNS = 192.168.10.10, corp.example"), "{text}");
        }
        assert!(progress(&net, dc, gw, true).done == [true, true, true, false, false]);
    }

    #[test]
    fn every_step_can_be_drawn() {
        let shared = crate::new_shared("domain");
        let ctx = egui::Context::default();
        let mut app = YyApp::with_context(&ctx, shared.clone());
        let mut w = JoinWindow::default();
        w.open(None);
        for (step, preset) in (0..6).map(|s| (Some(s), "domain")).chain([(None, "nat")]) {
            lock(&shared).net = netsim_core::presets::build(preset);
            w.step = step;
            let mut out = ctx.run_ui(egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 700.0))), ..Default::default() }, |ui| w.show(ui, &mut app));
            assert!(!out.shapes.is_empty());
            out.textures_delta.clear();
        }
    }
}
