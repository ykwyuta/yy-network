//! The packet analyser: capture in the simulated network, and a window in
//! the manner of Wireshark to study what was caught.

use crate::{lock, util, SharedRef, YyApp};
use eframe::egui::{self, pos2, vec2, Align2, Color32, FontId, RichText, Sense, Stroke};
use netsim_core::analyze::stats::{self, Answers, Endpoint, Kind, Object, Remark, Said, Share, Talk};
use netsim_core::analyze::{equals, suggest, Dissection, Field, Filter, Level, Packet, Point, Session};
use netsim_core::device::PortKind;
use netsim_core::{fmt_time, Network};
use std::time::Duration;
use web_time::Instant;

const INK: Color32 = Color32::from_rgb(25, 25, 25);
const MUTED: Color32 = Color32::from_rgb(102, 102, 102);
const GRID: Color32 = Color32::from_rgb(231, 231, 231);
const BLUE: Color32 = Color32::from_rgb(37, 125, 224);
const ORANGE: Color32 = Color32::from_rgb(244, 114, 48);
const CRITICAL: Color32 = Color32::from_rgb(190, 40, 42);
const MARK: Color32 = Color32::from_rgb(255, 214, 120);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Page {
    #[default]
    Packets,
    Problems,
    Talks,
    Ends,
    Protocols,
    Graph,
    Sequence,
    Answers,
    Files,
    Stream,
}

const PAGES: [(Page, &str); 9] = [
    (Page::Packets, "パケット"),
    (Page::Problems, "診断"),
    (Page::Talks, "会話"),
    (Page::Ends, "端末"),
    (Page::Protocols, "プロトコル"),
    (Page::Graph, "グラフ"),
    (Page::Sequence, "やり取りの図"),
    (Page::Answers, "応答時間"),
    (Page::Files, "HTTP ファイル"),
];

/// Filters for those who do not know the names yet.
const EXAMPLES: [(&str, &str); 20] = [
    ("問題のあるパケット (再送など)", "_ws.expert.severity >= 1"),
    ("TCP の再送", "tcp.analysis.retransmission"),
    ("TCP 接続の開始", "tcp.flags.syn == 1 and tcp.flags.ack == 0"),
    ("TCP 接続の中断", "tcp.flags.reset == 1"),
    ("特定のアドレス", "ip.addr == 192.168.1.10"),
    ("特定のネットワーク", "ip.addr == 10.0.0.0/8"),
    ("特定のポート", "tcp.port in {80, 443}"),
    ("ブロードキャスト", "eth.dst == ff:ff:ff:ff:ff:ff"),
    ("HTTP の要求", "http.request"),
    ("HTTP のエラー", "http.response.code >= 400"),
    ("DNS の問い合わせ", "dns.flags.response == 0"),
    ("DNS のエラー", "dns.flags.rcode != 0"),
    ("DHCP", "dhcp"),
    ("ARP", "arp"),
    ("ping とエラー通知", "icmp or icmpv6"),
    ("ドメインの認証", "kerberos or ldap"),
    ("ファイル共有", "smb2"),
    ("無線の認証", "eapol or eap or wlan.fc.type_subtype == 11"),
    ("経路制御", "ospf or bgp or rip"),
    ("定期的な制御を除く", "not (stp or lldp or loop or wlan.fc.type_subtype == 8)"),
];

/// Results that take a while, and what they were made from.
#[derive(Default)]
struct Results {
    key: (Page, u64, usize, Kind),
    at: Option<Instant>,
    talks: Vec<Talk>,
    ends: Vec<Endpoint>,
    share: Share,
    remarks: Vec<Remark>,
    answers: Vec<Answers>,
    files: Vec<Object>,
    said: Vec<Said>,
}

pub(crate) struct CaptureWindow {
    open: bool,
    session: Session,
    point: Point,
    past: bool,
    text: String,
    applied: String,
    filter: Filter,
    error: Option<String>,
    /// Numbers of the packets that pass, and how far we looked.
    matches: Vec<usize>,
    seen: usize,
    generation: u64,
    /// The state of the session that we have seen.
    known: u64,
    chosen: Option<usize>,
    /// Bring it into view.
    jump: bool,
    /// Buffer, start and end of the chosen field; its filter.
    mark: Option<(usize, usize, usize)>,
    term: Option<String>,
    buffer: usize,
    page: Page,
    kind: Kind,
    stream: Option<(bool, u32)>,
    plain: bool,
    hex: bool,
    bytes: bool,
    scroll: bool,
    routine: bool,
    results: Results,
    detail: Option<(u64, usize, Dissection)>,
}

impl Default for CaptureWindow {
    fn default() -> Self {
        CaptureWindow {
            open: false,
            session: Session::default(),
            point: Point::All,
            past: true,
            text: String::new(),
            applied: String::new(),
            filter: Filter::parse("").unwrap(),
            error: None,
            matches: vec![],
            seen: 0,
            generation: 0,
            known: 0,
            chosen: None,
            jump: false,
            mark: None,
            term: None,
            buffer: 0,
            page: Page::Packets,
            kind: Kind::Ip,
            stream: None,
            plain: true,
            hex: false,
            bytes: false,
            scroll: true,
            routine: false,
            results: Results::default(),
            detail: None,
        }
    }
}

/// The background of a row: a light tint for the kind of protocol.
fn tint(p: &Packet) -> Color32 {
    let bad = p.sum.level.is_some_and(|l| l >= Level::Warn) || p.notes.tcp.iter().any(|t| t.0 == Level::Note);
    if bad {
        return Color32::from_rgb(255, 222, 218);
    }
    match p.sum.proto {
        "ARP" => Color32::from_rgb(253, 243, 212),
        "ICMP" | "ICMPv6" => Color32::from_rgb(250, 226, 245),
        "DNS" | "MDNS" | "UDP" | "DHCP" | "NTP" | "SNMP" | "Syslog" | "TFTP" | "RTP" | "SIP" => Color32::from_rgb(222, 236, 252),
        "HTTP" => Color32::from_rgb(226, 246, 214),
        "TCP" => Color32::from_rgb(238, 235, 250),
        "TLS" | "SSH" | "WireGuard" | "ESP" | "ISAKMP" => Color32::from_rgb(231, 230, 250),
        "STP" | "LLDP" | "LACP" | "LOOP" | "OSPF" | "BGP" | "RIPv2" | "VRRP" | "IGMP" => Color32::from_rgb(242, 238, 230),
        "802.11" | "EAPOL" | "EAP" => Color32::from_rgb(222, 243, 246),
        _ => Color32::from_rgb(244, 244, 244),
    }
}

fn mark_of(l: Level) -> (&'static str, Color32) {
    match l {
        Level::Chat => ("・", MUTED),
        Level::Note => ("△", Color32::from_rgb(140, 95, 0)),
        Level::Warn => ("⚠", Color32::from_rgb(185, 80, 10)),
        Level::Error => ("✖", CRITICAL),
    }
}

fn size(n: usize) -> String {
    match n {
        0..=9_999 => format!("{n} B"),
        10_000..=9_999_999 => format!("{:.1} kB", n as f64 / 1e3),
        _ => format!("{:.1} MB", n as f64 / 1e6),
    }
}

fn cut(ui: &egui::Ui, text: &str, font: FontId, color: Color32, width: f32) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::single_section(text.chars().take(400).collect(), egui::TextFormat { font_id: font, color, ..Default::default() });
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(1.0));
    ui.painter().layout_job(job)
}

/// The protocol, unless the text says it anyway.
fn named(p: &Packet) -> String {
    if p.sum.info.starts_with(p.sum.proto) { String::new() } else { format!("{}  ", p.sum.proto) }
}

fn printable(b: u8) -> char {
    if (0x20..0x7f).contains(&b) { b as char } else { '.' }
}

pub(crate) fn place_name(net: &Network, p: Point) -> String {
    let dev = |d| net.devices.get(&d).map_or("(なくなった機器)".to_string(), |d: &netsim_core::Device| d.name.clone());
    match p {
        Point::All => "ネットワーク全体".into(),
        Point::Air => "無線 (電波)".into(),
        Point::Device(d) => format!("{} のすべてのポート", dev(d)),
        Point::Port(d, i) => format!("{}:{}", dev(d), net.devices.get(&d).and_then(|d| d.ports.get(i)).map_or("?", |p| p.name.as_str())),
        Point::Link(l) => net.links.get(&l).map_or("(なくなったケーブル)".into(), |l| {
            let end = |(d, i): (u32, usize)| place_name(net, Point::Port(d, i));
            format!("ケーブル {} ― {}", end(l.a), end(l.b))
        }),
    }
}

impl CaptureWindow {
    /// Listen here; with what the network remembers.
    pub fn listen(&mut self, net: &Network, point: Point) {
        self.open = true;
        self.point = point;
        self.past = true;
        self.start(net);
    }

    pub fn open(&mut self) {
        self.open = true;
    }

    /// Also from the packet list: with this packet chosen.
    pub fn study(&mut self, net: &Network, trace: u64) {
        self.listen(net, Point::All);
        while self.session.pull(net, 10_000) {}
        while self.session.analyze(10_000) {}
        let Some(t) = net.trace_get(trace) else { return };
        // (of a radio transmission only one record is kept)
        let no = self.session.ready().iter().find(|p| p.id == trace || p.from == t.from && p.time == t.t_start).map(|p| p.no);
        self.routine = true;
        self.choose(no);
        self.scroll = false;
    }

    fn start(&mut self, net: &Network) {
        self.session.start(net, self.point, self.past);
        (self.chosen, self.mark, self.term, self.stream) = (None, None, None, None);
        if self.page == Page::Stream {
            self.page = Page::Packets;
        }
        self.scroll = true;
    }

    pub fn close(&mut self) -> bool {
        if self.open && self.chosen.is_some() && self.page == Page::Packets {
            // a phone: back from the packet to the list
            self.chosen = None;
            return true;
        }
        std::mem::take(&mut self.open)
    }

    fn choose(&mut self, no: Option<usize>) {
        self.chosen = no;
        self.jump = no.is_some();
        (self.mark, self.term, self.buffer) = (None, None, 0);
    }

    fn set_filter(&mut self, text: String) {
        self.text = text;
        self.apply();
    }

    fn apply(&mut self) {
        match Filter::parse(&self.text) {
            Ok(f) => {
                if self.applied != self.text {
                    self.filter = f;
                    self.applied = self.text.clone();
                    self.restart();
                }
                self.error = None;
            }
            Err(e) => self.error = Some(e),
        }
    }

    fn restart(&mut self) {
        self.matches.clear();
        self.seen = 0;
        self.generation = self.generation.wrapping_add(1);
        self.jump = self.chosen.is_some();
    }

    /// Each frame, also when the window is closed: fetch and read a little.
    pub fn tick(&mut self, ctx: &egui::Context, shared: &SharedRef) {
        let more = if self.session.running { self.session.pull(&lock(shared).net, 4000) } else { false };
        if !self.open {
            return;
        }
        let end = Instant::now() + Duration::from_millis(7);
        let before = self.session.generation;
        let mut busy = more;
        while Instant::now() < end {
            if !self.session.analyze(40) {
                break;
            }
            busy = true;
        }
        if self.known != before {
            self.known = before;
            self.detail = None;
            self.results.at = None;
            self.restart();
        }
        let n = self.session.ready().len();
        while self.seen < n && Instant::now() < end + Duration::from_millis(4) {
            for p in &self.session.ready()[self.seen..(self.seen + 40).min(n)] {
                if (self.routine || !p.routine) && self.session.passes(&self.filter, p) {
                    self.matches.push(p.no);
                }
            }
            self.seen = (self.seen + 40).min(n);
        }
        if busy || self.seen < n {
            ctx.request_repaint();
        } else if self.session.running {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }

    fn shown(&self) -> impl Iterator<Item = &Packet> + Clone {
        self.matches.iter().filter_map(|n| self.session.get(*n))
    }

    pub fn show(&mut self, root: &mut egui::Ui, app: &mut YyApp) {
        let ctx = root.ctx().clone();
        self.tick(&ctx, &app.shared);
        if !self.open {
            return;
        }
        let mut open = true;
        let screen = ctx.content_rect();
        let want = vec2((screen.width() * 0.86).min(1280.0), (screen.height() * 0.82).min(860.0));
        let window = egui::Window::new("パケット分析").id(egui::Id::unique("capture-window")).open(&mut open).default_size(want).default_pos(screen.center() - want / 2.0).min_width(330.0).max_width(screen.width() * 0.98).max_height(screen.height() * 0.94);
        util::phone_window(window, &ctx).show(&ctx, |ui| {
            let phone = util::is_phone(ui.ctx());
            self.controls(ui, app, phone);
            if self.session.packets.is_empty() {
                return self.welcome(ui);
            }
            self.filter_bar(ui, phone);
            self.tabs(ui, phone);
            ui.separator();
            match self.page {
                Page::Packets => self.packets(ui, phone, app),
                Page::Stream => self.stream_page(ui, app),
                Page::Graph => self.graph(ui),
                Page::Sequence => self.sequence(ui),
                _ => self.tables(ui, app),
            }
        });
        if !open {
            self.open = false;
        }
    }

    fn controls(&mut self, ui: &mut egui::Ui, app: &mut YyApp, phone: bool) {
        ui.horizontal_wrapped(|ui| {
            let shared = app.shared.clone();
            let mut state = lock(&shared);
            let net = &state.net;
            if !phone {
                ui.label("場所");
            }
            egui::ComboBox::from_id_salt("capture-point").width(if phone { 170.0 } else { 240.0 }).height(420.0).selected_text(place_name(net, self.point)).show_ui(ui, |ui| {
                ui.selectable_value(&mut self.point, Point::All, "ネットワーク全体");
                if net.devices.values().any(|d| d.ports.iter().any(|p| p.kind == PortKind::Radio)) {
                    ui.selectable_value(&mut self.point, Point::Air, "無線 (電波)");
                }
                ui.separator();
                let mut list: Vec<_> = net.devices.values().filter(|d| d.ports.iter().any(|p| p.link.is_some() || p.kind == PortKind::Radio)).collect();
                list.sort_by(|a, b| a.name.cmp(&b.name));
                for d in list {
                    let ports: Vec<usize> = (0..d.ports.len()).filter(|i| d.ports[*i].link.is_some()).collect();
                    if ports.len() != 1 || d.ports.iter().any(|p| p.kind == PortKind::Radio) {
                        ui.selectable_value(&mut self.point, Point::Device(d.id), RichText::new(place_name(net, Point::Device(d.id))).strong());
                    }
                    for i in ports {
                        ui.selectable_value(&mut self.point, Point::Port(d.id, i), format!("   {}", place_name(net, Point::Port(d.id, i))));
                    }
                }
            });
            if self.session.running {
                if ui.button(RichText::new("■ 停止").color(CRITICAL)).on_hover_text("キャプチャを止めます。集めたパケットは残ります").clicked() {
                    self.session.stop();
                }
                if self.session.point != self.point && ui.button("この場所で取り直す").clicked() {
                    self.start(net);
                }
            } else {
                if ui.button(RichText::new("● 開始").color(Color32::from_rgb(20, 110, 50)).strong()).on_hover_text("新しくキャプチャを始めます (いまの一覧は消えます)").clicked() {
                    self.start(net);
                }
                if !self.session.packets.is_empty() && !self.session.full && self.session.belongs(net) && ui.button("続きから").on_hover_text("いまの一覧に足していきます").clicked() {
                    self.point = self.session.point;
                    self.session.resume(net);
                }
                ui.checkbox(&mut self.past, "過去の分も").on_hover_text("ネットワークがまだ覚えているパケット (最大 3 万) も取り込みます");
            }
            if !state.running && self.session.running && ui.button("▶ 時間を進める").on_hover_text("シミュレーションが止まっているので、新しいパケットは流れません").clicked() {
                state.running = true;
            }
            drop(state);
            let mut decrypt = self.session.decrypting();
            if ui.checkbox(&mut decrypt, if phone { "TLS 復号" } else { "TLS を復号して見る" }).on_hover_text("仮想の機器が使った鍵で、HTTPS などの中身を読みます。実際の Wireshark でブラウザの SSLKEYLOGFILE を読ませるのと同じです").changed() {
                self.session.set_decrypt(decrypt);
            }
            ui.menu_button("保存 ▾", |ui| self.save_menu(ui, app));
            let n = self.session.packets.len();
            let text = if self.matches.len() == n { format!("{n} パケット") } else { format!("{} / {n} パケット", self.matches.len()) };
            ui.label(RichText::new(text).color(MUTED));
            if self.seen < n {
                ui.spinner();
            }
            if self.session.full {
                ui.colored_label(CRITICAL, "⚠ 上限に達したので止めました");
            }
            if self.session.missed > 0 {
                ui.colored_label(CRITICAL, format!("⚠ {} 件を取り逃しました", self.session.missed)).on_hover_text("シミュレーションが速すぎて追いつきませんでした。速度を下げるか、場所を絞ってください");
            }
        });
    }

    fn save_menu(&mut self, ui: &mut egui::Ui, app: &mut YyApp) {
        let mut save = |name: &str, kind: (&str, &str), data: &[u8], what: String| {
            app.status = match app.files.save(name, kind, data, None, true) {
                Some(Ok((to, _))) => format!("{what}を {to} に書き出しました"),
                Some(Err(e)) => format!("書き出し失敗: {e}"),
                None => return,
            };
        };
        let mut file = vec![];
        if ui.button("表示中のパケットを pcapng で…").on_hover_text("本物の Wireshark で開けます。「TLS を復号して見る」がオンなら鍵も入ります").clicked() {
            ui.close();
            if let Ok(n) = self.session.write_pcapng(&mut file, self.shown()) {
                save("capture.pcapng", ("pcapng", "pcapng"), &file, format!("{n} パケット"));
            }
        }
        if ui.button("すべてのパケットを pcapng で…").clicked() {
            ui.close();
            if let Ok(n) = self.session.write_pcapng(&mut file, self.session.ready().iter()) {
                save("capture.pcapng", ("pcapng", "pcapng"), &file, format!("{n} パケット"));
            }
        }
        if ui.button("表示中の一覧を CSV で…").clicked() {
            ui.close();
            let quote = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
            let mut t = String::from("\u{feff}No,時刻,送信元,宛先,プロトコル,長さ,情報,場所\n");
            for p in self.shown() {
                t += &format!("{},{},{},{},{},{},{},{}\n", p.no, fmt_time(p.time), quote(&p.sum.src), quote(&p.sum.dst), p.sum.proto, p.data.len(), quote(&p.sum.info), quote(self.session.cable(p.link)));
            }
            save("packets.csv", ("csv", "csv"), t.as_bytes(), "一覧".into());
        }
        if ui.button("TLS の鍵を保存 (SSLKEYLOGFILE 形式)…").clicked() {
            ui.close();
            let keys = lock(&app.shared).net.rt.keys().export();
            app.status = match app.files.save("tls-keys.txt", ("txt", "txt"), keys.as_bytes(), None, true) {
                Some(Ok((to, _))) => format!("鍵を {to} に書き出しました"),
                Some(Err(e)) => format!("書き出し失敗: {e}"),
                None => return,
            };
        }
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        ui.add_space(14.0);
        if self.session.running {
            ui.label(RichText::new("パケットを待っています…").size(16.0));
            ui.label("機器のターミナルやパネルから ping や Web 接続を試すと、ここに現れます。");
            return;
        }
        ui.label(RichText::new("仮想ネットワークを流れるパケットを集めて、中身を調べます。").size(16.0));
        ui.add_space(4.0);
        for t in [
            "1. 「場所」で、調べたい機器のポートを選びます。全体を選ぶと、すべてのケーブルを同時に見ます。",
            "2. 「● 開始」を押します。「過去の分も」を付けると、いままでに流れた分から始まります。",
            "3. 一覧からパケットを選ぶと、項目ごとの説明と、対応するバイトが見られます。",
            "4. 「診断」では再送や失敗などの問題がまとまり、「会話」では通信の相手ごとに整理されます。",
        ] {
            ui.label(t);
        }
        ui.add_space(6.0);
        ui.label(RichText::new("対象は仮想ネットワークの中だけです。この PC の実際の通信は見ません。").color(MUTED));
    }

    fn filter_bar(&mut self, ui: &mut egui::Ui, phone: bool) {
        ui.horizontal_wrapped(|ui| {
            let good = self.error.is_none();
            let back = match (good, self.text.trim().is_empty()) {
                (_, true) => Color32::WHITE,
                (true, _) => Color32::from_rgb(221, 246, 221),
                (false, _) => Color32::from_rgb(255, 224, 222),
            };
            let width = (ui.available_width() - if phone { 96.0 } else { 250.0 }).max(120.0);
            let r = ui.add(egui::TextEdit::singleline(&mut self.text).id_salt("capture-filter").desired_width(width).background_color(back).font(egui::TextStyle::Monospace).hint_text("表示フィルタ  例: ip.addr == 192.168.1.10 and http"));
            if r.changed() {
                self.apply();
            }
            self.complete(&r);
            if !self.text.is_empty() && ui.button("✖").on_hover_text("フィルタを消す").clicked() {
                self.set_filter(String::new());
            }
            ui.menu_button("例 ▾", |ui| {
                egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                    for (label, f) in EXAMPLES {
                        if ui.button(label).on_hover_text(f).clicked() {
                            self.set_filter(f.into());
                            ui.close();
                        }
                    }
                });
            });
            if ui.checkbox(&mut self.routine, "定期制御").on_hover_text("STP・OSPF Hello・無線のビーコンなど、定期的に流れる制御も表示します").changed() {
                self.restart();
            }
        });
        if let Some(e) = self.error.clone() {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(CRITICAL, format!("✖ {e}"));
                if let Some(s) = suggest(&self.text) {
                    if ui.button(format!("「{s}」にする")).clicked() {
                        self.set_filter(s);
                    }
                }
            });
        }
    }

    /// Names that start like the word being typed.
    fn complete(&mut self, r: &egui::Response) {
        let word = self.text.rsplit(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c))).next().unwrap_or("").to_string();
        if word.len() < 2 || word.starts_with(|c: char| c.is_ascii_digit()) {
            return;
        }
        let list: Vec<&str> = netsim_core::analyze::filter::fields().into_iter().filter(|f| f.starts_with(&word) && *f != word).take(60).collect();
        if list.is_empty() {
            return;
        }
        let mut pick = None;
        egui::Popup::from_response(r).open_bool(&mut r.has_focus().clone()).close_behavior(egui::PopupCloseBehavior::IgnoreClicks).show(|ui| {
            egui::ScrollArea::vertical().max_height(190.0).show(ui, |ui| {
                for f in &list {
                    if ui.selectable_label(false, RichText::new(*f).monospace()).clicked() {
                        pick = Some(*f);
                    }
                }
            });
        });
        // (Tab takes the first one)
        if let Some(f) = pick {
            let n = self.text.len() - word.len();
            self.set_filter(format!("{}{f}", &self.text[..n]));
            r.request_focus();
        }
    }

    fn tabs(&mut self, ui: &mut egui::Ui, phone: bool) {
        let tabs = |this: &mut Self, ui: &mut egui::Ui| {
            for (p, label) in PAGES {
                ui.selectable_value(&mut this.page, p, label);
            }
            if let Some((tcp, n)) = this.stream {
                ui.selectable_value(&mut this.page, Page::Stream, format!("{} ストリーム {n}", if tcp { "TCP" } else { "UDP" }));
            }
        };
        if phone {
            egui::ScrollArea::horizontal().id_salt("capture-tabs").show(ui, |ui| ui.horizontal(|ui| tabs(self, ui)));
        } else {
            ui.horizontal_wrapped(|ui| tabs(self, ui));
        }
    }

    // --- packets -----------------------------------------------------------

    fn packets(&mut self, ui: &mut egui::Ui, phone: bool, app: &mut YyApp) {
        if phone {
            if self.chosen.is_some() {
                ui.horizontal(|ui| {
                    if ui.button("← 一覧").clicked() {
                        self.chosen = None;
                    }
                    self.step_buttons(ui);
                });
                self.detail(ui, true, app);
            } else {
                self.list(ui, true);
            }
            return;
        }
        let height = ui.available_height();
        egui::Panel::bottom("capture-detail").resizable(true).default_size(height * 0.52).min_size(90.0).max_size(height * 0.85).show(ui, |ui| self.detail(ui, false, app));
        self.list(ui, false);
    }

    /// To the packet before or after.
    fn step_buttons(&mut self, ui: &mut egui::Ui) {
        let Some(no) = self.chosen else { return };
        let at = self.matches.partition_point(|n| *n < no);
        let before = at.checked_sub(1).map(|i| self.matches[i]);
        let after = self.matches.get(if self.matches.get(at) == Some(&no) { at + 1 } else { at }).copied();
        for (label, to) in [("▲", before), ("▼", after)] {
            if ui.add_enabled(to.is_some(), egui::Button::new(label)).clicked() {
                self.choose(to);
            }
        }
    }

    fn list(&mut self, ui: &mut egui::Ui, phone: bool) {
        let width = ui.available_width();
        // number, time, source, destination, protocol, length, info
        let wide = (width - 400.0).clamp(0.0, 200.0) / 200.0;
        let cols = [52.0, 82.0, 110.0 + 50.0 * wide, 110.0 + 50.0 * wide, 78.0, 48.0];
        let font = FontId::monospace(12.0);
        if !phone {
            let (r, _) = ui.allocate_exact_size(vec2(width, 18.0), Sense::hover());
            let mut x = r.left() + 4.0;
            for (i, t) in ["No.", "時刻 (秒)", "送信元", "宛先", "プロトコル", "長さ", "情報"].into_iter().enumerate() {
                ui.painter().text(pos2(x, r.top() + 2.0), Align2::LEFT_TOP, t, FontId::proportional(11.5), MUTED);
                x += cols.get(i).copied().unwrap_or(0.0);
            }
            self.keys(ui);
        }
        if self.matches.is_empty() {
            ui.label(if self.seen < self.session.packets.len() { "調べています…" } else { "条件に合うパケットはありません。フィルタを消すか「定期制御」を付けてみてください。" });
            return;
        }
        let row = if phone { 46.0 } else { 20.0 };
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut area = egui::ScrollArea::vertical().auto_shrink([false, false]).id_salt("capture-list");
        if self.session.running && self.scroll && self.chosen.is_none() {
            area = area.stick_to_bottom(true);
        }
        if std::mem::take(&mut self.jump) {
            if let Some(no) = self.chosen {
                let at = self.matches.partition_point(|n| *n < no) as f32 * (row + ui.spacing().item_spacing.y);
                let id = ui.make_persistent_id("capture-list");
                let now = egui::scroll_area::State::load(ui.ctx(), id).map_or(0.0, |s| s.clamped_offset().y);
                let view = ui.available_height();
                if at < now || at + row > now + view {
                    area = area.vertical_scroll_offset((at - view / 2.0).max(0.0));
                }
            }
        }
        let start = self.session.packets[0].time;
        let mut click = None;
        area.show_rows(ui, row, self.matches.len(), |ui, range| {
            for i in range {
                let Some(p) = self.session.get(self.matches[i]) else { continue };
                let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), row), Sense::click());
                let chosen = self.chosen == Some(p.no);
                let paint = ui.painter_at(r);
                paint.rect_filled(r.shrink2(vec2(0.0, 0.5)), 0.0, if chosen { Color32::from_rgb(56, 104, 176) } else if resp.hovered() { tint(p).gamma_multiply(0.93) } else { tint(p) });
                let ink = if chosen { Color32::WHITE } else { INK };
                let time = format!("{:.6}", p.time.saturating_sub(start) as f64 / 1e6);
                let warn = p.sum.level.filter(|l| *l >= Level::Note).map(|l| mark_of(l).0);
                if phone {
                    let top = format!("{}{}{}", warn.map_or(String::new(), |w| format!("{w} ")), named(p), p.sum.info);
                    let sub = format!("#{}  {time}  {} → {}", p.no, p.sum.src, p.sum.dst);
                    paint.galley(r.left_top() + vec2(6.0, 3.0), cut(ui, &top, FontId::proportional(14.0), ink, r.width() - 12.0), ink);
                    let soft = if chosen { ink } else { MUTED };
                    paint.galley(r.left_top() + vec2(6.0, 23.0), cut(ui, &sub, FontId::proportional(12.0), soft, r.width() - 12.0), soft);
                } else {
                    let mut x = r.left() + 4.0;
                    let info = format!("{}{}", warn.map_or(String::new(), |w| format!("{w} ")), p.sum.info);
                    for (i, t) in [&p.no.to_string(), &time, &p.sum.src, &p.sum.dst, p.sum.proto, &p.data.len().to_string(), &info].into_iter().enumerate() {
                        let w = cols.get(i).copied().unwrap_or((r.right() - x).max(20.0));
                        paint.galley(pos2(x, r.top() + 2.0), cut(ui, t, font.clone(), ink, w - 6.0), ink);
                        x += w;
                    }
                }
                let resp = if phone { resp } else { resp.on_hover_ui(|ui| {
                    ui.label(format!("{}   {} → {}", self.session.cable(p.link), self.session.name(p.from), self.session.name(p.to)));
                }) };
                if resp.clicked() {
                    click = Some(p.no);
                }
                resp.context_menu(|ui| {
                    let p = p.clone();
                    if let Some(f) = quick(&p).into_iter().find_map(|(label, f)| ui.button(label).on_hover_text(&f).clicked().then_some(f)) {
                        click = Some(usize::MAX);
                        self.text = f;
                        ui.close();
                    }
                    if let (Some(n), Some(x)) = (p.notes.stream, p.sum.ports) {
                        if ui.button("このストリームの中身を読む").clicked() {
                            self.stream = Some((x.0, n));
                            self.page = Page::Stream;
                            ui.close();
                        }
                    }
                });
            }
        });
        match click {
            Some(usize::MAX) => self.apply(),
            Some(n) => {
                self.choose(Some(n));
                self.jump = false;
            }
            None => {}
        }
    }

    /// Up and down in the list.
    fn keys(&mut self, ui: &mut egui::Ui) {
        if self.chosen.is_none() || ui.ctx().memory(|m| m.focused().is_some()) {
            return;
        }
        let (down, up) = ui.input(|i| (i.key_pressed(egui::Key::ArrowDown), i.key_pressed(egui::Key::ArrowUp)));
        let at = self.matches.partition_point(|n| Some(*n) < self.chosen);
        let to = if down { at + 1 } else if up { at.saturating_sub(1) } else { return };
        if let Some(n) = self.matches.get(to).copied() {
            self.choose(Some(n));
        }
    }

    fn detail(&mut self, ui: &mut egui::Ui, phone: bool, app: &mut YyApp) {
        // (keeps its height whatever is in it)
        ui.set_min_height(ui.available_height());
        let Some(no) = self.chosen else {
            ui.add_space(6.0);
            ui.label(RichText::new("パケットを選ぶと、ここに項目とバイトが表示されます。").color(MUTED));
            return;
        };
        let key = (self.session.generation, no);
        if self.detail.as_ref().is_none_or(|d| (d.0, d.1) != key) {
            let Some(p) = self.session.get(no) else { return };
            self.detail = Some((key.0, no, self.session.dissect(p)));
        }
        let Some((_, _, d)) = self.detail.take() else { return };
        let Some(p) = self.session.get(no).cloned() else { return };
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("#{no}")).strong());
            ui.label(format!("{} で観測", self.session.cable(p.link)));
            if let (Some(n), Some(x)) = (p.notes.stream, p.sum.ports) {
                if ui.button("ストリームを読む").on_hover_text("この接続で双方が送ったデータを、つなげて表示します").clicked() {
                    self.stream = Some((x.0, n));
                    self.page = Page::Stream;
                }
            }
            if let Some((q, t)) = p.notes.answers {
                if ui.link(format!("#{q} への応答 ({:.3} ms)", t as f64 / 1e3)).clicked() {
                    self.choose(Some(q));
                }
            }
            if let Some((t, q)) = p.notes.acks {
                if ui.link(format!("#{q} を確認応答 (RTT {:.3} ms)", t as f64 / 1e3)).clicked() {
                    self.choose(Some(q));
                }
            }
            if ui.link("処理の記録を見る").on_hover_text("この機器がこのパケットをどう処理したかを、下のパケット一覧で表示します").clicked() {
                if lock(&app.shared).net.trace_get(p.id).is_some() {
                    app.selected_trace = Some(p.id);
                    app.bottom_tab = crate::app::BottomTab::Packets;
                    app.show_trace = true;
                    app.compact_trace = true;
                    if phone {
                        self.open = false;
                    }
                } else {
                    app.status = "このパケットの処理の記録は、古いため残っていません".into();
                }
            }
        });
        if let Some(t) = self.term.clone() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(t.chars().take(90).collect::<String>()).monospace().background_color(Color32::from_rgb(255, 244, 214)));
                let old = self.applied.trim().to_string();
                if ui.button("これで絞り込む").clicked() {
                    self.set_filter(t.clone());
                }
                if !old.is_empty() && ui.button("条件に足す").clicked() {
                    self.set_filter(format!("({old}) and {t}"));
                }
                if ui.button("これを除く").clicked() {
                    self.set_filter(if old.is_empty() { format!("not ({t})") } else { format!("({old}) and not ({t})") });
                }
            });
        }
        if phone {
            egui::ScrollArea::vertical().id_salt("capture-both").auto_shrink([false, false]).show(ui, |ui| {
                self.tree(ui, &d);
                ui.add_space(8.0);
                self.dump(ui, &p, &d, 8);
            });
        } else {
            ui.columns(2, |c| {
                egui::ScrollArea::both().id_salt("capture-tree").auto_shrink([false, false]).show(&mut c[0], |ui| self.tree(ui, &d));
                self.dump(&mut c[1], &p, &d, 16);
            });
        }
        if self.detail.is_none() {
            self.detail = Some((key.0, no, d));
        }
    }

    fn tree(&mut self, ui: &mut egui::Ui, d: &Dissection) {
        for (i, l) in d.layers.iter().enumerate() {
            self.branch(ui, l, i, 0);
        }
    }

    fn branch(&mut self, ui: &mut egui::Ui, f: &Field, i: usize, depth: usize) {
        let wrap = if util::is_phone(ui.ctx()) { egui::TextWrapMode::Wrap } else { egui::TextWrapMode::Extend };
        let marked = self.mark == Some(f.at) && f.at.2 > f.at.1;
        let bad = f.name.starts_with("tcp.analysis.") && f.name != "tcp.analysis.flags" && matches!(f.value, netsim_core::analyze::Value::None) || f.name == "_ws.malformed";
        let mut text = RichText::new(f.text.chars().take(300).collect::<String>()).size(13.0).color(if bad { CRITICAL } else { INK });
        if depth == 0 {
            text = text.strong();
        }
        if marked {
            text = text.background_color(MARK);
        }
        let mut pick = |r: &egui::Response| {
            if r.clicked() {
                self.mark = Some(f.at);
                self.buffer = f.at.0;
                self.term = equals(f);
            }
        };
        if f.children.is_empty() {
            let r = ui.add(egui::Label::new(text).wrap_mode(wrap).sense(Sense::click()));
            pick(&if f.name.is_empty() { r } else { r.on_hover_text(f.name) });
            return;
        }
        // the last protocols are what one wants to see
        let id = ui.make_persistent_id((f.name, i, depth));
        let open = depth == 0 && !matches!(f.name, "eth" | "ip" | "ipv6" | "radiotap" | "wlan");
        let state = egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, open);
        let (_, head, _) = state.show_header(ui, |ui| {
            let r = ui.add(egui::Label::new(text).wrap_mode(wrap).sense(Sense::click()));
            pick(&if f.name.is_empty() { r } else { r.on_hover_text(f.name) });
        }).body(|ui| {
            for (i, c) in f.children.iter().enumerate() {
                self.branch(ui, c, i, depth + 1);
            }
        });
        let _ = head;
    }

    fn dump(&mut self, ui: &mut egui::Ui, p: &Packet, d: &Dissection, per: usize) {
        self.buffer = self.buffer.min(p.notes.buffers.len());
        if !p.notes.buffers.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.buffer, 0, format!("フレーム ({})", p.data.len()));
                for (i, b) in p.notes.buffers.iter().enumerate() {
                    ui.selectable_value(&mut self.buffer, i + 1, format!("{} ({})", b.title, b.data.len()));
                }
            });
        }
        let data = if self.buffer == 0 { &p.data } else { &p.notes.buffers[self.buffer - 1].data };
        let (from, to) = self.mark.filter(|m| m.0 == self.buffer).map_or((0, 0), |m| (m.1, m.2));
        let font = FontId::monospace(12.0);
        let cell = ui.painter().layout_no_wrap("0".into(), font.clone(), INK).size().x;
        let high = 16.0;
        let at_hex = move |i: usize| cell * (6.0 + i as f32 * 3.0 + if i >= 8 { 1.0 } else { 0.0 });
        let at_text = cell * (6.0 + per as f32 * 3.0 + 2.0);
        let rows = data.len().div_ceil(per);
        let mut click = None;
        let mut draw = |ui: &mut egui::Ui, range: std::ops::Range<usize>| {
            for row in range {
                let (r, resp) = ui.allocate_exact_size(vec2(at_text + cell * (per as f32 + 1.0), high - ui.spacing().item_spacing.y), Sense::click());
                let paint = ui.painter();
                let y = r.top();
                paint.text(pos2(r.left(), y), Align2::LEFT_TOP, format!("{:04x}", row * per), font.clone(), MUTED);
                for (i, b) in data[row * per..data.len().min((row + 1) * per)].iter().enumerate() {
                    let n = row * per + i;
                    let (x, t) = (r.left() + at_hex(i), r.left() + at_text + cell * i as f32);
                    if (from..to).contains(&n) {
                        let gap = if n + 1 < to && i + 1 < per { cell * if i == 7 { 2.0 } else { 1.0 } } else { 0.0 };
                        paint.rect_filled(egui::Rect::from_min_size(pos2(x, y), vec2(cell * 2.0 + gap, high - 1.0)), 0.0, MARK);
                        paint.rect_filled(egui::Rect::from_min_size(pos2(t, y), vec2(cell, high - 1.0)), 0.0, MARK);
                    }
                    paint.text(pos2(x, y), Align2::LEFT_TOP, format!("{b:02x}"), font.clone(), INK);
                    paint.text(pos2(t, y), Align2::LEFT_TOP, printable(*b), font.clone(), INK);
                }
                if let Some(at) = resp.interact_pointer_pos().filter(|_| resp.clicked()) {
                    let x = at.x - r.left();
                    let i = if x >= at_text { ((x - at_text) / cell) as usize } else { (0..per).rev().find(|i| x >= at_hex(*i) - cell * 0.5).unwrap_or(0) };
                    click = Some(row * per + i.min(per - 1));
                }
            }
        };
        if per == 8 {
            // (already inside something that scrolls)
            draw(ui, 0..rows.min(200));
            if rows > 200 {
                ui.label(RichText::new("続きは「保存」で書き出せます").color(MUTED));
            }
        } else {
            egui::ScrollArea::both().id_salt(("capture-hex", self.buffer)).auto_shrink([false, false]).show_rows(ui, high - ui.spacing().item_spacing.y, rows, draw);
        }
        if let Some(n) = click {
            // the smallest field with this byte
            let mut all = vec![];
            d.layers.iter().for_each(|l| l.all(&mut all));
            if let Some(f) = all.iter().filter(|f| f.at.0 == self.buffer && (f.at.1..f.at.2).contains(&n)).min_by_key(|f| (f.at.2 - f.at.1, f.name.is_empty())) {
                self.mark = Some(f.at);
                self.term = equals(f);
            }
        }
    }

    // --- streams -----------------------------------------------------------

    /// Compute results again when there are new packets, but not all the time.
    fn refresh(&mut self, kind: Kind) {
        let key = (self.page, self.generation, self.matches.len() + self.stream.map_or(0, |s| s.1 as usize) * 1_000_003 + usize::from(self.plain), kind);
        let r = &self.results;
        // (while packets keep coming, not more often than this)
        let fresh = r.at.is_some_and(|t| t.elapsed() < Duration::from_millis(700));
        if r.at.is_some() && (r.key == key || fresh && self.page != Page::Stream && (r.key.0, r.key.1, r.key.3) == (key.0, key.1, key.3)) {
            return;
        }
        let mut r = Results { key, at: Some(Instant::now()), ..Default::default() };
        let shown = || self.shown();
        match self.page {
            Page::Talks => {
                r.talks = stats::conversations(shown(), kind);
                r.talks.sort_by_key(|t| std::cmp::Reverse(t.there.1 + t.back.1));
            }
            Page::Ends => r.ends = stats::endpoints(shown(), kind),
            Page::Protocols => r.share = stats::hierarchy(shown()),
            Page::Problems => r.remarks = stats::expert(shown()),
            Page::Answers => r.answers = stats::answers(shown()),
            Page::Files => r.files = stats::objects(&self.session),
            Page::Stream => {
                if let Some((tcp, n)) = self.stream {
                    r.said = stats::conversation(&self.session, tcp, n, self.plain && self.session.decrypting() && tcp);
                    if r.said.is_empty() {
                        r.said = stats::conversation(&self.session, tcp, n, false);
                    }
                }
            }
            _ => {}
        }
        self.results = r;
    }

    fn stream_page(&mut self, ui: &mut egui::Ui, app: &mut YyApp) {
        let Some((tcp, n)) = self.stream else { return };
        self.refresh(Kind::Tcp);
        let total = |first| self.results.said.iter().filter(|s| s.first == first).map(|s| s.data.len()).sum::<usize>();
        let (out, back) = (total(true), total(false));
        let ends = self.session.ready().iter().find(|p| p.notes.stream == Some(n) && p.sum.ports.is_some_and(|x| x.0 == tcp)).and_then(|p| Some((p.sum.ip?, p.sum.ports?)));
        let (a, b) = ends.map_or(("?".into(), "?".into()), |(ip, x)| (format!("{}:{}", ip.0, x.1), format!("{}:{}", ip.1, x.2)));
        let name = if tcp { "tcp" } else { "udp" };
        let mut save = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("▶ {a}")).color(CRITICAL).strong());
            ui.label(size(out));
            ui.label(RichText::new(format!("◀ {b}")).color(Color32::from_rgb(25, 80, 170)).strong());
            ui.label(size(back));
            ui.checkbox(&mut self.hex, "16 進");
            if tcp && self.session.decrypting() {
                ui.checkbox(&mut self.plain, "復号した内容");
            }
            if ui.button("このストリームだけ一覧に表示").clicked() {
                self.set_filter(format!("{name}.stream == {n}"));
                self.page = Page::Packets;
            }
            save = ui.button("データを保存…").clicked();
        });
        if save {
            let all: Vec<u8> = self.results.said.iter().flat_map(|s| s.data.iter().copied()).collect();
            app.status = match app.files.save(&format!("{name}-stream-{n}.bin"), ("bin", "bin"), &all, None, true) {
                Some(Ok((to, _))) => format!("{to} に書き出しました"),
                Some(Err(e)) => format!("書き出し失敗: {e}"),
                None => return,
            };
        }
        if self.results.said.is_empty() {
            ui.label("データは流れていません。");
            return;
        }
        let mut go = None;
        egui::ScrollArea::vertical().id_salt("capture-stream").auto_shrink([false, false]).show(ui, |ui| {
            let mut room = 200_000usize;
            for s in &self.results.said {
                let (color, back, sign) = if s.first { (CRITICAL, Color32::from_rgb(253, 240, 239), "▶") } else { (Color32::from_rgb(25, 80, 170), Color32::from_rgb(238, 244, 253), "◀") };
                let data = &s.data[..s.data.len().min(room).min(50_000)];
                room -= data.len();
                egui::Frame::new().fill(back).inner_margin(6.0).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if ui.link(RichText::new(format!("{sign} #{} から {} バイト", s.no, s.data.len())).small().color(color)).clicked() {
                        go = Some(s.no);
                    }
                    let text = if self.hex {
                        data.chunks(16).map(|c| {
                            let h: Vec<String> = c.iter().map(|b| format!("{b:02x}")).collect();
                            format!("{:<47}  {}\n", h.join(" "), c.iter().map(|b| printable(*b)).collect::<String>())
                        }).collect()
                    } else {
                        // text stays text, whatever is between
                        String::from_utf8_lossy(data).chars().map(|c| if c == '\u{fffd}' || c.is_control() && !matches!(c, '\n' | '\t' | '\r') { '.' } else { c }).filter(|c| *c != '\r').collect::<String>()
                    };
                    ui.add(egui::Label::new(RichText::new(text).monospace().size(12.0).color(INK)).wrap());
                    if data.len() < s.data.len() {
                        ui.label(RichText::new("(長いので途中まで。続きは「データを保存」で)").color(MUTED));
                    }
                });
                if room == 0 {
                    break;
                }
            }
        });
        if let Some(n) = go {
            self.page = Page::Packets;
            self.choose(Some(n));
        }
    }

    // --- tables --------------------------------------------------------------

    fn tables(&mut self, ui: &mut egui::Ui, app: &mut YyApp) {
        let mut filter = None;
        let mut go = None;
        let mut stream = None;
        let mut keep = None;
        if matches!(self.page, Page::Talks | Page::Ends) {
            ui.horizontal_wrapped(|ui| {
                for (k, label) in [(Kind::Ethernet, "Ethernet"), (Kind::Ip, "IP"), (Kind::Tcp, "TCP"), (Kind::Udp, "UDP")] {
                    ui.selectable_value(&mut self.kind, k, label);
                }
                ui.label(RichText::new("フィルタに合うパケットだけを数えます").color(MUTED));
            });
        }
        let kind = self.kind;
        self.refresh(kind);
        let r = &self.results;
        egui::ScrollArea::both().id_salt(("capture-table", self.page)).auto_shrink([false, false]).show(ui, |ui| match self.page {
            Page::Talks => {
                egui::Grid::new("talks").striped(true).spacing([14.0, 5.0]).show(ui, |ui| {
                    for h in ["", "A", "B", "A → B", "B → A", "開始 (秒)", "続いた時間", "速度"] {
                        ui.label(RichText::new(h).color(MUTED));
                    }
                    ui.end_row();
                    for t in r.talks.iter().take(500) {
                        ui.horizontal(|ui| {
                            if ui.button("絞り込む").clicked() {
                                filter = Some(t.filter.clone());
                            }
                            if let Some(n) = t.stream {
                                if ui.button("読む").on_hover_text("やり取りしたデータを表示").clicked() {
                                    stream = Some((kind == Kind::Tcp, n));
                                }
                            }
                        });
                        ui.label(&t.a);
                        ui.label(&t.b);
                        ui.label(format!("{} 個 / {}", t.there.0, size(t.there.1)));
                        ui.label(format!("{} 個 / {}", t.back.0, size(t.back.1)));
                        ui.label(fmt_time(t.start));
                        let long = (t.end - t.start) as f64 / 1e6;
                        ui.label(format!("{long:.3} 秒"));
                        ui.label(if long > 0.0 { format!("{:.1} kbit/s", (t.there.1 + t.back.1) as f64 * 8.0 / long / 1e3) } else { "-".into() });
                        ui.end_row();
                    }
                });
                more(ui, r.talks.len(), 500);
            }
            Page::Ends => {
                egui::Grid::new("ends").striped(true).spacing([18.0, 5.0]).show(ui, |ui| {
                    for h in ["", "アドレス", "送信", "受信", "合計"] {
                        ui.label(RichText::new(h).color(MUTED));
                    }
                    ui.end_row();
                    for e in r.ends.iter().take(500) {
                        if ui.button("絞り込む").clicked() {
                            filter = Some(e.filter.clone());
                        }
                        ui.label(&e.name);
                        ui.label(format!("{} 個 / {}", e.sent.0, size(e.sent.1)));
                        ui.label(format!("{} 個 / {}", e.received.0, size(e.received.1)));
                        ui.label(size(e.sent.1 + e.received.1));
                        ui.end_row();
                    }
                });
                more(ui, r.ends.len(), 500);
            }
            Page::Protocols => {
                ui.label(RichText::new("どのプロトコルがどのプロトコルに運ばれているか。名前を押すと絞り込みます。").color(MUTED));
                egui::Grid::new("protocols").striped(true).spacing([18.0, 5.0]).show(ui, |ui| {
                    for h in ["プロトコル", "パケット", "割合", "", "バイト"] {
                        ui.label(RichText::new(h).color(MUTED));
                    }
                    ui.end_row();
                    fn rows(ui: &mut egui::Ui, s: &Share, all: usize, depth: usize, pick: &mut Option<String>) {
                        for x in &s.inside {
                            ui.horizontal(|ui| {
                                ui.add_space(depth as f32 * 18.0);
                                if ui.link(x.name).clicked() {
                                    *pick = Some(x.name.into());
                                }
                            });
                            ui.label(x.packets.to_string());
                            let part = x.packets as f32 / all.max(1) as f32;
                            ui.label(format!("{:.1} %", part * 100.0));
                            let (r, _) = ui.allocate_exact_size(vec2(160.0, 12.0), Sense::hover());
                            ui.painter().rect_filled(egui::Rect::from_min_size(r.min, vec2((r.width() * part).max(1.0), r.height())), 2.0, BLUE);
                            ui.label(size(x.bytes));
                            ui.end_row();
                            rows(ui, x, all, depth + 1, pick);
                        }
                    }
                    rows(ui, &r.share, r.share.packets, 0, &mut filter);
                });
            }
            Page::Problems => {
                let bad = r.remarks.iter().filter(|x| x.level > Level::Chat).count();
                ui.label(if bad == 0 { RichText::new("✔ 注意が必要なことは見つかりませんでした。").color(Color32::from_rgb(20, 110, 50)) } else { RichText::new(format!("気になることが {bad} 種類あります。番号を押すとそのパケットへ移ります。")) });
                ui.add_space(4.0);
                for x in &r.remarks {
                    let (sign, color) = mark_of(x.level);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{sign} {}", x.level.name())).color(color).strong());
                        ui.label(RichText::new(x.group).color(MUTED));
                        ui.label(RichText::new(&x.text).color(INK));
                        ui.label(RichText::new(format!("{} 件", x.packets.len())).color(MUTED));
                    });
                    ui.horizontal(|ui| {
                        ui.add_space(22.0);
                        for n in x.packets.iter().take(10) {
                            if ui.link(format!("#{n}")).clicked() {
                                go = Some(*n);
                            }
                        }
                        if x.packets.len() > 10 {
                            ui.label("…");
                        }
                        if let Some(help) = advice(&x.text) {
                            ui.label(RichText::new(help).color(MUTED).small());
                        }
                    });
                }
            }
            Page::Answers => {
                if r.answers.is_empty() {
                    ui.label("要求と応答の組がありません (HTTP・DNS・ping を数えます)。");
                    return;
                }
                egui::Grid::new("answers").striped(true).spacing([18.0, 5.0]).show(ui, |ui| {
                    for h in ["プロトコル", "答えた相手", "回数", "平均", "最短", "最長", ""] {
                        ui.label(RichText::new(h).color(MUTED));
                    }
                    ui.end_row();
                    let ms = |t: u64| format!("{:.3} ms", t as f64 / 1e3);
                    for a in &r.answers {
                        ui.label(a.name);
                        ui.label(&a.server);
                        ui.label(a.count.to_string());
                        ui.label(ms(a.sum / a.count as u64));
                        ui.label(ms(a.least));
                        ui.label(ms(a.most));
                        if ui.link(format!("最長は #{}", a.worst)).clicked() {
                            go = Some(a.worst);
                        }
                        ui.end_row();
                    }
                });
            }
            Page::Files => {
                if r.files.is_empty() {
                    ui.label("HTTP で運ばれたファイルはありません。HTTPS の中身は「TLS を復号して見る」を付けると出てきます。");
                    return;
                }
                egui::Grid::new("files").striped(true).spacing([18.0, 5.0]).show(ui, |ui| {
                    for h in ["", "パケット", "サーバ", "名前", "種類", "大きさ"] {
                        ui.label(RichText::new(h).color(MUTED));
                    }
                    ui.end_row();
                    for (i, f) in r.files.iter().enumerate() {
                        if ui.button("保存…").clicked() {
                            keep = Some(i);
                        }
                        if ui.link(format!("#{}", f.no)).clicked() {
                            go = Some(f.no);
                        }
                        ui.label(&f.host);
                        ui.label(&f.name).on_hover_text(String::from_utf8_lossy(&f.data[..f.data.len().min(600)]));
                        ui.label(&f.kind);
                        ui.label(size(f.data.len()));
                        ui.end_row();
                    }
                });
            }
            _ => {}
        });
        if let Some(f) = keep.and_then(|i| self.results.files.get(i)) {
            let end = f.name.rsplit_once('.').map_or("bin", |x| x.1).to_string();
            app.status = match app.files.save(&f.name, (&end, &end), &f.data, None, true) {
                Some(Ok((to, _))) => format!("{to} に書き出しました"),
                Some(Err(e)) => format!("書き出し失敗: {e}"),
                None => return,
            };
        }
        if let Some(f) = filter {
            self.set_filter(f);
            self.page = Page::Packets;
        }
        if let Some(n) = go {
            self.page = Page::Packets;
            self.choose(Some(n));
        }
        if let Some(s) = stream {
            self.stream = Some(s);
            self.page = Page::Stream;
        }
    }

    // --- pictures ------------------------------------------------------------

    /// Packets or bytes over time: everything, and what passes the filter.
    fn graph(&mut self, ui: &mut egui::Ui) {
        let filtered = !self.filter.is_all();
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.bytes, false, "パケット数");
            ui.selectable_value(&mut self.bytes, true, "ビット毎秒");
            ui.separator();
            // the legend
            let mut key = |color, text: &str| {
                let (r, _) = ui.allocate_exact_size(vec2(18.0, 12.0), Sense::hover());
                ui.painter().line_segment([r.left_center(), r.right_center()], Stroke::new(2.0, color));
                ui.label(RichText::new(text).color(MUTED));
            };
            key(BLUE, "すべて");
            if filtered {
                key(ORANGE, "フィルタに合うもの");
            }
            ui.label(RichText::new("▼").color(CRITICAL));
            ui.label(RichText::new("再送などの問題").color(MUTED));
        });
        let all = self.session.ready();
        let (Some(a), Some(b)) = (all.first(), all.last()) else { return };
        let (start, span) = (a.time, b.time.saturating_sub(a.time).max(1000));
        let (rect, resp) = ui.allocate_exact_size(ui.available_size().max(vec2(200.0, 140.0)) - vec2(0.0, 6.0), Sense::click());
        let plot = egui::Rect::from_min_max(rect.min + vec2(64.0, 20.0), rect.max - vec2(14.0, 26.0));
        // a round interval with about 3 pixels or more
        let least = span as f64 / f64::from(plot.width() / 4.0);
        let step = [1, 2, 5].iter().flat_map(|m| (2..9).map(move |e| m * 10u64.pow(e))).filter(|s| *s as f64 >= least).min().unwrap_or(1_000_000_000);
        let n = (span / step) as usize + 1;
        let mut lines = [vec![0f64; n], vec![0f64; n]];
        let mut bad = vec![0usize; n];
        let worth = |p: &Packet| if self.bytes { p.data.len() as f64 * 8e6 / step as f64 } else { 1.0 };
        let slot = |p: &Packet| ((p.time.saturating_sub(start) / step) as usize).min(n - 1);
        for p in all {
            lines[0][slot(p)] += worth(p);
            bad[slot(p)] += usize::from(p.notes.tcp.iter().any(|t| t.0 > Level::Chat));
        }
        for p in self.shown() {
            lines[1][slot(p)] += worth(p);
        }
        let top = lines[0].iter().copied().fold(0.0, f64::max).max(1.0);
        let unit = 10f64.powf(top.log10().floor());
        let tick = [0.2, 0.5, 1.0, 2.0].into_iter().map(|m| m * unit).find(|t| top / t <= 6.0).unwrap_or(unit);
        let tick = if self.bytes { tick } else { tick.max(1.0) };
        let most = (top / tick).ceil() * tick;
        let paint = ui.painter_at(rect);
        let y = |v: f64| plot.bottom() - (v / most) as f32 * plot.height();
        let x = |i: usize| plot.left() + (i as f32 + 0.5) / n as f32 * plot.width();
        let font = FontId::proportional(11.5);
        let label = |v: f64| match v {
            v if v >= 1e6 => format!("{} M", v / 1e6),
            v if v >= 1e3 => format!("{} k", v / 1e3),
            v => format!("{}", (v * 10.0).round() / 10.0),
        };
        let mut v = 0.0;
        while v <= most * 1.001 {
            paint.line_segment([pos2(plot.left(), y(v)), pos2(plot.right(), y(v))], Stroke::new(1.0, GRID));
            paint.text(pos2(plot.left() - 6.0, y(v)), Align2::RIGHT_CENTER, label(v), font.clone(), MUTED);
            v += tick;
        }
        let width = if step >= 1_000_000 { format!("{} 秒", step / 1_000_000) } else { format!("{} ミリ秒", step as f64 / 1e3) };
        paint.text(rect.left_top() + vec2(4.0, 0.0), Align2::LEFT_TOP, if self.bytes { format!("ビット毎秒 ({width}ごとの平均)") } else { format!("{width}ごとのパケット数") }, font.clone(), MUTED);
        let long = span as f64 / 1e6;
        let unit = 10f64.powf((long / 6.0).log10().floor());
        let every = [1.0, 2.0, 5.0, 10.0].into_iter().map(|m| m * unit).find(|t| long / t <= f64::from(plot.width() / 80.0).min(8.0)).unwrap_or(long);
        let digits = (-every.log10().floor()).max(0.0) as usize;
        for k in 0..=(long / every) as usize {
            let at = k as f64 * every;
            let align = if k == 0 { Align2::LEFT_TOP } else { Align2::CENTER_TOP };
            paint.text(pos2(plot.left() + plot.width() * (at / long) as f32, plot.bottom() + 6.0), align, format!("{at:.digits$} 秒"), font.clone(), MUTED);
        }
        for (k, color) in [(0, BLUE), (1, ORANGE)] {
            if k == 0 || filtered {
                let pts: Vec<_> = lines[k].iter().enumerate().map(|(i, v)| pos2(x(i), y(*v))).collect();
                if pts.len() == 1 {
                    paint.circle_filled(pts[0], 4.0, color);
                }
                paint.add(egui::Shape::line(pts, Stroke::new(2.0, color)));
            }
        }
        for (i, k) in bad.iter().enumerate().filter(|b| *b.1 > 0) {
            let _ = k;
            paint.text(pos2(x(i), plot.top() - 1.0), Align2::CENTER_BOTTOM, "▼", FontId::proportional(10.0), CRITICAL);
        }
        let Some(at) = resp.hover_pos().filter(|p| plot.expand(6.0).contains(*p)) else { return };
        let i = (((at.x - plot.left()) / plot.width() * n as f32).max(0.0) as usize).min(n - 1);
        paint.line_segment([pos2(x(i), plot.top()), pos2(x(i), plot.bottom())], Stroke::new(1.0, MUTED));
        for (k, color) in [(0, BLUE), (1, ORANGE)] {
            if k == 0 || filtered {
                paint.circle(pos2(x(i), y(lines[k][i])), 4.5, color, Stroke::new(2.0, Color32::WHITE));
            }
        }
        let from = i as u64 * step;
        let first = self.shown().find(|p| p.time.saturating_sub(start) >= from).map(|p| p.no);
        let values = [lines[0][i], lines[1][i]];
        let clicked = resp.clicked();
        resp.on_hover_ui_at_pointer(|ui| {
            ui.label(RichText::new(format!("{:.3} 秒から", from as f64 / 1e6)).strong());
            ui.label(format!("すべて: {}", label(values[0])));
            if filtered {
                ui.label(format!("フィルタ: {}", label(values[1])));
            }
            if bad[i] > 0 {
                ui.label(format!("問題: {} 件", bad[i]));
            }
            ui.label(RichText::new("押すとこの時刻のパケットへ").color(MUTED).small());
        });
        if let Some(n) = first.filter(|_| clicked) {
            self.page = Page::Packets;
            self.choose(Some(n));
        }
    }

    /// Who told whom what, from top to bottom.
    fn sequence(&mut self, ui: &mut egui::Ui) {
        const MOST: usize = 1000;
        let end = |p: &Packet| (p.sum.src.clone(), p.sum.dst.clone());
        let mut hosts: Vec<String> = vec![];
        let mut rows = vec![];
        for p in self.shown().take(MOST) {
            let (a, b) = end(p);
            for h in [&a, &b] {
                if !hosts.contains(h) && hosts.len() < 12 {
                    hosts.push(h.clone());
                }
            }
            let at = |h: &String| hosts.iter().position(|x| x == h);
            if let (Some(x), Some(y)) = (at(&a), at(&b)) {
                rows.push((p.no, x, y));
            }
        }
        if rows.is_empty() {
            ui.label("表示するパケットがありません。");
            return;
        }
        ui.label(RichText::new("上から時刻の順です。矢印を押すとそのパケットへ移ります。相手が多いときはフィルタで、同じパケットが何度も出るときは「場所」を 1 つのポートにして絞り込んでください。").color(MUTED));
        let (time, gap) = (84.0, ((ui.available_width() - 130.0) / (hosts.len().max(2) - 1) as f32).clamp(190.0, 420.0));
        let width = time + 50.0 + gap * (hosts.len() - 1) as f32 + 120.0;
        let x = |left: f32, i: usize| left + time + 50.0 + gap * i as f32;
        let start = self.session.packets[0].time;
        let mut go = None;
        egui::ScrollArea::horizontal().id_salt("capture-seq-h").auto_shrink([false, false]).show(ui, |ui| {
            ui.set_width(width.max(ui.available_width()));
            let (head, _) = ui.allocate_exact_size(vec2(width, 22.0), Sense::hover());
            for (i, h) in hosts.iter().enumerate() {
                ui.painter().text(pos2(x(head.left(), i), head.center().y), Align2::CENTER_CENTER, h, FontId::proportional(12.5), INK);
            }
            let high = 30.0;
            egui::ScrollArea::vertical().id_salt("capture-seq-v").auto_shrink([false, false]).show_rows(ui, high, rows.len(), |ui, range| {
                for (no, a, b) in &rows[range] {
                    let Some(p) = self.session.get(*no) else { continue };
                    let (r, resp) = ui.allocate_exact_size(vec2(width, high), Sense::click());
                    let paint = ui.painter();
                    if resp.hovered() {
                        paint.rect_filled(r, 0.0, Color32::from_rgb(242, 246, 252));
                    }
                    paint.text(pos2(r.left() + 2.0, r.bottom() - 7.0), Align2::LEFT_CENTER, format!("{:.6}", p.time.saturating_sub(start) as f64 / 1e6), FontId::monospace(11.0), MUTED);
                    for i in 0..hosts.len() {
                        paint.line_segment([pos2(x(r.left(), i), r.top() - 4.0), pos2(x(r.left(), i), r.bottom())], Stroke::new(1.0, Color32::from_gray(205)));
                    }
                    let bad = p.notes.tcp.iter().any(|t| t.0 > Level::Chat);
                    let color = if bad { CRITICAL } else { BLUE };
                    let (from, to) = (x(r.left(), *a), x(r.left(), *b));
                    let y = r.bottom() - 7.0;
                    if a == b {
                        paint.circle_filled(pos2(from, y), 4.0, color);
                    } else {
                        let back = if to > from { -7.0 } else { 7.0 };
                        paint.line_segment([pos2(from, y), pos2(to, y)], Stroke::new(1.5, color));
                        paint.add(egui::Shape::convex_polygon(vec![pos2(to, y), pos2(to + back, y - 3.5), pos2(to + back, y + 3.5)], color, Stroke::NONE));
                    }
                    let left = from.min(to) + 8.0;
                    let text = format!("{}{}{}", if bad { "△ " } else { "" }, named(p), p.sum.info);
                    let room = if a == b { gap - 20.0 } else { (to - from).abs() - 16.0 };
                    let g = cut(ui, &text, FontId::proportional(11.5), INK, room);
                    let back = egui::Rect::from_min_size(pos2(left, y - 18.0), g.size());
                    paint.rect_filled(back, 0.0, ui.visuals().window_fill());
                    paint.galley(back.min, g, INK);
                    if resp.on_hover_text(&p.sum.info).clicked() {
                        go = Some(*no);
                    }
                }
            });
        });
        if let Some(n) = go {
            self.page = Page::Packets;
            self.choose(Some(n));
        }
    }
}

fn more(ui: &mut egui::Ui, n: usize, most: usize) {
    if n > most {
        ui.label(RichText::new(format!("ほか {} 件。フィルタで絞り込んでください。", n - most)).color(MUTED));
    }
}

/// Filters for a packet in the list.
fn quick(p: &Packet) -> Vec<(&'static str, String)> {
    let mut v = vec![];
    if let Some((a, b)) = p.sum.ip {
        let f = if a.is_ipv4() { "ip" } else { "ipv6" };
        v.push(("この 2 台の通信だけ表示", format!("{f}.addr == {a} and {f}.addr == {b}")));
        v.push(("送信元のアドレスで絞り込む", format!("{f}.addr == {a}")));
    } else if let Some((a, _)) = p.sum.eth {
        v.push(("この機器のフレームだけ表示", format!("eth.addr == {a}")));
    }
    if let (Some(n), Some(x)) = (p.notes.stream, p.sum.ports) {
        v.push(("このストリームだけ表示", format!("{}.stream == {n}", if x.0 { "tcp" } else { "udp" })));
    }
    if let Some(l) = p.sum.layers.last().filter(|l| **l != "data") {
        v.push(("同じプロトコルだけ表示", l.to_string()));
    }
    v
}

/// What to look at when this is found.
fn advice(text: &str) -> Option<&'static str> {
    [
        ("再送です", "途中でパケットが失われたか、応答が遅れています。ケーブルの損失率・混雑・経路を確認"),
        ("不要な再送", "ACK が失われたか、待ち時間が短すぎます"),
        ("同じ ACK", "受信側に抜けがあります。直前のパケットが失われていないか確認"),
        ("見当たりません", "この場所より手前で失われたか、別の経路を通っています"),
        ("ゼロウィンドウ", "受信側のアプリの処理が追いついていません"),
        ("中断 (RST)", "ポートが閉じているか、途中の機器が接続を切っています"),
        ("unreachable", "宛先のサービス・経路・ファイアウォールを確認"),
        ("No such name", "DNS に名前が登録されていません"),
        ("TTL", "経路のループか、traceroute です"),
        ("パスワードが暗号化されずに", "LDAPS か StartTLS を使ってください"),
    ].into_iter().find(|a| text.contains(a.0)).map(|a| a.1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsim_core::MS;

    fn frame(ctx: &egui::Context, app: &mut YyApp, window: &mut CaptureWindow, size: [f32; 2], phone: bool) {
        let area = egui::Rect::from_min_size(egui::Pos2::ZERO, size.into());
        ctx.data_mut(|d| match phone {
            true => { d.insert_temp(util::phone_area_id(), area); }
            false => { d.remove::<egui::Rect>(util::phone_area_id()); }
        });
        let input = egui::RawInput { screen_rect: Some(area), ..Default::default() };
        let mut out = ctx.run_ui(input, |ui| window.show(ui, app));
        out.textures_delta.clear();
    }

    #[test]
    fn every_page_works_for_every_packet() {
        let shared = crate::new_shared("web");
        let ctx = egui::Context::default();
        let mut app = YyApp::with_context(&ctx, shared.clone());
        {
            let net = &mut lock(&shared).net;
            let t = net.device_by_name("TerminalServer").unwrap();
            net.links.values_mut().for_each(|l| l.loss_percent = 5.0);
            for c in ["curl http://http.web.test/", "curl https://https.web.test/", "ping -c 2 192.0.2.43", "ping -c 1 -s 3000 192.0.2.43"] {
                net.terminal_command(t, c);
                let end = net.rt.now + 6000 * MS;
                net.advance_to(end);
            }
        }
        for phone in [false, true] {
            let size = if phone { [412.0, 800.0] } else { [1300.0, 850.0] };
            let mut w = CaptureWindow::default();
            w.open();
            frame(&ctx, &mut app, &mut w, size, phone);
            w.listen(&lock(&shared).net, Point::All);
            w.session.set_decrypt(true);
            for _ in 0..100 {
                frame(&ctx, &mut app, &mut w, size, phone);
            }
            let n = w.session.ready().len();
            assert!(n > 60 && w.seen == n && w.known == w.session.generation, "{n}");
            let least = w.matches.len();
            w.set_filter("http.response".into());
            frame(&ctx, &mut app, &mut w, size, phone);
            assert_eq!(w.matches.len(), if phone { 4 } else { 4 }, "on both cables of each way");
            w.set_filter("http.respons".into());
            frame(&ctx, &mut app, &mut w, size, phone);
            assert!(w.error.is_some() && w.matches.len() == 4);
            w.set_filter(String::new());
            frame(&ctx, &mut app, &mut w, size, phone);
            assert_eq!(w.matches.len(), least);
            for (p, _) in PAGES {
                w.page = p;
                for k in [Kind::Ethernet, Kind::Ip, Kind::Tcp, Kind::Udp] {
                    w.kind = k;
                    frame(&ctx, &mut app, &mut w, size, phone);
                }
            }
            for stream in 0..4 {
                for hex in [false, true] {
                    (w.page, w.stream, w.hex) = (Page::Stream, Some((true, stream)), hex);
                    frame(&ctx, &mut app, &mut w, size, phone);
                }
                assert!(!w.results.said.is_empty());
            }
            w.page = Page::Packets;
            for no in 1..=n {
                w.choose(Some(no));
                frame(&ctx, &mut app, &mut w, size, phone);
            }
            assert!(EXAMPLES.iter().all(|e| Filter::parse(e.1).is_ok()));
        }
        // from the packet list
        let id = lock(&shared).net.rt.trace.iter().filter(|t| t.link != 0).nth(20).unwrap().id;
        let mut w = CaptureWindow::default();
        w.study(&lock(&shared).net, id);
        assert_eq!(w.session.get(w.chosen.unwrap()).unwrap().id, id);
    }
}
