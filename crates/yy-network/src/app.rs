use crate::util::{self, Edits};
use crate::{lock, SharedRef};
use eframe::egui::{self, Color32, RichText};
use netsim_core::device::{DeviceId, DeviceType};
use netsim_core::network::{Layer, LinkId};
use netsim_core::{fmt_time, presets, Network};
use std::collections::HashSet;
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tool {
    Select,
    Connect,
    Delete,
    Place(DeviceType),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Selection {
    None,
    Device(DeviceId),
    Link(LinkId),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BottomTab {
    Packets,
    Log,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InspectorTab {
    Config,
    State,
    Actions,
}

pub struct YyApp {
    pub shared: SharedRef,
    pub tool: Tool,
    pub connect_from: Option<DeviceId>,
    pub selected: Selection,
    pub selected_trace: Option<u64>,
    pub pan: egui::Vec2,
    pub zoom: f32,
    pub canvas_drag: Option<crate::canvas::CanvasDrag>,
    pub edits: Edits,
    pub bottom_tab: BottomTab,
    pub inspector_tab: InspectorTab,
    pub ping_target: String,
    pub ping_count: u16,
    pub lookup_type: &'static str,
    pub http_target: String,
    pub http_port: String,
    pub http_tls: bool,
    pub terminal: crate::terminal::TerminalWindow,
    lab: crate::lab::LabWindow,
    route: crate::route_view::RouteWindow,
    pub trace_filter: String,
    pub trace_rows: crate::trace_view::PacketRows,
    pub hide_keepalive: bool,
    pub trace_only_selected: bool,
    pub follow_trace: bool,
    pub log_layers: HashSet<Layer>,
    pub log_only_selected: bool,
    pub status: String,
    pub file: Option<PathBuf>,
    pub bridge_sig: String,
    pub new_subif_vlan: String,
    pub show_labels: bool,
    /// VLAN whose spanning-tree instance the canvas shows (PVST+).
    pub stp_vlan: u16,
}

impl YyApp {
    pub fn new(cc: &eframe::CreationContext<'_>, shared: SharedRef) -> Self {
        Self::with_context(&cc.egui_ctx, shared)
    }

    pub(crate) fn with_context(ctx: &egui::Context, shared: SharedRef) -> Self {
        util::install_fonts(ctx);
        ctx.set_theme(egui::Theme::Light);
        ctx.all_styles_mut(|s| {
            s.spacing.item_spacing = egui::vec2(6.0, 4.0);
        });
        YyApp {
            shared,
            tool: Tool::Select,
            connect_from: None,
            selected: Selection::None,
            selected_trace: None,
            pan: egui::vec2(0.0, 0.0),
            zoom: 1.0,
            canvas_drag: None,
            edits: Edits::default(),
            bottom_tab: BottomTab::Packets,
            inspector_tab: InspectorTab::Config,
            ping_target: "203.0.113.254".into(),
            ping_count: 4,
            lookup_type: "A",
            http_target: "192.168.1.10".into(),
            http_port: "80".into(),
            http_tls: false,
            terminal: Default::default(),
            lab: Default::default(),
            route: Default::default(),
            trace_filter: String::new(),
            trace_rows: Default::default(),
            hide_keepalive: true,
            trace_only_selected: false,
            follow_trace: true,
            log_layers: Layer::ALL.iter().copied().collect(),
            log_only_selected: false,
            status: match std::env::var("YYNET_PRESET").ok().and_then(|k| presets::PRESETS.iter().find(|p| p.0 == k)) {
                Some((_, label)) if *label != presets::PRESETS[0].1 => format!("サンプル「{label}」を読み込みました"),
                _ => "サンプル「NAT + 外部公開」を読み込みました。上部の「外部接続」をONにすると実PCから接続できます。".into(),
            },
            file: None,
            bridge_sig: String::new(),
            new_subif_vlan: "10".into(),
            show_labels: true,
            stp_vlan: 1,
        }
    }

    pub(crate) fn replace_network(&mut self, mut net: Network) {
        let mut s = lock(&self.shared);
        // keep the bridge runtime (listeners) – they will be re-synced
        std::mem::swap(&mut s.net, &mut net);
        let mut old_bridge = std::mem::take(&mut net.rt.bridge);
        old_bridge.stop_all();
        s.net.rt.bridge = old_bridge;
        s.net.start_dhcp_clients();
        drop(s);
        self.selected = Selection::None;
        self.selected_trace = None;
        self.connect_from = None;
        self.canvas_drag = None;
        self.edits.clear();
        self.terminal = Default::default();
        self.route = Default::default();
        self.lab.leave_exercise();
        self.trace_rows = Default::default();
        self.bridge_sig.clear();
    }

    fn sync_bridge(&mut self) {
        let mut s = lock(&self.shared);
        let on = s.bridge_on;
        let sig = if on { format!("{:?}", s.net.bridge_mappings()) } else { "off".into() };
        if sig != self.bridge_sig {
            s.net.sync_bridge(on);
            self.bridge_sig = sig;
        }
    }

    // ------------------------------------------------------------------

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let compact = ui.available_width() < 1150.0;
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("ファイル", |ui| {
                if ui.button("新規 (空のネットワーク)").clicked() {
                    self.replace_network(Network::new());
                    self.file = None;
                    self.status = "新しいネットワークを作成しました".into();
                    ui.close();
                }
                if ui.button("開く…").clicked() {
                    ui.close();
                    if let Some(p) = rfd::FileDialog::new().add_filter("yy-network", &["json"]).pick_file() {
                        match std::fs::read_to_string(&p).map_err(|e| e.to_string()).and_then(|s| Network::from_json(&s)) {
                            Ok(n) => {
                                self.replace_network(n);
                                self.status = format!("{} を開きました", p.display());
                                self.file = Some(p);
                            }
                            Err(e) => self.status = format!("読み込み失敗: {e}"),
                        }
                    }
                }
                if ui.button("保存").clicked() {
                    ui.close();
                    self.save(false);
                }
                if ui.button("名前を付けて保存…").clicked() {
                    ui.close();
                    self.save(true);
                }
                ui.separator();
                if ui.button("パケットを pcap で書き出し (Wireshark)…").clicked() {
                    ui.close();
                    if let Some(p) = rfd::FileDialog::new().add_filter("pcap", &["pcap"]).set_file_name("capture.pcap").save_file() {
                        let s = lock(&self.shared);
                        let link = match self.selected {
                            Selection::Link(l) => Some(l),
                            _ => None,
                        };
                        let res = std::fs::File::create(&p).and_then(|f| {
                            let mut w = std::io::BufWriter::new(f);
                            netsim_core::pcap::write_pcap(&mut w, s.net.rt.trace.iter(), link)
                        });
                        drop(s);
                        self.status = match res {
                            Ok(n) => format!("{n} フレームを {} に書き出しました", p.display()),
                            Err(e) => format!("書き出し失敗: {e}"),
                        };
                    }
                }
            });
            ui.menu_button("サンプル", |ui| {
                for (key, label) in presets::PRESETS {
                    if ui.button(*label).clicked() {
                        self.replace_network(presets::build(key));
                        self.file = None;
                        self.status = format!("サンプル「{label}」を読み込みました");
                        ui.close();
                    }
                }
            });
            ui.menu_button("表示", |ui| {
                ui.checkbox(&mut self.show_labels, "IPアドレス/ポート名を表示");
                ui.horizontal(|ui| {
                    ui.label("STP表示VLAN (PVST+)");
                    ui.add(egui::DragValue::new(&mut self.stp_vlan).range(1..=4094));
                });
                if ui.button("表示位置をリセット").clicked() {
                    self.pan = egui::Vec2::ZERO;
                    self.zoom = 1.0;
                    ui.close();
                }
            });
            ui.menu_button("演習・診断", |ui| {
                for (page, label) in crate::lab::Page::ALL {
                    if ui.button(label).clicked() {
                        self.lab.open(page);
                        ui.close();
                    }
                }
            });
            if !compact {
                ui.separator();
                self.sim_controls(ui);
            }
        });
        if compact {
            ui.horizontal_wrapped(|ui| self.sim_controls(ui));
        }
    }

    fn save(&mut self, ask: bool) {
        let path = if ask || self.file.is_none() {
            rfd::FileDialog::new().add_filter("yy-network", &["json"]).set_file_name("network.json").save_file()
        } else {
            self.file.clone()
        };
        if let Some(p) = path {
            let json = lock(&self.shared).net.to_json();
            match std::fs::write(&p, json) {
                Ok(_) => {
                    self.status = format!("{} に保存しました", p.display());
                    self.file = Some(p);
                }
                Err(e) => self.status = format!("保存失敗: {e}"),
            }
        }
    }

    fn sim_controls(&mut self, ui: &mut egui::Ui) {
        let mut s = lock(&self.shared);
        let label = if s.running { "⏸ 一時停止" } else { "▶ 実行" };
        if ui.button(label).on_hover_text("Space").clicked() {
            s.running = !s.running;
        }
        if ui
            .add_enabled(!s.running, egui::Button::new("⏭ 1ステップ"))
            .on_hover_text("次のフレーム到着を1つだけ処理します (一時停止中)")
            .clicked()
            && !s.net.step_event() {
                self.status = "処理待ちのフレームはありません".into();
            }
        ui.label("速度");
        let mut lg = s.speed.log10();
        let r = ui.add(egui::Slider::new(&mut lg, -4.0..=0.0).show_value(false));
        if r.changed() {
            s.speed = 10f64.powf(lg);
        }
        let inv = 1.0 / s.speed;
        ui.label(if inv >= 1.5 { format!("1/{:.0} 倍", inv) } else { format!("{:.2} 倍", s.speed) })
            .on_hover_text("パケットが流れている間のシミュレーション速度。リンク遅延1msが何秒で見えるかを決めます。");
        ui.checkbox(&mut s.skip_idle, "待ち時間は実時間")
            .on_hover_text("パケットが流れていない間はシミュレーション時刻を実時間(1倍)で進めます。pingの送信間隔やタイマーを待たずに済みます。");
        ui.separator();
        ui.label(RichText::new(format!("t = {} s", fmt_time(s.net.rt.now))).monospace());
        ui.label(format!("送信 {} / 破棄 {}", s.net.rt.frames_sent, s.net.rt.frames_dropped));
        if ui.button("リセット").on_hover_text("MAC/ARP/NATテーブル・TCP接続・トレースを消去し、時刻を0に戻します").clicked() {
            s.net.reset_runtime();
            s.net.start_dhcp_clients();
            self.selected_trace = None;
            self.trace_rows = Default::default();
            self.terminal.invalidate_output();
            self.route = Default::default();
            self.bridge_sig.clear();
        }
        ui.separator();
        let on = s.bridge_on;
        let txt = if on {
            RichText::new("🌐 外部接続: ON").color(Color32::from_rgb(20, 140, 60)).strong()
        } else {
            RichText::new("🌐 外部接続: OFF")
        };
        let maps = s.net.bridge_mappings();
        let tip = if maps.is_empty() {
            "「プライベートエンドポイント」で仮想 LAN から実サービスへ接続できます。「インターネット(外部)」で外向き中継や実PCへの公開を設定できます。".to_string()
        } else {
            let mut t = String::from("実PCのポート → 仮想ネットワーク:\n");
            for (_, _, m) in &maps {
                t.push_str(&format!(
                    "  {} {}:{} → {}:{}{}\n",
                    m.protocol.name().to_uppercase(),
                    if m.bind_all { "0.0.0.0" } else { "127.0.0.1" },
                    m.listen_port,
                    m.target_ip,
                    m.target_port,
                    if m.enabled { "" } else { " (無効)" }
                ));
            }
            t
        };
        if ui.button(txt).on_hover_text(tip).clicked() {
            s.bridge_on = !on;
        }
        if on {
            let n = s.net.rt.bridge.active_connections;
            ui.label(format!("接続中 {n}"));
        }
    }

    fn palette(&mut self, ui: &mut egui::Ui) {
        ui.heading("ツール");
        ui.add_space(2.0);
        let tools = [
            (Tool::Select, "🖱 選択 / 移動", "機器をドラッグで移動、空白ドラッグで画面移動、ホイールで拡大縮小"),
            (Tool::Connect, "🔌 ケーブル接続", "機器を2つ順にクリックすると空きポート同士をケーブルで接続"),
            (Tool::Delete, "🗑 削除", "クリックした機器/ケーブルを削除"),
        ];
        for (t, label, tip) in tools {
            if ui.selectable_label(self.tool == t, label).on_hover_text(tip).clicked() {
                self.tool = t;
                self.connect_from = None;
            }
        }
        ui.separator();
        ui.heading("機器を追加");
        ui.label(RichText::new("選んでからキャンバスをクリック").small().weak());
        for t in DeviceType::ALL {
            let sel = self.tool == Tool::Place(t);
            let r = ui.selectable_label(sel, format!("{}  [{}]", t.label(), t.layer()));
            if r.clicked() {
                self.tool = if sel { Tool::Select } else { Tool::Place(t) };
            }
        }
        ui.separator();
        ui.heading("凡例");
        for c in [
            netsim_core::packet::ProtoClass::Arp,
            netsim_core::packet::ProtoClass::Icmp,
            netsim_core::packet::ProtoClass::Tcp,
            netsim_core::packet::ProtoClass::Udp,
            netsim_core::packet::ProtoClass::Dhcp,
            netsim_core::packet::ProtoClass::Dns,
            netsim_core::packet::ProtoClass::Stp,
            netsim_core::packet::ProtoClass::Ospf,
        ] {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 5.0, util::proto_color(c));
                ui.label(util::proto_label(c));
            });
        }
    }
}

impl eframe::App for YyApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // keyboard shortcuts
        if !ctx.egui_wants_keyboard_input() {
            if ctx.input(|i| i.key_pressed(egui::Key::Space)) {
                let mut s = lock(&self.shared);
                s.running = !s.running;
            }
            if ctx.input(|i| i.key_pressed(egui::Key::Delete)) {
                let mut s = lock(&self.shared);
                match self.selected {
                    Selection::Device(d) => s.net.remove_device(d),
                    Selection::Link(l) => s.net.remove_link(l),
                    Selection::None => {}
                }
                self.selected = Selection::None;
            }
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.tool = Tool::Select;
                self.connect_from = None;
            }
        }
        self.sync_bridge();

        egui::Panel::top("top").show(ui, |ui| {
            self.top_bar(ui);
        });
        egui::Panel::bottom("status").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&self.status).small());
                let s = lock(&self.shared);
                if s.bridge_on {
                    let mut st: Vec<_> = s.net.rt.bridge.status.values().cloned().collect();
                    st.sort();
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(st.join(" | ")).small().color(Color32::from_rgb(20, 120, 60)));
                    });
                }
            });
        });
        egui::Panel::left("palette").resizable(false).default_size(170.0).show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| self.palette(ui));
        });
        egui::Panel::right("inspector").resizable(true).default_size(400.0).show(ui, |ui| {
            egui::ScrollArea::both().auto_shrink([false, false]).show_viewport(ui, |ui, viewport| {
                ui.set_max_width(viewport.width());
                crate::inspector::show(self, ui);
            });
        });
        egui::Panel::bottom("trace").resizable(true).default_size(290.0).show(ui, |ui| {
            crate::trace_view::show(self, ui);
        });
        egui::CentralPanel::no_frame().show(ui, |ui| {
            crate::canvas::show(self, ui);
        });

        if let Some(device) = self.terminal.show(ui, &self.shared) {
            self.route.open(&lock(&self.shared).net, device);
        }
        if let Some(trace) = self.route.show(ui, &self.shared) {
            self.bottom_tab = BottomTab::Packets;
            self.selected_trace = Some(trace);
        }
        let mut lab = std::mem::take(&mut self.lab);
        lab.show(ui, self);
        self.lab = lab;

        let (running, busy) = {
            let s = lock(&self.shared);
            (s.running, s.net.pending_events() > 0 || s.bridge_on)
        };
        let interval = if running && busy { 16 } else if running || busy { 100 } else { 250 };
        ctx.request_repaint_after(std::time::Duration::from_millis(interval));
    }
}
