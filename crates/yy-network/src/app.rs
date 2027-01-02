use crate::util::{self, Edits, Request};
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
    Wall,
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
    /// Name and password for the web login of a guest network.
    pub portal: (String, String),
    /// Material of the next wall.
    pub wall: netsim_core::wifi::Material,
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
    pub(crate) iptables: crate::iptables::IptablesWindow,
    pub(crate) lab: crate::lab::LabWindow,
    join: crate::join::JoinWindow,
    pub(crate) capture: crate::capture::CaptureWindow,
    pub(crate) browser: crate::browser::BrowserWindow,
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
    pub files: crate::files::FileIo,
    /// UI time of the previous frame (web: the simulation runs in the UI loop).
    last_frame: Option<f64>,
    /// Android: show / hide the on-screen keyboard.
    pub soft_keyboard: Option<Box<dyn Fn(bool)>>,
    /// Android: bottom edge (in physical pixels) of the part of the window
    /// the user can see; it moves up while the on-screen keyboard is open.
    pub visible_bottom: Option<Box<dyn Fn() -> Option<f32>>>,
    /// Android: widths (left, top, right, bottom in physical pixels) of the
    /// window edges under the camera cutout or reserved for system gestures,
    /// where taps do not reliably reach the app.
    pub edge_insets: Option<Box<dyn Fn() -> [f32; 4]>>,
    kb_shown: bool,
    pub show_palette: bool,
    pub show_inspector: bool,
    pub show_trace: bool,
    /// Narrow screen (phone): tools in the top bar, panels on demand.
    pub compact: bool,
    /// Compact mode: the bottom packet / log panel is open.
    pub compact_trace: bool,
    /// Compact mode: the right panel shows the overview with nothing selected.
    pub compact_info: bool,
    /// Larger controls for touch screens are in use.
    pub touch_style: bool,
    /// Fit the whole network into the canvas on the next frame.
    pub fit_request: bool,
    /// Pan so that this device is visible (after a panel opened over it).
    pub ensure_visible: Option<DeviceId>,
    /// The "about / licence" window is open.
    show_about: bool,
    /// Compact layout on a screen taller than wide (phone held upright):
    /// tools at the bottom, panels as bottom sheets.
    pub portrait: bool,
    /// The canvas shows the drawing transposed (see canvas::View).
    pub rotate_view: bool,
    /// Choose `rotate_view` from the orientation at the next fit.
    pub auto_rotate: bool,
    /// Portrait: the packet sheet is in front of the settings sheet.
    sheet_trace_front: bool,
    sheet_prev: (bool, bool, Selection),
    /// Time of the last "back" that did nothing (press again to quit).
    last_back: Option<f64>,
    /// Long-press menu of a device, at this screen position.
    pub device_menu: Option<(DeviceId, egui::Pos2)>,
}

impl YyApp {
    /// `font`: Japanese font bytes for platforms without one (web);
    /// `preset`: the sample loaded at start, for the first status line.
    pub fn new(cc: &eframe::CreationContext<'_>, shared: SharedRef, font: Option<Vec<u8>>, preset: &str) -> Self {
        Self::build(&cc.egui_ctx, shared, font, preset)
    }

    /// For tests: the bundled fonts and the unfitted 1:1 view.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn with_context(ctx: &egui::Context, shared: SharedRef) -> Self {
        let mut app = Self::build(ctx, shared, None, "nat");
        app.fit_request = false;
        app
    }

    fn build(ctx: &egui::Context, shared: SharedRef, font: Option<Vec<u8>>, preset: &str) -> Self {
        util::install_fonts(ctx, font);
        ctx.set_theme(egui::Theme::Light);
        ctx.all_styles_mut(|s| {
            s.spacing.item_spacing = egui::vec2(6.0, 4.0);
        });
        YyApp {
            shared,
            tool: Tool::Select,
            wall: Default::default(),
            portal: Default::default(),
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
            iptables: Default::default(),
            lab: Default::default(),
            join: Default::default(),
            capture: Default::default(),
            browser: Default::default(),
            route: Default::default(),
            trace_filter: String::new(),
            trace_rows: Default::default(),
            hide_keepalive: true,
            trace_only_selected: false,
            follow_trace: true,
            log_layers: Layer::ALL.iter().copied().collect(),
            log_only_selected: false,
            status: match presets::PRESETS.iter().find(|p| p.0 == preset) {
                Some((_, label)) if *label != presets::PRESETS[0].1 => format!("サンプル「{label}」を読み込みました"),
                _ if crate::WEB => "サンプル「NAT + 外部公開」を読み込みました (Web版: 実PCとの外部接続はデスクトップ版のみ)".into(),
                _ => "サンプル「NAT + 外部公開」を読み込みました。上部の「外部接続」をONにすると実PCから接続できます。".into(),
            },
            file: None,
            bridge_sig: String::new(),
            new_subif_vlan: "10".into(),
            show_labels: true,
            stp_vlan: 1,
            files: Default::default(),
            last_frame: None,
            soft_keyboard: None,
            visible_bottom: None,
            edge_insets: None,
            kb_shown: false,
            show_palette: true,
            show_inspector: true,
            show_trace: true,
            compact: false,
            compact_trace: false,
            compact_info: false,
            touch_style: false,
            fit_request: true,
            ensure_visible: None,
            show_about: false,
            portrait: false,
            rotate_view: false,
            auto_rotate: true,
            sheet_trace_front: false,
            sheet_prev: (false, false, Selection::None),
            last_back: None,
            device_menu: None,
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
        self.iptables = Default::default();
        self.route = Default::default();
        self.lab.leave_exercise();
        self.join = Default::default();
        self.trace_rows = Default::default();
        self.bridge_sig.clear();
        self.fit_request = true;
        self.auto_rotate = true;
    }

    fn sync_bridge(&mut self) {
        if crate::WEB {
            return;
        }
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
        if self.compact {
            return self.compact_bar(ui);
        }
        // medium width: the simulation controls get a row of their own
        let compact = ui.available_width() < 1150.0;
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("ファイル", |ui| self.file_menu(ui));
            ui.menu_button("サンプル", |ui| self.sample_menu(ui));
            ui.menu_button("表示", |ui| self.view_menu(ui));
            ui.menu_button("演習・診断", |ui| self.lab_menu(ui));
            if !compact {
                ui.separator();
                self.sim_controls(ui);
            }
        });
        if compact {
            ui.horizontal_wrapped(|ui| self.sim_controls(ui));
        }
    }

    fn lab_menu(&mut self, ui: &mut egui::Ui) {
        for (page, label) in crate::lab::Page::ALL {
            if ui.button(label).clicked() {
                self.lab.open(page);
                ui.close();
            }
        }
        ui.separator();
        if ui.button("🔍 パケット分析 (Wireshark 風)").clicked() {
            self.capture.open();
            ui.close();
        }
        if ui.button("🌐 仮想の機器のブラウザ").clicked() {
            self.browser.open(None, "");
            ui.close();
        }
        if ui.button("実機の PC をドメインに参加させる").clicked() {
            self.join.open(None);
            ui.close();
        }
    }

    /// Top bar for phones. Landscape: everything in one row. Portrait: menu,
    /// run controls and the bridge; the tools go to [`Self::tool_bar`].
    fn compact_bar(&mut self, ui: &mut egui::Ui) {
        egui::MenuBar::new().ui(ui, |ui| {
            self.menu_and_run(ui);
            ui.separator();
            if self.portrait {
                if ui.button(RichText::new("⛶").size(20.0)).on_hover_text("全体を表示").clicked() {
                    self.fit_request = true;
                }
            } else {
                self.tools(ui, false);
                ui.separator();
            }
            self.bridge_button(ui);
            let s = lock(&self.shared);
            ui.label(RichText::new(format!("t={}s", fmt_time(s.net.rt.now))).small().monospace());
        });
    }

    /// Portrait: tool buttons with labels along the bottom edge.
    fn tool_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            self.tools(ui, true);
        });
    }

    fn menu_and_run(&mut self, ui: &mut egui::Ui) {
        ui.menu_button(RichText::new("☰").size(20.0), |ui| {
            ui.menu_button("ファイル", |ui| self.file_menu(ui));
            ui.menu_button("サンプル", |ui| self.sample_menu(ui));
            ui.menu_button("表示", |ui| self.view_menu(ui));
            ui.menu_button("演習・診断", |ui| self.lab_menu(ui));
            ui.menu_button("速度", |ui| {
                let mut s = lock(&self.shared);
                Self::speed_controls(ui, &mut s);
            });
            if ui.button("リセット (テーブル・トレース・時刻を消去)").clicked() {
                self.reset_runtime();
                ui.close();
            }
        });
        let mut s = lock(&self.shared);
        let (icon, tip) = if s.running { ("⏸", "一時停止") } else { ("▶", "実行") };
        if ui.button(RichText::new(icon).size(20.0)).on_hover_text(tip).clicked() {
            s.running = !s.running;
            self.status = if s.running { "実行中".into() } else { "一時停止中: ⏭ でフレームを1つずつ進めます".into() };
        }
        if ui.add_enabled(!s.running, egui::Button::new(RichText::new("⏭").size(20.0))).on_hover_text("1ステップ").clicked()
            && !s.net.step_event()
        {
            self.status = "処理待ちのフレームはありません".into();
        }
    }

    /// A toolbar button: the icon, and under it a short label (portrait).
    fn tool_button(ui: &mut egui::Ui, selected: bool, icon: &str, label: &str, labelled: bool) -> egui::Response {
        if !labelled {
            return ui.add(egui::Button::selectable(selected, RichText::new(icon).size(20.0))).on_hover_text(label);
        }
        let color = ui.visuals().text_color();
        let mut job = egui::text::LayoutJob { halign: egui::Align::Center, ..Default::default() };
        job.append(icon, 0.0, egui::TextFormat { font_id: egui::FontId::proportional(21.0), color, ..Default::default() });
        job.append("\n", 0.0, egui::TextFormat { font_id: egui::FontId::proportional(4.0), color, ..Default::default() });
        job.append(label, 0.0, egui::TextFormat { font_id: egui::FontId::proportional(12.0), color, ..Default::default() });
        let width = ((ui.available_width() - 2.0) / 7.0).clamp(44.0, 72.0);
        ui.add_sized([width, 52.0], egui::Button::selectable(selected, job))
    }

    /// Select / connect / delete / add device / fit / packets / settings.
    fn tools(&mut self, ui: &mut egui::Ui, labelled: bool) {
        for (t, icon, name) in [(Tool::Select, "🖱", "選択"), (Tool::Connect, "🔌", "接続"), (Tool::Delete, "🗑", "削除"), (Tool::Wall, "🧱", "壁")] {
            if Self::tool_button(ui, self.tool == t, icon, name, labelled).clicked() {
                self.tool = t;
                self.connect_from = None;
                self.status = match t {
                    Tool::Connect => "ケーブル接続: 機器を2つ順にタップ".into(),
                    Tool::Delete => "削除: 機器かケーブルか壁をタップ".into(),
                    Tool::Wall => "壁: 端から端までドラッグ。無線の電波を弱めます".into(),
                    _ => "選択: タップで選択、選択中の機器はドラッグで移動、2本指で拡大縮小".into(),
                };
            }
        }
        let placing = matches!(self.tool, Tool::Place(_));
        let add = Self::tool_button(ui, placing, "＋", "機器", labelled);
        egui::Popup::menu(&add).show(|ui| {
            let max_h = (ui.ctx().content_rect().height() - 60.0).max(120.0);
            egui::ScrollArea::vertical().max_height(max_h).show(ui, |ui| {
                for t in DeviceType::ALL {
                    if ui.button(format!("{}  [{}]", t.label(), t.layer())).clicked() {
                        self.tool = Tool::Place(t);
                        self.status = format!("{} を置く場所をタップ", t.label());
                        ui.close();
                    }
                }
            });
        });
        if !labelled && Self::tool_button(ui, false, "⛶", "全体", false).clicked() {
            self.fit_request = true;
        }
        if !labelled {
            ui.separator();
        }
        // portrait shows one sheet at a time: a tap brings a sheet that is
        // open but hidden to the front instead of closing it
        let info = self.compact_info || self.selected != Selection::None;
        let trace_shown = self.compact_trace && (!self.portrait || !info || self.sheet_trace_front);
        if Self::tool_button(ui, trace_shown, "📦", "パケット", labelled).clicked() {
            if trace_shown {
                self.compact_trace = false;
            } else {
                self.compact_trace = true;
                self.sheet_trace_front = true;
            }
        }
        let info_shown = info && (!self.portrait || !self.compact_trace || !self.sheet_trace_front);
        if Self::tool_button(ui, info_shown, "ℹ", "設定", labelled).clicked() {
            if info_shown {
                self.compact_info = false;
                self.selected = Selection::None;
            } else {
                self.compact_info = true;
                self.sheet_trace_front = false;
            }
        }
    }

    fn bridge_button(&mut self, ui: &mut egui::Ui) {
        if crate::WEB {
            return;
        }
        let mut s = lock(&self.shared);
        let on = s.bridge_on;
        let txt = if on {
            RichText::new("🌐 外部 ON").color(Color32::from_rgb(20, 140, 60)).strong()
        } else {
            RichText::new("🌐 外部 OFF")
        };
        if ui.button(txt.size(15.0)).clicked() {
            s.bridge_on = !on;
            self.status = if on {
                "外部接続を停止しました".into()
            } else {
                let lan = crate::local_ip().map(|i| i.to_string()).unwrap_or("?".into());
                format!("外部接続 ON: この端末は localhost、同じWi-Fiの機器からは {lan} (全IFを許可したポートのみ) で接続できます")
            };
        }
    }

    /// Android's back button: close what is open, innermost first; with
    /// nothing open, a second press within two seconds quits.
    fn back(&mut self, ctx: &egui::Context) {
        self.last_back = if self.device_menu.take().is_some() {
            None
        } else if egui::Popup::is_any_open(ctx) {
            egui::Popup::close_all(ctx);
            None
        } else if self.show_about {
            self.show_about = false;
            None
        } else if self.files.close_picker() || self.route.close() || self.terminal.close() || self.iptables.close() || self.lab.close() || self.join.close() || self.capture.close() || self.browser.close() {
            None
        } else if self.compact_trace && (self.sheet_trace_front || !(self.compact_info || self.selected != Selection::None)) {
            self.compact_trace = false;
            None
        } else if self.compact_info || self.selected != Selection::None {
            self.compact_info = false;
            self.selected = Selection::None;
            None
        } else if self.tool != Tool::Select || self.connect_from.is_some() {
            self.tool = Tool::Select;
            self.connect_from = None;
            None
        } else {
            let now = ctx.input(|i| i.time);
            if self.last_back.is_some_and(|t| now - t < 2.0) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                None
            } else {
                self.status = "もう一度「戻る」を押すと終了します".into();
                Some(now)
            }
        };
    }

    fn reset_runtime(&mut self) {
        let mut s = lock(&self.shared);
        s.net.reset_runtime();
        s.net.start_dhcp_clients();
        self.selected_trace = None;
        self.trace_rows = Default::default();
        self.terminal.invalidate_output();
        self.route = Default::default();
        self.bridge_sig.clear();
    }

    fn speed_controls(ui: &mut egui::Ui, s: &mut crate::Shared) {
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
    }

    fn file_menu(&mut self, ui: &mut egui::Ui) {
                if ui.button("新規 (空のネットワーク)").clicked() {
                    self.replace_network(Network::new());
                    self.file = None;
                    self.status = "新しいネットワークを作成しました".into();
                    ui.close();
                }
                if ui.button("開く…").clicked() {
                    ui.close();
                    self.files.opening_snapshot = false;
                    if let Some(r) = self.files.open_json() {
                        self.opened(r);
                    }
                }
                if crate::WEB {
                    if ui.button("保存 (ダウンロード)").clicked() {
                        ui.close();
                        self.save(true);
                    }
                } else {
                    if ui.button("保存").clicked() {
                        ui.close();
                        self.save(false);
                    }
                    if ui.button("名前を付けて保存…").clicked() {
                        ui.close();
                        self.save(true);
                    }
                }
                ui.separator();
                if ui.button("パケットを pcapng で書き出し (Wireshark)…").clicked() {
                    ui.close();
                    let s = lock(&self.shared);
                    let link = match self.selected {
                        Selection::Link(l) => Some(l),
                        _ => None,
                    };
                    let mut buf = Vec::new();
                    let res = netsim_core::pcap::write_pcap(&mut buf, s.net.rt.trace.iter(), link);
                    drop(s);
                    self.status = match res {
                        Ok(n) => match self.files.save("capture.pcapng", ("pcapng", "pcapng"), &buf, None, true) {
                            Some(Ok((to, _))) => format!("{n} フレームを {to} に書き出しました"),
                            Some(Err(e)) => format!("書き出し失敗: {e}"),
                            None => return,
                        },
                        Err(e) => format!("書き出し失敗: {e}"),
                    };
                }
    }

    fn sample_menu(&mut self, ui: &mut egui::Ui) {
        // the list is longer than a phone screen is tall: let it scroll
        let max_h = (ui.ctx().content_rect().height() - 60.0).max(120.0);
        egui::ScrollArea::vertical().max_height(max_h).show(ui, |ui| {
            for (key, label) in presets::PRESETS {
                if ui.button(*label).clicked() {
                    self.replace_network(presets::build(key));
                    self.file = None;
                    self.status = format!("サンプル「{label}」を読み込みました");
                    ui.close();
                }
            }
        });
    }

    fn view_menu(&mut self, ui: &mut egui::Ui) {
        ui.checkbox(&mut self.show_labels, "IPアドレス/ポート名を表示");
        if !self.compact {
            ui.checkbox(&mut self.show_palette, "左パネル (ツール)");
            ui.checkbox(&mut self.show_inspector, "右パネル (設定・状態)");
            ui.checkbox(&mut self.show_trace, "下パネル (パケット・ログ)");
        }
        ui.horizontal(|ui| {
            ui.label("STP表示VLAN (PVST+)");
            ui.add(egui::DragValue::new(&mut self.stp_vlan).range(1..=4094));
        });
        if ui.checkbox(&mut self.rotate_view, "図を縦横入れ替えて表示 (縦長の画面向け)").changed() {
            self.fit_request = true;
        }
        if ui.button("全体を表示").clicked() {
            self.fit_request = true;
            ui.close();
        }
        if ui.button("表示位置をリセット").clicked() {
            self.pan = egui::Vec2::ZERO;
            self.zoom = 1.0;
            ui.close();
        }
        ui.separator();
        if ui.button("このアプリについて・ライセンス").clicked() {
            self.show_about = true;
            ui.close();
        }
    }

    /// Version, licence (GPL-3.0) and where the source code is: shown in
    /// every build, since the web and Android copies come without README.
    fn about_window(&mut self, ctx: &egui::Context) {
        let mut open = self.show_about;
        let screen = ctx.content_rect();
        let window = egui::Window::new("このアプリについて")
            .open(&mut open)
            .collapsible(false)
            .default_size([560.0, 360.0])
            .max_width(screen.width() * 0.9)
            .max_height(screen.height() * 0.85);
        crate::util::phone_window(window, ctx)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    let edition = if crate::WEB { "Web版" } else if crate::ANDROID { "Android版" } else { "デスクトップ版" };
                    ui.heading(format!("yy-network {} ({edition})", env!("CARGO_PKG_VERSION")));
                    ui.label("ネットワーク設計 & 通信エミュレータ");
                    ui.add_space(6.0);
                    ui.label(RichText::new("ライセンス").strong());
                    ui.label("GNU General Public License v3.0 only で提供しています。このプログラムは無保証です (NO WARRANTY)。再配布・改変は同ライセンスの条件に従ってください。");
                    ui.label(RichText::new("ソースコード").strong());
                    ui.horizontal_wrapped(|ui| {
                        ui.label("配布物に同梱の yy-network-source.zip、または");
                        ui.hyperlink("https://github.com/ykwyuta/yy-network");
                    });
                    if crate::WEB {
                        ui.label(RichText::new("同梱フォント").strong());
                        ui.label("BIZ UDGothic — SIL Open Font License 1.1 (fonts/OFL.txt)");
                    }
                    ui.add_space(6.0);
                    egui::CollapsingHeader::new("GPL-3.0 全文").show(ui, |ui| {
                        ui.label(RichText::new(include_str!("../../../LICENSE")).monospace().small());
                    });
                });
            });
        self.show_about = open;
    }

    fn opened(&mut self, r: crate::files::Opened) {
        match r.and_then(|(name, path, text)| Network::from_json(&text).map(|n| (name, path, n))) {
            Ok((name, path, n)) => {
                self.replace_network(n);
                self.status = format!("{name} を開きました");
                self.file = path;
            }
            Err(e) => self.status = format!("読み込み失敗: {e}"),
        }
    }

    fn save(&mut self, ask: bool) {
        let json = lock(&self.shared).net.to_json();
        match self.files.save("network.json", ("yy-network", "json"), json.as_bytes(), self.file.clone(), ask) {
            Some(Ok((to, path))) => {
                self.status = format!("{to} に保存しました");
                if path.is_some() {
                    self.file = path;
                }
            }
            Some(Err(e)) => self.status = format!("保存失敗: {e}"),
            None => {}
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
        Self::speed_controls(ui, &mut s);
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
        if crate::WEB {
            ui.separator();
            ui.label(RichText::new("🌐 Web版 (外部接続なし)").weak())
                .on_hover_text("ブラウザ版は実PCのポートを開けないため、仮想NAT経由の外部公開はデスクトップ版のみです。");
            return;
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
            let lan = crate::local_ip().map(|i| i.to_string()).unwrap_or("0.0.0.0".into());
            for (_, _, m) in &maps {
                t.push_str(&format!(
                    "  {} {}:{} → {}:{}{}\n",
                    m.protocol.name().to_uppercase(),
                    if m.bind_all { lan.as_str() } else { "127.0.0.1" },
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
            (Tool::Delete, "🗑 削除", "クリックした機器/ケーブル/壁を削除"),
            (Tool::Wall, "🧱 壁を描く", "ドラッグで壁を描くと、無線の電波が材質に応じて弱まります"),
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
            netsim_core::packet::ProtoClass::Redundancy,
            netsim_core::packet::ProtoClass::Tunnel,
            netsim_core::packet::ProtoClass::Wireless,
            netsim_core::packet::ProtoClass::Media,
            netsim_core::packet::ProtoClass::Manage,
        ] {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 5.0, util::proto_color(c));
                ui.label(util::proto_label(c));
            });
        }
    }
}

/// Lay out only above `visible_bottom` (physical pixels): the on-screen
/// keyboard then never covers the text field being typed into.
fn clip_to_visible(raw: &mut egui::RawInput, visible_bottom: f32, pixels_per_point: f32) {
    let Some(screen) = raw.screen_rect.as_mut() else { return };
    let bottom = visible_bottom / pixels_per_point.max(0.1);
    // ignore nonsense (window not laid out yet)
    if bottom > screen.min.y + 120.0 && bottom < screen.max.y {
        screen.max.y = bottom;
    }
}

/// Keep the layout out of the window edges `insets` (left, top, right, bottom
/// in physical pixels). Call before `clip_to_visible`, passing the same
/// `visible_bottom`: an open keyboard already covers the bottom edge.
fn inset_edges(raw: &mut egui::RawInput, insets: [f32; 4], visible_bottom: Option<f32>, pixels_per_point: f32) {
    let Some(screen) = raw.screen_rect else { return };
    let ppp = pixels_per_point.max(0.1);
    let [left, top, right, mut bottom] = insets.map(|v| v.max(0.0) / ppp);
    let mut clipped = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
    if let Some(b) = visible_bottom {
        clip_to_visible(&mut clipped, b, pixels_per_point);
    }
    let covered = screen.max.y - clipped.screen_rect.unwrap_or(screen).max.y;
    bottom = (bottom - covered).max(0.0);
    raw.safe_area_insets = Some(egui::SafeAreaInsets(egui::epaint::MarginF32 { left, right, top, bottom }));
}

impl eframe::App for YyApp {
    /// Seen in the window edges left free by `inset_edges`.
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }

    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        if let Some(insets) = self.edge_insets.as_ref().map(|f| f()) {
            let bottom = self.visible_bottom.as_ref().and_then(|f| f());
            inset_edges(raw_input, insets, bottom, ctx.pixels_per_point());
        }
        if let Some(bottom) = self.visible_bottom.as_ref().and_then(|f| f()) {
            clip_to_visible(raw_input, bottom, ctx.pixels_per_point());
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::BrowserBack)) {
            self.back(&ctx);
        }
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
        if let Some(r) = self.files.ui(&ctx) {
            if std::mem::take(&mut self.files.opening_snapshot) {
                if let Err(e) = self.lab.import_snapshot(r) {
                    self.status = e;
                }
            } else {
                self.opened(r);
            }
        }
        if crate::WEB {
            // no threads in the browser: the simulation advances once per frame
            let now = ctx.input(|i| i.time);
            let dt = self.last_frame.map(|t| now - t).unwrap_or(0.0);
            self.last_frame = Some(now);
            crate::step_sim(&mut lock(&self.shared), dt);
        }

        // the root ui spans the whole window: lay out inside the safe area only
        let mut safe = ui.new_child(egui::UiBuilder::new().max_rect(ctx.content_rect()));
        let ui = &mut safe;

        // narrow screens (phones): tools move to the top bar, the side and
        // bottom panels open on demand
        let screen = ctx.content_rect();
        let width = screen.width();
        let narrow = width < 1000.0;
        self.compact = narrow;
        let portrait = narrow && screen.height() > width * 1.1;
        if portrait != self.portrait {
            // the phone was turned: refit, and turn the drawing to match
            self.portrait = portrait;
            self.fit_request = true;
            self.auto_rotate = true;
        }
        // touch screens: bigger buttons and spacing (fingers, not a mouse)
        if !self.touch_style && (crate::ANDROID || ctx.input(|i| i.any_touches())) {
            self.touch_style = true;
            ctx.all_styles_mut(|s| {
                s.spacing.interact_size = egui::vec2(44.0, 34.0);
                s.spacing.button_padding = egui::vec2(10.0, 6.0);
                s.spacing.item_spacing = egui::vec2(8.0, 6.0);
                s.spacing.icon_width = 20.0;
                s.spacing.icon_width_inner = 12.0;
                s.spacing.slider_width = 160.0;
                s.spacing.combo_height = 300.0;
                s.spacing.scroll.bar_width = 10.0;
                s.interaction.resize_grab_radius_side = 12.0;
                // phone text: about the size of Android's own (14–16 sp)
                use egui::{FontId, TextStyle};
                s.text_styles.insert(TextStyle::Small, FontId::proportional(12.5));
                s.text_styles.insert(TextStyle::Body, FontId::proportional(15.5));
                s.text_styles.insert(TextStyle::Button, FontId::proportional(15.5));
                s.text_styles.insert(TextStyle::Monospace, FontId::monospace(14.0));
                s.text_styles.insert(TextStyle::Heading, FontId::proportional(21.0));
            });
        }
        egui::Panel::top("top").show(ui, |ui| {
            self.top_bar(ui);
        });
        if self.portrait {
            egui::Panel::bottom("tools").show(ui, |ui| self.tool_bar(ui));
        }
        egui::Panel::bottom("status").show(ui, |ui| {
            ui.horizontal(|ui| {
                let status = RichText::new(&self.status).small();
                if self.compact {
                    // a long message wraps instead of running off the screen
                    ui.add(egui::Label::new(status).wrap());
                } else {
                    ui.label(status);
                }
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
        // floating windows (terminal, labs…) fill this area on a phone
        let area = ui.available_rect_before_wrap();
        ctx.data_mut(|d| {
            if self.compact {
                d.insert_temp(crate::util::phone_area_id(), area);
            } else {
                d.remove::<egui::Rect>(crate::util::phone_area_id());
            }
        });
        if self.compact {
            self.compact_panels(ui, width);
            return self.finish_frame(ui);
        }
        if self.show_palette {
            egui::Panel::left("palette").resizable(false).default_size(if narrow { 140.0 } else { 170.0 }).show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| self.palette(ui));
            });
        }
        if self.show_inspector {
            egui::Panel::right("inspector").resizable(true).default_size(if narrow { 300.0 } else { 400.0 }).show(ui, |ui| {
                self.inspector_scroll(ui);
            });
        }
        if self.show_trace {
            egui::Panel::bottom("trace").resizable(true).default_size(if narrow { 180.0 } else { 290.0 }).show(ui, |ui| {
                crate::trace_view::show(self, ui);
            });
        }
        egui::CentralPanel::no_frame().show(ui, |ui| {
            crate::canvas::show(self, ui);
        });

        self.finish_frame(ui);
    }
}

impl YyApp {
    /// Compact layout: canvas first, the inspector and the packet list as
    /// panels that open when needed.
    fn compact_panels(&mut self, ui: &mut egui::Ui, width: f32) {
        let info = self.show_inspector && (self.selected != Selection::None || self.compact_info);
        let trace = self.compact_trace;
        // whichever sheet was opened last goes to the front
        let (prev_info, prev_trace, prev_sel) = self.sheet_prev;
        if trace && !prev_trace {
            self.sheet_trace_front = true;
        }
        if (info && !prev_info) || (self.selected != Selection::None && self.selected != prev_sel) {
            self.sheet_trace_front = false;
        }
        self.sheet_prev = (info, trace, self.selected);
        let height = ui.available_height();
        let close_info = |app: &mut Self, ui: &mut egui::Ui| {
            ui.horizontal(|ui| {
                if ui.button("✖ 閉じる").clicked() {
                    app.selected = Selection::None;
                    app.compact_info = false;
                }
            });
        };
        if self.portrait {
            // one bottom sheet at a time, the canvas stays visible above it
            if info && !(trace && self.sheet_trace_front) {
                egui::Panel::bottom("inspector-sheet")
                    .resizable(true)
                    .default_size(height * 0.58)
                    .max_size(height * 0.85)
                    .show(ui, |ui| {
                        close_info(self, ui);
                        self.inspector_scroll(ui);
                    });
            } else if trace {
                egui::Panel::bottom("trace-sheet")
                    .resizable(true)
                    .default_size(height * 0.5)
                    .max_size(height * 0.85)
                    .show(ui, |ui| crate::trace_view::show(self, ui));
            }
        } else {
            if info {
                egui::Panel::right("inspector")
                    .resizable(true)
                    .default_size((width * 0.5).clamp(280.0, 460.0))
                    .show(ui, |ui| {
                        close_info(self, ui);
                        self.inspector_scroll(ui);
                    });
            }
            if trace {
                egui::Panel::bottom("trace").resizable(true).default_size(170.0).show(ui, |ui| {
                    crate::trace_view::show(self, ui);
                });
            }
        }
        egui::CentralPanel::no_frame().show(ui, |ui| {
            crate::canvas::show(self, ui);
        });
    }

    fn inspector_scroll(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::both().auto_shrink([false, false]).show_viewport(ui, |ui, viewport| {
            ui.set_max_width(viewport.width());
            crate::inspector::show(self, ui);
        });
    }

    /// Floating windows and per-frame housekeeping shared by both layouts.
    fn finish_frame(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        if let Some(device) = self.terminal.show(ui, &self.shared) {
            self.route.open(&lock(&self.shared).net, device);
        }
        if let Some(trace) = self.route.show(ui, &self.shared) {
            self.bottom_tab = BottomTab::Packets;
            self.selected_trace = Some(trace);
            self.compact_trace = true;
        }
        if let Some(trace) = self.iptables.show(ui, &self.shared) {
            self.bottom_tab = BottomTab::Packets;
            self.selected_trace = Some(trace);
            self.compact_trace = true;
        }
        let mut lab = std::mem::take(&mut self.lab);
        lab.show(ui, self);
        self.lab = lab;
        match self.edits.request.take() {
            Some(Request::Join(dc)) => self.join.open(Some(dc)),
            Some(Request::Capture(at)) => self.capture.listen(&lock(&self.shared).net, at),
            Some(Request::Browse(id, url)) => self.browser.open(Some(id), &url),
            Some(Request::Run(id, line)) => {
                lock(&self.shared).net.terminal_command(id, &line);
                self.terminal.open(id);
            }
            None => {}
        }
        let mut join = std::mem::take(&mut self.join);
        join.show(ui, self);
        self.join = join;
        let mut capture = std::mem::take(&mut self.capture);
        capture.show(ui, self);
        self.capture = capture;
        let mut browser = std::mem::take(&mut self.browser);
        browser.show(ui, self);
        self.browser = browser;
        if self.show_about {
            self.about_window(&ctx);
        }

        // Android has no hardware keyboard: open the on-screen one while a
        // text field has focus
        if let Some(kb) = &self.soft_keyboard {
            let want = ctx.egui_wants_keyboard_input();
            // a tap brings back a keyboard that the user closed while the field
            // kept the focus
            let tapped = want && ctx.input(|i| i.pointer.any_click());
            if want != self.kb_shown || tapped {
                kb(want);
                self.kb_shown = want;
            }
        }

        let (running, busy) = {
            let s = lock(&self.shared);
            (s.running, s.net.pending_events() > 0 || s.bridge_on)
        };
        let interval = if running && busy { 16 } else if running || busy { 100 } else { 250 };
        ctx.request_repaint_after(std::time::Duration::from_millis(interval));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_layout_shrinks_above_the_on_screen_keyboard() {
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(915.0, 412.0));
        let mut raw = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
        // 2.625 px per point: a keyboard leaving 220 pt visible
        clip_to_visible(&mut raw, 220.0 * 2.625, 2.625);
        assert_eq!(raw.screen_rect.unwrap().height(), 220.0);
        // full height or a bogus value: unchanged
        let mut raw = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
        clip_to_visible(&mut raw, 412.0 * 2.625, 2.625);
        clip_to_visible(&mut raw, 10.0, 2.625);
        assert_eq!(raw.screen_rect.unwrap(), screen);
    }

    #[test]
    fn the_layout_stays_out_of_the_system_edges() {
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 400.0));
        let insets = |visible_bottom| {
            let mut raw = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
            inset_edges(&mut raw, [120.0, 70.0, 80.0, 80.0], visible_bottom, 2.0);
            raw.safe_area_insets.unwrap().0
        };
        let open = insets(Some(800.0));
        assert_eq!((open.left, open.top, open.right, open.bottom), (60.0, 35.0, 40.0, 40.0));
        // the keyboard covers more than the bottom edge: no extra gap above it
        assert_eq!(insets(Some(500.0)).bottom, 0.0);
    }
}
