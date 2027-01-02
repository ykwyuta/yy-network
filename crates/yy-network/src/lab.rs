use crate::app::{Selection, YyApp};
use crate::lock;
use eframe::egui::{self, Color32, RichText};
use netsim_core::exercises::{Check, Exercise};
use netsim_core::{fmt_time, Layer, Network};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{self, Receiver, TryRecvError};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Page {
    Exercises,
    Snapshots,
    External,
}

impl Page {
    pub(crate) const ALL: [(Self, &'static str); 3] = [
        (Self::Exercises, "演習"),
        (Self::Snapshots, "スナップショット"),
        (Self::External, "外部診断"),
    ];
}

#[derive(Default)]
pub(crate) struct LabWindow {
    page: Option<Page>,
    exercise: Option<Exercise>,
    hint_count: usize,
    before_exercise: Option<Snapshot>,
    exercise_start: Option<Snapshot>,
    job: Option<Receiver<Result<Vec<Check>, String>>>,
    checks: Vec<Check>,
    snapshots: Vec<Snapshot>,
    snapshot_name: String,
    comparison: Option<Comparison>,
    external_filter: String,
    external_protocol: Option<bool>,
    external_direction: Option<bool>,
}

impl LabWindow {
    /// Add a snapshot read from a file (any platform's file picker).
    pub(crate) fn import_snapshot(&mut self, opened: crate::files::Opened) -> Result<(), String> {
        let result = opened.and_then(|(_, _, json)| serde_json::from_str::<Snapshot>(&json).map_err(|e| e.to_string()));
        match result {
            Ok(snapshot) => {
                self.snapshots.push(snapshot);
                Ok(())
            }
            Err(error) => Err(format!("スナップショットを読み込めませんでした: {error}")),
        }
    }

    /// Close the window; true if it was open.
    pub(crate) fn close(&mut self) -> bool {
        self.page.take().is_some()
    }

    pub(crate) fn open(&mut self, page: Page) {
        self.page = Some(page);
    }

    pub(crate) fn leave_exercise(&mut self) {
        self.exercise = None;
        self.exercise_start = None;
        self.hint_count = 0;
        self.job = None;
        self.checks.clear();
        self.comparison = None;
    }

    pub(crate) fn show(&mut self, root: &mut egui::Ui, app: &mut YyApp) {
        if let Some(job) = &self.job {
            match job.try_recv() {
                Ok(result) => {
                    self.job = None;
                    match result {
                        Ok(checks) => self.checks = checks,
                        Err(e) => app.status = format!("採点できませんでした: {e}"),
                    }
                }
                Err(TryRecvError::Disconnected) => {
                    self.job = None;
                    app.status = "採点処理が終了しました。再度実行できます。".into();
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        let Some(page) = self.page else { return };
        let mut open = true;
        let window = egui::Window::new(Page::ALL.iter().find(|(p, _)| *p == page).unwrap().1)
            .id(egui::Id::unique("lab-window"))
            .open(&mut open)
            .default_size([620.0, 390.0])
            .max_width(root.ctx().content_rect().width() * 0.86)
            .max_height(root.ctx().content_rect().height() * 0.8);
        crate::util::phone_window(window, root.ctx())
            .show(root.ctx(), |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("lab-content")
                    .show(ui, |ui| match page {
                        Page::Exercises => self.exercises(ui, app),
                        Page::Snapshots => self.snapshots(ui, app),
                        Page::External => self.external(ui, app),
                    });
            });
        if !open {
            self.page = None;
        }
    }

    fn exercises(&mut self, ui: &mut egui::Ui, app: &mut YyApp) {
        for exercise in Exercise::ALL {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .selectable_label(self.exercise == Some(exercise), exercise.title())
                    .clicked()
                    && self.exercise != Some(exercise)
                {
                    self.start(exercise, app);
                }
            });
        }
        if let Some(previous) = &self.before_exercise {
            if ui.button("演習の前に開いていた構成に戻る").clicked() {
                if previous.restore(app) {
                    self.before_exercise = None;
                    self.leave_exercise();
                }
                return;
            }
        }
        let Some(exercise) = self.exercise else {
            return;
        };
        ui.separator();
        ui.label(exercise.objective());
        ui.horizontal_wrapped(|ui| {
            if ui.button("演習用ターミナル").clicked() {
                let device = exercise.terminal_device(&lock(&app.shared).net);
                if let Some(device) = device {
                    app.terminal.open(device);
                } else {
                    app.status = "演習用端末が見つかりません".into();
                }
            }
            if ui.button("最初から").clicked() {
                self.start(exercise, app);
            }
            if ui
                .add_enabled(
                    self.hint_count < exercise.hints().len(),
                    egui::Button::new("ヒントを表示"),
                )
                .clicked()
            {
                self.hint_count += 1;
            }
            if ui
                .add_enabled(self.job.is_none(), egui::Button::new("現在の設定で採点"))
                .clicked()
            {
                let json = lock(&app.shared).net.config_json();
                let (sender, receiver) = mpsc::channel();
                let grade = move || {
                    let _ = sender.send(Network::from_json(&json).map(|net| exercise.grade(net)));
                };
                // the browser has no threads: grade on the UI thread there
                let spawned = if crate::WEB {
                    grade();
                    Ok(())
                } else {
                    std::thread::Builder::new().name("exercise-grader".into()).spawn(grade).map(drop)
                };
                match spawned {
                    Ok(_) => {
                        self.checks.clear();
                        self.job = Some(receiver);
                    }
                    Err(e) => app.status = format!("採点を開始できませんでした: {e}"),
                }
            }
        });
        if exercise == Exercise::Ospf {
            let mut state = lock(&app.shared);
            if let Some(id) = exercise.fault_link(&state.net) {
                let link = state.net.links.get_mut(&id).unwrap();
                let label = if link.up {
                    "R1–R2 を切断"
                } else {
                    "R1–R2 を再接続"
                };
                if ui.button(label).clicked() {
                    link.up = !link.up;
                    app.selected = Selection::Link(id);
                    app.status = label.into();
                }
            }
        }
        for (i, hint) in exercise.hints().iter().take(self.hint_count).enumerate() {
            ui.label(format!("{}. {hint}", i + 1));
        }
        if self.job.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("採点開始時の設定で通信を確認しています");
            });
        } else if !self.checks.is_empty() {
            ui.separator();
            ui.strong(format!(
                "採点結果  {}/{}",
                self.checks.iter().filter(|c| c.passed).count(),
                self.checks.len()
            ));
            for check in &self.checks {
                ui.horizontal_wrapped(|ui| {
                    let (text, color) = if check.passed {
                        ("達成", Color32::DARK_GREEN)
                    } else {
                        ("未達成", Color32::DARK_RED)
                    };
                    ui.label(RichText::new(text).color(color).strong());
                    ui.strong(check.label);
                    ui.label(&check.detail);
                });
            }
        }
    }

    fn start(&mut self, exercise: Exercise, app: &mut YyApp) {
        if self.exercise.is_none() {
            self.before_exercise = Some(Snapshot::capture(app, "演習開始前".into(), &[]));
        }
        let net = exercise.build();
        {
            let mut state = lock(&app.shared);
            state.bridge_on = false;
            state.running = true;
        }
        app.replace_network(net);
        app.pan = egui::Vec2::ZERO;
        app.zoom = 0.85;
        app.file = None;
        app.status = exercise.title().into();
        self.leave_exercise();
        self.exercise = Some(exercise);
        let mut start = Snapshot::capture(app, "演習開始時".into(), &[]);
        start.exercise = Some(exercise);
        self.exercise_start = Some(start);
    }

    fn snapshots(&mut self, ui: &mut egui::Ui, app: &mut YyApp) {
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.snapshot_name)
                    .hint_text("スナップショット名")
                    .char_limit(80),
            );
            if ui
                .add_enabled(
                    self.snapshots.len() < 24,
                    egui::Button::new("現在の設定と通信結果を保存"),
                )
                .clicked()
            {
                let label = self.snapshot_name.trim();
                let name = if label.is_empty() {
                    format!("t = {} s", fmt_time(lock(&app.shared).net.rt.now))
                } else {
                    label.to_string()
                };
                let mut snapshot = Snapshot::capture(app, name, &self.checks);
                snapshot.exercise = self.exercise;
                self.snapshots.push(snapshot);
                self.snapshot_name.clear();
            }
            if ui
                .add_enabled(
                    self.snapshots.len() < 24,
                    egui::Button::new("ファイルから読み込む"),
                )
                .clicked()
            {
                // desktop: read now; web / Android: delivered later
                // through FileIo::ui and import_snapshot
                app.files.opening_snapshot = true;
                if let Some(opened) = app.files.open_json() {
                    app.files.opening_snapshot = false;
                    if let Err(error) = self.import_snapshot(opened) {
                        app.status = error;
                    }
                }
            }
        });
        ui.label("保存した設定と通信結果を現在の状態と比較できます。設定を復元するとシミュレーションは初期化されます。");
        let mut remove = None;
        let mut restored = None;
        for (index, snapshot) in self
            .exercise_start
            .iter()
            .map(|s| (None, s))
            .chain(self.snapshots.iter().enumerate().map(|(i, s)| (Some(i), s)))
        {
            ui.push_id(index, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(&snapshot.name);
                    if ui.small_button("現在と比較").clicked() {
                        self.comparison = Some(Comparison::new(
                            snapshot,
                            Snapshot::capture(app, "現在".into(), &self.checks),
                        ));
                    }
                    if ui.small_button("設定を復元").clicked() && snapshot.restore(app) {
                        restored = Some(snapshot.exercise);
                    }
                    if ui.small_button("書き出し").clicked() {
                        snapshot.export(app);
                    }
                    if let Some(index) = index {
                        if ui.small_button("削除").clicked() {
                            remove = Some(index);
                        }
                    }
                });
            });
        }
        if let Some(index) = remove {
            self.snapshots.remove(index);
        }
        if let Some(exercise) = restored {
            if self.exercise != exercise {
                self.exercise = exercise;
                self.exercise_start = None;
                self.hint_count = 0;
            }
            self.job = None;
            self.checks.clear();
            self.comparison = None;
        }
        if let Some(comparison) = &self.comparison {
            ui.separator();
            comparison.show(ui);
        }
    }

    fn external(&mut self, ui: &mut egui::Ui, app: &mut YyApp) {
        if crate::WEB {
            ui.label(egui::RichText::new("Web版はブラウザから実 OS のソケットを使えないため、外部接続 (公開・外向き中継・プライベートエンドポイント) はありません。ここには仮想ネットワーク内の NAT・名前解決・経路のログだけが表示されます。").color(egui::Color32::from_rgb(170, 90, 20)));
            ui.separator();
        }
        let (enabled, flows, logs) = {
            let state = lock(&app.shared);
            let flows = state
                .net
                .rt
                .external_monitor
                .flows()
                .map(|f| {
                    (
                        state
                            .net
                            .devices
                            .get(&f.device)
                            .map_or("?", |d| d.name.as_str())
                            .to_string(),
                        f.clone(),
                    )
                })
                .collect::<Vec<_>>();
            let logs = state
                .net
                .rt
                .logs
                .iter()
                .rev()
                .take(600)
                .filter(|l| {
                    l.layer == Layer::Nat
                        || l.text.starts_with("DNS")
                        || l.text.contains("名前解決")
                        || (l.layer == Layer::L3
                            && (l.text.starts_with("ルーティング:")
                                || l.text.contains("経路")
                                || l.text.contains("ルートがない")
                                || l.text.contains("到達不能")))
                })
                .take(60)
                .map(|l| {
                    let name = l
                        .device
                        .and_then(|id| state.net.devices.get(&id))
                        .map_or("?", |d| d.name.as_str());
                    (
                        l.trace,
                        name.to_string(),
                        format!("{} s  {name} · {}", fmt_time(l.time), l.text),
                    )
                })
                .collect::<Vec<_>>();
            (state.bridge_on, flows, logs)
        };
        ui.horizontal_wrapped(|ui| {
            ui.strong(if enabled {
                "外部接続 ON"
            } else {
                "外部接続 OFF"
            });
            ui.add(
                egui::TextEdit::singleline(&mut self.external_filter)
                    .hint_text("機器名・アドレス・状態"),
            );
            if ui.small_button("通信履歴を消去").clicked() {
                lock(&app.shared).net.rt.external_monitor.clear();
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.external_protocol, None, "全プロトコル");
            ui.selectable_value(&mut self.external_protocol, Some(false), "TCP");
            ui.selectable_value(&mut self.external_protocol, Some(true), "UDP");
            ui.separator();
            ui.selectable_value(&mut self.external_direction, None, "両方向");
            ui.selectable_value(&mut self.external_direction, Some(true), "外向き");
            ui.selectable_value(&mut self.external_direction, Some(false), "外部公開");
        });
        let filter = self.external_filter.trim().to_lowercase();
        let filtered: Vec<_> = flows
            .iter()
            .filter(|(name, f)| {
                self.external_protocol.is_none_or(|v| v == f.udp)
                    && self.external_direction.is_none_or(|v| v == f.outbound)
                    && (filter.is_empty()
                        || name.to_lowercase().contains(&filter)
                        || f.peer.to_string().contains(&filter)
                        || f.virtual_addr
                            .is_some_and(|a| a.to_string().contains(&filter))
                        || f.status.to_lowercase().contains(&filter))
            })
            .collect();
        ui.label(format!("実OSの送受信ペイロード・{} 件", filtered.len()));
        egui::ScrollArea::both()
            .id_salt("external-flows")
            .max_height(250.0)
            .show_rows(ui, 47.0, filtered.len(), |ui, range| {
                for i in range {
                    let (name, flow) = filtered[i];
                    ui.vertical(|ui| {
                        ui.label(format!(
                            "{name} {}  {}  {}  {}",
                            flow.virtual_addr.map(|a| a.to_string()).unwrap_or_default(),
                            if flow.outbound { "→" } else { "←" },
                            flow.peer,
                            if flow.udp { "UDP" } else { "TCP" },
                        ));
                        let messages = if flow.udp {
                            format!(
                                "  ·  データグラム {}/{}",
                                flow.sent_messages, flow.received_messages
                            )
                        } else {
                            String::new()
                        };
                        ui.label(format!(
                            "送信 {} B / 受信 {} B{messages}  ·  {}  ·  {} s",
                            flow.sent_bytes,
                            flow.received_bytes,
                            flow.status,
                            fmt_time(flow.updated)
                        ));
                    });
                    ui.separator();
                }
            });
        egui::CollapsingHeader::new("仮想側の経路・NAT・DNS")
            .default_open(true)
            .show(ui, |ui| {
                for (trace, name, line) in logs {
                    if filter.is_empty()
                        || name.to_lowercase().contains(&filter)
                        || line.to_lowercase().contains(&filter)
                    {
                        if let Some(id) = trace {
                            if ui.link(line).clicked() {
                                app.bottom_tab = crate::app::BottomTab::Packets;
                                app.selected_trace = Some(id);
                            }
                        } else {
                            ui.label(line);
                        }
                    }
                }
            });
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Snapshot {
    name: String,
    config: Value,
    observations: BTreeMap<String, String>,
    #[serde(default)]
    exercise: Option<Exercise>,
}

impl Snapshot {
    fn capture(app: &YyApp, name: String, checks: &[Check]) -> Self {
        let state = lock(&app.shared);
        let mut observations = BTreeMap::new();
        for dev in state.net.devices.values() {
            if let (Some(command), Some(ip)) = (state.net.command_trace(dev.id), &dev.ip) {
                let output = ip.rt.terminal.transcript();
                let lines: Vec<_> = output.lines().rev().take(4).collect();
                observations.insert(
                    format!("{} · {}", dev.name, dev.id),
                    format!(
                        "{}\n{}",
                        command.command,
                        lines.into_iter().rev().collect::<Vec<_>>().join("\n")
                    ),
                );
            }
        }
        for check in checks {
            observations.insert(
                format!("採点 · {}", check.label),
                format!(
                    "{}  {}",
                    if check.passed { "達成" } else { "未達成" },
                    check.detail
                ),
            );
        }
        let mut config: Value = serde_json::from_str(&state.net.config_json()).unwrap_or(Value::Null);
        if let Some(devices) = config.get_mut("devices").and_then(Value::as_object_mut) {
            for device in devices.values_mut() {
                if let Some(ifaces) = device
                    .pointer_mut("/ip/ifaces")
                    .and_then(Value::as_array_mut)
                {
                    for iface in ifaces {
                        if iface.get("dhcp_client").and_then(Value::as_bool) == Some(true) {
                            iface["addr"] = Value::Null;
                        }
                    }
                }
            }
        }
        Self {
            name,
            config,
            observations,
            exercise: None,
        }
    }

    fn restore(&self, app: &mut YyApp) -> bool {
        match Network::from_json(&self.config.to_string()) {
            Ok(net) => {
                lock(&app.shared).bridge_on = false;
                app.replace_network(net);
                app.file = None;
                app.status = format!("「{}」の設定を復元しました", self.name);
                true
            }
            Err(err) => {
                app.status = format!("設定を復元できませんでした: {err}");
                false
            }
        }
    }

    fn export(&self, app: &mut YyApp) {
        let contents = match serde_json::to_vec_pretty(self) {
            Ok(contents) => contents,
            Err(error) => {
                app.status = format!("スナップショットを書き出せませんでした: {error}");
                return;
            }
        };
        let result = app.files.save("snapshot.yysnapshot.json", ("スナップショット", "json"), &contents, None, true);
        app.status = match result {
            None => return,
            Some(Ok((to, _))) => format!("「{}」を {to} に書き出しました", self.name),
            Some(Err(error)) => format!("スナップショットを書き出せませんでした: {error}"),
        };
    }
}

struct Change {
    path: String,
    before: String,
    after: String,
}

struct Comparison {
    name: String,
    config: Vec<Change>,
    observations: Vec<Change>,
}

impl Comparison {
    fn new(before: &Snapshot, after: Snapshot) -> Self {
        let mut config = Vec::new();
        diff("", Some(&before.config), Some(&after.config), &mut config);
        let keys: BTreeSet<_> = before
            .observations
            .keys()
            .chain(after.observations.keys())
            .collect();
        let observations = keys
            .into_iter()
            .filter_map(|key| {
                let a = before.observations.get(key);
                let b = after.observations.get(key);
                (a != b).then(|| Change {
                    path: key.clone(),
                    before: a.cloned().unwrap_or_else(|| "記録なし".into()),
                    after: b.cloned().unwrap_or_else(|| "記録なし".into()),
                })
            })
            .collect();
        Self {
            name: before.name.clone(),
            config,
            observations,
        }
    }

    fn show(&self, ui: &mut egui::Ui) {
        ui.strong(format!("{} → 現在", self.name));
        for (title, changes) in [
            ("設定差分", &self.config),
            ("通信結果の差分", &self.observations),
        ] {
            egui::CollapsingHeader::new(format!("{title} · {} 件", changes.len()))
                .default_open(true)
                .show(ui, |ui| {
                    for change in changes.iter().take(300) {
                        ui.monospace(&change.path);
                        ui.columns(2, |cols| {
                            cols[0].label(&change.before);
                            cols[1].label(&change.after);
                        });
                        ui.separator();
                    }
                    if changes.len() > 300 {
                        ui.label("表示は先頭 300 件です");
                    }
                });
        }
    }
}

fn diff(path: &str, a: Option<&Value>, b: Option<&Value>, rows: &mut Vec<Change>) {
    if a == b {
        return;
    }
    match (a, b) {
        (Some(Value::Object(a)), Some(Value::Object(b))) => {
            let keys: BTreeSet<_> = a.keys().chain(b.keys()).collect();
            for key in keys {
                let key_path = key.replace('~', "~0").replace('/', "~1");
                diff(&format!("{path}/{key_path}"), a.get(key), b.get(key), rows);
            }
        }
        (Some(Value::Array(a)), Some(Value::Array(b))) => {
            for index in 0..a.len().max(b.len()) {
                diff(&format!("{path}/{index}"), a.get(index), b.get(index), rows);
            }
        }
        _ => {
            let short = |value: Option<&Value>| {
                value.map_or_else(
                    || "なし".into(),
                    |v| {
                        let value = v.to_string();
                        let mut chars = value.chars();
                        let mut text: String = chars.by_ref().take(240).collect();
                        if chars.next().is_some() {
                            text.push('…');
                        }
                        text
                    },
                )
            };
            rows.push(Change {
                path: path.into(),
                before: short(a),
                after: short(b),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Shared;
    use std::sync::{Arc, Mutex};

    #[test]
    fn snapshot_round_trips_and_compares_configuration_and_terminal_results() {
        let network = Exercise::Dns.build();
        let device = Exercise::Dns.terminal_device(&network).unwrap();
        let link = *network.links.keys().next().unwrap();
        let shared = Arc::new(Mutex::new(Shared {
            net: network,
            running: false,
            speed: 1.0,
            skip_idle: true,
            bridge_on: false,
            hurry: false,
        }));
        let mut app = YyApp::with_context(&egui::Context::default(), shared.clone());
        let before = Snapshot::capture(&app, "開始".into(), &[]);
        let saved: Snapshot =
            serde_json::from_slice(&serde_json::to_vec(&before).unwrap()).unwrap();
        {
            let mut state = lock(&shared);
            state.net.links.get_mut(&link).unwrap().loss_percent = 5.0;
            state.net.terminal_command(device, "hostname");
        }
        let changes = Comparison::new(&saved, Snapshot::capture(&app, "現在".into(), &[]));
        assert!(changes
            .config
            .iter()
            .any(|row| row.path.ends_with("/loss_percent") && row.after == "5.0"));
        assert!(changes
            .observations
            .iter()
            .any(|row| row.after.contains("hostname")));
        assert!(saved.restore(&mut app));
        let state = lock(&shared);
        assert_eq!(state.net.links[&link].loss_percent, 0.0);
        assert!(state.net.command_trace(device).is_none());
    }

    #[test]
    fn lab_pages_and_route_window_render_in_the_desktop_context() {
        let net = Exercise::Dns.build();
        let device = Exercise::Dns.terminal_device(&net).unwrap();
        let shared = Arc::new(Mutex::new(Shared {
            net,
            running: false,
            speed: 1.0,
            skip_idle: true,
            bridge_on: false,
            hurry: false,
        }));
        let ctx = egui::Context::default();
        let mut app = YyApp::with_context(&ctx, shared.clone());
        let mut lab = LabWindow::default();
        lab.start(Exercise::Dns, &mut app);
        let mut route = crate::route_view::RouteWindow::default();
        {
            let mut state = lock(&shared);
            state.net.terminal_command(device, "dig https.web.test A");
            state.net.advance_to(netsim_core::SEC);
            route.open(&state.net, device);
        }
        for (page, _) in Page::ALL {
            lab.open(page);
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 600.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    lab.show(ui, &mut app);
                    route.show(ui, &shared);
                },
            );
            assert!(!output.shapes.is_empty());
            output.textures_delta.clear();
        }
    }
}
