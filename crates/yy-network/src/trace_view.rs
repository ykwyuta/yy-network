use crate::app::{BottomTab, Selection, YyApp};
use crate::lock;
use crate::util;
use eframe::egui::{self, Color32, RichText};
use netsim_core::network::{Layer, TraceStatus};
use netsim_core::{fmt_time, Network, TraceRecord};
use std::collections::VecDeque;
use std::time::Duration;
use web_time::Instant;

#[derive(Default)]
pub struct PacketRows {
    terms: Vec<String>,
    hide_keepalive: bool,
    selection: SelectionFilter,
    revision: u64,
    next: u64,
    matches: VecDeque<u64>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum SelectionFilter {
    #[default]
    All,
    Device(u32),
    Link(u32),
}

impl PacketRows {
    fn update(&mut self, net: &Network, filter: &str, hide_keepalive: bool, selection: SelectionFilter) -> bool {
        let filter = filter.to_lowercase();
        let mut terms = filter.split_whitespace();
        let changed = !self.terms.iter().map(String::as_str).eq(&mut terms)
            || self.hide_keepalive != hide_keepalive || self.selection != selection
            || self.revision != net.rt.revision;
        let Some(front) = net.rt.trace.front() else {
            self.matches.clear();
            self.next = 0;
            return false;
        };
        let end = net.rt.trace.back().map_or(front.id, |last| last.id + 1);
        if changed || self.next > end {
            self.terms = filter.split_whitespace().map(str::to_string).collect();
            self.hide_keepalive = hide_keepalive;
            self.selection = selection;
            self.revision = net.rt.revision;
            self.next = front.id;
            self.matches.clear();
        }
        while self.matches.front().is_some_and(|id| *id < front.id) {
            self.matches.pop_front();
        }
        // Process only the new entries. A new query can span several frames.
        let deadline = Instant::now() + Duration::from_millis(2);
        self.next = self.next.max(front.id);
        while self.next < end && Instant::now() < deadline {
            let stop = (self.next + 32).min(end);
            for id in self.next..stop {
                if net.trace_get(id).is_some_and(|t| self.includes(net, t)) {
                    self.matches.push_back(id);
                }
            }
            self.next = stop;
        }
        self.next < end
    }

    fn includes(&self, net: &Network, t: &TraceRecord) -> bool {
        if t.link == 0 || (self.hide_keepalive && t.frame.is_keepalive()) {
            return false;
        }
        match self.selection {
            SelectionFilter::Device(id) if t.from.0 != id && t.to.0 != id => return false,
            SelectionFilter::Link(id) if t.link != id => return false,
            _ => {}
        }
        if self.terms.is_empty() {
            return true;
        }
        let summary = t.frame.summary().to_lowercase();
        let protocol = util::proto_label(t.frame.class()).to_lowercase();
        let mut endpoints = None;
        self.terms.iter().all(|term| {
            summary.contains(term) || protocol.contains(term) || {
                let (from, to) = endpoints.get_or_insert_with(|| {
                    (name(net, t.from.0, t.from.1).to_lowercase(), name(net, t.to.0, t.to.1).to_lowercase())
                });
                from.contains(term) || to.contains(term)
            }
        })
    }
}

pub fn show(app: &mut YyApp, ui: &mut egui::Ui) {
    // The controls must not widen the panel: everything below would follow
    // and be cut off at the right. Landscape phones have no height for a
    // second row; the portrait sheet does.
    if app.compact && !app.portrait {
        egui::ScrollArea::horizontal().id_salt("trace_controls").show(ui, |ui| ui.horizontal(|ui| controls(app, ui)));
    } else {
        ui.horizontal_wrapped(|ui| controls(app, ui));
    }
    ui.separator();
    match app.bottom_tab {
        // phone: the list, or the chosen packet with a way back to it
        BottomTab::Packets if app.compact => {
            if app.selected_trace.is_some() {
                if ui.button("← パケット一覧").clicked() {
                    app.selected_trace = None;
                } else {
                    packet_detail(app, ui);
                }
            } else {
                packet_list(app, ui);
            }
        }
        BottomTab::Packets => ui.columns(2, |cols| {
            packet_list(app, &mut cols[0]);
            packet_detail(app, &mut cols[1]);
        }),
        BottomTab::Log => {
            let shared = app.shared.clone();
            log_list(app, ui, &lock(&shared).net);
        }
    }
}

/// Tabs, filters and the clear button above the lists.
fn controls(app: &mut YyApp, ui: &mut egui::Ui) {
    ui.selectable_value(&mut app.bottom_tab, BottomTab::Packets, RichText::new("📦 パケット").strong());
    ui.selectable_value(&mut app.bottom_tab, BottomTab::Log, RichText::new("📝 イベントログ").strong());
    ui.separator();
    match app.bottom_tab {
        BottomTab::Packets => {
            ui.label("フィルタ");
            ui.add(egui::TextEdit::singleline(&mut app.trace_filter).desired_width(160.0).hint_text("例: TCP, 192.168.1.10, ARP"));
            ui.checkbox(&mut app.trace_only_selected, "選択中の機器/ケーブルのみ");
            ui.checkbox(&mut app.hide_keepalive, "定期制御を隠す").on_hover_text("STPの定期BPDU と OSPF Hello を一覧から隠します (キャンバス上には表示されます)");
            ui.checkbox(&mut app.follow_trace, "自動スクロール");
        }
        BottomTab::Log => {
            for l in Layer::ALL {
                let mut on = app.log_layers.contains(&l);
                if ui.checkbox(&mut on, RichText::new(l.name()).color(util::layer_color(l))).changed() {
                    if on {
                        app.log_layers.insert(l);
                    } else {
                        app.log_layers.remove(&l);
                    }
                }
            }
            ui.checkbox(&mut app.log_only_selected, "選択中の機器のみ");
        }
    }
    if ui.button("🔍 分析").on_hover_text("Wireshark のように、項目・バイト・会話・再送などを調べます").clicked() {
        app.capture.listen(&lock(&app.shared).net, netsim_core::analyze::Point::All);
    }
    if ui.button("クリア").clicked() {
        lock(&app.shared).net.clear_trace();
        app.selected_trace = None;
        app.trace_rows = PacketRows::default();
    }
}

fn name(net: &Network, d: u32, p: usize) -> String {
    net.devices.get(&d).map(|dv| format!("{}:{}", dv.name, dv.ports.get(p).map(|x| x.name.as_str()).unwrap_or("?"))).unwrap_or("?".into())
}

fn packet_list(app: &mut YyApp, ui: &mut egui::Ui) {
    let selection = match (app.trace_only_selected, app.selected) {
        (true, Selection::Device(id)) => SelectionFilter::Device(id),
        (true, Selection::Link(id)) => SelectionFilter::Link(id),
        _ => SelectionFilter::All,
    };
    let shared = app.shared.clone();
    let scanning = app.trace_rows.update(&lock(&shared).net, &app.trace_filter, app.hide_keepalive, selection);
    if scanning {
        ui.ctx().request_repaint();
    }
    let mut scroll = egui::ScrollArea::vertical().auto_shrink([false, false]).id_salt("plist");
    if app.follow_trace {
        scroll = scroll.stick_to_bottom(true);
    }
    let compact = app.compact;
    let row_height = if compact { 44.0 } else { 18.0 };
    scroll.show_rows(ui, row_height, app.trace_rows.matches.len(), |ui, range| {
        let rows: Vec<_> = {
            let state = lock(&shared);
            let net = &state.net;
            app.trace_rows.matches.range(range).map(|&id| net.trace_get(id).map(|t| {
                let status = match &t.status {
                    TraceStatus::InFlight => "→",
                    TraceStatus::Delivered => "✔",
                    TraceStatus::Dropped(_) => "✖",
                };
                let text = if compact {
                    // two short lines fit a phone better than one long one
                    format!(
                        "{status} {}  #{id} {}s\n{} → {}",
                        t.frame.summary(), fmt_time(t.t_start),
                        name(net, t.from.0, t.from.1),
                        name(net, t.to.0, t.to.1),
                    )
                } else {
                    format!(
                        "{:>6} {} {} {} → {}  {}",
                        id, fmt_time(t.t_start), status,
                        name(net, t.from.0, t.from.1),
                        name(net, t.to.0, t.to.1),
                        t.frame.summary()
                    )
                };
                (id, util::proto_color(t.frame.class()), text)
            })).collect()
        };
        for row in rows {
            let Some((id, color, text)) = row else {
                ui.allocate_space(egui::vec2(0.0, row_height));
                continue;
            };
            if compact {
                // two lines, each cut with "…" at the screen edge
                let selected = app.selected_trace == Some(id);
                let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), row_height - 4.0), egui::Sense::click());
                let bg = if selected {
                    ui.visuals().selection.bg_fill
                } else if resp.hovered() {
                    ui.visuals().widgets.hovered.weak_bg_fill
                } else {
                    Color32::TRANSPARENT
                };
                ui.painter().rect_filled(rect, 4.0, bg);
                ui.painter().circle_filled(egui::pos2(rect.left() + 9.0, rect.top() + 11.0), 5.0, color);
                let mut lines = text.splitn(2, '\n');
                let width = rect.width() - 26.0;
                for (k, (size, tint)) in [(14.0, ui.visuals().strong_text_color()), (12.5, ui.visuals().weak_text_color())].into_iter().enumerate() {
                    let mut job = egui::text::LayoutJob::single_section(
                        lines.next().unwrap_or("").to_string(),
                        egui::TextFormat { font_id: egui::FontId::proportional(size), color: tint, ..Default::default() },
                    );
                    job.wrap = egui::text::TextWrapping::truncate_at_width(width);
                    let galley = ui.painter().layout_job(job);
                    ui.painter().galley(egui::pos2(rect.left() + 20.0, rect.top() + 2.0 + k as f32 * 20.0), galley, tint);
                }
                if resp.clicked() {
                    app.selected_trace = Some(id);
                    app.follow_trace = false;
                }
                continue;
            }
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 4.5, color);
                let selected = app.selected_trace == Some(id);
                if ui.add(egui::Button::selectable(selected, RichText::new(text).monospace().size(11.5)).truncate()).clicked() {
                    app.selected_trace = Some(id);
                    app.follow_trace = false;
                }
            });
        }
    });
}

fn packet_detail(app: &mut YyApp, ui: &mut egui::Ui) {
    let Some(id) = app.selected_trace else {
        ui.label(RichText::new("パケットを選択すると、各層のヘッダ・経路・各機器の処理内容が表示されます。").weak());
        return;
    };
    let (t, source, destination, receiver, cause, next, logs) = {
        let state = lock(&app.shared);
        let net = &state.net;
        let Some(t) = net.trace_get(id) else {
            ui.label("(古いパケットのため削除されました)");
            return;
        };
        let label = |p: &TraceRecord| {
            format!("#{} {} → {}  {}", p.id, name(net, p.from.0, p.from.1), name(net, p.to.0, p.to.1), p.frame.summary())
        };
        let causes: Vec<_> = net.trace_path(id).into_iter().filter_map(|pid| net.trace_get(pid)).map(|p| (p.id, label(p))).collect();
        let next: Vec<_> = net.rt.trace.iter().filter(|p| p.cause == Some(id)).take(20).map(|p| (p.id, label(p))).collect();
        let logs: Vec<_> = net.rt.logs.iter().filter(|log| log.trace == Some(id)).cloned().collect();
        let receiver = net.devices.get(&t.to.0).map_or("?".into(), |d| d.name.clone());
        (t.clone(), name(net, t.from.0, t.from.1), name(net, t.to.0, t.to.1), receiver, causes, next, logs)
    };
    egui::ScrollArea::vertical().auto_shrink([false, false]).id_salt("pdetail").show(ui, |ui| {
        ui.label(RichText::new(format!("#{}  {}", t.id, t.frame.summary())).strong());
        if t.link != 0 && ui.button("🔍 パケット分析で開く").clicked() {
            let shared = app.shared.clone();
            app.capture.study(&lock(&shared).net, t.id);
        }
        ui.label(format!(
            "{} → {}   送信 {} s / 到着 {} s",
            source, destination,
            fmt_time(t.t_start),
            fmt_time(t.t_end)
        ));
        if let TraceStatus::Dropped(r) = &t.status {
            ui.colored_label(Color32::RED, format!("破棄: {r}"));
        }

        egui::CollapsingHeader::new("因果チェーン (このフレームが送信されるきっかけになったフレーム)").default_open(true).show(ui, |ui| {
            for (pid, line) in cause {
                let me = pid == id;
                let txt = RichText::new(line).monospace().size(11.0);
                if ui.selectable_label(me, if me { txt.strong() } else { txt }).clicked() {
                    app.selected_trace = Some(pid);
                }
            }
            if !next.is_empty() {
                ui.label(RichText::new("↳ 受信した機器が次に送信したフレーム:").small());
                for (id, line) in next {
                    if ui.selectable_label(false, RichText::new(line).monospace().size(11.0)).clicked() {
                        app.selected_trace = Some(id);
                    }
                }
            }
        });

        egui::CollapsingHeader::new(format!("受信機器 {receiver} の処理"))
        .default_open(true)
        .show(ui, |ui| {
            if logs.is_empty() {
                let msg = if t.status == TraceStatus::InFlight { "(まだ到着していません)" } else { "(記録なし)" };
                ui.label(RichText::new(msg).weak());
            }
            for l in logs {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("[{}]", l.layer.name())).monospace().color(util::layer_color(l.layer)));
                    ui.label(&l.text);
                });
            }
        });

        for (title, fields) in t.frame.layers() {
            egui::CollapsingHeader::new(RichText::new(&title).strong()).default_open(true).show(ui, |ui| {
                for f in fields {
                    ui.label(RichText::new(f).monospace().size(11.5));
                }
            });
        }
        egui::CollapsingHeader::new("16進ダンプ").default_open(false).show(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(t.frame.hex_dump()).monospace().size(11.0)).wrap_mode(egui::TextWrapMode::Extend));
        });
    });
}

fn log_list(app: &mut YyApp, ui: &mut egui::Ui, net: &Network) {
    let device = match (app.log_only_selected, app.selected) {
        (true, Selection::Device(d)) => Some(d),
        _ => None,
    };
    let rows: Option<Vec<_>> = (device.is_some() || app.log_layers.len() != Layer::ALL.len()).then(|| {
        net.rt.logs.iter().enumerate()
            .filter(|(_, log)| app.log_layers.contains(&log.layer))
            .filter(|(_, log)| device.is_none_or(|id| log.device == Some(id)))
            .map(|(index, _)| index)
            .collect()
    });
    let count = rows.as_ref().map_or(net.rt.logs.len(), Vec::len);
    egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).id_salt("logs").show_rows(ui, 18.0, count, |ui, range| {
        for index in range {
            let l = &net.rt.logs[rows.as_ref().map_or(index, |rows| rows[index])];
            ui.horizontal(|ui| {
                ui.label(RichText::new(fmt_time(l.time)).monospace().size(11.0).weak());
                ui.label(RichText::new(format!("{:<4}", l.layer.name())).monospace().size(11.0).color(util::layer_color(l.layer)));
                let dn = l.device.and_then(|d| net.devices.get(&d)).map(|d| d.name.clone()).unwrap_or("-".into());
                ui.label(RichText::new(format!("{dn:<10}")).monospace().size(11.0).strong());
                let r = ui.add(egui::Label::new(RichText::new(&l.text).size(12.0)).truncate().sense(egui::Sense::click()));
                if let Some(tid) = l.trace {
                    if r.on_hover_text("クリックでこのログの原因となったパケットを表示").clicked() {
                        app.selected_trace = Some(tid);
                        app.bottom_tab = BottomTab::Packets;
                    }
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsim_core::packet::{EtherPayload, IpPayload, Ipv4Packet, TcpFlags, TcpSegment};

    fn trace_fixture(count: u64) -> Network {
        let mut net = Network::new();
        let from = net.add_device(netsim_core::DeviceType::Server, [0.0, 0.0]);
        let to = net.add_device(netsim_core::DeviceType::Server, [0.0, 0.0]);
        net.devices.get_mut(&from).unwrap().name = "Sender".into();
        net.devices.get_mut(&to).unwrap().name = "Receiver".into();
        for id in 0..count {
            net.rt.trace.push_back(TraceRecord {
                id,
                link: if id % 2 == 0 { 1 } else { 2 },
                from: (from, 0),
                to: (to, 0),
                t_start: id,
                t_end: id + 1,
                status: TraceStatus::Delivered,
                cause: None,
                frame: netsim_core::EthernetFrame {
                    src: netsim_core::MacAddr::generate(from, 0),
                    dst: netsim_core::MacAddr::generate(to, 0),
                    vlan: None,
                    payload: EtherPayload::Ipv4(Ipv4Packet::new(
                        "192.0.2.1".parse().unwrap(),
                        "192.0.2.2".parse().unwrap(),
                        IpPayload::Tcp(TcpSegment {
                            src_port: 49000,
                            dst_port: 443,
                            seq: id as u32,
                            ack: 0,
                            flags: TcpFlags(TcpFlags::ACK),
                            window: 32_768,
                            mss: None,
                            payload: vec![0; 1024],
                        }),
                    )),
                },
            });
        }
        net
    }

    #[test]
    fn filter_updates_for_append_eviction_rename_and_selection() {
        let mut net = trace_fixture(10);
        let mut rows = PacketRows::default();
        let selection = SelectionFilter::Link(1);
        assert!(!rows.update(&net, "sender 192.0.2.2", true, selection));
        assert_eq!(rows.matches, [0, 2, 4, 6, 8]);

        let mut entry = net.rt.trace.back().unwrap().clone();
        entry.id = 10;
        entry.link = 1;
        net.rt.trace.push_back(entry);
        net.rt.trace.pop_front();
        assert!(!rows.update(&net, "sender 192.0.2.2", true, selection));
        assert_eq!(rows.matches, [2, 4, 6, 8, 10]);

        let from = net.rt.trace[0].from.0;
        net.devices.get_mut(&from).unwrap().name = "Renamed".into();
        net.rt.revision += 1;
        assert!(!rows.update(&net, "sender 192.0.2.2", true, selection));
        assert!(rows.matches.is_empty());
        assert!(!rows.update(&net, "renamed", true, SelectionFilter::Link(2)));
        assert_eq!(rows.matches, [1, 3, 5, 7, 9]);
    }

    #[test]
    fn large_trace_filter_matches_full_scan() {
        let net = trace_fixture(30_000);
        let query = "tcp receiver";
        let old_filter = || -> VecDeque<u64> {
            net.rt.trace.iter().filter(|t| {
                let summary = t.frame.summary().to_lowercase();
                let proto = util::proto_label(t.frame.class()).to_lowercase();
                query.split_whitespace().all(|word| {
                    summary.contains(word) || proto.contains(word)
                        || name(&net, t.from.0, t.from.1).to_lowercase().contains(word)
                        || name(&net, t.to.0, t.to.1).to_lowercase().contains(word)
                })
            }).map(|t| t.id).collect()
        };
        let mut baseline = Vec::new();
        for _ in 0..5 {
            let start = Instant::now();
            std::hint::black_box(old_filter());
            baseline.push(start.elapsed());
        }

        let mut rows = PacketRows::default();
        let cold = Instant::now();
        let mut slices = 1;
        while rows.update(&net, query, true, SelectionFilter::All) {
            slices += 1;
        }
        let cold = cold.elapsed();
        assert_eq!(rows.matches, old_filter());

        let mut cached = Vec::new();
        for _ in 0..100 {
            let start = Instant::now();
            assert!(!rows.update(&net, query, true, SelectionFilter::All));
            cached.push(start.elapsed());
        }
        baseline.sort_unstable();
        cached.sort_unstable();
        eprintln!(
            "30,000 packets: full scan median {:?}; cached median {:?}; query rebuild {:?} over {slices} slices",
            baseline[baseline.len() / 2], cached[cached.len() / 2], cold,
        );
    }

    #[test]
    fn a_narrow_panel_does_not_grow_beyond_its_width() {
        let shared = crate::new_shared("nat");
        let ctx = egui::Context::default();
        let mut app = YyApp::with_context(&ctx, shared);
        for tab in [BottomTab::Packets, BottomTab::Log] {
            for compact in [false, true] {
                app.bottom_tab = tab;
                app.compact = compact;
                let mut used = 0.0;
                for _ in 0..3 {
                    let input = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(420.0, 400.0))),
                        ..Default::default()
                    };
                    let mut output = ctx.run_ui(input, |ui| {
                        show(&mut app, ui);
                        used = ui.min_rect().right();
                    });
                    output.textures_delta.clear();
                }
                assert!(used <= 420.5, "compact: {compact}, used {used}");
            }
        }
    }
}
