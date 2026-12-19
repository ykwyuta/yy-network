use crate::app::{BottomTab, Selection, YyApp};
use crate::lock;
use crate::util;
use eframe::egui::{self, Color32, RichText};
use netsim_core::network::{Layer, TraceStatus};
use netsim_core::{fmt_time, Network};

pub fn show(app: &mut YyApp, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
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
        if ui.button("クリア").clicked() {
            lock(&app.shared).net.clear_trace();
            app.selected_trace = None;
        }
    });
    ui.separator();
    let shared = app.shared.clone();
    let s = lock(&shared);
    let net = &s.net;
    match app.bottom_tab {
        BottomTab::Packets => {
            ui.columns(2, |cols| {
                packet_list(app, &mut cols[0], net);
                packet_detail(app, &mut cols[1], net);
            });
        }
        BottomTab::Log => log_list(app, ui, net),
    }
}

fn name(net: &Network, d: u32, p: usize) -> String {
    net.devices.get(&d).map(|dv| format!("{}:{}", dv.name, dv.ports.get(p).map(|x| x.name.as_str()).unwrap_or("?"))).unwrap_or("?".into())
}

fn packet_list(app: &mut YyApp, ui: &mut egui::Ui, net: &Network) {
    let filter = app.trace_filter.to_lowercase();
    let rows: Vec<&netsim_core::TraceRecord> = net
        .rt
        .trace
        .iter()
        .filter(|t| t.link != 0)
        .filter(|t| !app.hide_keepalive || !t.frame.is_keepalive())
        .filter(|t| match app.selected {
            _ if !app.trace_only_selected => true,
            Selection::Device(d) => t.from.0 == d || t.to.0 == d,
            Selection::Link(l) => t.link == l,
            Selection::None => true,
        })
        .filter(|t| {
            filter.is_empty() || {
                let s = t.frame.summary().to_lowercase();
                let c = util::proto_label(t.frame.class()).to_lowercase();
                filter.split_whitespace().all(|w| s.contains(w) || c.contains(w) || name(net, t.from.0, t.from.1).to_lowercase().contains(w) || name(net, t.to.0, t.to.1).to_lowercase().contains(w))
            }
        })
        .collect();
    let row_h = 18.0;
    let mut sa = egui::ScrollArea::vertical().auto_shrink([false, false]).id_salt("plist");
    if app.follow_trace {
        sa = sa.stick_to_bottom(true);
    }
    sa.show_rows(ui, row_h, rows.len(), |ui, range| {
        for t in &rows[range] {
            let sel = app.selected_trace == Some(t.id);
            let col = util::proto_color(t.frame.class());
            let status = match &t.status {
                TraceStatus::InFlight => "→",
                TraceStatus::Delivered => "✔",
                TraceStatus::Dropped(_) => "✖",
            };
            let txt = format!(
                "{:>6} {} {} {} → {}  {}",
                t.id,
                fmt_time(t.t_start),
                status,
                name(net, t.from.0, t.from.1),
                name(net, t.to.0, t.to.1),
                t.frame.summary()
            );
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 4.5, col);
                let resp = ui.add(egui::Button::selectable(sel, RichText::new(txt).monospace().size(11.5)).truncate());
                if resp.clicked() {
                    app.selected_trace = Some(t.id);
                    app.follow_trace = false;
                }
            });
        }
    });
}

fn packet_detail(app: &mut YyApp, ui: &mut egui::Ui, net: &Network) {
    let Some(id) = app.selected_trace else {
        ui.label(RichText::new("パケットを選択すると、各層のヘッダ・経路・各機器の処理内容が表示されます。").weak());
        return;
    };
    let Some(t) = net.trace_get(id) else {
        ui.label("(古いパケットのため削除されました)");
        return;
    };
    egui::ScrollArea::vertical().auto_shrink([false, false]).id_salt("pdetail").show(ui, |ui| {
        ui.label(RichText::new(format!("#{}  {}", t.id, t.frame.summary())).strong());
        ui.label(format!(
            "{} → {}   送信 {} s / 到着 {} s",
            name(net, t.from.0, t.from.1),
            name(net, t.to.0, t.to.1),
            fmt_time(t.t_start),
            fmt_time(t.t_end)
        ));
        if let TraceStatus::Dropped(r) = &t.status {
            ui.colored_label(Color32::RED, format!("破棄: {r}"));
        }

        egui::CollapsingHeader::new("因果チェーン (このフレームが送信されるきっかけになったフレーム)").default_open(true).show(ui, |ui| {
            for pid in net.trace_path(id) {
                if let Some(p) = net.trace_get(pid) {
                    let me = pid == id;
                    let line = format!(
                        "#{pid} {} → {}  {}",
                        name(net, p.from.0, p.from.1),
                        name(net, p.to.0, p.to.1),
                        p.frame.summary()
                    );
                    let txt = RichText::new(line).monospace().size(11.0);
                    if ui.selectable_label(me, if me { txt.strong() } else { txt }).clicked() {
                        app.selected_trace = Some(pid);
                    }
                }
            }
            // what happened next: frames caused by this one
            let next: Vec<_> = net.rt.trace.iter().filter(|x| x.cause == Some(id)).take(20).collect();
            if !next.is_empty() {
                ui.label(RichText::new("↳ 受信した機器が次に送信したフレーム:").small());
                for n in next {
                    let line = format!("  #{} {} → {}  {}", n.id, name(net, n.from.0, n.from.1), name(net, n.to.0, n.to.1), n.frame.summary());
                    if ui.selectable_label(false, RichText::new(line).monospace().size(11.0)).clicked() {
                        app.selected_trace = Some(n.id);
                    }
                }
            }
        });

        egui::CollapsingHeader::new(format!(
            "受信機器 {} の処理",
            net.devices.get(&t.to.0).map(|d| d.name.as_str()).unwrap_or("?")
        ))
        .default_open(true)
        .show(ui, |ui| {
            let logs: Vec<_> = net.rt.logs.iter().filter(|l| l.trace == Some(id)).collect();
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
    let rows: Vec<_> = net
        .rt
        .logs
        .iter()
        .filter(|l| app.log_layers.contains(&l.layer))
        .filter(|l| match (app.log_only_selected, app.selected) {
            (true, Selection::Device(d)) => l.device == Some(d),
            _ => true,
        })
        .collect();
    egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).id_salt("logs").show_rows(ui, 18.0, rows.len(), |ui, range| {
        for l in &rows[range] {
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
