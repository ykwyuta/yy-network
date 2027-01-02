use crate::{lock, SharedRef};
use eframe::egui::{self, Color32, RichText};
use netsim_core::observability::Direction;
use netsim_core::{fmt_time, DeviceId, Layer, Network, TraceStatus};
use std::collections::HashMap;

#[derive(Default)]
pub(crate) struct RouteWindow {
    selected: Option<DeviceId>,
    command: String,
    title: String,
    summary: String,
    outgoing: Vec<Hop>,
    incoming: Vec<Hop>,
    outgoing_page: usize,
    incoming_page: usize,
}

struct Hop {
    id: u64,
    description: String,
    notes: Vec<String>,
    dropped: bool,
}

impl RouteWindow {
    /// Close the window; true if it was open.
    pub(crate) fn close(&mut self) -> bool {
        self.selected.take().is_some()
    }

    pub(crate) fn open(&mut self, net: &Network, id: DeviceId) {
        let Some(device) = net.devices.get(&id) else {
            return;
        };
        let Some(command) = net.command_trace(id) else {
            return;
        };
        self.selected = Some(id);
        self.title = device.name.clone();
        self.command = command.command.clone();
        self.outgoing.clear();
        self.incoming.clear();
        self.outgoing_page = 0;
        self.incoming_page = 0;
        let hops = net.command_hops(id);
        let mut records: HashMap<_, Vec<_>> =
            hops.iter().map(|(id, _)| (*id, Vec::new())).collect();
        for log in &net.rt.logs {
            if let Some(notes) = log.trace.and_then(|trace| records.get_mut(&trace)) {
                if log.layer == Layer::Nat
                    || log.layer == Layer::Acl
                    || log.text.contains("破棄")
                    || log.text.contains("経路")
                    || log.text.starts_with("ルーティング:")
                    || log.text.contains("ルートがない")
                    || log.text.contains("転送不可")
                    || log.text.contains("送信不可")
                {
                    notes.push(format!("[{}] {}", log.layer.name(), log.text));
                }
            }
        }
        let name = |id| net.devices.get(&id).map_or("?", |d| d.name.as_str());
        for (id, direction) in hops {
            let Some(frame) = net.trace_get(id) else {
                continue;
            };
            let mut notes = records.remove(&id).unwrap_or_default();
            let dropped = if let TraceStatus::Dropped(reason) = &frame.status {
                notes.push(format!("破棄: {reason}"));
                true
            } else {
                false
            };
            let hop = Hop {
                id,
                description: format!(
                    "#{}  {} s  {} → {}  {}",
                    id,
                    fmt_time(frame.t_start),
                    name(frame.from.0),
                    name(frame.to.0),
                    frame.frame.summary()
                ),
                notes,
                dropped,
            };
            match direction {
                Direction::Request => self.outgoing.push(hop),
                Direction::Response => self.incoming.push(hop),
            }
        }
        self.summary = device
            .ip
            .as_ref()
            .map(|ip| {
                let transcript = ip.rt.terminal.transcript();
                let last: Vec<_> = transcript
                    .lines()
                    .rev()
                    .take_while(|line| !line.contains(" $ "))
                    .take(4)
                    .collect();
                last.into_iter().rev().collect::<Vec<_>>().join("\n")
            })
            .unwrap_or_default();
    }

    pub(crate) fn show(&mut self, root: &mut egui::Ui, shared: &SharedRef) -> Option<u64> {
        let id = self.selected?;
        let mut open = true;
        let mut selected = None;
        let window = egui::Window::new(format!("通信経路 · {}", self.title))
            .id(egui::Id::unique("terminal-route"))
            .default_size([780.0, 400.0])
            .max_width(root.ctx().content_rect().width() * 0.9)
            .max_height(root.ctx().content_rect().height() * 0.8);
        crate::util::phone_window(window, root.ctx())
            .open(&mut open)
            .show(root.ctx(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(&self.command);
                    if ui.small_button("最新の通信を表示").clicked() {
                        self.open(&lock(shared).net, id);
                    }
                });
                if !self.summary.is_empty() {
                    egui::CollapsingHeader::new("端末の応答")
                        .default_open(true)
                        .show(ui, |ui| {
                            ui.monospace(&self.summary);
                        });
                }
                ui.separator();
                egui::ScrollArea::both()
                    .id_salt("terminal-route-hops")
                    .show(ui, |ui| {
                        for (title, hops, page) in [
                            ("往路", &self.outgoing, &mut self.outgoing_page),
                            ("復路", &self.incoming, &mut self.incoming_page),
                        ] {
                            egui::CollapsingHeader::new(format!(
                                "{title} · {} フレーム",
                                hops.len()
                            ))
                            .default_open(true)
                            .show(ui, |ui| {
                                if hops.is_empty() {
                                    ui.label("記録されたフレームはありません");
                                }
                                const PAGE_SIZE: usize = 64;
                                let pages = hops.len().div_ceil(PAGE_SIZE);
                                if pages > 1 {
                                    ui.horizontal(|ui| {
                                        if ui
                                            .add_enabled(*page > 0, egui::Button::new("前へ"))
                                            .clicked()
                                        {
                                            *page -= 1;
                                        }
                                        ui.label(format!("{} / {pages}", *page + 1));
                                        if ui
                                            .add_enabled(
                                                *page + 1 < pages,
                                                egui::Button::new("次へ"),
                                            )
                                            .clicked()
                                        {
                                            *page += 1;
                                        }
                                    });
                                }
                                for hop in hops.iter().skip(*page * PAGE_SIZE).take(PAGE_SIZE) {
                                    let mut label = RichText::new(&hop.description).monospace();
                                    if hop.dropped {
                                        label = label.color(Color32::DARK_RED);
                                    }
                                    if ui.link(label).clicked() {
                                        selected = Some(hop.id);
                                    }
                                    for note in &hop.notes {
                                        ui.label(RichText::new(note).small());
                                    }
                                }
                            });
                        }
                    });
            });
        if !open {
            self.selected = None;
        }
        selected
    }
}
