use crate::{lock, SharedRef};
use eframe::egui::{self, Color32, RichText};
use netsim_core::device::DeviceId;
use std::collections::{HashMap, VecDeque};

#[derive(Default)]
pub struct TerminalWindow {
    device: Option<DeviceId>,
    inputs: HashMap<DeviceId, Input>,
    output: Option<(DeviceId, u64, String)>,
    focus: bool,
}

#[derive(Default)]
struct Input {
    text: String,
    history: VecDeque<String>,
    position: Option<usize>,
    draft: String,
}

impl Input {
    fn recall(&mut self, previous: bool) {
        if self.history.is_empty() {
            return;
        }
        if self.position.is_none() {
            if !previous {
                return;
            }
            self.draft = self.text.clone();
        }
        let position = self.position.unwrap_or(self.history.len());
        let next = if previous {
            position.saturating_sub(1)
        } else {
            position + 1
        };
        self.position = (next < self.history.len()).then_some(next);
        self.text = self
            .position
            .map(|i| self.history[i].clone())
            .unwrap_or_else(|| self.draft.clone());
    }

    fn submit(&mut self) -> Option<String> {
        let line = self.text.trim().to_string();
        self.text.clear();
        self.position = None;
        self.draft.clear();
        if line.is_empty() {
            return None;
        }
        if self.history.back() != Some(&line) {
            self.history.push_back(line.clone());
        }
        if self.history.len() > 50 {
            self.history.pop_front();
        }
        Some(line)
    }
}

impl TerminalWindow {
    pub fn open(&mut self, device: DeviceId) {
        self.device = Some(device);
        self.focus = true;
    }

    pub fn invalidate_output(&mut self) {
        self.output = None;
    }

    pub fn remove(&mut self, device: DeviceId) {
        self.inputs.remove(&device);
        if self.device == Some(device) {
            self.device = None;
            self.invalidate_output();
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui, shared: &SharedRef) -> Option<DeviceId> {
        let id = self.device?;
        let snapshot = {
            let shared = lock(shared);
            shared.net.devices.get(&id).and_then(|device| {
                let terminal = &device.ip.as_ref()?.rt.terminal;
                let revision = terminal.output_revision();
                if !self.output.as_ref().is_some_and(|(previous, version, _)| *previous == id && *version == revision) {
                    self.output = Some((id, revision, terminal.transcript()));
                }
                Some((
                    device.name.clone(),
                    terminal.busy,
                    terminal.capturing(),
                    shared.running,
                    shared.net.command_trace(id).is_some(),
                ))
            })
        };
        let Some((name, busy, capturing, running, has_trace)) = snapshot else {
            self.remove(id);
            return None;
        };
        let transcript = self.output.as_ref().map_or("", |(_, _, text)| text.as_str());
        let input = self.inputs.entry(id).or_default();
        let mut open = true;
        let mut submit = None;
        let mut clear = false;
        let mut stop = false;
        let mut route = false;
        let mut focus = std::mem::take(&mut self.focus);
        let editor_id = egui::Id::unique(("network-terminal-input", id));
        egui::Window::new(format!("ターミナル · {name}"))
            .id(egui::Id::unique("network-terminal"))
            .default_size([640.0, 400.0])
            .default_pos(ui.ctx().content_rect().center() - egui::vec2(320.0, 200.0))
            .min_size([330.0, 210.0])
            .max_height(ui.ctx().content_rect().height() * 0.8)
            .open(&mut open)
            .show(ui.ctx(), |ui| {
                ui.horizontal(|ui| {
                    if ui.small_button("コピー").clicked() {
                        ui.ctx().copy_text(transcript.to_string());
                    }
                    if ui.small_button("消去").clicked() {
                        clear = true;
                    }
                    route = ui.add_enabled(has_trace, egui::Button::new("通信経路")).clicked();
                    if capturing {
                        stop = ui.small_button("キャプチャ停止").clicked()
                            || (ui.memory(|m| m.has_focus(editor_id))
                                && ui.input_mut(|i| {
                                    i.consume_key(egui::Modifiers::CTRL, egui::Key::C)
                                }));
                    }
                    if busy {
                        ui.spinner();
                        ui.label(if running {
                            "実行中"
                        } else {
                            "シミュレーション一時停止中"
                        });
                    }
                });
                const INPUT_HEIGHT: f32 = 24.0;
                const OUTPUT_MARGIN: i8 = 10;
                let reserve =
                    INPUT_HEIGHT + 2.0 * f32::from(OUTPUT_MARGIN) + ui.spacing().item_spacing.y;
                let output_height = (ui.available_height() - reserve).max(120.0);
                egui::Frame::new()
                    .fill(Color32::from_rgb(24, 29, 37))
                    .inner_margin(OUTPUT_MARGIN)
                    .corner_radius(5)
                    .show(ui, |ui| {
                        egui::ScrollArea::both()
                            .stick_to_bottom(true)
                            .auto_shrink([false, false])
                            .max_height(output_height)
                            .show(ui, |ui| {
                                let console = if transcript.is_empty() {
                                    "help でコマンド一覧を表示"
                                } else {
                                    transcript
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(console)
                                            .monospace()
                                            .color(Color32::from_rgb(223, 232, 242)),
                                    )
                                    .selectable(true)
                                    .wrap_mode(egui::TextWrapMode::Extend),
                                );
                            });
                    });
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{name} $")).monospace());
                    let has_focus = ui.memory(|m| m.has_focus(editor_id));
                    if has_focus && !busy {
                        if ui
                            .input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp))
                        {
                            input.recall(true);
                        }
                        if ui.input_mut(|i| {
                            i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown)
                        }) {
                            input.recall(false);
                        }
                    }
                    let enter = has_focus && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let editor = ui.add_sized(
                        [(ui.available_width() - 70.0).max(80.0), INPUT_HEIGHT],
                        egui::TextEdit::singleline(&mut input.text)
                            .id(editor_id)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("コマンドを入力")
                            .char_limit(2048),
                    );
                    if focus {
                        editor.request_focus();
                        focus = false;
                    }
                    let clicked = ui.add_enabled(!busy, egui::Button::new("実行")).clicked();
                    if !busy && (enter || clicked) {
                        submit = input.submit();
                        editor.request_focus();
                    }
                });
            });
        if clear || stop || submit.is_some() {
            let mut shared = lock(shared);
            if let Some(ip) = shared.net.ip_mut(id) {
                if stop {
                    ip.rt.terminal.stop_capture();
                }
                if clear {
                    ip.rt.terminal.clear();
                }
            }
            if let Some(command) = submit {
                shared.net.terminal_command(id, &command);
            }
        }
        if !open {
            self.device = None;
        }
        route.then_some(id)
    }
}
