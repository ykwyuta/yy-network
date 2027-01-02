use crate::{lock, SharedRef};
use eframe::egui::{self, Color32, RichText};
use netsim_core::device::DeviceId;
use std::collections::{HashMap, VecDeque};

/// Below this height (points) the window takes the whole visible area.
const TIGHT_HEIGHT: f32 = 260.0;

#[derive(Default)]
pub struct TerminalWindow {
    device: Option<DeviceId>,
    inputs: HashMap<DeviceId, Input>,
    output: Option<(DeviceId, u64, String)>,
    focus: bool,
    /// Squeezed into little height during the previous frame.
    tight: bool,
}

#[derive(Default)]
struct Input {
    text: String,
    history: VecDeque<String>,
    position: Option<usize>,
    draft: String,
    /// Lines of a pasted script still to run.
    queue: VecDeque<String>,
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

    /// Several lines at once (a script, a here-document): run them in turn,
    /// as a real terminal does. An unfinished last line stays in the field.
    fn paste(&mut self, text: &str) {
        let text = format!("{}{}", self.text, text.replace("\r\n", "\n"));
        let (lines, rest) = text.rsplit_once('\n').unwrap_or(("", &text));
        self.queue.extend(lines.lines().map(str::to_string));
        self.text = rest.to_string();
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
    /// Close the window; true if it was open.
    pub fn close(&mut self) -> bool {
        self.device.take().is_some()
    }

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
        let snapshot =
            {
                let shared = lock(shared);
                shared.net.devices.get(&id).and_then(|device| {
                    let terminal = &device.ip.as_ref()?.rt.terminal;
                    let revision = terminal.output_revision();
                    if !self.output.as_ref().is_some_and(|(previous, version, _)| {
                        *previous == id && *version == revision
                    }) {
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
        let transcript = self
            .output
            .as_ref()
            .map_or("", |(_, _, text)| text.as_str());
        let input = self.inputs.entry(id).or_default();
        let mut open = true;
        let mut submit = None;
        let mut clear = false;
        let mut stop = false;
        let mut route = false;
        let mut focus = std::mem::take(&mut self.focus);
        let editor_id = egui::Id::unique(("network-terminal-input", id));
        // Little height left, as above a phone's on-screen keyboard: use all of
        // it for the output and the input line.
        let screen = ui.ctx().content_rect();
        let tight = screen.height() < TIGHT_HEIGHT;
        let was_tight = std::mem::replace(&mut self.tight, tight);
        let mut window = egui::Window::new(format!("ターミナル · {name}"))
            .id(egui::Id::unique("network-terminal"))
            .default_size([640.0, 400.0])
            .default_pos(ui.ctx().content_rect().center() - egui::vec2(320.0, 200.0))
            .min_size([330.0, 210.0])
            .max_height(ui.ctx().content_rect().height() * 0.8)
            .open(&mut open);
        if tight {
            let margin = egui::vec2(2.0, ui.style().spacing.window_margin.sum().y + 2.0);
            window = window
                .title_bar(false)
                .fixed_rect(egui::Rect::from_min_size(
                    screen.min,
                    screen.size() - margin,
                ));
        } else if crate::util::is_phone(ui.ctx()) {
            // phone: fill the window area (set last, over the size limits)
            window = crate::util::phone_window(window, ui.ctx());
        } else if was_tight {
            // the window remembers the squeezed size: grow it back once
            window = window.min_size([
                (screen.width() * 0.6).clamp(330.0, 640.0),
                (screen.height() * 0.6).clamp(210.0, 400.0),
            ]);
        }
        window.show(ui.ctx(), |ui| {
            if !tight {
                ui.horizontal(|ui| {
                    if ui.small_button("コピー").clicked() {
                        ui.ctx().copy_text(transcript.to_string());
                    }
                    if ui.small_button("消去").clicked() {
                        clear = true;
                    }
                    route = ui
                        .add_enabled(has_trace, egui::Button::new("通信経路"))
                        .clicked();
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
            }
            const INPUT_HEIGHT: f32 = 24.0;
            const OUTPUT_MARGIN: i8 = 10;
            let reserve = INPUT_HEIGHT.max(ui.spacing().interact_size.y)
                + 2.0 * f32::from(OUTPUT_MARGIN)
                + ui.spacing().item_spacing.y;
            let output_height =
                (ui.available_height() - reserve).max(if tight { 24.0 } else { 120.0 });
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
                            // phone: long lines wrap instead of running off
                            // the narrow screen
                            let phone = crate::util::is_phone(ui.ctx());
                            let mut text = RichText::new(console)
                                .monospace()
                                .color(Color32::from_rgb(223, 232, 242));
                            if phone {
                                text = text.size(12.5);
                            }
                            ui.add(egui::Label::new(text).selectable(true).wrap_mode(if phone {
                                egui::TextWrapMode::Wrap
                            } else {
                                egui::TextWrapMode::Extend
                            }));
                        });
                });
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{name} $")).monospace());
                let has_focus = ui.memory(|m| m.has_focus(editor_id));
                if has_focus && !busy {
                    if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp)) {
                        input.recall(true);
                    }
                    if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown))
                    {
                        input.recall(false);
                    }
                }
                let enter = has_focus && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if has_focus {
                    let pasted = ui.input_mut(|i| {
                        let at = i.events.iter().position(
                            |e| matches!(e, egui::Event::Paste(t) if t.trim_end().contains('\n')),
                        )?;
                        match i.events.remove(at) {
                            egui::Event::Paste(t) => Some(t),
                            _ => None,
                        }
                    });
                    if let Some(text) = pasted {
                        input.paste(&text);
                    }
                }
                // no arrow keys on a phone: buttons recall the history
                let phone = crate::util::is_phone(ui.ctx());
                let buttons = match (tight, phone) {
                    (true, _) => 140.0,
                    (false, true) => 160.0,
                    (false, false) => 70.0,
                };
                let editor = ui.add_sized(
                    [
                        (ui.available_width() - buttons).max(80.0),
                        INPUT_HEIGHT,
                    ],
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
                if phone && !tight && !busy {
                    if ui.button("↑").on_hover_text("前のコマンド").clicked() {
                        input.recall(true);
                    }
                    if ui.button("↓").on_hover_text("次のコマンド").clicked() {
                        input.recall(false);
                    }
                }
                if !busy && submit.is_none() {
                    // the rest of a pasted script, one line at a time
                    submit = input.queue.pop_front();
                    if submit.is_some() {
                        ui.ctx().request_repaint();
                    }
                }
                if !busy && submit.is_none() && (enter || clicked) {
                    submit = input.submit();
                    editor.request_focus();
                }
                // puts the on-screen keyboard away; the title bar comes back
                if tight && ui.button("完了").clicked() {
                    editor.surrender_focus();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Shared;
    use std::sync::{Arc, Mutex};

    #[test]
    fn above_a_keyboard_the_input_stays_visible_and_the_keyboard_can_be_closed() {
        let mut net = netsim_core::Network::new();
        let id = net.add_device(netsim_core::device::DeviceType::Pc, [0.0, 0.0]);
        let shared = Arc::new(Mutex::new(Shared {
            net,
            running: false,
            speed: 1.0,
            skip_idle: true,
            bridge_on: false,
            hurry: false,
        }));
        let ctx = egui::Context::default();
        let mut app = crate::YyApp::with_context(&ctx, shared.clone());
        ctx.all_styles_mut(|s| s.spacing.interact_size = egui::vec2(44.0, 34.0));
        app.terminal.open(id);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(840.0, 140.0));
        let mut frame = |events| {
            let input = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                app.terminal.show(ui, &shared);
            });
            output.textures_delta.clear();
            let find = |label: &str| {
                output.shapes.iter().find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == label => {
                        Some(t.visual_bounding_rect())
                    }
                    _ => None,
                })
            };
            (find("実行"), find("完了"))
        };
        for _ in 0..4 {
            frame(Vec::new());
        }
        assert!(ctx.egui_wants_keyboard_input());
        let (run, done) = frame(Vec::new());
        assert!(screen.contains_rect(run.unwrap()), "{run:?}");
        assert!(screen.contains_rect(done.unwrap()), "{done:?}");
        let pos = done.unwrap().center();
        let button = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(vec![egui::Event::PointerMoved(pos), button(true)]);
        frame(vec![button(false), egui::Event::PointerGone]);
        frame(Vec::new());
        assert!(!ctx.egui_wants_keyboard_input());
    }

    #[test]
    fn pasted_lines_run_in_turn() {
        let mut i = Input { text: "iptables-restore ".into(), ..Default::default() };
        i.paste("<<EOF\r\n*filter\r\nCOMMIT\r\nEOF\r\nhost");
        assert_eq!(i.queue, ["iptables-restore <<EOF", "*filter", "COMMIT", "EOF"]);
        assert_eq!(i.text, "host");
    }
}
