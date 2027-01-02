//! The browser of a device in the simulated network, with a look behind the
//! scenes: every redirection, the cookies, and the authenticator app.

use crate::equipment::{code, hint};
use crate::office::WARN;
use crate::{lock, YyApp};
use eframe::egui::{self, Color32, RichText};
use netsim_core::cloud::browser::{details, explain};
use netsim_core::device::{DeviceId, DeviceType};
use netsim_core::{fmt_time, Network};
use std::collections::HashMap;
use std::time::Duration;

const INK: Color32 = Color32::from_rgb(25, 25, 25);
const LINK: Color32 = Color32::from_rgb(20, 90, 190);

#[derive(Clone, Copy, Default, PartialEq)]
enum Page {
    #[default]
    Site,
    Steps,
    Cookies,
    Codes,
}

#[derive(Default)]
pub(crate) struct BrowserWindow {
    open: bool,
    dev: Option<DeviceId>,
    address: String,
    /// The address that the bar showed last, to notice a new page.
    seen: String,
    page: Page,
    /// Pages may load at the speed of the simulation.
    slow: bool,
    /// What is typed into the forms.
    typed: HashMap<(usize, String), String>,
}

enum Act {
    Go(String),
    Link(String),
    Submit(usize, Vec<(String, String)>),
    Code(usize, String),
}

/// Sites that could be visited, for people who do not know the addresses.
fn bookmarks(net: &Network) -> Vec<(String, String)> {
    let mut v = vec![];
    for d in net.devices.values() {
        let Some(ip) = &d.ip else { continue };
        if ip.tenant.enabled {
            v.push((format!("{} (マイアプリ)", d.name), format!("https://{}/", ip.tenant.host)));
        } else if ip.swg.enabled {
            v.push((d.name.clone(), format!("http://{}/", ip.swg.host)));
        } else if let Some(h) = ip.services.https_names.first().filter(|_| ip.services.https) {
            v.push((d.name.clone(), format!("https://{h}/")));
            v.extend(ip.linux.files.keys().filter_map(|f| f.strip_prefix("www/")).map(|f| (format!("{} の {f}", d.name), format!("https://{h}/{f}"))));
        }
    }
    v.sort();
    v
}

impl BrowserWindow {
    pub(crate) fn open(&mut self, dev: Option<DeviceId>, address: &str) {
        self.open = true;
        if dev.is_some() && dev != self.dev {
            self.dev = dev;
            self.typed.clear();
            self.seen.clear();
        }
        if !address.is_empty() {
            self.address = address.into();
        }
    }

    pub(crate) fn close(&mut self) -> bool {
        std::mem::take(&mut self.open)
    }

    pub(crate) fn show(&mut self, root: &mut egui::Ui, app: &mut YyApp) {
        if !self.open {
            lock(&app.shared).hurry = false;
            return;
        }
        let mut open = true;
        let screen = root.ctx().content_rect();
        let window = egui::Window::new("仮想の機器のブラウザ").id(egui::Id::unique("browser-window")).open(&mut open).default_pos([200.0, 60.0]).default_size([620.0, 540.0]).max_width(screen.width() * 0.9).max_height(screen.height() * 0.85);
        crate::util::phone_window(window, root.ctx()).show(root.ctx(), |ui| self.content(ui, app));
        if !open {
            self.close();
        }
    }

    fn content(&mut self, ui: &mut egui::Ui, app: &mut YyApp) {
        let shared = app.shared.clone();
        let mut s = lock(&shared);
        let mut devices: Vec<(DeviceId, String)> = s.net.devices.values().filter(|d| d.ip.is_some() && matches!(d.dtype, DeviceType::Pc | DeviceType::Laptop | DeviceType::Smartphone | DeviceType::Server | DeviceType::DirectoryServer)).map(|d| (d.id, d.name.clone())).collect();
        devices.sort_by_key(|d| (!matches!(s.net.devices[&d.0].dtype, DeviceType::Pc | DeviceType::Laptop | DeviceType::Smartphone), d.0));
        if devices.is_empty() {
            ui.label("ブラウザを使える機器 (PC など) がありません。");
            return;
        }
        let dev = self.dev.filter(|d| devices.iter().any(|x| x.0 == *d)).unwrap_or(devices[0].0);
        let mut pick = dev;
        let mut act = None;
        ui.horizontal_wrapped(|ui| {
            ui.label("使う機器");
            crate::equipment::choose(ui, "browser dev", &mut pick, &devices.iter().map(|d| d.0).collect::<Vec<_>>(), |d| devices.iter().find(|x| x.0 == *d).map_or(String::new(), |x| x.1.clone()));
            let marks = bookmarks(&s.net);
            if !marks.is_empty() {
                ui.menu_button("☆ サイト ▾", |ui| {
                    for (n, u) in &marks {
                        if ui.button(n).on_hover_text(u).clicked() {
                            act = Some(Act::Go(u.clone()));
                            ui.close();
                        }
                    }
                });
            }
        });
        if pick != dev {
            self.open(Some(pick), "");
            return;
        }
        self.dev = Some(dev);
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 70.0).max(120.0);
            let r = ui.add(egui::TextEdit::singleline(&mut self.address).desired_width(width).hint_text("https://portal.example/"));
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("開く").clicked() || enter) && !self.address.trim().is_empty() {
                act = Some(Act::Go(self.address.trim().to_string()));
            }
        });
        let now = s.net.rt.now;
        let running = s.running;
        s.hurry = !self.slow && s.net.devices.get(&dev).and_then(|d| d.ip.as_ref()).is_some_and(|i| i.rt.cloud.browser.busy);
        let Some(ip) = s.net.devices.get(&dev).and_then(|d| d.ip.as_ref()) else { return };
        let b = &ip.rt.cloud.browser;
        let url = b.shown.as_ref().map_or("", |x| &x.url);
        if !b.busy && self.seen != url {
            self.seen = url.into();
            self.address = url.into();
            self.typed.clear();
        }
        if b.busy {
            ui.horizontal_wrapped(|ui| {
                if running {
                    ui.spinner();
                    ui.label("読み込んでいます…");
                    ui.checkbox(&mut self.slow, "ゆっくり").on_hover_text("外すと、読み込みの間だけ 1/10 倍まで速めます。付けると、上の「速度」のままパケットを目で追えます。");
                } else {
                    ui.colored_label(WARN, "シミュレーションが止まっています。▶ で実行すると読み込みます。");
                }
            });
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }
        ui.horizontal_wrapped(|ui| {
            for (p, n) in [(Page::Site, "ページ".to_string()), (Page::Steps, format!("通信の流れ {}", b.trail.len())), (Page::Cookies, format!("Cookie {}", b.cookies.len())), (Page::Codes, format!("認証アプリ {}", ip.cloud.codes.len()))] {
                ui.selectable_value(&mut self.page, p, n);
            }
        });
        ui.separator();
        let mut clear = false;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.page {
            Page::Site => match &b.shown {
                None if !b.busy => {
                    ui.label("アドレスを入れるか、「☆ サイト」から選んでください。");
                }
                None => {}
                Some(x) => {
                    if let Some(e) = &x.error {
                        ui.add_space(8.0);
                        ui.label(RichText::new("このページを表示できません").heading());
                        ui.colored_label(WARN, e);
                        return;
                    }
                    egui::Frame::new().fill(Color32::WHITE).stroke(ui.visuals().widgets.noninteractive.bg_stroke).inner_margin(14).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.visuals_mut().override_text_color = Some(INK);
                        if let Some(a) = self.site(ui, x) {
                            act = Some(a);
                        }
                    });
                    if let Some((name, data)) = &x.file {
                        ui.label(format!("ファイル {name} ({} バイト)", data.len()));
                    }
                }
            },
            Page::Steps => {
                hint(ui, "ブラウザが自動でたどった順です。サインインでは、サイトとクラウド ID の間を行き来します。");
                for (i, t) in b.trail.iter().enumerate() {
                    let (place, _) = t.url.split_once('?').unwrap_or((&t.url, ""));
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(format!("{}", i + 1));
                        ui.label(RichText::new(t.method).monospace());
                        ui.label(RichText::new(place).monospace());
                        ui.label(format!("→ {}", t.result));
                        ui.label(RichText::new(fmt_time(t.time)).small().weak());
                    });
                    let what = explain(t.method, &t.url);
                    ui.indent(("step", i), |ui| {
                        if !what.is_empty() {
                            ui.label(what);
                        }
                        let list = details(&t.url);
                        if !list.is_empty() {
                            egui::CollapsingHeader::new("送った値").id_salt(("values", i)).show(ui, |ui| {
                                for (k, v) in list {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(RichText::new(k).monospace().strong());
                                        ui.label(RichText::new(v).monospace().small());
                                    });
                                }
                            });
                        }
                    });
                }
            }
            Page::Cookies => {
                if b.cookies.is_empty() {
                    ui.label("Cookie はありません。");
                } else if ui.button("すべて消す").on_hover_text("サインインの状態も消えます").clicked() {
                    clear = true;
                }
                for c in &b.cookies {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(&c.host);
                        ui.label(RichText::new(&c.name).monospace());
                        ui.label(RichText::new(&c.value).monospace().small());
                        if c.secure {
                            hint(ui, "HTTPS だけ");
                        }
                    });
                }
            }
            Page::Codes => {
                hint(ui, "この機器の持ち主のスマートフォンにある認証アプリの代わりです。登録の画面で「コードを入れる」を押すと加わります。");
                let t = ip.clock(now) / 1000;
                for (a, _) in &ip.cloud.codes {
                    ui.label(a);
                    if let Some(c) = ip.one_time_code(a, now) {
                        code(ui, &c);
                    }
                }
                if !ip.cloud.codes.is_empty() {
                    hint(ui, &format!("あと {} 秒で変わります", 30 - t.rem_euclid(30)));
                }
            }
        });
        if clear {
            if let Some(ip) = s.net.ip_mut(dev) {
                ip.rt.cloud.browser.cookies.clear();
            }
        }
        match act {
            Some(Act::Go(u)) => {
                self.address.clone_from(&u);
                self.seen.clear();
                self.page = Page::Site;
                s.net.browse(dev, &u);
            }
            Some(Act::Link(u)) => s.net.browser_open(dev, &u),
            Some(Act::Submit(n, v)) => s.net.browser_submit(dev, n, &v),
            Some(Act::Code(n, field)) => {
                if let Some(c) = s.net.ip_mut(dev).and_then(|ip| ip.browser_code(now)) {
                    self.typed.insert((n, field), c);
                }
            }
            None => {}
        }
    }

    fn site(&mut self, ui: &mut egui::Ui, x: &netsim_core::cloud::browser::Shown) -> Option<Act> {
        let mut act = None;
        let p = &x.page;
        for (i, l) in p.text.lines().enumerate() {
            if i == 0 && !p.title.is_empty() {
                ui.label(RichText::new(l).heading());
            } else if l.is_empty() {
                ui.add_space(6.0);
            } else {
                ui.add(egui::Label::new(l).wrap());
            }
        }
        for (i, (t, h)) in p.links.iter().enumerate() {
            if ui.link(RichText::new(format!("[{}] {t}", i + 1)).color(LINK)).on_hover_text(h).clicked() {
                act = Some(Act::Link(h.clone()));
            }
        }
        for (n, f) in p.forms.iter().enumerate() {
            ui.add_space(8.0);
            let mut send = false;
            for d in f.fields.iter().filter(|d| d.kind != "hidden") {
                ui.label(if d.label.is_empty() { &d.name } else { &d.label });
                let v = self.typed.entry((n, d.name.clone())).or_insert_with(|| d.value.clone());
                ui.horizontal_wrapped(|ui| {
                    ui.visuals_mut().extreme_bg_color = Color32::from_gray(246);
                    let r = ui.add(egui::TextEdit::singleline(v).desired_width(230.0).password(d.kind == "password"));
                    send |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if d.name == "otc" && x.page.text.contains("認証アプリ") && ui.add(egui::Button::new(RichText::new("📱 コードを入れる").color(Color32::WHITE)).fill(LINK)).on_hover_text("この機器の認証アプリのコードを使います").clicked() {
                        act = Some(Act::Code(n, d.name.clone()));
                    }
                });
            }
            let name = if f.button.is_empty() { "送信" } else { &f.button };
            if ui.add(egui::Button::new(RichText::new(name).color(Color32::WHITE)).fill(LINK)).clicked() || send {
                let v = f.fields.iter().filter_map(|d| Some((d.name.clone(), self.typed.get(&(n, d.name.clone()))?.clone()))).collect();
                act = Some(Act::Submit(n, v));
            }
        }
        act
    }
}
