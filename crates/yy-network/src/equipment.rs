//! Settings of the specialised equipment: redundancy, load balancers and
//! proxies, security devices, file servers, tunnels and wireless LAN.

use crate::util::Edits;
use eframe::egui::{self, Color32, RichText};
use netsim_core::addr::Ipv4Cidr;
use netsim_core::crypt::{random_key, to_base64, Cipher};
use netsim_core::device::{Device, DeviceId, DeviceType, PortKind};
use netsim_core::ips::{Mirror, Signature, MONITOR};
use netsim_core::ipnode::IpNode;
use netsim_core::ipsec::IpsecConn;
use netsim_core::lacp::{LagHash, LagMode};
use netsim_core::lb::{HealthCheck, LbAlgorithm, LbMember, LbMode, LbPersistence, VirtualServer};
use netsim_core::network::Network;
use netsim_core::tunnel::TunnelKind;
use netsim_core::vrrp::{VrrpGroup, VrrpState};
use netsim_core::waf::WafConfig;
use netsim_core::wg::{WgPeer, WireGuard};
use netsim_core::addr::MacAddr;
use netsim_core::eap::{EapMethod, Login};
use netsim_core::portal::PortalMode;
use netsim_core::radius::{RadiusMac, RadiusTarget, RadiusUser};
use netsim_core::wifi::{self, MacAuth, Profile, Security, Ssid};
use netsim_core::SimTime;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::str::FromStr;

/// Values separated by spaces or commas.
struct Many<T>(Vec<T>);
impl<T: FromStr> FromStr for Many<T> {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        s.split([' ', ',']).filter(|x| !x.is_empty()).map(|x| x.parse().map_err(|_| ())).collect::<Result<_, _>>().map(Many)
    }
}

pub(crate) fn many<T: FromStr + ToString>(e: &mut Edits, ui: &mut egui::Ui, key: &str, v: &mut Vec<T>, width: f32, hint: &str) {
    let cur = v.iter().map(ToString::to_string).collect::<Vec<_>>().join(" ");
    e.field::<Many<T>>(ui, key, cur, width, hint, |x| *v = x.map(|x| x.0).unwrap_or_default());
}

pub(crate) fn addr(e: &mut Edits, ui: &mut egui::Ui, key: &str, v: &mut Ipv4Addr, hint: &str) {
    let cur = if v.is_unspecified() { String::new() } else { v.to_string() };
    e.field::<Ipv4Addr>(ui, key, cur, 110.0, hint, |x| *v = x.unwrap_or(Ipv4Addr::UNSPECIFIED));
}

pub(crate) fn text(ui: &mut egui::Ui, label: &str, v: &mut String, width: f32, hint: &str) {
    ui.label(label);
    ui.add(egui::TextEdit::singleline(v).desired_width(width).hint_text(hint));
}

pub(crate) fn choose<T: Copy + PartialEq>(ui: &mut egui::Ui, id: impl std::hash::Hash + std::fmt::Debug, v: &mut T, all: &[T], name: impl Fn(&T) -> String) {
    egui::ComboBox::from_id_salt(id).selected_text(name(v)).show_ui(ui, |ui| {
        for x in all {
            ui.selectable_value(v, *x, name(x));
        }
    });
}

pub(crate) fn hint(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).small().weak());
}

/// Width of the names in front of settings.
fn names_width(ui: &egui::Ui) -> f32 {
    (ui.text_style_height(&egui::TextStyle::Body) * 9.5).min(ui.available_width() * 0.45)
}

/// One setting: its name, with the names of a form below each other, and the value.
pub(crate) fn row<R>(ui: &mut egui::Ui, label: &str, body: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let size = egui::vec2(names_width(ui), ui.spacing().interact_size.y);
    ui.horizontal_wrapped(|ui| {
        ui.allocate_ui_with_layout(size, egui::Layout::left_to_right(egui::Align::Center), |ui| {
            ui.set_min_width(size.x);
            ui.label(label);
        });
        body(ui)
    })
    .inner
}

/// A text in a form.
pub(crate) fn entry(ui: &mut egui::Ui, label: &str, v: &mut String, width: f32, hint: &str) {
    row(ui, label, |ui| ui.add(egui::TextEdit::singleline(v).desired_width(width).hint_text(hint)));
}

/// Pages of a long form. Returns the one in front.
pub(crate) fn tabs(ui: &mut egui::Ui, key: &str, names: &[String]) -> usize {
    let id = egui::Id::unique(("tabs", key));
    let mut at = ui.data(|d| d.get_temp::<usize>(id)).unwrap_or(0).min(names.len() - 1);
    ui.horizontal_wrapped(|ui| {
        for (i, n) in names.iter().enumerate() {
            ui.selectable_value(&mut at, i, n);
        }
    });
    ui.data_mut(|d| d.insert_temp(id, at));
    ui.separator();
    at
}

/// A list of things to pick one from and edit it below. Returns the picked
/// one, and whether another one is wanted.
pub(crate) fn pick(ui: &mut egui::Ui, key: &str, names: &[(String, Option<Color32>)], add: &str) -> (Option<usize>, bool) {
    let id = egui::Id::unique(("picked", key));
    let mut at = ui.data(|d| d.get_temp::<usize>(id)).unwrap_or(0);
    let mut more = false;
    ui.horizontal_wrapped(|ui| {
        for (i, (n, color)) in names.iter().enumerate() {
            let mut t = RichText::new(if n.is_empty() { "(名前なし)" } else { n });
            if let Some(c) = color {
                t = t.color(*c);
            }
            ui.selectable_value(&mut at, i, t);
        }
        if ui.button(format!("＋ {add}")).clicked() {
            at = names.len();
            more = true;
        }
    });
    ui.data_mut(|d| d.insert_temp(id, at));
    ((!more && !names.is_empty()).then(|| at.min(names.len().saturating_sub(1))), more)
}

pub(crate) fn delete_button(ui: &mut egui::Ui, what: &str) -> bool {
    ui.button(RichText::new(format!("🗑 {what}")).color(Color32::from_rgb(200, 50, 50))).clicked()
}

/// What a device offers to others.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Offer {
    Domain,
    Time,
    Logs,
    Monitor,
    Mail,
    Pbx,
}

/// What the other devices of the network have, to pick from.
#[derive(Default)]
pub struct Around {
    pub wg: Vec<WgChoice>,
    pub(crate) servers: Vec<(Offer, String, Ipv4Addr)>,
    /// The directory server, its domain and who is in it (groups first).
    pub(crate) domains: Vec<(Ipv4Addr, String, Vec<String>)>,
    /// "//server/share"
    pub(crate) shares: Vec<String>,
    pub(crate) providers: Vec<crate::cloud::Provider>,
    pub(crate) sites: Vec<crate::cloud::Site>,
}

pub fn around(net: &Network) -> Around {
    let mut a = Around { wg: wg_choices(net), ..Default::default() };
    (a.providers, a.sites) = crate::cloud::around(net);
    for d in net.devices.values() {
        let Some(ip) = &d.ip else { continue };
        let Some(at) = ip.primary_ip() else { continue };
        let (o, m) = (&ip.office, &ip.manage);
        let offers = [(o.directory, Offer::Domain), (m.ntp_server, Offer::Time), (m.syslog_server, Offer::Logs), (!m.watch.is_empty(), Offer::Monitor), (o.mail, Offer::Mail), (ip.voice.pbx, Offer::Pbx)];
        a.servers.extend(offers.into_iter().filter(|x| x.0).map(|x| (x.1, d.name.clone(), at)));
        if o.directory {
            a.domains.push((at, o.domain.clone(), people(&o.accounts)));
        }
        if o.smb {
            let host = net.devices.values().filter_map(|x| x.ip.as_ref()).flat_map(|x| &x.dns_records).find(|r| r.value == at.to_string()).map_or(at.to_string(), |r| r.name.clone());
            a.shares.extend(o.shares.iter().map(|s| format!("//{host}/{}", s.name)));
        }
    }
    a.servers.sort_by(|x, y| x.1.cmp(&y.1));
    a.shares.sort();
    a
}

/// Groups and names.
pub(crate) fn people(list: &[netsim_core::desk::Account]) -> Vec<String> {
    let mut v: Vec<String> = list.iter().flat_map(|a| a.groups.clone()).collect();
    v.sort();
    v.dedup();
    v.extend(list.iter().map(|a| a.name.clone()));
    v
}

/// The address of a server: typed, or one of this network.
pub(crate) fn server(e: &mut Edits, ui: &mut egui::Ui, key: &str, label: &str, v: &mut Option<Ipv4Addr>, hint: &str, a: &Around, what: Offer) {
    row(ui, label, |ui| {
        e.field::<Ipv4Addr>(ui, key, v.map(|a| a.to_string()).unwrap_or_default(), 110.0, hint, |x| *v = x);
        let all: Vec<_> = a.servers.iter().filter(|s| s.0 == what).collect();
        if !all.is_empty() {
            ui.menu_button("選ぶ ▾", |ui| {
                for (_, name, at) in all {
                    if ui.button(format!("{name}  {at}")).clicked() {
                        *v = Some(*at);
                        ui.close();
                    }
                }
            });
        }
    });
}

/// Names separated by spaces, with the known ones to pick from.
pub(crate) fn names(e: &mut Edits, ui: &mut egui::Ui, key: &str, v: &mut Vec<String>, known: &[String], hint: &str) {
    // (Japanese names of groups have no spaces; "Domain Admins" has one)
    let mut del = None;
    for (i, n) in v.iter().enumerate() {
        if ui.button(format!("{n} ✖")).on_hover_text("外す").clicked() {
            del = Some(i);
        }
    }
    if let Some(i) = del {
        v.remove(i);
    }
    if v.is_empty() {
        ui.label(RichText::new(hint).weak());
    }
    ui.menu_button("＋", |ui| {
        for n in known.iter().filter(|n| !v.contains(n)).cloned().collect::<Vec<_>>() {
            if ui.button(&n).clicked() {
                v.push(n);
                ui.close();
            }
        }
        ui.horizontal(|ui| {
            let b = e.draft(key);
            let r = ui.add(egui::TextEdit::singleline(b).desired_width(110.0).hint_text("ほかの名前"));
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("追加").clicked() || enter) && !b.trim().is_empty() {
                v.push(std::mem::take(b).trim().to_string());
                ui.close();
            }
        });
    });
}

/// Text to take elsewhere.
pub(crate) fn code(ui: &mut egui::Ui, text: &str) {
    egui::Frame::new().fill(ui.visuals().extreme_bg_color).stroke(ui.visuals().widgets.noninteractive.bg_stroke).inner_margin(6).corner_radius(4).show(ui, |ui| {
        ui.horizontal_top(|ui| {
            if ui.button("📋").on_hover_text("コピー").clicked() {
                ui.ctx().copy_text(text.to_string());
            }
            ui.add(egui::Label::new(RichText::new(text).monospace()).wrap());
        });
    });
}

pub(crate) fn section(ui: &mut egui::Ui, title: &str, open: bool, body: impl FnOnce(&mut egui::Ui)) {
    egui::CollapsingHeader::new(RichText::new(title).strong()).default_open(open).show(ui, body);
}

/// A WireGuard interface somewhere in the network, to pick as a peer.
pub struct WgChoice {
    device: DeviceId,
    label: String,
    key: String,
    port: u16,
    outside: Option<Ipv4Addr>,
    inside: Option<Ipv4Addr>,
}

pub fn wg_choices(net: &Network) -> Vec<WgChoice> {
    let mut v = vec![];
    for d in net.devices.values() {
        let Some(ip) = &d.ip else { continue };
        for t in &ip.tunnels {
            let TunnelKind::WireGuard(w) = &t.kind else { continue };
            v.push(WgChoice {
                device: d.id,
                label: format!("{} {}", d.name, t.iface),
                key: w.public_key(),
                port: w.port,
                outside: ip.ifaces.iter().filter(|i| i.port.is_some()).find_map(|i| i.addr).map(|a| a.addr),
                inside: ip.ifaces.iter().find(|i| i.name == t.iface).and_then(|i| i.addr).map(|a| a.addr),
            });
        }
    }
    v
}

// ---------------------------------------------------------------------------
// whole device
// ---------------------------------------------------------------------------

/// Settings that belong to the ports. The main ones of a device come first.
pub fn device_config(e: &mut Edits, ui: &mut egui::Ui, d: &mut Device) {
    if d.ap.is_some() {
        access_point(e, ui, d);
    }
    if d.sta.is_some() {
        station(ui, d);
    }
    if d.wlc.is_some() {
        controller(e, ui, d);
    }
    if d.ips.is_some() {
        ips(ui, d);
    }
    let phone = d.dtype == DeviceType::IpPhone;
    if (d.switch.is_some() && !phone) || d.dtype == DeviceType::Router {
        lags(ui, d);
    }
    if d.switch.is_some() && !phone {
        mirror(ui, d);
        if d.ip.is_some() && d.dtype != DeviceType::Switch {
            switch_extras(e, ui, d);
        }
    }
    crate::office::device_config(e, ui, d);
}

fn lags(ui: &mut egui::Ui, d: &mut Device) {
    section(ui, "リンク集約 (LACP)", !d.lags.is_empty(), |ui| {
        hint(ui, "複数のケーブルを1本の太いリンクとして使います。両端の機器で設定してください。1本切れても通信は続きます。");
        let cabled: Vec<(usize, String)> = d.ports.iter().enumerate().filter(|(_, p)| p.kind.cabled()).map(|(i, p)| (i, p.name.clone())).collect();
        let mut change = None;
        for l in &mut d.lags {
            ui.group(|ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(&l.name);
                    choose(ui, ("lagmode", &l.name), &mut l.mode, &LagMode::ALL, |m| m.name().into());
                    ui.label("振り分け");
                    choose(ui, ("laghash", &l.name), &mut l.hash, &LagHash::ALL, |h| h.name().into());
                    if ui.small_button("✖").clicked() {
                        change = Some((l.name.clone(), vec![], l.mode));
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    for (i, name) in &cabled {
                        let on = l.ports.contains(i);
                        if ui.selectable_label(on, name).clicked() {
                            let mut ports = l.ports.clone();
                            if on { ports.retain(|p| p != i) } else { ports.push(*i) }
                            change = Some((l.name.clone(), ports, l.mode));
                        }
                    }
                });
            });
        }
        if ui.button("＋ 集約グループを追加").clicked() {
            let free: Vec<usize> = cabled.iter().map(|x| x.0).filter(|p| d.lag_of(*p).is_none()).collect();
            let n = (1..).find(|n| !d.lags.iter().any(|l| l.name == format!("Po{n}"))).unwrap_or(1);
            if free.len() >= 2 {
                change = Some((format!("Po{n}"), free[free.len() - 2..].to_vec(), LagMode::Active));
            }
        }
        if let Some((name, ports, mode)) = change {
            d.set_lag(&name, &ports, mode);
        }
    });
}

fn mirror(ui: &mut egui::Ui, d: &mut Device) {
    section(ui, "ポートミラーリング (SPAN)", d.mirror.is_some(), |ui| {
        hint(ui, "選んだポートを通るフレームの写しを、監視用のポートへ送ります。IDS や tcpdump を動かす機器をつなぎます。");
        let names: Vec<(usize, String)> = d.ports.iter().enumerate().filter(|(_, p)| p.kind.cabled()).map(|(i, p)| (i, p.name.clone())).collect();
        let mut on = d.mirror.is_some();
        if ui.checkbox(&mut on, "有効").changed() {
            d.mirror = on.then(|| Mirror { sources: names.first().map(|x| x.0).into_iter().collect(), to: names.last().map_or(0, |x| x.0) });
        }
        let Some(m) = &mut d.mirror else { return };
        ui.horizontal_wrapped(|ui| {
            ui.label("監視するポート");
            for (i, n) in names.iter().filter(|x| x.0 != m.to) {
                let on = m.sources.contains(i);
                if ui.selectable_label(on, n).clicked() {
                    if on { m.sources.retain(|p| p != i) } else { m.sources.push(*i) }
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("写しの送り先");
            let all: Vec<usize> = names.iter().map(|x| x.0).collect();
            choose(ui, "mirror-to", &mut m.to, &all, |p| names.iter().find(|x| x.0 == *p).map_or("?".into(), |x| x.1.clone()));
        });
        m.sources.retain(|p| *p != m.to);
    });
}

/// Routed ports and VXLAN.
fn switch_extras(e: &mut Edits, ui: &mut egui::Ui, d: &mut Device) {
    if d.ap.is_none() && d.wlc.is_none() {
        section(ui, "ルーテッドポート (no switchport)", false, |ui| {
            hint(ui, "選んだポートをスイッチから外し、ルータのポートのように IP アドレスを付けます。");
            let mut change = None;
            ui.horizontal_wrapped(|ui| {
                for (i, p) in d.ports.iter().enumerate().filter(|(_, p)| p.kind.cabled()) {
                    let routed = p.kind == PortKind::Routed;
                    if ui.selectable_label(routed, &p.name).clicked() {
                        change = Some((i, !routed));
                    }
                }
            });
            if let Some((p, r)) = change {
                d.set_routed(p, r);
                e.clear();
            }
        });
    }
    let have = d.ip.as_ref().is_some_and(|ip| !ip.vxlans.is_empty());
    section(ui, "VXLAN", have, |ui| {
        hint(ui, "IP ネットワークの向こうの同じ VNI のスイッチと、1つの L2 ネットワークになります。");
        let mut remove = None;
        let id = d.id;
        if let (Some(ip), Some(sw)) = (&mut d.ip, &mut d.switch) {
            for v in &mut ip.vxlans {
                ui.group(|ui| {
                    ui.horizontal(|ui| {
                        ui.strong(format!("VNI {}", v.vni));
                        if let Some(netsim_core::switch::PortMode::Access { vlan }) = sw.modes.get_mut(v.port) {
                            ui.label("VLAN");
                            ui.add(egui::DragValue::new(vlan).range(1..=4094));
                        }
                        if ui.small_button("✖").clicked() {
                            remove = Some(v.vni);
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("相手の IP");
                        many(e, ui, &format!("vxr{id}-{}", v.vni), &mut v.remotes, 200.0, "複数は空白区切り");
                    });
                });
            }
        }
        if let Some(v) = remove {
            d.remove_vxlan(v);
        }
        if ui.button("＋ VXLAN を追加").clicked() {
            let used = |v: u32| d.ip.as_ref().is_some_and(|ip| ip.vxlans.iter().any(|x| x.vni == v));
            let vni = (100..).find(|v| !used(*v)).unwrap_or(100);
            d.add_vxlan(vni, vec![]);
        }
    });
}

fn ips(ui: &mut egui::Ui, d: &mut Device) {
    let names = [d.ports[0].name.clone(), d.ports[1].name.clone(), d.ports[MONITOR].name.clone()];
    let Some(x) = &mut d.ips else { return };
    section(ui, "侵入検知 / 防御 (IDS / IPS)", true, |ui| {
        hint(ui, &format!("{} と {} の間に挟むと、通るパケットをすべて検査します (IP アドレスは不要)。{} にスイッチのミラーポートをつなぐと、検知だけを行います。", names[0], names[1], names[2]));
        let c = &mut x.cfg;
        ui.horizontal(|ui| {
            ui.radio_value(&mut c.prevent, true, "遮断する (IPS)");
            ui.radio_value(&mut c.prevent, false, "記録だけ (IDS)");
        });
        ui.checkbox(&mut c.web, "Web 攻撃を検査 (SQL インジェクション・XSS など)");
        egui::Grid::new("ips").num_columns(2).show(ui, |ui| {
            for (label, v, unit) in [
                ("ポートスキャン", &mut c.scan_ports, " ポート/10秒"),
                ("SYN フラッド", &mut c.syn_flood, " 接続/秒"),
                ("総当たりログイン", &mut c.brute_force, " 接続/分"),
                ("検知後の遮断時間", &mut c.block_secs, " 秒"),
            ] {
                ui.label(label);
                ui.add(egui::DragValue::new(v).range(0..=100_000).suffix(unit)).on_hover_text("0 = 使わない");
                ui.end_row();
            }
        });
        ui.label("シグネチャ (通信の中の文字列)");
        let mut del = None;
        for (i, s) in c.signatures.iter_mut().enumerate() {
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut s.enabled, "");
                ui.add(egui::TextEdit::singleline(&mut s.name).desired_width(120.0).hint_text("名前"));
                ui.add(egui::TextEdit::singleline(&mut s.pattern).desired_width(120.0).hint_text("空 = 接続だけで検知"));
                choose(ui, ("sigp", i), &mut s.proto, &[0, 6, 17, 1], |p| match p { 6 => "TCP", 17 => "UDP", 1 => "ICMP", _ => "全て" }.into());
                ui.label("ポート");
                ui.add(egui::DragValue::new(&mut s.port)).on_hover_text("0 = 全て");
                if ui.small_button("✖").clicked() {
                    del = Some(i);
                }
            });
        }
        if let Some(i) = del {
            c.signatures.remove(i);
        }
        if ui.button("＋ シグネチャを追加").clicked() {
            c.signatures.push(Signature { name: "新しいルール".into(), pattern: "secret".into(), ..Default::default() });
        }
    });
}

// ---------------------------------------------------------------------------
// wireless
// ---------------------------------------------------------------------------

/// The RADIUS servers that access points ask.
pub(crate) fn radius_servers(e: &mut Edits, ui: &mut egui::Ui, key: &str, list: &mut Vec<RadiusTarget>) {
    ui.label("RADIUS サーバ (上から順に使う)");
    let mut del = None;
    for (i, t) in list.iter_mut().enumerate() {
        ui.horizontal_wrapped(|ui| {
            addr(e, ui, &format!("{key}rs{i}"), &mut t.server, "IP アドレス");
            text(ui, "共有鍵", &mut t.secret, 110.0, "");
            if ui.small_button("✖").clicked() {
                del = Some(i);
            }
        });
    }
    if let Some(i) = del {
        list.remove(i);
        e.clear();
    }
    if list.len() < 4 && ui.button("＋ RADIUS サーバを追加").clicked() {
        list.push(RadiusTarget { server: Ipv4Addr::UNSPECIFIED, secret: "radius-secret".into() });
    }
}

fn ssids(e: &mut Edits, ui: &mut egui::Ui, key: &str, list: &mut Vec<Ssid>, central: bool, radius: bool) {
    let mut del = None;
    for (i, s) in list.iter_mut().enumerate() {
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut s.enabled, "");
                text(ui, "SSID", &mut s.name, 110.0, "ネットワーク名");
                ui.label("VLAN");
                ui.add(egui::DragValue::new(&mut s.vlan).range(1..=4094));
                if ui.small_button("✖").clicked() {
                    del = Some(i);
                }
            });
            ui.horizontal_wrapped(|ui| {
                choose(ui, ("sec", i), &mut s.security, &Security::ALL, |x| x.name().into());
                if s.security.password() {
                    text(ui, "パスワード", &mut s.passphrase, 110.0, "");
                }
            });
            if s.security.enterprise() {
                hint(ui, "利用者ごとの名前とパスワード (または証明書) で認証します。RADIUS サーバが VLAN を返したときは、上の VLAN の代わりにそれを使います。");
            }
            let asks = s.security.enterprise() || s.mac_auth == MacAuth::Radius || s.portal.enabled && s.portal.mode == PortalMode::Radius;
            if asks && !radius {
                ui.colored_label(Color32::from_rgb(200, 50, 50), "RADIUS サーバが設定されていません");
            }
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut s.isolation, "端末どうしの通信を禁止");
                ui.checkbox(&mut s.hidden, "SSID を隠す");
                if central {
                    ui.checkbox(&mut s.central, "通信をコントローラに集める")
                        .on_hover_text("CAPWAP トンネルで運び、コントローラのスイッチで VLAN に出します。外すと AP で直接 VLAN に出します。");
                }
                if s.security.password() || s.security.enterprise() {
                    ui.checkbox(&mut s.fast_roaming, "高速ローミング (802.11r)")
                        .on_hover_text("最初の認証で作った鍵を AP どうしが使い回し、移動時の認証を 4 フレームに減らします。");
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("MAC アドレス認証");
                choose(ui, ("mac", i), &mut s.mac_auth, &MacAuth::ALL, |x| x.name().into());
                if s.mac_auth == MacAuth::List {
                    many(e, ui, &format!("{key}macs{i}"), &mut s.macs, 220.0, "02:00:00:07:00:01 …");
                }
            });
            ui.checkbox(&mut s.portal.enabled, "Web ログイン (来客用)")
                .on_hover_text("ログインするまでは DNS と DHCP だけを通し、HTTP はログイン画面へ転送します。");
            if s.portal.enabled {
                let p = &mut s.portal;
                ui.horizontal_wrapped(|ui| {
                    choose(ui, ("portal", i), &mut p.mode, &PortalMode::ALL, |x| x.name().into());
                    ui.add(egui::DragValue::new(&mut p.minutes).range(1..=1440).prefix("有効 ").suffix(" 分"));
                });
                if p.mode == PortalMode::Local {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("利用者");
                        many(e, ui, &format!("{key}pu{i}"), &mut p.users, 220.0, "名前:パスワード …");
                    });
                }
                ui.horizontal_wrapped(|ui| text(ui, "画面の見出し", &mut p.message, 200.0, ""));
            }
        });
    }
    if let Some(i) = del {
        list.remove(i);
        e.clear();
    }
    if list.len() < 16 && ui.button("＋ SSID を追加").clicked() {
        list.push(Ssid { name: format!("wifi-{}", list.len() + 1), ..Default::default() });
    }
}

fn access_point(e: &mut Edits, ui: &mut egui::Ui, d: &mut Device) {
    let id = d.id;
    let Some(ap) = &mut d.ap else { return };
    section(ui, "無線LAN アクセスポイント", true, |ui| {
        ui.horizontal(|ui| {
            ui.label("無線コントローラ");
            let cur = ap.controller.map(|c| c.to_string()).unwrap_or_default();
            e.field::<Ipv4Addr>(ui, &format!("apc{id}"), cur, 120.0, "なし (単独で動作)", |v| ap.controller = v);
        });
        if ap.controller.is_some() {
            hint(ui, "SSID・チャネル・出力はコントローラの設定が使われます。");
        }
        let own = ap.controller.is_none();
        ui.add_enabled_ui(own, |ui| {
        for r in &mut ap.radios {
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut r.enabled, r.band.name());
                ui.label("チャネル");
                let mut all = vec![0];
                all.extend(r.band.channels());
                choose(ui, ("ch", r.band), &mut r.channel, &all, |c| if *c == 0 { "自動".into() } else { c.to_string() });
                ui.add(egui::DragValue::new(&mut r.power_dbm).range(1..=23).prefix("出力 ").suffix(" dBm"));
            });
        }
        hint(ui, "VLAN を分ける SSID を使うときは、有線側のポートと相手のスイッチを trunk にします。背景の点の間隔 (拡大率 100%) が約 4 m です。離れるほど遅くなり、やがて切れます。");
        radius_servers(e, ui, &format!("ap{id}"), &mut ap.radius);
        let radius = !ap.radius.is_empty();
        ssids(e, ui, &format!("ap{id}"), &mut ap.ssids, false, radius);
        });
    });
}

fn controller(e: &mut Edits, ui: &mut egui::Ui, d: &mut Device) {
    let addr = d.ip.as_ref().and_then(|ip| ip.primary_ip());
    let key = format!("wlc{}", d.id);
    let Some(w) = &mut d.wlc else { return };
    section(ui, "無線コントローラ", true, |ui| {
        match addr {
            Some(a) => hint(ui, &format!("AP の「無線コントローラ」に {a} を設定すると、ここの設定が配られます。")),
            None => hint(ui, "まず下の IP インターフェースでこの機器にアドレスを付けてください。"),
        }
        ui.checkbox(&mut w.auto_channel, "AP どうしが干渉しないようにチャネルを割り当てる");
        ui.add(egui::DragValue::new(&mut w.power_dbm).range(1..=23).prefix("出力 ").suffix(" dBm"));
        radius_servers(e, ui, &key, &mut w.radius);
        let radius = !w.radius.is_empty();
        ssids(e, ui, &key, &mut w.ssids, true, radius);
    });
}

fn station(ui: &mut egui::Ui, d: &mut Device) {
    let Some(s) = &mut d.sta else { return };
    let mac = d.ports[s.port].mac.to_string();
    section(ui, "Wi-Fi", true, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut s.enabled, "Wi-Fi を使う");
            ui.checkbox(&mut s.wpa3, "WPA3 に対応").on_hover_text("外すと、古い端末として WPA2 とオープンだけを使います。");
        });
        let (label, color) = if s.rt.phase == wifi::Phase::Connected {
            (format!("{} に接続中 ({}, 接続に {:.1} ms{})", s.rt.ssid, s.rt.akm.name(), s.rt.took as f64 / 1000.0, if s.rt.quick { ", 認証を省略" } else { "" }), Color32::from_rgb(30, 130, 60))
        } else {
            (s.rt.phase.name().into(), Color32::from_rgb(170, 90, 20))
        };
        if s.enabled {
            ui.colored_label(color, label);
            if !s.rt.error.is_empty() && s.rt.phase != wifi::Phase::Connected {
                ui.colored_label(Color32::from_rgb(200, 50, 50), format!("前回の失敗: {}", s.rt.error));
            }
        }
        ui.horizontal(|ui| {
            ui.label("MAC アドレス");
            if ui.small_button(&mac).on_hover_text("押すとコピー (AP や RADIUS サーバの MAC アドレス認証に登録できます)").clicked() {
                ui.ctx().copy_text(mac.clone());
            }
        });
        ui.label("知っているネットワーク (上が優先)");
        let mut del = None;
        for (i, p) in s.profiles.iter_mut().enumerate() {
            // what this network asks for, if it is in reach
            let security = s.rt.seen.values().find(|x| x.ssid == p.ssid).map(|x| x.security);
            let enterprise = security.map_or(!p.login.user.is_empty(), |x| x.enterprise());
            ui.horizontal_wrapped(|ui| {
                text(ui, "SSID", &mut p.ssid, 100.0, "");
                if !enterprise && security.is_none_or(|x| x.password()) {
                    text(ui, "パスワード", &mut p.passphrase, 100.0, "なし");
                }
                if ui.small_button("✖").clicked() {
                    del = Some(i);
                }
            });
            if !enterprise {
                continue;
            }
            let Login { method, user, password, verify } = &mut p.login;
            ui.indent(("login", i), |ui| {
                ui.horizontal_wrapped(|ui| {
                    choose(ui, ("eap", i), method, &[EapMethod::Peap, EapMethod::Tls], |m| match m {
                        EapMethod::Peap => "PEAP (名前とパスワード)".into(),
                        EapMethod::Tls => "EAP-TLS (証明書)".into(),
                    });
                    text(ui, "ユーザー名", user, 90.0, "");
                    if *method == EapMethod::Peap {
                        text(ui, "パスワード", password, 90.0, "");
                    }
                });
                ui.checkbox(verify, "サーバの証明書を確かめる").on_hover_text("外すと、偽の AP と偽の RADIUS サーバにもログインしようとします。");
            });
        }
        if let Some(i) = del {
            s.profiles.remove(i);
        }
        // strongest access point of each network
        let mut seen: Vec<(String, Security, f32)> = vec![];
        for x in s.rt.seen.values().filter(|x| !x.ssid.is_empty()) {
            match seen.iter_mut().find(|y| y.0 == x.ssid) {
                Some(y) => y.2 = y.2.max(x.signal),
                None => seen.push((x.ssid.clone(), x.security, x.signal)),
            }
        }
        ui.label(if seen.is_empty() { "電波の届く AP はありません" } else { "電波の届くネットワーク (押すと追加)" });
        for (ssid, sec, signal) in seen {
            let known = s.profiles.iter().any(|p| p.ssid == ssid);
            if ui.add_enabled(!known, egui::Button::new(format!("{ssid}  {signal:.0} dBm  {}", sec.name()))).clicked() {
                s.profiles.insert(0, Profile { ssid, ..Default::default() });
            }
        }
        hint(ui, "実行中にこの機器をドラッグすると、電波の強さが変わり、別の AP へローミングします。");
    });
}

// ---------------------------------------------------------------------------
// IP side
// ---------------------------------------------------------------------------

/// What the device exists for comes first (`main`); later what is in use, and the others (any device
/// can do everything) under one heading.
pub fn ip_config(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, dtype: DeviceType, around: &Around, main: bool) {
    use DeviceType::*;
    let mut parts: Vec<(&str, crate::office::Part, bool, bool)> = vec![
        ("認証サーバ (RADIUS)", radius, dtype == DeviceType::RadiusServer, ip.radius.enabled),
        ("ロードバランサ / リバースプロキシ / WAF", lb, matches!(dtype, LoadBalancer | Waf), !ip.lb.is_empty()),
        ("フォワードプロキシ", proxy, matches!(dtype, Proxy | Swg), ip.proxy.enabled),
        ("ファイルサーバ (FTP / TFTP)", files, dtype == FileServer, ip.services.tftp || !ip.services.ftp_users.is_empty()),
        ("トンネル (GRE / IPIP / WireGuard)", tunnels, dtype == VpnGateway, !ip.tunnels.is_empty()),
        ("IPsec", ipsec, dtype == VpnGateway, !ip.ipsec.is_empty()),
        ("ゲートウェイの冗長化 (VRRP)", vrrp, matches!(dtype, Router | L3Switch | Firewall), !ip.vrrp.is_empty()),
    ];
    parts.splice(0..0, crate::office::parts(dtype, ip));
    parts.splice(0..0, crate::cloud::parts(dtype, ip));
    // (the domain first, then where it goes)
    parts.sort_by_key(|p| p.0 == crate::cloud::SYNC);
    let router = matches!(dtype, Router | L3Switch | Firewall | Pc | Laptop | Smartphone | Server);
    for (title, part, own, used) in &parts {
        let first = *own && !router;
        if first == main && (*own || *used) {
            section(ui, title, first || *used, |ui| part(e, ui, ip, id, around));
        }
    }
    if main {
        return;
    }
    section(ui, "その他の機能 (この機器に足せる役割)", false, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("この機器が使うプロキシ");
            let cur = ip.http_proxy.clone().unwrap_or_default();
            e.field::<String>(ui, &format!("hp{id}"), cur, 150.0, "なし 例 10.0.0.5:3128", |v| ip.http_proxy = v);
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("ループバックの IP");
            many(e, ui, &format!("lo{id}"), &mut ip.loopback_ips, 150.0, "なし")
        });
        hint(ui, "ループバックの IP は、DSR 方式のロードバランサの後ろのサーバに VIP を持たせるときに使います (ARP には答えません)。");
        for (title, part, own, used) in &parts {
            if !*own && !*used {
                section(ui, title, false, |ui| part(e, ui, ip, id, around));
            }
        }
    });
}

fn radius(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &Around) {
    let r = &mut ip.radius;
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut r.enabled, "有効");
        text(ui, "共有鍵", &mut r.secret, 120.0, "");
    });
    hint(ui, "AP (または無線コントローラ) に、この機器の IP アドレスと同じ共有鍵を設定します。");
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut r.peap, "PEAP");
        ui.checkbox(&mut r.tls, "EAP-TLS");
        ui.checkbox(&mut r.trusted, "端末が信頼する証明書").on_hover_text("外すと自己署名の証明書になり、証明書を確かめる端末は接続をやめます。");
    });
    ui.horizontal_wrapped(|ui| {
        ui.label("再認証の間隔");
        ui.add(egui::DragValue::new(&mut r.session_secs).range(0..=86400).suffix(" 秒")).on_hover_text("0 は再認証なし");
    });
    let vlan = |ui: &mut egui::Ui, v: &mut Option<u16>| {
        let mut on = v.is_some();
        if ui.checkbox(&mut on, "VLAN").changed() {
            *v = on.then_some(10);
        }
        if let Some(v) = v {
            ui.add(egui::DragValue::new(v).range(1..=4094));
        }
    };
    ui.strong("利用者");
    let mut del = None;
    for (i, u) in r.users.iter_mut().enumerate() {
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut u.enabled, "");
            text(ui, "名前", &mut u.name, 80.0, "");
            text(ui, "パスワード", &mut u.password, 90.0, "");
            vlan(ui, &mut u.vlan);
            if ui.small_button("✖").clicked() {
                del = Some(i);
            }
        });
    }
    if let Some(i) = del {
        r.users.remove(i);
    }
    if ui.button("＋ 利用者を追加").clicked() {
        r.users.push(RadiusUser { name: format!("user{}", r.users.len() + 1), password: "password".into(), ..Default::default() });
    }
    ui.strong("MAC アドレスで許可する機器");
    let mut del = None;
    for (i, m) in r.macs.iter_mut().enumerate() {
        ui.horizontal_wrapped(|ui| {
            let cur = m.mac.to_string();
            e.field::<MacAddr>(ui, &format!("rm{id}-{i}"), cur, 130.0, "MAC アドレス", |v| m.mac = v.unwrap_or(m.mac));
            text(ui, "メモ", &mut m.note, 80.0, "");
            vlan(ui, &mut m.vlan);
            if ui.small_button("✖").clicked() {
                del = Some(i);
            }
        });
    }
    if let Some(i) = del {
        r.macs.remove(i);
        e.clear();
    }
    if ui.button("＋ 機器を追加").clicked() {
        r.macs.push(RadiusMac { mac: MacAddr::ZERO, vlan: None, note: String::new() });
    }
    hint(ui, "端末の MAC アドレスは、その端末の設定の「Wi-Fi」に表示され、押すとコピーできます。だれが使っているかと認証の記録は「状態」タブで確認できます。");
}

fn vrrp(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &Around) {
    hint(ui, "2台以上のルータで1つの仮想 IP を持ち、端末はそれをゲートウェイにします。優先度の最も高いルータがマスターになり、止まると次のルータが引き継ぎます。");
    let names: Vec<String> = ip.ifaces.iter().map(|i| i.name.clone()).collect();
    let mut del = None;
    for (n, g) in ip.vrrp.iter_mut().enumerate() {
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                egui::ComboBox::from_id_salt(("vrif", n)).selected_text(&g.iface).show_ui(ui, |ui| {
                    for i in &names {
                        ui.selectable_value(&mut g.iface, i.clone(), i);
                    }
                });
                ui.add(egui::DragValue::new(&mut g.vrid).range(1..=255).prefix("VRID "));
                ui.label("仮想 IP");
                addr(e, ui, &format!("vip{id}-{n}"), &mut g.vip, "例 10.0.0.254");
                if ui.small_button("✖").clicked() {
                    del = Some(n);
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::DragValue::new(&mut g.priority).range(1..=254).prefix("優先度 "));
                ui.checkbox(&mut g.preempt, "復帰したら取り返す");
                ui.label("監視する IF");
                egui::ComboBox::from_id_salt(("vrtr", n)).selected_text(g.track.as_deref().unwrap_or("なし")).show_ui(ui, |ui| {
                    ui.selectable_value(&mut g.track, None, "なし");
                    for i in &names {
                        ui.selectable_value(&mut g.track, Some(i.clone()), i);
                    }
                });
                if g.track.is_some() {
                    ui.add(egui::DragValue::new(&mut g.decrement).range(1..=254).prefix("ダウン時 -"));
                }
            });
            ui.label(match g.rt.state {
                VrrpState::Master => "● マスター",
                VrrpState::Backup => "○ バックアップ",
                VrrpState::Init => "停止",
            });
        });
    }
    if let Some(n) = del {
        ip.vrrp.remove(n);
        e.clear();
    }
    if ui.button("＋ グループを追加").clicked() {
        let vrid = (1..=255).find(|v| !ip.vrrp.iter().any(|g| g.vrid == *v)).unwrap_or(1);
        ip.vrrp.push(VrrpGroup { iface: names.first().cloned().unwrap_or_default(), vrid, ..Default::default() });
    }
}

fn waf(e: &mut Edits, ui: &mut egui::Ui, w: &mut WafConfig, key: &str) {
    ui.checkbox(&mut w.enabled, "WAF で検査する");
    if !w.enabled {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        ui.radio_value(&mut w.block, true, "遮断 (403)");
        ui.radio_value(&mut w.block, false, "記録だけ");
    });
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut w.sql_injection, "SQL インジェクション");
        ui.checkbox(&mut w.xss, "XSS");
        ui.checkbox(&mut w.traversal, "パストラバーサル");
        ui.checkbox(&mut w.command, "コマンド実行");
    });
    ui.horizontal_wrapped(|ui| {
        ui.add(egui::DragValue::new(&mut w.rate_limit).range(0..=100_000).prefix("上限 ").suffix(" 回/10秒")).on_hover_text("0 = 無制限");
        ui.label("禁止語");
        many(e, ui, &format!("{key}w"), &mut w.words, 110.0, "");
        ui.label("拒否する IP");
        many(e, ui, &format!("{key}d"), &mut w.deny, 110.0, "");
    });
}

fn lb(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &Around) {
    hint(ui, "仮想サーバへの接続を、生きているサーバに振り分けます。サーバ1台ならリバースプロキシや WAF として使えます。");
    let up: Vec<Vec<Option<bool>>> = ip.rt.lb.members.iter().map(|v| v.iter().map(|m| m.up).collect()).collect();
    let mut del = None;
    for (n, v) in ip.lb.iter_mut().enumerate() {
        let k = format!("lb{id}-{n}");
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut v.enabled, "");
                ui.add(egui::TextEdit::singleline(&mut v.name).desired_width(80.0));
                ui.label("VIP");
                addr(e, ui, &format!("{k}v"), &mut v.vip, "この機器の IP");
                ui.label(":");
                ui.add(egui::DragValue::new(&mut v.port).range(1..=65535));
                if ui.small_button("✖").clicked() {
                    del = Some(n);
                }
            });
            ui.horizontal_wrapped(|ui| {
                choose(ui, (&k, "mode"), &mut v.mode, &LbMode::ALL, |m| m.name().into());
                choose(ui, (&k, "algo"), &mut v.algorithm, &LbAlgorithm::ALL, |m| m.name().into());
                ui.label("固定");
                choose(ui, (&k, "pers"), &mut v.persistence, &LbPersistence::ALL, |m| m.name().into());
            });
            if v.mode == LbMode::L7Http {
                ui.horizontal_wrapped(|ui| {
                    if ui.checkbox(&mut v.tls, "HTTPS で受ける").changed() {
                        v.port = if v.tls { 443 } else { 80 };
                    }
                    if v.tls {
                        ui.label("証明書の名前");
                        many(e, ui, &format!("{k}t"), &mut v.tls_names, 120.0, "例 www.example.com");
                    }
                    ui.checkbox(&mut v.forwarded_for, "X-Forwarded-For");
                    ui.checkbox(&mut v.cache, "キャッシュ");
                });
                waf(e, ui, &mut v.waf, &k);
            } else {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut v.udp, "UDP");
                    if v.mode == LbMode::L4Nat {
                        ui.checkbox(&mut v.snat, "送信元も変換 (SNAT)").on_hover_text("サーバのゲートウェイがこの機器でないときに必要です");
                    } else {
                        ui.label(RichText::new("サーバのループバックの IP に VIP を設定してください").small());
                    }
                });
            }
            ui.horizontal_wrapped(|ui| {
                ui.label("死活監視");
                let kind = match v.health { HealthCheck::None => 0, HealthCheck::Tcp => 1, HealthCheck::Http(_) => 2 };
                let mut new = kind;
                choose(ui, (&k, "hc"), &mut new, &[0, 1, 2], |x| ["しない", "TCP 接続", "HTTP GET"][*x].into());
                if new != kind {
                    v.health = [HealthCheck::None, HealthCheck::Tcp, HealthCheck::Http("/".into())][new].clone();
                }
                if let HealthCheck::Http(p) = &mut v.health {
                    ui.add(egui::TextEdit::singleline(p).desired_width(80.0));
                }
                if new != 0 {
                    ui.add(egui::DragValue::new(&mut v.interval_secs).range(1..=300).suffix(" 秒ごと"));
                }
            });
            ui.label("サーバ");
            let mut gone = None;
            for (i, m) in v.members.iter_mut().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    let state = up.get(n).and_then(|x| x.get(i)).copied().flatten();
                    let (mark, color) = match state {
                        Some(true) => ("●", Color32::from_rgb(40, 180, 80)),
                        Some(false) => ("●", Color32::from_rgb(220, 60, 60)),
                        None => ("○", Color32::GRAY),
                    };
                    ui.colored_label(color, mark);
                    ui.checkbox(&mut m.enabled, "");
                    addr(e, ui, &format!("{k}m{i}"), &mut m.ip, "サーバの IP");
                    ui.label(":");
                    ui.add(egui::DragValue::new(&mut m.port).range(1..=65535));
                    ui.add(egui::DragValue::new(&mut m.weight).range(1..=100).prefix("重み "));
                    if v.mode == LbMode::L7Http {
                        ui.add(egui::TextEdit::singleline(&mut m.host).desired_width(80.0).hint_text("ホスト名 全て"));
                        ui.add(egui::TextEdit::singleline(&mut m.path).desired_width(60.0).hint_text("パス 全て"));
                    }
                    if ui.small_button("✖").clicked() {
                        gone = Some(i);
                    }
                });
            }
            if let Some(i) = gone {
                v.members.remove(i);
                e.clear();
            }
            if ui.small_button("＋ サーバを追加").clicked() {
                v.members.push(LbMember::default());
            }
        });
    }
    if let Some(n) = del {
        ip.lb.remove(n);
        e.clear();
    }
    ui.horizontal_wrapped(|ui| {
        if ui.button("＋ L4 仮想サーバ").clicked() {
            ip.lb.push(VirtualServer { members: vec![LbMember::default()], ..Default::default() });
        }
        if ui.button("＋ L7 (HTTP)").clicked() {
            ip.lb.push(VirtualServer { mode: LbMode::L7Http, members: vec![LbMember::default()], ..Default::default() });
        }
        if ui.button("＋ WAF").clicked() {
            let waf = WafConfig { enabled: true, ..Default::default() };
            ip.lb.push(VirtualServer { name: "waf".into(), mode: LbMode::L7Http, members: vec![LbMember::default()], waf, ..Default::default() });
        }
    });
}

fn proxy(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &Around) {
    let p = &mut ip.proxy;
    ui.horizontal(|ui| {
        ui.checkbox(&mut p.enabled, "有効");
        ui.add(egui::DragValue::new(&mut p.port).range(1..=65535).prefix("ポート "));
        ui.checkbox(&mut p.cache, "キャッシュ");
    });
    egui::Grid::new("proxy").num_columns(2).show(ui, |ui| {
        ui.label("禁止サイト");
        many(e, ui, &format!("pxd{id}"), &mut p.deny, 180.0, "例 games.test");
        ui.end_row();
        ui.label("使える端末");
        many(e, ui, &format!("pxc{id}"), &mut p.clients, 180.0, "全て 例 10.0.0.0/24");
        ui.end_row();
        ui.label("利用者");
        many(e, ui, &format!("pxu{id}"), &mut p.users, 180.0, "認証なし 例 taro:pass");
        ui.end_row();
    });
    hint(ui, "端末側は「その他の機能」の「この機器が使うプロキシ」か、curl -x で指定します。");
}

fn files(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &Around) {
    let s = &mut ip.services;
    ui.checkbox(&mut s.ftp, "FTP サーバ (TCP 21)");
    ui.checkbox(&mut s.tftp, "TFTP サーバ (UDP 69)");
    ui.checkbox(&mut s.file_upload, "書き込みを許可");
    ui.horizontal_wrapped(|ui| {
        ui.label("FTP の利用者");
        many(e, ui, &format!("ftu{id}"), &mut s.ftp_users, 180.0, "匿名可 例 taro:pass");
    });
    hint(ui, "ほかの機器の端末から: curl -u taro:pass -T memo.txt ftp://アドレス/ 、 tftp アドレス get readme.txt");
}

fn tunnels(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, around: &Around) {
    hint(ui, "トンネルは IP インターフェースとして一覧に加わります。そちらでアドレスを付け、相手のネットワークへの経路をトンネルの相手に向けます。");
    let mut del = None;
    for t in &mut ip.tunnels {
        let k = format!("tn{id}-{}", t.iface);
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                ui.strong(&t.iface);
                ui.label(t.kind.name());
                if !matches!(t.kind, TunnelKind::WireGuard(_)) {
                    ui.label("相手の IP");
                    addr(e, ui, &format!("{k}r"), &mut t.remote, "相手の外側の IP");
                }
                if ui.small_button("✖").clicked() {
                    del = Some(t.iface.clone());
                }
            });
            match &mut t.kind {
                TunnelKind::Gre { key } => {
                    ui.horizontal(|ui| {
                        ui.label("キー");
                        e.field::<u32>(ui, &format!("{k}k"), key.map(|k| k.to_string()).unwrap_or_default(), 70.0, "なし", |v| *key = v);
                    });
                }
                TunnelKind::IpIp => {}
                TunnelKind::WireGuard(w) => wireguard(e, ui, w, &k, id, &around.wg),
            }
        });
    }
    if let Some(n) = del {
        ip.remove_tunnel(&n);
        e.clear();
    }
    ui.horizontal_wrapped(|ui| {
        for (label, kind) in [("＋ GRE", TunnelKind::Gre { key: None }), ("＋ IPIP", TunnelKind::IpIp)] {
            if ui.button(label).clicked() {
                ip.add_tunnel(kind, Ipv4Addr::UNSPECIFIED);
            }
        }
        if ui.button("＋ WireGuard").clicked() {
            ip.add_tunnel(TunnelKind::WireGuard(Box::<WireGuard>::default()), Ipv4Addr::UNSPECIFIED);
        }
    });
}

fn wireguard(e: &mut Edits, ui: &mut egui::Ui, w: &mut WireGuard, k: &str, id: DeviceId, others: &[WgChoice]) {
    ui.horizontal_wrapped(|ui| {
        ui.add(egui::DragValue::new(&mut w.port).range(1..=65535).prefix("待受 UDP "));
        if ui.small_button("鍵を作り直す").clicked() {
            w.private_key = to_base64(&random_key());
        }
    });
    let mut key = w.public_key();
    ui.label("この機器の公開鍵");
    ui.add(egui::TextEdit::singleline(&mut key).desired_width(f32::INFINITY).interactive(false));
    let mut del = None;
    for (i, p) in w.peers.iter_mut().enumerate() {
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            text(ui, "ピア", &mut p.name, 90.0, "名前");
            if ui.small_button("✖").clicked() {
                del = Some(i);
            }
        });
        ui.horizontal(|ui| text(ui, "公開鍵", &mut p.public_key, 220.0, ""));
        ui.horizontal_wrapped(|ui| {
            ui.label("宛先");
            let cur = p.endpoint.map(|(a, q)| format!("{a}:{q}")).unwrap_or_default();
            e.field::<SocketAddrV4>(ui, &format!("{k}e{i}"), cur, 150.0, "相手からの接続を待つ", |v| p.endpoint = v.map(|a| (*a.ip(), a.port())));
            ui.add(egui::DragValue::new(&mut p.keepalive).range(0..=600).prefix("維持 ").suffix(" 秒")).on_hover_text("NAT の内側にいるとき 25 秒など。0 = 使わない");
        });
        ui.horizontal(|ui| {
            ui.label("AllowedIPs");
            many::<Ipv4Cidr>(e, ui, &format!("{k}a{i}"), &mut p.allowed, 200.0, "例 10.9.0.2/32 192.168.2.0/24");
        });
    }
    if let Some(i) = del {
        w.peers.remove(i);
        e.clear();
    }
    ui.horizontal_wrapped(|ui| {
        ui.label("＋ ピア:");
        for c in others.iter().filter(|c| c.device != id) {
            if w.peers.iter().any(|p| p.public_key == c.key) {
                continue;
            }
            if ui.small_button(&c.label).clicked() {
                w.peers.push(WgPeer {
                    name: c.label.clone(),
                    public_key: c.key.clone(),
                    endpoint: c.outside.map(|a| (a, c.port)),
                    allowed: c.inside.map(|a| Ipv4Cidr::new(a, 32)).into_iter().collect(),
                    ..Default::default()
                });
            }
        }
        if ui.small_button("手入力").clicked() {
            w.peers.push(WgPeer::default());
        }
    });
}

fn ipsec(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &Around) {
    hint(ui, "IKEv2 で鍵を交換し、両側のネットワークの間の通信を ESP で暗号化します。事前共有鍵とネットワークを両端で対にしてください。");
    let up: Vec<bool> = (0..ip.ipsec.len()).map(|c| ip.ipsec_up(c)).collect();
    let mut del = None;
    for (n, c) in ip.ipsec.iter_mut().enumerate() {
        let k = format!("is{id}-{n}");
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut c.enabled, "");
                ui.add(egui::TextEdit::singleline(&mut c.name).desired_width(80.0));
                if up[n] {
                    ui.colored_label(Color32::from_rgb(30, 130, 60), "● 確立");
                } else {
                    ui.colored_label(Color32::from_rgb(170, 90, 20), "○ 未確立");
                }
                if ui.small_button("✖").clicked() {
                    del = Some(n);
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("相手の IP");
                addr(e, ui, &format!("{k}r"), &mut c.remote, "誰からでも");
                text(ui, "事前共有鍵", &mut c.psk, 110.0, "");
            });
            ui.horizontal_wrapped(|ui| {
                ui.radio_value(&mut c.transport, false, "トンネルモード");
                ui.radio_value(&mut c.transport, true, "トランスポート");
                choose(ui, (&k, "c"), &mut c.cipher, &Cipher::ALL, |x| x.name().into());
            });
            if !c.transport {
                ui.horizontal_wrapped(|ui| {
                    ui.label("こちら側");
                    many(e, ui, &format!("{k}l"), &mut c.local_nets, 120.0, "例 192.168.1.0/24");
                    ui.label("相手側");
                    many(e, ui, &format!("{k}n"), &mut c.remote_nets, 120.0, "例 192.168.2.0/24");
                });
            }
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut c.initiate, "すぐに接続する");
                ui.add(egui::DragValue::new(&mut c.lifetime_secs).range(60..=86400).prefix("鍵の寿命 ").suffix(" 秒"));
                text(ui, "自分の ID", &mut c.local_id, 80.0, "IP");
                text(ui, "相手の ID", &mut c.remote_id, 80.0, "IP");
            });
        });
    }
    if let Some(n) = del {
        ip.ipsec.remove(n);
        e.clear();
    }
    if ui.button("＋ IPsec 接続を追加").clicked() {
        ip.ipsec.push(IpsecConn { name: format!("vpn{}", ip.ipsec.len() + 1), ..Default::default() });
    }
}

// ---------------------------------------------------------------------------
// state
// ---------------------------------------------------------------------------

/// Tables for the "state" tab: (title, text).
pub fn tables(d: &Device, now: SimTime) -> Vec<(&'static str, String)> {
    let mut v = vec![];
    if d.ap.is_some() || d.sta.is_some() || d.wlc.is_some() {
        v.push(("無線LAN", d.show_wifi(now)));
    }
    if !d.lags.is_empty() {
        v.push(("リンク集約", d.show_lag()));
    }
    if let Some(i) = &d.ips {
        v.push(("IDS / IPS", format!("検査したパケット {} / 遮断 {} / 遮断中の送信元 {}\n", i.rt.inspected, i.rt.dropped, i.rt.blocked.len())));
    }
    let Some(ip) = &d.ip else { return v };
    if ip.radius.enabled {
        v.push(("RADIUS", ip.show_radius(now)));
    }
    if !ip.vrrp.is_empty() {
        v.push(("VRRP", ip.show_vrrp()));
    }
    if !ip.lb.is_empty() {
        v.push(("ロードバランサ", ip.show_lb()));
    }
    if ip.proxy.enabled {
        v.push(("プロキシ", ip.show_proxy()));
    }
    if d.ips.is_some() || ip.lb.iter().any(|l| l.waf.enabled) {
        v.push(("セキュリティの警告", ip.show_alerts()));
    }
    if !ip.tunnels.is_empty() || !ip.vxlans.is_empty() {
        v.push(("トンネル", ip.show_tunnels()));
    }
    if ip.tunnels.iter().any(|t| matches!(t.kind, TunnelKind::WireGuard(_))) {
        v.push(("WireGuard", ip.show_wg(now)));
    }
    if !ip.ipsec.is_empty() {
        v.push(("IPsec", ip.show_ipsec(now)));
    }
    v
}
