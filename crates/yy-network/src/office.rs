//! Settings of a wired office: what the switch ports check, power, telephones,
//! the time, logs and monitoring, and the services people work with.

use crate::equipment::{addr, choose, delete_button, entry, hint, many, names, people, pick, row, section, server, tabs, text, Around, Offer};
use crate::util::{Edits, Request};
use eframe::egui::{self, Color32, RichText};
use netsim_core::addr::{Ipv4Cidr, MacAddr};
use netsim_core::desk::{Account, Office};
use netsim_core::device::{Device, DeviceId, DeviceType};
use netsim_core::eap::{EapMethod, Login};
use netsim_core::guard::{Binding, PortGuard, Supplicant, Violation};
use netsim_core::ipnode::{DhcpPool, IpNode};
use netsim_core::lldp::Power;
use netsim_core::mcast::Stream;
use netsim_core::network::Network;
use netsim_core::policy::Policy;
use netsim_core::smb::Share;
use netsim_core::usm::SnmpUser;
use netsim_core::voice::{CallState, Extension};
use netsim_core::SimTime;
use std::net::Ipv4Addr;

const RED: Color32 = Color32::from_rgb(200, 50, 50);
const GREEN: Color32 = Color32::from_rgb(30, 130, 60);
pub(crate) const WARN: Color32 = Color32::from_rgb(170, 90, 20);

fn maybe_addr(e: &mut Edits, ui: &mut egui::Ui, key: &str, label: &str, v: &mut Option<Ipv4Addr>, hint: &str) {
    ui.horizontal(|ui| {
        ui.label(label);
        let cur = v.map(|a| a.to_string()).unwrap_or_default();
        e.field::<Ipv4Addr>(ui, key, cur, 110.0, hint, |x| *v = x);
    });
}

/// "☑ VLAN 10": a network that may be missing.
fn maybe_vlan(ui: &mut egui::Ui, label: &str, v: &mut Option<u16>, first: u16) {
    ui.horizontal(|ui| {
        let mut on = v.is_some();
        if ui.checkbox(&mut on, label).changed() {
            *v = on.then_some(first);
        }
        if let Some(v) = v {
            ui.add(egui::DragValue::new(v).range(1..=4094).prefix("VLAN "));
        }
    });
}

// ---------------------------------------------------------------------------
// ports
// ---------------------------------------------------------------------------

pub fn device_config(e: &mut Edits, ui: &mut egui::Ui, d: &mut Device) {
    use DeviceType::*;
    let managed = d.switch.is_some() && d.dtype != IpPhone;
    if managed {
        guard(e, ui, d);
    } else if d.ports.iter().any(|p| p.kind.cabled()) && !matches!(d.dtype, Hub | Internet | PrivateEndpoint) {
        login(ui, d);
    }
    power(ui, d, managed);
}

fn guard(e: &mut Edits, ui: &mut egui::Ui, d: &mut Device) {
    let id = d.id;
    let Device { switch: Some(sw), ports, .. } = d else { return };
    let down = ports.iter().filter(|p| p.fault.is_some()).count();
    let g = &mut sw.guard;
    let used = down > 0 || g.dhcp_snooping || g.loop_detect || g.ports.iter().any(|p| *p != PortGuard::default());
    section(ui, "ポートの保護", used, |ui| {
        ui.strong("スイッチ全体");
        ui.checkbox(&mut g.dhcp_snooping, "DHCP スヌーピング").on_hover_text("「信頼する」ポート以外からの DHCP サーバの応答を捨て、だれがどの IP を借りたかを記録します。");
        ui.add_enabled_ui(g.dhcp_snooping, |ui| {
            ui.indent("snoop", |ui| {
                ui.checkbox(&mut g.arp_inspection, "ARP 検査 (DAI)").on_hover_text("記録と違う ARP を捨てます (なりすまし対策)。");
                ui.checkbox(&mut g.source_guard, "IP ソースガード").on_hover_text("記録と違う送信元 IP のパケットを捨てます。");
            });
        });
        ui.checkbox(&mut g.ra_guard, "RA ガード (IPv6)").on_hover_text("「信頼する」ポート以外からのルータ広告を捨てます。");
        ui.checkbox(&mut g.loop_detect, "ループ検知").on_hover_text("自分が出した検知フレームが戻ってきたポートを止めます。STP を使わない機器の先のループにも効きます。");
        ui.horizontal(|ui| {
            ui.label("止めたポートの自動復旧");
            ui.add(egui::DragValue::new(&mut g.recovery_secs).range(0..=3600).suffix(" 秒")).on_hover_text("0 は手動のみ");
        });
        if g.ports.iter().any(|p| p.dot1x || p.mab) {
            crate::equipment::radius_servers(e, ui, &format!("grd{id}"), &mut g.radius);
        }
        if g.arp_inspection || g.source_guard {
            ui.label("固定 IP の機器の登録 (MAC・IP・VLAN)");
            let mut del = None;
            for (i, b) in g.bindings.iter_mut().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    e.field::<MacAddr>(ui, &format!("gbm{id}-{i}"), b.mac.to_string(), 130.0, "MAC アドレス", |v| b.mac = v.unwrap_or(b.mac));
                    addr(e, ui, &format!("gbi{id}-{i}"), &mut b.ip, "IP アドレス");
                    ui.add(egui::DragValue::new(&mut b.vlan).range(1..=4094).prefix("VLAN "));
                    if ui.small_button("✖").clicked() {
                        del = Some(i);
                    }
                });
            }
            if let Some(i) = del {
                g.bindings.remove(i);
                e.clear();
            }
            if ui.button("＋ 登録を追加").clicked() {
                g.bindings.push(Binding { mac: MacAddr::ZERO, ip: Ipv4Addr::UNSPECIFIED, vlan: 1 });
            }
        }

        ui.add_space(4.0);
        ui.strong("ポートごと");
        let key = egui::Id::unique(("guarded port", id));
        let cabled: Vec<usize> = ports.iter().enumerate().filter(|(_, p)| p.kind.cabled()).map(|x| x.0).collect();
        let mut at = ui.data(|m| m.get_temp::<usize>(key)).filter(|p| cabled.contains(p)).or(cabled.first().copied()).unwrap_or(0);
        ui.horizontal_wrapped(|ui| {
            for &i in &cabled {
                let name = RichText::new(&ports[i].name);
                let name = match () {
                    _ if ports[i].fault.is_some() => name.color(RED).strong(),
                    _ if *g.port(i) != PortGuard::default() => name.strong(),
                    _ => name,
                };
                ui.selectable_value(&mut at, i, name);
            }
        });
        ui.data_mut(|m| m.insert_temp(key, at));
        if let Some(f) = ports.get(at).and_then(|p| p.fault.clone()) {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(RED, format!("停止中: {}", f.why));
                if ui.button("復旧する").clicked() {
                    ports[at].fault = None;
                }
            });
        }
        port_guard(e, ui, g.port_mut(at), &format!("pg{id}-{at}"));
        if cabled.len() > 1 && ui.button("この設定を全ポートにコピー").on_hover_text("「信頼する」の設定と、覚えた MAC アドレスはコピーしません。").clicked() {
            let from = g.port(at).clone();
            for &i in &cabled {
                let to = g.port_mut(i);
                let (trusted, macs) = (to.trusted, std::mem::take(&mut to.macs));
                *to = PortGuard { trusted, macs, ..from.clone() };
            }
            e.clear();
        }
        hint(ui, "だれが認証されたか、どのアドレスを覚えたかは「状態」タブで確認できます。");
    });
}

/// What is usually connected to a port: (name, what it is good for, settings).
fn port_roles() -> [(&'static str, &'static str, PortGuard); 4] {
    let d = PortGuard::default;
    [
        ("設定なし", "何も制限しません。", d()),
        ("社員の PC", "スイッチの接続を断り (BPDU ガード)、1台だけを使えるようにし、流しすぎを止めます。", PortGuard { bpdu_guard: true, max_macs: 1, storm_pps: 1000, ..d() }),
        ("IP 電話 + PC", "PC は 2 台まで (電話を含む)、電話には音声 VLAN を知らせます。", PortGuard { bpdu_guard: true, max_macs: 2, storm_pps: 1000, voice_vlan: Some(50), ..d() }),
        ("サーバ・ルータ側", "DHCP サーバの応答やルータ広告を通します。", PortGuard { trusted: true, ..d() }),
    ]
}

fn port_guard(e: &mut Edits, ui: &mut egui::Ui, p: &mut PortGuard, key: &str) {
    ui.group(|ui| {
        ui.label("つなぐもの (おすすめの設定を入れる)");
        ui.horizontal_wrapped(|ui| {
            for (name, why, set) in port_roles() {
                let same = PortGuard { macs: p.macs.clone(), ..set.clone() } == *p;
                if ui.selectable_label(same, name).on_hover_text(why).clicked() {
                    *p = PortGuard { macs: std::mem::take(&mut p.macs), ..set };
                    e.clear();
                }
            }
        });
        let on = |x: bool, name: &str| if x { format!("● {name}") } else { name.to_string() };
        let pages = [
            on(p.dot1x || p.mab, "認証"),
            on(p.max_macs > 0 || p.isolated || p.trusted, "使える端末"),
            on(p.bpdu_guard || p.root_guard || p.storm_pps > 0, "事故防止"),
            on(p.voice_vlan.is_some() || p.dscp.is_some() || p.no_poe, "電話・給電"),
        ];
        match tabs(ui, key, &pages) {
            0 => {
                ui.checkbox(&mut p.dot1x, "利用者のログインを求める (802.1X)").on_hover_text("RADIUS サーバがログインを認めた端末だけが使えます。");
                ui.checkbox(&mut p.mab, "登録した機器を許可する (MAC アドレス認証)").on_hover_text("802.1X に答えない機器を、RADIUS サーバに登録した MAC アドレスで許可します。");
                if p.dot1x || p.mab {
                    ui.label("次のときは、別の VLAN にだけつなぐ");
                    maybe_vlan(ui, "認証に対応していない機器 (ゲスト)", &mut p.guest_vlan, 30);
                    maybe_vlan(ui, "認証に失敗した端末", &mut p.fail_vlan, 99);
                    maybe_vlan(ui, "RADIUS サーバが応答しない", &mut p.critical_vlan, 1);
                }
            }
            1 => {
                row(ui, "使える台数", |ui| {
                    ui.add(egui::DragValue::new(&mut p.max_macs).range(0..=100).custom_formatter(|v, _| if v == 0.0 { "制限なし".into() } else { format!("{v} 台まで") }).custom_parser(|s| s.trim_end_matches(|c: char| !c.is_ascii_digit()).parse().ok()));
                });
                if p.max_macs > 0 {
                    row(ui, "超えたら", |ui| choose(ui, (key, "violation"), &mut p.violation, &Violation::ALL, |v| v.name().into()));
                    ui.checkbox(&mut p.sticky, "最初につないだ端末を覚え、ほかを断る (sticky)");
                }
                if p.sticky || !p.macs.is_empty() {
                    row(ui, "許可する MAC", |ui| many(e, ui, &format!("{key}m"), &mut p.macs, 200.0, "なし"));
                }
                ui.checkbox(&mut p.trusted, "信頼する (DHCP サーバやルータの側)");
                ui.checkbox(&mut p.isolated, "分離する (ほかの分離ポートと通信させない)");
            }
            2 => {
                ui.checkbox(&mut p.bpdu_guard, "スイッチがつながれたらポートを止める (BPDU ガード)");
                ui.checkbox(&mut p.root_guard, "この先のスイッチをルートブリッジにしない (ルートガード)");
                row(ui, "一斉送信の上限", |ui| {
                    ui.add(egui::DragValue::new(&mut p.storm_pps).range(0..=100_000).suffix(" フレーム/秒")).on_hover_text("ブロードキャストとマルチキャスト (ストーム制御)。0 は制限なし");
                });
                if p.storm_pps > 0 {
                    ui.checkbox(&mut p.storm_shutdown, "上限を超えたらポートを止める");
                }
            }
            _ => {
                maybe_vlan(ui, "IP 電話に音声 VLAN を知らせる (LLDP)", &mut p.voice_vlan, 50);
                ui.horizontal(|ui| {
                    let mut on = p.dscp.is_some();
                    if ui.checkbox(&mut on, "通信の優先度を付け直す").changed() {
                        p.dscp = on.then_some(0);
                    }
                    if let Some(v) = &mut p.dscp {
                        choose(ui, (key, "dscp"), v, &[0, 34, 46], |v| match v {
                            0 => "普通 (0)".into(),
                            34 => "映像 (34)".into(),
                            46 => "音声 (46)".into(),
                            n => format!("DSCP {n}"),
                        });
                        ui.add(egui::DragValue::new(v).range(0..=63));
                    }
                });
                let mut poe = !p.no_poe;
                ui.checkbox(&mut poe, "電力を送る (PoE)");
                p.no_poe = !poe;
            }
        }
    });
}

fn login(ui: &mut egui::Ui, d: &mut Device) {
    section(ui, "有線 LAN のログイン (802.1X)", d.dot1x.is_some(), |ui| {
        let mut on = d.dot1x.is_some();
        if ui.checkbox(&mut on, "ケーブルをつないだときにログインする").changed() {
            d.dot1x = on.then(|| Supplicant::new(Login::default()));
        }
        let Some(s) = &mut d.dot1x else { return };
        let status = s.status();
        ui.colored_label(if status == "認証済み" { GREEN } else { WARN }, status);
        let before = format!("{:?}", s.login);
        let Login { method, user, password, verify } = &mut s.login;
        ui.horizontal_wrapped(|ui| {
            choose(ui, ("wired eap", d.id), method, &[EapMethod::Peap, EapMethod::Tls], |m| match m {
                EapMethod::Peap => "PEAP (名前とパスワード)".into(),
                EapMethod::Tls => "EAP-TLS (証明書)".into(),
            });
            text(ui, "ユーザー名", user, 90.0, "");
            if *method == EapMethod::Peap {
                text(ui, "パスワード", password, 90.0, "");
            }
        });
        ui.checkbox(verify, "サーバの証明書を確かめる");
        // start again with the new name
        if before != format!("{:?}", s.login) || ui.button("もう一度ログイン").clicked() {
            *s = Supplicant::new(s.login.clone());
        }
    });
}

fn power(ui: &mut egui::Ui, d: &mut Device, managed: bool) {
    section(ui, "電源・近隣・優先制御", d.starved, |ui| {
        if let Some(w) = d.dtype.poe_watts() {
            ui.horizontal_wrapped(|ui| {
                ui.label("電源");
                ui.radio_value(&mut d.power, Power::Ac, "コンセント");
                ui.radio_value(&mut d.power, Power::Poe, format!("PoE ({w} W)"));
            });
            if d.starved {
                ui.colored_label(RED, "電力が届いていません。PoE スイッチの給電電力とポートの設定を確認してください。");
            }
        }
        if let Some(sw) = d.switch.as_mut().filter(|_| managed) {
            ui.horizontal(|ui| {
                ui.label("PoE の給電電力");
                ui.add(egui::DragValue::new(&mut sw.guard.poe_watts).range(0..=1500).suffix(" W")).on_hover_text("全ポートの合計。0 は PoE なし。足りなければ、番号の若いポートから給電します。");
            });
            ui.checkbox(&mut sw.igmp_snooping, "IGMP スヌーピング").on_hover_text("マルチキャスト (カメラの映像など) を、受信したい機器のポートにだけ送ります。");
        }
        ui.checkbox(&mut d.lldp.enabled, "LLDP で自分を知らせる").on_hover_text("隣の機器は「状態」タブか show lldp に出ます。IP電話はこれで音声 VLAN を知ります。");
        ui.checkbox(&mut d.qos, "優先制御 (QoS)").on_hover_text("混んだとき、音声や映像 (DSCP の大きいもの) から先に送ります。回線の両端の機器で使います。");
        ui.checkbox(&mut d.wake_on_lan, "Wake-on-LAN で起きる").on_hover_text("電源を切っても、別の機器の wakeonlan <MAC> で起動します。");
    });
}

// ---------------------------------------------------------------------------
// services
// ---------------------------------------------------------------------------

pub type Part = fn(&mut Edits, &mut egui::Ui, &mut IpNode, DeviceId, &Around);

/// (title, settings, what the device is for, in use)
pub fn parts(t: DeviceType, ip: &IpNode) -> Vec<(&'static str, Part, bool, bool)> {
    use DeviceType::*;
    let o = &ip.office;
    let desk = matches!(t, Pc | Laptop | Smartphone);
    vec![
        ("ドメイン (利用者・ポリシー・参加機器)", directory, t == DirectoryServer, o.directory || !o.accounts.is_empty()),
        ("メールサーバ (SMTP / IMAP / POP3)", mail, t == MailServer, o.mail),
        ("共有フォルダ (SMB)", shares, matches!(t, FileServer | Server), o.smb),
        ("プリンタ", printer, t == Printer, o.printer.is_some()),
        ("電話", voice, matches!(t, Pbx | IpPhone), ip.voice.pbx || ip.voice.phone),
        ("カメラ・マルチキャスト", multicast, t == Camera, !ip.mcast.is_default()),
        ("使う人 (ログオン・メール)", worker, desk, !o.user.is_empty() || !o.mail_server.is_empty()),
        ("時刻・ログ・監視 (NTP / Syslog / SNMP)", manage, t == MonitorServer, !ip.manage.is_default()),
    ]
}

fn accounts(ui: &mut egui::Ui, e: &mut Edits, list: &mut Vec<Account>, key: &str, full: bool) {
    let shown: Vec<_> = list.iter().map(|a| (a.name.clone(), a.disabled.then_some(Color32::GRAY))).collect();
    let (at, more) = pick(ui, key, &shown, "利用者を追加");
    if more {
        e.clear();
        list.push(Account { name: format!("user{}", list.len() + 1), password: "password".into(), ..Default::default() });
    }
    let Some(i) = at else { return };
    let known = people(list);
    let groups = &known[..known.len() - list.len()];
    let mut del = false;
    ui.group(|ui| {
        let a = &mut list[i];
        entry(ui, "ログイン名", &mut a.name, 130.0, "");
        entry(ui, "パスワード", &mut a.password, 130.0, "");
        if full {
            entry(ui, "氏名", &mut a.full_name, 130.0, "");
            row(ui, "グループ", |ui| names(e, ui, &format!("{key}g{i}"), &mut a.groups, groups, "なし"));
            row(ui, "無線・有線の認証後", |ui| maybe_vlan(ui, "VLAN を決める", &mut a.vlan, 10));
        }
        let mut on = !a.disabled;
        row(ui, "状態", |ui| {
            ui.radio_value(&mut on, true, "使える");
            ui.radio_value(&mut on, false, "停止中");
        });
        a.disabled = !on;
        del = delete_button(ui, "この利用者を削除");
    });
    if del {
        list.remove(i);
        e.clear();
    }
}

/// Who checks the passwords: this device or a domain.
fn logins(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, key: &str, a: &Around) {
    let o = &mut ip.office;
    row(ui, "利用者の確認", |ui| {
        if ui.radio(o.directory_server.is_some(), "ドメイン").clicked() && o.directory_server.is_none() {
            let d = a.domains.iter().find(|d| d.1.eq_ignore_ascii_case(&o.domain)).or(a.domains.first());
            o.directory_server = Some(d.map_or(Ipv4Addr::UNSPECIFIED, |d| d.0));
            if let Some(d) = d {
                o.domain = d.1.clone();
            }
        }
        if ui.radio(o.directory_server.is_none(), "この機器に登録した人").clicked() {
            o.directory_server = None;
        }
    });
    if o.directory_server.is_none() {
        return;
    }
    let before = o.directory_server;
    server(e, ui, &format!("{key}{id}"), "ドメインのサーバ", &mut o.directory_server, "IP アドレス", a, Offer::Domain);
    if before != o.directory_server {
        // (an empty field is not "this device")
        let now = o.directory_server.unwrap_or(Ipv4Addr::UNSPECIFIED);
        o.directory_server = Some(now);
        if let Some(d) = a.domains.iter().find(|d| d.0 == now) {
            o.domain = d.1.clone();
        }
    }
    entry(ui, "ドメイン名", &mut o.domain, 150.0, "corp.example");
    if !a.domains.iter().any(|d| Some(d.0) == o.directory_server) {
        ui.colored_label(WARN, "このアドレスに、ドメインのサーバはありません。");
    }
}

/// The people and groups that shares and policies can name.
fn known(o: &Office, a: &Around) -> Vec<String> {
    match o.directory_server {
        Some(s) if !o.directory => a.domains.iter().find(|d| d.0 == s).map_or(vec![], |d| d.2.clone()),
        _ => people(&o.accounts),
    }
}

fn directory(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, a: &Around) {
    ui.checkbox(&mut ip.office.directory, "この機器でドメインを管理する");
    if !ip.office.directory {
        return hint(ui, "利用者・グループ・会社の決まり (グループポリシー) を1か所にまとめ、PC やサーバのログインに使います。");
    }
    entry(ui, "ドメイン名", &mut ip.office.domain, 150.0, "corp.example");
    if !crate::join::domain_ready(ip) {
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(WARN, "⚠ 名前解決 (DNS) の設定がドメインに合っていません。");
            if ui.button("直す").on_hover_text("この機器を DNS サーバにし、ドメインのゾーンと、PC からの名前の登録を有効にします。").clicked() {
                crate::join::prepare_domain(ip);
                e.clear();
            }
        });
    }
    if ui.button("🖥 実機の PC をこのドメインに参加させる…").clicked() {
        e.request = Some(Request::Join(id));
    }
    let o = &mut ip.office;
    let pages = [format!("利用者 {}", o.accounts.len()), format!("ポリシー {}", o.policies.len()), format!("参加機器 {}", o.computers.len()), "安全・詳細".into()];
    match tabs(ui, &format!("dir{id}"), &pages) {
        0 => accounts(ui, e, &mut o.accounts, &format!("acc{id}"), true),
        1 => policies(ui, e, o, id, a),
        2 => computers(ui, o),
        _ => {
            row(ui, "パスワードの間違い", |ui| {
                ui.add(egui::DragValue::new(&mut o.lockout).range(0..=20).suffix(" 回でロック")).on_hover_text("0 はロックしない");
            });
            strict(ui, o);
            hint(ui, "使うポート: LDAP 389 / 636、グローバルカタログ 3268 / 3269、Kerberos 88 / 464、ファイル共有 445、RPC 135 / 49664");
            hint(ui, "この機器を RADIUS サーバにもすると、無線や有線の認証にも同じ利用者と VLAN を使います。");
        }
    }
}

fn computers(ui: &mut egui::Ui, o: &mut Office) {
    if o.computers.is_empty() {
        ui.label("まだありません。");
    }
    let mut del = None;
    egui::Grid::new("joined computers").num_columns(3).striped(true).show(ui, |ui| {
        for (i, c) in o.computers.iter().enumerate() {
            ui.strong(&c.name);
            let os = c.attributes.iter().find(|a| a.0.eq_ignore_ascii_case("operatingSystem")).and_then(|a| a.1.first());
            let by = if c.by.is_empty() { String::new() } else { format!("{} が参加させた", c.by) };
            ui.label([os.cloned().unwrap_or_default(), by].join(" ").trim());
            if ui.small_button("外す").clicked() {
                del = Some(i);
            }
            ui.end_row();
        }
    });
    if let Some(i) = del {
        o.computers.remove(i);
    }
    hint(ui, "仮想のファイルサーバは、その機器の「共有フォルダ」の設定から参加させます。実機の PC は上のボタンの手順で参加させます。");
}

fn strict(ui: &mut egui::Ui, o: &mut Office) {
    ui.checkbox(&mut o.require_tls, "暗号化していない接続ではパスワードを受け付けない");
}

fn policies(ui: &mut egui::Ui, e: &mut Edits, o: &mut Office, id: DeviceId, a: &Around) {
    hint(ui, "ログオンした PC に配る設定です。空の項目は PC の設定を変えません。");
    let known = people(&o.accounts);
    let groups = &known[..known.len() - o.accounts.len()];
    let shown: Vec<_> = o.policies.iter().map(|p| (p.name.clone(), None)).collect();
    let (at, more) = pick(ui, &format!("pol{id}"), &shown, "ポリシーを追加");
    if more {
        e.clear();
        o.policies.push(Policy { name: format!("ポリシー {}", o.policies.len() + 1), ..Default::default() });
    }
    let Some(i) = at else { return };
    let mut del = false;
    ui.group(|ui| {
        let p = &mut o.policies[i];
        entry(ui, "名前", &mut p.name, 150.0, "");
        row(ui, "対象のグループ", |ui| names(e, ui, &format!("polg{id}-{i}"), &mut p.groups, groups, "全員"));
        ui.label("ネットワークドライブ");
        let mut gone = None;
        for (k, d) in p.drives.iter_mut().enumerate() {
            let (letter, path) = d.split_once(' ').unwrap_or(("S:", d.as_str()));
            let (mut letter, mut path) = (letter.to_string(), path.trim().to_string());
            ui.horizontal_wrapped(|ui| {
                ui.add_space(12.0);
                egui::ComboBox::from_id_salt(("drive", id, i, k)).width(44.0).selected_text(&letter).show_ui(ui, |ui| {
                    for c in 'D'..='Z' {
                        ui.selectable_value(&mut letter, format!("{c}:"), format!("{c}:"));
                    }
                });
                ui.add(egui::TextEdit::singleline(&mut path).desired_width(190.0).hint_text("//サーバ/共有名"));
                if !a.shares.is_empty() {
                    ui.menu_button("選ぶ ▾", |ui| {
                        for s in &a.shares {
                            if ui.button(s).clicked() {
                                path = s.clone();
                                ui.close();
                            }
                        }
                    });
                }
                if ui.small_button("✖").clicked() {
                    gone = Some(k);
                }
            });
            let new = format!("{letter} {path}");
            if *d != new {
                *d = new;
            }
        }
        if let Some(k) = gone {
            p.drives.remove(k);
        }
        if ui.small_button("＋ ドライブ").clicked() {
            let free = ('S'..='Z').map(|c| format!("{c}:")).find(|c| !p.drives.iter().any(|d| d.starts_with(c.as_str()))).unwrap_or("S:".into());
            p.drives.push(format!("{free} "));
        }
        entry(ui, "ログオン時の知らせ", &mut p.message, 190.0, "なし");
        entry(ui, "メールサーバ", &mut p.mail_server, 150.0, "変えない");
        entry(ui, "プロキシ", &mut p.proxy, 150.0, "変えない 例 proxy:3128");
        ui.checkbox(&mut p.corporate_ca, "SWG の検査用証明書を信頼させる (仮想の PC だけ)");
        server(e, ui, &format!("poln{id}-{i}"), "時刻の相手", &mut p.ntp, "変えない", a, Offer::Time);
        ui.checkbox(&mut p.secure, "ディレクトリとメールへの接続を TLS にする");
        del = delete_button(ui, "このポリシーを削除");
    });
    if del {
        o.policies.remove(i);
        e.clear();
    }
    hint(ui, "実機の Windows に効くのは、ネットワークドライブ・ログオン時の知らせ・プロキシ・時刻の相手です。");
}

fn mail(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, a: &Around) {
    ui.checkbox(&mut ip.office.mail, "この機器をメールサーバにする").on_hover_text("TCP 25 / 587 / 143 / 110、TLS は 465 / 993 / 995");
    if !ip.office.mail {
        return;
    }
    entry(ui, "受け取るドメイン", &mut ip.office.mail_domain, 150.0, "corp.example");
    logins(e, ui, ip, id, "mdir", a);
    if ip.office.directory_server.is_none() {
        accounts(ui, e, &mut ip.office.accounts, &format!("macc{id}"), false);
    }
    strict(ui, &mut ip.office);
    hint(ui, "ほかのドメイン宛ては、DNS の MX レコードで相手のサーバを探して送ります。届かなければ差出人に返します。");
}

fn shares(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, a: &Around) {
    ui.checkbox(&mut ip.office.smb, "フォルダをほかの機器と共有する (SMB)");
    if !ip.office.smb {
        return;
    }
    let pages = [format!("共有フォルダ {}", ip.office.shares.len()), "利用者・ドメイン".into()];
    if tabs(ui, &format!("smb{id}"), &pages) == 1 {
        logins(e, ui, ip, id, "sdir", a);
        if ip.office.directory_server.is_none() {
            accounts(ui, e, &mut ip.office.accounts, &format!("sacc{id}"), false);
        } else {
            membership(e, ui, ip, id);
        }
        return strict(ui, &mut ip.office);
    }
    let who = known(&ip.office, a);
    let list = &mut ip.office.shares;
    let shown: Vec<_> = list.iter().map(|s| (s.name.clone(), None)).collect();
    let (at, more) = pick(ui, &format!("sh{id}"), &shown, "共有を追加");
    if more {
        e.clear();
        let n = list.len() + 1;
        list.push(Share { name: format!("share{n}"), path: format!("share{n}"), ..Default::default() });
    }
    if let Some(i) = at {
        let mut del = false;
        ui.group(|ui| {
            let s = &mut list[i];
            entry(ui, "共有名", &mut s.name, 130.0, "");
            entry(ui, "この機器のフォルダ", &mut s.path, 130.0, "全部");
            row(ui, "開ける人", |ui| names(e, ui, &format!("sha{id}-{i}"), &mut s.allowed, &who, "全員"));
            row(ui, "書き込み", |ui| {
                ui.radio_value(&mut s.read_only, false, "できる");
                ui.radio_value(&mut s.read_only, true, "読み取り専用");
            });
            if !s.read_only {
                row(ui, "書き込める人", |ui| names(e, ui, &format!("shw{id}-{i}"), &mut s.writers, &who, "開ける人全員"));
            }
            ui.checkbox(&mut s.encrypt, "通信を暗号化する (SMB 3 に対応した相手だけが開ける)");
            del = delete_button(ui, "この共有をやめる");
        });
        if del {
            list.remove(i);
            e.clear();
        }
    }
    hint(ui, "PC の「操作 / ログ」タブのボタンか、端末の smbclient //アドレス/共有名 -c \"ls\" で開けます。");
}

/// Is this server a member of its domain, and how it becomes one.
fn membership(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId) {
    let o = &ip.office;
    if !o.machine_password.is_empty() {
        ui.colored_label(GREEN, format!("✔ {} に参加しています (Kerberos が使えます)", o.domain));
        return;
    }
    ui.group(|ui| {
        ui.colored_label(WARN, "ドメインにはまだ参加していません");
        hint(ui, "参加しなくても利用者は確かめられますが、Kerberos のチケットでは開けません。");
        let (mut user, mut password) = (std::mem::take(e.draft("join user")), std::mem::take(e.draft("join password")));
        entry(ui, "ドメインの利用者", &mut user, 130.0, "administrator");
        row(ui, "パスワード", |ui| ui.add(egui::TextEdit::singleline(&mut password).password(true).desired_width(130.0)));
        let good = [&user, &password, &o.domain].iter().all(|x| !x.is_empty() && !x.contains(char::is_whitespace));
        if ui.add_enabled(good, egui::Button::new("参加する")).clicked() {
            let to = o.directory_server.map_or(String::new(), |s| s.to_string());
            e.request = Some(Request::Run(id, format!("join {} {user} {password} {to}", o.domain)));
            password.clear();
        }
        *e.draft("join user") = user;
        *e.draft("join password") = password;
    });
}

fn printer(_: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, _: DeviceId, _: &Around) {
    let mut on = ip.office.printer.is_some();
    if ui.checkbox(&mut on, "ネットワークプリンタ (IPP TCP 631 / TCP 9100)").changed() {
        ip.office.printer = on.then(Default::default);
    }
    let Some(p) = &mut ip.office.printer else { return };
    ui.horizontal_wrapped(|ui| {
        ui.label("速さ");
        ui.add(egui::DragValue::new(&mut p.pages_per_minute).range(1..=200).suffix(" 枚/分"));
        ui.label("用紙");
        ui.add(egui::DragValue::new(&mut p.paper).range(0..=5000).suffix(" 枚"));
        if ui.button("補給").clicked() {
            p.paper = 250;
        }
    });
    if p.paper == 0 {
        ui.colored_label(RED, "用紙がありません");
    }
    hint(ui, "PC の端末から: lp -h プリンタのアドレス readme.txt");
}

fn voice(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, a: &Around) {
    let v = &mut ip.voice;
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut v.phone, "電話として使う");
        ui.checkbox(&mut v.pbx, "電話をつなぐ PBX にする (SIP, UDP 5060)");
    });
    if v.phone {
        ui.horizontal_wrapped(|ui| {
            text(ui, "内線番号", &mut v.number, 60.0, "201");
            text(ui, "パスワード", &mut v.password, 90.0, "");
        });
        server(e, ui, &format!("vsrv{id}"), "電話をつなぐ PBX", &mut v.server, "DHCP で通知", a, Offer::Pbx);
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut v.auto_answer, "自動で電話に出る");
            ui.label("優先度 (DSCP)");
            ui.add(egui::DragValue::new(&mut v.dscp).range(0..=63)).on_hover_text("46 = 音声 (EF)");
        });
        let r = &ip.rt.voice;
        let (color, s) = if r.registered { (GREEN, "PBX に登録済み".into()) } else { (RED, format!("PBX に未登録 {}", r.problem)) };
        ui.colored_label(color, s);
        hint(ui, "電話は「操作 / ログ」タブでかけられます。");
    }
    if v.pbx {
        ui.strong("内線");
        let mut del = None;
        for (i, x) in v.extensions.iter_mut().enumerate() {
            ui.horizontal_wrapped(|ui| {
                text(ui, "番号", &mut x.number, 50.0, "");
                text(ui, "パスワード", &mut x.password, 80.0, "");
                text(ui, "名前", &mut x.name, 90.0, "");
                if ui.small_button("✖").clicked() {
                    del = Some(i);
                }
            });
        }
        if let Some(i) = del {
            v.extensions.remove(i);
        }
        if ui.button("＋ 内線を追加").clicked() {
            let number = (201..).map(|n: u32| n.to_string()).find(|n| v.extensions.iter().all(|x| x.number != *n)).unwrap();
            v.extensions.push(Extension { password: format!("pw{number}"), number, name: String::new() });
        }
    }
}

fn multicast(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &Around) {
    let m = &mut ip.mcast;
    let mut on = m.stream.is_some();
    if ui.checkbox(&mut on, "映像を配信する").changed() {
        m.stream = on.then_some(Stream { group: Ipv4Addr::new(239, 1, 1, 1), port: 5004, kbps: 1000 });
    }
    if let Some(s) = &mut m.stream {
        ui.horizontal_wrapped(|ui| {
            ui.label("グループ");
            e.field::<Ipv4Addr>(ui, &format!("mcs{id}"), s.group.to_string(), 100.0, "239.1.1.1", |v| {
                if let Some(v) = v.filter(Ipv4Addr::is_multicast) {
                    s.group = v;
                }
            });
            ui.add(egui::DragValue::new(&mut s.port).range(1..=65535).prefix("UDP "));
            ui.add(egui::DragValue::new(&mut s.kbps).range(8..=20_000).suffix(" kbps"));
        });
    }
    ui.horizontal_wrapped(|ui| {
        ui.label("受信するグループ");
        many(e, ui, &format!("mcj{id}"), &mut m.join, 180.0, "なし 例 239.1.1.1");
    });
    ui.checkbox(&mut m.routing, "ほかのネットワークへも中継する (マルチキャストルーティング)");
    ui.checkbox(&mut m.querier, "受信者を尋ねる (IGMP クエリア)").on_hover_text("IGMP スヌーピングのスイッチには、受信者を定期的に尋ねる機器が1台必要です。");
}

fn worker(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, a: &Around) {
    match &ip.rt.desk.login {
        Some(l) => ui.colored_label(GREEN, format!("● {} がログオン中 {}", l.user, l.groups.join("・"))),
        None => ui.label("○ ログオンしていません"),
    };
    entry(ui, "ログイン名", &mut ip.office.user, 130.0, "");
    entry(ui, "パスワード", &mut ip.office.password, 130.0, "");
    logins(e, ui, ip, id, "wdir", a);
    row(ui, "メールサーバ", |ui| {
        ui.add(egui::TextEdit::singleline(&mut ip.office.mail_server).desired_width(150.0).hint_text("なし"));
        let all: Vec<_> = a.servers.iter().filter(|s| s.0 == Offer::Mail).collect();
        if !all.is_empty() {
            ui.menu_button("選ぶ ▾", |ui| {
                for (_, name, at) in all {
                    if ui.button(format!("{name}  {at}")).clicked() {
                        ip.office.mail_server = at.to_string();
                        ui.close();
                    }
                }
            });
        }
    });
    row(ui, "メールの読み方", |ui| {
        ui.radio_value(&mut ip.office.imap, true, "IMAP").on_hover_text("メールはサーバに残ります");
        ui.radio_value(&mut ip.office.imap, false, "POP3").on_hover_text("メールはこの PC に移ります");
    });
    ui.checkbox(&mut ip.office.secure, "TLS で暗号化し、サーバの証明書を確かめる");
    hint(ui, "「操作 / ログ」タブのボタンで、ログオン・メール・印刷・ファイル共有・電話を試せます。");
}

fn manage(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, a: &Around) {
    let m = &mut ip.manage;
    match tabs(ui, &format!("man{id}"), &["時刻".into(), "ログ".into(), "監視".into()]) {
        0 => {
            row(ui, "この機器の時計", |ui| {
                ui.radio_value(&mut m.real_time, false, "仮想の時刻").on_hover_text("シミュレーションの中の時刻。起動時にずらせます。");
                ui.radio_value(&mut m.real_time, true, "現実の時刻").on_hover_text("実機の PC とやり取りする機器に使います。Kerberos は時計が5分以上違うと失敗します。");
            });
            if !m.real_time {
                row(ui, "起動時のずれ", |ui| ui.add(egui::DragValue::new(&mut m.clock_error_ms).speed(100.0).suffix(" ms")));
                server(e, ui, &format!("ntp{id}"), "時刻を合わせる相手", &mut m.ntp_from, "なし (DHCPも可)", a, Offer::Time);
            }
            ui.checkbox(&mut m.ntp_server, "ほかの機器に時刻を教える (NTP サーバ)");
            ui.checkbox(&mut m.mdns, "「機器名.local」という名前に答える (mDNS)");
        }
        1 => {
            server(e, ui, &format!("slog{id}"), "ログの送り先", &mut m.syslog_to, "なし", a, Offer::Logs);
            ui.checkbox(&mut m.syslog_server, "ほかの機器のログを集める (Syslog サーバ)");
            hint(ui, "集めたログは「状態」タブに出ます。");
        }
        _ => {
            ui.strong("見張られる側 (SNMP で状態を答える)");
            entry(ui, "v2c の合言葉", &mut m.community, 110.0, "答えない");
            let shown: Vec<_> = m.snmp_users.iter().map(|u| (u.name.clone(), None)).collect();
            ui.label("v3 の利用者 (暗号化できます)");
            let (at, more) = pick(ui, &format!("snmp{id}"), &shown, "v3 の利用者");
            if more {
                m.snmp_users.push(SnmpUser { name: "ops".into(), auth: "password1".into(), secret: "password2".into(), sha256: false });
            }
            if let Some(i) = at {
                let mut del = false;
                ui.group(|ui| {
                    let u = &mut m.snmp_users[i];
                    entry(ui, "名前", &mut u.name, 110.0, "");
                    entry(ui, "認証パスワード", &mut u.auth, 110.0, "認証なし");
                    entry(ui, "暗号パスワード", &mut u.secret, 110.0, "暗号化なし");
                    row(ui, "認証の方式", |ui| {
                        ui.radio_value(&mut u.sha256, false, "SHA-1");
                        ui.radio_value(&mut u.sha256, true, "SHA-256");
                    });
                    del = delete_button(ui, "この利用者を削除");
                });
                if del {
                    m.snmp_users.remove(i);
                }
            }
            server(e, ui, &format!("trap{id}"), "異常の通知先", &mut m.trap_to, "なし", a, Offer::Monitor);
            ui.add_space(4.0);
            ui.strong("見張る側");
            row(ui, "見張る機器", |ui| many(e, ui, &format!("wat{id}"), &mut m.watch, 200.0, "なし 例 10.0.1.1 10.0.1.2"));
            hint(ui, "相手と同じ合言葉か、先頭の v3 利用者で問い合わせます。結果は「状態」タブに出ます。");
        }
    }
}

/// The rest of a DHCP pool.
pub fn pool_options(e: &mut Edits, ui: &mut egui::Ui, p: &mut DhcpPool, key: &str) {
    ui.collapsing("固定割当・オプション", |ui| {
        if p.iface.is_empty() {
            ui.horizontal(|ui| {
                ui.label("中継されてくるネットワーク");
                let cur = p.subnet.map(|s| s.to_string()).unwrap_or_default();
                e.field::<Ipv4Cidr>(ui, &format!("{key}sub"), cur, 120.0, "10.0.10.0/24", |v| p.subnet = v);
            });
        }
        ui.horizontal(|ui| {
            ui.label("リース時間");
            ui.add(egui::DragValue::new(&mut p.lease_secs).range(30..=604_800).suffix(" 秒"));
        });
        ui.label("いつも同じアドレスにする機器");
        let mut del = None;
        for (i, (mac, ip)) in p.reserved.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                e.field::<MacAddr>(ui, &format!("{key}rm{i}"), mac.to_string(), 130.0, "MAC アドレス", |v| *mac = v.unwrap_or(*mac));
                addr(e, ui, &format!("{key}ri{i}"), ip, "IP アドレス");
                if ui.small_button("✖").clicked() {
                    del = Some(i);
                }
            });
        }
        if let Some(i) = del {
            p.reserved.remove(i);
            e.clear();
        }
        if ui.small_button("＋ 機器を追加").clicked() {
            p.reserved.push((MacAddr::ZERO, Ipv4Addr::UNSPECIFIED));
        }
        ui.horizontal_wrapped(|ui| {
            ui.label("配らないアドレス");
            many(e, ui, &format!("{key}ex"), &mut p.excluded, 180.0, "なし");
        });
        ui.horizontal_wrapped(|ui| {
            text(ui, "ドメイン名", &mut p.domain, 120.0, "corp.example");
            ui.checkbox(&mut p.register_dns, "端末の名前を DNS に登録").on_hover_text("DNS サーバの側で「DHCP サーバからの登録を受け付ける」も必要です。");
        });
        maybe_addr(e, ui, &format!("{key}ntp"), "NTP サーバ (42)", &mut p.ntp, "なし");
        maybe_addr(e, ui, &format!("{key}sip"), "電話の PBX (120)", &mut p.sip, "なし");
        ui.horizontal(|ui| text(ui, "TFTP サーバ (66)", &mut p.tftp, 120.0, "なし"));
    });
}

pub fn ssh(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, a: &Around) {
    ui.checkbox(&mut ip.office.ssh, "SSHサーバ (TCP 22)").on_hover_text("ほかの機器の端末から: ssh 名前:パスワード@アドレス show arp");
    if ip.office.ssh {
        ui.indent("ssh", |ui| {
            logins(e, ui, ip, id, "ssd", a);
            if ip.office.directory_server.is_none() && !ip.office.directory {
                accounts(ui, e, &mut ip.office.accounts, &format!("ssa{id}"), false);
            }
            hint(ui, &format!("ホスト鍵 {}", ip.ssh_fingerprint()));
        });
    }
}

// ---------------------------------------------------------------------------
// state, badges and what to try
// ---------------------------------------------------------------------------

pub fn tables(d: &Device, now: SimTime) -> Vec<(&'static str, String)> {
    let mut v = vec![];
    if let Some(sw) = &d.switch {
        if d.ports.iter().any(|p| p.fault.is_some()) || sw.guard.dhcp_snooping || sw.guard.ports.iter().any(|p| *p != PortGuard::default()) {
            v.push(("ポートの保護", d.show_guard(now)));
        }
        if sw.igmp_snooping {
            v.push(("IGMP スヌーピング", sw.show_snooping(&d.ports.iter().map(|p| p.name.clone()).collect::<Vec<_>>())));
        }
    }
    if let Some(s) = &d.dot1x {
        v.push(("有線 LAN のログイン", format!("{} ({})\n", s.status(), s.login.user)));
    }
    if d.lldp.enabled {
        v.push(("近隣の機器 (LLDP)", d.show_lldp()));
    }
    let Some(ip) = &d.ip else { return v };
    if ip.voice.phone || ip.voice.pbx {
        v.push(("電話", ip.show_voice(now)));
    }
    if ip.office.printer.is_some() {
        v.push(("プリンタ", ip.show_printer()));
    }
    if ip.office.mail {
        v.push(("メール", ip.show_mail()));
    }
    if ip.office.smb {
        v.push(("共有フォルダ", ip.show_shares()));
    }
    if !ip.mcast.is_default() {
        v.push(("マルチキャスト", ip.show_mcast(now)));
    }
    if !ip.manage.watch.is_empty() {
        v.push(("見張っている機器", ip.show_watch(now)));
    }
    if ip.manage.ntp_server || ip.manage.ntp_from.is_some() {
        v.push(("時刻", ip.show_ntp(now)));
    }
    if ip.manage.syslog_server {
        v.push(("集めたログ", ip.show_syslog()));
    }
    v
}

pub fn badges(d: &Device) -> Vec<(String, Color32)> {
    let mut v = vec![];
    if d.dead() {
        return vec![(if d.off { "電源オフ" } else { "給電なし" }.into(), Color32::from_rgb(110, 110, 115))];
    }
    let down = d.ports.iter().filter(|p| p.fault.is_some()).count();
    if down > 0 {
        v.push((format!("停止ポート {down}"), RED));
    }
    let Some(ip) = &d.ip else { return v };
    if ip.voice.phone {
        v.push(match &ip.rt.voice.call {
            Some(c) if c.state == CallState::Talking => (format!("通話中 {}", c.peer), GREEN),
            Some(c) => (format!("呼出 {}", c.peer), Color32::from_rgb(200, 120, 20)),
            None if ip.rt.voice.registered => (format!("内線 {}", ip.voice.number), Color32::from_rgb(50, 130, 130)),
            None => ("未登録".into(), Color32::GRAY),
        });
    }
    if let Some(p) = &ip.office.printer {
        let waiting = ip.rt.desk.printing.queue.len();
        if p.paper == 0 {
            v.push(("用紙切れ".into(), RED));
        } else if waiting > 0 {
            v.push((format!("印刷中 {waiting}"), GREEN));
        }
    }
    if let Some(l) = &ip.rt.desk.login {
        v.push((l.user.clone(), Color32::from_rgb(70, 100, 160)));
    }
    let silent = ip.rt.manage.watched.values().filter(|w| w.up == Some(false)).count();
    if silent > 0 {
        v.push((format!("応答なし {silent}"), RED));
    }
    v
}

/// What can be tried from a device in this network: (button, command).
pub fn suggestions(net: &Network, id: DeviceId) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = vec![];
    let Some(d) = net.devices.get(&id) else { return v };
    let Some(ip) = &d.ip else { return v };
    let mut add = |a: String, b: String| v.push((a, b));
    let at = |d: &Device| d.ip.as_ref().and_then(|ip| ip.ifaces.iter().filter(|i| i.enabled).find_map(|i| i.addr)).map(|a| a.addr);
    if matches!(d.dtype, DeviceType::Pc | DeviceType::Laptop | DeviceType::Smartphone) {
        if ip.rt.desk.login.is_some() {
            add("ログオフ".into(), "logoff".into());
        } else if !ip.office.user.is_empty() {
            add(format!("{} でログオン", ip.office.user), "logon".into());
        }
        if !ip.office.mail_server.is_empty() {
            add("メールを読む".into(), "mail".into());
            let others = net.devices.values().filter_map(|x| x.ip.as_ref()).filter(|x| x.office.directory || x.office.mail).flat_map(|x| &x.office.accounts);
            let mut names: Vec<&str> = others.map(|a| a.name.as_str()).filter(|n| *n != ip.office.user).collect();
            names.sort_unstable();
            names.dedup();
            let domain = net.devices.values().filter_map(|x| x.ip.as_ref()).find(|x| x.office.mail).map_or("", |x| &x.office.mail_domain);
            for n in names.into_iter().take(3).filter(|_| !domain.is_empty()) {
                add(format!("{n} にメール"), format!("mail {n}@{domain} 連絡 お疲れさまです"));
            }
        }
        for x in net.devices.values() {
            let (Some(o), Some(a)) = (x.ip.as_ref().map(|i| &i.office), at(x)) else { continue };
            if o.printer.is_some() {
                add(format!("{} で印刷", x.name), format!("lp -h {a} readme.txt"));
            }
            for s in o.shares.iter().filter(|_| o.smb) {
                add(format!("{} の {} を見る", x.name, s.name), format!("smbclient //{a}/{} -c ls", s.name));
            }
        }
    }
    for x in net.devices.values().filter(|x| x.off && x.wake_on_lan) {
        if let Some(p) = x.ports.iter().find(|p| p.link.is_some()) {
            add(format!("{} を起こす", x.name), format!("wakeonlan {}", p.mac));
        }
    }
    v
}

/// The keys of a telephone: (button, command).
pub fn phone_keys(net: &Network, id: DeviceId) -> Option<(String, Vec<(String, String)>)> {
    let ip = net.devices.get(&id)?.ip.as_ref().filter(|ip| ip.voice.phone)?;
    let key = |a: &str, b: &str| (a.to_string(), b.to_string());
    let Some(c) = &ip.rt.voice.call else {
        let mut all: Vec<&Extension> = net.devices.values().filter_map(|d| d.ip.as_ref()).filter(|x| x.voice.pbx).flat_map(|x| &x.voice.extensions).filter(|x| x.number != ip.voice.number).collect();
        all.sort_by(|a, b| a.number.cmp(&b.number));
        let state = if ip.rt.voice.registered { format!("内線 {}", ip.voice.number) } else { format!("PBX に未登録 {}", ip.rt.voice.problem) };
        return Some((state, all.iter().map(|x| (format!("📞 {} {}", x.number, x.name), format!("call {} 0", x.number))).collect()));
    };
    Some(match c.state {
        CallState::Ringing if !c.outgoing => (format!("{} から着信中", c.peer), vec![key("出る", "answer"), key("断る", "hangup")]),
        CallState::Talking => (format!("{} と通話中 — {}", c.peer, c.quality.text()), vec![key("切る", "hangup")]),
        _ => (format!("{} を呼び出し中", c.peer), vec![key("やめる", "hangup")]),
    })
}
