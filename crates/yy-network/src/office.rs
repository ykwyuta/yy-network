//! Settings of a wired office: what the switch ports check, power, telephones,
//! the time, logs and monitoring, and the services people work with.

use crate::equipment::{addr, choose, hint, many, section, text, WgChoice};
use crate::util::Edits;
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
    section(ui, "ポートの保護 (802.1X・スヌーピングなど)", used, |ui| {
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
        ui.strong("ポートごと (選んで設定)");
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

fn port_guard(e: &mut Edits, ui: &mut egui::Ui, p: &mut PortGuard, key: &str) {
    ui.indent(key, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut p.dot1x, "802.1X 認証").on_hover_text("RADIUS サーバがログインを認めた端末だけが使えます。");
            ui.checkbox(&mut p.mab, "MAC アドレス認証").on_hover_text("802.1X に答えない機器を、RADIUS サーバに登録した MAC アドレスで許可します。");
        });
        if p.dot1x || p.mab {
            maybe_vlan(ui, "認証できない機器 (ゲスト)", &mut p.guest_vlan, 30);
            maybe_vlan(ui, "認証に失敗した端末", &mut p.fail_vlan, 99);
            maybe_vlan(ui, "RADIUS が応答しないとき", &mut p.critical_vlan, 1);
        }
        ui.horizontal_wrapped(|ui| {
            ui.label("ポートセキュリティ");
            ui.add(egui::DragValue::new(&mut p.max_macs).range(0..=100).suffix(" 台まで")).on_hover_text("0 は制限なし");
            if p.max_macs > 0 {
                choose(ui, (key, "violation"), &mut p.violation, &Violation::ALL, |v| v.name().into());
                ui.checkbox(&mut p.sticky, "覚えた端末だけ").on_hover_text("最初に使った端末を設定に記録し、ほかの端末を断ります (sticky)。");
            }
        });
        if p.sticky || !p.macs.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label("許可する MAC");
                many(e, ui, &format!("{key}m"), &mut p.macs, 220.0, "なし");
            });
        }
        ui.checkbox(&mut p.trusted, "信頼する (DHCP サーバやルータの側)");
        ui.checkbox(&mut p.isolated, "分離ポート (ほかの分離ポートと通信させない)");
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut p.bpdu_guard, "BPDU ガード").on_hover_text("スイッチがつながれたらポートを止めます。");
            ui.checkbox(&mut p.root_guard, "ルートガード").on_hover_text("この先のスイッチがルートブリッジになるのを防ぎます。");
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("ストーム制御");
            ui.add(egui::DragValue::new(&mut p.storm_pps).range(0..=100_000).suffix(" フレーム/秒")).on_hover_text("ブロードキャストとマルチキャストの上限。0 は制限なし");
            if p.storm_pps > 0 {
                ui.checkbox(&mut p.storm_shutdown, "超えたら止める");
            }
        });
        maybe_vlan(ui, "音声 VLAN (IP電話に LLDP で通知)", &mut p.voice_vlan, 50);
        ui.horizontal(|ui| {
            let mut on = p.dscp.is_some();
            if ui.checkbox(&mut on, "優先度を付け直す (DSCP)").changed() {
                p.dscp = on.then_some(0);
            }
            if let Some(v) = &mut p.dscp {
                ui.add(egui::DragValue::new(v).range(0..=63)).on_hover_text("46 = 音声 (EF)、34 = 映像 (AF41)、0 = 普通");
            }
        });
        let mut poe = !p.no_poe;
        ui.checkbox(&mut poe, "PoE で給電する");
        p.no_poe = !poe;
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
        ui.colored_label(if status == "認証済み" { GREEN } else { Color32::from_rgb(170, 90, 20) }, status);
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

pub type Part = fn(&mut Edits, &mut egui::Ui, &mut IpNode, DeviceId, &[WgChoice]);

/// (title, settings, what the device is for, in use)
pub fn parts(t: DeviceType, ip: &IpNode) -> Vec<(&'static str, Part, bool, bool)> {
    use DeviceType::*;
    let o = &ip.office;
    let desk = matches!(t, Pc | Laptop | Smartphone);
    vec![
        ("ドメインと利用者 (LDAP)", directory, t == DirectoryServer, o.directory || !o.accounts.is_empty()),
        ("メールサーバ (SMTP / IMAP / POP3)", mail, t == MailServer, o.mail),
        ("共有フォルダ (SMB)", shares, matches!(t, FileServer | Server), o.smb),
        ("プリンタ", printer, t == Printer, o.printer.is_some()),
        ("電話", voice, matches!(t, Pbx | IpPhone), ip.voice.pbx || ip.voice.phone),
        ("カメラ・マルチキャスト", multicast, t == Camera, !ip.mcast.is_default()),
        ("仕事で使うもの (ログオン・メール)", worker, desk, !o.user.is_empty() || !o.mail_server.is_empty()),
        ("時刻・ログ・監視 (NTP / Syslog / SNMP)", manage, t == MonitorServer, !ip.manage.is_default()),
    ]
}

fn accounts(ui: &mut egui::Ui, e: &mut Edits, list: &mut Vec<Account>, key: &str, full: bool) {
    let mut del = None;
    for (i, a) in list.iter_mut().enumerate() {
        ui.horizontal_wrapped(|ui| {
            let mut on = !a.disabled;
            ui.checkbox(&mut on, "").on_hover_text("外すとログインできなくなります");
            a.disabled = !on;
            text(ui, "ID", &mut a.name, 70.0, "");
            text(ui, "パスワード", &mut a.password, 80.0, "");
            if full {
                text(ui, "氏名", &mut a.full_name, 80.0, "");
                ui.label("グループ");
                many(e, ui, &format!("{key}g{i}"), &mut a.groups, 110.0, "なし");
                maybe_vlan(ui, "VLAN", &mut a.vlan, 10);
            }
            if ui.small_button("✖").clicked() {
                del = Some(i);
            }
        });
    }
    if let Some(i) = del {
        list.remove(i);
        e.clear();
    }
    if ui.button("＋ 利用者を追加").clicked() {
        list.push(Account { name: format!("user{}", list.len() + 1), password: "password".into(), ..Default::default() });
    }
}

fn domain(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, key: &str) {
    maybe_addr(e, ui, &format!("{key}{id}"), "ログインを確かめるサーバ", &mut ip.office.directory_server, "この機器");
    if ip.office.directory_server.is_some() {
        ui.horizontal(|ui| text(ui, "ドメイン", &mut ip.office.domain, 130.0, "corp.example"));
    }
}

fn directory(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &[WgChoice]) {
    let o = &mut ip.office;
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut o.directory, "ドメインの利用者をまとめる (LDAP 389 / 636, Kerberos 88)");
        if o.directory {
            text(ui, "ドメイン", &mut o.domain, 130.0, "corp.example");
        }
    });
    ui.horizontal(|ui| {
        ui.label("ロックするまでの失敗");
        ui.add(egui::DragValue::new(&mut o.lockout).range(0..=20).suffix(" 回")).on_hover_text("0 はロックしない");
    });
    ui.strong("利用者");
    accounts(ui, e, &mut o.accounts, &format!("acc{id}"), true);
    strict(ui, o);
    policies(ui, e, o, id);
    if !o.computers.is_empty() {
        ui.strong("参加している機器");
        let mut del = None;
        for (i, c) in o.computers.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(&c.name);
                if ui.small_button("✖").on_hover_text("ドメインから外す").clicked() {
                    del = Some(i);
                }
            });
        }
        if let Some(i) = del {
            o.computers.remove(i);
        }
    }
    hint(ui, "同じ機器の RADIUS サーバも、この利用者と VLAN を使います。PC の「仕事で使うもの」、共有フォルダ、メール、SSH から、この機器の IP アドレスを指定します。ファイルサーバの端末で join を実行すると、Kerberos のチケットでログオンできます。");
}

fn strict(ui: &mut egui::Ui, o: &mut Office) {
    ui.checkbox(&mut o.require_tls, "暗号化していない接続ではパスワードを受け付けない");
}

fn policies(ui: &mut egui::Ui, e: &mut Edits, o: &mut Office, id: DeviceId) {
    ui.strong("グループポリシー");
    let mut del = None;
    for (i, p) in o.policies.iter_mut().enumerate() {
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                text(ui, "名前", &mut p.name, 90.0, "");
                ui.label("対象のグループ");
                many(e, ui, &format!("pol{id}-{i}"), &mut p.groups, 110.0, "全員");
                if ui.small_button("✖").clicked() {
                    del = Some(i);
                }
            });
            ui.label("ネットワークドライブ (1行に1つ)");
            let mut drives = p.drives.join("\n");
            if ui.add(egui::TextEdit::multiline(&mut drives).desired_rows(1).hint_text("S: //files.corp.example/sales")).changed() {
                p.drives = drives.split('\n').map(str::to_string).collect();
            }
            ui.horizontal_wrapped(|ui| {
                text(ui, "メールサーバ", &mut p.mail_server, 130.0, "変えない");
                text(ui, "プロキシ", &mut p.proxy, 130.0, "変えない");
            });
            maybe_addr(e, ui, &format!("poln{id}-{i}"), "時刻の相手", &mut p.ntp, "変えない");
            ui.checkbox(&mut p.secure, "ディレクトリとメールへの接続を TLS にする");
            text(ui, "ログオン時の知らせ", &mut p.message, 180.0, "なし");
        });
    }
    if let Some(i) = del {
        o.policies.remove(i);
        e.clear();
    }
    if ui.button("＋ ポリシーを追加").on_hover_text("SYSVOL 共有に置かれ、ドメインにログオンした PC が取りに来ます。").clicked() {
        o.policies.push(Policy { name: format!("ポリシー {}", o.policies.len() + 1), ..Default::default() });
    }
}

fn mail(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &[WgChoice]) {
    ui.checkbox(&mut ip.office.mail, "メールサーバ (TCP 25 / 587 / 143 / 110、TLS は 465 / 993 / 995)");
    ui.horizontal(|ui| text(ui, "受け取るドメイン", &mut ip.office.mail_domain, 130.0, "corp.example"));
    domain(e, ui, ip, id, "mdir");
    if ip.office.directory_server.is_none() {
        accounts(ui, e, &mut ip.office.accounts, &format!("macc{id}"), false);
    }
    strict(ui, &mut ip.office);
    hint(ui, "ほかのドメイン宛ては、DNS の MX レコードで相手のサーバを探して送ります。届かなければ差出人に返します。");
}

fn shares(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &[WgChoice]) {
    ui.checkbox(&mut ip.office.smb, "ファイル共有 (TCP 445)");
    domain(e, ui, ip, id, "sdir");
    if ip.office.directory_server.is_none() {
        accounts(ui, e, &mut ip.office.accounts, &format!("sacc{id}"), false);
    }
    ui.strong("共有フォルダ");
    let mut del = None;
    for (i, s) in ip.office.shares.iter_mut().enumerate() {
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                text(ui, "共有名", &mut s.name, 80.0, "");
                text(ui, "フォルダ", &mut s.path, 80.0, "全部");
                ui.checkbox(&mut s.read_only, "読み取り専用");
                ui.checkbox(&mut s.encrypt, "暗号化").on_hover_text("SMB 3 の暗号化ができる相手にだけ開きます");
                if ui.small_button("✖").clicked() {
                    del = Some(i);
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("使える人・グループ");
                many(e, ui, &format!("sha{id}-{i}"), &mut s.allowed, 120.0, "全員");
                if !s.read_only {
                    ui.label("書き込める人");
                    many(e, ui, &format!("shw{id}-{i}"), &mut s.writers, 120.0, "使える人全員");
                }
            });
        });
    }
    if let Some(i) = del {
        ip.office.shares.remove(i);
        e.clear();
    }
    if ui.button("＋ 共有フォルダを追加").clicked() {
        let n = ip.office.shares.len() + 1;
        ip.office.shares.push(Share { name: format!("share{n}"), path: format!("share{n}"), ..Default::default() });
    }
    strict(ui, &mut ip.office);
    hint(ui, if ip.office.machine_password.is_empty() { "ドメインには未参加です。この機器の端末で join ドメイン 名前 パスワード を実行すると、Kerberos も使えます。" } else { "ドメインに参加済みです (Kerberos)。" });
    hint(ui, "PC の端末から: smbclient //アドレス/共有名 -c \"ls; get メモ.txt\"");
}

fn printer(_: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, _: DeviceId, _: &[WgChoice]) {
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

fn voice(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &[WgChoice]) {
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
        maybe_addr(e, ui, &format!("vsrv{id}"), "PBX", &mut v.server, "DHCP で通知");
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

fn multicast(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &[WgChoice]) {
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

fn worker(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &[WgChoice]) {
    ui.horizontal_wrapped(|ui| {
        text(ui, "ユーザー名", &mut ip.office.user, 90.0, "");
        text(ui, "パスワード", &mut ip.office.password, 90.0, "");
    });
    domain(e, ui, ip, id, "wdir");
    ui.horizontal(|ui| text(ui, "メールサーバ", &mut ip.office.mail_server, 140.0, "mail.corp.example"));
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut ip.office.secure, "TLS で接続する").on_hover_text("ディレクトリ・メール・ファイル共有への接続を暗号化し、証明書の名前を確かめます。");
        ui.checkbox(&mut ip.office.imap, "メールを IMAP で読む").on_hover_text("外すと POP3。IMAP ではメールがサーバに残ります。");
    });
    match &ip.rt.desk.login {
        Some(l) => ui.colored_label(GREEN, format!("{} がログオン中 {}", l.user, l.groups.join("・"))),
        None => ui.label("ログオンしていません"),
    };
    hint(ui, "「操作 / ログ」タブのボタンで、ログオン・メール・印刷・ファイル共有・電話を試せます。");
}

fn manage(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, _: &[WgChoice]) {
    let m = &mut ip.manage;
    ui.strong("時刻 (NTP)");
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut m.ntp_server, "時刻を配る");
        ui.label("起動時のずれ");
        ui.add(egui::DragValue::new(&mut m.clock_error_ms).speed(100.0).suffix(" ms"));
    });
    maybe_addr(e, ui, &format!("ntp{id}"), "時刻を合わせる相手", &mut m.ntp_from, "なし (DHCPも可)");
    ui.strong("ログ (Syslog)");
    ui.checkbox(&mut m.syslog_server, "ほかの機器のログを集める (UDP 514)");
    maybe_addr(e, ui, &format!("slog{id}"), "ログの送り先", &mut m.syslog_to, "なし");
    ui.strong("監視 (SNMP v2c / v3)");
    ui.horizontal(|ui| text(ui, "コミュニティ名 (v2c)", &mut m.community, 90.0, "なし"));
    let mut del = None;
    for (i, u) in m.snmp_users.iter_mut().enumerate() {
        ui.horizontal_wrapped(|ui| {
            text(ui, "v3 利用者", &mut u.name, 60.0, "");
            text(ui, "認証", &mut u.auth, 80.0, "なし");
            text(ui, "暗号", &mut u.secret, 80.0, "なし");
            ui.checkbox(&mut u.sha256, "SHA-256");
            if ui.small_button("✖").clicked() {
                del = Some(i);
            }
        });
    }
    if let Some(i) = del {
        m.snmp_users.remove(i);
    }
    if ui.small_button("＋ SNMPv3 の利用者").on_hover_text("見張る側では、先頭の利用者で相手に問い合わせます。").clicked() {
        m.snmp_users.push(SnmpUser { name: "ops".into(), auth: "password1".into(), secret: "password2".into(), sha256: false });
    }
    maybe_addr(e, ui, &format!("trap{id}"), "異常の通知先 (トラップ)", &mut m.trap_to, "なし");
    ui.horizontal_wrapped(|ui| {
        ui.label("見張る機器");
        many(e, ui, &format!("wat{id}"), &mut m.watch, 220.0, "なし 例 10.0.1.1 10.0.1.2");
    });
    ui.checkbox(&mut m.mdns, "名前.local に答える (mDNS)");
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

pub fn ssh(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId) {
    ui.checkbox(&mut ip.office.ssh, "SSHサーバ (TCP 22)").on_hover_text("ほかの機器の端末から: ssh 名前:パスワード@アドレス show arp");
    if ip.office.ssh {
        ui.indent("ssh", |ui| {
            domain(e, ui, ip, id, "ssd");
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
