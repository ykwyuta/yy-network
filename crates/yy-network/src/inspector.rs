use crate::app::{InspectorTab, Selection, YyApp};
use crate::lock;
use crate::util::Edits;
use eframe::egui::{self, Color32, RichText};
use netsim_core::acl::{Acl, AclAction, AclProto, AclRule};
use netsim_core::addr::Ipv4Cidr;
use netsim_core::ipv6::{Ipv6Cidr, StaticRoute6};
use netsim_core::bridge::{BoundPrivateEndpoint, BridgeMapping, PrivateEndpoint};
use netsim_core::device::{DeviceId, DeviceType, PortKind};
use netsim_core::ipnode::{DhcpPool, IpNode, L3Iface, StaticRoute};
use netsim_core::nat::{NatProto, NatSide, PortForward};
use netsim_core::network::{LinkId, Network};
use netsim_core::resolver::{DnsRecord, DnsTrustAnchor, RecordType};
use netsim_core::stp::StpMode;
use netsim_core::switch::PortMode;
use netsim_core::{fmt_time, MS};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::str::FromStr;

/// Actions that need the whole network (run after the device borrow ends).
enum Pending {
    Dhcp(DeviceId, usize),
    Ping(DeviceId, String, u16),
    Trace(DeviceId, String),
    Http(DeviceId, String, u16, bool),
    /// Web login of a guest network.
    Portal(DeviceId, String, String),
    CopyCa,
    Lookup(DeviceId, String, &'static str),
    ClearArp(DeviceId),
    ClearMac(DeviceId),
    Remove(DeviceId),
    Power(DeviceId, bool),
    /// Type this into the terminal (true: and show it).
    Run(DeviceId, String, bool),
}

/// "80" or "1000-2000".
#[derive(Clone, Copy)]
struct PortRange(u16, u16);
impl FromStr for PortRange {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s.split_once('-') {
            Some((a, b)) => Ok(PortRange(a.trim().parse().map_err(|_| ())?, b.trim().parse().map_err(|_| ())?)),
            None => {
                let p = s.trim().parse().map_err(|_| ())?;
                Ok(PortRange(p, p))
            }
        }
    }
}

/// Comma separated VLAN list, empty = all.
struct VlanList(Vec<u16>);
impl FromStr for VlanList {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let mut v = Vec::new();
        for p in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            if let Some((a, b)) = p.split_once('-') {
                let (a, b): (u16, u16) = (a.trim().parse().map_err(|_| ())?, b.trim().parse().map_err(|_| ())?);
                v.extend(a..=b);
            } else {
                v.push(p.parse().map_err(|_| ())?);
            }
        }
        Ok(VlanList(v))
    }
}

pub fn show(app: &mut YyApp, ui: &mut egui::Ui) {
    let shared = app.shared.clone();
    let mut s = lock(&shared);
    let net = &mut s.net;
    match app.selected {
        Selection::Device(id) if net.devices.contains_key(&id) => device(app, ui, net, id),
        Selection::Link(id) if net.links.contains_key(&id) => link(app, ui, net, id),
        _ => overview(app, ui, net),
    }
}

fn overview(app: &mut YyApp, ui: &mut egui::Ui, net: &mut Network) {
    ui.heading("yy-network");
    ui.label("ネットワーク機器の L1〜L7 の動作を再現し、パケットが1ホップずつどう処理されるかを観察できるエミュレータです。");
    ui.add_space(6.0);
    ui.label(RichText::new("使い方").strong());
    let touch_help = [
        "1. 上の「＋機器」で種類を選び、キャンバスをタップして配置",
        "2. 🔌 を選び、機器を2つ順にタップしてケーブル接続 (🗑 で削除)",
        "3. 機器をタップすると右に設定パネルが開きます (「✖ 閉じる」で戻る)",
        "4. 「操作 / ログ」タブから ping / traceroute / nslookup / HTTP を実行",
        "5. 📦 でパケット一覧を開きます。流れるパケット(●)や一覧の行をタップすると各層の詳細が見られます",
        "6. 1本指のドラッグで機器や画面を移動、2本指で拡大縮小、⛶ で全体表示",
        "7. ⏸ で一時停止し、⏭ でフレーム到着を1つずつ追えます。☰ にファイル・サンプル・速度があります",
    ];
    let mouse_help = [
        "1. 左のパネルで機器を選び、キャンバスをクリックして配置",
        "2. 「ケーブル接続」で機器を2つクリックして接続",
        "3. 機器をクリックして右パネルで IP アドレスなどを設定",
        "4. 「操作」タブから ping / traceroute / HTTP を実行",
        "5. 流れるパケット(●)や下のパケット一覧をクリックすると、各層のヘッダと各機器が下した判断(MAC学習・ルーティング・NAT変換・ACL)が見られます",
        "6. 一時停止して「1ステップ」でフレーム到着を1つずつ追えます",
    ];
    for t in if app.compact { &touch_help[..] } else { &mouse_help[..] } {
        ui.label(*t);
    }
    ui.add_space(6.0);
    ui.label(RichText::new("外部(実PC)からの接続").strong());
    if crate::WEB {
        ui.label("Web版ではブラウザから実PCのポートを開けないため、仮想NAT経由の外部公開は使えません (デスクトップ版の機能です)。仮想ネットワーク内の通信はすべてデスクトップ版と同じように動きます。");
        ui.add_space(6.0);
        ui.label(format!("機器 {} 台 / ケーブル {} 本", net.devices.len(), net.links.len()));
        return;
    }
    if crate::ANDROID {
        let ip = crate::local_ip().map(|i| i.to_string()).unwrap_or_else(|| "<この端末のIP>".into());
        ui.label(format!("Android: 上の 🌐 で ON にすると、この端末のブラウザからは http://localhost:<ポート>/、同じWi-Fiの機器からは http://{ip}:<ポート>/ (「全IF」を許可したポート) で仮想ネットワークに接続できます。アプリが前面にある間だけ動きます。"));
    }
    ui.label("「インターネット(外部)」機器で、TCP / UDP の実PC待受ポートと仮想宛先を対応付けます。上部の「外部接続」を ON にすると公開が始まります。外向きを許可すると、仮想側に経路がない IPv4 の TCP / UDP 宛先へも接続できます。");
    let maps = net.bridge_mappings();
    for (_, _, m) in maps.iter().filter(|(_, _, m)| m.enabled) {
        let lan = crate::local_ip().map(|i| i.to_string()).unwrap_or_else(|| "<このPCのIP>".into());
        let host = if m.bind_all { lan.as_str() } else { "localhost" };
        let ex = match (m.protocol, m.target_port) {
            (NatProto::Udp, _) => format!("UDP {host}:{}", m.listen_port),
            (_, 8080 | 80) => format!("ブラウザで http://{host}:{}/", m.listen_port),
            (_, 23 | 2323) => format!("telnet {host} {}", m.listen_port),
            _ => format!("{host}:{}", m.listen_port),
        };
        ui.label(RichText::new(format!("• {ex}  →  {}:{}", m.target_ip, m.target_port)).monospace());
    }
    ui.add_space(6.0);
    ui.label(format!("機器 {} 台 / ケーブル {} 本", net.devices.len(), net.links.len()));
}

fn link(app: &mut YyApp, ui: &mut egui::Ui, net: &mut Network, id: LinkId) {
    let l = net.links[&id].clone();
    let name = |d: DeviceId, p: usize| {
        net.devices.get(&d).map(|dv| format!("{} {}", dv.name, dv.ports[p].name)).unwrap_or_default()
    };
    ui.heading("ケーブル");
    ui.label(format!("{}  ⇄  {}", name(l.a.0, l.a.1), name(l.b.0, l.b.1)));
    let count = net.rt.trace.iter().filter(|t| t.link == id).count();
    ui.label(format!("このケーブルを通ったフレーム: {count}"));
    ui.separator();
    let link = net.links.get_mut(&id).unwrap();
    let mut ms = link.delay_us as f64 / MS as f64;
    ui.horizontal(|ui| {
        ui.label("伝搬遅延");
        if ui.add(egui::DragValue::new(&mut ms).range(0.01..=1000.0).speed(0.1).suffix(" ms")).changed() {
            link.delay_us = (ms * MS as f64) as u64;
        }
    });
    ui.horizontal(|ui| {
        ui.label("帯域");
        ui.add(egui::DragValue::new(&mut link.bandwidth_mbps).range(0.01..=100000.0).speed(1.0).suffix(" Mbps"));
    });
    ui.horizontal(|ui| {
        ui.label("パケット損失");
        ui.add(egui::DragValue::new(&mut link.loss_percent).range(0.0..=100.0).speed(0.1).suffix(" %"));
        ui.label("送信キュー");
        ui.add(egui::DragValue::new(&mut link.queue_frames).range(0..=100_000).suffix(" フレーム"))
            .on_hover_text("0 は上限なし。満杯になると新しいフレームを破棄します");
    });
    ui.horizontal_wrapped(|ui| {
        if ui.small_button("正常").clicked() {
            link.up = true;
            link.loss_percent = 0.0;
            link.delay_us = MS;
        }
        if ui.small_button("遅延 100 ms").clicked() {
            link.up = true;
            link.delay_us = 100 * MS;
        }
        if ui.small_button("損失 5%").clicked() {
            link.up = true;
            link.loss_percent = 5.0;
        }
        if ui.small_button("切断").clicked() {
            link.up = false;
        }
    });
    ui.checkbox(&mut link.up, "リンクアップ (外すとケーブル断をシミュレート)");
    if ui.button("🔍 このケーブルのパケットを分析").clicked() {
        app.edits.request = Some(crate::util::Request::Capture(netsim_core::analyze::Point::Link(id)));
    }
    if ui.button("🗑 ケーブルを削除").clicked() {
        net.remove_link(id);
        app.selected = Selection::None;
    }
}

fn device(app: &mut YyApp, ui: &mut egui::Ui, net: &mut Network, id: DeviceId) {
    let mut pending = Vec::new();
    {
        let d = net.devices.get_mut(&id).unwrap();
        ui.horizontal(|ui| {
            ui.heading(&d.name);
            ui.label(RichText::new(format!("{} [{}]", d.dtype.label(), d.dtype.layer())).weak());
        });
    }
    ui.horizontal_wrapped(|ui| {
        ui.selectable_value(&mut app.inspector_tab, InspectorTab::Config, "設定");
        ui.selectable_value(&mut app.inspector_tab, InspectorTab::State, "状態(テーブル)");
        ui.selectable_value(&mut app.inspector_tab, InspectorTab::Actions, "操作 / ログ");
        if ui.button("🔍 パケット分析").on_hover_text("この機器を通るパケットを調べます").clicked() {
            app.edits.request = Some(crate::util::Request::Capture(netsim_core::analyze::Point::Device(id)));
        }
        if net.devices[&id].ip.is_some() && ui.button("ターミナル").clicked() {
            app.terminal.open(id);
        }
        if net.devices[&id].ip.is_some() && ui.button("iptables").clicked() {
            app.iptables.open(net, id);
        }
        let d = &net.devices[&id];
        if !matches!(d.dtype, DeviceType::Internet | DeviceType::PrivateEndpoint) && ui.button(if d.off { "⏻ 電源を入れる" } else { "⏻ 切る" }).on_hover_text("電源").clicked() {
            pending.push(Pending::Power(id, d.off));
        }
    });
    ui.separator();
    match app.inspector_tab {
        InspectorTab::Config => config(app, ui, net, id, &mut pending),
        InspectorTab::State => state(ui, net, id, &mut pending),
        InspectorTab::Actions => actions(app, ui, net, id, &mut pending),
    }
    for p in pending {
        match p {
            Pending::Dhcp(d, i) => net.dhcp_renew(d, i),
            Pending::Ping(d, t, c) => net.ping(d, t, c),
            Pending::Trace(d, t) => net.traceroute(d, t),
            Pending::Http(d, t, port, false) => net.http_get(d, t, port),
            Pending::Http(d, t, port, true) => {
                let host = if t.parse::<Ipv6Addr>().is_ok() { format!("[{t}]") } else { t };
                if let Err(e) = net.web_get(d, &format!("https://{host}:{port}/")) {
                    app.status = e;
                }
            }
            Pending::Portal(d, user, password) => {
                net.portal_login(d, &user, &password);
                app.terminal.open(d);
            }
            Pending::CopyCa => match net.https_ca_pem() {
                Ok(pem) => {
                    ui.ctx().copy_text(pem);
                    app.status = "このトポロジの CA 証明書をコピーしました".into();
                }
                Err(e) => app.status = format!("CA 証明書: {e}"),
            },
            Pending::Lookup(d, t, q) => net.nslookup_type(d, t, q),
            Pending::ClearArp(d) => {
                if let Some(ip) = net.ip_mut(d) {
                    ip.rt.arp.clear();
                }
            }
            Pending::ClearMac(d) => {
                if let Some(sw) = net.devices.get_mut(&d).and_then(|d| d.switch.as_mut()) {
                    sw.mac_table.clear();
                }
            }
            Pending::Power(d, on) => net.switch_power(d, on),
            Pending::Run(d, line, show) => {
                if show {
                    app.terminal.open(d);
                }
                net.terminal_command(d, &line);
            }
            Pending::Remove(d) => {
                app.terminal.remove(d);
                net.remove_device(d);
                app.selected = Selection::None;
            }
        }
    }
}

fn config(app: &mut YyApp, ui: &mut egui::Ui, net: &mut Network, id: DeviceId, pending: &mut Vec<Pending>) {
    let peers: Vec<String> = {
        let d = &net.devices[&id];
        d.ports
            .iter()
            .map(|p| {
                p.link
                    .and_then(|l| net.links.get(&l))
                    .and_then(|l| l.other(id, d.ports.iter().position(|x| x.name == p.name).unwrap_or(0)))
                    .and_then(|(od, op)| net.devices.get(&od).map(|o| format!("{} {}", o.name, o.ports[op].name)))
                    .unwrap_or_else(|| "-".into())
            })
            .collect()
    };
    let around = crate::equipment::around(net);
    let d = net.devices.get_mut(&id).unwrap();
    let dtype = d.dtype;
    let edits = &mut app.edits;
    ui.horizontal(|ui| {
        ui.label("ホスト名");
        if ui.text_edit_singleline(&mut d.name).changed() {
            net.rt.revision += 1;
        }
    });

    // what the device is there for
    if let Some(ip) = &mut d.ip {
        crate::equipment::ip_config(edits, ui, ip, id, dtype, &around, true);
    }
    egui::CollapsingHeader::new(RichText::new("ポート (L1/L2)").strong()).default_open(true).show(ui, |ui| {
        egui::Grid::new("ports").striped(true).num_columns(5).show(ui, |ui| {
            ui.label("ポート");
            ui.label("接続先");
            ui.label("有効");
            if d.switch.is_some() {
                ui.label("VLANモード");
            }
            ui.end_row();
            for (i, p) in d.ports.iter_mut().enumerate().filter(|(_, p)| p.kind != PortKind::Virtual) {
                ui.label(&p.name).on_hover_text(format!("MAC {}", p.mac));
                ui.label(RichText::new(&peers[i]).small());
                ui.checkbox(&mut p.enabled, "");
                if let Some(sw) = d.switch.as_mut().filter(|_| p.kind == PortKind::Cable) {
                    let mode = &mut sw.modes[i];
                    ui.horizontal(|ui| {
                        let is_trunk = matches!(mode, PortMode::Trunk { .. });
                        egui::ComboBox::from_id_salt(("mode", i))
                            .width(70.0)
                            .selected_text(if is_trunk { "trunk" } else { "access" })
                            .show_ui(ui, |ui| {
                                if ui.selectable_label(!is_trunk, "access").clicked() && is_trunk {
                                    *mode = PortMode::Access { vlan: 1 };
                                }
                                if ui.selectable_label(is_trunk, "trunk").clicked() && !is_trunk {
                                    *mode = PortMode::Trunk { native: 1, allowed: vec![] };
                                }
                            });
                        match mode {
                            PortMode::Access { vlan } => {
                                ui.label("VLAN");
                                ui.add(egui::DragValue::new(vlan).range(1..=4094));
                            }
                            PortMode::Trunk { native, allowed } => {
                                ui.label("native");
                                ui.add(egui::DragValue::new(native).range(1..=4094));
                                let cur = allowed.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(",");
                                edits.field::<VlanList>(ui, &format!("allowed{id}-{i}"), cur, 70.0, "全て", |v| {
                                    *allowed = v.map(|v| v.0).unwrap_or_default();
                                });
                            }
                        }
                    });
                }
                ui.end_row();
            }
        });
        if !matches!(dtype, DeviceType::Pc | DeviceType::Server | DeviceType::Laptop | DeviceType::Smartphone | DeviceType::IpPhone) && ui.button("＋ ポート追加").clicked() {
            d.add_port();
        }
    });

    crate::equipment::device_config(&mut app.edits, ui, d);
    if let Some(sw) = &mut d.switch {
        let stp_vlan = app.stp_vlan;
        egui::CollapsingHeader::new(RichText::new(format!("スパニングツリー ({})", sw.stp.name())).strong()).default_open(false).show(ui, |ui| {
            ui.checkbox(&mut sw.stp.enabled, "STPを有効にする (無効にするとケーブルのループでブロードキャストストームが起きます)");
            ui.add_enabled_ui(sw.stp.enabled, |ui| {
                ui.horizontal(|ui| {
                    ui.label("方式");
                    ui.radio_value(&mut sw.stp.mode, StpMode::Stp, "STP (802.1D)");
                    ui.radio_value(&mut sw.stp.mode, StpMode::Rstp, "RSTP (802.1w)");
                    ui.checkbox(&mut sw.stp.per_vlan, "VLANごと (PVST+)");
                });
                ui.label(
                    RichText::new(
                        "RSTP は Proposal/Agreement で即座に転送を始め、Alternate ポートへ瞬時に切り替えます。PVST+ は VLAN ごとに別のツリーを作ります。",
                    )
                    .small()
                    .weak(),
                );
                ui.horizontal(|ui| {
                    ui.label("ブリッジ優先度");
                    let mut pr = sw.stp.priority;
                    if ui.add(egui::DragValue::new(&mut pr).range(0..=61440).speed(4096.0)).changed() {
                        sw.stp.priority = (pr / 4096) * 4096;
                    }
                    ui.label(RichText::new(format!("ブリッジID {} (VLAN {stp_vlan})", sw.bridge_id(stp_vlan))).small().weak());
                });
                if sw.stp.per_vlan {
                    ui.label("VLANごとの優先度 (ここで指定しないVLANは上の値)");
                    let mut remove = None;
                    egui::Grid::new(("vlanprio", id)).num_columns(3).show(ui, |ui| {
                        for (k, (vlan, prio)) in sw.stp.vlan_priority.iter_mut().enumerate() {
                            ui.add(egui::DragValue::new(vlan).range(1..=4094).prefix("VLAN "));
                            let mut pr = *prio;
                            if ui.add(egui::DragValue::new(&mut pr).range(0..=61440).speed(4096.0)).changed() {
                                *prio = (pr / 4096) * 4096;
                            }
                            if ui.small_button("✖").clicked() {
                                remove = Some(k);
                            }
                            ui.end_row();
                        }
                    });
                    if let Some(k) = remove {
                        sw.stp.vlan_priority.remove(k);
                    }
                    if ui.small_button("＋ VLAN優先度を追加").clicked() {
                        sw.stp.vlan_priority.push((stp_vlan, 4096));
                    }
                }
                ui.label(RichText::new("優先度とMACアドレスが最小のスイッチがルートブリッジになります (4096 刻み)").small().weak());
                ui.horizontal(|ui| {
                    ui.label("Hello");
                    ui.add(egui::DragValue::new(&mut sw.stp.hello).range(1..=10).suffix(" s"));
                    ui.label("Max Age");
                    ui.add(egui::DragValue::new(&mut sw.stp.max_age).range(6..=40).suffix(" s"));
                    ui.label("Fwd Delay");
                    ui.add(egui::DragValue::new(&mut sw.stp.fwd_delay).range(2..=30).suffix(" s"));
                });
                ui.label("ポートコスト (小さいほどルートへの経路として選ばれやすい)");
                egui::Grid::new(("stpcost", id)).num_columns(4).show(ui, |ui| {
                    for (i, pc) in sw.stp.ports.iter_mut().enumerate().take(peers.len()) {
                        if peers[i] == "-" {
                            continue;
                        }
                        ui.label(&d.ports[i].name);
                        ui.add(egui::DragValue::new(&mut pc.cost).range(1..=200000));
                        if i % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
            });
        });
    }

    let port_names: Vec<String> = d.ports.iter().map(|p| p.name.clone()).collect();
    let port_macs: Vec<_> = d.ports.iter().map(|p| p.mac).collect();
    let base_mac = netsim_core::MacAddr::generate(id, 0);
    if let Some(ip) = &mut d.ip {
        ip_config(app, ui, ip, id, dtype, &port_names, &port_macs, base_mac, pending, &around);
        crate::equipment::ip_config(&mut app.edits, ui, ip, id, dtype, &around, false);
    }
    ui.add_space(8.0);
    if ui.button(RichText::new("🗑 この機器を削除").color(Color32::from_rgb(200, 50, 50))).clicked() {
        pending.push(Pending::Remove(id));
    }
}

fn private_endpoint_fields(ui: &mut egui::Ui, edits: &mut Edits, key: &str, endpoint: &mut PrivateEndpoint) {
    ui.checkbox(&mut endpoint.enabled, "中継を有効にする");
    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt(("private-endpoint-protocol", key))
            .selected_text(endpoint.protocol.name().to_uppercase())
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut endpoint.protocol, NatProto::Tcp, "TCP");
                ui.selectable_value(&mut endpoint.protocol, NatProto::Udp, "UDP");
            });
        ui.label("仮想側ポート");
        ui.add(egui::DragValue::new(&mut endpoint.port).range(1..=65535));
    });
    ui.horizontal(|ui| {
        ui.label("実宛先");
        edits.field::<SocketAddrV4>(ui, key, endpoint.target.to_string(), 145.0, "127.0.0.1:8080", |target| {
            if let Some(target) = target {
                endpoint.target = target;
            }
        });
    });
}

#[allow(clippy::too_many_arguments)]
fn ip_config(
    app: &mut YyApp,
    ui: &mut egui::Ui,
    ip: &mut IpNode,
    id: DeviceId,
    dtype: DeviceType,
    port_names: &[String],
    port_macs: &[netsim_core::MacAddr],
    base_mac: netsim_core::MacAddr,
    pending: &mut Vec<Pending>,
    around: &crate::equipment::Around,
) {
    let edits = &mut app.edits;
    let is_router = matches!(dtype, DeviceType::Router | DeviceType::Firewall | DeviceType::L3Switch | DeviceType::VpnGateway | DeviceType::Internet);
    let acl_names: Vec<String> = ip.acls.iter().map(|a| a.name.clone()).collect();

    if dtype == DeviceType::PrivateEndpoint {
        let endpoint = ip.private_endpoint.get_or_insert_with(Default::default);
        ui.heading("外部サービス");
        private_endpoint_fields(ui, edits, &format!("pe-target{id}"), endpoint);
        if crate::WEB {
            ui.label(RichText::new("Web版ではブラウザから実サービスへ接続できないため、この機器は中継しません (設定は保存され、デスクトップ版・Android版で開くと動きます)。").small().color(Color32::from_rgb(170, 90, 20)));
        } else {
            ui.label(RichText::new("仮想側からは、この機器の IPv4 アドレスと上のポートで接続します。中継には「外部接続」の有効化が必要です。").small().weak());
        }
    } else {
        let mut addresses: Vec<_> = ip.ifaces.iter()
            .filter(|iface| iface.enabled)
            .filter_map(|iface| iface.addr.map(|cidr| cidr.addr))
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        egui::CollapsingHeader::new("プライベートエンドポイント (既存IP)")
            .default_open(!ip.bound_private_endpoints.is_empty())
            .show(ui, |ui| {
                if crate::WEB {
                    ui.label(RichText::new("Web版では実サービスへの中継は行いません (デスクトップ版・Android版の機能)。").small().weak());
                }
                let mut remove = None;
                for (index, bind) in ip.bound_private_endpoints.iter_mut().enumerate() {
                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            ui.label("仮想 IPv4");
                            egui::ComboBox::from_id_salt(("private-endpoint-ip", id, index))
                                .selected_text(bind.ip.to_string())
                                .show_ui(ui, |ui| {
                                    for &addr in &addresses {
                                        ui.selectable_value(&mut bind.ip, addr, addr.to_string());
                                    }
                                });
                            if ui.small_button("削除").clicked() {
                                remove = Some(index);
                            }
                        });
                        if !addresses.contains(&bind.ip) {
                            ui.label("この IPv4 は現在この機器に割り当てられていません。");
                        }
                        private_endpoint_fields(ui, edits, &format!("pe-shared-{id}-{index}"), &mut bind.service);
                    });
                }
                if let Some(index) = remove {
                    ip.bound_private_endpoints.remove(index);
                    edits.clear();
                }
                if ui.add_enabled(!addresses.is_empty(), egui::Button::new("＋ ポート追加")).clicked() {
                    ip.bound_private_endpoints.push(BoundPrivateEndpoint {
                        ip: addresses[0],
                        service: PrivateEndpoint { port: 8080, ..Default::default() },
                    });
                }
            });
    }

    egui::CollapsingHeader::new(RichText::new("IPインターフェース (L3)").strong()).default_open(true).show(ui, |ui| {
        let mut remove = None;
        let n = ip.ifaces.len();
        let tunnels: Vec<String> = ip.tunnels.iter().map(|t| t.iface.clone()).collect();
        for i in 0..n {
            let ifc = &mut ip.ifaces[i];
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    let where_ = match (ifc.port, ifc.vlan) {
                        (Some(p), None) => port_names.get(p).cloned().unwrap_or_default(),
                        (Some(p), Some(v)) => format!("{} tag {v}", port_names.get(p).cloned().unwrap_or_default()),
                        (None, Some(v)) => format!("SVI (VLAN {v})"),
                        _ => "トンネル".into(),
                    };
                    ui.label(RichText::new(&ifc.name).strong());
                    ui.label(RichText::new(where_).small().weak());
                    ui.checkbox(&mut ifc.enabled, "有効");
                    if (ifc.vlan.is_some() || n > 1) && !tunnels.contains(&ifc.name) && ui.small_button("✖").on_hover_text("インターフェースを削除").clicked() {
                        remove = Some(i);
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("IP/プレフィックス");
                    let cur = ifc.addr.map(|a| a.to_string()).unwrap_or_default();
                    let enabled = !ifc.dhcp_client;
                    ui.add_enabled_ui(enabled, |ui| {
                        edits.field::<Ipv4Cidr>(ui, &format!("addr{id}-{i}"), cur, 140.0, "例 192.168.1.1/24", |v| ifc.addr = v);
                    });
                    if ifc.vlan.is_none() && ifc.port.is_none() {
                        // (a tunnel)
                    } else if !is_router || matches!(dtype, DeviceType::Internet | DeviceType::VpnGateway) {
                        let mut dh = ifc.dhcp_client;
                        if ui.checkbox(&mut dh, "DHCP").changed() {
                            ifc.dhcp_client = dh;
                            if dh {
                                pending.push(Pending::Dhcp(id, i));
                            }
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("IPv6/プレフィックス");
                    let cur = ifc.addr6.map(|a| a.to_string()).unwrap_or_default();
                    edits.field::<Ipv6Cidr>(ui, &format!("addr6{id}-{i}"), cur, 150.0, "例 2001:db8::1/64", |v| ifc.addr6 = v);
                    if is_router {
                        ui.checkbox(&mut ifc.ra, "RA を送る").on_hover_text("このプレフィックスをルータ広告で知らせ、端末に IPv6 アドレスを作らせます。");
                    } else {
                        ui.checkbox(&mut ifc.slaac, "自動").on_hover_text("ルータ広告 (RA) からアドレスとデフォルトゲートウェイを決めます (SLAAC)。");
                    }
                });
                if is_router && dtype != DeviceType::Internet {
                    ui.horizontal(|ui| {
                        ui.label("DHCP リレー先");
                        crate::equipment::many(edits, ui, &format!("relay{id}-{i}"), &mut ifc.dhcp_relay, 160.0, "なし 例 10.0.1.10");
                    });
                }
                if is_router {
                    ui.horizontal(|ui| {
                        ui.label("NAT");
                        egui::ComboBox::from_id_salt(("nat", id, i))
                            .width(80.0)
                            .selected_text(match ifc.nat {
                                NatSide::None => "なし",
                                NatSide::Inside => "inside",
                                NatSide::Outside => "outside",
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut ifc.nat, NatSide::None, "なし");
                                ui.selectable_value(&mut ifc.nat, NatSide::Inside, "inside");
                                ui.selectable_value(&mut ifc.nat, NatSide::Outside, "outside");
                            });
                        for (label, slot) in [("ACL in", &mut ifc.acl_in), ("out", &mut ifc.acl_out)] {
                            ui.label(label);
                            egui::ComboBox::from_id_salt((label, id, i))
                                .width(80.0)
                                .selected_text(slot.clone().unwrap_or("なし".into()))
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(slot, None, "なし");
                                    for a in &acl_names {
                                        ui.selectable_value(slot, Some(a.clone()), a);
                                    }
                                });
                        }
                    });
                }
            });
        }
        if let Some(r) = remove {
            ip.ifaces.remove(r);
            edits.clear();
        }
        match dtype {
            DeviceType::Router | DeviceType::Firewall => {
                ui.horizontal(|ui| {
                    ui.label("サブインターフェース追加: VLAN");
                    ui.add(egui::TextEdit::singleline(&mut app.new_subif_vlan).desired_width(40.0));
                    for (p, pn) in port_names.iter().enumerate() {
                        if ui.small_button(pn).clicked() {
                            if let Ok(v) = app.new_subif_vlan.trim().parse::<u16>() {
                                ip.ifaces.push(L3Iface::subif(pn, p, v, port_macs[p]));
                            }
                        }
                    }
                });
            }
            DeviceType::Switch | DeviceType::L3Switch | DeviceType::VpnGateway | DeviceType::AccessPoint | DeviceType::WirelessController => {
                ui.horizontal(|ui| {
                    ui.label("SVI追加: VLAN");
                    ui.add(egui::TextEdit::singleline(&mut app.new_subif_vlan).desired_width(40.0));
                    if ui.button("追加").clicked() {
                        if let Ok(v) = app.new_subif_vlan.trim().parse::<u16>() {
                            if !ip.ifaces.iter().any(|i| i.port.is_none() && i.vlan == Some(v)) {
                                ip.ifaces.push(L3Iface::svi(v, base_mac));
                            }
                        }
                    }
                });
            }
            _ => {}
        }
    });

    let edits = &mut app.edits;
    egui::CollapsingHeader::new(RichText::new("ルーティング").strong()).default_open(true).show(ui, |ui| {
        if is_router || dtype == DeviceType::LoadBalancer || ip.forwarding {
            ui.checkbox(&mut ip.forwarding, "IP転送 (ルーティング) を有効にする");
        }
        ui.horizontal(|ui| {
            ui.label("デフォルトゲートウェイ");
            let cur = ip.default_gateway().map(|g| g.to_string()).unwrap_or_default();
            let mut newgw = None;
            let ch = edits.field::<Ipv4Addr>(ui, &format!("gw{id}"), cur, 130.0, "例 192.168.1.1", |v| newgw = Some(v));
            if ch {
                ip.set_default_gateway(newgw.flatten());
            }
        });
        ui.label("スタティックルート");
        let mut del = None;
        egui::Grid::new(("routes", id)).num_columns(3).show(ui, |ui| {
            for (i, r) in ip.routes.iter_mut().enumerate() {
                if r.dest.prefix == 0 {
                    continue;
                }
                edits.field::<Ipv4Cidr>(ui, &format!("rd{id}-{i}"), r.dest.to_string(), 120.0, "宛先", |v| {
                    if let Some(v) = v {
                        r.dest = v.net();
                    }
                });
                edits.field::<Ipv4Addr>(ui, &format!("rn{id}-{i}"), r.next_hop.to_string(), 110.0, "ネクストホップ", |v| {
                    if let Some(v) = v {
                        r.next_hop = v;
                    }
                });
                if ui.small_button("✖").clicked() {
                    del = Some(i);
                }
                ui.end_row();
            }
        });
        if let Some(i) = del {
            ip.routes.remove(i);
            edits.clear();
        }
        if ui.button("＋ ルート追加").clicked() {
            ip.routes.push(StaticRoute { dest: "10.0.0.0/8".parse().unwrap(), next_hop: Ipv4Addr::new(0, 0, 0, 0) });
        }
    });

    ui.collapsing("IPv6 スタティックルート", |ui| {
        let mut remove = None;
        egui::Grid::new(("routes6", id)).show(ui, |ui| {
            for (i, route) in ip.routes6.iter_mut().enumerate() {
                edits.field::<Ipv6Cidr>(ui, &format!("rd6{id}-{i}"), route.dest.to_string(), 125.0, "宛先", |v| {
                    if let Some(v) = v { route.dest = v.network(); }
                });
                edits.field::<Ipv6Addr>(ui, &format!("rn6{id}-{i}"), route.next_hop.to_string(), 125.0, "ネクストホップ", |v| {
                    if let Some(v) = v { route.next_hop = v; }
                });
                if ui.small_button("✖").clicked() {
                    remove = Some(i);
                }
                ui.end_row();
            }
        });
        if let Some(i) = remove {
            ip.routes6.remove(i);
            edits.clear();
        }
        if ui.button("＋ IPv6 ルート追加").clicked() {
            ip.routes6.push(StaticRoute6 { dest: "::/0".parse().unwrap(), next_hop: Ipv6Addr::UNSPECIFIED });
        }
    });

    if is_router && dtype != DeviceType::Internet {
        ospf_config(app, ui, ip, id);
    }
    dns_config(app, ui, ip, id);

    egui::CollapsingHeader::new(RichText::new("サービス (L4/L7)").strong()).default_open(false).show(ui, |ui| {
        ui.checkbox(&mut ip.services.http, "HTTPサーバ (TCP 80)");
        ui.checkbox(&mut ip.services.https, "HTTPSサーバ (TCP 443)");
        if ip.services.https {
            ui.horizontal(|ui| {
                ui.label("証明書の追加 DNS 名");
                let names = ip.services.https_names.join(" ");
                app.edits.field::<String>(ui, &format!("httpsnames{id}"), names, 170.0, "例 https.web.test", |value| {
                    ip.services.https_names = value.map(|s| s.split_whitespace().map(str::to_string).collect()).unwrap_or_default();
                });
            });
            if ui.small_button("CA 証明書をコピー").clicked() {
                pending.push(Pending::CopyCa);
            }
        }
        ui.checkbox(&mut ip.services.telnet, "Telnetコンソール (TCP 23)");
        crate::office::ssh(&mut app.edits, ui, ip, id, around);
        ui.checkbox(&mut ip.services.echo, "Echoサーバ (TCP/UDP 7)");
        ui.checkbox(&mut ip.services.ftp, "FTPサーバ (TCP 21)")
            .on_hover_text("ほかの機器の端末から curl ftp://アドレス/readme.txt で取得できます");
        ui.checkbox(&mut ip.services.dns, "DNSサーバ (UDP 53)");
        ui.label("HTTP / HTTPS で表示するメッセージ");
        ui.text_edit_multiline(&mut ip.services.http_message);
    });

    if is_router && dtype != DeviceType::Internet {
        let edits = &mut app.edits;
        egui::CollapsingHeader::new(RichText::new("NAT ポートフォワード (静的NAT)").strong()).default_open(!ip.port_forwards.is_empty()).show(ui, |ui| {
            ui.label(RichText::new("NAT outside のIFのアドレス:外部ポート → 内部IP:ポート。inside → outside の通信は自動で NAPT (PAT) されます。").small().weak());
            let mut del = None;
            egui::Grid::new(("pf", id)).num_columns(5).show(ui, |ui| {
                ui.label("proto");
                ui.label("外部ポート");
                ui.label("内部IP");
                ui.label("内部ポート");
                ui.end_row();
                for (i, r) in ip.port_forwards.iter_mut().enumerate() {
                    egui::ComboBox::from_id_salt(("pfp", id, i)).width(50.0).selected_text(r.proto.name()).show_ui(ui, |ui| {
                        ui.selectable_value(&mut r.proto, NatProto::Tcp, "tcp");
                        ui.selectable_value(&mut r.proto, NatProto::Udp, "udp");
                    });
                    ui.add(egui::DragValue::new(&mut r.outside_port));
                    edits.field::<Ipv4Addr>(ui, &format!("pfi{id}-{i}"), r.inside_ip.to_string(), 110.0, "", |v| {
                        if let Some(v) = v {
                            r.inside_ip = v;
                        }
                    });
                    ui.add(egui::DragValue::new(&mut r.inside_port));
                    if ui.small_button("✖").clicked() {
                        del = Some(i);
                    }
                    ui.end_row();
                }
            });
            if let Some(i) = del {
                ip.port_forwards.remove(i);
                edits.clear();
            }
            if ui.button("＋ ポートフォワード追加").clicked() {
                ip.port_forwards.push(PortForward { proto: NatProto::Tcp, outside_port: 8080, inside_ip: Ipv4Addr::new(192, 168, 1, 10), inside_port: 80 });
            }
        });
    }

    if dtype != DeviceType::Internet && dtype != DeviceType::PrivateEndpoint {
        let edits = &mut app.edits;
        egui::CollapsingHeader::new(RichText::new("DHCPサーバ").strong()).default_open(!ip.dhcp_pools.is_empty()).show(ui, |ui| {
            let mut del = None;
            let ifnames: Vec<String> = ip.ifaces.iter().map(|i| i.name.clone()).collect();
            for (i, p) in ip.dhcp_pools.iter_mut().enumerate() {
                ui.group(|ui| {
                    ui.horizontal(|ui| {
                        ui.label("IF");
                        let relayed = "リレー経由";
                        egui::ComboBox::from_id_salt(("dhif", id, i)).selected_text(if p.iface.is_empty() { relayed } else { &p.iface }).show_ui(ui, |ui| {
                            ui.selectable_value(&mut p.iface, String::new(), relayed);
                            for n in &ifnames {
                                ui.selectable_value(&mut p.iface, n.clone(), n);
                            }
                        });
                        if ui.small_button("✖").clicked() {
                            del = Some(i);
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("範囲");
                        edits.field::<Ipv4Addr>(ui, &format!("dhs{id}-{i}"), p.start.to_string(), 110.0, "", |v| {
                            if let Some(v) = v {
                                p.start = v;
                            }
                        });
                        ui.label("〜");
                        edits.field::<Ipv4Addr>(ui, &format!("dhe{id}-{i}"), p.end.to_string(), 110.0, "", |v| {
                            if let Some(v) = v {
                                p.end = v;
                            }
                        });
                    });
                    ui.horizontal(|ui| {
                        ui.label("GW");
                        edits.field::<Ipv4Addr>(ui, &format!("dhg{id}-{i}"), p.gateway.map(|g| g.to_string()).unwrap_or_default(), 110.0, "自IF", |v| p.gateway = v);
                        ui.label("DNS");
                        edits.field::<Ipv4Addr>(ui, &format!("dhd{id}-{i}"), p.dns.map(|g| g.to_string()).unwrap_or_default(), 110.0, "", |v| p.dns = v);
                    });
                    crate::office::pool_options(edits, ui, p, &format!("dho{id}-{i}"));
                });
            }
            if let Some(i) = del {
                ip.dhcp_pools.remove(i);
                edits.clear();
            }
            if ui.button("＋ DHCPプール追加").clicked() {
                let iface = ip.ifaces.iter().find(|i| i.addr.is_some()).map(|i| i.name.clone()).unwrap_or_default();
                let base = ip.ifaces.iter().find_map(|i| i.addr).map(|a| u32::from(a.network())).unwrap_or(0xc0a80100);
                ip.dhcp_pools.push(DhcpPool {
                    iface,
                    start: Ipv4Addr::from(base + 100),
                    end: Ipv4Addr::from(base + 199),
                    gateway: None,
                    dns: None,
                    lease_secs: 86400, ..Default::default()
                });
            }
        });
    }

    if is_router && dtype != DeviceType::Internet {
        let edits = &mut app.edits;
        egui::CollapsingHeader::new(RichText::new("ACL / ファイアウォール").strong()).default_open(!ip.acls.is_empty()).show(ui, |ui| {
            ui.checkbox(&mut ip.stateful_firewall, "ステートフル検査 (許可した通信の戻りパケットを自動で許可)");
            ui.label(RichText::new("上から順に評価し、最初に一致したルールを適用。どれにも一致しなければ拒否 (暗黙のdeny)。IFの ACL in/out に割り当てて使います。").small().weak());
            let rules = ip.netfilter.rule_count() + ip.linux.v6.rule_count();
            if rules > 0 {
                ui.label(format!("ほかに iptables のルールが {rules} 件あります (上の「iptables」ボタン)"));
            }
            let mut del_acl = None;
            for (ai, acl) in ip.acls.iter_mut().enumerate() {
                ui.group(|ui| {
                    ui.horizontal(|ui| {
                        ui.label("名前");
                        ui.add(egui::TextEdit::singleline(&mut acl.name).desired_width(100.0));
                        if ui.small_button("ACL削除").clicked() {
                            del_acl = Some(ai);
                        }
                    });
                    let mut del = None;
                    egui::Grid::new(("acl", id, ai)).num_columns(6).show(ui, |ui| {
                        for (ri, r) in acl.rules.iter_mut().enumerate() {
                            egui::ComboBox::from_id_salt(("aa", id, ai, ri)).width(60.0).selected_text(match r.action {
                                AclAction::Permit => "permit",
                                AclAction::Deny => "deny",
                            }).show_ui(ui, |ui| {
                                ui.selectable_value(&mut r.action, AclAction::Permit, "permit");
                                ui.selectable_value(&mut r.action, AclAction::Deny, "deny");
                            });
                            egui::ComboBox::from_id_salt(("ap", id, ai, ri)).width(50.0).selected_text(r.proto.name()).show_ui(ui, |ui| {
                                for p in AclProto::ALL {
                                    ui.selectable_value(&mut r.proto, p, p.name());
                                }
                            });
                            edits.field::<Ipv4Cidr>(ui, &format!("as{id}-{ai}-{ri}"), r.src.to_string(), 105.0, "送信元", |v| {
                                if let Some(v) = v {
                                    r.src = v;
                                }
                            });
                            edits.field::<Ipv4Cidr>(ui, &format!("ad{id}-{ai}-{ri}"), r.dst.to_string(), 105.0, "宛先", |v| {
                                if let Some(v) = v {
                                    r.dst = v;
                                }
                            });
                            let cur = match r.dst_ports {
                                Some((a, b)) if a == b => a.to_string(),
                                Some((a, b)) => format!("{a}-{b}"),
                                None => String::new(),
                            };
                            edits.field::<PortRange>(ui, &format!("apt{id}-{ai}-{ri}"), cur, 60.0, "port", |v| {
                                r.dst_ports = v.map(|p| (p.0, p.1));
                            });
                            if ui.small_button("✖").clicked() {
                                del = Some(ri);
                            }
                            ui.end_row();
                        }
                    });
                    if let Some(ri) = del {
                        acl.rules.remove(ri);
                        edits.clear();
                    }
                    if ui.small_button("＋ ルール").clicked() {
                        acl.rules.push(AclRule::any(AclAction::Permit));
                    }
                });
            }
            if let Some(a) = del_acl {
                ip.acls.remove(a);
                edits.clear();
            }
            if ui.button("＋ ACL追加").clicked() {
                let name = format!("ACL{}", ip.acls.len() + 1);
                ip.acls.push(Acl { name, rules: vec![AclRule::any(AclAction::Permit)] });
            }
        });
    }

    if dtype == DeviceType::Internet && crate::WEB {
        ui.label(RichText::new("外部公開・外向き中継 (実PC ⇄ 仮想ネットワーク) はデスクトップ版・Android版の機能です。").small().weak());
    }
    if dtype == DeviceType::Internet && !crate::WEB {
        ui.checkbox(&mut ip.bridge_egress, "仮想ネットワークから外向き TCP / UDP を許可")
            .on_hover_text("上部の「外部接続」が ON のとき、仮想側に経路がない IPv4 宛先を実ソケットへ中継します");
        let edits = &mut app.edits;
        egui::CollapsingHeader::new(RichText::new("外部公開 (実PC ⇄ 仮想ネットワーク)").strong()).default_open(true).show(ui, |ui| {
            ui.label(RichText::new("実PCへの着信を仮想網内へ中継します。NAT を経由するときは、同じプロトコルのポートフォワードを設定してください。").small().weak());
            let mut del = None;
            egui::Grid::new(("bridge", id)).num_columns(7).show(ui, |ui| {
                ui.label("有効");
                ui.label("方式");
                ui.label("実PCポート");
                ui.label("全IF");
                ui.label("仮想宛先IP");
                ui.label("ポート");
                ui.end_row();
                for (i, m) in ip.bridge.iter_mut().enumerate() {
                    ui.checkbox(&mut m.enabled, "");
                    egui::ComboBox::from_id_salt(("bridge-protocol", id, i))
                        .selected_text(m.protocol.name().to_uppercase()).show_ui(ui, |ui| {
                            ui.selectable_value(&mut m.protocol, NatProto::Tcp, "TCP");
                            ui.selectable_value(&mut m.protocol, NatProto::Udp, "UDP");
                        });
                    ui.add(egui::DragValue::new(&mut m.listen_port).range(1..=65535));
                    ui.checkbox(&mut m.bind_all, "").on_hover_text("ONにすると 0.0.0.0 で待ち受け、LAN内の他のPCからも接続できます");
                    edits.field::<Ipv4Addr>(ui, &format!("bt{id}-{i}"), m.target_ip.to_string(), 110.0, "", |v| {
                        if let Some(v) = v {
                            m.target_ip = v;
                        }
                    });
                    ui.add(egui::DragValue::new(&mut m.target_port).range(1..=65535));
                    if ui.small_button("✖").clicked() {
                        del = Some(i);
                    }
                    ui.end_row();
                }
            });
            if let Some(i) = del {
                ip.bridge.remove(i);
                edits.clear();
            }
            if ui.button("＋ 公開ポート追加").clicked() {
                ip.bridge.push(BridgeMapping { protocol: NatProto::Tcp, bind_all: false, listen_port: 8081, target_ip: Ipv4Addr::new(203, 0, 113, 1), target_port: 80, enabled: true });
            }
        });
    }
}

fn ospf_config(app: &mut YyApp, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId) {
    let edits = &mut app.edits;
    egui::CollapsingHeader::new(RichText::new("OSPF (動的ルーティング)").strong()).default_open(ip.ospf.enabled).show(ui, |ui| {
        ui.checkbox(&mut ip.ospf.enabled, "OSPFを有効にする");
        ui.add_enabled_ui(ip.ospf.enabled, |ui| {
            ui.horizontal(|ui| {
                ui.label("ルータID");
                let cur = ip.ospf.router_id.map(|r| r.to_string()).unwrap_or_default();
                edits.field::<Ipv4Addr>(ui, &format!("orid{id}"), cur, 110.0, "自動 (最大のIP)", |v| ip.ospf.router_id = v);
            });
            ui.horizontal(|ui| {
                ui.label("Hello");
                ui.add(egui::DragValue::new(&mut ip.ospf.hello).range(1..=60).suffix(" s"));
                ui.label("Dead");
                ui.add(egui::DragValue::new(&mut ip.ospf.dead).range(2..=240).suffix(" s"));
            });
            ui.checkbox(&mut ip.ospf.default_originate, "デフォルトルートを外部経路(E2)として広告 (default-information originate)");
            ui.checkbox(&mut ip.ospf.redistribute_static, "スタティックルートを再配布 (redistribute static → E2 メトリック20)");
            ui.label("OSPFを動かすインターフェース");
            egui::Grid::new(("ospfif", id)).num_columns(6).show(ui, |ui| {
                for (i, ifc) in ip.ifaces.iter_mut().enumerate() {
                    ui.checkbox(&mut ifc.ospf, &ifc.name);
                    ui.label(ifc.addr.map(|a| a.net().to_string()).unwrap_or("-".into()));
                    ui.add(egui::DragValue::new(&mut ifc.ospf_area).range(0..=65535).prefix("エリア "));
                    ui.add(egui::DragValue::new(&mut ifc.ospf_cost).range(1..=65535).prefix("コスト "));
                    egui::ComboBox::from_id_salt(("ospfnt", id, i))
                        .width(90.0)
                        .selected_text(if ifc.ospf_p2p { "P2P" } else { "ブロードキャスト" })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut ifc.ospf_p2p, false, "ブロードキャスト (DR/BDR選出)");
                            ui.selectable_value(&mut ifc.ospf_p2p, true, "ポイントツーポイント");
                        });
                    ui.add_enabled(!ifc.ospf_p2p, egui::DragValue::new(&mut ifc.ospf_priority).range(0..=255).prefix("優先度 "));
                    ui.end_row();
                }
            });
            ui.label(
                RichText::new(
                    "Hello (224.0.0.5) で隣接を見つけ、ブロードキャスト網では DR/BDR を選出 (優先度0はDRにならない)。DBD/LSR/LSU/LSAck で LSDB を同期し、エリアごとにダイクストラ法で最短経路を計算します。複数エリアに属すルータは ABR として Summary-LSA を作ります。",
                )
                .small()
                .weak(),
            );
        });
    });
}

struct AnchorList(Vec<DnsTrustAnchor>);

impl std::str::FromStr for AnchorList {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.split_whitespace().map(str::parse).collect::<Result<_, _>>().map(Self)
    }
}

struct Ipv4List(Vec<Ipv4Addr>);

impl std::str::FromStr for Ipv4List {
    type Err = std::net::AddrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.split_whitespace().map(str::parse).collect::<Result<_, _>>().map(Self)
    }
}

fn dns_config(app: &mut YyApp, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId) {
    let edits = &mut app.edits;
    egui::CollapsingHeader::new(RichText::new("DNS").strong()).default_open(ip.services.dns).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label("参照DNSサーバ");
            let cur = ip.dns_server.map(|d| d.to_string()).unwrap_or_default();
            edits.field::<Ipv4Addr>(ui, &format!("dnss{id}"), cur, 120.0, "なし", |v| ip.dns_server = v);
        });
        ui.horizontal(|ui| {
            ui.label("DNSSEC 信頼アンカー");
            let cur = ip.dns_trust_anchors.iter().map(ToString::to_string).collect::<Vec<_>>().join(" ");
            edits.field::<AnchorList>(ui, &format!("dnstrust{id}"), cur, 220.0, "ゾーン=公開鍵", |v| {
                ip.dns_trust_anchors = v.map(|v| v.0).unwrap_or_default();
            });
        });
        ui.checkbox(&mut ip.services.dns, "この機器をDNSサーバにする (UDP/TCP 53)");
        if !ip.services.dns {
            return;
        }
        ui.checkbox(&mut ip.dns_updates, "名前の登録を受け付ける (DHCP サーバ・ドメインの PC)");
        ui.horizontal(|ui| {
            ui.label("権威ゾーン");
            let cur = ip.dns_zones.join(" ");
            edits.field::<String>(ui, &format!("dnsz{id}"), cur, 220.0, "例: example.com 1.168.192.in-addr.arpa (. = ルート)", |v| {
                ip.dns_zones = v.map(|s| s.split([' ', ',']).filter(|z| !z.is_empty()).map(|z| z.to_string()).collect()).unwrap_or_default();
            });
        });
        ui.label(
            RichText::new("ゾーン内に無い名前は NXDOMAIN、子ゾーンへの NS レコードは委任 (リファーラル)。空ならレコード名にだけ権威を持ちます").small().weak(),
        );
        ui.horizontal(|ui| {
            ui.label("フォワーダ");
            let cur = ip.dns_forwarder.map(|d| d.to_string()).unwrap_or_default();
            edits.field::<Ipv4Addr>(ui, &format!("dnsf{id}"), cur, 120.0, "なし", |v| ip.dns_forwarder = v);
            ui.label("ルートヒント");
            let cur = ip.dns_root_hints.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(" ");
            edits.field::<String>(ui, &format!("dnsr{id}"), cur, 120.0, "なし", |v| {
                ip.dns_root_hints = v.map(|s| s.split([' ', ',']).filter_map(|x| x.parse().ok()).collect()).unwrap_or_default();
            });
        });
        ui.label(
            RichText::new("自分のゾーンに無い名前は、フォワーダがあればそこへ再帰問い合わせ、無ければルートヒントから反復問い合わせ (委任を辿る) し、結果をキャッシュします")
                .small()
                .weak(),
        );
        ui.horizontal(|ui| {
            ui.label("AXFR 許可クライアント");
            let cur = ip.dns_transfer_clients.iter().map(ToString::to_string).collect::<Vec<_>>().join(" ");
            edits.field::<Ipv4List>(ui, &format!("dnsaxfr{id}"), cur, 220.0, "許可する IPv4 アドレス", |v| {
                ip.dns_transfer_clients = v.map(|v| v.0).unwrap_or_default();
            });
        });
        ui.horizontal(|ui| {
            ui.label("DNSSEC 署名シード");
            let cur = ip.dns_signing_seed.clone().unwrap_or_default();
            edits.field::<String>(ui, &format!("dnsseed{id}"), cur, 220.0, "シミュレーション用", |v| ip.dns_signing_seed = v);
        });
        for key in ip.dns_signing_keys() {
            let mut value = key.to_string();
            ui.add(egui::TextEdit::singleline(&mut value).desired_width(f32::INFINITY).interactive(false));
            if ui.small_button(format!("{} の公開鍵をコピー", key.zone)).clicked() {
                ui.ctx().copy_text(value);
            }
        }
        ui.label("リソースレコード");
        let mut del = None;
        for (i, r) in ip.dns_records.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut r.name).desired_width(150.0));
                egui::ComboBox::from_id_salt(("rtype", id, i)).width(64.0).selected_text(r.rtype.name()).show_ui(ui, |ui| {
                    for t in RecordType::ALL {
                        ui.selectable_value(&mut r.rtype, t, t.name());
                    }
                });
                let bad = r.to_rr().is_err();
                let mut te = egui::TextEdit::singleline(&mut r.value).desired_width(140.0).hint_text(r.rtype.hint());
                if bad {
                    te = te.text_color(Color32::from_rgb(230, 70, 70));
                }
                ui.add(te);
                if ui.small_button("✖").clicked() {
                    del = Some(i);
                }
            });
        }
        if let Some(i) = del {
            ip.dns_records.remove(i);
            edits.clear();
        }
        if ui.button("＋ レコード追加").clicked() {
            let addr = ip.primary_ip().unwrap_or(Ipv4Addr::new(192, 168, 1, 1));
            ip.dns_records.push(DnsRecord::a(&format!("host{}.lan", ip.dns_records.len() + 1), addr));
        }
    });
}

fn mono(ui: &mut egui::Ui, title: &str, text: String) {
    ui.label(RichText::new(title).strong());
    egui::Frame::new().fill(Color32::from_rgb(245, 246, 250)).inner_margin(6.0).corner_radius(4.0).show(ui, |ui| {
        ui.add(egui::Label::new(RichText::new(text).monospace().size(11.5)).wrap_mode(egui::TextWrapMode::Extend));
    });
    ui.add_space(4.0);
}

fn state(ui: &mut egui::Ui, net: &mut Network, id: DeviceId, pending: &mut Vec<Pending>) {
    let now = net.rt.now;
    let d = &net.devices[&id];
    if d.qos {
        mono(ui, "優先制御 (QoS)", net.show_qos(id));
    }
    for (title, text) in crate::equipment::tables(d, now).into_iter().chain(crate::office::tables(d, now)) {
        mono(ui, title, text);
    }
    if let Some(sw) = &d.switch {
        let mut t = String::from("VLAN  MACアドレス          ポート   経過(秒)\n");
        for (vlan, mac, port, seen) in sw.table() {
            t.push_str(&format!("{vlan:<5} {mac}  {:<8} {}\n", d.ports[port].name, now.saturating_sub(seen) / netsim_core::SEC));
        }
        mono(ui, "MACアドレステーブル", t);
        let mut v = String::new();
        let mut vlans: Vec<u16> = sw
            .modes
            .iter()
            .flat_map(|m| match m {
                PortMode::Access { vlan } => vec![*vlan],
                PortMode::Trunk { native, allowed } => {
                    let mut x = allowed.clone();
                    x.push(*native);
                    x
                }
            })
            .collect();
        vlans.sort();
        vlans.dedup();
        for vl in vlans {
            let ports: Vec<String> = sw
                .modes
                .iter()
                .enumerate()
                .filter(|(_, m)| m.carries(vl))
                .map(|(i, m)| format!("{}{}", d.ports[i].name, if matches!(m, PortMode::Trunk { .. }) { "(T)" } else { "" }))
                .collect();
            v.push_str(&format!("VLAN {vl:<5} {}\n", ports.join(", ")));
        }
        mono(ui, "VLAN", v);
        let names = d.port_names();
        mono(ui, "スパニングツリー", sw.show_stp(&names));
        if ui.button("MACテーブル消去").clicked() {
            pending.push(Pending::ClearMac(id));
        }
    }
    if let Some(ip) = &d.ip {
        mono(ui, "インターフェース", ip.show_interfaces());
        mono(ui, "ルーティングテーブル", ip.show_routes());
        mono(ui, "ARPキャッシュ", ip.show_arp(now));
        if ip.ifaces.iter().any(|iface| iface.addr6.is_some()) {
            mono(ui, "IPv6 ルーティングテーブル", ip.show_routes6());
            mono(ui, "IPv6 近隣キャッシュ", ip.show_neighbors6(now));
        }
        if ui.button("ARPキャッシュ消去").clicked() {
            pending.push(Pending::ClearArp(id));
        }
        if !ip.rt.nat.by_outside.is_empty() || !ip.port_forwards.is_empty() {
            mono(ui, "NAT変換テーブル", ip.show_nat(now));
        }
        if ip.ospf.enabled {
            mono(ui, "OSPF 隣接ルータ", ip.show_ospf_neighbors(now));
            mono(ui, "OSPF インターフェース", ip.show_ospf_interfaces());
            mono(ui, "OSPF リンクステートDB (LSDB)", ip.show_ospf_database(now));
        }
        if ip.services.dns || ip.dns_server.is_some() {
            mono(ui, "DNS", ip.show_dns(now));
        }
        mono(ui, "TCP接続", ip.show_tcp());
        if !ip.dhcp_pools.is_empty() || ip.ifaces.iter().any(|i| i.dhcp_client) {
            mono(ui, "DHCP", ip.show_dhcp(now));
        }
        if !ip.acls.is_empty() || ip.stateful_firewall {
            mono(ui, "ACL", ip.show_acl());
        }
    }
}

fn actions(app: &mut YyApp, ui: &mut egui::Ui, net: &mut Network, id: DeviceId, pending: &mut Vec<Pending>) {
    if let Some(s) = net.waiting_portal(id) {
        let (message, mode) = (s.portal.message.clone(), s.portal.mode);
        ui.group(|ui| {
            ui.label(RichText::new(format!("🔑 {} — Web ログインが必要です", message)).strong());
            let form = mode != netsim_core::portal::PortalMode::Accept;
            if form {
                ui.horizontal_wrapped(|ui| {
                    ui.label("ユーザー名");
                    ui.add(egui::TextEdit::singleline(&mut app.portal.0).desired_width(90.0));
                    ui.label("パスワード");
                    ui.add(egui::TextEdit::singleline(&mut app.portal.1).desired_width(90.0));
                });
            }
            if ui.button(if form { "ログイン" } else { "利用規約に同意して接続" }).clicked() {
                pending.push(Pending::Portal(id, app.portal.0.trim().into(), app.portal.1.trim().into()));
            }
            ui.label(RichText::new("ブラウザの代わりに curl でログイン画面へ送ります。結果はターミナルに表示されます。").small().weak());
        });
    }
    if let Some((state, keys)) = crate::office::phone_keys(net, id) {
        ui.group(|ui| {
            ui.label(RichText::new(state).strong());
            ui.horizontal_wrapped(|ui| {
                for (label, line) in keys {
                    if ui.button(label).clicked() {
                        pending.push(Pending::Run(id, line, false));
                    }
                }
            });
        });
    }
    let tries = crate::office::suggestions(net, id);
    if !tries.is_empty() {
        ui.label(RichText::new("試す").strong());
        ui.horizontal_wrapped(|ui| {
            for (label, line) in tries {
                if ui.button(label).on_hover_text(&line).clicked() {
                    pending.push(Pending::Run(id, line, true));
                }
            }
        });
        ui.add_space(4.0);
    }
    let d = &net.devices[&id];
    if let Some(ip) = &d.ip {
        ui.label(RichText::new("ping / traceroute (ICMP)").strong());
        ui.horizontal(|ui| {
            ui.label("宛先");
            ui.add(egui::TextEdit::singleline(&mut app.ping_target).desired_width(120.0));
            ui.add(egui::DragValue::new(&mut app.ping_count).range(1..=100).suffix(" 回"));
        });
        let target = app.ping_target.trim().to_string();
        let ok = !target.is_empty() && !target.contains(' ');
        ui.horizontal(|ui| {
            if ui.add_enabled(ok, egui::Button::new("ping")).clicked() {
                pending.push(Pending::Ping(id, target.clone(), app.ping_count));
            }
            if ui.add_enabled(ok, egui::Button::new("traceroute")).clicked() {
                pending.push(Pending::Trace(id, target.clone()));
            }
            let is_ip = target.parse::<std::net::IpAddr>().is_ok();
            if ui
                .add_enabled(ok, egui::Button::new("nslookup"))
                .on_hover_text("DNSで名前解決だけ行う (IPアドレスなら逆引き PTR)")
                .clicked()
            {
                pending.push(Pending::Lookup(id, target.clone(), if is_ip { "PTR" } else { app.lookup_type }));
            }
            egui::ComboBox::from_id_salt(("qtype", id)).width(64.0).selected_text(app.lookup_type).show_ui(ui, |ui| {
                for t in ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SRV", "PTR", "DNSKEY", "AXFR"] {
                    ui.selectable_value(&mut app.lookup_type, t, t);
                }
            });
        });
        ui.label(
            RichText::new(match ip.dns_server {
                Some(d) => format!("宛先には IPアドレス か ホスト名 (DNSサーバ {d} で解決) を指定できます"),
                None => "宛先は IPアドレス。ホスト名を使うには設定で参照DNSサーバを指定 (DHCPでも配布されます)".into(),
            })
            .small()
            .weak(),
        );
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Web リクエスト").strong());
            if ui.checkbox(&mut app.http_tls, "HTTPS").changed() {
                app.http_port = if app.http_tls { "443" } else { "80" }.into();
            }
        });
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut app.http_target).desired_width(120.0));
            ui.label(":");
            ui.add(egui::TextEdit::singleline(&mut app.http_port).desired_width(50.0));
            let t = app.http_target.trim().to_string();
            let p = app.http_port.trim().parse::<u16>();
            if ui.add_enabled(!t.is_empty() && p.is_ok(), egui::Button::new("GET /")).clicked() {
                pending.push(Pending::Http(id, t, p.unwrap(), app.http_tls));
            }
        });
        let dhcp_ifs: Vec<(usize, String)> =
            ip.ifaces.iter().enumerate().filter(|(_, i)| i.dhcp_client).map(|(n, i)| (n, i.name.clone())).collect();
        if !dhcp_ifs.is_empty() {
            ui.add_space(4.0);
            ui.label(RichText::new("DHCP").strong());
            ui.horizontal(|ui| {
                for (n, name) in dhcp_ifs {
                    if ui.button(format!("{name} を再取得")).clicked() {
                        pending.push(Pending::Dhcp(id, n));
                    }
                }
            });
        }
        if ip.services.telnet {
            ui.add_space(4.0);
            ui.label(
                RichText::new("この機器は Telnet コンソール (TCP 23) を持っています。他の機器から接続したり、外部公開を使って実PCの telnet から操作できます (show ip route, show arp, ping など)。")
                    .small()
                    .weak(),
            );
        }
        ui.separator();
    }
    ui.label(RichText::new("この機器のログ").strong());
    let logs: Vec<_> = net.rt.logs.iter().rev().filter(|l| l.device == Some(id)).take(300).collect();
    egui::ScrollArea::vertical().max_height(500.0).show(ui, |ui| {
        for l in logs {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(fmt_time(l.time)).monospace().size(10.5).weak());
                ui.label(RichText::new(l.layer.name()).monospace().size(10.5).color(crate::util::layer_color(l.layer)));
                ui.label(RichText::new(&l.text).size(12.0));
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_settings_of_every_device_can_be_drawn() {
        for preset in ["company", "domain", "office"] {
            let shared = crate::new_shared(preset);
            let ctx = egui::Context::default();
            let mut app = YyApp::with_context(&ctx, shared.clone());
            let before = lock(&shared).net.to_json();
            let all: Vec<DeviceId> = lock(&shared).net.devices.keys().copied().collect();
            for id in all {
                app.selected = Selection::Device(id);
                let mut out = ctx.run_ui(egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(412.0, 4000.0))), ..Default::default() }, |ui| show(&mut app, ui));
                assert!(!out.shapes.is_empty());
                out.textures_delta.clear();
            }
            // looking changes nothing
            assert!(before == lock(&shared).net.to_json(), "{preset}");
        }
    }
}
