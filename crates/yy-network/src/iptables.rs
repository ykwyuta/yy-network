//! The iptables window: edit the rules, try packets against them, and see the
//! way through the netfilter hooks.

use crate::{lock, util, SharedRef};
use eframe::egui::{self, pos2, vec2, Align2, Color32, FontId, Rect, RichText, Stroke, StrokeKind};
use netsim_core::device::DeviceId;
use netsim_core::ipnode::{IpNode, L3Iface};
use netsim_core::netfilter::parse::{self, Script};
use netsim_core::netfilter::path::PathResult;
use netsim_core::netfilter::sim::{SimPacket, SimProto, SimResult};
use netsim_core::netfilter::{CtInfo, Hook, Host, Step, StepKind, Traversal, Verdict, TABLES};
use netsim_core::packet::TcpFlags;
use netsim_core::{fmt_time, Network};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

const GREEN: Color32 = Color32::from_rgb(40, 150, 80);
const RED: Color32 = Color32::from_rgb(205, 60, 60);
const ORANGE: Color32 = Color32::from_rgb(215, 130, 30);
const BLUE: Color32 = Color32::from_rgb(60, 120, 210);

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Tab {
    #[default]
    Flow,
    Rules,
    Sets,
    Script,
    State,
}

/// Which packet the diagram shows.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Shown {
    #[default]
    Request,
    Reply,
    /// One of the packets that really went through.
    Real,
    /// Traffic counters only.
    Traffic,
}

#[derive(Clone, PartialEq)]
struct Form {
    v6: bool,
    /// The device that sends the packet: it is followed through the whole
    /// network. None: only this device is judged.
    from: Option<DeviceId>,
    iif: Option<String>,
    proto: usize,
    src: String,
    dst: String,
    sport: String,
    dport: String,
    flags: usize,
    state: usize,
    ttl: String,
    payload: String,
}

const PROTOS: [&str; 3] = ["TCP", "UDP", "ICMP (ping)"];
const FLAGS: [(&str, u8); 5] = [
    ("SYN (接続の開始)", TcpFlags::SYN),
    ("ACK (接続中)", TcpFlags::ACK),
    ("SYN,ACK", TcpFlags::SYN | TcpFlags::ACK),
    ("FIN,ACK", TcpFlags::FIN | TcpFlags::ACK),
    ("RST", TcpFlags::RST),
];
const STATES: [(&str, Option<CtInfo>); 6] = [
    ("自動 (conntrack が判定)", None),
    ("NEW", Some(CtInfo::New)),
    ("ESTABLISHED", Some(CtInfo::Established)),
    ("RELATED", Some(CtInfo::Related)),
    ("INVALID", Some(CtInfo::Invalid)),
    ("UNTRACKED", Some(CtInfo::Untracked)),
];

impl Default for Form {
    fn default() -> Self {
        Form {
            v6: false,
            from: None,
            iif: None,
            proto: 0,
            src: String::new(),
            dst: String::new(),
            sport: "50000".into(),
            dport: "80".into(),
            flags: 0,
            state: 0,
            ttl: "64".into(),
            payload: String::new(),
        }
    }
}

impl Form {
    fn packet(&self) -> Result<SimPacket, String> {
        let family = if self.v6 { "IPv6" } else { "IPv4" };
        let addr = |s: &str, what: &str| {
            let a = s.trim().trim_matches(['[', ']']).parse::<IpAddr>().ok().filter(|a| a.is_ipv6() == self.v6);
            a.ok_or_else(|| format!("{what}に{family}アドレスを入力してください"))
        };
        let any: IpAddr = if self.v6 { [0u16; 8].into() } else { [0u8; 4].into() };
        let port = |s: &str, what: &str| s.trim().parse::<u16>().map_err(|_| format!("{what}は 0〜65535 で入力してください"));
        let src = if self.iif.is_none() && self.src.trim().is_empty() { any } else { addr(&self.src, "送信元")? };
        Ok(SimPacket {
            iif: self.iif.clone().filter(|_| self.from.is_none()),
            proto: match self.proto {
                0 => SimProto::Tcp(TcpFlags(FLAGS[self.flags].1)),
                1 => SimProto::Udp,
                _ => SimProto::Ping,
            },
            src,
            dst: addr(&self.dst, "宛先")?,
            sport: port(&self.sport, "送信元ポート")?,
            dport: port(&self.dport, "宛先ポート")?,
            ttl: self.ttl.trim().parse().map_err(|_| "TTLは 0〜255 で入力してください".to_string())?,
            mark: 0,
            mac: None,
            payload: self.payload.clone().into_bytes(),
            state: STATES[self.state].1,
        })
    }
}

/// The form that composes an `iptables -A` command.
#[derive(Default)]
struct Composer {
    chain: String,
    proto: usize,
    src: String,
    dst: String,
    iif: String,
    oif: String,
    dport: String,
    /// "name src"
    set: String,
    state: usize,
    target: usize,
    arg: String,
}

const C_PROTOS: [&str; 4] = ["すべて", "tcp", "udp", "icmp"];
const C_STATES: [&str; 5] = ["指定しない", "NEW", "ESTABLISHED,RELATED", "INVALID", "DNAT"];
const C_TARGETS: [(&str, &str, &str); 14] = [
    ("ACCEPT", "", "許可"),
    ("DROP", "", "黙って破棄"),
    ("REJECT", "--reject-with", "エラーを返して破棄"),
    ("LOG", "--log-prefix", "記録して次へ"),
    ("RETURN", "", "呼び出し元へ戻る"),
    ("MASQUERADE", "", "送信元を出口のアドレスに"),
    ("SNAT", "--to-source", "送信元を変換"),
    ("DNAT", "--to-destination", "宛先を変換"),
    ("REDIRECT", "--to-ports", "自分のポートへ"),
    ("MARK", "--set-mark", "印を付ける"),
    ("TCPMSS", "--clamp-mss-to-pmtu", "MSSを調整"),
    ("TPROXY", "--tproxy-mark 1 --on-port", "透過プロキシへ"),
    ("CT", "--helper", "ヘルパーを付ける"),
    ("TEE", "--gateway", "複製を送る"),
];

impl Composer {
    fn command(&self, table: &str, v6: bool) -> String {
        let mut s = if table == "filter" { String::new() } else { format!("-t {table} ") };
        s.push_str(&format!("-A {}", self.chain));
        let mut put = |opt: &str, v: &str| {
            let v = v.trim();
            if let Some(v) = v.strip_prefix('!') {
                s.push_str(&format!(" ! {opt} {}", v.trim()));
            } else if !v.is_empty() {
                s.push_str(&format!(" {opt} {v}"));
            }
        };
        put("-i", &self.iif);
        put("-o", &self.oif);
        put("-s", &self.src);
        put("-d", &self.dst);
        if self.proto > 0 {
            put("-p", if v6 && self.proto == 3 { "icmpv6" } else { C_PROTOS[self.proto] });
        }
        let port = self.dport.trim();
        if !port.is_empty() {
            if port.contains(',') {
                put("-m multiport --dports", port);
            } else {
                put("--dport", port);
            }
        }
        if !self.set.trim().is_empty() {
            put("-m set --match-set", self.set.trim());
        }
        if self.state > 0 {
            put("-m conntrack --ctstate", C_STATES[self.state]);
        }
        let (name, opt, _) = C_TARGETS[self.target];
        if name == "TCPMSS" {
            put("", "--tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu");
        } else {
            put("-j", name);
            let arg = self.arg.trim();
            if !opt.is_empty() && !arg.is_empty() {
                let quoted = if arg.contains(' ') { format!("\"{arg}\"") } else { arg.to_string() };
                put(opt, &quoted);
            }
        }
        s
    }
}

#[derive(Default)]
pub struct IptablesWindow {
    device: Option<DeviceId>,
    tab: Tab,
    /// The rules of ip6tables instead of iptables.
    v6: bool,
    table: String,
    command: String,
    message: Option<(bool, String)>,
    composer: Composer,
    script: String,
    from_empty: bool,
    checked: Option<(String, Script)>,
    form: Form,
    /// Simulate the script instead of the active rules.
    draft: bool,
    /// Start from the present connections and limits.
    live: bool,
    shown: Shown,
    real: Option<Traversal>,
    only_matched: bool,
    /// Input of the last simulation, to notice changes.
    sim_key: String,
    sim: Option<Result<Sim, String>>,
    sim_at: f64,
    /// Hop of the path that the diagram shows.
    hop: usize,
    /// New set: name and type, and new elements by set.
    set_name: String,
    set_kind: usize,
    elements: BTreeMap<String, String>,
    reach: Option<(String, Vec<String>, Vec<Vec<Reach>>)>,
    reach_proto: usize,
    reach_port: String,
    /// The table judges the whole network, not this device alone.
    reach_all: bool,
}

/// The outcome for one device, or for the whole way.
enum Sim {
    One(Box<SimResult>),
    Path(PathResult),
}

impl Sim {
    fn works(&self) -> bool {
        match self {
            Sim::One(r) => r.works(),
            Sim::Path(p) => p.works,
        }
    }
    fn summary(&self) -> &str {
        match self {
            Sim::One(r) => &r.summary,
            Sim::Path(p) => &p.summary,
        }
    }
    /// How the packet itself fared at the last device it reached.
    fn packet(&self) -> Option<&Traversal> {
        match self {
            Sim::One(r) => Some(&r.packet),
            Sim::Path(p) => p.request.last().map(|h| &h.packet),
        }
    }
}

struct Reach {
    form: Form,
    result: Option<Result<Sim, String>>,
}

const KINDS: [&str; 16] = [
    "hash:ip", "hash:net", "hash:ip,port", "hash:net,port", "hash:mac", "hash:ip,mac", "hash:ip,mark", "hash:net,net",
    "hash:net,iface", "hash:ip,port,ip", "hash:ip,port,net", "hash:net,port,net", "bitmap:ip", "bitmap:ip,mac", "bitmap:port", "list:set",
];

/// Kernel settings worth a switch.
const SWITCHES: [(&str, &str); 5] = [
    ("net.ipv4.conf.all.rp_filter", "送信元への経路が別のIFならパケットを捨てる (1=strict, 2=loose)"),
    ("net.ipv4.conf.all.route_localnet", "ほかの機器から 127.0.0.0/8 への転送 (DNAT) を許す"),
    ("net.netfilter.nf_conntrack_helper", "FTP / TFTP / IRC のヘルパーを自動で付ける"),
    ("net.netfilter.nf_conntrack_tcp_be_liberal", "ウィンドウ外の TCP セグメントを INVALID にしない"),
    ("net.netfilter.nf_conntrack_tcp_loose", "途中から見え始めた TCP 接続も追跡する"),
];

fn own_address(i: &L3Iface, v6: bool) -> Option<IpAddr> {
    if v6 { i.addr6.map(|a| a.addr.into()) } else { i.addr.map(|a| a.addr.into()) }
}

/// An address that lives behind interface `i`: a connected device's (with the
/// device), or the first free one of the network.
fn neighbour(net: &Network, id: DeviceId, ip: &IpNode, i: usize, v6: bool) -> Option<(IpAddr, Option<DeviceId>)> {
    let own = own_address(&ip.ifaces[i], v6)?;
    let here = |x: IpAddr| match x {
        IpAddr::V4(x) => ip.ifaces[i].addr.is_some_and(|a| a.contains(x)),
        IpAddr::V6(x) => ip.ifaces[i].addr6.is_some_and(|a| a.contains(x)),
    };
    let all = net.devices.values().filter(|d| d.id != id).flat_map(|d| d.ip.iter().flat_map(|n| &n.ifaces).map(move |i| (i, d.id)));
    let other = all.filter_map(|(i, d)| Some((own_address(i, v6)?, Some(d)))).find(|o| here(o.0) && o.0 != own);
    other.or_else(|| {
        let first = |k: u8| -> Option<IpAddr> {
            Some(if v6 {
                (u128::from(ip.ifaces[i].addr6?.network().addr) + u128::from(k)).to_be_bytes().into()
            } else {
                let a = ip.ifaces[i].addr?;
                ((u32::from(a.addr) & netsim_core::addr::prefix_mask(a.prefix)) + u32::from(k)).to_be_bytes().into()
            })
        };
        (1..=20).filter_map(first).find(|x| *x != own && here(*x)).map(|x| (x, None))
    })
}

fn combo(ui: &mut egui::Ui, salt: &str, value: &mut usize, labels: &[&str], width: f32) {
    egui::ComboBox::from_id_salt(salt).width(width).selected_text(labels[*value]).show_ui(ui, |ui| {
        for (i, l) in labels.iter().enumerate() {
            ui.selectable_value(value, i, *l);
        }
    });
}

fn text_field(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) {
    ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(width));
}

fn verdict_text(v: Verdict) -> (&'static str, Color32) {
    match v {
        Verdict::Accept => ("通過", GREEN),
        Verdict::Drop => ("破棄", RED),
        Verdict::Reject(_) => ("拒否", ORANGE),
    }
}

impl IptablesWindow {
    pub fn close(&mut self) -> bool {
        self.device.take().is_some()
    }

    pub fn open(&mut self, net: &Network, device: DeviceId) {
        if self.device == Some(device) {
            return;
        }
        *self = IptablesWindow { device: Some(device), table: "filter".into(), from_empty: true, reach_port: "80".into(), ..Default::default() };
        self.only_matched = true;
        self.composer.chain = "INPUT".into();
        let Some(ip) = net.devices.get(&device).and_then(|d| d.ip.as_ref()) else { return };
        self.script = ip.firewall().script();
        self.v6 = ip.netfilter.is_empty() && !ip.linux.v6.is_empty();
        self.first_packet(net);
    }

    /// Show another device, and keep the packet.
    fn turn_to(&mut self, net: &Network, device: DeviceId) {
        let (form, v6, live) = (self.form.clone(), self.v6, self.live);
        self.open(net, device);
        (self.form, self.v6, self.live) = (form, v6, live);
    }

    /// A packet that makes sense: to this device, from a neighbour if there
    /// is one.
    fn first_packet(&mut self, net: &Network) {
        let Some((id, ip)) = self.device.and_then(|id| Some((id, net.devices.get(&id)?.ip.as_ref()?))) else { return };
        self.form = Form { v6: self.v6, ..Default::default() };
        let Some((i, (src, from))) = (0..ip.ifaces.len()).find_map(|i| Some((i, neighbour(net, id, ip, i, self.v6)?))) else { return };
        self.form.from = from;
        self.form.iif = from.is_none().then(|| ip.ifaces[i].name.clone());
        self.form.src = src.to_string();
        self.form.dst = own_address(&ip.ifaces[i], self.v6).map(|a| a.to_string()).unwrap_or_default();
    }

    fn name(&self) -> &'static str {
        if self.v6 { "ip6tables" } else { "iptables" }
    }

    /// Returns a frame to show in the packet list.
    pub fn show(&mut self, root: &mut egui::Ui, shared: &SharedRef) -> Option<u64> {
        let id = self.device?;
        let mut guard = lock(shared);
        let net = &mut guard.net;
        if net.devices.get(&id).is_none_or(|d| d.ip.is_none()) {
            self.device = None;
            return None;
        }
        let title = format!("iptables · {}", net.devices[&id].name);
        let mut open = true;
        let mut trace = None;
        let screen = root.ctx().content_rect();
        let window = egui::Window::new(title)
            .id(egui::Id::unique("iptables-window"))
            .open(&mut open)
            .default_size([780.0, 600.0])
            .default_pos(screen.center() - vec2(390.0, 300.0))
            .min_width(330.0)
            .max_width(screen.width() * 0.94)
            .max_height(screen.height() * 0.88);
        util::phone_window(window, root.ctx()).show(root.ctx(), |ui| {
            ui.horizontal_wrapped(|ui| {
                let flow = if util::is_phone(ui.ctx()) { "フロー図" } else { "フロー図・シミュレーション" };
                let tabs = [
                    (Tab::Flow, flow),
                    (Tab::Rules, "ルール"),
                    (Tab::Sets, "ipset・経路"),
                    (Tab::Script, "スクリプト"),
                    (Tab::State, "接続・ログ"),
                ];
                for (t, label) in tabs {
                    ui.selectable_value(&mut self.tab, t, label);
                }
                ui.separator();
                for (v6, label) in [(false, "IPv4"), (true, "IPv6")] {
                    if ui.selectable_label(self.v6 == v6, label).clicked() && self.v6 != v6 {
                        self.v6 = v6;
                        self.composer.chain.clear();
                        self.first_packet(net);
                    }
                }
            });
            ui.separator();
            egui::ScrollArea::vertical().id_salt(("iptables", self.tab as u8)).auto_shrink([false, false]).show(ui, |ui| match self.tab {
                Tab::Flow => trace = self.flow(ui, net, id),
                Tab::Rules => self.rules(ui, net, id),
                Tab::Sets => self.sets(ui, net, id),
                Tab::Script => self.script_tab(ui, net, id),
                Tab::State => self.state(ui, net, id),
            });
        });
        if !open {
            self.device = None;
        }
        trace
    }

    // ------------------------------------------------------------------
    // rules
    // ------------------------------------------------------------------

    /// One command: `iptables …`, `ipset …`, `ip rule …`, or just the
    /// arguments of the program on display.
    fn run(&mut self, ip: &mut IpNode, now: netsim_core::SimTime, line: &str) {
        let line = line.trim();
        let line = line.strip_prefix("sudo ").unwrap_or(line).trim();
        let line = if line.starts_with(['-', '!']) { format!("{} {line}", self.name()) } else { line.to_string() };
        let mut host = ip.firewall();
        let out = parse::split(&line).and_then(|w| host.command(&w, None, now).unwrap_or_else(|| Err(format!("{}: 不明なコマンドです", w[0]))));
        self.message = Some(match out {
            Ok(s) => {
                ip.set_firewall(host);
                (true, if s.is_empty() { format!("実行しました: {line}") } else { s })
            }
            Err(e) => (false, e),
        });
    }

    fn rules(&mut self, ui: &mut egui::Ui, net: &mut Network, id: DeviceId) {
        let now = net.rt.now;
        let Some(ip) = net.ip_mut(id) else { return };
        let nf = if self.v6 { ip.linux.v6.clone() } else { ip.netfilter.clone() };
        ui.horizontal_wrapped(|ui| {
            ui.label("テーブル");
            for t in TABLES {
                let n: usize = nf.table(t).map_or(0, |t| t.chains.iter().map(|c| c.rules.len()).sum());
                let label = if n > 0 { format!("{t} ({n})") } else { t.to_string() };
                if ui.selectable_label(self.table == t, label).clicked() && self.table != t {
                    self.table = t.into();
                    self.composer.chain.clear();
                }
            }
            ui.checkbox(&mut ip.forwarding, "IP転送").on_hover_text("net.ipv4.ip_forward / net.ipv6.conf.all.forwarding: 無効だと FORWARD には届きません");
        });
        // the packet on display marks the rules it matched
        let hits: BTreeMap<(String, usize), Color32> = self
            .traversal()
            .filter(|t| v6_text(&t.before) == self.v6 && self.shown_device() == Some(id))
            .map(|t| {
                let (_, end) = verdict_text(t.verdict);
                let last = t.steps.iter().rposition(|s| s.matched && s.rule.is_some());
                t.steps
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.matched && s.table == self.table)
                    .filter_map(|(i, s)| Some(((s.chain.clone(), s.rule?), if Some(i) == last { end } else { BLUE })))
                    .collect()
            })
            .unwrap_or_default();
        let prefix = if self.table == "filter" { String::new() } else { format!("-t {} ", self.table) };
        let table = nf.table(&self.table).cloned();
        let mut todo: Vec<String> = Vec::new();
        for c in table.iter().flat_map(|t| &t.chains) {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(&c.name).strong().size(ui.text_style_height(&egui::TextStyle::Body) * 1.05));
                match c.policy {
                    Some(accept) => {
                        ui.label("ポリシー");
                        for (v, l, col) in [(true, "ACCEPT", GREEN), (false, "DROP", RED)] {
                            if self.table == "nat" && !v {
                                continue;
                            }
                            let text = if accept == v { RichText::new(l).strong().color(col) } else { RichText::new(l) };
                            if ui.selectable_label(accept == v, text).clicked() && accept != v {
                                todo.push(format!("{prefix}-P {} {l}", c.name));
                            }
                        }
                        ui.weak(format!("{} パケット / {} バイト", c.pkts, c.bytes));
                    }
                    None => {
                        ui.weak(format!("ユーザー定義 ({} か所から参照)", table.as_ref().map_or(0, |t| t.references(&c.name))));
                        if c.rules.is_empty() && ui.small_button("削除").clicked() {
                            todo.push(format!("{prefix}-X {}", c.name));
                        }
                    }
                }
            });
            for (i, r) in c.rules.iter().enumerate() {
                let n = i + 1;
                let args = r.spec.args().trim().to_string();
                let hit = hits.get(&(c.name.clone(), n));
                egui::Frame::new()
                    .fill(hit.map_or(Color32::TRANSPARENT, |c| c.gamma_multiply(0.18)))
                    .stroke(Stroke::new(1.0, hit.copied().unwrap_or(ui.visuals().widgets.noninteractive.bg_stroke.color)))
                    .corner_radius(4.0)
                    .inner_margin(4.0)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.monospace(RichText::new(format!("{n}")).strong());
                            ui.monospace(if args.is_empty() { "(すべてに一致・何もしない)" } else { &args });
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.weak(format!("{} パケット / {} バイト", r.pkts, r.bytes));
                            let full = r.spec.args();
                            if ui.add_enabled(i > 0, egui::Button::new("↑").small()).on_hover_text("1つ上へ").clicked() {
                                todo.push(format!("{prefix}-D {} {n}", c.name));
                                todo.push(format!("{prefix}-I {} {i}{full}", c.name));
                            }
                            if ui.add_enabled(n < c.rules.len(), egui::Button::new("↓").small()).on_hover_text("1つ下へ").clicked() {
                                todo.push(format!("{prefix}-D {} {n}", c.name));
                                todo.push(format!("{prefix}-I {} {}{full}", c.name, n + 1));
                            }
                            if ui.small_button("編集").on_hover_text("下のコマンド欄に -R として読み込みます").clicked() {
                                self.command = format!("{prefix}-R {} {n}{full}", c.name);
                                self.message = Some((true, "下のコマンド欄で編集して「実行」を押すと置き換えます".into()));
                            }
                            if ui.small_button("削除").clicked() {
                                todo.push(format!("{prefix}-D {} {n}", c.name));
                            }
                        });
                    });
            }
            if c.rules.is_empty() {
                ui.weak("    ルールなし");
            }
        }
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.monospace(self.name());
            let w = (ui.available_width() - 70.0).max(180.0);
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.command)
                    .hint_text("-A INPUT -p tcp --dport 22 -j ACCEPT")
                    .font(egui::TextStyle::Monospace)
                    .desired_width(w),
            );
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("実行").clicked() || enter) && !self.command.trim().is_empty() {
                todo.push(self.command.clone());
            }
        });
        if let Some((ok, m)) = &self.message {
            let text = RichText::new(m.as_str()).monospace();
            ui.label(if *ok { text.weak() } else { text.color(RED) });
        }
        let sets: Vec<String> = ip.linux.sets.sets.iter().map(|s| s.name.clone()).collect();
        self.compose(ui, table.as_ref(), &ip.ifaces.iter().map(|i| i.name.clone()).collect::<Vec<_>>(), &sets);
        ui.horizontal_wrapped(|ui| {
            if ui.button("カウンタを0に").clicked() {
                let mut host = ip.firewall();
                host.rules_mut(self.v6).zero();
                ip.set_firewall(host);
            }
            if ui.button(format!("{} を全消去 (-F)", self.table)).clicked() {
                todo.push(format!("{prefix}-F"));
            }
        });
        let typed = self.command.clone();
        for c in todo {
            self.run(ip, now, &c);
            if c == typed && self.message.as_ref().is_some_and(|m| m.0) {
                self.command.clear();
            }
        }
    }

    fn compose(&mut self, ui: &mut egui::Ui, table: Option<&netsim_core::netfilter::Table>, ifaces: &[String], sets: &[String]) {
        let Some(table) = table else { return };
        egui::CollapsingHeader::new("フォームからルールを作る").show(ui, |ui| {
            let c = &mut self.composer;
            if table.chain(&c.chain).is_none() {
                c.chain = table.chains.first().map(|c| c.name.clone()).unwrap_or_default();
            }
            egui::Grid::new("compose").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
                ui.label("チェイン");
                egui::ComboBox::from_id_salt("c-chain").selected_text(&c.chain).show_ui(ui, |ui| {
                    for x in &table.chains {
                        ui.selectable_value(&mut c.chain, x.name.clone(), &x.name);
                    }
                });
                ui.end_row();
                let dev = |ui: &mut egui::Ui, label: &str, v: &mut String| {
                    ui.label(label);
                    egui::ComboBox::from_id_salt(label).selected_text(if v.is_empty() { "すべて" } else { v.as_str() }).show_ui(ui, |ui| {
                        ui.selectable_value(v, String::new(), "すべて");
                        for n in ifaces.iter().map(String::as_str).chain(["lo"]) {
                            ui.selectable_value(v, n.to_string(), n);
                        }
                    });
                    ui.end_row();
                };
                if matches!(c.chain.as_str(), "OUTPUT" | "POSTROUTING") {
                    c.iif.clear();
                } else {
                    dev(ui, "入力IF", &mut c.iif);
                }
                if matches!(c.chain.as_str(), "INPUT" | "PREROUTING") {
                    c.oif.clear();
                } else {
                    dev(ui, "出力IF", &mut c.oif);
                }
                ui.label("送信元");
                text_field(ui, &mut c.src, if self.v6 { "例 2001:db8:1::/64 (!で否定)" } else { "例 192.168.1.0/24 (!で否定)" }, 200.0);
                ui.end_row();
                ui.label("宛先");
                text_field(ui, &mut c.dst, if self.v6 { "例 2001:db8::5" } else { "例 10.0.0.5" }, 200.0);
                ui.end_row();
                ui.label("プロトコル");
                combo(ui, "c-proto", &mut c.proto, &C_PROTOS, 90.0);
                ui.end_row();
                if matches!(c.proto, 1 | 2) {
                    ui.label("宛先ポート");
                    text_field(ui, &mut c.dport, "80  1000:2000  80,443", 200.0);
                    ui.end_row();
                } else {
                    c.dport.clear();
                }
                if !sets.is_empty() {
                    ui.label("ipset");
                    egui::ComboBox::from_id_salt("c-set").selected_text(if c.set.is_empty() { "使わない" } else { c.set.as_str() }).show_ui(ui, |ui| {
                        ui.selectable_value(&mut c.set, String::new(), "使わない");
                        for v in sets.iter().flat_map(|n| [format!("{n} src"), format!("{n} dst")]) {
                            ui.selectable_value(&mut c.set, v.clone(), v);
                        }
                    });
                    ui.end_row();
                }
                ui.label("接続の状態");
                combo(ui, "c-state", &mut c.state, &C_STATES, 170.0);
                ui.end_row();
                ui.label("動作");
                let names: Vec<String> = C_TARGETS.iter().map(|t| format!("{} ({})", t.0, t.2)).collect();
                combo(ui, "c-target", &mut c.target, &names.iter().map(String::as_str).collect::<Vec<_>>(), 200.0);
                ui.end_row();
                let (name, opt, _) = C_TARGETS[c.target];
                if !opt.is_empty() && name != "TCPMSS" {
                    ui.label(opt);
                    let hint = match name {
                        "REJECT" => "tcp-reset (省略可)",
                        "LOG" => "\"DROP: \" (省略可)",
                        "REDIRECT" => "8080",
                        "MARK" => "1",
                        "TPROXY" => "3128 (ルーティングは「ipset・経路」で)",
                        "CT" => "ftp",
                        "TEE" => "192.168.1.9",
                        _ if self.v6 => "[2001:db8::10]:80",
                        _ => "192.168.1.10:80",
                    };
                    text_field(ui, &mut c.arg, hint, 200.0);
                    ui.end_row();
                }
            });
            let cmd = c.command(&self.table, self.v6);
            ui.monospace(format!("{} {cmd}", if self.v6 { "ip6tables" } else { "iptables" }));
            if ui.button("コマンド欄へ").clicked() {
                self.command = cmd;
            }
        });
    }

    // ------------------------------------------------------------------
    // ipset, policy routing and kernel settings
    // ------------------------------------------------------------------

    fn sets(&mut self, ui: &mut egui::Ui, net: &mut Network, id: DeviceId) {
        let now = net.rt.now;
        let Some(ip) = net.ip_mut(id) else { return };
        let host = ip.firewall();
        let mut todo: Vec<String> = vec![];
        ui.strong("ipset (アドレスやポートの集合)");
        ui.label(RichText::new("ルールからは -m set --match-set 名前 src のように使います。").weak());
        for s in &host.linux.sets.sets {
            egui::Frame::group(ui.style()).inner_margin(5.0).show(ui, |ui| {
                ui.set_width(ui.available_width());
                let used = host.v4.set_references(&s.name) + host.linux.v6.set_references(&s.name);
                ui.horizontal_wrapped(|ui| {
                    ui.strong(&s.name);
                    ui.monospace(s.kind);
                    if s.v6 {
                        ui.weak("inet6");
                    }
                    ui.weak(format!("{} 件・{used} か所から参照", s.entries.len()));
                    if let Some(t) = s.timeout {
                        ui.weak(format!("期限 {t} 秒"));
                    }
                    if ui.add_enabled(used == 0, egui::Button::new("削除").small()).clicked() {
                        todo.push(format!("ipset destroy {}", s.name));
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    for e in s.entries.iter().take(200) {
                        let mut t = e.text();
                        if e.nomatch {
                            t.push_str(" nomatch");
                        }
                        if let Some(x) = e.expires {
                            t.push_str(&format!(" ({} 秒)", x.saturating_sub(now) / netsim_core::SEC));
                        }
                        let hover = format!("押すと削除します{}{}", if e.comment.is_empty() { "" } else { ": " }, e.comment);
                        if ui.button(RichText::new(format!("{t} ×")).monospace().small()).on_hover_text(hover).clicked() {
                            todo.push(format!("ipset del {} {}", s.name, e.text()));
                        }
                    }
                    if s.entries.len() > 200 {
                        ui.weak(format!("ほか {} 件", s.entries.len() - 200));
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    let text = self.elements.entry(s.name.clone()).or_default();
                    let hint = match s.kind {
                        "hash:ip,port" | "hash:net,port" => "192.168.1.5,tcp:80",
                        "hash:mac" => "02:00:00:01:00:01",
                        "bitmap:port" => "80-90",
                        k if k.contains("net") => "192.168.1.0/24",
                        "list:set" => "セット名",
                        _ => "192.168.1.5",
                    };
                    text_field(ui, text, hint, 200.0);
                    if ui.button("追加").clicked() && !text.trim().is_empty() {
                        todo.push(format!("ipset add {} {}", s.name, std::mem::take(text).trim()));
                    }
                });
            });
        }
        ui.horizontal_wrapped(|ui| {
            text_field(ui, &mut self.set_name, "新しいセット名", 120.0);
            combo(ui, "set-kind", &mut self.set_kind, &KINDS, 130.0);
            if ui.button("作成").clicked() && !self.set_name.trim().is_empty() {
                let kind = KINDS[self.set_kind];
                let opts = match kind {
                    "bitmap:port" => " range 0-65535",
                    "bitmap:ip" | "bitmap:ip,mac" => " range 192.168.0.0/16",
                    "list:set" | "hash:mac" => "",
                    _ if self.v6 => " family inet6",
                    _ => "",
                };
                todo.push(format!("ipset create {} {kind}{opts}", self.set_name.trim()));
            }
        });
        ui.separator();
        ui.strong("ポリシールーティング (ip rule / ip route table)");
        let lines = host.linux.policy.lines();
        for l in &lines {
            ui.horizontal_wrapped(|ui| {
                ui.monospace(format!("ip {l}"));
                if ui.small_button("削除").clicked() {
                    todo.push(format!("ip {}", l.replacen(" add ", " del ", 1)));
                }
            });
        }
        if lines.is_empty() {
            ui.weak("なし (MARK や TPROXY と組み合わせて使います)");
        }
        if ui.button("TPROXY 用の設定を追加").on_hover_text("マーク 1 のパケットを自分のソケットで受け取ります").clicked() {
            let six = if self.v6 { "ip -6" } else { "ip" };
            todo.push(format!("{six} rule add fwmark 1 lookup 100"));
            todo.push(format!("{six} route add local default dev lo table 100"));
        }
        ui.separator();
        ui.strong("カーネル設定 (sysctl)");
        for (k, what) in SWITCHES {
            let mut h = host.clone();
            let words = |w: &str| w.split(' ').map(String::from).collect::<Vec<_>>();
            let value = h.command(&words(&format!("sysctl {k}")), None, now).and_then(Result::ok).and_then(|v| v.rsplit(' ').next()?.parse::<u8>().ok()).unwrap_or(0);
            ui.horizontal_wrapped(|ui| {
                for v in 0..=if k.ends_with("rp_filter") { 2 } else { 1 } {
                    if ui.selectable_label(value == v, v.to_string()).clicked() && value != v {
                        todo.push(format!("sysctl -w {k}={v}"));
                    }
                }
                ui.monospace(k.rsplit('.').next().unwrap());
                ui.weak(what);
            });
        }
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            let w = (ui.available_width() - 70.0).clamp(180.0, 500.0);
            ui.add(egui::TextEdit::singleline(&mut self.command).hint_text("ipset / ip rule / ip route / sysctl / nfct").font(egui::TextStyle::Monospace).desired_width(w));
            if ui.button("実行").clicked() && !self.command.trim().is_empty() {
                todo.push(std::mem::take(&mut self.command));
            }
        });
        for c in todo {
            self.run(ip, now, &c);
            if !self.message.as_ref().is_some_and(|m| m.0) {
                break;
            }
            self.set_name.clear();
        }
        if let Some((ok, m)) = &self.message {
            let text = RichText::new(m.as_str()).monospace();
            ui.label(if *ok { text.weak() } else { text.color(RED) });
        }
    }

    // ------------------------------------------------------------------
    // script
    // ------------------------------------------------------------------

    fn evaluate(&self, ip: &IpNode) -> Script {
        let now = ip.firewall();
        let base = if self.from_empty {
            // files and the forwarding switch are not what a script clears
            let mut h = Host { forwarding: now.forwarding, ..Default::default() };
            h.linux.files = now.linux.files;
            h
        } else {
            now
        };
        parse::script_as(&base, &self.script, self.v6)
    }

    fn script_tab(&mut self, ui: &mut egui::Ui, net: &mut Network, id: DeviceId) {
        let Some(ip) = net.ip_mut(id) else { return };
        ui.label(RichText::new("iptables / ip6tables / ipset / ip rule などのコマンドを並べたシェルスクリプト、または iptables-save の出力を貼り付けられます。変数・sudo・sysctl・行継続・ヒアドキュメント (<<EOF) が使えます。").weak());
        ui.horizontal_wrapped(|ui| {
            if ui.button("現在の設定を読み込む").clicked() {
                self.script = ip.firewall().script();
                self.message = None;
            }
            if ui.button("見本").on_hover_text("LAN / DMZ / WAN を分けるルータの例").clicked() {
                self.script = netsim_core::presets::IPTABLES_SAMPLE.into();
            }
            if ui.button("コピー").clicked() {
                ui.ctx().copy_text(self.script.clone());
            }
            ui.checkbox(&mut self.from_empty, "空の状態から実行").on_hover_text("外すと、いまのルールに続けて実行します");
        });
        ui.horizontal_wrapped(|ui| {
            let key = || format!("{}{}{}", self.from_empty, self.v6, self.script);
            let check = ui.button("検証").on_hover_text("適用せずに確かめます").clicked();
            let apply = ui.button(RichText::new("適用").strong()).on_hover_text("すべての行が正しいときだけ置き換えます").clicked();
            if check || apply {
                let s = self.evaluate(ip);
                let bad = s.errors().count();
                let rules = s.host.v4.rule_count() + s.host.linux.v6.rule_count();
                self.message = Some(if bad > 0 {
                    (false, format!("{bad} 行にエラーがあります。{}", if apply { "適用していません" } else { "" }))
                } else if apply {
                    ip.set_firewall(s.host.clone());
                    (true, format!("適用しました ({rules} ルール)"))
                } else {
                    (true, format!("エラーはありません ({rules} ルール)"))
                });
                self.checked = Some((key(), s));
            } else if self.checked.as_ref().is_some_and(|(k, _)| *k != key()) {
                self.checked = None;
                self.message = None;
            }
            if ui.button("適用せずに試す").on_hover_text("この内容でシミュレーションします").clicked() {
                self.draft = true;
                self.shown = Shown::Request;
                self.tab = Tab::Flow;
            }
        });
        if let Some((ok, m)) = &self.message {
            ui.colored_label(if *ok { GREEN } else { RED }, m);
        }
        if let Some((_, s)) = &self.checked {
            for l in s.errors() {
                let e = l.result.as_ref().unwrap_err();
                ui.label(RichText::new(format!("{} 行目: {}\n    {e}", l.line, l.text)).monospace().color(RED));
            }
        }
        ui.add(egui::TextEdit::multiline(&mut self.script).code_editor().desired_rows(22).desired_width(f32::INFINITY));
    }

    // ------------------------------------------------------------------
    // simulation and diagram
    // ------------------------------------------------------------------

    fn traversal(&self) -> Option<&Traversal> {
        let reply = match self.shown {
            Shown::Request => false,
            Shown::Reply => true,
            Shown::Real => return self.real.as_ref(),
            Shown::Traffic => return None,
        };
        match self.sim.as_ref()?.as_ref().ok()? {
            Sim::One(s) if reply => s.reply.as_ref(),
            Sim::One(s) => Some(&s.packet),
            Sim::Path(p) => (if reply { &p.reply } else { &p.request }).get(self.hop).map(|h| &h.packet),
        }
    }

    /// The device whose hooks the diagram shows.
    fn shown_device(&self) -> Option<DeviceId> {
        match (self.shown, self.sim.as_ref().and_then(|s| s.as_ref().ok())) {
            (Shown::Request, Some(Sim::Path(p))) => p.request.get(self.hop).map(|h| h.device),
            (Shown::Reply, Some(Sim::Path(p))) => p.reply.get(self.hop).map(|h| h.device),
            _ => self.device,
        }
    }

    fn packet_form(&mut self, ui: &mut egui::Ui, net: &Network, id: DeviceId, ip: &IpNode) {
        let f = &mut self.form;
        ui.horizontal_wrapped(|ui| {
            ui.label("出発点");
            let label = match (&f.from, &f.iif) {
                (Some(d), _) => net.devices.get(d).map_or("?".into(), |d| d.name.clone()),
                (None, Some(i)) => format!("{i} に届く"),
                (None, None) => "この機器 (応答まで仮定)".into(),
            };
            egui::ComboBox::from_id_salt("s-from").selected_text(label).show_ui(ui, |ui| {
                ui.weak("機器から送る (経路のすべての機器を判定)");
                for d in net.devices.values() {
                    let Some(a) = d.ip.iter().flat_map(|n| &n.ifaces).find_map(|i| own_address(i, f.v6)) else { continue };
                    let me = if d.id == id { " ※この機器" } else { "" };
                    if ui.selectable_label(f.from == Some(d.id), format!("{} ({a}){me}", d.name)).clicked() {
                        (f.from, f.iif) = (Some(d.id), None);
                        f.src.clear();
                    }
                }
                ui.separator();
                ui.weak("この機器だけを判定");
                for (i, ifc) in ip.ifaces.iter().enumerate() {
                    let Some(a) = own_address(ifc, f.v6) else { continue };
                    let on = f.from.is_none() && f.iif.as_deref() == Some(ifc.name.as_str());
                    if ui.selectable_label(on, format!("{} ({a}) に届く", ifc.name)).clicked() && !on {
                        (f.from, f.iif) = (None, Some(ifc.name.clone()));
                        f.src = neighbour(net, id, ip, i, f.v6).map(|a| a.0.to_string()).unwrap_or_default();
                    }
                }
            });
            combo(ui, "s-proto", &mut f.proto, &PROTOS, 90.0);
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("送信元");
            text_field(ui, &mut f.src, if f.iif.is_none() { "(自動)" } else { "IPアドレス" }, if f.v6 { 210.0 } else { 115.0 });
            if f.proto < 2 {
                text_field(ui, &mut f.sport, "ポート", 60.0);
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("宛先    ");
            text_field(ui, &mut f.dst, "IPアドレス", if f.v6 { 210.0 } else { 115.0 });
            ui.menu_button("選ぶ", |ui| {
                egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                    for d in net.devices.values() {
                        for a in d.ip.iter().flat_map(|n| &n.ifaces).filter_map(|i| own_address(i, f.v6)) {
                            if ui.button(format!("{} {a}", d.name)).clicked() {
                                f.dst = a.to_string();
                                ui.close();
                            }
                        }
                    }
                });
            });
            if f.proto < 2 {
                text_field(ui, &mut f.dport, "ポート", 60.0);
            }
        });
        egui::CollapsingHeader::new("詳細 (TCPフラグ・接続の状態・TTL・データ)").show(ui, |ui| {
            egui::Grid::new("s-more").num_columns(2).show(ui, |ui| {
                if f.proto == 0 {
                    ui.label("TCPフラグ");
                    combo(ui, "s-flags", &mut f.flags, &FLAGS.map(|f| f.0), 150.0);
                    ui.end_row();
                }
                ui.label("接続の状態");
                combo(ui, "s-state", &mut f.state, &STATES.map(|f| f.0), 190.0);
                ui.end_row();
                ui.label("TTL");
                text_field(ui, &mut f.ttl, "64", 50.0);
                ui.end_row();
                ui.label("データ");
                text_field(ui, &mut f.payload, "-m string などの確認用", 200.0);
                ui.end_row();
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.draft, "スクリプト欄の下書きで試す");
            ui.checkbox(&mut self.live, "現在の接続・カウンタを引き継ぐ").on_hover_text("外すと、接続が1つもない状態から始めます");
        });
    }

    /// The settings to simulate.
    fn subject(&self, ip: &IpNode) -> Result<Host, String> {
        if !self.draft {
            return Ok(ip.firewall());
        }
        let s = self.evaluate(ip);
        if let Some(l) = s.errors().next() {
            return Err(format!("下書きの {} 行目: {}", l.line, l.result.as_ref().unwrap_err()));
        }
        Ok(s.host)
    }

    fn simulate(&self, net: &Network, id: DeviceId, host: &Host, form: &Form) -> Result<Sim, String> {
        let p = form.packet()?;
        if let Some(from) = form.from {
            return net.nf_path(from, &BTreeMap::from([(id, host.clone())]), &p, self.live).map(Sim::Path);
        }
        let ip = net.devices[&id].ip.as_ref().ok_or("IP を持たない機器です")?;
        ip.nf_simulate(host, &p, net.rt.now, self.live).map(|r| Sim::One(r.into()))
    }

    /// The devices on the way, as buttons.
    fn hops(&mut self, ui: &mut egui::Ui) {
        let Some(Ok(Sim::Path(p))) = &self.sim else { return };
        for (shown, name, hops) in [(Shown::Request, "行き", &p.request), (Shown::Reply, "応答", &p.reply)] {
            if hops.is_empty() {
                continue;
            }
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.label(name);
                for (i, h) in hops.iter().enumerate() {
                    if i > 0 {
                        ui.weak("→");
                    }
                    for w in &h.wire {
                        ui.weak(format!("{w} →"));
                    }
                    let lost = i + 1 == hops.len() && !(p.works || shown == Shown::Request && !p.reply.is_empty());
                    let c = if lost { RED } else { GREEN };
                    let on = self.shown == shown && self.hop == i;
                    let b = egui::Button::new(RichText::new(&h.name).color(if on { Color32::WHITE } else { c }).strong())
                        .fill(if on { c } else { Color32::TRANSPARENT })
                        .stroke(Stroke::new(1.5, c));
                    if ui.add(b).on_hover_text(&h.result).clicked() {
                        (self.shown, self.hop) = (shown, i);
                    }
                }
            });
        }
        let hop = match self.shown {
            Shown::Request => p.request.get(self.hop),
            Shown::Reply => p.reply.get(self.hop),
            _ => None,
        };
        if let Some(h) = hop {
            ui.label(format!("{}: {}", h.name, h.result));
        }
    }

    fn flow(&mut self, ui: &mut egui::Ui, net: &Network, id: DeviceId) -> Option<u64> {
        let ip = net.devices.get(&id)?.ip.as_ref()?;
        self.packet_form(ui, net, id, ip);
        // simulate again when the input changes, and now and then because the
        // rest of the network may have changed
        let f = &self.form;
        let key = format!(
            "{}|{}|{}|{:?}",
            if self.draft { self.script.as_str() } else { "" },
            self.from_empty,
            self.live,
            (f.v6, f.from, &f.iif, f.proto, &f.src, &f.dst, &f.sport, &f.dport, f.flags, f.state, &f.ttl, &f.payload),
        );
        let again = ui.button("もう一度実行").on_hover_text("入力を変えると自動で実行されます").clicked();
        let t = ui.input(|i| i.time);
        let fresh = again || key != self.sim_key;
        if fresh || (t - self.sim_at).abs() > 1.0 {
            self.sim = Some(self.subject(ip).and_then(|h| self.simulate(net, id, &h, &self.form)));
            self.sim_at = t;
            self.sim_key = key;
            self.reach = None;
            if fresh {
                self.shown = Shown::Request;
            }
            if let (Some(Ok(Sim::Path(p))), Shown::Request | Shown::Reply) = (&self.sim, self.shown) {
                let hops = if self.shown == Shown::Reply { &p.reply } else { &p.request };
                if fresh || self.hop >= hops.len() {
                    self.hop = hops.iter().position(|h| h.device == id).unwrap_or(hops.len().saturating_sub(1));
                }
            }
        }
        match &self.sim {
            Some(Ok(r)) => {
                let c = match r.packet().map(|p| p.verdict) {
                    _ if r.works() => GREEN,
                    Some(Verdict::Drop) => RED,
                    _ => ORANGE,
                };
                ui.label(RichText::new(r.summary()).strong().color(c));
            }
            Some(Err(e)) => {
                ui.colored_label(ORANGE, e);
            }
            None => {}
        }
        self.hops(ui);
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.shown, Shown::Request, "行きのパケット");
            let reply = self.sim.as_ref().is_some_and(|s| s.as_ref().is_ok_and(|s| match s {
                Sim::One(s) => s.reply.is_some(),
                Sim::Path(p) => !p.reply.is_empty(),
            }));
            let old = self.shown;
            ui.add_enabled_ui(reply, |ui| ui.selectable_value(&mut self.shown, Shown::Reply, "応答"));
            ui.add_enabled_ui(!ip.rt.nf.recent_packets.is_empty(), |ui| ui.selectable_value(&mut self.shown, Shown::Real, "実際の通信"));
            ui.selectable_value(&mut self.shown, Shown::Traffic, "通信量");
            if let (true, Some(Ok(Sim::Path(p)))) = (self.shown != old, &self.sim) {
                let hops = if self.shown == Shown::Reply { &p.reply } else { &p.request };
                self.hop = hops.iter().position(|h| h.device == id).unwrap_or(0);
            }
        });
        let mut trace = None;
        if self.shown == Shown::Real {
            if self.real.is_none() {
                self.real = ip.rt.nf.recent_packets.back().cloned();
            }
            let label = self.real.as_ref().map_or("選択してください".into(), |t| format!("t={} {}", fmt_time(t.time), t.before));
            ui.horizontal_wrapped(|ui| {
                egui::ComboBox::from_id_salt("real").width(ui.available_width().min(420.0) - 20.0).truncate().selected_text(label).show_ui(ui, |ui| {
                    for t in ip.rt.nf.recent_packets.iter().rev() {
                        let (v, c) = verdict_text(t.verdict);
                        let on = self.real.as_ref().is_some_and(|r| r.id == t.id);
                        let text = RichText::new(format!("{v}  t={}  {}", fmt_time(t.time), t.before)).color(c);
                        if ui.selectable_label(on, text).clicked() {
                            self.real = Some(t.clone());
                        }
                    }
                });
                if let Some(c) = self.real.as_ref().and_then(|r| r.cause) {
                    if ui.button("このパケットのフレームを表示").clicked() {
                        trace = Some(c);
                    }
                }
            });
        }
        let shown = self.traversal().cloned();
        let at = self.shown_device().unwrap_or(id);
        let node = net.devices.get(&at).and_then(|d| d.ip.as_ref()).unwrap_or(ip);
        let host = if at == id { self.subject(ip).unwrap_or_else(|_| ip.firewall()) } else { node.firewall() };
        let v6 = shown.as_ref().map_or(self.v6, |t| v6_text(&t.before));
        if let Some((hook, table)) = diagram(ui, &host, v6, node, shown.as_ref(), self.shown == Shown::Traffic) {
            if at != id {
                self.turn_to(net, at);
            }
            self.v6 = v6;
            self.table = table.into();
            self.composer.chain = hook.name().into();
            self.tab = Tab::Rules;
        }
        if let Some(t) = &shown {
            let (v, c) = verdict_text(t.verdict);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(v).strong().color(c));
                ui.monospace(&t.before);
                if t.after != t.before {
                    ui.monospace(format!("⇒ {}", t.after));
                }
            });
            if self.shown != Shown::Real {
                ui.checkbox(&mut self.only_matched, "一致したルールだけ表示 (外すと、一致しなかった理由も表示)");
            }
            steps(ui, t, self.only_matched);
        }
        ui.separator();
        self.reachability(ui, net, id);
        trace
    }

    /// Every pair of networks around the device, for one service.
    fn reachability(&mut self, ui: &mut egui::Ui, net: &Network, id: DeviceId) {
        egui::CollapsingHeader::new("到達表: どこからどこへ通るか").default_open(true).show(ui, |ui| {
            let Some(ip) = net.devices.get(&id).and_then(|d| d.ip.as_ref()) else { return };
            ui.horizontal_wrapped(|ui| {
                combo(ui, "r-proto", &mut self.reach_proto, &PROTOS, 90.0);
                if self.reach_proto < 2 {
                    ui.label("宛先ポート");
                    text_field(ui, &mut self.reach_port, "80", 50.0);
                }
            });
            ui.checkbox(&mut self.reach_all, "経路全体で判定")
                .on_hover_text("相手の機器から実際に送った場合の結果です (途中の機器・戻りの経路・待ち受けの有無も含みます)。外すと、この機器の設定だけを判定します");
            let key = format!("{}|{}|{}", self.reach_proto, self.reach_port, self.reach_all);
            if self.reach.as_ref().is_none_or(|r| r.0 != key) {
                let v6 = self.v6;
                #[allow(clippy::type_complexity)] // name, interface, address and device there
                let mut zones: Vec<(String, Option<String>, Option<(IpAddr, Option<DeviceId>)>)> = (0..ip.ifaces.len())
                    .filter_map(|i| Some((ip.ifaces[i].name.clone(), Some(ip.ifaces[i].name.clone()), Some(neighbour(net, id, ip, i, v6)?))))
                    .collect();
                zones.push(("この機器".into(), None, None));
                let rules = self.subject(ip);
                let names = zones.iter().map(|z| z.2.map_or(z.0.clone(), |a| match a.1.and_then(|d| net.devices.get(&d)) {
                    Some(d) => format!("{}\n{}\n{}", z.0, d.name, a.0),
                    None => format!("{}\n{}", z.0, a.0),
                })).collect();
                let rows = zones
                    .iter()
                    .map(|from| {
                        zones
                            .iter()
                            .map(|to| {
                                // "to this device": the address on the side of the sender
                                let own = from.1.as_deref().and_then(|n| ip.iface_by_name(n)).and_then(|i| own_address(&ip.ifaces[i], v6));
                                let sender = if from.1.is_none() { Some(id) } else { from.2.and_then(|a| a.1) };
                                let form = Form {
                                    v6,
                                    from: sender.filter(|_| self.reach_all),
                                    iif: from.1.clone(),
                                    proto: self.reach_proto,
                                    src: from.2.map(|a| a.0.to_string()).unwrap_or_default(),
                                    dst: to.2.map(|a| a.0).or(own).map(|a| a.to_string()).unwrap_or_default(),
                                    dport: self.reach_port.clone(),
                                    ..Default::default()
                                };
                                let result = rules.as_ref().ok().filter(|_| from.0 != to.0).map(|h| self.simulate(net, id, h, &form));
                                Reach { form, result }
                            })
                            .collect()
                    })
                    .collect();
                self.reach = Some((key, names, rows));
            }
            let Some((_, names, rows)) = &self.reach else { return };
            let mut pick = None;
            egui::ScrollArea::horizontal().id_salt("reach").show(ui, |ui| {
                egui::Grid::new("reach-grid").striped(true).spacing([10.0, 6.0]).show(ui, |ui| {
                    ui.weak("送信元 \\ 宛先");
                    for n in names {
                        ui.label(RichText::new(n).small());
                    }
                    ui.end_row();
                    for (n, row) in names.iter().zip(rows) {
                        ui.label(RichText::new(n).small());
                        for c in row {
                            let Some(r) = &c.result else {
                                ui.weak("―");
                                continue;
                            };
                            let Some((r, p)) = r.as_ref().ok().and_then(|r| Some((r, r.packet()?))) else {
                                ui.weak("―").on_hover_text(r.as_ref().err().map_or("", String::as_str));
                                continue;
                            };
                            let (t, col) = match p.verdict {
                                // another host answers than the one addressed
                                Verdict::Accept if r.works() && !p.after.contains(&format!("→ {}", c.form.dst)) && !p.after.contains(&format!("→ [{}]", c.form.dst)) => ("○ 宛先変換", BLUE),
                                Verdict::Accept if r.works() => ("○ 通過", GREEN),
                                Verdict::Accept if matches!(r, Sim::Path(p) if p.reply.is_empty()) => ("× 不達", ORANGE),
                                Verdict::Accept => ("△ 応答×", ORANGE),
                                Verdict::Drop => ("× 破棄", RED),
                                Verdict::Reject(_) => ("× 拒否", ORANGE),
                            };
                            let b = egui::Button::new(RichText::new(t).color(Color32::WHITE)).fill(col);
                            if ui.add(b).on_hover_text(r.summary()).clicked() {
                                pick = Some(c.form.clone());
                            }
                        }
                        ui.end_row();
                    }
                });
            });
            ui.weak("マスを押すと、そのパケットをフロー図に表示します。");
            if let Some(f) = pick {
                self.form = f;
                self.shown = Shown::Request;
                ui.scroll_to_rect(Rect::from_min_size(ui.clip_rect().left_top() - vec2(0.0, 10_000.0), vec2(1.0, 1.0)), None);
            }
        });
    }

    // ------------------------------------------------------------------
    // connections and the kernel log
    // ------------------------------------------------------------------

    fn state(&mut self, ui: &mut egui::Ui, net: &mut Network, id: DeviceId) {
        let now = net.rt.now;
        let Some(ip) = net.ip_mut(id) else { return };
        let nf = &mut ip.rt.nf;
        let mut flush = false;
        ui.horizontal(|ui| {
            ui.strong("追跡中の接続 (conntrack -L)");
            flush = ui.small_button("消去").clicked();
        });
        if flush {
            nf.ct.clear();
        }
        let mut any = false;
        for e in nf.ct.confirmed().filter(|e| e.expires > now) {
            any = true;
            egui::Frame::group(ui.style()).inner_margin(5.0).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    let tcp = e.orig.proto == netsim_core::packet::PROTO_TCP;
                    ui.strong(netsim_core::packet::proto_name(e.orig.proto));
                    if tcp {
                        ui.colored_label(BLUE, e.tcp.name());
                    }
                    for (on, label, c) in [(e.snat, "SNAT", ORANGE), (e.dnat, "DNAT", ORANGE), (e.assured, "ASSURED", GREEN), (!e.seen_reply, "応答待ち", RED), (e.master.is_some(), "RELATED", BLUE)] {
                        if on {
                            ui.colored_label(c, label);
                        }
                    }
                    ui.weak(format!("残り {} 秒", e.expires.saturating_sub(now) / netsim_core::SEC));
                    if e.mark != 0 {
                        ui.weak(format!("mark {:#x}", e.mark));
                    }
                    if let Some(h) = &e.helper {
                        ui.weak(format!("ヘルパー {h}"));
                    }
                    if e.zone != (0, 0) {
                        ui.weak(format!("ゾーン {}/{}", e.zone.0, e.zone.1));
                    }
                    if let Some(t) = &e.timeout {
                        ui.weak(format!("タイムアウト {t}"));
                    }
                });
                for (name, t, n) in [("行き", e.orig, e.counters[0]), ("戻り", e.reply, e.counters[1])] {
                    ui.horizontal_wrapped(|ui| {
                        ui.weak(name);
                        ui.monospace(format!("{} → {}", SocketAddr::from(t.src), SocketAddr::from(t.dst)));
                        ui.weak(format!("{} パケット / {} バイト", n.0, n.1));
                    });
                }
            });
        }
        if !any {
            ui.weak("なし (nat テーブルか conntrack を使うルールがあると追跡を始めます)");
        }
        let waiting: Vec<String> = nf.ct.expects.iter().filter(|e| e.expires > now).map(|e| e.line(now)).collect();
        if !waiting.is_empty() {
            ui.add_space(4.0);
            ui.strong("ヘルパーが予約した接続 (conntrack -L expect)");
            for l in waiting {
                ui.label(RichText::new(l).monospace().small());
            }
        }
        ui.separator();
        let mut clear = false;
        ui.horizontal(|ui| {
            ui.strong("カーネルログ (dmesg)");
            clear = ui.small_button("消去").clicked();
        });
        if clear {
            nf.klog.clear();
        }
        if nf.klog.is_empty() {
            ui.weak("なし (LOG / TRACE ターゲットの出力がここに出ます)");
        }
        for (t, line) in nf.klog.iter().rev() {
            ui.label(RichText::new(format!("[{}] {line}", fmt_time(*t))).monospace().small());
        }
        if !nf.recent.is_empty() {
            ui.separator();
            ui.strong("recent モジュールのリスト");
            for (name, l) in &nf.recent {
                for (a, e) in l {
                    ui.monospace(format!("{name}: {a} … {} 回, 最後 t={}", e.stamps.len(), e.stamps.back().map_or("-".into(), |t| fmt_time(*t))));
                }
            }
        }
    }
}

/// The packet's description is about IPv6.
fn v6_text(before: &str) -> bool {
    before.matches(':').count() > 2
}

/// The steps of one packet as a list, grouped by hook.
fn steps(ui: &mut egui::Ui, t: &Traversal, only_matched: bool) {
    let mut hook = None;
    for s in t.steps.iter().filter(|s| s.matched || !only_matched) {
        if only_matched && quiet(s) {
            continue;
        }
        if s.hook != hook {
            hook = s.hook;
            if let Some(h) = hook {
                ui.add_space(3.0);
                ui.label(RichText::new(h.name()).strong());
            }
        }
        let (mark, c) = match (s.kind, s.matched) {
            (_, false) => ("・", ui.visuals().weak_text_color()),
            (StepKind::Nat, _) => ("⇄", ORANGE),
            (StepKind::Conntrack, _) => ("◆", BLUE),
            (StepKind::Note, _) => ("→", ui.visuals().text_color()),
            (StepKind::Policy, _) if s.text.ends_with("DROP") => ("×", RED),
            (_, true) if s.detail.contains("破棄") => ("×", RED),
            _ => ("○", GREEN),
        };
        let place = match (s.table, s.rule) {
            ("", _) => String::new(),
            (t, Some(n)) if s.hook.is_none_or(|h| h.name() != s.chain) => format!("{t} / {} #{n}: ", s.chain),
            (t, Some(n)) => format!("{t} #{n}: "),
            (t, None) => format!("{t}: "),
        };
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.add_space(if s.hook.is_some() { 10.0 } else { 0.0 });
            ui.colored_label(c, mark);
            let body = RichText::new(format!("{place}{}", s.text));
            ui.label(if s.rule.is_some() { body.monospace() } else { body }.color(if s.matched { ui.visuals().text_color() } else { c }));
            if !s.detail.is_empty() {
                ui.label(RichText::new(format!("… {}", s.detail)).color(if s.matched { ui.visuals().text_color() } else { c }).weak());
            }
        });
    }
}

/// An empty chain's ACCEPT policy says nothing.
fn quiet(s: &Step) -> bool {
    s.kind == StepKind::Policy && s.detail == "ルールなし" && s.text.ends_with("ACCEPT")
}

/// Boxes of the diagram besides the hooks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Node {
    In,
    Route,
    At(Hook),
    App,
    Out,
}

/// Draw the hooks. Returns the table that was clicked.
fn diagram(ui: &mut egui::Ui, host: &Host, v6: bool, ip: &IpNode, t: Option<&Traversal>, traffic: bool) -> Option<(Hook, &'static str)> {
    use Node::*;
    let rules = host.rules(v6);
    let width = ui.available_width();
    let wide = width >= 620.0;
    let fs = ui.text_style_height(&egui::TextStyle::Small).clamp(10.0, 15.0);
    let row = fs + 7.0;
    let hook_h = |h: Hook| row * (1.0 + h.tables().len() as f32) + 8.0;
    let small = row * 2.0 + 2.0;
    let mut place: Vec<(Node, Rect)> = Vec::new();
    let height;
    if wide {
        let (gap, n) = (18.0, 6.0);
        let w = ((width - gap * (n - 1.0) - 4.0) / n).min(150.0);
        let x = |c: f32| c * (w + gap) + 2.0;
        let top = hook_h(Hook::Forward).max(hook_h(Hook::Prerouting));
        let mid = top / 2.0;
        let mut put = |n: Node, c: f32, y: f32, h: f32| place.push((n, Rect::from_min_size(pos2(x(c), y), vec2(w, h))));
        put(In, 0.0, mid - small / 2.0, small);
        put(At(Hook::Prerouting), 1.0, mid - hook_h(Hook::Prerouting) / 2.0, hook_h(Hook::Prerouting));
        put(Route, 2.0, mid - small / 2.0, small);
        put(At(Hook::Forward), 3.0, mid - hook_h(Hook::Forward) / 2.0, hook_h(Hook::Forward));
        put(At(Hook::Postrouting), 4.0, mid - hook_h(Hook::Postrouting) / 2.0, hook_h(Hook::Postrouting));
        put(Out, 5.0, mid - small / 2.0, small);
        let low = top + 26.0;
        let lh = hook_h(Hook::Output);
        put(At(Hook::Input), 2.0, low, hook_h(Hook::Input));
        put(App, 3.0, low + lh / 2.0 - small / 2.0, small);
        put(At(Hook::Output), 4.0, low, lh);
        height = low + lh + 4.0;
    } else {
        // portrait: forwarded packets go down the left side, our own on the right
        let gap = 22.0;
        let w = ((width - 30.0) / 2.0).min(190.0);
        let (l, r) = (2.0, width.min(2.0 * w + 30.0) - w - 2.0);
        let mut y = 2.0;
        let mut at = BTreeMap::new();
        for (k, n, h) in [
            (0, In, small),
            (1, At(Hook::Prerouting), hook_h(Hook::Prerouting)),
            (2, Route, small),
            (3, At(Hook::Forward), hook_h(Hook::Forward)),
            (4, At(Hook::Postrouting), hook_h(Hook::Postrouting)),
            (5, Out, small),
        ] {
            place.push((n, Rect::from_min_size(pos2(l, y), vec2(w, h))));
            at.insert(k, y);
            y += h + gap;
        }
        height = y - gap + 4.0;
        let (ih, oh) = (hook_h(Hook::Input), hook_h(Hook::Output));
        let iy = (at[&2] + small / 2.0 - ih / 2.0).max(2.0);
        let oy = (at[&4] + hook_h(Hook::Postrouting) / 2.0 - oh / 2.0).max(iy + ih + small + 2.0 * gap);
        place.push((At(Hook::Input), Rect::from_min_size(pos2(r, iy), vec2(w, ih))));
        place.push((App, Rect::from_min_size(pos2(r, (iy + ih + oy) / 2.0 - small / 2.0), vec2(w, small))));
        place.push((At(Hook::Output), Rect::from_min_size(pos2(r, oy), vec2(w, oh))));
    }
    let (area, _) = ui.allocate_exact_size(vec2(width, height.max(place.iter().map(|p| p.1.bottom()).fold(0.0, f32::max) + 4.0)), egui::Sense::hover());
    let painter = ui.painter_at(area);
    for p in &mut place {
        p.1 = p.1.translate(area.min.to_vec2());
    }
    let rect = |n: Node| place.iter().find(|p| p.0 == n).unwrap().1;

    // the way of the packet, as a list of boxes
    let path = t.map(way).unwrap_or_default();
    let end = t.map_or(GREEN, |t| verdict_text(t.verdict).1);
    let weak = ui.visuals().weak_text_color();
    let line = ui.visuals().widgets.noninteractive.bg_stroke.color;
    let edges = [
        (In, At(Hook::Prerouting)),
        (At(Hook::Prerouting), Route),
        (Route, At(Hook::Forward)),
        (At(Hook::Forward), At(Hook::Postrouting)),
        (At(Hook::Postrouting), Out),
        (Route, At(Hook::Input)),
        (At(Hook::Input), App),
        (App, At(Hook::Output)),
        (At(Hook::Output), At(Hook::Postrouting)),
    ];
    for (a, b) in edges {
        let on = path.windows(2).any(|w| w == [a, b]);
        let (ra, rb) = (rect(a), rect(b));
        let (p, q) = if ra.right() < rb.left() {
            let y = if (ra.center().y - rb.center().y).abs() < 1.0 { ra.center().y } else { ra.center().y.clamp(rb.top() + 8.0, rb.bottom() - 8.0) };
            (pos2(ra.right(), ra.center().y), pos2(rb.left(), y))
        } else if ra.left() > rb.right() {
            (pos2(ra.left(), ra.center().y), pos2(rb.right(), ra.center().y.clamp(rb.top() + 8.0, rb.bottom() - 8.0)))
        } else if ra.bottom() < rb.top() {
            (ra.center_bottom(), rb.center_top())
        } else {
            (ra.center_top(), rb.center_bottom())
        };
        let s = if on { Stroke::new(3.0, GREEN) } else { Stroke::new(1.3, weak.gamma_multiply(0.7)) };
        painter.line_segment([p, q], s);
        let d = (q - p).normalized();
        let n = vec2(-d.y, d.x);
        let k = if on { 7.0 } else { 5.0 };
        painter.add(egui::Shape::convex_polygon(vec![q, q - d * k + n * k * 0.6, q - d * k - n * k * 0.6], s.color, Stroke::NONE));
    }

    let mut clicked = None;
    let font = FontId::proportional(fs);
    for (n, r) in &place {
        let on = path.contains(n);
        let last = path.last() == Some(n);
        let col = if !on { line } else if last { end } else { GREEN };
        painter.rect_filled(*r, 6.0, ui.visuals().extreme_bg_color);
        if on {
            painter.rect_filled(*r, 6.0, col.gamma_multiply(0.13));
        }
        painter.rect_stroke(*r, 6.0, Stroke::new(if on { 2.0 } else { 1.0 }, col), StrokeKind::Inside);
        let At(h) = n else {
            let (title, sub) = match n {
                In => ("受信", t.and_then(|t| if t.steps.iter().any(|s| s.hook == Some(Hook::Output)) { None } else { t.iif.clone() }).unwrap_or_default()),
                Out => ("送信", if path.contains(&Out) { t.and_then(|t| t.oif.clone()).unwrap_or_default() } else { String::new() }),
                Route => ("ルーティング", if host.forwarding { "転送: 有効".into() } else { "転送: 無効".into() }),
                _ => ("この機器", "サービス".into()),
            };
            painter.text(r.center() - vec2(0.0, row * 0.45), Align2::CENTER_CENTER, title, font.clone(), ui.visuals().strong_text_color());
            painter.text(r.center() + vec2(0.0, row * 0.5), Align2::CENTER_CENTER, sub, font.clone(), weak);
            continue;
        };
        painter.text(pos2(r.center().x, r.top() + 4.0 + row / 2.0), Align2::CENTER_CENTER, h.name(), FontId::proportional(fs * 1.05), ui.visuals().strong_text_color());
        for (k, table) in h.tables().iter().enumerate() {
            let cell = Rect::from_min_size(pos2(r.left() + 5.0, r.top() + 4.0 + row * (k as f32 + 1.0)), vec2(r.width() - 10.0, row - 2.0));
            let resp = ui.interact(cell, ui.scope_id().with(("nf-cell", h.name(), *table)), egui::Sense::click());
            let chain = rules.table(table).and_then(|x| x.chain(h.name()));
            let count = chain.map_or(0, |c| c.rules.len());
            let here: Vec<&Step> = t.iter().flat_map(|t| &t.steps).filter(|s| s.hook == Some(*h) && s.table == *table && s.matched).collect();
            let stopped = last && t.is_some_and(|t| t.verdict != Verdict::Accept)
                && t.is_some_and(|t| t.steps.iter().rev().find(|s| s.matched).is_some_and(|s| s.table == *table));
            let hit = here.iter().any(|s| s.rule.is_some() || s.kind == StepKind::Nat);
            let fill = if stopped {
                end
            } else if hit {
                if here.iter().any(|s| s.kind == StepKind::Nat) { ORANGE } else { GREEN }
            } else if count > 0 {
                BLUE.gamma_multiply(0.22)
            } else {
                Color32::TRANSPARENT
            };
            painter.rect_filled(cell, 3.0, fill);
            if resp.hovered() {
                painter.rect_stroke(cell, 3.0, Stroke::new(1.0, BLUE), StrokeKind::Inside);
            }
            let fg = if stopped || hit { Color32::WHITE } else if count > 0 { ui.visuals().text_color() } else { weak };
            painter.text(cell.left_center() + vec2(4.0, 0.0), Align2::LEFT_CENTER, table, font.clone(), fg);
            let right = if traffic {
                let n = ip.rt.nf.seen.get(&(*h, *table)).copied().unwrap_or(0);
                if n > 0 { format!("{n} 個") } else { String::new() }
            } else if let Some(s) = here.iter().rev().find(|s| s.rule.is_some()) {
                format!("{}#{}", if s.chain == h.name() { "" } else { "…" }, s.rule.unwrap())
            } else if stopped || (chain.is_some_and(|c| c.policy == Some(false)) && !hit) {
                "既定 DROP".to_string()
            } else if count > 0 {
                format!("{count} 件")
            } else {
                String::new()
            };
            painter.text(cell.right_center() - vec2(4.0, 0.0), Align2::RIGHT_CENTER, right, font.clone(), fg);
            if resp.clicked() {
                clicked = Some((*h, *table));
            }
        }
    }
    clicked
}

/// The boxes a packet visited.
fn way(t: &Traversal) -> Vec<Node> {
    let hooks = t.hooks();
    let mut v = Vec::new();
    match hooks.first() {
        Some(Hook::Output) => v.push(Node::App),
        Some(_) => v.push(Node::In),
        None => return v,
    }
    for h in &hooks {
        if matches!(h, Hook::Input | Hook::Forward) {
            v.push(Node::Route);
        }
        if *h == Hook::Prerouting && v.contains(&Node::At(Hook::Postrouting)) {
            // through lo and in again
            v.push(Node::Out);
            v.push(Node::In);
        }
        v.push(Node::At(*h));
    }
    let noted = t.steps.last().is_some_and(|s| s.kind == StepKind::Note && s.text.contains("破棄"));
    match hooks.last() {
        Some(Hook::Prerouting) if noted => v.push(Node::Route),
        Some(Hook::Input) if t.verdict == Verdict::Accept => v.push(Node::App),
        Some(Hook::Postrouting) if t.verdict == Verdict::Accept => v.push(Node::Out),
        _ => {}
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsim_core::netfilter::Netfilter;

    fn frame(ctx: &egui::Context, w: &mut IptablesWindow, shared: &SharedRef, size: egui::Vec2) {
        for _ in 0..3 {
            let input = egui::RawInput { screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), size)), ..Default::default() };
            let mut out = ctx.run_ui(input, |ui| {
                w.show(ui, shared);
            });
            out.textures_delta.clear();
        }
    }

    #[test]
    fn every_tab_draws_and_the_simulation_follows_the_form() {
        let shared = crate::new_shared("iptables");
        let ctx = egui::Context::default();
        let mut w = IptablesWindow::default();
        let fw = lock(&shared).net.device_by_name("FW").unwrap();
        w.open(&lock(&shared).net, fw);
        for size in [vec2(1200.0, 800.0), vec2(412.0, 915.0)] {
            for tab in [Tab::Flow, Tab::Rules, Tab::Sets, Tab::Script, Tab::State] {
                w.tab = tab;
                frame(&ctx, &mut w, &shared, size);
            }
        }
        w.tab = Tab::Flow;
        frame(&ctx, &mut w, &shared, vec2(1200.0, 800.0));
        let sim = w.sim.as_ref().unwrap().as_ref().unwrap();
        assert!(sim.works(), "{}", sim.summary()); // WAN → published web server
        let Sim::Path(p) = sim else { panic!() };
        assert_eq!((p.request.len(), p.reply.len(), w.hop), (3, 3, 1));
        assert_eq!(w.shown_device(), Some(fw));
        assert_eq!(
            way(w.traversal().unwrap()),
            [Node::In, Node::At(Hook::Prerouting), Node::Route, Node::At(Hook::Forward), Node::At(Hook::Postrouting), Node::Out]
        );
        w.form.dport = "22".into();
        frame(&ctx, &mut w, &shared, vec2(1200.0, 800.0));
        let sim = w.sim.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(sim.packet().unwrap().verdict, Verdict::Drop);
        let (_, names, rows) = w.reach.as_ref().unwrap();
        assert_eq!((names.len(), rows.len()), (4, 4));
        // DMZ → LAN is refused, LAN → DMZ passes
        assert!(matches!(rows[2][1].result.as_ref().unwrap().as_ref().unwrap().packet().unwrap().verdict, Verdict::Reject(_)));
        assert!(rows[1][2].result.as_ref().unwrap().as_ref().unwrap().works());
        // a draft is tried without touching the device
        w.form.dport = "23".into();
        frame(&ctx, &mut w, &shared, vec2(1200.0, 800.0));
        assert!(!w.sim.as_ref().unwrap().as_ref().unwrap().works());
        w.script = "iptables -P INPUT ACCEPT\n".into();
        w.draft = true;
        frame(&ctx, &mut w, &shared, vec2(1200.0, 800.0));
        assert!(w.sim.as_ref().unwrap().as_ref().unwrap().works());
        assert!(lock(&shared).net.ip_mut(fw).unwrap().netfilter.rule_count() > 10);
    }

    #[test]
    fn the_form_writes_valid_commands() {
        let c = Composer { chain: "FORWARD".into(), proto: 1, src: "! 10.0.0.0/8".into(), dport: "80,443".into(), state: 1, target: 3, arg: "a b".into(), ..Default::default() };
        let cmd = c.command("filter", false);
        let mut nf = Netfilter::default();
        parse::iptables(&mut nf, parse::split(&cmd).unwrap()).unwrap_or_else(|e| panic!("{cmd}: {e}"));
        assert_eq!(nf.rule_count(), 1);
        let c = Composer { chain: "FORWARD".into(), proto: 1, target: 10, ..Default::default() };
        let cmd = c.command("mangle", false);
        parse::iptables(&mut nf, parse::split(&cmd).unwrap()).unwrap_or_else(|e| panic!("{cmd}: {e}"));
    }

    #[test]
    fn sets_routes_and_ipv6() {
        let shared = crate::new_shared("iptables");
        let ctx = egui::Context::default();
        let mut w = IptablesWindow::default();
        let mut guard = lock(&shared);
        let fw = guard.net.device_by_name("FW").unwrap();
        w.open(&guard.net, fw);
        let ip = guard.net.ip_mut(fw).unwrap();
        for kind in KINDS {
            let range = match kind {
                "bitmap:port" => " range 1-9",
                k if k.starts_with("bitmap") => " range 10.0.0.0/24",
                _ => "",
            };
            w.run(ip, 0, &format!("ipset create {} {kind}{range}", kind.replace([':', ','], "_")));
            assert!(w.message.as_ref().unwrap().0, "{kind}: {:?}", w.message);
        }
        for c in ["ipset add hash_ip 10.0.0.1", "ip rule add fwmark 1 lookup 100", "ip route add local default dev lo table 100", "ip6tables -A INPUT -p icmpv6 -j ACCEPT", "-P INPUT ACCEPT"] {
            w.run(ip, 0, c);
            assert!(w.message.as_ref().unwrap().0, "{c}: {:?}", w.message);
        }
        // every line on display can be removed with "del"
        for l in ip.linux.policy.lines() {
            w.run(ip, 0, &format!("ip {}", l.replacen(" add ", " del ", 1)));
            assert!(w.message.as_ref().unwrap().0, "{l}: {:?}", w.message);
        }
        assert!(ip.linux.policy.is_empty());
        ip.ifaces[0].addr6 = Some("2001:db8:1::1/64".parse().unwrap());
        drop(guard);
        w.v6 = true;
        w.first_packet(&lock(&shared).net);
        assert_eq!((w.form.src.as_str(), w.form.dst.as_str()), ("2001:db8:1::2", "2001:db8:1::1"));
        w.form.proto = 2;
        for tab in [Tab::Flow, Tab::Rules, Tab::Sets, Tab::Script, Tab::State] {
            w.tab = tab;
            frame(&ctx, &mut w, &shared, vec2(412.0, 915.0));
        }
        let sim = w.sim.as_ref().unwrap().as_ref().unwrap();
        assert!(sim.works(), "{}", sim.summary());
    }
}
