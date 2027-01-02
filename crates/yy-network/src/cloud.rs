//! Settings of the provider of identities, of sites that use it, and of the
//! gateway for the web.

use crate::equipment::{choose, delete_button, entry, hint, many, names, pick, row, tabs, Around};
use crate::office::{Part, WARN};
use crate::util::{Edits, Request};
use eframe::egui::{self, Color32, RichText};
use netsim_core::cloud::idp::{Access, CloudApp, CloudUser, Demand, Place};
use netsim_core::cloud::login::{Sso, SsoKind};
use netsim_core::device::{DeviceId, DeviceType};
use netsim_core::fmt_time;
use netsim_core::ipnode::IpNode;
use netsim_core::network::Network;
use netsim_core::swg::{self, Action, Category, Rule};

pub(crate) const SYNC: &str = "クラウドへの利用者の同期";
const GREEN: Color32 = Color32::from_rgb(30, 130, 60);
const RED: Color32 = Color32::from_rgb(190, 50, 50);

/// A provider in this network.
pub(crate) struct Provider {
    name: String,
    host: String,
    domain: String,
    sync_key: String,
    apps: Vec<CloudApp>,
}

/// Something that sends people to a provider.
pub(crate) struct Site {
    name: String,
    /// What an address of it starts with.
    base: String,
    sso: Sso,
}

pub(crate) fn around(net: &Network) -> (Vec<Provider>, Vec<Site>) {
    let (mut providers, mut sites) = (vec![], vec![]);
    for d in net.devices.values() {
        let Some(ip) = &d.ip else { continue };
        let t = &ip.tenant;
        if t.enabled {
            providers.push(Provider { name: d.name.clone(), host: t.host.clone(), domain: t.domain.clone(), sync_key: t.sync_key.clone(), apps: t.apps.clone() });
        }
        if ip.cloud.sso.enabled {
            sites.push(Site { name: d.name.clone(), base: base(ip), sso: ip.cloud.sso.clone() });
        }
        if ip.swg.enabled && ip.swg.login.enabled {
            sites.push(Site { name: d.name.clone(), base: format!("http://{}", ip.swg.host), sso: ip.swg.login.clone() });
        }
    }
    sites.sort_by(|a, b| a.name.cmp(&b.name));
    (providers, sites)
}

fn base(ip: &IpNode) -> String {
    let host = ip.services.https_names.first().cloned().or(ip.primary_ip().map(|a| a.to_string())).unwrap_or_default();
    format!("{}://{host}", if ip.services.https { "https" } else { "http" })
}

pub(crate) fn parts(t: DeviceType, ip: &IpNode) -> Vec<(&'static str, Part, bool, bool)> {
    use DeviceType::*;
    let pc = matches!(t, Pc | Laptop | Smartphone);
    vec![
        ("クラウド ID (サインインの提供元)", tenant, t == IdentityProvider, ip.tenant.enabled),
        ("セキュア Web ゲートウェイ (SWG)", gateway, t == Swg, ip.swg.enabled),
        ("クラウド ID でログインするサイト", site, t == Server, ip.cloud.sso.enabled),
        (SYNC, sync, t == DirectoryServer, ip.cloud.sync.enabled),
        ("ブラウザ・クラウドへの登録", client, pc, pc),
    ]
}

/// The people and groups of a provider.
fn people(users: &[CloudUser]) -> Vec<String> {
    let mut v: Vec<String> = users.iter().flat_map(|u| u.groups.clone()).collect();
    v.sort();
    v.dedup();
    v.extend(users.iter().map(|u| u.name.clone()));
    v
}

fn tenant(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, a: &Around) {
    if ui.checkbox(&mut ip.tenant.enabled, "この機器をクラウド ID のサーバにする").changed() && ip.tenant.enabled {
        ip.services.https = true;
    }
    if !ip.tenant.enabled {
        return hint(ui, "Microsoft Entra ID (旧 Azure AD) のように、利用者を1か所で確かめて、いろいろなサイトにログインさせます。");
    }
    if !ip.services.https {
        ui.colored_label(WARN, "⚠ この機器の HTTPS サーバが止まっています。");
        if ui.button("直す").clicked() {
            ip.services.https = true;
        }
    }
    let denied = ip.rt.cloud.idp.log.iter().filter(|l| !l.ok).count();
    let t = &mut ip.tenant;
    let pages = [format!("利用者 {}", t.users.len()), format!("アプリ {}", t.apps.len()), format!("条件付きアクセス {}", t.policies.len()), format!("機器 {}", t.devices.len()),
        if denied > 0 { format!("ログ (拒否 {denied})") } else { "ログ".into() }, "全体".into()];
    let known = people(&t.users);
    match tabs(ui, &format!("idp{id}"), &pages) {
        0 => {
            let shown: Vec<_> = t.users.iter().map(|u| (if u.synced { format!("{} ⟳", u.name) } else { u.name.clone() }, u.disabled.then_some(Color32::GRAY))).collect();
            let (at, more) = pick(ui, &format!("idu{id}"), &shown, "利用者を追加");
            if more {
                e.clear();
                let n = format!("user{}", t.users.len() + 1);
                t.users.push(CloudUser { password: format!("pw-{n}"), full_name: n.clone(), name: n, ..Default::default() });
            }
            let Some(i) = at else { return };
            let domain = t.domain.clone();
            let u = &mut t.users[i];
            let mut del = false;
            ui.group(|ui| {
                if u.synced {
                    hint(ui, "⟳ 社内のディレクトリから同期した利用者です。名前・グループ・パスワードは、ドメインコントローラの側で変えます。");
                }
                ui.add_enabled_ui(!u.synced, |ui| {
                    row(ui, "名前", |ui| {
                        ui.add(egui::TextEdit::singleline(&mut u.name).desired_width(90.0));
                        ui.label(format!("@{domain}"));
                    });
                    entry(ui, "表示名", &mut u.full_name, 130.0, "");
                    if u.synced {
                        row(ui, "パスワード", |ui| ui.label(if u.hash.is_empty() { "同期していない" } else { "ハッシュだけを保管" }));
                    } else {
                        entry(ui, "パスワード", &mut u.password, 130.0, "");
                    }
                    row(ui, "グループ", |ui| names(e, ui, &format!("idug{id}-{i}"), &mut u.groups, &known[..known.len() - shown.len()], "なし"));
                    ui.checkbox(&mut u.disabled, "無効にする");
                });
                row(ui, "認証アプリ", |ui| {
                    if u.secret.is_empty() {
                        ui.label("未登録 (多要素認証を求められたときに登録)");
                    } else if ui.button("登録を消す").on_hover_text("機種変更や紛失のときに使います").clicked() {
                        u.secret.clear();
                    }
                });
                del = delete_button(ui, "この利用者を削除");
            });
            if del {
                t.users.remove(i);
                e.clear();
            }
        }
        1 => apps(e, ui, t, id, a, &known),
        2 => {
            hint(ui, "当てはまるルールはすべて効きます。1つでも「拒否する」があれば入れません。");
            let shown: Vec<_> = t.policies.iter().map(|p| (p.name.clone(), (!p.enabled).then_some(Color32::GRAY))).collect();
            let (at, more) = pick(ui, &format!("idp-p{id}"), &shown, "ルールを追加");
            if more {
                e.clear();
                t.policies.push(Access { name: format!("ルール {}", t.policies.len() + 1), ..Default::default() });
            }
            if let Some(i) = at {
                let apps: Vec<String> = t.apps.iter().map(|a| a.name.clone()).collect();
                let p = &mut t.policies[i];
                let mut del = false;
                ui.group(|ui| {
                    ui.checkbox(&mut p.enabled, "有効");
                    entry(ui, "名前", &mut p.name, 180.0, "");
                    row(ui, "だれが", |ui| names(e, ui, &format!("idpu{id}-{i}"), &mut p.users, &known, "全員"));
                    row(ui, "除く人", |ui| names(e, ui, &format!("idpx{id}-{i}"), &mut p.except, &known, "なし"));
                    row(ui, "どのアプリに", |ui| names(e, ui, &format!("idpa{id}-{i}"), &mut p.apps, &apps, "すべて"));
                    row(ui, "どこから", |ui| choose(ui, ("idpp", id, i), &mut p.place, &Place::ALL, |p| p.name().into()));
                    row(ui, "どうする", |ui| choose(ui, ("idpd", id, i), &mut p.demand, &Demand::ALL, |p| p.name().into()));
                    del = delete_button(ui, "このルールを削除");
                });
                if del {
                    t.policies.remove(i);
                    e.clear();
                }
            }
            row(ui, "信頼できる場所", |ui| many(e, ui, &format!("idpt{id}"), &mut t.trusted, 200.0, "例 203.0.113.5/32"));
            hint(ui, "会社の出口 (NAT や SWG の外側) の IP アドレスを入れます。");
        }
        3 => {
            if t.devices.is_empty() {
                ui.label("まだありません。PC の「ブラウザ・クラウドへの登録」か、端末の entra join で登録します。");
            }
            let mut del = None;
            for (i, d) in t.devices.iter_mut().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(&d.name);
                    ui.label(&d.user);
                    ui.checkbox(&mut d.compliant, "準拠").on_hover_text("組織の決まり (ウイルス対策や更新など) を守っている機器");
                    if ui.small_button("✖").clicked() {
                        del = Some(i);
                    }
                });
            }
            if let Some(i) = del {
                t.devices.remove(i);
            }
        }
        4 => {
            let log = &ip.rt.cloud.idp.log;
            if log.is_empty() {
                ui.label("まだサインインはありません。");
            }
            egui::ScrollArea::vertical().id_salt(("idplog", id)).max_height(320.0).show(ui, |ui| {
                for l in log.iter().rev().take(200) {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(if l.ok { GREEN } else { RED }, if l.ok { "○" } else { "✖" });
                        ui.label(RichText::new(fmt_time(l.time)).small().weak());
                        ui.strong(&l.user);
                        ui.label(format!("→ {}  ({})", l.app, l.from));
                    });
                    ui.indent(("idpl", l.time), |ui| {
                        ui.label(&l.text);
                        for r in &l.rules {
                            hint(ui, &format!("適用: {r}"));
                        }
                    });
                }
            });
        }
        _ => {
            entry(ui, "サーバの名前", &mut t.host, 170.0, "login.cloud.test");
            entry(ui, "利用者のドメイン", &mut t.domain, 170.0, "corp.example");
            entry(ui, "同期の鍵", &mut t.sync_key, 170.0, "空なら同期を受け付けない");
            row(ui, "パスワードの間違い", |ui| ui.add(egui::DragValue::new(&mut t.lockout).range(0..=50).suffix(" 回で一時ロック")).on_hover_text("0 はロックしない"));
            row(ui, "テナント ID", |ui| ui.label(RichText::new(&t.id).monospace().small()));
            hint(ui, "サーバの名前は、利用者の PC とアプリのサーバの両方が DNS で引けるようにします。");
            hint(ui, "OpenID Connect の設定: https://サーバの名前/利用者のドメイン/v2.0/.well-known/openid-configuration");
        }
    }
}

fn apps(e: &mut Edits, ui: &mut egui::Ui, t: &mut netsim_core::cloud::idp::Tenant, id: DeviceId, a: &Around, known: &[String]) {
    // sites that send people here, but are not known here
    for s in a.sites.iter().filter(|s| s.sso.host == t.host) {
        let back = s.sso.back(&s.base);
        let mine = t.apps.iter().position(|x| if s.sso.kind == SsoKind::Saml { x.entity == s.sso.client_id } else { x.entity.is_empty() && x.client_id == s.sso.client_id });
        let what = match mine {
            None => "まだ登録されていません",
            Some(i) if !t.apps[i].redirects.contains(&back) => "戻り先が登録されていません",
            Some(i) if s.sso.kind == SsoKind::Oidc && t.apps[i].secret != s.sso.secret => "シークレットが一致しません",
            _ => continue,
        };
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(WARN, format!("⚠ 「{}」は{what}。", s.name));
            if ui.button("登録する").clicked() {
                e.clear();
                let i = mine.unwrap_or_else(|| {
                    t.apps.push(CloudApp { name: s.name.clone(), ..Default::default() });
                    t.apps.len() - 1
                });
                let x = &mut t.apps[i];
                if !x.redirects.contains(&back) {
                    x.redirects.push(back.clone());
                }
                match s.sso.kind {
                    SsoKind::Saml => x.entity.clone_from(&s.sso.client_id),
                    SsoKind::Oidc => (x.client_id, x.secret) = (s.sso.client_id.clone(), s.sso.secret.clone()),
                }
            }
        });
    }
    let shown: Vec<_> = t.apps.iter().map(|a| (a.name.clone(), None)).collect();
    let (at, more) = pick(ui, &format!("ida{id}"), &shown, "アプリを追加");
    if more {
        e.clear();
        let n = t.apps.len() + 1;
        t.apps.push(CloudApp { name: format!("アプリ {n}"), client_id: format!("app{n}"), secret: format!("app{n}-secret"), ..Default::default() });
    }
    let Some(i) = at else { return };
    let x = &mut t.apps[i];
    let mut del = false;
    ui.group(|ui| {
        entry(ui, "名前", &mut x.name, 160.0, "");
        let mut kind = if x.entity.is_empty() { SsoKind::Oidc } else { SsoKind::Saml };
        let before = kind;
        row(ui, "方式", |ui| choose(ui, ("idak", id, i), &mut kind, &[SsoKind::Oidc, SsoKind::Saml], kind_name));
        if kind != before {
            (x.entity, x.client_id) = if kind == SsoKind::Saml { ("https://app.example".into(), String::new()) } else { (String::new(), format!("app{}", i + 1)) };
        }
        if kind == SsoKind::Saml {
            entry(ui, "識別子 (エンティティ ID)", &mut x.entity, 200.0, "https://app.example");
            if x.entity.is_empty() {
                x.entity = " ".into();
            }
        } else {
            entry(ui, "クライアント ID", &mut x.client_id, 160.0, "");
            entry(ui, "シークレット", &mut x.secret, 160.0, "なし (公開クライアント)");
        }
        row(ui, "戻り先の URL", |ui| many(e, ui, &format!("idar{id}-{i}"), &mut x.redirects, 240.0, "https://app.example/signin-oidc"));
        row(ui, "使える人", |ui| names(e, ui, &format!("idaw{id}-{i}"), &mut x.allowed, known, "全員"));
        del = delete_button(ui, "このアプリを削除");
    });
    if del {
        t.apps.remove(i);
        e.clear();
    }
}

fn kind_name(k: &SsoKind) -> String {
    if *k == SsoKind::Oidc { "OpenID Connect".into() } else { "SAML 2.0".into() }
}

/// How a site (or the gateway) lets people log in.
fn sso(e: &mut Edits, ui: &mut egui::Ui, s: &mut Sso, key: &str, a: &Around, base: &str) {
    if !a.providers.is_empty() {
        ui.menu_button("このネットワークのクラウド ID から選ぶ ▾", |ui| {
            for p in &a.providers {
                if ui.button(format!("{}  ({})", p.name, p.host)).clicked() {
                    (s.host, s.tenant) = (p.host.clone(), p.domain.clone());
                    if s.client_id.is_empty() {
                        (s.client_id, s.secret) = match s.kind {
                            SsoKind::Oidc => (key.to_string(), format!("{key}-secret")),
                            SsoKind::Saml => (base.to_string(), String::new()),
                        };
                    }
                    ui.close();
                }
            }
        });
    }
    row(ui, "方式", |ui| choose(ui, ("sso", key), &mut s.kind, &[SsoKind::Oidc, SsoKind::Saml], kind_name));
    entry(ui, "クラウド ID の名前", &mut s.host, 170.0, "login.cloud.test");
    entry(ui, "テナント", &mut s.tenant, 170.0, "corp.example");
    entry(ui, if s.kind == SsoKind::Oidc { "クライアント ID" } else { "識別子 (エンティティ ID)" }, &mut s.client_id, 170.0, "");
    if s.kind == SsoKind::Oidc {
        entry(ui, "シークレット", &mut s.secret, 170.0, "");
    }
    row(ui, "使えるグループ", |ui| names(e, ui, &format!("ssog{key}"), &mut s.groups, &[], "全員"));
    row(ui, "ログインの期限", |ui| ui.add(egui::DragValue::new(&mut s.minutes).range(1..=10080).suffix(" 分")));
    let back = s.back(base);
    row(ui, "戻り先の URL", |ui| ui.label(RichText::new(&back).monospace().small()));
    match a.providers.iter().find(|p| p.host == s.host) {
        None => ui.colored_label(WARN, "⚠ この名前のクラウド ID は、ネットワークにありません。"),
        Some(p) if !p.apps.iter().any(|x| x.redirects.contains(&back) && (x.client_id == s.client_id && x.secret == s.secret || x.entity == s.client_id)) => ui.colored_label(WARN, format!("⚠ 「{}」の「アプリ」にまだ登録されていません。そちらの画面の「登録する」で登録できます。", p.name)),
        Some(p) => ui.colored_label(GREEN, format!("✔ 「{}」に登録されています", p.name)),
    };
}

fn site(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, a: &Around) {
    if ui.checkbox(&mut ip.cloud.sso.enabled, "この Web サイトはログインした人だけに見せる").changed() && ip.cloud.sso.enabled {
        (ip.services.http, ip.services.https) = (true, true);
    }
    if !ip.cloud.sso.enabled {
        return hint(ui, "パスワードを自分では扱わず、Entra ID のようなクラウド ID に確かめてもらいます (シングルサインオン)。");
    }
    let base = base(ip);
    sso(e, ui, &mut ip.cloud.sso, &format!("site{}", id), a, &base);
    hint(ui, "このサーバも、クラウド ID の名前を DNS で引けて、HTTPS で接続できる必要があります。");
}

fn sync(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, a: &Around) {
    ui.checkbox(&mut ip.cloud.sync.enabled, "このドメインの利用者をクラウド ID に同期する");
    let s = &mut ip.cloud.sync;
    if !s.enabled {
        return hint(ui, "社内と同じ名前とパスワードで、クラウドのサイトにもログインできるようになります。");
    }
    for p in &a.providers {
        if (&s.host, &s.tenant, &s.key) != (&p.host, &p.domain, &p.sync_key) && ui.button(format!("「{}」に合わせる", p.name)).clicked() {
            (s.host, s.tenant, s.key) = (p.host.clone(), p.domain.clone(), p.sync_key.clone());
        }
    }
    entry(ui, "同期先", &mut s.host, 170.0, "login.cloud.test");
    entry(ui, "テナント", &mut s.tenant, 170.0, "corp.example");
    entry(ui, "同期の鍵", &mut s.key, 170.0, "");
    ui.checkbox(&mut s.passwords, "パスワードも同期する").on_hover_text("パスワードそのものではなく、ハッシュをさらにハッシュ化したものを送ります");
    let state = &ip.rt.cloud.sync.state;
    ui.label(if state.is_empty() { "まだ同期していません (シミュレーションを実行してください)" } else { state });
    hint(ui, "変更はすぐに送り、変更がなくても 30 分ごとに送ります。");
    proxy_row(e, ui, ip, id);
}

fn proxy_row(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId) {
    row(ui, "使うプロキシ", |ui| {
        let cur = ip.http_proxy.clone().unwrap_or_default();
        e.field::<String>(ui, &format!("chp{id}"), cur, 170.0, "なし 例 10.0.0.5:3128", |v| ip.http_proxy = v);
    });
    ui.checkbox(&mut ip.corporate_ca, "SWG の検査用証明書を信頼する").on_hover_text("HTTPS を検査する SWG を通すときに必要です。外すと、ブラウザは証明書の警告を出します。");
}

fn client(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, a: &Around) {
    if ui.button("🌐 ブラウザを開く").clicked() {
        e.request = Some(Request::Browse(id, String::new()));
    }
    proxy_row(e, ui, ip, id);
    match &ip.cloud.joined {
        Some(j) => {
            ui.label(format!("クラウドに登録済み: {} ({})", j.user, j.host));
            if ui.button("登録を外す").clicked() {
                ip.cloud.joined = None;
            }
        }
        None => {
            let Some(p) = a.providers.first() else { return };
            ui.label("この機器をクラウド ID に登録すると、ブラウザが自動でサインインし、「登録済みの機器だけ」の条件も満たします。");
            ui.horizontal_wrapped(|ui| {
                let key = format!("join{id}");
                ui.add(egui::TextEdit::singleline(e.draft(&key)).desired_width(110.0).hint_text("名前"));
                ui.label(format!("@{}", p.domain));
                let key2 = format!("{key}p");
                ui.add(egui::TextEdit::singleline(e.draft(&key2)).password(true).desired_width(90.0).hint_text("パスワード"));
                if ui.button("登録").clicked() {
                    let (name, password) = (e.draft(&key).trim().to_string(), std::mem::take(e.draft(&key2)));
                    if !name.is_empty() && !password.is_empty() {
                        e.request = Some(Request::Run(id, format!("entra join {name}@{} {password} {}", p.domain, p.host)));
                    }
                }
            });
        }
    }
}

fn gateway(e: &mut Edits, ui: &mut egui::Ui, ip: &mut IpNode, id: DeviceId, a: &Around) {
    if ui.checkbox(&mut ip.swg.enabled, "Web へのアクセスを検査する").changed() && ip.swg.enabled {
        ip.proxy.enabled = true;
    }
    if !ip.swg.enabled {
        return hint(ui, "社内から Web を見る通り道になり、利用者・サイトの分類・中身を確かめて、許可・警告・禁止を決めます。");
    }
    if !ip.proxy.enabled {
        ui.colored_label(WARN, "⚠ 下の「フォワードプロキシ」が止まっています。");
        if ui.button("直す").clicked() {
            ip.proxy.enabled = true;
        }
    }
    let blocked = ip.rt.proxy.log.iter().filter(|l| l.status == "403").count();
    let s = &mut ip.swg;
    let pages = [format!("ルール {}", s.rules.len()), "HTTPS の検査".into(), "中身の検査".into(), "利用者の確認".into(), format!("分類 {}", s.categories.len()), if blocked > 0 { format!("ログ (禁止 {blocked})") } else { "ログ".into() }];
    let kinds = swg::categories(s);
    match tabs(ui, &format!("swg{id}"), &pages) {
        0 => {
            hint(ui, "上から順に見て、はじめに当てはまったルールに従います。どれにも当てはまらなければ許可します。");
            let shown: Vec<_> = s.rules.iter().map(|r| (r.name.clone(), Some(if !r.enabled { Color32::GRAY } else { action_color(r.action) }))).collect();
            let (at, more) = pick(ui, &format!("swgr{id}"), &shown, "ルールを追加");
            if more {
                e.clear();
                s.rules.push(Rule { name: format!("ルール {}", s.rules.len() + 1), ..Default::default() });
            }
            let Some(i) = at else { return };
            let count = s.rules.len();
            let mut groups: Vec<String> = a.domains.iter().flat_map(|d| d.2.clone()).collect();
            groups.sort();
            groups.dedup();
            let r = &mut s.rules[i];
            let (mut del, mut swap) = (false, None);
            ui.group(|ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut r.enabled, "有効");
                    if ui.add_enabled(i > 0, egui::Button::new("↑ 上へ")).clicked() {
                        swap = Some(i - 1);
                    }
                    if ui.add_enabled(i + 1 < count, egui::Button::new("↓ 下へ")).clicked() {
                        swap = Some(i + 1);
                    }
                });
                entry(ui, "名前", &mut r.name, 180.0, "");
                row(ui, "だれが", |ui| names(e, ui, &format!("swgw{id}-{i}"), &mut r.who, &groups, "全員"));
                row(ui, "どのサイトに", |ui| names(e, ui, &format!("swgs{id}-{i}"), &mut r.what, &kinds, "すべて"));
                row(ui, "時間帯", |ui| {
                    let mut on = r.hours.is_some();
                    if ui.checkbox(&mut on, "").changed() {
                        r.hours = on.then_some((9, 17));
                    }
                    match &mut r.hours {
                        None => {
                            ui.label("いつでも");
                        }
                        Some((a, b)) => {
                            ui.add(egui::DragValue::new(a).range(0..=23).suffix(" 時から"));
                            ui.add(egui::DragValue::new(b).range(0..=24).suffix(" 時まで"));
                        }
                    }
                });
                row(ui, "どうする", |ui| choose(ui, ("swga", id, i), &mut r.action, &Action::ALL, |a| a.name().into()));
                del = delete_button(ui, "このルールを削除");
            });
            hint(ui, "「だれが」には利用者・グループ・アドレス (10.0.1.0/24) を、「どのサイトに」には分類かホスト名 (example.com) を入れられます。");
            if let Some(j) = swap {
                s.rules.swap(i, j);
                ui.data_mut(|d| d.insert_temp(egui::Id::unique(("picked", &format!("swgr{id}"))), j));
                e.clear();
            } else if del {
                s.rules.remove(i);
                e.clear();
            }
        }
        1 => {
            ui.checkbox(&mut s.inspect, "HTTPS を開いて中身を検査する");
            hint(ui, "SWG がサイトの代わりに自分の証明書で応答し、サイトへは別の HTTPS でつなぎ直します。PC には検査用の証明書を信頼させます (PC の設定か、グループポリシー)。");
            row(ui, "開かないサイト", |ui| names(e, ui, &format!("swgb{id}"), &mut s.bypass, &kinds, "なし"));
            hint(ui, "銀行や病院など、中を見るべきでないサイトの分類かホスト名です。見えるのはホスト名だけになります。");
        }
        2 => {
            ui.checkbox(&mut s.scan, "ダウンロードのマルウェアを止める");
            hint(ui, "検査用の目印 (EICAR と、このツールのサンプル) だけを見つけます。本物のウイルス対策エンジンではありません。");
            row(ui, "禁止するファイル", |ui| many(e, ui, &format!("swgf{id}"), &mut s.file_types, 170.0, "例 exe zip"));
            ui.strong("情報の持ち出し (DLP)");
            ui.checkbox(&mut s.cards, "クレジットカード番号を送らせない");
            ui.checkbox(&mut s.my_number, "マイナンバーを送らせない");
            row(ui, "禁止する語", |ui| names(e, ui, &format!("swgk{id}"), &mut s.keywords, &[], "なし"));
            ui.strong("使えるテナント");
            let known: Vec<String> = a.providers.iter().map(|p| p.domain.clone()).collect();
            row(ui, "クラウド ID の", |ui| names(e, ui, &format!("swgt{id}"), &mut s.tenants, &known, "制限なし"));
            hint(ui, "会社のテナントだけを入れると、個人やほかの会社のアカウントでクラウドにサインインできなくなります。");
        }
        3 => {
            ui.checkbox(&mut s.login.enabled, "クラウド ID でサインインさせる");
            hint(ui, "サインインしていない PC は、はじめにサインインの画面へ案内します。その後は PC のアドレスで利用者を見分けます。使わないときは、下の「フォワードプロキシ」の利用者 (名前とパスワード) で確かめられます。");
            entry(ui, "SWG の名前", &mut s.host, 170.0, "swg.corp.example");
            if s.login.enabled {
                let base = format!("http://{}", s.host);
                sso(e, ui, &mut s.login, "swg", a, &base);
            }
        }
        4 => {
            hint(ui, "自分で決める分類です。組み込みの分類より先に使います。");
            let mut del = None;
            for (i, c) in s.categories.iter_mut().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut c.name).desired_width(90.0));
                    many(e, ui, &format!("swgc{id}-{i}"), &mut c.hosts, 190.0, "example.com …");
                    if ui.small_button("✖").clicked() {
                        del = Some(i);
                    }
                });
            }
            if let Some(i) = del {
                s.categories.remove(i);
                e.clear();
            }
            if ui.button("＋ 分類を追加").clicked() {
                s.categories.push(Category { name: format!("分類 {}", s.categories.len() + 1), hosts: vec![] });
            }
            ui.horizontal_wrapped(|ui| {
                ui.label("サイトの分類を調べる");
                let b = e.draft(&format!("swgq{id}"));
                ui.add(egui::TextEdit::singleline(b).desired_width(130.0).hint_text("www.youtube.com"));
                if !b.trim().is_empty() {
                    ui.strong(s.category(b.trim()));
                }
            });
        }
        _ => {
            let log = &ip.rt.proxy.log;
            if log.is_empty() {
                ui.label("まだアクセスはありません。");
            }
            egui::ScrollArea::vertical().id_salt(("swglog", id)).max_height(340.0).show(ui, |ui| {
                for l in log.iter().rev().take(200) {
                    ui.horizontal_wrapped(|ui| {
                        let bad = l.status == "403";
                        ui.colored_label(if bad { RED } else { GREEN }, if bad { "✖" } else { "○" });
                        ui.label(RichText::new(fmt_time(l.time)).small().weak());
                        ui.strong(if l.user.is_empty() { l.client.to_string() } else { l.user.clone() });
                        ui.label(RichText::new(&l.category).small());
                        ui.label(&l.verdict);
                    });
                    ui.indent(("swgl", l.time), |ui| {
                        ui.label(RichText::new(l.request.chars().take(90).collect::<String>()).small());
                        hint(ui, &format!("{} {}", l.status, l.via));
                    });
                }
            });
        }
    }
}

fn action_color(a: Action) -> Color32 {
    match a {
        Action::Allow => GREEN,
        Action::Warn => WARN,
        Action::Block => RED,
    }
}
