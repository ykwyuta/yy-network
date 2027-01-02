//! Secure web gateway: the forward proxy, plus the knowledge of who uses it,
//! what kind of site it is, and what is inside, also of HTTPS.

use crate::apps::AppAction;
use crate::cloud::login::{Gate, Sso, Who, OIDC_PATH, SAML_PATH};
use crate::cloud::{escape, form, page, reply};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::proxy::{ProxyFront, Request};
use crate::tcp::ConnKey;
use crate::{fmt_time, SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;

/// How long "go on anyway" counts.
const AGREED: SimTime = 600 * SEC;
/// Larger answers pass without being looked at.
pub(crate) const SCAN_LIMIT: usize = 3 * 1024 * 1024;
const OWN_PATH: &str = "/.swg/";
/// A harmless stand-in for malware in the sample networks.
pub const TEST_MALWARE: &str = "YY-NETWORK-HARMLESS-TEST-MALWARE";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Allow,
    Warn,
    #[default]
    Block,
}

impl Action {
    pub const ALL: [Action; 3] = [Action::Allow, Action::Warn, Action::Block];
    pub fn name(&self) -> &'static str {
        match self {
            Action::Allow => "許可",
            Action::Warn => "警告してから許可",
            Action::Block => "禁止",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    pub name: String,
    pub enabled: bool,
    /// People, groups or addresses; empty: everybody.
    pub who: Vec<String>,
    /// Categories or host names; empty: everything.
    pub what: Vec<String>,
    /// From this hour until before that one.
    pub hours: Option<(u8, u8)>,
    pub action: Action,
}

impl Default for Rule {
    fn default() -> Self {
        Rule { name: "新しいルール".into(), enabled: true, who: vec![], what: vec![], hours: None, action: Action::Block }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Category {
    pub name: String,
    pub hosts: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Swg {
    pub enabled: bool,
    /// The name clients know us by.
    pub host: String,
    /// Open HTTPS to look inside.
    pub inspect: bool,
    /// Never opened: categories or host names.
    pub bypass: Vec<String>,
    /// The first that fits counts; none: allowed.
    pub rules: Vec<Rule>,
    /// Categories of our own; they come before the built-in ones.
    pub categories: Vec<Category>,
    pub scan: bool,
    /// Kinds of files nobody may fetch ("exe").
    pub file_types: Vec<String>,
    /// What must not leave the company.
    pub cards: bool,
    pub my_number: bool,
    pub keywords: Vec<String>,
    /// Only these tenants of the provider may be used.
    pub tenants: Vec<String>,
    /// People log in with a provider.
    pub login: Sso,
}

impl Default for Swg {
    fn default() -> Self {
        Swg {
            enabled: false, host: "swg.corp.example".into(), inspect: true, bypass: vec!["金融".into(), "医療".into()],
            rules: vec![Rule { name: "危険なサイト".into(), what: vec!["マルウェア・詐欺".into()], ..Default::default() }],
            categories: vec![], scan: true, file_types: vec![], cards: false, my_number: false, keywords: vec![], tenants: vec![], login: Sso::default(),
        }
    }
}

impl Swg {
    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }
    pub fn category(&self, host: &str) -> String {
        let own = self.categories.iter().find(|c| c.hosts.iter().any(|h| under(host, h)));
        own.map_or_else(|| category(host).to_string(), |c| c.name.clone())
    }
    /// Is this host or its category in the list?
    fn lists(&self, list: &[String], host: &str, category: &str) -> bool {
        list.iter().any(|x| x == category || under(host, x))
    }
}

#[derive(Debug, Default)]
pub struct SwgRuntime {
    agreed: BTreeMap<(IpAddr, String), SimTime>,
}

/// The same host, or one below it.
fn under(host: &str, name: &str) -> bool {
    let n = name.trim_start_matches(['*', '.']).to_lowercase();
    let h = host.to_lowercase();
    !n.is_empty() && (h == n || h.strip_suffix(&n).is_some_and(|r| r.ends_with('.')))
}

/// Built-in categories: names of well-known sites, and words in host names.
const CATEGORIES: [(&str, &[&str], &[&str]); 14] = [
    ("マルウェア・詐欺", &[], &["malware", "phishing", "virus", "evil"]),
    ("金融", &["paypal.com", "smbc.co.jp", "mufg.jp", "mizuhobank.co.jp", "jp-bank.japanpost.jp"], &["bank", "finance", "securities"]),
    ("医療", &[], &["hospital", "clinic", "medical"]),
    ("SNS", &["facebook.com", "instagram.com", "x.com", "twitter.com", "linkedin.com", "tiktok.com", "line.me"], &["sns", "social"]),
    ("動画・音楽", &["youtube.com", "netflix.com", "nicovideo.jp", "twitch.tv", "spotify.com"], &["video", "movie", "stream"]),
    ("ファイル共有", &["dropbox.com", "drive.google.com", "mega.nz", "wetransfer.com", "gigafile.nu"], &["storage", "upload", "fileshare"]),
    ("生成 AI", &["chatgpt.com", "openai.com", "claude.ai", "gemini.google.com"], &["genai", "chatbot"]),
    ("ギャンブル", &["jra.go.jp"], &["casino", "gamble", "poker"]),
    ("ゲーム", &["steampowered.com", "roblox.com"], &["game"]),
    ("買い物", &["amazon.co.jp", "amazon.com", "rakuten.co.jp"], &["shop", "store"]),
    ("成人向け", &[], &["adult"]),
    ("Web メール", &["mail.google.com", "outlook.live.com"], &["webmail"]),
    ("業務クラウド", &["microsoft.com", "microsoftonline.com", "office.com", "sharepoint.com", "salesforce.com", "github.com"], &["saas", "cloud"]),
    ("ニュース・検索", &["google.com", "google.co.jp", "yahoo.co.jp", "bing.com", "nhk.or.jp"], &["news", "search"]),
];

pub const OTHER: &str = "未分類";

pub fn category(host: &str) -> &'static str {
    let h = host.to_lowercase();
    CATEGORIES.iter().find(|c| c.1.iter().any(|n| under(&h, n)))
        .or_else(|| CATEGORIES.iter().find(|c| h.split(['.', '-']).any(|l| c.2.iter().any(|w| l.starts_with(w)))))
        .map_or(OTHER, |c| c.0)
}

/// The names of all categories.
pub fn categories(own: &Swg) -> Vec<String> {
    let mut v: Vec<String> = own.categories.iter().map(|c| c.name.clone()).collect();
    v.extend(CATEGORIES.iter().map(|c| c.0.to_string()).chain([OTHER.to_string()]));
    v.dedup();
    v
}

/// Runs of digits, which may be split by spaces or hyphens.
fn numbers(text: &str) -> Vec<Vec<u8>> {
    let mut all = vec![vec![]];
    let mut gap = false;
    for c in text.chars() {
        match c.to_digit(10) {
            Some(d) => {
                all.last_mut().unwrap().push(d as u8);
                gap = false;
            }
            None if matches!(c, ' ' | '-' | '+') && !gap => gap = true,
            None => {
                all.push(vec![]);
                gap = false;
            }
        }
    }
    all
}

fn is_card(d: &[u8]) -> bool {
    let sum: u32 = d.iter().rev().enumerate().map(|(i, d)| if i % 2 == 1 { u32::from(*d) * 2 / 10 + u32::from(*d) * 2 % 10 } else { u32::from(*d) }).sum();
    (14..=16).contains(&d.len()) && sum % 10 == 0 && matches!(d[0], 3..=6)
}

fn is_my_number(d: &[u8]) -> bool {
    if d.len() != 12 {
        return false;
    }
    let sum: u32 = (1..=11).map(|n| u32::from(d[11 - n]) * (if n <= 6 { n + 1 } else { n - 5 }) as u32).sum();
    let check = if sum % 11 <= 1 { 0 } else { 11 - sum % 11 };
    u32::from(d[11]) == check
}

impl Swg {
    /// Something in the data that must not leave.
    pub(crate) fn leak(&self, data: &[u8]) -> Option<String> {
        let raw = String::from_utf8_lossy(data).into_owned();
        // (forms come encoded)
        let plain: String = if raw.contains('=') && !raw.contains('\n') { form(data).into_iter().map(|(k, v)| format!("{k}={v}\n")).collect() } else { raw };
        let n = if self.cards || self.my_number { numbers(&plain) } else { vec![] };
        if self.cards && n.iter().any(|d| is_card(d)) {
            return Some("クレジットカード番号".into());
        }
        if self.my_number && n.iter().any(|d| is_my_number(d)) {
            return Some("マイナンバー".into());
        }
        self.keywords.iter().find(|k| !k.is_empty() && plain.contains(k.as_str())).map(|k| format!("禁止語「{k}」"))
    }

    /// Something in an answer that must not come in.
    pub(crate) fn danger(&self, path: &str, response: &[u8]) -> Option<String> {
        let at = response.windows(4).position(|w| w == b"\r\n\r\n").map_or(0, |i| i + 4);
        let body = &response[at..];
        let has = |s: &str| body.windows(s.len()).any(|w| w == s.as_bytes());
        // (not in one piece, or virus scanners would stop this program)
        let eicar = ["EICAR-STANDARD", "-ANTIVIRUS-TEST", "-FILE"].concat();
        if self.scan && (has(TEST_MALWARE) || has(&eicar)) {
            return Some("マルウェアを検出しました".into());
        }
        let path = path.split('?').next().unwrap_or("").to_lowercase();
        let inside = match body {
            [b'M', b'Z', ..] => "exe",
            [b'P', b'K', 3, 4, ..] => "zip",
            [b'%', b'P', b'D', b'F', ..] => "pdf",
            [0x7f, b'E', b'L', b'F', ..] => "elf",
            _ => "",
        };
        self.file_types.iter().map(|t| t.trim_start_matches('.').to_lowercase()).find(|t| !t.is_empty() && (t == inside || path.ends_with(&format!(".{t}")))).map(|t| format!("{t} 形式のファイルは禁止されています"))
    }
}

/// What to do with a request.
pub(crate) enum Step {
    /// Go on to the server; header lines to add.
    Pass(Vec<String>),
    /// Open the TLS of this tunnel.
    Open,
    Done(Vec<AppAction>),
}

impl IpNode {
    pub(crate) fn swg_answer(&mut self, ctx: &mut Ctx, key: ConnKey, response: Vec<u8>) {
        self.front(ctx, key, |_, _, f| f.end(&response));
    }

    /// Does the gateway look into this tunnel?
    pub(crate) fn swg_opens(&self, host: &str) -> bool {
        let s = &self.swg;
        // (the limit to certain tenants is a header we have to add)
        let provider = !s.tenants.is_empty() && host.eq_ignore_ascii_case(&s.login.host);
        s.enabled && s.inspect && (provider || !s.lists(&s.bypass, host, &s.category(host)))
    }

    pub(crate) fn swg_page(&mut self, ctx: &mut Ctx, key: ConnKey, f: &mut ProxyFront, action: &str, why: &str) -> Vec<AppAction> {
        self.alert(ctx, "SWG", action, key.2, format!("→ {} ({}): {why}", f.request.host, f.category), true);
        f.verdict = action.into();
        let who = if f.user.is_empty() { key.2.to_string() } else { f.user.clone() };
        let body = format!("<p>{}</p><p>サイト: {}</p><p>分類: {}</p><p>利用者: {}</p><p>仕事で必要な場合は、管理者に連絡してください。</p>", escape(why), escape(&f.request.host), escape(&f.category), escape(&who));
        self.access(ctx, key.2, f, "403", why);
        f.end(&page("403 Forbidden", &[], "アクセスは禁止されています", &body))
    }

    pub(crate) fn swg_step(&mut self, ctx: &mut Ctx, key: ConnKey, f: &mut ProxyFront, r: &Request) -> Step {
        let s = self.swg.clone();
        let (path, query) = r.path.split_once('?').unwrap_or((&r.path, ""));
        let connect = r.method == "CONNECT";
        if !connect && r.host.eq_ignore_ascii_case(&s.host) {
            return Step::Done(self.swg_own(ctx, key, f, r, path, query));
        }
        f.category = s.category(&r.host);
        let base = format!("{}://{}", if f.inspected.is_some() { "https" } else { "http" }, r.host);
        let who = if s.login.enabled { self.rt.cloud.login.addresses.get(&key.2).filter(|w| w.until > ctx.now).cloned() } else { None };
        let who = who.unwrap_or_else(|| Who { name: r.header("Proxy-Authorization").and_then(|a| a.strip_prefix("Basic ")).and_then(crate::mail::unbase64).and_then(|b| String::from_utf8(b).ok()).map_or(String::new(), |b| b.split(':').next().unwrap_or("").to_string()), ..Default::default() });
        if !who.name.is_empty() {
            f.user.clone_from(&who.name);
        }
        let opens = connect && self.swg_opens(&r.host);
        let provider = s.login.enabled && r.host.eq_ignore_ascii_case(&s.login.host);
        if s.login.enabled && f.user.is_empty() && !provider {
            if opens {
                return Step::Open;
            }
            if connect {
                return Step::Done(self.swg_page(ctx, key, f, "未ログイン", "先に、ほかのサイトを開いてサインインしてください (このサイトの HTTPS は検査の対象外なので、ログイン画面を出せません)"));
            }
            self.access(ctx, key.2, f, "302", "ログイン画面へ案内");
            let back = if r.method == "GET" { format!("{base}{}", r.path) } else { format!("{base}/") };
            let to = self.login_start(ctx, s.login.clone(), &format!("http://{}", s.host), back, Some(key.2));
            return Step::Done(f.end(&to));
        }
        let hour = ((self.clock(ctx.now) / 1000 + 9 * 3600).rem_euclid(86400) / 3600) as u8;
        let rule = s.rules.iter().find(|x| {
            let person = x.who.is_empty() || x.who.iter().any(|w| {
                w.eq_ignore_ascii_case(&who.name) || who.groups.iter().any(|g| g.eq_ignore_ascii_case(w)) || matches!((w.parse::<crate::Ipv4Cidr>(), key.2), (Ok(n), IpAddr::V4(a)) if n.contains(a))
            });
            let time = x.hours.is_none_or(|(a, b)| if a <= b { (a..b).contains(&hour) } else { hour >= a || hour < b });
            x.enabled && person && time && (x.what.is_empty() || s.lists(&x.what, &r.host, &f.category))
        });
        let action = rule.map_or(Action::Allow, |r| r.action);
        f.rule = rule.map_or(String::new(), |r| r.name.clone());
        if opens && (action != Action::Block || !provider) {
            // the decision comes with the request inside: only there people can see a page
            return Step::Open;
        }
        match action {
            Action::Block => {
                let why = format!("ルール「{}」で禁止されています", f.rule);
                return Step::Done(self.swg_page(ctx, key, f, "禁止", &why));
            }
            Action::Warn if !self.rt.swg.agreed.get(&(key.2, r.host.clone())).is_some_and(|t| *t > ctx.now) => {
                if connect {
                    let why = format!("ルール「{}」: HTTPS を検査しないため、確認の画面を出せません", f.rule);
                    return Step::Done(self.swg_page(ctx, key, f, "警告", &why));
                }
                f.verdict = "警告".into();
                self.access(ctx, key.2, f, "403", "警告を表示");
                let to = format!("http://{}{OWN_PATH}continue?{}", s.host, crate::cloud::encode(&[("to", &format!("{base}{}", r.path))]));
                let body = format!("<p>「{}」に分類されるサイトです。仕事で必要なときだけ続けてください。続けたことは記録されます。</p><p><a href=\"{}\">理解して続ける</a></p>", escape(&f.category), escape(&to));
                return Step::Done(f.end(&page("403 Forbidden", &[], "このサイトを開きますか?", &body)));
            }
            _ => {}
        }
        if connect {
            f.verdict = "検査せず許可".into();
            return Step::Pass(vec![]);
        }
        let sent = [r.path.as_bytes(), b"\n", &r.body].concat();
        if let Some(what) = s.leak(&r.body).or_else(|| s.leak(query.as_bytes())).or_else(|| s.leak(&sent)) {
            return Step::Done(self.swg_page(ctx, key, f, "情報の持ち出し", &format!("送ろうとした内容に{what}が含まれています")));
        }
        f.verdict = "許可".into();
        // (whoever pretends to have it already does not get far)
        Step::Pass(if provider && !s.tenants.is_empty() { vec![format!("{}: {}", crate::cloud::idp::RESTRICT, s.tenants.join(","))] } else { vec![] })
    }

    /// Pages of the gateway itself.
    fn swg_own(&mut self, ctx: &mut Ctx, key: ConnKey, f: &mut ProxyFront, r: &Request, path: &str, query: &str) -> Vec<AppAction> {
        match path {
            OIDC_PATH | SAML_PATH if self.swg.login.enabled => match self.login_callback(ctx, key, r) {
                Gate::Reply(b) => f.end(&b),
                _ => vec![],
            },
            "/.swg/continue" => {
                let to = form(query.as_bytes()).remove("to").unwrap_or_default();
                let Some(host) = url::Url::parse(&to).ok().and_then(|u| u.host_str().map(str::to_lowercase)) else { return f.end(&page("400 Bad Request", &[], "アドレスがありません", "")) };
                ctx.log(Layer::App, format!("SWG: {} は警告を確認して {host} へ進む", key.2));
                self.rt.swg.agreed.insert((key.2, host), ctx.now + AGREED);
                f.end(&crate::cloud::redirect(&to, &[]))
            }
            "/.swg/logout" => {
                self.rt.cloud.login.addresses.remove(&key.2);
                f.end(&page("200 OK", &[], "サインアウトしました", "<p>次にサイトを開くとき、もう一度確認します。</p>"))
            }
            "/ca.pem" => {
                let pem = ctx.tls.inspector_pem().unwrap_or_default();
                f.end(&reply("200 OK", &[], "application/x-pem-file", &pem))
            }
            "/proxy.pac" => {
                let text = format!("function FindProxyForURL(url, host) {{\n  if (isPlainHostName(host)) return \"DIRECT\";\n  return \"PROXY {}:{}\";\n}}\n", self.swg.host, self.proxy.port);
                f.end(&reply("200 OK", &[], "application/x-ns-proxy-autoconfig", &text))
            }
            _ => {
                let who = self.rt.cloud.login.addresses.get(&key.2).map_or("-".to_string(), |w| w.name.clone());
                let body = format!("<p>セキュア Web ゲートウェイです。</p><p>あなたのアドレス: {}</p><p>利用者: {}</p><p><a href=\"/ca.pem\">検査用の証明書</a> <a href=\"/proxy.pac\">自動設定 (PAC)</a> <a href=\"/.swg/logout\">サインアウト</a></p>", key.2, escape(&who));
                f.end(&page("200 OK", &[], "yy-network SWG", &body))
            }
        }
    }

    pub(crate) fn swg_tick(&mut self, now: SimTime) {
        self.rt.swg.agreed.retain(|_, t| *t > now);
    }

    pub fn show_swg(&self) -> String {
        let s = &self.swg;
        if !s.enabled {
            return "この機器は SWG ではありません\n".into();
        }
        let mut t = format!("SWG: HTTPS の検査 {} / ルール {} / 利用者の確認 {}\n", if s.inspect { "あり" } else { "なし" }, s.rules.len(), if s.login.enabled { "クラウド ID" } else if self.proxy.users.is_empty() { "なし" } else { "名前とパスワード" });
        let mut sums: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for a in &self.rt.proxy.log {
            let x = sums.entry(&a.category).or_default();
            x.0 += 1;
            x.1 += usize::from(a.status == "403");
        }
        for (c, (n, no)) in sums.iter().filter(|c| !c.0.is_empty()) {
            let _ = writeln!(t, "  {c}: {n} 件 (うち禁止 {no})");
        }
        for a in self.rt.proxy.log.iter().rev().take(50) {
            let _ = writeln!(t, "{:>12} {} {} {} → {} [{}] {} {}", fmt_time(a.time), a.client, if a.user.is_empty() { "-" } else { &a.user }, a.request, a.status, a.category, a.verdict, a.via);
        }
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_what_must_not_leave() {
        let s = Swg { cards: true, my_number: true, keywords: vec!["社外秘".into()], ..Default::default() };
        assert!(s.leak(b"card=4111+1111+1111+1111&x=1").is_some());
        assert!(s.leak(b"card 4111-1111-1111-1112\n").is_none());
        assert!(s.leak(b"{\"n\":\"123456789018\"}").is_some(), "a number with the right check digit");
        assert!(s.leak(b"{\"n\":\"123456789012\"}").is_none());
        assert!(s.leak("memo=社外秘の資料".as_bytes()).is_some());
        assert!(s.leak(b"order 20260401 120000 5").is_none());
    }

    #[test]
    fn sorts_sites() {
        for (h, c) in [("www.youtube.com", "動画・音楽"), ("sns.test", "SNS"), ("x.com", "SNS"), ("fedex.com", OTHER), ("my-bank.test", "金融"), ("login.cloud.test", "業務クラウド"), ("storage.example", "ファイル共有"), ("www.example", OTHER)] {
            assert_eq!(category(h), c, "{h}");
        }
        let s = Swg { categories: vec![Category { name: "取引先".into(), hosts: vec!["youtube.com".into()] }], file_types: vec![".EXE".into()], ..Default::default() };
        assert_eq!(s.category("m.youtube.com"), "取引先");
        assert!(s.danger("/a", b"HTTP/1.1 200 OK\r\n\r\nMZ\x90").is_some() && s.danger("/a.exe?x", b"\r\n\r\n").is_some());
        assert!(s.danger("/a.txt", b"HTTP/1.1 200 OK\r\n\r\nhello").is_none());
        assert!(s.danger("/a", format!("\r\n\r\n..{TEST_MALWARE}").as_bytes()).is_some());
    }
}
