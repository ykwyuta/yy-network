//! A small browser: follows redirections, keeps cookies, fills in forms.

use super::html::{self, Page};
use super::idp::PRT_HEADER;
use super::{form, token, Reply, Then};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::terminal::CommandSink;
use crate::web::WebRequest;
use crate::SimTime;
use serde_json::json;
use std::fmt::Write as _;
use url::Url;

const HOPS: usize = 25;

#[derive(Clone, Debug)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub host: String,
    pub secure: bool,
}

/// One request and what came of it.
#[derive(Clone, Debug)]
pub struct Step {
    pub time: SimTime,
    pub method: &'static str,
    pub url: String,
    pub result: String,
}

#[derive(Clone, Debug, Default)]
pub struct Shown {
    pub url: String,
    pub status: u16,
    pub page: Page,
    /// Something that is no page, and its kind.
    pub file: Option<(String, Vec<u8>)>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct Auto {
    user: String,
    password: String,
    /// Forms filled in so far.
    used: u8,
}

#[derive(Debug, Default)]
pub struct Browser {
    pub cookies: Vec<Cookie>,
    pub shown: Option<Shown>,
    pub trail: Vec<Step>,
    pub busy: bool,
    sink: Option<CommandSink>,
    auto: Option<Auto>,
    url: Option<Url>,
}

/// The secret a registration page shows.
fn shown_secret(text: &str) -> Option<String> {
    let s = text.split("キー: ").nth(1)?.split_whitespace().next()?;
    (s.len() >= 16 && s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())).then(|| s.to_string())
}

fn shown_account(text: &str) -> Option<String> {
    text.split_whitespace().find(|w| w.contains('@') && w.is_ascii()).map(|w| w.trim_matches(['(', ')']).to_lowercase())
}

impl IpNode {
    /// Open an address (`body`: send a form).
    pub fn browse(&mut self, ctx: &mut Ctx, address: &str, body: Option<String>) {
        self.rt.cloud.browser.trail.clear();
        let full = if address.contains("://") { address.trim().to_string() } else { format!("http://{}", address.trim()) };
        match Url::parse(&full) {
            Ok(u) => self.browser_go(ctx, u, body),
            Err(e) => self.browser_stop(ctx, format!("アドレスを読み取れません: {e}")),
        }
    }

    fn browser_go(&mut self, ctx: &mut Ctx, u: Url, body: Option<String>) {
        let b = &mut self.rt.cloud.browser;
        (b.busy, b.url) = (true, Some(u.clone()));
        b.trail.push(Step { time: ctx.now, method: if body.is_some() { "POST" } else { "GET" }, url: u.to_string(), result: String::new() });
        if b.trail.len() > HOPS {
            return self.browser_stop(ctx, "リダイレクトが多すぎます".into());
        }
        let mut w = match WebRequest::parse(u.as_str()) {
            Ok(w) => w,
            Err(e) => return self.browser_stop(ctx, e),
        };
        let host = w.host.to_lowercase();
        let cookies: Vec<String> = self.rt.cloud.browser.cookies.iter().filter(|c| c.host == host && (!c.secure || w.https)).map(|c| format!("{}={}", c.name, c.value)).collect();
        if !cookies.is_empty() {
            w.headers.push(format!("Cookie: {}", cookies.join("; ")));
        }
        w.headers.push("User-Agent: Mozilla/5.0 (yy-network browser)".into());
        w.headers.push("Accept: text/html".into());
        if let Some(j) = self.cloud.joined.as_ref().filter(|j| w.https && j.host.eq_ignore_ascii_case(&host)) {
            let t = token::shared(&j.key, &json!({"device_id": j.id, "iat": self.clock(ctx.now) / 1000}));
            w.headers.push(format!("{PRT_HEADER}: {t}"));
        }
        if let Some(b) = body {
            w.headers.push("Content-Type: application/x-www-form-urlencoded".into());
            w.body = Some(b.into_bytes());
        }
        w.proxy = self.http_proxy.as_deref().and_then(crate::web::parse_proxy);
        self.fetch(ctx, w, Then::Browser);
    }

    fn browser_stop(&mut self, ctx: &mut Ctx, error: String) {
        let b = &mut self.rt.cloud.browser;
        if let Some(s) = b.trail.last_mut() {
            s.result.clone_from(&error);
        }
        b.shown = Some(Shown { url: b.url.as_ref().map_or(String::new(), Url::to_string), error: Some(error), ..Default::default() });
        self.browser_done(ctx);
    }

    fn browser_done(&mut self, ctx: &mut Ctx) {
        let b = &mut self.rt.cloud.browser;
        b.busy = false;
        b.auto = None;
        if let Some(s) = b.sink.take() {
            let text = self.show_browser();
            self.complete_command(ctx, s, text);
        }
    }

    pub(crate) fn browser_reply(&mut self, ctx: &mut Ctx, reply: Result<Reply, String>) {
        let Some(at) = self.rt.cloud.browser.url.clone() else { return };
        let r = match reply {
            Ok(r) => r,
            Err(e) if e.contains("UnknownIssuer") => return self.browser_stop(ctx, format!("この接続ではプライバシーが保護されません。証明書の発行元を信頼できません ({e})")),
            Err(e) => return self.browser_stop(ctx, format!("このページを開けません: {e}")),
        };
        let b = &mut self.rt.cloud.browser;
        if let Some(s) = b.trail.last_mut() {
            s.result = r.line.split_once(' ').map_or(String::new(), |x| x.1.to_string());
        }
        let host = at.host_str().unwrap_or("").to_lowercase();
        for (_, c) in r.headers.iter().filter(|h| h.0 == "set-cookie") {
            let mut parts = c.split(';').map(str::trim);
            let Some((name, value)) = parts.next().and_then(|c| c.split_once('=')) else { continue };
            let more: Vec<String> = parts.map(str::to_ascii_lowercase).collect();
            b.cookies.retain(|c| c.host != host || c.name != name);
            if !more.iter().any(|m| m == "max-age=0") {
                b.cookies.push(Cookie { name: name.into(), value: value.into(), host: host.clone(), secure: more.iter().any(|m| m == "secure") });
            }
        }
        if let Some(to) = r.header("location").filter(|_| (300..400).contains(&r.status)) {
            return match at.join(to) {
                Ok(u) => self.browser_go(ctx, u, None),
                Err(e) => self.browser_stop(ctx, format!("リダイレクト先を読み取れません: {e}")),
            };
        }
        let kind = r.header("content-type").unwrap_or("").to_string();
        let html = kind.starts_with("text/html");
        let page = if html {
            html::parse(&String::from_utf8_lossy(&r.body))
        } else if kind.starts_with("text/") || kind.contains("json") || kind.contains("xml") {
            Page { text: String::from_utf8_lossy(&r.body).into_owned(), ..Default::default() }
        } else {
            Page::default()
        };
        let name = at.path_segments().and_then(|mut s| s.next_back()).filter(|n| !n.is_empty()).unwrap_or("file").to_string();
        let file = (!html).then_some((name, r.body));
        let auto = page.forms.iter().position(|f| f.auto);
        ctx.log(Layer::App, format!("ブラウザ: {at} 「{}」", page.title));
        self.rt.cloud.browser.shown = Some(Shown { url: at.to_string(), status: r.status, page, file, error: None });
        if let Some(i) = auto {
            return self.browser_submit(ctx, i, &[]);
        }
        if !self.browser_fill(ctx) {
            self.browser_done(ctx);
        }
    }

    /// What we would type into the fields of this page: known codes.
    pub fn browser_code(&mut self, now: SimTime) -> Option<String> {
        let text = self.rt.cloud.browser.shown.as_ref()?.page.text.clone();
        let account = shown_account(&text)?;
        if let Some(s) = shown_secret(&text) {
            self.cloud.codes.insert(account.clone(), s);
        }
        token::code(self.cloud.codes.get(&account)?, self.clock(now) / 1000)
    }

    /// The code the authenticator app shows for an account.
    pub fn one_time_code(&self, account: &str, now: SimTime) -> Option<String> {
        token::code(self.cloud.codes.get(account)?, self.clock(now) / 1000)
    }

    /// Fill in a login by ourselves, if we were told to.
    fn browser_fill(&mut self, ctx: &mut Ctx) -> bool {
        let Some(a) = self.rt.cloud.browser.auto.clone().filter(|a| a.used < 3) else { return false };
        let forms = self.rt.cloud.browser.shown.as_ref().map_or(vec![], |s| s.page.forms.clone());
        let has = |f: &html::Form, n: &str| f.fields.iter().any(|x| x.name == n);
        for (i, f) in forms.iter().enumerate() {
            let values = if has(f, "passwd") && a.used == 0 {
                vec![("loginfmt".to_string(), a.user.clone()), ("passwd".into(), a.password.clone())]
            } else if has(f, "otc") && !a.password.is_empty() {
                match self.browser_code(ctx.now) {
                    Some(c) => vec![("otc".to_string(), c)],
                    None => continue,
                }
            } else {
                continue;
            };
            if let Some(a) = &mut self.rt.cloud.browser.auto {
                a.used += 1 + u8::from(has(f, "otc"));
            }
            self.browser_submit(ctx, i, &values);
            return true;
        }
        false
    }

    /// Send a form of the page with these values.
    pub fn browser_submit(&mut self, ctx: &mut Ctx, n: usize, values: &[(String, String)]) {
        let b = &self.rt.cloud.browser;
        let Some((at, f)) = b.shown.as_ref().and_then(|s| Some((Url::parse(&s.url).ok()?, s.page.forms.get(n)?.clone()))) else { return };
        let list: Vec<(String, String)> = f.fields.iter().map(|x| (x.name.clone(), values.iter().find(|v| v.0 == x.name).map_or(x.value.clone(), |v| v.1.clone()))).collect();
        let text = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(&list).finish();
        let Ok(mut to) = at.join(&f.action) else { return };
        if f.post {
            self.browser_go(ctx, to, Some(text));
        } else {
            to.set_query(Some(&text));
            self.browser_go(ctx, to, None);
        }
    }

    pub fn browser_open(&mut self, ctx: &mut Ctx, link: &str) {
        let base = self.rt.cloud.browser.shown.as_ref().and_then(|s| Url::parse(&s.url).ok());
        if let Some(u) = base.and_then(|b| b.join(link).ok()) {
            self.browse(ctx, u.as_str(), None);
        }
    }

    pub fn show_browser(&self) -> String {
        let b = &self.rt.cloud.browser;
        let mut s = String::new();
        for t in &b.trail {
            let short: String = t.url.chars().take(110).collect();
            let _ = writeln!(s, "{} {short}{} → {}", t.method, if t.url.chars().count() > 110 { "…" } else { "" }, t.result);
        }
        let Some(p) = &b.shown else { return s + "まだ何も開いていません\n" };
        if let Some(e) = &p.error {
            return s + &format!("✖ {e}\n");
        }
        let _ = writeln!(s, "--- {} ---\n{}", if p.page.title.is_empty() { &p.url } else { &p.page.title }, p.page.text.chars().take(6000).collect::<String>());
        if let Some((name, data)) = p.file.as_ref().filter(|_| p.page.text.is_empty()) {
            let _ = writeln!(s, "ファイル {name} ({} バイト)", data.len());
        }
        for (i, f) in p.page.forms.iter().enumerate() {
            let list: Vec<String> = f.fields.iter().filter(|x| x.kind != "hidden").map(|x| format!("{}=({})", x.name, x.label)).collect();
            let _ = writeln!(s, "フォーム {}: {}  [{}]", i + 1, list.join(" "), f.button);
        }
        for (i, (t, h)) in p.page.links.iter().enumerate() {
            let _ = writeln!(s, "[{}] {t} {h}", i + 1);
        }
        s
    }

    pub(crate) fn browser_command(&mut self, ctx: &mut Ctx, sink: CommandSink, words: &[&str]) -> (String, bool) {
        const USAGE: &str = "使い方: browser [-u 名前@ドメイン:パスワード] <URL> | browser submit 項目=値 … | browser open <リンク番号> | browser show | browser cookies | browser clear\n-u を付けると、ログイン画面と認証アプリのコードを自動で入力します";
        let words = crate::terminal::unquote(words);
        let w: Vec<&str> = words.iter().map(String::as_str).collect();
        if self.rt.cloud.browser.busy && !matches!(w[..], ["show" | "cookies" | "clear"]) {
            return ("ブラウザは読み込み中です".into(), false);
        }
        let shown = self.rt.cloud.browser.shown.clone();
        match w[..] {
            ["show"] => return (self.show_browser(), false),
            ["clear"] => {
                self.rt.cloud.browser = Browser::default();
                return ("Cookie と表示を消しました".into(), false);
            }
            ["cookies"] => {
                let list: Vec<String> = self.rt.cloud.browser.cookies.iter().map(|c| format!("{}  {}={}{}", c.host, c.name, c.value, if c.secure { "  (HTTPS だけ)" } else { "" })).collect();
                return (if list.is_empty() { "Cookie はありません".into() } else { list.join("\n") }, false);
            }
            ["submit", ref rest @ ..] => {
                let n = rest.first().and_then(|n| n.parse::<usize>().ok());
                let values: Vec<(String, String)> = rest.iter().filter_map(|v| v.split_once('=')).map(|(a, b)| (a.to_string(), b.to_string())).collect();
                let n = n.unwrap_or(1).saturating_sub(1);
                if shown.is_none_or(|s| s.page.forms.len() <= n) {
                    return ("このページに、そのフォームはありません".into(), false);
                }
                self.rt.cloud.browser.trail.clear();
                self.rt.cloud.browser.sink = Some(sink);
                self.browser_submit(ctx, n, &values);
            }
            ["open", n] => {
                let Some(link) = n.parse::<usize>().ok().and_then(|n| shown?.page.links.get(n.wrapping_sub(1)).cloned()) else { return ("そのリンクはありません".into(), false) };
                self.rt.cloud.browser.sink = Some(sink);
                self.browser_open(ctx, &link.1);
            }
            ["-u", who, url] | [url, "-u", who] => {
                let Some((user, password)) = who.split_once(':') else { return (USAGE.into(), false) };
                let b = &mut self.rt.cloud.browser;
                (b.sink, b.auto) = (Some(sink), Some(Auto { user: user.into(), password: password.into(), used: 0 }));
                self.browse(ctx, url, None);
            }
            [url] if !url.starts_with('-') => {
                self.rt.cloud.browser.sink = Some(sink);
                self.browse(ctx, url, None);
            }
            _ => return (USAGE.into(), false),
        }
        (String::new(), self.rt.cloud.browser.busy)
    }

    /// `authenticator [add <account> <secret>]`
    pub(crate) fn codes_command(&mut self, ctx: &Ctx, words: &[&str]) -> String {
        if let ["add", account, secret] = words {
            if token::code(secret, 0).is_none() {
                return "キーは Base32 (A〜Z と 2〜7) で指定してください".into();
            }
            self.cloud.codes.insert(account.to_lowercase(), secret.to_string());
        }
        let now = self.clock(ctx.now) / 1000;
        let list: Vec<String> = self.cloud.codes.iter().map(|(a, s)| format!("{a}  {}  (あと {} 秒)", token::code(s, now).unwrap_or_default(), 30 - now.rem_euclid(30))).collect();
        if list.is_empty() { "登録されたアカウントはありません (authenticator add <アカウント> <キー>)".into() } else { list.join("\n") }
    }
}

/// What a step means, in the terms of the protocols.
pub fn explain(method: &str, url: &str) -> &'static str {
    let Ok(u) = Url::parse(url) else { return "" };
    let p = u.path();
    match p {
        _ if p.ends_with("/oauth2/v2.0/authorize") => "プロバイダへ案内された (OpenID Connect の認可要求)",
        _ if p.ends_with("/oauth2/v2.0/logout") => "プロバイダからもサインアウト",
        _ if p.ends_with("/saml2") => "プロバイダへ案内された (SAML の認証要求)",
        _ if p.ends_with("/login") && method == "POST" => "利用者とパスワードを送信",
        _ if p.ends_with("/SAS") => "多要素認証のコードを送信",
        _ if p.ends_with("/deviceauth") => "機器のコードを入力",
        super::login::OIDC_PATH => "認可コードを持ってサイトへ戻った (サイトは裏でトークンを受け取って確かめる)",
        super::login::SAML_PATH => "署名された SAML の応答を持ってサイトへ戻った",
        "/.swg/continue" => "SWG の警告を確認して続行",
        _ => "",
    }
}

/// What a query carries, for showing what a step was about.
pub fn details(url: &str) -> Vec<(String, String)> {
    Url::parse(url).ok().and_then(|u| u.query().map(|q| form(q.as_bytes()).into_iter().collect())).unwrap_or_default()
}
