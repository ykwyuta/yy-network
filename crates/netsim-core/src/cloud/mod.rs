//! Identity in the cloud: a provider in the manner of Microsoft Entra ID
//! (OpenID Connect, OAuth 2.0, SAML 2.0, conditional access), web sites that
//! send people there, the synchronisation from a directory at home, and a
//! small browser to walk through all of it.

pub mod browser;
pub mod html;
pub mod idp;
pub mod login;
pub mod sync;
pub(crate) mod token;

use crate::apps::{App, AppAction};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::proxy::Request;
use crate::resolver::AfterResolve;
use crate::tcp::ConnKey;
use crate::terminal::CommandSink;
use crate::web::WebRequest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What to do with the answer to a request of our own.
#[derive(Clone, Debug)]
pub(crate) enum Then {
    Browser,
    /// The provider's answer to the code somebody came back with.
    Token { conn: ConnKey, login: login::Started },
    Keys { conn: ConnKey, login: login::Started, token: String },
    Metadata { conn: ConnKey, login: login::Started, response: String },
    Sync,
    Join(CommandSink, String),
}

/// Cloud settings of a device that are not those of the provider.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Cloud {
    /// The web site here sends people to a provider.
    #[serde(skip_serializing_if = "login::Sso::is_default")]
    pub sso: login::Sso,
    /// A directory hands its accounts to a provider.
    #[serde(skip_serializing_if = "sync::Sync::is_default")]
    pub sync: sync::Sync,
    /// This device is registered with a provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub joined: Option<Joined>,
    /// The authenticator app: account → secret.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub codes: BTreeMap<String, String>,
}

impl Cloud {
    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Joined {
    pub host: String,
    pub tenant: String,
    pub user: String,
    pub id: String,
    pub key: String,
}

#[derive(Debug, Default)]
pub struct CloudRuntime {
    pub(crate) fetched: Vec<(Then, Result<Vec<u8>, String>)>,
    pub idp: idp::IdpRuntime,
    pub login: login::LoginRuntime,
    pub browser: browser::Browser,
    pub sync: sync::SyncRuntime,
}

/// The answer of a web server, taken apart.
#[derive(Clone, Debug, Default)]
pub(crate) struct Reply {
    pub status: u16,
    pub line: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn parse(raw: &[u8]) -> Option<Reply> {
        let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&raw[..end]).into_owned();
        let mut lines = head.lines();
        let line = lines.next()?.to_string();
        let status = line.split_whitespace().nth(1)?.parse().ok()?;
        let headers = lines.filter_map(|l| l.split_once(':')).map(|(a, b)| (a.to_ascii_lowercase(), b.trim().to_string())).collect();
        Some(Reply { status, line, headers, body: raw[end + 4..].to_vec() })
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|h| h.0 == name).map(|h| h.1.as_str())
    }
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }
}

pub(crate) type Form = BTreeMap<String, String>;

pub(crate) fn form(data: &[u8]) -> Form {
    url::form_urlencoded::parse(data).into_owned().collect()
}

pub(crate) fn encode(list: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(list).finish()
}

pub(crate) fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub(crate) fn reply(status: &str, headers: &[String], kind: &str, body: &str) -> Vec<u8> {
    let more: String = headers.iter().map(|h| format!("{h}\r\n")).collect();
    format!("HTTP/1.1 {status}\r\nContent-Type: {kind}\r\n{more}Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

pub(crate) fn redirect(to: &str, headers: &[String]) -> Vec<u8> {
    let to: String = to.chars().filter(|c| !c.is_control()).collect();
    let all: Vec<String> = std::iter::once(format!("Location: {to}")).chain(headers.iter().cloned()).collect();
    reply("302 Found", &all, "text/html; charset=utf-8", "")
}

pub(crate) fn page(status: &str, headers: &[String], title: &str, inside: &str) -> Vec<u8> {
    let body = format!("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{0}</title><style>body{{font-family:sans-serif;background:#eef2f7;margin:3em}}\
main{{background:#fff;max-width:28em;padding:2em;border-radius:6px;box-shadow:0 2px 8px #0003}}input{{display:block;margin:.4em 0 1em;padding:.5em;width:100%;box-sizing:border-box}}button{{padding:.5em 2em}}</style></head>\
<body><main><h1>{0}</h1>{inside}</main></body></html>", escape(title));
    reply(status, headers, "text/html; charset=utf-8", &body)
}

/// A page that sends its form at once.
pub(crate) fn post_page(action: &str, fields: &[(&str, &str)], headers: &[String]) -> Vec<u8> {
    let inputs: String = fields.iter().map(|(k, v)| format!("<input type=\"hidden\" name=\"{k}\" value=\"{}\">", escape(v))).collect();
    let body = format!("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>移動しています</title></head><body onload=\"document.forms[0].submit()\"><form method=\"post\" action=\"{}\">{inputs}<button>続ける</button></form></body></html>", escape(action));
    reply("200 OK", headers, "text/html; charset=utf-8", &body)
}

/// Seconds since 1970 as in XML.
pub(crate) fn iso(unix: i64) -> String {
    let (y, m, d, h, min, s) = crate::manage::civil(unix);
    format!("{y}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

/// Something nobody can guess.
pub(crate) fn secret() -> String {
    token::url64(&crate::crypt::random_key())
}

impl IpNode {
    /// Ask a web server for something; `then` says what the answer is for.
    pub(crate) fn fetch(&mut self, ctx: &mut Ctx, mut request: WebRequest, then: Then) {
        request.corporate_ca = self.corporate_ca;
        request.then = Some(then.clone());
        let host = request.connect_to().0;
        let text = self.run_target(ctx, &host, AfterResolve::Web { request, notify: None });
        if text.contains("DNSサーバが設定されていません") || text.contains("宛先が空です") {
            self.rt.cloud.fetched.push((then, Err(text.trim().into())));
        }
    }

    /// Look at the answers that came in.
    pub(crate) fn cloud_run(&mut self, ctx: &mut Ctx) {
        for _ in 0..8 {
            let list = std::mem::take(&mut self.rt.cloud.fetched);
            if list.is_empty() {
                return;
            }
            for (then, result) in list {
                let reply = result.and_then(|r| Reply::parse(&r).ok_or_else(|| "応答を読み取れません".to_string()));
                match then {
                    Then::Browser => self.browser_reply(ctx, reply),
                    Then::Token { .. } | Then::Keys { .. } | Then::Metadata { .. } => self.login_reply(ctx, then, reply),
                    Then::Sync => self.sync_reply(ctx, reply),
                    Then::Join(sink, host) => self.join_reply(ctx, sink, &host, reply),
                }
            }
        }
    }

    pub(crate) fn cloud_tick(&mut self, ctx: &mut Ctx) {
        self.cloud_run(ctx);
        self.sync_tick(ctx);
        self.idp_tick(ctx);
        self.login_tick(ctx);
    }

    /// Does the web server here do more than show its page?
    pub(crate) fn special_site(&self) -> bool {
        self.tenant.enabled || self.cloud.sso.enabled || self.linux.files.keys().any(|f| f.starts_with("www/"))
    }

    /// A request to our web server. None: the answer comes later.
    pub(crate) fn site(&mut self, ctx: &mut Ctx, key: ConnKey, r: &Request, https: bool) -> Option<Vec<u8>> {
        if self.tenant.enabled && (r.host.eq_ignore_ascii_case(&self.tenant.host) || !self.cloud.sso.enabled) {
            return Some(self.idp_serve(ctx, key.2, r, https));
        }
        let mut extra = vec![];
        if self.cloud.sso.enabled {
            match self.login_gate(ctx, key, r, https) {
                login::Gate::Reply(b) => return Some(b),
                login::Gate::Wait => return None,
                login::Gate::Pass(who) => extra.extend([("ログインしている人", format!("{} ({})", who.full_name, who.name)), ("グループ", who.groups.join(", ")), ("確認のしかた", who.how.clone())]),
            }
        }
        let path = r.path.split(['?', '#']).next().unwrap_or("/");
        let name = url::form_urlencoded::parse(format!("x={path}").as_bytes()).next().map_or(String::new(), |x| x.1.into_owned());
        if let Some(f) = self.linux.files.get(&format!("www{name}")).filter(|_| r.method == "GET") {
            let data = crate::blob::unpack(f);
            let kind = match name.rsplit_once('.').map_or("", |x| x.1) {
                "html" | "htm" => "text/html; charset=utf-8",
                "txt" | "csv" | "md" => "text/plain; charset=utf-8",
                "png" => "image/png",
                "pdf" => "application/pdf",
                "zip" => "application/zip",
                _ => "application/octet-stream",
            };
            let mut b = format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", data.len()).into_bytes();
            b.extend(data);
            return Some(b);
        }
        if !r.body.is_empty() {
            extra.push(("受け取った本文", String::from_utf8_lossy(&r.body).into_owned()));
        }
        let method = if r.method == "PUT" { "POST" } else { &r.method };
        Some(crate::apps::http_response(&ctx.dev_name, key.0, key.2, &format!("{method} {} HTTP/1.1", r.path), &self.services.http_message, &crate::fmt_time(ctx.now), &extra))
    }

    /// Answer a request that had to wait.
    pub(crate) fn site_answer(&mut self, ctx: &mut Ctx, key: ConnKey, response: Vec<u8>) {
        if matches!(self.rt.conns.get(&key), Some((_, App::ProxyFront(_)))) {
            return self.swg_answer(ctx, key, response);
        }
        let Some((mut conn, mut app)) = self.rt.conns.remove(&key) else { return };
        if let App::Web(w) = &mut app {
            for a in w.respond(key, response) {
                match a {
                    AppAction::Write(d) => conn.write(&d),
                    AppAction::Close => conn.close(),
                    AppAction::Log(t) => ctx.log(Layer::App, t),
                    _ => {}
                }
            }
        }
        self.rt.conns.insert(key, (conn, app));
        self.poll_conn(ctx, key);
    }

    pub(crate) fn cloud_command(&mut self, ctx: &mut Ctx, sink: CommandSink, words: &[&str]) -> Option<(String, bool)> {
        match words {
            ["browser" | "browse", args @ ..] => Some(self.browser_command(ctx, sink, args)),
            ["authenticator", args @ ..] => Some((self.codes_command(ctx, args), false)),
            ["entra", args @ ..] => Some(self.join_command(ctx, sink, args)),
            ["dsregcmd", ..] => Some(self.join_command(ctx, sink, &["status"])),
            ["show", "signin" | "signins" | "idp", ..] => Some((self.show_idp(), false)),
            ["show", "sync", ..] => Some((self.show_sync(), false)),
            ["show", "swg", ..] => Some((self.show_swg(), false)),
            _ => None,
        }
    }
}
