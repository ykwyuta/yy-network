//! The provider: accounts, applications, rules, and the pages and endpoints
//! people and programs use.

use super::token::{self, Signer};
use super::{encode, escape, form, iso, page, post_page, redirect, reply, secret, Form};
use crate::addr::Ipv4Cidr;
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::proxy::Request;
use crate::{fmt_time, SimTime, SEC};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::net::IpAddr;

const CODE_TIME: SimTime = 600 * SEC;
const SESSION_TIME: SimTime = 24 * 3600 * SEC;
const LOCK_TIME: SimTime = 60 * SEC;
pub(crate) const PRT_HEADER: &str = "x-ms-RefreshTokenCredential";
pub(crate) const RESTRICT: &str = "Restrict-Access-To-Tenants";
pub(crate) const CLAIM_NAME: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";
pub(crate) const CLAIM_SHOWN: &str = "http://schemas.microsoft.com/identity/claims/displayname";
pub(crate) const CLAIM_GROUPS: &str = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Tenant {
    pub enabled: bool,
    /// The name people are sent to.
    pub host: String,
    /// What stands behind the @ of the accounts.
    pub domain: String,
    pub id: String,
    pub users: Vec<CloudUser>,
    pub apps: Vec<CloudApp>,
    pub policies: Vec<Access>,
    /// Places the policies may trust.
    pub trusted: Vec<Ipv4Cidr>,
    pub devices: Vec<CloudDevice>,
    /// A directory that brings this may hand us its accounts.
    pub sync_key: String,
    /// Wrong passwords until an account is locked for a while; 0: never.
    pub lockout: u8,
}

impl Default for Tenant {
    fn default() -> Self {
        Tenant {
            enabled: false, host: "login.cloud.test".into(), domain: "corp.example".into(), id: "7d3c1f0a-52e4-4b8e-9c61-2f6d8a90b417".into(),
            users: vec![], apps: vec![], policies: vec![], trusted: vec![], devices: vec![], sync_key: "sync-key".into(), lockout: 10,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CloudUser {
    /// Without the domain.
    pub name: String,
    pub password: String,
    /// Instead of the password, from a directory: "iterations:salt:hash".
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hash: String,
    pub full_name: String,
    pub groups: Vec<String>,
    pub disabled: bool,
    /// The secret of the authenticator app; empty: none registered.
    pub secret: String,
    pub synced: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CloudApp {
    pub name: String,
    pub client_id: String,
    /// Empty: a public client, which needs PKCE.
    pub secret: String,
    /// Where people may be sent back to.
    pub redirects: Vec<String>,
    /// SAML: what the site calls itself; empty: OpenID Connect.
    pub entity: String,
    /// Who may use it (people or groups); empty: everybody.
    pub allowed: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Place {
    #[default]
    Anywhere,
    Trusted,
    Untrusted,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Demand {
    #[default]
    Mfa,
    Device,
    MfaOrDevice,
    Block,
}

impl Place {
    pub const ALL: [Place; 3] = [Place::Anywhere, Place::Untrusted, Place::Trusted];
    pub fn name(&self) -> &'static str {
        match self {
            Place::Anywhere => "どこからでも",
            Place::Trusted => "信頼できる場所から",
            Place::Untrusted => "信頼できる場所の外から",
        }
    }
}

impl Demand {
    pub const ALL: [Demand; 4] = [Demand::Mfa, Demand::Device, Demand::MfaOrDevice, Demand::Block];
    pub fn name(&self) -> &'static str {
        match self {
            Demand::Mfa => "多要素認証を求める",
            Demand::Device => "準拠した登録済みの機器を求める",
            Demand::MfaOrDevice => "多要素認証か登録済みの機器を求める",
            Demand::Block => "拒否する",
        }
    }
}

/// Conditional access: who, for what, from where, and what then.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Access {
    pub name: String,
    pub enabled: bool,
    /// People or groups; empty: everybody.
    pub users: Vec<String>,
    pub except: Vec<String>,
    /// Names of applications; empty: all.
    pub apps: Vec<String>,
    pub place: Place,
    pub demand: Demand,
}

impl Default for Access {
    fn default() -> Self {
        Access { name: "多要素認証".into(), enabled: true, users: vec![], except: vec![], apps: vec![], place: Place::Anywhere, demand: Demand::Mfa }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CloudDevice {
    pub id: String,
    pub name: String,
    pub user: String,
    pub compliant: bool,
    pub key: String,
}

impl Tenant {
    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }
    pub fn upn(&self, name: &str) -> String {
        format!("{name}@{}", self.domain)
    }
    fn user(&self, login: &str) -> Option<&CloudUser> {
        let (name, domain) = login.trim().split_once('@')?;
        self.users.iter().find(|u| domain.eq_ignore_ascii_case(&self.domain) && u.name.eq_ignore_ascii_case(name))
    }
    fn app(&self, id: &str) -> Option<&CloudApp> {
        self.apps.iter().find(|a| !a.client_id.is_empty() && a.client_id == id || !a.entity.is_empty() && a.entity == id)
    }
    pub(crate) fn issuer(&self) -> String {
        format!("https://{}/{}/v2.0", self.host, self.id)
    }
    /// The same number for the same thing, like the identifiers of Entra.
    fn number(&self, what: &str) -> String {
        let h: String = crate::crypt::sha256(&[self.id.as_bytes(), what.as_bytes()])[..16].iter().map(|b| format!("{b:02x}")).collect();
        format!("{}-{}-4{}-a{}-{}", &h[..8], &h[8..12], &h[13..16], &h[17..20], &h[20..32])
    }
}

fn belongs(list: &[String], u: &CloudUser, upn: &str) -> bool {
    list.iter().any(|x| x.eq_ignore_ascii_case(&u.name) || x.eq_ignore_ascii_case(upn) || u.groups.iter().any(|g| g.eq_ignore_ascii_case(x)))
}

/// What came of somebody's attempt.
#[derive(Clone, Debug)]
pub struct SignIn {
    pub time: SimTime,
    pub user: String,
    pub app: String,
    pub from: IpAddr,
    pub ok: bool,
    pub text: String,
    /// The rules that applied.
    pub rules: Vec<String>,
}

#[derive(Clone, Debug)]
struct Session {
    user: String,
    mfa: bool,
    device: Option<String>,
    until: SimTime,
}

#[derive(Clone, Debug)]
enum Goal {
    Oidc { redirect: String, state: String, nonce: String, scope: String, challenge: String, post: bool },
    Saml { acs: String, relay: String, request: String },
    Device(String),
    Home,
}

/// Somebody on the way through the pages.
#[derive(Clone, Debug)]
struct Flow {
    app: String,
    goal: Goal,
    user: Option<String>,
    /// The person typed a password or comes with a session.
    mfa: bool,
    device: Option<String>,
    /// The tenants a proxy allows.
    tenants: Option<String>,
    /// A secret that is being registered.
    register: Option<String>,
    until: SimTime,
}

#[derive(Clone, Debug)]
struct Grant {
    user: String,
    app: String,
    redirect: String,
    nonce: String,
    scope: String,
    challenge: String,
    mfa: bool,
    until: SimTime,
}

#[derive(Clone, Debug)]
struct DeviceCode {
    app: String,
    scope: String,
    code: String,
    /// Who agreed.
    user: Option<(String, bool)>,
    until: SimTime,
}

#[derive(Debug, Default)]
pub struct IdpRuntime {
    signer: Option<Signer>,
    sessions: BTreeMap<String, Session>,
    flows: BTreeMap<String, Flow>,
    codes: BTreeMap<String, Grant>,
    refresh: BTreeMap<String, Grant>,
    devices: BTreeMap<String, DeviceCode>,
    failures: BTreeMap<String, (u8, SimTime)>,
    pub log: VecDeque<SignIn>,
}

/// The number Entra gives an error, and what it means.
struct Problem(u32, String);

fn problem(n: u32, text: impl Into<String>) -> Problem {
    Problem(n, text.into())
}

fn json(status: &str, v: &Value) -> Vec<u8> {
    reply(status, &[], "application/json; charset=utf-8", &v.to_string())
}

/// What a program gets when something is wrong.
fn refused(error: &str, p: &Problem) -> Vec<u8> {
    let status = if matches!(p.0, 7_000_215 | 700_016) { "401 Unauthorized" } else { "400 Bad Request" };
    json(status, &json!({"error": error, "error_description": format!("AADSTS{}: {}", p.0, p.1), "error_codes": [p.0]}))
}

fn cookie<'a>(r: &'a Request, name: &str) -> Option<&'a str> {
    r.header("Cookie")?.split(';').filter_map(|c| c.trim().split_once('=')).find(|c| c.0 == name).map(|c| c.1)
}

impl IpNode {
    pub(crate) fn idp_tick(&mut self, ctx: &mut Ctx) {
        let (rt, now) = (&mut self.rt.cloud.idp, ctx.now);
        rt.sessions.retain(|_, s| s.until > now);
        rt.flows.retain(|_, s| s.until > now);
        rt.codes.retain(|_, s| s.until > now);
        rt.devices.retain(|_, s| s.until > now);
    }

    fn signer(&mut self) -> Option<&Signer> {
        if self.rt.cloud.idp.signer.is_none() {
            self.rt.cloud.idp.signer = Signer::new(&self.tenant.host);
        }
        self.rt.cloud.idp.signer.as_ref()
    }

    fn sign_in_log(&mut self, ctx: &mut Ctx, from: IpAddr, user: &str, app: &str, rules: Vec<String>, result: Result<&str, &Problem>) {
        let (ok, text) = match result {
            Ok(t) => (true, t.to_string()),
            Err(p) => (false, format!("{} (AADSTS{})", p.1, p.0)),
        };
        let app = self.tenant.app(app).map_or(app.to_string(), |a| a.name.clone());
        ctx.log(Layer::App, format!("クラウドID: {user} が {from} から「{app}」へ: {text}"));
        if !ok {
            ctx.notice(4, "SIGNIN", format!("{user} のサインインを拒否 ({from}): {text}"));
        }
        let log = &mut self.rt.cloud.idp.log;
        log.push_back(SignIn { time: ctx.now, user: user.into(), app, from, ok, text, rules });
        if log.len() > 500 {
            log.pop_front();
        }
    }

    pub(crate) fn idp_serve(&mut self, ctx: &mut Ctx, from: IpAddr, r: &Request, https: bool) -> Vec<u8> {
        let (path, query) = r.path.split_once('?').unwrap_or((&r.path, ""));
        if !https {
            return redirect(&format!("https://{}{}", self.tenant.host, r.path), &[]);
        }
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        let t = &self.tenant;
        match parts[..] {
            [] => return self.begin(ctx, from, r, "", Goal::Home, false),
            ["common", "oauth2", "deviceauth"] => return self.device_page(ctx, from, r, query),
            ["oidc", "userinfo"] | ["v1.0", ..] => return self.graph(&parts, r, ctx.now),
            [x, ..] if x != t.id && !x.eq_ignore_ascii_case(&t.domain) && !matches!(x, "common" | "organizations") => {
                return page("404 Not Found", &[], "サインイン", &format!("<p>AADSTS90002: テナント「{}」はありません。</p>", escape(x)));
            }
            _ => {}
        }
        let base = format!("https://{}/{}", t.host, t.id);
        let data: Form = form(if r.method == "POST" { &r.body } else { query.as_bytes() });
        match parts[1..] {
            ["v2.0", ".well-known", "openid-configuration"] => json("200 OK", &json!({
                "issuer": t.issuer(), "authorization_endpoint": format!("{base}/oauth2/v2.0/authorize"), "token_endpoint": format!("{base}/oauth2/v2.0/token"),
                "device_authorization_endpoint": format!("{base}/oauth2/v2.0/devicecode"), "end_session_endpoint": format!("{base}/oauth2/v2.0/logout"),
                "userinfo_endpoint": format!("https://{}/oidc/userinfo", t.host), "jwks_uri": format!("{base}/discovery/v2.0/keys"),
                "response_types_supported": ["code"], "response_modes_supported": ["query", "form_post"], "subject_types_supported": ["pairwise"],
                "id_token_signing_alg_values_supported": ["ES256"], "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["openid", "profile", "email", "offline_access"], "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            })),
            ["discovery", "v2.0", "keys"] => {
                let keys = self.signer().map_or(Value::Null, Signer::jwks);
                json("200 OK", &keys)
            }
            ["federationmetadata", "2007-06", "federationmetadata.xml"] => {
                let cert = self.signer().map_or(String::new(), |s| crate::mail::base64(&s.cert));
                let t = &self.tenant;
                let x = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{0}\"><IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><KeyDescriptor use=\"signing\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"{base}/saml2\"/><SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"{base}/saml2\"/></IDPSSODescriptor></EntityDescriptor>", saml_issuer(t));
                reply("200 OK", &[], "application/samlmetadata+xml", &x)
            }
            ["oauth2", "v2.0", "authorize"] => self.authorize(ctx, from, r, &data),
            ["saml2"] => self.saml_request(ctx, from, r, &data),
            ["oauth2", "v2.0", "token"] if r.method == "POST" => self.token(ctx, from, r, &data),
            ["oauth2", "v2.0", "devicecode"] if r.method == "POST" => self.device_code(ctx, &data),
            ["oauth2", "v2.0", "logout"] => {
                if let Some(c) = cookie(r, "ESTSAUTH") {
                    self.rt.cloud.idp.sessions.remove(c);
                }
                let gone = ["Set-Cookie: ESTSAUTH=; Path=/; Max-Age=0; Secure; HttpOnly".to_string()];
                match data.get("post_logout_redirect_uri").filter(|u| self.known_site(u)) {
                    Some(u) => redirect(u, &gone),
                    None => page("200 OK", &gone, "サインアウトしました", "<p>このウィンドウを閉じてください。</p>"),
                }
            }
            ["login"] if r.method == "POST" => self.login_form(ctx, from, r, &data),
            ["SAS"] if r.method == "POST" => self.mfa_form(ctx, from, &data),
            ["provision"] if r.method == "POST" => self.provision(ctx, from, r),
            ["register"] if r.method == "POST" => self.register_device(ctx, from, &data),
            _ => page("404 Not Found", &[], "見つかりません", "<p>このページはありません。</p>"),
        }
    }

    /// Does an address belong to one of our applications?
    fn known_site(&self, u: &str) -> bool {
        let origin = |u: &str| url::Url::parse(u).ok().map(|u| u.origin());
        origin(u).is_some_and(|o| self.tenant.apps.iter().flat_map(|a| &a.redirects).any(|r| origin(r) == Some(o.clone())))
    }

    // --- the pages -------------------------------------------------------------------

    fn authorize(&mut self, ctx: &mut Ctx, from: IpAddr, r: &Request, q: &Form) -> Vec<u8> {
        let get = |k: &str| q.get(k).cloned().unwrap_or_default();
        let (id, back) = (get("client_id"), get("redirect_uri"));
        let wrong = match self.tenant.app(&id).filter(|a| a.entity.is_empty()) {
            None => Some(problem(700_016, format!("アプリケーション「{id}」はこのテナントにありません"))),
            // (never send anybody to an address that is not on the list)
            Some(a) if !a.redirects.contains(&back) => Some(problem(50011, format!("戻り先 {back} は、アプリ「{}」に登録されたリダイレクト URI と一致しません", a.name))),
            Some(_) if get("response_type") != "code" => Some(problem(70005, "response_type は code だけに対応しています")),
            Some(a) if a.secret.is_empty() && get("code_challenge").is_empty() => Some(problem(9_002_325, "公開クライアントには PKCE が必要です")),
            Some(_) if !get("code_challenge").is_empty() && get("code_challenge_method") != "S256" => Some(problem(501_491, "code_challenge_method は S256 だけに対応しています")),
            Some(_) => None,
        };
        if let Some(p) = wrong {
            self.sign_in_log(ctx, from, "-", &id, vec![], Err(&p));
            return trouble(&p);
        }
        let goal = Goal::Oidc { redirect: back, state: get("state"), nonce: get("nonce"), scope: get("scope"), challenge: get("code_challenge"), post: get("response_mode") == "form_post" };
        self.begin(ctx, from, r, &id, goal, get("prompt") == "login")
    }

    fn saml_request(&mut self, ctx: &mut Ctx, from: IpAddr, r: &Request, q: &Form) -> Vec<u8> {
        let raw = q.get("SAMLRequest").and_then(|s| crate::mail::unbase64(s)).unwrap_or_default();
        let xml = if r.method == "GET" { miniz_oxide::inflate::decompress_to_vec_with_limit(&raw, 65536).unwrap_or_default() } else { raw };
        let xml = String::from_utf8_lossy(&xml).into_owned();
        let entity = xml.split_once("Issuer").and_then(|x| x.1.split_once('>')).and_then(|x| x.1.split('<').next()).unwrap_or("").trim().to_string();
        let attribute = |n: &str| xml.split_once(&format!(" {n}=\"")).and_then(|x| x.1.split('"').next()).unwrap_or("").to_string();
        let asked = attribute("AssertionConsumerServiceURL");
        let wrong = match self.tenant.app(&entity).filter(|a| !a.entity.is_empty()) {
            _ if entity.is_empty() => Some(problem(75005, "SAML の要求を読み取れません")),
            None => Some(problem(700_016, format!("識別子「{entity}」のアプリケーションはこのテナントにありません"))),
            Some(a) if !asked.is_empty() && !a.redirects.contains(&asked) => Some(problem(50011, format!("応答 URL {asked} は、アプリ「{}」に登録されたものと一致しません", a.name))),
            Some(_) => None,
        };
        if let Some(p) = wrong {
            self.sign_in_log(ctx, from, "-", &entity, vec![], Err(&p));
            return trouble(&p);
        }
        let acs = if asked.is_empty() { self.tenant.app(&entity).and_then(|a| a.redirects.first().cloned()).unwrap_or_default() } else { asked };
        let goal = Goal::Saml { acs, relay: q.get("RelayState").cloned().unwrap_or_default(), request: attribute("ID") };
        self.begin(ctx, from, r, &entity, goal, false)
    }

    /// The first page: who is it?
    fn begin(&mut self, ctx: &mut Ctx, from: IpAddr, r: &Request, app: &str, goal: Goal, again: bool) -> Vec<u8> {
        let mut f = Flow { app: app.into(), goal, user: None, mfa: false, device: None, tenants: r.header(RESTRICT).map(str::to_string), register: None, until: ctx.now + CODE_TIME };
        if let Some(s) = cookie(r, "ESTSAUTH").and_then(|c| self.rt.cloud.idp.sessions.get(c)).filter(|_| !again) {
            (f.user, f.mfa, f.device) = (Some(s.user.clone()), s.mfa, s.device.clone());
        }
        // a registered device vouches for the person who uses it
        if let Some((d, user)) = r.header(PRT_HEADER).and_then(|t| self.device_of(ctx, t)) {
            f.device = Some(d);
            if f.user.is_none() && !again {
                f.user = Some(user);
            }
        }
        let id = secret();
        self.rt.cloud.idp.flows.insert(id.clone(), f);
        self.advance(ctx, from, &id)
    }

    fn device_of(&self, ctx: &Ctx, jwt: &str) -> Option<(String, String)> {
        let id = token::peek(jwt)?.1["device_id"].as_str()?.to_string();
        let d = self.tenant.devices.iter().find(|d| d.id == id)?;
        let c = token::open_shared(&d.key, jwt)?;
        let age = self.clock(ctx.now) / 1000 - c["iat"].as_i64()?;
        (age.abs() < 300).then(|| (d.id.clone(), d.user.clone()))
    }

    /// The next page for somebody, or the way back to the application.
    fn advance(&mut self, ctx: &mut Ctx, from: IpAddr, id: &str) -> Vec<u8> {
        let Some(f) = self.rt.cloud.idp.flows.get(id).cloned() else { return trouble(&problem(50196, "手続きの期限が切れました。はじめからやり直してください")) };
        let Some(upn) = &f.user else { return self.login_page(id, "") };
        let (rules, result) = self.decide(&f, upn, from);
        match result {
            Ok(()) => {}
            Err(Problem(50076, _)) => return self.mfa_page(id, upn, ""),
            Err(p) => {
                self.sign_in_log(ctx, from, upn, &f.app, rules, Err(&p));
                self.rt.cloud.idp.flows.remove(id);
                return trouble(&p);
            }
        }
        self.rt.cloud.idp.flows.remove(id);
        let how = match (f.mfa, &f.device) {
            (true, _) => "成功 (多要素認証)",
            (_, Some(_)) => "成功 (登録済みの機器)",
            _ => "成功",
        };
        self.sign_in_log(ctx, from, upn, &f.app, rules, Ok(how));
        let session = secret();
        self.rt.cloud.idp.sessions.insert(session.clone(), Session { user: upn.clone(), mfa: f.mfa, device: f.device.clone(), until: ctx.now + SESSION_TIME });
        let cookies = [format!("Set-Cookie: ESTSAUTH={session}; Path=/; Secure; HttpOnly")];
        match &f.goal {
            Goal::Home => self.home(upn, &cookies),
            Goal::Device(code) => {
                if let Some(d) = self.rt.cloud.idp.devices.values_mut().find(|d| d.code == *code) {
                    d.user = Some((upn.clone(), f.mfa));
                }
                page("200 OK", &cookies, "機器にサインインしました", "<p>このウィンドウを閉じて、機器に戻ってください。</p>")
            }
            Goal::Oidc { redirect: to, state, nonce, scope, challenge, post } => {
                let code = secret();
                let g = Grant { user: upn.clone(), app: f.app.clone(), redirect: to.clone(), nonce: nonce.clone(), scope: scope.clone(), challenge: challenge.clone(), mfa: f.mfa, until: ctx.now + CODE_TIME };
                self.rt.cloud.idp.codes.insert(code.clone(), g);
                if *post {
                    return post_page(to, &[("code", &code), ("state", state)], &cookies);
                }
                redirect(&format!("{to}{}{}", if to.contains('?') { '&' } else { '?' }, encode(&[("code", &code), ("state", state)])), &cookies)
            }
            Goal::Saml { acs, relay, request } => {
                let now = self.clock(ctx.now) / 1000;
                self.signer();
                let x = self.rt.cloud.idp.signer.as_ref().and_then(|s| assertion(&self.tenant, s, now, upn, &f.app, acs, request, f.mfa)).unwrap_or_default();
                post_page(acs, &[("SAMLResponse", &crate::mail::base64(x.as_bytes())), ("RelayState", relay)], &cookies)
            }
        }
    }

    /// Whether somebody may go on, and the rules that say so.
    fn decide(&self, f: &Flow, upn: &str, from: IpAddr) -> (Vec<String>, Result<(), Problem>) {
        let t = &self.tenant;
        if let Some(list) = f.tenants.as_ref().filter(|l| !l.split(',').any(|x| x.trim().eq_ignore_ascii_case(&t.domain) || x.trim() == t.id)) {
            return (vec![], Err(problem(500_021, format!("このネットワークから使えるテナントは {list} だけです"))));
        }
        let Some(u) = t.user(upn) else { return (vec![], Err(problem(50034, "この利用者はテナントにいません"))) };
        if u.disabled {
            return (vec![], Err(problem(50057, "アカウントは無効にされています")));
        }
        let app = t.app(&f.app);
        if let Some(a) = app.filter(|a| !a.allowed.is_empty() && !belongs(&a.allowed, u, upn)) {
            return (vec![], Err(problem(50105, format!("アプリ「{}」は、この利用者に割り当てられていません", a.name))));
        }
        let inside = matches!(from, IpAddr::V4(a) if t.trusted.iter().any(|n| n.contains(a)));
        let good_device = f.device.as_ref().is_some_and(|d| t.devices.iter().any(|x| x.id == *d && x.compliant));
        let (mut rules, mut mfa, mut denied) = (vec![], false, None);
        for p in t.policies.iter().filter(|p| p.enabled) {
            let place = match p.place {
                Place::Anywhere => true,
                Place::Trusted => inside,
                Place::Untrusted => !inside,
            };
            let what = p.apps.is_empty() || app.is_some_and(|a| p.apps.iter().any(|x| x.eq_ignore_ascii_case(&a.name)));
            if !place || !what || !p.users.is_empty() && !belongs(&p.users, u, upn) || belongs(&p.except, u, upn) {
                continue;
            }
            rules.push(format!("{}: {}", p.name, p.demand.name()));
            match p.demand {
                Demand::Block => denied = Some(problem(53003, format!("条件付きアクセス「{}」により、アクセスは拒否されました", p.name))),
                Demand::Device if !good_device && denied.is_none() => denied = Some(problem(53000, format!("条件付きアクセス「{}」: この機器は登録されていないか、組織の決まりに準拠していません", p.name))),
                Demand::Mfa => mfa = true,
                Demand::MfaOrDevice => mfa |= !good_device,
                Demand::Device => {}
            }
        }
        match denied {
            Some(p) => (rules, Err(p)),
            None if mfa && !f.mfa => (rules, Err(problem(50076, "多要素認証が必要です"))),
            None => (rules, Ok(())),
        }
    }

    fn login_page(&self, id: &str, error: &str) -> Vec<u8> {
        let app = self.rt.cloud.idp.flows.get(id).and_then(|f| self.tenant.app(&f.app)).map_or(String::new(), |a| format!("<p>「{}」を使うには、サインインしてください。</p>", escape(&a.name)));
        let error = if error.is_empty() { String::new() } else { format!("<p>⚠ {}</p>", escape(error)) };
        page("200 OK", &[], "サインイン", &format!("{app}{error}<form method=\"post\" action=\"/{}/login\"><input type=\"hidden\" name=\"flow\" value=\"{id}\"><label>利用者 (名前@{})</label><input name=\"loginfmt\"><label>パスワード</label><input type=\"password\" name=\"passwd\"><button>サインイン</button></form>", self.tenant.id, escape(&self.tenant.domain)))
    }

    fn mfa_page(&mut self, id: &str, upn: &str, error: &str) -> Vec<u8> {
        let has = self.tenant.user(upn).is_some_and(|u| !u.secret.is_empty());
        let mut text = if error.is_empty() { String::new() } else { format!("<p>⚠ {}</p>", escape(error)) };
        if has {
            text += "<p>認証アプリに表示されている 6 けたのコードを入力してください。</p>";
        } else if let Some(f) = self.rt.cloud.idp.flows.get_mut(id) {
            let s = f.register.get_or_insert_with(token::authenticator_secret).clone();
            let _ = write!(text, "<p>組織が追加の確認を求めています。認証アプリにこのキーを登録して、表示されたコードを入力してください。</p><p>キー: <code>{s}</code></p>");
        }
        page("200 OK", &[], if has { "本人の確認" } else { "認証アプリの登録" }, &format!("<p>{}</p>{text}<form method=\"post\" action=\"/{}/SAS\"><input type=\"hidden\" name=\"flow\" value=\"{id}\"><label>コード</label><input name=\"otc\"><button>確認</button></form>", escape(upn), self.tenant.id))
    }

    /// Check a password, and remember the wrong ones.
    fn password_ok(&mut self, ctx: &mut Ctx, login: &str, password: &str) -> Result<String, Problem> {
        let t = &self.tenant;
        let Some(u) = t.user(login) else { return Err(problem(50034, "アカウントが見つかりません")) };
        let upn = t.upn(&u.name);
        let (right, off) = (if u.hash.is_empty() { !u.password.is_empty() && u.password == password } else { super::sync::matches(&u.hash, password) }, u.disabled);
        let limit = t.lockout;
        let f = self.rt.cloud.idp.failures.entry(upn.clone()).or_default();
        if ctx.now >= f.1 + LOCK_TIME {
            f.0 = 0;
        }
        if limit > 0 && f.0 >= limit {
            return Err(problem(50053, "間違いが続いたため、アカウントを一時的にロックしています"));
        }
        if !right {
            *f = (f.0 + 1, ctx.now);
            return Err(problem(50126, "利用者かパスワードが違います"));
        }
        f.0 = 0;
        if off { Err(problem(50057, "アカウントは無効にされています")) } else { Ok(upn) }
    }

    fn login_form(&mut self, ctx: &mut Ctx, from: IpAddr, r: &Request, q: &Form) -> Vec<u8> {
        let get = |k: &str| q.get(k).cloned().unwrap_or_default();
        let (id, user) = (get("flow"), get("loginfmt"));
        let Some(app) = self.rt.cloud.idp.flows.get(&id).map(|f| f.app.clone()) else { return self.advance(ctx, from, &id) };
        match self.password_ok(ctx, &user, &get("passwd")) {
            Ok(upn) => {
                let device = r.header(PRT_HEADER).and_then(|t| self.device_of(ctx, t)).map(|d| d.0);
                if let Some(f) = self.rt.cloud.idp.flows.get_mut(&id) {
                    f.user = Some(upn);
                    f.device = device;
                }
                self.advance(ctx, from, &id)
            }
            Err(p) => {
                self.sign_in_log(ctx, from, &user, &app, vec![], Err(&p));
                self.login_page(&id, &format!("{} (AADSTS{})", p.1, p.0))
            }
        }
    }

    fn mfa_form(&mut self, ctx: &mut Ctx, from: IpAddr, q: &Form) -> Vec<u8> {
        let id = q.get("flow").cloned().unwrap_or_default();
        let Some((upn, new, app)) = self.rt.cloud.idp.flows.get(&id).and_then(|f| Some((f.user.clone()?, f.register.clone(), f.app.clone()))) else { return self.advance(ctx, from, &id) };
        let known = self.tenant.user(&upn).map(|u| u.secret.clone()).filter(|s| !s.is_empty());
        let Some(s) = known.clone().or(new) else { return self.advance(ctx, from, &id) };
        let (now, given) = (self.clock(ctx.now) / 1000, q.get("otc").map_or("", |c| c.trim()));
        if [-30, 0, 30].iter().any(|d| token::code(&s, now + d).as_deref() == Some(given)) {
            if known.is_none() {
                let name = upn.split('@').next().unwrap_or("").to_string();
                if let Some(u) = self.tenant.users.iter_mut().find(|u| u.name == name) {
                    u.secret = s;
                }
                ctx.log(Layer::App, format!("クラウドID: {upn} が認証アプリを登録"));
            }
            if let Some(f) = self.rt.cloud.idp.flows.get_mut(&id) {
                f.mfa = true;
            }
            return self.advance(ctx, from, &id);
        }
        self.sign_in_log(ctx, from, &upn, &app, vec![], Err(&problem(500_121, "多要素認証のコードが違います")));
        self.mfa_page(&id, &upn, "コードが違います。時計が合っているかも確かめてください (AADSTS500121)")
    }

    fn home(&self, upn: &str, cookies: &[String]) -> Vec<u8> {
        let Some(u) = self.tenant.user(upn) else { return trouble(&problem(50034, "この利用者はいません")) };
        let list: String = self.tenant.apps.iter().filter(|a| a.allowed.is_empty() || belongs(&a.allowed, u, upn)).filter_map(|a| {
            let at = url::Url::parse(a.redirects.first()?).ok()?.join("/").ok()?;
            Some(format!("<li><a href=\"{}\">{}</a></li>", escape(at.as_str()), escape(&a.name)))
        }).collect();
        page("200 OK", cookies, "マイアプリ", &format!("<p>{} ({})</p><ul>{list}</ul><p><a href=\"/{}/oauth2/v2.0/logout\">サインアウト</a></p>", escape(&u.full_name), escape(upn), self.tenant.id))
    }

    // --- for programs ------------------------------------------------------------------

    fn claims(&self, ctx: &Ctx, upn: &str, app: &str, mfa: bool) -> Option<Value> {
        let t = &self.tenant;
        let u = t.user(upn)?;
        let now = self.clock(ctx.now) / 1000;
        Some(json!({
            "iss": t.issuer(), "tid": t.id, "iat": now, "nbf": now, "exp": now + 3600, "ver": "2.0",
            "oid": t.number(&u.name.to_lowercase()), "sub": token::url64(&crate::crypt::sha256(&[app.as_bytes(), u.name.to_lowercase().as_bytes()])),
            "name": u.full_name, "preferred_username": upn, "groups": u.groups, "amr": if mfa { vec!["pwd", "mfa"] } else { vec!["pwd"] },
        }))
    }

    fn tokens(&mut self, ctx: &Ctx, g: &Grant) -> Vec<u8> {
        let Some(mut id) = self.claims(ctx, &g.user, &g.app, g.mfa) else { return refused("invalid_grant", &problem(50034, "この利用者はいません")) };
        let mut access = id.clone();
        id["aud"] = g.app.as_str().into();
        if !g.nonce.is_empty() {
            id["nonce"] = g.nonce.as_str().into();
        }
        access["aud"] = format!("https://{}", self.tenant.host).into();
        access["appid"] = g.app.as_str().into();
        access["scp"] = g.scope.as_str().into();
        let Some(s) = self.signer() else { return json("500 Internal Server Error", &Value::Null) };
        let mut out = json!({"token_type": "Bearer", "scope": g.scope, "expires_in": 3599, "access_token": s.jwt(&access)});
        let has = |x: &str| g.scope.split_whitespace().any(|s| s == x);
        if has("openid") {
            out["id_token"] = s.jwt(&id).into();
        }
        if has("offline_access") {
            let r = secret();
            out["refresh_token"] = r.as_str().into();
            self.rt.cloud.idp.refresh.insert(r, Grant { nonce: String::new(), until: ctx.now + SESSION_TIME * 90, ..g.clone() });
        }
        json("200 OK", &out)
    }

    fn token(&mut self, ctx: &mut Ctx, from: IpAddr, r: &Request, q: &Form) -> Vec<u8> {
        let get = |k: &str| q.get(k).cloned().unwrap_or_default();
        let basic = r.header("Authorization").and_then(|a| a.strip_prefix("Basic ")).and_then(crate::mail::unbase64).and_then(|b| String::from_utf8(b).ok());
        let (id, key) = basic.and_then(|b| b.split_once(':').map(|(a, b)| (a.to_string(), b.to_string()))).unwrap_or((get("client_id"), get("client_secret")));
        let Some(app) = self.tenant.app(&id).filter(|a| a.entity.is_empty()).cloned() else { return refused("unauthorized_client", &problem(700_016, format!("アプリケーション「{id}」はこのテナントにありません"))) };
        if !app.secret.is_empty() && key != app.secret {
            let p = problem(7_000_215, "クライアント シークレットが違います");
            self.sign_in_log(ctx, from, "-", &id, vec![], Err(&p));
            return refused("invalid_client", &p);
        }
        let flow = |g: &Grant| Flow { app: g.app.clone(), goal: Goal::Home, user: None, mfa: g.mfa, device: None, tenants: r.header(RESTRICT).map(str::to_string), register: None, until: 0 };
        match get("grant_type").as_str() {
            "authorization_code" => {
                let bad = |t: &str| refused("invalid_grant", &problem(70008, t));
                // (a code works once)
                let Some(g) = self.rt.cloud.idp.codes.remove(&get("code")) else { return bad("認可コードは使えないか、期限が切れています") };
                if g.app != app.client_id || g.redirect != get("redirect_uri") {
                    return bad("認可コードは、別のアプリか別の戻り先のために発行されたものです");
                }
                if !g.challenge.is_empty() && token::url64(&crate::crypt::sha256(&[get("code_verifier").as_bytes()])) != g.challenge {
                    return refused("invalid_grant", &problem(501_481, "code_verifier が、はじめの code_challenge と一致しません"));
                }
                self.tokens(ctx, &g)
            }
            "refresh_token" => {
                let Some(g) = self.rt.cloud.idp.refresh.get(&get("refresh_token")).filter(|g| g.app == app.client_id).cloned() else { return refused("invalid_grant", &problem(700_082, "更新トークンは使えません")) };
                match self.decide(&flow(&g), &g.user, from).1 {
                    Ok(()) => {
                        self.rt.cloud.idp.refresh.remove(&get("refresh_token"));
                        self.tokens(ctx, &g)
                    }
                    Err(p) => refused(if p.0 == 50076 { "interaction_required" } else { "invalid_grant" }, &p),
                }
            }
            "password" => {
                let user = get("username");
                let result = self.password_ok(ctx, &user, &get("password")).and_then(|upn| {
                    let g = Grant { user: upn.clone(), app: app.client_id.clone(), redirect: String::new(), nonce: String::new(), scope: get("scope"), challenge: String::new(), mfa: false, until: 0 };
                    self.decide(&flow(&g), &upn, from).1.map(|()| g)
                });
                self.sign_in_log(ctx, from, &user, &id, vec![], result.as_ref().map(|_| "成功 (パスワードを渡す方式)"));
                match result {
                    Ok(g) => self.tokens(ctx, &g),
                    Err(p) => refused(if p.0 == 50076 { "interaction_required" } else { "invalid_grant" }, &p),
                }
            }
            "client_credentials" => {
                if app.secret.is_empty() {
                    return refused("unauthorized_client", &problem(700_025, "公開クライアントはこの方式を使えません"));
                }
                let now = self.clock(ctx.now) / 1000;
                let c = json!({"iss": self.tenant.issuer(), "aud": format!("https://{}", self.tenant.host), "tid": self.tenant.id, "appid": app.client_id, "sub": self.tenant.number(&app.client_id), "roles": ["Directory.Read.All"], "iat": now, "nbf": now, "exp": now + 3600});
                let t = self.signer().map_or(String::new(), |s| s.jwt(&c));
                self.sign_in_log(ctx, from, "(アプリ自身)", &id, vec![], Ok("成功"));
                json("200 OK", &json!({"token_type": "Bearer", "expires_in": 3599, "access_token": t}))
            }
            "urn:ietf:params:oauth:grant-type:device_code" => match self.rt.cloud.idp.devices.get(&get("device_code")).filter(|d| d.app == app.client_id).cloned() {
                None => refused("expired_token", &problem(70020, "機器コードは使えないか、期限が切れています")),
                Some(DeviceCode { user: None, .. }) => refused("authorization_pending", &problem(70016, "まだ誰もコードを入力していません")),
                Some(d) => {
                    self.rt.cloud.idp.devices.remove(&get("device_code"));
                    let (user, mfa) = d.user.unwrap_or_default();
                    self.tokens(ctx, &Grant { user, app: d.app, redirect: String::new(), nonce: String::new(), scope: d.scope, challenge: String::new(), mfa, until: 0 })
                }
            },
            x => refused("unsupported_grant_type", &problem(70003, format!("grant_type「{x}」には対応していません"))),
        }
    }

    fn device_code(&mut self, ctx: &Ctx, q: &Form) -> Vec<u8> {
        let id = q.get("client_id").cloned().unwrap_or_default();
        if self.tenant.app(&id).is_none() {
            return refused("unauthorized_client", &problem(700_016, format!("アプリケーション「{id}」はこのテナントにありません")));
        }
        let long = secret();
        let code: String = crate::crypt::random_key()[..9].iter().map(|b| b"BCDFGHJKLMNPQRSTVWXZ"[usize::from(*b) % 20] as char).collect();
        let to = format!("https://{}/common/oauth2/deviceauth", self.tenant.host);
        self.rt.cloud.idp.devices.insert(long.clone(), DeviceCode { app: id, scope: q.get("scope").cloned().unwrap_or_default(), code: code.clone(), user: None, until: ctx.now + 900 * SEC });
        json("200 OK", &json!({"device_code": long, "user_code": code, "verification_uri": to, "expires_in": 900, "interval": 5, "message": format!("ブラウザで {to} を開き、コード {code} を入力してください。")}))
    }

    fn device_page(&mut self, ctx: &mut Ctx, from: IpAddr, r: &Request, query: &str) -> Vec<u8> {
        let given = form(if r.method == "POST" { &r.body } else { query.as_bytes() }).remove("otc").unwrap_or_default().trim().to_uppercase();
        if let Some(app) = self.rt.cloud.idp.devices.values().find(|d| d.code == given).map(|d| d.app.clone()) {
            return self.begin(ctx, from, r, &app, Goal::Device(given), false);
        }
        let error = if given.is_empty() { "" } else { "<p>⚠ そのコードはありません。</p>" };
        page("200 OK", &[], "コードを入力", &format!("{error}<p>機器に表示されたコードを入力してください。</p><form method=\"post\" action=\"/common/oauth2/deviceauth\"><label>コード</label><input name=\"otc\"><button>次へ</button></form>"))
    }

    /// The directory for programs (as in Microsoft Graph).
    fn graph(&mut self, parts: &[&str], r: &Request, now: SimTime) -> Vec<u8> {
        let clock = self.clock(now) / 1000;
        let token = r.header("Authorization").and_then(|a| a.strip_prefix("Bearer ")).unwrap_or("").to_string();
        let good = self.signer().is_some_and(|s| token::signed_by(&token, &s.public()));
        let claims = token::peek(&token).map(|t| t.1).filter(|c| good && c["exp"].as_i64() > Some(clock) && c["aud"] == format!("https://{}", self.tenant.host));
        let Some(c) = claims else { return json("401 Unauthorized", &json!({"error": {"code": "InvalidAuthenticationToken", "message": "アクセス トークンがないか、使えません"}})) };
        let t = &self.tenant;
        let show = |u: &CloudUser| json!({"id": t.number(&u.name.to_lowercase()), "userPrincipalName": t.upn(&u.name), "displayName": u.full_name, "accountEnabled": !u.disabled, "onPremisesSyncEnabled": u.synced, "memberOf": u.groups});
        let me = c["preferred_username"].as_str().and_then(|u| t.user(u));
        match parts {
            ["oidc", "userinfo"] if me.is_some() => json("200 OK", &json!({"sub": c["sub"], "name": c["name"], "email": c["preferred_username"]})),
            ["v1.0", "me"] if me.is_some() => json("200 OK", &show(me.unwrap())),
            ["v1.0", "users"] => json("200 OK", &json!({"value": t.users.iter().map(show).collect::<Vec<_>>()})),
            ["v1.0", "users", x] if t.user(x).is_some() => json("200 OK", &show(t.user(x).unwrap())),
            ["v1.0", "devices"] => json("200 OK", &json!({"value": t.devices.iter().map(|d| json!({"deviceId": d.id, "displayName": d.name, "isCompliant": d.compliant})).collect::<Vec<_>>()})),
            _ => json("404 Not Found", &json!({"error": {"code": "ResourceNotFound", "message": "ありません"}})),
        }
    }

    /// Accounts from a directory.
    fn provision(&mut self, ctx: &mut Ctx, from: IpAddr, r: &Request) -> Vec<u8> {
        let key = r.header("Authorization").and_then(|a| a.strip_prefix("Bearer "));
        if self.tenant.sync_key.is_empty() || key != Some(&self.tenant.sync_key) {
            ctx.notice(4, "SYNC", format!("{from} からのディレクトリ同期を拒否: 鍵が違います"));
            return json("401 Unauthorized", &json!({"error": "invalid_key"}));
        }
        let v: Value = serde_json::from_slice(&r.body).unwrap_or_default();
        let Some(list) = v["users"].as_array() else { return json("400 Bad Request", &json!({"error": "invalid_request"})) };
        let text = |x: &Value| x.as_str().unwrap_or("").to_string();
        let (mut names, mut new, mut skipped) = (vec![], 0, vec![]);
        for x in list {
            let name = text(&x["name"]);
            names.push(name.to_lowercase());
            let at = match self.tenant.users.iter().position(|u| u.name.eq_ignore_ascii_case(&name)) {
                // somebody who was made here stays as he is
                Some(i) if !self.tenant.users[i].synced => {
                    skipped.push(name);
                    continue;
                }
                Some(i) => i,
                None => {
                    new += 1;
                    self.tenant.users.push(CloudUser { name, synced: true, ..Default::default() });
                    self.tenant.users.len() - 1
                }
            };
            let u = &mut self.tenant.users[at];
            (u.full_name, u.disabled) = (text(&x["full_name"]), x["disabled"] == true);
            u.groups = x["groups"].as_array().into_iter().flatten().map(text).collect();
            if let Some(h) = x["hash"].as_str() {
                u.hash = h.into();
            }
        }
        let before = self.tenant.users.len();
        self.tenant.users.retain(|u| !u.synced || names.contains(&u.name.to_lowercase()));
        let gone = before - self.tenant.users.len();
        ctx.log(Layer::App, format!("クラウドID: {from} のディレクトリから {} 人を同期 (追加 {new}、削除 {gone})", list.len()));
        json("200 OK", &json!({"added": new, "removed": gone, "skipped": skipped}))
    }

    /// A device joins; it gets a key that proves it later.
    fn register_device(&mut self, ctx: &mut Ctx, from: IpAddr, q: &Form) -> Vec<u8> {
        let get = |k: &str| q.get(k).cloned().unwrap_or_default();
        let result = self.password_ok(ctx, &get("username"), &get("password"));
        let name = get("device");
        self.sign_in_log(ctx, from, &get("username"), "機器の登録", vec![], result.as_ref().map(|_| "成功"));
        match result {
            Err(p) => refused("invalid_grant", &p),
            Ok(user) => {
                let d = CloudDevice { id: self.tenant.number(&format!("device {name}")), name, user: user.clone(), compliant: true, key: secret() };
                self.tenant.devices.retain(|x| x.id != d.id);
                let out = json!({"device_id": d.id, "key": d.key, "user": user, "tenant": self.tenant.id});
                self.tenant.devices.push(d);
                json("200 OK", &out)
            }
        }
    }

    pub fn show_idp(&self) -> String {
        let t = &self.tenant;
        if !t.enabled {
            return "この機器はクラウド ID のサーバではありません\n".into();
        }
        let mut s = format!("https://{}/  テナント {} ({})\n利用者 {} / アプリ {} / 条件付きアクセス {} / 登録済みの機器 {}\n", t.host, t.domain, t.id, t.users.len(), t.apps.len(), t.policies.len(), t.devices.len());
        for l in self.rt.cloud.idp.log.iter().rev().take(50) {
            let _ = writeln!(s, "{:>12} {} {} {} → {}: {}", fmt_time(l.time), if l.ok { "○" } else { "×" }, l.from, l.user, l.app, l.text);
            for r in &l.rules {
                let _ = writeln!(s, "{:>14}適用 {r}", "");
            }
        }
        s
    }
}

/// The signed statement about a person for a site that speaks SAML.
#[allow(clippy::too_many_arguments)]
pub(crate) fn assertion(t: &Tenant, signer: &Signer, now: i64, upn: &str, entity: &str, acs: &str, request: &str, mfa: bool) -> Option<String> {
    let u = t.user(upn)?;
    let text = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let attribute = |name: &str, values: &[String]| -> String {
        if values.is_empty() {
            return String::new();
        }
        format!("<Attribute Name=\"{name}\">{}</Attribute>", values.iter().map(|v| format!("<AttributeValue>{}</AttributeValue>", text(v))).collect::<String>())
    };
    let (issuer, hex) = (saml_issuer(t), || crate::crypt::random_key()[..16].iter().map(|b| format!("{b:02x}")).collect::<String>());
    let (id, whole) = (format!("_{}", hex()), format!("_{}", hex()));
    let (made, until) = (iso(now), iso(now + 3600));
    let (acs, request) = (escape(acs), escape(request));
    // already in the canonical form, so that it can be signed as it stands
    let head = format!("<Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{id}\" IssueInstant=\"{made}\" Version=\"2.0\"><Issuer>{issuer}</Issuer>");
    let body = format!("<Subject><NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">{0}</NameID><SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><SubjectConfirmationData InResponseTo=\"{request}\" NotOnOrAfter=\"{until}\" Recipient=\"{acs}\"></SubjectConfirmationData></SubjectConfirmation></Subject>\
<Conditions NotBefore=\"{1}\" NotOnOrAfter=\"{until}\"><AudienceRestriction><Audience>{2}</Audience></AudienceRestriction></Conditions>\
<AttributeStatement>{3}{4}{5}</AttributeStatement><AuthnStatement AuthnInstant=\"{made}\" SessionIndex=\"{id}\"><AuthnContext><AuthnContextClassRef>{6}</AuthnContextClassRef></AuthnContext></AuthnStatement></Assertion>",
        text(upn), iso(now - 300), text(entity), attribute(CLAIM_NAME, &[upn.to_string()]), attribute(CLAIM_SHOWN, std::slice::from_ref(&u.full_name)), attribute(CLAIM_GROUPS, &u.groups),
        if mfa { "http://schemas.microsoft.com/claims/multipleauthn" } else { "urn:oasis:names:tc:SAML:2.0:ac:classes:Password" });
    let digest = crate::mail::base64(&crate::crypt::sha256(&[head.as_bytes(), body.as_bytes()]));
    const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
    let info = format!("<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></CanonicalizationMethod><SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"></SignatureMethod><Reference URI=\"#{id}\"><Transforms><Transform Algorithm=\"{DSIG}enveloped-signature\"></Transform><Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></Transform></Transforms><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></DigestMethod><DigestValue>{digest}</DigestValue></Reference></SignedInfo>");
    let (sign, cert) = (crate::mail::base64(&signer.sign(format!("<SignedInfo xmlns=\"{DSIG}\">{info}").as_bytes())), crate::mail::base64(&signer.cert));
    Some(format!("<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"{whole}\" Version=\"2.0\" IssueInstant=\"{made}\" Destination=\"{acs}\" InResponseTo=\"{request}\"><Issuer xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\">{issuer}</Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>\
{head}<Signature xmlns=\"{DSIG}\"><SignedInfo>{info}<SignatureValue>{sign}</SignatureValue><KeyInfo><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></Signature>{body}</samlp:Response>"))
}

pub(crate) fn saml_issuer(t: &Tenant) -> String {
    format!("https://{}/{}/", t.host, t.id)
}

fn trouble(p: &Problem) -> Vec<u8> {
    page("403 Forbidden", &[], "サインインできません", &format!("<p>{}</p><p>AADSTS{}</p>", escape(&p.1), p.0))
}
