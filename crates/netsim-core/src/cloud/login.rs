//! The other side: a web site (or a gateway) that lets a provider find out
//! who somebody is, with OpenID Connect or SAML.

use super::idp::{CLAIM_GROUPS, CLAIM_NAME, CLAIM_SHOWN};
use super::{encode, escape, form, page, redirect, secret, token, Reply, Then};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::proxy::Request;
use crate::tcp::ConnKey;
use crate::web::WebRequest;
use crate::{SimTime, SEC};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub(crate) const OIDC_PATH: &str = "/signin-oidc";
pub(crate) const SAML_PATH: &str = "/saml/acs";
const COOKIE: &str = "yysession";
const WAIT: SimTime = 600 * SEC;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SsoKind {
    #[default]
    Oidc,
    Saml,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sso {
    pub enabled: bool,
    pub kind: SsoKind,
    /// The provider.
    pub host: String,
    pub tenant: String,
    /// Client ID, or the identifier (entity ID) for SAML.
    pub client_id: String,
    pub secret: String,
    /// Who may come in, by group; empty: everybody the provider lets through.
    pub groups: Vec<String>,
    /// Ask again after this time.
    pub minutes: u32,
}

impl Default for Sso {
    fn default() -> Self {
        Sso { enabled: false, kind: SsoKind::Oidc, host: "login.cloud.test".into(), tenant: "corp.example".into(), client_id: String::new(), secret: String::new(), groups: vec![], minutes: 480 }
    }
}

impl Sso {
    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }
    /// Where the provider has to send people back to.
    pub fn back(&self, base: &str) -> String {
        format!("{base}{}", if self.kind == SsoKind::Oidc { OIDC_PATH } else { SAML_PATH })
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Who {
    pub name: String,
    pub full_name: String,
    pub groups: Vec<String>,
    pub how: String,
    pub until: SimTime,
}

/// Somebody we have sent to the provider.
#[derive(Clone, Debug)]
pub(crate) struct Started {
    sso: Sso,
    /// OpenID Connect: the nonce; SAML: the number of our request.
    nonce: String,
    verifier: String,
    redirect: String,
    /// What was asked for in the first place.
    back: String,
    /// A gateway knows people by their address, a site by a cookie.
    address: Option<IpAddr>,
    until: SimTime,
}

pub(crate) enum Gate {
    Pass(Who),
    Reply(Vec<u8>),
    Wait,
}

#[derive(Debug, Default)]
pub struct LoginRuntime {
    started: BTreeMap<String, Started>,
    sessions: BTreeMap<String, Who>,
    pub addresses: BTreeMap<IpAddr, Who>,
    /// Per provider: its keys.
    keys: BTreeMap<(String, String), Vec<(String, Vec<u8>)>>,
}

fn sorry(text: &str) -> Vec<u8> {
    page("403 Forbidden", &[], "ログインできません", &format!("<p>{}</p>", escape(text)))
}

/// The text of the first element with this name.
fn element<'a>(x: &'a str, name: &str) -> Option<&'a str> {
    let at = [" ", ">"].iter().filter_map(|c| x.find(&format!("<{name}{c}"))).min()?;
    let from = at + x[at..].find('>')? + 1;
    let to = from + x[from..].find(&format!("</{name}>"))?;
    Some(&x[from..to])
}

fn attribute<'a>(x: &'a str, element: &str, name: &str) -> Option<&'a str> {
    let at = x.find(&format!("<{element} "))?;
    let tag = &x[at..at + x[at..].find('>')?];
    tag.split_once(&format!(" {name}=\""))?.1.split('"').next()
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&amp;", "&")
}

/// Check a signed SAML answer and take out who it is about.
pub(crate) fn read_assertion(xml: &str, public: &[u8], audience: &str, acs: &str, request: &str, now: i64) -> Result<Who, String> {
    if xml.matches("<Assertion ").count() != 1 || xml.matches("<SignedInfo>").count() != 1 {
        return Err("SAML の応答の形が正しくありません".into());
    }
    let from = xml.find("<Assertion ").unwrap();
    let to = xml.find("</Assertion>").ok_or("SAML の応答が途中で切れています")? + 12;
    let all = xml.get(from..to).ok_or("SAML の応答の形が正しくありません")?;
    let (a, b) = (all.find("<Signature ").ok_or("アサーションに署名がありません")?, all.find("</Signature>").ok_or("アサーションに署名がありません")? + 12);
    let (sign, rest) = (all.get(a..b).ok_or("署名の形が正しくありません")?, [&all[..a], &all[b..]].concat());
    let info = element(sign, "SignedInfo").ok_or("署名の形が正しくありません")?;
    let info = format!("<SignedInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">{info}</SignedInfo>");
    let value = element(sign, "SignatureValue").and_then(crate::mail::unbase64).unwrap_or_default();
    if !token::good_signature(public, info.as_bytes(), &value) {
        return Err("署名が正しくありません (証明書が違うか、途中で書き換えられました)".into());
    }
    let id = attribute(&rest, "Assertion", "ID").unwrap_or("");
    let digest = element(sign, "DigestValue").unwrap_or("");
    if attribute(sign, "Reference", "URI") != Some(&format!("#{id}")) || digest != crate::mail::base64(&crate::crypt::sha256(&[rest.as_bytes()])) {
        return Err("アサーションの内容が署名と合いません".into());
    }
    if element(&rest, "Audience").map(unescape).as_deref() != Some(audience) {
        return Err("別のサイト宛てのアサーションです".into());
    }
    let confirm = |n: &str| attribute(&rest, "SubjectConfirmationData", n).map(unescape).unwrap_or_default();
    if confirm("Recipient") != acs || confirm("InResponseTo") != request {
        return Err("こちらの要求に対する応答ではありません".into());
    }
    let (start, end) = (attribute(&rest, "Conditions", "NotBefore").unwrap_or(""), attribute(&rest, "Conditions", "NotOnOrAfter").unwrap_or(""));
    // (times in this form sort like text)
    let now = super::iso(now);
    if now.as_str() < start || now.as_str() >= end {
        return Err(format!("アサーションの期限の外です ({start} 〜 {end}、この機器の時計は {now})。時計を合わせてください"));
    }
    let values = |name: &str| -> Vec<String> {
        let Some((_, x)) = rest.split_once(&format!("<Attribute Name=\"{name}\">")) else { return vec![] };
        x.split("</Attribute>").next().unwrap_or("").split("<AttributeValue>").skip(1).map(|v| unescape(v.split("</").next().unwrap_or(""))).collect()
    };
    let strong = element(&rest, "AuthnContextClassRef").is_some_and(|c| c.ends_with("multipleauthn"));
    Ok(Who {
        name: values(CLAIM_NAME).pop().or(element(&rest, "NameID").map(unescape)).unwrap_or_default(), full_name: values(CLAIM_SHOWN).pop().unwrap_or_default(),
        groups: values(CLAIM_GROUPS), how: if strong { "SAML・多要素認証" } else { "SAML・パスワード" }.into(), until: 0,
    })
}

impl IpNode {
    pub(crate) fn login_tick(&mut self, ctx: &Ctx) {
        let rt = &mut self.rt.cloud.login;
        rt.started.retain(|_, s| s.until > ctx.now);
        rt.sessions.retain(|_, s| s.until > ctx.now);
        rt.addresses.retain(|_, s| s.until > ctx.now);
    }

    /// Who is asking our web site for something?
    pub(crate) fn login_gate(&mut self, ctx: &mut Ctx, key: ConnKey, r: &Request, https: bool) -> Gate {
        let sso = self.cloud.sso.clone();
        let port = if r.port == if https { 443 } else { 80 } { String::new() } else { format!(":{}", r.port) };
        let base = format!("{}://{}{port}", if https { "https" } else { "http" }, r.host);
        let path = r.path.split('?').next().unwrap_or("");
        if [OIDC_PATH, SAML_PATH].contains(&path) {
            return self.login_callback(ctx, key, r);
        }
        if !https && self.services.https {
            return Gate::Reply(redirect(&format!("https://{}{}", r.host, r.path), &[]));
        }
        let id = r.header("Cookie").and_then(|c| c.split(';').filter_map(|c| c.trim().split_once('=')).find(|c| c.0 == COOKIE)).map(|c| c.1.to_string());
        if path == "/logout" {
            id.map(|i| self.rt.cloud.login.sessions.remove(&i));
            let gone = format!("Set-Cookie: {COOKIE}=; Path=/; Max-Age=0");
            return Gate::Reply(redirect(&format!("https://{}/{}/oauth2/v2.0/logout?{}", sso.host, sso.tenant, encode(&[("post_logout_redirect_uri", &format!("{base}/"))])), &[gone]));
        }
        match id.and_then(|i| self.rt.cloud.login.sessions.get(&i)) {
            Some(w) => Gate::Pass(w.clone()),
            None => Gate::Reply(self.login_start(ctx, sso, &base, format!("{base}{}", r.path), None)),
        }
    }

    /// Send somebody to the provider.
    pub(crate) fn login_start(&mut self, ctx: &mut Ctx, sso: Sso, base: &str, back: String, address: Option<IpAddr>) -> Vec<u8> {
        let (state, verifier) = (secret(), secret());
        let redirect_uri = sso.back(base);
        let at = format!("https://{}/{}", sso.host, sso.tenant);
        let (nonce, to) = match sso.kind {
            SsoKind::Oidc => {
                let nonce = secret();
                let challenge = token::url64(&crate::crypt::sha256(&[verifier.as_bytes()]));
                let q = encode(&[("client_id", &sso.client_id), ("response_type", "code"), ("redirect_uri", &redirect_uri), ("scope", "openid profile"), ("state", &state), ("nonce", &nonce), ("code_challenge", &challenge), ("code_challenge_method", "S256")]);
                (nonce, format!("{at}/oauth2/v2.0/authorize?{q}"))
            }
            SsoKind::Saml => {
                let id = format!("_{}", crate::crypt::random_key()[..16].iter().map(|b| format!("{b:02x}")).collect::<String>());
                let x = format!("<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{}\" AssertionConsumerServiceURL=\"{}\"><saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">{}</saml:Issuer></samlp:AuthnRequest>",
                    super::iso(self.clock(ctx.now) / 1000), escape(&redirect_uri), escape(&sso.client_id));
                let q = encode(&[("SAMLRequest", &crate::mail::base64(&miniz_oxide::deflate::compress_to_vec(x.as_bytes(), 6))), ("RelayState", &state)]);
                (id, format!("{at}/saml2?{q}"))
            }
        };
        ctx.log(Layer::App, format!("ログインしていない人を {} へ案内 ({})", sso.host, if sso.kind == SsoKind::Oidc { "OpenID Connect" } else { "SAML" }));
        self.rt.cloud.login.started.insert(state, Started { sso, nonce, verifier, redirect: redirect_uri, back, address, until: ctx.now + WAIT });
        redirect(&to, &[])
    }

    /// Somebody comes back from the provider.
    pub(crate) fn login_callback(&mut self, ctx: &mut Ctx, conn: ConnKey, r: &Request) -> Gate {
        let (path, query) = r.path.split_once('?').unwrap_or((&r.path, ""));
        let mut q = form(if r.method == "POST" { &r.body } else { query.as_bytes() });
        let mut take = |k: &str| q.remove(k).unwrap_or_default();
        let (e, text) = (take("error"), take("error_description"));
        if !e.is_empty() {
            return Gate::Reply(sorry(&format!("{e}: {text}")));
        }
        let state = take(if path == OIDC_PATH { "state" } else { "RelayState" });
        let Some(login) = self.rt.cloud.login.started.remove(&state) else { return Gate::Reply(sorry("このログインは、ここから始めたものではないか、期限が切れています (state が一致しません)")) };
        let (host, tenant) = (login.sso.host.clone(), login.sso.tenant.clone());
        let get = |path: String| WebRequest { host: host.clone(), port: 443, https: true, path, ..Default::default() };
        if path == OIDC_PATH {
            let mut f = vec![("grant_type", "authorization_code".to_string()), ("client_id", login.sso.client_id.clone()), ("code", take("code")), ("redirect_uri", login.redirect.clone()), ("code_verifier", login.verifier.clone())];
            if !login.sso.secret.is_empty() {
                f.push(("client_secret", login.sso.secret.clone()));
            }
            let body = encode(&f.iter().map(|(k, v)| (*k, v.as_str())).collect::<Vec<_>>());
            let w = WebRequest { body: Some(body.into_bytes()), headers: vec!["Content-Type: application/x-www-form-urlencoded".into()], ..get(format!("/{tenant}/oauth2/v2.0/token")) };
            self.fetch(ctx, w, Then::Token { conn, login });
        } else {
            // (the keys are fetched each time; they hardly change, but may)
            let w = get(format!("/{tenant}/federationmetadata/2007-06/federationmetadata.xml"));
            self.fetch(ctx, w, Then::Metadata { conn, response: take("SAMLResponse"), login });
        }
        Gate::Wait
    }

    pub(crate) fn login_reply(&mut self, ctx: &mut Ctx, then: Then, reply: Result<Reply, String>) {
        let (conn, login, result) = match (then, reply) {
            (Then::Token { conn, login } | Then::Keys { conn, login, .. } | Then::Metadata { conn, login, .. }, Err(e)) => {
                let e = format!("ログインの確認のため {} に接続できません: {e}", login.sso.host);
                (conn, login, Err(e))
            }
            (Then::Token { conn, login }, Ok(r)) => {
                let v = r.json();
                match v["id_token"].as_str() {
                    None => (conn, login, Err(format!("トークンを受け取れません: {}", v["error_description"].as_str().unwrap_or(&r.line)))),
                    Some(t) => {
                        let place = (login.sso.host.clone(), login.sso.tenant.clone());
                        let kid = token::peek(t).map_or(String::new(), |t| t.0["kid"].as_str().unwrap_or("").to_string());
                        if !self.rt.cloud.login.keys.get(&place).is_some_and(|k| k.iter().any(|k| k.0 == kid)) {
                            let w = WebRequest { path: format!("/{}/discovery/v2.0/keys", place.1), host: place.0, port: 443, https: true, ..Default::default() };
                            let token = t.to_string();
                            return self.fetch(ctx, w, Then::Keys { conn, login, token });
                        }
                        let r = self.read_token(ctx, &login, t);
                        (conn, login, r)
                    }
                }
            }
            (Then::Keys { conn, login, token }, Ok(r)) => {
                self.rt.cloud.login.keys.insert((login.sso.host.clone(), login.sso.tenant.clone()), token::keys(&r.json()));
                let r = self.read_token(ctx, &login, &token);
                (conn, login, r)
            }
            (Then::Metadata { conn, response, login }, Ok(r)) => {
                let text = String::from_utf8_lossy(&r.body).into_owned();
                let key = element(&text, "X509Certificate").and_then(crate::mail::unbase64).and_then(|c| token::key_of(&c));
                let xml = crate::mail::unbase64(&response).and_then(|x| String::from_utf8(x).ok());
                let who = match (key, xml) {
                    (None, _) => Err("プロバイダの証明書を読み取れません".into()),
                    (_, None) => Err("SAML の応答を読み取れません".into()),
                    (Some(k), Some(x)) => read_assertion(&x, &k, &login.sso.client_id, &login.redirect, &login.nonce, self.clock(ctx.now) / 1000),
                };
                (conn, login, who)
            }
            _ => return,
        };
        let result = result.and_then(|w| match login.sso.groups.is_empty() || w.groups.iter().any(|g| login.sso.groups.iter().any(|x| x.eq_ignore_ascii_case(g))) {
            true => Ok(w),
            false => Err(format!("{} は、このサイトを使えるグループ ({}) に入っていません", w.name, login.sso.groups.join(", "))),
        });
        let answer = match result {
            Err(e) => {
                ctx.log(Layer::App, format!("ログイン失敗: {e}"));
                sorry(&e)
            }
            Ok(mut who) => {
                ctx.log(Layer::App, format!("ログイン: {} ({})", who.name, who.how));
                who.until = ctx.now + SimTime::from(login.sso.minutes.max(1)) * 60 * SEC;
                match login.address {
                    Some(a) => {
                        self.rt.cloud.login.addresses.insert(a, who);
                        redirect(&login.back, &[])
                    }
                    None => {
                        let id = secret();
                        self.rt.cloud.login.sessions.insert(id.clone(), who);
                        let secure = if login.back.starts_with("https") { "; Secure" } else { "" };
                        redirect(&login.back, &[format!("Set-Cookie: {COOKIE}={id}; Path=/; HttpOnly{secure}")])
                    }
                }
            }
        };
        self.site_answer(ctx, conn, answer);
    }

    fn read_token(&self, ctx: &Ctx, login: &Started, jwt: &str) -> Result<Who, String> {
        let (head, c) = token::peek(jwt).ok_or("ID トークンを読み取れません")?;
        let keys = self.rt.cloud.login.keys.get(&(login.sso.host.clone(), login.sso.tenant.clone()));
        let key = keys.and_then(|k| k.iter().find(|k| head["kid"] == k.0.as_str())).ok_or("ID トークンに署名した鍵が、プロバイダの公開鍵にありません")?;
        if head["alg"] != "ES256" || !token::signed_by(jwt, &key.1) {
            return Err("ID トークンの署名が正しくありません".into());
        }
        if c["aud"] != login.sso.client_id.as_str() || !c["iss"].as_str().is_some_and(|i| i.starts_with(&format!("https://{}/", login.sso.host))) {
            return Err("別のサイト宛てか、別のプロバイダの ID トークンです".into());
        }
        if c["nonce"] != login.nonce.as_str() {
            return Err("ID トークンの nonce が一致しません".into());
        }
        // (five minutes either way, like most libraries)
        let now = self.clock(ctx.now) / 1000;
        if c["nbf"].as_i64().is_none_or(|t| now + 300 < t) || c["exp"].as_i64().is_none_or(|t| now - 300 >= t) {
            return Err("ID トークンの期限の外です。この機器の時計を合わせてください".into());
        }
        let list = |n: &str| c[n].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect::<Vec<_>>();
        let text = |n: &str| c[n].as_str().unwrap_or("").to_string();
        let how = if list("amr").iter().any(|a| a == "mfa") { "OpenID Connect・多要素認証" } else { "OpenID Connect・パスワード" };
        Ok(Who { name: text("preferred_username"), full_name: text("name"), groups: list("groups"), how: how.into(), until: 0 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::idp::{assertion, Tenant, CloudUser};

    #[test]
    fn assertions_cannot_be_changed() {
        let t = Tenant { users: vec![CloudUser { name: "a&b".into(), full_name: "<田中>".into(), groups: vec!["営業部".into(), "x".into()], ..Default::default() }], ..Default::default() };
        let s = token::Signer::new("login.test").unwrap();
        let (acs, now) = ("https://site.test/saml/acs?a=1&b=2", 1_775_001_600);
        let x = assertion(&t, &s, now, "a&b@corp.example", "https://site.test", acs, "_1", true).unwrap();
        if let Ok(dir) = std::env::var("SAML_DUMP") {
            std::fs::write(format!("{dir}/saml.xml"), &x).unwrap();
            std::fs::write(format!("{dir}/saml.b64"), crate::mail::base64(&s.cert)).unwrap();
        }
        let read = |x: &str, k: &[u8], who: &str, to: &str, id: &str, now| read_assertion(x, k, who, to, id, now);
        let key = s.public();
        let w = read(&x, &key, "https://site.test", acs, "_1", now).unwrap();
        assert_eq!((w.name.as_str(), w.full_name.as_str(), w.groups.len()), ("a&b@corp.example", "<田中>", 2));
        let bad = |x: &str, k: &[u8], who: &str, to: &str, id: &str, now| read(x, k, who, to, id, now).unwrap_err();
        assert!(bad(&x.replace("営業部", "管理者"), &key, "https://site.test", acs, "_1", now).contains("内容"));
        let other = token::Signer::new("login.test").unwrap().public();
        assert!(bad(&x, &other, "https://site.test", acs, "_1", now).contains("署名"));
        assert!(bad(&x, &key, "https://else.test", acs, "_1", now).contains("別のサイト"));
        assert!(bad(&x, &key, "https://site.test", acs, "_2", now).contains("要求"));
        assert!(bad(&x, &key, "https://site.test", acs, "_1", now + 3600).contains("期限"));
        // a second statement next to the signed one
        let twice = x.replacen("<Assertion ", "<Assertion ID=\"_x\"></Assertion><Assertion ", 1);
        assert!(read(&twice, &key, "https://site.test", acs, "_1", now).is_err());
        for cut in (0..x.len()).step_by(37) {
            let _ = read_assertion(&String::from_utf8_lossy(&x.as_bytes()[..cut]), &key, "https://site.test", acs, "_1", now);
        }
    }
}
