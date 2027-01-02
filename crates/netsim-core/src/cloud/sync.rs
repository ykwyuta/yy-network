//! What joins the directory at home with the provider: accounts are copied
//! with the hashes of their password hashes, and devices register.

use super::{encode, Joined, Reply, Then};
use crate::crypt::random_key;
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::network::Layer;
use crate::smb::ntlm;
use crate::terminal::CommandSink;
use crate::web::WebRequest;
use crate::{fmt_time, SimTime, SEC};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::num::NonZeroU32;

const AGAIN: SimTime = 30 * 60 * SEC;
const RETRY: SimTime = 30 * SEC;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sync {
    pub enabled: bool,
    pub host: String,
    pub tenant: String,
    pub key: String,
    /// With the passwords, so that people use the same one.
    pub passwords: bool,
}

impl Default for Sync {
    fn default() -> Self {
        Sync { enabled: false, host: "login.cloud.test".into(), tenant: "corp.example".into(), key: "sync-key".into(), passwords: true }
    }
}

impl Sync {
    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Default)]
pub struct SyncRuntime {
    next: SimTime,
    busy: bool,
    /// A summary of what was sent last.
    sent: Option<[u8; 32]>,
    pending: [u8; 32],
    pub state: String,
}

fn stretch(nt: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    // the hash as text in UTF-16, as Entra Connect does it
    let text: String = nt.iter().map(|b| format!("{b:02X}")).collect();
    let mut out = [0; 32];
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, NonZeroU32::new(rounds.clamp(1, 100_000)).unwrap(), salt, &ntlm::wide(&text), &mut out);
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes().chunks(2).filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect()
}

/// The hash that leaves the company.
fn outgoing(password: &str) -> String {
    let salt = &random_key()[..10];
    format!("1000:{}:{}", hex(salt), hex(&stretch(&ntlm::nt_hash(&ntlm::wide(password)), salt, 1000)))
}

pub(crate) fn matches(hash: &str, password: &str) -> bool {
    let p: Vec<&str> = hash.split(':').collect();
    let [rounds, salt, h] = p[..] else { return false };
    let Ok(rounds) = rounds.parse() else { return false };
    hex(&stretch(&ntlm::nt_hash(&ntlm::wide(password)), &unhex(salt), rounds)) == h
}

impl IpNode {
    pub(crate) fn sync_tick(&mut self, ctx: &mut Ctx) {
        let s = &self.cloud.sync;
        if !s.enabled || !self.office.directory {
            self.rt.cloud.sync.sent = None;
            return;
        }
        let rt = &self.rt.cloud.sync;
        if rt.busy {
            return;
        }
        let now = crate::crypt::sha256(&[format!("{:?}{s:?}", self.office.accounts).as_bytes()]);
        if ctx.now < rt.next && (rt.sent == Some(now) || rt.sent.is_none() && rt.next > 0) {
            return;
        }
        let users: Vec<Value> = self.office.accounts.iter().map(|a| {
            let mut v = json!({"name": a.name, "full_name": a.full_name, "groups": a.groups, "disabled": a.disabled});
            if s.passwords {
                v["hash"] = outgoing(&a.password).into();
            }
            v
        }).collect();
        let w = WebRequest {
            host: s.host.clone(), port: 443, https: true, path: format!("/{}/provision", s.tenant), body: Some(json!({"users": users}).to_string().into_bytes()),
            headers: vec!["Content-Type: application/json".into(), format!("Authorization: Bearer {}", s.key.replace(['\r', '\n'], ""))],
            proxy: self.http_proxy.as_deref().and_then(crate::web::parse_proxy), ..Default::default()
        };
        let rt = &mut self.rt.cloud.sync;
        (rt.busy, rt.pending, rt.next) = (true, now, ctx.now + AGAIN);
        ctx.log(Layer::App, format!("ディレクトリ同期: {} 人を {} へ送る", users.len(), w.host));
        self.fetch(ctx, w, Then::Sync);
    }

    pub(crate) fn sync_reply(&mut self, ctx: &mut Ctx, reply: Result<Reply, String>) {
        let rt = &mut self.rt.cloud.sync;
        rt.busy = false;
        let result = match &reply {
            Ok(r) if r.status == 200 => Ok(r.json()),
            Ok(r) if r.status == 401 => Err("鍵が違うため断られました".to_string()),
            Ok(r) => Err(r.line.clone()),
            Err(e) => Err(e.clone()),
        };
        rt.state = match result {
            Ok(v) => {
                rt.sent = Some(rt.pending);
                let skipped: Vec<&str> = v["skipped"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                let note = if skipped.is_empty() { String::new() } else { format!("。クラウドに同名の利用者がいるため同期しなかった人: {}", skipped.join(", ")) };
                format!("{} に同期しました (追加 {}、削除 {}){note}", fmt_time(ctx.now), v["added"], v["removed"])
            }
            Err(e) => {
                (rt.sent, rt.next) = (None, ctx.now + RETRY);
                format!("{} 同期できません: {e}", fmt_time(ctx.now))
            }
        };
        let text = format!("ディレクトリ同期: {}", rt.state);
        ctx.log(Layer::App, text);
    }

    pub fn show_sync(&self) -> String {
        let s = &self.cloud.sync;
        if !s.enabled { "ディレクトリの同期は使っていません\n".into() } else { format!("同期先 https://{}/{}\n{}\n", s.host, s.tenant, if self.rt.cloud.sync.state.is_empty() { "まだ同期していません" } else { &self.rt.cloud.sync.state }) }
    }

    /// `entra status | join <user> <password> [host] | leave`
    pub(crate) fn join_command(&mut self, ctx: &mut Ctx, sink: CommandSink, words: &[&str]) -> (String, bool) {
        match words {
            ["join", user, password, rest @ ..] if user.contains('@') => {
                let host = rest.first().map_or("login.cloud.test", |h| h).to_string();
                let domain = user.split('@').nth(1).unwrap_or("").to_string();
                let body = encode(&[("username", user), ("password", password), ("device", &ctx.dev_name)]);
                let w = WebRequest {
                    host: host.clone(), port: 443, https: true, path: format!("/{}/register", encode(&[("", &domain)]).trim_start_matches('=')), body: Some(body.into_bytes()),
                    proxy: self.http_proxy.as_deref().and_then(crate::web::parse_proxy), headers: vec!["Content-Type: application/x-www-form-urlencoded".into()], ..Default::default()
                };
                self.fetch(ctx, w, Then::Join(sink, host));
                (String::new(), true)
            }
            ["leave"] => (if self.cloud.joined.take().is_some() { "登録を外しました" } else { "登録されていません" }.into(), false),
            ["status"] | [] => (match &self.cloud.joined {
                Some(j) => format!("AzureAdJoined : YES\nDeviceId : {}\nTenant : {}\nIdp : {}\nUser : {}", j.id, j.tenant, j.host, j.user),
                None => "AzureAdJoined : NO".into(),
            }, false),
            _ => ("使い方: entra join 名前@ドメイン パスワード [IdP のホスト名] | entra status | entra leave".into(), false),
        }
    }

    pub(crate) fn join_reply(&mut self, ctx: &mut Ctx, sink: CommandSink, host: &str, reply: Result<Reply, String>) {
        let text = match reply {
            Err(e) => format!("登録できません: {e}"),
            Ok(r) => {
                let v = r.json();
                let get = |n: &str| v[n].as_str().unwrap_or("").to_string();
                if r.status == 200 && !get("key").is_empty() {
                    self.cloud.joined = Some(Joined { host: host.into(), tenant: get("tenant"), user: get("user"), id: get("device_id"), key: get("key") });
                    format!("この機器を {host} に登録しました ({})。ブラウザは、この利用者として自動でサインインします", get("user"))
                } else {
                    format!("登録できません: {}", v["error_description"].as_str().unwrap_or(&r.line))
                }
            }
        };
        self.complete_command(ctx, sink, text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hashes_match_only_the_password() {
        let h = outgoing("pass-パス");
        assert!(matches(&h, "pass-パス") && !matches(&h, "pass") && !matches("1000:zz", "pass"));
        assert_ne!(h, outgoing("pass-パス"), "a salt of its own");
    }
}
