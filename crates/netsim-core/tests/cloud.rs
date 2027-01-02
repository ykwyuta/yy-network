//! Signing in with a provider in the cloud, and the gateway for the web.

use netsim_core::cloud::idp::{Access, Demand};
use netsim_core::{DeviceId, Network, MS};

struct Lab {
    n: Network,
}

impl Lab {
    fn new() -> Lab {
        let mut l = Lab { n: netsim_core::presets::build("cloud") };
        l.run(15_000);
        l
    }
    fn run(&mut self, ms: u64) {
        let t = self.n.rt.now + ms * MS;
        self.n.advance_to(t);
    }
    fn dev(&self, name: &str) -> DeviceId {
        *self.n.devices.iter().find(|d| d.1.name == name).unwrap_or_else(|| panic!("{name}")).0
    }
    fn ip(&mut self, name: &str) -> &mut netsim_core::ipnode::IpNode {
        let d = self.dev(name);
        self.n.ip_mut(d).unwrap()
    }
    fn sh(&mut self, name: &str, cmd: &str) -> String {
        let d = self.dev(name);
        self.n.ip_mut(d).unwrap().rt.terminal.clear();
        self.n.terminal_command(d, cmd);
        for _ in 0..1200 {
            self.run(50);
            if !self.n.ip_mut(d).unwrap().rt.terminal.busy {
                break;
            }
        }
        self.n.ip_mut(d).unwrap().rt.terminal.transcript()
    }
    #[track_caller]
    fn says(&mut self, name: &str, cmd: &str, want: &[&str]) -> String {
        let out = self.sh(name, cmd);
        for w in want {
            assert!(out.contains(w), "「{w}」 not in:\n{out}\n{}", self.logs());
        }
        out
    }
    fn logs(&self) -> String {
        self.n.rt.logs.iter().rev().filter(|l| ["ブラウザ", "クラウド", "SWG", "ログイン", "ディレクトリ", "プロキシ", "TLS"].iter().any(|x| l.text.contains(x))).take(40).map(|l| format!("{} {:?} {}\n", l.time / MS, l.device, l.text)).collect()
    }
}

#[test]
fn accounts_come_from_the_directory() {
    let mut l = Lab::new();
    l.says("DC", "show sync", &["同期しました (追加 2"]);
    let users = &l.ip("クラウド ID").tenant.users;
    let t = users.iter().find(|u| u.name == "tanaka").unwrap();
    assert!(t.synced && t.password.is_empty() && t.groups == ["営業部"] && t.hash.starts_with("1000:"));
    assert!(users.iter().any(|u| u.name == "admin"), "accounts of the cloud stay");
    // a change goes out by itself, and somebody who left is gone
    let a = &mut l.ip("DC").office.accounts;
    a[0].password = "neu".into();
    a.pop();
    l.run(40_000);
    let users = &l.ip("クラウド ID").tenant.users;
    assert!(!users.iter().any(|u| u.name == "suzuki"), "{}", l.logs());
    l.says("自宅のPC", "browser https://portal.example/ -u tanaka@corp.example:pw-tanaka", &["AADSTS50126"]);
    l.says("自宅のPC", "browser https://portal.example/ -u tanaka@corp.example:neu", &["社員ポータルのページです"]);
    // the wrong key
    l.ip("DC").cloud.sync.key = "x".into();
    l.ip("DC").office.accounts.clear();
    l.run(40_000);
    l.says("DC", "show sync", &["鍵が違う"]);
    assert_eq!(l.ip("クラウド ID").tenant.users.len(), 2);
}

#[test]
fn open_id_connect_with_a_second_factor() {
    let mut l = Lab::new();
    let pc = "自宅のPC";
    // by hand: account, registration, code
    l.says(pc, "browser http://portal.example/", &["https://portal.example/ →", "/authorize?client_id=portal", "サインイン", "loginfmt"]);
    l.says(pc, "browser submit loginfmt=tanaka@corp.example passwd=pw-tanaka", &["認証アプリの登録", "キー: "]);
    l.says(pc, "browser submit otc=000000", &["コードが違います"]);
    let out = l.sh(pc, "browser show");
    let key = out.split("キー: ").nth(1).unwrap().split_whitespace().next().unwrap().to_string();
    let code = l.sh(pc, &format!("authenticator add tanaka@corp.example {key}"));
    let code = code.lines().find(|x| x.contains("あと")).unwrap().split_whitespace().nth(1).unwrap().to_string();
    l.says(pc, &format!("browser submit otc={code}"), &["/signin-oidc?code=", "社員ポータルのページです", "田中 (tanaka@corp.example)", "営業部", "多要素認証"]);
    // the site knows the person now; after leaving, the provider still does
    let out = l.says(pc, "browser https://portal.example/a", &["田中"]);
    assert!(!out.contains("login.cloud.test"), "{out}");
    l.says(pc, "browser https://portal.example/logout", &["サインイン"]);
    // the second time the code alone is enough
    l.says(pc, "browser https://portal.example/ -u tanaka@corp.example:pw-tanaka", &["社員ポータルのページです"]);
    l.says("クラウド ID", "show signin", &["○ 203.0.113.200 tanaka@corp.example → 社員ポータル: 成功 (多要素認証)", "× 203.0.113.200", "AADSTS500121", "適用 社外からは多要素認証"]);
}

#[test]
fn what_the_provider_refuses() {
    let mut l = Lab::new();
    let pc = "自宅のPC";
    let login = "browser https://portal.example/ -u";
    l.says(pc, &format!("{login} nobody@corp.example:x"), &["AADSTS50034"]);
    l.ip("クラウド ID").tenant.lockout = 2;
    for _ in 0..2 {
        l.says(pc, &format!("{login} admin@corp.example:x"), &["AADSTS50126"]);
    }
    l.says(pc, &format!("{login} admin@corp.example:pw-admin"), &["AADSTS50053"]);
    l.run(61_000);
    l.says(pc, &format!("{login} admin@corp.example:pw-admin"), &["社員ポータルのページです"]);
    l.sh(pc, "browser clear");
    l.ip("クラウド ID").tenant.policies.push(Access { name: "管理者は社外から使えない".into(), users: vec!["管理者".into()], demand: Demand::Block, ..Default::default() });
    l.says(pc, &format!("{login} admin@corp.example:pw-admin"), &["AADSTS53003", "管理者は社外から使えない"]);
    // a site that is not registered this way
    l.ip("クラウド ID").tenant.apps[0].redirects = vec!["https://other.example/".into()];
    l.says(pc, login.trim_end_matches(" -u"), &["AADSTS50011"]);
    l.ip("クラウド ID").tenant.apps[0].client_id = "x".into();
    l.says(pc, login.trim_end_matches(" -u"), &["AADSTS700016"]);
}

#[test]
fn a_site_checks_the_token() {
    let mut l = Lab::new();
    let cmd = "browser https://portal.example/ -u tanaka@corp.example:pw-tanaka";
    l.ip("社員ポータル").manage.clock_error_ms = 3 * 3600 * 1000;
    l.says("自宅のPC", cmd, &["期限の外"]);
    l.ip("社員ポータル").manage.clock_error_ms = 0;
    l.ip("社員ポータル").cloud.sso.secret = "x".into();
    l.says("自宅のPC", cmd, &["AADSTS7000215"]);
    l.ip("社員ポータル").cloud.sso.secret = "portal-secret".into();
    l.ip("社員ポータル").cloud.sso.groups = vec!["開発部".into()];
    l.says("自宅のPC", cmd, &["このサイトを使えるグループ (開発部) に入っていません"]);
    l.says("自宅のPC", "curl -k https://portal.example/signin-oidc?code=a&state=b", &["state が一致しません"]);
}

#[test]
fn saml_and_registered_devices() {
    let mut l = Lab::new();
    let pc = "自宅のPC";
    let cmd = "browser https://keihi.example/x -u tanaka@corp.example:pw-tanaka";
    l.says(pc, cmd, &["AADSTS53000", "登録されていない"]);
    l.says(pc, "entra join tanaka@corp.example wrong", &["AADSTS50126"]);
    l.says(pc, "entra join tanaka@corp.example pw-tanaka", &["登録しました"]);
    l.says(pc, "dsregcmd /status", &["AzureAdJoined : YES"]);
    // the device brings the person along
    l.says(pc, "browser https://keihi.example/x", &["/saml2?SAMLRequest=", "認証アプリの登録"]);
    l.says(pc, cmd, &["POST https://keihi.example/saml/acs", "経費精算のページです", "田中", "SAML・多要素認証"]);
    l.ip("クラウド ID").tenant.devices[0].compliant = false;
    l.sh(pc, "browser clear");
    l.says(pc, cmd, &["AADSTS53000"]);
    l.ip("クラウド ID").tenant.devices[0].compliant = true;
    // the clock of the site
    l.ip("経費精算").manage.clock_error_ms = 3 * 3600 * 1000;
    l.sh(pc, "browser clear");
    l.says(pc, cmd, &["アサーションの期限の外"]);
    l.sh(pc, "entra leave");
    l.sh(pc, "browser clear");
    l.says(pc, "browser https://keihi.example/ -u suzuki@corp.example:pw-suzuki", &["AADSTS50105"]);
}

#[test]
fn tokens_for_programs() {
    let mut l = Lab::new();
    let pc = "自宅のPC";
    let at = "https://login.cloud.test/corp.example/oauth2/v2.0";
    l.says(pc, "curl https://login.cloud.test/common/v2.0/.well-known/openid-configuration", &["\"issuer\":\"https://login.cloud.test/", "ES256"]);
    let token = |out: &str, n: &str| out.split(&format!("\"{n}\":\"")).nth(1).unwrap_or_else(|| panic!("{n}: {out}")).split('"').next().unwrap().to_string();
    let out = l.sh(pc, &format!("curl -d grant_type=client_credentials&client_id=portal&client_secret=portal-secret {at}/token"));
    l.says(pc, &format!("curl -H \"Authorization: Bearer {}\" https://login.cloud.test/v1.0/users", token(&out, "access_token")), &["tanaka@corp.example", "\"onPremisesSyncEnabled\":true"]);
    l.says(pc, "curl https://login.cloud.test/v1.0/users", &["InvalidAuthenticationToken"]);
    l.says(pc, &format!("curl -d grant_type=password&client_id=portal&client_secret=portal-secret&username=tanaka@corp.example&password=pw-tanaka {at}/token"), &["interaction_required", "AADSTS50076"]);
    l.says(pc, &format!("curl -d grant_type=authorization_code&client_id=portal&client_secret=portal-secret&code=x {at}/token"), &["AADSTS70008"]);
    // a device without a keyboard
    let out = l.sh(pc, &format!("curl -d client_id=portal&scope=openid+offline_access {at}/devicecode"));
    let (long, short) = (token(&out, "device_code"), token(&out, "user_code"));
    let ask = format!("curl -d grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=portal&client_secret=portal-secret&device_code={long} {at}/token");
    l.says(pc, &ask, &["authorization_pending"]);
    l.says(pc, "browser https://login.cloud.test/common/oauth2/deviceauth", &["コードを入力"]);
    l.says(pc, &format!("browser submit otc={short}"), &["サインイン"]);
    l.says(pc, "browser submit loginfmt=tanaka@corp.example passwd=pw-tanaka", &["認証アプリの登録"]);
    l.sh(pc, "browser show");
    let out = l.sh(pc, "browser show");
    let key = out.split("キー: ").nth(1).unwrap().split_whitespace().next().unwrap().to_string();
    let code = l.sh(pc, &format!("authenticator add tanaka@corp.example {key}"));
    let code = code.lines().find(|x| x.contains("あと")).unwrap().split_whitespace().nth(1).unwrap().to_string();
    l.says(pc, &format!("browser submit otc={code}"), &["機器にサインインしました"]);
    let out = l.says(pc, &ask, &["id_token", "refresh_token"]);
    let again = format!("curl -d grant_type=refresh_token&client_id=portal&client_secret=portal-secret&refresh_token={} {at}/token", token(&out, "refresh_token"));
    l.says(pc, &again, &["access_token"]);
    l.says(pc, &again, &["AADSTS700082"]);
}

#[test]
fn gateway_knows_people_and_sites() {
    let mut l = Lab::new();
    let (t, s) = ("PC-tanaka", "PC-suzuki");
    // the settings also come with the logon
    (l.ip(t).corporate_ca, l.ip(t).http_proxy) = (false, None);
    l.sh(t, "logon tanaka pw-tanaka");
    l.run(3000);
    assert!(l.ip(t).corporate_ca && l.ip(t).http_proxy.is_some(), "by group policy\n{}", l.logs());
    // who is it? the provider says
    l.says(t, "browser https://sns.example/ -u tanaka@corp.example:pw-tanaka", &["swg.corp.example/signin-oidc", "SNSのページです"]);
    l.says(s, "browser https://sns.example/ -u suzuki@corp.example:pw-suzuki", &["アクセスは禁止されています", "SNS は禁止", "suzuki@corp.example"]);
    // once signed in there, the portal asks nothing more
    l.says(t, "browser https://portal.example/", &["社員ポータルのページです", "田中"]);
    l.says(t, "browser https://keihi.example/", &["経費精算のページです"]);
    // look, but be warned
    l.says(t, "browser https://storage.example/catalog.txt", &["このサイトを開きますか", "理解して続ける"]);
    l.says(t, "browser open 1", &["商品の一覧"]);
    l.says(t, "browser https://storage.example/catalog.txt", &["200", "商品の一覧"]);
    l.says(t, "browser https://storage.example/tool.exe", &["マルウェアを検出しました"]);
    l.says("SWG", "show swg", &["SNS: ", "tanaka@corp.example GET https://storage.example/tool.exe → 403 [ファイル共有] 危険なファイル"]);
    // nothing leaves
    l.says(t, "curl -d card=4111-1111-1111-1111 https://storage.example/", &["クレジットカード番号"]);
    l.says(t, "curl -d memo=社外秘 https://storage.example/", &["禁止語"]);
    l.says(t, "curl -d memo=hello https://storage.example/", &["ファイル置き場のページです"]);
    assert!(!l.n.rt.logs.iter().any(|x| x.text.contains("許可されていない")));
}

#[test]
fn gateway_and_tls() {
    let mut l = Lab::new();
    let t = "PC-tanaka";
    l.says(t, "browser https://sns.example/ -u tanaka@corp.example:pw-tanaka", &["SNSのページです"]);
    // who does not trust the gateway sees a warning
    l.ip(t).corporate_ca = false;
    l.says(t, "browser https://sns.example/", &["証明書の発行元を信頼できません"]);
    l.says(t, "curl -k https://sns.example/", &["SNSのページです"]);
    // not opened: the gateway sees the name only
    l.ip("SWG").swg.bypass.push("SNS".into());
    l.says(t, "browser https://sns.example/", &["SNSのページです"]);
    l.says("SWG", "show swg", &["CONNECT sns.example:443 → 200 [SNS] 検査せず許可"]);
    // a server nobody vouches for
    l.ip(t).corporate_ca = true;
    l.ip("SWG").swg.bypass.clear();
    l.ip("経費精算").services.https_names = vec!["other.example".into()];
    l.says(t, "browser https://keihi.example/", &["502"]);
}

#[test]
fn only_our_tenant_through_the_gateway() {
    let mut l = Lab::new();
    l.ip("SWG").swg.tenants = vec!["rival.example".into()];
    l.says("PC-tanaka", "browser https://portal.example/ -u tanaka@corp.example:pw-tanaka", &["AADSTS500021", "rival.example"]);
    l.says("自宅のPC", "browser https://portal.example/ -u tanaka@corp.example:pw-tanaka", &["社員ポータルのページです"]);
}

#[test]
fn gateway_that_nobody_configured() {
    let mut l = Lab::new();
    let t = "PC-tanaka";
    let pc = l.ip(t);
    (pc.http_proxy, pc.dns_server) = (None, "203.0.113.53".parse().ok());
    pc.set_default_gateway("10.0.1.5".parse().ok());
    l.ip("SWG").forwarding = true;
    l.ip("SWG").swg.login.enabled = false;
    for r in ["-A PREROUTING -i eth0 -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports 3128", "-A POSTROUTING -o eth1 -p udp -j MASQUERADE"] {
        l.sh("SWG", &format!("iptables -t nat {r}"));
    }
    l.says(t, "curl http://storage.example/", &["このサイトを開きますか"]);
    l.says(t, "browser https://sns.example/", &["SNS は禁止"]);
    l.says(t, "browser https://login.cloud.test/", &["サインイン"]);
    // not opened: only the name in the greeting is seen
    // (the limit to our tenant needs to open it)
    l.ip("SWG").swg.tenants.clear();
    l.ip("SWG").swg.bypass.push("業務クラウド".into());
    l.says(t, "browser https://login.cloud.test/", &["サインイン"]);
    l.says("SWG", "show swg", &["CONNECT login.cloud.test:443 → 200 [業務クラウド] 検査せず許可"]);
}

#[test]
fn settings_survive_a_file() {
    let n = netsim_core::presets::build("cloud");
    let a = serde_json::to_string(&n).unwrap();
    let b: Network = serde_json::from_str(&a).unwrap();
    assert_eq!(a, serde_json::to_string(&b).unwrap());
    assert!(a.contains("portal-secret") && a.contains("trusted"));
}
