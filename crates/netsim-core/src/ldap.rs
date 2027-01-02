//! The server side of the directory (LDAP v3, RFC 4511), with what Windows
//! expects to find in one: [MS-ADTS].

use crate::ad::{guid_parse, guid_text, sid_parse, sid_text, Kind, BUILTIN, SITE};
use crate::apps::AppAction;
use crate::decode::Rd;
use crate::desk::{dc, explain, failure, message, plain_name, result, Desk, Identity, Role, START_TLS};
use crate::device::Ctx;
use crate::gss::{Guard, Login, Step};
use crate::ipnode::IpNode;
use crate::krb5;
use crate::manage::{ber, civil};
use crate::network::Layer;
use crate::policy::Target;
use crate::rpc::Rpc;
use crate::smb::ntlm;
use crate::tcp::ConnKey;
use std::collections::BTreeMap;

const PAGED: &str = "1.2.840.113556.1.4.319";
const EXTENDED_DN: &str = "1.2.840.113556.1.4.529";
/// Control values we know; those we do not do anything with are harmless.
const CONTROLS: [&str; 10] = [PAGED, EXTENDED_DN, "1.2.840.113556.1.4.801", "1.2.840.113556.1.4.1339", "1.2.840.113556.1.4.1340", "1.2.840.113556.1.4.417", "1.2.840.113556.1.4.1413",
    "1.2.840.113556.1.4.2064", "1.2.840.113556.1.4.2065", "1.2.840.113556.1.4.1948"];

type Values = Vec<Vec<u8>>;

#[derive(Clone, Debug)]
struct Entry {
    dn: String,
    at: Vec<(String, Values)>,
}

impl Entry {
    fn new(dn: String, classes: &[&str]) -> Entry {
        let first = dn.split(',').next().and_then(|r| r.split_once('=')).map_or(String::new(), |x| x.1.to_string());
        let e = Entry { at: vec![("objectClass".into(), classes.iter().map(|c| c.as_bytes().to_vec()).collect())], dn };
        let dn = e.dn.clone();
        e.with("distinguishedName", &dn).with("name", &first)
    }
    fn with(self, name: &str, value: &str) -> Entry {
        self.many(name, [value.to_string()])
    }
    fn many(mut self, name: &str, v: impl IntoIterator<Item = String>) -> Entry {
        let v: Values = v.into_iter().filter(|v| !v.is_empty()).map(String::into_bytes).collect();
        if !v.is_empty() {
            self.set(name, v);
        }
        self
    }
    fn raw(mut self, name: &str, v: &[u8]) -> Entry {
        self.set(name, vec![v.to_vec()]);
        self
    }
    fn set(&mut self, name: &str, v: Values) {
        self.at.retain(|a| !a.0.eq_ignore_ascii_case(name));
        self.at.push((name.into(), v));
    }
    fn get(&self, name: &str) -> &[Vec<u8>] {
        self.at.iter().find(|a| a.0.eq_ignore_ascii_case(name)).map_or(&[], |a| &a.1)
    }
}

/// One connection.
#[derive(Debug, Default)]
pub(crate) struct Server {
    who: Option<Identity>,
    login: Login,
    guard: Option<Guard>,
    /// Encrypted, or only signed.
    seal: bool,
    /// The last message came protected, so the answers go like that too.
    wrapped: bool,
    /// Where the exchange about the protection stands (RFC 4752).
    offer: u8,
    plain: Vec<u8>,
}

struct Message {
    id: i64,
    op: u8,
    body: Vec<u8>,
    controls: Vec<(String, bool, Vec<u8>)>,
}

fn next(rx: &mut Vec<u8>) -> Option<Message> {
    let mut r = Rd(rx);
    let (_, all) = ber::read(&mut r)?;
    let used = rx.len() - r.0.len();
    let mut b = Rd(all);
    let (id, (op, body)) = (ber::number(ber::read(&mut b)?.1), ber::read(&mut b)?);
    let controls = ber::read(&mut b).filter(|c| c.0 == 0xa0).and_then(|c| ber::all(c.1)).unwrap_or_default().iter().filter_map(|c| {
        let p = ber::all(c.1)?;
        Some((String::from_utf8_lossy(p.first()?.1).into_owned(), p.iter().any(|x| x.0 == 1 && x.1 != [0]), p.iter().skip(1).find(|x| x.0 == 4).map_or(vec![], |x| x.1.to_vec())))
    }).collect();
    let m = Message { id, op, body: body.to_vec(), controls };
    rx.drain(..used);
    Some(m)
}

fn low(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_lowercase()
}

fn matches(e: &Entry, tag: u8, body: &[u8]) -> bool {
    let values = |name: &[u8]| e.get(&low(name));
    let parts = || ber::all(body).unwrap_or_default();
    match tag {
        0xa0 => parts().iter().all(|(t, b)| matches(e, *t, b)),
        0xa1 => parts().iter().any(|(t, b)| matches(e, *t, b)),
        0xa2 => !parts().iter().any(|(t, b)| matches(e, *t, b)),
        0xa3 | 0xa8 => {
            let p = parts();
            let [(_, a), (_, v)] = p[..] else { return false };
            let (name, want) = (low(a), low(v));
            match name.as_str() {
                "objectsid" | "objectguid" => values(a).iter().any(|x| x == v || sid_parse(&want.to_uppercase()).is_some_and(|s| s == *x) || want.contains('-') && guid_parse(&want).is_some_and(|g| g[..] == x[..])),
                "objectcategory" if !want.contains('=') => {
                    let want = if want == "user" { "person" } else { &want };
                    values(a).iter().any(|x| plain_name(&low(x)).replace('-', "") == want)
                }
                "anr" => ["name", "samaccountname", "displayname"].iter().any(|n| e.get(n).iter().any(|x| low(x).starts_with(&want))),
                _ => values(a).iter().any(|x| low(x) == want),
            }
        }
        0xa4 => {
            let p = parts();
            let [(_, a), (_, list)] = p[..] else { return false };
            let subs = ber::all(list).unwrap_or_default();
            values(a).iter().any(|v| {
                let v = low(v);
                let mut rest = v.as_str();
                subs.iter().all(|(t, s)| {
                    let s = low(s);
                    match t {
                        0x80 => rest.strip_prefix(s.as_str()).map(|r| rest = r).is_some(),
                        0x82 => rest.ends_with(&s),
                        _ => rest.split_once(s.as_str()).map(|r| rest = r.1).is_some(),
                    }
                })
            })
        }
        0xa5 | 0xa6 => {
            let p = parts();
            let [(_, a), (_, v)] = p[..] else { return false };
            let n = |b: &[u8]| low(b).parse::<i64>().unwrap_or(0);
            values(a).iter().any(|x| if tag == 0xa5 { n(x) >= n(v) } else { n(x) <= n(v) })
        }
        0x87 => !values(body).is_empty(),
        0xa9 => {
            let p = parts();
            let get = |t: u8| p.iter().find(|x| x.0 == t).map_or(&[][..], |x| x.1);
            let (rule, bits) = (low(get(0x81)), low(get(0x83)).parse::<i64>().unwrap_or(0));
            values(get(0x82)).iter().any(|x| {
                let have = low(x).parse::<i64>().unwrap_or(0);
                match rule.as_str() {
                    "1.2.840.113556.1.4.803" => have & bits == bits,
                    "1.2.840.113556.1.4.804" => have & bits != 0,
                    _ => low(x) == low(get(0x83)),
                }
            })
        }
        _ => false,
    }
}

impl IpNode {
    fn entries(&self, ctx: &Ctx) -> Vec<Entry> {
        let (dom, base) = (&self.office.domain, dc(&self.office.domain));
        let config = format!("CN=Configuration,{base}");
        let dev = &ctx.dev_name;
        let me = Self::computer_name(dev);
        let category = |c: &str| format!("CN={c},CN=Schema,{config}");
        let born = "20260401000000.0Z";
        let users = |n: &str| format!("CN={n},CN=Users,{base}");
        let link = |list: Vec<String>| list.iter().map(|g| format!("[LDAP://CN={g},CN=Policies,CN=System,{base};0]")).collect::<String>();
        let gpos = self.policy_objects();
        let well = [("AA312825768811D1ADED00C04FD8D5CD", format!("CN=Computers,{base}")), ("A9D1CA15768811D1ADED00C04FD8D5CD", format!("CN=Users,{base}")),
            ("A361B2FFFFD211D1AA4B00C04FD7D83A", format!("OU=Domain Controllers,{base}")), ("AB1D30F3768811D1ADED00C04FD8D5CD", format!("CN=System,{base}"))];
        let mut v = vec![Entry::new(base.clone(), &["top", "domain", "domainDNS"]).with("dc", dom.split('.').next().unwrap_or("")).raw("objectSid", &self.domain_sid())
            .with("objectCategory", &category("Domain-DNS")).with("ms-DS-MachineAccountQuota", "10").with("msDS-Behavior-Version", "6").with("instanceType", "5").with("nTMixedDomain", "0")
            .with("lockoutThreshold", &self.office.lockout.to_string()).with("minPwdLength", "0").with("maxPwdAge", "-9223372036854775808").with("fSMORoleOwner", &format!("CN=NTDS Settings,CN={me},CN=Servers,CN={SITE},CN=Sites,{config}"))
            .many("wellKnownObjects", well.iter().map(|w| format!("B:32:{}:{}", w.0, w.1))).many("gPLink", [link(gpos.iter().rev().map(|g| g.0.clone()).collect())])];
        for (n, what, kind) in [("CN=Users", "container", "Container"), ("CN=Computers", "container", "Container"), ("CN=Builtin", "builtinDomain", "Builtin-Domain"), ("OU=Domain Controllers", "organizationalUnit", "Organizational-Unit"), ("CN=System", "container", "Container"), ("CN=Policies,CN=System", "container", "Container")] {
            v.push(Entry::new(format!("{n},{base}"), &["top", what]).with("objectCategory", &category(kind)));
        }
        let site = format!("CN={SITE},CN=Sites,{config}");
        let server = format!("CN={me},CN=Servers,{site}");
        v.extend([
            Entry::new(config.clone(), &["top", "configuration"]),
            Entry::new(format!("CN=Schema,{config}"), &["top", "dMD"]).with("objectVersion", "69"),
            Entry::new(format!("CN=Partitions,{config}"), &["top", "crossRefContainer"]).with("msDS-Behavior-Version", "6"),
            Entry::new(format!("CN={},CN=Partitions,{config}", self.netbios()), &["top", "crossRef"]).with("nETBIOSName", &self.netbios()).with("nCName", &base).with("dnsRoot", dom).with("systemFlags", "3").with("objectCategory", &category("Cross-Ref")),
            Entry::new(format!("CN=Sites,{config}"), &["top", "sitesContainer"]),
            Entry::new(format!("CN=Subnets,CN=Sites,{config}"), &["top", "subnetContainer"]),
            Entry::new(site.clone(), &["top", "site"]).raw("objectGUID", &self.guid("site")).with("objectCategory", &category("Site")),
            Entry::new(format!("CN=Servers,{site}"), &["top", "serversContainer"]),
            Entry::new(server.clone(), &["top", "server"]).with("dNSHostName", &self.dc_name(ctx)).with("serverReference", &format!("CN={me},OU=Domain Controllers,{base}")),
            Entry::new(format!("CN=NTDS Settings,{server}"), &["top", "applicationSettings", "nTDSDSA"]).with("options", "1").with("msDS-HasDomainNCs", &base).with("msDS-Behavior-Version", "6"),
        ]);
        let all = if self.is_dc() { self.principals(dev) } else { vec![] };
        for p in &all {
            let name = p.name.trim_end_matches('$');
            let sid = self.rid_sid(p.rid);
            let e = match p.kind {
                Kind::User => {
                    let mut e = Entry::new(users(name), &["top", "person", "organizationalPerson", "user"]).with("cn", name).with("uid", name).with("userPrincipalName", &format!("{name}@{dom}"))
                        .with("displayName", &p.full).with("mail", &format!("{name}@{dom}")).many("memberOf", p.groups.iter().map(|g| users(g))).with("objectCategory", &category("Person")).with("sAMAccountType", "805306368");
                    if self.is_admin(name) {
                        e = e.with("adminCount", "1");
                    }
                    e
                }
                Kind::Group => {
                    let members = all.iter().filter(|u| u.kind == Kind::User && u.groups.iter().any(|g| g.eq_ignore_ascii_case(name))).map(|u| users(&u.name));
                    Entry::new(users(name), &["top", "group"]).with("cn", name).many("member", members).with("groupType", "-2147483646").with("objectCategory", &category("Group")).with("sAMAccountType", "268435456")
                }
                Kind::Computer => {
                    let host = if p.rid == 1000 { self.dc_name(ctx) } else { format!("{}.{}", name.to_lowercase(), dom.to_lowercase()) };
                    let dn = if p.rid == 1000 { format!("CN={name},OU=Domain Controllers,{base}") } else { self.computer_dn(name) };
                    let services: &[&str] = if p.rid == 1000 { &["HOST", "ldap", "cifs", "GC", "DNS"] } else { &["HOST", "cifs"] };
                    let mut e = Entry::new(dn, &["top", "person", "organizationalPerson", "user", "computer"]).with("cn", name).with("dNSHostName", &host)
                        .many("servicePrincipalName", services.iter().flat_map(|s| [format!("{s}/{host}"), format!("{s}/{name}")])).with("objectCategory", &category("Computer")).with("sAMAccountType", "805306369")
                        .with("msDS-SupportedEncryptionTypes", "24").with("msDS-KeyVersionNumber", "2");
                    if let Some(c) = self.office.computers.iter().find(|c| c.name.eq_ignore_ascii_case(name)) {
                        // (administrators leave no trace: theirs belong to all of them)
                        if let Some(by) = all.iter().find(|p| p.kind == Kind::User && p.name.eq_ignore_ascii_case(&c.by)).filter(|p| !self.is_admin(&p.name)) {
                            e.set("mS-DS-CreatorSID", vec![self.rid_sid(by.rid)]);
                        }
                        for (k, x) in &c.attributes {
                            e.set(k, x.iter().map(|x| x.as_bytes().to_vec()).collect());
                        }
                    }
                    e
                }
            };
            let mut e = e.with("sAMAccountName", &p.name).raw("objectSid", &sid);
            if p.kind != Kind::Group {
                e = e.with("userAccountControl", &p.control().to_string()).with("primaryGroupID", &p.primary().to_string()).with("pwdLastSet", &crate::ad::nt_time(crate::manage::EPOCH as i64).to_string()).with("accountExpires", "9223372036854775807");
                // (only for those who ask)
                let groups = [p.primary()].into_iter().chain(p.groups.iter().filter_map(|g| self.group_rid(g)));
                e.set("tokenGroups", groups.map(|r| self.rid_sid(r)).collect());
            }
            v.push(e);
        }
        if self.is_dc() {
            for (rid, name) in BUILTIN {
                v.push(Entry::new(format!("CN={name},CN=Builtin,{base}"), &["top", "group"]).with("cn", name).with("sAMAccountName", name).raw("objectSid", &crate::ad::sid(5, &[32, rid])).with("groupType", "-2147483643"));
            }
        }
        for (id, p, version) in &gpos {
            let (user, machine) = (p.extensions(Target::User), p.extensions(Target::Computer));
            v.push(Entry::new(format!("CN={id},CN=Policies,CN=System,{base}"), &["top", "container", "groupPolicyContainer"]).with("displayName", &p.name).with("objectCategory", &category("Group-Policy-Container"))
                .with("gPCFileSysPath", &format!("\\\\{dom}\\sysvol\\{dom}\\Policies\\{id}")).with("versionNumber", &version.to_string()).with("flags", "0").with("gPCFunctionalityVersion", "2")
                .many("gPCUserExtensionNames", [user]).many("gPCMachineExtensionNames", [machine]).raw("nTSecurityDescriptor", &self.policy_rights(p))
                .raw("objectGUID", &guid_parse(id).unwrap_or_default()));
        }
        for e in &mut v {
            if e.get("objectGUID").is_empty() {
                let g = self.guid(e.get("sAMAccountName").first().map_or(if e.dn == base { "domain".into() } else { low(e.dn.as_bytes()) }, |n| low(n)).as_str());
                e.set("objectGUID", vec![g.to_vec()]);
            }
            if e.get("nTSecurityDescriptor").is_empty() {
                // (a PC may take over an account only if its owner agrees)
                let admins = crate::ad::sid(5, &[32, 544]);
                let owner = e.get("mS-DS-CreatorSID").first().unwrap_or(&admins).clone();
                e.set("nTSecurityDescriptor", vec![crate::ad::security(&owner, &[(0xf_01ff, admins.clone(), None), (0x2_0094, crate::ad::sid(5, &[11]), None)])]);
            }
            e.set("whenCreated", vec![born.into()]);
            e.set("whenChanged", vec![born.into()]);
            e.set("uSNChanged", vec![b"4096".to_vec()]);
            if e.get("instanceType").is_empty() {
                e.set("instanceType", vec![b"4".to_vec()]);
            }
        }
        v
    }

    fn root_entry(&self, ctx: &Ctx) -> Entry {
        let (base, host) = (dc(&self.office.domain), self.dc_name(ctx));
        let config = format!("CN=Configuration,{base}");
        let (y, m, d, h, min, s) = civil(self.unix(ctx));
        let text = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
        let server = format!("CN={},CN=Servers,CN={SITE},CN=Sites,{config}", Self::computer_name(&ctx.dev_name));
        Entry { dn: String::new(), at: vec![] }
            .with("currentTime", &format!("{y:04}{m:02}{d:02}{h:02}{min:02}{s:02}.0Z"))
            .with("defaultNamingContext", &base).with("rootDomainNamingContext", &base).with("configurationNamingContext", &config).with("schemaNamingContext", &format!("CN=Schema,{config}"))
            .with("subschemaSubentry", &format!("CN=Aggregate,CN=Schema,{config}")).many("namingContexts", [base.clone(), config.clone(), format!("CN=Schema,{config}")])
            .with("dnsHostName", &host).with("serverName", &server).with("dsServiceName", &format!("CN=NTDS Settings,{server}"))
            .with("ldapServiceName", &format!("{}:{}$@{}", self.office.domain.to_lowercase(), Self::computer_name(&ctx.dev_name).to_lowercase(), self.office.domain.to_uppercase()))
            .with("highestCommittedUSN", "4096").with("supportedLDAPVersion", "3").many("supportedExtension", [String::from_utf8_lossy(START_TLS).into_owned()]).many("supportedControl", text(&CONTROLS))
            .many("supportedSASLMechanisms", text(&["GSSAPI", "GSS-SPNEGO"])).many("supportedCapabilities", text(&["1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1670", "1.2.840.113556.1.4.1791", "1.2.840.113556.1.4.1935", "1.2.840.113556.1.4.2080"]))
            .with("isSynchronized", "TRUE").with("isGlobalCatalogReady", "TRUE").with("domainFunctionality", "6").with("forestFunctionality", "6").with("domainControllerFunctionality", "6")
    }

    /// The place a name means: also "<GUID=…>", "<SID=…>", "<WKGUID=…,…>".
    fn real_base(&self, base: &str, all: &[Entry]) -> String {
        let Some(x) = base.strip_prefix('<').and_then(|b| b.strip_suffix('>')) else { return base.to_lowercase() };
        let (kind, v) = x.split_once('=').unwrap_or(("", ""));
        let by = |name: &str, value: Vec<u8>| all.iter().find(|e| e.get(name).first() == Some(&value)).map(|e| e.dn.to_lowercase());
        let bytes = |h: &str| (0..h.len() / 2).map(|i| u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()).collect::<Option<Vec<u8>>>();
        match kind.to_uppercase().as_str() {
            "GUID" => if v.contains('-') { guid_parse(v).map(|g| g.to_vec()) } else { bytes(v) }.and_then(|g| by("objectGUID", g)),
            "SID" => sid_parse(v).or_else(|| bytes(v)).and_then(|s| by("objectSid", s)),
            "WKGUID" => v.split_once(',').and_then(|(id, dn)| {
                let e = all.iter().find(|e| e.dn.eq_ignore_ascii_case(dn))?;
                e.get("wellKnownObjects").iter().map(|w| String::from_utf8_lossy(w).into_owned()).find_map(|w| {
                    let mut p = w.splitn(4, ':').skip(2);
                    (p.next()?.eq_ignore_ascii_case(id)).then(|| p.next().map(str::to_lowercase))?
                })
            }),
            _ => None,
        }.unwrap_or_else(|| "?".into())
    }

    pub(crate) fn ldap_serve(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        self.number_accounts();
        loop {
            let tls = d.encrypted();
            let Role::LdapServer(s) = &mut d.role else { break };
            // messages come as they are or, after a login, protected
            if s.guard.is_some() && d.rx.first() == Some(&0) {
                let Some(n) = d.rx.get(..4).map(|n| u32::from_be_bytes(n.try_into().unwrap()) as usize) else { break };
                if d.rx.len() < n + 4 {
                    break;
                }
                let b: Vec<u8> = d.rx.drain(..n + 4).skip(4).collect();
                let seal = s.seal;
                let Some(p) = s.guard.as_mut().and_then(|g| g.unwrap(&b, seal)) else {
                    ctx.log(Layer::App, format!("ディレクトリ: {} からのメッセージの署名が違う", key.2));
                    out.push(AppAction::Close);
                    return out;
                };
                s.plain.extend(p);
                s.wrapped = true;
            } else if s.plain.is_empty() && !d.rx.is_empty() {
                s.plain.append(&mut d.rx);
                s.wrapped = false;
            }
            let mut any = false;
            while let Some(m) = next(&mut s.plain) {
                any = true;
                // (a login protects what comes after it, not its own answer)
                let (wrap, secret) = (s.wrapped, tls || s.wrapped && s.seal);
                let (answers, end) = self.ldap_message(ctx, key, s, m, tls, secret);
                for a in answers {
                    let b = match &mut s.guard {
                        Some(g) if wrap => {
                            let random = self.fresh_key()[..16].try_into().unwrap();
                            let b = g.wrap(&a, s.seal, &random);
                            [&(b.len() as u32).to_be_bytes()[..], &b].concat()
                        }
                        _ => a,
                    };
                    out.push(AppAction::Write(b));
                }
                out.extend(end);
                if matches!(out.last(), Some(AppAction::StartTls | AppAction::Close)) {
                    return out;
                }
            }
            if !any && (s.guard.is_none() || d.rx.first() != Some(&0)) {
                // (only the beginning of a message: put it back)
                let rest = std::mem::take(&mut s.plain);
                if !s.wrapped {
                    d.rx.splice(..0, rest);
                } else {
                    s.plain = rest;
                }
                break;
            }
        }
        out
    }

    fn ldap_message(&mut self, ctx: &mut Ctx, key: ConnKey, s: &mut Server, m: Message, tls: bool, secret: bool) -> (Vec<Vec<u8>>, Option<AppAction>) {
        let all = ber::all(&m.body).unwrap_or_default();
        let one = |op: Vec<u8>| (vec![message(m.id, op)], None);
        let answer = match m.op { 0x60 => 0x61, 0x63 => 0x65, 0x77 => 0x78, op => op + 1 };
        if let Some(c) = m.controls.iter().find(|c| c.1 && !CONTROLS.contains(&c.0.as_str())) {
            return one(result(answer, 12, &format!("unknown control {}", c.0), None));
        }
        let name = |i: usize| all.get(i).map_or(String::new(), |x| String::from_utf8_lossy(x.1).into_owned());
        match m.op {
            0x60 => one(self.ldap_bind(ctx, key, s, &name(1), all.get(2).copied(), tls)),
            0x63 => {
                let [(_, base), (_, scope), _, (_, limit), _, (_, names_only), (ftag, f), attrs @ ..] = &all[..] else { return (vec![], Some(AppAction::Close)) };
                let (base, scope, limit) = (String::from_utf8_lossy(base).into_owned(), ber::number(scope), ber::number(limit) as usize);
                let root = base.is_empty() && scope == 0;
                if s.who.is_none() && !root {
                    return one(result(0x65, 1, "000004DC: LdapErr: In order to perform this operation a successful bind must be completed on the connection.", None));
                }
                let want: Vec<String> = attrs.first().and_then(|a| ber::all(a.1)).unwrap_or_default().iter().map(|a| low(a.1)).collect();
                let mut code = 0;
                let list = if root {
                    let mut e = self.root_entry(ctx);
                    if want.iter().any(|w| w == "netlogon") {
                        // (the same question can come over TCP)
                        let q = ber::seq(0x30, &[ber::int(2, 1), ber::tlv(0x63, &m.body)]);
                        let ip = |a| match a { std::net::IpAddr::V4(a) => a, _ => std::net::Ipv4Addr::UNSPECIFIED };
                        if let Some(r) = self.cldap(ctx, ip(key.0), ip(key.2), &q) {
                            let v = ber::all(&r).and_then(|x| Some(ber::all(ber::all(ber::all(x.first()?.1)?.get(1)?.1)?.get(1)?.1)?.first()?.1.to_vec()))
                                .and_then(|a| Some(ber::all(ber::all(&a)?.get(1)?.1)?.first()?.1.to_vec()));
                            e.set("netlogon", vec![v.unwrap_or_default()]);
                        }
                    }
                    vec![e]
                } else {
                    let all = self.entries(ctx);
                    let base = self.real_base(&base, &all);
                    if !base.is_empty() && !all.iter().any(|e| e.dn.eq_ignore_ascii_case(&base)) {
                        code = 32;
                    }
                    all.into_iter().filter(|e| {
                        let dn = e.dn.to_lowercase();
                        let parent = dn.split_once(',').map_or("", |x| x.1);
                        (match scope {
                            0 => dn == base,
                            1 => parent == base,
                            _ => dn == base || dn.ends_with(&format!(",{base}")) || base.is_empty(),
                        }) && matches(e, *ftag, f)
                    }).collect()
                };
                // page after page; the cookie says where to go on
                let mut done = vec![];
                let mut list = list;
                if let Some(p) = m.controls.iter().find(|c| c.0 == PAGED).and_then(|c| ber::all(ber::all(&c.2)?.first()?.1).map(|p| p.iter().map(|x| x.1.to_vec()).collect::<Vec<_>>())) {
                    let size = p.first().map_or(1000, |n| ber::number(n)).clamp(0, 1000) as usize;
                    let from = p.get(1).and_then(|c| c[..].try_into().ok()).map_or(0, u32::from_be_bytes) as usize;
                    let total = list.len();
                    list = list.into_iter().skip(from).take(size).collect();
                    let cookie = if from + size < total && size > 0 { ((from + size) as u32).to_be_bytes().to_vec() } else { vec![] };
                    let v = ber::seq(0x30, &[ber::int(2, 0), ber::tlv(4, &cookie)]);
                    done = ber::tlv(0xa0, &ber::seq(0x30, &[ber::text(PAGED), ber::tlv(4, &v)]));
                } else if limit > 0 && list.len() > limit {
                    list.truncate(limit);
                    code = 4;
                }
                let long = m.controls.iter().any(|c| c.0 == EXTENDED_DN);
                let mut out = vec![];
                for e in list {
                    // (some are only for those who ask for them by name)
                    let asked = |a: &str| want.iter().any(|w| *w == a.to_lowercase());
                    let usual = |a: &str| (want.is_empty() || want.iter().any(|w| w == "*")) && !["ntsecuritydescriptor", "tokengroups", "msds-keyversionnumber"].contains(&a.to_lowercase().as_str());
                    let at: Vec<Vec<u8>> = e.at.iter().filter(|a| asked(&a.0) || usual(&a.0))
                        .map(|(a, v)| ber::seq(0x30, &[ber::text(a), ber::seq(0x31, &if **names_only == [0] { v.iter().map(|x| ber::tlv(4, x)).collect::<Vec<_>>() } else { vec![] })])).collect();
                    let mut dn = e.dn.clone();
                    if long {
                        let id = |n: &str| e.get(n).first().cloned().unwrap_or_default();
                        let guid = id("objectGUID").try_into().map_or(String::new(), |g| format!("<GUID={}>;", guid_text(&g)));
                        let sid = if e.get("objectSid").is_empty() { String::new() } else { format!("<SID={}>;", sid_text(&id("objectSid"))) };
                        dn = format!("{guid}{sid}{dn}");
                    }
                    out.push(message(m.id, ber::seq(0x64, &[ber::text(&dn), ber::seq(0x30, &at)])));
                }
                let end = result(0x65, code, if code == 32 { "0000208D: NameErr: DSID-03100245, problem 2001 (NO_OBJECT)" } else { "" }, None);
                out.push(ber::seq(0x30, &[ber::int(2, m.id), end, done]));
                (out, None)
            }
            0x42 => (vec![], Some(AppAction::Close)),
            0x77 if all.first().is_some_and(|x| x.1 == START_TLS) && !tls => (vec![message(m.id, result(0x78, 0, "", None))], Some(AppAction::StartTls)),
            // who am I?
            0x77 if all.first().is_some_and(|x| x.1 == b"1.3.6.1.4.1.4203.1.11.3") => {
                let me = s.who.as_ref().map_or(String::new(), |w| format!("u:{}\\{}", self.netbios(), w.name));
                one(ber::seq(0x78, &[ber::int(10, 0), ber::text(""), ber::text(""), ber::tlv(0x8b, me.as_bytes())]))
            }
            0x77 => one(result(0x78, 2, "unsupported extended operation", None)),
            0x50 => (vec![], None),
            0x66 | 0x68 | 0x4a => {
                let Some(who) = s.who.clone() else { return one(result(answer, 1, "a successful bind must be completed", None)) };
                let (code, text) = match m.op {
                    0x66 => self.ldap_modify(ctx, &who, &name(0), &all, secret),
                    0x68 => self.ldap_add(ctx, &who, &all, secret),
                    _ => self.ldap_delete(ctx, &who, &String::from_utf8_lossy(&m.body)),
                };
                one(result(answer, code, text, None))
            }
            // (nothing else can be changed from outside)
            0x6c | 0x6e => one(result(answer, 53, "", None)),
            _ => (vec![], Some(AppAction::Close)),
        }
    }

    fn ldap_bind(&mut self, ctx: &mut Ctx, key: ConnKey, s: &mut Server, name: &str, how: Option<(u8, &[u8])>, tls: bool) -> Vec<u8> {
        let verdict = match how {
            Some((0x80, [])) if name.is_empty() => {
                s.who = None;
                return result(0x61, 0, "", None);
            }
            Some((0x80, _)) if self.office.require_tls && !tls => {
                ctx.log(Layer::App, format!("ディレクトリ: {name} ({}) のログインを拒否: 暗号化されていない", key.2));
                return result(0x61, 8, "00002028: LdapErr: The server requires binds to turn on integrity checking if SSL\\TLS are not already active on the connection", None);
            }
            Some((0x80, pw)) => {
                let pw = String::from_utf8_lossy(pw).into_owned();
                self.check_account(ctx, name, |a| a.password == pw && !pw.is_empty()).map(|w| (w, None))
            }
            // the older way to say NTLM: the answers are where a name would be
            Some((0x89, _)) => return ber::seq(0x61, &[ber::int(10, 0), ber::text("NTLM"), ber::text("")]),
            Some((t @ (0x8a | 0x8b), token)) => match s.login.step(self, ctx, token, false) {
                Step::More(c) if t == 0x8a => return ber::seq(0x61, &[ber::int(10, 0), ber::tlv(4, &c), ber::text("")]),
                Step::Done(_) => {
                    (s.guard, s.seal) = (s.login.guard.take(), s.login.seal);
                    Ok((s.login.who.take().unwrap_or_default(), None))
                }
                _ => Err("52e"),
            },
            Some((0xa3, sasl)) => {
                let p = ber::all(sasl).unwrap_or_default();
                let (mech, token) = (p.first().map_or(String::new(), |x| low(x.1)), p.get(1).map_or(vec![], |x| x.1.to_vec()));
                if s.offer > 0 && mech == "gssapi" {
                    return self.ldap_protection(ctx, key, s, &token);
                }
                if !matches!(mech.as_str(), "gssapi" | "gss-spnego") {
                    return result(0x61, 7, "authMethodNotSupported", None);
                }
                if token.is_empty() {
                    // (they want to see first what we can do)
                    return result(0x61, 14, "", Some(&ntlm::spnego::init(None, self.has_service_key())));
                }
                if s.login.who.is_some() {
                    s.login = Login::default();
                    s.guard = None;
                }
                match s.login.step(self, ctx, &token, false) {
                    Step::More(t) => return result(0x61, 14, "", Some(&t)),
                    Step::Done(t) => {
                        let who = s.login.who.clone().unwrap_or_default();
                        (s.guard, s.seal) = (s.login.guard.take(), s.login.seal);
                        if mech == "gssapi" {
                            // what follows is the choice of the protection
                            s.offer = 1;
                            s.who = None;
                            return result(0x61, 14, "", Some(&t));
                        }
                        // (the servers of this lab pass logins on without the wrapper,
                        // and need the key of the session to sign what follows)
                        let t = if token.starts_with(b"NTLMSSP\0") { who.key.to_vec() } else { t };
                        Ok((who, Some(t)))
                    }
                    Step::Failed(e) => {
                        ctx.log(Layer::App, format!("ディレクトリ: {} のログインを拒否: {e}", key.2));
                        Err(if ["525", "52e", "533", "775"].contains(&e.as_str()) { match e.as_str() { "525" => "525", "533" => "533", "775" => "775", _ => "52e" } } else { "57" })
                    }
                }
            }
            _ => Err("52e"),
        };
        match verdict {
            Ok((who, token)) => {
                ctx.log(Layer::App, format!("ディレクトリ: {} ({}) を確認: 正しい", who.name, key.2));
                s.who = Some(who).filter(|w| !w.name.is_empty());
                result(0x61, 0, "", token.as_deref())
            }
            Err(e) => {
                ctx.log(Layer::App, format!("ディレクトリ: {name} ({}) を拒否: {}", key.2, explain(&failure(e))));
                s.who = None;
                result(0x61, 49, &failure(e), None)
            }
        }
    }

    /// RFC 4752: none, signed or encrypted messages from now on.
    fn ldap_protection(&mut self, ctx: &mut Ctx, key: ConnKey, s: &mut Server, token: &[u8]) -> Vec<u8> {
        let seal = s.seal;
        let Some(g) = &mut s.guard else { return result(0x61, 49, "", None) };
        if s.offer == 1 {
            s.offer = 2;
            return result(0x61, 14, "", Some(&g.wrap_open(&[7, 0, 0xff, 0xff])));
        }
        s.offer = 0;
        let choice = g.unwrap(token, seal).and_then(|c| c.first().copied());
        let Some(choice) = choice.filter(|c| matches!(c, 1 | 2 | 4)) else { return result(0x61, 49, &failure("57"), None) };
        s.seal = choice == 4;
        if choice == 1 {
            s.guard = None;
        }
        s.who = s.login.who.clone();
        ctx.log(Layer::App, format!("ディレクトリ: {} ({}) を確認: 正しい (Kerberos)", s.who.as_ref().map_or("", |w| &w.name), key.2));
        result(0x61, 0, "", None)
    }

    fn attributes(b: &[u8]) -> BTreeMap<String, Values> {
        ber::all(b).unwrap_or_default().iter().filter_map(|a| {
            let p = ber::all(a.1)?;
            Some((String::from_utf8_lossy(p.first()?.1).into_owned(), ber::all(p.get(1)?.1)?.iter().map(|v| v.1.to_vec()).collect()))
        }).collect()
    }

    /// The new password in `unicodePwd`: between quotation marks.
    fn quoted(b: &[u8]) -> Option<&[u8]> {
        b.strip_prefix(b"\"\0")?.strip_suffix(b"\"\0").filter(|p| !p.is_empty())
    }

    fn ldap_add(&mut self, ctx: &mut Ctx, who: &Identity, all: &[(u8, &[u8])], secret: bool) -> (i64, &'static str) {
        let at = Self::attributes(all.get(1).map_or(&[], |x| x.1));
        let get = |n: &str| at.iter().find(|a| a.0.eq_ignore_ascii_case(n)).map(|a| a.1);
        let dn = all.first().map_or(String::new(), |x| String::from_utf8_lossy(x.1).into_owned());
        let name = get("sAMAccountName").and_then(|v| v.first()).map_or(plain_name(&dn), |b| String::from_utf8_lossy(b).into_owned());
        let name = name.trim_end_matches('$').to_uppercase();
        let password = get("unicodePwd").and_then(|v| v.first());
        if !get("objectClass").is_some_and(|c| c.iter().any(|c| c.eq_ignore_ascii_case(b"computer"))) || name.is_empty() || name.len() > 15 {
            return (53, "only computers can be added here");
        }
        if password.is_some() && !secret {
            return (53, "passwords can be set only on an encrypted connection");
        }
        if password.is_some_and(|p| Self::quoted(p).is_none()) {
            return (19, "0000052D: the password is not in the right form");
        }
        let exists = self.office.computers.iter().any(|c| c.name == name) || Self::computer_name(&ctx.dev_name) == name;
        if exists && !(self.may_change(&who.name, &name) && password.is_some()) {
            return (68, "00000524: UpdErr: problem 6005 (ENTRY_EXISTS)");
        }
        let kept = self.office.computers.iter().find(|c| c.name == name).map(|c| c.attributes.clone());
        self.add_computer(ctx, &name, &who.name);
        if let Some(a) = kept {
            if let Some(c) = self.office.computers.iter_mut().find(|c| c.name == name) {
                c.attributes = a;
            }
        }
        if let Some(p) = password.and_then(|p| Self::quoted(p)) {
            self.change_password(ctx, &format!("{name}$"), p);
        }
        for (k, v) in &at {
            self.keep_attribute(&name, k, 2, v);
        }
        (0, "")
    }

    /// What a computer (or who joined it) writes about it. 0 add, 1 delete, 2 replace.
    fn keep_attribute(&mut self, pc: &str, name: &str, how: i64, v: &[Vec<u8>]) {
        const OURS: [&str; 14] = ["objectclass", "samaccountname", "unicodepwd", "useraccountcontrol", "cn", "name", "distinguishedname", "objectsid", "objectguid", "objectcategory", "primarygroupid", "msds-keyversionnumber", "pwdlastset", "ntsecuritydescriptor"];
        if OURS.contains(&name.to_lowercase().as_str()) {
            return;
        }
        let Some(c) = self.office.computers.iter_mut().find(|c| c.name.eq_ignore_ascii_case(pc)) else { return };
        let text: Vec<String> = v.iter().filter_map(|x| String::from_utf8(x.clone()).ok()).collect();
        let name = c.attributes.keys().find(|k| k.eq_ignore_ascii_case(name)).cloned().unwrap_or(name.into());
        let list = c.attributes.entry(name.clone()).or_default();
        if how == 2 || (how == 1 && text.is_empty()) {
            list.clear();
        }
        list.retain(|x| !text.iter().any(|t| t.eq_ignore_ascii_case(x)));
        if how != 1 {
            list.extend(text);
        }
        if list.is_empty() {
            c.attributes.remove(&name);
        }
    }

    fn ldap_modify(&mut self, ctx: &mut Ctx, who: &Identity, dn: &str, all: &[(u8, &[u8])], secret: bool) -> (i64, &'static str) {
        let entries = self.entries(ctx);
        let dn = self.real_base(dn, &entries);
        let Some(name) = entries.iter().find(|e| e.dn.to_lowercase() == dn).and_then(|e| e.get("sAMAccountName").first().map(|n| String::from_utf8_lossy(n).into_owned())) else {
            return (32, "0000208D: NameErr: problem 2001 (NO_OBJECT)");
        };
        if !self.may_change(&who.name, &name) {
            ctx.notice(4, "AUTH", format!("ディレクトリ: {} は {name} を変更できない", who.name));
            return (50, "00002098: SecErr: problem 4003 (INSUFF_ACCESS_RIGHTS)");
        }
        let changes: Vec<(i64, String, Values)> = all.get(1).and_then(|x| ber::all(x.1)).unwrap_or_default().iter().filter_map(|c| {
            let p = ber::all(c.1)?;
            let a = ber::all(p.get(1)?.1)?;
            Some((ber::number(p.first()?.1), String::from_utf8_lossy(a.first()?.1).into_owned(), ber::all(a.get(1)?.1)?.iter().map(|v| v.1.to_vec()).collect()))
        }).collect();
        for (how, attribute, v) in changes {
            if attribute.eq_ignore_ascii_case("unicodePwd") {
                if !secret {
                    return (53, "passwords can be set only on an encrypted connection");
                }
                // (the old one, to be deleted, was enough to log in)
                if how == 1 {
                    continue;
                }
                let Some(p) = v.first().and_then(|p| Self::quoted(p)) else { return (19, "0000052D: the password is not in the right form") };
                self.change_password(ctx, &name, p);
            } else if let Some(pc) = name.strip_suffix('$') {
                self.keep_attribute(pc, &attribute, how, &v);
            } else {
                return (53, "users are changed in the settings");
            }
        }
        (0, "")
    }

    fn ldap_delete(&mut self, ctx: &mut Ctx, who: &Identity, dn: &str) -> (i64, &'static str) {
        let pc = plain_name(dn);
        if !self.office.computers.iter().any(|c| c.name.eq_ignore_ascii_case(&pc) && self.computer_dn(&c.name).eq_ignore_ascii_case(dn)) {
            return (32, "0000208D: NameErr: problem 2001 (NO_OBJECT)");
        }
        if !self.may_change(&who.name, &format!("{pc}$")) {
            return (50, "00002098: SecErr: problem 4003 (INSUFF_ACCESS_RIGHTS)");
        }
        ctx.notice(5, "AUTH", format!("{pc} をドメインから削除 ({} による)", who.name));
        self.office.computers.retain(|c| !c.name.eq_ignore_ascii_case(&pc));
        (0, "")
    }

    pub(crate) fn rpc_serve(&mut self, ctx: &mut Ctx, key: ConnKey, d: &mut Desk) -> Vec<AppAction> {
        let data = std::mem::take(&mut d.rx);
        let Role::Rpc(c) = &mut d.role else { return vec![] };
        let c: &mut Rpc = c;
        match self.rpc_input(ctx, c, key.0, key.2, &data) {
            Ok(v) => v.into_iter().map(AppAction::Write).collect(),
            Err(()) => vec![AppAction::Close],
        }
    }

    pub(crate) fn kpasswd_serve(&mut self, ctx: &mut Ctx, d: &mut Desk) -> Vec<AppAction> {
        let mut out = vec![];
        while let Some(b) = krb5::next(&mut d.rx) {
            match self.kpasswd(ctx, &b) {
                Some(r) => out.push(AppAction::Write(krb5::framed(&r))),
                None => out.push(AppAction::Close),
            }
        }
        out
    }
}

/// How values look on the screen.
pub(crate) fn shown(attribute: &str, v: &[u8]) -> String {
    match attribute.to_lowercase().as_str() {
        "objectsid" => sid_text(v),
        "objectguid" => v.try_into().map_or(String::new(), |g| guid_text(&g)),
        _ => String::from_utf8_lossy(v).into_owned(),
    }
}

/// So that `ntlm` messages are recognised in packet views.
pub(crate) fn is_wrapped(b: &[u8]) -> bool {
    b.first() == Some(&0) && b.len() > 20 && (b[4..].starts_with(&[5, 4]) || b[4..].starts_with(&[1, 0, 0, 0]) && ntlm::find(b).is_none())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desk::filter;

    #[test]
    fn filters_find_entries() {
        let e = Entry::new("CN=sato".into(), &["top", "user"]).with("cn", "sato").with("userAccountControl", "514").with("objectCategory", "CN=Person,CN=Schema");
        let hit = |s: &str| {
            let f = filter(s).unwrap();
            let (t, b) = ber::read(&mut Rd(&f)).map(|(t, b)| (t, b.to_vec())).unwrap();
            matches(&e, t, &b)
        };
        assert!(hit("(cn=SATO)") && hit("(cn=*)") && hit("(cn=s*o)") && hit("(&(objectClass=user)(!(cn=x)))") && hit("(|(cn=x)(cn=*at*))"));
        let bits = |n: &str| matches(&e, 0xa9, &[ber::tlv(0x81, b"1.2.840.113556.1.4.803"), ber::tlv(0x82, b"userAccountControl"), ber::tlv(0x83, n.as_bytes())].concat());
        assert!(bits("2") && !bits("3") && hit("(objectCategory=user)") && !hit("(objectCategory=group)"));
        assert!(!hit("(mail=*)") && !hit("(cn=a*)") && !hit("(&(objectClass=user)(cn=x))"));
        assert!(filter("(cn=a").is_none());
        assert_eq!(plain_name("CORP\\sato"), "sato");
        assert_eq!(plain_name("CN=sato,CN=Users,DC=corp"), "sato");
    }
}
