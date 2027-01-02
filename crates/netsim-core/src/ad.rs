//! What makes a directory an Active Directory domain: security identifiers,
//! the accounts of people, groups and computers as Windows numbers them, the
//! signed list of groups in a ticket (MS-PAC), and the answer that tells a
//! computer where the domain controller is (MS-ADTS 6.3).

use crate::desk::{plain_name, Computer};
use crate::device::Ctx;
use crate::ipnode::IpNode;
use crate::krb5;
use crate::ndr::W;
use crate::smb::ntlm::{self, wide};
use crate::smb::{u16at, u32at};
use std::net::Ipv4Addr;

pub(crate) const SITE: &str = "Default-First-Site-Name";
pub(crate) const USERS: u32 = 513;
pub(crate) const COMPUTERS: u32 = 515;
pub(crate) const CONTROLLERS: u32 = 516;
/// The domain controller itself.
const SELF: u32 = 1000;
const WELL_KNOWN: [(u32, &str); 5] = [(512, "Domain Admins"), (USERS, "Domain Users"), (514, "Domain Guests"), (COMPUTERS, "Domain Computers"), (CONTROLLERS, "Domain Controllers")];
/// Groups every computer has: (number, name).
pub(crate) const BUILTIN: [(u32, &str); 4] = [(544, "Administrators"), (545, "Users"), (546, "Guests"), (555, "Remote Desktop Users")];
/// (authority, number, name, domain)
const WORLD: [(u8, u32, &str, &str); 7] = [(1, 0, "Everyone", ""), (5, 7, "ANONYMOUS LOGON", "NT AUTHORITY"), (5, 9, "ENTERPRISE DOMAIN CONTROLLERS", "NT AUTHORITY"),
    (5, 11, "Authenticated Users", "NT AUTHORITY"), (5, 18, "SYSTEM", "NT AUTHORITY"), (5, 19, "LOCAL SERVICE", "NT AUTHORITY"), (5, 20, "NETWORK SERVICE", "NT AUTHORITY")];

pub(crate) fn sid(authority: u8, subs: &[u32]) -> Vec<u8> {
    let mut b = vec![1, subs.len() as u8, 0, 0, 0, 0, 0, authority];
    subs.iter().for_each(|s| b.extend(s.to_le_bytes()));
    b
}

pub(crate) fn sid_text(b: &[u8]) -> String {
    let mut s = format!("S-{}-{}", b.first().unwrap_or(&1), b.get(7).unwrap_or(&0));
    for i in 0..b.get(8..).map_or(0, |x| x.len() / 4) {
        s += &format!("-{}", u32at(b, 8 + 4 * i));
    }
    s
}

pub(crate) fn sid_parse(s: &str) -> Option<Vec<u8>> {
    let mut p = s.strip_prefix("S-1-").or(s.strip_prefix("s-1-"))?.split('-').map(|x| x.parse::<u32>().ok());
    let a = p.next()??;
    Some(sid(a as u8, &p.collect::<Option<Vec<_>>>()?))
}

pub(crate) fn guid_text(g: &[u8; 16]) -> String {
    format!("{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}", u32at(g, 0), u16at(g, 4), u16at(g, 6), g[8], g[9], g[10..].iter().map(|x| format!("{x:02x}")).collect::<String>())
}

pub(crate) fn guid_parse(s: &str) -> Option<[u8; 16]> {
    let h: String = s.chars().filter(|c| !matches!(c, '-' | '{' | '}')).collect();
    let v: Vec<u8> = (0..16).map(|i| u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()).collect::<Option<_>>()?;
    let mut g: [u8; 16] = v.try_into().ok()?;
    g[..4].reverse();
    g[4..6].reverse();
    g[6..8].reverse();
    Some(g)
}

/// 100 ns steps since 1601.
pub(crate) fn nt_time(unix: i64) -> u64 {
    (unix + 11_644_473_600).max(0) as u64 * 10_000_000
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    User,
    Group,
    Computer,
}

/// An account of the domain.
#[derive(Clone, Debug)]
pub(crate) struct Principal {
    /// "sato", "Sales", "PC1$"
    pub name: String,
    pub kind: Kind,
    pub rid: u32,
    pub full: String,
    /// Names of the groups.
    pub groups: Vec<String>,
    pub password: String,
    pub nt: [u8; 16],
    pub disabled: bool,
}

impl Principal {
    /// The user account control bits of the directory.
    pub fn control(&self) -> u32 {
        (match self.kind {
            _ if self.rid == SELF => 0x82000,
            Kind::Computer => 0x1000,
            _ => 0x200,
        }) | if self.disabled { 2 } else { 0 }
    }
    /// The same bits as the SAM service has them.
    pub fn flags(&self) -> u32 {
        (match self.kind {
            _ if self.rid == SELF => 0x100,
            Kind::Computer => 0x80,
            _ => 0x10,
        }) | u32::from(self.disabled)
    }
    pub fn primary(&self) -> u32 {
        match self.kind {
            _ if self.rid == SELF => CONTROLLERS,
            Kind::Computer => COMPUTERS,
            _ => USERS,
        }
    }
}

impl Computer {
    pub(crate) fn hash(&self) -> [u8; 16] {
        let v: Vec<u8> = (0..16).filter_map(|i| u8::from_str_radix(self.nt.get(2 * i..2 * i + 2)?, 16).ok()).collect();
        v.try_into().unwrap_or_else(|_| ntlm::nt_hash(&wide(&self.password)))
    }
    /// A password as it comes: UTF-16, not always a correct text.
    pub(crate) fn set_password(&mut self, raw: &[u8]) {
        self.password = ntlm::narrow(raw);
        self.nt = if wide(&self.password) == raw { String::new() } else { ntlm::nt_hash(raw).iter().map(|x| format!("{x:02x}")).collect() };
    }
}

fn key(kind: Kind, name: &str) -> String {
    format!("{}{}", if kind == Kind::Group { "@" } else { "" }, name.to_lowercase())
}

impl IpNode {
    /// Is this the domain controller of a domain?
    pub(crate) fn is_dc(&self) -> bool {
        self.office.directory && !self.office.domain.is_empty()
    }

    /// The short name of the domain.
    pub(crate) fn netbios(&self) -> String {
        self.office.domain.split('.').next().unwrap_or("").to_uppercase().chars().take(15).collect()
    }

    pub(crate) fn dc_name(&self, ctx: &Ctx) -> String {
        format!("{}.{}", Self::computer_name(&ctx.dev_name).to_lowercase(), self.office.domain.to_lowercase())
    }

    pub(crate) fn domain_sid(&self) -> Vec<u8> {
        let h = self.secret_key("sid");
        sid(5, &[21, u32at(&h, 0), u32at(&h, 4), u32at(&h, 8)])
    }

    pub(crate) fn rid_sid(&self, rid: u32) -> Vec<u8> {
        let mut s = self.domain_sid();
        s[1] += 1;
        s.extend(rid.to_le_bytes());
        s
    }

    /// The identifier of anything in this domain; always the same.
    pub(crate) fn guid(&self, of: &str) -> [u8; 16] {
        let mut g: [u8; 16] = self.secret_key(&format!("guid {}", of.to_lowercase()))[..16].try_into().unwrap();
        (g[7], g[8]) = (g[7] & 15 | 0x40, g[8] & 63 | 0x80);
        g
    }

    /// Everybody gets a number, once and for all.
    pub(crate) fn number_accounts(&mut self) {
        let o = &self.office;
        let mut all: Vec<String> = o.accounts.iter().map(|a| key(Kind::User, &a.name)).collect();
        all.extend(o.accounts.iter().flat_map(|a| a.groups.iter().map(|g| key(Kind::Group, g))));
        all.extend(o.computers.iter().map(|c| key(Kind::Computer, &format!("{}$", c.name))));
        all.retain(|k| !self.office.rids.contains_key(k) && !WELL_KNOWN.iter().any(|w| key(Kind::Group, w.1) == *k));
        for k in all {
            let next = self.office.rids.values().max().copied().unwrap_or(1100).max(1100) + 1;
            self.office.rids.entry(k).or_insert(next);
        }
    }

    pub(crate) fn group_rid(&self, name: &str) -> Option<u32> {
        WELL_KNOWN.iter().find(|w| w.1.eq_ignore_ascii_case(name)).map(|w| w.0).or(self.office.rids.get(&key(Kind::Group, name)).copied())
    }

    pub(crate) fn principals(&self, dev: &str) -> Vec<Principal> {
        let rid = |kind, name: &str| match kind {
            Kind::Group => self.group_rid(name).unwrap_or(0),
            _ => self.office.rids.get(&key(kind, name)).copied().unwrap_or(0),
        };
        let mut v: Vec<Principal> = self.office.accounts.iter().map(|a| Principal {
            name: a.name.clone(), kind: Kind::User, rid: rid(Kind::User, &a.name), full: a.full_name.clone(), groups: a.groups.iter().filter(|g| !g.is_empty()).cloned().collect(),
            password: a.password.clone(), nt: ntlm::nt_hash(&wide(&a.password)), disabled: a.disabled,
        }).collect();
        let pc = |name: &str, rid, password: &str, nt| Principal { name: format!("{name}$"), kind: Kind::Computer, rid, full: String::new(), groups: vec![], password: password.into(), nt, disabled: false };
        v.push(pc(&Self::computer_name(dev), SELF, "", self.secret_key("self")[..16].try_into().unwrap()));
        v.extend(self.office.computers.iter().map(|c| pc(&c.name, rid(Kind::Computer, &format!("{}$", c.name)), &c.password, c.hash())));
        let mut groups: Vec<String> = WELL_KNOWN.iter().map(|w| w.1.to_string()).collect();
        for g in self.office.accounts.iter().flat_map(|a| &a.groups) {
            if !g.is_empty() && !groups.iter().any(|x| x.eq_ignore_ascii_case(g)) {
                groups.push(g.clone());
            }
        }
        v.extend(groups.into_iter().map(|g| Principal { rid: rid(Kind::Group, &g), name: g, kind: Kind::Group, full: String::new(), groups: vec![], password: String::new(), nt: [0; 16], disabled: false }));
        v
    }

    /// An account that can log in: "sato", "sato@corp.example", "CORP\PC1$",
    /// "host/pc1.corp.example".
    pub(crate) fn principal(&self, dev: &str, name: &str) -> Option<Principal> {
        let name = match name.split_once('/') {
            Some((_, host)) => format!("{}$", host.split(['/', '.']).next()?),
            None => plain_name(name),
        };
        self.principals(dev).into_iter().find(|p| p.kind != Kind::Group && p.name.eq_ignore_ascii_case(&name))
    }

    /// May this one change what belongs to others?
    pub(crate) fn is_admin(&self, who: &str) -> bool {
        self.office.accounts.iter().any(|a| a.name.eq_ignore_ascii_case(who) && a.groups.iter().any(|g| g.eq_ignore_ascii_case("Domain Admins") || g.eq_ignore_ascii_case("Administrators")))
    }

    /// May `who` change the account of `computer`? Its own, those they
    /// brought into the domain, and everything for administrators.
    pub(crate) fn may_change(&self, who: &str, computer: &str) -> bool {
        let pc = computer.trim_end_matches('$');
        who.trim_end_matches('$').eq_ignore_ascii_case(pc) && who.ends_with('$') || self.is_admin(who)
            || self.office.computers.iter().any(|c| c.name.eq_ignore_ascii_case(pc) && c.by.eq_ignore_ascii_case(who))
    }

    /// A new password for a user or a computer, as UTF-16.
    pub(crate) fn change_password(&mut self, ctx: &mut Ctx, name: &str, raw: &[u8]) -> bool {
        let done = if let Some(pc) = name.strip_suffix('$') {
            self.office.computers.iter_mut().find(|c| c.name.eq_ignore_ascii_case(pc)).map(|c| c.set_password(raw)).is_some()
        } else {
            self.office.accounts.iter_mut().find(|a| a.name.eq_ignore_ascii_case(name)).map(|a| a.password = ntlm::narrow(raw)).is_some()
        };
        if done {
            ctx.log(crate::network::Layer::App, format!("ディレクトリ: {name} のパスワードを変更"));
        }
        done
    }

    /// Put a computer into the domain.
    pub(crate) fn add_computer(&mut self, ctx: &mut Ctx, name: &str, by: &str) {
        let name = name.trim_end_matches('$').to_uppercase();
        ctx.notice(5, "AUTH", format!("{name} がドメインに参加 ({by} による)"));
        self.office.computers.retain(|c| !c.name.eq_ignore_ascii_case(&name));
        // (a password nobody knows, until the computer sets one)
        let password = crate::crypt::to_base64(&self.fresh_key());
        self.office.computers.push(Computer { name, password, by: by.into(), ..Default::default() });
        self.number_accounts();
    }

    /// Names to numbers and back, with the domain, its identifier, and the
    /// kind (1 user, 2 group, 3 domain, 4 alias, 5 well known).
    pub(crate) fn resolve_name(&self, dev: &str, name: &str) -> Option<Found> {
        let (domain, short) = match name.rsplit_once('\\') {
            Some((d, n)) => (d.to_string(), n),
            None => match name.split_once('@') {
                Some((n, d)) => (d.to_string(), n),
                None => (String::new(), name),
            },
        };
        let mine = domain.is_empty() || domain.eq_ignore_ascii_case(&self.netbios()) || domain.eq_ignore_ascii_case(&self.office.domain);
        if short.is_empty() && !domain.is_empty() || domain.is_empty() && (short.eq_ignore_ascii_case(&self.netbios()) || short.eq_ignore_ascii_case(&self.office.domain)) {
            return mine.then(|| Found { name: String::new(), domain: self.netbios(), base: self.domain_sid(), rid: None, kind: 3 });
        }
        if let Some(w) = WORLD.iter().find(|w| w.2.eq_ignore_ascii_case(short) && (domain.is_empty() || w.3.eq_ignore_ascii_case(&domain))) {
            return Some(Found { name: w.2.into(), domain: w.3.into(), base: sid(w.0, &[]), rid: Some(w.1), kind: 5 });
        }
        if let Some(b) = BUILTIN.iter().find(|b| b.1.eq_ignore_ascii_case(short) && (domain.is_empty() || domain.eq_ignore_ascii_case("BUILTIN"))) {
            return Some(Found { name: b.1.into(), domain: "BUILTIN".into(), base: sid(5, &[32]), rid: Some(b.0), kind: 4 });
        }
        let p = self.principals(dev).into_iter().find(|p| mine && p.name.eq_ignore_ascii_case(short))?;
        Some(Found { domain: self.netbios(), base: self.domain_sid(), rid: Some(p.rid), kind: if p.kind == Kind::Group { 2 } else { 1 }, name: p.name })
    }

    pub(crate) fn resolve_sid(&self, dev: &str, s: &[u8]) -> Option<Found> {
        if s == self.domain_sid() {
            return self.resolve_name(dev, &self.netbios());
        }
        let (base, rid) = (s.get(..s.len().checked_sub(4)?)?, u32at(s, s.len() - 4));
        if base.get(8..) == self.domain_sid().get(8..) {
            let p = self.principals(dev).into_iter().find(|p| p.rid == rid)?;
            return Some(Found { domain: self.netbios(), base: self.domain_sid(), rid: Some(rid), kind: if p.kind == Kind::Group { 2 } else { 1 }, name: p.name });
        }
        let known = WORLD.iter().find(|w| sid(w.0, &[w.1]) == s).map(|w| w.2).or(BUILTIN.iter().find(|b| sid(5, &[32, b.0]) == s).map(|b| b.1))?;
        self.resolve_name(dev, known)
    }

    /// NETLOGON_VALIDATION_SAM_INFO (2), …_INFO2 (3), …_INFO4 (6).
    pub(crate) fn sam_info(&self, w: &mut W, dev: &str, level: u16, p: &Principal, session: [u8; 16], now: i64) {
        let (never, t) = (i64::MAX as u64, nt_time(now));
        w.time(t).time(never).time(never).time(t - 864_000_000_000).time(t - 864_000_000_000).time(never);
        w.string(&p.name).string(&p.full).string("").string("").string("").string("").u16(1).u16(0).u32(p.rid).u32(p.primary());
        let mut groups = vec![p.primary()];
        groups.extend(p.groups.iter().filter_map(|g| self.group_rid(g)).filter(|g| *g != p.primary()));
        groups.dedup();
        w.list(groups, |w, g| _ = w.u32(*g).u32(7));
        w.u32(if level > 2 { 0x20 } else { 0 }).raw(&session).string_large(&Self::computer_name(dev)).string_large(&self.netbios()).sid_ptr(&self.domain_sid());
        w.raw(&[0; 8]).u32(p.flags()).u32(0).time(0).time(0).u32(0).u32(0);
        if level > 2 {
            // confirmed by the authority itself
            w.list(vec![sid(18, &[1])], |w, s| _ = w.sid_ptr(s).u32(7));
        }
        if level == 6 {
            w.string(&self.office.domain).string(&format!("{}@{}", p.name, self.office.domain));
            (0..20).for_each(|_| _ = w.u32(0));
        }
    }

    /// The groups of somebody, signed for the service and for ourselves.
    /// `ticket`: the rest of the ticket, for tickets of services.
    pub(crate) fn pac(&self, dev: &str, p: &Principal, when: i64, service: &[u8], ticket: Option<&[u8]>) -> Vec<u8> {
        let tgt = self.secret_key("tgt");
        let info = self.logon_info(dev, p, when);
        let client = [&nt_time(when).to_le_bytes()[..], &(2 * p.name.encode_utf16().count() as u16).to_le_bytes(), &wide(&p.name)].concat();
        let mut upn = vec![0; 24];
        for (at, v) in [(0, wide(&format!("{}@{}", p.name, self.office.domain))), (4, wide(&self.office.domain.to_uppercase())), (12, wide(&p.name)), (16, self.rid_sid(p.rid))] {
            upn.resize(upn.len().next_multiple_of(8), 0);
            let (n, o) = (v.len() as u16, upn.len() as u16);
            upn[at..at + 2].copy_from_slice(&n.to_le_bytes());
            upn[at + 2..at + 4].copy_from_slice(&o.to_le_bytes());
            upn.extend(v);
        }
        upn[8] = 2;
        let blank = |k: &[u8]| [&(if k.len() == 16 { 15u32 } else { 16 }).to_le_bytes()[..], &[0; 12]].concat();
        let mut parts = vec![(1u32, info), (10, client), (12, upn), (6, blank(service)), (7, blank(&tgt))];
        match ticket {
            Some(t) => {
                let sum = krb5::checksum(&tgt, 17, 0x99, t);
                parts.extend([(16, [&16u32.to_le_bytes()[..], &sum].concat()), (19, blank(&tgt))]);
            }
            None => parts.extend([(17, [2u32.to_le_bytes(), 1u32.to_le_bytes()].concat()), (18, self.rid_sid(p.rid))]),
        }
        let mut at = (8 + 16 * parts.len()).next_multiple_of(8);
        let (mut head, mut body, mut places) = ([(parts.len() as u32).to_le_bytes(), [0; 4]].concat(), vec![], [0; 20]);
        for (kind, v) in &parts {
            head.extend([kind.to_le_bytes(), (v.len() as u32).to_le_bytes()].concat());
            head.extend((at as u64).to_le_bytes());
            places[*kind as usize] = at + 4;
            body.extend(v);
            at += v.len().next_multiple_of(8);
            body.resize(body.len().next_multiple_of(8), 0);
        }
        let mut b = [head, body].concat();
        let sign = |b: &mut Vec<u8>, kind: usize, k: &[u8], what: &[u8]| {
            let s = krb5::checksum(k, 17, 0x99, what);
            b[places[kind]..places[kind] + 12].copy_from_slice(&s);
        };
        if ticket.is_some() {
            let all = b.clone();
            sign(&mut b, 19, &tgt, &all);
        }
        let all = b.clone();
        sign(&mut b, 6, service, &all);
        let first = b[places[6]..places[6] + 12].to_vec();
        sign(&mut b, 7, &tgt, &first);
        b
    }

    fn logon_info(&self, dev: &str, p: &Principal, when: i64) -> Vec<u8> {
        let mut w = W::default();
        w.u32(0x2_0000);
        self.sam_info(&mut w, dev, 3, p, [0; 16], when);
        w.u32(0).u32(0).u32(0);
        w.end().align(8);
        let n = w.b.len() as u32;
        [&[1, 0x10, 8, 0, 0xcc, 0xcc, 0xcc, 0xcc][..], &n.to_le_bytes(), &[0; 4], &w.b].concat()
    }

    /// Where is the domain controller? Asked with an LDAP search over UDP.
    pub(crate) fn cldap(&mut self, ctx: &mut Ctx, to: Ipv4Addr, from: Ipv4Addr, b: &[u8]) -> Option<Vec<u8>> {
        use crate::manage::ber;
        if !self.is_dc() {
            return None;
        }
        let m = ber::all(ber::all(b)?.first()?.1)?;
        let (id, (0x63, search)) = (ber::number(m.first()?.1), *m.get(1)?) else { return None };
        let f = ber::all(search)?;
        // what the filter names
        fn names(tag: u8, b: &[u8], out: &mut Vec<(String, Vec<u8>)>) {
            let Some(all) = ber::all(b) else { return };
            match (tag, &all[..]) {
                (0xa0..=0xa2, _) => all.iter().for_each(|x| names(x.0, x.1, out)),
                (0xa3, [(_, a), (_, v)]) => out.push((String::from_utf8_lossy(a).to_lowercase(), v.to_vec())),
                _ => {}
            }
        }
        let mut asked = vec![];
        f.get(6).iter().for_each(|x| names(x.0, x.1, &mut asked));
        let text = |n: &str| asked.iter().find(|a| a.0 == n).map(|a| String::from_utf8_lossy(&a.1).trim_end_matches(['.', '\0']).to_string());
        let other = text("dnsdomain").is_some_and(|d| !d.eq_ignore_ascii_case(&self.office.domain));
        let wants = f.get(7).and_then(|a| ber::all(a.1)).unwrap_or_default().iter().any(|a| a.1.eq_ignore_ascii_case(b"netlogon"));
        let mut out = vec![];
        if wants && !other {
            let version = asked.iter().find(|a| a.0 == "ntver").map_or(0x16, |a| u32at(&a.1, 0));
            let user = text("user").unwrap_or_default();
            ctx.log(crate::network::Layer::App, format!("ドメインコントローラの問い合わせ (CLDAP): {from} {} に応答", text("host").unwrap_or_default()));
            let reply = self.netlogon_reply(ctx, to, version, &user);
            out = ber::seq(0x30, &[ber::int(2, id), ber::seq(0x64, &[ber::text(""), ber::seq(0x30, &[ber::seq(0x30, &[ber::text("Netlogon"), ber::seq(0x31, &[ber::tlv(4, &reply)])])])])]);
        } else if !wants {
            let (dom, me) = (crate::desk::dc(&self.office.domain), self.dc_name(ctx));
            let at = [("defaultNamingContext", dom.as_str()), ("dnsHostName", &me)].map(|(a, v)| ber::seq(0x30, &[ber::text(a), ber::seq(0x31, &[ber::text(v)])]));
            out = ber::seq(0x30, &[ber::int(2, id), ber::seq(0x64, &[ber::text(""), ber::seq(0x30, &at)])]);
        }
        out.extend(ber::seq(0x30, &[ber::int(2, id), ber::seq(0x65, &[ber::int(10, 0), ber::text(""), ber::text("")])]));
        Some(out)
    }

    /// The names a computer looks up to find the domain.
    pub(crate) fn domain_records(&self, ctx: &Ctx) -> Vec<crate::resolver::DnsRecord> {
        use crate::resolver::{DnsRecord, RecordType};
        let (dom, host) = (self.office.domain.to_lowercase(), self.dc_name(ctx));
        let mut v = vec![];
        for ip in self.ifaces.iter().filter_map(|i| i.addr) {
            v.extend([&dom, &host, &format!("gc._msdcs.{dom}")].map(|n| DnsRecord::a(n, ip.addr)));
        }
        let site = format!("{SITE}._sites");
        let msdcs = format!("_msdcs.{dom}");
        let guid = crate::ad::guid_text(&self.guid("domain"));
        for (names, port) in [
            (vec![format!("_ldap._tcp.{dom}"), format!("_ldap._tcp.{site}.{dom}"), format!("_ldap._tcp.dc.{msdcs}"), format!("_ldap._tcp.{site}.dc.{msdcs}"), format!("_ldap._tcp.pdc.{msdcs}"), format!("_ldap._tcp.{guid}.domains.{msdcs}")], 389),
            (vec![format!("_kerberos._tcp.{dom}"), format!("_kerberos._udp.{dom}"), format!("_kerberos._tcp.{site}.{dom}"), format!("_kerberos._tcp.dc.{msdcs}"), format!("_kerberos._tcp.{site}.dc.{msdcs}")], 88),
            (vec![format!("_kpasswd._tcp.{dom}"), format!("_kpasswd._udp.{dom}")], 464),
            (vec![format!("_gc._tcp.{dom}"), format!("_gc._tcp.{site}.{dom}"), format!("_ldap._tcp.gc.{msdcs}"), format!("_ldap._tcp.{site}.gc.{msdcs}")], 3268),
        ] {
            v.extend(names.iter().map(|n| DnsRecord::new(n, RecordType::Srv, &format!("0 100 {port} {host}"))));
        }
        v.push(DnsRecord::new(&format!("{}.{msdcs}", crate::ad::guid_text(&self.guid(&format!("ntds {}", Self::computer_name(&ctx.dev_name))))), RecordType::Cname, &host));
        // (what is in the settings comes first)
        v.retain(|r| r.rtype == RecordType::Srv || !self.dns_records.iter().any(|x| x.rtype == r.rtype && x.name.trim_end_matches('.').eq_ignore_ascii_case(&r.name)));
        v
    }

    /// What we are, as flags.
    pub(crate) fn dc_flags(&self) -> u32 {
        // PDC, global catalogue, LDAP, directory, KDC, near, writable, all secrets, 2012
        0x1 | 0x4 | 0x8 | 0x10 | 0x20 | 0x80 | 0x100 | 0x1000 | 0x4000 | if self.manage.ntp_server { 0x240 } else { 0 }
    }

    fn netlogon_reply(&mut self, ctx: &Ctx, me: Ipv4Addr, version: u32, user: &str) -> Vec<u8> {
        fn dns(b: &mut Vec<u8>, name: &str) {
            for l in name.split('.').filter(|l| !l.is_empty()) {
                b.push(l.len().min(63) as u8);
                b.extend(&l.as_bytes()[..l.len().min(63)]);
            }
            b.push(0);
        }
        let known = user.is_empty() || self.principal(&ctx.dev_name, user).is_some();
        let (dom, host, short) = (self.office.domain.to_lowercase(), self.dc_name(ctx), self.netbios());
        let me_short = Self::computer_name(&ctx.dev_name);
        if version & 0x6 == 0 {
            // the form of the time before the directory
            let mut b = [if known { 19u16 } else { 21 }.to_le_bytes()].concat();
            for s in [format!("\\\\{me_short}"), user.into(), short] {
                b.extend(wide(&format!("{s}\0")));
            }
            b.extend([1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
            return b;
        }
        let mut b = [&(if known { 23u16 } else { 25 }).to_le_bytes()[..], &[0; 2], &self.dc_flags().to_le_bytes(), &self.guid("domain")].concat();
        for n in [&dom, &dom, &host, &short, &me_short, user, SITE, SITE] {
            dns(&mut b, n);
        }
        if version & 0x10 != 0 {
            dns(&mut b, SITE);
        }
        if version & 8 != 0 {
            b.extend([&[16, 2, 0, 0, 0][..], &me.octets(), &[0; 8]].concat());
        }
        b.extend((1 | 4 | version & 0x18).to_le_bytes());
        b.extend([0xff; 4]);
        b
    }

    /// Time for a computer of the domain, signed with its password (MS-SNTP).
    pub(crate) fn signed_time(&self, dev: &str, answer: &[u8], id: &[u8]) -> Option<Vec<u8>> {
        use md5::{Digest, Md5};
        let rid = u32at(id, 0) & 0x7fff_ffff;
        let p = self.principals(dev).into_iter().find(|p| p.rid == rid && p.kind == Kind::Computer)?;
        let mut h = Md5::new();
        h.update(p.nt);
        h.update(answer);
        Some([answer, &id[..4], &h.finalize()].concat())
    }

}

#[derive(Clone, Debug)]
pub(crate) struct Found {
    pub name: String,
    pub domain: String,
    /// The identifier of the domain; with `rid` that of the account.
    pub base: Vec<u8>,
    pub rid: Option<u32>,
    pub kind: u16,
}

impl Found {
    pub fn sid(&self) -> Vec<u8> {
        let mut s = self.base.clone();
        if let Some(r) = self.rid {
            s[1] += 1;
            s.extend(r.to_le_bytes());
        }
        s
    }
}

/// A security descriptor: who may what. (rights, identifier, and the
/// "extended right" if it is only for one thing.)
pub(crate) fn security(owner: &[u8], list: &[(u32, Vec<u8>, Option<[u8; 16]>)]) -> Vec<u8> {
    let mut acl = vec![];
    for (rights, who, what) in list {
        let n = 8 + who.len() + if what.is_some() { 20 } else { 0 };
        // inherited by files and folders inside
        acl.extend([if what.is_some() { 5 } else { 0 }, if what.is_some() { 0 } else { 3 }, n as u8, 0]);
        acl.extend(rights.to_le_bytes());
        if let Some(g) = what {
            acl.extend([1, 0, 0, 0]);
            acl.extend(g);
        }
        acl.extend(who);
    }
    let size = (acl.len() + 8) as u16;
    let head = [&[4, 0][..], &size.to_le_bytes(), &(list.len() as u16).to_le_bytes(), &[0, 0]].concat();
    let (a, b) = (20u32, 20 + owner.len() as u32);
    let c = b + owner.len() as u32;
    [&[1, 0, 4, 0x80][..], &a.to_le_bytes(), &b.to_le_bytes(), &[0; 4], &c.to_le_bytes(), owner, owner, &head, &acl].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identifiers_as_text() {
        let s = sid(5, &[21, 1, 2, 3, 500]);
        assert_eq!(sid_text(&s), "S-1-5-21-1-2-3-500");
        assert_eq!(sid_parse("S-1-5-21-1-2-3-500"), Some(s));
        let g = guid_parse("6ac1786c-016f-11d2-945f-00c04fb984f9").unwrap();
        assert_eq!(g[..4], [0x6c, 0x78, 0xc1, 0x6a]);
        assert_eq!(guid_text(&g), "6ac1786c-016f-11d2-945f-00c04fb984f9");
    }
}
