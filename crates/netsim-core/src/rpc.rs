//! Remote procedure calls (C706, MS-RPCE), over TCP or the pipes of a file
//! server: connections, logins, and messages in several parts.

use crate::ad::guid_parse;
use crate::desk::Identity;
use crate::device::Ctx;
use crate::gss::{Guard, Login, Step};
use crate::ipnode::IpNode;
use crate::ndr::{R, W};
use crate::smb::{u16at, u32at};
use std::net::IpAddr;

pub const EPM_PORT: u16 = 135;
/// Where all services of a domain controller answer.
pub const RPC_PORT: u16 = 49664;
const NDR: &str = "8a885d04-1ceb-11c9-9fe8-08002b104860";
const MAX: usize = 4280;
const NTLM: u8 = 10;
const SCHANNEL: u8 = 68;
const INTEGRITY: u8 = 5;
const PRIVACY: u8 = 6;
pub(crate) const DENIED: u32 = 5;
pub(crate) const NO_SUCH_CALL: u32 = 0x1c01_0002;
pub(crate) const BAD_DATA: u32 = 0x6f7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Service {
    Epm,
    Lsa,
    Sam,
    Netlogon,
    Drs,
    Setup,
    Server,
    Workstation,
}

const SERVICES: [(Service, &str, u16, &str); 8] = [
    (Service::Epm, "e1af8308-5d1f-11c9-91a4-08002b14a0fa", 3, "epmapper"),
    (Service::Lsa, "12345778-1234-abcd-ef00-0123456789ab", 0, "lsarpc"),
    (Service::Sam, "12345778-1234-abcd-ef00-0123456789ac", 1, "samr"),
    (Service::Netlogon, "12345678-1234-abcd-ef00-01234567cffb", 1, "netlogon"),
    (Service::Drs, "e3514235-4b06-11d1-ab04-00c04fc2dcd2", 4, ""),
    (Service::Setup, "3919286a-b10c-11d0-9ba8-00c04fd92ef5", 0, "lsarpc"),
    (Service::Server, "4b324fc8-1670-01d3-1278-5a47bf6ee188", 3, "srvsvc"),
    (Service::Workstation, "6bffd098-a112-3610-9833-46c3f87e345a", 1, "wkssvc"),
];

/// The service with this identifier (16 bytes) and version.
pub(crate) fn service(id: &[u8]) -> Option<Service> {
    SERVICES.iter().find(|s| guid_parse(s.1).is_some_and(|g| g == id[..16]) && u16at(id, 16) == s.2).map(|s| s.0)
}

/// Identifier with version, and pipe, of everything a domain controller offers.
pub(crate) fn endpoints() -> Vec<([u8; 18], &'static str)> {
    SERVICES.iter().filter(|s| s.0 != Service::Epm).filter_map(|s| Some(([&guid_parse(s.1)?[..], &s.2.to_le_bytes()].concat().try_into().ok()?, s.3))).collect()
}

/// The pipes this device offers.
pub(crate) fn pipe(name: &str, dc: bool) -> Option<&'static str> {
    let n = name.trim_matches('/').to_lowercase();
    // (older names of the same thing)
    let n = match n.as_str() { "lsass" | "netlogon" | "lsarpc" | "samr" | "epmapper" if !dc => return None, "lsass" => "lsarpc", n => n };
    SERVICES.iter().find(|s| s.3 == n && !n.is_empty()).map(|s| s.3)
}

#[derive(Debug)]
struct Auth {
    kind: u8,
    level: u8,
    id: u32,
}

/// One connection.
#[derive(Debug, Default)]
pub(crate) struct Rpc {
    /// From the session of the file server, for pipes.
    pub who: Option<Identity>,
    /// Secrets in the parameters are encrypted with this.
    pub key: [u8; 16],
    pub pipe: Option<&'static str>,
    contexts: Vec<(u16, Service)>,
    login: Login,
    auth: Option<Auth>,
    guard: Option<Guard>,
    /// The name of the computer whose secure channel this is.
    pub channel: Option<String>,
    sign_header: bool,
    limit: usize,
    rx: Vec<u8>,
    call: Vec<u8>,
    pub handles: Vec<crate::adrpc::Handle>,
}

fn pdu(kind: u8, flags: u8, call: u32, body: &[u8], token: &[u8]) -> Vec<u8> {
    let n = 16 + body.len() + token.len();
    let auth = token.len().saturating_sub(8);
    [&[5, 0, kind, flags, 0x10, 0, 0, 0][..], &(n as u16).to_le_bytes(), &(auth as u16).to_le_bytes(), &call.to_le_bytes(), body, token].concat()
}

fn trailer(a: &Auth, pad: usize) -> [u8; 8] {
    let i = a.id.to_le_bytes();
    [a.kind, a.level, pad as u8, 0, i[0], i[1], i[2], i[3]]
}

impl Rpc {
    pub fn on_pipe(pipe: &'static str, who: Identity, key: [u8; 16]) -> Rpc {
        Rpc { pipe: Some(pipe), who: Some(who).filter(|w| !w.name.is_empty()), key, ..Default::default() }
    }

    fn fault(&self, call: u32, code: u32) -> Vec<u8> {
        pdu(3, 3, call, &[&32u32.to_le_bytes()[..], &[0; 4], &code.to_le_bytes(), &[0; 4]].concat(), &[])
    }

    /// The answer in as many parts as it takes.
    fn answer(&mut self, call: u32, context: [u8; 2], data: &[u8], random: &mut dyn FnMut() -> [u8; 16]) -> Vec<Vec<u8>> {
        let protect = self.auth.as_ref().filter(|a| a.level >= INTEGRITY);
        let room = (self.limit.clamp(1024, MAX) - 24 - if protect.is_some() { 100 } else { 0 }) & !15;
        let parts: Vec<&[u8]> = if data.is_empty() { vec![&[]] } else { data.chunks(room).collect() };
        let last = parts.len() - 1;
        let mut out = vec![];
        for (i, p) in parts.iter().enumerate() {
            let flags = u8::from(i == 0) | if i == last { 2 } else { 0 };
            let head = [&(data[room * i..].len() as u32).to_le_bytes()[..], &context, &[0, 0]].concat();
            let (Some(a), Some(g)) = (protect, &mut self.guard) else {
                out.push(pdu(2, flags, call, &[&head[..], p].concat(), &[]));
                continue;
            };
            let seal = a.level == PRIVACY;
            let mut b = p.to_vec();
            b.resize(b.len().next_multiple_of(16), 0);
            let end = [&trailer(a, b.len() - p.len())[..], &vec![0; g.token_len(seal)]].concat();
            let mut all = pdu(2, flags, call, &[&head[..], &b].concat(), &end);
            let (whole, n) = (covers(g, self.sign_header), 24 + b.len());
            let (front, rest) = all.split_at_mut(24);
            let (body, tail) = rest.split_at_mut(b.len());
            let token = g.protect(seal, if whole { front } else { &[] }, body, if whole { &tail[..8] } else { &[] }, &random());
            all[n + 8..].copy_from_slice(&token);
            out.push(all);
        }
        out
    }
}

/// Does the signature cover the headers too?
fn covers(g: &Guard, asked: bool) -> bool {
    match g {
        Guard::Ntlm { .. } => true,
        Guard::Krb { .. } | Guard::Netlogon { .. } => asked,
    }
}

impl IpNode {
    /// Bytes from the client; the answers, part by part.
    pub(crate) fn rpc_input(&mut self, ctx: &mut Ctx, c: &mut Rpc, me: IpAddr, from: IpAddr, data: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
        c.rx.extend(data);
        let mut out = vec![];
        while c.rx.len() >= 16 {
            let n = usize::from(u16at(&c.rx, 8));
            if c.rx[0] != 5 || n < 16 {
                return Err(());
            }
            if c.rx.len() < n {
                break;
            }
            let b: Vec<u8> = c.rx.drain(..n).collect();
            out.extend(self.rpc_message(ctx, c, me, from, b));
        }
        Ok(out)
    }

    fn rpc_message(&mut self, ctx: &mut Ctx, c: &mut Rpc, me: IpAddr, from: IpAddr, mut b: Vec<u8>) -> Vec<Vec<u8>> {
        let (call, flags, auth) = (u32at(&b, 12), b[3], usize::from(u16at(&b, 10)));
        let at = match b.len().checked_sub(auth + 8).filter(|a| auth > 0 && *a >= 16) {
            Some(a) => a,
            None if auth > 0 => return vec![c.fault(call, BAD_DATA)],
            None => b.len(),
        };
        match b[2] {
            11 | 14 => self.rpc_bind(ctx, c, from, &b, at, auth > 0),
            // the last message of a login
            16 if auth > 0 => {
                if let Step::Failed(e) = self.rpc_login(ctx, c, &b[at + 8..], from) {
                    ctx.log(crate::network::Layer::App, format!("RPC: {from} のログインを拒否: {e}"));
                }
                vec![]
            }
            0 => {
                let start = if flags & 0x80 != 0 { 40 } else { 24 };
                if at < start {
                    return vec![c.fault(call, BAD_DATA)];
                }
                let mut end = at;
                if let Some(a) = &c.auth {
                    let Some(g) = &mut c.guard else { return vec![c.fault(call, DENIED)] };
                    if a.level >= INTEGRITY {
                        let whole = covers(g, c.sign_header);
                        if auth == 0 {
                            return vec![c.fault(call, DENIED)];
                        }
                        let (front, rest) = b.split_at_mut(start);
                        let (body, tail) = rest.split_at_mut(at - start);
                        let (t, token) = tail.split_at(8);
                        if !g.check(a.level == PRIVACY, if whole { front } else { &[] }, body, if whole { t } else { &[] }, token) {
                            ctx.log(crate::network::Layer::App, format!("RPC: {from} からの呼び出しの署名が違う"));
                            return vec![c.fault(call, DENIED)];
                        }
                    }
                }
                if auth > 0 {
                    end = at.saturating_sub(b[at + 2].into()).max(start);
                }
                if flags & 1 != 0 {
                    c.call.clear();
                }
                c.call.extend(&b[start..end]);
                if c.call.len() > 1 << 20 {
                    c.call.clear();
                    return vec![c.fault(call, BAD_DATA)];
                }
                if flags & 2 == 0 {
                    return vec![];
                }
                let (context, op, data) = (u16at(&b, 20), u16at(&b, 22), std::mem::take(&mut c.call));
                let Some(service) = c.contexts.iter().find(|x| x.0 == context).map(|x| x.1) else { return vec![c.fault(call, 0x1c01_0003)] };
                self.number_accounts();
                match self.rpc_call(ctx, c, service, op, &data, me, from) {
                    Ok(mut w) => {
                        w.end();
                        let mut random = || self.fresh_key()[..16].try_into().unwrap();
                        c.answer(call, [b[20], b[21]], &w.b, &mut random)
                    }
                    Err(code) => {
                        ctx.log(crate::network::Layer::App, format!("RPC: {service:?} の機能 {op} は使えない (0x{code:08x})"));
                        vec![c.fault(call, code)]
                    }
                }
            }
            _ => vec![],
        }
    }

    fn rpc_login(&mut self, ctx: &mut Ctx, c: &mut Rpc, token: &[u8], from: IpAddr) -> Step {
        let s = c.login.step(self, ctx, token, true);
        if let (Step::Done(_), Some(who)) = (&s, &c.login.who) {
            ctx.log(crate::network::Layer::App, format!("RPC: {} ({from}) がログイン", who.name));
        }
        if let Some(who) = c.login.who.clone() {
            c.key = who.key;
            c.who = Some(who).filter(|w| !w.name.is_empty());
            // (until the end the login needs it itself, for the signature of its list)
            if c.guard.is_none() && matches!(s, Step::Done(_)) {
                c.guard = c.login.guard.take();
            }
        }
        s
    }

    fn rpc_bind(&mut self, ctx: &mut Ctx, c: &mut Rpc, from: IpAddr, b: &[u8], at: usize, auth: bool) -> Vec<Vec<u8>> {
        let (first, call, flags) = (b[2] == 11, u32at(b, 12), b[3]);
        let dc = self.is_dc();
        let mut r = R { b: &b[..at], at: 16 };
        let run = (|| {
            let (_, limit, group, n) = (r.u16()?, r.u16()?, r.u32()?, r.u32()? & 0xff);
            if first {
                c.limit = limit.into();
            }
            let mut results = vec![];
            for _ in 0..n {
                let (id, m) = (r.align(4).u16()?, r.u16()? & 0xff);
                let wants = r.take(20)?;
                let ways: Vec<&[u8]> = (0..m).map(|_| r.take(20)).collect::<Option<_>>()?;
                let here = service(wants).filter(|s| dc || matches!(s, Service::Server | Service::Workstation));
                let ndr = guid_parse(NDR)?;
                results.push(match here {
                    // (an offer of optional features: none)
                    _ if ways.iter().any(|w| w[..8] == [0x2c, 0x1c, 0xb7, 0x6c, 0x12, 0x98, 0x40, 0x45]) => (3u16, 0u16, None),
                    Some(s) if ways.iter().any(|w| w[..16] == ndr) => {
                        c.contexts.retain(|x| x.0 != id);
                        c.contexts.push((id, s));
                        (0, 0, Some(ndr))
                    }
                    Some(_) => (2, 2, None),
                    None => (2, 1, None),
                });
            }
            Some((limit, group, results))
        })();
        let Some((limit, group, results)) = run else { return vec![c.fault(call, BAD_DATA)] };
        let mut reply = vec![];
        if auth {
            let token = &b[at + 8..];
            let a = Auth { kind: b[at], level: b[at + 1], id: u32at(b, at + 4) };
            let step = match a.kind {
                SCHANNEL => self.channel_login(c, token),
                9 | NTLM | 16 => self.rpc_login(ctx, c, token, from),
                _ => Step::Failed("この認証方式は知らない".into()),
            };
            match step {
                Step::More(t) | Step::Done(t) => reply = t,
                Step::Failed(e) => {
                    ctx.log(crate::network::Layer::App, format!("RPC: {from} の接続を拒否: {e}"));
                    // access denied, as a refused connection
                    return vec![if first { pdu(13, 3, call, &[8, 0, 1, 5, 0], &[]) } else { c.fault(call, DENIED) }];
                }
            }
            c.auth = Some(a);
            c.sign_header |= flags & 4 != 0;
        }
        let place = match c.pipe {
            Some(p) => format!("\\PIPE\\{p}\0"),
            None if first => format!("{RPC_PORT}\0"),
            None => String::new(),
        };
        let place = if first { place } else { String::new() };
        let mut w = W::default();
        w.u16((MAX as u16).min(limit)).u16((MAX as u16).min(limit)).u32(if group == 0 { 0x5959 } else { group }).u16(place.len() as u16).raw(place.as_bytes());
        w.align(4).u32(results.len() as u32);
        for (result, why, syntax) in results {
            w.u16(result).u16(why);
            match syntax {
                Some(s) => w.raw(&s).u32(2),
                None => w.raw(&[0; 20]),
            };
        }
        let mut end = vec![];
        if let Some(a) = c.auth.as_ref().filter(|_| auth && !reply.is_empty()) {
            let pad = w.b.len().next_multiple_of(4) - w.b.len();
            w.align(4);
            end = [&trailer(a, pad)[..], &reply].concat();
        }
        vec![pdu(if first { 12 } else { 15 }, 3 | flags & 4, call, &w.b, &end)]
    }

    /// The secure channel of a computer that proved its password before.
    fn channel_login(&mut self, c: &mut Rpc, token: &[u8]) -> Step {
        let (kind, flags) = (u32at(token, 0), u32at(token, 4));
        let mut names = token.get(8..).unwrap_or(&[]).split(|x| *x == 0).map(|n| String::from_utf8_lossy(n).to_uppercase());
        let _domain = if flags & 1 != 0 { names.next() } else { None };
        let pc = if flags & 2 != 0 { names.next() } else { None };
        let Some((pc, key)) = pc.and_then(|p| self.rt.desk.channels.get(&p).map(|s| (p, s.key))).filter(|_| kind == 0) else {
            return Step::Failed("このコンピュータの安全な通信路はまだない".into());
        };
        c.guard = Some(Guard::Netlogon { key, seq: [0; 2] });
        c.key = key;
        c.who = Some(Identity { name: format!("{pc}$"), key, ..Default::default() });
        c.channel = Some(pc);
        Step::Done([&1u32.to_le_bytes()[..], &[0; 4], &5u32.to_le_bytes()].concat())
    }
}

/// For the packet view.
pub(crate) fn describe(b: &[u8]) -> Option<String> {
    if b.first() != Some(&5) || b.len() < 16 {
        return None;
    }
    let kind = match b[2] {
        0 => {
            let sealed = u16at(b, 10) > 0;
            return Some(format!("RPC 呼び出し 機能 {}{}", u16at(b, 22), if sealed { " (署名・暗号化)" } else { "" }));
        }
        2 => "応答",
        3 => "エラー",
        11 | 14 => {
            let s = b.get(32..52).and_then(service);
            return Some(format!("RPC {} {}", if b[2] == 11 { "Bind" } else { "Alter Context" }, s.map_or(String::new(), |s| format!("{s:?}"))));
        }
        12 | 15 => "Bind の応答",
        13 => "Bind を拒否",
        16 => "ログインの最後",
        _ => "",
    };
    Some(format!("RPC {kind}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypt::hmac_sha256;
    use crate::gss::cfb8;
    use crate::ndr::{R, W};
    use crate::smb::ntlm::{nt_hash, wide};

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 9, 0, 2));

    struct Pc<'a> {
        ip: &'a mut IpNode,
        ctx: Ctx,
        rpc: Rpc,
        guard: Option<Guard>,
    }

    impl Pc<'_> {
        fn send(&mut self, b: Vec<u8>) -> Vec<u8> {
            self.ip.rpc_input(&mut self.ctx, &mut self.rpc, PEER, PEER, &b).unwrap().remove(0)
        }
        fn bind(&mut self, pipe: &str, token: &[u8]) -> Vec<u8> {
            let s = SERVICES.iter().find(|s| s.3 == pipe).unwrap();
            let ndr = guid_parse("8a885d04-1ceb-11c9-9fe8-08002b104860").unwrap();
            let body = [&[0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0][..], &guid_parse(s.1).unwrap(), &s.2.to_le_bytes(), &[0, 0], &ndr, &[2, 0, 0, 0]].concat();
            self.send(pdu(11, 7, 1, &body, token))
        }
        /// The answer to a call, without its headers.
        fn call(&mut self, op: u16, w: &mut W) -> Vec<u8> {
            let mut b = std::mem::take(&mut w.end().b);
            let body = |b: &[u8]| [&[0; 6][..], &op.to_le_bytes(), b].concat();
            let Some(g) = &mut self.guard else {
                let r = self.send(pdu(0, 3, 2, &body(&b), &[]));
                return r[24..].to_vec();
            };
            b.resize(b.len().next_multiple_of(16), 0);
            let tail = [68, 6, 0, 0, 0, 0, 0, 0];
            let mut all = pdu(0, 3, 2, &body(&b), &[&tail[..], &[0; 56]].concat());
            let n = all.len() - 64;
            let (head, rest) = all.split_at_mut(24);
            let token = g.protect(true, head, &mut rest[..n - 24], &tail, &[9; 16]);
            all[n + 8..].copy_from_slice(&token);
            let mut r = self.send(all);
            assert_eq!(r[2], 2, "{r:02x?}");
            let n = r.len() - 64;
            let (front, token) = r.split_at_mut(n);
            let (head, data) = front.split_at_mut(24);
            assert!(self.guard.as_mut().unwrap().check(true, head, data, &token[..8], &token[8..]));
            data.to_vec()
        }
    }

    /// What a Windows PC does to join a domain, and afterwards.
    #[test]
    fn a_computer_joins() {
        let mut n = crate::presets::build("domain");
        n.advance_to(crate::SEC);
        let dc = n.device_by_name("DC1").unwrap();
        let ctx = Ctx { now: crate::SEC, dev_name: "DC1".into(), ..Default::default() };
        let ip = n.ip_mut(dc).unwrap();
        let admin = ip.check_account(&mut Ctx { dev_name: "DC1".into(), ..Default::default() }, "administrator", |_| true).unwrap();
        let mut pc = Pc { ip, ctx, rpc: Rpc::on_pipe("samr", admin, [0; 16]), guard: None };
        assert_eq!(pc.bind("samr", &[])[2], 12);
        let sam = pc.call(0, W::default().null().u32(0x0200_0000));
        let sam = &sam[..20];
        let domain = pc.call(5, W::default().raw(sam).string("CORP"));
        let sid = R::new(&domain[4..]).sid().unwrap();
        assert_eq!(sid, pc.ip.domain_sid());
        let domain = pc.call(7, W::default().raw(sam).u32(0x0200_0000).sid(&sid));
        // (the account: 0x80, a workstation)
        let new = |pc: &mut Pc, name: &str| pc.call(50, W::default().raw(&domain[..20]).string(name).end().align(4).u32(0x80).u32(0x0200_0000));
        let r = new(&mut pc, "WINPC$");
        assert_eq!(r[28..], [0; 4], "{r:02x?}");
        assert_eq!(new(&mut pc, "WINPC$")[28..], 0xc000_0063u32.to_le_bytes());
        assert_eq!(pc.ip.office.computers.last().map(|c| (&c.name[..], &c.by[..])), Some(("WINPC", "administrator")));
        let secret = wide("a long secret");
        assert!(pc.ip.change_password(&mut pc.ctx, "WINPC$", &secret));

        // it proves that it knows the password
        let credential = |key: &[u8; 16], v: &[u8]| {
            let mut v: [u8; 8] = v.try_into().unwrap();
            cfb8(key, &mut [0; 16], &mut v, true);
            v
        };
        for right in [false, true] {
            pc.rpc = Rpc::on_pipe("netlogon", Identity::default(), [0; 16]);
            pc.bind("netlogon", &[]);
            let mine = [1, 2, 3, 4, 5, 6, 7, 8];
            let theirs = pc.call(4, W::default().null().str("WINPC").align(4).raw(&mine));
            let hash = nt_hash(if right { &secret } else { b"x" });
            let key: [u8; 16] = hmac_sha256(&hash, &[&mine, &theirs[..8]])[..16].try_into().unwrap();
            let r = pc.call(26, W::default().null().str("WINPC$").u16(2).str("WINPC").raw(&credential(&key, &mine)).align(4).u32(0x612f_ffff));
            assert_eq!(r[16..20] == [0; 4], right, "{r:02x?}");
            if !right {
                continue;
            }
            assert_eq!(r[..8], credential(&key, &theirs[..8]));
            pc.rpc = Rpc::on_pipe("netlogon", Identity::default(), [0; 16]);
            let hello = [&[68, 6, 0, 0, 0, 0, 0, 0][..], &[0, 0, 0, 0, 3, 0, 0, 0], b"CORP\0WINPC\0"].concat();
            assert_eq!(pc.bind("netlogon", &hello)[2], 12);
            pc.guard = Some(Guard::Netlogon { key, seq: [0; 2] });
            // somebody logs on at the PC
            for (password, code) in [("Pw-sato-1", 0u32), ("wrong", 0xc000_006a)] {
                let mut h = nt_hash(&wide(password));
                cfb8(&key, &mut [0; 16], &mut h, true);
                let mut w = W::default();
                w.null().null().u16(1).u16(1).ptr(move |w| _ = w.string("CORP").u32(0).raw(&[0; 8]).string("sato").string("WINPC").raw(&[0; 16]).raw(&h)).end();
                let r = pc.call(39, w.align(2).u16(3).align(4).u32(0));
                let end = r.chunks(4).rposition(|c| c == code.to_le_bytes());
                assert!(end.is_some() && (code != 0 || r.windows(10).any(|w| w == wide("sales"))  || r.len() > 200), "{r:02x?}");
                assert_eq!(r.len() > 200, code == 0);
            }
        }
    }
}
