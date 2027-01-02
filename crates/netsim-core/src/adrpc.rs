//! The services Windows calls to join a domain and to work in it: names and
//! identifiers (MS-LSAT, MS-LSAD), accounts (MS-SAMR), the secure channel of
//! computers and their logons (MS-NRPC), names of the directory (MS-DRSR),
//! and who is who on the network (MS-SRVS, MS-WKST, MS-DSSP).

use crate::ad::{guid_parse, Found, Kind, Principal, BUILTIN, SITE};
use crate::desk::{dc, Identity};
use crate::device::Ctx;
use crate::gss::{cfb8, Rc4};
use crate::ipnode::IpNode;
use crate::ndr::{R, W};
use crate::network::Layer;
use crate::rpc::{Rpc, Service, BAD_DATA, DENIED, NO_SUCH_CALL, RPC_PORT};
use crate::smb::{ntlm, u16at, u32at};
use std::net::IpAddr;

const OK: u32 = 0;
const SOME: u32 = 0x107;
const INVALID_HANDLE: u32 = 0xc000_0008;
const INVALID: u32 = 0xc000_000d;
const INVALID_CLASS: u32 = 0xc000_0003;
const ACCESS_DENIED: u32 = 0xc000_0022;
const USER_EXISTS: u32 = 0xc000_0063;
const NO_SUCH_USER: u32 = 0xc000_0064;
const WRONG_PASSWORD: u32 = 0xc000_006a;
const NONE_MAPPED: u32 = 0xc000_0073;
const NO_SUCH_DOMAIN: u32 = 0xc000_00df;
const NO_TRUST_ACCOUNT: u32 = 0xc000_018b;
const TOO_WEAK: u32 = 0xc000_0388;

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Handle {
    Closed,
    Policy,
    Sam,
    /// true: the groups every computer has
    Domain(bool),
    Account(u32),
    Alias(u32),
    Directory,
}

/// A computer that proved its password.
#[derive(Clone, Debug, Default)]
pub(crate) struct Channel {
    pub key: [u8; 16],
    seed: [u8; 8],
    flags: u32,
    asked: u32,
}

type Answer = Result<W, u32>;

/// Parameters that end too early.
fn need<T>(x: Option<T>) -> Result<T, u32> {
    x.ok_or(BAD_DATA)
}

fn put_handle(w: &mut W, n: usize) {
    w.u32(0).raw(&(n as u64 + 1).to_le_bytes()).raw(b"yynetwrk");
}

fn no_handle(w: &mut W) {
    w.align(4).raw(&[0; 20]);
}

fn status(code: u32) -> W {
    let mut w = W::default();
    w.u32(code);
    w
}

/// A pointer to the text, or none for no text.
fn text_ptr(w: &mut W, s: &str) {
    if s.is_empty() { w.null(); } else { w.str_ptr(s); }
}

/// The value of an authenticator: what follows from the last one.
fn credential(key: &[u8; 16], value: &[u8; 8]) -> [u8; 8] {
    let mut v = *value;
    cfb8(key, &mut [0; 16], &mut v, true);
    v
}

fn add(seed: &mut [u8; 8], n: u32) {
    let v = u32at(seed, 0).wrapping_add(n);
    seed[..4].copy_from_slice(&v.to_le_bytes());
}

/// The way to a service: over TCP, or a pipe of a computer.
fn tower(id: &[u8; 18], pipe: Option<(&str, &str)>, ip: &[u8; 4]) -> Vec<u8> {
    let ndr = [&guid_parse("8a885d04-1ceb-11c9-9fe8-08002b104860").unwrap()[..], &[2, 0]].concat();
    let floor = |left: &[u8], right: &[u8]| [&(left.len() as u16).to_le_bytes(), left, &(right.len() as u16).to_le_bytes(), right].concat();
    let mut t = vec![5, 0];
    t.extend(floor(&[&[13], &id[..]].concat(), &[0, 0]));
    t.extend(floor(&[&[13], &ndr[..]].concat(), &[0, 0]));
    t.extend(floor(&[11], &[0, 0]));
    match pipe {
        Some((p, host)) => {
            t.extend(floor(&[15], format!("\\pipe\\{p}\0").as_bytes()));
            t.extend(floor(&[17], format!("\\\\{host}\0").as_bytes()));
        }
        None => {
            t.extend(floor(&[7], &RPC_PORT.to_be_bytes()));
            t.extend(floor(&[9], ip));
        }
    }
    t
}

fn logon_error(e: &str) -> u32 {
    match e {
        "525" => NO_SUCH_USER,
        "533" => 0xc000_0072,
        "775" => 0xc000_0234,
        _ => WRONG_PASSWORD,
    }
}

impl Rpc {
    fn open(&mut self, h: Handle) -> usize {
        self.handles.push(h);
        self.handles.len() - 1
    }
    fn handle(&self, r: &mut R) -> Result<(usize, Handle), u32> {
        let b = need(r.align(4).take(20))?;
        let n = (u32at(b, 4) as usize).wrapping_sub(1);
        Ok((n, self.handles.get(n).cloned().unwrap_or(Handle::Closed)))
    }
}

impl IpNode {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rpc_call(&mut self, ctx: &mut Ctx, c: &mut Rpc, service: Service, op: u16, data: &[u8], me: IpAddr, from: IpAddr) -> Answer {
        let mut r = R::new(data);
        match service {
            Service::Epm => self.rpc_epm(&ctx.dev_name.clone(), op, &mut r, me),
            Service::Lsa => self.rpc_lsa(ctx, c, op, &mut r),
            Service::Sam => self.rpc_sam(ctx, c, op, &mut r),
            Service::Netlogon => self.rpc_netlogon(ctx, c, op, &mut r, me, from),
            Service::Drs => self.rpc_drs(ctx, c, op, &mut r),
            Service::Setup if op == 0 => Ok(self.rpc_role()),
            Service::Server => self.rpc_server(ctx, op, &mut r),
            Service::Workstation => self.rpc_workstation(ctx, op, &mut r),
            _ => Err(NO_SUCH_CALL),
        }
    }

    // --- which port? ------------------------------------------------------------------------

    fn rpc_epm(&mut self, dev: &str, op: u16, r: &mut R, me: IpAddr) -> Answer {
        if op == 4 {
            let mut w = W::default();
            no_handle(&mut w);
            w.u32(0);
            return Ok(w);
        }
        let ip = match me { IpAddr::V4(a) => a.octets(), _ => [0; 4] };
        if op == 2 {
            // everything there is
            let list: Vec<Vec<u8>> = crate::rpc::endpoints().iter().flat_map(|(id, pipe)| {
                let mut v = vec![tower(id, None, &ip)];
                if !pipe.is_empty() {
                    v.push(tower(id, Some((pipe, &Self::computer_name(dev))), &ip));
                }
                v
            }).collect();
            let mut w = W::default();
            no_handle(&mut w);
            w.u32(list.len() as u32).u32(list.len() as u32).u32(0).u32(list.len() as u32);
            for t in list {
                w.raw(&[0; 16]).ptr(move |w| _ = w.u32(t.len() as u32).u32(t.len() as u32).raw(&t)).u32(0).u32(1).raw(&[0]).align(4);
            }
            w.end().u32(0);
            return Ok(w);
        }
        if op != 3 {
            return Err(NO_SUCH_CALL);
        }
        if need(r.u32())? != 0 {
            need(r.take(16))?;
        }
        if need(r.u32())? == 0 {
            return Err(BAD_DATA);
        }
        need(r.u32())?;
        let n = need(r.u32())? as usize;
        let wanted = need(r.take(n))?;
        need(r.align(4).take(20))?;
        let max = need(r.u32())?.clamp(1, 16);
        // the floors: the service, how its data is written, the protocols
        let (mut at, mut floors) = (2, vec![]);
        for _ in 0..u16at(wanted, 0).min(8) {
            let a = usize::from(u16at(wanted, at));
            let left = need(wanted.get(at + 2..at + 2 + a))?;
            at += 2 + a;
            let b = usize::from(u16at(wanted, at));
            floors.push((left, need(wanted.get(at + 2..at + 2 + b))?));
            at += 2 + b;
        }
        let id = floors.first().filter(|f| f.0.len() == 19 && f.0[0] == 13).map(|f| [&f.0[1..19], &f.1[..f.1.len().min(2)]].concat());
        let known = id.and_then(|i| crate::rpc::service(&i));
        let pipe = crate::rpc::endpoints().into_iter().find(|(x, p)| !p.is_empty() && floors.first().is_some_and(|f| f.0.get(1..19) == Some(&x[..]))).map(|x| x.1);
        let t = match floors.get(3).map(|f| f.0) {
            Some([7]) => Some(None),
            Some([15]) => pipe.map(Some),
            _ => None,
        };
        let mut w = W::default();
        no_handle(&mut w);
        let (Some(t), true, Some(f)) = (t, known.is_some(), floors.first()) else {
            w.u32(0).u32(max).u32(0).u32(0).u32(0x16c9_a0d6);
            return Ok(w);
        };
        let host = Self::computer_name(dev);
        let t = tower(&f.0[1..19].try_into().unwrap(), t.map(|p| (p, &host[..])), &ip);
        w.u32(1).u32(max).u32(0).u32(1).ptr(move |w| _ = w.u32(t.len() as u32).u32(t.len() as u32).raw(&t));
        w.end().u32(0);
        Ok(w)
    }

    // --- names and identifiers ------------------------------------------------------------------

    fn rpc_lsa(&mut self, ctx: &mut Ctx, c: &mut Rpc, op: u16, r: &mut R) -> Answer {
        let mut w = W::default();
        let dev = ctx.dev_name.clone();
        // (the forms without a handle come over a secure channel)
        if !matches!(op, 6 | 44 | 45 | 76 | 77) {
            let (n, h) = c.handle(r)?;
            if h != Handle::Policy {
                return Ok(status(INVALID_HANDLE));
            }
            if op == 0 {
                c.handles[n] = Handle::Closed;
                no_handle(&mut w);
                w.u32(OK);
                return Ok(w);
            }
        }
        match op {
            6 | 44 => put_handle(&mut w, c.open(Handle::Policy)),
            7 | 46 => {
                let level = need(r.u16())?;
                let (net, dns, sid, guid) = (self.netbios(), self.office.domain.to_lowercase(), self.domain_sid(), self.guid("domain"));
                // (begins behind a pointer: the first four bytes are only there for the places)
                let mut v = W::default();
                v.u32(0).u16(level).align(4);
                match level {
                    3 | 5 | 14 => _ = v.string_large(&net).sid_ptr(&sid),
                    4 => _ = v.string(""),
                    6 => _ = v.u16(3),
                    9 => _ = v.align(8).u64(1).u64(0),
                    12 | 13 => _ = v.string_large(&net).string_large(&dns).string_large(&dns).raw(&guid).sid_ptr(&sid),
                    2 => _ = v.u32(0).null().u32(0),
                    _ => return Ok({ w.null().u32(INVALID); w }),
                }
                w.u32(0x2_0000).raw(&v.end().b[4..]);
            }
            // (there are no trusts)
            2 | 13 | 50 => {
                w.u32(0).u32(0).null().u32(0x8000_001a);
                return Ok(w);
            }
            45 => {
                let who = c.who.as_ref().map_or("ANONYMOUS LOGON", |w| &w.name).to_string();
                let domain = self.netbios();
                need(r.str_ptr())?;
                if need(r.u32())? != 0 {
                    need(r.whole_string())?;
                }
                w.ptr(move |w| _ = w.string(&who)).end();
                if need(r.u32())? != 0 {
                    w.ptr(move |w| {
                        w.ptr(move |w| _ = w.string(&domain));
                    });
                } else {
                    w.null();
                }
            }
            14 | 58 | 68 | 77 => {
                let n = need(r.u32())?;
                need(r.u32())?;
                let names = need(r.strings(n as usize))?;
                let found: Vec<_> = names.iter().map(|n| self.resolve_name(&dev, n)).collect();
                let (domains, index) = domain_list(&found);
                put_domains(&mut w, domains);
                let good = found.iter().flatten().count() as u32;
                let list: Vec<(Option<Found>, u32)> = found.into_iter().zip(index).collect();
                let all = list.len() as u32;
                w.list(list, move |w, (f, i)| {
                    w.u16(f.as_ref().map_or(8, |f| f.kind));
                    match f {
                        _ if op < 68 => _ = w.u32(f.as_ref().and_then(|f| f.rid).unwrap_or(if f.is_some() { u32::MAX } else { 0 })),
                        Some(f) => _ = w.sid_ptr(&f.sid()),
                        None => _ = w.null(),
                    }
                    w.u32(*i);
                    if op >= 58 {
                        w.u32(0);
                    }
                });
                w.end().u32(good).u32(if good == 0 { NONE_MAPPED } else if good < all { SOME } else { OK });
                return Ok(w);
            }
            15 | 57 | 76 => {
                let n = need(r.u32())?;
                let mut sids = vec![];
                if need(r.u32())? != 0 {
                    need(r.u32())?;
                    let there: Vec<u32> = (0..n.min(1000)).map(|_| r.u32()).collect::<Option<_>>().ok_or(BAD_DATA)?;
                    for t in there {
                        sids.push(if t == 0 { vec![1, 0, 0, 0, 0, 0, 0, 0] } else { need(r.sid())? });
                    }
                }
                let found: Vec<_> = sids.iter().map(|s| self.resolve_sid(&dev, s)).collect();
                let (domains, index) = domain_list(&found);
                put_domains(&mut w, domains);
                let good = found.iter().flatten().count() as u32;
                let list: Vec<(u16, String, u32)> = found.iter().zip(&sids).zip(index).map(|((f, s), i)| match f {
                    Some(f) => (f.kind, if f.rid.is_none() { f.domain.clone() } else { f.name.clone() }, i),
                    None => (8, crate::ad::sid_text(s), i),
                }).collect();
                let all = list.len() as u32;
                w.list(list, move |w, (kind, name, i)| {
                    w.u16(*kind).string(name).u32(*i);
                    if op != 15 {
                        w.u32(0);
                    }
                });
                w.end().u32(good).u32(if good == 0 { NONE_MAPPED } else if good < all { SOME } else { OK });
                return Ok(w);
            }
            _ => return Err(NO_SUCH_CALL),
        }
        w.end().u32(OK);
        Ok(w)
    }

    fn rpc_role(&self) -> W {
        let (net, dns, guid) = (self.netbios(), self.office.domain.to_lowercase(), self.guid("domain"));
        let mut w = W::default();
        w.ptr(move |w| {
            // a primary domain controller whose directory is running
            w.u16(1).align(4).u16(5).u32(0x0100_0001).str_ptr(&net).str_ptr(&dns).str_ptr(&dns).raw(&guid);
        });
        w.end().u32(0);
        w
    }

    // --- accounts -------------------------------------------------------------------------------

    fn rpc_sam(&mut self, ctx: &mut Ctx, c: &mut Rpc, op: u16, r: &mut R) -> Answer {
        let mut w = W::default();
        let dev = ctx.dev_name.clone();
        match op {
            0 | 57 | 62 => {
                put_handle(&mut w, c.open(Handle::Sam));
                w.u32(OK);
                return Ok(w);
            }
            64 => {
                w.u32(1).u32(1).u32(3).u32(0);
                put_handle(&mut w, c.open(Handle::Sam));
                w.u32(OK);
                return Ok(w);
            }
            56 => {
                w.u16(0).u32(0).u32(OK);
                return Ok(w);
            }
            55 | 63 => return self.rpc_new_password(ctx, op, r),
            _ => {}
        }
        let (n, h) = c.handle(r)?;
        let who = c.who.clone().unwrap_or_default();
        let users = self.principals(&dev);
        let find = |rid: u32| users.iter().find(|p| p.rid == rid).cloned();
        match (op, h) {
            (1, _) => {
                if let Some(h) = c.handles.get_mut(n) {
                    *h = Handle::Closed;
                }
                no_handle(&mut w);
            }
            (_, Handle::Closed) => return Ok(status(INVALID_HANDLE)),
            // may this account be used again for a new PC?
            (74, _) => {
                let sid = need(r.sid())?;
                let pc = users.iter().find(|p| p.kind == Kind::Computer && self.rid_sid(p.rid) == sid);
                w.u32(pc.is_some_and(|p| self.may_change(&who.name, &p.name)).into());
            }
            (3, _) => {
                let d = crate::ad::security(&crate::ad::sid(5, &[32, 544]), &[(0x2_0044, crate::ad::sid(1, &[0]), None), (0xf_07ff, crate::ad::sid(5, &[32, 544]), None)]);
                w.ptr(move |w| {
                    w.u32(d.len() as u32).ptr(move |w| _ = w.u32(d.len() as u32).raw(&d));
                });
            }
            (5, _) => {
                let name = need(r.whole_string())?;
                let sid = match name.as_str() {
                    n if n.eq_ignore_ascii_case("builtin") => crate::ad::sid(5, &[32]),
                    n if n.eq_ignore_ascii_case(&self.netbios()) || n.eq_ignore_ascii_case(&self.office.domain) => self.domain_sid(),
                    _ => {
                        w.null().u32(NO_SUCH_DOMAIN);
                        return Ok(w);
                    }
                };
                w.sid_ptr(&sid);
            }
            (6, _) => {
                let list = vec![self.netbios(), "Builtin".to_string()];
                w.u32(2);
                put_entries(&mut w, list.into_iter().map(|n| (0, n)).collect());
            }
            (7, _) => {
                need(r.u32())?;
                let sid = need(r.sid())?;
                let h = if sid == crate::ad::sid(5, &[32]) { Handle::Domain(true) } else if sid == self.domain_sid() { Handle::Domain(false) } else {
                    no_handle(&mut w);
                    w.u32(NO_SUCH_DOMAIN);
                    return Ok(w);
                };
                put_handle(&mut w, c.open(h));
            }
            (8 | 46, Handle::Domain(_)) => {
                let level = need(r.u16())?;
                let count = |k: Kind| users.iter().filter(|p| p.kind == k).count() as u32;
                let (net, me) = (self.netbios(), Self::computer_name(&dev));
                let mut v = W::default();
                let never = 0x8000_0000_0000_0000u64;
                v.u32(0).u16(level).align(4);
                match level {
                    1 => _ = v.u16(0).u16(0).u32(0).u32(0).u32(0x8000_0000).u32(0).u32(0),
                    2 | 11 => {
                        v.time(never).string("").string(&net).string(&me).time(1).u32(1).u16(3).u32(1).u32(count(Kind::User) + count(Kind::Computer)).u32(count(Kind::Group)).u32(0);
                        if level == 11 {
                            v.u64((-18_000_000_000i64) as u64).u64((-18_000_000_000i64) as u64).u16(self.office.lockout.into());
                        }
                    }
                    3 => _ = v.time(never),
                    4 => _ = v.string(""),
                    5 => _ = v.string(&net),
                    6 => _ = v.string(&me),
                    7 => _ = v.u16(3),
                    8 => _ = v.align(8).u64(1).time(crate::ad::nt_time(crate::manage::EPOCH as i64)),
                    9 => _ = v.u32(1),
                    12 => _ = v.align(8).u64((-18_000_000_000i64) as u64).u64((-18_000_000_000i64) as u64).u16(self.office.lockout.into()),
                    13 => _ = v.align(8).u64(1).time(crate::ad::nt_time(crate::manage::EPOCH as i64)).u64(0),
                    _ => return Ok({ w.null().u32(INVALID_CLASS); w }),
                }
                let b = std::mem::take(&mut v.end().b);
                w.ptr(move |w| _ = w.raw(&b[4..]));
            }
            (11 | 13 | 15, Handle::Domain(builtin)) => {
                let list: Vec<(u32, String)> = match op {
                    15 if builtin => BUILTIN.iter().map(|b| (b.0, b.1.to_string())).collect(),
                    15 => vec![],
                    _ if builtin => vec![],
                    11 => users.iter().filter(|p| p.kind == Kind::Group).map(|p| (p.rid, p.name.clone())).collect(),
                    _ => {
                        need(r.u32())?;
                        let want = need(r.u32())?;
                        users.iter().filter(|p| p.kind != Kind::Group && (want == 0 || p.flags() & want != 0)).map(|p| (p.rid, p.name.clone())).collect()
                    }
                };
                w.u32(list.len() as u32);
                put_entries(&mut w, list);
            }
            (12 | 50, Handle::Domain(false)) => {
                let name = need(r.whole_string())?;
                let flags = if op == 50 { need(r.u32())? } else { 0x10 };
                let pc = name.trim_end_matches('$').to_uppercase();
                let problem = match () {
                    _ if who.name.is_empty() || who.name.ends_with('$') || flags & 0x80 == 0 || !name.ends_with('$') => ACCESS_DENIED,
                    _ if pc.is_empty() || pc.len() > 15 => INVALID,
                    _ if users.iter().any(|p| p.name.eq_ignore_ascii_case(&name)) => USER_EXISTS,
                    _ => OK,
                };
                if problem != OK {
                    no_handle(&mut w);
                    if op == 50 {
                        w.u32(0);
                    }
                    w.u32(0).u32(problem);
                    return Ok(w);
                }
                self.add_computer(ctx, &pc, &who.name);
                let rid = self.principal(&dev, &name).map_or(0, |p| p.rid);
                put_handle(&mut w, c.open(Handle::Account(rid)));
                if op == 50 {
                    w.u32(0xf_07ff);
                }
                w.u32(rid);
            }
            (16, Handle::Domain(_)) => _ = w.u32(0).null(),
            (17, Handle::Domain(builtin)) => {
                let n = need(r.u32())?;
                need(r.take(12))?;
                let names = need(r.strings(n as usize))?;
                let list: Vec<(u32, u32)> = names.iter().map(|n| match builtin {
                    true => BUILTIN.iter().find(|b| b.1.eq_ignore_ascii_case(n)).map_or((0, 8), |b| (b.0, 4)),
                    false => users.iter().find(|p| p.name.eq_ignore_ascii_case(n)).map_or((0, 8), |p| (p.rid, if p.kind == Kind::Group { 2 } else { 1 })),
                }).collect();
                let good = list.iter().filter(|x| x.1 != 8).count();
                let code = if good == 0 { NONE_MAPPED } else if good < list.len() { SOME } else { OK };
                if good == 0 {
                    w.u32(0).null().u32(0).null().u32(code);
                    return Ok(w);
                }
                w.list(list.iter().map(|x| x.0).collect(), |w, x| _ = w.u32(*x)).end();
                w.list(list.iter().map(|x| x.1).collect(), |w, x| _ = w.u32(*x)).end().u32(code);
                return Ok(w);
            }
            (18, Handle::Domain(builtin)) => {
                let n = need(r.u32())?.min(1000);
                need(r.take(12))?;
                let rids: Vec<u32> = (0..n).map(|_| r.u32()).collect::<Option<_>>().ok_or(BAD_DATA)?;
                let list: Vec<(String, u32)> = rids.iter().map(|x| match builtin {
                    true => BUILTIN.iter().find(|b| b.0 == *x).map_or((String::new(), 8), |b| (b.1.into(), 4)),
                    false => find(*x).map_or((String::new(), 8), |p| (p.name, if p.kind == Kind::Group { 2 } else { 1 })),
                }).collect();
                let good = list.iter().filter(|x| x.1 != 8).count();
                w.list(list.iter().map(|x| x.0.clone()).collect(), |w, x| _ = w.string(x)).end();
                w.list(list.iter().map(|x| x.1).collect(), |w, x| _ = w.u32(*x)).end().u32(if good == 0 { NONE_MAPPED } else if good < list.len() { SOME } else { OK });
                return Ok(w);
            }
            (19 | 27 | 34, Handle::Domain(builtin)) => {
                need(r.u32())?;
                let rid = need(r.u32())?;
                let h = match op {
                    27 if builtin && BUILTIN.iter().any(|b| b.0 == rid) => Handle::Alias(rid),
                    19 | 34 if !builtin && find(rid).is_some_and(|p| (p.kind == Kind::Group) == (op == 19)) => Handle::Account(rid),
                    _ => {
                        no_handle(&mut w);
                        w.u32(match op { 19 => 0xc000_0066, 27 => 0xc000_0151, _ => NO_SUCH_USER });
                        return Ok(w);
                    }
                };
                put_handle(&mut w, c.open(h));
            }
            (20, Handle::Account(rid)) => {
                let level = need(r.u16())?;
                let Some(g) = find(rid) else { return Ok(status(INVALID_HANDLE)) };
                let n = self.members(&users, &g).len() as u32;
                w.ptr(move |w| {
                    w.u16(level).align(4);
                    match level {
                        2 => w.string(&g.name),
                        3 => w.u32(7),
                        4 => w.string(""),
                        _ => w.string(&g.name).u32(7).u32(n).string(""),
                    };
                });
            }
            (25, Handle::Account(rid)) => {
                let Some(g) = find(rid) else { return Ok(status(INVALID_HANDLE)) };
                let rids = self.members(&users, &g);
                w.ptr(move |w| {
                    let n = rids.len();
                    w.list(rids, |w, x| _ = w.u32(*x));
                    w.items(vec![7u32; n], |w, x| _ = w.u32(*x));
                });
            }
            (28, Handle::Alias(rid)) => {
                let level = need(r.u16())?;
                let name = BUILTIN.iter().find(|b| b.0 == rid).map_or("", |b| b.1);
                w.ptr(move |w| {
                    w.u16(level).align(4);
                    match level {
                        1 => w.string(name).u32(0).string(""),
                        2 => w.string(name),
                        _ => w.string(""),
                    };
                });
            }
            (33, Handle::Alias(rid)) => {
                let list = match rid {
                    544 => vec![self.rid_sid(512)],
                    545 => vec![self.rid_sid(crate::ad::USERS), crate::ad::sid(5, &[11])],
                    _ => vec![],
                };
                w.list(list, |w, s| _ = w.sid_ptr(s));
            }
            (35, Handle::Account(rid)) => {
                let Some(p) = find(rid).filter(|p| p.kind == Kind::Computer && self.may_change(&who.name, &p.name)) else {
                    put_handle(&mut w, n);
                    w.u32(ACCESS_DENIED);
                    return Ok(w);
                };
                ctx.notice(5, "AUTH", format!("{} をドメインから削除 ({} による)", p.name, who.name));
                self.office.computers.retain(|c| !p.name.trim_end_matches('$').eq_ignore_ascii_case(&c.name));
                c.handles[n] = Handle::Closed;
                no_handle(&mut w);
            }
            (36 | 47, Handle::Account(rid)) => {
                let level = need(r.u16())?;
                let Some(p) = find(rid) else { return Ok(status(INVALID_HANDLE)) };
                let Some(b) = user_info(level, &p, crate::ad::nt_time(self.unix(ctx))) else {
                    w.null().u32(INVALID_CLASS);
                    return Ok(w);
                };
                w.ptr(move |w| _ = w.raw(&b));
            }
            (37 | 58, Handle::Account(rid)) => {
                let level = need(r.u16())?;
                let Some(p) = find(rid) else { return Ok(status(INVALID_HANDLE)) };
                if !self.may_change(&who.name, &p.name) {
                    ctx.notice(4, "AUTH", format!("{} は {} を変更できない", who.name, p.name));
                    return Ok(status(ACCESS_DENIED));
                }
                need(r.u16())?;
                let b = &r.b[r.align(4).at.min(r.b.len())..];
                // (a block of 516 bytes with the password at its end)
                let secret = match level {
                    24 => b.get(..516).map(|x| (x, c.key.to_vec())),
                    23 => b.get(196..712).map(|x| (x, c.key.to_vec())),
                    25 | 26 => {
                        let b = if level == 25 { b.get(196..) } else { Some(b) }.unwrap_or(&[]);
                        b.get(..532).map(|x| (&x[..516], <md5::Md5 as md5::Digest>::digest([&x[516..532], &c.key].concat()).to_vec()))
                    }
                    _ => None,
                };
                if let Some((x, key)) = secret {
                    let Some(pw) = open_password(x, &key) else { return Ok(status(WRONG_PASSWORD)) };
                    self.change_password(ctx, &p.name, &pw);
                } else if level > 22 {
                    return Ok(status(INVALID_CLASS));
                }
            }
            (39, Handle::Account(rid)) => {
                let Some(p) = find(rid) else { return Ok(status(INVALID_HANDLE)) };
                let mut list = vec![p.primary()];
                list.extend(p.groups.iter().filter_map(|g| self.group_rid(g)));
                w.ptr(move |w| _ = w.list(list, |w, g| _ = w.u32(*g).u32(7)));
            }
            (40 | 48 | 51, Handle::Domain(_)) => {
                let (level, start) = (need(r.u16())?, need(r.u32())? as usize);
                let list: Vec<(usize, Principal)> = users.iter().filter(|p| match level { 1 => p.kind == Kind::User, 2 => p.kind == Kind::Computer, _ => p.kind == Kind::Group }).cloned().enumerate().skip(start).collect();
                if !matches!(level, 1..=3) {
                    return Ok(status(INVALID_CLASS));
                }
                let n = 100 * list.len() as u32;
                w.u32(n).u32(n).u16(level).align(4);
                w.list(list, move |w, (i, p)| {
                    w.u32(*i as u32 + 1).u32(p.rid).u32(if level == 3 { 7 } else { p.flags() }).string(&p.name).string("");
                    if level == 1 {
                        w.string(&p.full);
                    }
                });
            }
            (44, _) => _ = w.u16(0).u32(0),
            (65, _) => {
                let rid = need(r.u32())?;
                w.sid_ptr(&self.rid_sid(rid));
            }
            _ => return Err(NO_SUCH_CALL),
        }
        w.end().u32(OK);
        Ok(w)
    }

    fn members(&self, users: &[Principal], g: &Principal) -> Vec<u32> {
        users.iter().filter(|p| p.kind != Kind::Group && (p.primary() == g.rid || p.groups.iter().any(|x| x.eq_ignore_ascii_case(&g.name)))).map(|p| p.rid).collect()
    }

    /// Somebody changes their own password.
    fn rpc_new_password(&mut self, ctx: &mut Ctx, op: u16, r: &mut R) -> Answer {
        if need(r.u32())? != 0 {
            need(r.whole_string())?;
        }
        let name = need(r.whole_string())?;
        let block = if need(r.u32())? != 0 { need(r.take(516))? } else { &[] };
        let proof = if need(r.u32())? != 0 { need(r.take(16))? } else { &[] };
        let mut w = W::default();
        if op == 63 {
            w.null().null();
        }
        let Some(p) = self.principal(&ctx.dev_name, &name).filter(|p| p.kind == Kind::User) else {
            w.u32(WRONG_PASSWORD);
            return Ok(w);
        };
        // the new one is encrypted with the old one, and the other way round
        let code = match open_password(block, &p.nt) {
            Some(new) if crate::eap::des_hash(&p.nt, &ntlm::nt_hash(&new)) == proof => match self.check_account(ctx, &p.name, |_| true) {
                Ok(_) => {
                    self.change_password(ctx, &p.name, &new);
                    OK
                }
                Err(e) => logon_error(e),
            },
            _ => {
                let _ = self.check_account(ctx, &p.name, |_| false);
                WRONG_PASSWORD
            }
        };
        w.u32(code);
        Ok(w)
    }

    // --- computers and their logons ---------------------------------------------------------------

    fn rpc_netlogon(&mut self, ctx: &mut Ctx, c: &mut Rpc, op: u16, r: &mut R, me: IpAddr, from: IpAddr) -> Answer {
        let mut w = W::default();
        let dev = ctx.dev_name.clone();
        match op {
            4 => {
                need(r.str_ptr())?;
                let pc = need(r.str())?.to_uppercase();
                let theirs: [u8; 8] = need(r.take(8))?.try_into().unwrap();
                let ours: [u8; 8] = self.fresh_key()[..8].try_into().unwrap();
                self.rt.desk.challenges.insert(pc, (theirs, ours));
                w.raw(&ours).u32(OK);
            }
            15 | 26 => {
                need(r.str_ptr())?;
                let account = need(r.str())?;
                need(r.u16())?;
                let pc = need(r.str())?.to_uppercase();
                let (theirs, flags) = (need(r.take(8))?.to_vec(), need(r.u32())?);
                let ours = flags & 0x612f_ffff;
                let p = self.principal(&dev, &account).filter(|p| p.kind == Kind::Computer && self.office.computers.iter().any(|c| p.name.trim_end_matches('$').eq_ignore_ascii_case(&c.name)));
                let (code, answer, rid) = match (p, self.rt.desk.challenges.remove(&pc)) {
                    _ if flags & 0x0100_0000 == 0 => (TOO_WEAK, [0; 8], 0),
                    (Some(p), Some((a, b))) => {
                        let key: [u8; 16] = crate::crypt::hmac_sha256(&p.nt, &[&a, &b])[..16].try_into().unwrap();
                        let seed = credential(&key, &a);
                        // (the same byte again and again would be too easy a guess)
                        if seed[..] == theirs[..] && a[..5].iter().any(|x| *x != a[0]) {
                            self.rt.desk.channels.insert(pc.clone(), Channel { key, seed, flags: ours, asked: flags });
                            ctx.log(Layer::App, format!("NETLOGON: {} ({from}) との安全な通信路を確立", p.name));
                            (OK, credential(&key, &b), p.rid)
                        } else {
                            ctx.notice(4, "AUTH", format!("コンピュータ {} ({from}) のパスワードが違う", p.name));
                            (ACCESS_DENIED, [0; 8], 0)
                        }
                    }
                    (None, _) => (NO_TRUST_ACCOUNT, [0; 8], 0),
                    _ => (ACCESS_DENIED, [0; 8], 0),
                };
                w.raw(&answer).u32(ours);
                if op == 26 {
                    w.u32(rid);
                }
                w.u32(code);
            }
            21 => {
                need(r.str())?;
                let pc = need(need(r.str_ptr())?)?.to_uppercase();
                let back = self.authenticator(c, &pc, need(r.align(4).take(12))?);
                need(r.take(12))?;
                let level = need(r.u32())?;
                let s = self.rt.desk.channels.get(&pc).cloned().unwrap_or_default();
                put_back(&mut w, back);
                w.u32(level).u32(if level == 2 { s.asked } else { s.flags }).u32(if back.is_some() { OK } else { ACCESS_DENIED });
            }
            6 | 30 => {
                need(r.str_ptr())?;
                let account = need(r.str())?;
                need(r.u16())?;
                let pc = need(r.str())?.to_uppercase();
                let back = self.authenticator(c, &pc, need(r.align(4).take(12))?);
                put_back(&mut w, back);
                let mine = account.trim_end_matches('$').eq_ignore_ascii_case(&pc);
                let Some(key) = self.rt.desk.channels.get(&pc).map(|s| s.key).filter(|_| back.is_some() && mine && op == 30) else {
                    w.u32(ACCESS_DENIED);
                    return Ok(w);
                };
                let mut b = need(r.take(516))?.to_vec();
                cfb8(&key, &mut [0; 16], &mut b, false);
                let n = u32at(&b, 512) as usize;
                let code = match 512usize.checked_sub(n).filter(|_| n > 0) {
                    Some(at) if self.change_password(ctx, &format!("{pc}$"), &b[at..512]) => OK,
                    _ => WRONG_PASSWORD,
                };
                w.u32(code);
            }
            29 => {
                need(r.str())?;
                let pc = need(need(r.str_ptr())?)?.to_uppercase();
                let back = self.authenticator(c, &pc, need(r.align(4).take(12))?);
                need(r.take(12))?;
                let level = need(r.u32())?;
                put_back(&mut w, back);
                w.u32(level);
                if back.is_none() {
                    w.null().u32(ACCESS_DENIED);
                    return Ok(w);
                }
                self.workstation_info(r, &pc);
                let host = format!("{}.{}", pc.to_lowercase(), self.office.domain.to_lowercase());
                let (net, dns, guid, sid) = (self.netbios(), self.office.domain.to_lowercase(), self.guid("domain"), self.domain_sid());
                match level {
                    1 => {
                        let one = move |w: &mut W, trust: bool| {
                            w.string_large(&net).string_large(&dns).string_large(&dns).raw(&guid).sid_ptr(&sid);
                            if trust {
                                // in this forest, the root, ours, native
                                w.u16(16).u16(16).ptr(|w| _ = w.u32(8).u32(0).u32(8).u32(0x1d).u32(0).u32(2).u32(0));
                            } else {
                                w.u16(0).u16(0).null();
                            }
                            (0..3).for_each(|_| _ = w.string_large(""));
                            (0..4).for_each(|_| _ = w.u32(0));
                        };
                        w.ptr(move |w| {
                            one(w, false);
                            w.u32(1).ptr(move |w| {
                                w.u32(1);
                                one(w, true);
                            });
                            w.u32(0).null().string_large(&host);
                            (0..3).for_each(|_| _ = w.string_large(""));
                            // (it may set its names itself); AES for Kerberos
                            w.u32(3).u32(0x18).u32(0).u32(0);
                        });
                    }
                    _ => _ = w.ptr(|w| _ = w.u32(0).null()),
                }
                w.end().u32(OK);
            }
            2 | 39 | 45 => {
                need(r.str_ptr())?;
                let pc = need(r.str_ptr())?.unwrap_or_default().to_uppercase();
                let mut back = None;
                let channel = if op == 39 {
                    c.channel.clone()
                } else {
                    if need(r.u32())? != 0 {
                        back = self.authenticator(c, &pc, need(r.take(12))?);
                    }
                    if need(r.u32())? != 0 {
                        need(r.take(12))?;
                    }
                    match back {
                        Some(b) => _ = w.ptr(move |w| _ = put_back(w, Some(b))),
                        None => _ = w.null(),
                    }
                    w.end();
                    back.map(|_| pc)
                };
                let key = channel.and_then(|p| self.rt.desk.channels.get(&p).map(|s| (p, s.key)));
                // (without a secure channel nobody gets to try passwords)
                let Some((pc, key)) = key else { return Err(DENIED) };
                let (level, answer) = self.network_logon(ctx, r, &pc, &key)?;
                let good = answer.is_ok();
                w.u16(level).align(4);
                let code = match answer {
                    Ok(b) => {
                        w.ptr(move |w| _ = w.raw(&b));
                        OK
                    }
                    Err(e) => {
                        w.null();
                        e
                    }
                };
                w.end().u8(1);
                if op != 2 {
                    w.u32(0);
                }
                w.u32(code);
                ctx.log(Layer::App, format!("NETLOGON: {pc} でのログオンを確認: {}", if good { "正しい" } else { "拒否" }));
            }
            3 => _ = w.null().u32(OK),
            20 | 27 | 34 => {
                need(r.str_ptr())?;
                if op == 34 {
                    need(r.str_ptr())?;
                    need(r.u32())?;
                }
                let domain = need(r.str_ptr())?.unwrap_or_default();
                if !domain.is_empty() && !domain.trim_end_matches('.').eq_ignore_ascii_case(&self.office.domain) && !domain.eq_ignore_ascii_case(&self.netbios()) {
                    w.null().u32(1355); // no such domain
                    return Ok(w);
                }
                let (host, ip, dns, guid, flags) = (self.dc_name(ctx), me, self.office.domain.to_lowercase(), self.guid("domain"), self.dc_flags() | 0xe000_0000);
                w.ptr(move |w| {
                    w.str_ptr(&format!("\\\\{host}")).str_ptr(&format!("\\\\{ip}")).u32(1).raw(&guid).str_ptr(&dns).str_ptr(&dns).u32(flags).str_ptr(SITE).str_ptr(SITE);
                });
                w.end().u32(0);
            }
            11 => _ = w.str_ptr(&format!("\\\\{}", Self::computer_name(&dev))).end().u32(0),
            28 => _ = w.str_ptr(SITE).end().u32(0),
            36 | 40 => {
                let (net, dns, guid, sid) = (self.netbios(), self.office.domain.to_lowercase(), self.guid("domain"), self.domain_sid());
                w.list(vec![()], move |w, ()| _ = w.str_ptr(&net).str_ptr(&dns).u32(0x1d).u32(0).u32(2).u32(0).sid_ptr(&sid).raw(&guid));
                w.end().u32(0);
            }
            12 | 14 | 18 => {
                let (host, level) = (self.dc_name(ctx), { need(r.str_ptr())?; need(r.u32())?; need(r.u32())? });
                w.u32(level);
                match level {
                    1 => _ = w.ptr(|w| _ = w.u32(0).u32(0)),
                    2 => _ = w.ptr(move |w| _ = w.u32(0x30).u32(0).str_ptr(&format!("\\\\{host}")).u32(0)),
                    _ => return Ok({ w.null().u32(124); w }),
                }
                w.end().u32(0);
            }
            _ => return Err(NO_SUCH_CALL),
        }
        Ok(w)
    }

    /// Check what comes with every call of a computer; the answer to it.
    fn authenticator(&mut self, c: &Rpc, pc: &str, b: &[u8]) -> Option<[u8; 8]> {
        if c.channel.as_deref() != Some(pc) {
            return None;
        }
        let s = self.rt.desk.channels.get_mut(pc)?;
        let mut seed = s.seed;
        add(&mut seed, u32at(b, 8));
        // (the seed is the first credential, and so are the ones after it)
        if credential(&s.key, &seed)[..] != b[..8] {
            return None;
        }
        add(&mut seed, 1);
        s.seed = seed;
        Some(credential(&s.key, &seed))
    }

    /// What a computer says about itself.
    fn workstation_info(&mut self, r: &mut R, pc: &str) {
        let run = (|| {
            r.u32()?;
            (r.u32()? != 0).then_some(())?;
            let (_, policy) = (r.u32()?, r.u32()?);
            let p: Vec<bool> = (0..6).map(|_| r.u32().map(|x| x != 0)).collect::<Option<_>>()?;
            let (_, _, os) = (r.u16()?, r.u16()?, r.u32()?);
            let strings = [r.string()?, r.string()?, r.string()?];
            r.take(16)?;
            if policy != 0 {
                let n = r.u32()? as usize;
                r.take(n)?;
            }
            let texts: Vec<Option<String>> = p.iter().map(|x| if *x { r.str().map(Some) } else { Some(None) }).collect::<Option<_>>()?;
            let mut version = String::new();
            if os != 0 {
                // (an array of varying length, 284 bytes in it)
                r.take(12)?;
                let b = r.align(4).take(284)?;
                version = format!("{}.{} ({})", u32at(b, 4), u32at(b, 8), u32at(b, 12));
            }
            let name = if strings[0] { r.str()? } else { String::new() };
            Some((texts[0].clone(), version, name))
        })();
        let (Some((host, version, os)), Some(c)) = (run, self.office.computers.iter_mut().find(|c| c.name.eq_ignore_ascii_case(pc))) else { return };
        for (k, v) in [("dNSHostName", host.unwrap_or_default()), ("operatingSystemVersion", version), ("operatingSystem", os)] {
            if !v.is_empty() {
                c.attributes.insert(k.into(), vec![v]);
            }
        }
    }

    /// Somebody logs on at a computer, which asks us.
    fn network_logon(&mut self, ctx: &mut Ctx, r: &mut R, pc: &str, key: &[u8; 16]) -> Result<(u16, Result<Vec<u8>, u32>), u32> {
        let kind = need(r.u16())?;
        need(r.u16())?;
        if need(r.u32())? == 0 {
            return Err(BAD_DATA);
        }
        let domain = need(r.string())?;
        need(r.u32())?;
        need(r.take(8))?;
        let (account, station) = (need(r.string())?, need(r.string())?);
        let fixed = need(match kind {
            1 | 3 | 5 | 7 => r.take(32).map(<[u8]>::to_vec),
            2 | 6 => r.take(24).map(<[u8]>::to_vec),
            _ => None,
        })?;
        let mut text = |there: bool| if there { r.str() } else { Some(String::new()) };
        let (domain, account, _) = (need(text(domain))?, need(text(account))?, need(text(station))?);
        let mut session = [0; 16];
        let now = self.unix(ctx);
        let verdict: Result<Identity, u32> = if kind % 2 == 1 {
            let mut nt: [u8; 16] = fixed[16..].try_into().unwrap();
            cfb8(key, &mut [0; 16], &mut nt, false);
            self.check_hash(ctx, &account, |p| *p == nt)
        } else {
            let n = usize::from(u16at(&fixed, 8));
            let mut response = vec![];
            if u32at(&fixed, 12) != 0 {
                need(r.align(4).take(12))?;
                response = need(r.take(n))?.to_vec();
            }
            let login = ntlm::Login { user: account.clone(), domain, response };
            let challenge: [u8; 8] = fixed[..8].try_into().unwrap();
            self.check_hash(ctx, &account, |p| login.check(&challenge, p).map(|k| session = k).is_some())
        };
        if kind % 2 == 0 && u32at(&fixed, 20) != 0 {
            // (the older kind of answer is not looked at)
            need(r.align(4).take(12 + usize::from(u16at(&fixed, 16))))?;
        }
        let level = need(r.u16())?;
        let who = match verdict {
            Ok(w) => w,
            Err(e) => return Ok((level, Err(e))),
        };
        if !matches!(level, 2 | 3 | 6) {
            return Ok((level, Err(INVALID_CLASS)));
        }
        if level != 6 && session != [0; 16] {
            cfb8(key, &mut [0; 16], &mut session, true);
        }
        let _ = pc;
        let Some(p) = self.principal(&ctx.dev_name, &who.name) else { return Ok((level, Err(NO_SUCH_USER))) };
        let mut w = W::default();
        self.sam_info(&mut w, &ctx.dev_name, level, &p, session, now);
        Ok((level, Ok(std::mem::take(&mut w.end().b))))
    }

    /// Like `check_account`, with the hash of the password.
    pub(crate) fn check_hash(&mut self, ctx: &mut Ctx, user: &str, mut good: impl FnMut(&[u8; 16]) -> bool) -> Result<Identity, u32> {
        let Some(p) = self.principal(&ctx.dev_name, user) else { return Err(NO_SUCH_USER) };
        let right = good(&p.nt);
        self.check_account(ctx, &p.name, |_| right).map_err(logon_error)
    }

    // --- names in the directory --------------------------------------------------------------------

    fn rpc_drs(&mut self, ctx: &mut Ctx, c: &mut Rpc, op: u16, r: &mut R) -> Answer {
        let mut w = W::default();
        if c.who.is_none() {
            return Err(DENIED);
        }
        if op == 0 {
            let site = self.guid("site");
            w.ptr(move |w| _ = w.u32(28).u32(28).u32(0x0400_0001).raw(&site).u32(1).u32(0)).end();
            put_handle(&mut w, c.open(Handle::Directory));
            w.u32(0);
            return Ok(w);
        }
        let (n, h) = c.handle(r)?;
        if h != Handle::Directory {
            return Err(DENIED);
        }
        match op {
            1 => {
                c.handles[n] = Handle::Closed;
                no_handle(&mut w);
                w.u32(0);
            }
            12 => {
                need(r.take(16))?;
                let (flags, offered, desired, n) = { let f = need(r.u32())?; (f, need(r.u32())?, need(r.u32())?, need(r.u32())?) };
                let _ = flags;
                let mut names = vec![];
                if need(r.u32())? != 0 {
                    need(r.u32())?;
                    let there: Vec<u32> = (0..n.min(1000)).map(|_| r.u32()).collect::<Option<_>>().ok_or(BAD_DATA)?;
                    for t in there {
                        names.push(if t == 0 { String::new() } else { need(r.str())? });
                    }
                }
                let list: Vec<(u32, String, String)> = names.iter().map(|n| self.crack(ctx, offered, desired, n)).collect();
                w.u32(1).u32(1).ptr(move |w| {
                    w.list(list, |w, (code, domain, name)| {
                        w.u32(*code);
                        text_ptr(w, domain);
                        text_ptr(w, name);
                    });
                });
                w.end().u32(0);
            }
            13 => {
                need(r.u32())?;
                need(r.u32())?;
                let (what, _, dn, n, list) = (need(r.u32())?, need(r.u32())?, need(r.u32())?, need(r.u32())?, need(r.u32())?);
                let dn = if dn != 0 { need(r.str())? } else { String::new() };
                let mut names = vec![];
                if list != 0 {
                    need(r.u32())?;
                    let there: Vec<u32> = (0..n.min(1000)).map(|_| r.u32()).collect::<Option<_>>().ok_or(BAD_DATA)?;
                    for _ in there.iter().filter(|t| **t != 0) {
                        names.push(need(r.str())?);
                    }
                }
                let pc = crate::desk::plain_name(&dn);
                let who = c.who.clone().unwrap_or_default();
                let allowed = self.may_change(&who.name, &format!("{pc}$"));
                let code = match self.office.computers.iter_mut().find(|c| c.name.eq_ignore_ascii_case(&pc)) {
                    Some(c) if allowed => {
                        let v = c.attributes.entry("servicePrincipalName".into()).or_default();
                        if what == 1 {
                            v.clear();
                        }
                        v.retain(|x| !names.iter().any(|n| n.eq_ignore_ascii_case(x)));
                        if what != 2 {
                            v.extend(names);
                        }
                        0
                    }
                    Some(_) => 5,
                    None => 8240, // no such object
                };
                w.u32(1).u32(1).u32(code).u32(0);
            }
            16 => {
                need(r.take(12))?;
                let level = need(r.u32())?;
                let (host, short) = (self.dc_name(ctx), Self::computer_name(&ctx.dev_name));
                let base = dc(&self.office.domain);
                let site = format!("CN={SITE},CN=Sites,CN=Configuration,{base}");
                let server = format!("CN={short},CN=Servers,{site}");
                let pc = format!("CN={short},OU=Domain Controllers,{base}");
                let guids = ["site", &short, &format!("server {short}"), &format!("ntds {short}")].map(|g| self.guid(g));
                if !matches!(level, 1 | 2) {
                    return Err(NO_SUCH_CALL);
                }
                w.u32(level).u32(level).list(vec![()], move |w, ()| {
                    w.str_ptr(&short).str_ptr(&host).str_ptr(SITE);
                    if level == 2 {
                        w.str_ptr(&site);
                    }
                    w.str_ptr(&pc).str_ptr(&server);
                    if level == 2 {
                        w.str_ptr(&format!("CN=NTDS Settings,{server}"));
                    }
                    w.u32(1).u32(1);
                    if level == 2 {
                        w.u32(1);
                        guids.iter().for_each(|g| _ = w.raw(g));
                    }
                });
                w.end().u32(0);
            }
            _ => return Err(NO_SUCH_CALL),
        }
        Ok(w)
    }

    /// The same thing under another name: (status, domain, name).
    fn crack(&self, ctx: &Ctx, offered: u32, desired: u32, name: &str) -> (u32, String, String) {
        let dns = self.office.domain.to_lowercase();
        let (base, net) = (dc(&dns), self.netbios());
        let lower = name.to_lowercase();
        let domain = [base.to_lowercase(), format!("{dns}/"), dns.clone(), format!("{}\\", net.to_lowercase())].contains(&lower);
        let dn = |p: &Principal| match p.kind {
            Kind::Computer if p.rid == 1000 => format!("CN={},OU=Domain Controllers,{base}", p.name.trim_end_matches('$')),
            Kind::Computer => self.computer_dn(p.name.trim_end_matches('$')),
            _ => format!("CN={},CN=Users,{base}", p.name),
        };
        let all = self.principals(&ctx.dev_name);
        let p = all.iter().find(|p| match offered {
            _ if domain => false,
            1 => dn(p).eq_ignore_ascii_case(name),
            6 => guid_parse(name) == Some(self.guid(&p.name)),
            11 | 0xffff_fff4 => crate::ad::sid_parse(name) == Some(self.rid_sid(p.rid)),
            7 | 9 => lower.replace('\n', "/").rsplit('/').next() == Some(&p.name.trim_end_matches('$').to_lowercase()),
            10 => lower.split(['/', '.']).nth(1).is_some_and(|h| p.name.eq_ignore_ascii_case(&format!("{h}$"))),
            _ => {
                let short = crate::desk::plain_name(name);
                let other = lower.split_once('\\').is_some_and(|d| d.0 != net.to_lowercase()) || lower.split_once('@').is_some_and(|d| d.1 != dns && d.1 != net.to_lowercase());
                !other && p.name.eq_ignore_ascii_case(&short) || lower.starts_with("cn=") && dn(p).eq_ignore_ascii_case(name)
            }
        });
        let path = |p: &Principal, sep: &str| format!("{dns}/{}{sep}{}", match p.kind { Kind::Computer if p.rid == 1000 => "Domain Controllers", Kind::Computer => "Computers", _ => "Users" }, p.name.trim_end_matches('$'));
        let out = match (desired, p) {
            (1, None) if domain => base.clone(),
            (1, Some(p)) => dn(p),
            (2, None) if domain => format!("{net}\\"),
            (2, Some(p)) => format!("{net}\\{}", p.name),
            (3, Some(p)) => p.full.clone(),
            (6, None) if domain => format!("{{{}}}", crate::ad::guid_text(&self.guid("domain"))),
            (6, Some(p)) => format!("{{{}}}", crate::ad::guid_text(&self.guid(&p.name))),
            (7 | 9, None) if domain => format!("{dns}/"),
            (7, Some(p)) => path(p, "/"),
            (9, Some(p)) => path(p, "\n"),
            (8, Some(p)) => format!("{}@{dns}", p.name),
            (11, Some(p)) => crate::ad::sid_text(&self.rid_sid(p.rid)),
            (12, _) if domain || p.is_some() => return (0, dns.clone(), dns),
            (_, None) => return (2, String::new(), String::new()),
            _ => return (4, dns, String::new()),
        };
        (0, dns, out)
    }

    // --- who is who ----------------------------------------------------------------------------------

    fn rpc_server(&mut self, ctx: &mut Ctx, op: u16, r: &mut R) -> Answer {
        let mut w = W::default();
        need(r.str_ptr())?;
        match op {
            15 | 36 => {
                let level = need(r.u32())?;
                if level > 2 {
                    w.u32(level).u32(level).null().u32(0).null().u32(124);
                    return Ok(w);
                }
                let list = self.share_list();
                let n = list.len() as u32;
                w.u32(level).u32(level).ptr(move |w| {
                    w.list(list, move |w, x| {
                        w.str_ptr(&x.name);
                        if level > 0 {
                            w.u32(x.kind).str_ptr(&x.comment);
                        }
                        if level == 2 {
                            w.u32(0).u32(u32::MAX).u32(0).str_ptr(&format!("C:\\{}", x.name)).null();
                        }
                    });
                });
                w.end().u32(n).null().u32(0);
            }
            16 => {
                let (name, level) = (need(r.str())?, need(r.u32())?);
                let share = self.share_list().into_iter().find(|s| s.name.eq_ignore_ascii_case(&name));
                w.u32(level);
                match (share, level) {
                    (Some(s), 0 | 1 | 2 | 1005) => {
                        w.ptr(move |w| {
                            if level == 1005 {
                                w.u32(0);
                                return;
                            }
                            w.str_ptr(&s.name);
                            if level > 0 {
                                w.u32(s.kind).str_ptr(&s.comment);
                            }
                            if level == 2 {
                                w.u32(0).u32(u32::MAX).u32(0).str_ptr(&format!("C:\\{}", s.name)).null();
                            }
                        });
                        w.end().u32(0);
                    }
                    (None, _) => _ = w.null().u32(2310),
                    _ => _ = w.null().u32(124),
                }
            }
            21 => {
                let level = need(r.u32())?;
                let (name, kind) = (Self::computer_name(&ctx.dev_name), if self.is_dc() { 0x0080_102b } else { 0x9003 });
                w.u32(level);
                if !matches!(level, 100 | 101) {
                    w.null().u32(124);
                    return Ok(w);
                }
                w.ptr(move |w| {
                    w.u32(500).str_ptr(&name);
                    if level == 101 {
                        w.u32(10).u32(0).u32(kind).str_ptr("yy-network");
                    }
                });
                w.end().u32(0);
            }
            28 => {
                let t = self.unix(ctx);
                let (y, m, d, h, min, s) = crate::manage::civil(t);
                w.ptr(move |w| {
                    let day = (t.div_euclid(86400) + 4).rem_euclid(7) as u32;
                    for v in [t as u32, 0, h as u32, min as u32, s as u32, 0, 0, 310, d as u32, m as u32, y as u32, day] {
                        w.u32(v);
                    }
                });
                w.end().u32(0);
            }
            _ => return Err(NO_SUCH_CALL),
        }
        Ok(w)
    }

    fn rpc_workstation(&mut self, ctx: &mut Ctx, op: u16, r: &mut R) -> Answer {
        let mut w = W::default();
        need(r.str_ptr())?;
        if op != 0 {
            return Err(NO_SUCH_CALL);
        }
        let level = need(r.u32())?;
        let (name, domain) = (Self::computer_name(&ctx.dev_name), self.netbios());
        w.u32(level);
        if !matches!(level, 100..=102) {
            w.null().u32(124);
            return Ok(w);
        }
        w.ptr(move |w| {
            w.u32(500).str_ptr(&name).str_ptr(&domain).u32(10).u32(0);
            if level > 100 {
                w.str_ptr("");
            }
            if level > 101 {
                w.u32(1);
            }
        });
        w.end().u32(0);
        Ok(w)
    }
}

/// The domains named in an answer, and which one belongs to what.
fn domain_list(found: &[Option<Found>]) -> (Vec<(String, Vec<u8>)>, Vec<u32>) {
    let mut list: Vec<(String, Vec<u8>)> = vec![];
    let index = found.iter().map(|f| {
        let Some(f) = f else { return u32::MAX };
        let i = list.iter().position(|d| d.0 == f.domain).unwrap_or_else(|| {
            list.push((f.domain.clone(), f.base.clone()));
            list.len() - 1
        });
        i as u32
    }).collect();
    (list, index)
}

fn put_domains(w: &mut W, list: Vec<(String, Vec<u8>)>) {
    w.ptr(move |w| {
        w.list(list, |w, (name, sid)| _ = w.string_large(name).sid_ptr(sid)).u32(32);
    });
    w.end();
}

/// samr_SamArray, its number of entries, and before it where to go on.
fn put_entries(w: &mut W, list: Vec<(u32, String)>) {
    let n = list.len() as u32;
    w.ptr(move |w| _ = w.list(list, |w, (id, name)| _ = w.u32(*id).string(name)));
    w.end().u32(n);
}

fn put_back(w: &mut W, back: Option<[u8; 8]>) {
    w.align(4).raw(&back.unwrap_or_default()).u32(0);
}

/// 512 bytes that end with the password, and its length, encrypted.
fn open_password(b: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    let mut b = b.to_vec();
    Rc4::new(key).apply(&mut b);
    let n = u32at(&b, 512) as usize;
    b.get(512usize.checked_sub(n)?..512).filter(|p| !p.is_empty() && p.len() % 2 == 0).map(<[u8]>::to_vec)
}

fn user_info(level: u16, p: &Principal, now: u64) -> Option<Vec<u8>> {
    let mut w = W::default();
    let never = i64::MAX as u64;
    let hours = |w: &mut W| {
        w.u16(168).align(4).ptr(|w| _ = w.u32(1260).u32(0).u32(21).raw(&[255; 21]));
    };
    w.u16(level).align(4);
    match level {
        1 => _ = w.string(&p.name).string(&p.full).u32(p.primary()).string("").string(""),
        2 => _ = w.string("").string("").u16(0).u16(0),
        3 | 5 => {
            w.string(&p.name).string(&p.full).u32(p.rid).u32(p.primary()).string("").string("").string("").string("");
            if level == 5 {
                w.string("");
            }
            w.string("").time(0).time(0);
            if level == 3 {
                w.time(now).time(now).time(never);
            }
            hours(&mut w);
            w.u16(0).u16(0);
            if level == 5 {
                w.time(now).time(never);
            }
            w.u32(p.flags());
        }
        4 => hours(&mut w),
        6 => _ = w.string(&p.name).string(&p.full),
        7 => _ = w.string(&p.name),
        8 => _ = w.string(&p.full),
        9 => _ = w.u32(p.primary()),
        10 => _ = w.string("").string(""),
        11..=14 | 20 => _ = w.string(""),
        16 => _ = w.u32(p.flags()),
        17 => _ = w.time(never),
        21 => {
            w.time(0).time(0).time(now).time(never).time(now).time(never).string(&p.name).string(&p.full);
            (0..11).for_each(|_| _ = w.string(""));
            w.u32(0).null().u32(p.rid).u32(p.primary()).u32(p.flags()).u32(0x00ff_ffff);
            hours(&mut w);
            (0..4).for_each(|_| _ = w.u16(0));
            w.raw(&[0; 4]);
        }
        _ => return None,
    }
    Some(std::mem::take(&mut w.end().b))
}
