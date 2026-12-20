//! DNSSEC (RFC 4033-4035) with Ed25519 (algorithm 15, RFC 8080).
//!
//! * Zone signing: one combined signing key (flags 257) per zone, derived
//!   deterministically from the zone name and an optional seed so that a
//!   parent zone can publish the matching DS record automatically. Every
//!   authoritative RRset gets an RRSIG, and an NSEC chain proves which names
//!   and types do not exist.
//! * Validation helpers: RRSIG verification over the canonical RRset, DS
//!   digests (SHA-256) and NSEC denial-of-existence checks.

use crate::dns::*;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;

pub const ALG_ED25519: u8 = 15;
pub const DIGEST_SHA256: u8 = 2;
/// Wall clock (Unix seconds) at simulation time 0, for signature validity.
pub const SIM_EPOCH: u32 = 1_700_000_000;
/// Signatures are valid for 30 days of simulated time.
pub const SIG_VALIDITY: u32 = 30 * 86400;

/// The zone's signing key.
pub fn zone_key(zone: &str, seed: &str) -> SigningKey {
    let mut h = Sha256::new();
    h.update(b"yy-network dnssec key\0");
    h.update(norm(zone).as_bytes());
    h.update(b"\0");
    h.update(seed.as_bytes());
    SigningKey::from_bytes(&h.finalize().into())
}

/// DNSKEY record data of a zone key (SEP flag set: it is both KSK and ZSK).
pub fn dnskey_rdata(zone: &str, seed: &str) -> RData {
    RData::Dnskey { flags: 257, alg: ALG_ED25519, key: zone_key(zone, seed).verifying_key().to_bytes().to_vec() }
}

/// Key tag (RFC 4034 appendix B).
pub fn key_tag(flags: u16, alg: u8, key: &[u8]) -> u16 {
    let mut rd = flags.to_be_bytes().to_vec();
    rd.push(3);
    rd.push(alg);
    rd.extend_from_slice(key);
    let mut ac: u32 = 0;
    for (i, b) in rd.iter().enumerate() {
        ac += if i & 1 == 1 { *b as u32 } else { (*b as u32) << 8 };
    }
    ac += (ac >> 16) & 0xffff;
    (ac & 0xffff) as u16
}

/// DS record data for a DNSKEY at `owner` (SHA-256 of owner | DNSKEY rdata).
pub fn ds_for(owner: &str, key: &RData) -> Option<RData> {
    let RData::Dnskey { flags, alg, key: k } = key else { return None };
    let mut h = Sha256::new();
    h.update(name_wire(owner));
    h.update(key.canonical());
    Some(RData::Ds { tag: key_tag(*flags, *alg, k), alg: *alg, dtype: DIGEST_SHA256, digest: h.finalize().to_vec() })
}

/// DS record data of the automatically derived key of `zone`.
pub fn auto_ds(zone: &str, seed: &str) -> RData {
    ds_for(zone, &dnskey_rdata(zone, seed)).unwrap()
}

/// The bytes an RRSIG signs: its own RDATA without the signature, then the
/// RRset in canonical form and order.
fn signed_data(sig: &Rrsig, owner: &str, rrset: &[&RData]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&sig.covered.to_be_bytes());
    b.push(sig.alg);
    b.push(sig.labels);
    for x in [sig.orig_ttl, sig.expire, sig.incept] {
        b.extend_from_slice(&x.to_be_bytes());
    }
    b.extend_from_slice(&sig.tag.to_be_bytes());
    b.extend_from_slice(&name_wire(&sig.signer));
    let mut rds: Vec<Vec<u8>> = rrset.iter().map(|d| d.canonical()).collect();
    rds.sort();
    rds.dedup();
    let owner = name_wire(owner);
    for rd in rds {
        b.extend_from_slice(&owner);
        b.extend_from_slice(&sig.covered.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
        b.extend_from_slice(&sig.orig_ttl.to_be_bytes());
        b.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        b.extend_from_slice(&rd);
    }
    b
}

/// Sign the RRset `rrs` (same owner and type) with the key of `zone`.
pub fn sign_rrset(zone: &str, seed: &str, rrs: &[&Rr]) -> Rr {
    let first = rrs[0];
    let key = zone_key(zone, seed);
    let RData::Dnskey { flags, alg, key: pk } = dnskey_rdata(zone, seed) else { unreachable!() };
    let mut sig = Rrsig {
        covered: first.rtype(),
        alg: ALG_ED25519,
        labels: label_count(&first.name),
        orig_ttl: first.ttl,
        expire: SIM_EPOCH + SIG_VALIDITY,
        incept: SIM_EPOCH,
        tag: key_tag(flags, alg, &pk),
        signer: norm(zone),
        sig: vec![],
    };
    let data: Vec<&RData> = rrs.iter().map(|r| &r.data).collect();
    sig.sig = key.sign(&signed_data(&sig, &first.name, &data)).to_bytes().to_vec();
    Rr::new(&first.name, first.ttl, RData::Rrsig(Box::new(sig)))
}

/// Check `sig` over `rrset` with one of `keys` (DNSKEY rdata). `now_wall`
/// is the current time in Unix seconds.
pub fn verify(sig: &Rrsig, owner: &str, rrset: &[&RData], keys: &[&RData], now_wall: u32) -> Result<u16, String> {
    if now_wall < sig.incept || now_wall > sig.expire {
        return Err("署名の有効期間外".into());
    }
    if sig.alg != ALG_ED25519 {
        return Err(format!("未対応のアルゴリズム {}", sig.alg));
    }
    let data = signed_data(sig, owner, rrset);
    let mut tried = false;
    for k in keys {
        let RData::Dnskey { flags, alg, key } = k else { continue };
        if *alg != sig.alg || key_tag(*flags, *alg, key) != sig.tag {
            continue;
        }
        tried = true;
        let Ok(bytes) = <[u8; 32]>::try_from(key.as_slice()) else { continue };
        let Ok(vk) = VerifyingKey::from_bytes(&bytes) else { continue };
        let Ok(s) = <[u8; 64]>::try_from(sig.sig.as_slice()) else { continue };
        if vk.verify(&data, &ed25519_dalek::Signature::from_bytes(&s)).is_ok() {
            return Ok(sig.tag);
        }
    }
    Err(if tried { "署名が一致しない (データが改ざんされたか鍵が違う)".into() } else { format!("鍵タグ {} のDNSKEYがない", sig.tag) })
}

/// `name` lies strictly between `owner` and `next` in canonical order
/// (the NSEC record proves that it does not exist).
pub fn nsec_covers(owner: &str, next: &str, name: &str) -> bool {
    let after_owner = canonical_cmp(owner, name) == Ordering::Less;
    let before_next = canonical_cmp(name, next) == Ordering::Less;
    if canonical_cmp(owner, next) == Ordering::Less {
        after_owner && before_next
    } else {
        // last NSEC of the zone: wraps around to the apex
        after_owner || before_next
    }
}

/// A primary zone signed for serving: the records plus DNSKEY, RRSIG and
/// NSEC. `rrs` are the zone's own records (apex SOA included); names below
/// a delegation point (`cuts`) are glue and stay unsigned.
pub fn sign_zone(zone: &str, seed: &str, rrs: &[Rr]) -> Vec<Rr> {
    let zone = norm(zone);
    let ttl = rrs.iter().find(|r| r.rtype() == TYPE_SOA).map(|r| r.ttl).unwrap_or(300);
    let mut out: Vec<Rr> = rrs.to_vec();
    out.push(Rr::new(&zone, ttl, dnskey_rdata(&zone, seed)));
    let cuts: Vec<String> =
        out.iter().filter(|r| r.rtype() == TYPE_NS && r.name != zone).map(|r| r.name.clone()).collect();
    let below_cut = |n: &str| cuts.iter().any(|c| n != c && in_zone(n, c));
    // NSEC chain over the authoritative names
    let mut names: Vec<String> = out.iter().map(|r| r.name.clone()).filter(|n| in_zone(n, &zone) && !below_cut(n)).collect();
    let ancestors: Vec<_> = names.iter().flat_map(|name| {
        name.match_indices('.').map(|(i, _)| &name[i + 1..])
    }).filter(|name| in_zone(name, &zone) && !below_cut(name)).map(str::to_string).collect();
    names.extend(ancestors);
    names.sort_by(|a, b| canonical_cmp(a, b));
    names.dedup();
    let mut nsecs = Vec::new();
    for (i, n) in names.iter().enumerate() {
        let next = names[(i + 1) % names.len()].clone();
        let is_cut = cuts.contains(n);
        let mut types: Vec<u16> = out
            .iter()
            .filter(|r| &r.name == n && (!is_cut || matches!(r.rtype(), TYPE_NS | TYPE_DS)))
            .map(|r| r.rtype())
            .collect();
        types.extend([TYPE_RRSIG, TYPE_NSEC]);
        types.sort();
        types.dedup();
        nsecs.push(Rr::new(n, ttl, RData::Nsec { next, types }));
    }
    out.extend(nsecs);
    // one RRSIG per authoritative RRset
    let mut sets: Vec<(String, u16)> = Vec::new();
    for r in &out {
        let k = (r.name.clone(), r.rtype());
        let at_cut = cuts.contains(&r.name) && r.rtype() == TYPE_NS;
        if !in_zone(&r.name, &zone) || below_cut(&r.name) || at_cut || sets.contains(&k) {
            continue;
        }
        sets.push(k);
    }
    let mut sigs = Vec::new();
    for (n, t) in sets {
        let set: Vec<&Rr> = out.iter().filter(|r| r.name == n && r.rtype() == t).collect();
        sigs.push(sign_rrset(&zone, seed, &set));
    }
    out.extend(sigs);
    out
}

/// RRSIGs in `rrs` covering (`name`, `rtype`).
pub fn sigs_for<'a>(rrs: &'a [Rr], name: &str, rtype: u16) -> Vec<&'a Rr> {
    rrs.iter()
        .filter(|r| r.name == name && matches!(&r.data, RData::Rrsig(s) if s.covered == rtype))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn sign_and_verify_zone() {
        let rrs = vec![
            Rr::new("example.test", 300, RData::Soa { mname: "ns1.example.test".into(), rname: "h.example.test".into(), serial: 1, refresh: 60, minimum: 60 }),
            Rr::new("example.test", 300, RData::Ns("ns1.example.test".into())),
            Rr::new("ns1.example.test", 300, RData::A(Ipv4Addr::new(10, 0, 0, 53))),
            Rr::new("www.example.test", 300, RData::A(Ipv4Addr::new(10, 0, 0, 80))),
            Rr::new("sub.example.test", 300, RData::Ns("ns.sub.example.test".into())),
            Rr::new("ns.sub.example.test", 300, RData::A(Ipv4Addr::new(10, 0, 1, 53))),
        ];
        let z = sign_zone("example.test", "", &rrs);
        let key = dnskey_rdata("example.test", "");
        let now = SIM_EPOCH + 10;
        let www: Vec<&RData> = z.iter().filter(|r| r.name == "www.example.test" && r.rtype() == TYPE_A).map(|r| &r.data).collect();
        let sig = sigs_for(&z, "www.example.test", TYPE_A);
        assert_eq!(sig.len(), 1);
        let RData::Rrsig(s) = &sig[0].data else { panic!() };
        assert!(verify(s, "www.example.test", &www, &[&key], now).is_ok());
        // tampered data fails
        let bad = RData::A(Ipv4Addr::new(6, 6, 6, 6));
        assert!(verify(s, "www.example.test", &[&bad], &[&key], now).is_err());
        // glue and the delegation NS are not signed, the NSEC at the cut is
        assert!(sigs_for(&z, "ns.sub.example.test", TYPE_A).is_empty());
        assert!(sigs_for(&z, "sub.example.test", TYPE_NS).is_empty());
        assert_eq!(sigs_for(&z, "sub.example.test", TYPE_NSEC).len(), 1);
        // NSEC chain proves "nope.example.test" does not exist
        assert!(z.iter().any(|r| matches!(&r.data, RData::Nsec { next, .. } if nsec_covers(&r.name, next, "nope.example.test"))));
        // DS matches the key
        let RData::Ds { tag, .. } = auto_ds("example.test", "") else { panic!() };
        let RData::Dnskey { flags, alg, key: k } = &key else { panic!() };
        assert_eq!(tag, key_tag(*flags, *alg, k));
    }
}
