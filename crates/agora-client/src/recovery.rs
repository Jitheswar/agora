//! Zero-PII identity recovery.
//!
//! Two independent mechanisms, both offline and both free of email, phone,
//! accounts or servers:
//!
//! * **Recovery kit.** The seed, the (non-burner) persona list and the user's
//!   communities and subscriptions, encrypted with XChaCha20-Poly1305 under a
//!   key derived (Argon2id) from a random 128-bit *recovery code*. The kit is
//!   ciphertext, so it can be printed, kept as a QR code, or stored anywhere;
//!   the code is written down separately. A generated code (not a user
//!   passphrase) means an attacker who finds the kit can't guess the code.
//! * **Shamir shards.** The seed and the highest persona index are split
//!   M-of-N over GF(256). Any M shards rebuild them; fewer reveal nothing
//!   (information-theoretically). Shards go to the user's other devices or to
//!   people they trust. A 4-byte integrity tag detects wrong or mixed shards.
//!
//! **Burner personas** have independent random keys that are *never* derived
//! from the seed, so neither a kit nor shards can ever reveal or restore them.
//! That is deliberate: a compromised backup cannot link a burner to the user.
use crate::store::Secret;
use agora_core::labels::Subscription;
use agora_proto::social::ObjRef;
use agora_proto::EventId;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RecoveryError {
    #[error("this doesn't look like an Agora recovery kit")]
    NotAKit,
    #[error("the recovery code has a typo (checksum mismatch)")]
    CodeTypo,
    #[error("wrong recovery code, or the kit is damaged")]
    Decrypt,
    #[error("shard: {0}")]
    Shard(&'static str),
    #[error("not enough matching shards: need {need}, have {have}")]
    NotEnough { need: usize, have: usize },
    #[error("the shards don't belong together or one is damaged")]
    Mismatch,
}

const KIT_PREFIX: &str = "AGORA-KIT1.";
const SHARD_PREFIX: &str = "AGORA-SHARD1.";
const MAX_KIT: usize = 64 * 1024;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KitCommunity { pub id: EventId, pub relays: Vec<String>, #[serde(default)] pub media: Vec<String>, #[serde(default)] pub persona: Option<u32> }

/// What a kit restores. Burner personas are never included.
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct KitPayload {
    pub v: u32,
    pub seed: Secret,
    /// (index, private label) of seed-derived personas.
    pub personas: Vec<(u32, String)>,
    #[serde(default)]
    pub communities: Vec<KitCommunity>,
    #[serde(default)]
    pub lists: Vec<Subscription>,
    #[serde(default)]
    pub directories: Vec<ObjRef>,
    #[serde(default)]
    pub discovery_relays: Vec<String>,
}

// ------------------------------------------------------------------ codes

fn b32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | *b as u32;
        bits += 8;
        while bits >= 5 { bits -= 5; out.push(CROCKFORD[((acc >> bits) & 31) as usize] as char); }
    }
    if bits > 0 { out.push(CROCKFORD[((acc << (5 - bits)) & 31) as usize] as char); }
    out
}

fn b32_val(c: char) -> Option<u32> {
    let c = match c.to_ascii_uppercase() { 'O' => '0', 'I' | 'L' => '1', x => x };
    CROCKFORD.iter().position(|x| *x as char == c).map(|p| p as u32)
}

/// A fresh recovery code: 128 random bits + 10-bit checksum, as 28 Crockford
/// base32 characters in groups of four ("7Q2K-...").
pub fn new_code() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 16]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, raw.as_mut());
    code_from_bytes(&raw)
}

fn code_from_bytes(raw: &[u8; 16]) -> Zeroizing<String> {
    let mut s = Zeroizing::new(b32(raw)); // 26 chars
    let h = Sha256::digest([b"agora-code".as_slice(), raw].concat());
    s.push(CROCKFORD[(h[0] & 31) as usize] as char);
    s.push(CROCKFORD[(h[1] & 31) as usize] as char);
    let grouped: String = s.chars().collect::<Vec<_>>().chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-");
    Zeroizing::new(grouped)
}

/// Parse a typed code (case-insensitive, any separators, O/0 and I/L/1 confusions tolerated).
pub fn parse_code(s: &str) -> Result<Zeroizing<[u8; 16]>, RecoveryError> {
    let vals: Vec<u32> = s.chars().filter(|c| c.is_ascii_alphanumeric()).map(b32_val).collect::<Option<_>>().ok_or(RecoveryError::CodeTypo)?;
    if vals.len() != 28 { return Err(RecoveryError::CodeTypo); }
    let mut raw = Zeroizing::new([0u8; 16]);
    let (mut acc, mut bits, mut i) = (0u64, 0u32, 0usize);
    for v in &vals[..26] {
        acc = (acc << 5) | *v as u64;
        bits += 5;
        if bits >= 8 { bits -= 8; if i < 16 { raw[i] = (acc >> bits) as u8; i += 1; } }
    }
    let h = Sha256::digest([b"agora-code".as_slice(), raw.as_slice()].concat());
    if vals[26] != (h[0] & 31) as u32 || vals[27] != (h[1] & 31) as u32 { return Err(RecoveryError::CodeTypo); }
    Ok(raw)
}

fn kit_key(code: &[u8; 16], salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, RecoveryError> {
    let params = argon2::Params::new(19 * 1024, 2, 1, Some(32)).map_err(|_| RecoveryError::Decrypt)?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut k = Zeroizing::new([0u8; 32]);
    a.hash_password_into(code, salt, k.as_mut()).map_err(|_| RecoveryError::Decrypt)?;
    Ok(k)
}

fn b64() -> base64::engine::GeneralPurpose { base64::engine::general_purpose::URL_SAFE_NO_PAD }

/// Encrypt a payload. Returns (kit text, recovery code).
pub fn seal_kit(p: &KitPayload) -> (String, Zeroizing<String>) {
    let code = new_code();
    let raw = parse_code(&code).expect("fresh code parses");
    let kit = seal_kit_with(p, &raw);
    (kit, code)
}

fn seal_kit_with(p: &KitPayload, raw: &[u8; 16]) -> String {
    use base64::Engine as _;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    let key = kit_key(raw, &salt).expect("argon2 params are valid");
    let pt = Zeroizing::new(serde_json::to_vec(p).expect("payload serializes"));
    let ct = XChaCha20Poly1305::new(key.as_ref().into()).encrypt(&XNonce::from(nonce), Payload { msg: &pt, aad: KIT_PREFIX.as_bytes() }).expect("encrypt");
    format!("{KIT_PREFIX}{}", b64().encode([&salt[..], &nonce[..], &ct[..]].concat()))
}

/// Decrypt a kit with the code the user typed.
pub fn open_kit(kit: &str, code: &str) -> Result<KitPayload, RecoveryError> {
    use base64::Engine as _;
    let kit: String = kit.chars().filter(|c| !c.is_whitespace()).collect();
    if kit.len() > MAX_KIT { return Err(RecoveryError::NotAKit); }
    let body = kit.strip_prefix(KIT_PREFIX).ok_or(RecoveryError::NotAKit)?;
    let raw = b64().decode(body).map_err(|_| RecoveryError::NotAKit)?;
    if raw.len() < 16 + 24 + 16 { return Err(RecoveryError::NotAKit); }
    let code = parse_code(code)?;
    let salt: [u8; 16] = raw[..16].try_into().expect("16");
    let nonce: [u8; 24] = raw[16..40].try_into().expect("24");
    let key = kit_key(&code, &salt)?;
    let pt = Zeroizing::new(XChaCha20Poly1305::new(key.as_ref().into()).decrypt(&XNonce::from(nonce), Payload { msg: &raw[40..], aad: KIT_PREFIX.as_bytes() }).map_err(|_| RecoveryError::Decrypt)?);
    let p: KitPayload = serde_json::from_slice(&pt).map_err(|_| RecoveryError::Decrypt)?;
    if p.seed.0.len() != 64 || hex::decode(&p.seed.0).is_err() { return Err(RecoveryError::Decrypt); }
    Ok(p)
}

// ------------------------------------------------------------------ Shamir over GF(256)

/// Constant-time multiplication in GF(2^8) with the AES polynomial x^8+x^4+x^3+x+1.
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= (b & 1).wrapping_neg() & a;
        let hi = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1b & hi);
        b >>= 1;
    }
    p
}

/// Inverse via a^254 (constant time; inv(0) = 0, never used for x != 0).
fn ginv(a: u8) -> u8 {
    let mut r = 1u8;
    let mut base = a;
    let mut e = 254u8;
    for _ in 0..8 {
        let m = (e & 1).wrapping_neg();
        r = (gmul(r, base) & m) | (r & !m);
        base = gmul(base, base);
        e >>= 1;
    }
    r
}

/// Split secret into n shares with threshold k (1 <= k <= n <= 255). Share i has x = i + 1.
pub fn split(secret: &[u8], k: u8, n: u8) -> Result<Vec<Zeroizing<Vec<u8>>>, RecoveryError> {
    if k == 0 || n == 0 || k > n { return Err(RecoveryError::Shard("need 1 <= threshold <= shards")); }
    let mut out: Vec<Zeroizing<Vec<u8>>> = (0..n).map(|_| Zeroizing::new(Vec::with_capacity(secret.len()))).collect();
    let mut coef = Zeroizing::new(vec![0u8; k as usize]);
    for &s in secret {
        coef[0] = s;
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut coef[1..]);
        for (i, sh) in out.iter_mut().enumerate() {
            let x = (i + 1) as u8;
            // Horner: c0 + x(c1 + x(c2 + ...))
            let mut y = 0u8;
            for c in coef.iter().rev() { y = gmul(y, x) ^ c; }
            sh.push(y);
        }
    }
    Ok(out)
}

/// Lagrange interpolation at x = 0 from (x, y-bytes) points with distinct non-zero x.
pub fn combine(points: &[(u8, &[u8])]) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
    let len = points.first().map(|p| p.1.len()).ok_or(RecoveryError::NotEnough { need: 1, have: 0 })?;
    if points.iter().any(|p| p.1.len() != len || p.0 == 0) { return Err(RecoveryError::Mismatch); }
    for (i, a) in points.iter().enumerate() { if points[..i].iter().any(|b| b.0 == a.0) { return Err(RecoveryError::Mismatch); } }
    let mut out = Zeroizing::new(vec![0u8; len]);
    for (i, (xi, yi)) in points.iter().enumerate() {
        // basis_i(0) = prod_{j != i} x_j / (x_j - x_i); subtraction is XOR in GF(2^8)
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, (xj, _)) in points.iter().enumerate() {
            if i == j { continue; }
            num = gmul(num, *xj);
            den = gmul(den, xj ^ xi);
        }
        let l = gmul(num, ginv(den));
        for (o, y) in out.iter_mut().zip(yi.iter()) { *o ^= gmul(*y, l); }
    }
    Ok(out)
}

/// Seed (32) || max persona index (4, BE) || tag (4).
const SHARD_SECRET: usize = 40;

fn shard_tag(seed: &[u8], max_index: u32) -> [u8; 4] {
    let h = Sha256::digest([b"agora-shard-tag".as_slice(), seed, &max_index.to_be_bytes()].concat());
    [h[0], h[1], h[2], h[3]]
}

fn shard_check(body: &str) -> String { hex::encode(&Sha256::digest(body.as_bytes())[..2]) }

/// Split the identity seed into n shards, any k of which restore it.
pub fn make_shards(seed: &[u8; 32], max_index: u32, k: u8, n: u8) -> Result<Vec<Zeroizing<String>>, RecoveryError> {
    use base64::Engine as _;
    if k < 2 { return Err(RecoveryError::Shard("threshold must be at least 2 (one shard alone would be a full backup)")); }
    let mut secret = Zeroizing::new(Vec::with_capacity(SHARD_SECRET));
    secret.extend_from_slice(seed);
    secret.extend_from_slice(&max_index.to_be_bytes());
    secret.extend_from_slice(&shard_tag(seed, max_index));
    let mut set = [0u8; 4];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut set);
    let shares = split(&secret, k, n)?;
    Ok(shares.iter().enumerate().map(|(i, y)| {
        let body = format!("{SHARD_PREFIX}{k}.{}.{}.{}", i + 1, hex::encode(set), b64().encode(y.as_slice()));
        let c = shard_check(&body);
        Zeroizing::new(format!("{body}.{c}"))
    }).collect())
}

#[derive(Debug)]
pub struct ParsedShard { pub k: u8, pub x: u8, pub set: [u8; 4], pub y: Zeroizing<Vec<u8>> }

/// Parse one shard string (untrusted input). Detects typos via its checksum.
pub fn parse_shard(s: &str) -> Result<ParsedShard, RecoveryError> {
    use base64::Engine as _;
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if s.len() > 512 { return Err(RecoveryError::Shard("too long")); }
    let rest = s.strip_prefix(SHARD_PREFIX).ok_or(RecoveryError::Shard("not an Agora shard"))?;
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.len() != 5 { return Err(RecoveryError::Shard("malformed")); }
    let body_len = s.len() - parts[4].len() - 1;
    if shard_check(&s[..body_len]) != parts[4] { return Err(RecoveryError::Shard("typo (checksum mismatch)")); }
    let k: u8 = parts[0].parse().map_err(|_| RecoveryError::Shard("bad threshold"))?;
    let x: u8 = parts[1].parse().map_err(|_| RecoveryError::Shard("bad index"))?;
    if k < 2 || x == 0 { return Err(RecoveryError::Shard("bad threshold or index")); }
    let mut set = [0u8; 4];
    hex::decode_to_slice(parts[2], &mut set).map_err(|_| RecoveryError::Shard("bad set id"))?;
    let y = Zeroizing::new(b64().decode(parts[3]).map_err(|_| RecoveryError::Shard("bad data"))?);
    if y.len() != SHARD_SECRET { return Err(RecoveryError::Shard("bad data length")); }
    Ok(ParsedShard { k, x, set, y })
}

/// Rebuild (seed, max persona index) from shards. Extra or duplicate shards are fine.
pub fn restore_shards(shards: &[&str]) -> Result<(Zeroizing<[u8; 32]>, u32), RecoveryError> {
    let parsed: Vec<ParsedShard> = shards.iter().map(|s| parse_shard(s)).collect::<Result<_, _>>()?;
    let first = parsed.first().ok_or(RecoveryError::NotEnough { need: 2, have: 0 })?;
    let (k, set) = (first.k, first.set);
    if parsed.iter().any(|p| p.k != k || p.set != set) { return Err(RecoveryError::Mismatch); }
    let mut pts: Vec<(u8, &[u8])> = Vec::new();
    for p in &parsed { if !pts.iter().any(|q| q.0 == p.x) { pts.push((p.x, p.y.as_slice())); } }
    if pts.len() < k as usize { return Err(RecoveryError::NotEnough { need: k as usize, have: pts.len() }); }
    let secret = combine(&pts[..k as usize])?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&secret[..32]);
    let max_index = u32::from_be_bytes(secret[32..36].try_into().expect("4"));
    if secret[36..40] != shard_tag(&seed[..], max_index) { return Err(RecoveryError::Mismatch); }
    Ok((seed, max_index))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_math() {
        for a in 1..=255u8 { assert_eq!(gmul(a, ginv(a)), 1, "inverse of {a}"); }
        assert_eq!(gmul(0x57, 0x83), 0xc1, "FIPS-197 example");
    }

    #[test]
    fn every_k_subset_restores_and_fewer_do_not() {
        let seed = [42u8; 32];
        let shards = make_shards(&seed, 3, 3, 5).unwrap();
        let s: Vec<&str> = shards.iter().map(|x| x.as_str()).collect();
        for a in 0..5 { for b in a + 1..5 { for c in b + 1..5 {
            let (got, max) = restore_shards(&[s[a], s[b], s[c]]).unwrap();
            assert_eq!(*got, seed);
            assert_eq!(max, 3);
        } } }
        assert_eq!(restore_shards(&[s[0], s[1]]).unwrap_err(), RecoveryError::NotEnough { need: 3, have: 2 });
        assert_eq!(restore_shards(&[s[0], s[0], s[1]]).unwrap_err(), RecoveryError::NotEnough { need: 3, have: 2 }, "duplicates don't count");
        // shards from another split don't mix
        let other = make_shards(&seed, 3, 3, 5).unwrap();
        assert_eq!(restore_shards(&[s[0], s[1], other[2].as_str()]).unwrap_err(), RecoveryError::Mismatch);
        // a typo is caught by the checksum
        let mut typo = s[0].to_string();
        let i = typo.len() - 8;
        typo.replace_range(i..i + 1, if &typo[i..i + 1] == "A" { "B" } else { "A" });
        assert!(matches!(parse_shard(&typo), Err(RecoveryError::Shard(_))));
        assert!(make_shards(&seed, 0, 1, 3).is_err(), "1-of-n would be a plain backup");
    }

    #[test]
    fn k_minus_one_shards_are_consistent_with_any_secret() {
        // Information-theoretic hiding: for 2-of-n, one share y1 = s + a*x is
        // consistent with every s (there is exactly one a per s).
        let shares = split(&[7u8], 2, 3).unwrap();
        let (x, y) = (1u8, shares[0][0]);
        for s in 0..=255u8 { let a = gmul(y ^ s, ginv(x)); assert_eq!(gmul(a, x) ^ s, y); }
    }

    #[test]
    fn kit_roundtrip_typos_and_wrong_code() {
        let p = KitPayload { v: 1, seed: Secret("ab".repeat(32)), personas: vec![(0, "main".into())], ..Default::default() };
        let (kit, code) = seal_kit(&p);
        assert!(kit.starts_with(KIT_PREFIX));
        assert!(!kit.contains("abab"), "kit is ciphertext");
        let back = open_kit(&kit, &code).unwrap();
        assert_eq!(back.seed.0, p.seed.0);
        assert_eq!(back.personas, p.personas);
        // case/separator/OIL-tolerant
        let sloppy = code.to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l");
        assert!(open_kit(&kit, &sloppy).is_ok());
        let mut typo: Vec<char> = code.chars().collect();
        typo[0] = if typo[0] == 'A' { 'B' } else { 'A' };
        assert_eq!(open_kit(&kit, &typo.iter().collect::<String>()).unwrap_err(), RecoveryError::CodeTypo);
        let (_, other) = seal_kit(&p);
        assert_eq!(open_kit(&kit, &other).unwrap_err(), RecoveryError::Decrypt);
        assert_eq!(open_kit("hello", &code).unwrap_err(), RecoveryError::NotAKit);
        let mut bad = kit.clone();
        bad.push('A');
        assert!(open_kit(&bad, &code).is_err());
    }
}
