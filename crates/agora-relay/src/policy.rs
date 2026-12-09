//! Event admission policy. Runs on a blocking thread (signature checks, SQLite).
use crate::config::Config;
use crate::db::{Db, Insert};
use crate::ratelimit::{Bucket, Keyed};
use agora_proto::kinds::*;
use agora_proto::{model, pow, Event, PubKey};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

pub struct Policy {
    pub cfg: Config,
    pub db: Arc<Db>,
    pk_limiter: Keyed<PubKey>,
    new_pk_limiter: Keyed<PubKey>,
    global: Mutex<Bucket>,
    /// (checked at, db bytes): the database size, refreshed at most every 5 s.
    db_size: Mutex<(u64, u64)>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Outcome { pub accepted: bool, pub message: String, pub stored: bool }

fn reject(prefix: &str, msg: impl std::fmt::Display) -> Outcome { Outcome { accepted: false, message: format!("{prefix}: {msg}"), stored: false } }

/// Normalized text fingerprint for duplicate-flood detection (posts/comments).
fn content_fingerprint(ev: &Event) -> Option<[u8; 32]> {
    if ev.kind != POST && ev.kind != COMMENT { return None; }
    let norm: String = ev.tag("title").unwrap_or("").chars().chain(ev.content.chars())
        .filter(|c| c.is_alphanumeric()).flat_map(|c| c.to_lowercase()).collect();
    if norm.chars().count() < 24 { return None; } // short replies ("agreed") are never throttled
    Some(Sha256::digest(norm.as_bytes()).into())
}

impl Policy {
    pub fn new(cfg: Config, db: Arc<Db>) -> Self {
        let l = &cfg.limits;
        Self {
            pk_limiter: Keyed::per_minute(l.pubkey_events_per_min),
            new_pk_limiter: Keyed::per_hour(l.new_pubkey_events_per_hour),
            global: Mutex::new(Bucket::full(l.global_events_per_sec as f64)),
            db_size: Mutex::new((0, 0)),
            db, cfg,
        }
    }

    pub fn required_pow(&self, kind: u32, new_key: bool) -> u32 {
        let p = &self.cfg.pow;
        let base = match kind { REPORT => p.report_bits, APPEAL => p.appeal_bits, COMMUNITY_GENESIS => p.genesis_bits, _ => p.base_bits };
        if new_key { base.max(p.new_key_bits) } else { base }
    }

    /// True when the event database has reached its configured cap.
    pub fn storage_full(&self, now: u64) -> bool {
        let cap = self.cfg.storage.max_db_mb.saturating_mul(1 << 20);
        if cap == 0 { return false; }
        let mut g = self.db_size.lock().unwrap_or_else(|p| p.into_inner());
        if now.saturating_sub(g.0) >= 5 || g.0 == 0 { if let Ok(b) = self.db.db_bytes() { *g = (now, b); } }
        g.1 >= cap
    }

    pub fn ingest(&self, ev: &Event, now: u64) -> Outcome {
        if !STORED.contains(&ev.kind) { return reject("blocked", "kind not accepted here"); }
        if let Err(e) = ev.verify() { return reject("invalid", e); }
        if model::parse_item(ev).is_err() { return reject("invalid", "malformed agora event"); }
        match self.db.is_banned(&ev.pubkey) { Ok(true) => return reject("blocked", "key banned by operator"), Err(e) => return reject("error", e), _ => {} }
        match self.db.is_blocked_event(&ev.id) { Ok(true) => return reject("blocked", "event blocked by operator"), Err(e) => return reject("error", e), _ => {} }
        if let Some(c) = ev.tag("h").and_then(agora_proto::EventId::from_hex) {
            if self.db.is_denied_community(&c).unwrap_or(false) { return reject("blocked", "community not carried by this relay"); }
        }
        // Timestamps: no future dating; no backdating before (first time we saw the key) - window.
        let t = &self.cfg.time;
        if ev.created_at > now + t.max_future_secs { return reject("invalid", "created_at too far in the future"); }
        let first = match self.db.first_received(&ev.pubkey) { Ok(f) => f, Err(e) => return reject("error", e) };
        let anchor = first.unwrap_or(now).min(now);
        if ev.created_at + t.max_backdate_secs < anchor { return reject("invalid", "created_at too old for this key"); }
        let is_new = first.is_none_or(|f| now.saturating_sub(f) < self.cfg.pow.new_key_secs);
        let need = self.required_pow(ev.kind, is_new);
        let have = pow::difficulty(&ev.id, &ev.tags);
        if have < need { return reject("pow", format!("difficulty {have} < {need}")); }
        // Rate limits (global, per key, stricter for new keys).
        if !self.global.lock().unwrap_or_else(|p| p.into_inner()).take(self.cfg.limits.global_events_per_sec as f64, self.cfg.limits.global_events_per_sec as f64) {
            return reject("rate-limited", "relay busy");
        }
        if !self.pk_limiter.take(&ev.pubkey) { return reject("rate-limited", "slow down"); }
        if is_new && !self.new_pk_limiter.take(&ev.pubkey) { return reject("rate-limited", "new keys are limited; try later"); }
        if self.storage_full(now) && !matches!(ev.kind, COMMUNITY_GENESIS | CHARTER_REVISION | CHARTER_ENDORSE | MOD_ACTION | APPEAL | DELETION) {
            return reject("blocked", "relay storage is full; try the community's other relays");
        }
        if let Some(fp) = content_fingerprint(ev) {
            match self.db.note_content(&fp, &ev.pubkey, now) {
                Ok(copies) if copies >= self.cfg.limits.max_duplicate_copies => return reject("blocked", "duplicate content flood"),
                Err(e) => return reject("error", e),
                _ => {}
            }
        }
        match self.db.insert(ev, now) {
            Ok(Insert::Stored) => Outcome { accepted: true, message: String::new(), stored: true },
            Ok(Insert::Duplicate) => Outcome { accepted: true, message: "duplicate: already have this event".into(), stored: false },
            Err(e) => reject("error", e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agora_proto::model::*;
    use agora_proto::{Keys, UnsignedEvent};

    fn policy(dir: &std::path::Path) -> Policy {
        let mut cfg = Config::default();
        cfg.pow.base_bits = 0; cfg.pow.new_key_bits = 4; cfg.pow.report_bits = 6;
        Policy::new(cfg, Db::open(dir).unwrap())
    }
    fn mk(k: &Keys, ts: u64, title: &str, bits: u32) -> Event {
        let u = post(k.public(), ts, agora_proto::EventId([1; 32]), title, "body text that is long enough to fingerprint", None, &[]);
        pow::mine(u, bits, None).unwrap().sign(k).unwrap()
    }

    #[test]
    fn pow_backdating_future_and_duplicates() {
        let d = std::env::temp_dir().join(format!("agora-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = policy(&d);
        let now = 2_000_000_000;
        let k = Keys::generate();
        assert!(p.ingest(&mk(&k, now, "a", 0), now).message.starts_with("pow:"), "new key needs pow");
        assert!(p.ingest(&mk(&k, now, "a", 4), now).accepted);
        assert!(p.ingest(&mk(&k, now + 10_000, "b", 4), now).message.contains("future"));
        let k2 = Keys::generate();
        assert!(p.ingest(&mk(&k2, now - 100 * 86_400, "old", 4), now).message.contains("too old"), "backdating a fresh key");
        // duplicate content: original + 2 copies OK from other keys, then refused; original author unaffected
        let mut ok = 0;
        for _ in 0..5 { let kk = Keys::generate(); if p.ingest(&mk(&kk, now, "a", 4), now).accepted { ok += 1; } }
        assert_eq!(ok, 2);
        assert!(p.ingest(&mk(&k, now + 1, "a", 4), now).accepted, "original author may repost own text");
        // banned key
        p.db.ban_pubkey(&k.public(), "x", now).unwrap();
        assert!(p.ingest(&mk(&k, now, "zz", 4), now).message.starts_with("blocked"));
        // reports need more pow
        let k3 = Keys::generate();
        let r = report(k3.public(), now, agora_proto::EventId([1; 32]), agora_proto::EventId([2; 32]), k.public(), ReportReason::Spam, "");
        let ev = pow::mine(r.clone(), 4, None).unwrap().sign(&k3).unwrap();
        assert!(p.ingest(&ev, now).message.starts_with("pow:"));
        let ev = pow::mine(r, 6, None).unwrap().sign(&k3).unwrap();
        assert!(p.ingest(&ev, now).accepted);
        let _ = UnsignedEvent::new(k.public(), 0, 0, vec![], "");
        let _ = std::fs::remove_dir_all(&d);
    }
}
