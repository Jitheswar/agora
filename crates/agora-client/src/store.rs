//! Encrypted, size-bounded local store.
//!
//! The whole store is one file: "AGORA-STORE-1" || salt(16) || nonce(24) ||
//! XChaCha20-Poly1305(key, plaintext JSON, aad = magic||salt), with the key
//! derived from the user's passphrase by Argon2id. Nothing touches disk in
//! plaintext (no SQLite journals, no thumbnails, no temp files); writes are
//! atomic (tmp + fsync + rename). wipe() overwrites the file before unlinking.
//!
//! Size is bounded by a byte budget: unpinned cached events are evicted oldest
//! first. Pinned: own events, saved posts, governance/moderation events.
use agora_proto::{kinds, Event, EventId, PubKey};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"AGORA-STORE-1";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("wrong passphrase or corrupted store")]
    Decrypt,
    #[error("format: {0}")]
    Format(String),
    #[error("store already exists")]
    Exists,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersonaRec { pub index: u32, pub label: String, pub iso: String, pub created: u64 }

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Joined {
    pub relays: Vec<String>,
    pub media: Vec<String>,
    pub last_sync: u64,
    /// Local "fork view": replace the community's moderator set with these keys.
    pub mod_override: Option<Vec<PubKey>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboxItem { pub event: Event, pub pending: Vec<String>, pub iso: String, pub attempts: u32 }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cached { pub ev: Event, pub first_seen: u64, pub relays: BTreeSet<String>, pub pinned: bool }

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub data_saver: bool,
    pub budget_bytes: u64,
    pub publish_jitter_ms: u64,
    pub timestamp_fuzz_secs: u64,
    pub rules: String,
    pub theme: Option<String>,
    pub plugins: Vec<PathBuf>,
    pub show_removed: bool,
    /// Minimum (randomized) gap before a different persona may publish.
    pub persona_switch_secs: u64,
}
impl Default for Settings {
    fn default() -> Self {
        Self { data_saver: false, budget_bytes: 64 << 20, publish_jitter_ms: 1500, timestamp_fuzz_secs: 30, rules: String::new(), theme: None, plugins: vec![], show_removed: false, persona_switch_secs: 20 }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Data {
    pub version: u32,
    pub seed: Secret,
    pub personas: Vec<PersonaRec>,
    pub communities: BTreeMap<EventId, Joined>,
    pub trusted: Vec<PubKey>,
    pub saved: Vec<(EventId, u64)>,
    pub outbox: Vec<OutboxItem>,
    pub events: HashMap<EventId, Cached>,
    pub settings: Settings,
    /// (persona, unix time) of the last publish, for the persona-switch delay.
    pub last_publish: Option<(u32, u64)>,
}

/// A secret string (hex seed) that is wiped from memory on drop and never printed.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub String);
impl Drop for Secret {
    fn drop(&mut self) { zeroize::Zeroize::zeroize(&mut self.0); }
}
impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Secret(<redacted>)") }
}

pub struct Store {
    path: PathBuf,
    salt: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    pub data: Data,
    /// community -> event ids (rebuilt on load)
    by_community: HashMap<EventId, Vec<EventId>>,
    bytes: u64,
    kdf: Kdf,
}

#[derive(Clone, Copy, Debug)]
pub struct Kdf { pub mem_kib: u32, pub iters: u32 }
impl Default for Kdf { fn default() -> Self { Self { mem_kib: 19 * 1024, iters: 2 } } }

fn derive(pass: &[u8], salt: &[u8; 16], kdf: Kdf) -> Result<Zeroizing<[u8; 32]>, StoreError> {
    let params = argon2::Params::new(kdf.mem_kib, kdf.iters, 1, Some(32)).map_err(|e| StoreError::Format(e.to_string()))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut k = Zeroizing::new([0u8; 32]);
    a.hash_password_into(pass, salt, k.as_mut()).map_err(|e| StoreError::Format(e.to_string()))?;
    Ok(k)
}

fn kdf_header(kdf: Kdf) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&kdf.mem_kib.to_be_bytes());
    h[4..].copy_from_slice(&kdf.iters.to_be_bytes());
    h
}

pub fn community_of(ev: &Event) -> Option<EventId> {
    if ev.kind == kinds::COMMUNITY_GENESIS { return Some(ev.id); }
    ev.tag("h").and_then(EventId::from_hex)
}

fn is_governance(kind: u32) -> bool {
    matches!(kind, kinds::COMMUNITY_GENESIS | kinds::CHARTER_REVISION | kinds::CHARTER_ENDORSE | kinds::MOD_ACTION | kinds::APPEAL | kinds::DELETION)
}

impl Store {
    pub fn create(path: &Path, pass: &[u8], kdf: Kdf, data: Data) -> Result<Self, StoreError> {
        if path.exists() { return Err(StoreError::Exists); }
        let mut salt = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt);
        let key = derive(pass, &salt, kdf)?;
        let mut s = Self { path: path.to_path_buf(), salt, key, data, by_community: HashMap::new(), bytes: 0, kdf };
        s.reindex();
        s.save()?;
        Ok(s)
    }

    pub fn open(path: &Path, pass: &[u8]) -> Result<Self, StoreError> {
        let raw = std::fs::read(path)?;
        let hdr = MAGIC.len() + 8 + 16 + 24;
        if raw.len() < hdr || &raw[..MAGIC.len()] != MAGIC { return Err(StoreError::Format("not an agora store".into())); }
        let p = MAGIC.len();
        let kdf = Kdf { mem_kib: u32::from_be_bytes(raw[p..p + 4].try_into().expect("4")), iters: u32::from_be_bytes(raw[p + 4..p + 8].try_into().expect("4")) };
        if kdf.mem_kib > 4 << 20 || kdf.iters > 64 { return Err(StoreError::Format("unreasonable kdf params".into())); }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&raw[p + 8..p + 24]);
        let mut nb = [0u8; 24];
        nb.copy_from_slice(&raw[p + 24..hdr]);
        let nonce = XNonce::from(nb);
        let key = derive(pass, &salt, kdf)?;
        let aad = [MAGIC, &kdf_header(kdf)[..], &salt[..]].concat();
        let pt = Zeroizing::new(XChaCha20Poly1305::new(key.as_ref().into()).decrypt(&nonce, Payload { msg: &raw[hdr..], aad: &aad }).map_err(|_| StoreError::Decrypt)?);
        let data: Data = serde_json::from_slice(&pt).map_err(|e| StoreError::Format(e.to_string()))?;
        let mut s = Self { path: path.to_path_buf(), salt, key, data, by_community: HashMap::new(), bytes: 0, kdf };
        s.reindex();
        Ok(s)
    }

    pub fn save(&self) -> Result<(), StoreError> {
        let pt = Zeroizing::new(serde_json::to_vec(&self.data).map_err(|e| StoreError::Format(e.to_string()))?);
        let mut nonce = [0u8; 24];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        let kh = kdf_header(self.kdf);
        let aad = [MAGIC, &kh[..], &self.salt[..]].concat();
        let ct = XChaCha20Poly1305::new(self.key.as_ref().into()).encrypt(&XNonce::from(nonce), Payload { msg: &pt, aad: &aad }).map_err(|_| StoreError::Format("encrypt".into()))?;
        let tmp = self.path.with_extension("tmp");
        {
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)?;
            #[cfg(unix)]
            { use std::os::unix::fs::PermissionsExt; f.set_permissions(std::fs::Permissions::from_mode(0o600))?; }
            f.write_all(MAGIC)?;
            f.write_all(&kh)?;
            f.write_all(&self.salt)?;
            f.write_all(&nonce)?;
            f.write_all(&ct)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Overwrite with random bytes, fsync, unlink. (Flash wear-levelling and
    /// filesystem snapshots can retain old blocks; full-disk encryption is still
    /// recommended. The file is ciphertext either way.)
    pub fn wipe(path: &Path) -> Result<(), StoreError> {
        if let Ok(meta) = std::fs::metadata(path) {
            let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
            let mut buf = vec![0u8; 64 * 1024];
            let mut left = meta.len();
            while left > 0 {
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut buf);
                let n = left.min(buf.len() as u64) as usize;
                f.write_all(&buf[..n])?;
                left -= n as u64;
            }
            f.sync_all()?;
            drop(f);
            std::fs::remove_file(path)?;
        }
        let _ = std::fs::remove_file(path.with_extension("tmp"));
        Ok(())
    }

    fn reindex(&mut self) {
        self.by_community.clear();
        self.bytes = 0;
        let ids: Vec<(EventId, Option<EventId>, u64)> = self.data.events.iter().map(|(id, c)| (*id, community_of(&c.ev), ev_size(&c.ev))).collect();
        for (id, com, sz) in ids {
            if let Some(c) = com { self.by_community.entry(c).or_default().push(id); }
            self.bytes += sz;
        }
    }

    /// Insert a VERIFIED event. Returns true if it was new.
    pub fn insert(&mut self, ev: Event, seen_on: Option<&str>, now: u64, pinned: bool) -> bool {
        let pinned = pinned || is_governance(ev.kind);
        if let Some(c) = self.data.events.get_mut(&ev.id) {
            if let Some(r) = seen_on { c.relays.insert(r.to_string()); }
            c.pinned |= pinned;
            return false;
        }
        let sz = ev_size(&ev);
        if let Some(c) = community_of(&ev) { self.by_community.entry(c).or_default().push(ev.id); }
        self.bytes += sz;
        let mut relays = BTreeSet::new();
        if let Some(r) = seen_on { relays.insert(r.to_string()); }
        self.data.events.insert(ev.id, Cached { ev, first_seen: now, relays, pinned });
        true
    }

    pub fn get(&self, id: &EventId) -> Option<&Cached> { self.data.events.get(id) }

    pub fn community_events(&self, c: &EventId) -> impl Iterator<Item = &Cached> {
        self.by_community.get(c).into_iter().flatten().filter_map(|id| self.data.events.get(id))
    }

    pub fn approx_bytes(&self) -> u64 { self.bytes }

    /// Evict unpinned, unsaved events (oldest first) until under budget.
    pub fn enforce_budget(&mut self) -> usize {
        let budget = self.data.settings.budget_bytes;
        if self.bytes <= budget { return 0; }
        let saved: std::collections::HashSet<EventId> = self.data.saved.iter().map(|s| s.0).collect();
        let mut cands: Vec<(u64, EventId)> = self.data.events.iter().filter(|(id, c)| !c.pinned && !saved.contains(id)).map(|(id, c)| (c.ev.created_at, *id)).collect();
        cands.sort();
        let mut n = 0;
        for (_, id) in cands {
            if self.bytes <= budget * 9 / 10 { break; }
            if let Some(c) = self.data.events.remove(&id) { self.bytes = self.bytes.saturating_sub(ev_size(&c.ev)); }
            n += 1;
        }
        self.reindex();
        n
    }
}

fn ev_size(ev: &Event) -> u64 { ev.content.len() as u64 + 300 * ev.tags.len() as u64 + 400 }

// Store keeps the KDF params so re-encryption uses the same cost.
impl Store { pub fn kdf(&self) -> Kdf { self.kdf } }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_wrong_pass_and_wipe() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("s.agora-store");
        let kdf = Kdf { mem_kib: 1024, iters: 1 };
        let data = Data { seed: Secret("SECRETSEED".into()), ..Default::default() };
        let s = Store::create(&p, b"pw", kdf, data).unwrap();
        drop(s);
        let raw = std::fs::read(&p).unwrap();
        assert!(!raw.windows(10).any(|w| w == b"SECRETSEED"), "plaintext on disk");
        assert!(matches!(Store::open(&p, b"nope"), Err(StoreError::Decrypt)));
        let s = Store::open(&p, b"pw").unwrap();
        assert_eq!(s.data.seed.0, "SECRETSEED");
        Store::wipe(&p).unwrap();
        assert!(!p.exists());
    }
}
