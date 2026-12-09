//! Encrypted, size-bounded local store.
//!
//! The whole store is one file: "AGORA-STORE-2" || kdf(8) || salt(16) ||
//! nonce-prefix(19) || chunks, where the JSON plaintext is encrypted with the
//! XChaCha20-Poly1305 STREAM construction (64 KiB chunks, each
//! [last-flag u8][len u32][ciphertext]; the last chunk is authenticated as last,
//! so truncation, reordering and flag tampering fail). Serialization and
//! encryption stream through fixed buffers, so saving or opening a large cache
//! never holds a second plaintext copy in memory (matters on low-end phones).
//! The key is derived from the user's passphrase by Argon2id. Version-1 stores
//! (one-shot AEAD) are still read. Nothing touches disk in
//! plaintext (no SQLite journals, no thumbnails, no temp files); writes are
//! atomic (tmp + fsync + rename). wipe() overwrites the file before unlinking.
//!
//! Size is bounded by a byte budget: unpinned cached events are evicted oldest
//! first. Pinned: own events, saved posts, governance/moderation events.
use agora_proto::{kinds, Event, EventId, PubKey};
use chacha20poly1305::aead::stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"AGORA-STORE-1";
const MAGIC2: &[u8] = b"AGORA-STORE-2";
const CHUNK: usize = 64 * 1024;
/// Cache cap in data-saver mode.
pub const DATA_SAVER_BUDGET: u64 = 16 << 20;
const PREFIX: usize = 19;

fn io_err(m: &'static str) -> std::io::Error { std::io::Error::new(std::io::ErrorKind::InvalidData, m) }

/// Encrypting writer (STREAM, 64 KiB chunks). Call finish() to write the last chunk.
struct SealWriter<W: Write> { enc: Option<EncryptorBE32<XChaCha20Poly1305>>, out: W, buf: Zeroizing<Vec<u8>>, aad: Vec<u8> }
impl<W: Write> SealWriter<W> {
    fn chunk(&mut self, last: bool) -> std::io::Result<()> {
        let p = Payload { msg: &self.buf, aad: &self.aad };
        let ct = if last { self.enc.take().ok_or_else(|| io_err("finished"))?.encrypt_last(p) } else { self.enc.as_mut().ok_or_else(|| io_err("finished"))?.encrypt_next(p) }.map_err(|_| io_err("encrypt"))?;
        self.out.write_all(&[last as u8])?;
        self.out.write_all(&(ct.len() as u32).to_be_bytes())?;
        self.out.write_all(&ct)?;
        self.buf.iter_mut().for_each(|b| *b = 0);
        self.buf.clear();
        Ok(())
    }
    fn finish(mut self) -> std::io::Result<W> { self.chunk(true)?; self.out.flush()?; Ok(self.out) }
}
impl<W: Write> Write for SealWriter<W> {
    fn write(&mut self, mut b: &[u8]) -> std::io::Result<usize> {
        let n = b.len();
        while !b.is_empty() {
            let take = (CHUNK - self.buf.len()).min(b.len());
            self.buf.extend_from_slice(&b[..take]);
            b = &b[take..];
            if self.buf.len() == CHUNK { self.chunk(false)?; }
        }
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

/// Decrypting reader for SealWriter's format. EOF only after an authenticated last chunk.
struct OpenReader<R: Read> { dec: Option<DecryptorBE32<XChaCha20Poly1305>>, inp: R, buf: Zeroizing<Vec<u8>>, pos: usize, done: bool, aad: Vec<u8> }
impl<R: Read> Read for OpenReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos == self.buf.len() {
            if self.done { return Ok(0); }
            let mut hdr = [0u8; 5];
            self.inp.read_exact(&mut hdr).map_err(|_| io_err("truncated store"))?;
            let last = match hdr[0] { 0 => false, 1 => true, _ => return Err(io_err("bad chunk flag")) };
            let len = u32::from_be_bytes(hdr[1..].try_into().expect("4")) as usize;
            if !(16..=CHUNK + 16).contains(&len) { return Err(io_err("bad chunk length")); }
            let mut ct = vec![0u8; len];
            self.inp.read_exact(&mut ct).map_err(|_| io_err("truncated store"))?;
            let p = Payload { msg: &ct, aad: &self.aad };
            let pt = if last { self.dec.take().ok_or_else(|| io_err("data after last chunk"))?.decrypt_last(p) } else { self.dec.as_mut().ok_or_else(|| io_err("data after last chunk"))?.decrypt_next(p) }.map_err(|_| io_err("decrypt"))?;
            self.buf.iter_mut().for_each(|b| *b = 0);
            *self.buf = pt;
            self.pos = 0;
            if last {
                self.done = true;
                let mut extra = [0u8; 1];
                if self.inp.read(&mut extra)? != 0 { return Err(io_err("trailing data")); }
            }
            if self.buf.is_empty() { return self.read(out); }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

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
pub struct PersonaRec {
    pub index: u32, pub label: String, pub iso: String, pub created: u64,
    /// Burner persona: an independent random key, never derived from the seed and
    /// never included in recovery kits or shards. Lost forever with this device.
    #[serde(default)]
    pub burner: Option<Secret>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Joined {
    pub relays: Vec<String>,
    pub media: Vec<String>,
    pub last_sync: u64,
    /// Local "fork view": replace the community's moderator set with these keys.
    pub mod_override: Option<Vec<PubKey>>,
    /// Persona used in this community by default ("separate identity here").
    #[serde(default)]
    pub persona: Option<u32>,
    /// Trust anchors from a starter pack signed by one of this community's moderators.
    #[serde(default)]
    pub anchors: Vec<PubKey>,
    /// Don't apply the label lists this community's charter adopts.
    #[serde(default)]
    pub ignore_charter_lists: bool,
}

/// A read-only public Nostr feed (hashtags on public relays, read over Tor).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NostrFeed { pub name: String, pub relays: Vec<String>, pub hashtags: Vec<String> }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboxItem {
    pub event: Event, pub pending: Vec<String>, pub iso: String, pub attempts: u32,
    /// Delayed-send mode: don't send before this unix time.
    #[serde(default)]
    pub not_before: u64,
}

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
    /// Browser UI theme: auto, light, dark, contrast, sepia.
    pub web_theme: String,
    /// Optional browser UI accent colour, "#rrggbb".
    pub web_accent: Option<String>,
    /// WASM ranking plugins kept inside the encrypted store: (name, hex bytes).
    pub plugin_blobs: Vec<(String, String)>,
    /// Delayed sending (privacy mode): mean of the random per-event delay, 0 = off.
    pub send_delay_mean_secs: u64,
    /// Remove audio tracks from uploaded videos by default.
    pub strip_audio: bool,
    /// Text-only mode: never fetch or show images or video.
    pub text_only: bool,
    /// Opt-in: also send search words to directory relays (over a fresh Tor circuit each time).
    pub remote_search: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Self { data_saver: false, budget_bytes: 32 << 20, publish_jitter_ms: 1500, timestamp_fuzz_secs: 30, rules: String::new(), theme: None, plugins: vec![], show_removed: false, persona_switch_secs: 20, web_theme: "auto".into(), web_accent: None, plugin_blobs: vec![], send_delay_mean_secs: 0, strip_audio: false, text_only: false, remote_search: false }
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
    /// Subscribed label lists (composable moderation), applied on this device only.
    pub list_subs: Vec<agora_core::labels::Subscription>,
    /// Private mutes: never published, never leave the device.
    pub muted: Vec<PubKey>,
    /// Subscribed community directories.
    pub dir_subs: Vec<agora_proto::social::ObjRef>,
    /// Relays where lists, directories and starter packs are looked up.
    pub discovery_relays: Vec<String>,
    /// Read-only public Nostr feeds.
    pub nostr_feeds: Vec<NostrFeed>,
    /// Starter packs the user accepted (ids).
    pub accepted_packs: Vec<EventId>,
    /// Starter packs accepted while offline, applied once the network is up.
    pub pending_packs: Vec<Event>,
    /// The first-run welcome has been completed.
    pub onboarded: bool,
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
    /// Bumped whenever the cached event set changes (for derived-data caches).
    pub version: u64,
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
    matches!(kind, kinds::COMMUNITY_GENESIS | kinds::CHARTER_REVISION | kinds::CHARTER_ENDORSE | kinds::MOD_ACTION | kinds::APPEAL | kinds::DELETION | kinds::LABEL_LIST | kinds::DIRECTORY | kinds::STARTER_PACK)
}

impl Store {
    pub fn create(path: &Path, pass: &[u8], kdf: Kdf, data: Data) -> Result<Self, StoreError> {
        if path.exists() { return Err(StoreError::Exists); }
        let mut salt = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt);
        let key = derive(pass, &salt, kdf)?;
        let mut s = Self { path: path.to_path_buf(), salt, key, data, by_community: HashMap::new(), bytes: 0, kdf, version: 0 };
        s.reindex();
        s.save()?;
        Ok(s)
    }

    pub fn open(path: &Path, pass: &[u8]) -> Result<Self, StoreError> {
        let mut f = std::io::BufReader::with_capacity(CHUNK + 32, std::fs::File::open(path)?);
        let mut magic = [0u8; 13];
        f.read_exact(&mut magic).map_err(|_| StoreError::Format("not an agora store".into()))?;
        if magic == MAGIC2 {
            let mut h = [0u8; 8 + 16 + PREFIX];
            f.read_exact(&mut h).map_err(|_| StoreError::Format("truncated header".into()))?;
            let kdf = Kdf { mem_kib: u32::from_be_bytes(h[0..4].try_into().expect("4")), iters: u32::from_be_bytes(h[4..8].try_into().expect("4")) };
            if kdf.mem_kib > 4 << 20 || kdf.iters > 64 { return Err(StoreError::Format("unreasonable kdf params".into())); }
            let mut salt = [0u8; 16];
            salt.copy_from_slice(&h[8..24]);
            let key = derive(pass, &salt, kdf)?;
            let aad = [MAGIC2, &kdf_header(kdf)[..], &salt[..]].concat();
            let dec = DecryptorBE32::from_aead(XChaCha20Poly1305::new(key.as_ref().into()), h[24..].into());
            let rd = OpenReader { dec: Some(dec), inp: f, buf: Zeroizing::new(Vec::new()), pos: 0, done: false, aad };
            let data: Data = serde_json::from_reader(rd).map_err(|e| {
                if e.is_io() && e.to_string().contains("decrypt") { StoreError::Decrypt } else { StoreError::Format(e.to_string()) }
            })?;
            let mut s = Self { path: path.to_path_buf(), salt, key, data, by_community: HashMap::new(), bytes: 0, kdf, version: 0 };
            s.reindex();
            return Ok(s);
        }
        drop(f);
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
        let mut s = Self { path: path.to_path_buf(), salt, key, data, by_community: HashMap::new(), bytes: 0, kdf, version: 0 };
        s.reindex();
        Ok(s)
    }

    pub fn save(&self) -> Result<(), StoreError> {
        let mut prefix = [0u8; PREFIX];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut prefix);
        let kh = kdf_header(self.kdf);
        let aad = [MAGIC2, &kh[..], &self.salt[..]].concat();
        let tmp = self.path.with_extension("tmp");
        {
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)?;
            #[cfg(unix)]
            { use std::os::unix::fs::PermissionsExt; f.set_permissions(std::fs::Permissions::from_mode(0o600))?; }
            f.write_all(MAGIC2)?;
            f.write_all(&kh)?;
            f.write_all(&self.salt)?;
            f.write_all(&prefix)?;
            let enc = EncryptorBE32::from_aead(XChaCha20Poly1305::new(self.key.as_ref().into()), (&prefix).into());
            let mut w = SealWriter { enc: Some(enc), out: std::io::BufWriter::with_capacity(CHUNK + 32, f), buf: Zeroizing::new(Vec::with_capacity(CHUNK)), aad };
            serde_json::to_writer(&mut w, &self.data).map_err(|e| StoreError::Format(e.to_string()))?;
            let f = w.finish()?.into_inner().map_err(|e| StoreError::Io(e.into_error()))?;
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
        self.version += 1;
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
        // Data-saver mode also keeps the cache (and so RAM and storage) small.
        let budget = if self.data.settings.data_saver { self.data.settings.budget_bytes.min(DATA_SAVER_BUDGET) } else { self.data.settings.budget_bytes };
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
        if n > 0 { self.version += 1; }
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

    fn big(d: &Path) -> (PathBuf, Vec<u8>) {
        let p = d.join("big.agora-store");
        let mut data = Data { seed: Secret("S".into()), ..Default::default() };
        data.settings.rules = "x".repeat(3 * CHUNK + 123); // spans several chunks
        Store::create(&p, b"pw", Kdf { mem_kib: 1024, iters: 1 }, data).unwrap();
        let raw = std::fs::read(&p).unwrap();
        (p, raw)
    }

    #[test]
    fn streaming_format_detects_truncation_reorder_and_tamper() {
        let d = tempfile::tempdir().unwrap();
        let (p, raw) = big(d.path());
        assert_eq!(&raw[..13], MAGIC2);
        assert_eq!(Store::open(&p, b"pw").unwrap().data.settings.rules.len(), 3 * CHUNK + 123);
        let hdr = 13 + 8 + 16 + PREFIX;
        let c1 = 5 + CHUNK + 16;
        // truncated at a chunk boundary (drop the authenticated last chunk)
        std::fs::write(&p, &raw[..hdr + 2 * c1]).unwrap();
        assert!(Store::open(&p, b"pw").is_err(), "truncation detected");
        // two chunks swapped
        let mut sw = raw.clone();
        sw[hdr..hdr + c1].copy_from_slice(&raw[hdr + c1..hdr + 2 * c1]);
        sw[hdr + c1..hdr + 2 * c1].copy_from_slice(&raw[hdr..hdr + c1]);
        std::fs::write(&p, &sw).unwrap();
        assert!(Store::open(&p, b"pw").is_err(), "reordering detected");
        // a middle chunk marked as last
        let mut fl = raw.clone();
        fl[hdr + c1] = 1;
        std::fs::write(&p, &fl).unwrap();
        assert!(Store::open(&p, b"pw").is_err(), "flag tampering detected");
        // one flipped ciphertext bit
        let mut bit = raw.clone();
        bit[hdr + 100] ^= 1;
        std::fs::write(&p, &bit).unwrap();
        assert!(Store::open(&p, b"pw").is_err());
        // trailing garbage
        let mut tr = raw.clone();
        tr.push(0);
        std::fs::write(&p, &tr).unwrap();
        assert!(Store::open(&p, b"pw").is_err());
        std::fs::write(&p, &raw).unwrap();
        assert!(matches!(Store::open(&p, b"wrong"), Err(StoreError::Decrypt)));
    }

    #[test]
    fn reads_version_1_stores() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("v1.agora-store");
        let kdf = Kdf { mem_kib: 1024, iters: 1 };
        let salt = [7u8; 16];
        let key = derive(b"pw", &salt, kdf).unwrap();
        let data = Data { seed: Secret("OLD".into()), ..Default::default() };
        let pt = serde_json::to_vec(&data).unwrap();
        let nonce = [9u8; 24];
        let aad = [MAGIC, &kdf_header(kdf)[..], &salt[..]].concat();
        let ct = XChaCha20Poly1305::new(key.as_ref().into()).encrypt(&XNonce::from(nonce), Payload { msg: &pt, aad: &aad }).unwrap();
        std::fs::write(&p, [MAGIC, &kdf_header(kdf)[..], &salt[..], &nonce[..], &ct[..]].concat()).unwrap();
        let s = Store::open(&p, b"pw").unwrap();
        assert_eq!(s.data.seed.0, "OLD");
        s.save().unwrap();
        assert_eq!(&std::fs::read(&p).unwrap()[..13], MAGIC2, "upgraded on save");
    }
}
