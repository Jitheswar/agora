//! Operator configuration (TOML). Every field has a safe default.
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Listen address. Keep this on loopback and expose it as a Tor onion service.
    pub listen: String,
    pub data_dir: PathBuf,
    /// Public base URL used in blob descriptors, e.g. http://xyz.onion
    pub public_url: String,
    pub name: String,
    pub limits: Limits,
    pub pow: Pow,
    pub time: TimePolicy,
    pub media: Media,
    pub storage: Storage,
    pub viewer: Viewer,
}

/// The read-only public web viewer (crates/agora-viewer), served at /v/.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Viewer {
    /// Serve the viewer at /v/ on the relay's own address (e.g. its .onion).
    pub enabled: bool,
    /// Also serve ONLY the viewer on this address, e.g. "0.0.0.0:8080" for the
    /// regular web (pages then say they are not anonymous). None = no extra listener.
    pub listen: Option<String>,
    /// More relays to read from (failover). This relay itself is always read first.
    pub relays: Vec<String>,
    /// Tor SOCKS5 address for reading non-local relays (`node up` sets this when needed).
    pub tor_socks: Option<String>,
    /// This node's .onion URL, offered to web readers for anonymous reading (`node up` sets it).
    pub onion_url: Option<String>,
    /// Seconds a rendered page is reused.
    pub cache_secs: u64,
    /// Pages rendered from the relays per second (cache hits are free).
    pub renders_per_sec: u32,
    /// Let search engines index pages (default off: X-Robots-Tag noindex).
    pub allow_indexing: bool,
}
impl Default for Viewer {
    fn default() -> Self { Self { enabled: false, listen: None, relays: vec![], tor_socks: None, onion_url: None, cache_secs: 15, renders_per_sec: 20, allow_indexing: false } }
}

/// Disk caps. When the event database is full, only governance events (charters,
/// moderation, appeals, deletions) are still accepted, so communities can migrate.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Storage {
    /// Max event database size in MiB (0 = unlimited).
    pub max_db_mb: u64,
    /// Max total media (Blossom) size in MiB (0 = unlimited).
    pub max_media_mb: u64,
}
impl Default for Storage { fn default() -> Self { Self { max_db_mb: 8 * 1024, max_media_mb: 32 * 1024 } } }

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_connections: usize,
    pub max_subs_per_conn: usize,
    pub max_message_bytes: usize,
    pub conn_events_per_min: u32,
    pub conn_reqs_per_min: u32,
    pub pubkey_events_per_min: u32,
    pub new_pubkey_events_per_hour: u32,
    pub global_events_per_sec: u32,
    pub query_timeout_ms: u64,
    pub default_limit: u32,
    /// Identical normalized text from DIFFERENT keys within 24h beyond this count is refused.
    pub max_duplicate_copies: u32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Pow {
    /// Bits required for ordinary events from established keys.
    pub base_bits: u32,
    /// Bits required while a key is new to this relay (first seen < new_key_secs ago).
    pub new_key_bits: u32,
    pub new_key_secs: u64,
    pub report_bits: u32,
    pub appeal_bits: u32,
    pub genesis_bits: u32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TimePolicy {
    pub max_future_secs: u64,
    /// Max age of created_at relative to the first time this relay saw the key.
    /// Stops attackers from fabricating "old" accounts by backdating events.
    pub max_backdate_secs: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Media {
    pub enabled: bool,
    pub max_upload_bytes: usize,
    pub uploads_per_hour_per_pubkey: u32,
    /// Path of agora-media-worker; default: next to this executable.
    pub worker_path: Option<PathBuf>,
    pub worker_timeout_secs: u64,
    /// Max Hamming distance for a perceptual-hash list match.
    pub phash_distance: u32,
    pub max_concurrent_jobs: usize,
    /// Directory of operator hash lists, (re)imported at start and every 10 minutes:
    /// *.sha256 files (one lowercase SHA-256 per line) and *.phash files (16 hex digits per line).
    pub hashlist_dir: Option<PathBuf>,
    /// Optional screening hook: a local program run for every upload, e.g.
    /// ["/usr/local/bin/screen", "--strict"]. It gets the blob on stdin and
    /// AGORA_SHA256 / AGORA_MIME / AGORA_PHASH in its environment. Exit 0 = allow,
    /// exit 1 = reject; anything else (or a timeout) rejects if screen_fail_closed.
    pub screen_command: Vec<String>,
    pub screen_timeout_secs: u64,
    pub screen_fail_closed: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self { listen: "127.0.0.1:7777".into(), data_dir: "./agora-relay-data".into(), public_url: "http://127.0.0.1:7777".into(), name: "agora relay".into(),
            limits: Limits::default(), pow: Pow::default(), time: TimePolicy::default(), media: Media::default(), storage: Storage::default(), viewer: Viewer::default() }
    }
}
impl Default for Limits {
    fn default() -> Self {
        Self { max_connections: 1024, max_subs_per_conn: 32, max_message_bytes: agora_proto::limits::MAX_MESSAGE_BYTES, conn_events_per_min: 120,
            conn_reqs_per_min: 240, pubkey_events_per_min: 30, new_pubkey_events_per_hour: 20, global_events_per_sec: 500, query_timeout_ms: 2000,
            default_limit: 500, max_duplicate_copies: 2 }
    }
}
impl Default for Pow {
    fn default() -> Self { Self { base_bits: 8, new_key_bits: 16, new_key_secs: 86_400, report_bits: 16, appeal_bits: 16, genesis_bits: 18 } }
}
impl Default for TimePolicy {
    fn default() -> Self { Self { max_future_secs: 300, max_backdate_secs: 48 * 3600 } }
}
impl Default for Media {
    fn default() -> Self { Self { enabled: true, max_upload_bytes: 50 << 20, uploads_per_hour_per_pubkey: 30, worker_path: None, worker_timeout_secs: 30, phash_distance: 6, max_concurrent_jobs: 4, hashlist_dir: None, screen_command: vec![], screen_timeout_secs: 20, screen_fail_closed: true } }
}

impl Config {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let s = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&s)?)
    }
}
