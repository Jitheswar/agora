//! Blossom (BUD-01/02) media server with server-side screening.
//!
//! Upload pipeline (every step happens before anything is stored):
//!  1. BUD-01 auth event (kind 24242, t=upload, x=sha256, unexpired, fresh) verified.
//!  2. Size cap, sha256(body) == x, per-key upload rate limit.
//!  3. Type allowlist by magic bytes (png, jpeg, gif, mp4); clients convert others.
//!  4. Exact-hash screening against the operator's private hash list.
//!  5. In the sandboxed worker (seccomp + landlock + rlimits): check_clean refuses
//!     files that still carry metadata (protects users of buggy clients), and for
//!     images a perceptual hash is matched against the private perceptual list.
//!
//! Privacy: hash lists never leave the server; the only response to a screening
//! hit is a generic 451. Hits are counted without uploader identity, and the blob
//! is discarded.
use crate::AppState;
use agora_media::{sandboxed, WorkerOp, WorkerOutput};
use agora_media::{sniff, MediaKind};
use agora_proto::{kinds, model::unix_now, Event, PubKey};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use crate::ratelimit::Keyed;

pub struct MediaState {
    pub dir: PathBuf,
    pub worker: Option<PathBuf>,
    pub jobs: tokio::sync::Semaphore,
    pub uploads: Keyed<PubKey>,
    phash: RwLock<(i64, Vec<u64>)>,
    /// Bytes of stored blobs (approximate; recomputed at start).
    pub bytes: std::sync::atomic::AtomicU64,
}

impl MediaState {
    pub fn new(cfg: &crate::config::Config) -> anyhow::Result<Self> {
        let dir = cfg.data_dir.join("blobs");
        std::fs::create_dir_all(&dir)?;
        let worker = match &cfg.media.worker_path { Some(p) => Some(p.clone()), None => agora_media::worker_path().ok() };
        if cfg.media.enabled && worker.is_none() { anyhow::bail!("media enabled but agora-media-worker not found; set media.worker_path"); }
        Ok(Self { dir, worker, jobs: tokio::sync::Semaphore::new(cfg.media.max_concurrent_jobs.max(1)), uploads: Keyed::per_hour(cfg.media.uploads_per_hour_per_pubkey), phash: RwLock::new((-1, vec![])), bytes: Default::default() })
    }
}

fn err(code: StatusCode, msg: &str) -> Response {
    let mut r = (code, msg.to_string()).into_response();
    r.headers_mut().insert("X-Reason", HeaderValue::from_str(msg).unwrap_or(HeaderValue::from_static("error")));
    r
}

/// Validate a BUD-01 Authorization header for verb and blob hash.
pub fn check_auth(headers: &HeaderMap, verb: &str, sha: &str, now: u64) -> Result<PubKey, &'static str> {
    let h = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).ok_or("missing authorization")?;
    let b64 = h.strip_prefix("Nostr ").ok_or("bad authorization scheme")?;
    if b64.len() > 16 * 1024 { return Err("authorization too large"); }
    let raw = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|_| "bad base64")?;
    let ev = Event::from_json(std::str::from_utf8(&raw).map_err(|_| "bad utf8")?).map_err(|_| "bad auth event")?;
    ev.verify().map_err(|_| "bad auth signature")?;
    if ev.kind != kinds::BLOSSOM_AUTH { return Err("wrong auth kind"); }
    if ev.tag("t") != Some(verb) { return Err("wrong auth verb"); }
    if !ev.tag_values("x").any(|x| x == sha) { return Err("auth not for this blob"); }
    let exp: u64 = ev.tag("expiration").and_then(|e| e.parse().ok()).ok_or("missing expiration")?;
    if exp <= now || ev.created_at > now + 300 || ev.created_at + 3600 < now { return Err("auth expired"); }
    Ok(ev.pubkey)
}

fn ext(kind: MediaKind) -> &'static str {
    match kind { MediaKind::Png => "png", MediaKind::Jpeg => "jpg", MediaKind::Gif => "gif", MediaKind::Webp => "webp", MediaKind::Mp4 => "mp4" }
}

fn phash_list(st: &AppState) -> Vec<u64> {
    let db = &st.policy.db;
    let count = db.with_reader(5000, |c| c.query_row("SELECT count(*) FROM hashlist_phash", [], |r| r.get::<_, i64>(0))).unwrap_or(-1);
    if let Ok(g) = st.media.phash.read() { if g.0 == count { return g.1.clone(); } }
    let list: Vec<u64> = db.with_reader(30_000, |c| {
        let mut s = c.prepare("SELECT phash FROM hashlist_phash")?;
        let rows = s.query_map([], |r| r.get::<_, i64>(0))?;
        rows.map(|r| r.map(|v| v as u64)).collect()
    }).unwrap_or_default();
    if let Ok(mut g) = st.media.phash.write() { *g = (count, list.clone()); }
    list
}

fn record_hit(st: &AppState, kind: &str) {
    let _ = st.policy.db.with_writer(|c| c.execute("INSERT INTO screening_hits(at, kind) VALUES(?,?)", params![unix_now() as i64, kind]));
}

pub async fn upload(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let cfg = &st.policy.cfg;
    if !cfg.media.enabled { return err(StatusCode::FORBIDDEN, "this server is text-only: media uploads are disabled"); }
    if body.len() > cfg.media.max_upload_bytes { return err(StatusCode::PAYLOAD_TOO_LARGE, "too large"); }
    let sha = hex::encode(Sha256::digest(&body));
    let now = unix_now();
    let pk = match check_auth(&headers, "upload", &sha, now) { Ok(p) => p, Err(e) => return err(StatusCode::UNAUTHORIZED, e) };
    if st.policy.db.is_banned(&pk).unwrap_or(true) { return err(StatusCode::FORBIDDEN, "blocked"); }
    if !st.media.uploads.take(&pk) { return err(StatusCode::TOO_MANY_REQUESTS, "upload rate limit"); }
    let kind = match sniff(&body) { Some(k) if k != MediaKind::Webp => k, _ => return err(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported type") };
    let db = st.policy.db.clone();
    let sha2 = sha.clone();
    let listed = tokio::task::spawn_blocking(move || db.with_reader(2000, |c| {
        let a = c.query_row("SELECT 1 FROM hashlist_exact WHERE sha256=?", [&sha2], |_| Ok(())).optional()?.is_some();
        let b = c.query_row("SELECT 1 FROM blocked_blobs WHERE sha256=?", [&sha2], |_| Ok(())).optional()?.is_some();
        Ok(a || b)
    })).await.ok().and_then(|r| r.ok()).unwrap_or(true);
    if listed { record_hit(&st, "exact"); return err(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS, "upload rejected by server policy"); }

    let Ok(_permit) = st.media.jobs.acquire().await else { return err(StatusCode::SERVICE_UNAVAILABLE, "busy") };
    let Some(worker) = st.media.worker.clone() else { return err(StatusCode::SERVICE_UNAVAILABLE, "media worker unavailable") };
    let timeout = Duration::from_secs(cfg.media.worker_timeout_secs);
    let (w2, b2) = (worker.clone(), body.clone());
    match tokio::task::spawn_blocking(move || sandboxed(&w2, WorkerOp::CheckClean, &b2, timeout)).await {
        Ok(Ok(WorkerOutput::Clean)) => {}
        Ok(Err(agora_media::MediaError::MetadataPresent(m))) => return err(StatusCode::UNSUPPORTED_MEDIA_TYPE, &format!("metadata present ({m}); strip before upload")),
        _ => return err(StatusCode::UNSUPPORTED_MEDIA_TYPE, "malformed or unsupported media"),
    }
    let mut phash: Option<u64> = None;
    if kind != MediaKind::Mp4 {
        let list = phash_list(&st);
        if !list.is_empty() {
            let b2 = body.clone();
            let h = match tokio::task::spawn_blocking(move || sandboxed(&worker, WorkerOp::PerceptualHash, &b2, timeout)).await {
                Ok(Ok(WorkerOutput::PerceptualHash(h))) => h,
                _ => return err(StatusCode::UNSUPPORTED_MEDIA_TYPE, "malformed media"),
            };
            phash = Some(h);
            let d = cfg.media.phash_distance;
            if list.iter().any(|x| agora_media::hamming(*x, h) <= d) {
                record_hit(&st, "perceptual");
                return err(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS, "upload rejected by server policy");
            }
        }
    }
    if !crate::screening::run_hook(&cfg.media, &body, &sha, kind.mime(), phash).await {
        record_hit(&st, "hook");
        return err(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS, "upload rejected by server policy");
    }
    let cap = cfg.storage.max_media_mb.saturating_mul(1 << 20);
    if cap > 0 && st.media.bytes.load(std::sync::atomic::Ordering::Relaxed) + body.len() as u64 > cap {
        return err(StatusCode::INSUFFICIENT_STORAGE, "media storage full; try another mirror");
    }
    let path = st.media.dir.join(&sha);
    let tmp = st.media.dir.join(format!(".tmp-{sha}-{}", rand_suffix()));
    if tokio::fs::write(&tmp, &body).await.is_err() || tokio::fs::rename(&tmp, &path).await.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
        return err(StatusCode::INTERNAL_SERVER_ERROR, "storage error");
    }
    let db = st.policy.db.clone();
    let (sha3, mime, size) = (sha.clone(), kind.mime().to_string(), body.len() as i64);
    let added = tokio::task::spawn_blocking(move || db.with_writer(|c| c.execute("INSERT OR IGNORE INTO blobs VALUES(?,?,?,?,?)", params![sha3, size, mime, now as i64, &pk.0[..]]))).await.ok().and_then(|r| r.ok()).unwrap_or(0);
    if added > 0 { st.media.bytes.fetch_add(body.len() as u64, std::sync::atomic::Ordering::Relaxed); }
    let desc = serde_json::json!({
        "url": format!("{}/{}.{}", cfg.public_url.trim_end_matches('/'), sha, ext(kind)),
        "sha256": sha, "size": body.len(), "type": kind.mime(), "uploaded": now,
    });
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], desc.to_string()).into_response()
}

fn rand_suffix() -> String {
    let mut b = [0u8; 8];
    getrandom(&mut b);
    hex::encode(b)
}
fn getrandom(b: &mut [u8]) {
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") { let _ = f.read_exact(b); }
}

fn parse_name(name: &str) -> Option<String> {
    let sha = name.split('.').next()?;
    agora_proto::EventId::from_hex(sha).map(|_| sha.to_string())
}

pub async fn get_blob(State(st): State<AppState>, Path(name): Path<String>, method: axum::http::Method) -> Response {
    let Some(sha) = parse_name(&name) else { return err(StatusCode::NOT_FOUND, "not found") };
    // Text-only: never serve media, even blobs left over from before.
    if !st.policy.cfg.media.enabled { return err(StatusCode::NOT_FOUND, "not found (text-only server)"); }
    let db = st.policy.db.clone();
    let s2 = sha.clone();
    let row = tokio::task::spawn_blocking(move || db.with_reader(2000, |c| {
        if c.query_row("SELECT 1 FROM blocked_blobs WHERE sha256=?", [&s2], |_| Ok(())).optional()?.is_some() { return Ok(None); }
        c.query_row("SELECT mime, size FROM blobs WHERE sha256=?", [&s2], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).optional()
    })).await.ok().and_then(|r| r.ok()).flatten();
    let Some((mime, size)) = row else { return err(StatusCode::NOT_FOUND, "not found") };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_str(&mime).unwrap_or(HeaderValue::from_static("application/octet-stream")));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=31536000, immutable"));
    headers.insert("X-Content-Type-Options", HeaderValue::from_static("nosniff"));
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; sandbox"));
    headers.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("inline"));
    if method == axum::http::Method::HEAD {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(size.max(0) as u64));
        return (StatusCode::OK, headers).into_response();
    }
    match tokio::fs::read(st.media.dir.join(&sha)).await {
        Ok(b) => (StatusCode::OK, headers, b).into_response(),
        Err(_) => err(StatusCode::NOT_FOUND, "not found"),
    }
}

pub async fn delete_blob(State(st): State<AppState>, Path(name): Path<String>, headers: HeaderMap) -> Response {
    let Some(sha) = parse_name(&name) else { return err(StatusCode::NOT_FOUND, "not found") };
    let pk = match check_auth(&headers, "delete", &sha, unix_now()) { Ok(p) => p, Err(e) => return err(StatusCode::UNAUTHORIZED, e) };
    let db = st.policy.db.clone();
    let s2 = sha.clone();
    let n = tokio::task::spawn_blocking(move || db.with_writer(|c| c.execute("DELETE FROM blobs WHERE sha256=? AND uploader=?", params![s2, &pk.0[..]]))).await.ok().and_then(|r| r.ok()).unwrap_or(0);
    if n == 0 { return err(StatusCode::FORBIDDEN, "not yours"); }
    let _ = tokio::fs::remove_file(st.media.dir.join(&sha)).await;
    StatusCode::NO_CONTENT.into_response()
}

/// Operator takedown: block and delete a blob.
pub fn block_blob(db: &crate::db::Db, dir: &std::path::Path, sha: &str, reason: &str) -> anyhow::Result<()> {
    if agora_proto::EventId::from_hex(sha).is_none() { anyhow::bail!("bad sha256"); }
    db.with_writer(|c| {
        c.execute("INSERT OR REPLACE INTO blocked_blobs VALUES(?,?,?)", params![sha, reason, unix_now() as i64])?;
        c.execute("DELETE FROM blobs WHERE sha256=?", [sha])
    })?;
    let _ = std::fs::remove_file(dir.join("blobs").join(sha));
    Ok(())
}

pub type Shared = Arc<MediaState>;
