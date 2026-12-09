//! Client media pipeline.
//!
//! prepare(): the file is decoded and re-encoded inside the sandboxed worker
//! (seccomp + landlock + rlimits) with unlink=true, so every upload has fresh
//! bytes (no cross-persona sha256 linkage) and zero metadata (EXIF/GPS/XMP/ICC,
//! MP4 udta/meta, creation times).
//! upload(): BUD-01 auth signed by the posting persona, over that persona's
//! Tor isolation, to every media server of the community (mirrors = failover).
//! fetch(): only from URLs on the community's declared media servers, over a
//! dedicated isolation token, and the bytes MUST hash to the referenced sha256.
use agora_media::{sandboxed, MediaKind, Sanitized, WorkerOp, WorkerOutput};
use agora_net::{http, Transport};
use agora_proto::model::{blossom_auth, unix_now, MediaRef};
use agora_proto::Keys;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum MediaClientError {
    #[error("media processing failed: {0}")]
    Process(String),
    #[error("upload failed on every media server: {0}")]
    Upload(String),
    #[error("fetch failed: {0}")]
    Fetch(String),
    #[error("data saver is on")]
    DataSaver,
}

pub fn prepare(worker: &Path, bytes: &[u8], max_dim: Option<u32>) -> Result<Sanitized, MediaClientError> { prepare_with(worker, bytes, max_dim, false) }

/// Sanitize in the sandboxed worker; strip_audio removes every audio track from videos.
pub fn prepare_with(worker: &Path, bytes: &[u8], max_dim: Option<u32>, strip_audio: bool) -> Result<Sanitized, MediaClientError> {
    let op = WorkerOp::SanitizeWith(agora_media::SanitizeOpts { unlink: true, max_output_dim: max_dim, strip_audio });
    match sandboxed(worker, op, bytes, Duration::from_secs(120)) {
        Ok(WorkerOutput::Sanitized(s)) => Ok(s),
        Ok(_) => Err(MediaClientError::Process("unexpected worker output".into())),
        Err(e) => Err(MediaClientError::Process(e.to_string())),
    }
}

pub async fn upload_one(t: &dyn Transport, server: &str, iso: &str, keys: &Keys, s: &Sanitized) -> Result<String, String> {
    let sha = hex::encode(Sha256::digest(&s.bytes));
    let now = unix_now();
    let auth = blossom_auth(keys.public(), now, "upload", &sha, now + 600).sign(keys).map_err(|e| e.to_string())?;
    let hdr = format!("Nostr {}", base64::engine::general_purpose::STANDARD.encode(auth.to_json()));
    let url = format!("{}/upload", server.trim_end_matches('/'));
    let resp = http::request(t, "PUT", &url, iso, &[("Authorization", hdr), ("Content-Type", s.kind.mime().to_string())], s.bytes.clone(), 64 * 1024).await.map_err(|e| e.to_string())?;
    if resp.status != 200 { return Err(format!("{} {}", resp.status, String::from_utf8_lossy(&resp.body).chars().take(200).collect::<String>())); }
    let v: serde_json::Value = serde_json::from_slice(&resp.body).map_err(|e| e.to_string())?;
    if v.get("sha256").and_then(|x| x.as_str()) != Some(sha.as_str()) { return Err("server returned wrong hash".into()); }
    let u = v.get("url").and_then(|x| x.as_str()).ok_or("missing url")?;
    if !agora_proto::model::valid_url(u) { return Err("bad url".into()); }
    Ok(u.to_string())
}

pub async fn upload(t: &dyn Transport, servers: &[String], iso: &str, keys: &Keys, s: &Sanitized) -> Result<MediaRef, MediaClientError> {
    let futs = servers.iter().map(|srv| upload_one(t, srv, iso, keys, s));
    let res = futures_util::future::join_all(futs).await;
    let mut urls = Vec::new();
    let mut errs = Vec::new();
    for (srv, r) in servers.iter().zip(res) { match r { Ok(u) => urls.push(u), Err(e) => errs.push(format!("{srv}: {e}")) } }
    if urls.is_empty() { return Err(MediaClientError::Upload(errs.join("; "))); }
    Ok(MediaRef { sha256: hex::encode(Sha256::digest(&s.bytes)), mime: s.kind.mime().to_string(), size: s.bytes.len() as u64, dim: Some((s.width, s.height)), urls })
}

/// True if url is hosted on one of the allowed media servers.
pub fn allowed(url: &str, servers: &[String]) -> bool {
    let Ok(u) = url::Url::parse(url) else { return false };
    servers.iter().any(|s| url::Url::parse(s).is_ok_and(|su| su.scheme() == u.scheme() && su.host_str() == u.host_str() && su.port_or_known_default() == u.port_or_known_default()))
}

pub async fn fetch(t: &dyn Transport, m: &MediaRef, servers: &[String], iso: &str, max_bytes: usize) -> Result<Vec<u8>, MediaClientError> {
    let mut errs = Vec::new();
    // URLs from the post (if on one of the community's servers), then every
    // community media server by hash (Blossom GET /<sha256>): a blob survives the
    // loss of the server it was first uploaded to. Bytes are hash-verified below.
    let mut cands: Vec<String> = m.urls.iter().filter(|u| allowed(u, servers)).cloned().collect();
    if m.sha256.len() == 64 && m.sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        for s in servers {
            let u = format!("{}/{}", s.trim_end_matches('/'), m.sha256);
            if !cands.contains(&u) { cands.push(u); }
        }
    }
    for u in &cands {
        match http::request(t, "GET", u, iso, &[], vec![], max_bytes).await {
            Ok(r) if r.status == 200 => {
                if hex::encode(Sha256::digest(&r.body)) != m.sha256 { errs.push(format!("{u}: hash mismatch")); continue; }
                let kind_ok = agora_media::sniff(&r.body).is_some_and(|k: MediaKind| k.mime() == m.mime);
                if !kind_ok { errs.push(format!("{u}: type mismatch")); continue; }
                return Ok(r.body);
            }
            Ok(r) => errs.push(format!("{u}: http {}", r.status)),
            Err(e) => errs.push(format!("{u}: {e}")),
        }
    }
    Err(MediaClientError::Fetch(if errs.is_empty() { "no URL on an allowed media server".into() } else { errs.join("; ") }))
}
