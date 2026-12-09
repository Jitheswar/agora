//! Agora relay: a NIP-01 relay and Blossom media server in one process.
//! Bind it to loopback and publish it as a Tor onion service (see docs/OPERATING.md).
pub mod blossom;
pub mod config;
pub mod db;
pub mod demo;
pub mod policy;
pub mod node;
pub mod ratelimit;
pub mod screening;
pub mod ws;

use agora_proto::Event;
use axum::extract::{State, WebSocketUpgrade};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::Router;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub policy: Arc<policy::Policy>,
    pub live: tokio::sync::broadcast::Sender<Arc<Event>>,
    pub conns: Arc<AtomicUsize>,
    pub media: blossom::Shared,
    pub started: std::time::Instant,
}

impl AppState {
    pub fn new(cfg: config::Config) -> anyhow::Result<Self> {
        let db = db::Db::open(&cfg.data_dir)?;
        let media = Arc::new(blossom::MediaState::new(&cfg)?);
        media.bytes.store(db.blob_bytes().unwrap_or(0), Ordering::Relaxed);
        let (live, _) = tokio::sync::broadcast::channel(4096);
        Ok(Self { policy: Arc::new(policy::Policy::new(cfg, db)), live, conns: Arc::new(AtomicUsize::new(0)), media, started: std::time::Instant::now() })
    }
}

fn nip11(st: &AppState) -> serde_json::Value {
    let c = &st.policy.cfg;
    serde_json::json!({
        "name": c.name,
        "description": "Agora community relay (Nostr + Blossom).",
        "software": "agora-relay",
        "version": env!("CARGO_PKG_VERSION"),
        "supported_nips": [1, 9, 11, 13, 18, 22, 25, 50, 56],
        "limitation": {
            "max_message_length": c.limits.max_message_bytes,
            "max_subscriptions": c.limits.max_subs_per_conn,
            "max_limit": agora_proto::limits::MAX_LIMIT,
            "min_pow_difficulty": c.pow.base_bits,
            "auth_required": false,
            "payment_required": false,
        },
        "agora": {
            "pow": { "base": c.pow.base_bits, "new_key": c.pow.new_key_bits, "new_key_secs": c.pow.new_key_secs, "report": c.pow.report_bits, "appeal": c.pow.appeal_bits, "genesis": c.pow.genesis_bits },
            "max_future_secs": c.time.max_future_secs, "max_backdate_secs": c.time.max_backdate_secs,
            "media": c.media.enabled, "max_upload_bytes": c.media.max_upload_bytes,
        }
    })
}

async fn root(State(st): State<AppState>, headers: HeaderMap, ws: Option<WebSocketUpgrade>) -> Response {
    if let Some(ws) = ws {
        if st.conns.load(Ordering::Relaxed) >= st.policy.cfg.limits.max_connections {
            return (StatusCode::SERVICE_UNAVAILABLE, "too many connections").into_response();
        }
        let max = st.policy.cfg.limits.max_message_bytes;
        return ws.max_message_size(max).max_frame_size(max).on_upgrade(move |s| ws::handle(s, st));
    }
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).unwrap_or("");
    if accept.contains("application/nostr+json") {
        return ([(header::CONTENT_TYPE, "application/nostr+json"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], nip11(&st).to_string()).into_response();
    }
    // A browser opening the node's address lands on the read-only viewer.
    if st.policy.cfg.viewer.enabled && accept.contains("text/html") {
        return (StatusCode::SEE_OTHER, [(header::LOCATION, "/v/")]).into_response();
    }
    (StatusCode::OK, "agora relay\n").into_response()
}

/// Health check for operators and supervisors (systemd, containers). Public numbers only.
async fn health(State(st): State<AppState>) -> Response {
    let p = st.policy.clone();
    let r = tokio::task::spawn_blocking(move || -> rusqlite::Result<serde_json::Value> {
        let s = p.db.stats()?;
        let now = agora_proto::model::unix_now();
        Ok(serde_json::json!({ "events": s["events"], "blobs": s["blobs"], "db_bytes": p.db.db_bytes()?, "storage_full": p.storage_full(now) }))
    }).await;
    match r {
        Ok(Ok(mut v)) => {
            let c = &st.policy.cfg;
            v["status"] = "ok".into();
            v["version"] = env!("CARGO_PKG_VERSION").into();
            v["uptime_secs"] = st.started.elapsed().as_secs().into();
            v["media_bytes"] = st.media.bytes.load(Ordering::Relaxed).into();
            v["max_db_bytes"] = c.storage.max_db_mb.saturating_mul(1 << 20).into();
            v["max_media_bytes"] = c.storage.max_media_mb.saturating_mul(1 << 20).into();
            v["media"] = (c.media.enabled && st.media.worker.is_some()).into();
            v["connections"] = st.conns.load(Ordering::Relaxed).into();
            ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], v.to_string()).into_response()
        }
        _ => (StatusCode::SERVICE_UNAVAILABLE, "{\"status\":\"error\"}").into_response(),
    }
}

pub fn router(st: AppState) -> Router { router_with(st, None) }

/// The relay's routes, plus the read-only viewer at /v/ when given one.
pub fn router_with(st: AppState, viewer: Option<Arc<agora_viewer::Viewer>>) -> Router {
    let max_upload = st.policy.cfg.media.max_upload_bytes;
    let relay = Router::new()
        .route("/", get(root))
        .route("/health", get(health))
        .route("/upload", put(blossom::upload).layer(axum::extract::DefaultBodyLimit::max(max_upload)))
        .route("/:name", get(blossom::get_blob).head(blossom::get_blob).delete(blossom::delete_blob))
        .with_state(st);
    match viewer { Some(v) => agora_viewer::router(v).merge(relay), None => relay }
}

/// The viewer for this relay: reads this relay first (over loopback), then any
/// configured extra relays (through Tor if they aren't local).
pub fn make_viewer(cfg: &config::Config, own: std::net::SocketAddr) -> anyhow::Result<Arc<agora_viewer::Viewer>> {
    let v = &cfg.viewer;
    let host = if own.ip().is_unspecified() { if own.is_ipv4() { "127.0.0.1".to_string() } else { "[::1]".to_string() } } else if own.is_ipv6() { format!("[{}]", own.ip()) } else { own.ip().to_string() };
    let mut relays = vec![format!("ws://{host}:{}", own.port())];
    for r in &v.relays { if !relays.contains(r) { relays.push(r.clone()); } }
    let tor = match &v.tor_socks { Some(s) => Some(agora_net::TorSocks { proxy: s.parse().map_err(|_| anyhow::anyhow!("viewer.tor_socks: expected host:port"))? }), None => None };
    let vc = agora_viewer::ViewerConfig { relays, name: cfg.name.clone(), onion_url: v.onion_url.clone(), cache_secs: v.cache_secs, allow_indexing: v.allow_indexing, renders_per_sec: v.renders_per_sec, ..Default::default() };
    Ok(agora_viewer::Viewer::new(vc, Arc::new(agora_net::LoopbackOrTor { tor })))
}

/// Bind and serve until the process is killed. Prints "listening on <addr>" to stdout.
pub async fn serve(cfg: config::Config) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    let addr = listener.local_addr()?;
    let viewer = if cfg.viewer.enabled { Some(make_viewer(&cfg, addr)?) } else { None };
    if let (Some(v), Some(l)) = (&viewer, cfg.viewer.listen.clone()) {
        let vl = tokio::net::TcpListener::bind(&l).await?;
        println!("viewer listening on {}", vl.local_addr()?);
        let app = agora_viewer::standalone_router(v.clone());
        tokio::spawn(async move { let _ = axum::serve(vl, app).await; });
    }
    let hl = cfg.media.hashlist_dir.clone();
    let st = AppState::new(cfg)?;
    if let Some(dir) = hl {
        let db = st.policy.db.clone();
        tokio::spawn(async move {
            loop {
                let (db2, d2) = (db.clone(), dir.clone());
                match tokio::task::spawn_blocking(move || screening::import_dir(&db2, &d2)).await {
                    Ok(Ok(n)) if n > 0 => tracing::warn!("imported {n} new hash-list entries"),
                    Ok(Err(e)) => tracing::warn!("hash-list import failed: {e}"),
                    _ => {}
                }
                tokio::time::sleep(std::time::Duration::from_secs(600)).await;
            }
        });
    }
    println!("listening on {addr}");
    if viewer.is_some() { println!("viewer at http://{addr}/v/"); }
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    axum::serve(listener, router_with(st, viewer)).await?;
    Ok(())
}
