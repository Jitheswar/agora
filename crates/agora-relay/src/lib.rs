//! Agora relay: a NIP-01 relay and Blossom media server in one process.
//! Bind it to loopback and publish it as a Tor onion service (see docs/OPERATING.md).
pub mod blossom;
pub mod config;
pub mod db;
pub mod policy;
pub mod ratelimit;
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
}

impl AppState {
    pub fn new(cfg: config::Config) -> anyhow::Result<Self> {
        let db = db::Db::open(&cfg.data_dir)?;
        let media = Arc::new(blossom::MediaState::new(&cfg)?);
        let (live, _) = tokio::sync::broadcast::channel(4096);
        Ok(Self { policy: Arc::new(policy::Policy::new(cfg, db)), live, conns: Arc::new(AtomicUsize::new(0)), media })
    }
}

fn nip11(st: &AppState) -> serde_json::Value {
    let c = &st.policy.cfg;
    serde_json::json!({
        "name": c.name,
        "description": "Agora community relay (Nostr + Blossom).",
        "software": "agora-relay",
        "version": env!("CARGO_PKG_VERSION"),
        "supported_nips": [1, 9, 11, 13, 18, 22, 25, 56],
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
    let wants_info = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).map_or(false, |a| a.contains("application/nostr+json"));
    if wants_info {
        return ([(header::CONTENT_TYPE, "application/nostr+json"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], nip11(&st).to_string()).into_response();
    }
    (StatusCode::OK, "agora relay\n").into_response()
}

pub fn router(st: AppState) -> Router {
    let max_upload = st.policy.cfg.media.max_upload_bytes;
    Router::new()
        .route("/", get(root))
        .route("/upload", put(blossom::upload).layer(axum::extract::DefaultBodyLimit::max(max_upload)))
        .route("/:name", get(blossom::get_blob).head(blossom::get_blob).delete(blossom::delete_blob))
        .with_state(st)
}

/// Bind and serve until the process is killed. Prints "listening on <addr>" to stdout.
pub async fn serve(cfg: config::Config) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    let addr = listener.local_addr()?;
    let st = AppState::new(cfg)?;
    println!("listening on {addr}");
    axum::serve(listener, router(st)).await?;
    Ok(())
}
