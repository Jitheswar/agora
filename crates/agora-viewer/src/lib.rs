//! agora-viewer: a read-only public web viewer for Agora communities.
//!
//! Anyone sent a community, post or reply link can read it in a fresh browser:
//! no account, no app, no JavaScript, nothing loaded from another origin, no
//! cookies. Any `agora-relay` node can serve it (over its .onion address and,
//! optionally, a clearnet listener), so there is no central web gateway.
//!
//! Security model (docs/THREAT_MODEL.md, "Public web viewer"):
//! * Relays are untrusted. Every event comes through [agora_client::pool::Pool],
//!   which verifies ids and signatures and re-checks each event against the filter
//!   it was asked for; forged or altered events are dropped and the relay is
//!   flagged. Moderation (removals, bans), deletions and the community's adopted
//!   filter lists are evaluated here from signed events, exactly like the app.
//! * Output: every piece of untrusted text goes through [agora_client::html::esc]
//!   (HTML-escaped, control and BiDi characters stripped); titles and names are
//!   wrapped in <bdi>. Timestamps are clamped to "now" (relays can't post-date
//!   into the future) and shown coarsely. External links are text, never anchors;
//!   media is never loaded (the page says so and points to the app).
//! * Headers: strict CSP (no scripts, no forms, styles only from this origin,
//!   nothing else), no-referrer, no framing, no-store, no cookies, GET only.
//! * The viewer has no persistent state. It keeps verified events and rendered
//!   pages in memory (bounded) and limits how often it asks relays.
//! * Honesty: every page carries a banner saying whether it is being read over
//!   Tor (.onion) or the regular web, and how to read/join privately instead.
mod fetch;
mod render;

use agora_client::pool::{Pool, PoolOpts};
use agora_net::Transport;
use agora_proto::EventId;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use render::Exposure;

/// Viewer settings. Every field has a safe default.
#[derive(Clone, Debug)]
pub struct ViewerConfig {
    /// Relays to read from, in order of preference (the node's own relay first).
    pub relays: Vec<String>,
    /// Shown in the page header.
    pub name: String,
    /// This node's onion address (e.g. "http://abc….onion"), offered for anonymous reading.
    pub onion_url: Option<String>,
    pub pool: PoolOpts,
    /// How long a rendered page is reused (seconds).
    pub cache_secs: u64,
    /// Allow search engines to index pages (off: X-Robots-Tag noindex).
    pub allow_indexing: bool,
    /// Pages rendered from relays per second (cache hits don't count); beyond it: 503.
    pub renders_per_sec: u32,
    /// Max comments shown in a full thread.
    pub max_thread: usize,
}

impl Default for ViewerConfig {
    fn default() -> Self {
        Self {
            relays: vec![], name: "Agora".into(), onion_url: None,
            pool: PoolOpts { connect_timeout: Duration::from_secs(30), op_timeout: Duration::from_secs(45), max_backoff: Duration::from_secs(30), max_events_per_query: 20_000 },
            cache_secs: 15, allow_indexing: false, renders_per_sec: 20, max_thread: 2000,
        }
    }
}

/// A rendered page: status and HTML.
type Page = (StatusCode, String);
/// path -> (rendered at, page)
type PageCache = HashMap<String, (Instant, Arc<Page>)>;

pub struct Viewer {
    cfg: ViewerConfig,
    pool: Pool,
    /// One isolation token for all reads: they're about public content, never a user.
    iso: String,
    events: Mutex<fetch::EventCache>,
    communities: Mutex<HashMap<EventId, (Instant, Arc<fetch::Community>)>>,
    pages: Mutex<PageCache>,
    fetch_slots: tokio::sync::Semaphore,
    /// Token bucket for cache-miss renders: (last refill, tokens).
    bucket: Mutex<(Instant, f64)>,
}

const MAX_PAGES: usize = 512;

impl Viewer {
    pub fn new(cfg: ViewerConfig, transport: Arc<dyn Transport>) -> Arc<Self> {
        let pool = Pool::new(transport, cfg.pool.clone());
        Arc::new(Self {
            pool, iso: agora_client::keystore::isolation_token("v"), events: Default::default(), communities: Default::default(), pages: Default::default(),
            fetch_slots: tokio::sync::Semaphore::new(16), bucket: Mutex::new((Instant::now(), cfg.renders_per_sec.max(1) as f64)), cfg,
        })
    }
    pub fn config(&self) -> &ViewerConfig { &self.cfg }

    fn take_render_token(&self) -> bool {
        let rate = self.cfg.renders_per_sec.max(1) as f64;
        let mut g = self.bucket.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        g.1 = (g.1 + now.duration_since(g.0).as_secs_f64() * rate).min(rate * 2.0);
        g.0 = now;
        if g.1 >= 1.0 { g.1 -= 1.0; true } else { false }
    }

    /// Serve from the page cache, or render with `f` (rate-limited).
    async fn cached<F, Fut>(&self, key: String, f: F) -> Arc<Page>
    where F: FnOnce() -> Fut, Fut: std::future::Future<Output = Page> {
        let ttl = Duration::from_secs(self.cfg.cache_secs);
        if let Some((t, p)) = self.pages.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
            if t.elapsed() < ttl { return p.clone(); }
        }
        if !self.take_render_token() {
            return Arc::new((StatusCode::SERVICE_UNAVAILABLE, String::new()));
        }
        let page = Arc::new(f().await);
        // Only successful pages are reused; a relay hiccup shouldn't stick.
        if page.0 == StatusCode::OK {
            let mut g = self.pages.lock().unwrap_or_else(|e| e.into_inner());
            if g.len() >= MAX_PAGES { g.retain(|_, (t, _)| t.elapsed() < ttl); if g.len() >= MAX_PAGES { g.clear(); } }
            g.insert(key, (Instant::now(), page.clone()));
        }
        page
    }
}

/// The viewer's routes, all under /v (so a relay can serve them beside its own).
pub fn router(v: Arc<Viewer>) -> Router {
    Router::new()
        .route("/v", get(|| async { redirect("/v/") }))
        .route("/v/", get(index))
        .route("/v/style.css", get(css))
        .route("/v/c/:id", get(community))
        .route("/v/c/:id/modlog", get(modlog))
        .route("/v/p/:id", get(thread))
        .route("/v/r/:id", get(reply))
        .route("/v/e/:id", get(any_event))
        .fallback(not_found)
        .layer(axum::middleware::map_response(harden))
        .with_state(v)
}

/// Router for a standalone viewer (no relay): / leads to the viewer.
pub fn standalone_router(v: Arc<Viewer>) -> Router {
    router(v).route("/", get(|| async { redirect("/v/") }))
}

fn redirect(to: &str) -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, HeaderValue::from_str(to).unwrap_or(HeaderValue::from_static("/v/")))]).into_response()
}

async fn harden(mut r: Response) -> Response {
    let h = r.headers_mut();
    let mut set = |k: header::HeaderName, v: &'static str| { h.insert(k, HeaderValue::from_static(v)); };
    set(header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'self'; img-src 'none'; media-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'");
    set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(header::REFERRER_POLICY, "no-referrer");
    set(header::X_FRAME_OPTIONS, "DENY");
    set(header::CACHE_CONTROL, "no-store");
    set(header::HeaderName::from_static("cross-origin-resource-policy"), "same-origin");
    set(header::HeaderName::from_static("cross-origin-opener-policy"), "same-origin");
    set(header::HeaderName::from_static("permissions-policy"), "camera=(), microphone=(), geolocation=(), interest-cohort=(), browsing-topics=()");
    h.remove(header::SET_COOKIE);
    r
}

fn exposure(h: &HeaderMap) -> Exposure {
    let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let host = host.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map_or(host, |(h, _)| h);
    if host.ends_with(".onion") { Exposure::Onion } else { Exposure::Web }
}

fn html(v: &Viewer, p: &Page) -> Response {
    if p.0 == StatusCode::SERVICE_UNAVAILABLE && p.1.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, [(header::RETRY_AFTER, "2")], "busy, try again in a moment\n").into_response();
    }
    let mut r = (p.0, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], p.1.clone()).into_response();
    if !v.cfg.allow_indexing { r.headers_mut().insert(header::HeaderName::from_static("x-robots-tag"), HeaderValue::from_static("noindex, nofollow")); }
    r
}

fn eid(s: &str) -> Option<EventId> { EventId::from_hex(s) }

async fn page_for<F, Fut>(v: &Arc<Viewer>, h: &HeaderMap, key: String, f: F) -> Response
where F: FnOnce(Exposure) -> Fut, Fut: std::future::Future<Output = Page> {
    let ex = exposure(h);
    let p = v.cached(format!("{ex:?}{key}"), || f(ex)).await;
    html(v, &p)
}

async fn index(State(v): State<Arc<Viewer>>, h: HeaderMap) -> Response {
    let v2 = v.clone();
    page_for(&v, &h, "/".into(), |ex| async move { render::index(&v2, ex).await }).await
}

async fn community(State(v): State<Arc<Viewer>>, h: HeaderMap, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(c) = eid(&id) else { return not_found(h).await };
    let sort = match q.get("sort").map(String::as_str) { Some("new") => "new", Some("top") => "top", _ => "hot" };
    let v2 = v.clone();
    page_for(&v, &h, format!("/c/{c}?{sort}"), |ex| async move { render::community(&v2, ex, c, sort).await }).await
}

async fn modlog(State(v): State<Arc<Viewer>>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(c) = eid(&id) else { return not_found(h).await };
    let v2 = v.clone();
    page_for(&v, &h, format!("/c/{c}/modlog"), |ex| async move { render::modlog(&v2, ex, c).await }).await
}

async fn thread(State(v): State<Arc<Viewer>>, h: HeaderMap, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(p) = eid(&id) else { return not_found(h).await };
    let focus = q.get("focus").and_then(|f| eid(f));
    let v2 = v.clone();
    page_for(&v, &h, format!("/p/{p}?{}", focus.map(|f| f.to_hex()).unwrap_or_default()), |ex| async move { render::thread(&v2, ex, p, focus).await }).await
}

async fn reply(State(v): State<Arc<Viewer>>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(r) = eid(&id) else { return not_found(h).await };
    let v2 = v.clone();
    page_for(&v, &h, format!("/r/{r}"), |ex| async move { render::reply(&v2, ex, r).await }).await
}

/// Generic permalink: redirects to the right page for whatever the id is.
async fn any_event(State(v): State<Arc<Viewer>>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(e) = eid(&id) else { return not_found(h).await };
    if !v.take_render_token() { return (StatusCode::SERVICE_UNAVAILABLE, [(header::RETRY_AFTER, "2")], "busy, try again in a moment\n").into_response(); }
    match v.get_ids(&[e]).await.get(&e).map(|e| e.kind) {
        Some(agora_proto::kinds::POST) => redirect(&format!("/v/p/{e}")),
        Some(agora_proto::kinds::COMMENT) => redirect(&format!("/v/r/{e}#reply")),
        Some(agora_proto::kinds::COMMUNITY_GENESIS) => redirect(&format!("/v/c/{e}")),
        _ => not_found(h).await,
    }
}

async fn not_found(h: HeaderMap) -> Response {
    let body = render::shell("Not found", exposure(&h), None, "<div class=card><h2>Not found</h2><p>There's nothing at this address. <a href=\"/v/\">Communities on this server</a></p></div>");
    (StatusCode::NOT_FOUND, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response()
}

async fn css() -> Response {
    ([(header::CONTENT_TYPE, "text/css")], render::CSS).into_response()
}
