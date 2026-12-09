//! `agora ui`: a local, loopback-only web interface (no JavaScript).
//!
//! Security model (see docs/THREAT_MODEL.md, "Local web UI"):
//! * Listens on 127.0.0.1 only. Every request needs this run's session cookie,
//!   obtained once through /login?t=<random token> printed on the terminal.
//! * The Host header must be 127.0.0.1:<port> or localhost:<port>, so DNS-rebinding
//!   pages can't talk to the UI.
//! * Every POST needs a CSRF token and a same-origin (or absent) Origin header.
//! * Strict CSP: no scripts at all; images, media and styles only from this origin;
//!   forms only to this origin; no framing. Referrer-Policy: no-referrer.
//! * The browser never touches the network: media is fetched by the client over
//!   Tor (hash-verified) and served from this origin. External links are shown as
//!   text to copy into Tor Browser, never as clickable links or embeds.
use agora_client::links::SafeLink;
use agora_client::theme::strip_controls;
use agora_client::store::Store;
use agora_client::Agora;
use agora_core::rank::Sort;
use agora_proto::model::{self, Charter, ModActionKind, ModTarget, ReportReason};
use agora_proto::{EventId, PubKey};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

mod product;

type F = HashMap<String, String>;
/// sha256 -> verified blob, plus total bytes held.
type MediaCache = (HashMap<String, Arc<Vec<u8>>>, usize);

pub struct Ui {
    /// None until the user creates or unlocks their store in the browser.
    a: tokio::sync::Mutex<Option<Agora>>,
    /// Where the store lives and how to open it (first-run / unlock / restore).
    boot: Boot,
    /// Tor bootstrap progress 0..=100 (100 when using an existing Tor or loopback).
    tor_pct: std::sync::atomic::AtomicU8,
    token: String,
    csrf: String,
    port: u16,
    persona: AtomicU32,
    cache: std::sync::Mutex<MediaCache>,
}

const MEDIA_CACHE_BYTES: usize = 64 << 20;
const MAX_UPLOAD: usize = 50 << 20;

fn rand_hex() -> String {
    let mut b = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    hex::encode(b)
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// HTML-escape after removing terminal/control characters.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in strip_controls(s).chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

fn short(h: &str) -> &str { &h[..10.min(h.len())] }

fn ago(ts: u64) -> String {
    let d = model::unix_now().saturating_sub(ts);
    match d {
        0..=59 => "just now".into(),
        60..=3599 => format!("{}m ago", d / 60),
        3600..=86_399 => format!("{}h ago", d / 3600),
        _ => format!("{}d ago", d / 86_400),
    }
}

struct UiErr(StatusCode, String);
impl<E: std::fmt::Display> From<E> for UiErr {
    fn from(e: E) -> Self { UiErr(StatusCode::BAD_REQUEST, e.to_string()) }
}
impl IntoResponse for UiErr {
    fn into_response(self) -> Response {
        (self.0, Html(shell("Error", "", &format!("<div class=card><h2>Something went wrong</h2><p class=err>{}</p><p><a href=\"/\">Home</a></p></div>", esc(&self.1))))).into_response()
    }
}
type R = Result<Response, UiErr>;
fn bad(s: &str) -> UiErr { UiErr(StatusCode::BAD_REQUEST, s.into()) }

fn eid(s: &str) -> Result<EventId, UiErr> { EventId::from_hex(s).ok_or_else(|| UiErr(StatusCode::NOT_FOUND, "bad id".into())) }
fn field<'a>(f: &'a F, k: &str) -> &'a str { f.get(k).map(String::as_str).unwrap_or("") }

/// Only same-site relative redirects (no "//host" or scheme).
fn back(f: &F) -> Redirect {
    let b = field(f, "back");
    if b.starts_with('/') && !b.starts_with("//") && !b.contains('\\') && !b.chars().any(|c| c.is_control()) { Redirect::to(b) } else { Redirect::to("/") }
}

fn shell(title: &str, nav: &str, body: &str) -> String {
    format!(concat!("<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">",
        "<meta name=referrer content=no-referrer><title>{} · Agora</title><link rel=stylesheet href=\"/style.css\"><link rel=stylesheet href=\"/theme.css\"></head><body>",
        "<header><a class=brand href=\"/\">agora</a>{}</header><main>{}</main></body></html>"), esc(title), nav, body)
}

/// How the UI opens or creates the store.
pub struct Boot { pub store: std::path::PathBuf, pub opts: agora_client::Options }

impl Ui {
    /// The unlocked client, or 503 if the store is still locked.
    async fn app(&self) -> Result<tokio::sync::MappedMutexGuard<'_, Agora>, UiErr> {
        let g = self.a.lock().await;
        tokio::sync::MutexGuard::try_map(g, |o| o.as_mut()).map_err(|_| UiErr(StatusCode::SERVICE_UNAVAILABLE, "Agora is locked: open it with your passphrase first.".into()))
    }
    fn tor(&self) -> u8 { self.tor_pct.load(Ordering::Relaxed) }
    fn csrf(&self) -> String { format!("<input type=hidden name=csrf value=\"{}\">", self.csrf) }

    /// A one-button form posting to 'action' with hidden fields.
    fn button(&self, action: &str, fields: &[(&str, &str)], label: &str, class: &str) -> String {
        let mut s = format!("<form class=inline method=post action=\"{action}\">{}", self.csrf());
        for (k, v) in fields { s.push_str(&format!("<input type=hidden name=\"{k}\" value=\"{}\">", esc(v))); }
        s.push_str(&format!("<button class=\"{class}\">{label}</button></form>"));
        s
    }

    async fn page(&self, title: &str, body: String) -> Response {
        let g = self.a.lock().await;
        let Some(a) = g.as_ref() else { drop(g); return Html(shell(title, "", &body)).into_response(); };
        let cur = self.persona.load(Ordering::Relaxed);
        let mut opts = String::new();
        for p in a.personas() {
            opts.push_str(&format!("<option value={}{}>{}{} ({})</option>", p.index, if p.index == cur { " selected" } else { "" }, esc(&p.label), if p.burner { " · burner" } else { "" }, short(&p.pubkey.to_hex())));
        }
        let pending = a.outbox_len();
        drop(g);
        let tor = self.tor();
        let status = if tor < 100 { format!("<span class=warn title=\"You can read what is on this device; posts are sent when the private connection is ready\">connecting privately… {tor}%</span>") } else { String::new() };
        let nav = format!(concat!("<nav><a href=\"/\">Communities</a><a href=\"/discover\">Discover</a><a href=\"/search\">Search</a><a href=\"/saved\">Saved</a><a href=\"/settings\">Settings</a>",
            "<form class=inline method=post action=\"/persona\">{}<input type=hidden name=back value=\"/\"><select name=persona aria-label=persona>{}</select><button>use</button></form>",
            "<form class=inline method=post action=\"/sync\">{}<input type=hidden name=back value=\"/\"><button title=\"fetch new posts over Tor\">sync</button></form>{}{}</nav>"),
            self.csrf(), opts, self.csrf(), if pending > 0 { format!("<span class=warn>{pending} waiting to send</span>") } else { String::new() }, status);
        Html(shell(title, &nav, &body)).into_response()
    }

    fn me(&self) -> u32 { self.persona.load(Ordering::Relaxed) }
}

pub fn router(ui: Arc<Ui>) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/style.css", get(css))
        .route("/theme.css", get(theme_css))
        .route("/plugin", post(plugin_add).layer(DefaultBodyLimit::max(2 << 20)))
        .route("/plugin/remove", post(plugin_remove))
        .route("/login", get(login))
        .route("/c/:id", get(community))
        .route("/c/:id/modlog", get(modlog))
        .route("/c/:id/queue", get(queue))
        .route("/c/:id/appeals", get(appeals))
        .route("/p/:id", get(show_post))
        .route("/m/:post/:idx", get(media))
        .route("/saved", get(saved))
        .route("/settings", get(settings))
        .route("/join", post(join))
        .route("/create", post(create))
        .route("/post", post(new_post).layer(DefaultBodyLimit::max(MAX_UPLOAD + (1 << 20))))
        .route("/comment", post(comment))
        .route("/vote", post(vote))
        .route("/save", post(save))
        .route("/unsave", post(unsave))
        .route("/repost", post(repost))
        .route("/report", post(report))
        .route("/delete", post(delete))
        .route("/mod", post(moderate))
        .route("/appeal", post(appeal))
        .route("/sync", post(sync))
        .route("/persona", post(persona))
        .route("/persona/new", post(persona_new))
        .route("/settings", post(settings_save))
        .merge(product::routes(Router::new()))
        .layer(middleware::from_fn_with_state(ui.clone(), guard))
        .with_state(ui)
}

/// Host check, session cookie, CSRF origin check, and security headers on every response.
async fn guard(State(ui): State<Arc<Ui>>, req: Request, next: Next) -> Response {
    let h = req.headers();
    let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let p = ui.port;
    if host != format!("127.0.0.1:{p}") && host != format!("localhost:{p}") {
        return (StatusCode::FORBIDDEN, "bad host").into_response();
    }
    let path = req.uri().path().to_string();
    if path != "/login" && path != "/style.css" && path != "/theme.css" {
        let cookie_name = format!("agora_{p}=");
        let ok = h.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).map(str::trim)
            .any(|c| c.strip_prefix(&cookie_name).is_some_and(|t| ct_eq(t, &ui.token)));
        if !ok { return (StatusCode::UNAUTHORIZED, "open the login link printed by 'agora ui'").into_response(); }
        // Locked or first run: everything except the start pages leads to them.
        if !path.starts_with("/start") && req.method() == Method::GET && ui.a.lock().await.is_none() {
            return harden(Redirect::to("/start").into_response());
        }
    }
    if req.method() == Method::POST {
        if let Some(o) = h.get(header::ORIGIN) {
            let o = o.to_str().unwrap_or("");
            if o != format!("http://127.0.0.1:{p}") && o != format!("http://localhost:{p}") { return (StatusCode::FORBIDDEN, "cross-origin request").into_response(); }
        }
        // Urlencoded forms are CSRF-checked here; multipart (uploads) in its handler.
        let is_form = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"));
        if is_form {
            let (parts, body) = req.into_parts();
            let Ok(bytes) = axum::body::to_bytes(body, 1 << 20).await else { return (StatusCode::PAYLOAD_TOO_LARGE, "too large").into_response() };
            let f: F = serde_urlencoded::from_bytes(&bytes).unwrap_or_default();
            if !ct_eq(field(&f, "csrf"), &ui.csrf) { return (StatusCode::FORBIDDEN, "missing or bad CSRF token").into_response(); }
            let req = Request::from_parts(parts, Body::from(bytes));
            return harden(next.run(req).await);
        } else if !h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|c| c.starts_with("multipart/form-data")) {
            return (StatusCode::UNSUPPORTED_MEDIA_TYPE, "bad form").into_response();
        }
    }
    harden(next.run(req).await)
}

fn harden(mut r: Response) -> Response {
    let h = r.headers_mut();
    let set = |h: &mut HeaderMap, k: header::HeaderName, v: &'static str| { if !h.contains_key(&k) { h.insert(k, HeaderValue::from_static(v)); } };
    set(h, header::CONTENT_SECURITY_POLICY, "default-src 'none'; img-src 'self'; media-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
    set(h, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(h, header::REFERRER_POLICY, "no-referrer");
    set(h, header::X_FRAME_OPTIONS, "DENY");
    set(h, header::CACHE_CONTROL, "no-store");
    set(h, header::HeaderName::from_static("cross-origin-resource-policy"), "same-origin");
    set(h, header::HeaderName::from_static("cross-origin-opener-policy"), "same-origin");
    set(h, header::HeaderName::from_static("permissions-policy"), "camera=(), microphone=(), geolocation=(), interest-cohort=()");
    r
}

async fn css() -> Response { ([(header::CONTENT_TYPE, "text/css")], CSS).into_response() }

const THEMES: &[(&str, &str)] = &[
    ("auto", ""),
    ("light", ":root{--bg:#f6f7f9;--card:#fff;--fg:#1c1e21;--muted:#6b7280;--accent:#3b5bdb;--line:#e5e7eb}"),
    ("dark", ":root{--bg:#121417;--card:#1b1e23;--fg:#e6e8eb;--muted:#9aa1ab;--accent:#91a7ff;--line:#2b3037}"),
    ("contrast", ":root{--bg:#000;--card:#000;--fg:#fff;--muted:#e0e0e0;--accent:#ffd400;--up:#ff8c00;--down:#7fbfff;--warn:#ff5c5c;--line:#fff}a{text-decoration:underline}"),
    ("sepia", ":root{--bg:#f4ecd8;--card:#fbf5e6;--fg:#3b2f1e;--muted:#7a6a52;--accent:#8b4513;--line:#e0d3b8}"),
];

/// "#rrggbb" only: nothing else reaches the stylesheet.
fn valid_accent(s: &str) -> bool { s.len() == 7 && s.starts_with('#') && s[1..].bytes().all(|b| b.is_ascii_hexdigit()) }

/// The user's theme as a same-origin stylesheet (CSP forbids inline styles).
async fn theme_css(State(ui): State<Arc<Ui>>, headers: HeaderMap) -> Response {
    // Unauthenticated callers (no cookie) just get the default look.
    let p = ui.port;
    let authed = headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).map(str::trim)
        .any(|c| c.strip_prefix(&format!("agora_{p}=")).is_some_and(|t| ct_eq(t, &ui.token)));
    let mut css = String::new();
    let g = ui.a.lock().await;
    if let (true, Some(a)) = (authed, g.as_ref()) {
        let s = &a.store.data.settings;
        css.push_str(THEMES.iter().find(|t| t.0 == s.web_theme).map(|t| t.1).unwrap_or(""));
        if let Some(acc) = s.web_accent.as_deref().filter(|a| valid_accent(a)) { css.push_str(&format!(":root{{--accent:{acc}}}")); }
    }
    ([(header::CONTENT_TYPE, "text/css"), (header::CACHE_CONTROL, "no-store")], css).into_response()
}

async fn plugin_add(State(ui): State<Arc<Ui>>, mut mp: Multipart) -> R {
    let (mut csrf, mut name, mut bytes) = (String::new(), String::from("plugin"), Vec::new());
    while let Some(f) = mp.next_field().await? {
        match f.name().unwrap_or("") {
            "csrf" => csrf = f.text().await?,
            "wasm" => { name = f.file_name().unwrap_or("plugin.wasm").to_string(); bytes = f.bytes().await?.to_vec(); }
            _ => {}
        }
    }
    if !ct_eq(&csrf, &ui.csrf) { return Err(UiErr(StatusCode::FORBIDDEN, "missing or bad CSRF token".into())); }
    if bytes.is_empty() { return Err(bad("choose a .wasm file")); }
    ui.app().await?.add_plugin_bytes(&name, &bytes)?;
    Ok(Redirect::to("/settings").into_response())
}

async fn plugin_remove(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let i: usize = field(&f, "i").parse().map_err(|_| bad("bad plugin"))?;
    ui.app().await?.remove_plugin(i)?;
    Ok(Redirect::to("/settings").into_response())
}

async fn login(State(ui): State<Arc<Ui>>, Query(q): Query<F>) -> Response {
    if !ct_eq(field(&q, "t"), &ui.token) { return (StatusCode::FORBIDDEN, "bad login token").into_response(); }
    let cookie = format!("agora_{}={}; HttpOnly; SameSite=Strict; Path=/", ui.port, ui.token);
    let next = q.get("next").map(String::as_str).filter(|n| n.starts_with('/') && !n.starts_with("//") && !n.contains('\\') && !n.chars().any(|c| c.is_control())).unwrap_or("/");
    (StatusCode::SEE_OTHER, [(header::SET_COOKIE, cookie), (header::LOCATION, next.to_string())]).into_response()
}

// ------------------------------------------------------------------ pages

async fn home(State(ui): State<Arc<Ui>>) -> R {
    let a = ui.app().await?;
    let mut b = String::from("<div class=card><h2>Your communities</h2>");
    let cs = a.joined_communities();
    if cs.is_empty() { b.push_str("<p class=muted>You haven't joined any communities yet. <a href=\"/discover\">Discover communities</a>, open an invite someone sent you, or start your own below.</p>"); }
    b.push_str("<ul class=list>");
    for (c, n) in cs { b.push_str(&format!("<li><a href=\"/c/{c}\">{}</a> <span class=muted>{}</span></li>", esc(&n), short(&c.to_hex()))); }
    b.push_str("</ul></div>");
    drop(a);
    b.push_str(&format!(concat!("<div class=card><h3>Join a community</h3><form method=post action=\"/join\">{}",
        "<label>Community id<input name=id required pattern=\"[0-9a-f]{{64}}\" placeholder=\"64 hex characters\"></label>",
        "<label>Server address<input name=relay required placeholder=\"ws://….onion\"></label><button>Join</button></form></div>",
        "<details class=card><summary>Start a new community</summary><form method=post action=\"/create\">{}",
        "<label>Name<input name=name required maxlength=80></label><label>About<textarea name=about rows=2></textarea></label>",
        "<label>Rules<textarea name=rules rows=3></textarea></label>",
        "<label>Servers (one per line)<textarea name=relays rows=2 required placeholder=\"ws://….onion\"></textarea></label>",
        "<label>Media servers (one per line)<textarea name=media rows=2 placeholder=\"http://….onion\"></textarea></label>",
        "<button>Create</button></form></details>"), ui.csrf(), ui.csrf()));
    Ok(ui.page("Communities", b).await)
}

fn parse_sort(s: &str) -> Sort { s.parse().unwrap_or(Sort::Hot) }

fn link_html(l: &SafeLink) -> String {
    format!("<div class=link>🔗 <code>{}</code>{}<br><span class=muted>Not opened automatically. Copy it into Tor Browser if you trust <b>{}</b>.</span></div>",
        esc(&l.url), if l.suspicious { " <span class=warn>lookalike or raw-IP host!</span>" } else { "" }, esc(&l.host))
}

async fn community(State(ui): State<Arc<Ui>>, Path(id): Path<String>, Query(q): Query<F>) -> R {
    let c = eid(&id)?;
    let sort_s = q.get("sort").cloned().unwrap_or_else(|| "hot".into());
    let sort = parse_sort(&sort_s);
    let mut a = ui.app().await?;
    let st = a.community_state(&c)?;
    let items = a.feed(&c, sort, 50)?;
    let data_saver = a.store.data.settings.data_saver;
    let text_only = a.store.data.settings.text_only;
    let acting = a.persona_for(&c, ui.me());
    let persona_names: Vec<(u32, String, bool)> = a.personas().into_iter().map(|p| (p.index, p.label, p.burner)).collect();
    let own_identity = a.store.data.communities.get(&c).and_then(|j| j.persona).is_some();
    let ignore_lists = a.store.data.communities.get(&c).is_some_and(|j| j.ignore_charter_lists);
    drop(a);
    let here = format!("/c/{c}?sort={}", esc(&sort_s));
    let mut b = format!("<div class=card><h1>{}</h1><p>{}</p><details><summary>Rules &amp; moderators</summary><pre>{}</pre><p class=muted>{} moderators, {} needed to change the charter · <a href=\"/c/{c}/modlog\">public mod log</a> · <a href=\"/c/{c}/queue\">report queue</a> · <a href=\"/c/{c}/appeals\">appeals</a></p></details></div>",
        esc(&st.charter.name), esc(&st.charter.about), esc(&st.charter.rules), st.charter.mods.len(), st.charter.threshold);
    let acting_name = persona_names.iter().find(|p| p.0 == acting).map(|p| format!("{}{}", p.1, if p.2 { " (burner)" } else { "" })).unwrap_or_default();
    b.push_str(&format!("<div class=card><p>You post here as <b>{}</b>{}. ", esc(&acting_name), if own_identity { " — a separate identity used only in this community" } else { "" }));
    if own_identity { b.push_str(&ui.button("/identity", &[("community", &c.to_hex()), ("mode", "shared"), ("back", &here)], "use my main identity here", "")); }
    else {
        b.push_str(&ui.button("/identity", &[("community", &c.to_hex()), ("mode", "separate"), ("back", &here)], "use a separate identity here", ""));
        b.push_str(&ui.button("/identity", &[("community", &c.to_hex()), ("mode", "burner"), ("back", &here)], "separate burner identity", ""));
    }
    b.push_str(&format!(" <a class=btn href=\"/c/{c}/invite\">Invite people</a></p><p class=muted>Separate identities can't be linked to each other by anyone. A burner is never in your backups: lose this device and it is gone.</p>"));
    if st.charter.lists.is_empty() { b.push_str("</div>"); } else {
        b.push_str(&format!("<p class=muted>The moderators adopted {} shared filter list{} for this community. ", st.charter.lists.len(), if st.charter.lists.len() == 1 { "" } else { "s" }));
        b.push_str(&ui.button("/charter-lists", &[("community", &c.to_hex()), ("ignore", if ignore_lists { "" } else { "1" }), ("back", &here)], if ignore_lists { "apply them again" } else { "don't apply them for me" }, ""));
        b.push_str("</p></div>");
    }
    b.push_str("<div class=tabs>");
    for s in ["hot", "best", "top", "rising", "new"] {
        b.push_str(&format!("<a class=\"{}\" href=\"/c/{c}?sort={s}\">{s}</a>", if s == sort_s { "on" } else { "" }));
    }
    b.push_str("</div>");
    if items.is_empty() { b.push_str("<div class=card><p class=muted>No posts yet. Press <b>sync</b> to fetch, or write the first one below.</p></div>"); }
    for (n, f) in items.iter().enumerate() {
        let pid = f.post.id.to_hex();
        let thumb = match f.post.media.iter().position(|m| m.mime.starts_with("image/")) {
            Some(i) if !data_saver && !text_only && !f.removed && f.label.is_none() => format!("<a href=\"/p/{pid}\"><img class=thumb alt=\"\"{} src=\"/m/{pid}/{i}\"></a>", if n < 6 { "" } else { " loading=lazy" }),
            _ => String::new(),
        };
        let mut meta = format!("{} · {} comments", ago(f.post.created_at), f.comments);
        if let Some((_, _, from)) = f.via { meta.push_str(&format!(" · crossposted from {}", short(&from.to_hex()))); }
        if !f.post.media.is_empty() { meta.push_str(&format!(" · {} {}", f.post.media.len(), if data_saver { "media (data saver)" } else { "media" })); }
        if let Some(l) = &f.link { meta.push_str(&format!(" · {}{}", esc(&l.host), if l.suspicious { " ⚠" } else { "" })); }
        if f.multiplier > 1.0 { meta.push_str(" · <span title=\"your feed rules or plugins\">↑ boosted by you</span>"); }
        if f.multiplier < 1.0 { meta.push_str(" · <span title=\"your feed rules or plugins\">↓ demoted by you</span>"); }
        if let Some(l) = &f.label { meta.push_str(&format!(" · <span class=warn>⚠ {}</span>", esc(l))); }
        b.push_str(&format!("<article class=\"item{}\"><div class=votes>{}<span class=score>{:.0}</span>{}</div>{thumb}<div><a class=title href=\"/p/{pid}\">{}</a>{}{}<div class=muted>{meta}</div></div></article>",
            if f.removed { " removed" } else { "" },
            ui.button("/vote", &[("target", &pid), ("dir", "1"), ("back", &here)], "▲", "up"), f.score,
            ui.button("/vote", &[("target", &pid), ("dir", "-1"), ("back", &here)], "▼", "down"),
            esc(&f.post.title), if f.removed { " <span class=warn>[removed]</span>" } else { "" }, if f.saved { " <span class=muted>★ saved</span>" } else { "" }));
    }
    b.push_str(&format!(concat!("<details class=card><summary>New post</summary><form method=post action=\"/post\" enctype=\"multipart/form-data\">{}",
        "<input type=hidden name=community value=\"{}\"><label>Title<input name=title required maxlength=300></label>",
        "<label>Text<textarea name=body rows=5></textarea></label><label>Link (optional)<input name=link placeholder=\"https://…\"></label>",
        "{}",
        "<button>Post</button></form></details>"), ui.csrf(), c, if text_only { "<p class=muted>Text-only mode is on: attachments are off.</p>".to_string() } else { concat!("<label>Images / GIF / MP4 video (optional; location and camera data are removed before upload)<input type=file name=image multiple accept=\"image/png,image/jpeg,image/gif,image/webp,video/mp4\"></label>",
        "<label class=row><input type=checkbox name=strip_audio value=1> Remove sound from videos (strongest privacy: no voice, no hidden audio data)</label>").to_string() }));
    Ok(ui.page(&st.charter.name, b).await)
}

async fn show_post(State(ui): State<Arc<Ui>>, Path(id): Path<String>) -> R {
    let pid = eid(&id)?;
    let a = ui.app().await?;
    let ev = a.store.get(&pid).ok_or_else(|| UiErr(StatusCode::NOT_FOUND, "post not found (sync first?)".into()))?.ev.clone();
    let p = model::parse_post(&ev)?;
    let c = p.community;
    let st = a.community_state(&c)?;
    let (_, ms) = a.moderation(&c)?;
    let thread = a.thread(&pid)?;
    let mine: Vec<PubKey> = a.personas().iter().map(|x| x.pubkey).collect();
    let acting = a.persona_for(&c, ui.me());
    let me_pk = a.personas().into_iter().find(|x| x.index == acting).map(|x| x.pubkey);
    let is_mod = me_pk.is_some_and(|k| st.charter.mods.contains(&k));
    let saved = a.store.data.saved.iter().any(|s| s.0 == pid);
    let data_saver = a.store.data.settings.data_saver;
    let text_only = a.store.data.settings.text_only;
    let label = if mine.contains(&p.author) { None } else { a.label_state().verdict(Some(&c), &pid, &p.author, &[]).map(|v| agora_client::app::label_text(&v)) };
    let muted = a.store.data.muted.contains(&p.author);
    let joined = a.joined_communities();
    let show_removed = a.store.data.settings.show_removed;
    drop(a);
    let here = format!("/p/{pid}");
    let removed = ms.is_hidden(&pid, &p.author);
    let hex = pid.to_hex();
    let mut b = format!("<div class=card><p class=muted><a href=\"/c/{c}\">{}</a> · by {}{} · {}</p><h1>{}</h1>",
        esc(&st.charter.name), short(&p.author.to_hex()), if mine.contains(&p.author) { " (you)" } else { "" }, ago(p.created_at), esc(&p.title));
    if removed { b.push_str("<p class=warn>Removed by the moderators. See the mod log; the author can appeal.</p>"); }
    if let Some(l) = &label { b.push_str(&format!("<p class=warn>⚠ {} — from a list you subscribe to.</p>", esc(l))); }
    if !removed || show_removed {
        if let Some(l) = p.link.as_deref().and_then(agora_client::links::sanitize) { b.push_str(&link_html(&l)); }
        if text_only && !p.media.is_empty() { b.push_str(&format!("<p class=muted>{} image/video not shown: text-only mode is on.</p>", p.media.len())); }
        for (i, m) in p.media.iter().enumerate().filter(|_| !text_only) {
            let src = format!("/m/{hex}/{i}");
            if data_saver {
                b.push_str(&format!("<p><a class=btn href=\"{src}?load=1\">Load {} ({} KB) — data saver is on</a></p>", esc(&m.mime), m.size / 1024));
            } else if m.mime == "video/mp4" {
                b.push_str(&format!("<video controls preload=none src=\"{src}\"></video>"));
            } else if m.mime.starts_with("image/") {
                let dim = m.dim.map(|(w, h)| format!(" width={w} height={h}")).unwrap_or_default();
                b.push_str(&format!("<img alt=\"\" src=\"{src}\"{dim}>"));
            }
        }
        b.push_str(&format!("<div class=body>{}</div>", esc(&p.body).replace('\n', "<br>")));
        b.push_str(&agora_links(&ui, &p.body));
    }
    // actions
    b.push_str("<div class=actions>");
    b.push_str(&ui.button("/vote", &[("target", &hex), ("dir", "1"), ("back", &here)], "▲ upvote", "up"));
    b.push_str(&ui.button("/vote", &[("target", &hex), ("dir", "-1"), ("back", &here)], "▼ downvote", "down"));
    b.push_str(&if saved { ui.button("/unsave", &[("id", &hex), ("back", &here)], "★ unsave", "") } else { ui.button("/save", &[("id", &hex), ("back", &here)], "☆ save", "") });
    if mine.contains(&p.author) { b.push_str(&delete_form(&ui, &hex, &format!("/c/{c}"))); }
    else { b.push_str(&ui.button("/mute", &[("key", &p.author.to_hex()), ("back", &here), ("undo", if muted { "1" } else { "" })], if muted { "unmute author" } else { "mute author" }, "")); }
    b.push_str("</div>");
    let mut opts = String::new();
    for (jc, n) in &joined { opts.push_str(&format!("<option value=\"{jc}\"{}>{}</option>", if *jc == c { " selected" } else { "" }, esc(n))); }
    b.push_str(&format!("<details><summary>Repost / crosspost</summary><form method=post action=\"/repost\">{}<input type=hidden name=id value=\"{hex}\"><input type=hidden name=back value=\"{here}\"><select name=to>{opts}</select><button>Repost</button></form></details>", ui.csrf()));
    b.push_str(&report_form(&ui, &hex, &here));
    if is_mod {
        b.push_str("<div class=modbar>moderator: ");
        let (act, lbl) = if removed { ("reinstate", "reinstate post") } else { ("remove", "remove post") };
        b.push_str(&ui.button("/mod", &[("community", &c.to_hex()), ("action", act), ("target", &hex), ("back", &here)], lbl, "danger"));
        let banned = ms.banned.contains(&p.author);
        b.push_str(&ui.button("/mod", &[("community", &c.to_hex()), ("action", if banned { "unban" } else { "ban" }), ("target", &p.author.to_hex()), ("back", &here)], if banned { "unban author" } else { "ban author" }, "danger"));
        b.push_str("</div>");
    }
    b.push_str("</div>");
    b.push_str(&format!("<div class=card><form method=post action=\"/comment\">{}<input type=hidden name=parent value=\"{hex}\"><input type=hidden name=back value=\"{here}\"><label>Add a comment<textarea name=body rows=3 required></textarea></label><button>Comment</button></form></div>", ui.csrf()));
    b.push_str("<div class=card>");
    if thread.is_empty() { b.push_str("<p class=muted>No comments yet.</p>"); }
    for n in &thread {
        let nid = n.id.to_hex();
        b.push_str(&format!("<div class=\"comment d{}{}\"><div class=muted>{}{} · {} · {:+.1}</div><div>{}</div><div class=actions>{}{}<details><summary>reply</summary><form method=post action=\"/comment\">{}<input type=hidden name=parent value=\"{nid}\"><input type=hidden name=back value=\"{here}\"><textarea name=body rows=2 required></textarea><button>Reply</button></form></details>{}{}</div></div>",
            n.depth.min(8), if n.removed { " removed" } else { "" }, short(&n.author.to_hex()), if mine.contains(&n.author) { " (you)" } else { "" }, ago(n.created_at), n.score, esc(&n.body).replace('\n', "<br>"),
            ui.button("/vote", &[("target", &nid), ("dir", "1"), ("back", &here)], "▲", "up"),
            ui.button("/vote", &[("target", &nid), ("dir", "-1"), ("back", &here)], "▼", "down"),
            ui.csrf(),
            if is_mod { ui.button("/mod", &[("community", &c.to_hex()), ("action", if n.removed { "reinstate" } else { "remove" }), ("target", &nid), ("back", &here)], if n.removed { "reinstate" } else { "remove" }, "danger") } else { String::new() },
            if mine.contains(&n.author) { delete_form(&ui, &nid, &here) } else { String::new() }));
    }
    b.push_str("</div>");
    Ok(ui.page(&p.title, b).await)
}

/// Delete, with an honest explanation of what deletion can and cannot do.
fn delete_form(ui: &Ui, id: &str, back: &str) -> String {
    format!(concat!("<details class=inline><summary>delete</summary><p class=muted>Deleting asks every server of this community to remove it, and servers that follow the protocol stop serving it at once. ",
        "It can't un-send it: people who already saw or saved it, and servers that ignore deletions, may keep a copy.</p>{}</details>"),
        ui.button("/delete", &[("id", id), ("back", back)], "delete it", "danger"))
}

/// agora:// links in a post become buttons that open them inside Agora (never fetched automatically).
fn agora_links(ui: &Ui, body: &str) -> String {
    let mut s = String::new();
    for l in agora_proto::social::AgoraLink::find_in(body) {
        let label = match &l { agora_proto::social::AgoraLink::Community { id, .. } => format!("community {}", short(&id.to_hex())), agora_proto::social::AgoraLink::Invite(_) => "invite".into() };
        s.push_str(&ui.button("/open", &[("link", &l.to_uri())], &format!("open {label} in Agora"), ""));
    }
    s
}

fn report_form(ui: &Ui, target: &str, here: &str) -> String {
    format!(concat!("<details><summary>Report</summary><form method=post action=\"/report\">{}<input type=hidden name=id value=\"{}\"><input type=hidden name=back value=\"{}\">",
        "<select name=reason><option>spam</option><option>illegal</option><option>harassment</option><option>offtopic</option><option>other</option></select>",
        "<input name=text placeholder=\"details (optional)\"><button>Send report</button></form><p class=muted>Reports cost a little proof-of-work and are weighed by trust, so floods don't work.</p></details>"),
        ui.csrf(), target, here)
}

async fn media(State(ui): State<Arc<Ui>>, Path((post, idx)): Path<(String, usize)>, Query(q): Query<F>) -> R {
    let pid = eid(&post)?;
    let a = ui.app().await?;
    let ev = a.store.get(&pid).ok_or_else(|| bad("unknown post"))?.ev.clone();
    let p = model::parse_post(&ev)?;
    let m = p.media.get(idx).ok_or_else(|| bad("no such media"))?.clone();
    let cached = ui.cache.lock().unwrap_or_else(|e| e.into_inner()).0.get(&m.sha256).cloned();
    let bytes = match cached {
        Some(b) => b,
        None => {
            let b = if q.get("load").is_some_and(|v| v == "1") { a.fetch_media_now(&p.community, &m).await? } else { a.fetch_media(&p.community, &m).await? };
            let b = Arc::new(b);
            let mut c = ui.cache.lock().unwrap_or_else(|e| e.into_inner());
            if c.1 + b.len() > MEDIA_CACHE_BYTES { c.0.clear(); c.1 = 0; }
            if b.len() <= MEDIA_CACHE_BYTES { c.1 += b.len(); c.0.insert(m.sha256.clone(), b.clone()); }
            b
        }
    };
    drop(a);
    let allowed = ["image/png", "image/jpeg", "image/gif", "image/webp", "video/mp4"];
    let ct = if allowed.contains(&m.mime.as_str()) { m.mime.clone() } else { "application/octet-stream".into() };
    let mut r = Response::new(Body::from(bytes.as_ref().clone()));
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_str(&ct).map_err(|_| bad("mime"))?);
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; sandbox"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, max-age=3600"));
    if ct == "application/octet-stream" { h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment")); }
    Ok(r)
}

async fn modlog(State(ui): State<Arc<Ui>>, Path(id): Path<String>) -> R {
    let c = eid(&id)?;
    let a = ui.app().await?;
    let st = a.community_state(&c)?;
    let log = a.modlog(&c)?;
    let mine: Vec<PubKey> = a.personas().iter().map(|x| x.pubkey).collect();
    let author_of = |e: &EventId| a.store.get(e).map(|x| x.ev.pubkey);
    let mut b = format!("<div class=card><h2>Mod log · <a href=\"/c/{c}\">{}</a></h2><p class=muted>Every moderator action is signed and public. “Countered” actions were overruled by another moderator; actions by removed moderators no longer count.</p><table><tr><th>when</th><th>action</th><th>target</th><th>moderator</th><th>status</th><th>reason</th><th></th></tr>", esc(&st.charter.name));
    for e in log.iter().rev() {
        let (t, affected) = match e.action.target { ModTarget::Event(x) => (format!("<a href=\"/p/{x}\">{}</a>", short(&x.to_hex())), author_of(&x)), ModTarget::Key(k) => (format!("user {}", short(&k.to_hex())), Some(k)) };
        let appeal = if affected.is_some_and(|k| mine.contains(&k)) && matches!(e.action.action, ModActionKind::Remove | ModActionKind::Ban) {
            format!("<details><summary>appeal</summary><form method=post action=\"/appeal\">{}<input type=hidden name=community value=\"{c}\"><input type=hidden name=action value=\"{}\"><input type=hidden name=back value=\"/c/{c}/modlog\"><textarea name=text rows=2 required></textarea><button>Send appeal</button></form></details>", ui.csrf(), e.action.id)
        } else { String::new() };
        b.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{t}</td><td>{}</td><td>{:?}</td><td>{}</td><td>{appeal}</td></tr>", ago(e.action.created_at), e.action.action.as_str(), short(&e.action.moderator.to_hex()), e.status, esc(&e.action.reason)));
    }
    b.push_str("</table></div>");
    drop(a);
    Ok(ui.page("Mod log", b).await)
}

async fn queue(State(ui): State<Arc<Ui>>, Path(id): Path<String>) -> R {
    let c = eid(&id)?;
    let a = ui.app().await?;
    let groups = a.mod_queue(&c)?;
    drop(a);
    let mut b = String::from("<div class=card><h2>Report queue</h2><p class=muted>Ordered by trust-weighted, cluster-dampened weight: a thousand bot reports count as at most one voice.</p><table><tr><th>weight</th><th>target</th><th>reports</th><th>voices</th><th>reasons</th></tr>");
    for g in groups {
        b.push_str(&format!("<tr><td>{:.2}</td><td><a href=\"/p/{}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td></tr>", g.weight, g.target, short(&g.target.to_hex()), g.raw, g.voices,
            esc(&g.reasons.iter().map(|r| format!("{}:{}", r.0.as_str(), r.1)).collect::<Vec<_>>().join(" "))));
    }
    b.push_str(&format!("</table><p><a href=\"/c/{c}\">back</a></p></div>"));
    Ok(ui.page("Report queue", b).await)
}

async fn appeals(State(ui): State<Arc<Ui>>, Path(id): Path<String>) -> R {
    let c = eid(&id)?;
    let a = ui.app().await?;
    let st = a.community_state(&c)?;
    let views = a.appeals(&c)?;
    let log = a.modlog(&c)?;
    let acting = a.persona_for(&c, ui.me());
    let me_pk = a.personas().into_iter().find(|x| x.index == acting).map(|x| x.pubkey);
    drop(a);
    let is_mod = me_pk.is_some_and(|k| st.charter.mods.contains(&k));
    let mut b = String::from("<div class=card><h2>Appeals</h2><table><tr><th>appeal</th><th>status</th><th>text</th><th></th></tr>");
    for v in views {
        let grant = if is_mod && matches!(v.status, agora_core::governance::AppealStatus::Pending) {
            log.iter().find(|e| e.action.id == v.appeal.action).map(|e| {
                let (act, target) = match e.action.target { ModTarget::Event(x) => ("reinstate", x.to_hex()), ModTarget::Key(k) => ("unban", k.to_hex()) };
                ui.button("/mod", &[("community", &c.to_hex()), ("action", act), ("target", &target), ("appeal", &v.appeal.id.to_hex()), ("back", &format!("/c/{c}/appeals"))], "grant", "")
            }).unwrap_or_default()
        } else { String::new() };
        b.push_str(&format!("<tr><td>{}</td><td>{:?}</td><td>{}</td><td>{grant}</td></tr>", short(&v.appeal.id.to_hex()), v.status, esc(&v.appeal.text)));
    }
    b.push_str(&format!("</table><p><a href=\"/c/{c}\">back</a></p></div>"));
    Ok(ui.page("Appeals", b).await)
}

async fn saved(State(ui): State<Arc<Ui>>) -> R {
    let a = ui.app().await?;
    let posts = a.saved_posts();
    drop(a);
    let mut b = String::from("<div class=card><h2>Saved posts</h2><p class=muted>Saved posts are private: they live only in your encrypted store and are never sent anywhere.</p><ul class=list>");
    if posts.is_empty() { b.push_str("<li class=muted>Nothing saved yet.</li>"); }
    for p in posts {
        b.push_str(&format!("<li><a href=\"/p/{}\">{}</a> {}</li>", p.id, esc(&p.title), ui.button("/unsave", &[("id", &p.id.to_hex()), ("back", "/saved")], "unsave", "")));
    }
    b.push_str("</ul></div>");
    Ok(ui.page("Saved", b).await)
}

async fn settings(State(ui): State<Arc<Ui>>) -> R {
    let a = ui.app().await?;
    let s = a.store.data.settings.clone();
    let personas = a.personas();
    let plugins = a.plugin_names();
    drop(a);
    let chk = |b: bool| if b { " checked" } else { "" };
    let mut b = format!(concat!("<div class=card><h2>Settings</h2><form method=post action=\"/settings\">{}",
        "<label class=row><input type=checkbox name=text_only value=1{}> Text-only mode: never load images or video, and post text only (least data, nothing visual to leak)</label>",
        "<label class=row><input type=checkbox name=remote_search value=1{}> Allow searching servers (they see the search words, over a fresh Tor circuit, never who you are; off = search only this device)</label>",
        "<label class=row><input type=checkbox name=data_saver value=1{}> Data saver: don't load images or video unless I tap them</label>",
        "<label class=row><input type=checkbox name=show_removed value=1{}> Show text of removed posts (marked as removed)</label>",
        "<label>Wait before a different persona posts (seconds, randomized; makes your personas harder to link)<input type=number min=0 max=3600 name=persona_switch_secs value={}></label>",
        "<label>Delayed sending: average random delay before each post, comment or vote is sent (seconds, 0 = off, up to 270). Hides when you were actually active.<input type=number min=0 max=270 name=send_delay value={}></label>",
        "<label class=row><input type=checkbox name=strip_audio value=1{}> Remove sound from videos I upload</label>",
        "<label>Feed rules (one per line, e.g. <code>hide if title contains \"spoiler\"</code>, <code>boost 2 if has_media</code>)<textarea name=rules rows=4>{}</textarea></label>",
        "<label>Theme<select name=web_theme>{}</select></label>",
        "<label>Accent colour (optional)<input name=web_accent placeholder=\"#3b5bdb\" pattern=\"#[0-9a-fA-F]{{6}}\" value=\"{}\"></label>",
        "<button>Save settings</button></form></div>"), ui.csrf(), chk(s.text_only), chk(s.remote_search), chk(s.data_saver), chk(s.show_removed), s.persona_switch_secs, s.send_delay_mean_secs, chk(s.strip_audio), esc(&s.rules),
        THEMES.iter().map(|t| format!("<option{}>{}</option>", if t.0 == s.web_theme { " selected" } else { "" }, t.0)).collect::<String>(),
        esc(s.web_accent.as_deref().unwrap_or("")));
    b.push_str("<div class=card><h2>Ranking plugins</h2><p class=muted>Plugins are small WebAssembly programs that re-rank your feed on this device. They run in a sandbox with no access to the network, files, clock or your keys, and with strict time and memory limits; they can only return a score multiplier or “hide”.</p><ul class=list>");
    if plugins.is_empty() { b.push_str("<li class=muted>No plugins installed.</li>"); }
    for (i, n) in plugins.iter().enumerate() { b.push_str(&format!("<li>{} {}</li>", esc(n), ui.button("/plugin/remove", &[("i", &i.to_string())], "remove", "danger"))); }
    b.push_str(&format!("</ul><form method=post action=\"/plugin\" enctype=\"multipart/form-data\">{}<label>Add a plugin (.wasm exporting <code>score</code>)<input type=file name=wasm accept=\".wasm,application/wasm\" required></label><button>Install</button></form></div>", ui.csrf()));
    b.push_str("<div class=card><h2>Personas</h2><p class=muted>Each persona has its own key and its own Tor circuits. Nobody can tell two personas belong to the same person.</p><ul class=list>");
    for p in personas { b.push_str(&format!("<li>#{} {} <code>{}</code></li>", p.index, esc(&p.label), p.pubkey)); }
    b.push_str(&format!("</ul><form method=post action=\"/persona/new\">{}<label>New persona name (only you see this)<input name=label required maxlength=40></label><label class=row><input type=checkbox name=burner value=1> Burner: a throwaway key that is never in recovery kits (lose this device and it is gone)</label><button>Create persona</button></form></div>", ui.csrf()));
    Ok(ui.page("Settings", b).await)
}

// ------------------------------------------------------------------ actions

async fn join(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let c = eid(field(&f, "id").trim())?;
    let relay = field(&f, "relay").trim().to_string();
    ui.app().await?.join(c, vec![relay]).await?;
    Ok(Redirect::to(&format!("/c/{c}")).into_response())
}

fn lines(s: &str) -> Vec<String> { s.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect() }

async fn create(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let mut a = ui.app().await?;
    let me = ui.me();
    let mods = vec![a.keys(me)?.public()];
    let relays = lines(field(&f, "relays"));
    for r in &relays { if !(r.starts_with("ws://") || r.starts_with("wss://")) { return Err(bad("server addresses start with ws:// (for example ws://….onion)")); } }
    let ch = Charter { name: field(&f, "name").trim().into(), about: field(&f, "about").into(), rules: field(&f, "rules").into(), mods, threshold: 1, relays: lines(field(&f, "relays")), media: lines(field(&f, "media")), lists: vec![] };
    if ch.relays.is_empty() { return Err(bad("at least one server is required")); }
    let c = a.create_community(me, ch).await?;
    a.save()?;
    Ok(Redirect::to(&format!("/c/{c}")).into_response())
}

async fn new_post(State(ui): State<Arc<Ui>>, mut mp: Multipart) -> R {
    let mut f = F::new();
    let mut files = Vec::new();
    let mut total = 0usize;
    while let Some(field) = mp.next_field().await? {
        let name = field.name().unwrap_or("").to_string();
        if name == "image" {
            let data = field.bytes().await?;
            if data.is_empty() { continue; }
            total += data.len();
            if total > MAX_UPLOAD || files.len() >= 8 { return Err(bad("attachments too large")); }
            files.push(data.to_vec());
        } else {
            let t = field.text().await?;
            if t.len() > 64 * 1024 { return Err(bad("field too large")); }
            f.insert(name, t);
        }
    }
    if !ct_eq(field(&f, "csrf"), &ui.csrf) { return Err(UiErr(StatusCode::FORBIDDEN, "missing or bad CSRF token".into())); }
    let c = eid(field(&f, "community"))?;
    let title = field(&f, "title").trim();
    if title.is_empty() { return Err(bad("a title is required")); }
    let link = Some(field(&f, "link").trim()).filter(|l| !l.is_empty());
    let mut a = ui.app().await?;
    let keep = a.store.data.settings.strip_audio;
    if field(&f, "strip_audio") == "1" { a.store.data.settings.strip_audio = true; }
    let me = a.persona_for(&c, ui.me());
    let r = a.post(me, c, title, field(&f, "body"), link, &files).await;
    a.store.data.settings.strip_audio = keep;
    let r = r?;
    a.save()?;
    Ok(Redirect::to(&format!("/p/{}", r.event.id)).into_response())
}

async fn comment(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let p = eid(field(&f, "parent"))?;
    let body = field(&f, "body").trim();
    if body.is_empty() { return Err(bad("empty comment")); }
    let mut a = ui.app().await?;
    let me = a.community_of_event(&p).map(|c| a.persona_for(&c, ui.me())).unwrap_or(ui.me());
    a.comment(me, p, body).await?;
    a.save()?;
    Ok(back(&f).into_response())
}

async fn vote(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let t = eid(field(&f, "target"))?;
    let dir: i8 = match field(&f, "dir") { "1" => 1, "-1" => -1, _ => 0 };
    let mut a = ui.app().await?;
    let me = a.community_of_event(&t).map(|c| a.persona_for(&c, ui.me())).unwrap_or(ui.me());
    a.vote(me, t, dir).await?;
    a.save()?;
    Ok(back(&f).into_response())
}

async fn save(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R { ui.app().await?.save_post(eid(field(&f, "id"))?)?; Ok(back(&f).into_response()) }
async fn unsave(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R { ui.app().await?.unsave_post(&eid(field(&f, "id"))?)?; Ok(back(&f).into_response()) }

async fn repost(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let (p, to) = (eid(field(&f, "id"))?, eid(field(&f, "to"))?);
    let mut a = ui.app().await?;
    let me = a.persona_for(&to, ui.me());
    a.repost(me, p, to).await?;
    a.save()?;
    Ok(Redirect::to(&format!("/c/{to}?sort=new")).into_response())
}

async fn report(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let t = eid(field(&f, "id"))?;
    let reason = ReportReason::parse(field(&f, "reason")).ok_or_else(|| bad("bad reason"))?;
    let mut a = ui.app().await?;
    let me = a.community_of_event(&t).map(|c| a.persona_for(&c, ui.me())).unwrap_or(ui.me());
    a.report(me, t, reason, field(&f, "text")).await?;
    a.save()?;
    Ok(back(&f).into_response())
}

async fn delete(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let t = eid(field(&f, "id"))?;
    let mut a = ui.app().await?;
    // Delete with the persona that wrote it.
    let author = a.store.get(&t).map(|x| x.ev.pubkey);
    let me = a.personas().into_iter().find(|p| Some(p.pubkey) == author).map(|p| p.index).ok_or_else(|| bad("you can only delete your own posts"))?;
    a.delete(me, t).await?;
    a.save()?;
    Ok(back(&f).into_response())
}

async fn moderate(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let c = eid(field(&f, "community"))?;
    let action = ModActionKind::parse(field(&f, "action")).ok_or_else(|| bad("bad action"))?;
    let target = match action {
        ModActionKind::Remove | ModActionKind::Reinstate => ModTarget::Event(eid(field(&f, "target"))?),
        ModActionKind::Ban | ModActionKind::Unban => ModTarget::Key(PubKey::from_hex(field(&f, "target")).ok_or_else(|| bad("bad key"))?),
    };
    let appeal = match field(&f, "appeal") { "" => None, s => Some(eid(s)?) };
    let mut a = ui.app().await?;
    let me = a.persona_for(&c, ui.me());
    a.mod_action(me, c, action, target, field(&f, "reason"), appeal).await?;
    a.save()?;
    Ok(back(&f).into_response())
}

async fn appeal(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let (c, act) = (eid(field(&f, "community"))?, eid(field(&f, "action"))?);
    let mut a = ui.app().await?;
    // Appeal as whichever of your personas was affected.
    let affected = a.modlog(&c)?.into_iter().find(|e| e.action.id == act).and_then(|e| match e.action.target { ModTarget::Event(x) => a.store.get(&x).map(|c| c.ev.pubkey), ModTarget::Key(k) => Some(k) });
    let me = a.personas().into_iter().find(|p| Some(p.pubkey) == affected).map(|p| p.index).unwrap_or(ui.me());
    a.appeal(me, c, act, field(&f, "text")).await?;
    a.save()?;
    Ok(back(&f).into_response())
}

async fn sync(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let mut a = ui.app().await?;
    if !a.is_online() { return Err(UiErr(StatusCode::SERVICE_UNAVAILABLE, "Still connecting privately; showing what is on this device. Try again in a moment.".into())); }
    a.flush_outbox().await?;
    for (c, _) in a.joined_communities() { a.sync(&c).await?; }
    let _ = a.sync_lists().await;
    let _ = a.sync_directories().await;
    let _ = a.sync_nostr_feeds().await;
    a.save()?;
    Ok(back(&f).into_response())
}

async fn persona(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let i: u32 = field(&f, "persona").parse().map_err(|_| bad("bad persona"))?;
    if !ui.app().await?.personas().iter().any(|p| p.index == i) { return Err(bad("no such persona")); }
    ui.persona.store(i, Ordering::Relaxed);
    Ok(back(&f).into_response())
}

async fn persona_new(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let mut a = ui.app().await?;
    let p = if field(&f, "burner") == "1" { a.new_burner_persona(field(&f, "label").trim())? } else { a.new_persona(field(&f, "label").trim())? };
    a.save()?;
    ui.persona.store(p.index, Ordering::Relaxed);
    Ok(Redirect::to("/settings").into_response())
}

async fn settings_save(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let mut a = ui.app().await?;
    a.set_rules(field(&f, "rules"))?;
    a.store.data.settings.data_saver = field(&f, "data_saver") == "1";
    a.store.data.settings.show_removed = field(&f, "show_removed") == "1";
    if let Ok(s) = field(&f, "persona_switch_secs").parse::<u64>() { a.store.data.settings.persona_switch_secs = s.min(3600); }
    if let Ok(d) = field(&f, "send_delay").parse::<u64>() { a.store.data.settings.send_delay_mean_secs = d.min(agora_client::app::MAX_SEND_DELAY_SECS); }
    a.store.data.settings.strip_audio = field(&f, "strip_audio") == "1";
    a.store.data.settings.text_only = field(&f, "text_only") == "1";
    a.store.data.settings.remote_search = field(&f, "remote_search") == "1";
    let th = field(&f, "web_theme");
    if THEMES.iter().any(|t| t.0 == th) { a.store.data.settings.web_theme = th.to_string(); }
    let acc = field(&f, "web_accent").trim();
    a.store.data.settings.web_accent = if acc.is_empty() { None } else if valid_accent(acc) { Some(acc.to_ascii_lowercase()) } else { return Err(bad("accent must look like #3b5bdb")) };
    a.save()?;
    Ok(Redirect::to("/settings").into_response())
}

/// Serve the UI until Ctrl-C. Prints the one-time login URL.
/// `a` is None when the store is locked or does not exist yet (the browser shows
/// the welcome / unlock page). With `tor`, the UI runs its own Tor and lets the user
/// browse cached content while it bootstraps; actions are queued until it is ready.
pub async fn serve(boot: Boot, a: Option<Agora>, port: u16, persona: u32, tor: Option<agora_net::tor::ManagedTor>) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let port = listener.local_addr()?.port();
    let a = a.map(|mut a| { if tor.is_some() { a.set_online(false); } a });
    let ui = Arc::new(Ui { a: tokio::sync::Mutex::new(a), boot, tor_pct: std::sync::atomic::AtomicU8::new(if tor.is_some() { 0 } else { 100 }), token: rand_hex(), csrf: rand_hex(), port, persona: AtomicU32::new(persona), cache: Default::default() });
    if let Some(mut t) = tor {
        let bg = ui.clone();
        tokio::spawn(async move {
            loop {
                let p = t.progress();
                bg.tor_pct.store(p, Ordering::Relaxed);
                if t.exited() { eprintln!("Tor stopped; Agora keeps working offline. See the tor.log next to your store."); break; }
                if p >= 100 {
                    let mut g = bg.a.lock().await;
                    if let Some(a) = g.as_mut() { if !a.is_online() { let _ = a.go_online().await; } }
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            drop(t);
        });
    }
    println!("Agora is running. Open this link in your browser (it works only on this computer):\n  http://127.0.0.1:{port}/login?t={}", ui.token);
    println!("Press Ctrl-C to stop.");
    use std::io::Write as _;
    std::io::stdout().flush()?;
    // Background sender for delayed-send mode (and retries of anything pending).
    let bg = ui.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            if bg.tor() < 100 { continue; }
            if let Ok(mut g) = bg.a.try_lock() { if let Some(a) = g.as_mut() { if a.is_online() && a.outbox_len() > 0 { let _ = a.flush_outbox().await; } } }
        }
    });
    let app = router(ui.clone());
    axum::serve(listener, app).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await?;
    if let Some(a) = ui.a.lock().await.as_mut() { a.save()?; }
    Ok(())
}

const CSS: &str = r#"
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c1e21;--muted:#6b7280;--accent:#3b5bdb;--up:#e8590c;--down:#5c7cfa;--warn:#c92a2a;--line:#e5e7eb}
@media (prefers-color-scheme:dark){:root{--bg:#121417;--card:#1b1e23;--fg:#e6e8eb;--muted:#9aa1ab;--accent:#91a7ff;--line:#2b3037}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;padding:.5rem 1rem;background:var(--card);border-bottom:1px solid var(--line);position:sticky;top:0}
.brand{font-weight:800;font-size:1.2rem;color:var(--accent);text-decoration:none;margin-right:1rem}
nav{display:flex;flex-wrap:wrap;gap:.75rem;align-items:center}nav a{color:var(--fg);text-decoration:none}
main{max-width:860px;margin:0 auto;padding:1rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1rem;margin-bottom:1rem}
h1{font-size:1.4rem;margin:.2rem 0 .6rem}h2{font-size:1.15rem;margin-top:0}
a{color:var(--accent)}.muted{color:var(--muted);font-size:.9rem}.warn{color:var(--warn)}.err{color:var(--warn);font-weight:600}
label{display:block;margin:.5rem 0}label.row{display:flex;gap:.5rem;align-items:center}
input,textarea,select{width:100%;padding:.5rem;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);font:inherit}
input[type=checkbox]{width:auto}select{width:auto}
button,.btn{padding:.4rem .8rem;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg);cursor:pointer;font:inherit;text-decoration:none;display:inline-block}
button:hover{border-color:var(--accent)}button.up{color:var(--up)}button.down{color:var(--down)}button.danger{color:var(--warn)}
form.inline{display:inline}nav form.inline select{padding:.25rem}
.tabs{display:flex;gap:.25rem;margin-bottom:1rem;overflow-x:auto}.tabs a{padding:.35rem .8rem;border-radius:999px;text-decoration:none;color:var(--fg);background:var(--card);border:1px solid var(--line)}.tabs a.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.item{display:flex;gap:.75rem;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:.6rem .8rem;margin-bottom:.5rem}
.item.removed{opacity:.6}.votes{display:flex;flex-direction:column;align-items:center;min-width:2.5rem}.votes button{border:none;padding:0 .3rem;background:none}
.thumb{width:96px;height:72px;object-fit:cover;margin:0;border-radius:6px;flex-shrink:0}@media (max-width:600px){.thumb{width:64px;height:48px}}
.score{font-weight:700}.title{font-weight:600;color:var(--fg);text-decoration:none;font-size:1.05rem}
.actions{display:flex;flex-wrap:wrap;gap:.4rem;align-items:center;margin:.5rem 0}
img,video{max-width:100%;height:auto;border-radius:8px;margin:.5rem 0;display:block}
.body{margin:.75rem 0;overflow-wrap:anywhere}.link{background:var(--bg);border-radius:8px;padding:.5rem;margin:.5rem 0;overflow-wrap:anywhere}
.comment{border-left:2px solid var(--line);padding:.25rem 0 .25rem .75rem;margin:.5rem 0}.comment.removed{opacity:.6}
.d1{margin-left:1rem}.d2{margin-left:2rem}.d3{margin-left:3rem}.d4{margin-left:4rem}.d5{margin-left:5rem}.d6{margin-left:5.5rem}.d7{margin-left:6rem}.d8{margin-left:6.5rem}
@media (max-width:600px){.d1,.d2,.d3,.d4,.d5,.d6,.d7,.d8{margin-left:.6rem}}
.modbar{margin-top:.5rem;padding:.5rem;border:1px dashed var(--warn);border-radius:8px}
table{width:100%;border-collapse:collapse;font-size:.9rem}td,th{border-bottom:1px solid var(--line);padding:.35rem;text-align:left;vertical-align:top}
.list{padding-left:1.2rem}details summary{cursor:pointer;color:var(--accent);margin:.3rem 0}
pre{white-space:pre-wrap}code{overflow-wrap:anywhere}
"#;
