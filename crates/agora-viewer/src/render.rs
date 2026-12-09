//! HTML pages. Untrusted text only reaches a page through esc()/esc_lines().
use crate::fetch::{self, clamp_ts, Community};
use crate::{Page, Viewer};
use agora_client::html::{esc, esc_lines};
use agora_core::rank::{self, ItemMeta, Sort};
use agora_proto::kinds::*;
use agora_proto::model::{self, unix_now, Comment, ModActionKind, ModTarget, Post};
use agora_proto::social::AgoraLink;
use agora_proto::{Event, EventId, Filter, PubKey};
use axum::http::StatusCode;
use std::collections::{HashMap, HashSet};

/// How the reader reached this page; decides the honesty banner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exposure {
    /// Through Tor, at this node's .onion address.
    Onion,
    /// The regular web (or anything we can't prove is Tor).
    Web,
}

/// Max ancestors walked for a reply permalink.
pub const MAX_ANCESTORS: usize = 100;
/// Max direct replies shown under a permalinked reply.
const MAX_CHILDREN: u32 = 500;

fn short(h: &str) -> &str { &h[..10.min(h.len())] }

fn ago(ts: u64) -> String {
    let d = unix_now().saturating_sub(clamp_ts(ts));
    match d {
        0..=59 => "just now".into(),
        60..=3599 => format!("{}m ago", d / 60),
        3600..=86_399 => format!("{}h ago", d / 3600),
        _ => format!("{}d ago", d / 86_400),
    }
}

fn points(s: f64) -> String { let n = s.round() as i64; format!("{n} point{}", if n.abs() == 1 { "" } else { "s" }) }

fn clip(s: &str, n: usize) -> (String, bool) {
    if s.chars().count() <= n { (s.to_string(), false) } else { (s.chars().take(n).collect::<String>() + "…", true) }
}

fn who(pk: &PubKey, c: Option<&Community>) -> String {
    let m = c.is_some_and(|c| c.st.charter.mods.contains(pk));
    format!("<span class=author>{}</span>{}", short(&pk.to_hex()), if m { " <span class=badge title=\"a moderator of this community\">mod</span>" } else { "" })
}

pub fn shell(title: &str, ex: Exposure, v: Option<(&Viewer, &str)>, body: &str) -> String {
    let name = v.map_or("Agora", |(v, _)| v.cfg.name.as_str());
    let onion = v.and_then(|(v, path)| v.cfg.onion_url.as_deref().map(|o| format!("{}{}", o.trim_end_matches('/'), path)));
    let banner = match ex {
        Exposure::Web => format!(concat!("<div class=\"banner web\" role=note><strong>You're reading over the regular web.</strong> ",
            "This server and your network can see your IP address and which pages you open, so reading here is not anonymous. {}",
            "To join, post or vote privately, use the Agora app: it has Tor built in, so there's nothing else to install.</div>"),
            onion.map(|o| format!("To read anonymously, open <code>{}</code> in Tor Browser. ", esc(&o))).unwrap_or_default()),
        Exposure::Onion => "<div class=\"banner onion\" role=note><strong>You're reading over Tor.</strong> This server can't see your IP address. This page is read-only: to join, post or vote, use the Agora app (Tor built in).</div>".to_string(),
    };
    format!(concat!("<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">",
        "<meta name=referrer content=no-referrer><title>{} · {}</title><link rel=stylesheet href=\"/v/style.css\"></head><body>",
        "<header><a class=brand href=\"/v/\">{}</a><span class=muted>read-only · no account · no tracking · no JavaScript</span></header>{}<main>{}</main>",
        "<footer class=muted>Every post here is signed by its author and checked by this server before it is shown; moderation follows the community's public, signed mod log.</footer></body></html>"),
        esc(title), esc(name), esc(name), banner, body)
}

fn page(v: &Viewer, ex: Exposure, path: &str, title: &str, body: &str) -> Page { (StatusCode::OK, shell(title, ex, Some((v, path)), body)) }
fn missing(v: &Viewer, ex: Exposure, path: &str, what: &str) -> Page {
    (StatusCode::NOT_FOUND, shell("Not found", ex, Some((v, path)), &format!(concat!("<div class=card><h2>Not found</h2><p>{}</p>",
        "<p class=muted>Nothing is shown unless a verified, correctly signed copy was found. If a server returned an altered copy, it was rejected.</p>",
        "<p><a href=\"/v/\">Communities on this server</a></p></div>"), what)))
}

/// "Open in Agora / join privately over Tor": the community link with the relays
/// from its verified charter (never from the URL or the request).
fn handoff(c: &Community) -> String {
    let relays: Vec<String> = c.st.charter.relays.iter().filter(|r| r.starts_with("ws://") || r.starts_with("wss://")).take(8).cloned().collect();
    let link = AgoraLink::Community { id: c.id, relays }.to_uri();
    format!(concat!("<aside class=\"card handoff\"><h3>Open in Agora · join privately over Tor</h3>",
        "<p>Agora is an anonymous community app with Tor built in. Install it, then open this community there (Join → paste the link):</p>",
        "<p><a class=btn href=\"{0}\">Open in Agora</a></p><p><input readonly aria-label=\"community link\" value=\"{0}\"></p>",
        "<p class=muted>The link holds the community's id and servers. The app checks everything against the community's signed charter, and it never tells this website that you joined.</p></aside>"),
        esc(&link))
}

/// Why an item is not shown, if it isn't (moderation, author deletion, adopted filter lists).
fn hidden_reason(c: &Community, id: &EventId, author: &PubKey, deleted: &HashSet<EventId>) -> Option<String> {
    if deleted.contains(id) { return Some("[deleted by its author]".into()); }
    if c.ms.banned.contains(author) { return Some(format!("[hidden: the author is banned by the moderators · <a href=\"/v/c/{}/modlog\">mod log</a>]", c.id)); }
    if c.ms.removed.contains(id) { return Some(format!("[removed by the moderators · <a href=\"/v/c/{}/modlog\">mod log</a>]", c.id)); }
    if c.labels.verdict(Some(&c.id), id, author, &[]).is_some_and(|v| v.action == agora_core::labels::ListAction::Hide) { return Some("[hidden by a filter list this community adopted]".into()); }
    None
}

fn post_extras(p: &Post) -> String {
    let mut s = String::new();
    if let Some(l) = p.link.as_deref().and_then(agora_client::links::sanitize) {
        s.push_str(&format!("<div class=link>Link (never opened automatically; copy it into Tor Browser): <code>{}</code>{}</div>", esc(&l.url),
            if l.suspicious { " <span class=warn>look-alike or raw-IP address</span>" } else { "" }));
    }
    if !p.media.is_empty() {
        s.push_str(&format!("<div class=muted>{} attachment{} not shown here: this page never loads media. Open it in the Agora app to view.</div>", p.media.len(), if p.media.len() == 1 { "" } else { "s" }));
    }
    s
}

// ------------------------------------------------------------------ index

pub async fn index(v: &Viewer, ex: Exposure) -> Page {
    let f = v.query(vec![Filter::new().kinds([COMMUNITY_GENESIS]).limit(200)]).await;
    if f.answered == 0 { return (StatusCode::SERVICE_UNAVAILABLE, shell("Unavailable", ex, Some((v, "/v/")), "<div class=card><h2>Can't reach this server's relays right now</h2><p>Try again in a minute.</p></div>")); }
    let mut cs: Vec<(EventId, model::Charter)> = f.events.iter().filter_map(|e| model::parse_genesis(e).ok().map(|c| (e.id, c))).collect();
    cs.sort_by(|a, b| a.1.name.to_lowercase().cmp(&b.1.name.to_lowercase()).then(a.0.cmp(&b.0)));
    let mut b = String::from("<div class=card><h1>Communities on this server</h1>");
    if cs.is_empty() { b.push_str("<p class=muted>No communities here yet.</p>"); }
    b.push_str("<ul class=list>");
    for (id, c) in &cs {
        b.push_str(&format!("<li><a href=\"/v/c/{id}\"><bdi>{}</bdi></a> <span class=muted><bdi>{}</bdi></span></li>", esc(&c.name), esc(&clip(&c.about, 160).0)));
    }
    b.push_str("</ul></div>");
    page(v, ex, "/v/", "Communities", &b)
}

// ------------------------------------------------------------------ community

pub async fn community(v: &Viewer, ex: Exposure, c: EventId, sort: &str) -> Page {
    let path = format!("/v/c/{c}");
    let Some(com) = v.community(&c).await else { return missing(v, ex, &path, "This community wasn't found on this server's relays.") };
    let f = v.query(vec![Filter::new().tag('h', [c.to_hex()]).kinds([POST]).limit(300)]).await;
    let evs: Vec<&Event> = f.events.iter().filter(|e| e.kind == POST).collect();
    let posts: Vec<Post> = evs.iter().filter_map(|e| model::parse_post(e).ok()).filter(|p| p.community == c).collect();
    let ids: Vec<EventId> = posts.iter().map(|p| p.id).collect();
    let counts = {
        let mut m: HashMap<EventId, u32> = HashMap::new();
        let mut fl = Vec::new();
        for ch in ids.chunks(agora_proto::limits::MAX_FILTER_VALUES) { fl.push(Filter::new().kinds([COMMENT]).tag('E', ch.iter().map(|i| i.to_hex())).limit(agora_proto::limits::MAX_LIMIT)); }
        for e in v.query(fl).await.events { if let Ok(cm) = model::parse_comment(&e) { if cm.community == c { *m.entry(cm.root).or_default() += 1; } } }
        m
    };
    let (votes, dels) = v.reactions(&ids).await;
    let author_of: HashMap<EventId, PubKey> = posts.iter().map(|p| (p.id, p.author)).collect();
    let deleted = fetch::deleted(&dels, &author_of);
    let shown: Vec<&Post> = posts.iter().filter(|p| hidden_reason(&com, &p.id, &p.author, &deleted).is_none()).collect();
    let hidden = posts.len() - shown.len();
    let items: Vec<ItemMeta> = shown.iter().map(|p| ItemMeta { id: p.id, author: p.author, ts: clamp_ts(p.created_at), comments: counts.get(&p.id).copied().unwrap_or(0) }).collect();
    let scores = fetch::score(&com, &items, &votes, &evs);
    let all: Vec<rank::Scored> = scores.into_values().collect();
    let how = match sort { "new" => Sort::New, "top" => Sort::Top, _ => Sort::Hot };
    let mut ranked = all.clone();
    rank::sort(&mut ranked, how);
    // Hot holds back posts nobody trusted has endorsed yet (anti-spam); list them
    // after the ranked ones, newest first, instead of hiding them from readers.
    let mut newer = 0;
    if how == Sort::Hot {
        ranked = rank::diversify(ranked, 3);
        let shown: HashSet<EventId> = ranked.iter().map(|s| s.id).collect();
        let mut rest: Vec<rank::Scored> = all.into_iter().filter(|s| !shown.contains(&s.id)).collect();
        rank::sort(&mut rest, Sort::New);
        newer = rest.len();
        ranked.extend(rest);
    }
    let first_newer = ranked.len() - newer;
    let by_id: HashMap<EventId, &Post> = shown.iter().map(|p| (p.id, *p)).collect();
    let ch = &com.st.charter;
    let mut b = format!("<div class=card><h1><bdi>{}</bdi></h1><p><bdi>{}</bdi></p><div class=tabs>", esc(&ch.name), esc_lines(&ch.about));
    for (k, label) in [("hot", "Hot"), ("new", "New"), ("top", "Top")] {
        b.push_str(&format!("<a href=\"{path}?sort={k}\"{}>{label}</a>", if k == sort { " class=on aria-current=page" } else { "" }));
    }
    b.push_str(&format!("<a href=\"{path}/modlog\">Mod log</a></div></div>"));
    if ranked.is_empty() { b.push_str("<div class=card><p class=muted>No posts to show in this view yet. Try <em>New</em>.</p></div>"); }
    for (i, s) in ranked.iter().enumerate().take(100) {
        if i == first_newer && newer > 0 && i > 0 { b.push_str("<p class=muted>Newer posts, not yet endorsed by anyone this community trusts:</p>"); }
        let Some(p) = by_id.get(&s.id) else { continue };
        b.push_str(&format!(concat!("<div class=item><div class=score title=\"trust-weighted score\">{:.0}</div><div><a class=title href=\"/v/p/{}\"><bdi>{}</bdi></a>",
            "<div class=muted>{} · {} · {} comment{}{}</div></div></div>"),
            s.score(), p.id, esc(&p.title), who(&p.author, Some(&com)), ago(p.created_at), s.comments, if s.comments == 1 { "" } else { "s" },
            if p.media.is_empty() { "" } else { " · has media" }));
    }
    if hidden > 0 { b.push_str(&format!("<p class=muted>{hidden} post{} removed or hidden by the moderators: see the <a href=\"{path}/modlog\">mod log</a>.</p>", if hidden == 1 { "" } else { "s" })); }
    if !ch.rules.trim().is_empty() { b.push_str(&format!("<div class=card><h3>Rules</h3><div class=body>{}</div></div>", esc_lines(&ch.rules))); }
    b.push_str(&format!("<div class=card><p class=muted>{} moderator{}; changing the charter needs {} of them. The servers listed in the charter carry this community; any of them can disappear without losing it.</p></div>",
        ch.mods.len(), if ch.mods.len() == 1 { "" } else { "s" }, ch.threshold));
    b.push_str(&handoff(&com));
    page(v, ex, &path, &ch.name, &b)
}

// ------------------------------------------------------------------ mod log

pub async fn modlog(v: &Viewer, ex: Exposure, c: EventId) -> Page {
    let path = format!("/v/c/{c}/modlog");
    let Some(com) = v.community(&c).await else { return missing(v, ex, &path, "This community wasn't found on this server's relays.") };
    let mut b = format!(concat!("<div class=card><h1>Mod log · <a href=\"/v/c/{}\"><bdi>{}</bdi></a></h1>",
        "<p class=muted>Every moderator action is signed and public. \u{201c}Countered\u{201d} actions were overruled by another moderator; actions by former moderators no longer count.</p>",
        "<table><tr><th>when</th><th>action</th><th>target</th><th>moderator</th><th>status</th><th>reason</th></tr>"), c, esc(&com.st.charter.name));
    if com.ms.log.is_empty() { b.push_str("<tr><td colspan=6 class=muted>No moderator actions yet.</td></tr>"); }
    for e in com.ms.log.iter().rev().take(500) {
        let t = match e.action.target { ModTarget::Event(x) => format!("<a href=\"/v/e/{x}\">{}</a>", short(&x.to_hex())), ModTarget::Key(k) => format!("user {}", short(&k.to_hex())) };
        let act = match e.action.action { ModActionKind::Remove => "remove", ModActionKind::Reinstate => "reinstate", ModActionKind::Ban => "ban", ModActionKind::Unban => "unban" };
        b.push_str(&format!("<tr><td>{}</td><td>{act}</td><td>{t}</td><td>{}</td><td>{:?}</td><td><bdi>{}</bdi></td></tr>", ago(e.action.created_at), short(&e.action.moderator.to_hex()), e.status, esc(&e.action.reason)));
    }
    b.push_str("</table></div>");
    b.push_str(&handoff(&com));
    page(v, ex, &path, "Mod log", &b)
}

// ------------------------------------------------------------------ threads

struct Ctx<'a> { com: &'a Community, deleted: HashSet<EventId>, scores: HashMap<EventId, rank::Scored> }

fn comment_html(x: &Ctx, cm: &Comment, depth: usize, class: &str, anchor: &str, clip_to: Option<usize>, extra: &str) -> String {
    let body = match hidden_reason(x.com, &cm.id, &cm.author, &x.deleted) {
        Some(r) => format!("<span class=muted>{r}</span>"),
        None => match clip_to {
            Some(n) => { let (t, cut) = clip(&cm.body, n); format!("{}{}", esc_lines(&t), if cut { format!(" <a href=\"/v/r/{}#reply\">more</a>", cm.id) } else { String::new() }) }
            None => esc_lines(&cm.body),
        },
    };
    let score = x.scores.get(&cm.id).map(|s| s.score()).unwrap_or(0.0);
    let deep = if depth > 8 { format!(" <span class=muted title=\"reply depth\">↳{depth}</span>") } else { String::new() };
    format!(concat!("<article id=\"{anchor}\" class=\"comment d{d} {class}\"{cur}><div class=muted>{who} · {when} · {score}{deep} · <a href=\"/v/r/{id}#reply\" title=\"link to this reply\">permalink</a></div>",
        "<div class=body>{body}</div>{extra}</article>"),
        anchor = anchor, d = depth.min(8), class = class, cur = if class.contains("hl") { " aria-current=true" } else { "" },
        who = who(&cm.author, Some(x.com)), when = ago(cm.created_at), score = points(score), deep = deep, id = cm.id, body = body, extra = extra)
}

fn post_card(x: &Ctx, p: &Post, full: bool) -> String {
    let body = match hidden_reason(x.com, &p.id, &p.author, &x.deleted) {
        Some(r) => format!("<span class=muted>{r}</span>"),
        None if full => format!("{}{}", esc_lines(&p.body), post_extras(p)),
        None => { let (t, cut) = clip(&p.body, 400); format!("{}{}", esc_lines(&t), if cut { format!(" <a href=\"/v/p/{}\">read the post</a>", p.id) } else { String::new() }) }
    };
    let score = x.scores.get(&p.id).map(|s| s.score()).unwrap_or(0.0);
    format!(concat!("<div class=card><div class=muted><a href=\"/v/c/{c}\"><bdi>{cn}</bdi></a></div><h1><a class=title href=\"/v/p/{id}\"><bdi>{title}</bdi></a></h1>",
        "<div class=muted>{who} · {when} · {score}</div><div class=body>{body}</div></div>"),
        c = x.com.id, cn = esc(&x.com.st.charter.name), id = p.id, title = esc(&p.title), who = who(&p.author, Some(x.com)), when = ago(p.created_at), score = points(score), body = body)
}

/// Comments of one post that belong to it (same root and community).
fn own_comments(evs: &[Event], post: &Post) -> Vec<Comment> {
    let mut seen = HashSet::new();
    evs.iter().filter(|e| e.kind == COMMENT).filter_map(|e| model::parse_comment(e).ok()).filter(|c| c.root == post.id && c.community == post.community && seen.insert(c.id)).collect()
}

async fn context<'a>(v: &Viewer, com: &'a Community, post_ev: &Event, comments: &[&Comment], extra_events: &[&Event]) -> Ctx<'a> {
    let mut ids: Vec<EventId> = comments.iter().map(|c| c.id).collect();
    ids.push(post_ev.id);
    let (votes, dels) = v.reactions(&ids).await;
    let mut author_of: HashMap<EventId, PubKey> = comments.iter().map(|c| (c.id, c.author)).collect();
    author_of.insert(post_ev.id, post_ev.pubkey);
    let deleted = fetch::deleted(&dels, &author_of);
    let mut items: Vec<ItemMeta> = comments.iter().map(|c| ItemMeta { id: c.id, author: c.author, ts: clamp_ts(c.created_at), comments: 0 }).collect();
    items.push(ItemMeta { id: post_ev.id, author: post_ev.pubkey, ts: clamp_ts(post_ev.created_at), comments: 0 });
    let mut seen: Vec<&Event> = extra_events.to_vec();
    seen.push(post_ev);
    let scores = fetch::score(com, &items, &votes, &seen);
    Ctx { com, deleted, scores }
}

/// Full thread, optionally focused on one reply (highlighted; the URL fragment lands on it).
pub async fn thread(v: &Viewer, ex: Exposure, p: EventId, focus: Option<EventId>) -> Page {
    let path = format!("/v/p/{p}");
    let Some(post_ev) = v.get_ids(&[p]).await.remove(&p).filter(|e| e.kind == POST) else { return missing(v, ex, &path, "This post wasn't found on this server's relays.") };
    let Ok(post) = model::parse_post(&post_ev) else { return missing(v, ex, &path, "This post is malformed.") };
    let Some(com) = v.community(&post.community).await else { return missing(v, ex, &path, "This post's community wasn't found on this server's relays.") };
    let f = v.query(vec![Filter::new().kinds([COMMENT]).tag('E', [p.to_hex()]).limit(v.cfg.max_thread.min(agora_proto::limits::MAX_LIMIT as usize) as u32)]).await;
    let mut cms = own_comments(&f.events, &post);
    // A focused reply the relays didn't include (e.g. past the limit) is fetched by id.
    if let Some(fo) = focus { if !cms.iter().any(|c| c.id == fo) {
        if let Some(e) = v.get_ids(&[fo]).await.get(&fo) { cms.extend(own_comments(std::slice::from_ref(e), &post)); }
    } }
    let refs: Vec<&Comment> = cms.iter().collect();
    let evs: Vec<&Event> = f.events.iter().collect();
    let x = context(v, &com, &post_ev, &refs, &evs).await;
    let mut children: HashMap<EventId, Vec<&Comment>> = HashMap::new();
    for c in &cms { children.entry(c.parent).or_default().push(c); }
    let best = |c: &Comment| x.scores.get(&c.id).map_or(0.0, |s| s.best);
    for l in children.values_mut() { l.sort_by(|a, b| best(b).partial_cmp(&best(a)).unwrap_or(std::cmp::Ordering::Equal).then(clamp_ts(a.created_at).cmp(&clamp_ts(b.created_at))).then(a.id.cmp(&b.id))); }
    let mut order: Vec<(&Comment, usize)> = Vec::new();
    let mut stack: Vec<(&Comment, usize)> = children.get(&p).map(|l| l.iter().rev().map(|c| (*c, 0)).collect()).unwrap_or_default();
    let mut visited = HashSet::new();
    while let Some((c, d)) = stack.pop() {
        if order.len() >= v.cfg.max_thread || d > 200 { break; }
        if !visited.insert(c.id) { continue; }
        order.push((c, d));
        if let Some(l) = children.get(&c.id) { for ch in l.iter().rev() { stack.push((ch, d + 1)); } }
    }
    let mut b = post_card(&x, &post, true);
    if let Some(fo) = focus {
        if order.iter().any(|(c, _)| c.id == fo) { b.push_str(&format!("<p class=jump><a href=\"#c-{fo}\">Jump to the highlighted reply</a></p>")); }
        else { b.push_str("<p class=muted>The reply you followed isn't part of this thread as this server sees it.</p>"); }
    }
    b.push_str(&format!("<section class=card aria-label=\"Comments\"><h2>{} comment{}</h2>", order.len(), if order.len() == 1 { "" } else { "s" }));
    if order.is_empty() { b.push_str("<p class=muted>No comments yet.</p>"); }
    for (c, d) in &order {
        let hl = if Some(c.id) == focus { "hl" } else { "" };
        b.push_str(&comment_html(&x, c, *d, hl, &format!("c-{}", c.id), None, ""));
    }
    if order.len() >= v.cfg.max_thread { b.push_str(&format!("<p class=muted>Showing the first {} comments. Open the thread in the Agora app to see everything.</p>", v.cfg.max_thread)); }
    b.push_str("</section>");
    b.push_str(&handoff(&com));
    page(v, ex, &format!("{path}{}", focus.map(|f| format!("?focus={f}")).unwrap_or_default()), &post.title, &b)
}

/// A reply permalink: the reply and its ancestor chain are fetched first (each
/// hop verified), then the post, immediate replies and scores. The page centres
/// on the highlighted reply (#reply), with its parents above it as context.
pub async fn reply(v: &Viewer, ex: Exposure, r: EventId) -> Page {
    let path = format!("/v/r/{r}");
    let Some(ev) = v.get_ids(&[r]).await.remove(&r).filter(|e| e.kind == COMMENT) else { return missing(v, ex, &path, "This reply wasn't found on this server's relays.") };
    let Ok(cm) = model::parse_comment(&ev) else { return missing(v, ex, &path, "This reply is malformed.") };
    let walk = async {
        let mut chain: Vec<(Comment, Event)> = Vec::new();
        let mut cur = cm.parent;
        let mut broken = false;
        let mut seen = HashSet::from([cm.id]);
        while cur != cm.root && chain.len() < MAX_ANCESTORS {
            if !seen.insert(cur) { broken = true; break; }
            match v.get_ids(&[cur]).await.remove(&cur).and_then(|e| model::parse_comment(&e).ok().filter(|a| a.root == cm.root && a.community == cm.community).map(|a| (a, e))) {
                Some((a, e)) => { cur = a.parent; chain.push((a, e)); }
                None => { broken = true; break; }
            }
        }
        let more = !broken && cur != cm.root;
        (chain, broken, more)
    };
    let root = async { v.get_ids(&[cm.root]).await.remove(&cm.root) };
    let ((chain, broken, more), post_ev, com) = tokio::join!(walk, root, v.community(&cm.community));
    let Some(post_ev) = post_ev.filter(|e| e.kind == POST) else { return missing(v, ex, &path, "The post this reply belongs to wasn't found on this server's relays.") };
    let Some(post) = model::parse_post(&post_ev).ok().filter(|p| p.community == cm.community) else { return missing(v, ex, &path, "This reply doesn't belong to a valid post.") };
    let Some(com) = com else { return missing(v, ex, &path, "This reply's community wasn't found on this server's relays.") };
    let kids = v.query(vec![Filter::new().kinds([COMMENT]).tag('e', [r.to_hex()]).limit(MAX_CHILDREN)]).await;
    let children: Vec<Comment> = own_comments(&kids.events, &post).into_iter().filter(|c| c.parent == r).collect();
    let mut all: Vec<&Comment> = chain.iter().map(|(a, _)| a).collect();
    all.push(&cm);
    all.extend(children.iter());
    let mut seen_evs: Vec<&Event> = chain.iter().map(|(_, e)| e).collect();
    seen_evs.push(&ev);
    seen_evs.extend(kids.events.iter());
    let x = context(v, &com, &post_ev, &all, &seen_evs).await;
    let full = format!("/v/p/{}?focus={r}#c-{r}", post.id);

    let mut b = String::from("<p class=jump><a href=\"#reply\">Jump to the reply</a></p>");
    b.push_str(&post_card(&x, &post, false));
    b.push_str("<section class=\"card thread\" aria-label=\"Reply in context\">");
    if broken || more {
        b.push_str(&format!("<p class=muted>{} <a href=\"{full}\">View the full thread</a>.</p>",
            if broken { "Some earlier replies in this conversation couldn't be loaded from this server's relays." } else { "Earlier replies are hidden here." }));
    }
    let ancestors: Vec<&Comment> = chain.iter().rev().map(|(a, _)| a).collect();
    if !ancestors.is_empty() { b.push_str("<div class=context aria-label=\"Earlier replies\">"); }
    for (i, a) in ancestors.iter().enumerate() {
        b.push_str(&comment_html(&x, a, i, "ctx", &format!("c-{}", a.id), Some(500), ""));
    }
    if !ancestors.is_empty() { b.push_str("</div>"); }
    let d = ancestors.len();
    b.push_str(&comment_html(&x, &cm, d, "hl", "reply", None, ""));
    let mut kids_sorted: Vec<&Comment> = children.iter().collect();
    let best = |c: &Comment| x.scores.get(&c.id).map_or(0.0, |s| s.best);
    kids_sorted.sort_by(|a, b| best(b).partial_cmp(&best(a)).unwrap_or(std::cmp::Ordering::Equal).then(clamp_ts(a.created_at).cmp(&clamp_ts(b.created_at))).then(a.id.cmp(&b.id)));
    if !kids_sorted.is_empty() { b.push_str(&format!("<div class=children aria-label=\"Direct replies\"><p class=muted>{} direct repl{}</p>", kids_sorted.len(), if kids_sorted.len() == 1 { "y" } else { "ies" })); }
    for k in &kids_sorted {
        b.push_str(&comment_html(&x, k, d + 1, "child", &format!("c-{}", k.id), Some(800), &format!("<div class=muted><a href=\"/v/r/{}#reply\">continue this conversation</a></div>", k.id)));
    }
    if !kids_sorted.is_empty() { b.push_str("</div>"); }
    b.push_str(&format!("<p><a class=btn href=\"{full}\">View full thread</a></p></section>"));
    b.push_str(&handoff(&com));
    let (title, _) = clip(&cm.body, 60);
    page(v, ex, &path, &format!("Reply in \u{201c}{}\u{201d}: {title}", post.title), &b)
}

pub const CSS: &str = r#"
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c1e21;--muted:#6b7280;--accent:#3b5bdb;--warn:#c92a2a;--line:#e5e7eb;--hl:#fff3bf;--hlb:#f59f00}
@media (prefers-color-scheme:dark){:root{--bg:#121417;--card:#1b1e23;--fg:#e6e8eb;--muted:#9aa1ab;--accent:#91a7ff;--line:#2b3037;--hl:#3b3313;--hlb:#f59f00}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;flex-wrap:wrap;gap:.75rem;align-items:baseline;padding:.5rem 1rem;background:var(--card);border-bottom:1px solid var(--line)}
.brand{font-weight:800;font-size:1.2rem;color:var(--accent);text-decoration:none}
main{max-width:860px;margin:0 auto;padding:1rem}footer{max-width:860px;margin:0 auto;padding:0 1rem 2rem}
.banner{max-width:860px;margin:.75rem auto 0;padding:.6rem .9rem;border-radius:8px;font-size:.92rem}
.banner.web{background:#fff4e6;color:#7a3e00;border:1px solid #ffc078}.banner.onion{background:#ebfbee;color:#1b5e20;border:1px solid #8ce99a}
@media (prefers-color-scheme:dark){.banner.web{background:#2b1d0e;color:#ffd8a8}.banner.onion{background:#0f2914;color:#b2f2bb}}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1rem;margin-bottom:1rem}
h1{font-size:1.35rem;margin:.2rem 0 .6rem}h2{font-size:1.1rem;margin-top:0}h3{margin-top:0}
a{color:var(--accent)}.muted{color:var(--muted);font-size:.9rem}.warn{color:var(--warn)}
.title{color:var(--fg);text-decoration:none;font-weight:600}.title:hover{text-decoration:underline}
.list{padding-left:1.2rem}.tabs{display:flex;gap:.25rem;flex-wrap:wrap}.tabs a{padding:.3rem .8rem;border-radius:999px;text-decoration:none;color:var(--fg);border:1px solid var(--line)}
.tabs a.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.item{display:flex;gap:.75rem;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:.6rem .8rem;margin-bottom:.5rem}
.score{font-weight:700;min-width:2.5rem;text-align:center}
.body{margin:.5rem 0;overflow-wrap:anywhere}.link{background:var(--bg);border-radius:8px;padding:.5rem;margin:.5rem 0;overflow-wrap:anywhere}
.comment{border-left:2px solid var(--line);padding:.25rem 0 .25rem .75rem;margin:.5rem 0}
.comment.ctx{opacity:.85;font-size:.95rem}
.comment.hl,.comment:target{background:var(--hl);border-left:4px solid var(--hlb);border-radius:0 8px 8px 0;padding:.5rem .75rem;scroll-margin-top:1rem}
.d1{margin-left:1rem}.d2{margin-left:2rem}.d3{margin-left:3rem}.d4{margin-left:4rem}.d5{margin-left:5rem}.d6{margin-left:5.5rem}.d7{margin-left:6rem}.d8{margin-left:6.5rem}
@media (max-width:600px){.d1,.d2,.d3,.d4,.d5,.d6,.d7,.d8{margin-left:.5rem}}
.badge{font-size:.75rem;border:1px solid var(--accent);color:var(--accent);border-radius:4px;padding:0 .3rem}
.btn{display:inline-block;padding:.4rem .8rem;border:1px solid var(--accent);border-radius:6px;text-decoration:none}
input{width:100%;padding:.4rem;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);font:inherit}
.handoff{border-color:var(--accent)}.jump{margin:.25rem 0 .75rem}
table{width:100%;border-collapse:collapse;font-size:.9rem}td,th{border-bottom:1px solid var(--line);padding:.35rem;text-align:left;vertical-align:top}
code{overflow-wrap:anywhere}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shell_is_escaped_and_honest() {
        let s = shell("<script>x</script>", Exposure::Web, None, "");
        assert!(!s.contains("<script>x") && s.contains("&lt;script&gt;"));
        assert!(s.contains("not anonymous"));
        assert!(shell("t", Exposure::Onion, None, "").contains("reading over Tor"));
        assert!(!s.contains("http://") && !s.contains("https://"), "no absolute URLs in the shell");
    }
    #[test]
    fn clipping_and_time() {
        assert_eq!(clip("abcdef", 3), ("abc…".to_string(), true));
        assert_eq!(ago(unix_now() + 10_000), "just now", "future timestamps clamp to now");
    }
}
