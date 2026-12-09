//! Agora desktop: a native, lightweight GPUI client over the same Rust core as
//! the CLI and the browser UI (agora_client::api::Session).
//!
//! Privacy notes (see docs/DESKTOP.md and docs/THREAT_MODEL.md):
//! * GPUI's own HTTP client is replaced by BlockedHttpClient; this app never
//!   loads remote images (no ImageSource::Uri), never opens URLs, and shows
//!   links only as text. All networking is the client core's, through Tor.
//! * The app starts a private Tor if one is installed; the user can browse the
//!   local cache immediately while it bootstraps, and actions are queued.
//! * Secrets (passphrase, recovery code) are typed into masked inputs that
//!   refuse copy/cut. Recovery kits are only produced on explicit request.
mod input;

use agora_client::api::Session;
use gpui::prelude::*;
use gpui::{
    black, canvas, div, fill, point, px, rgb, size, white, AnyElement, App, Application, Bounds, ClickEvent, ClipboardItem, Context, Div, ElementId,
    Entity, FontWeight, SharedString, Stateful, Task, TitlebarOptions, Window, WindowBounds, WindowOptions,
};
use input::TextInput;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const BG: u32 = 0xf6f7f9;
const CARD: u32 = 0xffffff;
const FG: u32 = 0x1c1e21;
const MUTED: u32 = 0x6b7280;
const LINE: u32 = 0xe5e7eb;
const ACCENT: u32 = 0x3b5bdb;
const WARN: u32 = 0xc92a2a;

#[derive(Clone, PartialEq)]
enum Screen { Start, Home, Community(String, String), Thread(String, String), Discover, Search, Recovery, Settings }

struct Inputs {
    pass: Entity<TextInput>, invite: Entity<TextInput>, kit: Entity<TextInput>, code: Entity<TextInput>,
    title: Entity<TextInput>, body: Entity<TextInput>, comment: Entity<TextInput>, search: Entity<TextInput>, link: Entity<TextInput>,
}

struct AgoraApp {
    s: Arc<Session>,
    screen: Screen,
    status: Value,
    err: Option<String>,
    note: Option<String>,
    busy: usize,
    i: Inputs,
    communities: Vec<Value>,
    feed: Vec<Value>,
    thread: Vec<Value>,
    hits: Vec<Value>,
    remote: Vec<Value>,
    discover: Value,
    preview: Option<Value>,
    recovery: Option<Value>,
    shards: Vec<String>,
    invite: Option<Value>,
    settings: Value,
    sort: &'static str,
    _poll: Task<()>,
}

fn t(v: &Value, k: &str) -> String { v.get(k).and_then(Value::as_str).unwrap_or("").to_string() }
fn short(h: &str) -> String { h.chars().take(12).collect() }

fn card() -> Div { div().bg(rgb(CARD)).border_1().border_color(rgb(LINE)).rounded(px(10.)).p_4().mb_3().flex().flex_col().gap_2() }
fn muted(s: impl Into<SharedString>) -> Div { div().text_sm().text_color(rgb(MUTED)).child(s.into()) }
fn h1(s: impl Into<SharedString>) -> Div { div().text_xl().font_weight(FontWeight::BOLD).child(s.into()) }
fn h2(s: impl Into<SharedString>) -> Div { div().text_lg().font_weight(FontWeight::SEMIBOLD).child(s.into()) }

/// A QR code painted from the locally computed module matrix (no SVG/image loader, no network).
fn qr_view(data: &str) -> AnyElement {
    let Some((w, m)) = agora_client::qr::matrix(data) else { return muted("Too long for a QR code: copy the text instead.").into_any_element() };
    let module = (300.0 / w as f32).floor().max(2.0);
    let side = module * w as f32;
    canvas(|_, _, _| (), move |b, _, window, _| {
        window.paint_quad(fill(b, white()));
        for y in 0..w {
            let mut x = 0;
            while x < w {
                if !m[y * w + x] { x += 1; continue; }
                let start = x;
                while x < w && m[y * w + x] { x += 1; }
                let o = point(b.origin.x + px(start as f32 * module), b.origin.y + px(y as f32 * module));
                window.paint_quad(fill(Bounds::new(o, size(px((x - start) as f32 * module), px(module))), black()));
            }
        }
    }).w(px(side)).h(px(side)).into_any_element()
}

impl AgoraApp {
    fn new(s: Arc<Session>, cx: &mut Context<Self>) -> Self {
        let mut mk = |p: &str, masked: bool| cx.new(|cx| TextInput::new(p, masked, cx));
        let i = Inputs {
            pass: mk("passphrase (8+ characters)", true), invite: mk("agora://invite/… (optional)", false), kit: mk("AGORA-KIT1.…", false), code: mk("XXXX-XXXX-…", true),
            title: mk("Title", false), body: mk("Say something (optional)", false), comment: mk("Write a comment", false), search: mk("Search this device", false), link: mk("agora://invite/… or agora://c/…", false),
        };
        let poll = cx.spawn(async move |this, cx| loop {
            if this.update(cx, |this, cx| this.refresh_status(cx)).is_err() { break; }
            cx.background_executor().timer(Duration::from_millis(1500)).await;
        });
        AgoraApp { s, screen: Screen::Start, status: json!({}), err: None, note: None, busy: 0, i, communities: vec![], feed: vec![], thread: vec![], hits: vec![], remote: vec![],
            discover: json!({}), preview: None, recovery: None, shards: vec![], invite: None, settings: json!({}), sort: "hot", _poll: poll }
    }

    /// Run a request off the UI thread; the callback gets the "ok" value on success.
    fn call(&mut self, req: Value, cx: &mut Context<Self>, then: impl FnOnce(&mut Self, Value, &mut Context<Self>) + 'static) {
        let s = self.s.clone();
        self.busy += 1;
        let task = cx.background_executor().spawn(async move { s.call(&req.to_string()) });
        cx.spawn(async move |this, cx| {
            let out = task.await;
            let v: Value = serde_json::from_str(&out).unwrap_or_else(|_| json!({ "error": "bad response" }));
            let _ = this.update(cx, |this, cx| {
                this.busy = this.busy.saturating_sub(1);
                match v.get("error").and_then(Value::as_str) {
                    Some(e) => this.err = Some(e.to_string()),
                    None => { this.err = None; then(this, v["ok"].clone(), cx) }
                }
                cx.notify();
            });
        }).detach();
    }

    fn refresh_status(&mut self, cx: &mut Context<Self>) {
        let s = self.s.clone();
        let task = cx.background_executor().spawn(async move { s.call(r#"{"op":"status"}"#) });
        cx.spawn(async move |this, cx| {
            let v: Value = serde_json::from_str(&task.await).unwrap_or_default();
            let _ = this.update(cx, |this, cx| {
                let was_online = this.status["online"].as_bool() == Some(true);
                this.status = v["ok"].clone();
                let unlocked = this.status["unlocked"].as_bool() == Some(true);
                if unlocked && this.screen == Screen::Start { this.go(Screen::Home, cx); }
                if !was_online && this.status["online"].as_bool() == Some(true) && unlocked { this.load_communities(cx); }
                cx.notify();
            });
        }).detach();
    }

    fn val(&self, e: &Entity<TextInput>, cx: &Context<Self>) -> String { e.read(cx).text().trim().to_string() }
    fn clear(&self, e: &Entity<TextInput>, cx: &mut Context<Self>) { e.update(cx, |x, cx| x.set_text("", cx)); }

    fn go(&mut self, s: Screen, cx: &mut Context<Self>) {
        self.err = None;
        self.note = None;
        self.screen = s.clone();
        match s {
            Screen::Home => self.load_communities(cx),
            Screen::Community(id, _) => self.load_feed(&id, cx),
            Screen::Thread(id, _) => self.call(json!({ "op": "thread", "post": id }), cx, |a, v, _| a.thread = v.as_array().cloned().unwrap_or_default()),
            Screen::Discover => self.call(json!({ "op": "discover" }), cx, |a, v, _| a.discover = v),
            Screen::Settings | Screen::Search => self.call(json!({ "op": "settings" }), cx, |a, v, _| a.settings = v),
            Screen::Recovery | Screen::Start => {}
        }
        cx.notify();
    }
    fn load_communities(&mut self, cx: &mut Context<Self>) { self.call(json!({ "op": "communities" }), cx, |a, v, _| a.communities = v.as_array().cloned().unwrap_or_default()); }
    fn load_feed(&mut self, id: &str, cx: &mut Context<Self>) {
        self.invite = None;
        self.call(json!({ "op": "feed", "community": id, "sort": self.sort, "limit": 50 }), cx, |a, v, _| a.feed = v["items"].as_array().cloned().unwrap_or_default());
    }

    fn button(&self, id: impl Into<ElementId>, label: impl Into<SharedString>, cx: &mut Context<Self>, f: impl Fn(&mut Self, &mut Context<Self>) + 'static) -> Stateful<Div> {
        div().id(id).px_3().py_1().rounded(px(6.)).border_1().border_color(rgb(LINE)).bg(rgb(CARD)).text_color(rgb(FG)).cursor_pointer()
            .hover(|s| s.border_color(rgb(ACCENT))).child(label.into())
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| f(this, cx)))
    }
    fn copy_button(&self, id: impl Into<ElementId>, text: String, cx: &mut Context<Self>) -> Stateful<Div> {
        self.button(id, "Copy", cx, move |this, cx| { cx.write_to_clipboard(ClipboardItem::new_string(text.clone())); this.note = Some("Copied.".into()); cx.notify(); })
    }

    // ------------------------------------------------------------------ screens

    fn start(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let exists = self.status["exists"].as_bool() == Some(true);
        let mut c = div().flex().flex_col().gap_3().max_w(px(640.));
        if exists {
            c = c.child(card().child(h1("Welcome back")).child(self.i.pass.clone()).child(self.button("unlock", "Open Agora", cx, |this, cx| {
                let pass = this.i.pass.read(cx).text();
                this.call(json!({ "op": "unlock", "pass": pass }), cx, |a, _, cx| { a.clear(&a.i.pass.clone(), cx); a.go(Screen::Home, cx) });
            })));
        } else {
            c = c.child(card().child(h1("Welcome to Agora"))
                .child("Communities run by their members, with no accounts, no email and no phone number. Your identity is created on this device and never leaves it. Everything goes through Tor.")
                .child(muted("Choose a passphrase to lock Agora on this device (8+ characters):")).child(self.i.pass.clone())
                .child(muted("Got an invite link? Paste it (optional):")).child(self.i.invite.clone())
                .child(self.button("create", "Start", cx, |this, cx| {
                    let (pass, invite) = (this.i.pass.read(cx).text(), this.val(&this.i.invite.clone(), cx));
                    this.call(json!({ "op": "create", "pass": pass }), cx, move |a, _, cx| {
                        a.clear(&a.i.pass.clone(), cx);
                        if invite.is_empty() { a.go(Screen::Discover, cx); a.note = Some("Your anonymous identity was created on this device. Next: find a community, and make a recovery kit (Recovery).".into()); }
                        else { a.call(json!({ "op": "open_link", "link": invite }), cx, |a, r, cx| { a.note = Some(join_note(&r)); a.go(Screen::Home, cx) }); }
                    });
                }))
                .child(muted("You can browse right away, even while the private connection is still starting.")));
        }
        c.child(card().child(h2("Restore my identity")).child(muted("From a recovery kit and its code. Uses the passphrase field above for this device."))
            .child(self.i.kit.clone()).child(self.i.code.clone())
            .child(self.button("restore", "Restore", cx, |this, cx| {
                let (pass, kit, code) = (this.i.pass.read(cx).text(), this.val(&this.i.kit.clone(), cx), this.val(&this.i.code.clone(), cx));
                this.call(json!({ "op": "restore_kit", "pass": pass, "kit": kit, "code": code }), cx, |a, v, cx| {
                    a.note = Some(format!("Restored {} identit{}. Communities refresh once connected.", v["personas"], if v["personas"] == 1 { "y" } else { "ies" }));
                    for e in [a.i.pass.clone(), a.i.kit.clone(), a.i.code.clone()] { a.clear(&e, cx); }
                    a.go(Screen::Home, cx)
                });
            }))).into_any_element()
    }

    fn home(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let mut c = card().child(h1("Your communities"));
        if self.communities.is_empty() { c = c.child(muted("None yet. Open Discover to use an invite, browse directories or search.")); }
        for (ix, cm) in self.communities.clone().into_iter().enumerate() {
            let (id, name) = (t(&cm, "id"), t(&cm, "name"));
            c = c.child(self.button(("c", ix), format!("{name}   ·   {}", short(&id)), cx, move |this, cx| this.go(Screen::Community(id.clone(), name.clone()), cx)));
        }
        c.into_any_element()
    }

    fn community(&mut self, id: String, name: String, cx: &mut Context<Self>) -> AnyElement {
        let mut top = card().child(h1(name.clone()));
        let mut tabs = div().flex().gap_2();
        for (ix, s) in ["hot", "best", "top", "rising", "new"].into_iter().enumerate() {
            let id2 = id.clone();
            tabs = tabs.child(self.button(("sort", ix), if self.sort == s { format!("[{s}]") } else { s.to_string() }, cx, move |this, cx| { this.sort = s; this.load_feed(&id2, cx); }));
        }
        let (id_i, id_s, id_b) = (id.clone(), id.clone(), id.clone());
        top = top.child(tabs).child(div().flex().gap_2()
            .child(self.button("invite", "Invite people", cx, move |this, cx| this.call(json!({ "op": "invite", "community": id_i }), cx, |a, v, _| a.invite = Some(v))))
            .child(self.button("sep", "Use a separate identity here", cx, move |this, cx| this.call(json!({ "op": "separate_identity", "community": id_s }), cx, |a, _, _| a.note = Some("You now post here with a separate identity that can't be linked to your others.".into()))))
            .child(self.button("burner", "Separate burner identity", cx, move |this, cx| this.call(json!({ "op": "separate_identity", "community": id_b, "burner": true }), cx, |a, _, _| a.note = Some("Burner identity in use here. It is never in recovery kits.".into())))));
        let mut col = div().flex().flex_col().child(top);
        if let Some(inv) = self.invite.clone() {
            let uri = t(&inv, "uri");
            col = col.child(card().child(h2("Invite link")).child(muted(if inv["trusted"] == true { "Signed as a moderator: recipients also get the community's trusted members." } else { "Share it through any channel you trust." }))
                .child(div().text_xs().child(uri.clone())).child(self.copy_button("copy-invite", uri.clone(), cx)).child(qr_view(&uri)));
        }
        let idp = id.clone();
        col = col.child(card().child(h2("New post")).child(self.i.title.clone()).child(self.i.body.clone()).child(self.button("post", "Post", cx, move |this, cx| {
            let (title, body) = (this.val(&this.i.title.clone(), cx), this.val(&this.i.body.clone(), cx));
            let idp2 = idp.clone();
            this.call(json!({ "op": "post", "community": idp, "title": title, "body": body }), cx, move |a, r, cx| {
                a.note = Some(if r["queued"] == true { "Saved: it will be sent when the private connection is ready.".into() } else { format!("Sent to {} server(s).", r["accepted"]) });
                for e in [a.i.title.clone(), a.i.body.clone()] { a.clear(&e, cx); }
                a.load_feed(&idp2, cx);
            });
        })));
        if self.feed.is_empty() { col = col.child(muted("Nothing here yet.")); }
        for (ix, f) in self.feed.clone().into_iter().enumerate() {
            let (pid, title) = (t(&f, "id"), t(&f, "title"));
            let (p1, p2, p3, cid) = (pid.clone(), pid.clone(), pid.clone(), id.clone());
            let mut meta = format!("{:.0} points · {} comments · {}", f["score"].as_f64().unwrap_or(0.0), f["comments"], short(&t(&f, "author")));
            if let Some(l) = f["link"].get("url").and_then(Value::as_str) { meta.push_str(&format!(" · link (copy into Tor Browser): {l}")); }
            if f["media"].as_u64().unwrap_or(0) > 0 { meta.push_str(" · has attachments (view them in 'agora ui')"); }
            let mut item = card().child(div().id(("open", ix)).font_weight(FontWeight::SEMIBOLD).cursor_pointer().text_color(rgb(ACCENT)).child(title.clone())
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.go(Screen::Thread(p3.clone(), cid.clone()), cx))));
            if let Some(l) = f["label"].as_str() { item = item.child(div().text_sm().text_color(rgb(WARN)).child(format!("⚠ {l}"))); }
            let (idr, idr2) = (id.clone(), id.clone());
            item = item.child(muted(meta)).child(div().flex().gap_2()
                .child(self.button(("up", ix), "▲ upvote", cx, move |this, cx| { let idr = idr.clone(); this.call(json!({ "op": "vote", "target": p1, "dir": 1 }), cx, move |a, _, cx| a.load_feed(&idr, cx)) }))
                .child(self.button(("down", ix), "▼", cx, move |this, cx| { let idr2 = idr2.clone(); this.call(json!({ "op": "vote", "target": p2, "dir": -1 }), cx, move |a, _, cx| a.load_feed(&idr2, cx)) })));
            col = col.child(item);
        }
        col.into_any_element()
    }

    fn thread(&mut self, post: String, cx: &mut Context<Self>) -> AnyElement {
        let mut col = div().flex().flex_col();
        let p = post.clone();
        col = col.child(card().child(h2("Comment")).child(self.i.comment.clone()).child(self.button("comment", "Reply to the post", cx, move |this, cx| {
            let body = this.val(&this.i.comment.clone(), cx);
            let p2 = p.clone();
            this.call(json!({ "op": "comment", "parent": p, "body": body }), cx, move |a, _, cx| { a.clear(&a.i.comment.clone(), cx); a.call(json!({ "op": "thread", "post": p2 }), cx, |a, v, _| a.thread = v.as_array().cloned().unwrap_or_default()); });
        })));
        for n in &self.thread {
            let depth = n["depth"].as_u64().unwrap_or(0) as f32;
            let mut c = card().ml(px(depth * 18.)).child(muted(format!("{} · {:.0} points", short(&t(n, "author")), n["score"].as_f64().unwrap_or(0.0))));
            if let Some(l) = n["label"].as_str() { c = c.child(div().text_sm().text_color(rgb(WARN)).child(format!("⚠ {l}"))); }
            c = c.child(if n["removed"] == true { "[removed by the moderators]".to_string() } else { t(n, "body") });
            col = col.child(c);
        }
        col.into_any_element()
    }

    fn discover(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let mut col = div().flex().flex_col();
        col = col.child(card().child(h1("Discover")).child(muted("Open an invite or community link. It is checked before anything happens.")).child(self.i.link.clone())
            .child(self.button("preview", "Preview", cx, |this, cx| { let l = this.val(&this.i.link.clone(), cx); this.call(json!({ "op": "preview_link", "link": l }), cx, |a, v, _| a.preview = Some(v)); })));
        if let Some(p) = self.preview.clone() {
            let mut c = card().child(h2(if p["type"] == "invite" { t(&p, "title") } else { p["name"].as_str().unwrap_or("A community").to_string() }));
            if p["type"] == "invite" {
                for cm in p["communities"].as_array().cloned().unwrap_or_default() { c = c.child(format!("{} — {}", t(&cm, "name"), t(&cm, "about"))); }
                c = c.child(muted(match p["signer_is_mod"].as_bool() { Some(true) => "✔ Signed by a current moderator.".to_string(), Some(false) => "Not signed by a moderator: trust suggestions will be ignored.".into(), None => "Whether the signer is a moderator is checked when you join.".into() }));
            }
            c = c.child(self.button("join-preview", "Join", cx, |this, cx| { let l = this.val(&this.i.link.clone(), cx); this.call(json!({ "op": "open_link", "link": l }), cx, |a, r, cx| { a.note = Some(join_note(&r)); a.preview = None; a.go(Screen::Home, cx) }); }));
            col = col.child(c);
        }
        let mut d = card().child(h2("Directories")).child(muted("Signed lists of communities that anyone can publish; invites often include one."));
        let dir = self.discover["directory"].as_array().cloned().unwrap_or_default();
        if dir.is_empty() { d = d.child(muted("No directory entries yet.")); }
        for (ix, e) in dir.into_iter().enumerate() {
            let link = t(&e, "link");
            let mut row = div().flex().gap_2().items_center().child(div().flex_1().child(format!("{} — {}", t(&e, "name"), t(&e, "about"))));
            if e["joined"] == true { row = row.child(muted("joined")); } else {
                row = row.child(self.button(("dj", ix), "Join", cx, move |this, cx| this.call(json!({ "op": "open_link", "link": link }), cx, |a, r, cx| { a.note = Some(join_note(&r)); a.go(Screen::Home, cx) })));
            }
            d = d.child(row);
        }
        col = col.child(d);
        let recs = self.discover["recommendations"].as_array().cloned().unwrap_or_default();
        if !recs.is_empty() {
            let mut r = card().child(h2("Suggested for you")).child(muted("Worked out on this device. Nothing about it is sent anywhere."));
            for x in recs { r = r.child(format!("{} — {}", t(&x, "name"), x["reasons"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("; ")).unwrap_or_default())); }
            col = col.child(r);
        }
        col.into_any_element()
    }

    fn search(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let remote_ok = self.settings["remote_search"] == true;
        let mut c = card().child(h1("Search")).child(self.i.search.clone()).child(div().flex().gap_2()
            .child(self.button("s-local", "Search this device", cx, |this, cx| { let q = this.val(&this.i.search.clone(), cx); this.remote.clear(); this.call(json!({ "op": "search", "q": q }), cx, |a, v, _| a.hits = v.as_array().cloned().unwrap_or_default()); }))
            .child(if remote_ok { self.button("s-remote", "Search servers too", cx, |this, cx| { let q = this.val(&this.i.search.clone(), cx); this.call(json!({ "op": "search_remote", "q": q }), cx, |a, v, _| a.remote = v.as_array().cloned().unwrap_or_default()); }).into_any_element() }
                    else { muted("Server search is off (Settings).").into_any_element() }));
        c = c.child(muted("Searching this device never touches the network. Server search uses a fresh Tor circuit and none of your identities."));
        let mut col = div().flex().flex_col().child(c);
        for (ix, h) in self.hits.clone().into_iter().enumerate() {
            let (id, kind, title) = (t(&h, "id"), t(&h, "kind"), t(&h, "title"));
            let comm = h["community"].as_str().unwrap_or("").to_string();
            let label = if title.is_empty() { t(&h, "snippet") } else { title.clone() };
            let target = match kind.as_str() { "community" => Some(Screen::Community(id.clone(), title.clone())), "post" => Some(Screen::Thread(id.clone(), comm.clone())), _ => None };
            let mut row = card().child(muted(format!("{kind} {}", t(&h, "community_name"))));
            row = row.child(match target {
                Some(s) => self.button(("hit", ix), label, cx, move |this, cx| this.go(s.clone(), cx)).into_any_element(),
                None => div().child(label).into_any_element(),
            });
            col = col.child(row.child(muted(t(&h, "snippet"))));
        }
        for (ix, h) in self.remote.clone().into_iter().enumerate() {
            let ev = &h["event"];
            let relays: Vec<String> = h["relays"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            if ev["kind"].as_u64() == Some(agora_client::app::COMMUNITY_GENESIS as u64) {
                let id = t(ev, "id");
                let name = ev["tags"].as_array().and_then(|tg| tg.iter().find(|x| x[0] == "name")).and_then(|x| x[1].as_str()).unwrap_or("community").to_string();
                let link = agora_client::app::community_link(&id, &relays);
                col = col.child(card().child(muted("community on a server")).child(name).child(self.button(("rj", ix), "Join", cx, move |this, cx| this.call(json!({ "op": "open_link", "link": link }), cx, |a, r, cx| { a.note = Some(join_note(&r)); a.go(Screen::Home, cx) }))));
            }
        }
        col.into_any_element()
    }

    fn recovery(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let mut col = div().flex().flex_col().child(card().child(h1("Don't lose your identity"))
            .child("Your identity exists only on this device. Keep a recovery kit and its code (stored apart), or split it into pieces for friends or other devices. No email, no phone, no cloud.")
            .child(div().flex().gap_2()
                .child(self.button("kit", "Make a recovery kit", cx, |this, cx| this.call(json!({ "op": "recovery_kit" }), cx, |a, v, _| a.recovery = Some(v))))
                .child(self.button("shards", "Split into 5 pieces (any 3 restore)", cx, |this, cx| this.call(json!({ "op": "recovery_shards", "k": 3, "n": 5 }), cx, |a, v, _| a.shards = v.as_array().map(|x| x.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default())))));
        if let Some(r) = self.recovery.clone() {
            let (kit, code) = (t(&r, "kit"), t(&r, "code"));
            col = col.child(card().child(h2("1. Recovery code — write it on paper")).child(div().text_xl().font_weight(FontWeight::BOLD).child(code))
                .child(h2("2. Kit — save it (file, printout, photo of the QR)")).child(div().text_xs().child(kit.clone())).child(self.copy_button("copy-kit", kit.clone(), cx)).child(qr_view(&kit))
                .child(muted("The kit is useless without the code and the code without the kit. Burner identities are never included.")));
        }
        for (ix, s) in self.shards.clone().into_iter().enumerate() {
            col = col.child(card().child(h2(format!("Piece {}", ix + 1))).child(div().text_xs().child(s.clone())).child(self.copy_button(("copy-shard", ix), s.clone(), cx)).child(qr_view(&s)));
        }
        col.into_any_element()
    }

    fn settings(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let mut c = card().child(h1("Privacy settings"));
        for (ix, (k, label)) in [("text_only", "Text-only mode: never load or attach images or video"), ("remote_search", "Allow searching servers (they see the words, never who you are)"), ("data_saver", "Data saver"), ("strip_audio", "Remove sound from videos I upload")].into_iter().enumerate() {
            let on = self.settings[k] == true;
            c = c.child(div().flex().gap_2().items_center().child(self.button(("set", ix), if on { "On " } else { "Off" }, cx, move |this, cx| {
                this.call(json!({ "op": "set", k: !on }), cx, |a, _, cx| a.call(json!({ "op": "settings" }), cx, |a, v, _| a.settings = v));
            })).child(label));
        }
        c.into_any_element()
    }
}

fn join_note(r: &Value) -> String {
    if r["pending"] == true { return "Saved: you'll join as soon as the private connection is ready.".into(); }
    if r["verified"] == true { "Joined. The invite was signed by a moderator: its trusted members and filter lists are active.".into() } else { "Joined.".into() }
}

impl Render for AgoraApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let unlocked = self.status["unlocked"] == true;
        let mut nav = div().flex().gap_2().items_center().p_2().bg(rgb(CARD)).border_b_1().border_color(rgb(LINE))
            .child(div().text_lg().font_weight(FontWeight::BOLD).text_color(rgb(ACCENT)).mr_4().child("agora"));
        if unlocked {
            for (ix, (label, s)) in [("Communities", Screen::Home), ("Discover", Screen::Discover), ("Search", Screen::Search), ("Recovery", Screen::Recovery), ("Settings", Screen::Settings)].into_iter().enumerate() {
                nav = nav.child(self.button(("nav", ix), label, cx, move |this, cx| this.go(s.clone(), cx)));
            }
            nav = nav.child(self.button("sync", "Sync", cx, |this, cx| this.call(json!({ "op": "sync" }), cx, |a, v, cx| { let s = a.screen.clone(); a.go(s, cx); a.note = Some(format!("{} new.", v["new_events"])); })));
        }
        let tor = self.status["tor_progress"].as_u64().unwrap_or(0);
        let net: SharedString = if tor < 100 { format!("connecting privately… {tor}%  (you can read what is on this device)").into() } else if self.status["online"] == true { "connected over Tor".into() } else { "".into() };
        nav = nav.child(div().flex_1()).child(div().text_sm().text_color(if tor < 100 { rgb(WARN) } else { rgb(MUTED) }).child(net));
        if self.status["outbox"].as_u64().unwrap_or(0) > 0 { nav = nav.child(muted(format!("{} waiting to send", self.status["outbox"]))); }
        if self.busy > 0 { nav = nav.child(muted("…")); }
        let body = match self.screen.clone() {
            Screen::Start => self.start(cx),
            Screen::Home => self.home(cx),
            Screen::Community(id, name) => self.community(id, name, cx),
            Screen::Thread(id, _) => self.thread(id, cx),
            Screen::Discover => self.discover(cx),
            Screen::Search => self.search(cx),
            Screen::Recovery => self.recovery(cx),
            Screen::Settings => self.settings(cx),
        };
        let mut main = div().id("main").flex_1().overflow_y_scroll().p_4().flex().flex_col();
        if let Some(e) = &self.err { main = main.child(div().p_2().mb_2().rounded(px(6.)).bg(rgb(0xfff0f0)).text_color(rgb(WARN)).child(e.clone())); }
        if let Some(n) = &self.note { main = main.child(div().p_2().mb_2().rounded(px(6.)).bg(rgb(0xeef2ff)).child(n.clone())); }
        div().size_full().flex().flex_col().bg(rgb(BG)).text_color(rgb(FG)).text_size(px(15.)).child(nav).child(main.child(body))
    }
}

/// --store PATH, --dev-loopback, --tor HOST:PORT, --managed-tor, --tor-bin PATH.
fn config() -> Value {
    let mut args = std::env::args().skip(1);
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".local/share")).join("agora");
    let mut store = std::env::var_os("AGORA_STORE").map(PathBuf::from).unwrap_or_else(|| data.join("agora.store"));
    let mut tor = std::env::var("AGORA_TOR").ok();
    let (mut loopback, mut managed, mut tor_bin) = (false, false, "tor".to_string());
    while let Some(a) = args.next() {
        match a.as_str() {
            "--store" => store = args.next().map(PathBuf::from).unwrap_or(store),
            "--dev-loopback" => loopback = true,
            "--tor" => tor = args.next(),
            "--managed-tor" => managed = true,
            "--tor-bin" => tor_bin = args.next().unwrap_or(tor_bin),
            "--help" | "-h" => { println!("agora-desktop [--store PATH] [--tor HOST:PORT | --managed-tor [--tor-bin PATH]] [--dev-loopback]\n\nBy default Agora uses its built-in Tor (nothing else to install). --tor uses an existing Tor SOCKS proxy; --managed-tor starts a tor program."); std::process::exit(0) }
            o => { eprintln!("unknown argument {o}"); std::process::exit(2) }
        }
    }
    if let Some(p) = store.parent() {
        let _ = std::fs::create_dir_all(p);
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt; if p == data { let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)); } }
    }
    let network = if loopback { eprintln!("WARNING: --dev-loopback: NOT anonymous, loopback hosts only"); "loopback" }
        else if managed { "managed" } else if tor.is_some() { "tor" } else { "embedded" };
    json!({ "store": store, "network": network, "socks": tor.unwrap_or_else(|| "127.0.0.1:9050".into()), "tor_bin": tor_bin })
}

fn main() {
    let session = match Session::new(&config().to_string()) {
        Ok(s) => Arc::new(s),
        Err(e) => { eprintln!("agora-desktop: {e}"); std::process::exit(1) }
    };
    Application::new()
        // GPUI ships a null HTTP client; make the intent explicit and permanent.
        .with_http_client(Arc::new(gpui::http_client::BlockedHttpClient::new()))
        .run(move |cx: &mut App| {
            input::bind_keys(cx);
            cx.on_action(|_: &input::Quit, cx| cx.quit());
            let bounds = Bounds::centered(None, size(px(980.), px(760.)), cx);
            let opts = WindowOptions { window_bounds: Some(WindowBounds::Windowed(bounds)), titlebar: Some(TitlebarOptions { title: Some("Agora".into()), ..Default::default() }), ..Default::default() };
            let s = session.clone();
            if let Err(e) = cx.open_window(opts, |_, cx| cx.new(|cx| AgoraApp::new(s, cx))) { eprintln!("agora-desktop: cannot open a window: {e}"); cx.quit(); }
            cx.activate(true);
        });
}
