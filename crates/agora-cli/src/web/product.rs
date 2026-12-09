//! Product pages: first-run onboarding and unlock, discovery (invites,
//! directories, recommendations, public Nostr feeds), private search, shared
//! filter lists and mutes, and identity recovery.
//!
//! Same rules as the rest of the UI: GET handlers have no side effects, every
//! POST carries the CSRF token (checked by the guard, or in the handler for
//! multipart), all output is escaped, no scripts, links are never auto-opened,
//! and QR codes are inline SVG generated on this device.
use super::*;
use agora_client::app::{InviteOpts, InviteReport, LinkPreview};
use agora_client::Options;
use agora_core::labels::{ListAction, Subscription};
use agora_proto::social::{AgoraLink, ObjRef};

pub fn routes(r: Router<Arc<Ui>>) -> Router<Arc<Ui>> {
    r.route("/start", get(start))
        .route("/start/create", post(start_create))
        .route("/start/unlock", post(start_unlock))
        .route("/start/restore", post(start_restore))
        .route("/welcome", get(welcome))
        .route("/discover", get(discover))
        .route("/open", post(open_link))
        .route("/accept", post(accept))
        .route("/accept-file", post(accept_file).layer(DefaultBodyLimit::max(17 << 20)))
        .route("/c/:id/invite", get(invite_page))
        .route("/c/:id/invite.json", get(invite_file))
        .route("/identity", post(identity))
        .route("/charter-lists", post(charter_lists))
        .route("/mute", post(mute))
        .route("/search", get(search))
        .route("/search/remote", post(search_remote))
        .route("/lists", get(lists))
        .route("/lists/sub", post(list_sub))
        .route("/lists/unsub", post(list_unsub))
        .route("/lists/publish", post(list_publish))
        .route("/dirs/sub", post(dir_sub))
        .route("/dirs/unsub", post(dir_unsub))
        .route("/dirs/publish", post(dir_publish))
        .route("/relays/add", post(relay_add))
        .route("/nostr/add", post(nostr_add))
        .route("/nostr/remove", post(nostr_remove))
        .route("/nostr/:i", get(nostr_feed))
        .route("/recovery", get(recovery))
        .route("/recovery/kit", post(recovery_kit))
        .route("/recovery/shards", post(recovery_shards))
}

fn qr(data: &str) -> String {
    match agora_client::qr::svg(data) { Some(s) => format!("<div class=qr>{s}</div>"), None => "<p class=muted>(too long for a QR code: copy the text instead)</p>".into() }
}

fn pk_hex(s: &str) -> Result<PubKey, UiErr> { PubKey::from_hex(s.trim()).ok_or_else(|| bad("that doesn't look like a 64-character key")) }

/// Suggested passphrase: 5 groups of 4 Crockford base32 characters (100 bits).
fn suggest_pass() -> String {
    const A: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let mut b = [0u8; 20];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    b.chunks(4).map(|c| c.iter().map(|x| A[(*x & 31) as usize] as char).collect::<String>()).collect::<Vec<_>>().join("-")
}

// ------------------------------------------------------------------ first run / unlock

async fn start(State(ui): State<Arc<Ui>>) -> R {
    if ui.a.lock().await.is_some() { return Ok(Redirect::to("/").into_response()); }
    let exists = ui.boot.store.exists();
    let mut b = String::new();
    if exists {
        b.push_str(&format!(concat!("<div class=card><h1>Welcome back</h1><form method=post action=\"/start/unlock\">{}",
            "<label>Passphrase<input type=password name=pass required autofocus autocomplete=current-password></label><button>Open Agora</button></form></div>"), ui.csrf()));
    } else {
        b.push_str(&format!(concat!("<div class=card><h1>Welcome to Agora</h1>",
            "<p>Communities run by their members, with no accounts, no email and no phone number. ",
            "Your identity is created on this device and never leaves it. Everything goes through Tor, so servers don't learn who or where you are.</p>",
            "<form method=post action=\"/start/create\">{}",
            "<label>A passphrase to lock Agora on this device (we suggest one; write it down or choose your own, 8+ characters)",
            "<input name=pass required minlength=8 value=\"{}\" autocomplete=new-password></label>",
            "<label>Got an invite link? Paste it here (optional)<input name=invite placeholder=\"agora://invite/…\"></label>",
            "<button>Start</button></form>",
            "<p class=muted>You can browse right away, even while the private connection is still starting.</p></div>"), ui.csrf(), suggest_pass()));
    }
    b.push_str(&format!(concat!("<details class=card><summary>Restore my identity (lost or new device)</summary>",
        "<form method=post action=\"/start/restore\">{}<label>New passphrase for this device<input name=pass required minlength=8 value=\"{}\"></label>",
        "<label>Recovery kit (the long text starting AGORA-KIT1)<textarea name=kit rows=3></textarea></label>",
        "<label>Recovery code<input name=code placeholder=\"XXXX-XXXX-…\"></label>",
        "<p class=muted>…or, instead of a kit, paste the recovery pieces you gave to devices or friends (one per line):</p>",
        "<label>Pieces<textarea name=shards rows=3 placeholder=\"AGORA-SHARD1.…\"></textarea></label>",
        "<button>Restore</button></form>{}</details>"), ui.csrf(), suggest_pass(),
        if exists { "<p class=warn>This replaces the Agora data on this device.</p>" } else { "" }));
    Ok(Html(shell("Welcome", "", &b)).into_response())
}

async fn install(ui: &Ui, mut a: Agora) -> anyhow::Result<()> {
    a.set_online(ui.tor() >= 100);
    let first = a.personas().first().map(|p| p.index).unwrap_or(0);
    ui.persona.store(first, Ordering::Relaxed);
    *ui.a.lock().await = Some(a);
    Ok(())
}

fn opts(ui: &Ui) -> Options { ui.boot.opts.clone() }

async fn start_create(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    if ui.a.lock().await.is_some() || ui.boot.store.exists() { return Err(bad("Agora is already set up on this device")); }
    let pass = field(&f, "pass");
    if pass.chars().count() < 8 { return Err(bad("the passphrase needs at least 8 characters")); }
    let (path, o) = (ui.boot.store.clone(), opts(&ui));
    let pass2 = pass.as_bytes().to_vec();
    let mut a = tokio::task::spawn_blocking(move || Agora::create(&path, &pass2, o)).await??;
    a.store.data.onboarded = true;
    a.save()?;
    install(&ui, a).await?;
    let inv = field(&f, "invite").trim();
    if !inv.is_empty() {
        let r = ui.app().await?.accept_link(inv).await?;
        return Ok(Html(shell("Invite", "", &report_html(&r))).into_response());
    }
    Ok(Redirect::to("/welcome").into_response())
}

async fn start_unlock(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    if ui.a.lock().await.is_some() { return Ok(Redirect::to("/").into_response()); }
    let (path, o, pass) = (ui.boot.store.clone(), opts(&ui), field(&f, "pass").as_bytes().to_vec());
    let a = tokio::task::spawn_blocking(move || Agora::open(&path, &pass, o)).await?.map_err(|_| UiErr(StatusCode::FORBIDDEN, "wrong passphrase (or the file is damaged)".into()))?;
    install(&ui, a).await?;
    Ok(Redirect::to("/").into_response())
}

async fn start_restore(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    if ui.a.lock().await.is_some() { return Err(bad("close Agora first: restoring replaces this device's data")); }
    let pass = field(&f, "pass").as_bytes().to_vec();
    if pass.len() < 8 { return Err(bad("the passphrase needs at least 8 characters")); }
    let (path, o) = (ui.boot.store.clone(), opts(&ui));
    let kit = field(&f, "kit").trim().to_string();
    let code = field(&f, "code").trim().to_string();
    let shards: Vec<String> = lines(field(&f, "shards"));
    let a = tokio::task::spawn_blocking(move || -> agora_client::app::Result<Agora> {
        if path.exists() { Store::wipe(&path)?; }
        if !kit.is_empty() { Agora::restore_from_kit(&path, &pass, o, &kit, &code) }
        else { let s: Vec<&str> = shards.iter().map(String::as_str).collect(); Agora::restore_from_shards(&path, &pass, o, &s) }
    }).await??;
    let n = a.personas().len();
    install(&ui, a).await?;
    let b = format!("<div class=card><h1>Identity restored</h1><p>{n} identit{} restored. Your communities will refresh as soon as the private connection is ready.</p><p><a class=btn href=\"/\">Continue</a></p></div>", if n == 1 { "y" } else { "ies" });
    Ok(ui.page("Restored", b).await)
}

async fn welcome(State(ui): State<Arc<Ui>>) -> R {
    let a = ui.app().await?;
    let me = a.personas().into_iter().next();
    drop(a);
    let b = format!(concat!("<div class=card><h1>You're in</h1>",
        "<p>Your anonymous identity was created on this device{}. Nobody, not even the servers, knows it is you.</p>",
        "<ul><li><a href=\"/discover\">Find communities</a>: open an invite, browse directories, or search.</li>",
        "<li><a href=\"/recovery\">Make a recovery kit</a> (recommended): without it, losing this device means losing this identity. No email, no cloud.</li>",
        "<li><a href=\"/settings\">Privacy settings</a>: text-only mode, delayed sending, separate identities.</li></ul></div>"),
        me.map(|p| format!(" (<code>{}</code>)", short(&p.pubkey.to_hex()))).unwrap_or_default());
    Ok(ui.page("Welcome", b).await)
}

// ------------------------------------------------------------------ discovery

async fn discover(State(ui): State<Arc<Ui>>) -> R {
    let a = ui.app().await?;
    let dir = a.directory();
    let recs = a.recommendations(10);
    let dirs = a.store.data.dir_subs.clone();
    let drelays = a.store.data.discovery_relays.clone();
    let feeds = a.store.data.nostr_feeds.clone();
    let joined = a.joined_communities();
    let dir_titles: Vec<String> = dirs.iter().map(|r| a.latest_obj(agora_proto::kinds::DIRECTORY, r).and_then(|e| agora_proto::social::parse_directory(e).ok()).map(|d| d.title).unwrap_or_else(|| "(not fetched yet)".into())).collect();
    drop(a);
    let mut b = format!(concat!("<div class=card><h1>Discover</h1><form method=post action=\"/open\">{}",
        "<label>Open an invite or community link<input name=link required placeholder=\"agora://invite/… or agora://c/…\"></label><button>Preview</button></form>",
        "<form method=post action=\"/accept-file\" enctype=multipart/form-data><input type=hidden name=csrf value=\"{}\">",
        "<label>…or an invite file (lets you read the community at once, even offline)<input type=file name=file accept=\".json,application/json\"></label><button>Open file</button></form></div>"),
        ui.csrf(), ui.csrf);
    if !recs.is_empty() {
        b.push_str("<div class=card><h2>Suggested for you</h2><p class=muted>Worked out on this device from what you joined, liked and the directories you follow. Nothing about this is sent anywhere.</p><ul class=list>");
        for r in &recs {
            let relays = dir.iter().find(|d| d.entry.community == r.id).map(|d| d.entry.relays.clone()).unwrap_or_default();
            b.push_str(&format!("<li><b>{}</b> <span class=muted>{}</span> {}</li>", esc(&r.name), esc(&r.reasons.join("; ")), join_button(&ui, &r.id, &relays)));
        }
        b.push_str("</ul></div>");
    }
    b.push_str("<div class=card><h2>Directories</h2>");
    if dir.is_empty() { b.push_str("<p class=muted>No directory entries yet. Directories are lists of communities that anyone can publish and sign; follow the ones you trust (invites often include one).</p>"); }
    b.push_str("<ul class=list>");
    for d in &dir {
        b.push_str(&format!("<li><b>{}</b> — {} <span class=muted>listed by {}</span> {}</li>", esc(&d.entry.name), esc(&d.entry.about.chars().take(200).collect::<String>()), esc(&d.sources.join(", ")),
            if d.joined { format!("<a href=\"/c/{}\">open</a>", d.entry.community) } else { join_button(&ui, &d.entry.community, &d.entry.relays) }));
    }
    b.push_str("</ul><h3>Directories you follow</h3><ul class=list>");
    for (r, t) in dirs.iter().zip(&dir_titles) { b.push_str(&format!("<li>{} <code>{}/{}</code> {}</li>", esc(t), short(&r.author.to_hex()), esc(&r.d), ui.button("/dirs/unsub", &[("author", &r.author.to_hex()), ("d", &r.d)], "unfollow", ""))); }
    b.push_str(&format!(concat!("</ul><details><summary>Follow a directory</summary><form method=post action=\"/dirs/sub\">{}",
        "<label>Publisher key<input name=author required pattern=\"[0-9a-f]{{64}}\"></label><label>Directory name<input name=d required maxlength=64></label><button>Follow</button></form></details>"), ui.csrf()));
    if !joined.is_empty() {
        b.push_str(&format!("<details><summary>Publish your own directory</summary><form method=post action=\"/dirs/publish\">{}<label>Name (short, no spaces)<input name=d required maxlength=64 value=\"my-picks\"></label><label>Title<input name=title maxlength=300></label>", ui.csrf()));
        for (c, n) in &joined { b.push_str(&format!("<label class=row><input type=checkbox name=\"c_{c}\" value=1> {}</label>", esc(n))); }
        b.push_str("<p class=muted>Published with your current identity, to your discovery servers.</p><button>Publish</button></form></details>");
    }
    b.push_str("</div><div class=card><h2>Discovery servers</h2><p class=muted>Servers used to find directories, lists and (if you allow it) to search. Reached over Tor, a fresh circuit for each lookup.</p><ul class=list>");
    for r in &drelays { b.push_str(&format!("<li><code>{}</code></li>", esc(r))); }
    b.push_str(&format!("</ul><form method=post action=\"/relays/add\">{}<label>Add a server<input name=url required placeholder=\"ws://….onion\"></label><button>Add</button></form></div>", ui.csrf()));
    b.push_str("<div class=card><h2>Public Nostr feeds (read-only)</h2><p class=muted>Read hashtags from public Nostr servers, through Tor, as plain text. Agora never posts there and never loads their images or links.</p><ul class=list>");
    for (i, f) in feeds.iter().enumerate() {
        b.push_str(&format!("<li><a href=\"/nostr/{i}\">{}</a> <span class=muted>#{}</span> {}</li>", esc(if f.name.is_empty() { "feed" } else { &f.name }), esc(&f.hashtags.join(" #")), ui.button("/nostr/remove", &[("i", &i.to_string())], "remove", "")));
    }
    b.push_str(&format!(concat!("</ul><details><summary>Add a feed</summary><form method=post action=\"/nostr/add\">{}<label>Name<input name=name maxlength=40></label>",
        "<label>Servers (one per line)<textarea name=relays rows=2 placeholder=\"wss://….onion or wss://relay.example\"></textarea></label>",
        "<label>Hashtags (space separated)<input name=tags placeholder=\"privacy tor\"></label><button>Add</button></form></details></div>"), ui.csrf()));
    Ok(ui.page("Discover", b).await)
}

fn join_button(ui: &Ui, c: &EventId, relays: &[String]) -> String {
    if relays.is_empty() { return String::new(); }
    let link = AgoraLink::Community { id: *c, relays: relays.to_vec() }.to_uri();
    ui.button("/accept", &[("link", &link)], "join", "")
}

fn report_html(r: &InviteReport) -> String {
    let mut s = String::from("<div class=card>");
    if r.pending { s.push_str("<h1>Saved for later</h1><p>You'll join as soon as the private connection is ready. Nothing else to do.</p>"); }
    else { s.push_str("<h1>Joined</h1>"); }
    if r.verified { s.push_str("<p>✔ This invite was signed by a moderator of the community: their recommended trusted members and filter lists are now active for you.</p>"); }
    else if !r.joined.is_empty() { s.push_str("<p class=muted>This invite wasn't signed by a moderator, so it only added the community (and any suggested lists as warnings, not filters).</p>"); }
    if r.imported > 0 { s.push_str(&format!("<p>{} posts and comments loaded from the invite file, all signature-checked.</p>", r.imported)); }
    for c in &r.joined { s.push_str(&format!("<p><a class=btn href=\"/c/{c}\">Open the community</a></p>")); }
    if r.joined.is_empty() { s.push_str("<p><a href=\"/\">Home</a></p>"); }
    s.push_str("</div>");
    s
}

/// Preview only: parses and verifies the link and shows what accepting it would do.
async fn open_link(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let link = field(&f, "link").trim().to_string();
    let p = ui.app().await?.preview_link(&link)?;
    let mut b = String::from("<div class=card>");
    match p {
        LinkPreview::Community { id, relays, name } => {
            b.push_str(&format!("<h1>{}</h1><p class=muted>Community <code>{}</code> on {} server{}</p>", esc(name.as_deref().unwrap_or("A community")), short(&id.to_hex()), relays.len(), if relays.len() == 1 { "" } else { "s" }));
            for r in &relays { b.push_str(&format!("<div><code>{}</code></div>", esc(r))); }
        }
        LinkPreview::Invite(inv) => {
            let pk = &inv.pack;
            b.push_str(&format!("<h1>{}</h1><p>{}</p>", esc(&pk.title), esc(&pk.about)));
            for c in &pk.communities { b.push_str(&format!("<p><b>{}</b> — {}</p>", esc(&c.name), esc(&c.about))); }
            b.push_str(&format!("<p class=muted>Signed by <code>{}</code>. {}</p>", short(&inv.event.pubkey.to_hex()), match inv.signer_is_mod {
                Some(true) => "✔ a current moderator of this community.",
                Some(false) => "Not a moderator of this community: its trust suggestions will be ignored.",
                None => "Whether the signer is a moderator is checked when you join.",
            }));
            b.push_str(&format!("<p class=muted>Includes {} trusted member{}, {} filter list{}, {} director{}.</p>", pk.anchors.len(), if pk.anchors.len() == 1 { "" } else { "s" }, pk.lists.len(), if pk.lists.len() == 1 { "" } else { "s" }, pk.directories.len(), if pk.directories.len() == 1 { "y" } else { "ies" }));
        }
    }
    b.push_str(&ui.button("/accept", &[("link", &link)], "Join", ""));
    b.push_str("</div>");
    Ok(ui.page("Invite", b).await)
}

async fn accept(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let r = ui.app().await?.accept_link(field(&f, "link").trim()).await?;
    Ok(ui.page("Joined", report_html(&r)).await)
}

async fn accept_file(State(ui): State<Arc<Ui>>, mut mp: Multipart) -> R {
    let (mut csrf, mut body) = (String::new(), Vec::new());
    while let Some(field) = mp.next_field().await? {
        match field.name().unwrap_or("") {
            "csrf" => csrf = field.text().await?,
            "file" => body = field.bytes().await?.to_vec(),
            _ => {}
        }
    }
    if !ct_eq(&csrf, &ui.csrf) { return Err(UiErr(StatusCode::FORBIDDEN, "missing or bad CSRF token".into())); }
    let s = String::from_utf8(body).map_err(|_| bad("not an Agora invite file"))?;
    let r = ui.app().await?.accept_invite_file(&s).await?;
    Ok(ui.page("Joined", report_html(&r)).await)
}

/// Signs an invite in memory (not stored, not published) and shows it as text and QR.
async fn invite_page(State(ui): State<Arc<Ui>>, Path(id): Path<String>) -> R {
    let c = eid(&id)?;
    let a = ui.app().await?;
    let me = a.persona_for(&c, ui.me());
    let st = a.community_state(&c)?;
    let is_mod = st.charter.mods.contains(&a.keys(me)?.public());
    let ev = a.make_invite(me, &c, &InviteOpts { include_mods: is_mod, ..Default::default() })?;
    let simple = AgoraLink::Community { id: c, relays: a.relays_of(&c)? }.to_uri();
    drop(a);
    let uri = Agora::invite_uri(&ev);
    let b = format!(concat!("<div class=card><h1>Invite people to {}</h1>",
        "<p>Share this link or QR code through any channel you trust. It carries the community's servers{}; it contains nothing about you except the key of the identity that signed it.</p>",
        "<h3>Invite link</h3><textarea readonly rows=4>{}</textarea>{}",
        "<p><a class=btn href=\"/c/{}/invite.json\">Download invite file with recent posts</a> <span class=muted>(people can read it right away, even before Tor is ready)</span></p>",
        "<h3>Short link</h3><textarea readonly rows=2>{}</textarea>{}</div>"),
        esc(&st.charter.name), if is_mod { " and, because you are a moderator, its trusted members" } else { "" }, esc(&uri), qr(&uri), c, esc(&simple), qr(&simple));
    Ok(ui.page("Invite", b).await)
}

async fn invite_file(State(ui): State<Arc<Ui>>, Path(id): Path<String>) -> R {
    let c = eid(&id)?;
    let a = ui.app().await?;
    let me = a.persona_for(&c, ui.me());
    let is_mod = a.community_state(&c)?.charter.mods.contains(&a.keys(me)?.public());
    let ev = a.make_invite(me, &c, &InviteOpts { include_mods: is_mod, ..Default::default() })?;
    let body = a.invite_file(&ev, true);
    Ok(([(header::CONTENT_TYPE, "application/json"), (header::CONTENT_DISPOSITION, "attachment; filename=\"agora-invite.json\"")], body).into_response())
}

async fn identity(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let c = eid(field(&f, "community"))?;
    let mut a = ui.app().await?;
    match field(&f, "mode") {
        "shared" => a.set_community_persona(&c, None)?,
        "separate" => { a.separate_identity(&c, false)?; }
        "burner" => { a.separate_identity(&c, true)?; }
        _ => return Err(bad("unknown mode")),
    }
    Ok(back(&f).into_response())
}

async fn charter_lists(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let c = eid(field(&f, "community"))?;
    ui.app().await?.set_ignore_charter_lists(&c, field(&f, "ignore") == "1")?;
    Ok(back(&f).into_response())
}

async fn mute(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let k = pk_hex(field(&f, "key"))?;
    let mut a = ui.app().await?;
    if field(&f, "undo") == "1" { a.unmute(&k)?; } else { a.mute(k)?; }
    Ok(back(&f).into_response())
}

// ------------------------------------------------------------------ search

async fn search(State(ui): State<Arc<Ui>>, Query(q): Query<F>) -> R {
    let qs = field(&q, "q").chars().take(200).collect::<String>();
    let a = ui.app().await?;
    let hits = if qs.trim().is_empty() { vec![] } else { a.search_local(&qs, 40) };
    let remote = a.store.data.settings.remote_search;
    drop(a);
    let mut b = format!("<div class=card><form method=get action=\"/search\"><label>Search everything on this device<input name=q value=\"{}\" autofocus></label><button>Search</button></form><p class=muted>Searching here never touches the network.</p></div>", esc(&qs));
    if !qs.trim().is_empty() {
        b.push_str("<div class=card><ul class=list>");
        if hits.is_empty() { b.push_str("<li class=muted>Nothing on this device matches.</li>"); }
        for h in &hits {
            let (href, kind) = match h.kind {
                agora_core::search::DocKind::Community => (format!("/c/{}", h.id), "community"),
                agora_core::search::DocKind::Post => (format!("/p/{}", h.id), "post"),
                agora_core::search::DocKind::Comment => (format!("/p/{}", h.id), "comment"),
                agora_core::search::DocKind::Note => (String::new(), "nostr note"),
            };
            let title = if h.title.is_empty() { kind.to_string() } else { h.title.clone() };
            let t = if href.is_empty() { esc(&title) } else { format!("<a href=\"{href}\">{}</a>", esc(&title)) };
            b.push_str(&format!("<li>{t} <span class=muted>{} {}</span><br><span class=muted>{}</span></li>", kind, esc(&h.community_name), esc(&h.snippet)));
        }
        b.push_str("</ul></div>");
        if remote {
            b.push_str(&format!("<div class=card>{}<p class=muted>Asks your discovery and community servers over a brand-new Tor circuit, without any of your identities. The servers see the words you search for, not who you are.</p></div>",
                ui.button("/search/remote", &[("q", &qs)], "Search servers too", "")));
        } else {
            b.push_str("<p class=muted>Searching servers is off. You can allow it in <a href=\"/settings\">Settings</a>.</p>");
        }
    }
    Ok(ui.page("Search", b).await)
}

async fn search_remote(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let qs = field(&f, "q").to_string();
    let a = ui.app().await?;
    let hits = a.search_remote(&qs, &[]).await?;
    let joined: std::collections::HashSet<EventId> = a.store.data.communities.keys().copied().collect();
    drop(a);
    let mut b = format!("<div class=card><h2>Server results for “{}”</h2><p class=muted>Not saved on this device unless you join.</p><ul class=list>", esc(&qs));
    if hits.is_empty() { b.push_str("<li class=muted>No results.</li>"); }
    for h in hits.iter().take(40) {
        let e = &h.event;
        match model::parse_item(e) {
            Ok(model::Item::Genesis(ch)) => b.push_str(&format!("<li><b>{}</b> <span class=muted>community</span> — {} {}</li>", esc(&ch.name), esc(&ch.about.chars().take(200).collect::<String>()),
                if joined.contains(&e.id) { format!("<a href=\"/c/{}\">open</a>", e.id) } else { join_button(&ui, &e.id, &if ch.relays.is_empty() { h.relays.clone() } else { ch.relays.clone() }) })),
            Ok(model::Item::Post(p)) => b.push_str(&format!("<li>{} <span class=muted>post in {}</span> {}</li>", esc(&p.title), short(&p.community.to_hex()),
                if joined.contains(&p.community) { format!("<a href=\"/p/{}\">open</a>", e.id) } else { join_button(&ui, &p.community, &h.relays) })),
            Ok(model::Item::Directory(d)) => b.push_str(&format!("<li><b>{}</b> <span class=muted>directory, {} communities</span> {}</li>", esc(&d.title), d.entries.len(),
                ui.button("/dirs/sub", &[("author", &d.author.to_hex()), ("d", &d.d)], "follow", ""))),
            _ => {}
        }
    }
    b.push_str("</ul></div>");
    Ok(ui.page("Search", b).await)
}

// ------------------------------------------------------------------ lists and mutes

fn label_names() -> &'static [&'static str] { &["spam", "nsfw", "illegal", "harassment", "impersonation", "scam", "other"] }

async fn lists(State(ui): State<Arc<Ui>>) -> R {
    let a = ui.app().await?;
    let subs = a.label_lists();
    let own = a.store.data.list_subs.clone();
    let muted = a.store.data.muted.clone();
    let names: HashMap<EventId, String> = a.joined_communities().into_iter().collect();
    drop(a);
    let mut b = String::from("<div class=card><h1>Filter lists</h1><p class=muted>Signed lists of spam, scams and abuse that anyone can publish: a community's moderators, a group you trust, or you. You choose which to follow and whether matches are hidden or only flagged. They are applied on this device; following one is never announced.</p><ul class=list>");
    if subs.is_empty() { b.push_str("<li class=muted>You don't follow any lists.</li>"); }
    for (s, l) in &subs {
        let scope = s.scope.map(|c| format!(" in {}", names.get(&c).cloned().unwrap_or_else(|| short(&c.to_hex()).to_string()))).unwrap_or_else(|| " everywhere".into());
        let mine = own.contains(s);
        b.push_str(&format!("<li><b>{}</b> <span class=muted>by {} · {} entries · {}{}{}</span> {}</li>",
            esc(&l.as_ref().map(|l| l.title.clone()).filter(|t| !t.is_empty()).unwrap_or_else(|| s.list.d.clone())), short(&s.list.author.to_hex()),
            l.as_ref().map(|l| l.entries.len()).unwrap_or(0), if s.action == ListAction::Hide { "hide" } else { "warn" }, esc(&scope),
            if mine { "" } else { " · adopted by the moderators" },
            if mine { ui.button("/lists/unsub", &[("author", &s.list.author.to_hex()), ("d", &s.list.d), ("scope", &s.scope.map(|c| c.to_hex()).unwrap_or_default())], "unfollow", "") } else { String::new() }));
    }
    b.push_str(&format!(concat!("</ul><details><summary>Follow a list</summary><form method=post action=\"/lists/sub\">{}",
        "<label>Publisher key<input name=author required pattern=\"[0-9a-f]{{64}}\"></label><label>List name<input name=d required maxlength=64></label>",
        "<label>When something matches<select name=action><option value=warn>show a warning</option><option value=hide>hide it</option></select></label>",
        "<button>Follow</button></form></details></div>"), ui.csrf()));
    b.push_str("<div class=card><h2>Muted</h2><p class=muted>Private: mutes stay on this device and are never published.</p><ul class=list>");
    if muted.is_empty() { b.push_str("<li class=muted>Nobody.</li>"); }
    for k in &muted { b.push_str(&format!("<li><code>{}</code> {}</li>", short(&k.to_hex()), ui.button("/mute", &[("key", &k.to_hex()), ("undo", "1"), ("back", "/lists")], "unmute", ""))); }
    b.push_str("</ul></div>");
    b.push_str(&format!(concat!("<details class=card><summary>Publish a list of your own</summary><form method=post action=\"/lists/publish\">{}",
        "<label>Name (short, no spaces)<input name=d required maxlength=64 value=\"my-list\"></label><label>Title<input name=title maxlength=300></label>",
        "<label>Entries, one per line: <code>key|post|media</code> &lt;id&gt; &lt;label&gt; [reason]. Labels: {}.<textarea name=entries rows=5></textarea></label>",
        "<p class=muted>Published with your current identity to your discovery servers. Publishing a new version replaces the old one.</p><button>Publish</button></form></details>"),
        ui.csrf(), label_names().join(", ")));
    Ok(ui.page("Filter lists", b).await)
}

fn objref(f: &F) -> Result<ObjRef, UiErr> {
    let d = field(f, "d").trim().to_string();
    if !agora_proto::social::valid_d(&d) { return Err(bad("name: 1-64 characters")); }
    Ok(ObjRef { author: pk_hex(field(f, "author"))?, d })
}

async fn list_sub(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let list = objref(&f)?;
    let action = if field(&f, "action") == "hide" { ListAction::Hide } else { ListAction::Warn };
    let mut a = ui.app().await?;
    a.subscribe_list(Subscription { list, action, labels: None, scope: None })?;
    let _ = a.sync_lists().await;
    Ok(Redirect::to("/lists").into_response())
}

async fn list_unsub(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let list = objref(&f)?;
    let scope = EventId::from_hex(field(&f, "scope"));
    ui.app().await?.unsubscribe_list(&list, scope)?;
    Ok(Redirect::to("/lists").into_response())
}

async fn list_publish(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let entries = agora_client::app::parse_label_lines(field(&f, "entries")).map_err(|e| bad(&e))?;
    let d = field(&f, "d").trim().to_string();
    let mut a = ui.app().await?;
    let me = ui.me();
    let r = a.publish_label_list(me, &d, field(&f, "title"), "", &entries, vec![]).await?;
    let author = a.keys(me)?.public();
    let _ = a.subscribe_list(Subscription { list: ObjRef { author, d: d.clone() }, action: ListAction::Hide, labels: None, scope: None });
    drop(a);
    let b = format!("<div class=card><h2>List published</h2><p>{}</p><p>Others can follow it with your key <code>{}</code> and the name <code>{}</code>.</p><p><a href=\"/lists\">Back</a></p></div>",
        if r.queued { "It will be sent when the private connection is ready." } else { "Sent." }, author.to_hex(), esc(&d));
    Ok(ui.page("Published", b).await)
}

async fn dir_sub(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let r = objref(&f)?;
    let mut a = ui.app().await?;
    a.subscribe_directory(r)?;
    let _ = a.sync_directories().await;
    Ok(Redirect::to("/discover").into_response())
}

async fn dir_unsub(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    ui.app().await?.unsubscribe_directory(&objref(&f)?)?;
    Ok(Redirect::to("/discover").into_response())
}

async fn dir_publish(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let d = field(&f, "d").trim().to_string();
    let mut a = ui.app().await?;
    let mut entries = Vec::new();
    for (c, _) in a.joined_communities() { if field(&f, &format!("c_{c}")) == "1" { entries.push(a.dir_entry(&c)?); } }
    if entries.is_empty() { return Err(bad("pick at least one community")); }
    let me = ui.me();
    a.publish_directory(me, &d, field(&f, "title"), "", &entries, vec![]).await?;
    let author = a.keys(me)?.public();
    let _ = a.subscribe_directory(ObjRef { author, d });
    Ok(Redirect::to("/discover").into_response())
}

async fn relay_add(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    ui.app().await?.add_discovery_relay(field(&f, "url").trim())?;
    Ok(Redirect::to("/discover").into_response())
}

async fn nostr_add(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let tags: Vec<String> = field(&f, "tags").split_whitespace().map(String::from).collect();
    let mut a = ui.app().await?;
    a.add_nostr_feed(field(&f, "name"), &lines(field(&f, "relays")), &tags)?;
    let _ = a.sync_nostr_feeds().await;
    Ok(Redirect::to("/discover").into_response())
}

async fn nostr_remove(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let i: usize = field(&f, "i").parse().map_err(|_| bad("bad feed"))?;
    ui.app().await?.remove_nostr_feed(i)?;
    Ok(Redirect::to("/discover").into_response())
}

async fn nostr_feed(State(ui): State<Arc<Ui>>, Path(i): Path<usize>) -> R {
    let a = ui.app().await?;
    let feed = a.store.data.nostr_feeds.get(i).cloned().ok_or_else(|| UiErr(StatusCode::NOT_FOUND, "no such feed".into()))?;
    let notes = a.nostr_notes(i, 100);
    drop(a);
    let mut b = format!("<div class=card><h1>{}</h1><p class=muted>#{} · public Nostr, read-only, plain text. Links are shown as text and never opened.</p></div>", esc(&feed.name), esc(&feed.hashtags.join(" #")));
    if notes.is_empty() { b.push_str("<p class=muted>Nothing yet. Press sync to fetch.</p>"); }
    for n in &notes {
        b.push_str(&format!("<div class=card><p class=muted><code>{}</code> · {}</p>", short(&n.author.to_hex()), ago(n.created_at)));
        if let Some(cw) = &n.content_warning { b.push_str(&format!("<details><summary>Content warning: {}</summary>", esc(cw))); }
        b.push_str(&format!("<div class=body>{}</div>", esc(&n.content).replace('\n', "<br>")));
        if n.content_warning.is_some() { b.push_str("</details>"); }
        b.push_str(&ui.button("/mute", &[("key", &n.author.to_hex()), ("back", &format!("/nostr/{i}"))], "mute", ""));
        b.push_str("</div>");
    }
    Ok(ui.page("Nostr", b).await)
}

// ------------------------------------------------------------------ recovery

async fn recovery(State(ui): State<Arc<Ui>>) -> R {
    let a = ui.app().await?;
    let burners = a.personas().iter().filter(|p| p.burner).count();
    drop(a);
    let b = format!(concat!("<div class=card><h1>Don't lose your identity</h1>",
        "<p>Your identity exists only on this device. To get it back after losing the device, keep one of these somewhere safe. Neither needs an email, a phone number or any cloud account.</p>",
        "<h2>Recovery kit + code</h2><p>An encrypted kit (save or print it anywhere, even somewhere not very private) and a short recovery code (write it on paper, keep it apart from the kit). Both are needed to restore. The kit also remembers your communities, lists and directories.</p>",
        "<form method=post action=\"/recovery/kit\">{}<button>Make a recovery kit</button></form>",
        "<h2>Split between people or devices</h2><p>Split your identity into pieces, and give them to friends or your other devices. Any few of them (you choose how many) restore it; fewer reveal nothing at all.</p>",
        "<form method=post action=\"/recovery/shards\">{}<label>Pieces in total<input type=number name=n min=2 max=10 value=5></label><label>Pieces needed to restore<input type=number name=k min=2 max=10 value=3></label><button>Make pieces</button></form>",
        "{}</div>"), ui.csrf(), ui.csrf(),
        if burners > 0 { format!("<p class=warn>{burners} burner identit{} on this device {} never included: by design, losing this device loses {}.</p>", if burners == 1 { "y" } else { "ies" }, if burners == 1 { "is" } else { "are" }, if burners == 1 { "it" } else { "them" }) } else { String::new() });
    Ok(ui.page("Recovery", b).await)
}

/// POST, not GET: secrets are produced only on an explicit request, never cached (no-store).
async fn recovery_kit(State(ui): State<Arc<Ui>>) -> R {
    let (kit, code) = ui.app().await?.recovery_kit();
    let b = format!(concat!("<div class=card><h1>Your recovery kit</h1>",
        "<h3>1. Recovery code — write it on paper</h3><p class=code><code>{}</code></p>",
        "<h3>2. Kit — save it (a file, a printout, a photo of the QR)</h3><textarea readonly rows=6>{}</textarea>{}",
        "<p class=muted>The kit is useless without the code, and the code is useless without the kit. This page is not saved anywhere; close it when done.</p></div>"),
        esc(&code), esc(&kit), qr(&kit));
    Ok(ui.page("Recovery kit", b).await)
}

async fn recovery_shards(State(ui): State<Arc<Ui>>, Form(f): Form<F>) -> R {
    let n: u8 = field(&f, "n").parse().map_err(|_| bad("pieces in total: 2-10"))?;
    let k: u8 = field(&f, "k").parse().map_err(|_| bad("pieces needed: 2-10"))?;
    if !(2..=10).contains(&n) || !(2..=n).contains(&k) { return Err(bad("choose 2-10 pieces, and needed ≤ total")); }
    let shards = ui.app().await?.recovery_shards(k, n)?;
    let mut b = format!("<div class=card><h1>{n} recovery pieces</h1><p>Give each piece to a different person or device. Any {k} of them restore your identity; fewer reveal nothing. Communities have to be rejoined after restoring from pieces.</p></div>");
    for (i, s) in shards.iter().enumerate() { b.push_str(&format!("<div class=card><h3>Piece {}</h3><textarea readonly rows=2>{}</textarea>{}</div>", i + 1, esc(s), qr(s))); }
    Ok(ui.page("Recovery pieces", b).await)
}
