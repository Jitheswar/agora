//! A small, transport-neutral command API over [Agora] for app front-ends: the
//! C ABI in agora-ffi (Android / iOS / other languages) and the native desktop
//! client. Requests and responses are JSON objects:
//!
//!   {"op":"feed","community":"<hex>","sort":"hot","limit":25}
//!   -> {"ok":{"items":[...]}}   or   {"error":"..."}
//!
//! Everything still goes through the same client core, so the invariants hold
//! unchanged: one Tor isolation token per persona, encrypted store only, no
//! clearnet. A [Session] may run its own managed Tor; until Tor has bootstrapped
//! the user can read the cache and actions are signed and queued.
use crate::app::{Agora, InviteOpts, LinkPreview, Network, Options};
use agora_net::tor::Bootstrapping;
use agora_core::labels::{ListAction, Subscription};
use agora_core::rank::Sort;
use agora_proto::social::ObjRef;
use agora_proto::{EventId, PubKey};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::Arc;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Path of the encrypted store.
    pub store: PathBuf,
    /// "embedded" (default when built with embedded Tor: Tor inside the app, nothing
    /// to install), "tor" (an existing Tor at socks, e.g. Orbot or Tor Browser),
    /// "managed" (start a tor program), "loopback" (dev only).
    #[serde(default = "default_net")]
    pub network: String,
    #[serde(default = "default_socks")]
    pub socks: String,
    #[serde(default = "default_tor_bin")]
    pub tor_bin: String,
}
fn default_net() -> String { if cfg!(feature = "embedded-tor") { "embedded".into() } else { "tor".into() } }
fn default_socks() -> String { "127.0.0.1:9050".into() }
fn default_tor_bin() -> String { "tor".into() }

struct Inner {
    a: tokio::sync::Mutex<Option<Agora>>,
    store: PathBuf,
    opts: Options,
    tor_pct: AtomicU8,
    persona: AtomicU32,
}

pub struct Session { rt: tokio::runtime::Runtime, inner: Arc<Inner> }

type Res = std::result::Result<Value, String>;

fn s<'a>(v: &'a Value, k: &str) -> &'a str { v.get(k).and_then(Value::as_str).unwrap_or("") }
fn id(v: &Value, k: &str) -> std::result::Result<EventId, String> { EventId::from_hex(s(v, k)).ok_or_else(|| format!("{k}: expected a 64-character hex id")) }
fn pk(v: &Value, k: &str) -> std::result::Result<PubKey, String> { PubKey::from_hex(s(v, k)).ok_or_else(|| format!("{k}: expected a 64-character hex key")) }
fn e<E: std::fmt::Display>(x: E) -> String { x.to_string() }

impl Session {
    pub fn new(config_json: &str) -> std::result::Result<Self, String> {
        let cfg: Config = serde_json::from_str(config_json).map_err(e)?;
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(e)?;
        let (net, tor): (Network, Option<Box<dyn Bootstrapping>>) = match cfg.network.as_str() {
            "loopback" => (Network::LoopbackDev, None),
            "tor" => (Network::Tor { socks: cfg.socks.parse().map_err(|_| "socks: expected host:port".to_string())? }, None),
            "managed" => {
                let t = rt.block_on(agora_net::tor::ManagedTor::start(&cfg.store.with_extension("tor"), &cfg.tor_bin)).map_err(|x| format!("starting Tor: {x}"))?;
                (Network::Tor { socks: t.socks }, Some(Box::new(t)))
            }
            #[cfg(feature = "embedded-tor")]
            "embedded" => {
                let t = agora_net::embedded::EmbeddedTor::new(&cfg.store.with_extension("arti"));
                rt.block_on(async { t.start() }).map_err(|x| format!("starting Tor: {x}"))?;
                (Network::Embedded(t.clone()), Some(Box::new(t)))
            }
            o => return Err(format!("unknown network {o}")),
        };
        let inner = Arc::new(Inner { a: tokio::sync::Mutex::new(None), store: cfg.store, opts: Options::new(net), tor_pct: AtomicU8::new(if tor.is_some() { 0 } else { 100 }), persona: AtomicU32::new(0) });
        if let Some(mut t) = tor {
            let i = inner.clone();
            rt.spawn(async move {
                loop {
                    i.tor_pct.store(t.progress(), Ordering::Relaxed);
                    if t.stopped().is_some() { break; }
                    if t.progress() >= 100 { if let Some(a) = i.a.lock().await.as_mut() { if !a.is_online() { let _ = a.go_online().await; } } }
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            });
        }
        Ok(Session { rt, inner })
    }

    /// Blocking call (use from a background thread). Never panics across the boundary.
    pub fn call(&self, request_json: &str) -> String {
        let out = match serde_json::from_str::<Value>(request_json) {
            Ok(v) => self.rt.block_on(self.dispatch(v)),
            Err(x) => Err(format!("bad request: {x}")),
        };
        match out { Ok(v) => json!({ "ok": v }).to_string(), Err(m) => json!({ "error": m }).to_string() }
    }

    async fn install(&self, mut a: Agora) {
        a.set_online(self.inner.tor_pct.load(Ordering::Relaxed) >= 100);
        self.inner.persona.store(a.personas().first().map(|p| p.index).unwrap_or(0), Ordering::Relaxed);
        *self.inner.a.lock().await = Some(a);
    }

    async fn dispatch(&self, v: Value) -> Res {
        let op = s(&v, "op").to_string();
        let i = &self.inner;
        // Ops that work while locked.
        match op.as_str() {
            "status" => {
                let g = i.a.lock().await;
                return Ok(json!({ "exists": i.store.exists(), "unlocked": g.is_some(), "online": g.as_ref().is_some_and(|a| a.is_online()), "tor_progress": i.tor_pct.load(Ordering::Relaxed),
                    "outbox": g.as_ref().map(|a| a.outbox_len()).unwrap_or(0) }));
            }
            "create" => {
                if i.store.exists() { return Err("already set up".into()); }
                let pass = s(&v, "pass").as_bytes().to_vec();
                if pass.len() < 8 { return Err("the passphrase needs at least 8 characters".into()); }
                let (p, o) = (i.store.clone(), i.opts.clone());
                let mut a = tokio::task::spawn_blocking(move || Agora::create(&p, &pass, o)).await.map_err(e)?.map_err(e)?;
                a.store.data.onboarded = true;
                a.save().map_err(e)?;
                let pk = a.personas()[0].pubkey.to_hex();
                self.install(a).await;
                return Ok(json!({ "pubkey": pk }));
            }
            "unlock" => {
                let (p, o, pass) = (i.store.clone(), i.opts.clone(), s(&v, "pass").as_bytes().to_vec());
                let a = tokio::task::spawn_blocking(move || Agora::open(&p, &pass, o)).await.map_err(e)?.map_err(|_| "wrong passphrase (or damaged file)".to_string())?;
                self.install(a).await;
                return Ok(json!({}));
            }
            "lock" => { if let Some(a) = i.a.lock().await.take() { a.save().map_err(e)?; } return Ok(json!({})); }
            "restore_kit" | "restore_shards" => {
                if i.a.lock().await.is_some() { return Err("lock first".into()); }
                if i.store.exists() { return Err("a store already exists on this device; wipe it first".into()); }
                let (p, o, pass) = (i.store.clone(), i.opts.clone(), s(&v, "pass").as_bytes().to_vec());
                if pass.len() < 8 { return Err("the passphrase needs at least 8 characters".into()); }
                let v2 = v.clone();
                let a = tokio::task::spawn_blocking(move || if op == "restore_kit" { Agora::restore_from_kit(&p, &pass, o, s(&v2, "kit"), s(&v2, "code")) } else {
                    let sh: Vec<String> = v2["shards"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
                    let r: Vec<&str> = sh.iter().map(String::as_str).collect();
                    Agora::restore_from_shards(&p, &pass, o, &r)
                }).await.map_err(e)?.map_err(e)?;
                let n = a.personas().len();
                self.install(a).await;
                return Ok(json!({ "personas": n }));
            }
            _ => {}
        }
        let mut g = i.a.lock().await;
        let a = g.as_mut().ok_or("locked")?;
        let me = i.persona.load(Ordering::Relaxed);
        let rep = |r: crate::app::PublishReport| json!({ "id": r.event.id.to_hex(), "accepted": r.accepted(), "queued": r.queued, "scheduled_at": r.scheduled_at });
        Ok(match op.as_str() {
            "personas" => json!(a.personas().into_iter().map(|p| json!({ "index": p.index, "label": p.label, "pubkey": p.pubkey.to_hex(), "burner": p.burner, "current": p.index == me })).collect::<Vec<_>>()),
            "new_persona" => { let p = if v["burner"].as_bool() == Some(true) { a.new_burner_persona(s(&v, "label")) } else { a.new_persona(s(&v, "label")) }.map_err(e)?; json!({ "index": p.index, "pubkey": p.pubkey.to_hex() }) }
            "use_persona" => { let n = v["index"].as_u64().ok_or("index")? as u32; a.personas().iter().find(|p| p.index == n).ok_or("no such persona")?; i.persona.store(n, Ordering::Relaxed); json!({}) }
            "communities" => json!(a.joined_communities().into_iter().map(|(c, n)| json!({ "id": c.to_hex(), "name": n })).collect::<Vec<_>>()),
            "community" => {
                let c = id(&v, "community")?;
                let st = a.community_state(&c).map_err(e)?;
                json!({ "name": st.charter.name, "about": st.charter.about, "rules": st.charter.rules, "mods": st.charter.mods.iter().map(|m| m.to_hex()).collect::<Vec<_>>(), "threshold": st.charter.threshold, "persona": a.persona_for(&c, me) })
            }
            "feed" => {
                let c = id(&v, "community")?;
                let sort: Sort = s(&v, "sort").parse().unwrap_or(Sort::Hot);
                let limit = v["limit"].as_u64().unwrap_or(25).min(200) as usize;
                let text_only = a.store.data.settings.text_only;
                json!({ "items": a.feed(&c, sort, limit).map_err(e)?.into_iter().map(|f| json!({
                    "id": f.post.id.to_hex(), "author": f.post.author.to_hex(), "title": f.post.title, "body": f.post.body, "created_at": f.post.created_at,
                    "score": f.score, "comments": f.comments, "removed": f.removed, "saved": f.saved, "label": f.label,
                    "link": f.link.map(|l| json!({ "url": l.url, "host": l.host, "suspicious": l.suspicious })),
                    "media": if text_only { 0 } else { f.post.media.len() } })).collect::<Vec<_>>() })
            }
            "thread" => {
                let p = id(&v, "post")?;
                json!(a.thread(&p).map_err(e)?.into_iter().map(|n| json!({ "id": n.id.to_hex(), "author": n.author.to_hex(), "parent": n.parent.to_hex(), "body": n.body, "depth": n.depth, "score": n.score, "removed": n.removed, "created_at": n.created_at, "label": n.label })).collect::<Vec<_>>())
            }
            "post" => { let c = id(&v, "community")?; let who = a.persona_for(&c, me); let link = Some(s(&v, "link")).filter(|l| !l.is_empty()); rep(a.post(who, c, s(&v, "title"), s(&v, "body"), link, &[]).await.map_err(e)?) }
            "comment" => { let p = id(&v, "parent")?; let who = a.community_of_event(&p).map(|c| a.persona_for(&c, me)).unwrap_or(me); rep(a.comment(who, p, s(&v, "body")).await.map_err(e)?) }
            "vote" => { let t = id(&v, "target")?; let who = a.community_of_event(&t).map(|c| a.persona_for(&c, me)).unwrap_or(me); rep(a.vote(who, t, v["dir"].as_i64().unwrap_or(1).clamp(-1, 1) as i8).await.map_err(e)?) }
            "sync" => {
                if !a.is_online() { return Err("still connecting privately".into()); }
                a.flush_outbox().await.map_err(e)?;
                let mut n = 0;
                for (c, _) in a.joined_communities() { n += a.sync(&c).await.map(|r| r.new_events).unwrap_or(0); }
                let _ = a.sync_lists().await; let _ = a.sync_directories().await; let _ = a.sync_nostr_feeds().await;
                a.save().map_err(e)?;
                json!({ "new_events": n })
            }
            "preview_link" => match a.preview_link(s(&v, "link")).map_err(e)? {
                LinkPreview::Community { id, relays, name } => json!({ "type": "community", "id": id.to_hex(), "relays": relays, "name": name }),
                LinkPreview::Invite(p) => json!({ "type": "invite", "title": p.pack.title, "about": p.pack.about, "signer": p.event.pubkey.to_hex(), "signer_is_mod": p.signer_is_mod,
                    "communities": p.pack.communities.iter().map(|c| json!({ "id": c.community.to_hex(), "name": c.name, "about": c.about })).collect::<Vec<_>>(), "anchors": p.pack.anchors.len(), "lists": p.pack.lists.len() }),
            },
            "open_link" => { let r = a.accept_link(s(&v, "link")).await.map_err(e)?; json!({ "joined": r.joined.iter().map(|c| c.to_hex()).collect::<Vec<_>>(), "pending": r.pending, "verified": r.verified, "anchors": r.anchors, "lists": r.lists }) }
            "open_invite_file" => { let r = a.accept_invite_file(s(&v, "json")).await.map_err(e)?; json!({ "joined": r.joined.iter().map(|c| c.to_hex()).collect::<Vec<_>>(), "pending": r.pending, "verified": r.verified, "imported": r.imported }) }
            "invite" => {
                let c = id(&v, "community")?;
                let who = a.persona_for(&c, me);
                let is_mod = a.community_state(&c).map_err(e)?.charter.mods.contains(&a.keys(who).map_err(e)?.public());
                let ev = a.make_invite(who, &c, &InviteOpts { include_mods: is_mod, ..Default::default() }).map_err(e)?;
                let uri = Agora::invite_uri(&ev);
                json!({ "uri": uri, "qr_svg": crate::qr::svg(&uri), "trusted": is_mod })
            }
            "search" => json!(a.search_local(s(&v, "q"), v["limit"].as_u64().unwrap_or(30).min(200) as usize).into_iter().map(|h| json!({ "id": h.id.to_hex(), "kind": format!("{:?}", h.kind).to_lowercase(), "community": h.community.map(|c| c.to_hex()), "community_name": h.community_name, "title": h.title, "snippet": h.snippet })).collect::<Vec<_>>()),
            "search_remote" => json!(a.search_remote(s(&v, "q"), &[]).await.map_err(e)?.into_iter().map(|h| json!({ "event": h.event, "relays": h.relays })).collect::<Vec<_>>()),
            "discover" => json!({
                "directory": a.directory().into_iter().map(|d| json!({ "id": d.entry.community.to_hex(), "name": d.entry.name, "about": d.entry.about, "relays": d.entry.relays, "sources": d.sources, "joined": d.joined,
                    "link": agora_proto::social::AgoraLink::Community { id: d.entry.community, relays: d.entry.relays.clone() }.to_uri() })).collect::<Vec<_>>(),
                "recommendations": a.recommendations(10).into_iter().map(|r| json!({ "id": r.id.to_hex(), "name": r.name, "reasons": r.reasons })).collect::<Vec<_>>(),
            }),
            "follow_directory" => { a.subscribe_directory(ObjRef { author: pk(&v, "author")?, d: s(&v, "d").into() }).map_err(e)?; let _ = a.sync_directories().await; json!({}) }
            "follow_list" => {
                let sub = Subscription { list: ObjRef { author: pk(&v, "author")?, d: s(&v, "d").into() }, action: if s(&v, "action") == "hide" { ListAction::Hide } else { ListAction::Warn }, labels: None, scope: None };
                a.subscribe_list(sub).map_err(e)?; let _ = a.sync_lists().await; json!({})
            }
            "mute" => { let k = pk(&v, "pubkey")?; if v["undo"].as_bool() == Some(true) { a.unmute(&k) } else { a.mute(k) }.map_err(e)?; json!({}) }
            "separate_identity" => { let c = id(&v, "community")?; let p = a.separate_identity(&c, v["burner"].as_bool() == Some(true)).map_err(e)?; json!({ "index": p.index }) }
            "recovery_kit" => { let (kit, code) = a.recovery_kit(); json!({ "kit": kit, "code": *code, "qr_svg": crate::qr::svg(&kit) }) }
            "recovery_shards" => json!(a.recovery_shards(v["k"].as_u64().unwrap_or(2) as u8, v["n"].as_u64().unwrap_or(3) as u8).map_err(e)?.iter().map(|x| x.to_string()).collect::<Vec<_>>()),
            "settings" => { let st = &a.store.data.settings; json!({ "text_only": st.text_only, "remote_search": st.remote_search, "data_saver": st.data_saver, "send_delay_mean_secs": st.send_delay_mean_secs, "strip_audio": st.strip_audio }) }
            "set" => {
                let st = &mut a.store.data.settings;
                let b = |k: &str| v[k].as_bool();
                if let Some(x) = b("text_only") { st.text_only = x; }
                if let Some(x) = b("remote_search") { st.remote_search = x; }
                if let Some(x) = b("data_saver") { st.data_saver = x; }
                if let Some(x) = b("strip_audio") { st.strip_audio = x; }
                if let Some(x) = v["send_delay_mean_secs"].as_u64() { st.send_delay_mean_secs = x.min(crate::app::MAX_SEND_DELAY_SECS); }
                a.save().map_err(e)?;
                json!({})
            }
            o => return Err(format!("unknown op {o}")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ok(r: &str) -> Value { let v: Value = serde_json::from_str(r).unwrap(); assert!(v.get("error").is_none(), "{r}"); v["ok"].clone() }
    #[test]
    fn lifecycle_recovery_and_errors() {
        let d = tempfile::tempdir().unwrap();
        let cfg = |p: &str| json!({ "store": d.path().join(p), "network": "loopback" }).to_string();
        let s = Session::new(&cfg("a.store")).unwrap();
        assert_eq!(ok(&s.call(r#"{"op":"status"}"#))["exists"], false);
        assert!(s.call(r#"{"op":"personas"}"#).contains("locked"));
        assert!(s.call("not json").contains("bad request"));
        assert!(s.call(r#"{"op":"create","pass":"short"}"#).contains("8 characters"));
        let pkey = ok(&s.call(r#"{"op":"create","pass":"long enough pass"}"#))["pubkey"].as_str().unwrap().to_string();
        assert!(s.call(r#"{"op":"feed","community":"zz"}"#).contains("hex id"));
        ok(&s.call(r#"{"op":"set","text_only":true}"#));
        assert_eq!(ok(&s.call(r#"{"op":"settings"}"#))["text_only"], true);
        let b = ok(&s.call(r#"{"op":"new_persona","label":"b","burner":true}"#));
        assert_eq!(b["index"], 1);
        let kit = ok(&s.call(r#"{"op":"recovery_kit"}"#));
        let shards = ok(&s.call(r#"{"op":"recovery_shards","k":2,"n":3}"#));
        ok(&s.call(r#"{"op":"lock"}"#));
        assert!(s.call(r#"{"op":"unlock","pass":"wrong wrong"}"#).contains("wrong passphrase"));
        ok(&s.call(r#"{"op":"unlock","pass":"long enough pass"}"#));
        // restore on "new devices"
        let s2 = Session::new(&cfg("b.store")).unwrap();
        ok(&s2.call(&json!({ "op": "restore_kit", "pass": "another pass", "kit": kit["kit"], "code": kit["code"] }).to_string()));
        let ps = ok(&s2.call(r#"{"op":"personas"}"#));
        assert_eq!(ps.as_array().unwrap().len(), 1, "burner not restored");
        assert_eq!(ps[0]["pubkey"], pkey.as_str());
        let s3 = Session::new(&cfg("c.store")).unwrap();
        ok(&s3.call(&json!({ "op": "restore_shards", "pass": "another pass", "shards": [shards[0], shards[2]] }).to_string()));
        assert_eq!(ok(&s3.call(r#"{"op":"personas"}"#))[0]["pubkey"], pkey.as_str());
    }
}
