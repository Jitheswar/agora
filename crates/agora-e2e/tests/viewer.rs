//! The read-only public web viewer, end to end against real relay processes.
//!
//! * A fresh browser session (no cookies, no prior state) opens a permalink to a
//!   reply buried 8 levels deep in a 60+ comment thread: it lands on the
//!   highlighted reply with its whole ancestor chain above it and only its direct
//!   replies below, and can expand to the full thread focused on the reply.
//! * Relays are compromised: one serves an altered copy of the reply, the other an
//!   altered ancestor. Neither alteration is ever rendered.
//! * Relays die: the viewer keeps serving from the other one.
//! * Pages are locked down: strict CSP, no scripts, no third-party resources,
//!   no cookies, escaped XSS and BiDi payloads, honest clearnet/onion banner.
use agora_client::pool::{Pool, PoolOpts};
use agora_e2e::web::{between, http};
use agora_e2e::*;
use agora_proto::model::{self, unix_now};
use agora_proto::{Event, Keys};
use std::io::BufRead;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const NO_POW: &str = "[pow]\nbase_bits = 0\nnew_key_bits = 0\nreport_bits = 0\nappeal_bits = 0\ngenesis_bits = 0\n";

struct Proc(Child);
impl Drop for Proc { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }

/// Start a process and wait for a stdout line starting with `ready`; returns the rest of the line.
fn start_until(cmd: &mut Command, ready: &str) -> (Proc, String, std::io::Lines<std::io::BufReader<std::process::ChildStdout>>) {
    let mut c = Proc(cmd.stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().expect("spawn"));
    let mut lines = std::io::BufReader::new(c.0.stdout.take().unwrap()).lines();
    let t = std::time::Instant::now();
    loop {
        let l = lines.next().expect("process exited before it was ready").unwrap();
        if let Some(rest) = l.strip_prefix(ready) { return (c, rest.trim().to_string(), lines); }
        assert!(t.elapsed() < Duration::from_secs(120), "not ready");
    }
}

fn viewer(relays: &[String]) -> (Proc, u16) {
    let mut cmd = Command::new(build_bins().join("agora-relay"));
    cmd.args(["viewer", "--listen", "127.0.0.1:0", "--cache-secs", "0"]);
    for r in relays { cmd.args(["--relay", r]); }
    let (p, addr, _) = start_until(&mut cmd, "viewer listening on");
    (p, addr.rsplit(':').next().unwrap().parse().unwrap())
}

/// Replace text inside a stored event's JSON: what a compromised relay operator can do.
fn tamper(r: &RelayProc, ev: &Event, from: &str, to: &str) {
    let db = rusqlite::Connection::open(r.dir.join("data/relay.sqlite3")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    let n = db.execute("UPDATE events SET json = replace(json, ?1, ?2) WHERE id = ?3", rusqlite::params![from, to, &ev.id.0[..]]).unwrap();
    assert_eq!(n, 1, "tampered one stored event");
}

fn assert_locked_down(r: &agora_e2e::web::Resp) {
    let csp = &r.headers["content-security-policy"];
    assert!(csp.contains("default-src 'none'") && !csp.contains("script-src") && csp.contains("form-action 'none'") && csp.contains("frame-ancestors 'none'"), "{csp}");
    assert_eq!(r.headers["referrer-policy"], "no-referrer");
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(!r.headers.contains_key("set-cookie"), "no cookies");
    let t = r.text();
    assert!(!t.to_ascii_lowercase().contains("<script"), "no scripts");
    // Every real tag (untrusted text is escaped, so it can't produce one): nothing that loads anything.
    for tag in t.split('<').skip(1).map(|s| &s[..s.find('>').unwrap_or(s.len())]) {
        let name = tag.split([' ', '>']).next().unwrap_or("").to_ascii_lowercase();
        assert!(!["img", "iframe", "script", "object", "embed", "video", "audio", "source", "form", "base", "meta http-equiv"].contains(&name.as_str()), "tag <{tag}>");
        assert!(!tag.contains(" src=") && !tag.contains("srcset"), "tag loads something: <{tag}>");
        if name == "link" { assert!(tag.contains("href=\"/v/style.css\""), "only our stylesheet: <{tag}>"); }
    }
    for href in t.split("href=\"").skip(1).map(|h| &h[..h.find('"').unwrap()]) {
        assert!(href.starts_with("/v/") || href.starts_with('#') || href.starts_with("agora://"), "only same-origin or app links: {href}");
    }
}

fn pos(page: &str, needle: &str) -> usize { page.find(needle).unwrap_or_else(|| panic!("missing {needle:?}")) }

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deep_reply_permalink_fresh_session_tamper_and_failover() {
    let tmp = tempfile::tempdir().unwrap();
    let mut a = RelayProc::start(&tmp.path().join("a"), free_port(), NO_POW);
    let mut b = RelayProc::start(&tmp.path().join("b"), free_port(), NO_POW);
    let relays = vec![a.ws(), b.ws()];
    let now = unix_now();
    let demo = agora_relay::demo::generate(&relays, now, false);
    let mut events = demo.events.clone();
    let cm = |ev: &Event| model::parse_comment(ev).unwrap();
    let find = |text: &str| demo.events.iter().find(|e| e.content == text).unwrap().clone();
    let deep = demo.events.iter().find(|e| e.id == demo.deep_reply).unwrap().clone();
    let chain: Vec<Event> = {
        let mut v = vec![];
        let mut cur = cm(&deep).parent;
        while cur != demo.thread { let e = demo.events.iter().find(|e| e.id == cur).unwrap().clone(); cur = cm(&e).parent; v.push(e); }
        v.reverse();
        v
    };
    assert_eq!(chain.len(), 8, "the reply is 8 levels below a top-level comment");
    // Hostile replies under the deep reply: XSS, a fake image, BiDi spoofing; and a grandchild.
    let mallory = Keys::generate();
    let xss = model::comment(mallory.public(), now - 60, demo.community, demo.thread, demo.deep_reply,
        "<script>alert(1)</script><img src=https://evil.example/t.png> invoice\u{202e}gnp.exe").sign(&mallory).unwrap();
    let child = find("Tested that last week by editing a post in a relay's database. The viewer just showed the original from the other server.");
    let grand = model::comment(mallory.public(), now - 30, demo.community, demo.thread, child.id, "GRANDCHILD-MARKER should only appear in the full thread").sign(&mallory).unwrap();
    events.extend([xss.clone(), grand.clone()]);
    let total_comments = demo.thread_comments + 2;
    assert!(total_comments >= 50);

    // Publish everything to both relays through the normal client path (relay policy applies).
    let pool = Pool::new(Arc::new(agora_net::Loopback), PoolOpts::default());
    for e in &events {
        for (r, res) in pool.publish(e, "seed", &relays).await { assert!(matches!(res, agora_client::pool::RelayResult::Accepted(_)), "{r}: {res:?} for kind {}", e.kind); }
    }
    // Compromised relays: A alters the deep reply, B alters an ancestor.
    tamper(&a, &deep, "throws it away", "TAMPERED-BY-RELAY-A");
    tamper(&b, &chain[4], "pick a different mod set", "TAMPERED-BY-RELAY-B");

    // A fresh browser session against a fresh viewer reading A then B.
    let (_v, port) = viewer(&relays);
    let r = http(port, "GET", &format!("/v/r/{}", deep.id), &[], b"").await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_locked_down(&r);
    let page = r.text();
    assert!(!page.contains("TAMPERED"), "altered copies are never rendered");
    assert!(page.contains("throws it away") && page.contains("pick a different mod set"), "the verified originals are shown");
    // Lands on the highlighted reply...
    assert!(page.contains("id=\"reply\" class=\"comment d8 hl\" aria-current=true"), "highlighted landing anchor");
    assert!(page.contains("href=\"#reply\""), "skip link to the reply");
    // ...with the whole ancestor chain above it, in order, under the post.
    let mut last = pos(&page, "What&#39;s the hardest part of staying anonymous online?");
    for anc in &chain {
        let p = pos(&page, &agora_client::html::esc(&anc.content)[..40]);
        assert!(p > last, "ancestors in order");
        last = p;
    }
    let me = pos(&page, "throws it away");
    assert!(me > last, "the reply comes after its ancestors");
    // ...its direct replies below, but not deeper ones.
    assert!(pos(&page, "The viewer just showed the original") > me);
    assert!(!page.contains("GRANDCHILD-MARKER"), "only immediate children on the permalink page");
    // Hostile content is inert.
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;&lt;img src=https://evil.example/t.png&gt;"), "escaped, shown as text");
    assert!(!page.contains('\u{202e}'), "BiDi override stripped");
    // Expansion to the full thread, focused on the reply.
    let full = format!("/v/p/{}?focus={}#c-{}", demo.thread, deep.id, deep.id);
    assert!(page.contains(&format!("href=\"{full}\">View full thread")), "full-thread link");
    // Honest banner: this was the regular web.
    assert!(page.contains("not anonymous") && page.contains("Open in Agora") && page.contains("agora://c/"));

    let r = http(port, "GET", full.split('#').next().unwrap(), &[], b"").await;
    assert_eq!(r.status, 200);
    assert_locked_down(&r);
    let t = r.text();
    assert_eq!(t.matches("<article ").count(), total_comments, "every comment of the thread is shown");
    assert!(t.contains(&format!("id=\"c-{}\" class=\"comment d8 hl\" aria-current=true", deep.id)), "the reply is highlighted in the full thread");
    assert!(t.contains(&format!("href=\"#c-{}\">Jump to the highlighted reply", deep.id)));
    assert!(t.contains("GRANDCHILD-MARKER") && !t.contains("TAMPERED"));
    // Moderation from the signed log: the reinstated comment shows, the spam post doesn't.
    assert!(t.contains("sourdough"), "removal was appealed and reinstated");
    let c = http(port, "GET", &format!("/v/c/{}", demo.community), &[], b"").await.text();
    assert!(c.contains("Welcome! Start here") && c.contains("What&#39;s the hardest part") && !c.contains("BUY 10K"), "{c}");
    let log = http(port, "GET", &format!("/v/c/{}/modlog", demo.community), &[], b"").await.text();
    assert!(log.contains(">remove<") && log.contains(">ban<") && log.contains(">reinstate<") && log.contains("appeal granted"));
    // Reading through the node's .onion address gets the Tor banner instead.
    let onion = http(port, "GET", &format!("/v/r/{}", deep.id), &[("Host", "abcdefghijklmnop.onion")], b"").await.text();
    assert!(onion.contains("reading over Tor") && !onion.contains("not anonymous"));
    // Garbage ids and unknown paths: plain 404s.
    assert_eq!(http(port, "GET", "/v/r/zz", &[], b"").await.status, 404);
    assert_eq!(http(port, "GET", &format!("/v/r/{}", "00".repeat(32)), &[], b"").await.status, 404);
    assert_eq!(http(port, "POST", "/v/", &[], b"").await.status, 405);

    // Failover: relay A dies; the same viewer keeps serving (from B).
    a.kill();
    let r = http(port, "GET", &format!("/v/r/{}", chain[2].id), &[], b"").await;
    assert_eq!(r.status, 200);
    assert!(r.text().contains("id=\"reply\" class=\"comment d2 hl\""));
    // A brand-new viewer that can only reach B (which altered an ancestor): the reply
    // still loads, the altered ancestor is refused, and the page says so.
    let (_v2, port2) = viewer(&[b.ws()]);
    let t = http(port2, "GET", &format!("/v/r/{}", deep.id), &[], b"").await.text();
    assert!(t.contains("throws it away") && !t.contains("TAMPERED"));
    assert!(t.contains("couldn&#39;t be loaded") || t.contains("couldn't be loaded"), "a broken chain is reported, not faked");
    // And one that can only reach A (which altered the reply itself): nothing is shown.
    a.restart();
    b.kill();
    let (_v3, port3) = viewer(&[a.ws()]);
    let r = http(port3, "GET", &format!("/v/r/{}", deep.id), &[], b"").await;
    assert_eq!(r.status, 404);
    assert!(!r.text().contains("TAMPERED") && r.text().contains("altered copy"));
    // Other content on A is intact and still served.
    assert_eq!(http(port3, "GET", &format!("/v/r/{}", chain[1].id), &[], b"").await.status, 200);
}

/// `node up --text-only`: media uploads are refused, text relaying and the
/// viewer work, and a browser opening the node address lands on the viewer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn text_only_seed_node() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("seed");
    let port = free_port();
    let bin = build_bins().join("agora-relay");
    let o = Command::new(&bin).args(["node", "init", "--text-only", "--dir"]).arg(&dir).args(["--port", &port.to_string()]).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let toml = std::fs::read_to_string(dir.join("relay.toml")).unwrap();
    assert!(toml.contains("enabled = false") && toml.contains("max_db_mb = 1024") && toml.contains("bandwidth_kib = 256"), "{toml}");
    let (_node, _, _) = start_until(Command::new(&bin).args(["node", "up", "--no-tor", "--dir"]).arg(&dir), "listening on");

    let health = http(port, "GET", "/health", &[], b"").await.text();
    assert!(health.contains("\"media\":false"), "{health}");
    // A correctly authorized upload is still refused.
    let k = Keys::generate();
    let png = png_with_metadata(8, 8, 1);
    let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&png));
    let auth = model::blossom_auth(k.public(), unix_now(), "upload", &sha, unix_now() + 600).sign(&k).unwrap();
    let hdr = format!("Nostr {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, auth.to_json()));
    let r = http(port, "PUT", "/upload", &[("Authorization", &hdr), ("Content-Type", "image/png")], &png).await;
    assert_eq!(r.status, 403);
    assert!(r.headers["x-reason"].contains("text-only"), "{:?}", r.headers);
    assert_eq!(http(port, "GET", &format!("/{sha}.png"), &[], b"").await.status, 404);
    // Text works: a community and a post over the relay protocol (default PoW applies).
    let relay = format!("ws://127.0.0.1:{port}");
    let pool = Pool::new(Arc::new(agora_net::Loopback), PoolOpts::default());
    let ch = model::Charter { name: "seeded".into(), about: "text only".into(), rules: String::new(), mods: vec![k.public()], threshold: 1, relays: vec![relay.clone()], media: vec![], lists: vec![] };
    let g = agora_proto::pow::mine(model::genesis(k.public(), unix_now(), &ch), 18, None).unwrap().sign(&k).unwrap();
    let p = agora_proto::pow::mine(model::post(k.public(), unix_now(), g.id, "hello from a seed node", "no media here", None, &[]), 16, None).unwrap().sign(&k).unwrap();
    for e in [&g, &p] { let res = pool.publish(e, "t", std::slice::from_ref(&relay)).await; assert!(matches!(res[0].1, agora_client::pool::RelayResult::Accepted(_)), "{res:?}"); }
    // A browser at the node's address lands on the viewer.
    let r = http(port, "GET", "/", &[("Accept", "text/html")], b"").await;
    assert_eq!((r.status, r.headers["location"].as_str()), (303, "/v/"));
    assert!(http(port, "GET", "/v/", &[], b"").await.text().contains("seeded"));
    let r = http(port, "GET", &format!("/v/c/{}", g.id), &[], b"").await;
    assert_eq!(r.status, 200);
    assert_locked_down(&r);
    assert!(r.text().contains("hello from a seed node"));
}

/// `agora-relay demo`: a first-run experience with real content, the viewer on
/// two relays, an invite the app can join, and failover on demand.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn demo_command_with_failover() {
    let tmp = tempfile::tempdir().unwrap();
    let port = loop { let p = free_port(); if p < 65000 && std::net::TcpListener::bind(("127.0.0.1", p + 1)).is_ok() { break p; } };
    let mut cmd = Command::new(build_bins().join("agora-relay"));
    cmd.args(["demo", "--dir"]).arg(tmp.path().join("demo")).args(["--port", &port.to_string()]).stdin(Stdio::piped());
    let (mut proc, _, mut lines) = start_until(&mut cmd, "Agora demo is running");
    let mut out = String::new();
    for l in lines.by_ref() { let l = l.unwrap(); out.push_str(&l); out.push('\n'); if l.starts_with("Press Enter") { break; } }
    let invite = out.lines().find(|l| l.trim_start().starts_with("agora://c/")).unwrap().trim().to_string();
    let community = between(&out, "/v/c/", "\n").unwrap().to_string();
    let page = http(port, "GET", &format!("/v/c/{community}"), &[], b"").await.text();
    assert!(page.contains("Welcome! Start here") && page.contains("Running Agora on an old phone"), "{page}");
    let deep = between(&out, "/v/r/", "#reply").unwrap().to_string();
    assert!(http(port, "GET", &format!("/v/r/{deep}"), &[], b"").await.text().contains("class=\"comment d8 hl\""));

    // The app joins with the printed invite and takes part.
    let agora_proto::social::AgoraLink::Community { id, relays } = agora_proto::social::AgoraLink::parse(&invite).unwrap() else { panic!() };
    let mut o = agora_client::Options::new(agora_client::Network::LoopbackDev);
    o.kdf = agora_client::store::Kdf { mem_kib: 1024, iters: 1 };
    o.pool = PoolOpts { connect_timeout: Duration::from_secs(5), op_timeout: Duration::from_secs(20), max_backoff: Duration::from_secs(1), max_events_per_query: 50_000 };
    let mut app = agora_client::Agora::create(&tmp.path().join("u.store"), b"x", o).unwrap();
    app.store.data.settings.publish_jitter_ms = 0;
    app.store.data.settings.persona_switch_secs = 0;
    app.join(id, relays).await.unwrap();
    let feed = app.feed(&id, agora_core::rank::Sort::New, 20).unwrap();
    assert!(feed.len() >= 3 && !feed.iter().any(|f| f.post.title.contains("BUY 10K")), "the removed spam stays hidden");
    assert!(app.modlog(&id).unwrap().len() >= 4);
    let thread = feed.iter().find(|f| f.post.title.starts_with("What's the hardest")).unwrap().post.id;
    assert!(app.thread(&thread).unwrap().len() >= 50);

    // Failover on demand: Enter stops relay A.
    use std::io::Write as _;
    proc.0.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
    proc.0.stdin.as_mut().unwrap().flush().unwrap();
    let l = lines.next().unwrap().unwrap();
    assert!(l.starts_with("relay A stopped"), "{l}");
    assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() || http(port + 1, "GET", "/health", &[], b"").await.status == 200);
    let b = http(port + 1, "GET", &format!("/v/c/{community}"), &[], b"").await;
    assert_eq!(b.status, 200);
    assert!(b.text().contains("Welcome! Start here"));
    app.pool().disconnect_all().await;
    let r = app.comment(0, thread, "joined from the demo invite; relay A is down and this still goes through").await.unwrap();
    assert_eq!(r.accepted(), 1, "{:?}", r.results);
    let t = http(port + 1, "GET", &format!("/v/p/{thread}"), &[], b"").await.text();
    assert!(t.contains("relay A is down and this still goes through"));
}
