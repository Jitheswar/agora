//! The cold-start product journey, end to end with the real binaries:
//!
//! fresh install (browser onboarding, no CLI) -> open a moderator-signed invite ->
//! follow a directory, search locally and on servers, join a second community ->
//! post / comment / vote, a shared filter list hides a spammer, moderators act ->
//! device loss -> restore the identity from a recovery kit -> an operator deploys
//! a self-hosted node ('agora-relay node up') and the community adds it ->
//! the original relay dies -> posting and reading fail over to the new node.
//!
//! Runs on loopback (--dev-loopback / node --no-tor); tor.rs and leak_audit.rs
//! cover the same transports over real Tor and the absence of clearnet sockets.
use agora_e2e::web::*;
use agora_e2e::*;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PASS: &str = "moderator pass 1";

fn cli(store: &Path, args: &[&str]) -> String {
    let o = Command::new(build_bins().join("agora")).env("AGORA_PASSPHRASE", PASS).env("AGORA_STORE", store).arg("--dev-loopback").args(args).output().unwrap();
    assert!(o.status.success(), "agora {args:?}: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn first_word_after<'a>(s: &'a str, prefix: &str) -> &'a str { s.lines().find_map(|l| l.strip_prefix(prefix)).unwrap().split_whitespace().next().unwrap() }

/// A browser session on a fresh 'agora ui' (no store yet, nothing on the terminal).
struct Browser { child: std::process::Child, port: u16, cookie: String, csrf: String }
impl Browser {
    async fn fresh(store: &Path) -> Self {
        let mut cmd = Command::new(build_bins().join("agora"));
        cmd.env_remove("AGORA_PASSPHRASE").env("AGORA_STORE", store).arg("--dev-loopback");
        let (child, port, token) = spawn_ui(&mut cmd);
        let r = http(port, "GET", &format!("/login?t={token}"), &[], b"").await;
        let cookie = r.headers["set-cookie"].split(';').next().unwrap().to_string();
        let home = http(port, "GET", "/", &[("Cookie", &cookie)], b"").await;
        assert_eq!((home.status, home.headers.get("location").map(String::as_str)), (303, Some("/start")), "locked UI leads to the start page");
        let start = http(port, "GET", "/start", &[("Cookie", &cookie)], b"").await.text();
        assert!(start.contains("Welcome to Agora") && !start.contains("<script"), "{start}");
        let csrf = between(&start, "name=csrf value=\"", "\"").unwrap().to_string();
        Browser { child, port, cookie, csrf }
    }
    async fn get(&self, path: &str) -> String {
        let r = http(self.port, "GET", path, &[("Cookie", &self.cookie)], b"").await;
        assert_eq!(r.status, 200, "GET {path}: {}", r.text());
        r.text()
    }
    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> Resp {
        let mut f = vec![("csrf", self.csrf.as_str())];
        f.extend_from_slice(fields);
        let r = http(self.port, "POST", path, &[("Cookie", &self.cookie), ("Content-Type", "application/x-www-form-urlencoded")], &form(&f)).await;
        assert!(r.status == 200 || r.status == 303, "POST {path}: {} {}", r.status, r.text());
        r
    }
    async fn new_post(&self, c: &str, title: &str, body: &str) -> String {
        let bnd = "----journey";
        let mp = multipart(bnd, &[("csrf", &self.csrf), ("community", c), ("title", title), ("body", body)], None);
        let r = http(self.port, "POST", "/post", &[("Cookie", &self.cookie), ("Content-Type", &format!("multipart/form-data; boundary={bnd}"))], &mp).await;
        assert_eq!(r.status, 303, "{}", r.text());
        r.headers["location"].trim_start_matches("/p/").to_string()
    }
}
impl Drop for Browser { fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); } }

fn unescape(s: &str) -> String { s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'") }

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_start_journey() {
    let tmp = tempfile::tempdir().unwrap();
    let bins = build_bins();
    let mut relay = RelayProc::start(&tmp.path().join("relay"), free_port(), "");
    let ws = relay.ws();

    // ---------- a moderator has a community, a directory and a filter list
    let m = tmp.path().join("mod.store");
    cli(&m, &["init"]);
    let mod_pk = cli(&m, &["persona", "list"]).split_whitespace().nth(1).unwrap().to_string();
    cli(&m, &["discovery-relay", &ws]);
    let cats = first_word_after(&cli(&m, &["community", "create", "--name", "Cats", "--about", "all about cats", "--relay", &ws, "--media", &relay.http()]), "community ").to_string();
    let dogs = first_word_after(&cli(&m, &["community", "create", "--name", "Dogs", "--about", "a place for puppies", "--relay", &ws]), "community ").to_string();
    cli(&m, &["post", &cats, "--title", "Welcome kittens", "--body", "say hi and share your whiskers"]);
    cli(&m, &["directory", "publish", "pets", "--title", "Pet communities", &cats, &dogs]);

    // a spammer shows up in Cats
    let s = tmp.path().join("spam.store");
    cli(&s, &["init"]);
    let spam_pk = cli(&s, &["persona", "list"]).split_whitespace().nth(1).unwrap().to_string();
    cli(&s, &["community", "join", &cats, "--relay", &ws]);
    cli(&s, &["post", &cats, "--title", "BUY CHEAP PILLS", "--body", "visit my shop"]);

    // the moderator lists the spammer and makes an invite recommending that list
    let lists = tmp.path().join("entries.txt");
    std::fs::write(&lists, format!("key {spam_pk} spam pill spam bot\n")).unwrap();
    cli(&m, &["list", "publish", "spam", "--title", "Cats spam list", lists.to_str().unwrap()]);
    let invite = cli(&m, &["invite", &cats, "--list", &format!("{mod_pk}:spam")]).lines().next().unwrap().to_string();
    assert!(invite.starts_with("agora://invite/"), "{invite}");

    // ---------- fresh install: everything happens in the browser
    let u1 = tmp.path().join("user.store");
    let b = Browser::fresh(&u1).await;
    let r = b.post("/start/create", &[("pass", "my device passphrase"), ("invite", &invite)]).await;
    let joined = r.text();
    assert!(joined.contains("signed by a moderator"), "invite verified against the charter: {joined}");
    assert!(u1.exists(), "encrypted store created");
    let welcome = b.get("/welcome").await;
    let my_short = between(&welcome, "(<code>", "</code>)").unwrap_or("").to_string();
    let feed = b.get(&format!("/c/{cats}?sort=new")).await;
    assert!(feed.contains("Welcome kittens"), "browsing works right after onboarding: {feed}");
    assert!(!feed.contains("CHEAP PILLS"), "the moderator's filter list hides the spammer");

    // ---------- discovery: directory, local search, server search, join from results
    let r = b.post("/dirs/sub", &[("author", &mod_pk), ("d", "pets")]).await;
    assert_eq!(r.status, 303);
    let disc = b.get("/discover").await;
    assert!(disc.contains("Dogs") && disc.contains("Pet communities"), "directory listing: {disc}");
    let found = b.get("/search?q=kittens").await;
    assert!(found.contains("Welcome kittens") && found.contains("Searching servers is off"), "local search: {found}");
    b.post("/settings", &[("remote_search", "1"), ("persona_switch_secs", "0"), ("send_delay", "0"), ("rules", ""), ("web_theme", "auto")]).await;
    let remote = b.post("/search/remote", &[("q", "puppies")]).await.text();
    assert!(remote.contains("Dogs"), "relay full-text search over a fresh circuit: {remote}");
    let link = unescape(between(&remote, "name=\"link\" value=\"", "\"").expect("join button"));
    let r = b.post("/accept", &[("link", &link)]).await.text();
    assert!(r.contains(&format!("/c/{dogs}")), "joined from search results: {r}");

    // ---------- participate: post, comment, vote; moderators act; the log is public
    let mine = b.new_post(&cats, "My cat Tom", "he sleeps all day").await;
    let welcome_id = between(&feed, "href=\"/p/", "\"").unwrap().to_string();
    b.post("/comment", &[("parent", &welcome_id), ("body", "hi everyone"), ("back", "/")]).await;
    b.post("/vote", &[("target", &welcome_id), ("dir", "1"), ("back", "/")]).await;
    let spam_post = cli(&m, &["sync"]).len(); let _ = spam_post;
    let modfeed = cli(&m, &["feed", &cats, "--sort", "new"]);
    assert!(modfeed.contains("My cat Tom"), "moderator sees the newcomer: {modfeed}");
    let spam_id = modfeed.lines().find(|l| l.contains("CHEAP PILLS")).and_then(|l| between(l, "[", "]")).expect("spam id in feed").to_string();
    cli(&m, &["mod", "remove", &cats, &spam_id, "--reason", "spam"]);
    b.post("/sync", &[("back", "/")]).await;
    let log = b.get(&format!("/c/{cats}/modlog")).await;
    assert!(log.contains("remove") && log.contains("spam"), "public mod log: {log}");

    // ---------- recovery kit, then the device is lost
    let kit_page = b.post("/recovery/kit", &[]).await.text();
    let code = unescape(between(&kit_page, "<p class=code><code>", "</code>").unwrap());
    let kit = unescape(between(&kit_page, "<textarea readonly rows=6>", "</textarea>").unwrap());
    assert!(kit.starts_with("AGORA-KIT1.") && !kit_page.contains(&mod_pk), "kit is opaque");
    drop(b);
    std::fs::remove_file(&u1).unwrap();

    // ---------- new device: restore in the browser
    let u2 = tmp.path().join("new-device.store");
    let b = Browser::fresh(&u2).await;
    let r = b.post("/start/restore", &[("pass", "new device pass"), ("kit", &kit), ("code", &code.to_lowercase())]).await.text();
    assert!(r.contains("Identity restored"), "{r}");
    assert!(b.get("/settings").await.contains(&my_short), "same identity ({my_short}) after restore");
    b.post("/sync", &[("back", "/")]).await;
    let home = b.get("/").await;
    assert!(home.contains("Cats") && home.contains("Dogs"), "communities come back with the kit: {home}");
    assert!(b.get(&format!("/p/{mine}")).await.contains("delete it"), "the old post is still recognised as mine");
    assert!(!b.get(&format!("/c/{cats}?sort=new")).await.contains("CHEAP PILLS"), "list subscriptions restored");

    // ---------- an operator deploys a self-hosted node with one command
    let node_dir = tmp.path().join("node");
    let node_port = free_port();
    let o = Command::new(bins.join("agora-relay")).args(["node", "init", "--dir"]).arg(&node_dir).args(["--port", &node_port.to_string(), "--name", "community node"]).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let cfg = node_dir.join("relay.toml");
    let mut s = std::fs::read_to_string(&cfg).unwrap();
    s.push_str("\n[limits]\nnew_pubkey_events_per_hour = 500\npubkey_events_per_min = 600\nconn_events_per_min = 2000\n");
    std::fs::write(&cfg, s).unwrap();
    std::fs::write(node_dir.join("hashlists/provider.sha256"), format!("{}\n", "ab".repeat(32))).unwrap();
    let mut node = Command::new(bins.join("agora-relay")).args(["node", "up", "--no-tor", "--dir"]).arg(&node_dir).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let t = Instant::now();
    let health = loop {
        let ok = std::net::TcpStream::connect(("127.0.0.1", node_port)).is_ok();
        if ok { let h = http(node_port, "GET", "/health", &[("Host", &format!("127.0.0.1:{node_port}"))], b"").await; if h.status == 200 { break h.text(); } }
        assert!(t.elapsed() < Duration::from_secs(20), "node did not come up");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let hv: serde_json::Value = serde_json::from_str(&health).unwrap();
    assert_eq!(hv["status"], "ok");
    assert!(hv["max_db_bytes"].as_u64().unwrap() > 0 && hv["max_media_bytes"].as_u64().unwrap() > 0, "storage caps on by default: {health}");
    let node_ws = format!("ws://127.0.0.1:{node_port}");

    // the moderator adds the node to the charter; sync repairs it with the history
    cli(&m, &["charter", "propose", &cats, "--relay", &ws, "--relay", &node_ws]);
    cli(&m, &["sync", &cats]);
    let st = Command::new(bins.join("agora-relay")).args(["node", "status", "--dir"]).arg(&node_dir).output().unwrap();
    let sv: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    assert!(sv["events"].as_u64().unwrap() > 3, "node holds the community's history: {sv}");
    assert!(sv["hashlist_exact"].as_u64().unwrap() >= 1, "hash list from the drop-in directory imported: {sv}");
    b.post("/sync", &[("back", "/")]).await;

    // ---------- the original relay is seized; everything fails over to the node
    relay.kill();
    let after = b.new_post(&cats, "Still here after the raid", "posting through our own node").await;
    assert_eq!(after.len(), 64);
    let modfeed = cli(&m, &["feed", &cats, "--sort", "new"]);
    let _ = cli(&m, &["sync", &cats]);
    let modfeed2 = cli(&m, &["feed", &cats, "--sort", "new"]);
    assert!(modfeed2.contains("Still here after the raid"), "failover to the self-hosted node: {modfeed}\n{modfeed2}");
    assert!(b.get(&format!("/c/{cats}?sort=new")).await.contains("Still here after the raid"));

    let _ = node.kill();
    let _ = node.wait();
}
