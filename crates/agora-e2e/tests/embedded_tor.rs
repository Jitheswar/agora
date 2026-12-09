//! Embedded Tor (Arti): Agora with NO tor program and NO SOCKS port on the client side.
//!
//! The relays are published as onion services by a real `tor` (that is the node
//! operator's side, with SocksPort 0 so nothing local offers a proxy). The clients
//! use only the Tor built into the app:
//!
//! 1. Library: two users create, post (with media), join, vote, and fail over
//!    when one onion relay dies, all through `Network::Embedded`.
//! 2. CLI binary under the LD_PRELOAD leak shim, with `tor` removed from PATH and
//!    no AGORA_TOR: zero DNS lookups, no connection to any local port (there is no
//!    SOCKS proxy to talk to), and every outbound connection goes to a Tor relay
//!    listed in the consensus Arti downloaded (or one of its built-in fallback
//!    directories). That is: nothing but Tor.
//!
//! Needs the Tor network and the `tor` binary for the server side (1-4 minutes).
//! Skipped with AGORA_SKIP_TOR=1 or when `tor` isn't installed.
use agora_client::pool::PoolOpts;
use agora_client::store::Kdf;
use agora_client::{Agora, Network, Options};
use agora_core::rank::Sort;
use agora_e2e::*;
use agora_net::embedded::EmbeddedTor;
use agora_proto::model::Charter;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::time::Duration;

fn skip() -> bool {
    if std::env::var_os("AGORA_SKIP_TOR").is_some() { eprintln!("SKIP: AGORA_SKIP_TOR set"); return true; }
    if !Command::new("tor").arg("--version").output().is_ok_and(|o| o.status.success()) { eprintln!("SKIP: no tor binary for the server-side onion services"); return true; }
    false
}

fn opts(t: std::sync::Arc<EmbeddedTor>) -> Options {
    let mut o = Options::new(Network::Embedded(t));
    o.kdf = Kdf { mem_kib: 1024, iters: 1 };
    o.pool = PoolOpts { connect_timeout: Duration::from_secs(120), op_timeout: Duration::from_secs(120), max_backoff: Duration::from_secs(5), max_events_per_query: 50_000 };
    o.media_worker = Some(build_bins().join("agora-media-worker"));
    o
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn embedded_tor_onion_relays_without_a_tor_daemon() {
    if skip() { return; }
    let tmp = tempfile::tempdir().unwrap();
    let ports = [free_port(), free_port()];
    let tor = TorProc::start_server_only(&tmp.path().join("tor"), &ports);
    let urls: Vec<String> = tor.onions.iter().map(|o| format!("ws://{o}")).collect();
    let media: Vec<String> = tor.onions.iter().map(|o| format!("http://{o}")).collect();
    let mut relays: Vec<RelayProc> = ports.iter().enumerate().map(|(i, p)| RelayProc::start_public(&tmp.path().join(format!("r{i}")), *p, &media[i])).collect();
    let (ta, tb) = (EmbeddedTor::new(&tmp.path().join("alice.arti")), EmbeddedTor::new(&tmp.path().join("bob.arti")));
    let mut alice = Agora::create(&tmp.path().join("alice.store"), b"a", opts(ta.clone())).unwrap();
    let mut bob = Agora::create(&tmp.path().join("bob.store"), b"b", opts(tb.clone())).unwrap();
    assert_eq!((alice.pool().transport().name(), alice.pool().transport().is_anonymous()), ("tor-embedded", true));
    for a in [&mut alice, &mut bob] { a.store.data.settings.publish_jitter_ms = 0; a.store.data.settings.persona_switch_secs = 0; }
    ta.wait_ready(Duration::from_secs(300), |p| eprintln!("alice's built-in Tor: {p}%")).await.expect("embedded Tor bootstraps");

    let charter = Charter { name: "arti".into(), about: String::new(), rules: String::new(), mods: vec![], threshold: 1, relays: urls.clone(), media: media.clone(), lists: vec![] };
    let mut c = None;
    for attempt in 0..15 {
        match alice.create_community(0, charter.clone()).await { Ok(id) => { c = Some(id); break; } Err(e) => { eprintln!("attempt {attempt}: {e}"); alice.pool().reset_health(); tokio::time::sleep(Duration::from_secs(10)).await; } }
    }
    let c = c.expect("community created over the embedded Tor");
    let post = alice.post(0, c, "over arti", "no tor daemon on this side", None, &[png_with_metadata(40, 24, 7)]).await.unwrap();
    assert!(post.accepted() >= 1, "{:?}", post.results);
    let mut joined = false;
    for attempt in 0..10 {
        match bob.join(c, vec![urls[1].clone()]).await { Ok(_) => { joined = true; break; } Err(e) => { eprintln!("join attempt {attempt}: {e}"); bob.pool().reset_health(); tokio::time::sleep(Duration::from_secs(10)).await; } }
    }
    assert!(joined, "bob joined over the embedded Tor");
    let pp = agora_proto::model::parse_post(&post.event).unwrap();
    let img = bob.fetch_media(&c, &pp.media[0]).await.unwrap();
    assert!(!img.windows(6).any(|w| w == b"SECRET"), "media sanitized and fetched over onion");
    bob.vote(0, post.event.id, 1).await.unwrap();

    relays[0].kill();
    alice.pool().disconnect_all().await;
    let r = alice.comment(0, post.event.id, "relay 0 is gone; still here over the built-in Tor").await.unwrap();
    assert!(r.accepted() >= 1, "{:?}", r.results);
    bob.pool().disconnect_all().await;
    bob.sync(&c).await.unwrap();
    assert_eq!(bob.thread(&post.event.id).unwrap().len(), 1);
    assert_eq!(bob.feed(&c, Sort::Hot, 10).unwrap()[0].post.id, post.event.id);
}

/// Addresses (IP, ORPort) of every relay in the consensus documents Arti cached.
fn consensus_addrs(cache: &std::path::Path, into: &mut HashSet<SocketAddr>) {
    let Ok(rd) = std::fs::read_dir(cache.join("dir_blobs")) else { return };
    for f in rd.flatten() {
        if !f.file_name().to_string_lossy().starts_with("con_") { continue; }
        let text = std::fs::read_to_string(f.path()).unwrap_or_default();
        for l in text.lines() {
            let w: Vec<&str> = l.split(' ').collect();
            if w[0] == "r" && w.len() >= 8 { if let (Ok(ip), Ok(p)) = (w[5].parse::<IpAddr>(), w[6].parse::<u16>()) { into.insert(SocketAddr::new(ip, p)); } }
            if w[0] == "a" && w.len() >= 2 { if let Ok(s) = w[1].parse::<SocketAddr>() { into.insert(s); } }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_with_builtin_tor_talks_only_to_tor_relays() {
    if skip() { return; }
    let tmp = tempfile::tempdir().unwrap();
    let so = tmp.path().join("leakcheck.so");
    if !Command::new("cc").args(["-shared", "-fPIC", "-O2", "-o"]).arg(&so).arg(workspace_root().join("tools/leakcheck/leakcheck.c")).arg("-ldl").status().is_ok_and(|s| s.success()) {
        eprintln!("SKIP: no C compiler for the LD_PRELOAD shim"); return;
    }
    let port = free_port();
    let tor = TorProc::start_server_only(&tmp.path().join("tor"), &[port]);
    let _r = RelayProc::start_public(&tmp.path().join("r"), port, &format!("http://{}", tor.onions[0]));
    let relay = format!("ws://{}", tor.onions[0]);
    let bins = build_bins();
    let log = tmp.path().join("net.log");
    let store = tmp.path().join("s.store");
    let empty_path = tmp.path().join("no-tor-here");
    std::fs::create_dir_all(&empty_path).unwrap();
    let mut seen_relays: HashSet<SocketAddr> = EmbeddedTor::fallback_addrs().into_iter().collect();
    let cache = store.with_extension("arti").join("cache");
    let mut run = |args: &[&str]| -> Result<String, String> {
        let out = Command::new(bins.join("agora")).env_clear().env("PATH", &empty_path).env("HOME", tmp.path())
            .env("LD_PRELOAD", &so).env("LEAKCHECK_LOG", &log).env("AGORA_PASSPHRASE", "correct horse battery").env("AGORA_STORE", &store)
            .args(args).output().unwrap();
        consensus_addrs(&cache, &mut seen_relays);
        if out.status.success() { Ok(String::from_utf8_lossy(&out.stdout).into_owned()) } else { Err(String::from_utf8_lossy(&out.stderr).into_owned()) }
    };
    run(&["init"]).unwrap();
    assert!(!store.with_extension("arti").exists(), "a command that needs no network never starts Tor");
    let mut c = None;
    for attempt in 0..15 {
        match run(&["community", "create", "--name", "builtin", "--relay", &relay]) {
            Ok(out) => { c = Some(out.trim().rsplit(' ').next().unwrap().to_string()); break; }
            Err(e) => { eprintln!("attempt {attempt}: {e}"); std::thread::sleep(Duration::from_secs(10)); }
        }
    }
    let c = c.expect("community created through the built-in Tor");
    run(&["post", &c, "--title", "no tor installed", "--body", "and no SOCKS port"]).unwrap();
    run(&["sync"]).unwrap();
    assert!(run(&["feed", &c, "--sort", "new"]).unwrap().contains("no tor installed"));

    let lines = std::fs::read_to_string(&log).unwrap();
    let mut n = 0;
    for l in lines.lines() {
        assert!(!l.starts_with("dns "), "DNS resolution leaked: {l}");
        if !(l.starts_with("connect ") || l.starts_with("sendto ")) || l.contains(" unix ") || l.ends_with(" none") { continue; }
        let w: Vec<&str> = l.split(' ').collect();
        let (ip, port): (IpAddr, u16) = (w[w.len() - 2].parse().unwrap_or_else(|_| panic!("{l}")), w[w.len() - 1].parse().unwrap());
        assert!(!ip.is_loopback(), "no local proxy or service is ever contacted: {l}");
        assert!(seen_relays.contains(&SocketAddr::new(ip, port)), "connection to something that isn't a Tor relay: {l}");
        n += 1;
    }
    assert!(n >= 3, "saw the built-in Tor's connections ({n})\n{lines}");
    eprintln!("built-in Tor leak audit: {n} connections, all to Tor relays from the consensus or fallback list; 0 DNS lookups; no local proxy");
}
