//! Transport-level privacy tests.
use agora_client::pool::PoolOpts;
use agora_client::store::Kdf;
use agora_client::{Agora, Network, Options};
use agora_core::rank::Sort;
use agora_e2e::*;
use agora_proto::model::Charter;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

fn opts(net: Network, slow: bool) -> Options {
    let mut o = Options::new(net);
    o.kdf = Kdf { mem_kib: 1024, iters: 1 };
    o.pool = if slow { PoolOpts { connect_timeout: Duration::from_secs(120), op_timeout: Duration::from_secs(120), max_backoff: Duration::from_secs(5), max_events_per_query: 50_000 } }
             else { PoolOpts { connect_timeout: Duration::from_secs(5), op_timeout: Duration::from_secs(20), max_backoff: Duration::from_secs(1), max_events_per_query: 50_000 } };
    o.media_worker = Some(build_bins().join("agora-media-worker"));
    o
}

/// Through a recording SOCKS proxy with hostnames that do NOT exist in DNS:
/// everything still works (so the client never resolved anything itself), every
/// connection used SOCKS domain addressing, and personas / reading / media each
/// used distinct SOCKS credentials (=> distinct Tor circuits with IsolateSOCKSAuth).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn socks_isolation_and_remote_dns() {
    let tmp = tempfile::tempdir().unwrap();
    let mut r = RelayProc::start_public(&tmp.path().join("r"), free_port(), "http://media-a.agora-test-nonexistent");
    let mut map = HashMap::new();
    map.insert("relay-a.agora-test-nonexistent".to_string(), r.port);
    map.insert("media-a.agora-test-nonexistent".to_string(), r.port);
    let (socks, log) = fake_socks::spawn(map).await;
    let relay = "ws://relay-a.agora-test-nonexistent".to_string();
    let media = "http://media-a.agora-test-nonexistent".to_string();

    let mut a = Agora::create(&tmp.path().join("a.store"), b"x", opts(Network::Tor { socks }, false)).unwrap();
    a.store.data.settings.publish_jitter_ms = 0;
    a.store.data.settings.persona_switch_secs = 0;
    let p1 = a.new_persona("second").unwrap();
    let c = a.create_community(0, Charter { name: "iso".into(), about: String::new(), rules: String::new(), mods: vec![], threshold: 1, relays: vec![relay.clone()], media: vec![media.clone()], lists: vec![] }).await.unwrap();
    let post = a.post(1, c, "from persona 1", "hello", None, &[png_with_metadata(32, 32, 1)]).await.unwrap();
    assert_eq!(post.accepted(), 1);
    a.sync(&c).await.unwrap();
    let pp = agora_proto::model::parse_post(&post.event).unwrap();
    a.fetch_media(&c, &pp.media[0]).await.unwrap();
    assert!(a.feed(&c, Sort::New, 10).unwrap().iter().any(|f| f.post.author == p1.pubkey));

    let conns = log.lock().unwrap().clone();
    assert!(!conns.is_empty());
    assert!(conns.iter().all(|c| c.atyp == 3), "all destinations sent as hostnames (remote DNS): {conns:?}");
    assert!(conns.iter().all(|c| c.host.ends_with(".agora-test-nonexistent")));
    let users: HashSet<&str> = conns.iter().map(|c| c.user.as_str()).collect();
    let persona_owned: Vec<String> = a.store.data.personas.iter().map(|p| p.iso.clone()).collect();
    let persona_tokens: Vec<&str> = persona_owned.iter().map(|s| s.as_str()).collect();
    // persona 0 published the community, persona 1 the post (+ media upload): distinct circuits
    assert!(users.contains(persona_tokens[0]) && users.contains(persona_tokens[1]));
    assert_ne!(persona_tokens[0], persona_tokens[1]);
    // reading and media fetching used tokens that are neither persona's
    let others: Vec<&&str> = users.iter().filter(|u| !persona_tokens.contains(u)).collect();
    assert!(others.len() >= 2, "separate read/media isolation tokens: {users:?}");
    // isolation tokens are random, not derived from keys
    for t in &persona_tokens { assert!(!a.personas().iter().any(|p| t.contains(&p.pubkey.to_hex()[..8]))); }

    // The relay is seized and replaced by an empty one. Repair must re-push each
    // persona's own events on THAT persona's circuit, never on a shared one.
    let before = log.lock().unwrap().len();
    r.wipe();
    r.restart_with_url(Some(&media));
    a.pool().disconnect_all().await;
    a.pool().reset_health();
    let rep = a.sync(&c).await.unwrap();
    assert!(rep.repaired >= 2, "community + post repaired: {rep:?}");
    let after: Vec<fake_socks::Conn> = log.lock().unwrap()[before..].to_vec();
    let users: HashSet<&str> = after.iter().map(|c| c.user.as_str()).collect();
    assert!(users.contains(persona_tokens[0]) && users.contains(persona_tokens[1]), "repair used each persona's own circuit: {users:?}");
    assert!(!users.iter().any(|u| u.starts_with("x-")), "own events never go out on the shared repair circuit: {users:?}");
}

/// Real Tor: two relays published as onion services (with onion PoW defenses);
/// all client traffic goes through Tor's SOCKS port. One onion relay is killed
/// mid-session and the client fails over. Runs by default whenever a `tor`
/// binary is installed (1-3 minutes; needs access to the Tor network). Set
/// AGORA_SKIP_TOR=1 to skip it offline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_tor_onion_services_with_failover() {
    if std::env::var_os("AGORA_SKIP_TOR").is_some() { eprintln!("SKIP: AGORA_SKIP_TOR set"); return; }
    if !std::process::Command::new("tor").arg("--version").output().is_ok_and(|o| o.status.success()) {
        eprintln!("SKIP: no tor binary on PATH; install tor to run the real onion-service E2E");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let ports = [free_port(), free_port()];
    let tor = TorProc::start(&tmp.path().join("tor"), &ports);
    let urls: Vec<String> = tor.onions.iter().map(|o| format!("ws://{o}")).collect();
    let media: Vec<String> = tor.onions.iter().map(|o| format!("http://{o}")).collect();
    let mut relays: Vec<RelayProc> = ports.iter().enumerate().map(|(i, p)| RelayProc::start_public(&tmp.path().join(format!("r{i}")), *p, &media[i])).collect();
    eprintln!("onions: {:?}", tor.onions);
    let net = Network::Tor { socks: tor.socks };
    let mut alice = Agora::create(&tmp.path().join("alice.store"), b"a", opts(net.clone(), true)).unwrap();
    let mut bob = Agora::create(&tmp.path().join("bob.store"), b"b", opts(net, true)).unwrap();
    alice.store.data.settings.publish_jitter_ms = 0;
    alice.store.data.settings.persona_switch_secs = 0;
    bob.store.data.settings.publish_jitter_ms = 0;
    bob.store.data.settings.persona_switch_secs = 0;

    // onion descriptors take a while to propagate: retry community creation
    let charter = Charter { name: "onion".into(), about: String::new(), rules: String::new(), mods: vec![], threshold: 1, relays: urls.clone(), media: media.clone(), lists: vec![] };
    let mut c = None;
    for attempt in 0..12 {
        match alice.create_community(0, charter.clone()).await { Ok(id) => { c = Some(id); break; } Err(e) => { eprintln!("attempt {attempt}: {e}"); alice.pool().reset_health(); tokio::time::sleep(Duration::from_secs(10)).await; } }
    }
    let c = c.expect("community created over Tor");
    let post = alice.post(0, c, "over tor", "hello from an onion", None, &[png_with_metadata(48, 32, 3)]).await.unwrap();
    assert!(post.accepted() >= 1, "{:?}", post.results);
    bob.join(c, vec![urls[1].clone()]).await.unwrap();
    let pp = agora_proto::model::parse_post(&post.event).unwrap();
    let img = bob.fetch_media(&c, &pp.media[0]).await.unwrap();
    assert!(!img.windows(6).any(|w| w == b"SECRET"));
    bob.vote(0, post.event.id, 1).await.unwrap();

    relays[0].kill();
    alice.pool().disconnect_all().await;
    let r = alice.comment(0, post.event.id, "relay 0 is gone, still talking").await.unwrap();
    assert!(r.accepted() >= 1, "{:?}", r.results);
    bob.pool().disconnect_all().await;
    bob.sync(&c).await.unwrap();
    assert_eq!(bob.thread(&post.event.id).unwrap().len(), 1);
    let feed = bob.feed(&c, Sort::Hot, 10).unwrap();
    assert_eq!(feed[0].post.id, post.event.id);
}
