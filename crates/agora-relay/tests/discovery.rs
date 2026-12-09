//! Relay support for discovery: replaceable lists/directories, NIP-50 search
//! (safe against FTS query injection), and storage caps.
use agora_proto::model::{post, unix_now, genesis, Charter};
use agora_proto::social::{directory, DirEntry};
use agora_proto::{EventId, Filter, Keys};
use agora_relay::config::Config;
use agora_relay::db::Db;
use agora_relay::policy::Policy;

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("agora-disc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn replaceable_latest_wins_even_when_older_arrives_later() {
    let d = tmp("repl");
    let db = Db::open(&d).unwrap();
    let k = Keys::generate();
    let e = |i: u8| DirEntry { community: EventId([i; 32]), name: format!("c{i}"), about: String::new(), relays: vec![] };
    let v2 = directory(k.public(), 200, "main", "v2", "", &[e(2)]).sign(&k).unwrap();
    let v1 = directory(k.public(), 100, "main", "v1", "", &[e(1)]).sign(&k).unwrap();
    let other = directory(k.public(), 50, "other", "o", "", &[e(3)]).sign(&k).unwrap();
    for ev in [&v2, &v1, &other] { db.insert(ev, 1).unwrap(); }
    let rows = db.query(&[Filter::new().kinds([agora_proto::kinds::DIRECTORY]).authors([k.public()])], 100, 2000).unwrap();
    assert_eq!(rows.len(), 2, "one per d: {rows:?}");
    assert!(rows.iter().any(|r| r.contains("\"v2\"")) && !rows.iter().any(|r| r.contains("\"v1\"")));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn full_text_search_and_injection() {
    let d = tmp("fts");
    let db = Db::open(&d).unwrap();
    let k = Keys::generate();
    let g = genesis(k.public(), 1, &Charter { name: "Rustaceans".into(), about: "systems programming".into(), rules: String::new(), mods: vec![k.public()], threshold: 1, relays: vec![], media: vec![], lists: vec![] }).sign(&k).unwrap();
    let p1 = post(k.public(), 2, g.id, "Async runtimes compared", "tokio vs smol", None, &[]).sign(&k).unwrap();
    let p2 = post(k.public(), 3, g.id, "Gardening", "tomatoes", None, &[]).sign(&k).unwrap();
    for ev in [&g, &p1, &p2] { db.insert(ev, 1).unwrap(); }
    let q = |s: &str| db.query(&[Filter::new().search(s)], 100, 2000).unwrap();
    assert_eq!(q("rustaceans").len(), 1);
    assert_eq!(q("TOKIO").len(), 1);
    assert_eq!(q("tokio tomatoes").len(), 2, "terms are OR-ed");
    // FTS syntax is neutralised: these must not error or match everything
    for evil in ["\" OR 1 --", "*", "NEAR(a b)", "tokio\" OR \"", "a:b", "^x", ""] { let r = q(evil); assert!(r.len() <= 1, "{evil}: {}", r.len()); }
    // filters still combine with search
    assert_eq!(db.query(&[Filter::new().search("tokio").kinds([agora_proto::kinds::COMMUNITY_GENESIS])], 100, 2000).unwrap().len(), 0);
    // reopening backfills nothing twice and keeps working
    drop(db);
    let db = Db::open(&d).unwrap();
    assert_eq!(db.query(&[Filter::new().search("gardening")], 100, 2000).unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn storage_cap_still_admits_governance() {
    let d = tmp("cap");
    let mut cfg = Config::default();
    cfg.pow.base_bits = 0; cfg.pow.new_key_bits = 0; cfg.pow.genesis_bits = 0;
    cfg.limits.new_pubkey_events_per_hour = 10_000; cfg.limits.pubkey_events_per_min = 10_000;
    cfg.storage.max_db_mb = 1; // tiny
    let p = Policy::new(cfg, Db::open(&d).unwrap());
    let k = Keys::generate();
    let now = unix_now();
    let g = genesis(k.public(), now, &Charter { name: "c".into(), about: String::new(), rules: String::new(), mods: vec![k.public()], threshold: 1, relays: vec![], media: vec![], lists: vec![] }).sign(&k).unwrap();
    assert!(p.ingest(&g, now).accepted);
    let mut full = None;
    for i in 0..2000u32 {
        let body = format!("{i} {}", "lorem ipsum dolor sit amet ".repeat(80));
        let ev = post(k.public(), now, g.id, &format!("post {i}"), &body, None, &[]).sign(&k).unwrap();
        let o = p.ingest(&ev, now + i as u64 / 100 * 6);
        if !o.accepted { full = Some(o.message); break; }
    }
    let m = full.expect("cap reached");
    assert!(m.contains("storage is full"), "{m}");
    let ma = agora_proto::model::mod_action(k.public(), now, g.id, agora_proto::model::ModActionKind::Remove, agora_proto::model::ModTarget::Event(g.id), "", None).sign(&k).unwrap();
    assert!(p.ingest(&ma, now + 100).accepted, "moderation still accepted when full");
    let _ = std::fs::remove_dir_all(&d);
}
