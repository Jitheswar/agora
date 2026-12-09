//! Relay-level red team with real signatures and real proof of work.
use agora_proto::model::{post, unix_now};
use agora_proto::{pow, EventId, Keys};
use agora_relay::config::Config;
use agora_relay::db::Db;
use agora_relay::policy::Policy;
use std::time::Instant;

fn policy(name: &str, cfg: Config) -> (Policy, std::path::PathBuf) {
    let d = std::env::temp_dir().join(format!("agora-rt-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    (Policy::new(cfg, Db::open(&d).unwrap()), d)
}

fn spam(k: &Keys, ts: u64, text: &str, bits: u32) -> agora_proto::Event {
    pow::mine(post(k.public(), ts, EventId([7; 32]), "BUY NOW", text, None, &[]), bits, None).unwrap().sign(k).unwrap()
}

#[test]
fn single_key_flood_is_rate_limited() {
    let (p, d) = policy("flood", Config::default());
    let k = Keys::generate();
    let now = unix_now();
    let accepted = (0..200).filter(|i| p.ingest(&spam(&k, now, &format!("unique spam text number {i} lorem ipsum"), 16), now).accepted).count();
    // new keys: 20 events/hour
    assert_eq!(accepted, 20);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn unpaid_spam_is_rejected_and_paid_spam_costs_cpu() {
    let (p, d) = policy("pow", Config::default());
    let now = unix_now();
    let keys: Vec<Keys> = (0..40).map(|_| Keys::generate()).collect();
    assert!(keys.iter().all(|k| !p.ingest(&spam(k, now, &format!("cheap spam {} padding padding", k.public()), 0), now).accepted));
    let t = Instant::now();
    let ok = keys.iter().filter(|k| p.ingest(&spam(k, now, &format!("paid spam {} padding padding", k.public()), 16), now).accepted).count();
    assert_eq!(ok, 40);
    eprintln!("40 fresh-key events with 16-bit PoW took {:?} of CPU", t.elapsed());
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn copy_paste_flood_across_many_keys_is_cut_off_but_original_survives() {
    let (p, d) = policy("dup", Config::default());
    let now = unix_now();
    let original = Keys::generate();
    let text = "This is my original, carefully written post about relay operations.";
    assert!(p.ingest(&spam(&original, now, text, 16), now).accepted);
    let copies = (0..50).filter(|_| p.ingest(&spam(&Keys::generate(), now, text, 16), now).accepted).count();
    assert_eq!(copies, 2, "only max_duplicate_copies copies from other keys");
    assert!(p.ingest(&spam(&original, now + 1, text, 16), now).accepted, "author unaffected by the flood");
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn sleeper_accounts_cannot_be_backdated() {
    let (p, d) = policy("backdate", Config::default());
    let now = unix_now();
    for days in [3u64, 30, 365] {
        let k = Keys::generate();
        let o = p.ingest(&spam(&k, now - days * 86_400, &format!("aged {days} sleeper text padding"), 16), now);
        assert!(!o.accepted && o.message.contains("too old"), "{days}d: {}", o.message);
    }
    // within the 48h repair window is fine
    let k = Keys::generate();
    assert!(p.ingest(&spam(&k, now - 3600, "recent enough event text padding", 16), now).accepted);
    // once a key is known, it still cannot backdate before its first appearance minus the window
    let o = p.ingest(&spam(&k, now - 10 * 86_400, "ratchet attempt text padding", 16), now);
    assert!(!o.accepted);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn global_ingest_cap_holds_under_many_keys() {
    let mut cfg = Config::default();
    cfg.limits.global_events_per_sec = 50;
    cfg.pow.new_key_bits = 0;
    let (p, d) = policy("global", cfg);
    let now = unix_now();
    let t = Instant::now();
    let accepted = (0..300).filter(|i| p.ingest(&spam(&Keys::generate(), now, &format!("x{i} unique text padding here"), 0), now).accepted).count();
    let secs = t.elapsed().as_secs_f64();
    assert!(accepted as f64 <= 50.0 + 50.0 * secs + 1.0, "accepted {accepted} in {secs}s");
    let _ = std::fs::remove_dir_all(d);
}
