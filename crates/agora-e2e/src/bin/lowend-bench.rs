//! Low-end device benchmark of the real client library.
//!
//!   lowend-bench gen <dir>   build a large, realistic, fully signed community in an
//!                            encrypted store (not timed; run unconstrained)
//!   lowend-bench run <dir>   open the store and time what a user does; run this
//!                            inside a constrained scope (see scripts/lowend-bench.sh)
//!
//! Prints one "metric value unit" line per measurement.
use agora_client::store::Joined;
use agora_client::{Agora, Network, Options};
use agora_core::rank::Sort;
use agora_proto::model::{self, Charter};
use agora_proto::{EventId, Keys, PubKey};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::path::Path;
use std::time::Instant;

const PASS: &[u8] = b"lowend benchmark passphrase";
const RELAY: &str = "ws://127.0.0.1:9";
const USERS: usize = 400;
const POSTS: usize = 3000;
const COMMENTS: usize = 12_000;
const VOTES_PER_USER: usize = 150;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match (a.get(1).map(String::as_str), a.get(2)) {
        (Some("gen"), Some(d)) => gen(Path::new(d)),
        (Some("run"), Some(d)) => run(Path::new(d)),
        _ => { eprintln!("usage: lowend-bench gen|run <dir>"); std::process::exit(2) }
    }
}

fn opts() -> Options { Options::new(Network::LoopbackDev) }

fn gen(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join("bench.store");
    let _ = std::fs::remove_file(&path);
    let mut rng = StdRng::seed_from_u64(42);
    let now = model::unix_now();
    let day = 86_400u64;
    let mut a = Agora::create(&path, PASS, opts()).unwrap();
    let keys: Vec<Keys> = (0..USERS).map(|_| Keys::generate()).collect();
    let joined: Vec<u64> = (0..USERS).map(|i| if i == 0 { now - 90 * day } else { now - rng.gen_range(1..60) * day - rng.gen_range(0..day) }).collect();
    let ins = |a: &mut Agora, ev: agora_proto::Event, seen: u64| { a.store.insert(ev, Some(RELAY), seen, false); };
    let charter = Charter { name: "Benchmark City".into(), about: "A big, busy community".into(), rules: "be kind".into(), mods: vec![keys[0].public()], threshold: 1, relays: vec![RELAY.into()], media: vec![], lists: vec![] };
    let g = model::genesis(keys[0].public(), joined[0], &charter).sign(&keys[0]).unwrap();
    let c = g.id;
    ins(&mut a, g, joined[0]);
    // posts: (id, author, ts, quality)
    let mut items: Vec<(EventId, PubKey, u64, f64)> = Vec::new();
    let mut posts = Vec::new();
    for i in 0..POSTS {
        let u = rng.gen_range(0..USERS);
        let ts = (now - rng.gen_range(0..14 * day)).max(joined[u] + 60);
        let title = format!("Post number {i}: a reasonably long title about something people care about");
        let body = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. ".repeat(rng.gen_range(1..8));
        let ev = model::post(keys[u].public(), ts, c, &title, &body, None, &[]).sign(&keys[u]).unwrap();
        let q: f64 = rng.gen();
        items.push((ev.id, keys[u].public(), ts, q));
        posts.push((ev.id, ts));
        ins(&mut a, ev, ts);
    }
    let mut by_post: std::collections::HashMap<EventId, Vec<EventId>> = Default::default();
    for _ in 0..COMMENTS {
        let u = rng.gen_range(0..USERS);
        // bias toward recent posts
        let (p, pts) = posts[(rng.gen::<f64>().powi(2) * POSTS as f64) as usize % POSTS];
        let ts = (pts + rng.gen_range(60..2 * day)).min(now).max(joined[u] + 60);
        let kids = by_post.entry(p).or_default();
        let parent = if kids.is_empty() || rng.gen_bool(0.5) { p } else { kids[rng.gen_range(0..kids.len())] };
        let ev = model::comment(keys[u].public(), ts, c, p, parent, "I agree with this, and here is a slightly longer thought about why.").sign(&keys[u]).unwrap();
        kids.push(ev.id);
        items.push((ev.id, keys[u].public(), ts, rng.gen()));
        ins(&mut a, ev, ts);
    }
    let mut votes = 0;
    for u in 0..USERS {
        for k in 0..VOTES_PER_USER {
            let (t, author, its, q) = items[rng.gen_range(0..items.len())];
            if author == keys[u].public() { continue; }
            let ts = if k == 0 { joined[u] } else { its.max(joined[u]) + rng.gen_range(0..day) }.min(now);
            let dir = if rng.gen_bool(0.25 + 0.7 * q) { 1 } else { -1 };
            let ev = model::vote(keys[u].public(), ts, c, t, author, dir).sign(&keys[u]).unwrap();
            ins(&mut a, ev, ts);
            votes += 1;
        }
    }
    a.store.data.communities.insert(c, Joined { relays: vec![RELAY.into()], ..Default::default() });
    a.save().unwrap();
    let top = a.feed(&c, Sort::Top, 1).unwrap()[0].post.id;
    std::fs::write(dir.join("ids"), format!("{c} {top}\n")).unwrap();
    println!("generated users={USERS} posts={POSTS} comments={COMMENTS} votes={votes} store_bytes={}", std::fs::metadata(&path).unwrap().len());
}

fn status(k: &str) -> f64 { std::fs::read_to_string("/proc/self/status").unwrap_or_default().lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)?.parse::<f64>().ok()).unwrap_or(0.0) / 1024.0 }
fn rss() -> f64 { status("VmRSS") }
fn hwm() -> f64 { status("VmHWM") }
fn ms(t: Instant) -> f64 { t.elapsed().as_secs_f64() * 1000.0 }
fn metric(name: &str, v: f64, unit: &str) { println!("{name:<28} {v:>10.1} {unit}"); }

fn run(dir: &Path) {
    let ids = std::fs::read_to_string(dir.join("ids")).unwrap();
    let mut it = ids.split_whitespace();
    let c = EventId::from_hex(it.next().unwrap()).unwrap();
    let top = EventId::from_hex(it.next().unwrap()).unwrap();
    let t = Instant::now();
    let mut a = Agora::open(&dir.join("bench.store"), PASS, opts()).unwrap();
    metric("open_store_argon2id", ms(t), "ms");
    metric("cached_events", a.store.data.events.len() as f64, "events");
    metric("rss_after_open", rss(), "MiB");
    for (name, s) in [("feed_hot_cold", Sort::Hot), ("feed_hot_warm", Sort::Hot), ("feed_best", Sort::Best), ("feed_top", Sort::Top), ("feed_rising", Sort::Rising), ("feed_new", Sort::New)] {
        let t = Instant::now();
        let f = a.feed(&c, s, 25).unwrap();
        assert_eq!(f.len(), 25);
        metric(name, ms(t), "ms");
    }
    let t = Instant::now();
    let th = a.thread(&top).unwrap();
    metric("thread_top_post", ms(t), "ms");
    metric("thread_comments", th.len() as f64, "comments");
    let k = Keys::generate();
    // PoW time is luck-dependent: report the mean of 10 posts per difficulty.
    for bits in [8u32, 16, 18] {
        let t = Instant::now();
        for i in 0..10 {
            let u = model::post(k.public(), model::unix_now(), c, &format!("a new post {i}"), "hello", None, &[]);
            let ev = agora_proto::pow::mine(u, bits, None).unwrap().sign(&k).unwrap();
            assert!(agora_proto::pow::difficulty(&ev.id, &ev.tags) >= bits);
        }
        metric(&format!("pow_mine_{bits}_bits_mean"), ms(t) / 10.0, "ms");
    }
    let t = Instant::now();
    a.save().unwrap();
    metric("save_store", ms(t), "ms");
    metric("peak_rss", hwm(), "MiB");
}
