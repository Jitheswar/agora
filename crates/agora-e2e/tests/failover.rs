//! Failover E2E: three independent relay processes, full user + moderation
//! flows, servers SIGKILLed mid-flight, a seized server replaced by an empty one,
//! and recovery (outbox flush + repair) verified relay-by-relay.
use agora_client::pool::{Pool, PoolOpts};
use agora_client::store::Kdf;
use agora_client::{Agora, Network, Options};
use agora_core::governance::LogStatus;
use agora_core::rank::Sort;
use agora_e2e::*;
use agora_proto::model::{Charter, ModActionKind, ModTarget, ReportReason};
use agora_proto::{EventId, Filter};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

fn opts() -> Options {
    let mut o = Options::new(Network::LoopbackDev);
    o.kdf = Kdf { mem_kib: 1024, iters: 1 };
    o.pool = PoolOpts { connect_timeout: Duration::from_secs(3), op_timeout: Duration::from_secs(20), max_backoff: Duration::from_secs(1), max_events_per_query: 50_000 };
    o.media_worker = Some(build_bins().join("agora-media-worker"));
    o
}

fn client(dir: &std::path::Path, name: &str) -> Agora {
    let mut a = Agora::create(&dir.join(format!("{name}.agora-store")), name.as_bytes(), opts()).unwrap();
    a.store.data.settings.publish_jitter_ms = 0;
    a.store.data.settings.persona_switch_secs = 0;
    a
}

/// Ask ONE relay (fresh connection) which of the given ids it holds.
async fn ids_on(relay: &str, community: EventId) -> HashSet<EventId> {
    let pool = Pool::new(Arc::new(agora_net::Loopback), PoolOpts { connect_timeout: Duration::from_secs(3), ..Default::default() });
    let q = pool.query(vec![Filter::new().tag('h', [community.to_hex()]).limit(2000), Filter::new().ids([community])], "audit", &[relay.to_string()]).await;
    assert!(q.failed.is_empty(), "relay {relay} failed: {:?}", q.failed);
    q.events.keys().copied().collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failover_moderation_and_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let ports = [free_port(), free_port(), free_port()];
    let mut relays: Vec<RelayProc> = ports.iter().enumerate().map(|(i, p)| RelayProc::start(&tmp.path().join(format!("r{i}")), *p, "")).collect();
    let urls: Vec<String> = relays.iter().map(|r| r.ws()).collect();
    let media: Vec<String> = relays.iter().map(|r| r.http()).collect();

    let mut alice = client(tmp.path(), "alice");
    let mut bob = client(tmp.path(), "bob");
    let mut carol = client(tmp.path(), "carol");
    let mut moe = client(tmp.path(), "moe");
    let mut dan = client(tmp.path(), "dan");
    let pk = |a: &Agora| a.personas()[0].pubkey;

    // ---- community with 3 mods, 2-of-3 governance, living on 3 relays
    let charter = Charter { name: "privacy".into(), about: "test".into(), rules: "be kind".into(), mods: vec![pk(&alice), pk(&carol), pk(&moe)], threshold: 2, relays: urls.clone(), media: media.clone() };
    let c = alice.create_community(0, charter.clone()).await.unwrap();
    // Bob only knows ONE relay; the charter tells him the rest.
    bob.join(c, vec![urls[1].clone()]).await.unwrap();
    assert_eq!(bob.relays_of(&c).unwrap().len(), 3, "bob learned all relays from the charter");
    for x in [&mut carol, &mut moe, &mut dan] { x.join(c, vec![urls[2].clone()]).await.unwrap(); }

    // ---- post with an image carrying GPS/camera metadata
    let img = png_with_metadata(64, 48, 7);
    let rep = alice.post(0, c, "Hello Agora", "first post", Some("https://example.org/a?utm_source=x&id=1"), std::slice::from_ref(&img)).await.unwrap();
    assert_eq!(rep.accepted(), 3, "{:?}", rep.results);
    let post = rep.event.id;
    let p = agora_proto::model::parse_post(&rep.event).unwrap();
    assert_eq!(p.media.len(), 1);
    assert_eq!(p.media[0].urls.len(), 3, "mirrored to all media servers");

    bob.sync(&c).await.unwrap();
    let fetched = bob.fetch_media(&c, &p.media[0]).await.unwrap();
    assert!(!fetched.windows(6).any(|w| w == b"SECRET"), "metadata stripped before upload");
    assert_ne!(fetched, img);

    // ---- interactions
    let c1 = bob.comment(0, post, "nice post").await.unwrap().event.id;
    carol.sync(&c).await.unwrap();
    carol.vote(0, post, 1).await.unwrap();
    carol.vote(0, c1, 1).await.unwrap();
    bob.vote(0, post, 1).await.unwrap();
    bob.save_post(post).unwrap();
    assert_eq!(bob.saved_posts().len(), 1);

    // ---- kill relay 0 mid-flight while bob publishes a burst
    let killer = {
        let pid = relays[0].child.as_ref().unwrap().id();
        tokio::spawn(async move { tokio::time::sleep(Duration::from_millis(150)).await; let _ = std::process::Command::new("kill").args(["-9", &pid.to_string()]).status(); })
    };
    let mut burst = Vec::new();
    for i in 0..10 {
        let r = bob.comment(0, post, &format!("burst comment number {i}")).await.unwrap();
        assert!(r.accepted() >= 1, "publish must succeed while any relay is up: {:?}", r.results);
        burst.push(r.event.id);
    }
    killer.await.unwrap();
    relays[0].child.take().map(|mut ch| ch.wait());
    assert!(bob.outbox_len() > 0, "events for the dead relay are queued");

    // ---- kill relay 1 too: everything still works through relay 2 alone
    relays[1].kill();
    let lone = bob.post(0, c, "Still here", "only one relay left", None, &[]).await.unwrap();
    assert_eq!(lone.accepted(), 1);
    let s = alice.sync(&c).await.unwrap();
    assert_eq!(s.answered, vec![urls[2].clone()]);
    let feed = alice.feed(&c, Sort::New, 50).unwrap();
    assert!(feed.iter().any(|f| f.post.id == lone.event.id), "alice sees bob's post via the surviving relay");
    assert_eq!(alice.thread(&post).unwrap().len(), 11);
    // media failover: two of three media servers are gone
    let again = alice.fetch_media(&c, &p.media[0]).await.unwrap();
    assert_eq!(again, fetched);

    // ---- recovery: relay 0 restarts with its data; relay 1 was seized and comes back EMPTY
    relays[0].restart();
    relays[1].wipe();
    relays[1].restart();
    bob.pool().reset_health();
    alice.pool().reset_health();
    let (sent, left) = bob.flush_outbox().await.unwrap();
    assert!(sent > 0 && left == 0, "outbox drained after recovery (sent {sent}, left {left})");
    let rep = alice.sync(&c).await.unwrap();
    assert!(rep.repaired > 0, "repair pushed missing events to the wiped relay");
    bob.sync(&c).await.unwrap();
    let all: HashSet<EventId> = ids_on(&urls[2], c).await;
    for u in &urls {
        let have = ids_on(u, c).await;
        let missing: Vec<_> = all.difference(&have).collect();
        let info: Vec<String> = missing.iter().map(|id| bob.store.get(id).map(|c| format!("kind {} by {} relays {:?}", c.ev.kind, &c.ev.pubkey.to_hex()[..8], c.relays)).unwrap_or("unknown to bob".into())).collect();
        assert!(missing.is_empty(), "relay {u} missing {} events after recovery: {info:?} (urls {urls:?})", missing.len());
    }

    // ---- moderation: remove, appeal, grant
    alice.sync(&c).await.unwrap();
    let rm = alice.mod_action(0, c, ModActionKind::Remove, ModTarget::Event(c1), "rule 1", None).await.unwrap().event.id;
    bob.sync(&c).await.unwrap();
    assert!(bob.thread(&post).unwrap().iter().any(|n| n.id == c1 && n.removed));
    let ap = bob.appeal(0, c, rm, "that was on-topic").await.unwrap().event.id;
    carol.sync(&c).await.unwrap();
    assert_eq!(carol.appeals(&c).unwrap().len(), 1);
    carol.mod_action(0, c, ModActionKind::Reinstate, ModTarget::Event(c1), "appeal granted", Some(ap)).await.unwrap();
    bob.sync(&c).await.unwrap();
    assert!(bob.thread(&post).unwrap().iter().any(|n| n.id == c1 && !n.removed), "one honest mod counters a removal");
    assert_eq!(bob.appeals(&c).unwrap()[0].status, agora_core::governance::AppealStatus::Granted);

    // ---- reports are only prioritised, never auto-applied
    for x in [&mut carol, &mut dan] { x.sync(&c).await.unwrap(); x.report(0, lone.event.id, ReportReason::Spam, "spam?").await.unwrap(); }
    alice.sync(&c).await.unwrap();
    let q = alice.mod_queue(&c).unwrap();
    assert_eq!(q[0].target, lone.event.id);
    assert!(alice.feed(&c, Sort::New, 50).unwrap().iter().any(|f| f.post.id == lone.event.id));

    // ---- coercion: moe is forced to ban bob and remove his posts
    moe.sync(&c).await.unwrap();
    moe.mod_action(0, c, ModActionKind::Ban, ModTarget::Key(pk(&bob)), "coerced", None).await.unwrap();
    moe.mod_action(0, c, ModActionKind::Remove, ModTarget::Event(lone.event.id), "coerced", None).await.unwrap();
    alice.sync(&c).await.unwrap();
    assert!(!alice.feed(&c, Sort::New, 50).unwrap().iter().any(|f| f.post.author == pk(&bob)), "ban is effective while moe is a mod");
    // alice + carol (2-of-3) replace moe by dan
    let mut ch2 = charter.clone();
    ch2.mods = vec![pk(&alice), pk(&carol), pk(&dan)];
    let rev = alice.propose_charter(0, c, ch2).await.unwrap().event.id;
    carol.sync(&c).await.unwrap();
    carol.endorse_charter(0, c, rev).await.unwrap();
    alice.sync(&c).await.unwrap();
    assert_eq!(alice.community_state(&c).unwrap().rev, 1);
    let feed = alice.feed(&c, Sort::New, 50).unwrap();
    assert!(feed.iter().any(|f| f.post.id == lone.event.id), "all of moe's actions are void after his removal");
    assert!(alice.modlog(&c).unwrap().iter().any(|e| e.action.moderator == pk(&moe) && e.status == LogStatus::FormerModerator));
    // moe alone cannot take the community back
    moe.sync(&c).await.unwrap();
    let mut evil = charter.clone();
    evil.mods = vec![pk(&moe)];
    evil.threshold = 1;
    moe.propose_charter(0, c, evil).await.unwrap();
    alice.sync(&c).await.unwrap();
    assert_eq!(alice.community_state(&c).unwrap().charter.mods.len(), 3);
    assert!(!alice.community_state(&c).unwrap().charter.mods.contains(&pk(&moe)));

    // ---- moderator loss: alice's device is gone forever; carol + dan carry on
    drop(alice);
    let erin = agora_proto::Keys::generate().public();
    dan.sync(&c).await.unwrap();
    let mut ch3 = charter.clone();
    ch3.mods = vec![pk(&carol), pk(&dan), erin];
    let rev2 = dan.propose_charter(0, c, ch3).await.unwrap().event.id;
    carol.sync(&c).await.unwrap();
    carol.endorse_charter(0, c, rev2).await.unwrap();
    bob.sync(&c).await.unwrap();
    let st = bob.community_state(&c).unwrap();
    assert_eq!(st.rev, 2);
    assert!(st.charter.mods.contains(&erin));

    // ---- crosspost into a second community
    let c2 = carol.create_community(0, Charter { name: "elsewhere".into(), about: String::new(), rules: String::new(), mods: vec![], threshold: 1, relays: urls.clone(), media: media.clone() }).await.unwrap();
    carol.sync(&c).await.unwrap();
    carol.repost(0, post, c2).await.unwrap();
    bob.join(c2, vec![urls[0].clone()]).await.unwrap();
    let f2 = bob.feed(&c2, Sort::New, 10).unwrap();
    assert_eq!(f2.len(), 1);
    assert_eq!(f2[0].post.id, post);
    assert_eq!(f2[0].via.unwrap().2, c);

    // ---- local data: saved posts persist, store is ciphertext only
    bob.save().unwrap();
    let raw = std::fs::read(tmp.path().join("bob.agora-store")).unwrap();
    assert!(!raw.windows(11).any(|w| w == b"Hello Agora"), "store must be encrypted at rest");
    drop(bob);
    let bob = Agora::open(&tmp.path().join("bob.agora-store"), b"bob", opts()).unwrap();
    assert_eq!(bob.saved_posts()[0].title, "Hello Agora");
}

/// A malicious relay that tampers with or fabricates events is detected and ignored.
#[tokio::test]
async fn forged_events_from_relay_are_rejected() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let k = agora_proto::Keys::generate();
    let good = agora_proto::model::post(k.public(), 1_700_000_000, EventId([1; 32]), "t", "original", None, &[]).sign(&k).unwrap();
    let mut forged = good.clone();
    forged.content = "tampered".into();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (g2, f2) = (good.clone(), forged.clone());
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(s).await.unwrap();
        while let Some(Ok(Message::Text(t))) = ws.next().await {
            if let Ok(agora_proto::ClientMessage::Req { sub_id, .. }) = agora_proto::ClientMessage::parse(&t) {
                for e in [&f2, &g2] {
                    ws.send(Message::Text(agora_proto::RelayMessage::Event { sub_id: sub_id.clone(), event: Box::new(e.clone()) }.to_json())).await.unwrap();
                }
                ws.send(Message::Text(agora_proto::RelayMessage::Eose(sub_id).to_json())).await.unwrap();
            }
        }
    });
    let pool = Pool::new(Arc::new(agora_net::Loopback), PoolOpts::default());
    let url = format!("ws://127.0.0.1:{port}");
    let q = pool.query(vec![Filter::new().kinds([11])], "x", std::slice::from_ref(&url)).await;
    assert_eq!(q.events.len(), 1);
    assert_eq!(q.events[&good.id].0.content, "original");
    assert_eq!(q.misbehaving, vec![url]);
}
