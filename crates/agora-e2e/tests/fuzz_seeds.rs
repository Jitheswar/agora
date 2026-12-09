//! Writes structured seed corpora for the root fuzz/ targets.
//! cargo test -p agora-e2e --test fuzz_seeds -- --ignored
use agora_proto::model::*;
use agora_proto::{ClientMessage, EventId, Filter, Keys, RelayMessage};

#[test]
#[ignore = "generates fuzz corpora"]
fn write_fuzz_seeds() {
    let root = agora_e2e::workspace_root().join("fuzz/corpus");
    let w = |t: &str, n: &str, b: &[u8]| { let d = root.join(t); std::fs::create_dir_all(&d).unwrap(); std::fs::write(d.join(n), b).unwrap(); };
    let k = Keys::generate();
    let c = EventId([3; 32]);
    let m = MediaRef { sha256: "ab".repeat(32), mime: "image/png".into(), size: 3, dim: Some((1, 2)), urls: vec!["http://x.onion/a".into()] };
    let ch = Charter { name: "n".into(), about: "a".into(), rules: "r".into(), mods: vec![k.public()], threshold: 1, relays: vec!["ws://x.onion".into()], media: vec![], lists: vec![] };
    let evs = vec![
        post(k.public(), 1, c, "title", "body", Some("https://e.org"), &[m]),
        comment(k.public(), 2, c, c, c, "hi"),
        vote(k.public(), 3, c, c, Keys::generate().public(), 1),
        report(k.public(), 4, c, c, k.public(), ReportReason::Spam, "x"),
        mod_action(k.public(), 5, c, ModActionKind::Ban, ModTarget::Key(k.public()), "r", Some(c)),
        appeal(k.public(), 6, c, c, "please"),
        genesis(k.public(), 7, &ch),
        revision(k.public(), 8, c, 1, c, &ch),
        endorsement(k.public(), 9, c, c),
        deletion(k.public(), 10, &[c]),
    ];
    for (i, u) in evs.into_iter().enumerate() {
        let ev = agora_proto::pow::mine(u, 4, None).unwrap().sign(&k).unwrap();
        w("event_json", &format!("ev{i}"), ev.to_json().as_bytes());
        w("client_msg", &format!("ev{i}"), ClientMessage::Event(Box::new(ev.clone())).to_json().as_bytes());
        w("relay_msg", &format!("ev{i}"), RelayMessage::Event { sub_id: "s".into(), event: Box::new(ev.clone()) }.to_json().as_bytes());
        let rep = repost(k.public(), 11, c, &ev).sign(&k).unwrap();
        w("event_json", &format!("rp{i}"), rep.to_json().as_bytes());
    }
    let f = Filter::new().kinds([11, 1111]).since(1).until(9).limit(5).tag('h', [c.to_hex()]).authors([k.public()]);
    w("filter", "f0", f.to_value().to_string().as_bytes());
    w("client_msg", "req", ClientMessage::Req { sub_id: "q1".into(), filters: vec![f] }.to_json().as_bytes());
    w("relay_msg", "ok", RelayMessage::Ok { id: c, accepted: false, message: "pow: 3 < 16".into() }.to_json().as_bytes());
    w("relay_msg", "eose", b"[\"EOSE\",\"q1\"]");
    w("rules", "r0", b"hide if author_age_days < 1 and score < 1\nboost 2 if title contains \"rust\" or domain == \"x.org\"\ndemote 0.5 if has_media and not (has_link or comments > 3)\n");
    let args = "(param f64 f64 f64 f64 f64 f64 f64 f64) (result f64)";
    for (i, body) in ["local.get 0 local.get 3 f64.mul", "(loop $l (br $l)) f64.const 1", "f64.const nan"].iter().enumerate() {
        w("plugin", &format!("p{i}"), &wat::parse_str(format!("(module (memory 1) (func (export \"score\") {args} {body}))")).unwrap());
    }
    w("links_theme", "l0", b"https://xn--pple-43d.com/a?utm_source=1&b=2#x");
    w("links_theme", "l1", b"title = \"red\"\nascii_only = true");
    let auth = blossom_auth(k.public(), 1_800_000_000, "upload", &"ab".repeat(32), 1_800_000_600).sign(&k).unwrap();
    use base64::Engine as _;
    w("blossom_auth", "a0", base64::engine::general_purpose::STANDARD.encode(auth.to_json()).as_bytes());
    w("trust", "t0", &(0..=255u8).collect::<Vec<_>>());
    // social: links, packs, lists, directories, search queries
    use agora_proto::social::*;
    let o = ObjRef { author: k.public(), d: "spam".into() };
    let de = DirEntry { community: c, name: "Cats".into(), about: "cats".into(), relays: vec!["ws://x.onion".into()] };
    let ll = label_list(k.public(), 1, "spam", "Spam", "a", &[LabelEntry { target: LabelTarget::Key(k.public()), label: Label::Spam, reason: "bot".into() }, LabelEntry { target: LabelTarget::Blob("ab".repeat(32)), label: Label::Illegal, reason: String::new() }]).sign(&k).unwrap();
    let dir = directory(k.public(), 2, "pets", "Pets", "", std::slice::from_ref(&de)).sign(&k).unwrap();
    let pack = starter_pack(k.public(), 3, &PackSpec { d: "inv".into(), title: "Join".into(), communities: vec![de], anchors: vec![k.public()], lists: vec![o.clone()], directories: vec![o], relays: vec!["ws://x.onion".into()], ..Default::default() }).sign(&k).unwrap();
    w("social", "list", ll.to_json().as_bytes());
    w("social", "dir", dir.to_json().as_bytes());
    w("social", "pack", pack.to_json().as_bytes());
    w("social", "invite", AgoraLink::Invite(Box::new(pack)).to_uri().as_bytes());
    w("social", "clink", AgoraLink::Community { id: c, relays: vec!["ws://x.onion".into(), "wss://y.onion/a b".into()] }.to_uri().as_bytes());
    w("social", "q", b"\"tokio\" OR NEAR(a b) col:x* ^y");
    // recovery: a kit + code, shards, list entry text
    use agora_client::recovery::*;
    let seed = [7u8; 32];
    for (i, s) in make_shards(&seed, 3, 2, 3).unwrap().iter().enumerate() { w("recovery", &format!("shard{i}"), s.as_bytes()); }
    let shards = make_shards(&seed, 3, 2, 3).unwrap();
    w("recovery", "shards", format!("{}\n{}", *shards[0], *shards[2]).as_bytes());
    let (kit, code) = seal_kit(&KitPayload { v: 1, seed: agora_client::store::Secret(hex::encode(seed)), personas: vec![(0, "d".into())], communities: vec![], lists: vec![], directories: vec![], discovery_relays: vec![] });
    w("recovery", "kit", format!("{kit}\n{}", *code).as_bytes());
    w("recovery", "entries", format!("key {} spam bot\npost {} scam\nmedia {} illegal\n", k.public().to_hex(), c.to_hex(), "cd".repeat(32)).as_bytes());
}
