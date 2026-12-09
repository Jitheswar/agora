//! A ready-made demo community, so a first-time visitor sees real threads, votes
//! and a mod log instead of an empty screen.
//!
//! Everything is ordinary signed Agora events made with fresh throwaway keys
//! (generated here and never stored): a charter with two moderators (2-of-2),
//! a welcome post, a long discussion with a reply chain ten levels deep, votes,
//! a spam post that a moderator removed (its author banned), and an off-topic
//! removal that was appealed and reinstated. Events carry real proof-of-work so
//! any Agora relay accepts and repairs them like any other content.
//!
//! Used by `agora-relay demo` (two local relays + the web viewer) and by
//! `agora-relay node up --demo` (seed the community on a public node).
use agora_proto::model::{self, Charter, ModActionKind, ModTarget, ReportReason};
use agora_proto::{pow, Event, EventId, Keys, UnsignedEvent};
use std::collections::HashSet;

pub struct Demo {
    pub events: Vec<Event>,
    pub community: EventId,
    pub welcome: EventId,
    /// The long discussion.
    pub thread: EventId,
    /// A reply eight levels down that has replies of its own: the deep-link showcase.
    pub deep_reply: EventId,
    /// Number of comments in the long discussion.
    pub thread_comments: usize,
}

const OPENERS: &[&str] = &["Honestly,", "In my experience", "Counterpoint:", "Small thing, but", "Agreed, and", "Not sure about that:", "Good question.", "Phone-only user here:", "As a mod elsewhere,", "Adding to this:", "Hot take:", "Same here,"];
const POINTS: &[&str] = &[
    "metadata leaks more than words do: timestamps, photo EXIF, even when you're online.",
    "the hard part is habits, not tools. Reusing a username once is enough to link two lives.",
    "a separate persona per community covers most of what I worry about.",
    "writing style is the leak nobody talks about. I keep posts short on purpose.",
    "I keep one persona for work topics and one for everything else.",
    "blurred timestamps helped more than I expected; my posting hours used to give me away.",
    "filter lists from people I trust beat any global block list.",
    "a public, signed mod log is the only kind of moderation I'd trust.",
    "deleting doesn't un-send. Assume someone saved it.",
    "slow networks are fine as long as the app lets me read while it connects.",
    "the scary part isn't the server operator, it's my own phone's backups.",
    "voting from three sock puppets does nothing here, which is the point.",
];
const CLOSERS: &[&str] = &["", " What do others do?", " Curious if that holds up.", " (Learned that the hard way.)", " Happy to be proven wrong."];

/// The reply chain (top-level comment first) the deep link points into.
const CHAIN: &[&str] = &[
    "Should moderators be anonymous too, or should they have to show who they are?",
    "Anonymous. Mods of sensitive communities are the first people anyone would try to pressure.",
    "But then how do you hold them accountable if they abuse it?",
    "Every action is in the signed mod log, and the charter needs 2 of 2 mods to change who the mods are.",
    "And if both mods go rogue, members can fork: keep the content, pick a different mod set on their own device.",
    "Forking sounds messy. Does everyone see a different community then?",
    "Only people who choose the fork see its moderation. The posts themselves are the same signed events.",
    "That's the part that convinced me: the servers can't quietly rewrite what anyone said.",
    "Exactly, and a server that tries to serve an altered post gets caught: the signature doesn't match, so the app (and this web page) throws it away.",
    "Tested that last week by editing a post in a relay's database. The viewer just showed the original from the other server.",
];

struct Rng(u64);
impl Rng { fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 } fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize } }

/// Builds and signs the demo. With `mine`, events carry the proof-of-work a default
/// agora-relay asks of new keys (16 bits; 18 for the community itself), so they
/// replicate anywhere. Timestamps lie within the last ~30 hours of `now`.
pub fn generate(relays: &[String], now: u64, mine: bool) -> Demo {
    let bits = |kind: u32| if !mine { 0 } else if kind == agora_proto::kinds::COMMUNITY_GENESIS { 18 } else { 16 };
    let sign = |k: &Keys, u: UnsignedEvent| -> Event {
        let b = bits(u.kind);
        let u = if b > 0 { pow::mine(u, b, None).expect("mining without cancel always finishes") } else { u };
        u.sign(k).expect("demo events are well-formed")
    };
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mods = [Keys::generate(), Keys::generate()];
    let users: Vec<Keys> = (0..14).map(|_| Keys::generate()).collect();
    let spammer = Keys::generate();
    let start = now.saturating_sub(30 * 3600);
    let mut t = start;
    let mut tick = |rng: &mut Rng| { t += 60 + rng.below(900) as u64; t.min(now) };
    let mut ev = Vec::new();

    let charter = Charter {
        name: "Agora demo".into(),
        about: "A sample community to look around in: real signed posts, votes and a public mod log. Join from the app to vote, reply or start your own.".into(),
        rules: "1. Be kind.\n2. No spam or self-promotion.\n3. Stay on topic: privacy, communities, and how this place works.".into(),
        mods: mods.iter().map(|k| k.public()).collect(), threshold: 2, relays: relays.to_vec(), media: vec![], lists: vec![],
    };
    let g = sign(&mods[0], model::genesis(mods[0].public(), start.saturating_sub(600), &charter));
    let c = g.id;
    ev.push(g);

    let welcome = sign(&mods[0], model::post(mods[0].public(), tick(&mut rng), c, "Welcome! Start here",
        "This is a demo community. Everything you see is ordinary Agora content: signed by its author, checked by your app, ranked on your device.\n\nThings to try:\n- open the long discussion and follow a deep reply\n- look at the mod log: one spam post was removed, one removal was appealed and reversed\n- join from the app and vote or reply (your identity never leaves your device)\n- stop one of the two servers and watch everything keep working from the other", None, &[]));
    let thread = sign(&users[0], model::post(users[0].public(), tick(&mut rng), c, "What's the hardest part of staying anonymous online?",
        "Tools are easy to install. What actually trips you up in practice?", None, &[]));
    let setup = sign(&users[3], model::post(users[3].public(), tick(&mut rng), c, "Running Agora on an old phone: notes",
        "Reading works while Tor connects, and posting just waits in the outbox. Took about 15 seconds to connect the first time.", None, &[]));
    let spam = sign(&spammer, model::post(spammer.public(), tick(&mut rng), c, "BUY 10K FOLLOWERS CHEAP!!!", "best prices, DM now, limited offer!!!", Some("https://spam.example/buy?utm_source=agora"), &[]));
    let (welcome_id, thread_id) = (welcome.id, thread.id);
    let (setup_id, spam_id) = (setup.id, spam.id);
    ev.extend([welcome, thread, setup, spam]);

    // The long discussion: a reply chain ten levels deep, side branches, more top-level comments.
    let mut comments: Vec<(EventId, usize, usize)> = Vec::new(); // (id, depth, author index)
    let mut chain_ids = Vec::new();
    let mut parent = thread_id;
    for (d, text) in CHAIN.iter().enumerate() {
        let a = if d % 2 == 0 { 1 + (d / 2) % 5 } else { 6 + (d / 2) % 5 };
        let e = sign(&users[a], model::comment(users[a].public(), tick(&mut rng), c, thread_id, parent, text));
        parent = e.id;
        chain_ids.push(e.id);
        comments.push((e.id, d, a));
        ev.push(e);
    }
    let mut combos: Vec<(usize, usize, usize)> = Vec::new();
    for o in 0..OPENERS.len() { for p in 0..POINTS.len() { combos.push((o, p, (o + p) % CLOSERS.len())); } }
    for i in (1..combos.len()).rev() { let j = rng.below(i + 1); combos.swap(i, j); }
    let mut used = HashSet::new();
    for (o, p, cl) in combos.into_iter().take(52) {
        let text = format!("{} {}{}", OPENERS[o], POINTS[p], CLOSERS[cl]);
        if !used.insert(text.clone()) { continue; }
        // Attach to the post, a chain comment (side branch) or another comment.
        let (par, depth) = match rng.below(4) {
            0 => (thread_id, 0),
            1 => { let i = rng.below(chain_ids.len() - 1); (chain_ids[i], i + 1) }
            _ => { let (id, d, _) = comments[rng.below(comments.len())]; (id, d + 1) }
        };
        let a = rng.below(users.len());
        let e = sign(&users[a], model::comment(users[a].public(), tick(&mut rng), c, thread_id, par, &text));
        comments.push((e.id, depth, a));
        ev.push(e);
    }
    // Off-topic comment: removed by one moderator, appealed, reinstated by the other.
    let ot = sign(&users[12], model::comment(users[12].public(), tick(&mut rng), c, thread_id, thread_id, "Slightly off-topic, but does anyone know a good recipe for sourdough? Asking for privacy reasons, obviously."));
    let ot_id = ot.id;
    ev.push(ot);
    let n_comments = comments.len() + 1;
    for (i, text) in ["Same experience: the first connection is the slow one.", "Data saver mode helped on mine.", "Does it work over mobile data? Mine drops sometimes and it just reconnects."].iter().enumerate() {
        let a = 4 + i;
        ev.push(sign(&users[a], model::comment(users[a].public(), tick(&mut rng), c, setup_id, setup_id, text)));
    }

    // Votes: everyone likes the welcome post; the discussion gets mixed votes.
    for (i, u) in users.iter().enumerate() {
        ev.push(sign(u, model::vote(u.public(), tick(&mut rng), c, welcome_id, mods[0].public(), 1)));
        if i != 0 { ev.push(sign(u, model::vote(u.public(), tick(&mut rng), c, thread_id, users[0].public(), 1))); }
        ev.push(sign(u, model::vote(u.public(), tick(&mut rng), c, spam_id, spammer.public(), -1)));
    }
    for _ in 0..40 {
        let (id, _, a) = comments[rng.below(comments.len())];
        let v = rng.below(users.len());
        if v == a { continue; }
        let dir = if rng.below(5) == 0 { -1 } else { 1 };
        ev.push(sign(&users[v], model::vote(users[v].public(), tick(&mut rng), c, id, users[a].public(), dir)));
    }
    // Moderators (the community's trust anchors) endorse the discussions.
    ev.push(sign(&mods[1], model::vote(mods[1].public(), tick(&mut rng), c, thread_id, users[0].public(), 1)));
    ev.push(sign(&mods[0], model::vote(mods[0].public(), tick(&mut rng), c, setup_id, users[3].public(), 1)));
    for (k, id) in [(0usize, chain_ids[8]), (1, chain_ids[3])] {
        let a = comments.iter().find(|x| x.0 == id).map_or(0, |x| x.2);
        ev.push(sign(&mods[k], model::vote(mods[k].public(), tick(&mut rng), c, id, users[a].public(), 1)));
    }

    // Moderation: reports, removal + ban of the spammer, off-topic removal -> appeal -> reinstated.
    for u in &users[1..3] { ev.push(sign(u, model::report(u.public(), tick(&mut rng), c, spam_id, spammer.public(), ReportReason::Spam, "obvious spam"))); }
    ev.push(sign(&mods[0], model::mod_action(mods[0].public(), tick(&mut rng), c, ModActionKind::Remove, ModTarget::Event(spam_id), "spam (rule 2)", None)));
    ev.push(sign(&mods[0], model::mod_action(mods[0].public(), tick(&mut rng), c, ModActionKind::Ban, ModTarget::Key(spammer.public()), "spam account", None)));
    let rm = sign(&mods[1], model::mod_action(mods[1].public(), tick(&mut rng), c, ModActionKind::Remove, ModTarget::Event(ot_id), "off-topic (rule 3)", None));
    let rm_id = rm.id;
    ev.push(rm);
    let ap = sign(&users[12], model::appeal(users[12].public(), tick(&mut rng), c, rm_id, "It was a joke about privacy, and people replied. Please reinstate."));
    let ap_id = ap.id;
    ev.push(ap);
    ev.push(sign(&mods[0], model::mod_action(mods[0].public(), tick(&mut rng), c, ModActionKind::Reinstate, ModTarget::Event(ot_id), "appeal granted: harmless", Some(ap_id))));

    Demo { events: ev, community: c, welcome: welcome_id, thread: thread_id, deep_reply: chain_ids[8], thread_comments: n_comments }
}


/// Store the demo directly in a relay database (the demo/seed commands own it).
pub fn seed_db(db: &crate::db::Db, d: &Demo, now: u64) -> anyhow::Result<usize> {
    let mut n = 0;
    for e in &d.events {
        e.verify().map_err(|x| anyhow::anyhow!("demo event invalid: {x}"))?;
        if db.insert(e, now)? == crate::db::Insert::Stored { n += 1; }
    }
    Ok(n)
}

/// `agora-relay demo`: two local text-only relays (A on `port`, B on `port + 1`),
/// each serving the viewer and reading the other as a fallback, seeded with the
/// demo community. Enter stops/starts relay A to show failover. Local only.
pub async fn run(dir: &std::path::Path, port: u16) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let ports = [port, port.checked_add(1).context("port too high")?];
    let urls: Vec<String> = ports.iter().map(|p| format!("ws://127.0.0.1:{p}")).collect();
    std::fs::create_dir_all(dir)?;
    let mut cfgs = Vec::new();
    for (i, name) in ["a", "b"].iter().enumerate() {
        let d = dir.join(name);
        std::fs::create_dir_all(&d)?;
        let cfg = format!(concat!("name = \"Agora demo relay {}\"\nlisten = \"127.0.0.1:{}\"\ndata_dir = {}\n\n[media]\nenabled = false\n\n",
            "[viewer]\nenabled = true\nrelays = [\"{}\"]\ncache_secs = 2\n"),
            name.to_uppercase(), ports[i], serde_json::to_string(&d.join("data").display().to_string())?, urls[1 - i]);
        std::fs::write(d.join("relay.toml"), cfg)?;
        cfgs.push(d.join("relay.toml"));
    }
    let info_path = dir.join("demo.json");
    let info: crate::node::DemoInfo = match std::fs::read_to_string(&info_path).ok().and_then(|s| serde_json::from_str(&s).ok()) {
        Some(i) => i,
        None => {
            eprintln!("creating the demo community (signing and proof-of-work take a few seconds)…");
            let now = agora_proto::model::unix_now();
            let u2 = urls.clone();
            let d = tokio::task::spawn_blocking(move || generate(&u2, now, true)).await?;
            for name in ["a", "b"] { seed_db(crate::db::Db::open(&dir.join(name).join("data"))?.as_ref(), &d, now)?; }
            let invite = agora_proto::social::AgoraLink::Community { id: d.community, relays: urls.clone() }.to_uri();
            let i = crate::node::DemoInfo { community: d.community.to_hex(), deep_reply: d.deep_reply.to_hex(), invite };
            std::fs::write(&info_path, serde_json::to_string_pretty(&i)?)?;
            i
        }
    };
    let exe = std::env::current_exe()?;
    // Start a relay process and wait for its "listening on" line.
    let spawn = |cfg: std::path::PathBuf| {
        let exe = exe.clone();
        async move {
            use tokio::io::AsyncBufReadExt as _;
            let mut c = tokio::process::Command::new(&exe).arg("serve").arg("--exit-with-parent").arg("--config").arg(&cfg)
                .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::inherit()).kill_on_drop(true).spawn()?;
            let out = c.stdout.take().context("relay stdout")?;
            let mut lines = tokio::io::BufReader::new(out).lines();
            let ready = tokio::time::timeout(std::time::Duration::from_secs(20), async {
                while let Ok(Some(l)) = lines.next_line().await { if l.starts_with("listening on") { return true; } }
                false
            }).await.unwrap_or(false);
            if !ready { anyhow::bail!("a demo relay did not start (is port {port} or {} in use? try --port)", port + 1); }
            tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
            anyhow::Ok(c)
        }
    };
    let mut relays = [Some(spawn(cfgs[0].clone()).await?), Some(spawn(cfgs[1].clone()).await?)];
    let (a, b) = (format!("http://127.0.0.1:{}", ports[0]), format!("http://127.0.0.1:{}", ports[1]));
    println!("Agora demo is running on this computer (local only, not anonymous: for trying things out).");
    println!("  read in any browser:      {a}/v/c/{}", info.community);
    println!("  a reply 8 levels deep:    {a}/v/r/{}#reply", info.deep_reply);
    println!("  the same on relay B:      {b}/v/c/{}", info.community);
    println!("  join from the app:        agora --dev-loopback ui   then paste this invite:");
    println!("    {}", info.invite);
    println!("Press Enter to stop relay A (everything keeps working from relay B); Enter again restarts it. Ctrl-C quits.");
    use std::io::Write as _;
    std::io::stdout().flush()?;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(4);
    std::thread::spawn(move || {
        let mut line = String::new();
        while std::io::stdin().read_line(&mut line).is_ok_and(|n| n > 0) { line.clear(); if tx.blocking_send(()).is_err() { break; } }
    });
    loop {
        tokio::select! {
            k = rx.recv() => {
                if k.is_none() { std::future::pending::<()>().await; }
                match relays[0].take() {
                    Some(mut c) => { let _ = c.kill().await; println!("relay A stopped. Reload {b}/v/c/{} (or sync in the app): it all still works from relay B.", info.community); }
                    None => { relays[0] = Some(spawn(cfgs[0].clone()).await?); println!("relay A restarted."); }
                }
                std::io::stdout().flush()?;
            }
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agora_proto::kinds::*;
    #[test]
    fn demo_is_valid_and_deep() {
        let now = 2_000_000_000;
        let d = generate(&["ws://127.0.0.1:1".into()], now, false);
        for e in &d.events { e.verify().unwrap(); model::parse_item(e).unwrap(); assert!(e.created_at <= now && e.created_at + 31 * 3600 > now); }
        let cms: Vec<_> = d.events.iter().filter(|e| e.kind == COMMENT).filter_map(|e| model::parse_comment(e).ok()).filter(|c| c.root == d.thread).collect();
        assert!(cms.len() >= 50 && d.thread_comments == cms.len(), "{} comments", cms.len());
        // depth of the deep reply
        let by: std::collections::HashMap<_, _> = cms.iter().map(|c| (c.id, c.parent)).collect();
        let (mut depth, mut cur) = (0, d.deep_reply);
        while let Some(p) = by.get(&cur) { depth += 1; cur = *p; }
        assert_eq!(depth, 9, "deep reply is 8 levels below a top-level comment");
        assert!(cms.iter().any(|c| c.parent == d.deep_reply), "it has replies of its own");
        let texts: HashSet<&str> = d.events.iter().filter(|e| e.kind == COMMENT).map(|e| e.content.as_str()).collect();
        assert_eq!(texts.len(), d.events.iter().filter(|e| e.kind == COMMENT).count(), "unique texts (relays refuse duplicate floods)");
        assert_eq!(d.events.iter().filter(|e| e.kind == MOD_ACTION).count(), 4);
    }
}
