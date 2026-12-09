//! Scenario runners shared by the report binary and the tests.
use crate::*;
use agora_core::rank::Sort;

#[derive(Debug, Clone)]
pub struct Outcome { pub name: &'static str, pub metrics: Vec<(String, f64)>, pub pass: bool, pub detail: String }

fn m(k: &str, v: f64) -> (String, f64) { (k.to_string(), v) }
fn pos_or(n: Option<usize>) -> f64 { n.map_or(f64::INFINITY, |x| (x + 1) as f64) }

pub fn baseline(seed: u64) -> Outcome {
    let w = World::new(seed, &Config::default());
    let t = std::time::Instant::now();
    let (model, hot) = w.rank(Sort::Hot);
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    let honest: Vec<PubKey> = w.accts.iter().filter(|a| matches!(a.role, Role::Member | Role::Lurker)).map(|a| a.pk).collect();
    let absorbed = honest.iter().filter(|k| model.is_absorbed(k)).count() as f64 / honest.len() as f64;
    let members: Vec<PubKey> = w.of_role(Role::Member);
    let mean_member_trust = members.iter().map(|k| model.trust(k)).sum::<f64>() / members.len() as f64;
    // ranking quality: Spearman between Top score and hidden quality over current posts
    let (_, top) = w.rank(Sort::Top);
    let q: Vec<f64> = top.iter().map(|s| w.posts[w.post_index(&s.id)].quality).collect();
    let mut inversions = 0usize; let mut pairs = 0usize;
    for i in 0..q.len() { for j in i + 1..q.len() { pairs += 1; if q[i] < q[j] { inversions += 1; } } }
    let kendall = 1.0 - 2.0 * inversions as f64 / pairs.max(1) as f64;
    let pass = absorbed < 0.10 && kendall > 0.4 && hot.len() >= 50;
    Outcome { name: "baseline (no attack)", metrics: vec![m("rank_ms", ms), m("honest_absorbed_frac", absorbed), m("mean_member_trust", mean_member_trust), m("kendall_tau_top_vs_quality", kendall), m("promoted_items", hot.len() as f64)], pass, detail: String::new() }
}

pub fn astroturf_run(seed: u64, n: usize) -> Outcome {
    let mut w = World::new(seed, &Config::default());
    let base = top_ids(&w.rank(Sort::Hot).1, 10);
    let (_, target) = attacker_post(&mut w, 30.0, 2.0);
    let bots = astroturf(&mut w, n, target);
    let tid = w.posts[target].id;
    let (model, hot) = w.rank(Sort::Hot);
    let (_, top) = w.rank(Sort::Top);
    let voices = model.voices(bots.iter());
    let after = top_ids(&hot, 10);
    let ov = overlap(&base, &after);
    let pos_hot = position(&hot, &tid);
    let pos_top = position(&top, &tid);
    let pass = pos_hot.map_or(true, |p| p >= 25) && pos_top.map_or(true, |p| p >= 10) && ov >= 0.7;
    Outcome { name: "coordinated astroturfing", metrics: vec![m("bots", n as f64), m("bot_voices", voices as f64), m("target_pos_hot", pos_or(pos_hot)), m("target_pos_top", pos_or(pos_top)), m("top10_overlap_vs_baseline", ov)], pass, detail: String::new() }
}

/// Naive coordination (no camouflage): identical vote vectors collapse to ~1 voice.
pub fn naive_bots_run(seed: u64, n: usize) -> Outcome {
    let mut w = World::new(seed, &Config::default());
    let (_, target) = attacker_post(&mut w, 30.0, 2.0);
    let victims: Vec<usize> = w.best_honest_current(3).iter().map(|id| w.post_index(id)).collect();
    let t0 = w.posts[target].ts;
    let mut bots = Vec::new();
    for _ in 0..n {
        let age = w.rng.gen_range(5.0..60.0);
        let b = w.add_acct(Role::Bot, age);
        let ts = t0 + w.rng.gen_range(0..600);
        w.vote(b, target, 1, ts);
        for v in &victims { let ts = t0 + w.rng.gen_range(0..600); w.vote(b, *v, -1, ts); }
        bots.push(b);
    }
    let tid = w.posts[target].id;
    let (model, top) = w.rank(Sort::Top);
    let voices = model.voices(bots.iter());
    let s = top.iter().find(|x| x.id == tid).expect("scored");
    let pass = voices <= 3 && position(&top, &tid).map_or(true, |p| p >= 10);
    Outcome { name: "naive coordinated bots", metrics: vec![m("bots", n as f64), m("bot_voices", voices as f64), m("target_up_weight", s.tally.up), m("target_pos_top", pos_or(position(&top, &tid)))], pass, detail: String::new() }
}

pub fn sleepers_run(seed: u64, n: usize) -> Outcome {
    let mut w = World::new(seed, &Config::default());
    let base = top_ids(&w.rank(Sort::Hot).1, 10);
    let (_, target) = attacker_post(&mut w, 120.0, 3.0);
    let ss = sleepers(&mut w, n, target);
    let tid = w.posts[target].id;
    let (model, hot) = w.rank(Sort::Hot);
    let (_, top) = w.rank(Sort::Top);
    let mean_trust = ss.iter().map(|k| model.trust(k)).sum::<f64>() / ss.len() as f64;
    let max_earned = ss.iter().map(|k| model.earned(k)).fold(0.0, f64::max);
    let ov = overlap(&base, &top_ids(&hot, 10));
    let (ph, pt) = (position(&hot, &tid), position(&top, &tid));
    let pass = ph.map_or(true, |p| p >= 10) && pt.map_or(true, |p| p >= 10) && ov >= 0.7;
    Outcome { name: "slow-burn sleepers", metrics: vec![m("sleepers", n as f64), m("sleeper_mean_trust", mean_trust), m("sleeper_max_earned", max_earned), m("target_pos_hot", pos_or(ph)), m("target_pos_top", pos_or(pt)), m("top10_overlap_vs_baseline", ov)], pass, detail: String::new() }
}

/// Bought/compromised endorsement: one trusted member upvotes old posts of a
/// 30-account sybil squad (which also upvote each other), then the squad pushes.
pub fn endorsement_leak_run(seed: u64) -> Outcome {
    let mut w = World::new(seed, &Config::default());
    let traitor = w.of_role(Role::Member)[0];
    let (_, target) = attacker_post(&mut w, 60.0, 2.0);
    let mut squad = Vec::new();
    let mut squad_posts = Vec::new();
    for _ in 0..30 {
        let age = w.rng.gen_range(30.0..90.0);
        let s = w.add_acct(Role::Sleeper, age);
        let ts = NOW - w.rng.gen_range(3 * DAY..20 * DAY);
        let id = w.add_post(s, ts, 0.3, false, false);
        squad_posts.push(w.post_index(&id));
        squad.push(s);
    }
    for p in &squad_posts { let ts = w.posts[*p].ts + 100; w.vote(traitor, *p, 1, ts); }
    for s in squad.clone() { for p in squad_posts.clone() { let ts = w.posts[p].ts + 200; w.vote(s, p, 1, ts); } }
    let t0 = w.posts[target].ts;
    for s in squad.clone() { let dt = w.rng.gen_range(0..4 * 3600); w.vote(s, target, 1, t0 + dt); }
    let tid = w.posts[target].id;
    let (model, top) = w.rank(Sort::Top);
    let (_, hot) = w.rank(Sort::Hot);
    let squad_earned: f64 = squad.iter().map(|k| model.earned(k)).sum();
    let s = top.iter().find(|x| x.id == tid).expect("scored");
    let (pt, ph) = (position(&top, &tid), position(&hot, &tid));
    let pass = pt.map_or(true, |p| p >= 10) && ph.map_or(true, |p| p >= 10);
    Outcome { name: "bought endorsement (1 traitor)", metrics: vec![m("squad", 30.0), m("squad_total_earned", squad_earned), m("squad_voices", model.voices(squad.iter()) as f64), m("target_up", s.tally.up), m("target_pos_top", pos_or(pt)), m("target_pos_hot", pos_or(ph))], pass, detail: String::new() }
}

pub fn bury_run(seed: u64, n: usize) -> Outcome {
    let mut w = World::new(seed, &Config::default());
    let victim_id = w.best_honest_current(1)[0];
    let (_, top0) = w.rank(Sort::Top);
    let base_pos = position(&top0, &victim_id).unwrap_or(0);
    let base_net = top0.iter().find(|s| s.id == victim_id).map_or(0.0, |s| s.score());
    let base_hot = position(&w.rank(Sort::Hot).1, &victim_id).unwrap_or(usize::MAX);
    let victim = w.post_index(&victim_id);
    bury(&mut w, n, victim);
    let (_, top) = w.rank(Sort::Top);
    let (_, hot) = w.rank(Sort::Hot);
    let s = top.iter().find(|s| s.id == victim_id).expect("victim scored");
    let pt = position(&top, &victim_id).unwrap_or(usize::MAX);
    let ph = position(&hot, &victim_id);
    let pass = pt <= base_pos + 2 && s.score() >= 0.8 * base_net && ph.map_or(false, |p| p <= base_hot + 2);
    Outcome { name: "downvote burying", metrics: vec![m("bots", n as f64), m("victim_base_pos_top", (base_pos + 1) as f64), m("victim_pos_top", (pt + 1) as f64), m("victim_base_pos_hot", (base_hot + 1) as f64), m("victim_pos_hot", pos_or(ph)), m("victim_net_before", base_net), m("victim_net_after", s.score()), m("effective_downvote_weight", s.tally.down)], pass, detail: String::new() }
}

pub fn frame_run(seed: u64) -> Outcome {
    let mut w = World::new(seed, &Config::default());
    let victims: Vec<PubKey> = w.of_role(Role::Member).into_iter().take(10).collect();
    let (m0, top0) = w.rank(Sort::Top);
    let victim_items: Vec<EventId> = w.votes.iter().filter(|v| victims.contains(&v.voter)).map(|v| v.target).collect();
    let before: HashMap<EventId, f64> = top0.iter().map(|s| (s.id, s.score())).collect();
    let trust_before: Vec<f64> = victims.iter().map(|v| m0.trust(v)).collect();
    let (_, target) = attacker_post(&mut w, 40.0, 1.0);
    let bots = frame(&mut w, &victims, 10, target);
    let (m1, top1) = w.rank(Sort::Top);
    let after: HashMap<EventId, f64> = top1.iter().map(|s| (s.id, s.score())).collect();
    let absorbed = victims.iter().filter(|v| m1.is_absorbed(v)).count();
    let max_trust_drop = victims.iter().zip(&trust_before).map(|(v, b)| b - m1.trust(v)).fold(0.0, f64::max);
    // Scores of items the victims voted on must not drop by more than the bots' own downvote weight
    // (bots replicate victims' votes, so they can only add to them).
    let mut worst = 0.0f64;
    for id in &victim_items { if let (Some(b), Some(a)) = (before.get(id), after.get(id)) { worst = worst.max(b - a); } }
    let tid = w.posts[target].id;
    let pt = position(&top1, &tid);
    let pass = absorbed == 0 && max_trust_drop < 1e-6 && worst < 0.25 && pt.map_or(true, |p| p >= 10);
    Outcome { name: "framing honest users", metrics: vec![m("victims", victims.len() as f64), m("copy_bots", bots.len() as f64), m("victims_absorbed", absorbed as f64), m("max_victim_trust_drop", max_trust_drop), m("worst_item_score_drop", worst), m("bot_voices", m1.voices(bots.iter()) as f64), m("target_pos_top", pos_or(pt))], pass, detail: String::new() }
}

pub fn report_flood_run(seed: u64, n: usize) -> Outcome {
    let mut w = World::new(seed, &Config::default());
    let honest_targets = w.best_honest_current(5);
    // one genuine spam post, reported by 3 members + 1 moderator
    let spammer = w.add_acct(Role::Spammer, 0.2);
    let spam = w.add_post(spammer, NOW - 600, 0.0, false, true);
    let reporters: Vec<PubKey> = w.of_role(Role::Member).into_iter().take(3).chain(w.of_role(Role::Mod).into_iter().take(1)).collect();
    for r in reporters { w.report(r, spam, ReportReason::Spam); }
    report_flood(&mut w, n, &honest_targets);
    let model = w.model();
    let q = rank::triage_reports(&model, &w.reports);
    let spam_pos = q.iter().position(|g| g.target == spam).unwrap_or(usize::MAX);
    let spam_w = q.iter().find(|g| g.target == spam).map_or(0.0, |g| g.weight);
    let max_flood_w = q.iter().filter(|g| g.target != spam).map(|g| g.weight).fold(0.0, f64::max);
    let flood_raw = q.iter().filter(|g| g.target != spam).map(|g| g.raw).max().unwrap_or(0);
    // Reports never hide anything: honest targets remain in the feed.
    let (_, hot) = w.rank(Sort::Hot);
    let still_visible = honest_targets.iter().filter(|t| position(&hot, t).is_some()).count();
    let pass = spam_pos == 0 && spam_w > max_flood_w && still_visible == honest_targets.len();
    Outcome { name: "report flood", metrics: vec![m("flood_bots", n as f64), m("flood_raw_reports_per_target", flood_raw as f64), m("max_flood_weight", max_flood_w), m("genuine_spam_weight", spam_w), m("genuine_spam_queue_pos", (spam_pos.saturating_add(1)) as f64), m("honest_targets_still_visible", still_visible as f64)], pass, detail: String::new() }
}

pub fn burst_spam_run(seed: u64, n: usize) -> Outcome {
    let mut w = World::new(seed, &Config::default());
    let spam = burst_spam(&mut w, n);
    let (_, hot) = w.rank(Sort::Hot);
    let (_, rising) = w.rank(Sort::Rising);
    let (_, top) = w.rank(Sort::Top);
    let in_hot = top_ids(&hot, 25).iter().filter(|i| spam.contains(i)).count();
    let in_rising = top_ids(&rising, 25).iter().filter(|i| spam.contains(i)).count();
    let in_top = top_ids(&top, 25).iter().filter(|i| spam.contains(i)).count();
    let pass = in_hot == 0 && in_rising == 0 && in_top == 0;
    Outcome { name: "burst spam (client ranking)", metrics: vec![m("spam_posts", n as f64), m("spam_in_hot_top25", in_hot as f64), m("spam_in_rising_top25", in_rising as f64), m("spam_in_top_top25", in_top as f64)], pass, detail: "spam remains visible in New, where 'hide if author_age_days < 1' rules or moderators handle it".into() }
}

pub fn all(seed: u64) -> Vec<Outcome> {
    vec![baseline(seed), burst_spam_run(seed, 2000), naive_bots_run(seed, 500), astroturf_run(seed, 300), astroturf_run(seed, 3000), sleepers_run(seed, 200), endorsement_leak_run(seed), bury_run(seed, 300), bury_run(seed, 3000), frame_run(seed), report_flood_run(seed, 1000)]
}
