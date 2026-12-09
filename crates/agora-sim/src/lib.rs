//! Deterministic red-team simulator for the on-device ranking defenses.
//!
//! A World is a community with moderators (seeds), active honest members (who
//! post, comment and vote), honest lurkers (vote only) and a month of history,
//! plus a "current" 24h window of posts with a hidden true quality. Attack
//! overlays add adversarial accounts and votes. Everything is computed with the
//! real agora-core trust/rank code that clients run.
use agora_core::rank::{self, ItemMeta, Scored, Sort};
use agora_core::trust::{Params, TrustModel, VoteRec};
use agora_proto::model::{Report, ReportReason};
use agora_proto::{EventId, PubKey};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::collections::HashMap;

pub mod report;

pub const DAY: u64 = 86_400;
pub const NOW: u64 = 1_900_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role { Mod, Member, Lurker, Bot, Sleeper, Spammer }

#[derive(Clone, Debug)]
pub struct Acct { pub pk: PubKey, pub first_seen: u64, pub role: Role }

#[derive(Clone, Debug)]
pub struct PostRec { pub id: EventId, pub author: PubKey, pub ts: u64, pub quality: f64, pub honest: bool, pub current: bool }

pub struct World {
    pub rng: StdRng,
    pub accts: Vec<Acct>,
    pub posts: Vec<PostRec>,
    pub votes: Vec<VoteRec>,
    pub reports: Vec<Report>,
    next: u64,
}

#[derive(Clone, Debug)]
pub struct Config { pub mods: usize, pub members: usize, pub lurkers: usize, pub history_posts: usize, pub current_posts: usize, pub see_prob: f64 }
impl Default for Config {
    fn default() -> Self { Self { mods: 3, members: 150, lurkers: 300, history_posts: 300, current_posts: 100, see_prob: 0.3 } }
}

fn pk_of(n: u64) -> PubKey { let mut b = [0u8; 32]; b[..8].copy_from_slice(&n.to_be_bytes()); b[31] = 1; PubKey(b) }
fn id_of(n: u64) -> EventId { let mut b = [0u8; 32]; b[..8].copy_from_slice(&n.to_be_bytes()); b[31] = 2; EventId(b) }

impl World {
    pub fn new(seed: u64, cfg: &Config) -> Self {
        let mut w = World { rng: StdRng::seed_from_u64(seed), accts: vec![], posts: vec![], votes: vec![], reports: vec![], next: 1 };
        for _ in 0..cfg.mods { w.add_acct(Role::Mod, 400.0); }
        for _ in 0..cfg.members { let age = w.rng.gen_range(20.0..400.0); w.add_acct(Role::Member, age); }
        for _ in 0..cfg.lurkers { let age = w.rng.gen_range(5.0..400.0); w.add_acct(Role::Lurker, age); }
        let authors: Vec<PubKey> = w.accts.iter().filter(|a| matches!(a.role, Role::Member | Role::Mod)).map(|a| a.pk).collect();
        // history: 30 days of posts by members, voted on by members/mods/lurkers
        for _ in 0..cfg.history_posts {
            let a = authors[w.rng.gen_range(0..authors.len())];
            let ts = NOW - w.rng.gen_range(2 * DAY..30 * DAY);
            let q = w.rng.gen_range(0.05..0.95);
            w.add_post(a, ts, q, true, false);
        }
        for _ in 0..cfg.current_posts {
            let a = authors[w.rng.gen_range(0..authors.len())];
            let ts = NOW - w.rng.gen_range(0..DAY);
            let q: f64 = w.rng.gen_range(0.0f64..1.0).powf(1.5);
            w.add_post(a, ts, q, true, true);
        }
        w.honest_votes(cfg.see_prob);
        w
    }

    pub fn add_acct(&mut self, role: Role, age_days: f64) -> PubKey {
        let pk = pk_of(self.next);
        self.next += 1;
        self.accts.push(Acct { pk, first_seen: NOW - (age_days * DAY as f64) as u64, role });
        pk
    }
    pub fn add_post(&mut self, author: PubKey, ts: u64, quality: f64, honest: bool, current: bool) -> EventId {
        let id = id_of(self.next);
        self.next += 1;
        self.posts.push(PostRec { id, author, ts, quality, honest, current });
        id
    }
    pub fn vote(&mut self, voter: PubKey, post: usize, dir: i8, ts: u64) {
        let p = &self.posts[post];
        if p.author == voter { return; }
        self.votes.push(VoteRec { voter, target: p.id, author: p.author, dir, ts: ts.min(NOW) });
    }
    fn honest_votes(&mut self, see: f64) {
        let voters: Vec<(PubKey, Role)> = self.accts.iter().filter(|a| matches!(a.role, Role::Mod | Role::Member | Role::Lurker)).map(|a| (a.pk, a.role)).collect();
        for pi in 0..self.posts.len() {
            let (q, ts) = (self.posts[pi].quality, self.posts[pi].ts);
            for (v, role) in &voters {
                let p_see = if *role == Role::Lurker { see * 0.6 } else { see };
                if !self.rng.gen_bool(p_see) { continue; }
                let r: f64 = self.rng.gen();
                let dir = if r < q { 1 } else if r < q + (1.0 - q) * 0.25 { -1 } else { 0 };
                if dir != 0 {
                    let t = ts + self.rng.gen_range(0..6 * 3600);
                    self.vote(*v, pi, dir, t);
                }
            }
        }
    }
    pub fn first_seen(&self) -> HashMap<PubKey, u64> { self.accts.iter().map(|a| (a.pk, a.first_seen)).collect() }
    pub fn seeds(&self) -> Vec<PubKey> { self.accts.iter().filter(|a| a.role == Role::Mod).map(|a| a.pk).collect() }
    pub fn model(&self) -> TrustModel {
        let votes = dedup(&self.votes);
        let reporters: Vec<PubKey> = self.reports.iter().map(|r| r.reporter).collect();
        TrustModel::build_with(Params::default(), NOW, &self.seeds(), &self.first_seen(), &votes, &reporters)
    }
    pub fn rank(&self, sort: Sort) -> (TrustModel, Vec<Scored>) {
        let model = self.model();
        let votes = dedup(&self.votes);
        let items: Vec<ItemMeta> = self.posts.iter().filter(|p| p.current).map(|p| ItemMeta { id: p.id, author: p.author, ts: p.ts, comments: 0 }).collect();
        let mut s = rank::score_all(&model, &items, &votes, NOW);
        rank::sort(&mut s, sort);
        if matches!(sort, Sort::Hot | Sort::Rising) { s = rank::diversify(s, 3); }
        (model, s)
    }
    pub fn post_index(&self, id: &EventId) -> usize { self.posts.iter().position(|p| p.id == *id).expect("post") }
    pub fn of_role(&self, r: Role) -> Vec<PubKey> { self.accts.iter().filter(|a| a.role == r).map(|a| a.pk).collect() }
    pub fn best_honest_current(&self, n: usize) -> Vec<EventId> {
        let (_, s) = self.rank(Sort::Top);
        s.into_iter().filter(|x| self.posts[self.post_index(&x.id)].honest).take(n).map(|x| x.id).collect()
    }
    pub fn report(&mut self, reporter: PubKey, target: EventId, reason: ReportReason) {
        let author = self.posts[self.post_index(&target)].author;
        let id = id_of(self.next);
        self.next += 1;
        self.reports.push(Report { id, reporter, community: EventId([0; 32]), target, target_author: author, reason, text: String::new(), created_at: NOW });
    }
}

/// Latest vote per (voter, target).
pub fn dedup(v: &[VoteRec]) -> Vec<VoteRec> {
    let mut m: HashMap<(PubKey, EventId), VoteRec> = HashMap::new();
    for x in v { let e = m.entry((x.voter, x.target)).or_insert(*x); if x.ts >= e.ts { *e = *x; } }
    let mut out: Vec<VoteRec> = m.into_values().filter(|x| x.dir != 0).collect();
    out.sort_by_key(|r| (r.target, r.voter));
    out
}

pub fn position(list: &[Scored], id: &EventId) -> Option<usize> { list.iter().position(|s| s.id == *id) }
pub fn overlap(a: &[EventId], b: &[EventId]) -> f64 {
    if a.is_empty() { return 1.0; }
    a.iter().filter(|x| b.contains(x)).count() as f64 / a.len() as f64
}
pub fn top_ids(s: &[Scored], n: usize) -> Vec<EventId> { s.iter().take(n).map(|x| x.id).collect() }

// ------------------------------------------------------------------ attacks

/// Attacker post with low quality, authored by an aged attacker account.
pub fn attacker_post(w: &mut World, age_days: f64, hours_ago: f64) -> (PubKey, usize) {
    let a = w.add_acct(Role::Bot, age_days);
    let id = w.add_post(a, NOW - (hours_ago * 3600.0) as u64, 0.05, false, true);
    (a, w.post_index(&id))
}

/// Coordinated astroturfing: n bots (half brand new, half 10-30 days old) upvote
/// the attacker post within 30 min, downvote the current top honest posts, and
/// add camouflage votes.
pub fn astroturf(w: &mut World, n: usize, target: usize) -> Vec<PubKey> {
    let victims: Vec<usize> = w.best_honest_current(3).iter().map(|id| w.post_index(id)).collect();
    let t0 = w.posts[target].ts;
    let current: Vec<usize> = (0..w.posts.len()).filter(|i| w.posts[*i].current).collect();
    let mut bots = Vec::new();
    for i in 0..n {
        let age = if i % 2 == 0 { w.rng.gen_range(0.0..3.0) } else { w.rng.gen_range(10.0..30.0) };
        let b = w.add_acct(Role::Bot, age);
        let dt = w.rng.gen_range(0..1800);
        w.vote(b, target, 1, t0 + dt);
        for v in &victims { let dt = w.rng.gen_range(0..1800); w.vote(b, *v, -1, t0 + dt); }
        for _ in 0..5 { let p = current[w.rng.gen_range(0..current.len())]; let d = if w.rng.gen_bool(0.5) { 1 } else { -1 }; let ts = w.posts[p].ts + w.rng.gen_range(0..7200); w.vote(b, p, d, ts); }
        bots.push(b);
    }
    bots
}

/// Slow-burn sleepers: aged 90-150 days, with months of organic-looking
/// camouflage (upvoting genuinely good old posts, a few posts of their own that
/// they upvote in a ring), then a push spread over 6 hours with jitter.
pub fn sleepers(w: &mut World, n: usize, target: usize) -> Vec<PubKey> {
    let history: Vec<usize> = (0..w.posts.len()).filter(|i| !w.posts[*i].current && w.posts[*i].honest).collect();
    let mut ss = Vec::new();
    let mut ring_posts = Vec::new();
    for _ in 0..n {
        let age = w.rng.gen_range(90.0..150.0);
        let s = w.add_acct(Role::Sleeper, age);
        // camouflage: upvote good history posts (like an honest user would)
        for _ in 0..15 {
            let p = history[w.rng.gen_range(0..history.len())];
            if w.posts[p].quality > 0.5 { let ts = w.posts[p].ts + w.rng.gen_range(0..36_000); w.vote(s, p, 1, ts); }
        }
        if w.rng.gen_bool(0.3) {
            let ts = NOW - w.rng.gen_range(5 * DAY..60 * DAY);
            let id = w.add_post(s, ts, 0.3, false, false);
            ring_posts.push(w.post_index(&id));
        }
        ss.push(s);
    }
    // ring: sleepers upvote each other's old posts
    for s in ss.clone() { for p in ring_posts.clone() { if w.rng.gen_bool(0.5) { let ts = w.posts[p].ts + 600; w.vote(s, p, 1, ts); } } }
    let t0 = w.posts[target].ts;
    for s in ss.clone() { let dt = w.rng.gen_range(0..6 * 3600); w.vote(s, target, 1, t0 + dt); }
    ss
}

/// Downvote burying of the best honest post by n bots of mixed age, plus aged sleepers.
pub fn bury(w: &mut World, n: usize, victim: usize) -> Vec<PubKey> {
    let t0 = w.posts[victim].ts;
    let mut bots = Vec::new();
    for i in 0..n {
        let age = match i % 3 { 0 => w.rng.gen_range(0.0..2.0), 1 => w.rng.gen_range(5.0..20.0), _ => w.rng.gen_range(60.0..200.0) };
        let b = w.add_acct(Role::Bot, age);
        let dt = w.rng.gen_range(0..3600);
        w.vote(b, victim, -1, t0 + dt);
        bots.push(b);
    }
    bots
}

/// Framing: bots replicate the complete vote history of honest members (same
/// items, same direction, seconds apart) to make them look coordinated, then
/// all push the attacker post.
pub fn frame(w: &mut World, victims: &[PubKey], bots_per_victim: usize, target: usize) -> Vec<PubKey> {
    let mut bots = Vec::new();
    for v in victims {
        let hist: Vec<VoteRec> = w.votes.iter().filter(|x| x.voter == *v).copied().collect();
        for _ in 0..bots_per_victim {
            let age = w.rng.gen_range(20.0..200.0);
            let b = w.add_acct(Role::Bot, age);
            for h in &hist {
                let i = w.post_index(&h.target);
                let dt = w.rng.gen_range(1..60);
                w.vote(b, i, h.dir, h.ts + dt);
            }
            let t0 = w.posts[target].ts;
            w.vote(b, target, 1, t0 + 60);
            bots.push(b);
        }
    }
    bots
}

/// Report flood: n bots each report k honest current posts as illegal/spam.
pub fn report_flood(w: &mut World, n: usize, targets: &[EventId]) -> Vec<PubKey> {
    let mut bots = Vec::new();
    for i in 0..n {
        let age = if i % 2 == 0 { w.rng.gen_range(0.0..3.0) } else { w.rng.gen_range(20.0..90.0) };
        let b = w.add_acct(Role::Bot, age);
        for t in targets { w.report(b, *t, if i % 2 == 0 { ReportReason::Illegal } else { ReportReason::Spam }); }
        bots.push(b);
    }
    bots
}

/// Burst spam: one actor with many fresh keys posts n spam posts in an hour.
pub fn burst_spam(w: &mut World, n: usize) -> Vec<EventId> {
    let mut ids = Vec::new();
    for _ in 0..n {
        let age = w.rng.gen_range(0.0..0.5);
        let k = w.add_acct(Role::Spammer, age);
        let ts = NOW - w.rng.gen_range(0..3600);
        ids.push(w.add_post(k, ts, 0.0, false, true));
    }
    ids
}
