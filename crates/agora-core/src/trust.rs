//! Trust & anti-astroturf engine (runs on-device, per community).
//!
//! Defense layers, each chosen so it cannot be turned against honest users:
//!
//! 1. Account-age gate. Weight ramps from 0 (younger than min_age_days) to full
//!    over ramp_days. Age comes from a relay-quorum anchor computed by the client
//!    (relays reject backdated events), so it cannot be spoofed by timestamps.
//!    Downvotes need an older account (down_min_age_days).
//! 2. Earned trust. Seeds (the viewer, the community's moderators, keys the
//!    viewer explicitly trusts) have trust 1. Trust then flows ONLY from seeds,
//!    along upvote edges voter -> author, split over each voter's out-degree
//!    (EigenTrust-style). An aged but unendorsed account only has a small
//!    baseline, and sybil rings that upvote each other gain nothing because
//!    baseline trust never propagates.
//! 3. Unearned compression. Per item, the summed baseline weight of all
//!    unendorsed voters is compressed (linear up to a knee, then logarithmic),
//!    so 1000 sleeper accounts are worth a few voices, while ordering among
//!    items voted on only by newcomers is preserved (compression is monotone).
//! 4. Coordinated-cluster dampening (~1 voice per group). Voters are scanned in
//!    descending trust; each joins the most similar existing leader (IDF-weighted
//!    cosine over identical (item, direction) votes, boosted when votes are close
//!    in time) if similarity >= threshold, otherwise becomes a leader. Per item,
//!    a cluster contributes only the weight of its single strongest member who
//!    voted that way.
//!    Anti-framing property: a member is only absorbed into a leader with trust
//!    >= its own, and a cluster's per-item contribution is the MAX over members
//!    who actually voted, so copying an honest user's votes never reduces that
//!    user's contribution on any item: the honest vote still counts at full weight.
//!    Seeds are never absorbed.
use agora_proto::{EventId, PubKey};
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct Params {
    pub min_age_days: f64,
    pub ramp_days: f64,
    pub down_min_age_days: f64,
    pub baseline: f64,
    pub beta: f64,
    pub iterations: usize,
    pub min_outdeg: f64,
    pub sim_threshold: f64,
    pub min_common: usize,
    pub time_tau_secs: f64,
    pub time_floor: f64,
    pub unearned_knee: f64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            min_age_days: 1.0, ramp_days: 14.0, down_min_age_days: 3.0, baseline: 0.2, beta: 0.6, iterations: 20,
            min_outdeg: 3.0, sim_threshold: 0.5, min_common: 3, time_tau_secs: 900.0, time_floor: 0.6, unearned_knee: 2.0,
        }
    }
}

/// One effective vote (latest per voter/target, retractions dropped).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteRec { pub voter: PubKey, pub target: EventId, pub author: PubKey, pub dir: i8, pub ts: u64 }

/// Keep the latest vote per (voter, target) by (ts, id); drop retractions.
pub fn latest_votes(votes: impl IntoIterator<Item = (agora_proto::model::Vote, u64)>) -> Vec<VoteRec> {
    let mut m: HashMap<(PubKey, EventId), (u64, EventId, VoteRec)> = HashMap::new();
    for (v, ts) in votes {
        let rec = VoteRec { voter: v.voter, target: v.target, author: v.target_author, dir: v.dir, ts };
        let k = (v.voter, v.target);
        if m.get(&k).map_or(true, |(t, id, _)| (*t, *id) < (ts, v.id)) { m.insert(k, (ts, v.id, rec)); }
    }
    let mut out: Vec<VoteRec> = m.into_values().map(|x| x.2).filter(|r| r.dir != 0).collect();
    out.sort_by_key(|r| (r.target, r.voter));
    out
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tally {
    pub up: f64,
    pub down: f64,
    pub earned_up: f64,
    pub raw_up: usize,
    pub raw_down: usize,
    /// Distinct clusters (voices) that upvoted / downvoted.
    pub up_voices: usize,
    pub down_voices: usize,
}
impl Tally { pub fn net(&self) -> f64 { self.up - self.down } }

#[derive(Clone, Debug)]
struct Acct { trust: f64, base: f64, age_f: f64, down_f: f64, seed: bool, cluster: u32 }

#[derive(Clone, Debug)]
pub struct TrustModel {
    pub params: Params,
    accts: HashMap<PubKey, Acct>,
    cluster_sizes: HashMap<u32, usize>,
}

fn clamp01(x: f64) -> f64 { if x.is_nan() { 0.0 } else { x.clamp(0.0, 1.0) } }

impl TrustModel {
    /// first_seen: credible age anchor per key (unix secs). Unknown => brand new.
    pub fn build(params: Params, now: u64, seeds: &[PubKey], first_seen: &HashMap<PubKey, u64>, votes: &[VoteRec]) -> Self {
        let p = params;
        let mut accts: HashMap<PubKey, Acct> = HashMap::new();
        let mut keys: Vec<PubKey> = votes.iter().flat_map(|v| [v.voter, v.author]).chain(seeds.iter().copied()).collect();
        keys.sort();
        keys.dedup();
        for k in &keys {
            let seed = seeds.contains(k);
            let age = first_seen.get(k).map(|fs| now.saturating_sub(*fs) as f64 / 86_400.0).unwrap_or(0.0);
            let age_f = if seed { 1.0 } else { clamp01((age - p.min_age_days) / p.ramp_days) };
            let down_f = if seed || age >= p.down_min_age_days { 1.0 } else { 0.0 };
            let base = if seed { 0.0 } else { p.baseline * age_f };
            accts.insert(*k, Acct { trust: if seed { 1.0 } else { base }, base, age_f, down_f, seed, cluster: 0 });
        }

        // ---- earned trust propagation over upvote edges
        let mut edges: HashMap<(PubKey, PubKey), f64> = HashMap::new();
        let mut outdeg: HashMap<PubKey, f64> = HashMap::new();
        for v in votes.iter().filter(|v| v.dir > 0 && v.voter != v.author) {
            *edges.entry((v.voter, v.author)).or_default() += 1.0;
            *outdeg.entry(v.voter).or_default() += 1.0;
        }
        let edges: Vec<(PubKey, PubKey, f64)> = { let mut e: Vec<_> = edges.into_iter().map(|((a, b), c)| (a, b, c)).collect(); e.sort_by(|x, y| (x.0, x.1).cmp(&(y.0, y.1))); e };
        for _ in 0..p.iterations {
            let mut inflow: HashMap<PubKey, f64> = HashMap::new();
            for (v, x, c) in &edges {
                let a = &accts[v];
                let earned = if a.seed { 1.0 } else { (a.trust - a.base).max(0.0) };
                if earned <= 0.0 { continue; }
                *inflow.entry(*x).or_default() += earned * c / outdeg[v].max(p.min_outdeg);
            }
            let mut delta: f64 = 0.0;
            for (k, a) in accts.iter_mut() {
                if a.seed { continue; }
                let e = inflow.get(k).copied().unwrap_or(0.0);
                let t = a.age_f * (p.baseline + p.beta * e).min(1.0);
                delta = delta.max((t - a.trust).abs());
                a.trust = t;
            }
            if delta < 1e-9 { break; }
        }

        // ---- coordinated-cluster detection (leader clustering)
        let mut item_idx: HashMap<(EventId, i8), usize> = HashMap::new();
        let mut per_voter: HashMap<PubKey, Vec<(usize, u64)>> = HashMap::new();
        for v in votes {
            let n = item_idx.len();
            let i = *item_idx.entry((v.target, v.dir)).or_insert(n);
            per_voter.entry(v.voter).or_default().push((i, v.ts));
        }
        let mut item_count = vec![0usize; item_idx.len()];
        for list in per_voter.values_mut() {
            list.sort_unstable();
            list.dedup_by_key(|x| x.0);
            for (i, _) in list.iter() { item_count[*i] += 1; }
        }
        let nv = per_voter.len().max(1) as f64;
        let idf2: Vec<f64> = item_count.iter().map(|c| { let w = (1.0 + nv / (*c).max(1) as f64).ln(); w * w }).collect();
        let norm: HashMap<PubKey, f64> = per_voter.iter().map(|(k, l)| (*k, l.iter().map(|(i, _)| idf2[*i]).sum::<f64>().sqrt())).collect();

        let mut order: Vec<PubKey> = per_voter.keys().copied().collect();
        order.sort_by(|a, b| accts[b].trust.partial_cmp(&accts[a].trust).unwrap_or(std::cmp::Ordering::Equal).then(a.cmp(b)));
        let mut leaders_by_item: Vec<Vec<u32>> = vec![Vec::new(); item_idx.len()];
        let mut leaders: Vec<PubKey> = Vec::new();
        let mut shared: HashMap<u32, usize> = HashMap::new();
        for v in &order {
            let list = &per_voter[v];
            let mut joined = None;
            if !accts[v].seed {
                shared.clear();
                for (i, _) in list { for l in &leaders_by_item[*i] { *shared.entry(*l).or_default() += 1; } }
                let mut best: Option<(f64, u32)> = None;
                for (l, cnt) in shared.iter() {
                    if *cnt < p.min_common { continue; }
                    let lk = &leaders[*l as usize];
                    let sim = similarity(list, &per_voter[lk], &idf2, norm[v], norm[lk], &p);
                    if sim >= p.sim_threshold && best.map_or(true, |(s, bl)| sim > s || (sim == s && *l < bl)) { best = Some((sim, *l)); }
                }
                joined = best.map(|b| b.1);
            }
            let cid = match joined {
                Some(l) => l,
                None => {
                    let l = leaders.len() as u32;
                    leaders.push(*v);
                    for (i, _) in list { leaders_by_item[*i].push(l); }
                    l
                }
            };
            accts.get_mut(v).expect("voter known").cluster = cid;
        }
        // Non-voters (authors only) get unique cluster ids.
        let mut next = leaders.len() as u32;
        for k in &keys { if !per_voter.contains_key(k) { accts.get_mut(k).expect("known").cluster = next; next += 1; } }
        let mut cluster_sizes: HashMap<u32, usize> = HashMap::new();
        for a in accts.values() { *cluster_sizes.entry(a.cluster).or_default() += 1; }
        Self { params: p, accts, cluster_sizes }
    }

    pub fn trust(&self, k: &PubKey) -> f64 { self.accts.get(k).map_or(0.0, |a| a.trust) }
    pub fn earned(&self, k: &PubKey) -> f64 { self.accts.get(k).map_or(0.0, |a| if a.seed { 1.0 } else { (a.trust - a.base).max(0.0) }) }
    pub fn is_seed(&self, k: &PubKey) -> bool { self.accts.get(k).map_or(false, |a| a.seed) }
    pub fn age_factor(&self, k: &PubKey) -> f64 { self.accts.get(k).map_or(0.0, |a| a.age_f) }
    pub fn cluster(&self, k: &PubKey) -> Option<u32> { self.accts.get(k).map(|a| a.cluster) }
    pub fn cluster_size(&self, k: &PubKey) -> usize { self.cluster(k).and_then(|c| self.cluster_sizes.get(&c)).copied().unwrap_or(1) }
    /// True if k was absorbed into another account's cluster.
    pub fn is_absorbed(&self, k: &PubKey) -> bool { self.cluster_size(k) > 1 }

    fn compress(&self, x: f64) -> f64 {
        let k = self.params.unearned_knee;
        if x <= k { x } else { k + (1.0 + x - k).ln() }
    }

    /// Aggregate (voter, direction) pairs for one target into a trust-weighted tally.
    pub fn tally<'a>(&self, votes: impl IntoIterator<Item = (&'a PubKey, i8)>) -> Tally {
        // per (direction, cluster): strongest member (trust, base)
        let mut best: HashMap<(i8, u32), (f64, f64)> = HashMap::new();
        let mut t = Tally::default();
        for (k, dir) in votes {
            let Some(a) = self.accts.get(k) else { continue };
            let d = dir.signum();
            if d == 0 { continue; }
            if d > 0 { t.raw_up += 1 } else { t.raw_down += 1 }
            let f = if d < 0 { a.down_f } else { 1.0 };
            let w = a.trust * f;
            if w <= 0.0 { continue; }
            let base = a.base * f;
            let e = best.entry((d, a.cluster)).or_insert((0.0, 0.0));
            if w > e.0 { *e = (w, base); }
        }
        let (mut eu, mut bu, mut ed, mut bd) = (0.0, 0.0, 0.0, 0.0);
        for ((d, _), (w, b)) in &best {
            let earned = (w - b).max(0.0);
            if *d > 0 { eu += earned; bu += b; t.up_voices += 1; } else { ed += earned; bd += b; t.down_voices += 1; }
        }
        t.earned_up = eu;
        t.up = eu + self.compress(bu);
        t.down = ed + self.compress(bd);
        t
    }
}

fn similarity(a: &[(usize, u64)], b: &[(usize, u64)], idf2: &[f64], na: f64, nb: f64, p: &Params) -> f64 {
    if na <= 0.0 || nb <= 0.0 { return 0.0; }
    let (mut i, mut j, mut s) = (0, 0, 0.0);
    while i < a.len() && j < b.len() {
        match a[i].0.cmp(&b[j].0) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                let dt = a[i].1.abs_diff(b[j].1) as f64;
                let tf = p.time_floor + (1.0 - p.time_floor) * (-dt / p.time_tau_secs).exp();
                s += idf2[a[i].0] * tf;
                i += 1;
                j += 1;
            }
        }
    }
    s / (na * nb)
}
