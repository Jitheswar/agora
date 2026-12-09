//! On-device ranking: Hot, Best, Top, Rising, New. Inputs are trust-weighted
//! tallies from trust::TrustModel; nothing here is ever sent to a server.
//!
//! Timestamp spoofing: callers pass effective timestamps
//! (min(created_at, first time this device saw the event)), so future-dated posts
//! cannot pin themselves to the top of Hot/New.
use crate::trust::{Tally, TrustModel, VoteRec};
use agora_proto::model::{Report, ReportReason};
use agora_proto::{EventId, PubKey};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Sort { Hot, Best, Top, Rising, New }

impl std::str::FromStr for Sort {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Ok(match s.to_ascii_lowercase().as_str() { "hot" => Sort::Hot, "best" => Sort::Best, "top" => Sort::Top, "rising" => Sort::Rising, "new" => Sort::New, _ => return Err(format!("unknown sort {s}")) })
    }
}

#[derive(Clone, Debug)]
pub struct ItemMeta { pub id: EventId, pub author: PubKey, pub ts: u64, pub comments: u32 }

#[derive(Clone, Debug)]
pub struct Scored {
    pub id: EventId,
    pub author: PubKey,
    pub ts: u64,
    pub comments: u32,
    pub tally: Tally,
    pub recent: Tally,
    pub hot: f64,
    pub best: f64,
    pub rising: f64,
    /// Eligible for Hot/Rising: endorsed by someone with earned trust, or the
    /// author has earned trust. Others stay in New until endorsed (anti-spam).
    pub promoted: bool,
}
impl Scored { pub fn score(&self) -> f64 { self.tally.net() } }

pub const RISING_WINDOW: u64 = 6 * 3600;

pub fn hot(net: f64, ts: u64) -> f64 {
    let order = net.abs().max(1.0).log10();
    let sign = if net > 0.0 { 1.0 } else if net < 0.0 { -1.0 } else { 0.0 };
    sign * order + (ts as f64 - 1_134_028_003.0) / 45_000.0
}

/// Lower bound of the Wilson score interval (z = 1.281, 80%).
pub fn wilson(up: f64, down: f64) -> f64 {
    let n = up + down;
    if n <= 0.0 { return 0.0; }
    let z = 1.281_551_565_545;
    let p = up / n;
    (p + z * z / (2.0 * n) - z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt()) / (1.0 + z * z / n)
}

pub fn score_all(model: &TrustModel, items: &[ItemMeta], votes: &[VoteRec], now: u64) -> Vec<Scored> {
    let mut by_target: HashMap<EventId, Vec<&VoteRec>> = HashMap::new();
    for v in votes { by_target.entry(v.target).or_default().push(v); }
    items.iter().map(|it| {
        let vs = by_target.get(&it.id).map(|v| v.as_slice()).unwrap_or(&[]);
        let tally = model.tally(vs.iter().map(|v| (&v.voter, v.dir)));
        let recent = model.tally(vs.iter().filter(|v| v.ts + RISING_WINDOW >= now).map(|v| (&v.voter, v.dir)));
        let age_h = now.saturating_sub(it.ts) as f64 / 3600.0;
        let rising = if age_h < 24.0 { recent.net() / (age_h + 2.0).powf(1.2) } else { 0.0 };
        let promoted = tally.earned_up > 0.0 || model.earned(&it.author) > 0.05 || model.is_seed(&it.author);
        Scored { id: it.id, author: it.author, ts: it.ts, comments: it.comments, hot: hot(tally.net(), it.ts), best: wilson(tally.up, tally.down), rising, recent, tally, promoted }
    }).collect()
}

/// Sort in place. Hot and Rising drop unpromoted items (they remain in New).
pub fn sort(items: &mut Vec<Scored>, how: Sort) { sort_with(items, how, &|_| 1.0) }

/// Sort with a per-item multiplier from user rules/plugins (1.0 = neutral).
/// Hot is logarithmic, so the multiplier shifts it by log10(m) orders of magnitude.
pub fn sort_with(items: &mut Vec<Scored>, how: Sort, mult: &dyn Fn(&EventId) -> f64) {
    let key = |s: &Scored| -> f64 {
        let m = mult(&s.id).clamp(1e-4, 1e4);
        let adj = |k: f64| if k >= 0.0 { k * m } else { k / m };
        match how { Sort::Hot => s.hot + m.log10(), Sort::Best => adj(s.best), Sort::Top => adj(s.score()), Sort::Rising => adj(s.rising), Sort::New => s.ts as f64 }
    };
    if matches!(how, Sort::Hot | Sort::Rising) { items.retain(|s| s.promoted); }
    if how == Sort::Rising { items.retain(|s| s.rising > 0.0); }
    items.sort_by(|a, b| key(b).partial_cmp(&key(a)).unwrap_or(std::cmp::Ordering::Equal).then(b.ts.cmp(&a.ts)).then(a.id.cmp(&b.id)));
}

/// Keep at most max_per_author items per author (burst-spam diversity).
pub fn diversify(items: Vec<Scored>, max_per_author: usize) -> Vec<Scored> {
    let mut seen: HashMap<PubKey, usize> = HashMap::new();
    items.into_iter().filter(|s| { let c = seen.entry(s.author).or_default(); *c += 1; *c <= max_per_author }).collect()
}

#[derive(Clone, Debug)]
pub struct ReportGroup {
    pub target: EventId,
    pub target_author: PubKey,
    /// Trust-weighted, cluster-dampened report weight (reporters need age >= min).
    pub weight: f64,
    pub raw: usize,
    pub voices: usize,
    pub reasons: Vec<(ReportReason, usize)>,
}

/// Moderator inbox. Reports NEVER hide anything automatically; they are only
/// prioritised, so a report flood cannot censor (or frame) anyone.
pub fn triage_reports(model: &TrustModel, reports: &[Report]) -> Vec<ReportGroup> {
    let mut latest: HashMap<(EventId, PubKey), &Report> = HashMap::new();
    for r in reports {
        let k = (r.target, r.reporter);
        if latest.get(&k).map_or(true, |p| (p.created_at, p.id) < (r.created_at, r.id)) { latest.insert(k, r); }
    }
    let mut by_target: HashMap<EventId, Vec<&Report>> = HashMap::new();
    for r in latest.into_values() { by_target.entry(r.target).or_default().push(r); }
    let mut out: Vec<ReportGroup> = by_target.into_iter().map(|(target, rs)| {
        let t = model.tally(rs.iter().map(|r| (&r.reporter, 1i8)));
        let mut reasons: HashMap<ReportReason, usize> = HashMap::new();
        for r in &rs { *reasons.entry(r.reason).or_default() += 1; }
        let mut reasons: Vec<_> = reasons.into_iter().collect();
        reasons.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.as_str().cmp(b.0.as_str())));
        ReportGroup { target, target_author: rs[0].target_author, weight: t.up, raw: rs.len(), voices: t.up_voices, reasons }
    }).collect();
    out.sort_by(|a, b| b.weight.partial_cmp(&a.weight).unwrap_or(std::cmp::Ordering::Equal).then(a.target.cmp(&b.target)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wilson_and_hot_basics() {
        assert!(wilson(10.0, 0.0) > wilson(1.0, 0.0));
        assert!(wilson(100.0, 10.0) > wilson(10.0, 1.0));
        assert_eq!(wilson(0.0, 0.0), 0.0);
        assert!(hot(10.0, 1_700_000_000) > hot(1.0, 1_700_000_000));
        assert!(hot(1.0, 1_700_100_000) > hot(1.0, 1_700_000_000));
    }
}
