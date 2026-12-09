//! On-device community recommendations.
//!
//! Inputs are only what the client already holds: communities it has heard of
//! (directories, crossposts into joined communities, agora:// links in posts,
//! starter packs) and the user's own private signals (saved and upvoted posts).
//! The interest profile never leaves the device, and nothing is fetched to
//! compute it. Every recommendation carries human-readable reasons.
use crate::search::tokenize;
use agora_proto::EventId;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Default)]
pub struct Signals {
    /// Posts crossposted from this community into communities the user joined.
    pub crossposts_in: u32,
    /// Of those, how many the user upvoted or saved.
    pub crossposts_liked: u32,
    /// Number of distinct subscribed directories listing it.
    pub directory_listings: u32,
    /// agora:// links to it in posts the user has seen.
    pub linked: u32,
    /// Listed in a starter pack the user accepted.
    pub in_starter_pack: bool,
}

#[derive(Clone, Debug)]
pub struct Candidate { pub id: EventId, pub name: String, pub about: String, pub signals: Signals }

#[derive(Clone, Debug)]
pub struct Recommendation { pub id: EventId, pub name: String, pub score: f64, pub reasons: Vec<String> }

/// Term weights from the user's private reading signals (titles + bodies of saved/upvoted posts).
pub fn interest_profile<'a>(texts: impl IntoIterator<Item = &'a str>) -> HashMap<String, f64> {
    let mut tf: HashMap<String, f64> = HashMap::new();
    for t in texts.into_iter().take(2000) {
        let uniq: HashSet<String> = tokenize(t).filter(|w| w.chars().count() >= 3 && !STOP.contains(&w.as_str())).collect();
        for w in uniq { *tf.entry(w).or_default() += 1.0; }
    }
    let max = tf.values().cloned().fold(1.0, f64::max);
    tf.into_iter().map(|(k, v)| (k, v / max)).collect()
}

const STOP: &[&str] = &["the", "and", "for", "you", "are", "with", "this", "that", "was", "but", "not", "have", "from", "they", "his", "her", "what", "all", "can", "your", "about", "just", "will", "one", "out", "has", "who", "how", "when", "why", "our", "its", "there", "their", "would", "been", "more", "into", "than", "them", "some", "any", "also"];

/// Score candidates; joined communities are excluded. Deterministic.
pub fn recommend(cands: &[Candidate], joined: &HashSet<EventId>, profile: &HashMap<String, f64>, limit: usize) -> Vec<Recommendation> {
    let mut out: Vec<Recommendation> = Vec::new();
    for c in cands {
        if joined.contains(&c.id) { continue; }
        let s = &c.signals;
        let mut score = 0.0;
        let mut reasons = Vec::new();
        if s.crossposts_liked > 0 { score += 3.0 * (1.0 + s.crossposts_liked as f64).ln() + 1.0; reasons.push(format!("you liked {} post{} crossposted from it", s.crossposts_liked, if s.crossposts_liked == 1 { "" } else { "s" })); }
        if s.crossposts_in > 0 { score += (1.0 + s.crossposts_in as f64).ln(); reasons.push(format!("{} crosspost{} into your communities", s.crossposts_in, if s.crossposts_in == 1 { "" } else { "s" })); }
        if s.directory_listings > 0 { score += 0.8 * (1.0 + s.directory_listings as f64).ln(); reasons.push(format!("listed in {} of your directories", s.directory_listings)); }
        if s.linked > 0 { score += 0.5 * (1.0 + s.linked as f64).ln(); reasons.push(format!("linked {} time{} in posts you've seen", s.linked, if s.linked == 1 { "" } else { "s" })); }
        if s.in_starter_pack { score += 1.0; reasons.push("in a starter pack you accepted".into()); }
        // Interest match: overlap between the profile and the community's name/about.
        let words: HashSet<String> = tokenize(&format!("{} {}", c.name, c.about)).filter(|w| w.chars().count() >= 3).collect();
        let mut matched: Vec<(&String, f64)> = words.iter().filter_map(|w| profile.get(w).map(|v| (w, *v))).collect();
        matched.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal).then(a.0.cmp(b.0)));
        let m: f64 = matched.iter().map(|x| x.1).sum();
        if m > 0.0 {
            score += 2.0 * m.min(3.0);
            reasons.push(format!("matches your interests: {}", matched.iter().take(3).map(|x| x.0.as_str()).collect::<Vec<_>>().join(", ")));
        }
        if score > 0.0 { out.push(Recommendation { id: c.id, name: c.name.clone(), score, reasons }); }
    }
    out.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal).then(a.id.cmp(&b.id)));
    out.truncate(limit);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interests_and_signals_rank() {
        let profile = interest_profile(["Rust async networking tips", "Tor onion services in Rust"]);
        let c = |i: u8, name: &str, about: &str, s: Signals| Candidate { id: EventId([i; 32]), name: name.into(), about: about.into(), signals: s };
        let cands = vec![
            c(1, "gardening", "plants and soil", Signals { directory_listings: 1, ..Default::default() }),
            c(2, "rustaceans", "all about rust and async", Signals { directory_listings: 1, ..Default::default() }),
            c(3, "memes", "funny", Signals { crossposts_in: 4, crossposts_liked: 3, ..Default::default() }),
            c(4, "joined", "rust", Signals::default()),
            c(5, "nothing", "no signals", Signals::default()),
        ];
        let joined: HashSet<EventId> = [EventId([4; 32])].into();
        let r = recommend(&cands, &joined, &profile, 10);
        let ids: Vec<u8> = r.iter().map(|x| x.id.0[0]).collect();
        assert_eq!(ids, vec![3, 2, 1], "{r:?}");
        assert!(r[1].reasons.iter().any(|x| x.contains("rust")));
    }
}
