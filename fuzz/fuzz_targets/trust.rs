#![no_main]
//! Structure-aware: bytes drive a vote graph; the trust/rank engine must never
//! panic and must produce finite, bounded outputs.
use agora_core::trust::{Params, TrustModel, VoteRec};
use agora_proto::{EventId, PubKey};
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;
fuzz_target!(|data: &[u8]| {
    let pk = |b: u8| { let mut a = [0u8; 32]; a[0] = b % 24; PubKey(a) };
    let id = |b: u8| { let mut a = [1u8; 32]; a[0] = b % 16; EventId(a) };
    let mut votes = Vec::new();
    let mut seen = HashMap::new();
    for c in data.chunks_exact(5).take(400) {
        let (voter, author) = (pk(c[0]), pk(c[2]));
        if voter == author { continue; }
        seen.insert(voter, 1_000_000u64.saturating_sub(c[4] as u64 * 86_400 / 8));
        votes.push(VoteRec { voter, target: id(c[1]), author, dir: if c[3] & 1 == 0 { 1 } else { -1 }, ts: 1_000_000 - c[3] as u64 * 60 });
    }
    let seeds: Vec<PubKey> = data.first().map(|b| vec![pk(*b)]).unwrap_or_default();
    let votes = agora_core::trust::latest_votes(votes.iter().map(|v| (agora_proto::model::Vote { id: EventId([v.ts as u8; 32]), voter: v.voter, community: EventId([0; 32]), target: v.target, target_author: v.author, dir: v.dir, created_at: v.ts }, v.ts)));
    let m = TrustModel::build(Params::default(), 1_000_000, &seeds, &seen, &votes);
    for v in &votes { let t = m.trust(&v.voter); assert!((0.0..=1.0).contains(&t)); }
    let items: Vec<agora_core::rank::ItemMeta> = (0..16u8).map(|i| agora_core::rank::ItemMeta { id: id(i), author: pk(i), ts: 999_000, comments: 0 }).collect();
    let mut s = agora_core::rank::score_all(&m, &items, &votes, 1_000_000);
    for x in &s { assert!(x.hot.is_finite() && x.best.is_finite() && x.tally.up.is_finite() && x.tally.down.is_finite()); }
    agora_core::rank::sort(&mut s, agora_core::rank::Sort::Hot);
});
