#![no_main]
//! Recovery kits, codes and Shamir shards; label-list text entries; local search.
use agora_client::recovery;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let _ = recovery::parse_code(s);
    let _ = recovery::parse_shard(s);
    let lines: Vec<&str> = s.lines().take(16).collect();
    let _ = recovery::restore_shards(&lines);
    // Kit + code (only attempt the expensive KDF when the code parses).
    if let Some((kit, code)) = s.split_once('\n') { if recovery::parse_code(code).is_ok() { let _ = recovery::open_kit(kit, code); } }
    let _ = agora_client::app::parse_label_lines(s);
    let docs = s.split('\n').take(64).enumerate().map(|(i, t)| agora_core::search::Doc { id: agora_proto::EventId([i as u8; 32]), kind: agora_core::search::DocKind::Post, community: None, title: t.chars().take(40).collect(), body: t.to_string(), ts: i as u64 });
    let ix = agora_core::search::Index::build(docs);
    let _ = ix.query(s, 10);
    let _ = agora_core::recommend::interest_profile(s.split('\n'));
});
