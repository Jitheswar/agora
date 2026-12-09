#![no_main]
//! Invite / community links, starter packs, label lists, directories, and the
//! search-query sanitizers (client NIP-50 terms and the relay's FTS5 query).
use agora_proto::social::{self, AgoraLink};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Ok(l) = AgoraLink::parse(s) { let u = l.to_uri(); assert!(AgoraLink::parse(&u).is_ok(), "re-encoding must parse"); }
    let _ = AgoraLink::find_in(s);
    if let Ok(ev) = agora_proto::Event::from_json(s) {
        let _ = social::parse_label_list(&ev);
        let _ = social::parse_directory(&ev);
        let _ = social::parse_starter_pack(&ev);
        let _ = agora_proto::model::parse_item(&ev);
        let _ = agora_proto::filter::searchable_text(&ev);
    }
    let terms = agora_proto::filter::search_terms(s);
    assert!(terms.len() <= agora_proto::filter::MAX_SEARCH_TERMS);
    if let Some(q) = agora_relay::db::fts_query(s) {
        // Every term is a quoted FTS5 string: no operators, columns or syntax can escape.
        for part in q.split(" OR ") { assert!(part.starts_with('"') && part.ends_with('"') && part.len() >= 2); assert!(!part[1..part.len() - 1].replace("\"\"", "").contains('"')); }
    }
    let _ = social::Label::parse(s);
    let _ = social::valid_d(s);
});
