#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Ok(ev) = agora_proto::Event::from_json(s) {
        let _ = ev.verify();
        let _ = agora_proto::model::parse_item(&ev);
        let _ = agora_proto::pow::difficulty(&ev.id, &ev.tags);
        let back = agora_proto::Event::from_json(&ev.to_json()).expect("re-serialized event must parse");
        assert_eq!(back, ev);
    }
});
