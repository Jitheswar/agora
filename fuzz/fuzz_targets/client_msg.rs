#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Ok(m) = agora_proto::ClientMessage::parse(s) {
        let again = agora_proto::ClientMessage::parse(&m.to_json()).expect("roundtrip");
        assert_eq!(again, m);
    }
});
