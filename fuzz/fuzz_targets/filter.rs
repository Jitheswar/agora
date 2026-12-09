#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else { return };
    if let Ok(f) = agora_proto::Filter::from_value(&v) {
        assert_eq!(agora_proto::Filter::from_value(&f.to_value()).expect("roundtrip"), f);
        let k = agora_proto::Keys::from_secret_bytes(&[7u8; 32]).expect("key");
        let ev = agora_proto::UnsignedEvent::new(k.public(), 5, 11, vec![vec!["h".into(), "x".into()]], "c").sign(&k).expect("sign");
        let _ = f.matches(&ev);
    }
});
