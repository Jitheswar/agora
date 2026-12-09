#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let mut h = axum::http::HeaderMap::new();
    if let Ok(v) = axum::http::HeaderValue::from_str(&format!("Nostr {s}")) { h.insert(axum::http::header::AUTHORIZATION, v); }
    let _ = agora_relay::blossom::check_auth(&h, "upload", &"ab".repeat(32), 1_800_000_000);
});
