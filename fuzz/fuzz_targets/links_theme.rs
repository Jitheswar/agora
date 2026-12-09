#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Some(l) = agora_client::links::sanitize(s) {
        assert!(l.url.starts_with("http://") || l.url.starts_with("https://"));
        let u = url::Url::parse(&l.url).expect("sanitized url parses");
        assert!(!u.query_pairs().any(|(k, _)| k.starts_with("utm_") || k == "fbclid" || k == "gclid"), "tracking param survived: {}", l.url);
        assert!(u.fragment().is_none());
    }
    let clean = agora_client::theme::strip_controls(s);
    assert!(!clean.chars().any(|c| c.is_control() && c != '\n'));
    let _ = agora_client::theme::Theme::parse(s);
    let _ = agora_net::endpoint(s);
});
