#![no_main]
//! The web viewer's output escaping (agora_client::html), on arbitrary text and
//! on every text field of arbitrary events: no markup, attribute break-out or
//! BiDi/control character may survive, and nothing panics.
use libfuzzer_sys::fuzz_target;

fn check(out: &str) {
    for c in out.chars() {
        assert!(!matches!(c, '<' | '>' | '"' | '\''), "unescaped {c:?} in {out:?}");
        assert!(!matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{061c}'), "BiDi control survived");
        assert!(!c.is_control() || c == '\n', "control char survived");
    }
}

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    check(&agora_client::html::esc(&s));
    check(&agora_client::html::esc_lines(&s).replace("<br>", ""));
    if let Ok(ev) = agora_proto::Event::from_json(&s) {
        if let Ok(p) = agora_proto::model::parse_post(&ev) { check(&agora_client::html::esc(&p.title)); check(&agora_client::html::esc(&p.body)); }
        if let Ok(c) = agora_proto::model::parse_comment(&ev) { check(&agora_client::html::esc(&c.body)); }
    }
});
