#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Ok(r) = agora_core::rules::RuleSet::parse(s) {
        let i = agora_core::rules::RuleInput { title: s.chars().take(50).collect(), score: s.len() as f64, ..Default::default() };
        let d = r.apply(&i);
        assert!(d.multiplier.is_finite() && d.multiplier > 0.0);
    }
});
