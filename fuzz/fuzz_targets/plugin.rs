#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Ok(mut p) = agora_core::plugin::Plugin::load(data) {
        let v = p.score(&agora_core::plugin::PluginInput { score: 1.0, ..Default::default() });
        if let agora_core::plugin::PluginVerdict::Multiply(m) = v { assert!(m.is_finite()); }
    }
});
