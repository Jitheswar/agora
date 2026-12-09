#![no_main]
//! Image decode + re-encode. Every successful output must pass `check_clean`.

use agora_media::{check_clean, sanitize, SanitizeOpts};
use libfuzzer_sys::fuzz_target;

mod common;

fuzz_target!(|data: &[u8]| {
    // First byte selects options so both unlink and resize paths are explored.
    let Some((&sel, rest)) = data.split_first() else { return };
    let opts = SanitizeOpts { unlink: sel & 1 != 0, max_output_dim: (sel & 2 != 0).then_some(u32::from(sel >> 2) + 1), strip_audio: false };
    if let Ok(out) = sanitize(rest, &common::small_limits(), opts) {
        if let Err(e) = check_clean(&out.bytes, out.kind) {
            panic!("sanitize output rejected by check_clean: {e}");
        }
    }
});
