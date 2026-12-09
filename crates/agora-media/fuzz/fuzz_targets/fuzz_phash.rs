#![no_main]
//! Perceptual hash on arbitrary input.

use agora_media::perceptual_hash;
use libfuzzer_sys::fuzz_target;

mod common;

fuzz_target!(|data: &[u8]| {
    let _ = perceptual_hash(data, &common::small_limits());
});
