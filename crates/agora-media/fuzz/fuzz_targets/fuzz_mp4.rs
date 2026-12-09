#![no_main]
//! MP4 walker / scrubber. Inputs are forced to start with an `ftyp` box so most executions reach
//! the box walker.

use agora_media::{check_clean, mp4, sanitize, MediaKind, SanitizeOpts};
use libfuzzer_sys::fuzz_target;

mod common;

fuzz_target!(|data: &[u8]| {
    let input: Vec<u8> = if data.len() >= 8 && &data[4..8] == b"ftyp" {
        data.to_vec()
    } else {
        let mut v = vec![0, 0, 0, 16];
        v.extend_from_slice(b"ftypisom\0\0\0\0");
        v.extend_from_slice(data);
        v
    };
    let _ = mp4::walk(&input);
    if let Ok(out) = mp4::sanitize(&input) {
        assert_eq!(out.bytes.len(), input.len());
        assert!(check_clean(&out.bytes, MediaKind::Mp4).is_ok(), "sanitized mp4 not clean");
    }
    let _ = check_clean(&input, MediaKind::Mp4);
    let _ = sanitize(&input, &common::small_limits(), SanitizeOpts::default());
});
