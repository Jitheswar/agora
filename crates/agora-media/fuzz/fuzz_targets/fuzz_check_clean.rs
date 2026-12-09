#![no_main]
//! Structural metadata screening for every kind.

use agora_media::{check_clean, sniff, MediaKind};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = sniff(data);
    for k in [MediaKind::Png, MediaKind::Jpeg, MediaKind::Gif, MediaKind::Webp, MediaKind::Mp4] {
        let _ = check_clean(data, k);
    }
});
