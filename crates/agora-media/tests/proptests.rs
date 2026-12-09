//! Robustness: random and mutated inputs must never panic.

mod common;

use agora_media::{check_clean, mp4, perceptual_hash, sanitize, sniff, Limits, MediaKind, SanitizeOpts};
use common::*;
use image::ImageFormat;
use proptest::prelude::*;

fn small_limits() -> Limits {
    Limits { max_input_bytes: 1 << 20, max_pixels: 1 << 16, max_dim: 512, max_frames: 8, max_alloc: 8 << 20 }
}

fn seeds() -> Vec<Vec<u8>> {
    vec![
        jpeg_with_metadata(16, 12, 6),
        png_with_metadata(12, 10),
        gif_with_metadata(2),
        encode(&test_image(10, 8, 1), ImageFormat::WebP),
        minimal_mp4(),
    ]
}

fn exercise(data: &[u8]) {
    let l = small_limits();
    let kind = sniff(data);
    for k in [MediaKind::Png, MediaKind::Jpeg, MediaKind::Gif, MediaKind::Webp, MediaKind::Mp4] {
        let _ = check_clean(data, k);
    }
    let _ = mp4::walk(data);
    let _ = mp4::sanitize(data);
    let _ = perceptual_hash(data, &l);
    if let Ok(out) = sanitize(data, &l, SanitizeOpts { unlink: true, max_output_dim: Some(64), strip_audio: false }) {
        // Whatever we produce must itself be clean.
        assert!(check_clean(&out.bytes, out.kind).is_ok(), "sanitize output not clean ({kind:?})");
    }
}

/// Mutations: (position fraction, new byte) pairs, plus optional truncation.
fn mutated() -> impl Strategy<Value = Vec<u8>> {
    let seeds = seeds();
    (0..seeds.len(), prop::collection::vec((0.0f64..1.0, any::<u8>()), 1..8), prop::option::of(0.0f64..1.0)).prop_map(move |(i, muts, cut)| {
        let mut d = seeds[i].clone();
        for (pos, b) in muts {
            let idx = ((d.len() as f64) * pos) as usize;
            if idx < d.len() {
                d[idx] = b;
            }
        }
        if let Some(c) = cut {
            d.truncate(((d.len() as f64) * c) as usize);
        }
        d
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    #[test]
    fn random_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..512)) {
        exercise(&data);
    }

    #[test]
    fn random_bytes_with_magic_never_panic(magic in 0usize..5, tail in prop::collection::vec(any::<u8>(), 0..512)) {
        let prefix: &[u8] = [&b"\x89PNG\r\n\x1a\n"[..], &[0xFF, 0xD8, 0xFF], b"GIF89a", b"RIFF\0\0\0\0WEBPVP8 ", b"\0\0\0\x10ftypisom"][magic];
        let mut d = prefix.to_vec();
        d.extend_from_slice(&tail);
        exercise(&d);
    }

    #[test]
    fn mutated_fixtures_never_panic(data in mutated()) {
        exercise(&data);
    }

    #[test]
    fn mp4_box_soup_never_panics(boxes in prop::collection::vec((any::<u32>(), 0usize..12, prop::collection::vec(any::<u8>(), 0..40)), 0..12)) {
        const TYPES: [&[u8; 4]; 12] = [b"ftyp", b"moov", b"trak", b"mdia", b"minf", b"stbl", b"stsd", b"mvhd", b"tkhd", b"udta", b"hdlr", b"avc1"];
        let mut d = Vec::new();
        for (size, t, payload) in boxes {
            // Mostly-consistent sizes with occasional garbage.
            let sz = if size % 4 == 0 { size } else { (payload.len() + 8) as u32 };
            d.extend_from_slice(&sz.to_be_bytes());
            d.extend_from_slice(TYPES[t]);
            d.extend_from_slice(&payload);
        }
        exercise(&d);
    }
}

/// Writes the fixtures as seed corpora for the cargo-fuzz targets in `fuzz/`.
/// Run with `cargo test -p agora-media --test proptests -- --ignored write_fuzz_seed_corpus`.
#[test]
#[ignore]
fn write_fuzz_seed_corpus() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus");
    let mut images = seeds();
    images.pop(); // mp4
    images.push(animated_gif(12, 10, 3));
    images.push(encode(&test_image(20, 16, 0), ImageFormat::Png));
    images.push(encode_jpeg(&test_image(20, 16, 2), 80));
    let mut mp4s = vec![minimal_mp4()];
    let dir = scratch_dir("seeds");
    if let Some(m) = ffmpeg_mp4(&dir) {
        mp4s.push(m);
    }
    let _ = std::fs::remove_dir_all(&dir);
    let all: Vec<Vec<u8>> = images.iter().chain(mp4s.iter()).cloned().collect();
    let write = |target: &str, files: &[Vec<u8>], prefix: Option<u8>| {
        let d = root.join(target);
        std::fs::create_dir_all(&d).unwrap();
        for (i, f) in files.iter().enumerate() {
            let mut data = prefix.map(|p| vec![p]).unwrap_or_default();
            data.extend_from_slice(f);
            std::fs::write(d.join(format!("seed-{i}")), data).unwrap();
        }
    };
    write("fuzz_mp4", &mp4s, None);
    write("fuzz_check_clean", &all, None);
    write("fuzz_phash", &images, None);
    write("fuzz_sanitize_image", &images, Some(0));
}
