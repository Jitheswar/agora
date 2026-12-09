mod common;

use std::time::Instant;

use agora_media::{check_clean, hamming, mp4, perceptual_hash, sanitize, sniff, Limits, MediaError, MediaKind, SanitizeOpts};
use common::*;
use image::ImageFormat;
use sha2::{Digest, Sha256};

fn opts() -> SanitizeOpts {
    SanitizeOpts::default()
}

#[test]
fn sniff_and_mime() {
    assert_eq!(sniff(&jpeg_with_metadata(8, 8, 1)), Some(MediaKind::Jpeg));
    assert_eq!(sniff(&png_with_metadata(8, 8)), Some(MediaKind::Png));
    assert_eq!(sniff(&animated_gif(4, 4, 1)), Some(MediaKind::Gif));
    assert_eq!(sniff(&encode(&test_image(8, 8, 0), ImageFormat::WebP)), Some(MediaKind::Webp));
    assert_eq!(sniff(&minimal_mp4()), Some(MediaKind::Mp4));
    assert_eq!(sniff(b"hello world"), None);
    assert_eq!(sniff(&[]), None);
    assert_eq!(MediaKind::Jpeg.mime(), "image/jpeg");
    assert_eq!(MediaKind::Mp4.mime(), "video/mp4");
}

#[test]
fn jpeg_metadata_is_stripped() {
    let input = jpeg_with_metadata(64, 48, 1);
    assert!(contains(&input, CAMERA_MODEL) && contains(&input, "GPS") && contains(&input, XMP_NS));
    assert!(matches!(check_clean(&input, MediaKind::Jpeg), Err(MediaError::MetadataPresent(_))));
    let out = sanitize(&input, &Limits::default(), opts()).unwrap();
    assert_eq!(out.kind, MediaKind::Jpeg);
    assert_eq!((out.width, out.height), (64, 48));
    check_clean(&out.bytes, MediaKind::Jpeg).unwrap();
    assert_no_markers(&out.bytes);
}

#[test]
fn jpeg_orientation_is_applied() {
    // Orientation 6 = rotate 90° clockwise for display.
    let input = jpeg_with_metadata(64, 48, 6);
    let out = sanitize(&input, &Limits::default(), opts()).unwrap();
    assert_eq!((out.width, out.height), (48, 64));
    check_clean(&out.bytes, MediaKind::Jpeg).unwrap();
}

#[test]
fn jpeg_comment_only_and_trailing_data_rejected() {
    let base = encode_jpeg(&test_image(16, 16, 0), 80);
    check_clean(&base, MediaKind::Jpeg).unwrap();
    let mut com = base[..2].to_vec();
    com.extend_from_slice(&[0xFF, 0xFE, 0, 5, b'h', b'i', b'!']);
    com.extend_from_slice(&base[2..]);
    assert_eq!(check_clean(&com, MediaKind::Jpeg), Err(MediaError::MetadataPresent("JPEG comment")));
    let mut trailing = base.clone();
    trailing.extend_from_slice(b"hidden");
    assert!(matches!(check_clean(&trailing, MediaKind::Jpeg), Err(MediaError::MetadataPresent(_))));
    assert!(check_clean(&base, MediaKind::Png).is_err(), "kind mismatch must be rejected");
}

#[test]
fn png_metadata_is_stripped() {
    let input = png_with_metadata(50, 40);
    assert!(contains(&input, TEXT) && contains(&input, CAMERA_MODEL));
    assert_eq!(check_clean(&input, MediaKind::Png), Err(MediaError::MetadataPresent("PNG tEXt chunk")));
    let out = sanitize(&input, &Limits::default(), opts()).unwrap();
    assert_eq!(out.kind, MediaKind::Png);
    assert_eq!((out.width, out.height), (50, 40));
    check_clean(&out.bytes, MediaKind::Png).unwrap();
    assert_no_markers(&out.bytes);
    // Pixels are preserved exactly (lossless) without unlink.
    let a = image::load_from_memory(&input).unwrap().to_rgb8();
    let b = image::load_from_memory(&out.bytes).unwrap().to_rgb8();
    assert_eq!(a, b);
}

#[test]
fn png_individual_chunks_rejected() {
    let base = encode(&test_image(8, 8, 1), ImageFormat::Png);
    let ihdr_end = 33;
    for (typ, data) in [(b"tIME", &[7u8, 0xE4, 1, 1, 1, 1, 1][..]), (b"eXIf", &tiff_exif(1)[..]), (b"iCCP", b"x\0\0"), (b"zTXt", b"k\0\0x"), (b"vpAg", b"\0")] {
        let mut f = base[..ihdr_end].to_vec();
        f.extend(png_chunk(typ, data));
        f.extend_from_slice(&base[ihdr_end..]);
        assert!(matches!(check_clean(&f, MediaKind::Png), Err(MediaError::MetadataPresent(_))), "{}", String::from_utf8_lossy(typ));
    }
}

#[test]
fn gif_metadata_is_stripped_and_frames_kept() {
    let input = gif_with_metadata(3);
    assert_eq!(gif_frame_count(&input), 3);
    assert_eq!(check_clean(&input, MediaKind::Gif), Err(MediaError::MetadataPresent("GIF comment extension")));
    let out = sanitize(&input, &Limits::default(), opts()).unwrap();
    assert_eq!(out.kind, MediaKind::Gif);
    assert_eq!((out.width, out.height), (40, 30));
    check_clean(&out.bytes, MediaKind::Gif).unwrap();
    assert_no_markers(&out.bytes);
    assert_eq!(gif_frame_count(&out.bytes), 3);
}

#[test]
fn gif_static_and_frame_cap() {
    let still = animated_gif(10, 10, 1);
    let out = sanitize(&still, &Limits::default(), opts()).unwrap();
    assert_eq!(gif_frame_count(&out.bytes), 1);
    check_clean(&out.bytes, MediaKind::Gif).unwrap();
    let limits = Limits { max_frames: 2, ..Limits::default() };
    assert_eq!(sanitize(&animated_gif(10, 10, 3), &limits, opts()), Err(MediaError::LimitExceeded));
}

#[test]
fn webp_becomes_jpeg_and_is_rejected_by_check_clean() {
    let input = encode(&test_image(30, 20, 2), ImageFormat::WebP);
    assert_eq!(check_clean(&input, MediaKind::Webp), Err(MediaError::Unsupported));
    let out = sanitize(&input, &Limits::default(), opts()).unwrap();
    assert_eq!(out.kind, MediaKind::Jpeg);
    check_clean(&out.bytes, MediaKind::Jpeg).unwrap();
}

#[test]
fn max_output_dim_downscales() {
    let input = encode(&test_image(400, 200, 0), ImageFormat::Png);
    let out = sanitize(&input, &Limits::default(), SanitizeOpts { unlink: false, max_output_dim: Some(100), strip_audio: false }).unwrap();
    assert_eq!((out.width, out.height), (100, 50));
    let gif = sanitize(&animated_gif(40, 20, 2), &Limits::default(), SanitizeOpts { unlink: false, max_output_dim: Some(10), strip_audio: false }).unwrap();
    assert_eq!((gif.width, gif.height), (10, 5));
    assert_eq!(gif_frame_count(&gif.bytes), 2);
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

#[test]
fn unlink_changes_hash_but_not_perception() {
    let unlink = SanitizeOpts { unlink: true, max_output_dim: None, strip_audio: false };
    let inputs = [
        jpeg_with_metadata(320, 240, 1),
        png_with_metadata(320, 240),
        natural_gif(320, 240, 2),
        encode(&image::RgbImage::from_pixel(64, 64, image::Rgb([255, 255, 255])), ImageFormat::Jpeg),
        {
            let mut v = std::io::Cursor::new(Vec::new());
            image::GrayImage::from_pixel(64, 64, image::Luma([128])).write_to(&mut v, ImageFormat::Jpeg).unwrap();
            v.into_inner()
        },
        encode(&image::RgbImage::from_pixel(16, 16, image::Rgb([9, 9, 9])), ImageFormat::Gif),
    ];
    for (i, input) in inputs.iter().enumerate() {
        let plain = sanitize(input, &Limits::default(), opts()).unwrap();
        let a = sanitize(input, &Limits::default(), unlink).unwrap();
        let b = sanitize(input, &Limits::default(), unlink).unwrap();
        assert_ne!(sha(&a.bytes), sha(&b.bytes), "{:?}", a.kind);
        assert_ne!(sha(&a.bytes), sha(&plain.bytes), "{:?}", a.kind);
        check_clean(&a.bytes, a.kind).unwrap();
        let (ha, hb) = (perceptual_hash(&a.bytes, &Limits::default()).unwrap(), perceptual_hash(&b.bytes, &Limits::default()).unwrap());
        // Flat images have no structure for pHash to latch on to (all AC terms ~0), so only the
        // natural-looking fixtures are checked for perceptual stability.
        if i < 3 {
            assert!(hamming(ha, hb) <= 2, "{:?}: hamming {}", a.kind, hamming(ha, hb));
        }
    }
    // Without unlink the output is deterministic.
    let p = png_with_metadata(20, 20);
    assert_eq!(sanitize(&p, &Limits::default(), opts()).unwrap().bytes, sanitize(&p, &Limits::default(), opts()).unwrap().bytes);
}

#[test]
fn phash_is_robust_and_discriminative() {
    let l = Limits::default();
    let img = test_image(256, 192, 0);
    let original = encode(&img, ImageFormat::Png);
    let small = image::imageops::resize(&img, 230, 173, image::imageops::FilterType::Triangle);
    let reencoded = encode_jpeg(&small, 70);
    let h0 = perceptual_hash(&original, &l).unwrap();
    let h1 = perceptual_hash(&reencoded, &l).unwrap();
    assert!(hamming(h0, h1) <= 8, "re-encode distance {}", hamming(h0, h1));
    for v in [1, 2] {
        let other = perceptual_hash(&encode(&test_image(256, 192, v), ImageFormat::Png), &l).unwrap();
        assert!(hamming(h0, other) > 20, "unrelated distance {}", hamming(h0, other));
    }
    assert_eq!(hamming(0, u64::MAX), 64);
    assert_eq!(perceptual_hash(&minimal_mp4(), &l), Err(MediaError::Unsupported));
}

#[test]
fn decompression_bomb_rejected_quickly() {
    let bomb = png_bomb(100_000, 100_000);
    let t = Instant::now();
    assert_eq!(sanitize(&bomb, &Limits::default(), opts()), Err(MediaError::LimitExceeded));
    assert_eq!(perceptual_hash(&bomb, &Limits::default()), Err(MediaError::LimitExceeded));
    // Within max_dim but over max_pixels.
    assert_eq!(sanitize(&png_bomb(8000, 8000), &Limits::default(), opts()), Err(MediaError::LimitExceeded));
    assert!(t.elapsed().as_secs() < 2);
    let small = Limits { max_input_bytes: 10, ..Limits::default() };
    assert_eq!(sanitize(&bomb, &small, opts()), Err(MediaError::TooLarge));
}

#[test]
fn minimal_mp4_is_scrubbed_in_place() {
    let input = minimal_mp4();
    assert!(matches!(check_clean(&input, MediaKind::Mp4), Err(MediaError::MetadataPresent(_))));
    let out = sanitize(&input, &Limits::default(), opts()).unwrap();
    assert_eq!(out.bytes.len(), input.len());
    assert_eq!((out.kind, out.width, out.height), (MediaKind::Mp4, 320, 240));
    check_clean(&out.bytes, MediaKind::Mp4).unwrap();
    assert_no_markers(&out.bytes);
    for m in [MP4_SECRET, "+12.34-056.78", "SecretModel"] {
        assert!(!contains(&out.bytes, m), "{m}");
    }
    // This skeleton has no sample tables, so its whole mdat payload is unreferenced and zeroed.
    assert!(!contains(&out.bytes, "fake-sample-data"), "unreferenced mdat bytes must be zeroed");
    let boxes = mp4::walk(&out.bytes).unwrap();
    assert!(boxes.iter().all(|b| !mp4::is_metadata(&b.typ)));
    // Every box kept its position and size.
    let before = mp4::walk(&input).unwrap();
    assert_eq!(before.iter().map(|b| (b.start, b.end)).collect::<Vec<_>>(), boxes.iter().map(|b| (b.start, b.end)).collect::<Vec<_>>());
}

#[test]
fn mp4_structure_errors() {
    let ftyp = mp4_box(b"ftyp", b"isom\0\0\0\0");
    assert!(matches!(sanitize(&ftyp, &Limits::default(), opts()), Err(MediaError::Malformed(_))), "no moov");
    // Size larger than the file.
    let mut bad = ftyp.clone();
    bad.extend_from_slice(&[0, 0, 1, 0, b'm', b'o', b'o', b'v']);
    assert!(matches!(mp4::walk(&bad), Err(MediaError::Malformed(_))));
    // Size smaller than the header.
    let mut bad = ftyp.clone();
    bad.extend_from_slice(&[0, 0, 0, 4, b'm', b'o', b'o', b'v']);
    assert!(mp4::walk(&bad).is_err());
    // Deep nesting.
    let mut nested = mp4_box(b"mvhd", &[0u8; 100]);
    for _ in 0..40 {
        nested = mp4_box(b"trak", &nested);
    }
    let mut deep = ftyp.clone();
    deep.extend(mp4_box(b"moov", &nested));
    assert!(matches!(mp4::walk(&deep), Err(MediaError::Malformed(_))));
    // Bad header version.
    let mut v = ftyp.clone();
    v.extend(mp4_box(b"moov", &mp4_box(b"mvhd", &[7u8; 100])));
    assert!(sanitize(&v, &Limits::default(), opts()).is_err());
}

#[test]
fn ffmpeg_mp4_is_scrubbed_and_still_plays() {
    let dir = scratch_dir("ffmpeg");
    let Some(input) = ffmpeg_mp4(&dir) else { return };
    assert!(contains(&input, "SECRET_TITLE"));
    assert!(matches!(check_clean(&input, MediaKind::Mp4), Err(MediaError::MetadataPresent(_))));
    let out = sanitize(&input, &Limits::default(), opts()).unwrap();
    assert_eq!(out.bytes.len(), input.len());
    assert_eq!((out.width, out.height), (160, 120));
    for m in ["SECRET_TITLE", "+12.34-056.78", "Lavf"] {
        assert!(!contains(&out.bytes, m), "marker {m} survived");
    }
    check_clean(&out.bytes, MediaKind::Mp4).unwrap();
    let path = dir.join("out.mp4");
    std::fs::write(&path, &out.bytes).unwrap();
    if have("ffprobe") {
        let st = std::process::Command::new("ffprobe").args(["-v", "error", "-show_streams"]).arg(&path).output().unwrap();
        assert!(st.status.success(), "ffprobe failed: {}", String::from_utf8_lossy(&st.stderr));
        let txt = String::from_utf8_lossy(&st.stdout);
        assert!(!txt.contains("SECRET_TITLE") && !txt.contains("2020-01-01"));
        let dec = std::process::Command::new("ffmpeg").args(["-v", "error", "-xerror", "-i"]).arg(&path).args(["-f", "null", "-"]).output().unwrap();
        assert!(dec.status.success(), "decode failed: {}", String::from_utf8_lossy(&dec.stderr));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
