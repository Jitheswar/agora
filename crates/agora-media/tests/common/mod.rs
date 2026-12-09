//! Shared fixture builders for the integration tests.
#![allow(dead_code)]

use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use image::codecs::gif::{GifEncoder, Repeat};
use image::codecs::jpeg::JpegEncoder;
use image::{Delay, Frame, ImageFormat, Rgb, RgbImage, Rgba, RgbaImage};

pub const CAMERA_MAKE: &str = "SecretMakerCorp";
pub const CAMERA_MODEL: &str = "AgoraCam SecretModel-X1";
pub const XMP_NS: &str = "http://ns.adobe.com/xap/1.0/";
pub const COMMENT: &str = "SECRET_COMMENT_by_alice";
pub const TEXT: &str = "SECRET_TEXT_chunk";

/// Markers that must never appear in sanitized output.
pub const MARKERS: &[&str] = &["Exif", "GPS", CAMERA_MAKE, CAMERA_MODEL, "SecretModel", XMP_NS, "xmpmeta", COMMENT, TEXT];

pub fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

pub fn assert_no_markers(bytes: &[u8]) {
    for m in MARKERS {
        assert!(!contains(bytes, m), "output still contains marker {m:?}");
    }
}

/// A deterministic, somewhat natural-looking test picture; `variant` changes the content.
pub fn test_image(w: u32, h: u32, variant: u32) -> RgbImage {
    let v = variant as f32;
    RgbImage::from_fn(w, h, |x, y| {
        let (fx, fy) = (x as f32 / w as f32, y as f32 / h as f32);
        let blob = |cx: f32, cy: f32, r: f32| {
            let d = ((fx - cx).powi(2) + (fy - cy).powi(2)).sqrt();
            if d < r { 1.0 - d / r } else { 0.0 }
        };
        let (a, b, c) = match variant % 3 {
            0 => (blob(0.3, 0.35, 0.25), blob(0.7, 0.6, 0.3), fx),
            1 => (blob(0.75, 0.2, 0.2), blob(0.2, 0.8, 0.35), 1.0 - fy),
            _ => (blob(0.5, 0.5, 0.15), blob(0.1, 0.1, 0.2), (fx * 7.0 + v).sin() * 0.5 + 0.5),
        };
        let r = (60.0 + 180.0 * a + 15.0 * c).min(255.0);
        let g = (40.0 + 150.0 * b + 60.0 * c).min(255.0);
        let bl = (90.0 + 100.0 * (a - b).abs() + 50.0 * fy).min(255.0);
        Rgb([r as u8, g as u8, bl as u8])
    })
}

pub fn encode(img: &RgbImage, fmt: ImageFormat) -> Vec<u8> {
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, fmt).expect("encode");
    out.into_inner()
}

pub fn encode_jpeg(img: &RgbImage, q: u8) -> Vec<u8> {
    let mut out = Vec::new();
    img.write_with_encoder(JpegEncoder::new_with_quality(&mut out, q)).expect("jpeg");
    out
}

/// Big-endian TIFF/EXIF block (without the "Exif\0\0" prefix) with Make, Model, Orientation
/// and a GPS IFD.
pub fn tiff_exif(orientation: u16) -> Vec<u8> {
    // Layout: header(8) | IFD0 (2 + 4*12 + 4) | GPS IFD (2 + 3*12 + 4) | data
    let ifd0 = 8u32;
    let gps = ifd0 + 2 + 4 * 12 + 4;
    let mut data_off = gps + 2 + 3 * 12 + 4;
    let mut data = Vec::new();
    let mut put = |bytes: &[u8], data: &mut Vec<u8>| {
        let off = data_off;
        data.extend_from_slice(bytes);
        data_off += bytes.len() as u32;
        off
    };
    let make = format!("{CAMERA_MAKE}\0");
    let model = format!("{CAMERA_MODEL}\0");
    let make_off = put(make.as_bytes(), &mut data);
    let model_off = put(model.as_bytes(), &mut data);
    let mut lat = Vec::new();
    for (n, d) in [(12u32, 1u32), (20, 1), (3456, 100)] {
        lat.extend_from_slice(&n.to_be_bytes());
        lat.extend_from_slice(&d.to_be_bytes());
    }
    let lat_off = put(&lat, &mut data);
    let method = b"ASCII\0\0\0GPS-FUSED";
    let method_off = put(method, &mut data);

    let mut t = Vec::new();
    t.extend_from_slice(b"MM\0\x2a");
    t.extend_from_slice(&ifd0.to_be_bytes());
    let entry = |t: &mut Vec<u8>, tag: u16, typ: u16, count: u32, value: [u8; 4]| {
        t.extend_from_slice(&tag.to_be_bytes());
        t.extend_from_slice(&typ.to_be_bytes());
        t.extend_from_slice(&count.to_be_bytes());
        t.extend_from_slice(&value);
    };
    t.extend_from_slice(&4u16.to_be_bytes());
    entry(&mut t, 0x010F, 2, make.len() as u32, make_off.to_be_bytes());
    entry(&mut t, 0x0110, 2, model.len() as u32, model_off.to_be_bytes());
    let o = orientation.to_be_bytes();
    entry(&mut t, 0x0112, 3, 1, [o[0], o[1], 0, 0]);
    entry(&mut t, 0x8825, 4, 1, gps.to_be_bytes());
    t.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(t.len() as u32, gps);
    t.extend_from_slice(&3u16.to_be_bytes());
    entry(&mut t, 0x0001, 2, 2, *b"N\0\0\0");
    entry(&mut t, 0x0002, 5, 3, lat_off.to_be_bytes());
    entry(&mut t, 0x001B, 7, method.len() as u32, method_off.to_be_bytes());
    t.extend_from_slice(&0u32.to_be_bytes());
    t.extend_from_slice(&data);
    t
}

pub fn xmp_packet() -> String {
    format!(
        "<?xpacket begin='' id='W5M0MpCehiHzreSzNTczkc9d'?><x:xmpmeta xmlns:x='adobe:ns:meta/'><rdf:RDF \
         xmlns:rdf='http://www.w3.org/1999/02/22-rdf-syntax-ns#'><rdf:Description xmlns:xmp='{XMP_NS}' \
         xmp:CreatorTool='{CAMERA_MODEL}'/></rdf:RDF></x:xmpmeta><?xpacket end='w'?>"
    )
}

fn jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut s = vec![0xFF, marker];
    s.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
    s.extend_from_slice(payload);
    s
}

/// JPEG (w x h pixels as stored) with EXIF (orientation, GPS, make/model), XMP and a comment.
pub fn jpeg_with_metadata(w: u32, h: u32, orientation: u16) -> Vec<u8> {
    let base = encode_jpeg(&test_image(w, h, 0), 90);
    let mut exif = b"Exif\0\0".to_vec();
    exif.extend_from_slice(&tiff_exif(orientation));
    let mut xmp = format!("{XMP_NS}\0").into_bytes();
    xmp.extend_from_slice(xmp_packet().as_bytes());
    let mut out = base[..2].to_vec();
    out.extend(jpeg_segment(0xE1, &exif));
    out.extend(jpeg_segment(0xE1, &xmp));
    out.extend(jpeg_segment(0xFE, COMMENT.as_bytes()));
    out.extend_from_slice(&base[2..]);
    out
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

pub fn png_chunk(typ: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut c = (data.len() as u32).to_be_bytes().to_vec();
    c.extend_from_slice(typ);
    c.extend_from_slice(data);
    let mut td = typ.to_vec();
    td.extend_from_slice(data);
    c.extend_from_slice(&crc32(&td).to_be_bytes());
    c
}

/// PNG with tEXt, iTXt (XMP), eXIf and tIME chunks spliced in after IHDR.
pub fn png_with_metadata(w: u32, h: u32) -> Vec<u8> {
    let base = encode(&test_image(w, h, 1), ImageFormat::Png);
    let ihdr_end = 8 + 8 + 13 + 4;
    let mut out = base[..ihdr_end].to_vec();
    out.extend(png_chunk(b"tEXt", format!("Comment\0{TEXT}").as_bytes()));
    out.extend(png_chunk(b"iTXt", format!("XML:com.adobe.xmp\0\0\0\0\0{}", xmp_packet()).as_bytes()));
    out.extend(png_chunk(b"eXIf", &tiff_exif(1)));
    out.extend(png_chunk(b"tIME", &[0x07, 0xE4, 1, 2, 3, 4, 5]));
    out.extend_from_slice(&base[ihdr_end..]);
    out
}

/// Animated GIF with `frames` frames.
pub fn animated_gif(w: u32, h: u32, frames: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = GifEncoder::new_with_speed(&mut out, 10);
        enc.set_repeat(Repeat::Infinite).expect("repeat");
        for i in 0..frames {
            let img = RgbaImage::from_fn(w, h, |x, y| {
                if (x + i * 3) % 12 < 6 { Rgba([200, (y * 4) as u8, 40, 255]) } else { Rgba([20, 90, (x * 5) as u8, 255]) }
            });
            enc.encode_frame(Frame::from_parts(img, 0, 0, Delay::from_numer_denom_ms(70 + 10 * i, 1))).expect("frame");
        }
    }
    out
}

/// Animated GIF with photo-like content (more than 256 colours, so it gets quantised).
pub fn natural_gif(w: u32, h: u32, frames: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = GifEncoder::new_with_speed(&mut out, 10);
        enc.set_repeat(Repeat::Infinite).expect("repeat");
        for i in 0..frames {
            let mut img = image::DynamicImage::ImageRgb8(test_image(w, h, 0)).to_rgba8();
            for y in 0..h / 8 {
                for x in 0..w / 8 {
                    img.put_pixel(x + i * 4, y, Rgba([255, 255, 0, 255]));
                }
            }
            enc.encode_frame(Frame::from_parts(img, 0, 0, Delay::from_numer_denom_ms(100, 1))).expect("frame");
        }
    }
    out
}

/// GIF with a comment extension and an XMP application extension before the trailer.
pub fn gif_with_metadata(frames: u32) -> Vec<u8> {
    let base = animated_gif(40, 30, frames);
    assert_eq!(base.last(), Some(&0x3B));
    let mut out = base[..base.len() - 1].to_vec();
    out.extend_from_slice(&[0x21, 0xFE, COMMENT.len() as u8]);
    out.extend_from_slice(COMMENT.as_bytes());
    out.push(0);
    out.extend_from_slice(&[0x21, 0xFF, 11]);
    out.extend_from_slice(b"XMP DataXMP");
    let xmp = xmp_packet();
    for chunk in xmp.as_bytes().chunks(255) {
        out.push(chunk.len() as u8);
        out.extend_from_slice(chunk);
    }
    out.push(0);
    out.push(0x3B);
    out
}

/// Count GIF image descriptors (frames) by walking the block structure.
pub fn gif_frame_count(d: &[u8]) -> usize {
    let decoder = image::codecs::gif::GifDecoder::new(Cursor::new(d)).expect("gif");
    use image::AnimationDecoder;
    decoder.into_frames().count()
}

// ---- MP4 ----

pub fn mp4_box(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut b = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
    b.extend_from_slice(typ);
    b.extend_from_slice(payload);
    b
}

fn full_box(typ: &[u8; 4], version: u8, body: &[u8]) -> Vec<u8> {
    let mut p = vec![version, 0, 0, 0];
    p.extend_from_slice(body);
    mp4_box(typ, &p)
}

pub const MP4_SECRET: &str = "SECRET_TITLE_mp4";

/// Hand-built MP4 skeleton with metadata everywhere and non-zero timestamps.
pub fn minimal_mp4() -> Vec<u8> {
    let t32 = 0xDEAD_BEEFu32.to_be_bytes();
    let t64 = 0x0123_4567_89AB_CDEFu64.to_be_bytes();
    // mvhd v0: times(8) timescale(4) duration(4) rest(80)
    let mut mvhd = [t32, t32].concat();
    mvhd.extend_from_slice(&1000u32.to_be_bytes());
    mvhd.extend_from_slice(&1000u32.to_be_bytes());
    mvhd.extend_from_slice(&[0u8; 80]);
    // tkhd v1: times(16) track_id(4) reserved(4) duration(8) reserved(8) layer/alt/vol/res(8) matrix(36) w h
    let mut tkhd = [t64, t64].concat();
    tkhd.extend_from_slice(&1u32.to_be_bytes());
    tkhd.extend_from_slice(&[0u8; 4 + 8 + 8 + 8 + 36]);
    tkhd.extend_from_slice(&(320u32 << 16).to_be_bytes());
    tkhd.extend_from_slice(&(240u32 << 16).to_be_bytes());
    let mut mdhd = [t32, t32].concat();
    mdhd.extend_from_slice(&[0u8; 12]);
    let mut hdlr = vec![0u8; 4];
    hdlr.extend_from_slice(b"vide");
    hdlr.extend_from_slice(&[0u8; 12]);
    hdlr.extend_from_slice(b"SecretModel Handler\0");
    let mut nam = mp4_box(b"data", &[&[0u8, 0, 0, 1, 0, 0, 0, 0][..], MP4_SECRET.as_bytes()].concat());
    nam = mp4_box(&[0xA9, b'n', b'a', b'm'], &nam);
    let udta = mp4_box(b"udta", &[mp4_box(b"meta", &[&[0u8; 4][..], &mp4_box(b"ilst", &nam)].concat()), mp4_box(b"\xA9xyz", b"\0\x0c\0\0+12.34-056.78/")].concat());
    let stbl = mp4_box(b"stbl", &full_box(b"stsd", 0, &0u32.to_be_bytes()));
    let minf = mp4_box(b"minf", &stbl);
    let mdia = mp4_box(b"mdia", &[full_box(b"mdhd", 0, &mdhd), full_box(b"hdlr", 0, &hdlr), minf].concat());
    let trak = mp4_box(b"trak", &[full_box(b"tkhd", 1, &tkhd), mdia, mp4_box(b"udta", COMMENT.as_bytes())].concat());
    let moov = mp4_box(b"moov", &[full_box(b"mvhd", 0, &mvhd), trak, udta].concat());
    let mut file = mp4_box(b"ftyp", b"isom\0\0\x02\0isomiso2mp41");
    file.extend(moov);
    file.extend(mp4_box(b"uuid", &[&[0x11u8; 16][..], CAMERA_MODEL.as_bytes()].concat()));
    file.extend(mp4_box(b"free", b"leftover Exif junk"));
    // 64-bit largesize mdat
    let payload = b"\0\0\0\x10fake-sample-data".to_vec();
    file.extend_from_slice(&1u32.to_be_bytes());
    file.extend_from_slice(b"mdat");
    file.extend_from_slice(&((payload.len() + 16) as u64).to_be_bytes());
    file.extend_from_slice(&payload);
    // size == 0: extends to end of file
    file.extend_from_slice(&0u32.to_be_bytes());
    file.extend_from_slice(b"meta");
    file.extend_from_slice(TEXT.as_bytes());
    file
}

pub fn have(tool: &str) -> bool {
    Command::new(tool).arg("-version").output().map(|o| o.status.success()).unwrap_or(false)
}

/// Generate an MP4 with metadata using ffmpeg, or `None` if ffmpeg is unavailable.
pub fn ffmpeg_mp4(dir: &Path) -> Option<Vec<u8>> {
    if !have("ffmpeg") {
        eprintln!("ffmpeg not found; skipping");
        return None;
    }
    let path = dir.join("in.mp4");
    let status = Command::new("ffmpeg")
        .args(["-y", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=1:size=160x120:rate=10"])
        .args(["-metadata", "title=SECRET_TITLE", "-metadata", "location=+12.34-056.78/"])
        .args(["-metadata", "creation_time=2020-01-01T00:00:00Z", "-pix_fmt", "yuv420p"])
        .arg(&path)
        .status()
        .ok()?;
    if !status.success() {
        return None;
    }
    std::fs::read(&path).ok()
}

/// H.264 + AAC MP4 (1 s, ffmpeg's native AAC encoder), or `None` if ffmpeg/libx264 is unavailable.
pub fn ffmpeg_av_mp4(dir: &Path) -> Option<Vec<u8>> {
    if !have("ffmpeg") {
        eprintln!("ffmpeg not found; skipping");
        return None;
    }
    let path = dir.join("av.mp4");
    let status = Command::new("ffmpeg")
        .args(["-y", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=1:size=160x120:rate=10"])
        .args(["-f", "lavfi", "-i", "sine=frequency=440:duration=1"])
        .args(["-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac"])
        .arg(&path)
        .status()
        .ok()?;
    if !status.success() {
        return None;
    }
    std::fs::read(&path).ok()
}

pub fn scratch_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("agora-media-test-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&d).expect("tmpdir");
    d
}

/// A PNG whose IHDR claims `w` x `h` with a tiny IDAT (decompression bomb shape).
pub fn png_bomb(w: u32, h: u32) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = w.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    out.extend(png_chunk(b"IHDR", &ihdr));
    out.extend(png_chunk(b"IDAT", &[0x78, 0x9C, 0x63, 0, 0, 0, 1, 0, 1]));
    out.extend(png_chunk(b"IEND", &[]));
    out
}
