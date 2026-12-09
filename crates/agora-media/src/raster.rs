//! Image decoding (with limits) and metadata-free re-encoding.

use std::io::Cursor;

use image::codecs::gif::{GifDecoder, GifEncoder, Repeat};
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::imageops::FilterType;
use image::metadata::Orientation;
use image::{AnimationDecoder, DynamicImage, Frame, ImageDecoder, ImageFormat, ImageReader, RgbImage, RgbaImage};
use rand::rngs::OsRng;
use rand::Rng;

use crate::{Limits, MediaError, MediaKind, SanitizeOpts, Sanitized};

/// JPEG output quality.
const JPEG_QUALITY: u8 = 85;
/// Number of least-significant bits flipped by unlinking.
const UNLINK_LSB_FLIPS: usize = 16;
/// Number of JPEG regions nudged by unlinking.
const UNLINK_JPEG_REGIONS: usize = 4;
/// Brightness nudge for unlinked grayscale JPEG blocks; large enough to survive quantisation at
/// [`JPEG_QUALITY`], small enough to be invisible.
const UNLINK_LUMA_DELTA: i16 = 3;
/// Range of the blue-channel nudge for unlinked colour JPEG regions (luma is compensated).
const UNLINK_CHROMA_DELTA: std::ops::RangeInclusive<i16> = 5..=9;
/// Number of pixels changed in one GIF frame by unlinking.
const UNLINK_GIF_PIXELS: usize = 4;

fn image_format(kind: MediaKind) -> Result<ImageFormat, MediaError> {
    Ok(match kind {
        MediaKind::Png => ImageFormat::Png,
        MediaKind::Jpeg => ImageFormat::Jpeg,
        MediaKind::Gif => ImageFormat::Gif,
        MediaKind::Webp => ImageFormat::WebP,
        MediaKind::Mp4 => return Err(MediaError::Unsupported),
    })
}

/// Decode a still image (first frame for animations) with limits enforced before any pixel
/// buffer is allocated, and apply its EXIF orientation.
pub(crate) fn decode_still(bytes: &[u8], kind: MediaKind, limits: &Limits) -> Result<DynamicImage, MediaError> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), image_format(kind)?);
    reader.limits(limits.to_image());
    let mut dec = reader.into_decoder()?;
    let (w, h) = dec.dimensions();
    limits.check_dims(w, h, u64::from(dec.color_type().bytes_per_pixel()))?;
    // A broken EXIF block must not prevent sanitizing; it is discarded anyway.
    let orientation = dec.orientation().unwrap_or(Orientation::NoTransforms);
    let mut img = DynamicImage::from_decoder(dec)?;
    img.apply_orientation(orientation);
    Ok(img)
}

/// Decode every frame of a GIF (composited onto the full canvas, delays kept).
fn decode_gif_frames(bytes: &[u8], limits: &Limits) -> Result<Vec<Frame>, MediaError> {
    let mut dec = GifDecoder::new(Cursor::new(bytes))?;
    let (w, h) = dec.dimensions();
    limits.check_dims(w, h, 4)?;
    dec.set_limits(limits.to_image())?;
    let frame_bytes = u64::from(w) * u64::from(h) * 4;
    let mut frames = Vec::new();
    let mut total = 0u64;
    for frame in dec.into_frames() {
        if frames.len() as u64 >= u64::from(limits.max_frames) {
            return Err(MediaError::LimitExceeded);
        }
        total = total.saturating_add(frame_bytes);
        if total > limits.max_alloc {
            return Err(MediaError::LimitExceeded);
        }
        frames.push(frame?);
    }
    if frames.is_empty() {
        return Err(MediaError::malformed("GIF without frames"));
    }
    Ok(frames)
}

/// Target size when downscaling to `max_dim`, or `None` when no resize is needed.
fn target_size(w: u32, h: u32, max_dim: Option<u32>) -> Option<(u32, u32)> {
    let m = max_dim?.max(1);
    if w <= m && h <= m {
        return None;
    }
    let scale = f64::from(m) / f64::from(w.max(h));
    let nw = ((f64::from(w) * scale).round() as u32).clamp(1, m);
    let nh = ((f64::from(h) * scale).round() as u32).clamp(1, m);
    Some((nw, nh))
}

pub(crate) fn sanitize(bytes: &[u8], kind: MediaKind, limits: &Limits, opts: SanitizeOpts) -> Result<Sanitized, MediaError> {
    match kind {
        MediaKind::Gif => sanitize_gif(bytes, limits, opts),
        MediaKind::Mp4 => Err(MediaError::Unsupported),
        _ => sanitize_still(bytes, kind, limits, opts),
    }
}

fn sanitize_still(bytes: &[u8], kind: MediaKind, limits: &Limits, opts: SanitizeOpts) -> Result<Sanitized, MediaError> {
    let mut img = decode_still(bytes, kind, limits)?;
    if let Some((w, h)) = target_size(img.width(), img.height(), opts.max_output_dim) {
        img = img.resize_exact(w, h, FilterType::Triangle);
    }
    let out_kind = match kind {
        MediaKind::Webp if img.color().has_alpha() => MediaKind::Png,
        MediaKind::Webp => MediaKind::Jpeg,
        k => k,
    };
    let (width, height) = (img.width(), img.height());
    let mut out = Vec::new();
    match out_kind {
        MediaKind::Png => {
            if opts.unlink {
                flip_lsbs(&mut img);
            }
            img.write_with_encoder(PngEncoder::new(&mut out))?;
        }
        MediaKind::Jpeg => {
            let enc = JpegEncoder::new_with_quality(&mut out, JPEG_QUALITY);
            if img.color().has_color() {
                let mut buf = img.to_rgb8();
                if opts.unlink {
                    nudge_chroma_blocks(&mut buf);
                }
                buf.write_with_encoder(enc)?;
            } else {
                let mut buf = img.to_luma8();
                if opts.unlink {
                    nudge_luma_blocks(&mut buf);
                }
                buf.write_with_encoder(enc)?;
            }
        }
        _ => return Err(MediaError::Unsupported),
    }
    Ok(Sanitized { bytes: out, kind: out_kind, width, height })
}

fn sanitize_gif(bytes: &[u8], limits: &Limits, opts: SanitizeOpts) -> Result<Sanitized, MediaError> {
    let mut frames = decode_gif_frames(bytes, limits)?;
    let (mut width, mut height) = frames[0].buffer().dimensions();
    if let Some((w, h)) = target_size(width, height, opts.max_output_dim) {
        frames = frames
            .into_iter()
            .map(|f| {
                let delay = f.delay();
                let buf = image::imageops::resize(f.buffer(), w, h, FilterType::Triangle);
                Frame::from_parts(buf, 0, 0, delay)
            })
            .collect();
        (width, height) = (w, h);
    }
    if opts.unlink {
        let i = OsRng.gen_range(0..frames.len());
        perturb_gif_frame(frames[i].buffer_mut());
    }
    let animated = frames.len() > 1;
    let mut out = Vec::new();
    {
        let mut enc = GifEncoder::new_with_speed(&mut out, 10);
        if animated {
            enc.set_repeat(Repeat::Infinite)?;
        }
        enc.encode_frames(frames)?;
    }
    Ok(Sanitized { bytes: out, kind: MediaKind::Gif, width, height })
}

/// Sub-pixel types whose least significant bit can be flipped.
trait FlipLsb: Copy {
    fn flip_lsb(self) -> Self;
}
impl FlipLsb for u8 {
    fn flip_lsb(self) -> Self {
        self ^ 1
    }
}
impl FlipLsb for u16 {
    fn flip_lsb(self) -> Self {
        self ^ 1
    }
}

fn flip_slice<S: FlipLsb>(data: &mut [S]) {
    if data.is_empty() {
        return;
    }
    let n = UNLINK_LSB_FLIPS.min(data.len());
    for i in rand::seq::index::sample(&mut OsRng, data.len(), n) {
        data[i] = data[i].flip_lsb();
    }
}

/// Flip the LSB of a few random sub-pixels (lossless outputs keep every flip).
fn flip_lsbs(img: &mut DynamicImage) {
    match img {
        DynamicImage::ImageLuma8(b) => flip_slice(b),
        DynamicImage::ImageLumaA8(b) => flip_slice(b),
        DynamicImage::ImageRgb8(b) => flip_slice(b),
        DynamicImage::ImageRgba8(b) => flip_slice(b),
        DynamicImage::ImageLuma16(b) => flip_slice(b),
        DynamicImage::ImageLumaA16(b) => flip_slice(b),
        DynamicImage::ImageRgb16(b) => flip_slice(b),
        DynamicImage::ImageRgba16(b) => flip_slice(b),
        other => {
            let mut rgba = other.to_rgba8();
            flip_slice(&mut rgba);
            *other = DynamicImage::ImageRgba8(rgba);
        }
    }
}

/// Nudge the brightness of a few random 8x8 blocks of a grayscale image by an amount that
/// survives JPEG quantisation, plus flip a few LSBs.
fn nudge_luma_blocks(buf: &mut image::GrayImage) {
    for_random_regions(buf.width(), buf.height(), 8, |x0, y0, x1, y1, sign| {
        let mut sum = 0u64;
        for y in y0..y1 {
            for x in x0..x1 {
                sum += u64::from(buf.get_pixel(x, y).0[0]);
            }
        }
        let mean = sum / u64::from((x1 - x0) * (y1 - y0)).max(1);
        // Move away from saturation; random direction in the mid-range.
        let delta = match mean {
            0..=31 => UNLINK_LUMA_DELTA,
            224.. => -UNLINK_LUMA_DELTA,
            _ => sign * UNLINK_LUMA_DELTA,
        };
        for y in y0..y1 {
            for x in x0..x1 {
                let p = &mut buf.get_pixel_mut(x, y).0[0];
                *p = (i16::from(*p) + delta).clamp(0, 255) as u8;
            }
        }
    });
    flip_slice(buf);
}

/// Shift the blue-difference chroma of a few random 16x16 regions (one chroma block under 4:2:0
/// subsampling) while compensating luma, so the change survives JPEG quantisation but leaves
/// brightness (and therefore the perceptual hash) essentially untouched. Also flips a few LSBs.
fn nudge_chroma_blocks(buf: &mut RgbImage) {
    for_random_regions(buf.width(), buf.height(), 16, |x0, y0, x1, y1, sign| {
        let magnitude = OsRng.gen_range(UNLINK_CHROMA_DELTA.clone());
        for y in y0..y1 {
            for x in x0..x1 {
                let p = &mut buf.get_pixel_mut(x, y).0;
                let (r, g, b) = (i16::from(p[0]), i16::from(p[1]), i16::from(p[2]));
                let mut s = sign;
                if !(0..=255).contains(&(b + s * magnitude)) {
                    s = -s;
                }
                let nb = (b + s * magnitude).clamp(0, 255);
                // dY = 0.114 dB; compensate with G (0.587) or R (0.299).
                let dy = 0.114 * f32::from(nb - b);
                let dg = (-dy / 0.587).round() as i16;
                let dr = (-dy / 0.299).round() as i16;
                if (0..=255).contains(&(g + dg)) {
                    p[1] = (g + dg) as u8;
                } else if (0..=255).contains(&(r + dr)) {
                    p[0] = (r + dr) as u8;
                }
                p[2] = nb as u8;
            }
        }
    });
    flip_slice(buf);
}

/// Call `f(x0, y0, x1, y1, sign)` for up to [`UNLINK_JPEG_REGIONS`] distinct random
/// `size`-aligned regions, with a random sign of ±1.
fn for_random_regions(w: u32, h: u32, size: u32, mut f: impl FnMut(u32, u32, u32, u32, i16)) {
    let (bw, bh) = (w.div_ceil(size) as usize, h.div_ceil(size) as usize);
    let regions = bw * bh;
    if regions == 0 {
        return;
    }
    for idx in rand::seq::index::sample(&mut OsRng, regions, UNLINK_JPEG_REGIONS.min(regions)) {
        let (x0, y0) = ((idx % bw) as u32 * size, (idx / bw) as u32 * size);
        let sign = if OsRng.gen::<bool>() { 1 } else { -1 };
        f(x0, y0, (x0 + size).min(w), (y0 + size).min(h), sign);
    }
}

/// Replace a few random pixels of a GIF frame by another colour already present in the frame
/// (so the change survives palette quantisation), falling back to an LSB flip.
fn perturb_gif_frame(buf: &mut RgbaImage) {
    let (w, h) = buf.dimensions();
    let px = u64::from(w) * u64::from(h);
    if px == 0 {
        return;
    }
    let pick = |rng: &mut OsRng| {
        let i = rng.gen_range(0..px);
        ((i % u64::from(w)) as u32, (i / u64::from(w)) as u32)
    };
    for _ in 0..UNLINK_GIF_PIXELS {
        let (x, y) = pick(&mut OsRng);
        let orig = *buf.get_pixel(x, y);
        let mut replacement = None;
        for _ in 0..16 {
            let (sx, sy) = pick(&mut OsRng);
            let cand = *buf.get_pixel(sx, sy);
            if cand != orig {
                replacement = Some(cand);
                break;
            }
        }
        let new = replacement.unwrap_or_else(|| {
            let mut p = orig;
            p.0[0] ^= 1;
            p
        });
        buf.put_pixel(x, y, new);
    }
}
