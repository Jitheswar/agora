//! Perceptual hashing (DCT-based pHash).

use image::imageops::FilterType;

use crate::{raster, sniff, Limits, MediaError, MediaKind};

const SIZE: usize = 32;
const LOW: usize = 8;

/// Compute a 64-bit DCT perceptual hash of an image (first frame for animations).
///
/// Algorithm (standard pHash): decode, apply EXIF orientation, resize to 32x32 with a triangle
/// filter, convert to grayscale (BT.601 luma), take the 2-D DCT-II, keep the top-left 8x8 low-frequency block,
/// and set bit `u*8+v` when coefficient (u, v) is greater than the median of the 63 AC
/// coefficients. The DC term carries only average brightness, so its bit (bit 0) is always 0.
///
/// Compare hashes with [`hamming`]: re-encodes and mild resizes typically differ by a few bits,
/// unrelated images by ~32. MP4 returns [`MediaError::Unsupported`].
pub fn perceptual_hash(bytes: &[u8], limits: &Limits) -> Result<u64, MediaError> {
    if bytes.len() as u64 > limits.max_input_bytes {
        return Err(MediaError::TooLarge);
    }
    let kind = sniff(bytes).ok_or(MediaError::Unsupported)?;
    if kind == MediaKind::Mp4 {
        return Err(MediaError::Unsupported);
    }
    let img = raster::decode_still(bytes, kind, limits)?;
    // Resizing is linear, so shrinking first and converting to luma afterwards is equivalent to
    // the textbook order but never allocates a second full-size buffer.
    let small = img.resize_exact(SIZE as u32, SIZE as u32, FilterType::Triangle).to_rgb32f();
    // BT.601 luma, i.e. the Y channel JPEG itself encodes.
    let px: Vec<f64> = small
        .pixels()
        .map(|p| 255.0 * (0.299 * f64::from(p.0[0]) + 0.587 * f64::from(p.0[1]) + 0.114 * f64::from(p.0[2])))
        .collect();
    Ok(hash_from_luma32(&px))
}

/// pHash of a 32x32 row-major luma block.
fn hash_from_luma32(px: &[f64]) -> u64 {
    // cos table: COS[u][x] = cos(pi * (2x + 1) * u / (2N)), only the first LOW frequencies.
    let mut cos = [[0f64; SIZE]; LOW];
    for (u, row) in cos.iter_mut().enumerate() {
        for (x, c) in row.iter_mut().enumerate() {
            *c = (std::f64::consts::PI * (2 * x + 1) as f64 * u as f64 / (2 * SIZE) as f64).cos();
        }
    }
    // Rows first: tmp[y][v] = sum_x px[y][x] * cos[v][x]
    let mut tmp = [[0f64; LOW]; SIZE];
    for y in 0..SIZE {
        for v in 0..LOW {
            tmp[y][v] = (0..SIZE).map(|x| px[y * SIZE + x] * cos[v][x]).sum();
        }
    }
    // Then columns: coef[u][v] = sum_y tmp[y][v] * cos[u][y]
    let mut coef = [0f64; LOW * LOW];
    for u in 0..LOW {
        for v in 0..LOW {
            coef[u * LOW + v] = (0..SIZE).map(|y| tmp[y][v] * cos[u][y]).sum();
        }
    }
    let mut ac: Vec<f64> = coef[1..].to_vec();
    ac.sort_by(f64::total_cmp);
    let median = ac[ac.len() / 2];
    coef.iter()
        .enumerate()
        .skip(1)
        .filter(|(_, &c)| c > median)
        .fold(0u64, |h, (i, _)| h | (1u64 << i))
}

/// Number of differing bits between two perceptual hashes.
pub fn hamming(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}
