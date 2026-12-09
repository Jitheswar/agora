//! Pure-Rust ISO-BMFF (MP4 / MOV) box walker and in-place metadata scrubber.
//!
//! Metadata is removed **without moving any byte**: every metadata box (`udta`, `meta`, `uuid`,
//! `ilst`, QuickTime `©xyz` atoms, …) found anywhere in the walked tree is relabelled `free` and
//! its payload zeroed, pre-existing `free`/`skip`/`wide` padding is zeroed (it frequently holds
//! stale metadata left behind by editors), handler names in `hdlr` are blanked and the
//! creation/modification times of `mvhd`, `tkhd` and `mdhd` are set to zero. Because sizes and
//! positions are unchanged, chunk offsets (`stco`/`co64`) stay valid and the file still plays.
//!
//! The walker is strictly bounds-checked: every size is validated against its parent, 64-bit
//! `largesize` (size == 1) and to-end-of-parent (size == 0) boxes are supported, recursion is
//! capped at [`MAX_DEPTH`] and the total number of boxes at [`MAX_BOXES`]. Each box advances the
//! cursor by at least its 8-byte header, so walking always terminates.
//!
//! Limitations: metadata embedded *inside the media samples* (e.g. H.264 SEI user data, timed
//! metadata tracks) is not touched; the walker descends into `stsd` sample entries of the common
//! audio/video codecs but not into unknown ones.

use crate::MediaError;

/// Maximum nesting depth of boxes.
pub const MAX_DEPTH: usize = 16;
/// Maximum number of boxes walked in one file.
pub const MAX_BOXES: usize = 100_000;

/// A box located by [`walk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxRef {
    /// Four-character type code.
    pub typ: [u8; 4],
    /// Type of the enclosing box (`*b"root"` at top level).
    pub parent: [u8; 4],
    /// Offset of the first header byte.
    pub start: usize,
    /// Offset of the first payload byte, i.e. after the size, type and optional 64-bit largesize
    /// fields. (For `uuid` boxes the 16-byte usertype counts as payload.)
    pub payload: usize,
    /// One past the last byte of the box.
    pub end: usize,
    /// Nesting depth (0 = top level).
    pub depth: usize,
}

/// Root pseudo-parent type.
pub const ROOT: [u8; 4] = *b"root";

fn is_container(typ: &[u8; 4]) -> bool {
    matches!(
        typ,
        b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" | b"dinf" | b"edts" | b"mvex" | b"moof" | b"traf"
            | b"mfra" | b"tref" | b"sinf" | b"schi" | b"wave" | b"stsd"
    )
}

fn is_video_entry(typ: &[u8; 4]) -> bool {
    matches!(
        typ,
        b"avc1" | b"avc2" | b"avc3" | b"avc4" | b"hvc1" | b"hev1" | b"av01" | b"vp08" | b"vp09" | b"mp4v"
            | b"encv" | b"s263" | b"mjpa" | b"mjpb" | b"jpeg" | b"apcn" | b"apch" | b"apcs" | b"apco" | b"ap4h"
    )
}

fn is_audio_entry(typ: &[u8; 4]) -> bool {
    matches!(
        typ,
        b"mp4a" | b"enca" | b"ac-3" | b"ec-3" | b"Opus" | b"fLaC" | b"alac" | b"samr" | b"sowt" | b"twos"
            | b"lpcm" | b"ipcm"
    )
}

/// Box types that carry descriptive metadata and are blanked by [`sanitize`].
pub fn is_metadata(typ: &[u8; 4]) -> bool {
    typ[0] == 0xA9
        || matches!(
            typ,
            b"udta" | b"meta" | b"uuid" | b"ilst" | b"keys" | b"cprt" | b"loci" | b"XMP_" | b"prft" | b"kywd"
                | b"titl" | b"auth" | b"dscp" | b"perf" | b"gnre" | b"albm" | b"yrrc" | b"rtng" | b"clsf"
                | b"ID32" | b"smta" | b"tags"
        )
}

fn is_padding(typ: &[u8; 4]) -> bool {
    matches!(typ, b"free" | b"skip" | b"wide")
}

fn be16(d: &[u8], at: usize) -> Option<u16> {
    d.get(at..at.checked_add(2)?).map(|s| u16::from_be_bytes([s[0], s[1]]))
}
fn be32(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at.checked_add(4)?).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
fn be64(d: &[u8], at: usize) -> Option<u64> {
    let s = d.get(at..at.checked_add(8)?)?;
    let mut b = [0u8; 8];
    b.copy_from_slice(s);
    Some(u64::from_be_bytes(b))
}

/// Number of bytes of fixed fields preceding the child boxes of a container.
fn child_skip(d: &[u8], b: &BoxRef) -> Result<Option<usize>, MediaError> {
    if b.typ == *b"stsd" {
        return Ok(Some(8)); // FullBox header + entry_count
    }
    if is_container(&b.typ) {
        return Ok(Some(0));
    }
    if b.parent == *b"stsd" {
        if is_video_entry(&b.typ) {
            return Ok(Some(78)); // SampleEntry (8) + VisualSampleEntry (70)
        }
        if is_audio_entry(&b.typ) {
            let version = be16(d, b.payload + 8).ok_or_else(|| MediaError::malformed("truncated audio sample entry"))?;
            return match version {
                0 => Ok(Some(28)),
                1 => Ok(Some(44)),
                2 => Ok(Some(64)),
                _ => Err(MediaError::malformed("unknown audio sample entry version")),
            };
        }
    }
    Ok(None)
}

/// Walk the box tree of `data`, returning every box in file order (parents before children).
///
/// Metadata boxes (see [`is_metadata`]) are reported but never descended into.
pub fn walk(data: &[u8]) -> Result<Vec<BoxRef>, MediaError> {
    let mut out = Vec::new();
    walk_range(data, 0, data.len(), 0, ROOT, &mut out)?;
    Ok(out)
}

fn walk_range(d: &[u8], start: usize, end: usize, depth: usize, parent: [u8; 4], out: &mut Vec<BoxRef>) -> Result<(), MediaError> {
    if depth >= MAX_DEPTH {
        return Err(MediaError::malformed("mp4 boxes nested too deeply"));
    }
    let mut pos = start;
    while pos < end {
        let remaining = end - pos;
        if remaining < 8 {
            // QuickTime allows a 32-bit zero terminator at the end of some atom lists.
            if d[pos..end].iter().all(|&b| b == 0) {
                return Ok(());
            }
            return Err(MediaError::malformed("truncated mp4 box header"));
        }
        let size32 = be32(d, pos).ok_or_else(|| MediaError::malformed("truncated mp4 box"))?;
        let mut typ = [0u8; 4];
        typ.copy_from_slice(&d[pos + 4..pos + 8]);
        let (size, hdr) = match size32 {
            0 => (remaining as u64, 8usize),
            1 => {
                let large = be64(d, pos + 8).filter(|_| remaining >= 16).ok_or_else(|| MediaError::malformed("truncated mp4 largesize"))?;
                (large, 16usize)
            }
            n => (u64::from(n), 8usize),
        };
        if size < hdr as u64 || size > remaining as u64 {
            return Err(MediaError::malformed(format!("mp4 box '{}' has invalid size", String::from_utf8_lossy(&typ))));
        }
        if out.len() >= MAX_BOXES {
            return Err(MediaError::malformed("too many mp4 boxes"));
        }
        // size <= remaining <= usize::MAX, so the cast is lossless.
        let box_end = pos + size as usize;
        let b = BoxRef { typ, parent, start: pos, payload: pos + hdr, end: box_end, depth };
        out.push(b);
        if !is_metadata(&typ) {
            if let Some(skip) = child_skip(d, &b)? {
                let child_start = b.payload.checked_add(skip).filter(|&s| s <= box_end).ok_or_else(|| MediaError::malformed("mp4 container too small"))?;
                walk_range(d, child_start, box_end, depth + 1, typ, out)?;
            }
        }
        pos = box_end;
    }
    Ok(())
}

/// Byte ranges of the creation/modification time fields of a `mvhd`/`tkhd`/`mdhd` box.
fn time_range(d: &[u8], b: &BoxRef) -> Result<std::ops::Range<usize>, MediaError> {
    let version = *d.get(b.payload).ok_or_else(|| MediaError::malformed("truncated mp4 header box"))?;
    let len = match version {
        0 => 8,
        1 => 16,
        _ => return Err(MediaError::malformed("unknown mp4 header box version")),
    };
    let r = b.payload + 4..b.payload + 4 + len;
    if r.end > b.end {
        return Err(MediaError::malformed("truncated mp4 header box"));
    }
    Ok(r)
}

fn is_timed_header(typ: &[u8; 4]) -> bool {
    matches!(typ, b"mvhd" | b"tkhd" | b"mdhd")
}

/// Width/height (integer part of the 16.16 fixed-point fields) of a `tkhd` box.
fn tkhd_dims(d: &[u8], b: &BoxRef) -> Option<(u32, u32)> {
    let off = match d.get(b.payload)? {
        0 => 76,
        1 => 88,
        _ => return None,
    };
    let at = b.payload + off;
    if at + 8 > b.end {
        return None;
    }
    Some((be32(d, at)? >> 16, be32(d, at + 4)? >> 16))
}

fn require_structure(boxes: &[BoxRef]) -> Result<(), MediaError> {
    let top = |t: &[u8; 4]| boxes.iter().any(|b| b.depth == 0 && &b.typ == t);
    if !top(b"ftyp") {
        return Err(MediaError::malformed("mp4 without ftyp box"));
    }
    if !top(b"moov") {
        return Err(MediaError::malformed("mp4 without moov box"));
    }
    Ok(())
}

/// Output of [`sanitize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mp4Sanitized {
    /// Scrubbed file, same length as the input.
    pub bytes: Vec<u8>,
    /// Width of the first video track (0 if none).
    pub width: u32,
    /// Height of the first video track (0 if none).
    pub height: u32,
}

/// Scrub metadata from an MP4/MOV file in place (see the module documentation).
pub fn sanitize(input: &[u8]) -> Result<Mp4Sanitized, MediaError> {
    let boxes = walk(input)?;
    require_structure(&boxes)?;
    let mut out = input.to_vec();
    let (mut width, mut height) = (0, 0);
    let mut found_video = false;
    let mut track_dims: Option<(u32, u32)> = None;
    for b in &boxes {
        if is_metadata(&b.typ) {
            // Size field(s) are kept, so the box still spans exactly the same bytes.
            out[b.start + 4..b.start + 8].copy_from_slice(b"free");
            out[b.payload..b.end].fill(0);
        } else if is_padding(&b.typ) {
            out[b.payload..b.end].fill(0);
        } else if is_timed_header(&b.typ) {
            let r = time_range(input, b)?;
            out[r].fill(0);
            if b.typ == *b"tkhd" {
                track_dims = tkhd_dims(input, b);
            }
        } else if b.typ == *b"trak" {
            track_dims = None;
        } else if b.typ == *b"hdlr" {
            // FullBox(4) pre_defined(4) handler_type(4) reserved(12) name(..)
            let handler = input.get(b.payload + 8..b.payload + 12).filter(|_| b.payload + 12 <= b.end);
            if b.parent == *b"mdia" && handler == Some(b"vide") && !found_video {
                if let Some((w, h)) = track_dims {
                    found_video = true;
                    width = w;
                    height = h;
                }
            }
            let name = b.payload + 24;
            if name < b.end {
                out[name..b.end].fill(0);
            }
        }
    }
    Ok(Mp4Sanitized { bytes: out, width, height })
}

/// Reject MP4 files that still carry metadata boxes, non-zero header timestamps or non-zero
/// padding. Never decodes samples.
pub fn check_clean(input: &[u8]) -> Result<(), MediaError> {
    let boxes = walk(input)?;
    require_structure(&boxes)?;
    for b in &boxes {
        if is_metadata(&b.typ) {
            return Err(MediaError::MetadataPresent(match &b.typ {
                b"udta" => "mp4 udta box",
                b"meta" => "mp4 meta box",
                b"uuid" => "mp4 uuid box",
                _ => "mp4 metadata box",
            }));
        }
        if is_padding(&b.typ) && input[b.payload..b.end].iter().any(|&x| x != 0) {
            return Err(MediaError::MetadataPresent("mp4 padding box with data"));
        }
        if is_timed_header(&b.typ) {
            let r = time_range(input, b)?;
            if input[r].iter().any(|&x| x != 0) {
                return Err(MediaError::MetadataPresent("mp4 creation/modification time"));
            }
        }
    }
    Ok(())
}
