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
//! Sample data is scrubbed too, still without moving a byte. Samples are located through each
//! track's sample tables (`stsz`/`stz2`, `stsc`, `stco`/`co64`) and must lie inside a top-level
//! `mdat`:
//!
//! * **Non-audio/video tracks** — every track whose `mdia/hdlr` handler is neither `vide` nor
//!   `soun` (timed metadata such as GoPro `gpmd` GPS telemetry or `camm` camera motion, `text`/
//!   `sbtl`/`subt` subtitles and chapters, `tmcd` timecode, hint tracks, …): all sample bytes are
//!   zeroed, and every `stsd` sample entry is zeroed after its 8-byte `SampleEntry` header.
//! * **SEI in H.264 / HEVC video** — in `vide` tracks whose sample entry is `avc1`–`avc4`
//!   (`avcC`) or `hvc1`/`hev1` (`hvcC`), each sample's length-prefixed NAL units are walked and
//!   every SEI NAL unit (H.264 type 6, HEVC types 39/40, which carry e.g. user-data-unregistered
//!   payloads with encoder strings, serial numbers or GPS) is rewritten in place into a filler-data
//!   NAL unit of the same size (header, then `0xFF` bytes, then the `0x80` RBSP stop bit). SEI
//!   arrays in `hvcC` are rewritten the same way.
//! * **Unreferenced `mdat` bytes** — anything inside a top-level `mdat` that is not a sample of
//!   some track (stale data left by editors, deliberately hidden payloads, items of the blanked
//!   `meta` boxes) is zeroed. This requires valid sample tables for *every* track, audio included.
//!
//! Inconsistent tables (offsets past the end of the file or outside `mdat`, chunk tables that do
//! not cover every sample, NAL lengths running past their sample, …) make [`sanitize`] fail
//! rather than produce a half-scrubbed file, and the output is re-verified with [`check_clean`]
//! before it is returned. Work is capped by [`MAX_SAMPLES`], [`MAX_NALS`] and a bound on the
//! number of sample bytes inspected. Fragmented MP4 (`moof`) is rejected as unsupported, because
//! fragment samples are described by `trun` boxes rather than `stbl`.
//!
//! Limitations: frame pixels and audio are not re-encoded, so anything *visible or audible* in
//! the media survives, as does sensor noise that could fingerprint the camera. Only SEI is
//! removed from video bitstreams: other codecs (AV1 metadata OBUs, MPEG-4 Part 2 user data,
//! Motion-JPEG frames with APP segments, ProRes, …) and encrypted entries are passed through
//! untouched, as are VUI/SPS fields and audio-codec ancillary data (e.g. AAC fill/DSE elements).
//! Samples referenced through external data references (`dref` URLs) are outside the file. The
//! walker descends into `stsd` sample entries of the common audio/video codecs but not into
//! unknown ones.

use crate::MediaError;

/// Maximum nesting depth of boxes.
pub const MAX_DEPTH: usize = 16;
/// Maximum number of boxes walked in one file.
pub const MAX_BOXES: usize = 100_000;
/// Maximum number of samples (summed over all inspected tracks) located through sample tables.
pub const MAX_SAMPLES: usize = 1 << 22;
/// Maximum number of NAL units parsed in one file.
pub const MAX_NALS: usize = 1 << 24;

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
    reject_fragmented(&boxes)?;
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
    process_tracks(input, &boxes, Some(&mut out))?;
    // Defence in depth: overlapping or otherwise contradictory sample tables could leave the
    // scrub incomplete (e.g. one track's rewrite landing in another's zeroed samples). Never hand
    // out a file that would not pass screening.
    check_clean(&out).map_err(|e| match e {
        MediaError::MetadataPresent(what) => {
            MediaError::malformed(format!("mp4 scrub could not be verified ({what}); inconsistent sample tables"))
        }
        e => e,
    })?;
    Ok(Mp4Sanitized { bytes: out, width, height })
}

/// Reject MP4 files that still carry metadata boxes, non-zero header timestamps, non-zero
/// padding, SEI NAL units in H.264/HEVC video samples (or `hvcC` arrays), or non-zero sample data
/// / sample descriptions in tracks that are neither audio nor video. Fragmented files are
/// rejected as unsupported. Sample tables and NAL length prefixes are parsed, but nothing is
/// decoded.
pub fn check_clean(input: &[u8]) -> Result<(), MediaError> {
    let boxes = walk(input)?;
    require_structure(&boxes)?;
    reject_fragmented(&boxes)?;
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
    process_tracks(input, &boxes, None)
}

fn reject_fragmented(boxes: &[BoxRef]) -> Result<(), MediaError> {
    // Fragment samples are described by trun boxes, which this module does not map; scrubbing
    // only the stbl-described samples would leave fragment SEI / metadata tracks in place.
    if boxes.iter().any(|b| b.typ == *b"moof") {
        return Err(MediaError::Unsupported);
    }
    Ok(())
}

// ---- Sample-level scrubbing -------------------------------------------------------------------

/// Work limits for one file.
struct Budget {
    samples: usize,
    nals: usize,
    bytes: usize,
}

impl Budget {
    fn new(file_len: usize) -> Self {
        // Well-formed files never reference a byte twice, so inspecting more than about the file's
        // size again means overlapping (adversarial) tables.
        Budget { samples: MAX_SAMPLES, nals: MAX_NALS, bytes: file_len.saturating_mul(2).saturating_add(1 << 16) }
    }

    fn take(slot: &mut usize, n: usize) -> Result<(), MediaError> {
        *slot = slot.checked_sub(n).ok_or(MediaError::LimitExceeded)?;
        Ok(())
    }
}

/// The boxes of one \`trak\` that matter for locating and interpreting its samples.
#[derive(Default)]
struct Track {
    hdlr: Option<BoxRef>,
    stsz: Option<BoxRef>,
    stz2: Option<BoxRef>,
    stsc: Option<BoxRef>,
    stco: Option<BoxRef>,
    co64: Option<BoxRef>,
    /// Sample entries (children of \`stsd\`), in order.
    entries: Vec<BoxRef>,
    /// \`avcC\`/\`hvcC\` child of each entry.
    configs: Vec<Option<BoxRef>>,
}

fn set_once(slot: &mut Option<BoxRef>, b: &BoxRef) -> Result<(), MediaError> {
    if slot.is_some() {
        return Err(MediaError::malformed(format!("duplicate mp4 '{}' box in track", String::from_utf8_lossy(&b.typ))));
    }
    *slot = Some(*b);
    Ok(())
}

fn path_is(stack: &[(usize, [u8; 4])], want: &[&[u8; 4]]) -> bool {
    stack.len() == want.len() && stack.iter().zip(want).all(|((_, t), w)| t == *w)
}

/// Collect every \`trak\` with the boxes on its \`mdia/minf/stbl\` path.
fn tracks(boxes: &[BoxRef]) -> Result<Vec<Track>, MediaError> {
    let mut out = Vec::new();
    for (i, trak) in boxes.iter().enumerate() {
        if trak.typ != *b"trak" {
            continue;
        }
        let mut t = Track::default();
        // Ancestors (end offset, type) of the current box below the trak.
        let mut stack: Vec<(usize, [u8; 4])> = Vec::new();
        for b in boxes[i + 1..].iter().take_while(|b| b.start < trak.end) {
            while stack.last().is_some_and(|&(end, _)| b.start >= end) {
                stack.pop();
            }
            if path_is(&stack, &[b"mdia"]) && b.typ == *b"hdlr" {
                set_once(&mut t.hdlr, b)?;
            } else if path_is(&stack, &[b"mdia", b"minf", b"stbl"]) {
                match &b.typ {
                    b"stsz" => set_once(&mut t.stsz, b)?,
                    b"stz2" => set_once(&mut t.stz2, b)?,
                    b"stsc" => set_once(&mut t.stsc, b)?,
                    b"stco" => set_once(&mut t.stco, b)?,
                    b"co64" => set_once(&mut t.co64, b)?,
                    _ => {}
                }
            } else if path_is(&stack, &[b"mdia", b"minf", b"stbl", b"stsd"]) {
                t.entries.push(*b);
                t.configs.push(None);
            } else if stack.len() == 5 && path_is(&stack[..4], &[b"mdia", b"minf", b"stbl", b"stsd"]) && matches!(&b.typ, b"avcC" | b"hvcC") {
                if let Some(slot) = t.configs.last_mut() {
                    set_once(slot, b)?;
                }
            }
            stack.push((b.end, b.typ));
        }
        out.push(t);
    }
    Ok(out)
}

fn handler_type(d: &[u8], t: &Track) -> Option<[u8; 4]> {
    let h = t.hdlr?;
    let s = d.get(h.payload + 8..h.payload + 12).filter(|_| h.payload + 12 <= h.end)?;
    Some([s[0], s[1], s[2], s[3]])
}

fn bad_table(what: &str) -> MediaError {
    MediaError::malformed(format!("mp4 sample table: {what}"))
}

enum Sizes<'a> {
    Constant(usize),
    /// Packed entries of \`bits\` (4, 8, 16 or 32) bits each.
    Table { tab: &'a [u8], bits: u8 },
}

/// A track's sample tables, validated for length.
struct SampleTable<'a> {
    count: usize,
    sizes: Sizes<'a>,
    /// \`stsc\` entries, 12 bytes each.
    stsc: &'a [u8],
    /// Chunk offsets, \`width\` (4 or 8) bytes each.
    offsets: &'a [u8],
    width: usize,
}

fn payload<'a>(d: &'a [u8], b: &BoxRef) -> &'a [u8] {
    &d[b.payload..b.end]
}

/// \`count\` entries of \`each\` bytes starting at \`at\` within \`p\`.
fn entries(p: &[u8], at: usize, count: usize, each: usize) -> Result<&[u8], MediaError> {
    let len = count.checked_mul(each).ok_or_else(|| bad_table("entry count overflows"))?;
    let end = at.checked_add(len).ok_or_else(|| bad_table("entry count overflows"))?;
    p.get(at..end).ok_or_else(|| bad_table("table shorter than its entry count"))
}

fn sample_table<'a>(d: &'a [u8], t: &Track) -> Result<Option<SampleTable<'a>>, MediaError> {
    let truncated = || bad_table("truncated");
    let (count, sizes) = match (t.stsz, t.stz2) {
        (Some(_), Some(_)) => return Err(bad_table("both stsz and stz2")),
        (Some(b), None) => {
            let p = payload(d, &b);
            let size = be32(p, 4).ok_or_else(truncated)? as usize;
            let count = be32(p, 8).ok_or_else(truncated)? as usize;
            if size != 0 {
                (count, Sizes::Constant(size))
            } else {
                (count, Sizes::Table { tab: entries(p, 12, count, 4)?, bits: 32 })
            }
        }
        (None, Some(b)) => {
            let p = payload(d, &b);
            let bits = *p.get(7).ok_or_else(truncated)?;
            let count = be32(p, 8).ok_or_else(truncated)? as usize;
            if !matches!(bits, 4 | 8 | 16) {
                return Err(bad_table("invalid stz2 field size"));
            }
            let bytes = if bits == 4 { count.div_ceil(2) } else { count.checked_mul(usize::from(bits / 8)).ok_or_else(truncated)? };
            (count, Sizes::Table { tab: entries(p, 12, bytes, 1)?, bits })
        }
        (None, None) => {
            if t.stco.is_some() || t.co64.is_some() || t.stsc.is_some() {
                return Err(bad_table("chunk tables without sample sizes"));
            }
            return Ok(None);
        }
    };
    if count == 0 {
        return Ok(None);
    }
    if count > MAX_SAMPLES {
        return Err(MediaError::LimitExceeded);
    }
    let stsc_box = t.stsc.ok_or_else(|| bad_table("missing stsc"))?;
    let p = payload(d, &stsc_box);
    let n = be32(p, 4).ok_or_else(truncated)? as usize;
    let stsc = entries(p, 8, n, 12)?;
    let (co, width) = match (t.stco, t.co64) {
        (Some(b), None) => (b, 4),
        (None, Some(b)) => (b, 8),
        (Some(_), Some(_)) => return Err(bad_table("both stco and co64")),
        (None, None) => return Err(bad_table("missing chunk offsets")),
    };
    let p = payload(d, &co);
    let n = be32(p, 4).ok_or_else(truncated)? as usize;
    let offsets = entries(p, 8, n, width)?;
    Ok(Some(SampleTable { count, sizes, stsc, offsets, width }))
}

impl SampleTable<'_> {
    fn size(&self, i: usize) -> Result<usize, MediaError> {
        let v = match self.sizes {
            Sizes::Constant(s) => Some(s),
            Sizes::Table { tab, bits: 32 } => be32(tab, i * 4).map(|v| v as usize),
            Sizes::Table { tab, bits: 16 } => be16(tab, i * 2).map(usize::from),
            Sizes::Table { tab, bits: 8 } => tab.get(i).map(|&v| usize::from(v)),
            Sizes::Table { tab, .. } => tab.get(i / 2).map(|&v| usize::from(if i.is_multiple_of(2) { v >> 4 } else { v & 0x0F })),
        };
        v.ok_or_else(|| bad_table("sample size index out of range"))
    }

    fn chunk_offset(&self, c: usize) -> Result<usize, MediaError> {
        let v = if self.width == 8 { be64(self.offsets, c * 8) } else { be32(self.offsets, c * 4).map(u64::from) };
        let v = v.ok_or_else(|| bad_table("chunk index out of range"))?;
        usize::try_from(v).map_err(|_| bad_table("chunk offset out of range"))
    }

    /// Call \`f(budget, byte range, sample_description_index)\` for every non-empty sample, in
    /// decoding order. Every range is checked to lie inside one of \`mdats\` (sorted, disjoint).
    fn for_each(
        &self,
        mdats: &[std::ops::Range<usize>],
        budget: &mut Budget,
        mut f: impl FnMut(&mut Budget, std::ops::Range<usize>, u32) -> Result<(), MediaError>,
    ) -> Result<(), MediaError> {
        Budget::take(&mut budget.samples, self.count)?;
        let chunks = self.offsets.len() / self.width;
        let runs = self.stsc.len() / 12;
        let run = |k: usize| -> (u32, u32, u32) {
            let e = &self.stsc[k * 12..k * 12 + 12];
            let g = |o: usize| u32::from_be_bytes([e[o], e[o + 1], e[o + 2], e[o + 3]]);
            (g(0), g(4), g(8))
        };
        if runs == 0 || run(0).0 != 1 {
            return Err(bad_table("stsc must start at chunk 1"));
        }
        for k in 1..runs {
            if run(k).0 <= run(k - 1).0 {
                return Err(bad_table("stsc chunks not increasing"));
            }
        }
        let mut k = 0;
        let mut sample = 0usize;
        for c in 0..chunks {
            // Chunk numbers are 1-based; c + 1 <= chunks <= u32::MAX entries' worth of bytes.
            let number = u64::try_from(c).unwrap_or(u64::MAX).saturating_add(1);
            while k + 1 < runs && u64::from(run(k + 1).0) <= number {
                k += 1;
            }
            let (_, per_chunk, sdi) = run(k);
            let mut pos = self.chunk_offset(c)?;
            for _ in 0..per_chunk {
                if sample == self.count {
                    break;
                }
                let size = self.size(sample)?;
                sample += 1;
                if size == 0 {
                    continue;
                }
                let end = pos.checked_add(size).ok_or_else(|| bad_table("sample offset overflows"))?;
                let i = mdats.partition_point(|m| m.start <= pos);
                if i == 0 || end > mdats[i - 1].end {
                    return Err(bad_table("sample outside mdat"));
                }
                Budget::take(&mut budget.bytes, size)?;
                f(budget, pos..end, sdi)?;
                pos = end;
            }
            if sample == self.count {
                break;
            }
        }
        if sample != self.count {
            return Err(bad_table("chunk tables do not cover every sample"));
        }
        Ok(())
    }
}

/// NAL unit framing of a video sample entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NalFormat {
    /// Size of each NAL unit's length prefix (1–4 bytes).
    len_size: usize,
    hevc: bool,
}

fn nal_format(d: &[u8], entry: &BoxRef, config: Option<BoxRef>) -> Result<Option<NalFormat>, MediaError> {
    let (hevc, want, at) = match &entry.typ {
        b"avc1" | b"avc2" | b"avc3" | b"avc4" => (false, b"avcC", 4),
        b"hvc1" | b"hev1" => (true, b"hvcC", 21),
        _ => return Ok(None),
    };
    let c = config.filter(|c| &c.typ == want).ok_or_else(|| MediaError::malformed("mp4 video sample entry without its decoder configuration"))?;
    let byte = d.get(c.payload + at).filter(|_| c.payload + at < c.end).ok_or_else(|| MediaError::malformed("truncated mp4 decoder configuration"))?;
    Ok(Some(NalFormat { len_size: usize::from(byte & 3) + 1, hevc }))
}

/// Whether \`nal\` (header first, no length prefix) is an SEI NAL unit.
fn is_sei(nal: &[u8], hevc: bool) -> bool {
    match nal.first() {
        Some(&b) if hevc => matches!((b >> 1) & 0x3F, 39 | 40),
        Some(&b) => b & 0x1F == 6,
        None => false,
    }
}

/// Overwrite a NAL unit with a filler-data NAL unit of exactly the same size: H.264 type 12 /
/// HEVC \`FD_NUT\` (38) header, \`0xFF\` filler bytes, then the \`0x80\` RBSP stop bit (when there is
/// room for it). For HEVC the layer id and temporal id of the original header are kept.
fn to_filler(nal: &mut [u8], hevc: bool) {
    let header = if hevc {
        let Some(first) = nal.first_mut() else { return };
        *first = (38 << 1) | (*first & 0x01);
        if let Some(second) = nal.get_mut(1) {
            if *second & 0x07 == 0 {
                *second |= 0x01; // nuh_temporal_id_plus1 must be non-zero
            }
        }
        2
    } else {
        let Some(first) = nal.first_mut() else { return };
        *first = 0x0C; // forbidden_zero_bit 0, nal_ref_idc 0, type 12
        1
    };
    if nal.len() > header {
        let last = nal.len() - 1;
        nal[header..last].fill(0xFF);
        nal[last] = 0x80;
    }
}

/// Byte ranges (relative to \`sample\`) of every SEI NAL unit in a length-prefixed sample.
fn sei_in_sample(sample: &[u8], fmt: NalFormat, budget: &mut Budget) -> Result<Vec<std::ops::Range<usize>>, MediaError> {
    let mut found = Vec::new();
    let mut p = 0;
    while p < sample.len() {
        let Some(prefix) = sample.get(p..p + fmt.len_size) else {
            // Tolerate zero padding too short to be a length prefix.
            if sample[p..].iter().all(|&b| b == 0) {
                break;
            }
            return Err(MediaError::malformed("truncated NAL unit length"));
        };
        let n = prefix.iter().fold(0usize, |a, &b| (a << 8) | usize::from(b));
        p += fmt.len_size;
        if n > sample.len() - p {
            return Err(MediaError::malformed("NAL unit runs past the end of its sample"));
        }
        Budget::take(&mut budget.nals, 1)?;
        if is_sei(&sample[p..p + n], fmt.hevc) {
            found.push(p..p + n);
        }
        p += n;
    }
    Ok(found)
}

/// SEI content of an \`hvcC\` box: offsets of array headers whose NAL type is SEI and ranges of
/// SEI NAL units (absolute offsets into \`d\`).
fn hvcc_sei(d: &[u8], c: &BoxRef, budget: &mut Budget) -> Result<(Vec<usize>, Vec<std::ops::Range<usize>>), MediaError> {
    let truncated = || MediaError::malformed("truncated hvcC");
    let end = c.end;
    let mut q = c.payload + 22;
    let arrays = *d.get(q).filter(|_| q < end).ok_or_else(truncated)?;
    q += 1;
    let (mut types, mut nals) = (Vec::new(), Vec::new());
    for _ in 0..arrays {
        if end - q < 3 {
            return Err(truncated());
        }
        if matches!(d[q] & 0x3F, 39 | 40) {
            types.push(q);
        }
        let count = be16(d, q + 1).ok_or_else(truncated)?;
        q += 3;
        for _ in 0..count {
            if end - q < 2 {
                return Err(truncated());
            }
            let n = usize::from(be16(d, q).ok_or_else(truncated)?);
            q += 2;
            if n > end - q {
                return Err(truncated());
            }
            Budget::take(&mut budget.nals, 1)?;
            if is_sei(&d[q..q + n], true) {
                nals.push(q..q + n);
            }
            q += n;
        }
    }
    Ok((types, nals))
}

/// Scrub (\`out\` is \`Some\`) or verify (\`out\` is \`None\`) the sample data of every track: zero
/// non-audio/video tracks and their sample descriptions, and turn SEI NAL units of H.264/HEVC
/// video into filler. Tables and samples are always read from \`d\`.
fn process_tracks(d: &[u8], boxes: &[BoxRef], mut out: Option<&mut Vec<u8>>) -> Result<(), MediaError> {
    let mdats: Vec<_> = boxes.iter().filter(|b| b.depth == 0 && b.typ == *b"mdat").map(|b| b.payload..b.end).collect();
    let mut budget = Budget::new(d.len());
    // Byte ranges referenced as samples by any track (adjacent samples merged).
    let mut covered: Vec<std::ops::Range<usize>> = Vec::new();
    for t in tracks(boxes)? {
        let handler = handler_type(d, &t);
        let note = |covered: &mut Vec<std::ops::Range<usize>>, r: &std::ops::Range<usize>| match covered.last_mut() {
            Some(last) if last.end == r.start => last.end = r.end,
            _ => covered.push(r.clone()),
        };
        if handler == Some(*b"soun") {
            if let Some(table) = sample_table(d, &t)? {
                table.for_each(&mdats, &mut budget, |_, r, _| {
                    note(&mut covered, &r);
                    Ok(())
                })?;
            }
            continue;
        }
        if handler != Some(*b"vide") {
            for e in &t.entries {
                let r = (e.payload + 8).min(e.end)..e.end;
                match out.as_deref_mut() {
                    Some(o) => o[r].fill(0),
                    None if d[r].iter().any(|&x| x != 0) => return Err(MediaError::MetadataPresent("mp4 non-AV sample description")),
                    None => {}
                }
            }
            if let Some(table) = sample_table(d, &t)? {
                table.for_each(&mdats, &mut budget, |_, r, _| {
                    note(&mut covered, &r);
                    match out.as_deref_mut() {
                        Some(o) => o[r].fill(0),
                        None if d[r].iter().any(|&x| x != 0) => return Err(MediaError::MetadataPresent("mp4 non-AV track sample data")),
                        None => {}
                    }
                    Ok(())
                })?;
            }
            continue;
        }
        let formats = t.entries.iter().zip(&t.configs).map(|(e, c)| nal_format(d, e, *c)).collect::<Result<Vec<_>, _>>()?;
        for (fmt, c) in formats.iter().zip(&t.configs) {
            if let (Some(NalFormat { hevc: true, .. }), Some(c)) = (fmt, c) {
                let (types, nals) = hvcc_sei(d, c, &mut budget)?;
                match out.as_deref_mut() {
                    Some(o) => {
                        for at in types {
                            o[at] = (o[at] & 0xC0) | 38;
                        }
                        for r in nals {
                            to_filler(&mut o[r], true);
                        }
                    }
                    None if !types.is_empty() || !nals.is_empty() => return Err(MediaError::MetadataPresent("mp4 SEI NAL unit")),
                    None => {}
                }
            }
        }
        if let Some(table) = sample_table(d, &t)? {
            table.for_each(&mdats, &mut budget, |budget, r, sdi| {
                note(&mut covered, &r);
                let fmt = sdi
                    .checked_sub(1)
                    .and_then(|i| formats.get(i as usize))
                    .ok_or_else(|| bad_table("sample description index out of range"))?;
                let Some(fmt) = *fmt else { return Ok(()) };
                let seis = sei_in_sample(&d[r.clone()], fmt, budget)?;
                match out.as_deref_mut() {
                    Some(o) => {
                        for s in seis {
                            to_filler(&mut o[r.start + s.start..r.start + s.end], fmt.hevc);
                        }
                    }
                    None if !seis.is_empty() => return Err(MediaError::MetadataPresent("mp4 SEI NAL unit")),
                    None => {}
                }
                Ok(())
            })?;
        }
    }
    // Bytes of mdat that no track references (stale editor data, hidden payloads, `iloc` items of
    // the now-blanked `meta` boxes, …) are not media: zero them.
    covered.sort_unstable_by_key(|r| r.start);
    let mut next = 0;
    for m in &mdats {
        let mut cursor = m.start;
        while let Some(c) = covered.get(next).filter(|c| c.start < m.end) {
            if c.start > cursor {
                scrub_gap(d, out.as_deref_mut(), cursor..c.start)?;
            }
            cursor = cursor.max(c.end);
            next += 1;
        }
        if cursor < m.end {
            scrub_gap(d, out.as_deref_mut(), cursor..m.end)?;
        }
    }
    Ok(())
}

fn scrub_gap(d: &[u8], out: Option<&mut Vec<u8>>, r: std::ops::Range<usize>) -> Result<(), MediaError> {
    match out {
        Some(o) => o[r].fill(0),
        None if d[r].iter().any(|&x| x != 0) => return Err(MediaError::MetadataPresent("mp4 unreferenced mdat data")),
        None => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h264_filler_sizes() {
        let mut one = [0x06];
        to_filler(&mut one, false);
        assert_eq!(one, [0x0C]);
        let mut two = [0x06, 0x05];
        to_filler(&mut two, false);
        assert_eq!(two, [0x0C, 0x80]);
        let mut five = [0x66, 1, 2, 3, 4];
        to_filler(&mut five, false);
        assert_eq!(five, [0x0C, 0xFF, 0xFF, 0xFF, 0x80]);
        to_filler(&mut [], false);
    }

    #[test]
    fn hevc_filler_sizes() {
        let mut one = [39 << 1];
        to_filler(&mut one, true);
        assert_eq!(one, [0x4C]);
        let mut two = [40 << 1, 0x01];
        to_filler(&mut two, true);
        assert_eq!(two, [0x4C, 0x01]);
        let mut three = [(39 << 1) | 1, 0x03, 9];
        to_filler(&mut three, true);
        assert_eq!(three, [0x4D, 0x03, 0x80]);
        let mut bad_tid = [39 << 1, 0x00, 1, 2];
        to_filler(&mut bad_tid, true);
        assert_eq!(bad_tid, [0x4C, 0x01, 0xFF, 0x80]);
        assert!(!is_sei(&bad_tid, true));
    }

    #[test]
    fn nal_walk_bounds() {
        let fmt = NalFormat { len_size: 4, hevc: false };
        let mut b = Budget::new(1 << 20);
        // SEI of length 2, empty NAL, IDR of length 1, short zero padding.
        let s = [0, 0, 0, 2, 0x06, 0x80, 0, 0, 0, 0, 0, 0, 0, 1, 0x65, 0, 0];
        assert_eq!(sei_in_sample(&s, fmt, &mut b).unwrap(), vec![4..6]);
        assert!(sei_in_sample(&[0, 0, 0, 9, 0x06], fmt, &mut b).is_err());
        assert!(sei_in_sample(&[0, 0, 1], fmt, &mut b).is_err());
        assert!(sei_in_sample(&[0xFF, 0xFF, 0xFF, 0xFF, 0x06], fmt, &mut b).is_err());
        let one = NalFormat { len_size: 1, hevc: true };
        assert_eq!(sei_in_sample(&[1, 40 << 1, 2, 0x26, 0x01], one, &mut b).unwrap(), vec![1..2]);
        let mut tiny = Budget { samples: 0, nals: 1, bytes: 0 };
        assert_eq!(sei_in_sample(&[1, 0x65, 1, 0x65], NalFormat { len_size: 1, hevc: false }, &mut tiny), Err(MediaError::LimitExceeded));
    }
}
