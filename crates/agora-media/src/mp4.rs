//! Pure-Rust ISO-BMFF (MP4 / MOV) box walker and in-place metadata scrubber.
//!
//! Metadata is removed **without moving any byte**, using an **allowlist** of boxes (see
//! [`box_allowed`], which justifies each entry): `ftyp`, `moov`, `mdat`, `mvhd`, `trak`, `tkhd`,
//! `edts`/`elst`, `mdia`, `mdhd`, `hdlr`, `minf`, `vmhd`/`smhd`/`nmhd`/`sthd`, `dinf`/`dref`,
//! `stbl`, `stsd`, `stts`, `ctts`, `stss`, `stsc`, `stsz`/`stz2`, `stco`/`co64`, the sample entries
//! `avc1`–`avc4`/`hvc1`/`hev1` (children `avcC`/`hvcC`, `btrt`, `pasp`, `fiel`, and `colr` of type
//! `nclx`/`nclc` only — ICC `prof`/`rICC` profiles carry free text) and `mp4a` (children `esds`,
//! `btrt`, and a QuickTime `wave` holding `frma`/`mp4a`/`esds`/`enda`/terminator), each only in
//! its proper parent. Every other box anywhere in the tree — `udta`, `meta`, `uuid`, `©xyz`
//! atoms, unknown top-level boxes, `tref`, `iods`, optional tables such as `sdtp`/`sgpd`/`sbgp`,
//! unknown sample-entry children, the sample entries of non-audio/video tracks — is relabelled
//! `free` and its payload zeroed. `free`/`skip`/`wide` padding is zeroed (it frequently holds stale
//! metadata left behind by editors). Inside allowlisted boxes, the free-form fields are blanked:
//! creation/modification times of `mvhd`/`tkhd`/`mdhd`, the `hdlr` reserved/QuickTime
//! manufacturer bytes and name, the reserved/QuickTime vendor fields and the *compressorname* of
//! visual sample entries, the revision/vendor of `mp4a`, and every byte after the fields a box type
//! defines (table entries per its entry count, the parsed part of `avcC`/`hvcC` — ISO/IEC 14496-15
//! readers ignore trailing configuration bytes —, etc.). Because sizes and positions are
//! unchanged, chunk offsets (`stco`/`co64`) stay valid and the file still plays.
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
//!   zeroed, and their `stsd` sample entries are dropped (relabelled `free` and zeroed).
//! * **H.264 / HEVC video** — each sample's length-prefixed NAL units are walked. Only NAL types
//!   that cannot hold free-form data are kept: coded slices, parameter sets (SPS/PPS, plus VPS for
//!   HEVC), access-unit delimiters and end-of-sequence/stream markers. Everything else — SEI
//!   (H.264 type 6, HEVC 39/40: user-data-unregistered payloads with encoder strings, serial
//!   numbers, GPS), SVC/MVC extension NAL units, reserved and *unspecified* types (used by
//!   vendors for proprietary payloads), and filler whose content is not canonical — is rewritten
//!   in place into a filler-data NAL unit of the same size (H.264 header `0x0C` / HEVC `FD_NUT`,
//!   then `0xFF` bytes, then the `0x80` RBSP stop bit). Non-parameter-set arrays in `hvcC` are
//!   rewritten the same way.
//! * **Unreferenced `mdat` bytes** — anything inside a top-level `mdat` that is not a sample of
//!   some track (stale data left by editors, deliberately hidden payloads, items of the blanked
//!   `meta` boxes) is zeroed. This requires valid sample tables for *every* track, audio included.
//!
//! **Allowlist.** Audio/video tracks are accepted only if they use codecs whose in-band metadata
//! is handled above; anything else fails with [`MediaError::UnsupportedFeature`] (see
//! [`UNSUPPORTED_REASONS`]) in both [`sanitize`] and [`check_clean`]:
//!
//! * `vide` sample entries: `avc1`–`avc4`, `hvc1`, `hev1` only (no AV1, MPEG-4 Part 2, Motion-JPEG,
//!   ProRes, VP8/9, …).
//! * `soun` sample entries: `mp4a` only, whose `esds` is exactly ES_Descriptor(no URL) →
//!   DecoderConfigDescriptor with objectTypeIndication `0x40` (MPEG-4 Audio) → an
//!   AudioSpecificConfig of at most 8 bytes for AAC-LC (object type 2) or explicitly signalled
//!   HE-AAC / HE-AACv2 (5 / 29 over an LC core), with a non-zero channel configuration (0 would
//!   mean a program_config_element, which has a free-text comment field) → optional
//!   SLConfigDescriptor, and nothing else.
//! * No encrypted entries (`encv`/`enca`/…), no fragmented MP4 (`moof`: fragment samples are
//!   described by `trun`, not `stbl`), and every `dref` entry must be self-contained (flag 1) with
//!   no location string, so no sample lives in another file.
//!
//! Inconsistent tables (offsets past the end of the file or outside `mdat`, chunk tables that do
//! not cover every sample, NAL lengths running past their sample, …) make [`sanitize`] fail
//! rather than produce a half-scrubbed file, and the output is re-verified with [`check_clean`]
//! before it is returned. Work is capped by [`MAX_SAMPLES`], [`MAX_NALS`] and a bound on the
//! number of sample bytes inspected.
//!
//! **Residuals** (what an accepted, scrubbed file can still carry):
//!
//! * The media itself: pixels and audio are not re-encoded, so anything visible or audible
//!   survives (unless audio is removed, see below), as does sensor noise that could fingerprint the camera.
//! * AAC raw data blocks are not parsed: fill elements (FIL, `id_syn_ele` 6) and data-stream
//!   elements (DSE, 4) inside AAC frames could carry bytes. Finding them requires Huffman-decoding
//!   the channel elements, which this module deliberately does not do. These are
//!   audio-bitstream-internal, not container metadata; common encoders use FIL only for padding.
//!   [`Mp4Options::strip_audio`] ([`sanitize_with`]) removes audio tracks entirely — voices and
//!   this channel with them — by dropping each `soun` `trak` (relabelled `free`) so its samples
//!   become unreferenced `mdat` bytes, which are zeroed.
//! * Parameter sets carry no free-form user data: H.264 SPS/PPS and their VUI are purely numeric
//!   (profile/level, dimensions, aspect ratio, colour description, timing, HRD, bitstream
//!   restrictions), as are HEVC VPS/SPS/PPS/VUI. HEVC's `vps/sps/pps_extension_data_flag` bits
//!   (`*_extension_4bits`), bits after any NAL unit's RBSP stop bit, and the coded slice data
//!   itself are not inspected; they are encoder-controlled capacity, not fields that devices
//!   fill with metadata.
//! * Numeric and flag fields of allowlisted boxes are kept as they are: brands in `ftyp`,
//!   timescales, durations, track IDs, matrices, dimensions, volume, `mdhd` language code (which
//!   hints at the recording device's locale), edit lists, sample timing/sizes/offsets, FullBox
//!   version/flags, `avcC`/`hvcC` profile/level fields, `esds` buffer size/bitrates, `pasp`, `btrt`
//!   and `nclx` colour values. They are needed for playback or carry no free text, but a few bits
//!   of them could still be chosen arbitrarily by whoever wrote the file.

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

/// Width/height of the first `vide` track that has a `tkhd`.
fn first_video_dims(d: &[u8], boxes: &[BoxRef]) -> (u32, u32) {
    let mut track_dims: Option<(u32, u32)> = None;
    for b in boxes {
        match &b.typ {
            b"trak" => track_dims = None,
            b"tkhd" => track_dims = tkhd_dims(d, b),
            b"hdlr" if b.parent == *b"mdia" => {
                let handler = d.get(b.payload + 8..b.payload + 12).filter(|_| b.payload + 12 <= b.end);
                if let (Some(b"vide"), Some(dims)) = (handler, track_dims) {
                    return dims;
                }
            }
            _ => {}
        }
    }
    (0, 0)
}

/// Options for [`sanitize_with`] / [`check_clean_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Mp4Options {
    /// Remove every audio (`soun`) track: [`sanitize_with`] relabels each audio `trak` as a
    /// zero-filled `free` box, after which the audio samples are unreferenced `mdat` bytes and are
    /// zeroed too. This removes voices and background sound, and with them the AAC fill/DSE
    /// elements that are not otherwise parsed. Audio codecs need not be on the allowlist when they
    /// are removed. [`check_clean_with`] rejects any remaining audio track.
    pub strip_audio: bool,
}

/// Scrub metadata from an MP4/MOV file in place (see the module documentation).
/// Same as [`sanitize_with`] with default options (audio kept).
pub fn sanitize(input: &[u8]) -> Result<Mp4Sanitized, MediaError> {
    sanitize_with(input, &Mp4Options::default())
}

/// [`sanitize`] with options. The output has exactly the input's length and passes
/// [`check_clean_with`] with the same options.
pub fn sanitize_with(input: &[u8], opts: &Mp4Options) -> Result<Mp4Sanitized, MediaError> {
    let boxes = walk(input)?;
    require_structure(&boxes)?;
    reject_fragmented(&boxes)?;
    let drop = dropped_tracks(input, &boxes, opts)?;
    enforce_codec_allowlist(input, &boxes, &drop)?;
    let mut out = input.to_vec();
    let (width, height) = first_video_dims(input, &boxes);
    process_boxes(input, &boxes, Some(&mut out), &drop)?;
    process_tracks(input, &boxes, Some(&mut out), &drop)?;
    // Defence in depth: overlapping or otherwise contradictory sample tables could leave the
    // scrub incomplete (e.g. one track's rewrite landing in another's zeroed samples). Never hand
    // out a file that would not pass screening.
    check_clean_with(&out, opts).map_err(|e| match e {
        MediaError::MetadataPresent(what) => {
            MediaError::malformed(format!("mp4 scrub could not be verified ({what}); inconsistent sample tables"))
        }
        e => e,
    })?;
    Ok(Mp4Sanitized { bytes: out, width, height })
}

/// Reject MP4 files that still carry any box outside the allowlist (see [`box_allowed`]),
/// non-zero padding, non-zero header timestamps / vendor / name fields / bytes trailing the parsed
/// fields of an allowlisted box, SEI and other non-allowlisted NAL units in H.264/HEVC video (or
/// their decoder configurations), non-zero sample data or sample descriptions in tracks that are
/// neither audio nor video, or non-zero `mdat` bytes no track references. Codecs, encryption,
/// external data references and fragmented files outside the allowlist fail with
/// [`MediaError::UnsupportedFeature`]. Sample tables and NAL length prefixes are parsed, but
/// nothing is decoded.
pub fn check_clean(input: &[u8]) -> Result<(), MediaError> {
    check_clean_with(input, &Mp4Options::default())
}

/// [`check_clean`] with options: with [`Mp4Options::strip_audio`], a file that still has an audio
/// track is rejected with `MetadataPresent("mp4 audio track present")`.
pub fn check_clean_with(input: &[u8], opts: &Mp4Options) -> Result<(), MediaError> {
    let boxes = walk(input)?;
    require_structure(&boxes)?;
    reject_fragmented(&boxes)?;
    if opts.strip_audio && !dropped_tracks(input, &boxes, opts)?.is_empty() {
        return Err(MediaError::MetadataPresent("mp4 audio track present"));
    }
    enforce_codec_allowlist(input, &boxes, &[])?;
    process_tracks(input, &boxes, None, &[])?;
    process_boxes(input, &boxes, None, &[])
}

/// Start offsets of the `trak` boxes [`sanitize_with`] removes entirely.
fn dropped_tracks(d: &[u8], boxes: &[BoxRef], opts: &Mp4Options) -> Result<Vec<usize>, MediaError> {
    if !opts.strip_audio {
        return Ok(Vec::new());
    }
    Ok(tracks(boxes)?.into_iter().filter(|t| handler_type(d, t) == Some(*b"soun")).map(|t| t.start).collect())
}

// ---- Box allowlist ----------------------------------------------------------------------------

fn is_allowed_video_entry(typ: &[u8; 4]) -> bool {
    matches!(typ, b"avc1" | b"avc2" | b"avc3" | b"avc4" | b"hvc1" | b"hev1")
}

/// Whether box `b` may stay (in its parent's context). Everything else is relabelled `free` and
/// zeroed by [`sanitize`]. Each entry is either required to locate/decode/time the media or is a
/// small fixed-layout numeric box; the free-form fields of allowed boxes (vendor codes, names,
/// compressor names, trailing bytes) are blanked separately (see the module documentation).
pub fn box_allowed(d: &[u8], b: &BoxRef) -> bool {
    match (&b.parent, &b.typ) {
        // File type (brands are needed to pick the demuxer), the movie and the media data.
        (b"root", b"ftyp" | b"moov" | b"mdat") => true,
        // Movie header (timescale/duration) and the tracks.
        (b"moov", b"mvhd" | b"trak") => true,
        // Track header (dimensions, matrix, enabled flags), edit list (A/V sync, B-frame delay,
        // AAC priming), media.
        (b"trak", b"tkhd" | b"edts" | b"mdia") => true,
        (b"edts", b"elst") => true,
        // Media header (timescale), handler (track type; its name is blanked), media info.
        (b"mdia", b"mdhd" | b"hdlr" | b"minf") => true,
        // Media-type headers (vmhd/smhd for A/V; nmhd/sthd keep scrubbed non-AV tracks
        // well-formed), data information, sample table, QuickTime data handler.
        (b"minf", b"vmhd" | b"smhd" | b"nmhd" | b"sthd" | b"dinf" | b"stbl" | b"hdlr") => true,
        // Data references; entries are required to be self-contained and empty.
        (b"dinf", b"dref") => true,
        // Sample description, timing (stts/ctts), sync samples (seeking), sample-to-chunk, sizes
        // and chunk offsets: all needed to locate and present samples. Optional tables (sdtp,
        // sgpd/sbgp, cslg, stps, …) are not needed for playback and are dropped.
        (b"stbl", b"stsd" | b"stts" | b"ctts" | b"stss" | b"stsc" | b"stsz" | b"stz2" | b"stco" | b"co64") => true,
        // Sample entries of allowlisted codecs only (other codecs are rejected earlier; non-AV
        // tracks' entries are dropped along with their samples).
        (b"stsd", t) => is_allowed_video_entry(t) || t == b"mp4a",
        // Decoder configuration, bitrate (numeric), pixel aspect ratio (numeric), and colour
        // information of the numeric kinds only: `prof`/`rICC` carry ICC profiles, whose tags
        // include free text (description, copyright, device model).
        (b"avc1" | b"avc2" | b"avc3" | b"avc4", b"avcC") => true,
        (b"hvc1" | b"hev1", b"hvcC") => true,
        // `fiel` (QuickTime field order, 2 numeric bytes) is needed to display interlaced video.
        (p, b"btrt" | b"pasp" | b"fiel") if is_allowed_video_entry(p) => true,
        (p, b"colr") if is_allowed_video_entry(p) => matches!(d.get(b.payload..b.payload + 4), Some(b"nclx" | b"nclc")),
        // AAC decoder configuration, directly or inside a QuickTime `wave` together with the
        // format (`frma`), the QuickTime `mp4a` atom, endianness (`enda`) and the terminator.
        (b"mp4a", b"esds" | b"wave" | b"btrt") => true,
        (b"wave", b"frma" | b"mp4a" | b"esds" | b"enda" | [0, 0, 0, 0]) => true,
        _ => false,
    }
}

const TRAILING: &str = "mp4 trailing data in box";
const FIELD: &str = "mp4 vendor or name field";
const TIMES: &str = "mp4 creation/modification time";

type ZeroRanges = Vec<(std::ops::Range<usize>, &'static str)>;

/// The payload of `b` is `n` bytes of fields; anything after them must be zero.
fn fixed(b: &BoxRef, n: usize) -> Result<ZeroRanges, MediaError> {
    let at = b.payload.checked_add(n).filter(|&a| a <= b.end).ok_or_else(|| MediaError::malformed(format!("truncated mp4 '{}' box", String::from_utf8_lossy(&b.typ))))?;
    Ok(vec![(at..b.end, TRAILING)])
}

/// FullBox table: `count` (u32 at payload + `count_at`) entries of `each` bytes from payload + `head`.
fn table(d: &[u8], b: &BoxRef, count_at: usize, head: usize, each: usize) -> Result<ZeroRanges, MediaError> {
    let count = be32(d, b.payload + count_at).filter(|_| b.payload + count_at + 4 <= b.end).ok_or_else(|| bad_table("truncated"))? as usize;
    let len = count.checked_mul(each).and_then(|l| l.checked_add(head)).ok_or_else(|| bad_table("entry count overflows"))?;
    fixed(b, len)
}

/// Byte ranges of allowlisted box `b` that must be zero: timestamps, vendor/name fields and any
/// bytes after the fields the box type defines.
fn must_be_zero(d: &[u8], b: &BoxRef) -> Result<ZeroRanges, MediaError> {
    let p = b.payload;
    let version = || d.get(p).copied().filter(|_| p < b.end);
    Ok(match (&b.parent, &b.typ) {
        (_, t @ (b"mvhd" | b"tkhd" | b"mdhd")) => {
            let times = time_range(d, b)?;
            let v1 = version() == Some(1);
            let n = match (t, v1) {
                (b"mvhd", false) => 100,
                (b"mvhd", true) => 112,
                (b"tkhd", false) => 84,
                (b"tkhd", true) => 96,
                (_, false) => 24,
                (_, true) => 36,
            };
            let mut v = fixed(b, n)?;
            v.push((times, TIMES));
            v
        }
        // FullBox(4) pre_defined/component type(4) handler_type(4) reserved / QuickTime
        // manufacturer + flags (12) name(..): blank everything after handler_type.
        (_, b"hdlr") => {
            fixed(b, 12)?;
            vec![(p + 12..b.end, FIELD)]
        }
        (_, b"vmhd") => fixed(b, 12)?,
        (_, b"smhd") => fixed(b, 8)?,
        (_, b"nmhd" | b"sthd") => fixed(b, 4)?,
        (_, b"elst") => table(d, b, 4, 8, if version() == Some(1) { 20 } else { 12 })?,
        (_, b"stts" | b"ctts" | b"co64") => table(d, b, 4, 8, 8)?,
        (_, b"stss" | b"stco") => table(d, b, 4, 8, 4)?,
        (_, b"stsc") => table(d, b, 4, 8, 12)?,
        (_, b"stsz") => {
            if be32(d, p + 4).filter(|_| p + 8 <= b.end).ok_or_else(|| bad_table("truncated"))? == 0 {
                table(d, b, 8, 12, 4)?
            } else {
                fixed(b, 12)?
            }
        }
        (_, b"stz2") => {
            let bits = d.get(p + 7).filter(|_| p + 12 <= b.end).ok_or_else(|| bad_table("truncated"))?;
            let count = be32(d, p + 8).ok_or_else(|| bad_table("truncated"))? as usize;
            let bytes = match bits {
                4 => count.div_ceil(2),
                8 | 16 => count.checked_mul(usize::from(bits / 8)).ok_or_else(|| bad_table("entry count overflows"))?,
                _ => return Err(bad_table("invalid stz2 field size")),
            };
            fixed(b, bytes.checked_add(12).ok_or_else(|| bad_table("entry count overflows"))?)?
        }
        (_, b"dref") => {
            let count = be32(d, p + 4).filter(|_| p + 8 <= b.end).ok_or_else(|| MediaError::malformed("malformed mp4 dref"))?;
            let mut q = p + 8;
            for _ in 0..count {
                let size = be32(d, q).filter(|_| b.end - q >= 8).ok_or_else(|| MediaError::malformed("malformed mp4 dref"))? as usize;
                if size < 8 || size > b.end - q {
                    return Err(MediaError::malformed("malformed mp4 dref"));
                }
                q += size;
            }
            vec![(q..b.end, TRAILING)]
        }
        // major_brand, minor_version, compatible_brands: a whole number of 4-byte brands.
        (_, b"ftyp") => fixed(b, (b.end - p).max(8) / 4 * 4)?,
        // SampleEntry reserved(6) / VisualSampleEntry pre_defined+reserved (QuickTime version,
        // revision, vendor, temporal/spatial quality) / reserved / compressorname (free text).
        (b"stsd", t) if is_allowed_video_entry(t) => vec![(p..p + 6, FIELD), (p + 8..p + 24, FIELD), (p + 36..p + 40, FIELD), (p + 42..p + 74, FIELD)],
        // SampleEntry reserved(6) / AudioSampleEntry revision + QuickTime vendor.
        (b"stsd", b"mp4a") => vec![(p..p + 6, FIELD), (p + 10..p + 16, FIELD)],
        (_, b"avcC") => vec![(avcc_parse(d, b)?.0..b.end, TRAILING)],
        (_, b"hvcC") => vec![(hvcc_scan(d, b, &mut Budget::new(d.len()))?.2..b.end, TRAILING)],
        (_, b"btrt") => fixed(b, 12)?,
        (_, b"pasp") => fixed(b, 8)?,
        (_, b"fiel") => fixed(b, 2)?,
        (_, b"colr") => fixed(b, if d.get(p..p + 4) == Some(b"nclx") { 11 } else { 10 })?,
        (b"wave", b"frma" | b"mp4a") => fixed(b, 4)?,
        (b"wave", b"enda") => fixed(b, 2)?,
        (b"wave", [0, 0, 0, 0]) => fixed(b, 0)?,
        _ => Vec::new(),
    })
}

/// Scrub (`out` is `Some`) or verify (`out` is `None`) the box tree: padding is zeroed, boxes
/// outside the allowlist become zero-filled `free` boxes of the same size, and the
/// [`must_be_zero`] ranges of allowlisted boxes are zeroed. Always reads from `d`.
fn process_boxes(d: &[u8], boxes: &[BoxRef], mut out: Option<&mut Vec<u8>>, drop: &[usize]) -> Result<(), MediaError> {
    // End of the most recent dropped box: its descendants are already zeroed.
    let mut dropped_until = 0;
    for b in boxes {
        if b.start < dropped_until {
            continue;
        }
        if is_padding(&b.typ) {
            zero_range(d, out.as_deref_mut(), b.payload..b.end, "mp4 padding box with data")?;
        } else if !box_allowed(d, b) || (b.typ == *b"trak" && drop.contains(&b.start)) {
            let why = match &b.typ {
                b"trak" => "mp4 audio track present",
                b"udta" => "mp4 udta box",
                b"meta" => "mp4 meta box",
                b"uuid" => "mp4 uuid box",
                t if is_metadata(t) => "mp4 metadata box",
                _ => "mp4 non-allowlisted box",
            };
            match out.as_deref_mut() {
                // Size field(s) are kept, so the box still spans exactly the same bytes.
                Some(o) => {
                    o[b.start + 4..b.start + 8].copy_from_slice(b"free");
                    o[b.payload..b.end].fill(0);
                }
                None => return Err(MediaError::MetadataPresent(why)),
            }
            dropped_until = b.end;
        } else {
            for (r, why) in must_be_zero(d, b)? {
                zero_range(d, out.as_deref_mut(), r, why)?;
            }
        }
    }
    Ok(())
}

/// Enforce the codec / data-reference allowlist on every track (before anything is scrubbed, so
/// that unsupported files are reported as such rather than as "metadata present").
fn enforce_codec_allowlist(d: &[u8], boxes: &[BoxRef], drop: &[usize]) -> Result<(), MediaError> {
    for t in tracks(boxes)?.into_iter().filter(|t| !drop.contains(&t.start)) {
        check_allowlist(d, &t, handler_type(d, &t))?;
    }
    Ok(())
}

fn reject_fragmented(boxes: &[BoxRef]) -> Result<(), MediaError> {
    // Fragment samples are described by trun boxes, which this module does not map; scrubbing
    // only the stbl-described samples would leave fragment SEI / metadata tracks in place.
    if boxes.iter().any(|b| b.typ == *b"moof") {
        return Err(MediaError::UnsupportedFeature("fragmented mp4 (moof)"));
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

/// The boxes of one `trak` that matter for locating and interpreting its samples.
#[derive(Default)]
struct Track {
    /// Offset of the `trak` box.
    start: usize,
    hdlr: Option<BoxRef>,
    stsz: Option<BoxRef>,
    stz2: Option<BoxRef>,
    stsc: Option<BoxRef>,
    stco: Option<BoxRef>,
    co64: Option<BoxRef>,
    /// Sample entries (children of `stsd`), in order.
    entries: Vec<BoxRef>,
    /// Decoder configuration of each entry: `avcC`/`hvcC`, or `esds` (directly below the entry or
    /// inside a QuickTime `wave`).
    configs: Vec<Option<BoxRef>>,
    /// `minf/dinf/dref`.
    dref: Option<BoxRef>,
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

/// Collect every `trak` with the boxes on its `mdia/minf/stbl` path.
fn tracks(boxes: &[BoxRef]) -> Result<Vec<Track>, MediaError> {
    let mut out = Vec::new();
    for (i, trak) in boxes.iter().enumerate() {
        if trak.typ != *b"trak" || trak.parent != *b"moov" || trak.depth != 1 {
            continue;
        }
        let mut t = Track { start: trak.start, ..Track::default() };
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
            } else if path_is(&stack, &[b"mdia", b"minf", b"dinf"]) && b.typ == *b"dref" {
                set_once(&mut t.dref, b)?;
            } else if stack.len() >= 5
                && path_is(&stack[..4], &[b"mdia", b"minf", b"stbl", b"stsd"])
                && (stack.len() == 5 || (stack.len() == 6 && stack[5].1 == *b"wave"))
                && matches!(&b.typ, b"avcC" | b"hvcC" | b"esds")
            {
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
    /// Packed entries of `bits` (4, 8, 16 or 32) bits each.
    Table { tab: &'a [u8], bits: u8 },
}

/// A track's sample tables, validated for length.
struct SampleTable<'a> {
    count: usize,
    sizes: Sizes<'a>,
    /// `stsc` entries, 12 bytes each.
    stsc: &'a [u8],
    /// Chunk offsets, `width` (4 or 8) bytes each.
    offsets: &'a [u8],
    width: usize,
}

fn payload<'a>(d: &'a [u8], b: &BoxRef) -> &'a [u8] {
    &d[b.payload..b.end]
}

/// `count` entries of `each` bytes starting at `at` within `p`.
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

    /// Call `f(budget, byte range, sample_description_index)` for every non-empty sample, in
    /// decoding order. Every range is checked to lie inside one of `mdats` (sorted, disjoint).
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

/// Whether `nal` (header first, no length prefix) is an SEI NAL unit.
fn is_sei(nal: &[u8], hevc: bool) -> bool {
    match nal.first() {
        Some(&b) if hevc => matches!((b >> 1) & 0x3F, 39 | 40),
        Some(&b) => b & 0x1F == 6,
        None => false,
    }
}

/// NAL unit types that are kept as they are. H.264: coded slices (1–5), SPS (7), PPS (8), access
/// unit delimiter (9), end of sequence/stream (10, 11). HEVC: VCL types 0–9 and 16–21, VPS (32),
/// SPS (33), PPS (34), AUD (35), EOS (36), EOB (37). None of these has a free-form user-data
/// field. Everything else (SEI, SVC/MVC extensions, reserved and *unspecified* types, which
/// vendors use for proprietary payloads) is turned into filler.
fn nal_allowed(nal: &[u8], hevc: bool) -> bool {
    match nal.first() {
        None => true,
        Some(&b) if hevc => matches!((b >> 1) & 0x3F, 0..=9 | 16..=21 | 32..=37),
        Some(&b) => matches!(b & 0x1F, 1..=5 | 7..=11),
    }
}

/// Whether `nal` is exactly what [`to_filler`] produces (so filler cannot carry data either).
fn is_canonical_filler(nal: &[u8], hevc: bool) -> bool {
    let (ok, header) = match nal {
        [] => return false,
        [b, rest @ ..] if hevc => ((b & 0xFE) == 38 << 1 && rest.first().is_none_or(|t| t & 0x07 != 0), 2),
        [b, ..] => (*b == 0x0C, 1),
    };
    ok && (nal.len() <= header || (nal[nal.len() - 1] == 0x80 && nal[header..nal.len() - 1].iter().all(|&x| x == 0xFF)))
}

/// Reason a NAL unit must be rewritten, or `None` if it may stay.
fn nal_verdict(nal: &[u8], hevc: bool) -> Option<&'static str> {
    if nal_allowed(nal, hevc) || is_canonical_filler(nal, hevc) {
        None
    } else if is_sei(nal, hevc) {
        Some("mp4 SEI NAL unit")
    } else {
        Some("mp4 non-allowlisted NAL unit")
    }
}

/// Overwrite a NAL unit with a filler-data NAL unit of exactly the same size: H.264 type 12 /
/// HEVC `FD_NUT` (38) header, `0xFF` filler bytes, then the `0x80` RBSP stop bit (when there is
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

/// NAL units of a length-prefixed sample that must be rewritten into filler: (range relative to
/// `sample`, reason).
fn nals_to_scrub(sample: &[u8], fmt: NalFormat, budget: &mut Budget) -> Result<Vec<(std::ops::Range<usize>, &'static str)>, MediaError> {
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
        if let Some(why) = nal_verdict(&sample[p..p + n], fmt.hevc) {
            found.push((p..p + n, why));
        }
        p += n;
    }
    Ok(found)
}

/// NAL units to rewrite: (absolute range into `d`, reason).
type Rewrites = Vec<(std::ops::Range<usize>, &'static str)>;

/// Parameter-set arrays of an `hvcC` box: offsets of array headers whose NAL type is not
/// VPS/SPS/PPS/filler, and NAL units that are not VPS/SPS/PPS or canonical filler.
fn hvcc_scan(d: &[u8], c: &BoxRef, budget: &mut Budget) -> Result<(Vec<usize>, Rewrites, usize), MediaError> {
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
        if !matches!(d[q] & 0x3F, 32..=34 | 38) {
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
            let nal = &d[q..q + n];
            let param_set = nal.first().is_some_and(|b| matches!((b >> 1) & 0x3F, 32..=34));
            if !param_set && !is_canonical_filler(nal, true) {
                nals.push((q..q + n, if is_sei(nal, true) { "mp4 SEI NAL unit" } else { "mp4 non-allowlisted NAL unit" }));
            }
            q += n;
        }
    }
    Ok((types, nals, q))
}

/// Parse an `avcC` box: end of the parsed fields (absolute offset), and parameter-set NAL units
/// that are not allowlisted (e.g. an SEI smuggled into the SPS list) as rewrites.
fn avcc_parse(d: &[u8], c: &BoxRef) -> Result<(usize, Rewrites), MediaError> {
    let truncated = || MediaError::malformed("truncated avcC");
    let end = c.end;
    let byte = |q: usize| d.get(q).copied().filter(|_| q < end).ok_or_else(truncated);
    let profile = byte(c.payload + 1)?;
    let mut q = c.payload + 5;
    let mut nals = Vec::new();
    let mut list = |q: &mut usize, count: usize| -> Result<(), MediaError> {
        for _ in 0..count {
            let n = usize::from(be16(d, *q).filter(|_| end - *q >= 2).ok_or_else(truncated)?);
            *q += 2;
            if n > end - *q {
                return Err(truncated());
            }
            if let Some(why) = nal_verdict(&d[*q..*q + n], false) {
                nals.push((*q..*q + n, why));
            }
            *q += n;
        }
        Ok(())
    };
    let sps = usize::from(byte(q)? & 0x1F);
    q += 1;
    list(&mut q, sps)?;
    let pps = usize::from(byte(q)?);
    q += 1;
    list(&mut q, pps)?;
    // High profiles may append chroma format, bit depths and SPS extensions (ISO/IEC 14496-15).
    if matches!(profile, 100 | 110 | 122 | 144) && end - q >= 4 {
        let ext = usize::from(byte(q + 3)?);
        q += 4;
        list(&mut q, ext)?;
    }
    Ok((q, nals))
}

// ---- Codec / data-reference allowlist ----------------------------------------------------------

/// Reasons [`MediaError::UnsupportedFeature`] can carry for MP4 (used to map worker responses
/// back to `&'static str`).
pub const UNSUPPORTED_REASONS: &[&str] = &[
    "fragmented mp4 (moof)",
    "external data reference",
    "data reference entry with a location",
    "encrypted sample entry",
    "AV1 video",
    "MPEG-4 Part 2 video",
    "Motion-JPEG video",
    "video codec not on the allowlist",
    "audio codec not on the allowlist",
    "mp4a object type is not MPEG-4 Audio",
    "AAC object type not on the allowlist",
    "AAC program config element",
    "esds with URL or unexpected descriptors",
];

fn unsupported(why: &'static str) -> MediaError {
    debug_assert!(UNSUPPORTED_REASONS.contains(&why));
    MediaError::UnsupportedFeature(why)
}

/// Every data reference must be self-contained (flag 1) and carry no location string.
fn check_dref(d: &[u8], dref: &BoxRef) -> Result<(), MediaError> {
    let bad = || MediaError::malformed("malformed mp4 dref");
    let count = be32(d, dref.payload + 4).filter(|_| dref.payload + 8 <= dref.end).ok_or_else(bad)?;
    let mut q = dref.payload + 8;
    for _ in 0..count {
        let size = be32(d, q).filter(|_| dref.end - q >= 12).ok_or_else(bad)? as usize;
        if size < 12 || size > dref.end - q {
            return Err(bad());
        }
        let flags = be32(d, q + 8).ok_or_else(bad)? & 0x00FF_FFFF;
        if flags & 1 == 0 {
            return Err(unsupported("external data reference"));
        }
        if size != 12 {
            return Err(unsupported("data reference entry with a location"));
        }
        q += size;
    }
    Ok(())
}

/// One MPEG-4 descriptor (tag, body range) at `*q` within `d[..end]`.
fn descriptor(d: &[u8], q: &mut usize, end: usize) -> Result<(u8, std::ops::Range<usize>), MediaError> {
    let bad = || MediaError::malformed("malformed esds");
    let tag = *d.get(*q).filter(|_| *q < end).ok_or_else(bad)?;
    *q += 1;
    let mut len = 0usize;
    for i in 0..4 {
        let b = *d.get(*q).filter(|_| *q < end).ok_or_else(bad)?;
        *q += 1;
        len = (len << 7) | usize::from(b & 0x7F);
        if b & 0x80 == 0 {
            break;
        }
        if i == 3 {
            return Err(bad());
        }
    }
    if len > end - *q {
        return Err(bad());
    }
    let r = *q..*q + len;
    *q += len;
    Ok((tag, r))
}

/// Accept only `esds` = ES_Descriptor(DecoderConfigDescriptor(objectTypeIndication 0x40,
/// DecoderSpecificInfo = AAC-LC / HE-AAC / HE-AACv2 AudioSpecificConfig) [, SLConfigDescriptor]).
fn check_esds(d: &[u8], esds: &BoxRef) -> Result<(), MediaError> {
    let bad = || MediaError::malformed("malformed esds");
    let extra = || unsupported("esds with URL or unexpected descriptors");
    let end = esds.end;
    let mut q = esds.payload + 4; // FullBox header
    let (tag, es) = descriptor(d, &mut q, end)?;
    if tag != 0x03 || q != end {
        return Err(extra());
    }
    let mut q = es.start + 2; // ES_ID
    let flags = *d.get(q).filter(|_| q < es.end).ok_or_else(bad)?;
    q += 1;
    if flags & 0x40 != 0 {
        return Err(extra()); // URL_Flag: the stream lives elsewhere, named by a free-form URL
    }
    q += if flags & 0x80 != 0 { 2 } else { 0 } + if flags & 0x20 != 0 { 2 } else { 0 };
    if q > es.end {
        return Err(bad());
    }
    let (tag, dc) = descriptor(d, &mut q, es.end)?;
    if tag != 0x04 || dc.len() < 13 {
        return Err(bad());
    }
    // Optional SLConfigDescriptor; nothing else.
    while q < es.end {
        let (tag, body) = descriptor(d, &mut q, es.end)?;
        if tag != 0x06 || body.len() != 1 {
            return Err(extra());
        }
    }
    if d[dc.start] != 0x40 {
        return Err(unsupported("mp4a object type is not MPEG-4 Audio"));
    }
    let mut q = dc.start + 13;
    let (tag, dsi) = descriptor(d, &mut q, dc.end)?;
    if tag != 0x05 || q != dc.end {
        return Err(extra());
    }
    check_audio_specific_config(&d[dsi])
}

/// AudioSpecificConfig: audio object type 2 (AAC-LC), or 5 / 29 (explicit SBR / PS signalling)
/// over an AAC-LC core, with a channel configuration from the table (0 would mean an in-band
/// program_config_element, which has a free-form comment field).
fn check_audio_specific_config(asc: &[u8]) -> Result<(), MediaError> {
    // Explicit HE-AAC signalling needs at most 5 bytes even with escaped sampling rates, plus
    // the GASpecificConfig bits; anything longer has room for smuggled bytes.
    if asc.len() > 8 {
        return Err(unsupported("esds with URL or unexpected descriptors"));
    }
    let bad = || MediaError::malformed("truncated AudioSpecificConfig");
    let object_type = |b: &mut BitReader| -> Option<u32> {
        let t = b.get(5)?;
        if t == 31 {
            Some(32 + b.get(6)?)
        } else {
            Some(t)
        }
    };
    let rate = |b: &mut BitReader| -> Option<()> {
        if b.get(4)? == 15 {
            b.get(24)?;
        }
        Some(())
    };
    let mut bits = BitReader { d: asc, pos: 0 };
    let aot = object_type(&mut bits).ok_or_else(bad)?;
    rate(&mut bits).ok_or_else(bad)?;
    let channels = bits.get(4).ok_or_else(bad)?;
    let core = match aot {
        2 => 2,
        5 | 29 => {
            rate(&mut bits).ok_or_else(bad)?;
            object_type(&mut bits).ok_or_else(bad)?
        }
        _ => return Err(unsupported("AAC object type not on the allowlist")),
    };
    if core != 2 {
        return Err(unsupported("AAC object type not on the allowlist"));
    }
    if channels == 0 {
        return Err(unsupported("AAC program config element"));
    }
    Ok(())
}

struct BitReader<'a> {
    d: &'a [u8],
    pos: usize,
}

impl BitReader<'_> {
    fn get(&mut self, n: usize) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            let byte = *self.d.get(self.pos / 8)?;
            v = (v << 1) | u32::from((byte >> (7 - self.pos % 8)) & 1);
            self.pos += 1;
        }
        Some(v)
    }
}

/// Enforce the codec / data-reference allowlist for one track.
fn check_allowlist(d: &[u8], t: &Track, handler: Option<[u8; 4]>) -> Result<(), MediaError> {
    if let Some(dref) = &t.dref {
        check_dref(d, dref)?;
    }
    let video = handler == Some(*b"vide");
    if !video && handler != Some(*b"soun") {
        return Ok(()); // non-AV tracks are zeroed wholesale
    }
    for (e, c) in t.entries.iter().zip(&t.configs) {
        match (&e.typ, video) {
            (b"avc1" | b"avc2" | b"avc3" | b"avc4" | b"hvc1" | b"hev1", true) => {}
            (b"mp4a", false) => {
                let esds = c.filter(|c| c.typ == *b"esds").ok_or_else(|| MediaError::malformed("mp4a sample entry without esds"))?;
                check_esds(d, &esds)?;
            }
            (b"encv" | b"enca" | b"encs" | b"enct" | b"drmi" | b"drms", _) => return Err(unsupported("encrypted sample entry")),
            (b"av01", _) => return Err(unsupported("AV1 video")),
            (b"mp4v", _) => return Err(unsupported("MPEG-4 Part 2 video")),
            (b"mjpa" | b"mjpb" | b"jpeg", _) => return Err(unsupported("Motion-JPEG video")),
            (_, true) => return Err(unsupported("video codec not on the allowlist")),
            (_, false) => return Err(unsupported("audio codec not on the allowlist")),
        }
    }
    Ok(())
}

/// Scrub (`out` is `Some`) or verify (`out` is `None`) the sample data of every track: zero
/// non-audio/video tracks and their sample descriptions, and turn SEI NAL units of H.264/HEVC
/// video into filler. Tables and samples are always read from `d`.
fn process_tracks(d: &[u8], boxes: &[BoxRef], mut out: Option<&mut Vec<u8>>, drop: &[usize]) -> Result<(), MediaError> {
    let mdats: Vec<_> = boxes.iter().filter(|b| b.depth == 0 && b.typ == *b"mdat").map(|b| b.payload..b.end).collect();
    let mut budget = Budget::new(d.len());
    // Byte ranges referenced as samples by any track (adjacent samples merged).
    let mut covered: Vec<std::ops::Range<usize>> = Vec::new();
    // Dropped tracks reference nothing: their samples become unreferenced mdat bytes (zeroed).
    for t in tracks(boxes)?.into_iter().filter(|t| !drop.contains(&t.start)) {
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
            if let (Some(NalFormat { hevc: false, .. }), Some(c)) = (fmt, c) {
                let (_, nals) = avcc_parse(d, c)?;
                match out.as_deref_mut() {
                    Some(o) => {
                        for (r, _) in nals {
                            to_filler(&mut o[r], false);
                        }
                    }
                    None if !nals.is_empty() => return Err(MediaError::MetadataPresent(nals[0].1)),
                    None => {}
                }
            }
            if let (Some(NalFormat { hevc: true, .. }), Some(c)) = (fmt, c) {
                let (types, nals, _) = hvcc_scan(d, c, &mut budget)?;
                match out.as_deref_mut() {
                    Some(o) => {
                        for at in types {
                            o[at] = (o[at] & 0xC0) | 38;
                        }
                        for (r, _) in nals {
                            to_filler(&mut o[r], true);
                        }
                    }
                    None if !nals.is_empty() => return Err(MediaError::MetadataPresent(nals[0].1)),
                    None if !types.is_empty() => return Err(MediaError::MetadataPresent("mp4 non-allowlisted NAL unit")),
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
                let nals = nals_to_scrub(&d[r.clone()], fmt, budget)?;
                match out.as_deref_mut() {
                    Some(o) => {
                        for (s, _) in nals {
                            to_filler(&mut o[r.start + s.start..r.start + s.end], fmt.hevc);
                        }
                    }
                    None if !nals.is_empty() => return Err(MediaError::MetadataPresent(nals[0].1)),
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
                zero_range(d, out.as_deref_mut(), cursor..c.start, "mp4 unreferenced mdat data")?;
            }
            cursor = cursor.max(c.end);
            next += 1;
        }
        if cursor < m.end {
            zero_range(d, out.as_deref_mut(), cursor..m.end, "mp4 unreferenced mdat data")?;
        }
    }
    Ok(())
}

/// Zero `r` in `out`, or (verifying) fail with `why` if `d[r]` is not all zero.
fn zero_range(d: &[u8], out: Option<&mut Vec<u8>>, r: std::ops::Range<usize>, why: &'static str) -> Result<(), MediaError> {
    match out {
        Some(o) => o[r].fill(0),
        None if d[r].iter().any(|&x| x != 0) => return Err(MediaError::MetadataPresent(why)),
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
        assert_eq!(nals_to_scrub(&s, fmt, &mut b).unwrap(), vec![(4..6, "mp4 SEI NAL unit")]);
        assert!(nals_to_scrub(&[0, 0, 0, 9, 0x06], fmt, &mut b).is_err());
        assert!(nals_to_scrub(&[0, 0, 1], fmt, &mut b).is_err());
        assert!(nals_to_scrub(&[0xFF, 0xFF, 0xFF, 0xFF, 0x06], fmt, &mut b).is_err());
        let one = NalFormat { len_size: 1, hevc: true };
        assert_eq!(nals_to_scrub(&[1, 40 << 1, 2, 0x26, 0x01], one, &mut b).unwrap(), vec![(1..2, "mp4 SEI NAL unit")]);
        let mut tiny = Budget { samples: 0, nals: 1, bytes: 0 };
        assert_eq!(nals_to_scrub(&[1, 0x65, 1, 0x65], NalFormat { len_size: 1, hevc: false }, &mut tiny), Err(MediaError::LimitExceeded));
    }

    #[test]
    fn nal_allowlist_and_filler_canonical() {
        let fmt = NalFormat { len_size: 1, hevc: false };
        let mut b = Budget::new(1 << 20);
        // Unspecified type 24, non-canonical filler, canonical filler, SPS.
        let s = [3, 0x18, b'h', b'i', 3, 0x0C, 0x41, 0x80, 3, 0x0C, 0xFF, 0x80, 2, 0x67, 0x42];
        let got = nals_to_scrub(&s, fmt, &mut b).unwrap();
        assert_eq!(got, vec![(1..4, "mp4 non-allowlisted NAL unit"), (5..8, "mp4 non-allowlisted NAL unit")]);
        let mut nal = [0x18, b'h', b'i'];
        to_filler(&mut nal, false);
        assert!(is_canonical_filler(&nal, false));
        let mut h = [48 << 1, 0x01, 7, 7];
        assert!(!nal_allowed(&h, true));
        to_filler(&mut h, true);
        assert!(is_canonical_filler(&h, true) && nal_verdict(&h, true).is_none());
    }

    #[test]
    fn audio_specific_config() {
        assert_eq!(check_audio_specific_config(&[0x12, 0x10]), Ok(())); // AAC-LC 44.1k stereo
        assert_eq!(check_audio_specific_config(&[0x2B, 0x92, 0x08, 0x00]), Ok(())); // HE-AAC 22.05k stereo, ext 44.1k, LC core
        assert_eq!(check_audio_specific_config(&[0x12, 0x00]), Err(MediaError::UnsupportedFeature("AAC program config element")));
        assert_eq!(check_audio_specific_config(&[0x0A, 0x10]), Err(MediaError::UnsupportedFeature("AAC object type not on the allowlist")));
        assert!(matches!(check_audio_specific_config(&[0x12]), Err(MediaError::Malformed(_))));
        assert!(check_audio_specific_config(&[0x12, 0x10, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }
}
