//! Cheap server-side screening for leftover metadata (structure only, no pixel decoding).

use crate::{mp4, sniff, MediaError, MediaKind};

/// Reject files that still carry metadata. Performs only a structural parse (no pixel decoding),
/// so it is cheap enough to run on every upload.
///
/// * JPEG: any APP1..APP15 segment (Exif, XMP, ICC, IPTC, …), COM segments, APP0 other than a
///   thumbnail-less JFIF header, and data after EOI are rejected.
/// * PNG: only an allowlist of rendering chunks is accepted (`IHDR PLTE IDAT IEND tRNS gAMA cHRM
///   sRGB sBIT bKGD pHYs hIST cICP`); text, `eXIf`, `tIME`, `iCCP` and unknown/private chunks
///   are rejected, as are CRC errors and data after `IEND`.
/// * GIF: comment and plain-text extensions, application extensions other than a bare
///   `NETSCAPE2.0`/`ANIMEXTS1.0` loop count, unknown extensions and data after the trailer.
/// * MP4: any box outside the allowlist in [`crate::mp4`] (`udta`, `meta`, `uuid`, unknown boxes,
///   …), non-zero `mvhd`/`tkhd`/`mdhd` times, vendor/name fields or trailing bytes in allowlisted boxes,
///   non-zero `free`/`skip` padding, SEI and other non-allowlisted NAL units in H.264/HEVC video
///   samples, and non-zero
///   sample data or sample descriptions in tracks that are neither audio nor video (timed
///   metadata, subtitles, timecode, …) or in `mdat` bytes no track references. Codecs, encryption,
///   external data references and fragmented files outside the allowlist in [`crate::mp4`] fail
///   with [`MediaError::UnsupportedFeature`].
/// * WebP is never accepted (clients convert it during [`crate::sanitize`]).
///
/// `kind` must match the file's magic bytes.
pub fn check_clean(bytes: &[u8], kind: MediaKind) -> Result<(), MediaError> {
    check_clean_with(bytes, kind, &CheckOpts::default())
}

/// Options for [`check_clean_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CheckOpts {
    /// MP4: additionally reject files that still contain an audio track (for uploads made with
    /// [`crate::SanitizeOpts::strip_audio`]). Other kinds carry no audio and ignore this.
    pub require_no_audio: bool,
}

/// [`check_clean`] with options.
pub fn check_clean_with(bytes: &[u8], kind: MediaKind, opts: &CheckOpts) -> Result<(), MediaError> {
    if sniff(bytes) != Some(kind) {
        return Err(MediaError::malformed("content does not match declared media kind"));
    }
    match kind {
        MediaKind::Jpeg => check_jpeg(bytes),
        MediaKind::Png => check_png(bytes),
        MediaKind::Gif => check_gif(bytes),
        MediaKind::Mp4 => mp4::check_clean_with(bytes, &mp4::Mp4Options { strip_audio: opts.require_no_audio }),
        MediaKind::Webp => Err(MediaError::Unsupported),
    }
}

fn get(d: &[u8], at: usize) -> Result<u8, MediaError> {
    d.get(at).copied().ok_or_else(|| MediaError::malformed("unexpected end of file"))
}

fn be16(d: &[u8], at: usize) -> Result<usize, MediaError> {
    Ok(usize::from(get(d, at)?) << 8 | usize::from(get(d, at + 1)?))
}

fn check_jpeg(d: &[u8]) -> Result<(), MediaError> {
    // SOI verified by sniff.
    let mut pos = 2;
    loop {
        if get(d, pos)? != 0xFF {
            return Err(MediaError::malformed("expected JPEG marker"));
        }
        while get(d, pos)? == 0xFF {
            pos += 1; // fill bytes
        }
        let marker = get(d, pos)?;
        pos += 1;
        match marker {
            0xD9 => {
                return if pos == d.len() { Ok(()) } else { Err(MediaError::MetadataPresent("data after JPEG EOI")) };
            }
            0x01 | 0xD0..=0xD7 => continue,
            0x00 | 0xD8 => return Err(MediaError::malformed("unexpected JPEG marker")),
            _ => {}
        }
        let len = be16(d, pos)?;
        if len < 2 || pos + len > d.len() {
            return Err(MediaError::malformed("bad JPEG segment length"));
        }
        let seg = &d[pos + 2..pos + len];
        match marker {
            0xE0 => {
                // JFIF\0, version(2), units(1), density(4), thumbnail w/h (1 + 1), no thumbnail data.
                if seg.len() != 14 || &seg[..5] != b"JFIF\0" || seg[12] != 0 || seg[13] != 0 {
                    return Err(MediaError::MetadataPresent("JPEG APP0 extension or thumbnail"));
                }
            }
            0xE1 => return Err(MediaError::MetadataPresent("JPEG APP1 (Exif/XMP)")),
            0xE2 => return Err(MediaError::MetadataPresent("JPEG APP2 (ICC/FlashPix/MPF)")),
            0xED => return Err(MediaError::MetadataPresent("JPEG APP13 (IPTC/Photoshop)")),
            0xE3..=0xEF => return Err(MediaError::MetadataPresent("JPEG APPn segment")),
            0xFE => return Err(MediaError::MetadataPresent("JPEG comment")),
            _ => {}
        }
        pos += len;
        if marker == 0xDA {
            // Skip entropy-coded data up to the next real marker.
            loop {
                if get(d, pos)? == 0xFF {
                    match get(d, pos + 1)? {
                        0x00 | 0xD0..=0xD7 => pos += 2,
                        0xFF => pos += 1,
                        _ => break,
                    }
                } else {
                    pos += 1;
                }
            }
        }
    }
}

/// CRC-32 (IEEE 802.3) as used by PNG.
pub(crate) fn crc32(parts: &[&[u8]]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for part in parts {
        for &b in *part {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
            }
        }
    }
    !crc
}

fn check_png(d: &[u8]) -> Result<(), MediaError> {
    let mut pos = 8;
    let mut first = true;
    loop {
        let hdr = d.get(pos..pos + 8).ok_or_else(|| MediaError::malformed("truncated PNG chunk"))?;
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        if len > 0x7FFF_FFFF {
            return Err(MediaError::malformed("PNG chunk too long"));
        }
        let typ = &hdr[4..8];
        let data_end = (pos + 8).checked_add(len as usize).ok_or_else(|| MediaError::malformed("PNG chunk too long"))?;
        let crc_bytes = d.get(data_end..data_end + 4).ok_or_else(|| MediaError::malformed("truncated PNG chunk"))?;
        let crc = u32::from_be_bytes([crc_bytes[0], crc_bytes[1], crc_bytes[2], crc_bytes[3]]);
        if crc32(&[typ, &d[pos + 8..data_end]]) != crc {
            return Err(MediaError::malformed("PNG chunk CRC mismatch"));
        }
        if first && typ != b"IHDR" {
            return Err(MediaError::malformed("PNG does not start with IHDR"));
        }
        first = false;
        match typ {
            b"IHDR" | b"PLTE" | b"IDAT" | b"tRNS" | b"gAMA" | b"cHRM" | b"sRGB" | b"sBIT" | b"bKGD" | b"pHYs"
            | b"hIST" | b"cICP" => {}
            b"IEND" => {
                return if data_end + 4 == d.len() { Ok(()) } else { Err(MediaError::MetadataPresent("data after PNG IEND")) };
            }
            b"tEXt" => return Err(MediaError::MetadataPresent("PNG tEXt chunk")),
            b"zTXt" => return Err(MediaError::MetadataPresent("PNG zTXt chunk")),
            b"iTXt" => return Err(MediaError::MetadataPresent("PNG iTXt chunk")),
            b"eXIf" => return Err(MediaError::MetadataPresent("PNG eXIf chunk")),
            b"tIME" => return Err(MediaError::MetadataPresent("PNG tIME chunk")),
            b"iCCP" => return Err(MediaError::MetadataPresent("PNG iCCP chunk")),
            _ => return Err(MediaError::MetadataPresent("PNG non-allowlisted chunk")),
        }
        pos = data_end + 4;
    }
}

/// Skips a GIF data sub-block chain, returning the position after the terminator.
fn skip_sub_blocks(d: &[u8], mut pos: usize) -> Result<usize, MediaError> {
    loop {
        let n = usize::from(get(d, pos)?);
        pos += 1;
        if n == 0 {
            return Ok(pos);
        }
        if pos + n > d.len() {
            return Err(MediaError::malformed("truncated GIF sub-block"));
        }
        pos += n;
    }
}

fn color_table_len(packed: u8) -> usize {
    if packed & 0x80 != 0 {
        3 << ((packed & 7) + 1)
    } else {
        0
    }
}

fn check_gif(d: &[u8]) -> Result<(), MediaError> {
    // Header (6) + logical screen descriptor (7).
    let packed = get(d, 10)?;
    let mut pos = 13 + color_table_len(packed);
    loop {
        match get(d, pos)? {
            0x3B => {
                return if pos + 1 == d.len() { Ok(()) } else { Err(MediaError::MetadataPresent("data after GIF trailer")) };
            }
            0x2C => {
                let packed = get(d, pos + 9)?;
                pos += 10 + color_table_len(packed);
                get(d, pos)?; // LZW minimum code size
                pos = skip_sub_blocks(d, pos + 1)?;
            }
            0x21 => match get(d, pos + 1)? {
                0xF9 => pos = skip_sub_blocks(d, pos + 2)?,
                0xFE => return Err(MediaError::MetadataPresent("GIF comment extension")),
                0x01 => return Err(MediaError::MetadataPresent("GIF plain text extension")),
                0xFF => {
                    if get(d, pos + 2)? != 11 {
                        return Err(MediaError::malformed("bad GIF application extension"));
                    }
                    let id = d.get(pos + 3..pos + 14).ok_or_else(|| MediaError::malformed("truncated GIF extension"))?;
                    if id != b"NETSCAPE2.0" && id != b"ANIMEXTS1.0" {
                        return Err(MediaError::MetadataPresent("GIF application extension"));
                    }
                    // Exactly one loop-count sub-block: [3, 1, lo, hi] then the terminator.
                    let body = d.get(pos + 14..pos + 19).ok_or_else(|| MediaError::malformed("truncated GIF extension"))?;
                    if body[0] != 3 || body[1] != 1 || body[4] != 0 {
                        return Err(MediaError::MetadataPresent("GIF application extension payload"));
                    }
                    pos += 19;
                }
                _ => return Err(MediaError::MetadataPresent("GIF unknown extension")),
            },
            _ => return Err(MediaError::malformed("unexpected GIF block")),
        }
    }
}

/// Every reason string [`check_clean`] can report, used to map worker responses back to
/// `&'static str`.
pub(crate) const METADATA_REASONS: &[&str] = &[
    "data after JPEG EOI",
    "JPEG APP0 extension or thumbnail",
    "JPEG APP1 (Exif/XMP)",
    "JPEG APP2 (ICC/FlashPix/MPF)",
    "JPEG APP13 (IPTC/Photoshop)",
    "JPEG APPn segment",
    "JPEG comment",
    "data after PNG IEND",
    "PNG tEXt chunk",
    "PNG zTXt chunk",
    "PNG iTXt chunk",
    "PNG eXIf chunk",
    "PNG tIME chunk",
    "PNG iCCP chunk",
    "PNG non-allowlisted chunk",
    "data after GIF trailer",
    "GIF comment extension",
    "GIF plain text extension",
    "GIF application extension",
    "GIF application extension payload",
    "GIF unknown extension",
    "mp4 padding box with data",
    "mp4 creation/modification time",
    "mp4 udta box",
    "mp4 meta box",
    "mp4 uuid box",
    "mp4 metadata box",
    "mp4 SEI NAL unit",
    "mp4 non-AV track sample data",
    "mp4 non-AV sample description",
    "mp4 unreferenced mdat data",
    "mp4 non-allowlisted NAL unit",
    "mp4 non-allowlisted box",
    "mp4 vendor or name field",
    "mp4 trailing data in box",
    "mp4 audio track present",
];
