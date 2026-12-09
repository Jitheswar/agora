//! Privacy-preserving, hardened media handling for Agora.
//!
//! This crate is used in two places:
//!
//! * **Clients**, *before* upload: [`sanitize`] re-encodes images from raw pixels (so EXIF/GPS,
//!   XMP, ICC, IPTC, comments, text chunks and timestamps are gone by construction) and blanks
//!   metadata boxes / timestamps in MP4 files in place. With [`SanitizeOpts::unlink`] the output
//!   is additionally perturbed with OS randomness so that two personas uploading the same picture
//!   do not produce the same content hash.
//! * **Servers**, when screening uploads: [`check_clean`] is a cheap structural parse (no pixel
//!   decoding) that rejects files still carrying metadata, and [`perceptual_hash`] provides a
//!   pHash for near-duplicate detection.
//!
//! Decoding attacker-controlled media is risky, so the decoding paths are meant to run inside the
//! `agora-media-worker` binary through [`sandboxed`]: a short-lived process that locks itself
//! down (no-new-privs, rlimits, Landlock with no filesystem/network access, seccomp-bpf allowlist)
//! before it reads a single byte of input. The in-process functions are still bounds-checked and
//! resource-limited ([`Limits`]) and are fuzzed, but the process boundary is the real security
//! boundary.

#![forbid(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

mod clean;
mod error;
mod kind;
mod limits;
pub mod mp4;
mod phash;
mod raster;
mod sandbox;
#[cfg(target_os = "linux")]
pub mod lockdown;

pub use clean::{check_clean, check_clean_with, CheckOpts};
pub use error::MediaError;
pub use kind::{sniff, MediaKind};
pub use limits::Limits;
pub use phash::{hamming, perceptual_hash};
pub use sandbox::{sandboxed, worker_path, WorkerOp, WorkerOutput, MAX_WORKER_OUTPUT};

/// Response encoding shared with the `agora-media-worker` binary (not a stable API).
#[doc(hidden)]
pub mod sandbox_wire {
    pub use crate::sandbox::{encode_error, encode_sanitized};
}

/// Options for [`sanitize`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SanitizeOpts {
    /// Perturb the output with OS randomness so that sanitizing the same input twice yields
    /// different bytes (and therefore different SHA-256 / content addresses).
    ///
    /// This defeats *exact* cross-persona linkage through content-addressed storage. It does
    /// **not** defeat perceptual matching: the perturbation is deliberately imperceptible, so
    /// perceptual hashes of the two outputs stay (nearly) identical. Has no effect on MP4.
    pub unlink: bool,
    /// Downscale images so that neither dimension exceeds this value (aspect ratio preserved).
    /// Ignored for MP4.
    pub max_output_dim: Option<u32>,
    /// MP4 only: remove every audio track (see [`mp4::Mp4Options::strip_audio`]). The output then
    /// passes [`check_clean_with`] with [`CheckOpts::require_no_audio`]. Ignored for images.
    pub strip_audio: bool,
}

/// Result of [`sanitize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sanitized {
    /// The sanitized file.
    pub bytes: Vec<u8>,
    /// Format of [`Sanitized::bytes`] (may differ from the input, e.g. WebP becomes JPEG/PNG).
    pub kind: MediaKind,
    /// Width in pixels (for MP4: from the first video track header, 0 if absent).
    pub width: u32,
    /// Height in pixels (for MP4: from the first video track header, 0 if absent).
    pub height: u32,
}

/// Strip all metadata from a media file.
///
/// * PNG → PNG, JPEG → JPEG (quality 85), WebP → JPEG (or PNG if it has alpha), GIF → GIF (all
///   frames and delays kept, frame count capped by [`Limits::max_frames`]). Images are decoded and
///   re-encoded from pixels, so no ancillary data can survive. The EXIF orientation (JPEG/PNG/WebP)
///   is applied to the pixels before the EXIF block is discarded, so photos keep their upright
///   orientation.
/// * MP4/MOV: every box outside a playback allowlist is overwritten in place by a zero-filled
///   `free` box of the same size, and timestamps, vendor/name fields and trailing bytes of the
///   allowed boxes are zeroed; SEI (and other non-allowlisted) NAL units in
///   H.264/HEVC video become filler NAL units of the same size, and the samples of
///   non-audio/video tracks (GPS telemetry, subtitles, timecode, …) and unreferenced `mdat` bytes
///   are zeroed. Nothing is moved, so offsets stay valid and the output has exactly the input's
///   length. Only H.264/HEVC video and AAC audio are accepted; other codecs, encryption, external
///   data references and fragmented MP4 fail with [`MediaError::UnsupportedFeature`]. With
///   [`SanitizeOpts::strip_audio`] every audio track is removed as well. See [`mp4`].
///
/// The output always passes [`check_clean`].
pub fn sanitize(bytes: &[u8], limits: &Limits, opts: SanitizeOpts) -> Result<Sanitized, MediaError> {
    if bytes.len() as u64 > limits.max_input_bytes {
        return Err(MediaError::TooLarge);
    }
    let kind = sniff(bytes).ok_or(MediaError::Unsupported)?;
    match kind {
        MediaKind::Mp4 => {
            let out = mp4::sanitize_with(bytes, &mp4::Mp4Options { strip_audio: opts.strip_audio })?;
            Ok(Sanitized { bytes: out.bytes, kind: MediaKind::Mp4, width: out.width, height: out.height })
        }
        _ => raster::sanitize(bytes, kind, limits, opts),
    }
}
