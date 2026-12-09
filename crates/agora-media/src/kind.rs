/// Media formats understood by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MediaKind {
    /// PNG (still; APNG animation is not preserved).
    Png,
    /// Baseline or progressive JPEG.
    Jpeg,
    /// GIF87a / GIF89a, possibly animated.
    Gif,
    /// WebP (input only: sanitize converts it to JPEG or PNG).
    Webp,
    /// ISO base media file (MP4 / MOV / M4V with an `ftyp` box).
    Mp4,
}

impl MediaKind {
    /// The canonical MIME type.
    pub fn mime(&self) -> &'static str {
        match self {
            MediaKind::Png => "image/png",
            MediaKind::Jpeg => "image/jpeg",
            MediaKind::Gif => "image/gif",
            MediaKind::Webp => "image/webp",
            MediaKind::Mp4 => "video/mp4",
        }
    }

    /// Stable numeric code used by the worker protocol.
    pub(crate) fn code(self) -> u8 {
        match self {
            MediaKind::Png => 1,
            MediaKind::Jpeg => 2,
            MediaKind::Gif => 3,
            MediaKind::Webp => 4,
            MediaKind::Mp4 => 5,
        }
    }

    pub(crate) fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => MediaKind::Png,
            2 => MediaKind::Jpeg,
            3 => MediaKind::Gif,
            4 => MediaKind::Webp,
            5 => MediaKind::Mp4,
            _ => return None,
        })
    }
}

/// Identify a media format from its leading magic bytes only (never trusts extensions or MIME).
pub fn sniff(bytes: &[u8]) -> Option<MediaKind> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(MediaKind::Png)
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(MediaKind::Jpeg)
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(MediaKind::Gif)
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some(MediaKind::Webp)
    } else if bytes.len() >= 8 && &bytes[4..8] == b"ftyp" {
        Some(MediaKind::Mp4)
    } else {
        None
    }
}
