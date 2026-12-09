/// Resource limits applied before and during decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum accepted input size in bytes (default 50 MiB).
    pub max_input_bytes: u64,
    /// Maximum `width * height` of an image or animation frame (default 40 Mpx).
    pub max_pixels: u64,
    /// Maximum width or height (default 8192).
    pub max_dim: u32,
    /// Maximum number of animation frames (default 500).
    pub max_frames: u32,
    /// Maximum bytes the decoders may allocate for pixel buffers (default 512 MiB). For
    /// animations this bounds the sum of all decoded frames.
    pub max_alloc: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_input_bytes: 50 * 1024 * 1024,
            max_pixels: 40_000_000,
            max_dim: 8192,
            max_frames: 500,
            max_alloc: 512 * 1024 * 1024,
        }
    }
}

impl Limits {
    pub(crate) fn to_image(self) -> image::Limits {
        let mut l = image::Limits::default();
        l.max_image_width = Some(self.max_dim);
        l.max_image_height = Some(self.max_dim);
        l.max_alloc = Some(self.max_alloc);
        l
    }

    /// Checks image dimensions against the limits; `bytes_per_px` is used for the allocation check.
    pub(crate) fn check_dims(&self, w: u32, h: u32, bytes_per_px: u64) -> Result<(), crate::MediaError> {
        let px = u64::from(w) * u64::from(h);
        if w == 0 || h == 0 {
            return Err(crate::MediaError::malformed("zero image dimension"));
        }
        if w > self.max_dim || h > self.max_dim || px > self.max_pixels || px.saturating_mul(bytes_per_px) > self.max_alloc {
            return Err(crate::MediaError::LimitExceeded);
        }
        Ok(())
    }
}
