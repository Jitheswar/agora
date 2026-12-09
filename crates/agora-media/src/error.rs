use thiserror::Error;

/// Errors produced by media handling.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MediaError {
    /// The input exceeds [`crate::Limits::max_input_bytes`].
    #[error("input too large")]
    TooLarge,
    /// The format is not recognised or not supported for this operation.
    #[error("unsupported media format")]
    Unsupported,
    /// The format is supported in general, but this file uses a feature that is not on the
    /// allowlist (e.g. an MP4 codec whose in-band metadata cannot be scrubbed, encryption,
    /// external data references, fragmented MP4).
    #[error("unsupported media feature: {0}")]
    UnsupportedFeature(&'static str),
    /// The input is structurally invalid.
    #[error("malformed media: {0}")]
    Malformed(String),
    /// Decoding would exceed a resource limit (dimensions, pixels, frames, memory).
    #[error("resource limit exceeded")]
    LimitExceeded,
    /// The file still carries metadata (server-side screening via [`crate::check_clean`]).
    #[error("metadata present: {0}")]
    MetadataPresent(&'static str),
    /// Re-encoding the sanitized pixels failed.
    #[error("encoding failed: {0}")]
    Encode(String),
    /// The sandboxed worker could not be run or misbehaved (e.g. was killed by a signal).
    #[error("sandbox failure: {0}")]
    Sandbox(String),
    /// The sandboxed worker did not finish in time and was killed.
    #[error("sandboxed worker timed out")]
    Timeout,
}

impl MediaError {
    pub(crate) fn malformed(msg: impl Into<String>) -> Self {
        MediaError::Malformed(msg.into())
    }
}

impl From<image::ImageError> for MediaError {
    fn from(e: image::ImageError) -> Self {
        use image::ImageError as E;
        match e {
            E::Limits(_) => MediaError::LimitExceeded,
            E::Unsupported(_) => MediaError::Unsupported,
            E::Encoding(e) => MediaError::Encode(e.to_string()),
            E::Decoding(e) => MediaError::Malformed(e.to_string()),
            E::Parameter(e) => MediaError::Malformed(e.to_string()),
            E::IoError(e) => MediaError::Malformed(e.to_string()),
        }
    }
}
