use agora_media::Limits;

/// Small limits so the fuzzer explores parsers rather than spending time on huge allocations.
pub fn small_limits() -> Limits {
    Limits { max_input_bytes: 1 << 20, max_pixels: 1 << 18, max_dim: 2048, max_frames: 16, max_alloc: 64 << 20 }
}
