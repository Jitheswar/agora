//! Sandboxed media worker. See `agora_media::sandboxed` for the protocol.
//!
//! The process locks itself down (no-new-privs, rlimits, Landlock, seccomp) *before* reading
//! any input, then performs exactly one operation and exits.
//!
//! Because `RLIMIT_FSIZE` is 0, stdout and stderr must be pipes or character devices (as set up by
//! `agora_media::sandboxed`): writing to a regular file raises SIGXFSZ and kills the worker.

#[cfg(not(target_os = "linux"))]
compile_error!("agora-media-worker relies on Linux seccomp and Landlock");

use std::io::{Read, Write};
use std::process::ExitCode;

use agora_media::lockdown::lockdown;
use agora_media::sandbox_wire::{encode_error, encode_sanitized};
use agora_media::{check_clean, perceptual_hash, sanitize, sniff, Limits, MediaError, SanitizeOpts};

/// Exit code when the sandbox cannot be established (sysexits EX_SOFTWARE).
const EXIT_LOCKDOWN_FAILED: u8 = 70;

fn main() -> ExitCode {
    match lockdown() {
        Ok(report) => {
            let _ = writeln!(std::io::stderr(), "agora-media-worker: lockdown {report}");
        }
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "agora-media-worker: lockdown failed: {e}");
            let _ = std::io::stdout().write_all(&encode_error(&e));
            return ExitCode::from(EXIT_LOCKDOWN_FAILED);
        }
    }
    let response = handle();
    let mut out = std::io::stdout().lock();
    if out.write_all(&response).and_then(|_| out.flush()).is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn handle() -> Vec<u8> {
    let limits = Limits::default();
    let mut req = Vec::new();
    // Header (5 bytes) + payload; read one byte past the limit to detect oversize input.
    let cap = limits.max_input_bytes + 5 + 1;
    if let Err(e) = std::io::stdin().lock().take(cap).read_to_end(&mut req) {
        return encode_error(&MediaError::Sandbox(format!("reading request: {e}")));
    }
    if req.len() < 5 {
        return encode_error(&MediaError::Sandbox("short request".into()));
    }
    let (op, dim) = (req[0], u32::from_be_bytes([req[1], req[2], req[3], req[4]]));
    let payload = &req[5..];
    if payload.len() as u64 > limits.max_input_bytes {
        return encode_error(&MediaError::TooLarge);
    }
    let max_output_dim = (dim != 0).then_some(dim);
    let result = match op {
        1 | 2 => sanitize(payload, &limits, SanitizeOpts { unlink: op == 2, max_output_dim, strip_audio: false }).map(|s| encode_sanitized(&s)),
        // Flags byte first: bit 0 unlink, bit 1 strip_audio; other bits must be zero.
        5 => match payload.split_first() {
            Some((&flags, media)) if flags & !0b11 == 0 => {
                let opts = SanitizeOpts { unlink: flags & 1 != 0, max_output_dim, strip_audio: flags & 2 != 0 };
                sanitize(media, &limits, opts).map(|s| encode_sanitized(&s))
            }
            _ => Err(MediaError::Sandbox("bad sanitize flags".into())),
        },
        3 => perceptual_hash(payload, &limits).map(|h| {
            let mut v = vec![0u8];
            v.extend_from_slice(&h.to_be_bytes());
            v
        }),
        4 => sniff(payload).ok_or(MediaError::Unsupported).and_then(|k| check_clean(payload, k)).map(|()| vec![0u8]),
        0xEE => Ok(selftest_escape()),
        _ => Err(MediaError::Sandbox(format!("unknown op {op}"))),
    };
    result.unwrap_or_else(|e| encode_error(&e))
}

/// Try to break out of the sandbox. Under a working seccomp filter the first attempt kills the
/// process with SIGSYS; if every attempt merely fails, report that as an error; any success is
/// reported with status 0 so the caller can detect the broken sandbox.
fn selftest_escape() -> Vec<u8> {
    let mut log = String::new();
    match std::fs::read("/etc/hostname") {
        Ok(data) => {
            let mut v = vec![0u8];
            v.extend_from_slice(b"ESCAPED open: ");
            v.extend_from_slice(&data);
            return v;
        }
        Err(e) => log.push_str(&format!("open denied ({e}); ")),
    }
    match std::net::UdpSocket::bind("0.0.0.0:0") { // leak-check: allow (sandbox escape probe; must be denied)
        Ok(_) => return [&[0u8][..], b"ESCAPED socket"].concat(),
        Err(e) => log.push_str(&format!("socket denied ({e}); ")),
    }
    match std::process::Command::new("/bin/true").status() {
        Ok(_) => return [&[0u8][..], b"ESCAPED exec"].concat(),
        Err(e) => log.push_str(&format!("exec denied ({e})")),
    }
    encode_error(&MediaError::Sandbox(log))
}
