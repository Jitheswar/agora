//! Client side of the sandboxed decode worker (`agora-media-worker`).
//!
//! # Wire protocol
//!
//! Request (worker stdin): `op: u8`, `max_output_dim: u32 BE` (0 = none), payload bytes to EOF.
//!
//! | op     | meaning                    | success payload                              |
//! |--------|----------------------------|----------------------------------------------|
//! | `1`    | sanitize                   | `kind: u8`, `width: u32 BE`, `height: u32 BE`, bytes |
//! | `2`    | sanitize + unlink          | same as 1                                    |
//! | `3`    | perceptual hash            | `u64 BE`                                     |
//! | `4`    | check_clean (kind sniffed) | empty                                        |
//! | `5`    | sanitize with flags: the payload starts with a flags byte (bit 0 unlink, bit 1 strip_audio, others 0) | same as 1 |
//! | `0xEE` | selftest: try to escape    | never succeeds on a working sandbox          |
//!
//! Response (worker stdout): `status: u8` (0 = ok), then the success payload, or for errors a
//! UTF-8 message. Error status codes: 1 too large, 2 unsupported, 3 malformed, 4 limit exceeded,
//! 5 metadata present, 6 encode error, 7 sandbox/protocol error.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{MediaError, MediaKind, SanitizeOpts, Sanitized};

/// Maximum number of bytes accepted from the worker's stdout.
pub const MAX_WORKER_OUTPUT: u64 = 256 * 1024 * 1024;

/// Operation requested from the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerOp {
    /// [`crate::sanitize`] with the given options.
    Sanitize {
        /// See [`crate::SanitizeOpts::unlink`].
        unlink: bool,
        /// See [`crate::SanitizeOpts::max_output_dim`].
        max_output_dim: Option<u32>,
    },
    /// [`crate::sanitize`] with the full [`SanitizeOpts`] (including
    /// [`SanitizeOpts::strip_audio`]). Uses op `5`; [`WorkerOp::Sanitize`] keeps ops `1`/`2`.
    SanitizeWith(SanitizeOpts),
    /// [`crate::perceptual_hash`].
    PerceptualHash,
    /// [`crate::check_clean`] with the kind sniffed from the payload.
    CheckClean,
    /// Ask the worker to try to break out of its sandbox (open a file, create a socket, exec).
    /// Used by tests; a correctly sandboxed worker is killed or reports failure.
    SelftestEscape,
}

impl WorkerOp {
    fn header(self) -> Vec<u8> {
        let (op, dim) = match self {
            WorkerOp::SanitizeWith(o) => (5, o.max_output_dim.unwrap_or(0)),
            WorkerOp::Sanitize { unlink: false, max_output_dim } => (1u8, max_output_dim.unwrap_or(0)),
            WorkerOp::Sanitize { unlink: true, max_output_dim } => (2, max_output_dim.unwrap_or(0)),
            WorkerOp::PerceptualHash => (3, 0),
            WorkerOp::CheckClean => (4, 0),
            WorkerOp::SelftestEscape => (0xEE, 0),
        };
        let d = dim.to_be_bytes();
        let mut h = vec![op, d[0], d[1], d[2], d[3]];
        if let WorkerOp::SanitizeWith(o) = self {
            h.push(u8::from(o.unlink) | (u8::from(o.strip_audio) << 1));
        }
        h
    }
}

/// Successful worker result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerOutput {
    /// Result of [`WorkerOp::Sanitize`] / [`WorkerOp::SanitizeWith`].
    Sanitized(Sanitized),
    /// Result of [`WorkerOp::PerceptualHash`].
    PerceptualHash(u64),
    /// [`WorkerOp::CheckClean`] found no metadata.
    Clean,
    /// Raw success payload of [`WorkerOp::SelftestEscape`]; receiving this means the sandbox
    /// is broken.
    Escaped(Vec<u8>),
}

/// Error status codes of the worker protocol.
pub(crate) mod status {
    pub const OK: u8 = 0;
    pub const TOO_LARGE: u8 = 1;
    pub const UNSUPPORTED: u8 = 2;
    pub const MALFORMED: u8 = 3;
    pub const LIMIT: u8 = 4;
    pub const METADATA: u8 = 5;
    pub const ENCODE: u8 = 6;
    pub const SANDBOX: u8 = 7;
    pub const UNSUPPORTED_FEATURE: u8 = 8;
}

/// Encode an error as a worker response (status byte + message).
#[doc(hidden)]
pub fn encode_error(e: &MediaError) -> Vec<u8> {
    let (code, msg): (u8, &str) = match e {
        MediaError::TooLarge => (status::TOO_LARGE, ""),
        MediaError::Unsupported => (status::UNSUPPORTED, ""),
        MediaError::UnsupportedFeature(m) => (status::UNSUPPORTED_FEATURE, m),
        MediaError::Malformed(m) => (status::MALFORMED, m),
        MediaError::LimitExceeded => (status::LIMIT, ""),
        MediaError::MetadataPresent(m) => (status::METADATA, m),
        MediaError::Encode(m) => (status::ENCODE, m),
        MediaError::Sandbox(m) => (status::SANDBOX, m),
        MediaError::Timeout => (status::SANDBOX, "timeout"),
    };
    let mut v = Vec::with_capacity(1 + msg.len());
    v.push(code);
    v.extend_from_slice(msg.as_bytes());
    v
}

/// Encode a successful sanitize result as a worker response.
#[doc(hidden)]
pub fn encode_sanitized(s: &Sanitized) -> Vec<u8> {
    let mut v = Vec::with_capacity(10 + s.bytes.len());
    v.push(status::OK);
    v.push(s.kind.code());
    v.extend_from_slice(&s.width.to_be_bytes());
    v.extend_from_slice(&s.height.to_be_bytes());
    v.extend_from_slice(&s.bytes);
    v
}

/// Map a worker-reported metadata reason back to a static string.
fn metadata_reason(msg: &str) -> &'static str {
    crate::clean::METADATA_REASONS.iter().copied().find(|r| *r == msg).unwrap_or("metadata (reported by worker)")
}

fn decode_response(op: WorkerOp, out: &[u8]) -> Result<WorkerOutput, MediaError> {
    let (&code, rest) = out.split_first().ok_or_else(|| MediaError::Sandbox("worker produced no output".into()))?;
    let msg = || String::from_utf8_lossy(rest).into_owned();
    match code {
        status::OK => {}
        status::TOO_LARGE => return Err(MediaError::TooLarge),
        status::UNSUPPORTED => return Err(MediaError::Unsupported),
        status::UNSUPPORTED_FEATURE => {
            let m = msg();
            return Err(MediaError::UnsupportedFeature(
                crate::mp4::UNSUPPORTED_REASONS.iter().copied().find(|r| *r == m).unwrap_or("unsupported feature (reported by worker)"),
            ));
        }
        status::MALFORMED => return Err(MediaError::Malformed(msg())),
        status::LIMIT => return Err(MediaError::LimitExceeded),
        status::METADATA => return Err(MediaError::MetadataPresent(metadata_reason(&msg()))),
        status::ENCODE => return Err(MediaError::Encode(msg())),
        _ => return Err(MediaError::Sandbox(msg())),
    }
    let bad = || MediaError::Sandbox("malformed worker response".into());
    match op {
        WorkerOp::Sanitize { .. } | WorkerOp::SanitizeWith(_) => {
            if rest.len() < 9 {
                return Err(bad());
            }
            let kind = MediaKind::from_code(rest[0]).ok_or_else(bad)?;
            let width = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]);
            let height = u32::from_be_bytes([rest[5], rest[6], rest[7], rest[8]]);
            Ok(WorkerOutput::Sanitized(Sanitized { bytes: rest[9..].to_vec(), kind, width, height }))
        }
        WorkerOp::PerceptualHash => {
            let b: [u8; 8] = rest.try_into().map_err(|_| bad())?;
            Ok(WorkerOutput::PerceptualHash(u64::from_be_bytes(b)))
        }
        WorkerOp::CheckClean if rest.is_empty() => Ok(WorkerOutput::Clean),
        WorkerOp::CheckClean => Err(bad()),
        WorkerOp::SelftestEscape => Ok(WorkerOutput::Escaped(rest.to_vec())),
    }
}

/// Run `op` on `bytes` inside a fresh, locked-down `agora-media-worker` process.
///
/// The worker is started with an empty environment, `/` as working directory, piped
/// stdin/stdout and stderr discarded. The request is written from a separate thread while stdout
/// is read (capped at [`MAX_WORKER_OUTPUT`]) so neither side can deadlock. If the worker has not
/// exited after `timeout` it is killed and [`MediaError::Timeout`] is returned; a worker
/// terminated by a signal (seccomp violation `SIGSYS`, `SIGXCPU`, `SIGKILL`, an abort on
/// out-of-memory, …) yields [`MediaError::Sandbox`].
pub fn sandboxed(worker_path: &Path, op: WorkerOp, bytes: &[u8], timeout: Duration) -> Result<WorkerOutput, MediaError> {
    let sandbox_err = |what: &str, e: std::io::Error| MediaError::Sandbox(format!("{what}: {e}"));
    let mut child = Command::new(worker_path)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| sandbox_err("cannot spawn worker", e))?;
    let (mut stdin, stdout) = match (child.stdin.take(), child.stdout.take()) {
        (Some(i), Some(o)) => (i, o),
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(MediaError::Sandbox("worker pipes unavailable".into()));
        }
    };
    let deadline = Instant::now() + timeout;
    let result = std::thread::scope(|s| {
        let writer = s.spawn(move || {
            // The worker may legitimately stop reading early (error, kill): ignore EPIPE.
            let _ = stdin.write_all(&op.header()).and_then(|_| stdin.write_all(bytes));
            drop(stdin);
        });
        let reader = s.spawn(move || {
            let mut out = Vec::new();
            let r = stdout.take(MAX_WORKER_OUTPUT + 1).read_to_end(&mut out);
            r.map(|_| out)
        });
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Ok(st),
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(MediaError::Timeout);
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(2)),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(sandbox_err("waiting for worker", e));
                }
            }
        };
        let _ = writer.join();
        let out = reader.join().map_err(|_| MediaError::Sandbox("reader thread panicked".into()))?;
        Ok::<_, MediaError>((status?, out))
    });
    let (status, out) = result?;
    let out = out.map_err(|e| sandbox_err("reading worker output", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return Err(MediaError::Sandbox(format!("worker killed by signal {sig}")));
        }
    }
    if out.len() as u64 > MAX_WORKER_OUTPUT {
        return Err(MediaError::Sandbox("worker output too large".into()));
    }
    if !status.success() {
        return Err(MediaError::Sandbox(format!("worker exited with {status}: {}", String::from_utf8_lossy(out.get(1..).unwrap_or_default()))));
    }
    decode_response(op, &out)
}

/// Locate the `agora-media-worker` binary next to the current executable, or in one of its
/// ancestor directories (at most four levels up), which covers test binaries living in
/// `target/<profile>/deps` or in Cargo's per-package build directories.
pub fn worker_path() -> Result<PathBuf, MediaError> {
    let exe = std::env::current_exe().map_err(|e| MediaError::Sandbox(format!("current_exe: {e}")))?;
    let name = format!("agora-media-worker{}", std::env::consts::EXE_SUFFIX);
    let dir = exe.parent().ok_or_else(|| MediaError::Sandbox("executable has no parent directory".into()))?;
    let found = dir.ancestors().take(5).map(|d| d.join(&name)).find(|p| p.is_file());
    found.ok_or_else(|| MediaError::Sandbox("agora-media-worker binary not found".into()))
}
