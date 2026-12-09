//! End-to-end tests of the sandboxed worker.
#![cfg(target_os = "linux")]

mod common;

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use agora_media::{check_clean, check_clean_with, sandboxed, worker_path, CheckOpts, MediaError, MediaKind, SanitizeOpts, WorkerOp, WorkerOutput};
use common::*;
use image::ImageFormat;

const WORKER: &str = env!("CARGO_BIN_EXE_agora-media-worker");
const T: Duration = Duration::from_secs(30);

fn worker() -> &'static Path {
    Path::new(WORKER)
}

fn sanitize_op() -> WorkerOp {
    WorkerOp::Sanitize { unlink: false, max_output_dim: None }
}

#[test]
fn sanitizes_fixtures_in_sandbox() {
    let fixtures: Vec<(Vec<u8>, MediaKind)> = vec![
        (jpeg_with_metadata(64, 48, 6), MediaKind::Jpeg),
        (png_with_metadata(64, 48), MediaKind::Png),
        (gif_with_metadata(3), MediaKind::Gif),
        (encode(&test_image(64, 48, 2), ImageFormat::WebP), MediaKind::Jpeg),
        (minimal_mp4(), MediaKind::Mp4),
    ];
    for (input, out_kind) in fixtures {
        let out = sandboxed(worker(), sanitize_op(), &input, T).unwrap();
        let WorkerOutput::Sanitized(s) = out else { panic!("unexpected {out:?}") };
        assert_eq!(s.kind, out_kind);
        check_clean(&s.bytes, s.kind).unwrap();
        assert_no_markers(&s.bytes);
        // The sandboxed result equals the in-process one (deterministic without unlink).
        let local = agora_media::sanitize(&input, &Default::default(), Default::default()).unwrap();
        assert_eq!(local, s);
    }
    let jpeg = sandboxed(worker(), sanitize_op(), &jpeg_with_metadata(64, 48, 6), T).unwrap();
    let WorkerOutput::Sanitized(s) = jpeg else { panic!() };
    assert_eq!((s.width, s.height), (48, 64));
}

#[test]
fn sanitize_unlink_and_resize_in_sandbox() {
    let input = png_with_metadata(200, 100);
    let op = WorkerOp::Sanitize { unlink: true, max_output_dim: Some(50) };
    let (WorkerOutput::Sanitized(a), WorkerOutput::Sanitized(b)) = (sandboxed(worker(), op, &input, T).unwrap(), sandboxed(worker(), op, &input, T).unwrap()) else {
        panic!()
    };
    assert_eq!((a.width, a.height), (50, 25));
    assert_ne!(a.bytes, b.bytes);
}

#[test]
fn phash_and_check_clean_in_sandbox() {
    let png = encode(&test_image(128, 96, 0), ImageFormat::Png);
    let WorkerOutput::PerceptualHash(h) = sandboxed(worker(), WorkerOp::PerceptualHash, &png, T).unwrap() else { panic!() };
    assert_eq!(h, agora_media::perceptual_hash(&png, &Default::default()).unwrap());
    assert_eq!(sandboxed(worker(), WorkerOp::CheckClean, &png, T).unwrap(), WorkerOutput::Clean);
    assert_eq!(sandboxed(worker(), WorkerOp::CheckClean, &png_with_metadata(8, 8), T), Err(MediaError::MetadataPresent("PNG tEXt chunk")));
    assert_eq!(sandboxed(worker(), WorkerOp::CheckClean, b"garbage", T), Err(MediaError::Unsupported));
    assert!(matches!(sandboxed(worker(), WorkerOp::PerceptualHash, &minimal_mp4(), T), Err(MediaError::Unsupported)));
    // UnsupportedFeature reasons survive the worker protocol.
    // (minimal_mp4 ends in a to-end-of-file box, so insert the moof right after ftyp.)
    let mut fragmented = minimal_mp4();
    let ftyp_len = u32::from_be_bytes(fragmented[..4].try_into().unwrap()) as usize;
    fragmented.splice(ftyp_len..ftyp_len, mp4_box(b"moof", &[]));
    assert_eq!(sandboxed(worker(), WorkerOp::CheckClean, &fragmented, T), Err(MediaError::UnsupportedFeature("fragmented mp4 (moof)")));
}

#[test]
fn selftest_escape_is_blocked() {
    let hostname = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
    let res = sandboxed(worker(), WorkerOp::SelftestEscape, &[], T);
    match &res {
        Err(MediaError::Sandbox(msg)) => {
            assert!(!msg.contains("ESCAPED"), "{msg}");
            if !hostname.trim().is_empty() {
                assert!(!msg.contains(hostname.trim()), "hostname leaked: {msg}");
            }
            // With the seccomp filter in place the very first attempt (openat) is fatal.
            assert!(msg.contains("signal 31"), "expected SIGSYS, got {msg}");
        }
        other => panic!("sandbox escape not blocked: {other:?}"),
    }
}

#[test]
fn lockdown_report_and_raw_protocol() {
    // Drive the worker by hand to read its stderr report.
    let mut child = Command::new(WORKER)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut req = vec![4u8, 0, 0, 0, 0];
    req.extend_from_slice(&encode(&test_image(8, 8, 0), ImageFormat::Png));
    child.stdin.take().unwrap().write_all(&req).unwrap();
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(out, [0u8]);
    assert!(err.contains("lockdown"), "{err}");
    let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    if lsm.contains("landlock") {
        assert!(err.contains("landlock=FullyEnforced"), "{err}");
    } else {
        eprintln!("landlock not enabled on this kernel: {err}");
    }
}

#[test]
fn decompression_bomb_in_sandbox() {
    let t = Instant::now();
    assert_eq!(sandboxed(worker(), sanitize_op(), &png_bomb(100_000, 100_000), T), Err(MediaError::LimitExceeded));
    assert_eq!(sandboxed(worker(), WorkerOp::PerceptualHash, &png_bomb(6000, 7000), T), Err(MediaError::LimitExceeded));
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[test]
fn malformed_and_oversized_inputs() {
    assert!(matches!(sandboxed(worker(), sanitize_op(), b"\x89PNG\r\n\x1a\nnot really", T), Err(MediaError::Malformed(_))));
    assert_eq!(sandboxed(worker(), sanitize_op(), &[], T), Err(MediaError::Unsupported));
    let big = vec![0u8; 50 * 1024 * 1024 + 1];
    assert_eq!(sandboxed(worker(), sanitize_op(), &big, T), Err(MediaError::TooLarge));
}

#[test]
fn large_image_and_timeout() {
    // Exercises big allocations (mmap/mremap paths) under the seccomp filter.
    let big = encode(&test_image(3000, 2000, 1), ImageFormat::Png);
    let WorkerOutput::Sanitized(s) = sandboxed(worker(), WorkerOp::Sanitize { unlink: true, max_output_dim: Some(1024) }, &big, T).unwrap() else {
        panic!()
    };
    assert_eq!((s.width, s.height), (1024, 683));
    assert_eq!(sandboxed(worker(), sanitize_op(), &big, Duration::from_millis(1)), Err(MediaError::Timeout));
}

#[test]
fn ffmpeg_mp4_in_sandbox() {
    let dir = scratch_dir("sandbox-ffmpeg");
    let Some(input) = ffmpeg_mp4(&dir) else { return };
    let WorkerOutput::Sanitized(s) = sandboxed(worker(), sanitize_op(), &input, T).unwrap() else { panic!() };
    assert_eq!(s.bytes.len(), input.len());
    check_clean(&s.bytes, MediaKind::Mp4).unwrap();
    assert!(!contains(&s.bytes, "SECRET_TITLE"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn worker_path_is_found() {
    let p = worker_path().unwrap();
    assert!(p.ends_with("agora-media-worker"));
    assert!(sandboxed(&p, WorkerOp::CheckClean, &encode(&test_image(4, 4, 0), ImageFormat::Png), T).is_ok());
    assert!(matches!(sandboxed(Path::new("/nonexistent/worker"), WorkerOp::CheckClean, &[], T), Err(MediaError::Sandbox(_))));
}

#[test]
fn strip_audio_in_sandbox() {
    let dir = scratch_dir("sandbox-strip-audio");
    let Some(input) = ffmpeg_av_mp4(&dir) else { return };
    let no_audio = CheckOpts { require_no_audio: true };
    let strip = WorkerOp::SanitizeWith(SanitizeOpts { strip_audio: true, ..SanitizeOpts::default() });
    let WorkerOutput::Sanitized(s) = sandboxed(worker(), strip, &input, T).unwrap() else { panic!() };
    assert_eq!((s.kind, s.bytes.len()), (MediaKind::Mp4, input.len()));
    check_clean_with(&s.bytes, MediaKind::Mp4, &no_audio).unwrap();
    // Same bytes as in-process.
    let local = agora_media::sanitize(&input, &agora_media::Limits::default(), SanitizeOpts { strip_audio: true, ..SanitizeOpts::default() }).unwrap();
    assert_eq!(local.bytes, s.bytes);
    // SanitizeWith without strip_audio, and the legacy op, keep the audio track.
    let keep = WorkerOp::SanitizeWith(SanitizeOpts::default());
    let WorkerOutput::Sanitized(k) = sandboxed(worker(), keep, &input, T).unwrap() else { panic!() };
    let WorkerOutput::Sanitized(legacy) = sandboxed(worker(), sanitize_op(), &input, T).unwrap() else { panic!() };
    assert_eq!(k.bytes, legacy.bytes);
    check_clean(&k.bytes, MediaKind::Mp4).unwrap();
    assert_eq!(check_clean_with(&k.bytes, MediaKind::Mp4, &no_audio), Err(MediaError::MetadataPresent("mp4 audio track present")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sanitize_with_flags_are_validated_by_the_worker() {
    // Raw request: op 5, dim 0, flags byte with an unknown bit set.
    let mut child = Command::new(worker()).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let mut req = vec![5u8, 0, 0, 0, 0, 0x80];
    req.extend(minimal_mp4());
    child.stdin.take().unwrap().write_all(&req).unwrap();
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    child.wait().unwrap();
    assert_eq!(out.first(), Some(&7), "sandbox/protocol error status");
}
