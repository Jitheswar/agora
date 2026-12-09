//! Sample-level MP4 scrubbing: SEI NAL units in H.264/HEVC video and non-audio/video tracks.

mod common;

use std::ops::Range;

use agora_media::{check_clean, mp4, sanitize, Limits, MediaError, MediaKind, SanitizeOpts};
use common::{contains, ffmpeg_mp4, have, scratch_dir};

const MARKER: &str = "GPS:51.5,-0.12 SERIAL:ABC123";

fn bx(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut b = u32::try_from(payload.len() + 8).unwrap().to_be_bytes().to_vec();
    b.extend_from_slice(typ);
    b.extend_from_slice(payload);
    b
}

fn full(typ: &[u8; 4], body: &[u8]) -> Vec<u8> {
    bx(typ, &[&[0u8, 0, 0, 0][..], body].concat())
}

fn u32s(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_be_bytes()).collect()
}

/// One track of the synthetic file. The table overrides replace the generated table payloads
/// (after the FullBox header) to build inconsistent files.
#[derive(Clone)]
struct Trk {
    handler: [u8; 4],
    entry: Vec<u8>,
    samples: Vec<Vec<u8>>,
    per_chunk: u32,
    co64: bool,
    stsz: Option<Vec<u8>>,
    stsc: Option<Vec<u8>>,
    offsets: Option<Vec<u64>>,
}

impl Trk {
    fn new(handler: &[u8; 4], entry: Vec<u8>, samples: Vec<Vec<u8>>) -> Self {
        Trk { handler: *handler, entry, samples, per_chunk: 2, co64: false, stsz: None, stsc: None, offsets: None }
    }
}

struct Built {
    file: Vec<u8>,
    /// Absolute byte range of every sample, per track.
    samples: Vec<Vec<Range<usize>>>,
}

/// ftyp + mdat (all samples, track after track) + moov.
fn build(tracks: &[Trk]) -> Built {
    let ftyp = bx(b"ftyp", b"isom\0\0\x02\0isomiso2avc1");
    let mut mdat_payload = Vec::new();
    let mut ranges = Vec::new();
    let base = ftyp.len() + 8;
    for t in tracks {
        let mut r = Vec::new();
        for s in &t.samples {
            let start = base + mdat_payload.len();
            mdat_payload.extend_from_slice(s);
            r.push(start..start + s.len());
        }
        ranges.push(r);
    }
    let mut traks = Vec::new();
    for (i, t) in tracks.iter().enumerate() {
        let n = u32::try_from(t.samples.len()).unwrap();
        let mut tkhd = u32s(&[0, 0, i as u32 + 1, 0, 1000, 0, 0, 0, 0]);
        tkhd.extend_from_slice(&[0u8; 36]);
        tkhd.extend(u32s(&[64 << 16, 48 << 16]));
        let mdhd = u32s(&[0, 0, 1000, 1000, 0]);
        let mut hdlr = vec![0u8; 4];
        hdlr.extend_from_slice(&t.handler);
        hdlr.extend_from_slice(&[0u8; 13]);
        let stsd = full(b"stsd", &[&1u32.to_be_bytes()[..], &t.entry].concat());
        let stts = full(b"stts", &u32s(&[1, n, 1]));
        let stsc = full(b"stsc", &t.stsc.clone().unwrap_or_else(|| u32s(&[1, 1, t.per_chunk, 1])));
        let stsz = full(b"stsz", &t.stsz.clone().unwrap_or_else(|| {
            let mut v = u32s(&[0, n]);
            v.extend(u32s(&t.samples.iter().map(|s| s.len() as u32).collect::<Vec<_>>()));
            v
        }));
        let offs = t.offsets.clone().unwrap_or_else(|| {
            ranges[i].chunks(t.per_chunk as usize).map(|c| c[0].start as u64).collect()
        });
        let co = if t.co64 {
            let mut v = (offs.len() as u32).to_be_bytes().to_vec();
            v.extend(offs.iter().flat_map(|o| o.to_be_bytes()));
            full(b"co64", &v)
        } else {
            let mut v = (offs.len() as u32).to_be_bytes().to_vec();
            v.extend(offs.iter().flat_map(|&o| (o as u32).to_be_bytes()));
            full(b"stco", &v)
        };
        let stbl = bx(b"stbl", &[stsd, stts, stsc, stsz, co].concat());
        let minf = bx(b"minf", &stbl);
        let mdia = bx(b"mdia", &[full(b"mdhd", &mdhd), full(b"hdlr", &hdlr), minf].concat());
        traks.extend(bx(b"trak", &[full(b"tkhd", &tkhd), mdia].concat()));
    }
    let mut mvhd = u32s(&[0, 0, 1000, 1000]);
    mvhd.extend_from_slice(&[0u8; 80]);
    let moov = bx(b"moov", &[full(b"mvhd", &mvhd), traks].concat());
    let mut file = ftyp;
    file.extend(bx(b"mdat", &mdat_payload));
    file.extend(moov);
    Built { file, samples: ranges }
}

fn visual_entry(typ: &[u8; 4], config: Vec<u8>) -> Vec<u8> {
    let mut p = vec![0u8, 0, 0, 0, 0, 0, 0, 1]; // reserved, data_reference_index
    p.extend_from_slice(&[0u8; 16]);
    p.extend_from_slice(&64u16.to_be_bytes());
    p.extend_from_slice(&48u16.to_be_bytes());
    p.extend(u32s(&[0x0048_0000, 0x0048_0000, 0]));
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&[0u8; 32]);
    p.extend_from_slice(&[0x00, 0x18, 0xFF, 0xFF]);
    p.extend(config);
    bx(typ, &p)
}

fn avc1() -> Vec<u8> {
    let sps = [0x67, 0x42, 0xC0, 0x1E, 0xDA, 0x02, 0x80];
    let pps = [0x68, 0xCE, 0x3C, 0x80];
    let mut c = vec![1, 0x42, 0xC0, 0x1E, 0xFF, 0xE1];
    c.extend_from_slice(&(sps.len() as u16).to_be_bytes());
    c.extend_from_slice(&sps);
    c.push(1);
    c.extend_from_slice(&(pps.len() as u16).to_be_bytes());
    c.extend_from_slice(&pps);
    visual_entry(b"avc1", bx(b"avcC", &c))
}

/// user_data_unregistered SEI message carrying the marker.
fn sei_payload() -> Vec<u8> {
    let body = [&[0x11u8; 16][..], MARKER.as_bytes()].concat();
    let mut p = vec![5, body.len() as u8];
    p.extend(body);
    p.push(0x80);
    p
}

fn len4(nal: &[u8]) -> Vec<u8> {
    [&(nal.len() as u32).to_be_bytes()[..], nal].concat()
}

const IDR: &[u8] = &[0x65, 0x88, 0x84, 0x00, 0x33, 0xFF, 0x00, 0x01, 0x42];
const SLICE: &[u8] = &[0x41, 0x9A, 0x02, 0x04, 0x00];

fn h264_sei() -> Vec<u8> {
    [&[0x06u8][..], &sei_payload()].concat()
}

fn gpmd_track() -> Trk {
    let entry = bx(b"gpmd", &[&[0u8, 0, 0, 0, 0, 0, 0, 1][..], b"GoPro-META-v1"].concat());
    let sample = [&b"DEVC\0\0\0\0GPS5"[..], MARKER.as_bytes(), &[1, 2, 3]].concat();
    Trk::new(b"meta", entry, vec![sample.clone(), sample])
}

/// gpmd track whose sample entry is already blank, so check_clean gets as far as the samples.
fn blank_gpmd_track() -> Trk {
    let mut t = gpmd_track();
    t.entry = bx(b"gpmd", &[0u8; 8]);
    t
}

fn h264_file() -> Built {
    let s0 = [len4(&h264_sei()), len4(IDR)].concat();
    let s1 = [len4(SLICE), len4(&h264_sei())].concat();
    let s2 = len4(SLICE);
    build(&[Trk::new(b"vide", avc1(), vec![s0, s1, s2]), gpmd_track()])
}

fn assert_filler(nal: &[u8], hevc: bool) {
    let hdr = if hevc {
        assert_eq!(&nal[..2], &[0x4C, 0x01], "HEVC FD_NUT header");
        2
    } else {
        assert_eq!(nal[0], 0x0C, "H.264 filler header");
        1
    };
    assert_eq!(*nal.last().unwrap(), 0x80, "rbsp trailing bits");
    assert!(nal[hdr..nal.len() - 1].iter().all(|&b| b == 0xFF), "filler payload");
}

fn check(b: &[u8]) -> Result<(), MediaError> {
    check_clean(b, MediaKind::Mp4)
}

#[test]
fn h264_sei_and_gpmd_track_are_scrubbed() {
    let built = h264_file();
    let input = &built.file;
    assert!(contains(input, MARKER));
    assert_eq!(check(input), Err(MediaError::MetadataPresent("mp4 SEI NAL unit")));
    let out = sanitize(input, &Limits::default(), SanitizeOpts::default()).unwrap();
    let o = &out.bytes;
    assert_eq!(o.len(), input.len());
    assert!(!contains(o, MARKER), "marker survived");
    assert!(!contains(o, "GoPro-META"), "gpmd sample entry survived");
    check(o).unwrap();
    // Box layout unchanged.
    let span = |b: &[u8]| mp4::walk(b).unwrap().iter().map(|x| (x.typ, x.start, x.end)).collect::<Vec<_>>();
    assert_eq!(span(input), span(o));

    let v = &built.samples[0];
    let sei_len = h264_sei().len();
    // Sample 0: SEI then IDR.
    let s0 = v[0].clone();
    assert_eq!(&o[s0.start..s0.start + 4], &input[s0.start..s0.start + 4], "length prefix kept");
    assert_filler(&o[s0.start + 4..s0.start + 4 + sei_len], false);
    assert_eq!(&o[s0.start + 4 + sei_len..s0.end], &input[s0.start + 4 + sei_len..s0.end], "IDR untouched");
    // Sample 1: slice then SEI.
    let s1 = v[1].clone();
    assert_eq!(&o[s1.start..s1.start + 4 + SLICE.len()], &input[s1.start..s1.start + 4 + SLICE.len()]);
    assert_filler(&o[s1.end - sei_len..s1.end], false);
    // Sample 2 untouched.
    assert_eq!(&o[v[2].clone()], &input[v[2].clone()]);
    // gpmd samples zeroed, nothing outside the samples changed in mdat.
    for r in &built.samples[1] {
        assert!(o[r.clone()].iter().all(|&b| b == 0));
    }
    // Idempotent.
    assert_eq!(mp4::sanitize(o).unwrap().bytes, *o);
}

#[test]
fn check_clean_flags_each_residue_separately() {
    // Only the metadata track.
    let built = build(&[gpmd_track()]);
    assert!(matches!(check(&built.file), Err(MediaError::MetadataPresent(_))));
    let out = mp4::sanitize(&built.file).unwrap().bytes;
    check(&out).unwrap();
    // Re-introduce one non-zero byte into a gpmd sample.
    let mut bad = out.clone();
    bad[built.samples[0][1].start + 3] = 1;
    assert_eq!(check(&bad), Err(MediaError::MetadataPresent("mp4 non-AV track sample data")));
    // Sample entry payload left over.
    let mut no_samples = gpmd_track();
    no_samples.samples.clear();
    let built = build(&[no_samples]);
    assert_eq!(check(&built.file), Err(MediaError::MetadataPresent("mp4 non-AV sample description")));
    check(&mp4::sanitize(&built.file).unwrap().bytes).unwrap();
}

#[test]
fn unreferenced_mdat_bytes_are_zeroed() {
    let hidden = [&[0u8, 0, 0, 40][..], MARKER.as_bytes()].concat();
    let mut t = Trk::new(b"vide", avc1(), vec![len4(IDR), len4(SLICE), hidden]);
    // Only the first two samples are in the tables; the third is a hidden payload.
    t.stsz = Some(u32s(&[0, 2, 4 + IDR.len() as u32, 4 + SLICE.len() as u32]));
    let built = build(&[t]);
    assert_eq!(check(&built.file), Err(MediaError::MetadataPresent("mp4 unreferenced mdat data")));
    let o = mp4::sanitize(&built.file).unwrap().bytes;
    assert!(!contains(&o, MARKER));
    check(&o).unwrap();
    let (a, b) = (built.samples[0][0].clone(), built.samples[0][1].clone());
    assert_eq!(&o[a.start..b.end], &built.file[a.start..b.end], "referenced samples untouched");
    assert!(o[built.samples[0][2].clone()].iter().all(|&x| x == 0));
}

#[test]
fn other_non_av_handlers_are_zeroed() {
    for h in [b"text", b"sbtl", b"subt", b"tmcd", b"camm"] {
        let entry = bx(b"tx3g", &[&[0u8, 0, 0, 0, 0, 0, 0, 1][..], b"font"].concat());
        let built = build(&[Trk::new(h, entry, vec![[&[0u8, 28][..], MARKER.as_bytes()].concat()])]);
        let out = mp4::sanitize(&built.file).unwrap().bytes;
        assert!(!contains(&out, MARKER), "{}", String::from_utf8_lossy(h));
        check(&out).unwrap();
    }
    // Audio samples are left alone.
    let entry = bx(b"mp4a", &[0u8; 28]);
    let built = build(&[Trk::new(b"soun", entry, vec![MARKER.as_bytes().to_vec()])]);
    let out = mp4::sanitize(&built.file).unwrap().bytes;
    assert!(contains(&out, MARKER));
}

#[test]
fn co64_stz2_and_multiple_chunks() {
    let mut t = gpmd_track();
    t.co64 = true;
    t.per_chunk = 1;
    let sizes: Vec<u8> = t.samples.iter().map(|s| s.len() as u8).collect();
    let mut stz2 = vec![0, 0, 0, 8];
    stz2.extend((sizes.len() as u32).to_be_bytes());
    stz2.extend(&sizes);
    let built = build(&[t.clone()]);
    let out = mp4::sanitize(&built.file).unwrap().bytes;
    assert!(!contains(&out, MARKER));
    // Rewrite the stsz box as stz2 (same length when padded) by hand: replace type and payload.
    let pos = built.file.windows(4).position(|w| w == b"stsz").unwrap() - 4;
    let old_len = u32::from_be_bytes(built.file[pos..pos + 4].try_into().unwrap()) as usize;
    let mut new = full(b"stz2", &stz2);
    assert!(new.len() <= old_len);
    let pad = old_len - new.len();
    new[..4].copy_from_slice(&(old_len as u32).to_be_bytes());
    new.extend(vec![0u8; pad]);
    let mut f = built.file.clone();
    f[pos..pos + old_len].copy_from_slice(&new);
    let out = mp4::sanitize(&f).unwrap().bytes;
    assert!(!contains(&out, MARKER));
    check(&out).unwrap();
}

fn hev_nal(typ: u8, body: &[u8]) -> Vec<u8> {
    [&[typ << 1, 0x01][..], body].concat()
}

fn hvc1(arrays: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut c = vec![1u8, 0x01, 0x60, 0, 0, 0, 0x90, 0, 0, 0, 0, 0, 0x5A, 0xF0, 0, 0xFC, 0xFD, 0xF8, 0xF8, 0, 0, 0x0F];
    c.push(arrays.len() as u8);
    for (t, nal) in arrays {
        c.push(0x80 | t);
        c.extend_from_slice(&1u16.to_be_bytes());
        c.extend_from_slice(&(nal.len() as u16).to_be_bytes());
        c.extend_from_slice(nal);
    }
    visual_entry(b"hvc1", bx(b"hvcC", &c))
}

#[test]
fn hevc_prefix_suffix_and_hvcc_sei_are_scrubbed() {
    let vps = hev_nal(32, &[0x0C, 0x01, 0xFF, 0xFF]);
    let sps = hev_nal(33, &[0x01, 0x01, 0x60]);
    let pps = hev_nal(34, &[0xC1, 0x72]);
    let cfg_sei = hev_nal(39, &sei_payload());
    let entry = hvc1(&[(32, vps), (33, sps), (34, pps), (39, cfg_sei.clone())]);
    let prefix = hev_nal(39, &sei_payload());
    let suffix = hev_nal(40, &sei_payload());
    let idr = hev_nal(19, &[0xAF, 0x08, 0x40, 0x00, 0x11]);
    let sample = [len4(&prefix), len4(&idr), len4(&suffix)].concat();
    let built = build(&[Trk::new(b"vide", entry, vec![sample])]);
    let input = &built.file;
    assert_eq!(check(input), Err(MediaError::MetadataPresent("mp4 SEI NAL unit")));
    let o = mp4::sanitize(input).unwrap().bytes;
    assert_eq!(o.len(), input.len());
    assert!(!contains(&o, MARKER));
    check(&o).unwrap();
    let r = built.samples[0][0].clone();
    let p = r.start + 4;
    assert_filler(&o[p..p + prefix.len()], true);
    let i = p + prefix.len() + 4;
    assert_eq!(&o[i..i + idr.len()], &idr[..], "IDR untouched");
    assert_filler(&o[r.end - suffix.len()..r.end], true);
    // hvcC SEI array: type rewritten to FD_NUT, NAL turned into filler.
    let at = input.windows(cfg_sei.len()).rposition(|w| w == cfg_sei.as_slice()).unwrap();
    assert_eq!(o[at - 5], 0x80 | 38);
    assert_filler(&o[at..at + cfg_sei.len()], true);
}

#[test]
fn malformed_tables_are_errors() {
    let malformed = |f: &[u8], why: &str| {
        let r = mp4::sanitize(f);
        assert!(matches!(r, Err(MediaError::Malformed(_)) | Err(MediaError::LimitExceeded)), "{why}: sanitize gave {r:?}");
        let c = check(f);
        assert!(matches!(c, Err(MediaError::Malformed(_)) | Err(MediaError::LimitExceeded)), "{why}: check_clean gave {c:?}");
    };
    let video = || {
        let s0 = [len4(&h264_sei()), len4(IDR)].concat();
        Trk::new(b"vide", avc1(), vec![s0.clone(), s0])
    };
    let one = |t: Trk| build(&[t]).file;

    let mut t = blank_gpmd_track();
    t.offsets = Some(vec![1 << 30]);
    malformed(&one(t), "chunk offset past EOF");

    let mut t = blank_gpmd_track();
    t.co64 = true;
    t.offsets = Some(vec![u64::MAX - 4]);
    malformed(&one(t), "offset + size overflows");

    let mut t = video();
    t.offsets = Some(vec![0]);
    malformed(&one(t), "sample outside mdat (points at ftyp)");

    let mut t = blank_gpmd_track();
    t.stsz = Some(u32s(&[16, u32::MAX]));
    malformed(&one(t), "absurd constant-size sample count");

    let mut t = blank_gpmd_track();
    t.stsz = Some(u32s(&[0, 1000, 5]));
    malformed(&one(t), "stsz shorter than its count");

    let mut t = video();
    t.per_chunk = 1;
    t.offsets = Some(vec![]);
    t.stsc = Some(u32s(&[1, 1, 1, 1]));
    malformed(&one(t), "chunks do not cover samples");

    let mut t = video();
    t.stsc = Some(u32s(&[1, 0, 2, 1]));
    malformed(&one(t), "stsc first chunk is 0");

    let mut t = video();
    t.stsc = Some(u32s(&[1, 1, 2, 9]));
    malformed(&one(t), "sample description index out of range");

    let mut t = video();
    t.stsc = Some(u32s(&[0x7FFF_FFFF]));
    malformed(&one(t), "stsc entry count overflow");

    // NAL length running past its sample.
    let mut t = video();
    t.samples[0] = [&[0u8, 0, 1, 0][..], &h264_sei()].concat();
    malformed(&one(t), "NAL length past sample");

    // Video entry without avcC.
    let t = Trk::new(b"vide", visual_entry(b"avc1", Vec::new()), video().samples);
    malformed(&one(t), "avc1 without avcC");

    // Overlapping tracks: a gpmd track whose samples alias the video samples. The verification
    // pass must refuse to return a half-scrubbed file.
    let v = video();
    let built = build(&[v.clone(), gpmd_track()]);
    let mut g = gpmd_track();
    g.samples = v.samples.clone();
    g.offsets = Some(vec![built.samples[0][0].start as u64]);
    let overlapped = build(&[v, g]);
    let _ = mp4::sanitize(&overlapped.file); // must not panic; if Ok it must be clean
    if let Ok(o) = mp4::sanitize(&overlapped.file) {
        check(&o.bytes).unwrap();
        assert!(!contains(&o.bytes, MARKER));
    }
}

#[test]
fn fragmented_mp4_is_unsupported() {
    let mut f = h264_file().file;
    f.extend(bx(b"moof", &full(b"mfhd", &1u32.to_be_bytes())));
    assert_eq!(mp4::sanitize(&f), Err(MediaError::Unsupported));
    assert_eq!(check(&f), Err(MediaError::Unsupported));
}

/// Real encoder output: x264 writes its settings into a user-data SEI, and a mov_text subtitle
/// track carries arbitrary text. Both must be gone and the video must still decode.
#[test]
fn ffmpeg_x264_sei_and_subtitle_track() {
    if !have("ffmpeg") {
        eprintln!("ffmpeg not found; skipping");
        return;
    }
    let dir = scratch_dir("sei");
    let srt = dir.join("s.srt");
    std::fs::write(&srt, format!("1\n00:00:00,000 --> 00:00:00,900\n{MARKER}\n\n")).unwrap();
    let path = dir.join("in.mp4");
    let ok = std::process::Command::new("ffmpeg")
        .args(["-y", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=1:size=160x120:rate=10"])
        .arg("-i")
        .arg(&srt)
        .args(["-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:s", "mov_text"])
        .arg(&path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("ffmpeg could not produce an x264 + mov_text file; skipping");
        return;
    }
    let input = std::fs::read(&path).unwrap();
    assert!(contains(&input, "x264 - core"), "expected x264 SEI in input");
    assert!(contains(&input, MARKER));
    assert!(matches!(check(&input), Err(MediaError::MetadataPresent(_))));
    let out = mp4::sanitize(&input).unwrap().bytes;
    assert_eq!(out.len(), input.len());
    assert!(!contains(&out, "x264 - core"));
    assert!(!contains(&out, MARKER));
    check(&out).unwrap();
    let outp = dir.join("out.mp4");
    std::fs::write(&outp, &out).unwrap();
    let dec = std::process::Command::new("ffmpeg").args(["-v", "error", "-xerror", "-i"]).arg(&outp).args(["-map", "0:v", "-f", "null", "-"]).output().unwrap();
    assert!(dec.status.success(), "decode failed: {}", String::from_utf8_lossy(&dec.stderr));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ffmpeg_mp4_still_scrubs() {
    let dir = scratch_dir("sei-basic");
    let Some(input) = ffmpeg_mp4(&dir) else { return };
    let out = mp4::sanitize(&input).unwrap().bytes;
    check(&out).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// \`cargo test -p agora-media --test mp4_samples -- --ignored\` adds these files to the fuzz corpus.
#[test]
#[ignore]
fn write_fuzz_seeds() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/fuzz_mp4");
    std::fs::create_dir_all(&dir).unwrap();
    let entry = hvc1(&[(39, hev_nal(39, &sei_payload()))]);
    let hevc = build(&[Trk::new(b"vide", entry, vec![[len4(&hev_nal(39, &sei_payload())), len4(&hev_nal(19, &[1, 2]))].concat()])]).file;
    let mut co64 = gpmd_track();
    co64.co64 = true;
    for (name, f) in [("seed-h264-sei-gpmd", h264_file().file), ("seed-hevc-sei", hevc), ("seed-gpmd-co64", build(&[co64]).file)] {
        std::fs::write(dir.join(name), f).unwrap();
    }
}
