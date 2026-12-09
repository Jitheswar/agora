//! Sample-level MP4 scrubbing: SEI NAL units in H.264/HEVC video and non-audio/video tracks.

mod common;

use std::ops::Range;

use agora_media::{check_clean, check_clean_with, mp4, sanitize, CheckOpts, Limits, MediaError, MediaKind, SanitizeOpts};
use common::{contains, ffmpeg_av_mp4, ffmpeg_mp4, have, scratch_dir};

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
    /// `dref` box (placed in `minf/dinf`); none by default.
    dref: Option<Vec<u8>>,
}

impl Trk {
    fn new(handler: &[u8; 4], entry: Vec<u8>, samples: Vec<Vec<u8>>) -> Self {
        Trk { handler: *handler, entry, samples, per_chunk: 2, co64: false, stsz: None, stsc: None, offsets: None, dref: None }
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
        let dinf = t.dref.as_ref().map(|d| bx(b"dinf", d)).unwrap_or_default();
        let minf = bx(b"minf", &[dinf, stbl].concat());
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
    // Box layout unchanged (only the gpmd sample entry is relabelled `free`).
    let span = |b: &[u8]| mp4::walk(b).unwrap().iter().map(|x| (if &x.typ == b"gpmd" { *b"free" } else { x.typ }, x.start, x.end)).collect::<Vec<_>>();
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
}

/// mp4a sample entry with an esds whose DecoderSpecificInfo is `asc`.
fn mp4a(oti: u8, asc: &[u8]) -> Vec<u8> {
    let desc = |tag: u8, body: Vec<u8>| [vec![tag, body.len() as u8], body].concat();
    let dsi = desc(5, asc.to_vec());
    let dc = desc(4, [vec![oti, 0x15, 0, 0, 0], u32s(&[128_000, 128_000]), dsi].concat());
    let es = desc(3, [vec![0, 1, 0], dc, desc(6, vec![2])].concat());
    let mut p = vec![0u8, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 16, 0, 0, 0, 0];
    p.extend(u32s(&[44_100 << 16]));
    p.extend(full(b"esds", &es));
    bx(b"mp4a", &p)
}

#[test]
fn aac_audio_is_accepted_and_left_alone() {
    // AAC-LC, and explicit HE-AAC (object type 5 over an LC core).
    for asc in [&[0x12u8, 0x10][..], &[0x2B, 0x92, 0x08, 0x00]] {
        let built = build(&[Trk::new(b"soun", mp4a(0x40, asc), vec![MARKER.as_bytes().to_vec()])]);
        check(&built.file).unwrap();
        let out = mp4::sanitize(&built.file).unwrap().bytes;
        // AAC raw data blocks are not parsed (documented residual): audio samples are untouched.
        assert!(contains(&out, MARKER));
        assert_eq!(out, built.file);
    }
}

#[test]
fn codecs_off_the_allowlist_are_rejected() {
    let samples = || vec![len4(IDR)];
    let self_ref = full(b"dref", &[&1u32.to_be_bytes()[..], &bx(b"url ", &[0, 0, 0, 1])].concat());
    let external = full(b"dref", &[&1u32.to_be_bytes()[..], &bx(b"url ", b"    file:///home/alice/clip.mp4 ")].concat());
    let located = full(b"dref", &[&1u32.to_be_bytes()[..], &bx(b"url ", b"   file:///x ")].concat());
    let with_dref = |dref: &Vec<u8>| {
        let mut t = Trk::new(b"vide", avc1(), samples());
        t.dref = Some(dref.clone());
        t
    };
    let sinf = bx(b"sinf", &bx(b"frma", b"avc1"));
    let cases: Vec<(Trk, &str)> = vec![
        (Trk::new(b"vide", visual_entry(b"av01", bx(b"av1C", &[0x81, 0, 0, 0])), samples()), "AV1 video"),
        (Trk::new(b"vide", visual_entry(b"mp4v", Vec::new()), samples()), "MPEG-4 Part 2 video"),
        (Trk::new(b"vide", visual_entry(b"mjpa", Vec::new()), samples()), "Motion-JPEG video"),
        (Trk::new(b"vide", visual_entry(b"encv", [bx(b"avcC", &[1, 0x42, 0, 0x1E, 0xFF, 0xE0, 0]), sinf].concat()), samples()), "encrypted sample entry"),
        (Trk::new(b"vide", visual_entry(b"vp09", Vec::new()), samples()), "video codec not on the allowlist"),
        (Trk::new(b"vide", mp4a(0x40, &[0x12, 0x10]), samples()), "video codec not on the allowlist"),
        (with_dref(&external), "external data reference"),
        (with_dref(&located), "data reference entry with a location"),
        (Trk::new(b"soun", bx(b"Opus", &[0u8; 28]), samples()), "audio codec not on the allowlist"),
        (Trk::new(b"soun", bx(b"enca", &[0u8; 28]), samples()), "encrypted sample entry"),
        (Trk::new(b"soun", mp4a(0x6B, &[0x12, 0x10]), samples()), "mp4a object type is not MPEG-4 Audio"),
        (Trk::new(b"soun", mp4a(0x40, &[0x0A, 0x10]), samples()), "AAC object type not on the allowlist"),
        (Trk::new(b"soun", mp4a(0x40, &[0x12, 0x00]), samples()), "AAC program config element"),
    ];
    for (trk, why) in cases {
        let f = build(&[trk]).file;
        assert_eq!(mp4::sanitize(&f).map(|_| ()), Err(MediaError::UnsupportedFeature(why)), "sanitize: {why}");
        assert_eq!(check(&f), Err(MediaError::UnsupportedFeature(why)), "check_clean: {why}");
        assert_eq!(sanitize(&f, &Limits::default(), SanitizeOpts::default()).map(|_| ()), Err(MediaError::UnsupportedFeature(why)));
    }
    // A self-contained dref is fine.
    let f = build(&[with_dref(&self_ref)]).file;
    check(&mp4::sanitize(&f).unwrap().bytes).unwrap();
}

#[test]
fn unspecified_nal_types_become_filler() {
    let vendor = [&[0x18u8][..], MARKER.as_bytes()].concat(); // H.264 type 24 (unspecified)
    let dirty_filler = [&[0x0Cu8][..], MARKER.as_bytes(), &[0x80]].concat();
    let sample = [len4(&vendor), len4(IDR), len4(&dirty_filler)].concat();
    let built = build(&[Trk::new(b"vide", avc1(), vec![sample])]);
    assert_eq!(check(&built.file), Err(MediaError::MetadataPresent("mp4 non-allowlisted NAL unit")));
    let o = mp4::sanitize(&built.file).unwrap().bytes;
    assert!(!contains(&o, MARKER));
    check(&o).unwrap();
    let r = built.samples[0][0].clone();
    assert_filler(&o[r.start + 4..r.start + 4 + vendor.len()], false);
    assert_filler(&o[r.end - dirty_filler.len()..r.end], false);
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
    let want = Err(MediaError::UnsupportedFeature("fragmented mp4 (moof)"));
    assert_eq!(mp4::sanitize(&f).map(|_| ()), want);
    assert_eq!(check(&f), want);
}

/// Real encoder output: x264 writes its settings into a user-data SEI, and a mov_text subtitle
/// track carries arbitrary text. Both must be gone, and the video and AAC audio must still decode.
#[test]
fn ffmpeg_x264_sei_and_subtitle_track() {
    if !have("ffmpeg") {
        eprintln!("ffmpeg not found; skipping");
        return;
    }
    let dir = scratch_dir("sei");
    // AAC audio (ffmpeg's encoder: AAC-LC) must pass the allowlist and be kept.
    let srt = dir.join("s.srt");
    std::fs::write(&srt, format!("1\n00:00:00,000 --> 00:00:00,900\n{MARKER}\n\n")).unwrap();
    let path = dir.join("in.mp4");
    let ok = std::process::Command::new("ffmpeg")
        .args(["-y", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=1:size=160x120:rate=10"])
        .args(["-f", "lavfi", "-i", "sine=duration=1"])
        .arg("-i")
        .arg(&srt)
        .args(["-map", "0:v", "-map", "1:a", "-map", "2:s"])
        .args(["-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", "-c:s", "mov_text"])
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
    let dec = std::process::Command::new("ffmpeg").args(["-v", "error", "-xerror", "-i"]).arg(&outp).args(["-map", "0:v", "-map", "0:a", "-f", "null", "-"]).output().unwrap();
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

// ---- Box allowlist ----

/// Append `child` to the moov box, which `build` places last.
fn append_to_moov(file: &[u8], child: &[u8]) -> Vec<u8> {
    let pos = file.windows(4).rposition(|w| w == b"moov").unwrap() - 4;
    let mut f = file[..pos].to_vec();
    let moov = &file[pos..];
    f.extend(bx(b"moov", &[&moov[8..], child].concat()));
    f
}

/// `input` must be rejected by check_clean for `why`, and sanitize must remove `markers` while
/// keeping every surviving box in place.
fn assert_scrubbed(input: &[u8], why: &str, markers: &[&str]) -> Vec<u8> {
    match check(input) {
        Err(MediaError::MetadataPresent(w)) => assert_eq!(w, why),
        other => panic!("original must be rejected for {why}, got {other:?}"),
    }
    let out = mp4::sanitize(input).unwrap().bytes;
    assert_eq!(out.len(), input.len());
    for m in markers {
        assert!(contains(input, m) && !contains(&out, m), "marker {m} survived");
    }
    check(&out).unwrap();
    let span = |b: &[u8]| mp4::walk(b).unwrap().iter().filter(|x| &x.typ != b"free").map(|x| (x.start, x.end)).collect::<Vec<_>>();
    // Every surviving box kept its position; nothing new appeared.
    assert!(span(&out).iter().all(|s| span(input).contains(s)));
    out
}

fn avc1_with(extra_children: &[u8], compressor: &str) -> Vec<u8> {
    let mut e = avc1();
    let name = compressor.as_bytes();
    e[8 + 42] = name.len() as u8;
    e[8 + 43..8 + 43 + name.len()].copy_from_slice(name);
    e.extend_from_slice(extra_children);
    let len = e.len() as u32;
    e[..4].copy_from_slice(&len.to_be_bytes());
    e
}

#[test]
fn unknown_boxes_are_dropped() {
    let base = mp4::sanitize(&h264_file().file).unwrap().bytes;
    const BOX: &str = "mp4 non-allowlisted box";
    // Unknown top-level box after moov.
    let mut f = base.clone();
    f.extend(bx(b"junk", MARKER.as_bytes()));
    let out = assert_scrubbed(&f, BOX, &[MARKER]);
    assert_eq!(&out[base.len() + 4..base.len() + 8], b"free");
    // Unknown box inside moov.
    let f = append_to_moov(&base, &bx(b"xyzw", &bx(b"name", MARKER.as_bytes())));
    assert_scrubbed(&f, BOX, &[MARKER]);
    // Unknown child of an avc1 sample entry next to avcC, plus a compressor name.
    let samples = vec![len4(IDR)];
    let entry = avc1_with(&bx(b"fooo", MARKER.as_bytes()), "");
    let f = build(&[Trk::new(b"vide", entry, samples)]).file;
    let out = assert_scrubbed(&f, BOX, &[MARKER]);
    assert!(contains(&out, "avcC"));
    // Compressor name alone.
    let f = build(&[Trk::new(b"vide", avc1_with(&[], "SecretCam X1"), vec![len4(IDR)])]).file;
    assert_scrubbed(&f, "mp4 vendor or name field", &["SecretCam"]);
    // Optional stbl tables (here sgpd) are dropped too.
    let f = append_to_moov(&base, &bx(b"trak", &bx(b"sgpd", MARKER.as_bytes())));
    assert_scrubbed(&f, BOX, &[MARKER]);
}

#[test]
fn colr_icc_profiles_are_dropped_and_nclx_kept() {
    let icc = [&[0u8; 128][..], b"desc", MARKER.as_bytes()].concat();
    let prof = bx(b"colr", &[&b"prof"[..], &icc].concat());
    let nclx = bx(b"colr", &[&b"nclx"[..], &[0, 1, 0, 1, 0, 1, 0x80][..]].concat());
    let f = build(&[Trk::new(b"vide", avc1_with(&[prof, nclx.clone()].concat(), ""), vec![len4(IDR)])]).file;
    let out = assert_scrubbed(&f, "mp4 non-allowlisted box", &[MARKER]);
    assert!(out.windows(nclx.len()).any(|w| w == nclx.as_slice()), "nclx colr kept intact");
}

#[test]
fn trailing_bytes_in_allowlisted_boxes_are_zeroed() {
    // avcC with bytes after the PPS list.
    let mut e = avc1();
    let tail = MARKER.as_bytes();
    let pos = e.windows(4).position(|w| w == b"avcC").unwrap() - 4;
    let avcc_len = u32::from_be_bytes(e[pos..pos + 4].try_into().unwrap()) as usize + tail.len();
    e[pos..pos + 4].copy_from_slice(&(avcc_len as u32).to_be_bytes());
    e.extend_from_slice(tail);
    let n = e.len() as u32;
    e[..4].copy_from_slice(&n.to_be_bytes());
    let f = build(&[Trk::new(b"vide", e.clone(), vec![len4(IDR)])]).file;
    let out = assert_scrubbed(&f, "mp4 trailing data in box", &[MARKER]);
    // The parsed part of avcC (SPS/PPS) is untouched.
    let parsed = &e[pos..e.len() - tail.len()];
    let at = f.windows(parsed.len()).position(|w| w == parsed).unwrap();
    assert_eq!(&out[at + 8..at + parsed.len()], &parsed[8..]);
    // An SEI hidden in the avcC SPS list becomes filler.
    let mut e = avc1();
    let sps_at = e.windows(3).position(|w| w == [0x67, 0x42, 0xC0]).unwrap();
    e[sps_at] = 0x06;
    let f = build(&[Trk::new(b"vide", e, vec![len4(IDR)])]).file;
    assert_eq!(check(&f), Err(MediaError::MetadataPresent("mp4 SEI NAL unit")));
    check(&mp4::sanitize(&f).unwrap().bytes).unwrap();
    // A stts with a hidden tail, and a handler name / QuickTime manufacturer.
    let clean = mp4::sanitize(&h264_file().file).unwrap().bytes;
    let pos = clean.windows(4).position(|w| w == b"stts").unwrap() - 4;
    let mut g = clean.clone();
    g[pos + 12..pos + 16].copy_from_slice(&0u32.to_be_bytes()); // entry_count 0: the entry is now trailing
    g[pos + 16..pos + 20].copy_from_slice(b"TAIL");
    assert_scrubbed(&g, "mp4 trailing data in box", &["TAIL"]);
    let mut h = clean.clone();
    let hd = h.windows(4).position(|w| w == b"hdlr").unwrap() - 4;
    h[hd + 8 + 12..hd + 8 + 16].copy_from_slice(b"appl");
    assert_scrubbed(&h, "mp4 vendor or name field", &["appl"]);
}

/// x265 stores its settings in an SEI inside `hvcC`; QuickTime output adds a minf `hdlr`,
/// `fiel`, `sdtp` and a `wide` box. The scrubbed file must still decode.
#[test]
fn ffmpeg_x265_mov_decodes_after_scrub() {
    if !have("ffmpeg") {
        return;
    }
    let dir = scratch_dir("x265");
    let path = dir.join("in.mov");
    let ok = std::process::Command::new("ffmpeg")
        .args(["-y", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=1:size=160x120:rate=10"])
        .args(["-f", "lavfi", "-i", "sine=duration=1", "-c:v", "libx265", "-tag:v", "hvc1", "-c:a", "aac"])
        .args(["-metadata", "title=SECRET_TITLE"])
        .arg(&path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("ffmpeg could not produce an x265 file; skipping");
        return;
    }
    let input = std::fs::read(&path).unwrap();
    assert!(contains(&input, "x265") && contains(&input, "SECRET_TITLE"));
    let out = mp4::sanitize(&input).unwrap().bytes;
    for m in ["x265", "SECRET_TITLE", "Lavf"] {
        assert!(!contains(&out, m), "marker {m} survived");
    }
    check(&out).unwrap();
    let outp = dir.join("out.mov");
    std::fs::write(&outp, &out).unwrap();
    let dec = std::process::Command::new("ffmpeg").args(["-v", "error", "-xerror", "-i"]).arg(&outp).args(["-f", "null", "-"]).output().unwrap();
    assert!(dec.status.success(), "decode failed: {}", String::from_utf8_lossy(&dec.stderr));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- strip_audio ----

const NO_AUDIO: CheckOpts = CheckOpts { require_no_audio: true };
const STRIP: mp4::Mp4Options = mp4::Mp4Options { strip_audio: true };

#[test]
fn strip_audio_synthetic() {
    let video = Trk::new(b"vide", avc1(), vec![len4(IDR), len4(SLICE)]);
    let audio = Trk::new(b"soun", mp4a(0x40, &[0x12, 0x10]), vec![MARKER.as_bytes().to_vec(), b"more-audio".to_vec()]);
    let built = build(&[video, audio]);
    let f = &built.file;
    check(f).unwrap();
    assert_eq!(check_clean_with(f, MediaKind::Mp4, &NO_AUDIO), Err(MediaError::MetadataPresent("mp4 audio track present")));
    // Default: audio kept byte for byte.
    assert_eq!(mp4::sanitize(f).unwrap().bytes, *f);
    let out = mp4::sanitize_with(f, &STRIP).unwrap();
    let o = &out.bytes;
    assert_eq!(o.len(), f.len());
    assert_eq!((out.width, out.height), (64, 48));
    check_clean_with(o, MediaKind::Mp4, &NO_AUDIO).unwrap();
    check(o).unwrap();
    for r in &built.samples[1] {
        assert!(o[r.clone()].iter().all(|&b| b == 0), "audio sample bytes zeroed");
    }
    for r in &built.samples[0] {
        assert_eq!(o[r.clone()], f[r.clone()], "video samples untouched");
    }
    assert!(!contains(o, "mp4a") && !contains(o, "esds") && !contains(o, MARKER));
    // Same through the crate-level API.
    let opts = SanitizeOpts { strip_audio: true, ..SanitizeOpts::default() };
    assert_eq!(sanitize(f, &Limits::default(), opts).unwrap().bytes, *o);
    // An audio codec off the allowlist is fine when it is being removed.
    let opus = Trk::new(b"soun", bx(b"Opus", &[0u8; 28]), vec![b"opus".to_vec()]);
    let f = build(&[Trk::new(b"vide", avc1(), vec![len4(IDR)]), opus]).file;
    assert_eq!(mp4::sanitize(&f).map(|_| ()), Err(MediaError::UnsupportedFeature("audio codec not on the allowlist")));
    check_clean_with(&mp4::sanitize_with(&f, &STRIP).unwrap().bytes, MediaKind::Mp4, &NO_AUDIO).unwrap();
}

fn ffprobe_streams(path: &std::path::Path) -> String {
    let st = std::process::Command::new("ffprobe").args(["-v", "error", "-show_entries", "stream=codec_type", "-of", "csv=p=0"]).arg(path).output().unwrap();
    assert!(st.status.success(), "ffprobe failed: {}", String::from_utf8_lossy(&st.stderr));
    String::from_utf8_lossy(&st.stdout).into_owned()
}

#[test]
fn strip_audio_ffmpeg_h264_aac() {
    let dir = scratch_dir("strip-audio");
    let Some(input) = ffmpeg_av_mp4(&dir) else { return };
    if !have("ffprobe") {
        return;
    }
    // AAC packet positions in the original file.
    let pk = std::process::Command::new("ffprobe")
        .args(["-v", "error", "-select_streams", "a", "-show_entries", "packet=size,pos", "-of", "csv=p=0"])
        .arg(dir.join("av.mp4"))
        .output()
        .unwrap();
    let audio: Vec<(usize, usize)> = String::from_utf8_lossy(&pk.stdout)
        .lines()
        .filter_map(|l| {
            let mut it = l.split(',');
            let size = it.next()?.trim().parse().ok()?;
            let pos = it.next()?.trim().parse().ok()?;
            Some((pos, size))
        })
        .collect();
    assert!(audio.len() > 5, "ffprobe packets: {}", String::from_utf8_lossy(&pk.stdout));
    assert!(audio.iter().any(|&(p, s)| input[p..p + s].iter().any(|&b| b != 0)));

    // Without the option the audio is kept.
    let kept = mp4::sanitize(&input).unwrap().bytes;
    let kept_path = dir.join("kept.mp4");
    std::fs::write(&kept_path, &kept).unwrap();
    assert_eq!(ffprobe_streams(&kept_path).lines().collect::<Vec<_>>(), ["video", "audio"]);
    assert!(check_clean_with(&kept, MediaKind::Mp4, &NO_AUDIO).is_err());

    let out = mp4::sanitize_with(&input, &STRIP).unwrap().bytes;
    assert_eq!(out.len(), input.len());
    check_clean_with(&out, MediaKind::Mp4, &NO_AUDIO).unwrap();
    for &(p, s) in &audio {
        assert!(out[p..p + s].iter().all(|&b| b == 0), "audio packet at {p} not zeroed");
    }
    let path = dir.join("noaudio.mp4");
    std::fs::write(&path, &out).unwrap();
    assert_eq!(ffprobe_streams(&path).trim(), "video");
    let dec = std::process::Command::new("ffmpeg").args(["-v", "error", "-xerror", "-i"]).arg(&path).args(["-f", "null", "-"]).output().unwrap();
    assert!(dec.status.success(), "decode failed: {}", String::from_utf8_lossy(&dec.stderr));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `cargo test -p agora-media --test mp4_samples -- --ignored` adds these files to the fuzz corpus.
#[test]
#[ignore]
fn write_fuzz_seeds() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/fuzz_mp4");
    std::fs::create_dir_all(&dir).unwrap();
    let entry = hvc1(&[(39, hev_nal(39, &sei_payload()))]);
    let hevc = build(&[Trk::new(b"vide", entry, vec![[len4(&hev_nal(39, &sei_payload())), len4(&hev_nal(19, &[1, 2]))].concat()])]).file;
    let mut co64 = gpmd_track();
    co64.co64 = true;
    for (name, f) in [("seed-h264-sei-gpmd", h264_file().file), ("seed-hevc-sei", hevc), ("seed-gpmd-co64", build(&[co64]).file), ("seed-aac", build(&[Trk::new(b"soun", mp4a(0x40, &[0x12, 0x10]), vec![vec![0x21, 0x10, 0x04]])]).file)] {
        std::fs::write(dir.join(name), f).unwrap();
    }
}
