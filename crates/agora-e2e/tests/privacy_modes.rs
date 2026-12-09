//! Delayed-send mode and audio stripping, end to end against a real relay.
use agora_client::app::{send_delay, MAX_SEND_DELAY_SECS};
use agora_client::pool::PoolOpts;
use agora_client::store::Kdf;
use agora_client::{Agora, Network, Options};
use agora_core::rank::Sort;
use agora_e2e::*;
use agora_proto::model::Charter;
use std::time::Duration;

fn opts() -> Options {
    let mut o = Options::new(Network::LoopbackDev);
    o.kdf = Kdf { mem_kib: 1024, iters: 1 };
    o.pool = PoolOpts { connect_timeout: Duration::from_secs(3), op_timeout: Duration::from_secs(20), max_backoff: Duration::from_secs(1), max_events_per_query: 50_000 };
    o.media_worker = Some(build_bins().join("agora-media-worker"));
    o
}
fn client(dir: &std::path::Path, name: &str) -> Agora {
    let mut a = Agora::create(&dir.join(format!("{name}.agora-store")), name.as_bytes(), opts()).unwrap();
    a.store.data.settings.publish_jitter_ms = 0;
    a.store.data.settings.persona_switch_secs = 0;
    a
}

#[test]
fn send_delay_is_exponential_and_bounded() {
    assert_eq!(send_delay(0, 0.5), 0);
    assert_eq!(send_delay(60, 1.0), 0);
    assert_eq!(send_delay(60, (-1.0f64).exp()), 60);
    assert_eq!(send_delay(60, 1e-300), MAX_SEND_DELAY_SECS, "truncated to the relay future-skew window");
    // Mean over a uniform grid matches the truncated exponential mean.
    let n = 100_000;
    let m: f64 = (1..=n).map(|i| send_delay(60, i as f64 / n as f64) as f64).sum::<f64>() / n as f64;
    let expect = 60.0 * (1.0 - (-(MAX_SEND_DELAY_SECS as f64) / 60.0).exp());
    assert!((m - expect).abs() < 1.0, "mean {m} vs {expect}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_send_hides_action_time_and_still_delivers() {
    let tmp = tempfile::tempdir().unwrap();
    let r = RelayProc::start(&tmp.path().join("r"), free_port(), "");
    let mut a = client(tmp.path(), "alice");
    let mut b = client(tmp.path(), "bob");
    let c = a.create_community(0, Charter { name: "d".into(), about: String::new(), rules: String::new(), mods: vec![a.keys(0).unwrap().public()], threshold: 1, relays: vec![r.ws()], media: vec![], lists: vec![] }).await.unwrap();
    b.join(c, vec![r.ws()]).await.unwrap();
    a.store.data.settings.send_delay_mean_secs = 3;
    // Retry until a draw gives a non-zero delay (P(delay=0) = P(U > e^-1/6) ~ 15%).
    let (rep, t0) = loop {
        let t0 = agora_proto::model::unix_now();
        let rep = a.post(0, c, "scheduled post", "x", None, &[]).await.unwrap();
        if rep.scheduled_at.is_some() { break (rep, t0); }
    };
    let at = rep.scheduled_at.unwrap();
    assert!(rep.results.is_empty(), "nothing sent at action time");
    assert_eq!(rep.event.created_at, at, "signed with the planned send time");
    assert!(at > t0 && at <= t0 + MAX_SEND_DELAY_SECS + 1);
    assert!(a.feed(&c, Sort::New, 10).unwrap().iter().any(|f| f.post.title == "scheduled post"), "optimistic: visible locally at once");
    assert_eq!(a.scheduled_len(), 1);
    a.flush_outbox().await.unwrap();
    b.sync(&c).await.unwrap();
    assert!(b.store.get(&rep.event.id).is_none(), "relay doesn't have it before its time");
    let deadline = std::time::Instant::now() + Duration::from_secs(MAX_SEND_DELAY_SECS + 30);
    while a.outbox_len() > 0 {
        assert!(std::time::Instant::now() < deadline, "never sent");
        tokio::time::sleep(Duration::from_millis(500)).await;
        a.flush_outbox().await.unwrap();
    }
    assert!(agora_proto::model::unix_now() >= at, "sent no earlier than scheduled");
    b.sync(&c).await.unwrap();
    assert_eq!(b.store.get(&rep.event.id).map(|x| x.ev.created_at), Some(at));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strip_audio_removes_the_audio_track_before_upload() {
    let tmp = tempfile::tempdir().unwrap();
    let mp4 = tmp.path().join("av.mp4");
    let ok = std::process::Command::new("ffmpeg").args(["-v", "error", "-y", "-f", "lavfi", "-i", "testsrc=size=64x48:rate=10:duration=1", "-f", "lavfi", "-i", "sine=frequency=440:duration=1",
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", "-shortest", "-movflags", "+faststart"]).arg(&mp4).status().map(|s| s.success()).unwrap_or(false);
    if !ok { eprintln!("SKIP: ffmpeg with libx264/aac not available"); return; }
    let probe = |p: &std::path::Path| String::from_utf8_lossy(&std::process::Command::new("ffprobe").args(["-v", "error", "-show_entries", "stream=codec_type", "-of", "csv=p=0"]).arg(p).output().unwrap().stdout).into_owned();
    assert!(probe(&mp4).contains("audio"));
    let r = RelayProc::start(&tmp.path().join("r"), free_port(), "");
    let mut a = client(tmp.path(), "alice");
    let c = a.create_community(0, Charter { name: "v".into(), about: String::new(), rules: String::new(), mods: vec![a.keys(0).unwrap().public()], threshold: 1, relays: vec![r.ws()], media: vec![r.http()], lists: vec![] }).await.unwrap();
    let bytes = std::fs::read(&mp4).unwrap();
    for (strip, expect_audio) in [(false, true), (true, false)] {
        a.store.data.settings.strip_audio = strip;
        let rep = a.post(0, c, "video", "", None, std::slice::from_ref(&bytes)).await.unwrap();
        let p = agora_proto::model::parse_post(&rep.event).unwrap();
        let got = a.fetch_media(&c, &p.media[0]).await.unwrap();
        let out = tmp.path().join(format!("got-{strip}.mp4"));
        std::fs::write(&out, &got).unwrap();
        let streams = probe(&out);
        assert!(streams.contains("video"), "{streams}");
        assert_eq!(streams.contains("audio"), expect_audio, "strip_audio={strip}: {streams}");
        let dec = std::process::Command::new("ffmpeg").args(["-v", "error", "-xerror", "-i"]).arg(&out).args(["-f", "null", "-"]).status().unwrap();
        assert!(dec.success(), "uploaded video still decodes");
    }
}
