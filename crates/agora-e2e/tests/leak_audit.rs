//! Network-leak audit of the real CLI binary.
//!
//! The agora binary runs a full session (init, create community, post with an
//! image, sync, feed, comment, vote, media download) in Tor mode with an
//! LD_PRELOAD shim that records every connect()/sendto() and every libc DNS
//! call. The only permitted destination is the SOCKS port; zero DNS lookups are
//! permitted. Relay hostnames don't exist in DNS, so any local resolution would
//! also make the session fail.
use agora_e2e::*;
use std::collections::HashMap;
use std::process::Command;

fn shim(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let so = dir.join("leakcheck.so");
    let src = workspace_root().join("tools/leakcheck/leakcheck.c");
    let ok = Command::new("cc").args(["-shared", "-fPIC", "-O2", "-o"]).arg(&so).arg(&src).arg("-ldl").status().ok()?.success();
    ok.then_some(so)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_session_only_talks_to_socks_and_never_resolves() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(so) = shim(tmp.path()) else { eprintln!("SKIP: no C compiler for the LD_PRELOAD shim"); return; };
    let bins = build_bins();
    let host = "leak-audit-relay.agora-test-nonexistent";
    let r = RelayProc::start_public(&tmp.path().join("r"), free_port(), &format!("http://{host}"));
    let (socks, _log) = fake_socks::spawn(HashMap::from([(host.to_string(), r.port)])).await;
    let log = tmp.path().join("net.log");
    let store = tmp.path().join("s.store");
    let img = tmp.path().join("photo.png");
    std::fs::write(&img, png_with_metadata(40, 30, 9)).unwrap();
    let run = |args: &[&str]| -> String {
        let out = Command::new(bins.join("agora"))
            .env("LD_PRELOAD", &so).env("LEAKCHECK_LOG", &log).env("AGORA_PASSPHRASE", "correct horse battery").env("AGORA_STORE", &store)
            .env("AGORA_TOR", socks.to_string()).args(args).output().unwrap();
        assert!(out.status.success(), "agora {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    run(&["init"]);
    run(&["settings", "persona-switch-delay", "2"]);
    let relay = format!("ws://{host}");
    let media = format!("http://{host}");
    let out = run(&["community", "create", "--name", "audit", "--relay", &relay, "--media", &media]);
    let c = out.trim().rsplit(' ').next().unwrap().to_string();
    let out = run(&["post", &c, "--title", "audited", "--body", "hello", "--image", img.to_str().unwrap(), "--link", "https://example.com/?utm_source=x"]);
    let post = out.split_whitespace().next().unwrap().to_string();
    run(&["sync"]);
    let feed = run(&["feed", &c, "--sort", "new"]);
    assert!(feed.contains("audited"), "{feed}");
    run(&["persona", "new", "alt"]);
    run(&["--persona", "1", "comment", &post, "a comment from another persona"]);
    run(&["--persona", "1", "vote", &post, "up"]);
    let outdir = tmp.path().join("dl");
    run(&["media", &post, outdir.to_str().unwrap()]);
    assert_eq!(std::fs::read_dir(&outdir).unwrap().count(), 1);

    let lines = std::fs::read_to_string(&log).unwrap();
    let allowed = format!("inet 127.0.0.1 {}", socks.port());
    let mut connects = 0;
    for l in lines.lines() {
        assert!(!l.starts_with("dns "), "DNS resolution leaked: {l}");
        if l.starts_with("connect ") || l.starts_with("sendto ") {
            // AF_UNIX sockets are local IPC (none are expected, but they are not network leaks).
            if l.contains(" unix ") { continue; }
            assert!(l.ends_with(&allowed), "non-Tor network destination: {l}");
            connects += 1;
        }
    }
    assert!(connects >= 5, "audit saw the session's connections ({connects})\n{lines}");
    eprintln!("leak audit: {connects} connections, all to the SOCKS port; 0 DNS lookups");
}

/// The browser UI in Tor mode: the UI process (under the shim) may only reach the
/// SOCKS port, even while serving media to the browser; the browser itself only
/// ever talks to 127.0.0.1 (enforced by CSP, checked in web_ui.rs).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_ui_session_only_talks_to_socks() {
    use agora_e2e::web::*;
    let tmp = tempfile::tempdir().unwrap();
    let Some(so) = shim(tmp.path()) else { eprintln!("SKIP: no C compiler for the LD_PRELOAD shim"); return; };
    let bins = build_bins();
    let host = "leak-audit-ui.agora-test-nonexistent";
    let r = RelayProc::start_public(&tmp.path().join("r"), free_port(), &format!("http://{host}"));
    let (socks, _l) = fake_socks::spawn(HashMap::from([(host.to_string(), r.port)])).await;
    let log = tmp.path().join("net.log");
    let store = tmp.path().join("s.store");
    let cmd = || { let mut c = Command::new(bins.join("agora")); c.env("LD_PRELOAD", &so).env("LEAKCHECK_LOG", &log).env("AGORA_PASSPHRASE", "correct horse battery").env("AGORA_STORE", &store).env("AGORA_TOR", socks.to_string()); c };
    assert!(cmd().arg("init").status().unwrap().success());
    let (mut child, port, token) = spawn_ui(&mut cmd());
    let (cookie, csrf) = login(port, &token).await;
    let ck = ("Cookie", cookie.as_str());
    let urlenc = ("Content-Type", "application/x-www-form-urlencoded");
    let res = http(port, "POST", "/create", &[ck, urlenc], &form(&[("csrf", &csrf), ("name", "audit"), ("relays", &format!("ws://{host}")), ("media", &format!("http://{host}"))])).await;
    assert_eq!(res.status, 303, "{}", res.text());
    let c = res.headers["location"].trim_start_matches("/c/").to_string();
    let bnd = "b0und";
    let mp = multipart(bnd, &[("csrf", &csrf), ("community", &c), ("title", "ui audited"), ("body", "x")], Some(("image", "image/png", &png_with_metadata(30, 20, 5))));
    let res = http(port, "POST", "/post", &[ck, ("Content-Type", &format!("multipart/form-data; boundary={bnd}"))], &mp).await;
    assert_eq!(res.status, 303, "{}", res.text());
    let page = http(port, "GET", &res.headers["location"], &[ck], b"").await.text();
    let src = between(&page, "src=\"", "\"").unwrap().to_string();
    assert_eq!(http(port, "GET", &src, &[ck], b"").await.status, 200, "media served via Tor fetch");
    assert_eq!(http(port, "POST", "/sync", &[ck, urlenc], &form(&[("csrf", &csrf), ("back", "/")])).await.status, 303);
    child.kill().ok(); child.wait().ok();

    let lines = std::fs::read_to_string(&log).unwrap();
    let allowed = format!("inet 127.0.0.1 {}", socks.port());
    let mut n = 0;
    for l in lines.lines() {
        assert!(!l.starts_with("dns "), "DNS resolution leaked: {l}");
        if (l.starts_with("connect ") || l.starts_with("sendto ")) && !l.contains(" unix ") { assert!(l.ends_with(&allowed), "non-Tor destination: {l}"); n += 1; }
    }
    assert!(n >= 4, "saw the UI session's connections ({n})");
    eprintln!("ui leak audit: {n} outbound connections, all to the SOCKS port; 0 DNS lookups");
}
