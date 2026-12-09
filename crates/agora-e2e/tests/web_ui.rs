//! E2E for 'agora ui': drives the real binary over HTTP like a browser would.
use agora_e2e::web::*;
use agora_e2e::*;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_ui_full_flow_and_hardening() {
    let tmp = tempfile::tempdir().unwrap();
    let bins = build_bins();
    let relay = RelayProc::start(&tmp.path().join("r"), free_port(), "");
    let store = tmp.path().join("u.store");
    let agora = |args: &[&str]| { let o = Command::new(bins.join("agora")).env("AGORA_PASSPHRASE", "correct horse battery").env("AGORA_STORE", &store).arg("--dev-loopback").args(args).output().unwrap(); assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr)); };
    agora(&["init"]);
    agora(&["settings", "persona-switch-delay", "0"]);
    let port = free_port();
    let mut child = Command::new(bins.join("agora")).env("AGORA_PASSPHRASE", "correct horse battery").env("AGORA_STORE", &store)
        .args(["--dev-loopback", "ui", "--port", &port.to_string()]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut token = String::new();
    for _ in 0..5 { let mut l = String::new(); out.read_line(&mut l).unwrap(); if let Some(t) = l.trim().split("login?t=").nth(1) { token = t.to_string(); break; } }
    assert_eq!(token.len(), 64, "login link printed");
    std::thread::spawn(move || { let mut s = String::new(); while out.read_line(&mut s).map(|n| n > 0).unwrap_or(false) { s.clear(); } });

    // --- authentication & origin hardening
    assert_eq!(http(port, "GET", "/", &[], b"").await.status, 401, "no cookie -> refused");
    assert_eq!(http(port, "GET", &format!("/login?t={}", "0".repeat(64)), &[], b"").await.status, 403, "wrong token");
    let r = http(port, "GET", &format!("/login?t={token}"), &[], b"").await;
    assert_eq!(r.status, 303);
    let cookie = r.headers["set-cookie"].split(';').next().unwrap().to_string();
    assert!(r.headers["set-cookie"].contains("HttpOnly") && r.headers["set-cookie"].contains("SameSite=Strict"));
    let ck = [("Cookie", cookie.as_str())];
    assert_eq!(http(port, "GET", "/", &[("Cookie", &cookie), ("Host", "evil.example:80")], b"").await.status, 403, "DNS-rebinding host refused");
    let home = http(port, "GET", "/", &ck, b"").await;
    assert_eq!(home.status, 200);
    for (h, must) in [("content-security-policy", "default-src 'none'"), ("content-security-policy", "frame-ancestors 'none'"), ("referrer-policy", "no-referrer"), ("x-content-type-options", "nosniff"), ("cache-control", "no-store")] {
        assert!(home.headers.get(h).is_some_and(|v| v.contains(must)), "{h} must contain {must}: {:?}", home.headers.get(h));
    }
    assert!(!home.headers["content-security-policy"].contains("script-src"), "no scripts allowed at all");
    let html = home.text();
    let csrf = between(&html, "name=csrf value=\"", "\"").unwrap().to_string();
    let urlenc = ("Content-Type", "application/x-www-form-urlencoded");

    let create = form(&[("name", "Cats"), ("about", "all about cats"), ("relays", &relay.ws()), ("media", &relay.http())]);
    assert_eq!(http(port, "POST", "/create", &[ck[0], urlenc], &create).await.status, 403, "no CSRF token");
    let mut with = create.clone(); with.extend_from_slice(format!("&csrf={csrf}").as_bytes());
    assert_eq!(http(port, "POST", "/create", &[ck[0], urlenc, ("Origin", "http://evil.example")], &with).await.status, 403, "cross-origin POST");
    let r = http(port, "POST", "/create", &[ck[0], urlenc, ("Origin", &format!("http://127.0.0.1:{port}"))], &with).await;
    assert_eq!(r.status, 303, "{}", r.text());
    let c = r.headers["location"].trim_start_matches("/c/").to_string();
    assert_eq!(c.len(), 64);

    // --- post with an image (multipart), XSS attempt in the title, a tracking link
    let img = png_with_metadata(60, 40, 3);
    let bnd = "----agoraTestBoundary";
    let mut mp = Vec::new();
    for (k, v) in [("csrf", csrf.as_str()), ("community", c.as_str()), ("title", "<script>alert(1)</script> cute cat"), ("body", "look\nat this"), ("link", "https://example.com/cat?utm_source=x&id=7")] {
        mp.extend_from_slice(format!("--{bnd}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes());
    }
    mp.extend_from_slice(format!("--{bnd}\r\nContent-Disposition: form-data; name=\"image\"; filename=\"cat.png\"\r\nContent-Type: image/png\r\n\r\n").as_bytes());
    mp.extend_from_slice(&img);
    mp.extend_from_slice(format!("\r\n--{bnd}--\r\n").as_bytes());
    let ctype = format!("multipart/form-data; boundary={bnd}");
    let r = http(port, "POST", "/post", &[ck[0], ("Content-Type", &ctype)], &mp).await;
    assert_eq!(r.status, 303, "{}", r.text());
    let post = r.headers["location"].trim_start_matches("/p/").to_string();

    let page = http(port, "GET", &format!("/p/{post}"), &ck, b"").await.text();
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt; cute cat") && !page.contains("<script>"), "title escaped");
    assert!(page.contains("https://example.com/cat?id=7") && !page.contains("utm_source"), "tracking stripped, link shown as text");
    // Nothing on the page may make the browser contact anything but this origin.
    for attr in ["src=\"", "href=\"", "action=\""] {
        let mut rest = page.as_str();
        while let Some(i) = rest.find(attr) { let v = &rest[i + attr.len()..]; let v = &v[..v.find('"').unwrap()]; assert!(v.starts_with('/') && !v.starts_with("//"), "external reference {attr}{v}"); rest = &rest[i + attr.len()..]; }
    }
    let src = between(&page, "<img alt=\"\" src=\"", "\"").expect("image rendered").to_string();
    let m = http(port, "GET", &src, &ck, b"").await;
    assert_eq!(m.status, 200);
    assert_eq!(m.headers["content-type"], "image/png");
    assert!(m.headers["content-security-policy"].contains("sandbox"));
    assert!(m.body.starts_with(b"\x89PNG") && m.body != img, "served the sanitized blob");
    assert!(!m.body.windows(4).any(|w| w == b"tEXt" || w == b"eXIf"), "metadata stripped");

    // --- comment, vote, save, saved page
    let r = http(port, "POST", "/comment", &[ck[0], urlenc], &form(&[("csrf", &csrf), ("parent", &post), ("body", "so cute"), ("back", &format!("/p/{post}"))])).await;
    assert_eq!(r.status, 303, "{}", r.text());
    // a second persona (creating one switches to it) upvotes; self-votes are refused
    http(port, "POST", "/persona/new", &[ck[0], urlenc], &form(&[("csrf", &csrf), ("label", "alt")])).await;
    assert!(http(port, "GET", "/settings", &ck, b"").await.text().contains("alt"));
    let r = http(port, "POST", "/vote", &[ck[0], urlenc], &form(&[("csrf", &csrf), ("target", &post), ("dir", "1"), ("back", "//evil.example/")])).await;
    assert_eq!(r.status, 303, "{}", r.text());
    assert_eq!(r.headers["location"], "/", "open redirect blocked");
    http(port, "POST", "/save", &[ck[0], urlenc], &form(&[("csrf", &csrf), ("id", &post), ("back", "/saved")])).await;
    assert!(http(port, "GET", "/saved", &ck, b"").await.text().contains("cute cat"));
    let page = http(port, "GET", &format!("/p/{post}"), &ck, b"").await.text();
    assert!(page.contains("so cute"), "comment shown");
    let feed = http(port, "GET", &format!("/c/{c}?sort=new"), &ck, b"").await.text();
    assert!(feed.contains("1 comments") && feed.contains("cute cat"), "{feed}");
    assert!(feed.contains("<span class=score>1</span>"), "upvote counted");


    // --- moderation: creator is the moderator (persona 0)
    http(port, "POST", "/persona", &[ck[0], urlenc], &form(&[("csrf", &csrf), ("persona", "0"), ("back", "/")])).await;
    let r = http(port, "POST", "/mod", &[ck[0], urlenc], &form(&[("csrf", &csrf), ("community", &c), ("action", "remove"), ("target", &post), ("reason", "test"), ("back", &format!("/c/{c}"))])).await;
    assert_eq!(r.status, 303, "{}", r.text());
    let log = http(port, "GET", &format!("/c/{c}/modlog"), &ck, b"").await.text();
    assert!(log.contains("remove") && log.contains("Effective"), "{log}");
    assert!(!http(port, "GET", &format!("/c/{c}?sort=new"), &ck, b"").await.text().contains("cute cat"), "removed post leaves the feed");
    assert!(http(port, "GET", &format!("/p/{post}"), &ck, b"").await.text().contains("Removed by the moderators"));

    // --- data saver: media is not auto-loaded
    http(port, "POST", "/settings", &[ck[0], urlenc], &form(&[("csrf", &csrf), ("data_saver", "1"), ("show_removed", "1"), ("persona_switch_secs", "0"), ("rules", "")])).await;
    let page = http(port, "GET", &format!("/p/{post}"), &ck, b"").await.text();
    assert!(!page.contains("<img") && page.contains("data saver is on"), "data saver hides media");

    // the CLI sees what the UI did
    child.kill().ok(); child.wait().ok();
    let o = Command::new(bins.join("agora")).env("AGORA_PASSPHRASE", "correct horse battery").env("AGORA_STORE", &store).args(["--dev-loopback", "saved"]).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("cute cat"));
    drop(relay);
}

/// A post's media stays loadable when the server named in its URL is gone, as
/// long as any of the community's media servers has the blob (fetch by hash).
#[test]
fn media_fetch_falls_back_to_community_servers_by_hash() {
    let tmp = tempfile::tempdir().unwrap();
    let bins = build_bins();
    // The relay advertises a dead public URL, so imeta URLs point nowhere useful.
    let relay = RelayProc::start_public(&tmp.path().join("r"), free_port(), "http://127.0.0.1:9");
    let store = tmp.path().join("u.store");
    let run = |args: &[&str]| { let o = std::process::Command::new(bins.join("agora")).env("AGORA_PASSPHRASE", "correct horse battery").env("AGORA_STORE", &store).arg("--dev-loopback").args(args).output().unwrap(); assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr)); String::from_utf8_lossy(&o.stdout).into_owned() };
    run(&["init"]);
    let c = run(&["community", "create", "--name", "m", "--relay", &relay.ws(), "--media", &relay.http()]).trim().rsplit(' ').next().unwrap().to_string();
    let img = tmp.path().join("i.png");
    std::fs::write(&img, png_with_metadata(20, 20, 1)).unwrap();
    let post = run(&["post", &c, "--title", "t", "--image", img.to_str().unwrap()]).split_whitespace().next().unwrap().to_string();
    let out = tmp.path().join("dl");
    run(&["media", &post, out.to_str().unwrap()]);
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1);
}

/// Themes and WASM ranking plugins through the browser UI, including hostile input.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_ui_themes_and_plugins() {
    let tmp = tempfile::tempdir().unwrap();
    let bins = build_bins();
    let relay = RelayProc::start(&tmp.path().join("r"), free_port(), "");
    let store = tmp.path().join("u.store");
    let mut cmd = std::process::Command::new(bins.join("agora"));
    cmd.env("AGORA_PASSPHRASE", "correct horse battery").env("AGORA_STORE", &store).arg("--dev-loopback");
    assert!(std::process::Command::new(bins.join("agora")).env("AGORA_PASSPHRASE", "correct horse battery").env("AGORA_STORE", &store).args(["--dev-loopback", "init"]).status().unwrap().success());
    let (mut child, port, token) = spawn_ui(&mut cmd);
    let (cookie, csrf) = login(port, &token).await;
    let ck = ("Cookie", cookie.as_str());
    let urlenc = ("Content-Type", "application/x-www-form-urlencoded");
    let r = http(port, "POST", "/create", &[ck, urlenc], &form(&[("csrf", &csrf), ("name", "t"), ("relays", &relay.ws())])).await;
    let c = r.headers["location"].trim_start_matches("/c/").to_string();
    let bnd = "zz";
    let mp = multipart(bnd, &[("csrf", &csrf), ("community", &c), ("title", "plain post"), ("body", "")], None);
    assert_eq!(http(port, "POST", "/post", &[ck, ("Content-Type", &format!("multipart/form-data; boundary={bnd}"))], &mp).await.status, 303);

    // theme + accent; CSS injection through the accent is refused
    let s = |theme: &str, acc: &str| form(&[("csrf", &csrf), ("web_theme", theme), ("web_accent", acc), ("persona_switch_secs", "0"), ("rules", "")]);
    assert_eq!(http(port, "POST", "/settings", &[ck, urlenc], &s("contrast", "#12ab34")).await.status, 303);
    let css = http(port, "GET", "/theme.css", &[ck], b"").await.text();
    assert!(css.contains("--bg:#000") && css.contains("--accent:#12ab34"), "{css}");
    assert_eq!(http(port, "POST", "/settings", &[ck, urlenc], &s("dark", "red}body{background:url(http://x)")).await.status, 400);
    assert!(!http(port, "GET", "/theme.css", &[ck], b"").await.text().contains("url("));
    assert!(http(port, "GET", "/theme.css", &[], b"").await.text().is_empty(), "no settings leak without the session");

    // plugin: doubles every score -> feed says "boosted by you"
    let sig = "(param f64 f64 f64 f64 f64 f64 f64 f64) (result f64)";
    let good = wat::parse_str(format!("(module (memory 1) (func (export \"score\") {sig} f64.const 2))")).unwrap();
    let up = |bytes: &[u8]| multipart(bnd, &[("csrf", &csrf)], Some(("wasm", "application/wasm", bytes)));
    let ct = format!("multipart/form-data; boundary={bnd}");
    let r = http(port, "POST", "/plugin", &[ck, ("Content-Type", &ct)], &up(&good)).await;
    assert_eq!(r.status, 303, "{}", r.text());
    let feed = http(port, "GET", &format!("/c/{c}?sort=new"), &[ck], b"").await.text();
    assert!(feed.contains("boosted by you"), "{feed}");
    // a plugin that imports anything (here: a host function) is rejected
    let evil = wat::parse_str(format!("(module (import \"env\" \"net\" (func)) (func (export \"score\") {sig} f64.const 1))")).unwrap();
    assert_eq!(http(port, "POST", "/plugin", &[ck, ("Content-Type", &ct)], &up(&evil)).await.status, 400);
    // CSRF is enforced on the multipart plugin upload too
    let nocsrf = multipart(bnd, &[], Some(("wasm", "application/wasm", &good)));
    assert_eq!(http(port, "POST", "/plugin", &[ck, ("Content-Type", &ct)], &nocsrf).await.status, 403);
    let settings = http(port, "GET", "/settings", &[ck], b"").await.text();
    assert_eq!(settings.matches("action=\"/plugin/remove\"").count(), 1);
    assert_eq!(http(port, "POST", "/plugin/remove", &[ck, urlenc], &form(&[("csrf", &csrf), ("i", "0")])).await.status, 303);
    assert!(!http(port, "GET", &format!("/c/{c}?sort=new"), &[ck], b"").await.text().contains("boosted by you"));
    child.kill().ok(); child.wait().ok();
}
