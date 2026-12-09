//! The app-embedding layer end to end: agora_client::api::Session (used by the
//! GPUI desktop client) and the C ABI in agora-ffi (Android/iOS/other languages).
//!
//! 1. Session against a real relay: onboarding, invite, feed, post, vote,
//!    comment, search, discover, recovery kit and restore on a "new device".
//! 2. A C program linked against libagora_ffi, under the LD_PRELOAD leak shim in
//!    Tor mode: only the SOCKS port is contacted, no DNS lookups.
use agora_client::api::Session;
use agora_e2e::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

/// Runs the CLI: over loopback unless AGORA_TOR is given (then through that SOCKS proxy).
fn cli(store: &Path, env: &[(&str, &str)], args: &[&str]) -> String {
    let mut c = Command::new(build_bins().join("agora"));
    c.env("AGORA_PASSPHRASE", "moderator pass").env("AGORA_STORE", store).envs(env.iter().copied());
    if !env.iter().any(|e| e.0 == "AGORA_TOR") { c.arg("--dev-loopback"); }
    let o = c.args(args).output().unwrap();
    assert!(o.status.success(), "agora {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn ok(s: &Session, req: Value) -> Value {
    let r: Value = serde_json::from_str(&s.call(&req.to_string())).unwrap();
    assert!(r.get("error").is_none(), "{req}: {r}");
    r["ok"].clone()
}

/// A moderator community with a post and an invite; returns (community id, invite uri).
fn moderator(dir: &Path, env: &[(&str, &str)], relay: &str) -> (String, String) {
    let m = dir.join("mod.store");
    cli(&m, env, &["init"]);
    let out = cli(&m, env, &["community", "create", "--name", "Gardeners", "--about", "growing things", "--relay", relay]);
    let c = out.trim().rsplit(' ').next().unwrap().to_string();
    cli(&m, env, &["post", &c, "--title", "Tomatoes in winter", "--body", "use a greenhouse"]);
    let inv = cli(&m, env, &["invite", &c]).lines().next().unwrap().to_string();
    (c, inv)
}

#[test]
fn session_api_full_flow() {
    let tmp = tempfile::tempdir().unwrap();
    let relay = RelayProc::start(&tmp.path().join("r"), free_port(), "");
    let (c, invite) = moderator(tmp.path(), &[], &relay.ws());
    let _ = c;
    let s = Session::new(&json!({ "store": tmp.path().join("u.store"), "network": "loopback" }).to_string()).unwrap();
    assert_eq!(ok(&s, json!({ "op": "status" }))["exists"], false);
    let me = ok(&s, json!({ "op": "create", "pass": "user passphrase" }))["pubkey"].as_str().unwrap().to_string();
    let p = ok(&s, json!({ "op": "preview_link", "link": invite }));
    assert_eq!(p["type"], "invite");
    let j = ok(&s, json!({ "op": "open_link", "link": invite }));
    assert_eq!(j["verified"], true, "signed by the moderator: {j}");
    let cid = j["joined"][0].as_str().unwrap().to_string();
    let feed = ok(&s, json!({ "op": "feed", "community": cid, "sort": "new" }));
    assert!(feed.to_string().contains("Tomatoes in winter"), "{feed}");
    let post = ok(&s, json!({ "op": "post", "community": cid, "title": "Basil tips", "body": "pinch the flowers" }));
    assert_eq!(post["accepted"], 1);
    let target = feed["items"][0]["id"].as_str().unwrap().to_string();
    ok(&s, json!({ "op": "vote", "target": target, "dir": 1 }));
    ok(&s, json!({ "op": "comment", "parent": target, "body": "works for me" }));
    assert!(ok(&s, json!({ "op": "thread", "post": target })).to_string().contains("works for me"));
    assert!(ok(&s, json!({ "op": "search", "q": "basil" })).to_string().contains("Basil tips"));
    let inv = ok(&s, json!({ "op": "invite", "community": cid }));
    assert!(inv["uri"].as_str().unwrap().starts_with("agora://invite/") && inv["qr_svg"].as_str().unwrap().starts_with("<svg"));
    let kit = ok(&s, json!({ "op": "recovery_kit" }));
    // lose the device: a new session restores the same identity and communities
    let s2 = Session::new(&json!({ "store": tmp.path().join("u2.store"), "network": "loopback" }).to_string()).unwrap();
    ok(&s2, json!({ "op": "restore_kit", "pass": "new passphrase", "kit": kit["kit"], "code": kit["code"] }));
    assert_eq!(ok(&s2, json!({ "op": "personas" }))[0]["pubkey"], me.as_str());
    ok(&s2, json!({ "op": "sync" }));
    assert!(ok(&s2, json!({ "op": "communities" })).to_string().contains("Gardeners"));
    assert!(ok(&s2, json!({ "op": "feed", "community": cid, "sort": "new" })).to_string().contains("Basil tips"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_abi_session_only_talks_to_socks() {
    let tmp = tempfile::tempdir().unwrap();
    let root = workspace_root();
    let so = tmp.path().join("leakcheck.so");
    if !Command::new("cc").args(["-shared", "-fPIC", "-O2", "-o"]).arg(&so).arg(root.join("tools/leakcheck/leakcheck.c")).arg("-ldl").status().map(|s| s.success()).unwrap_or(false) {
        eprintln!("SKIP: no C compiler"); return;
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    assert!(Command::new(cargo).current_dir(&root).args(["build", "-q", "-p", "agora-ffi"]).status().unwrap().success());
    let libdir = root.join("target/debug");
    let prog = tmp.path().join("ffi_demo");
    std::fs::write(tmp.path().join("demo.c"), r#"
#include "agora.h"
#include <stdio.h>
int main(int argc, char **argv) {
    char *err = 0;
    AgoraSession *s = agora_session_new(argv[1], &err);
    if (!s) { fprintf(stderr, "%s\n", err); agora_string_free(err); return 1; }
    for (int i = 2; i < argc; i++) { char *r = agora_call(s, argv[i]); printf("%s\n", r); agora_string_free(r); }
    agora_session_free(s);
    return 0;
}
"#).unwrap();
    let st = Command::new("cc").arg("-I").arg(root.join("crates/agora-ffi/include")).arg(tmp.path().join("demo.c")).arg("-o").arg(&prog)
        .arg("-L").arg(&libdir).arg("-lagora_ffi").arg(format!("-Wl,-rpath,{}", libdir.display())).status().unwrap();
    assert!(st.success(), "C demo builds against include/agora.h");

    let host = "leak-audit-ffi.agora-test-nonexistent";
    let r = RelayProc::start_public(&tmp.path().join("r"), free_port(), &format!("http://{host}"));
    let (socks, _conns) = fake_socks::spawn(HashMap::from([(host.to_string(), r.port)])).await;
    let socks_s = socks.to_string();
    let (_c, invite) = moderator(tmp.path(), &[("AGORA_TOR", &socks_s)], &format!("ws://{host}"));
    let log = tmp.path().join("net.log");
    let cfg = json!({ "store": tmp.path().join("ffi.store"), "network": "tor", "socks": socks_s }).to_string();
    let reqs = [
        json!({ "op": "create", "pass": "ffi passphrase" }),
        json!({ "op": "open_link", "link": invite }),
        json!({ "op": "communities" }),
        json!({ "op": "sync" }),
    ];
    let mut cmd = Command::new(&prog);
    cmd.env("LD_PRELOAD", &so).env("LEAKCHECK_LOG", &log).arg(&cfg);
    for q in &reqs { cmd.arg(q.to_string()); }
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap()).await.unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    let lines: Vec<Value> = stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    for (q, r) in reqs.iter().zip(&lines) { assert!(r.get("error").is_none(), "{q} -> {r}"); }
    assert_eq!(lines[1]["ok"]["verified"], true);
    assert!(lines[2].to_string().contains("Gardeners"));

    let l = std::fs::read_to_string(&log).unwrap();
    let allowed = format!("inet 127.0.0.1 {}", socks.port());
    let mut n = 0;
    for x in l.lines() {
        assert!(!x.starts_with("dns "), "DNS resolution leaked: {x}");
        if (x.starts_with("connect ") || x.starts_with("sendto ")) && !x.contains(" unix ") { assert!(x.ends_with(&allowed), "non-Tor destination: {x}"); n += 1; }
    }
    assert!(n >= 1, "saw the library's connections ({n}); the pool reuses one circuit for these reads");
    eprintln!("ffi leak audit: {n} connections, all to SOCKS; 0 DNS lookups");
}
