//! Static leak check: only agora-net may open outbound network connections or
//! resolve names. The relay may only listen. Everything else must go through
//! the Transport trait (Tor or the loopback-only dev transport).
use std::path::Path;

fn rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() { rs_files(&p, out) } else if p.extension().is_some_and(|x| x == "rs") { out.push(p) }
    }
}

#[test]
fn only_agora_net_touches_the_network() {
    let root = agora_e2e::workspace_root().join("crates");
    let outbound = ["TcpStream", "UdpSocket", "ToSocketAddrs", "to_socket_addrs", "lookup_host", "getaddrinfo", "reqwest", "hyper_util::client", "ureq"];
    let mut violations = vec![];
    for krate in std::fs::read_dir(&root).unwrap().flatten() {
        let name = krate.file_name().to_string_lossy().into_owned();
        // agora-net is the transport; agora-e2e is the test harness (fake relays/SOCKS).
        if name == "agora-net" || name == "agora-e2e" { continue; }
        let src = krate.path().join("src");
        if !src.exists() { continue; }
        let mut files = vec![];
        rs_files(&src, &mut files);
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            for (i, line) in text.lines().enumerate() {
                if line.contains("leak-check: allow") { continue; }
                let code = line.split("//").next().unwrap_or("");
                for pat in outbound {
                    if code.contains(pat) { violations.push(format!("{}:{}: {}", f.display(), i + 1, line.trim())); }
                }
            }
        }
        // Cargo-level: no HTTP client crates outside agora-net.
        let manifest = std::fs::read_to_string(krate.path().join("Cargo.toml")).unwrap();
        for dep in ["reqwest", "ureq", "isahc", "surf", "trust-dns", "hickory"] {
            if manifest.lines().any(|l| l.trim_start().starts_with(dep)) { violations.push(format!("{name}/Cargo.toml depends on {dep}")); }
        }
    }
    assert!(violations.is_empty(), "outbound networking outside agora-net:\n{}", violations.join("\n"));
}

/// The GPUI desktop client: GPUI's HTTP client must be the blocking one, and the
/// app must never open URLs or load images/SVGs from URIs (all content is text).
#[test]
fn desktop_never_loads_remote_content() {
    let src = agora_e2e::workspace_root().join("crates/agora-desktop/src");
    if !src.exists() { return; }
    let mut files = vec![];
    rs_files(&src, &mut files);
    let mut all = String::new();
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for pat in ["open_url", "Resource::Uri", "ImageSource::Uri", "img(", "svg()", "SharedUri", "reveal_path", "open_with_system"] {
                assert!(!code.contains(pat), "{}:{}: remote-content API {pat}: {}", f.display(), i + 1, line.trim());
            }
        }
        all.push_str(&text);
    }
    assert!(all.contains("with_http_client(Arc::new(gpui::http_client::BlockedHttpClient::new()))"), "desktop must install BlockedHttpClient");
    let manifest = std::fs::read_to_string(src.parent().unwrap().join("Cargo.toml")).unwrap();
    assert!(manifest.contains("[workspace]"), "desktop stays out of the core workspace");
}
