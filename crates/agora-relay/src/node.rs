//! One-command community node: relay + Blossom media mirror + hash-list hook +
//! Tor onion service, with storage and bandwidth caps and a health endpoint.
//!
//!   agora-relay node up --dir ~/agora-node
//!
//! creates the directory on first run (config, torrc, hashlists/), starts a
//! private Tor process that publishes the node as an onion service with Tor's
//! proof-of-work DoS defenses, and serves until stopped. Tor exits with the node
//! (it is started as an "owned" process). Nothing listens on a public interface:
//! the relay binds 127.0.0.1 and is reachable only through the onion address.
use crate::config::Config;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct InitOpts {
    pub name: String,
    pub port: u16,
    pub max_db_mb: u64,
    pub max_media_mb: u64,
    /// Tor bandwidth cap in KiB/s (0 = Tor's default, unlimited).
    pub bandwidth_kib: u64,
    /// Text-only seed node: no media at all, tight caps, viewer on.
    pub text_only: bool,
    /// Serve the read-only web viewer at /v/ (on by default for text-only nodes).
    pub viewer: bool,
}
impl Default for InitOpts {
    fn default() -> Self { Self { name: "agora community node".into(), port: 7777, max_db_mb: 4096, max_media_mb: 16384, bandwidth_kib: 0, text_only: false, viewer: false } }
}
impl InitOpts {
    /// Defaults for a cheap, public text-only seed node: 1 GiB of text, 256 KiB/s of
    /// Tor bandwidth, no media, the web viewer on.
    pub fn text_only() -> Self { Self { name: "agora seed node".into(), max_db_mb: 1024, max_media_mb: 512, bandwidth_kib: 256, text_only: true, viewer: true, ..Default::default() } }
}

fn private_dir(p: &Path) -> Result<()> {
    std::fs::create_dir_all(p)?;
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?; }
    Ok(())
}

fn toml_str(s: &str) -> String { serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into()) }

pub fn config_path(dir: &Path) -> PathBuf { dir.join("relay.toml") }

/// Create the node directory. Never overwrites an existing relay.toml (operator edits win);
/// the torrc is regenerated from it on every start.
pub fn init(dir: &Path, o: &InitOpts) -> Result<bool> {
    private_dir(dir)?;
    private_dir(&dir.join("hashlists"))?;
    let cfgp = config_path(dir);
    if cfgp.exists() { return Ok(false); }
    let data = dir.join("data");
    let cfg = format!(
"# Agora community node. Edit and restart. Every option is in docs/OPERATING.md.
name = {name}
listen = \"127.0.0.1:{port}\"
data_dir = {data}

[storage]
max_db_mb = {db}
max_media_mb = {media}

{media_section}
[viewer]
# Read-only web pages at /v/ on this node's address (no JavaScript, no accounts).
enabled = {viewer}
# Also serve ONLY the viewer on the regular web (pages say they aren't anonymous):
# listen = \"0.0.0.0:8080\"
# Read other relays too (failover), through this node's Tor:
# relays = [\"ws://other.onion\"]
renders_per_sec = {rps}
{limits}
[node]
bandwidth_kib = {bw}
",
        name = toml_str(&o.name), port = o.port, data = toml_str(&data.display().to_string()), db = o.max_db_mb, media = o.max_media_mb,
        bw = o.bandwidth_kib, viewer = o.viewer || o.text_only, rps = if o.text_only { 5 } else { 20 },
        media_section = if o.text_only {
            "[media]\n# Text-only seed node: no media is uploaded, stored or served (uploads get 403).\n# Communities keep their media on their other servers.\nenabled = false\n".to_string()
        } else {
            format!("[media]\n# Drop *.sha256 / *.phash hash lists from your list provider here.\nhashlist_dir = {}\n# Optional screening program (exit 0 = allow, 1 = reject):\n# screen_command = [\"/usr/local/bin/my-screen\"]\n", toml_str(&dir.join("hashlists").display().to_string()))
        },
        limits = if o.text_only { "\n[limits]\n# Small, steady load: a text-only node is meant to be cheap to run.\nmax_connections = 256\nglobal_events_per_sec = 50\n" } else { "" });
    std::fs::write(&cfgp, cfg)?;
    Ok(true)
}

/// relay.toml may contain a [node] table that the relay config doesn't know; split it off.
#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct NodeSection { bandwidth_kib: u64 }

pub fn load(dir: &Path) -> Result<(Config, u64)> {
    let s = std::fs::read_to_string(config_path(dir)).with_context(|| format!("no node at {} (run 'agora-relay node init')", dir.display()))?;
    let mut v: toml::Table = toml::from_str(&s)?;
    let node: NodeSection = v.remove("node").map(|n| n.try_into()).transpose()?.unwrap_or_default();
    let cfg: Config = toml::Value::Table(v).try_into()?;
    Ok((cfg, node.bandwidth_kib))
}

/// The node's torrc. `socks`: a loopback SOCKS port for the viewer to read other
/// relays through (only when the operator lists some); otherwise Tor is server-only.
pub fn torrc(dir: &Path, port: u16, bandwidth_kib: u64, socks: Option<u16>) -> String {
    let t = dir.join("tor");
    let socks = socks.map_or("SocksPort 0".to_string(), |p| format!("SocksPort 127.0.0.1:{p} IsolateSOCKSAuth"));
    let mut s = format!(
"DataDirectory {data}
{socks}
Log notice file {log}
HiddenServiceDir {hs}
HiddenServicePort 80 127.0.0.1:{port}
# Onion-service proof-of-work DoS defense (tor >= 0.4.8)
HiddenServicePoWDefensesEnabled 1
HiddenServicePoWQueueRate 250
HiddenServicePoWQueueBurst 2500
HiddenServiceEnableIntroDoSDefense 1
HiddenServiceEnableIntroDoSRatePerSec 25
HiddenServiceEnableIntroDoSBurstPerSec 200
HiddenServiceMaxStreams 64
HiddenServiceMaxStreamsCloseCircuit 1
",
        data = t.join("data").display(), log = t.join("tor.log").display(), hs = t.join("hs").display());
    if bandwidth_kib > 0 { s.push_str(&format!("BandwidthRate {bandwidth_kib} KBytes\nBandwidthBurst {} KBytes\n", bandwidth_kib * 2)); }
    s
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NodeInfo { pub relay: String, pub media: String, pub onion: Option<String>, pub local: String, pub health: String }

/// Start Tor for the node and wait for the onion service. Returns (child, onion host).
async fn start_tor(dir: &Path, port: u16, bw: u64, socks: Option<u16>, tor_bin: &str) -> Result<(tokio::process::Child, String)> {
    let t = dir.join("tor");
    private_dir(&t)?;
    private_dir(&t.join("data"))?;
    private_dir(&t.join("hs"))?;
    std::fs::write(t.join("torrc"), torrc(dir, port, bw, socks))?;
    let log = t.join("tor.log");
    let _ = std::fs::remove_file(&log);
    let child = tokio::process::Command::new(tor_bin)
        .arg("-f").arg(t.join("torrc"))
        // Tor exits by itself if this process dies (even on SIGKILL).
        .arg("__OwningControllerProcess").arg(std::process::id().to_string())
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).kill_on_drop(true)
        .spawn().with_context(|| format!("starting {tor_bin} (install Tor, or use --no-tor for a local test node)"))?;
    let start = Instant::now();
    loop {
        let l = std::fs::read_to_string(&log).unwrap_or_default();
        let host = std::fs::read_to_string(t.join("hs/hostname")).unwrap_or_default();
        if l.contains("Bootstrapped 100%") && host.trim().ends_with(".onion") { return Ok((child, host.trim().to_string())); }
        if start.elapsed() > Duration::from_secs(300) { bail!("Tor did not bootstrap in 5 minutes; see {}", log.display()); }
        if let Some(pct) = l.lines().rev().find_map(|x| x.split("Bootstrapped ").nth(1)).and_then(|x| x.split('%').next()) { eprintln!("tor: {pct}%"); }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// What `node up --demo` seeded, kept in demo.json so later starts print it again.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DemoInfo { pub community: String, pub deep_reply: String, pub invite: String }

/// Run the node until Ctrl-C / SIGTERM. With `demo`, the demo community is seeded
/// on first start (see demo.rs).
pub async fn run(dir: &Path, use_tor: bool, tor_bin: &str, demo: bool) -> Result<()> {
    let (mut cfg, bw) = load(dir)?;
    let port: u16 = cfg.listen.rsplit(':').next().and_then(|p| p.parse().ok()).context("listen must be 127.0.0.1:<port>")?;
    if !cfg.listen.starts_with("127.0.0.1:") { bail!("a node must listen on 127.0.0.1 (it is published through Tor)"); }
    let mut tor = None;
    let info = if use_tor {
        // The viewer reads other relays through this node's Tor, if the operator lists any.
        let socks = if cfg.viewer.enabled && !cfg.viewer.relays.is_empty() && cfg.viewer.tor_socks.is_none() {
            Some(std::net::TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port())
        } else { None };
        let (child, onion) = start_tor(dir, port, bw, socks, tor_bin).await?;
        tor = Some(child);
        if let Some(p) = socks { cfg.viewer.tor_socks = Some(format!("127.0.0.1:{p}")); }
        if cfg.viewer.onion_url.is_none() { cfg.viewer.onion_url = Some(format!("http://{onion}")); }
        cfg.public_url = format!("http://{onion}");
        NodeInfo { relay: format!("ws://{onion}"), media: format!("http://{onion}"), onion: Some(onion), local: format!("ws://{}", cfg.listen), health: format!("http://{}/health", cfg.listen) }
    } else {
        cfg.public_url = format!("http://{}", cfg.listen);
        NodeInfo { relay: format!("ws://{}", cfg.listen), media: format!("http://{}", cfg.listen), onion: None, local: format!("ws://{}", cfg.listen), health: format!("http://{}/health", cfg.listen) }
    };
    std::fs::write(dir.join("node.json"), serde_json::to_string_pretty(&info)?)?;
    let demo_path = dir.join("demo.json");
    if demo && !demo_path.exists() {
        let now = agora_proto::model::unix_now();
        eprintln!("seeding the demo community (signing and proof-of-work take a few seconds)…");
        let relays = vec![info.relay.clone()];
        let d = tokio::task::spawn_blocking(move || crate::demo::generate(&relays, now, true)).await?;
        let db = crate::db::Db::open(&cfg.data_dir)?;
        crate::demo::seed_db(&db, &d, now)?;
        let invite = agora_proto::social::AgoraLink::Community { id: d.community, relays: vec![info.relay.clone()] }.to_uri();
        std::fs::write(&demo_path, serde_json::to_string_pretty(&DemoInfo { community: d.community.to_hex(), deep_reply: d.deep_reply.to_hex(), invite })?)?;
    }
    let demo_info: Option<DemoInfo> = std::fs::read_to_string(&demo_path).ok().and_then(|s| serde_json::from_str(&s).ok());
    println!("Your Agora community node is starting.");
    println!("  relay:  {}", info.relay);
    if cfg.media.enabled { println!("  media:  {}", info.media); } else { println!("  media:  disabled (text-only node)"); }
    println!("  health: {}", info.health);
    let web = info.onion.as_ref().map_or(format!("http://{}", cfg.listen), |o| format!("http://{o}"));
    if cfg.viewer.enabled { println!("  viewer: {web}/v/ (read-only web pages{})", if info.onion.is_some() { ", open in Tor Browser" } else { "" }); }
    if let Some(l) = &cfg.viewer.listen { println!("  viewer on the regular web: {l} (pages tell readers it isn't anonymous)"); }
    if info.onion.is_none() { println!("  (no Tor: reachable from this machine only; for testing)"); }
    if let Some(d) = &demo_info {
        println!("Demo community:");
        println!("  read:   {web}/v/c/{}", d.community);
        println!("  a reply deep in a thread: {web}/v/r/{}#reply", d.deep_reply);
        println!("  invite (paste into Agora → Join): {}", d.invite);
    }
    println!("Create a community on it from the app (Start a community → servers: {}), or add it to an existing community's charter.", info.relay);
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    let serve = crate::serve(cfg);
    tokio::select! {
        r = serve => r?,
        _ = shutdown_signal() => {}
        st = async { match tor.as_mut() { Some(c) => c.wait().await.ok(), None => std::future::pending().await } } => bail!("Tor exited unexpectedly ({st:?}); see {}", dir.join("tor/tor.log").display()),
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) { Ok(s) => s, Err(_) => { let _ = tokio::signal::ctrl_c().await; return; } };
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    { let _ = tokio::signal::ctrl_c().await; }
}

/// Offline status: node info, database numbers and caps, and Tor's last bootstrap line.
pub fn status(dir: &Path) -> Result<serde_json::Value> {
    let (cfg, bw) = load(dir)?;
    let db = crate::db::Db::open(&cfg.data_dir)?;
    let stats = db.stats()?;
    let info: Option<NodeInfo> = std::fs::read_to_string(dir.join("node.json")).ok().and_then(|s| serde_json::from_str(&s).ok());
    let tor = std::fs::read_to_string(dir.join("tor/tor.log")).ok().and_then(|l| l.lines().rev().find(|x| x.contains("Bootstrapped")).map(String::from));
    let db_bytes = db.db_bytes()?;
    let media_bytes = db.blob_bytes()?;
    Ok(serde_json::json!({
        "node": info, "events": stats["events"], "blobs": stats["blobs"], "screening_hits": stats["screening_hits"],
        "hashlist_exact": stats["hashlist_exact"], "hashlist_phash": stats["hashlist_phash"],
        "db_bytes": db_bytes, "max_db_bytes": cfg.storage.max_db_mb.saturating_mul(1 << 20),
        "media_bytes": media_bytes, "max_media_bytes": cfg.storage.max_media_mb.saturating_mul(1 << 20),
        "bandwidth_kib": bw, "tor": tor,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn init_load_and_torrc() {
        let d = std::env::temp_dir().join(format!("agora-node-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert!(init(&d, &InitOpts { name: "my \"node\"".into(), port: 7799, bandwidth_kib: 512, ..Default::default() }).unwrap());
        assert!(!init(&d, &InitOpts::default()).unwrap(), "never overwrites");
        let (cfg, bw) = load(&d).unwrap();
        assert_eq!(cfg.name, "my \"node\"");
        assert_eq!(cfg.listen, "127.0.0.1:7799");
        assert_eq!(cfg.storage.max_db_mb, 4096);
        assert_eq!(cfg.media.hashlist_dir.as_deref(), Some(d.join("hashlists").as_path()));
        assert_eq!(bw, 512);
        let rc = torrc(&d, 7799, bw, None);
        assert!(rc.contains("HiddenServicePort 80 127.0.0.1:7799") && rc.contains("HiddenServicePoWDefensesEnabled 1") && rc.contains("BandwidthRate 512 KBytes") && rc.contains("SocksPort 0"));
        assert!(torrc(&d, 7799, bw, Some(9999)).contains("SocksPort 127.0.0.1:9999 IsolateSOCKSAuth"));
        assert!(!cfg.viewer.enabled && cfg.media.enabled);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn text_only_node_config() {
        let d = std::env::temp_dir().join(format!("agora-node-text-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert!(init(&d, &InitOpts { port: 7798, ..InitOpts::text_only() }).unwrap());
        let (cfg, bw) = load(&d).unwrap();
        assert!(!cfg.media.enabled && cfg.viewer.enabled && cfg.media.hashlist_dir.is_none());
        assert_eq!((cfg.storage.max_db_mb, bw, cfg.limits.max_connections, cfg.viewer.renders_per_sec), (1024, 256, 256, 5));
        let _ = std::fs::remove_dir_all(&d);
    }
}
