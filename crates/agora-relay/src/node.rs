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
}
impl Default for InitOpts {
    fn default() -> Self { Self { name: "agora community node".into(), port: 7777, max_db_mb: 4096, max_media_mb: 16384, bandwidth_kib: 0 } }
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

[media]
# Drop *.sha256 / *.phash hash lists from your list provider here.
hashlist_dir = {hl}
# Optional screening program (exit 0 = allow, 1 = reject):
# screen_command = [\"/usr/local/bin/my-screen\"]

[node]
bandwidth_kib = {bw}
",
        name = toml_str(&o.name), port = o.port, data = toml_str(&data.display().to_string()), db = o.max_db_mb, media = o.max_media_mb,
        hl = toml_str(&dir.join("hashlists").display().to_string()), bw = o.bandwidth_kib);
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

pub fn torrc(dir: &Path, port: u16, bandwidth_kib: u64) -> String {
    let t = dir.join("tor");
    let mut s = format!(
"DataDirectory {data}
SocksPort 0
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
async fn start_tor(dir: &Path, port: u16, bw: u64, tor_bin: &str) -> Result<(tokio::process::Child, String)> {
    let t = dir.join("tor");
    private_dir(&t)?;
    private_dir(&t.join("data"))?;
    private_dir(&t.join("hs"))?;
    std::fs::write(t.join("torrc"), torrc(dir, port, bw))?;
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

/// Run the node until Ctrl-C / SIGTERM.
pub async fn run(dir: &Path, use_tor: bool, tor_bin: &str) -> Result<()> {
    let (mut cfg, bw) = load(dir)?;
    let port: u16 = cfg.listen.rsplit(':').next().and_then(|p| p.parse().ok()).context("listen must be 127.0.0.1:<port>")?;
    if !cfg.listen.starts_with("127.0.0.1:") { bail!("a node must listen on 127.0.0.1 (it is published through Tor)"); }
    let mut tor = None;
    let info = if use_tor {
        let (child, onion) = start_tor(dir, port, bw, tor_bin).await?;
        tor = Some(child);
        cfg.public_url = format!("http://{onion}");
        NodeInfo { relay: format!("ws://{onion}"), media: format!("http://{onion}"), onion: Some(onion), local: format!("ws://{}", cfg.listen), health: format!("http://{}/health", cfg.listen) }
    } else {
        cfg.public_url = format!("http://{}", cfg.listen);
        NodeInfo { relay: format!("ws://{}", cfg.listen), media: format!("http://{}", cfg.listen), onion: None, local: format!("ws://{}", cfg.listen), health: format!("http://{}/health", cfg.listen) }
    };
    std::fs::write(dir.join("node.json"), serde_json::to_string_pretty(&info)?)?;
    println!("Your Agora community node is starting.");
    println!("  relay:  {}", info.relay);
    println!("  media:  {}", info.media);
    println!("  health: {}", info.health);
    if info.onion.is_none() { println!("  (no Tor: reachable from this machine only; for testing)"); }
    println!("Create a community on it from the app (Start a community → servers: {}), or add it to an existing community's charter.", info.relay);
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
        let rc = torrc(&d, 7799, bw);
        assert!(rc.contains("HiddenServicePort 80 127.0.0.1:7799") && rc.contains("HiddenServicePoWDefensesEnabled 1") && rc.contains("BandwidthRate 512 KBytes") && rc.contains("SocksPort 0"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
