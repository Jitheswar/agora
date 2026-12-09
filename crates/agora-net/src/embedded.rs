//! Embedded Tor: a pure-Rust Tor client (Arti) inside the process.
//!
//! With this transport the app needs no `tor` program and no SOCKS port: it
//! bootstraps into the Tor network by itself. The guarantees are the same as
//! [crate::TorSocks]:
//!
//! * Hostnames (including .onion) go to Tor unresolved; nothing is looked up
//!   locally, so there are no DNS leaks.
//! * Each isolation token is an Arti stream-isolation key: streams with
//!   different tokens never share a circuit (the equivalent of IsolateSOCKSAuth).
//!   Tokens are compared for equality only and never leave the process.
//! * Arti refuses local and private destinations, so the embedded transport can't
//!   be used to reach loopback or LAN services (`--dev-loopback` stays separate).
//!
//! Arti keeps a directory cache (public consensus documents) and a small state
//! directory (guard choices) next to the store; see docs/THREAT_MODEL.md.
use crate::{BoxFut, BoxStream, Transport};
use arti_client::config::TorClientConfigBuilder;
use arti_client::isolation::IsolationHelper;
use arti_client::{StreamPrefs, TorClient};
use futures_util::StreamExt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tor_rtcompat::PreferredRuntime;

/// Stream-isolation key: two streams may share a circuit only if their tokens are equal.
#[derive(Clone, Debug, PartialEq, Eq)]
struct IsoKey(String);

impl IsolationHelper for IsoKey {
    fn compatible_same_type(&self, other: &Self) -> bool { self == other }
    fn join_same_type(&self, other: &Self) -> Option<Self> { (self == other).then(|| self.clone()) }
    fn enables_long_lived_circuits(&self) -> bool { true }
}

/// Tor running inside this process (Arti). Nothing happens until [EmbeddedTor::start]
/// or the first connection, so commands that never touch the network never start Tor.
pub struct EmbeddedTor {
    client: Mutex<Option<Arc<TorClient<PreferredRuntime>>>>,
    progress: Arc<AtomicU8>,
    failure: Arc<Mutex<Option<String>>>,
    dir: PathBuf,
}

impl std::fmt::Debug for EmbeddedTor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedTor").field("dir", &self.dir).field("progress", &self.progress()).finish()
    }
}

fn private_dir(p: &Path) -> io::Result<()> {
    std::fs::create_dir_all(p)?;
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?; }
    Ok(())
}

impl EmbeddedTor {
    /// A not-yet-started embedded Tor keeping its cache and state in `dir`.
    pub fn new(dir: &Path) -> Arc<Self> {
        Arc::new(Self { client: Mutex::new(None), progress: Arc::new(AtomicU8::new(0)), failure: Arc::new(Mutex::new(None)), dir: dir.to_path_buf() })
    }

    /// Start bootstrapping in the background (idempotent). Must run inside a tokio runtime.
    pub fn start(&self) -> io::Result<()> { self.client().map(|_| ()) }

    fn client(&self) -> io::Result<Arc<TorClient<PreferredRuntime>>> {
        let mut g = self.client.lock().unwrap_or_else(|x| x.into_inner());
        if let Some(c) = g.as_ref() { return Ok(c.clone()); }
        // Arti's TLS (rustls) needs a process-wide crypto provider; use ring like the
        // rest of agora-net (no C toolchain needed on phones). Ignore "already installed".
        #[allow(deprecated)]
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        private_dir(&self.dir)?;
        private_dir(&self.dir.join("state"))?;
        private_dir(&self.dir.join("cache"))?;
        let mut b = TorClientConfigBuilder::from_directories(self.dir.join("state"), self.dir.join("cache"));
        b.address_filter().allow_onion_addrs(true);
        let cfg = b.build().map_err(io::Error::other)?;
        let client = TorClient::builder().config(cfg).create_unbootstrapped().map_err(io::Error::other)?;
        let (c, p) = (client.clone(), self.progress.clone());
        tokio::spawn(async move {
            let mut ev = c.bootstrap_events();
            while let Some(s) = ev.next().await {
                let pct = if s.ready_for_traffic() { 100 } else { ((s.as_frac() * 100.0) as u8).min(99) };
                p.store(pct, Ordering::Relaxed);
            }
        });
        let (c, p, f) = (client.clone(), self.progress.clone(), self.failure.clone());
        tokio::spawn(async move {
            match c.bootstrap().await {
                Ok(()) => p.store(100, Ordering::Relaxed),
                Err(e) => *f.lock().unwrap_or_else(|x| x.into_inner()) = Some(e.to_string()),
            }
        });
        *g = Some(client.clone());
        Ok(client)
    }

    /// True once started (by [EmbeddedTor::start] or a first connection).
    pub fn started(&self) -> bool { self.client.lock().unwrap_or_else(|x| x.into_inner()).is_some() }

    /// 0..=100; 100 means circuits can be built.
    pub fn progress(&self) -> u8 { self.progress.load(Ordering::Relaxed) }

    /// Why bootstrapping failed, if it did (e.g. no network, clock far off).
    pub fn failure(&self) -> Option<String> { self.failure.lock().unwrap_or_else(|x| x.into_inner()).clone() }

    /// Start if needed and wait until Tor is usable, calling `report` as progress changes.
    pub async fn wait_ready(&self, timeout: Duration, mut report: impl FnMut(u8)) -> io::Result<()> {
        self.start()?;
        let start = std::time::Instant::now();
        let mut last = u8::MAX;
        loop {
            let p = self.progress();
            if p != last { report(p); last = p; }
            if p >= 100 { return Ok(()); }
            if let Some(e) = self.failure() { return Err(io::Error::other(format!("Tor bootstrap failed: {e}"))); }
            if start.elapsed() > timeout { return Err(io::Error::new(io::ErrorKind::TimedOut, "Tor did not bootstrap in time (is the network reachable?)")); }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Where Arti keeps its cache and state.
    pub fn dir(&self) -> &Path { &self.dir }

    /// The addresses of Arti's built-in fallback directory caches: the only
    /// relays it may contact before it has a consensus (used by the leak audit).
    pub fn fallback_addrs() -> Vec<std::net::SocketAddr> {
        use tor_linkspec::HasAddrs;
        let cfg = arti_client::TorClientConfig::default();
        let fl: &tor_dircommon::fallback::FallbackList = cfg.as_ref();
        fl.iter().flat_map(|f| f.addrs().collect::<Vec<_>>()).collect()
    }
}

impl crate::tor::Bootstrapping for Arc<EmbeddedTor> {
    fn progress(&mut self) -> u8 { EmbeddedTor::progress(self) }
    fn stopped(&mut self) -> Option<String> { self.failure() }
}

impl Transport for EmbeddedTor {
    fn connect<'a>(&'a self, host: &'a str, port: u16, isolation: &'a str) -> BoxFut<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            let mut prefs = StreamPrefs::new();
            prefs.set_isolation(IsoKey(isolation.to_string()));
            if host.ends_with(".onion") { prefs.connect_to_onion_services(arti_client::config::BoolOrAuto::Explicit(true)); }
            let s = self.client()?.connect_with_prefs((host, port), &prefs).await.map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string()))?;
            Ok(Box::new(s) as BoxStream)
        })
    }
    fn name(&self) -> &'static str { "tor-embedded" }
    fn is_anonymous(&self) -> bool { true }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn isolation_keys_only_join_when_equal() {
        let (a, a2, b) = (IsoKey("p-1".into()), IsoKey("p-1".into()), IsoKey("p-2".into()));
        assert!(a.compatible_same_type(&a2) && a.join_same_type(&a2).is_some());
        assert!(!a.compatible_same_type(&b) && a.join_same_type(&b).is_none());
    }
    #[test]
    fn has_fallbacks() { assert!(EmbeddedTor::fallback_addrs().len() > 20); }
    #[tokio::test]
    async fn starts_without_network_access() {
        // Creating the client touches no network until it bootstraps; refuses local targets.
        let d = std::env::temp_dir().join(format!("agora-arti-{}", std::process::id()));
        let t = EmbeddedTor::new(&d);
        assert!(!t.started() && !d.exists(), "nothing happens before first use");
        t.start().unwrap();
        assert!(t.started() && t.progress() <= 100);
        assert!(t.connect("127.0.0.1", 80, "x").await.is_err(), "embedded Tor refuses local destinations");
        drop(t);
        let _ = std::fs::remove_dir_all(&d);
    }
}
