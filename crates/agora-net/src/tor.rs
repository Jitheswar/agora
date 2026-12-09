//! A private Tor client managed by the app (when the user has no Tor running).
//!
//! The app starts "tor" with its own data directory, a loopback SOCKS port with
//! IsolateSOCKSAuth (so persona isolation tokens give separate circuits), and
//! __OwningControllerProcess so Tor exits with the app. Bootstrap progress is
//! read from Tor's log, so the UI can show it while the user already browses
//! cached content: the app never blocks on a blank spinner.
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// A Tor the app runs itself (a managed tor process or the embedded one):
/// the UI shows its bootstrap progress and lets the user read cached content meanwhile.
pub trait Bootstrapping: Send {
    /// 0..=100; 100 means circuits can be built.
    fn progress(&mut self) -> u8;
    /// Some(reason) once it stopped and will make no more progress.
    fn stopped(&mut self) -> Option<String>;
}

impl Bootstrapping for ManagedTor {
    fn progress(&mut self) -> u8 { ManagedTor::progress(self) }
    fn stopped(&mut self) -> Option<String> { self.exited().then(|| "the tor process exited; see tor.log next to your store".into()) }
}

pub struct ManagedTor { child: tokio::process::Child, pub socks: SocketAddr, log: PathBuf }

/// Is a "tor" executable available on PATH (or at the given path)?
pub fn available(tor_bin: &str) -> bool {
    if tor_bin.contains('/') { return Path::new(tor_bin).is_file(); }
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(tor_bin).is_file()))
}

/// Parse Tor's log: the last "Bootstrapped N%" value.
pub fn bootstrap_percent(log: &str) -> u8 {
    log.lines().rev().find_map(|l| l.split("Bootstrapped ").nth(1)).and_then(|x| x.split('%').next()).and_then(|n| n.trim().parse().ok()).unwrap_or(0)
}

impl ManagedTor {
    pub async fn start(dir: &Path, tor_bin: &str) -> io::Result<Self> {
        std::fs::create_dir_all(dir.join("data"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            std::fs::set_permissions(dir.join("data"), std::fs::Permissions::from_mode(0o700))?;
        }
        // A free loopback port for the SOCKS listener (Tor binds it, we only connect to it).
        let port = { let l = std::net::TcpListener::bind(("127.0.0.1", 0))?; l.local_addr()?.port() };
        let log = dir.join("tor.log");
        let _ = std::fs::remove_file(&log);
        let rc = format!("DataDirectory {}\nSocksPort 127.0.0.1:{port} IsolateSOCKSAuth\nClientOnly 1\nAvoidDiskWrites 1\nLog notice file {}\n", dir.join("data").display(), log.display());
        std::fs::write(dir.join("torrc"), rc)?;
        let child = tokio::process::Command::new(tor_bin)
            .arg("-f").arg(dir.join("torrc"))
            .arg("__OwningControllerProcess").arg(std::process::id().to_string())
            .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
            .kill_on_drop(true).spawn()?;
        Ok(Self { child, socks: ([127, 0, 0, 1], port).into(), log })
    }
    /// 0..=100; 100 means circuits can be built.
    pub fn progress(&self) -> u8 { bootstrap_percent(&std::fs::read_to_string(&self.log).unwrap_or_default()) }
    /// The Tor process exited (e.g. no network permission, bad config).
    pub fn exited(&mut self) -> bool { matches!(self.child.try_wait(), Ok(Some(_))) }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_progress() {
        assert_eq!(super::bootstrap_percent("x\n[notice] Bootstrapped 5% (conn): Connecting\n[notice] Bootstrapped 45% (x): y\n"), 45);
        assert_eq!(super::bootstrap_percent("nothing"), 0);
        assert!(!super::available("/definitely/not/tor"));
    }
}
