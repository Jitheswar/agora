//! Test harness: build and run real agora-relay processes, kill and restart them.
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Once;
use std::time::{Duration, Instant};

static BUILD: Once = Once::new();

pub fn workspace_root() -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap() }

/// Build the server and media-worker binaries once per test process.
pub fn build_bins() -> PathBuf {
    BUILD.call_once(|| {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let st = Command::new(cargo).current_dir(workspace_root()).args(["build", "-q", "-p", "agora-relay", "-p", "agora-media", "-p", "agora-cli", "--bins"]).status().expect("cargo build");
        assert!(st.success(), "building binaries failed");
    });
    workspace_root().join("target/debug")
}

pub fn free_port() -> u16 { TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port() }

pub struct RelayProc { pub port: u16, pub dir: PathBuf, pub child: Option<Child>, pub config: PathBuf }

pub const TEST_CONFIG: &str = r#"
name = "e2e"
[limits]
new_pubkey_events_per_hour = 500
pubkey_events_per_min = 600
conn_events_per_min = 2000
[media]
worker_timeout_secs = 60
"#;

impl RelayProc {
    pub fn start(dir: &Path, port: u16, config_extra: &str) -> Self {
        std::fs::create_dir_all(dir).unwrap();
        let config = dir.join("relay.toml");
        std::fs::write(&config, format!("{TEST_CONFIG}\n{config_extra}")).unwrap();
        let mut r = RelayProc { port, dir: dir.to_path_buf(), child: None, config };
        r.restart();
        r
    }
    pub fn ws(&self) -> String { format!("ws://127.0.0.1:{}", self.port) }
    pub fn http(&self) -> String { format!("http://127.0.0.1:{}", self.port) }
    pub fn restart(&mut self) {
        let bins = build_bins();
        let child = Command::new(bins.join("agora-relay"))
            .args(["serve", "--config"]).arg(&self.config)
            .args(["--listen", &format!("127.0.0.1:{}", self.port), "--data-dir"]).arg(self.dir.join("data"))
            .args(["--public-url", &self.http()])
            .stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn relay");
        self.child = Some(child);
        let t = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", self.port)).is_err() {
            assert!(t.elapsed() < Duration::from_secs(20), "relay did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    /// SIGKILL: simulates seizure / crash with no graceful shutdown.
    pub fn kill(&mut self) {
        if let Some(mut c) = self.child.take() { let _ = c.kill(); let _ = c.wait(); }
    }
    /// Kill and delete all data (seized server replaced by an empty one).
    pub fn wipe(&mut self) { self.kill(); let _ = std::fs::remove_dir_all(self.dir.join("data")); }
    pub fn admin(&self, args: &[&str]) -> String {
        let out = Command::new(build_bins().join("agora-relay")).arg("admin").arg("--data-dir").arg(self.dir.join("data")).args(args).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
impl Drop for RelayProc { fn drop(&mut self) { self.kill(); } }

/// Tiny valid RGB PNG with privacy-leaking text chunks (tEXt GPS + camera).
pub fn png_with_metadata(w: u32, h: u32, seed: u8) -> Vec<u8> {
    fn crc32(d: &[u8]) -> u32 {
        let mut c = 0xffff_ffffu32;
        for b in d { c ^= *b as u32; for _ in 0..8 { c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 }; } }
        !c
    }
    fn chunk(out: &mut Vec<u8>, typ: &[u8], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut td = typ.to_vec();
        td.extend_from_slice(data);
        out.extend_from_slice(&td);
        out.extend_from_slice(&crc32(&td).to_be_bytes());
    }
    let mut raw = Vec::new();
    for y in 0..h { raw.push(0u8); for x in 0..w { raw.extend_from_slice(&[(x * 7) as u8 ^ seed, (y * 13) as u8, seed.wrapping_mul(3)]); } }
    // zlib stored blocks
    let mut z = vec![0x78, 0x01];
    for (i, blk) in raw.chunks(65535).enumerate() {
        let last = (i + 1) * 65535 >= raw.len();
        z.push(last as u8);
        z.extend_from_slice(&(blk.len() as u16).to_le_bytes());
        z.extend_from_slice(&(!(blk.len() as u16)).to_le_bytes());
        z.extend_from_slice(blk);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for x in &raw { a = (a + *x as u32) % 65521; b = (b + a) % 65521; }
    z.extend_from_slice(&((b << 16) | a).to_be_bytes());
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"tEXt", b"GPS\x00SECRET-GPS 51.5007,-0.1246");
    chunk(&mut out, b"tEXt", b"Camera\x00SECRET-CAMERA Pixel 9 serial 1234");
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}


/// A private Tor client publishing onion services (real Tor network).
pub struct TorProc { pub socks: std::net::SocketAddr, pub onions: Vec<String>, child: Child, pub dir: PathBuf }

impl TorProc {
    /// targets: local ports to publish, each as its own onion service on port 80.
    pub fn start(dir: &Path, targets: &[u16]) -> Self {
        std::fs::create_dir_all(dir.join("data")).unwrap();
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(dir.join("data"), std::fs::Permissions::from_mode(0o700)).unwrap(); }
        let socks_port = free_port();
        let mut rc = format!("DataDirectory {}\nSocksPort 127.0.0.1:{socks_port} IsolateSOCKSAuth\nLog notice file {}\n", dir.join("data").display(), dir.join("tor.log").display());
        for (i, p) in targets.iter().enumerate() {
            let hs = dir.join(format!("hs{i}"));
            std::fs::create_dir_all(&hs).unwrap();
            #[cfg(unix)]
            { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&hs, std::fs::Permissions::from_mode(0o700)).unwrap(); }
            rc.push_str(&format!("HiddenServiceDir {}\nHiddenServicePort 80 127.0.0.1:{p}\nHiddenServicePoWDefensesEnabled 1\n", hs.display()));
        }
        std::fs::write(dir.join("torrc"), rc).unwrap();
        let child = Command::new("tor").arg("-f").arg(dir.join("torrc")).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("tor binary");
        let t = Instant::now();
        loop {
            let log = std::fs::read_to_string(dir.join("tor.log")).unwrap_or_default();
            if log.contains("Bootstrapped 100%") { break; }
            assert!(t.elapsed() < Duration::from_secs(180), "tor did not bootstrap:\n{log}");
            std::thread::sleep(Duration::from_millis(500));
        }
        let onions = (0..targets.len()).map(|i| std::fs::read_to_string(dir.join(format!("hs{i}/hostname"))).unwrap().trim().to_string()).collect();
        TorProc { socks: ([127, 0, 0, 1], socks_port).into(), onions, child, dir: dir.to_path_buf() }
    }
}
impl Drop for TorProc { fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); } }

impl RelayProc {
    /// Start with an explicit public URL (e.g. the onion address).
    pub fn start_public(dir: &Path, port: u16, public_url: &str) -> Self {
        std::fs::create_dir_all(dir).unwrap();
        let config = dir.join("relay.toml");
        std::fs::write(&config, TEST_CONFIG).unwrap();
        let mut r = RelayProc { port, dir: dir.to_path_buf(), child: None, config };
        r.restart_with_url(Some(public_url));
        r
    }
    pub fn restart_with_url(&mut self, url: Option<&str>) {
        let bins = build_bins();
        let public = url.map(String::from).unwrap_or_else(|| self.http());
        let child = Command::new(bins.join("agora-relay"))
            .args(["serve", "--listen", &format!("127.0.0.1:{}", self.port), "--data-dir"]).arg(self.dir.join("data"))
            .args(["--public-url", &public, "--config"]).arg(&self.config)
            .stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn relay");
        self.child = Some(child);
        let t = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", self.port)).is_err() {
            assert!(t.elapsed() < Duration::from_secs(20), "relay did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// A recording SOCKS5 proxy (RFC 1928/1929) that maps fake hostnames to local
/// ports. Lets tests prove the client never resolves names itself and uses
/// distinct SOCKS credentials (=> Tor circuits) per persona.
pub mod fake_socks {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Clone, Debug)]
    pub struct Conn { pub user: String, pub host: String, pub port: u16, pub atyp: u8 }

    pub async fn spawn(map: HashMap<String, u16>) -> (std::net::SocketAddr, Arc<Mutex<Vec<Conn>>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let (log2, map) = (log.clone(), Arc::new(map));
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                let (log, map) = (log2.clone(), map.clone());
                tokio::spawn(async move {
                    let mut b = [0u8; 2];
                    if s.read_exact(&mut b).await.is_err() { return; }
                    let mut m = vec![0u8; b[1] as usize];
                    s.read_exact(&mut m).await.unwrap();
                    assert!(m.contains(&2), "client must offer username/password auth");
                    s.write_all(&[5, 2]).await.unwrap();
                    let mut v = [0u8; 2];
                    s.read_exact(&mut v).await.unwrap();
                    let mut user = vec![0u8; v[1] as usize];
                    s.read_exact(&mut user).await.unwrap();
                    let mut pl = [0u8; 1];
                    s.read_exact(&mut pl).await.unwrap();
                    let mut pass = vec![0u8; pl[0] as usize];
                    s.read_exact(&mut pass).await.unwrap();
                    s.write_all(&[1, 0]).await.unwrap();
                    let mut h = [0u8; 4];
                    s.read_exact(&mut h).await.unwrap();
                    let atyp = h[3];
                    let host = match atyp {
                        3 => { let mut n = [0u8; 1]; s.read_exact(&mut n).await.unwrap(); let mut hb = vec![0u8; n[0] as usize]; s.read_exact(&mut hb).await.unwrap(); String::from_utf8(hb).unwrap() }
                        1 => { let mut ip = [0u8; 4]; s.read_exact(&mut ip).await.unwrap(); std::net::Ipv4Addr::from(ip).to_string() }
                        _ => { let mut ip = [0u8; 16]; s.read_exact(&mut ip).await.unwrap(); std::net::Ipv6Addr::from(ip).to_string() }
                    };
                    let mut pb = [0u8; 2];
                    s.read_exact(&mut pb).await.unwrap();
                    let port = u16::from_be_bytes(pb);
                    log.lock().unwrap().push(Conn { user: String::from_utf8_lossy(&user).into(), host: host.clone(), port, atyp });
                    let Some(local) = map.get(&host) else { let _ = s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await; return; };
                    let Ok(mut up) = tokio::net::TcpStream::connect(("127.0.0.1", *local)).await else { let _ = s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await; return; };
                    s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                });
            }
        });
        (addr, log)
    }
}
