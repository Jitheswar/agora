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
        let st = Command::new(cargo).current_dir(workspace_root()).args(["build", "-q", "-p", "agora-relay", "-p", "agora-media", "--bins"]).status().expect("cargo build");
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
