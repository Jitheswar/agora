use agora_relay::{blossom, config::Config, db::Db};
use agora_proto::{model::unix_now, EventId, PubKey};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "agora-relay", version, about = "Agora relay + media server")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server.
    Serve {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Override listen address (e.g. 127.0.0.1:0).
        #[arg(long)]
        listen: Option<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        public_url: Option<String>,
        /// Exit when stdin closes (used by `demo` so its relays never outlive it).
        #[arg(long, hide = true)]
        exit_with_parent: bool,
    },
    /// Operator controls (run against the data directory while the server runs).
    Admin {
        #[arg(long)]
        data_dir: PathBuf,
        #[command(subcommand)]
        op: Admin,
    },
    /// One-command community node: relay + media mirror + hash-list hook + Tor onion service.
    #[command(subcommand)]
    Node(NodeCmd),
    /// Run only the read-only web viewer, reading from the given relays (no storage).
    Viewer {
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        /// Relay to read from (repeat for failover; the first is preferred).
        #[arg(long = "relay", required = true)]
        relays: Vec<String>,
        /// Tor SOCKS5 address for relays that aren't on this machine (e.g. .onion relays).
        #[arg(long)]
        tor: Option<String>,
        /// The .onion address readers can use instead of this one (shown on every page).
        #[arg(long)]
        onion_url: Option<String>,
        #[arg(long, default_value = "Agora")]
        name: String,
        #[arg(long, default_value_t = 15)]
        cache_secs: u64,
    },
    /// Try Agora in 30 seconds: two local relays seeded with a demo community, the
    /// web viewer on both, and failover on demand (press Enter to stop relay A).
    Demo {
        #[arg(long, default_value = "agora-demo")]
        dir: PathBuf,
        /// Relay A listens here, relay B on the next port.
        #[arg(long, default_value_t = 7780)]
        port: u16,
    },
    /// Print a torrc snippet that publishes this relay as an onion service with PoW DoS defenses.
    Torrc {
        #[arg(long)]
        hs_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:7777")]
        target: String,
    },
}

#[derive(Subcommand)]
enum NodeCmd {
    /// Create the node directory if needed, then run it (Ctrl-C to stop).
    Up {
        #[arg(long, default_value = "agora-node")]
        dir: PathBuf,
        #[command(flatten)]
        init: InitArgs,
        /// Local test node without Tor (reachable from this machine only).
        #[arg(long)]
        no_tor: bool,
        #[arg(long, default_value = "tor")]
        tor_bin: String,
        /// Seed the demo community on first start (real threads, votes, a mod log) and print its invite.
        #[arg(long)]
        demo: bool,
    },
    /// Only create the node directory (config, torrc, hashlists/).
    Init { #[arg(long, default_value = "agora-node")] dir: PathBuf, #[command(flatten)] init: InitArgs },
    /// Show node health and usage (works while it runs).
    Status { #[arg(long, default_value = "agora-node")] dir: PathBuf },
}

#[derive(clap::Args)]
struct InitArgs {
    #[arg(long)]
    name: Option<String>,
    #[arg(long, default_value_t = 7777)]
    port: u16,
    /// Event database cap in MiB (default 4096; 1024 for --text-only).
    #[arg(long)]
    max_db_mb: Option<u64>,
    /// Media storage cap in MiB (default 16384).
    #[arg(long)]
    max_media_mb: Option<u64>,
    /// Tor bandwidth cap in KiB/s (default 0 = unlimited; 256 for --text-only).
    #[arg(long)]
    bandwidth_kib: Option<u64>,
    /// Cheap public seed node: no media uploads or downloads at all, small caps,
    /// and the read-only web viewer on.
    #[arg(long)]
    text_only: bool,
    /// Serve the read-only web viewer at /v/ (always on with --text-only).
    #[arg(long)]
    viewer: bool,
}
impl InitArgs {
    fn opts(&self) -> agora_relay::node::InitOpts {
        let d = if self.text_only { agora_relay::node::InitOpts::text_only() } else { agora_relay::node::InitOpts::default() };
        agora_relay::node::InitOpts {
            name: self.name.clone().unwrap_or(d.name), port: self.port, max_db_mb: self.max_db_mb.unwrap_or(d.max_db_mb), max_media_mb: self.max_media_mb.unwrap_or(d.max_media_mb),
            bandwidth_kib: self.bandwidth_kib.unwrap_or(d.bandwidth_kib), text_only: self.text_only, viewer: self.viewer || d.viewer,
        }
    }
}

#[derive(Subcommand)]
enum Admin {
    BanPubkey { pubkey: String, #[arg(default_value = "")] reason: String },
    UnbanPubkey { pubkey: String },
    BlockEvent { id: String, #[arg(default_value = "")] reason: String },
    BlockBlob { sha256: String, #[arg(default_value = "")] reason: String },
    DenyCommunity { id: String, #[arg(default_value = "")] reason: String },
    AllowCommunity { id: String },
    /// Import a hash list: one lowercase hex SHA-256 (exact) or 16-hex-digit pHash per line.
    ImportHashlist { #[arg(long)] exact: Option<PathBuf>, #[arg(long)] phash: Option<PathBuf>, #[arg(long, default_value = "operator")] source: String },
    Stats,
}

fn pk(s: &str) -> anyhow::Result<PubKey> { PubKey::from_hex(s).ok_or_else(|| anyhow::anyhow!("bad pubkey hex")) }
fn id(s: &str) -> anyhow::Result<EventId> { EventId::from_hex(s).ok_or_else(|| anyhow::anyhow!("bad id hex")) }

fn admin(dir: PathBuf, op: Admin) -> anyhow::Result<()> {
    let db = Db::open(&dir)?;
    let now = unix_now();
    match op {
        Admin::BanPubkey { pubkey, reason } => db.ban_pubkey(&pk(&pubkey)?, &reason, now)?,
        Admin::UnbanPubkey { pubkey } => db.unban_pubkey(&pk(&pubkey)?)?,
        Admin::BlockEvent { id: i, reason } => db.block_event(&id(&i)?, &reason, now)?,
        Admin::BlockBlob { sha256, reason } => blossom::block_blob(&db, &dir, &sha256, &reason)?,
        Admin::DenyCommunity { id: i, reason } => db.deny_community(&id(&i)?, &reason, now)?,
        Admin::AllowCommunity { id: i } => db.allow_community(&id(&i)?)?,
        Admin::ImportHashlist { exact, phash, source } => {
            let mut n = 0usize;
            db.with_writer(|c| {
                let tx = c.transaction()?;
                if let Some(p) = &exact {
                    let s = std::fs::read_to_string(p).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                    for l in s.lines().map(str::trim).filter(|l| EventId::from_hex(l).is_some()) {
                        tx.execute("INSERT OR IGNORE INTO hashlist_exact VALUES(?,?)", rusqlite::params![l, source])?; n += 1;
                    }
                }
                if let Some(p) = &phash {
                    let s = std::fs::read_to_string(p).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                    for l in s.lines().map(str::trim) {
                        if let Ok(v) = u64::from_str_radix(l, 16) { tx.execute("INSERT INTO hashlist_phash VALUES(?,?)", rusqlite::params![v as i64, source])?; n += 1; }
                    }
                }
                tx.commit()
            })?;
            println!("imported {n} hashes");
        }
        Admin::Stats => println!("{}", serde_json::to_string_pretty(&db.stats()?)?),
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into())).with_writer(std::io::stderr).init();
    match Cli::parse().cmd {
        Cmd::Serve { config, listen, data_dir, public_url, exit_with_parent } => {
            if exit_with_parent {
                std::thread::spawn(|| { let mut b = [0u8; 64]; while std::io::Read::read(&mut std::io::stdin(), &mut b).is_ok_and(|n| n > 0) {} std::process::exit(0); });
            }
            let mut cfg = match config { Some(p) => Config::load(&p)?, None => Config::default() };
            if let Some(l) = listen { cfg.listen = l; }
            if let Some(d) = data_dir { cfg.data_dir = d; }
            if let Some(u) = public_url { cfg.public_url = u; }
            // Listening elsewhere without a public URL: advertise the listen address
            // (fine for local use; onion operators set public_url explicitly).
            else if cfg.public_url == "http://127.0.0.1:7777" && cfg.listen != "127.0.0.1:7777" && !cfg.listen.ends_with(":0") { cfg.public_url = format!("http://{}", cfg.listen); }
            tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(agora_relay::serve(cfg))
        }
        Cmd::Admin { data_dir, op } => admin(data_dir, op),
        Cmd::Node(n) => match n {
            NodeCmd::Up { dir, init, no_tor, tor_bin, demo } => {
                if agora_relay::node::init(&dir, &init.opts())? { println!("created {}", dir.display()); }
                tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(agora_relay::node::run(&dir, !no_tor, &tor_bin, demo))
            }
            NodeCmd::Init { dir, init } => {
                let created = agora_relay::node::init(&dir, &init.opts())?;
                println!("{} {}", if created { "created" } else { "already exists:" }, dir.display());
                Ok(())
            }
            NodeCmd::Status { dir } => { println!("{}", serde_json::to_string_pretty(&agora_relay::node::status(&dir)?)?); Ok(()) }
        },
        Cmd::Viewer { listen, relays, tor, onion_url, name, cache_secs } => {
            let tor = match tor { Some(s) => Some(agora_net::TorSocks { proxy: s.parse().map_err(|_| anyhow::anyhow!("--tor: expected host:port"))? }), None => None };
            let cfg = agora_viewer::ViewerConfig { relays, name, onion_url, cache_secs, ..Default::default() };
            tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(async move {
                let v = agora_viewer::Viewer::new(cfg, std::sync::Arc::new(agora_net::LoopbackOrTor { tor }));
                let l = tokio::net::TcpListener::bind(&listen).await?;
                println!("viewer listening on {}", l.local_addr()?);
                use std::io::Write as _;
                std::io::stdout().flush()?;
                axum::serve(l, agora_viewer::standalone_router(v)).await?;
                Ok(())
            })
        }
        Cmd::Demo { dir, port } => tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(agora_relay::demo::run(&dir, port)),
        Cmd::Torrc { hs_dir, target } => {
            println!("HiddenServiceDir {}\nHiddenServicePort 80 {target}\n# Onion-service proof-of-work DoS defense (tor >= 0.4.8)\nHiddenServicePoWDefensesEnabled 1\nHiddenServicePoWQueueRate 250\nHiddenServicePoWQueueBurst 2500\n# Introduction-point rate limiting\nHiddenServiceEnableIntroDoSDefense 1\nHiddenServiceEnableIntroDoSRatePerSec 25\nHiddenServiceEnableIntroDoSBurstPerSec 200\nHiddenServiceMaxStreams 64\nHiddenServiceMaxStreamsCloseCircuit 1", hs_dir.display());
            Ok(())
        }
    }
}
