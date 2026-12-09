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
    },
    /// Only create the node directory (config, torrc, hashlists/).
    Init { #[arg(long, default_value = "agora-node")] dir: PathBuf, #[command(flatten)] init: InitArgs },
    /// Show node health and usage (works while it runs).
    Status { #[arg(long, default_value = "agora-node")] dir: PathBuf },
}

#[derive(clap::Args)]
struct InitArgs {
    #[arg(long, default_value = "agora community node")]
    name: String,
    #[arg(long, default_value_t = 7777)]
    port: u16,
    /// Event database cap (MiB).
    #[arg(long, default_value_t = 4096)]
    max_db_mb: u64,
    /// Media storage cap (MiB).
    #[arg(long, default_value_t = 16384)]
    max_media_mb: u64,
    /// Tor bandwidth cap in KiB/s (0 = unlimited).
    #[arg(long, default_value_t = 0)]
    bandwidth_kib: u64,
}
impl InitArgs {
    fn opts(&self) -> agora_relay::node::InitOpts { agora_relay::node::InitOpts { name: self.name.clone(), port: self.port, max_db_mb: self.max_db_mb, max_media_mb: self.max_media_mb, bandwidth_kib: self.bandwidth_kib } }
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
        Cmd::Serve { config, listen, data_dir, public_url } => {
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
            NodeCmd::Up { dir, init, no_tor, tor_bin } => {
                if agora_relay::node::init(&dir, &init.opts())? { println!("created {}", dir.display()); }
                tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(agora_relay::node::run(&dir, !no_tor, &tor_bin))
            }
            NodeCmd::Init { dir, init } => {
                let created = agora_relay::node::init(&dir, &init.opts())?;
                println!("{} {}", if created { "created" } else { "already exists:" }, dir.display());
                Ok(())
            }
            NodeCmd::Status { dir } => { println!("{}", serde_json::to_string_pretty(&agora_relay::node::status(&dir)?)?); Ok(()) }
        },
        Cmd::Torrc { hs_dir, target } => {
            println!("HiddenServiceDir {}\nHiddenServicePort 80 {target}\n# Onion-service proof-of-work DoS defense (tor >= 0.4.8)\nHiddenServicePoWDefensesEnabled 1\nHiddenServicePoWQueueRate 250\nHiddenServicePoWQueueBurst 2500\n# Introduction-point rate limiting\nHiddenServiceEnableIntroDoSDefense 1\nHiddenServiceEnableIntroDoSRatePerSec 25\nHiddenServiceEnableIntroDoSBurstPerSec 200\nHiddenServiceMaxStreams 64\nHiddenServiceMaxStreamsCloseCircuit 1", hs_dir.display());
            Ok(())
        }
    }
}
