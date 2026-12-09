//! agora - command-line client. All network traffic goes through Tor unless
//! --dev-loopback is given (local testing only; refuses non-loopback hosts).
use agora_client::store::Store;
use agora_client::theme::{strip_controls, Theme};
use agora_client::{Agora, Network, Options};
use agora_core::rank::Sort;
use agora_proto::model::{Charter, ModActionKind, ModTarget, ReportReason};
use agora_proto::{EventId, PubKey};
use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use std::io::IsTerminal;
use std::path::PathBuf;

mod web;

#[derive(Parser)]
#[command(name = "agora", version, about = "Anonymous communities on Nostr + Tor")]
struct Cli {
    /// Encrypted store file.
    #[arg(long, env = "AGORA_STORE", default_value = "agora.store")]
    store: PathBuf,
    /// Tor SOCKS5 address.
    #[arg(long, env = "AGORA_TOR", default_value = "127.0.0.1:9050")]
    tor: std::net::SocketAddr,
    /// DEVELOPMENT ONLY: connect directly to loopback relays instead of Tor.
    #[arg(long)]
    dev_loopback: bool,
    /// Persona index used for actions.
    #[arg(long, short, default_value_t = 0)]
    persona: u32,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new encrypted store with a fresh random identity.
    Init,
    /// Securely overwrite and delete the store.
    PanicWipe,
    #[command(subcommand)]
    Persona(PersonaCmd),
    #[command(subcommand)]
    Community(CommunityCmd),
    /// Fetch new events (and repair lagging relays).
    Sync { community: Option<String> },
    Feed { community: String, #[arg(long, default_value = "hot")] sort: String, #[arg(long, default_value_t = 25)] limit: usize },
    /// Show a post and its comment tree.
    Show { post: String },
    /// Use --body - to read the body from stdin (keeps it out of shell history).
    Post { community: String, #[arg(long)] title: String, #[arg(long, default_value = "")] body: String, #[arg(long)] link: Option<String>, #[arg(long)] image: Vec<PathBuf>, /** Remove sound from attached videos */ #[arg(long)] strip_audio: bool },
    /// TEXT "-" reads from stdin.
    Comment { parent: String, text: String },
    Vote { target: String, #[arg(value_parser = ["up", "down", "clear"])] dir: String },
    /// Repost (same community) or crosspost (--to another community).
    Repost { post: String, #[arg(long)] to: Option<String> },
    Delete { id: String },
    Save { id: String },
    Unsave { id: String },
    Saved,
    Report { id: String, #[arg(value_parser = ["spam", "illegal", "harassment", "offtopic", "other"])] reason: String, #[arg(default_value = "")] text: String },
    Appeal { community: String, action: String, text: String },
    #[command(subcommand)]
    Mod(ModCmd),
    #[command(subcommand)]
    Charter(CharterCmd),
    /// Download a post's media (hash-verified) into a directory.
    Media { post: String, out: PathBuf },
    #[command(subcommand)]
    Outbox(OutboxCmd),
    #[command(subcommand)]
    Settings(SettingsCmd),
    /// Open the app in your browser: a local, private web interface (loopback only, no JavaScript).
    Ui { #[arg(long, default_value_t = 0)] port: u16 },
}

#[derive(Subcommand)]
enum PersonaCmd { New { label: String }, List }
#[derive(Subcommand)]
enum CommunityCmd {
    Create { #[arg(long)] name: String, #[arg(long, default_value = "")] about: String, #[arg(long, default_value = "")] rules: String, #[arg(long, required = true)] relay: Vec<String>, #[arg(long)] media: Vec<String>, #[arg(long = "mod")] mods: Vec<String>, #[arg(long, default_value_t = 1)] threshold: u32 },
    Join { id: String, #[arg(long, required = true)] relay: Vec<String> },
    List,
    Info { id: String },
    Leave { id: String },
    /// Relay health for a community.
    Health { id: String },
    /// Local fork view: override the moderator set on this device (--clear to undo).
    ForkView { id: String, #[arg(long = "mod")] mods: Vec<String>, #[arg(long)] clear: bool },
}
#[derive(Subcommand)]
enum ModCmd {
    Remove { community: String, id: String, #[arg(long, default_value = "")] reason: String, #[arg(long)] appeal: Option<String> },
    Reinstate { community: String, id: String, #[arg(long, default_value = "")] reason: String, #[arg(long)] appeal: Option<String> },
    Ban { community: String, pubkey: String, #[arg(long, default_value = "")] reason: String, #[arg(long)] appeal: Option<String> },
    Unban { community: String, pubkey: String, #[arg(long, default_value = "")] reason: String, #[arg(long)] appeal: Option<String> },
    /// Report triage queue (trust-weighted, cluster-dampened).
    Queue { community: String },
    /// Public, auditable moderation log.
    Log { community: String },
    Appeals { community: String },
}
#[derive(Subcommand)]
enum CharterCmd {
    Show { community: String },
    Propose { community: String, #[arg(long = "mod")] mods: Vec<String>, #[arg(long)] threshold: Option<u32>, #[arg(long)] relay: Vec<String>, #[arg(long)] media: Vec<String> },
    Endorse { community: String, revision: String },
}
#[derive(Subcommand)]
enum OutboxCmd { Status, Flush }
#[derive(Subcommand)]
enum SettingsCmd {
    DataSaver { #[arg(value_parser = ["on", "off"])] state: String },
    Rules { file: PathBuf },
    Plugin { file: PathBuf },
    Theme { file: PathBuf },
    /// Add a key to your personal trust seeds.
    Trust { pubkey: String },
    ShowRemoved { #[arg(value_parser = ["on", "off"])] state: String },
    /// Seconds (randomized) to wait before a different persona may publish (default 20).
    PersonaSwitchDelay { secs: u64 },
    /// Delayed sending: mean random delay per event in seconds (0 = off, max effective 270).
    SendDelay { secs: u64 },
    /// Remove audio tracks from uploaded videos by default.
    StripAudio { #[arg(value_parser = ["on", "off"])] state: String },
}

fn passphrase(confirm: bool) -> Result<Vec<u8>> {
    if let Ok(p) = std::env::var("AGORA_PASSPHRASE") { return Ok(p.into_bytes()); }
    let p = rpassword::prompt_password("store passphrase: ")?;
    if confirm && rpassword::prompt_password("again: ")? != p { bail!("passphrases differ"); }
    if p.len() < 8 { bail!("use at least 8 characters"); }
    Ok(p.into_bytes())
}

/// "-" means read from stdin, keeping content out of shell history and the process list.
fn stdin_if_dash(s: String) -> Result<String> {
    if s != "-" { return Ok(s); }
    let mut b = String::new();
    std::io::Read::read_to_string(&mut std::io::Read::take(std::io::stdin(), 64 * 1024), &mut b)?;
    Ok(b)
}

fn pk(s: &str) -> Result<PubKey> { PubKey::from_hex(s).ok_or_else(|| anyhow!("bad public key (64 lowercase hex)")) }

/// Resolve a full id or a unique >= 8-char prefix against the local store.
fn id(a: &Agora, s: &str) -> Result<EventId> {
    if let Some(i) = EventId::from_hex(s) { return Ok(i); }
    if s.len() < 8 || !s.bytes().all(|b| b.is_ascii_hexdigit()) { bail!("bad id {s}"); }
    let s = s.to_ascii_lowercase();
    let m: Vec<EventId> = a.store.data.events.keys().filter(|k| k.to_hex().starts_with(&s)).copied().collect();
    match m.len() { 1 => Ok(m[0]), 0 => bail!("no event with prefix {s} (sync first?)"), _ => bail!("ambiguous prefix {s}") }
}

struct Out { theme: Theme, color: bool }
impl Out {
    fn p(&self, role: &str, s: &str) -> String { if self.color { self.theme.paint(role, s) } else { strip_controls(s) } }
}

fn short(h: &str) -> &str { &h[..12.min(h.len())] }

fn report(r: &agora_client::app::PublishReport) {
    if let Some(t) = r.scheduled_at {
        println!("{} scheduled: sends in ~{}s (delayed-send mode). Keep 'agora ui' running, or run 'agora outbox flush' after that.", short(&r.event.id.to_hex()), t.saturating_sub(agora_proto::model::unix_now()));
        return;
    }
    println!("{} accepted by {}/{} relays", short(&r.event.id.to_hex()), r.accepted(), r.results.len());
    for (u, res) in &r.results { if !matches!(res, agora_client::pool::RelayResult::Accepted(_)) { println!("  {u}: {res:?}"); } }
}

async fn mod_event(a: &mut Agora, me: u32, kind: ModActionKind, community: &str, target: &str, reason: &str, appeal: Option<String>) -> Result<()> {
    let c = id(a, community)?;
    let t = id(a, target)?;
    let ap = appeal.map(|x| id(a, &x)).transpose()?;
    report(&a.mod_action(me, c, kind, ModTarget::Event(t), reason, ap).await?);
    Ok(())
}

async fn mod_key(a: &mut Agora, me: u32, kind: ModActionKind, community: &str, key: &str, reason: &str, appeal: Option<String>) -> Result<()> {
    let c = id(a, community)?;
    let ap = appeal.map(|x| id(a, &x)).transpose()?;
    report(&a.mod_action(me, c, kind, ModTarget::Key(pk(key)?), reason, ap).await?);
    Ok(())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Cmd::PanicWipe = cli.cmd { Store::wipe(&cli.store)?; println!("wiped"); return Ok(()); }
    let net = if cli.dev_loopback { eprintln!("WARNING: --dev-loopback: NOT anonymous, loopback hosts only"); Network::LoopbackDev } else { Network::Tor { socks: cli.tor } };
    let opts = Options::new(net);
    if let Cmd::Init = cli.cmd {
        let a = Agora::create(&cli.store, &passphrase(true)?, opts)?;
        println!("created {} with persona 0: {}", cli.store.display(), a.personas()[0].pubkey);
        return Ok(());
    }
    let mut a = Agora::open(&cli.store, &passphrase(false)?, opts).context("opening store")?;
    let theme = a.store.data.settings.theme.as_deref().and_then(|t| Theme::parse(t).ok()).unwrap_or_default();
    let o = Out { color: std::io::stdout().is_terminal(), theme };
    let me = cli.persona;
    if let Cmd::Ui { port } = cli.cmd { return web::serve(a, port, me).await; }
    match cli.cmd {
        Cmd::Ui { .. } => unreachable!(),
        Cmd::Init | Cmd::PanicWipe => unreachable!(),
        Cmd::Persona(PersonaCmd::New { label }) => { let p = a.new_persona(&label)?; println!("persona {} {}", p.index, p.pubkey); }
        Cmd::Persona(PersonaCmd::List) => for p in a.personas() { println!("{:>3}  {}  {}", p.index, p.pubkey, strip_controls(&p.label)); },
        Cmd::Community(c) => match c {
            CommunityCmd::Create { name, about, rules, relay, media, mods, threshold } => {
                let mods = mods.iter().map(|m| pk(m)).collect::<Result<Vec<_>>>()?;
                let id = a.create_community(me, Charter { name, about, rules, mods, threshold, relays: relay, media }).await?;
                println!("community {id}");
            }
            CommunityCmd::Join { id: i, relay } => { let c = id(&a, &i)?; let r = a.join(c, relay).await?; println!("joined: {} new events from {} relays", r.new_events, r.answered.len()); }
            CommunityCmd::List => for (c, n) in a.joined_communities() { println!("{c}  {}", strip_controls(&n)); },
            CommunityCmd::Info { id: i } => {
                let c = id(&a, &i)?;
                let st = a.community_state(&c)?;
                println!("{}  rev {}  threshold {}/{}", o.p("title", &st.charter.name), st.rev, st.charter.threshold, st.charter.mods.len());
                println!("{}", strip_controls(&st.charter.about));
                println!("rules: {}", strip_controls(&st.charter.rules));
                for m in &st.charter.mods { println!("  mod {m}"); }
                for r in a.relays_of(&c)? { println!("  relay {r}"); }
            }
            CommunityCmd::Leave { id: i } => { let c = id(&a, &i)?; a.leave(&c)?; }
            CommunityCmd::Health { id: i } => {
                let c = id(&a, &i)?;
                for (u, fails, down, bad) in a.pool().health_report(&a.relays_of(&c)?) { println!("{u}  fails={fails} backoff={down} misbehaved={bad}"); }
            }
            CommunityCmd::ForkView { id: i, mods, clear } => {
                let c = id(&a, &i)?;
                a.set_mod_override(&c, if clear { None } else { Some(mods.iter().map(|m| pk(m)).collect::<Result<Vec<_>>>()?) })?;
            }
        },
        Cmd::Sync { community } => {
            let cs: Vec<EventId> = match community { Some(c) => vec![id(&a, &c)?], None => a.joined_communities().into_iter().map(|x| x.0).collect() };
            let (sent, left) = a.flush_outbox().await?;
            if sent > 0 || left > 0 { println!("outbox: {sent} delivered, {left} pending"); }
            for c in cs {
                let r = a.sync(&c).await?;
                println!("{}: +{} events, {}/{} relays answered, {} repaired{}", short(&c.to_hex()), r.new_events, r.answered.len(), r.answered.len() + r.failed.len(), r.repaired,
                    if r.misbehaving.is_empty() { String::new() } else { format!(", MISBEHAVING: {:?}", r.misbehaving) });
            }
        }
        Cmd::Feed { community, sort, limit } => {
            let c = id(&a, &community)?;
            let sort: Sort = sort.parse().map_err(|e: String| anyhow!(e))?;
            for f in a.feed(&c, sort, limit)? {
                let score = if f.score >= 0.0 { o.p("up", &format!("{:>6.1}", f.score)) } else { o.p("down", &format!("{:>6.1}", f.score)) };
                let mut line = format!("{score}  {}  {}", o.p("title", &f.post.title), o.p("meta", &format!("[{}] {} comments", short(&f.post.id.to_hex()), f.comments)));
                if let Some((_, _, from)) = f.via { line.push_str(&o.p("meta", &format!("  (crosspost from {})", short(&from.to_hex())))); }
                if let Some(l) = &f.link { line.push_str(&o.p(if l.suspicious { "warn" } else { "meta" }, &format!("  <{}>{}", l.host, if l.suspicious { " (lookalike/raw-IP host!)" } else { "" }))); }
                if !f.post.media.is_empty() { line.push_str(&o.p("meta", &format!("  [{} media{}]", f.post.media.len(), if a.store.data.settings.data_saver { ", data saver" } else { "" }))); }
                if f.removed { line.push_str(&o.p("warn", "  [removed]")); }
                if f.saved { line.push_str(" *"); }
                println!("{line}");
            }
        }
        Cmd::Show { post } => {
            let p = id(&a, &post)?;
            let ev = a.store.get(&p).ok_or_else(|| anyhow!("unknown post"))?.ev.clone();
            let pp = agora_proto::model::parse_post(&ev)?;
            println!("{}\n{}", o.p("title", &pp.title), o.p("meta", &format!("by {}  {}", short(&pp.author.to_hex()), pp.id)));
            if let Some(l) = pp.link.as_deref().and_then(agora_client::links::sanitize) { println!("link: {} ({})", l.url, l.host); }
            for m in &pp.media { println!("media: {} {} bytes sha256={}", m.mime, m.size, m.sha256); }
            println!("\n{}\n", strip_controls(&pp.body));
            for n in a.thread(&p)? {
                println!("{}{} {} {}", "  ".repeat(n.depth.min(20)), o.p("meta", &format!("[{} {:+.1}]", short(&n.id.to_hex()), n.score)), o.p("meta", short(&n.author.to_hex())), strip_controls(&n.body));
            }
        }
        Cmd::Post { community, title, body, link, image, strip_audio } => {
            if strip_audio { a.store.data.settings.strip_audio = true; }
            let c = id(&a, &community)?;
            let body = stdin_if_dash(body)?;
            let files = image.iter().map(std::fs::read).collect::<std::io::Result<Vec<_>>>()?;
            report(&a.post(me, c, &title, &body, link.as_deref(), &files).await?);
        }
        Cmd::Comment { parent, text } => { let p = id(&a, &parent)?; let text = stdin_if_dash(text)?; report(&a.comment(me, p, &text).await?); }
        Cmd::Vote { target, dir } => { let t = id(&a, &target)?; report(&a.vote(me, t, match dir.as_str() { "up" => 1, "down" => -1, _ => 0 }).await?); }
        Cmd::Repost { post, to } => {
            let p = id(&a, &post)?;
            let dest = match to { Some(t) => id(&a, &t)?, None => agora_client::store::community_of(&a.store.get(&p).ok_or_else(|| anyhow!("unknown post"))?.ev).ok_or_else(|| anyhow!("no community"))? };
            report(&a.repost(me, p, dest).await?);
        }
        Cmd::Delete { id: i } => { let x = id(&a, &i)?; report(&a.delete(me, x).await?); }
        Cmd::Save { id: i } => { let x = id(&a, &i)?; a.save_post(x)?; }
        Cmd::Unsave { id: i } => { let x = id(&a, &i)?; a.unsave_post(&x)?; }
        Cmd::Saved => for p in a.saved_posts() { println!("{}  {}", short(&p.id.to_hex()), o.p("title", &p.title)); },
        Cmd::Report { id: i, reason, text } => { let x = id(&a, &i)?; report(&a.report(me, x, ReportReason::parse(&reason).expect("validated"), &text).await?); }
        Cmd::Appeal { community, action, text } => { let c = id(&a, &community)?; let x = id(&a, &action)?; report(&a.appeal(me, c, x, &text).await?); }
        Cmd::Mod(m) => match m {
            ModCmd::Remove { community, id: i, reason, appeal } => mod_event(&mut a, me, ModActionKind::Remove, &community, &i, &reason, appeal).await?,
            ModCmd::Reinstate { community, id: i, reason, appeal } => mod_event(&mut a, me, ModActionKind::Reinstate, &community, &i, &reason, appeal).await?,
            ModCmd::Ban { community, pubkey, reason, appeal } => mod_key(&mut a, me, ModActionKind::Ban, &community, &pubkey, &reason, appeal).await?,
            ModCmd::Unban { community, pubkey, reason, appeal } => mod_key(&mut a, me, ModActionKind::Unban, &community, &pubkey, &reason, appeal).await?,
            ModCmd::Queue { community } => {
                let c = id(&a, &community)?;
                for g in a.mod_queue(&c)? { println!("{:>6.2}  {}  {} reports / {} voices  {:?}", g.weight, short(&g.target.to_hex()), g.raw, g.voices, g.reasons.iter().map(|r| format!("{}:{}", r.0.as_str(), r.1)).collect::<Vec<_>>()); }
            }
            ModCmd::Log { community } => {
                let c = id(&a, &community)?;
                for e in a.modlog(&c)? {
                    let t = match e.action.target { ModTarget::Event(x) => x.to_hex(), ModTarget::Key(k) => k.to_hex() };
                    println!("{}  {:<9} {}  by {}  {:?}  {}", e.action.created_at, e.action.action.as_str(), short(&t), short(&e.action.moderator.to_hex()), e.status, strip_controls(&e.action.reason));
                }
            }
            ModCmd::Appeals { community } => {
                let c = id(&a, &community)?;
                for v in a.appeals(&c)? { println!("{}  {:?}  action {}  {}", short(&v.appeal.id.to_hex()), v.status, short(&v.appeal.action.to_hex()), strip_controls(&v.appeal.text)); }
            }
        },
        Cmd::Charter(c) => match c {
            CharterCmd::Show { community } => {
                let c = id(&a, &community)?;
                let st = a.community_state(&c)?;
                println!("rev {} head {}", st.rev, st.head);
                for h in st.history { println!("  rev {} {} proposed by {} endorsed by {}", h.rev, short(&h.id.to_hex()), short(&h.proposer.to_hex()), h.endorsers.len()); }
            }
            CharterCmd::Propose { community, mods, threshold, relay, media } => {
                let c = id(&a, &community)?;
                let mut ch = a.community_state(&c)?.charter;
                if !mods.is_empty() { ch.mods = mods.iter().map(|m| pk(m)).collect::<Result<_>>()?; }
                if let Some(t) = threshold { ch.threshold = t; }
                if !relay.is_empty() { ch.relays = relay; }
                if !media.is_empty() { ch.media = media; }
                report(&a.propose_charter(me, c, ch).await?);
            }
            CharterCmd::Endorse { community, revision } => { let c = id(&a, &community)?; let r = id(&a, &revision)?; report(&a.endorse_charter(me, c, r).await?); }
        },
        Cmd::Media { post, out } => {
            let p = id(&a, &post)?;
            let pp = agora_proto::model::parse_post(&a.store.get(&p).ok_or_else(|| anyhow!("unknown post"))?.ev)?;
            std::fs::create_dir_all(&out)?;
            for m in &pp.media {
                let b = a.fetch_media(&pp.community, m).await?;
                let ext = m.mime.rsplit('/').next().unwrap_or("bin");
                let path = out.join(format!("{}.{ext}", &m.sha256[..16]));
                std::fs::write(&path, b)?;
                println!("{}", path.display());
            }
        }
        Cmd::Outbox(OutboxCmd::Status) => println!("{} pending ({} waiting for their scheduled time)", a.outbox_len(), a.scheduled_len()),
        Cmd::Outbox(OutboxCmd::Flush) => { let (s, l) = a.flush_outbox().await?; println!("{s} delivered, {l} pending"); }
        Cmd::Settings(s) => match s {
            SettingsCmd::DataSaver { state } => a.set_data_saver(state == "on")?,
            SettingsCmd::Rules { file } => a.set_rules(&std::fs::read_to_string(file)?)?,
            SettingsCmd::Plugin { file } => a.add_plugin(&file)?,
            SettingsCmd::Theme { file } => { let t = std::fs::read_to_string(file)?; Theme::parse(&t).map_err(|e| anyhow!(e))?; a.store.data.settings.theme = Some(t); a.save()?; }
            SettingsCmd::Trust { pubkey } => a.trust_key(pk(&pubkey)?)?,
            SettingsCmd::ShowRemoved { state } => { a.store.data.settings.show_removed = state == "on"; a.save()?; }
            SettingsCmd::PersonaSwitchDelay { secs } => { a.store.data.settings.persona_switch_secs = secs; a.save()?; }
            SettingsCmd::SendDelay { secs } => { a.store.data.settings.send_delay_mean_secs = secs.min(agora_client::app::MAX_SEND_DELAY_SECS); a.save()?; }
            SettingsCmd::StripAudio { state } => { a.store.data.settings.strip_audio = state == "on"; a.save()?; }
        },
    }
    a.save()?;
    Ok(())
}
