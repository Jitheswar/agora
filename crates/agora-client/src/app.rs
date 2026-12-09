//! High-level client API.
use crate::keystore;
use crate::links::{self, SafeLink};
use crate::media;
use crate::pool::{Pool, PoolOpts, RelayResult};
use crate::store::{Data, Joined, Kdf, OutboxItem, PersonaRec, Store};
use agora_core::governance::{self, AppealView, CommunityState, LogEntry, ModState};
use agora_core::plugin::{Plugin, PluginInput, PluginVerdict};
use agora_core::rank::{self, ItemMeta, ReportGroup, Sort};
use agora_core::rules::{RuleInput, RuleSet};
use agora_core::trust::{self, TrustModel};
use agora_net::{Loopback, TorSocks, Transport};
use agora_proto::kinds::*;
use agora_proto::model::{self, Charter, MediaRef, ModActionKind, ModTarget, Post, ReportReason};
use agora_proto::{pow, Event, EventId, Filter, Keys, PubKey, UnsignedEvent};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

mod discovery;
pub use discovery::*;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    #[error(transparent)]
    Media(#[from] media::MediaClientError),
    #[error("{0}")]
    Msg(String),
}
pub type Result<T> = std::result::Result<T, Error>;
fn msg<T>(s: impl Into<String>) -> Result<T> { Err(Error::Msg(s.into())) }

#[derive(Clone, Debug)]
pub enum Network {
    /// All traffic through Tor's SOCKS port (privacy mode; the only mode for real use).
    Tor { socks: std::net::SocketAddr },
    /// Tor inside this process (Arti): the default when no external Tor is given.
    /// Same isolation and remote-DNS guarantees as Tor; starts on first use.
    #[cfg(feature = "embedded-tor")]
    Embedded(Arc<agora_net::embedded::EmbeddedTor>),
    /// Loopback-only, for local development and tests. Refuses any other host.
    LoopbackDev,
}

#[derive(Clone, Debug)]
pub struct Options {
    pub network: Network,
    pub kdf: Kdf,
    pub pool: PoolOpts,
    pub media_worker: Option<PathBuf>,
    pub trust: trust::Params,
}
impl Options {
    pub fn new(network: Network) -> Self {
        Self { network, kdf: Kdf::default(), pool: PoolOpts::default(), media_worker: agora_media::worker_path().ok(), trust: trust::Params::default() }
    }
}

/// Relay PoW policy as advertised in NIP-11 (agora extension); defaults match agora-relay.
#[derive(Clone, Copy, Debug)]
struct PowPolicy { base: u32, new_key: u32, new_key_secs: u64, report: u32, appeal: u32, genesis: u32 }
impl Default for PowPolicy { fn default() -> Self { Self { base: 8, new_key: 16, new_key_secs: 86_400, report: 16, appeal: 16, genesis: 18 } } }

pub struct Agora {
    pub store: Store,
    pool: Pool,
    opts: Options,
    read_iso: String,
    media_iso: String,
    repair_iso: String,
    pow_cache: HashMap<String, PowPolicy>,
    rules: RuleSet,
    plugins: Vec<Plugin>,
    /// Per-community trust model cache: (validity key, built at, model).
    tm_cache: std::sync::Mutex<HashMap<EventId, TrustCacheEntry>>,
    /// False while the network (Tor) is not ready: actions queue locally, reads use the cache.
    online: bool,
    /// Label-list evaluation cache: (validity key, state).
    label_cache: std::sync::Mutex<Option<(u64, Arc<agora_core::labels::LabelState>)>>,
    /// Local full-text index cache: (store version, index).
    search_cache: std::sync::Mutex<Option<(u64, Arc<agora_core::search::Index>)>>,
    /// Isolation token for read-only public Nostr feeds (never shared with Agora reads).
    nostr_iso: String,
}

/// Trust model, deduplicated votes and moderation state of one community.
pub type TrustBundle = (TrustModel, Vec<trust::VoteRec>, ModState);
/// (validity key, built at unix secs, model)
type TrustCacheEntry = (u64, u64, Arc<TrustBundle>);
/// Rebuild the cached trust model at least this often (account ages advance).
const TRUST_CACHE_SECS: u64 = 300;

#[derive(Clone, Debug)]
pub struct PersonaInfo { pub index: u32, pub label: String, pub pubkey: PubKey, pub burner: bool }

#[derive(Clone, Debug)]
pub struct PublishReport {
    pub event: Event, pub results: Vec<(String, RelayResult)>,
    /// Delayed-send mode: the unix time the event will be sent (results is empty).
    pub scheduled_at: Option<u64>,
    /// Offline: signed and queued; it goes out when the network is ready.
    pub queued: bool,
}
impl PublishReport {
    pub fn accepted(&self) -> usize { self.results.iter().filter(|r| matches!(r.1, RelayResult::Accepted(_))).count() }
}

#[derive(Clone, Debug, Default)]
pub struct SyncReport { pub new_events: usize, pub answered: Vec<String>, pub failed: Vec<(String, String)>, pub repaired: usize, pub misbehaving: Vec<String> }

#[derive(Clone, Debug)]
pub struct FeedItem {
    pub post: Post,
    /// Set for reposts/crossposts: (repost event id, reposter, origin community).
    pub via: Option<(EventId, PubKey, EventId)>,
    pub score: f64,
    pub up: f64,
    pub down: f64,
    pub raw_up: usize,
    pub raw_down: usize,
    pub comments: u32,
    pub author_trust: f64,
    pub removed: bool,
    pub saved: bool,
    pub link: Option<SafeLink>,
    pub multiplier: f64,
    /// Warning from a label list the user subscribes to (content is shown, flagged).
    pub label: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ThreadNode { pub id: EventId, pub author: PubKey, pub parent: EventId, pub body: String, pub depth: usize, pub score: f64, pub removed: bool, pub created_at: u64, pub label: Option<String> }

fn now() -> u64 { model::unix_now() }

/// Never mine more than this, whatever a relay advertises (~16M hashes).
pub const MAX_POW_BITS: u32 = 24;
/// Relays accept created_at up to 5 minutes ahead; scheduled sends stay inside that.
pub const MAX_SEND_DELAY_SECS: u64 = 270;

/// Exponential (Poisson-process) delay with the given mean for uniform u in (0,1],
/// truncated at MAX_SEND_DELAY_SECS.
pub fn send_delay(mean: u64, u: f64) -> u64 {
    if mean == 0 { return 0; }
    let d = -(mean as f64) * u.clamp(f64::MIN_POSITIVE, 1.0).ln();
    (d.round() as u64).min(MAX_SEND_DELAY_SECS)
}

/// One-line, human-readable reason for a label-list verdict.
pub fn label_text(v: &agora_core::labels::Verdict) -> String {
    let mut parts: Vec<String> = v.marks.iter().map(|m| format!("{} ({})", m.label.as_str(), if m.list_title.is_empty() { m.list.d.as_str() } else { m.list_title.as_str() })).collect();
    parts.sort();
    parts.dedup();
    format!("labelled {}", parts.join(", "))
}

fn rand_below(n: u64) -> u64 { if n == 0 { 0 } else { rand::Rng::gen_range(&mut rand::rngs::OsRng, 0..=n) } }

impl Agora {
    fn transport(net: &Network) -> Arc<dyn Transport> {
        match net {
            Network::Tor { socks } => Arc::new(TorSocks { proxy: *socks }),
            #[cfg(feature = "embedded-tor")]
            Network::Embedded(t) => t.clone(),
            Network::LoopbackDev => Arc::new(Loopback),
        }
    }

    pub fn create(path: &Path, pass: &[u8], opts: Options) -> Result<Self> {
        let seed = keystore::new_seed();
        let mut data = Data { version: 1, seed: crate::store::Secret(hex::encode(seed.as_ref())), ..Default::default() };
        data.personas.push(PersonaRec { index: 0, label: "default".into(), iso: keystore::isolation_token("p"), created: now(), burner: None });
        let store = Store::create(path, pass, opts.kdf, data)?;
        Self::from_store(store, opts)
    }

    pub fn open(path: &Path, pass: &[u8], opts: Options) -> Result<Self> {
        let store = Store::open(path, pass)?;
        Self::from_store(store, opts)
    }

    fn from_store(store: Store, opts: Options) -> Result<Self> {
        let pool = Pool::new(Self::transport(&opts.network), opts.pool.clone());
        let rules = RuleSet::parse(&store.data.settings.rules).unwrap_or_default();
        let mut plugins = Vec::new();
        for p in &store.data.settings.plugins {
            if let Ok(b) = std::fs::read(p) { if let Ok(pl) = Plugin::load(&b) { plugins.push(pl); } }
        }
        for (_, hx) in &store.data.settings.plugin_blobs {
            if let Ok(b) = hex::decode(hx) { if let Ok(pl) = Plugin::load(&b) { plugins.push(pl); } }
        }
        Ok(Self { store, pool, opts, read_iso: keystore::isolation_token("r"), media_iso: keystore::isolation_token("m"), repair_iso: keystore::isolation_token("x"), pow_cache: HashMap::new(), rules, plugins, tm_cache: Default::default(),
            online: true, label_cache: Default::default(), search_cache: Default::default(), nostr_iso: keystore::isolation_token("n") })
    }

    pub fn save(&self) -> Result<()> { Ok(self.store.save()?) }
    pub fn network(&self) -> &Network { &self.opts.network }
    pub fn pool(&self) -> &Pool { &self.pool }

    // ------------------------------------------------------------ personas

    fn seed(&self) -> zeroize::Zeroizing<[u8; 32]> {
        let mut s = zeroize::Zeroizing::new([0u8; 32]);
        let _ = hex::decode_to_slice(&self.store.data.seed.0, s.as_mut());
        s
    }
    pub fn keys(&self, persona: u32) -> Result<Keys> {
        let p = self.persona(persona)?;
        if let Some(b) = &p.burner {
            let mut s = zeroize::Zeroizing::new([0u8; 32]);
            hex::decode_to_slice(&b.0, s.as_mut()).map_err(|_| Error::Msg("corrupt burner key".into()))?;
            return Keys::from_secret_bytes(&s).ok_or_else(|| Error::Msg("corrupt burner key".into()));
        }
        Ok(keystore::persona_keys(&self.seed(), persona))
    }
    fn persona(&self, persona: u32) -> Result<&PersonaRec> { self.store.data.personas.iter().find(|p| p.index == persona).ok_or_else(|| Error::Msg(format!("no persona {persona}"))) }

    pub fn new_persona(&mut self, label: &str) -> Result<PersonaInfo> {
        let index = self.store.data.personas.iter().map(|p| p.index + 1).max().unwrap_or(0);
        self.store.data.personas.push(PersonaRec { index, label: label.chars().take(64).collect(), iso: keystore::isolation_token("p"), created: now(), burner: None });
        self.save()?;
        Ok(PersonaInfo { index, label: label.into(), pubkey: self.keys(index)?.public(), burner: false })
    }
    pub fn personas(&self) -> Vec<PersonaInfo> {
        let seed = self.seed();
        self.store.data.personas.iter().filter_map(|p| {
            let pubkey = if p.burner.is_some() { self.keys(p.index).ok()?.public() } else { keystore::persona_keys(&seed, p.index).public() };
            Some(PersonaInfo { index: p.index, label: p.label.clone(), pubkey, burner: p.burner.is_some() })
        }).collect()
    }
    fn my_pubkeys(&self) -> Vec<PubKey> { self.personas().into_iter().map(|p| p.pubkey).collect() }

    // ------------------------------------------------------------ publishing

    async fn pow_policy(&mut self, relay: &str) -> PowPolicy {
        if let Some(p) = self.pow_cache.get(relay) { return *p; }
        // Offline: never block on the network; assume the defaults (a relay that wants
        // more work rejects with "pow:", and the event is re-mined on the next attempt).
        if !self.online { return PowPolicy::default(); }
        let http = relay.replacen("wss://", "https://", 1).replacen("ws://", "http://", 1);
        let mut pol = PowPolicy::default();
        let hdrs = [("Accept", "application/nostr+json".to_string())];
        let fut = agora_net::http::request(self.pool.transport().as_ref(), "GET", &http, &self.read_iso, &hdrs, vec![], 64 * 1024);
        if let Ok(Ok(r)) = tokio::time::timeout(Duration::from_secs(30), fut).await {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&r.body) {
                let p = &v["agora"]["pow"];
                // A hostile relay could demand absurd work to burn the device's CPU: cap it.
                let g = |k: &str, d: u32| p[k].as_u64().map(|x| x.min(MAX_POW_BITS as u64) as u32).unwrap_or(d);
                pol = PowPolicy { base: g("base", pol.base), new_key: g("new_key", pol.new_key), new_key_secs: p["new_key_secs"].as_u64().unwrap_or(pol.new_key_secs), report: g("report", pol.report), appeal: g("appeal", pol.appeal), genesis: g("genesis", pol.genesis) };
                self.pow_cache.insert(relay.to_string(), pol);
            }
        }
        pol
    }

    async fn required_bits(&mut self, kind: u32, relays: &[String], persona_created: u64) -> u32 {
        let mut bits = 0;
        for r in relays {
            let p = self.pow_policy(r).await;
            let base = match kind { REPORT => p.report, APPEAL => p.appeal, COMMUNITY_GENESIS => p.genesis, _ => p.base };
            // We can't know whether this relay has seen the persona yet; assume new while young.
            let new = now().saturating_sub(persona_created) < p.new_key_secs + 3600;
            bits = bits.max(if new { base.max(p.new_key) } else { base });
        }
        bits
    }

    /// Sign (with PoW) and publish to relays via the persona's own Tor circuits.
    /// The event is stored locally first (optimistic UI) and queued in the outbox.
    pub async fn publish(&mut self, persona: u32, mut u: UnsignedEvent, relays: Vec<String>) -> Result<PublishReport> {
        let keys = self.keys(persona)?;
        let p = self.persona(persona)?.clone();
        // Delayed-send mode: an independent random delay per event, signed with the
        // planned send time, hides when the user acted and smears session timing
        // across personas. (It does not defeat an observer of both the user's
        // uplink and the relay at send time; see THREAT_MODEL.md.)
        let mean = self.store.data.settings.send_delay_mean_secs;
        let delay = if mean > 0 && u.kind != COMMUNITY_GENESIS { send_delay(mean, 1.0 - rand::Rng::gen::<f64>(&mut rand::rngs::OsRng)) } else { 0 };
        // Blur the device clock (cross-persona clock-skew fingerprint) while staying in relays' windows.
        u.created_at = if delay > 0 { now() + delay } else { now().saturating_sub(rand_below(self.store.data.settings.timestamp_fuzz_secs)) };
        let bits = self.required_bits(u.kind, &relays, p.created).await;
        let mined = tokio::task::spawn_blocking(move || pow::mine(u, bits, None)).await.map_err(|e| Error::Msg(e.to_string()))?.ok_or_else(|| Error::Msg("pow failed".into()))?;
        let ev = mined.sign(&keys).map_err(|e| Error::Msg(e.to_string()))?;
        self.store.insert(ev.clone(), None, now(), true);
        self.store.data.outbox.push(OutboxItem { event: ev.clone(), pending: relays, iso: p.iso.clone(), attempts: 0, not_before: if delay > 0 { ev.created_at } else { 0 } });
        self.save()?;
        if delay > 0 { return Ok(PublishReport { scheduled_at: Some(ev.created_at), event: ev, results: vec![], queued: false }); }
        if !self.online { return Ok(PublishReport { event: ev, results: vec![], scheduled_at: None, queued: true }); }
        // Timing correlation: if a DIFFERENT persona published recently, wait a
        // randomized gap so a relay can't link personas by back-to-back activity.
        let gap = self.store.data.settings.persona_switch_secs;
        if let Some((last_p, last_t)) = self.store.data.last_publish {
            let since = now().saturating_sub(last_t);
            if last_p != persona && gap > 0 && since < gap {
                tokio::time::sleep(Duration::from_secs(gap - since) + Duration::from_millis(rand_below(gap * 1000))).await;
            }
        }
        self.store.data.last_publish = Some((persona, now()));
        let jitter = rand_below(self.store.data.settings.publish_jitter_ms);
        if jitter > 0 { tokio::time::sleep(Duration::from_millis(jitter)).await; }
        let results = self.flush_one(ev.id).await;
        self.save()?;
        Ok(PublishReport { event: ev, results, scheduled_at: None, queued: false })
    }

    async fn flush_one(&mut self, id: EventId) -> Vec<(String, RelayResult)> {
        let Some(pos) = self.store.data.outbox.iter().position(|o| o.event.id == id) else { return vec![] };
        let item = self.store.data.outbox[pos].clone();
        let results = self.pool.publish(&item.event, &item.iso, &item.pending).await;
        let mut still = Vec::new();
        for (r, res) in &results {
            match res {
                RelayResult::Accepted(_) => { if let Some(c) = self.store.data.events.get_mut(&id) { c.relays.insert(r.clone()); } }
                RelayResult::Rejected(m) if m.starts_with("rate-limited") || m.starts_with("error") => still.push(r.clone()),
                RelayResult::Rejected(_) => {}
                RelayResult::Failed(_) => still.push(r.clone()),
            }
        }
        let o = &mut self.store.data.outbox[pos];
        o.attempts += 1;
        o.pending = still;
        if o.pending.is_empty() || o.attempts > 50 { self.store.data.outbox.remove(pos); }
        results
    }

    /// Retry everything in the outbox (call periodically / when relays come back).
    pub async fn flush_outbox(&mut self) -> Result<(usize, usize)> {
        let t = now();
        let ids: Vec<EventId> = self.store.data.outbox.iter().filter(|o| o.not_before <= t).map(|o| o.event.id).collect();
        let mut sent = 0;
        for id in ids {
            let res = self.flush_one(id).await;
            sent += res.iter().filter(|r| matches!(r.1, RelayResult::Accepted(_))).count();
        }
        self.save()?;
        Ok((sent, self.store.data.outbox.len()))
    }
    pub fn outbox_len(&self) -> usize { self.store.data.outbox.len() }
    /// Outbox items still waiting for their scheduled (delayed) send time.
    pub fn scheduled_len(&self) -> usize { let t = now(); self.store.data.outbox.iter().filter(|o| o.not_before > t).count() }

    // ------------------------------------------------------------ communities

    fn joined(&self, c: &EventId) -> Result<&Joined> { self.store.data.communities.get(c).ok_or_else(|| Error::Msg("not joined to that community".into())) }
    pub fn relays_of(&self, c: &EventId) -> Result<Vec<String>> { Ok(self.joined(c)?.relays.clone()) }
    pub fn joined_communities(&self) -> Vec<(EventId, String)> {
        self.store.data.communities.keys().map(|c| (*c, self.community_state(c).map(|s| s.charter.name).unwrap_or_else(|_| "?".into()))).collect()
    }

    pub async fn create_community(&mut self, persona: u32, mut charter: Charter) -> Result<EventId> {
        let keys = self.keys(persona)?;
        if !charter.mods.contains(&keys.public()) { charter.mods.insert(0, keys.public()); }
        if charter.relays.is_empty() { return msg("a community needs at least one relay"); }
        let u = model::genesis(keys.public(), 0, &charter);
        let relays = charter.relays.clone();
        let rep = self.publish(persona, u, relays.clone()).await?;
        if rep.accepted() == 0 { return msg(format!("no relay accepted the community: {:?}", rep.results)); }
        self.store.data.communities.insert(rep.event.id, Joined { relays, media: charter.media.clone(), ..Default::default() });
        self.save()?;
        Ok(rep.event.id)
    }

    pub async fn join(&mut self, c: EventId, bootstrap: Vec<String>) -> Result<SyncReport> {
        self.store.data.communities.entry(c).or_insert(Joined { relays: bootstrap, ..Default::default() });
        let rep = self.sync(&c).await?;
        if self.store.get(&c).is_none() { self.store.data.communities.remove(&c); return msg("community genesis not found on any relay"); }
        Ok(rep)
    }

    pub fn leave(&mut self, c: &EventId) -> Result<()> { self.store.data.communities.remove(c); self.save() }

    /// Pull new events from every relay, verify, store; then push events that a
    /// relay is missing back to it (repair after outage/seizure/wipe).
    fn follow_charter(&mut self, c: &EventId) {
        if let Ok(st) = self.community_state(c) {
            if let Some(j) = self.store.data.communities.get_mut(c) {
                for r in st.charter.relays { if !j.relays.contains(&r) { j.relays.push(r); } }
                for m in st.charter.media { if !j.media.contains(&m) { j.media.push(m); } }
            }
        }
    }

    pub async fn sync(&mut self, c: &EventId) -> Result<SyncReport> {
        self.joined(c)?;
        // Follow charter relay/media changes already known locally first, so a newly
        // added relay (e.g. a freshly deployed node) is queried and repaired in this sync.
        self.follow_charter(c);
        let j = self.joined(c)?.clone();
        let since = j.last_sync.saturating_sub(2 * 3600);
        let limit = if self.store.data.settings.data_saver { 500 } else { 2000 };
        let mut rep = SyncReport::default();
        let mut until: Option<u64> = None;
        let mut returned: HashMap<String, HashSet<EventId>> = HashMap::new();
        for _page in 0..10 {
            let mut f = Filter::new().tag('h', [c.to_hex()]).since(since).limit(limit);
            if let Some(u) = until { f = f.until(u); }
            let filters = if until.is_none() { vec![f, Filter::new().ids([*c])] } else { vec![f] };
            let qr = self.pool.query(filters, &self.read_iso, &j.relays).await;
            if rep.answered.is_empty() { rep.answered = qr.answered.clone(); rep.failed = qr.failed.clone(); }
            rep.misbehaving.extend(qr.misbehaving.clone());
            let t = now();
            let mut oldest = u64::MAX;
            let n = qr.events.len();
            for (_, (ev, relays)) in qr.events {
                oldest = oldest.min(ev.created_at);
                for r in &relays { returned.entry(r.clone()).or_default().insert(ev.id); }
                let mut first = true;
                for r in &relays { if self.store.insert(ev.clone(), Some(r), t, false) && first { rep.new_events += 1; } first = false; }
            }
            if n < (limit as usize) / 2 || oldest == u64::MAX || oldest <= since { break; }
            until = Some(oldest.saturating_sub(1));
        }
        // Follow charter relay/media changes (communities can migrate away from blocked relays).
        self.follow_charter(c);
        // Repair: re-publish (signed, so anyone may) whatever an answering relay did
        // not return for the synced window. Based on what each relay returned NOW,
        // not on what it once acknowledged: a seized-and-wiped relay looks healthy.
        // Relays refuse events older than 48h from keys they've never seen, so the
        // window is capped there.
        let repair_from = since.max(now().saturating_sub(47 * 3600));
        let mut pushes: Vec<(String, Event)> = Vec::new();
        let empty = HashSet::new();
        for r in &rep.answered {
            let got = returned.get(r).unwrap_or(&empty);
            for cached in self.store.community_events(c) {
                if pushes.len() >= 500 { break; }
                let in_window = cached.ev.created_at >= repair_from || cached.ev.id == *c;
                if in_window && !got.contains(&cached.ev.id) { pushes.push((r.clone(), cached.ev.clone())); }
            }
        }
        // Own events go out on their persona's own circuit; pushing several personas'
        // events over one shared connection would let the relay link them.
        let mine: HashMap<PubKey, String> = self.personas().into_iter().filter_map(|p| self.persona(p.index).ok().map(|r| (p.pubkey, r.iso.clone()))).collect();
        for (r, ev) in pushes {
            let iso = mine.get(&ev.pubkey).cloned().unwrap_or_else(|| self.repair_iso.clone());
            if let RelayResult::Accepted(_) = self.pool.publish_one(&r, &ev, &iso).await {
                rep.repaired += 1;
                if let Some(cc) = self.store.data.events.get_mut(&ev.id) { cc.relays.insert(r); }
            }
        }
        if !rep.answered.is_empty() { self.store.data.communities.get_mut(c).expect("joined").last_sync = now(); }
        self.store.enforce_budget();
        self.save()?;
        Ok(rep)
    }

    fn events_of_kind<'a>(&'a self, c: &EventId, kind: u32) -> impl Iterator<Item = &'a Event> + 'a {
        self.store.community_events(c).filter(move |x| x.ev.kind == kind).map(|x| &x.ev)
    }

    pub fn community_state(&self, c: &EventId) -> Result<CommunityState> {
        let g = self.store.get(c).ok_or_else(|| Error::Msg("unknown community".into()))?;
        let charter = model::parse_genesis(&g.ev).map_err(|e| Error::Msg(e.to_string()))?;
        let revs: Vec<_> = self.events_of_kind(c, CHARTER_REVISION).filter_map(|e| model::parse_revision(e).ok()).collect();
        let ends: Vec<_> = self.events_of_kind(c, CHARTER_ENDORSE).filter_map(|e| model::parse_endorsement(e).ok()).collect();
        let mut st = governance::resolve_charter(*c, g.ev.pubkey, charter, &revs, &ends);
        if let Some(o) = self.store.data.communities.get(c).and_then(|j| j.mod_override.clone()) { st.charter.mods = o; }
        Ok(st)
    }

    fn ever_mods(&self, c: &EventId, st: &CommunityState) -> HashSet<PubKey> {
        let mut s: HashSet<PubKey> = st.charter.mods.iter().copied().collect();
        if let Some(g) = self.store.get(c).and_then(|g| model::parse_genesis(&g.ev).ok()) { s.extend(g.mods); }
        for e in self.events_of_kind(c, CHARTER_REVISION) { if let Ok(r) = model::parse_revision(e) { s.extend(r.charter.mods); } }
        s
    }

    pub fn moderation(&self, c: &EventId) -> Result<(CommunityState, ModState)> {
        let st = self.community_state(c)?;
        let actions: Vec<_> = self.events_of_kind(c, MOD_ACTION).filter_map(|e| model::parse_mod_action(e).ok()).collect();
        let ms = governance::evaluate_moderation(*c, &st.charter.mods, &self.ever_mods(c, &st), &actions);
        Ok((st, ms))
    }

    pub fn modlog(&self, c: &EventId) -> Result<Vec<LogEntry>> { Ok(self.moderation(c)?.1.log) }

    pub fn appeals(&self, c: &EventId) -> Result<Vec<AppealView>> {
        let st = self.community_state(c)?;
        let actions: Vec<_> = self.events_of_kind(c, MOD_ACTION).filter_map(|e| model::parse_mod_action(e).ok()).collect();
        let appeals: Vec<_> = self.events_of_kind(c, APPEAL).filter_map(|e| model::parse_appeal(e).ok()).collect();
        let author = |id: &EventId| self.store.get(id).map(|x| x.ev.pubkey);
        Ok(governance::evaluate_appeals(&appeals, &actions, &author, &st.charter.mods))
    }

    /// Account-age anchors from a relay quorum (see trust.rs and THREAT_MODEL.md).
    fn age_anchors(&self, quorum: usize) -> HashMap<PubKey, u64> {
        let mut m: HashMap<PubKey, u64> = HashMap::new();
        for c in self.store.data.events.values() {
            let credible = if c.relays.len() >= quorum { c.ev.created_at.min(c.first_seen) } else { c.first_seen };
            let e = m.entry(c.ev.pubkey).or_insert(u64::MAX);
            *e = (*e).min(credible);
        }
        m
    }

    fn effective_ts(&self, ev: &Event) -> u64 {
        self.store.get(&ev.id).map_or(ev.created_at, |c| ev.created_at.min(c.first_seen))
    }

    /// Build the trust model for a community (on-device only).
    /// Build (or reuse) the trust model for a community (on-device only). Cached
    /// until events, personas, trusted keys or the fork view change, or for at
    /// most TRUST_CACHE_SECS.
    pub fn trust_model(&self, c: &EventId) -> Result<Arc<TrustBundle>> {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (self.store.version, &self.store.data.trusted, self.store.data.personas.len(), self.store.data.communities.get(c).map(|j| (&j.mod_override, &j.anchors, j.ignore_charter_lists)), self.store.data.settings.show_removed, &self.store.data.muted).hash(&mut h);
        serde_json::to_string(&self.store.data.list_subs).unwrap_or_default().hash(&mut h);
        let key = h.finish();
        let t = now();
        if let Some((k, built, m)) = self.tm_cache.lock().unwrap_or_else(|e| e.into_inner()).get(c) {
            if *k == key && t.saturating_sub(*built) < TRUST_CACHE_SECS { return Ok(m.clone()); }
        }
        let m = Arc::new(self.build_trust_model(c)?);
        self.tm_cache.lock().unwrap_or_else(|e| e.into_inner()).insert(*c, (key, t, m.clone()));
        Ok(m)
    }

    fn build_trust_model(&self, c: &EventId) -> Result<TrustBundle> {
        let (st, ms) = self.moderation(c)?;
        let votes: Vec<_> = self.events_of_kind(c, VOTE).filter_map(|e| model::parse_vote(e).ok().map(|v| (v, self.effective_ts(e)))).collect();
        let votes = trust::latest_votes(votes);
        // Votes from keys the viewer muted or hides through a subscribed list don't
        // count in the viewer's own ranking (on-device only; nobody else is affected).
        let labels = self.label_state();
        let mine = self.my_pubkeys();
        let votes: Vec<_> = votes.into_iter().filter(|v| !ms.banned.contains(&v.voter) && (mine.contains(&v.voter) || !(self.store.data.muted.contains(&v.voter) || labels.key_hidden(Some(c), &v.voter)))).collect();
        let mut seeds = st.charter.mods.clone();
        if let Ok(j) = self.joined(c) { seeds.extend(j.anchors.iter().copied()); }
        seeds.extend(self.my_pubkeys());
        seeds.extend(self.store.data.trusted.iter().copied());
        let quorum = self.joined(c).map(|j| j.relays.len().clamp(1, 2)).unwrap_or(1);
        let reporters: Vec<PubKey> = self.events_of_kind(c, REPORT).map(|e| e.pubkey).collect();
        let model = TrustModel::build_with(self.opts.trust.clone(), now(), &seeds, &self.age_anchors(quorum), &votes, &reporters);
        Ok((model, votes, ms))
    }

    fn deleted(&self, c: &EventId) -> HashSet<EventId> {
        let mut out = HashSet::new();
        for d in self.events_of_kind(c, DELETION) {
            for id in model::deletion_targets(d) {
                if self.store.get(&id).is_some_and(|t| t.ev.pubkey == d.pubkey) { out.insert(id); }
            }
        }
        out
    }

    pub fn feed(&mut self, c: &EventId, sort: Sort, limit: usize) -> Result<Vec<FeedItem>> {
        let tb = self.trust_model(c)?;
        let (model, votes, ms) = (&tb.0, &tb.1, &tb.2);
        let deleted = self.deleted(c);
        let show_removed = self.store.data.settings.show_removed;
        let saved: HashSet<EventId> = self.store.data.saved.iter().map(|s| s.0).collect();
        let mut comments: HashMap<EventId, u32> = HashMap::new();
        for e in self.events_of_kind(c, COMMENT) {
            if let Ok(cm) = model::parse_comment(e) { if !ms.is_hidden(&cm.id, &cm.author) && !deleted.contains(&cm.id) { *comments.entry(cm.root).or_default() += 1; } }
        }
        type Via = Option<(EventId, PubKey, EventId)>;
        let mut posts: HashMap<EventId, (Post, Via, u64)> = HashMap::new();
        for e in self.events_of_kind(c, POST) {
            if let Ok(p) = model::parse_post(e) { if p.community == *c { posts.insert(p.id, (p, None, self.effective_ts(e))); } }
        }
        for e in self.events_of_kind(c, REPOST) {
            if let Ok(r) = model::parse_repost(e) {
                if let Some(orig) = r.original.as_ref().and_then(|o| model::parse_post(o).ok()) {
                    if r.community == *c { posts.insert(r.id, (orig.clone(), Some((r.id, r.by, orig.community)), self.effective_ts(e))); }
                }
            }
        }
        let labels = self.label_state();
        let mine = self.my_pubkeys();
        let muted: HashSet<PubKey> = self.store.data.muted.iter().copied().collect();
        let verdict = |id: &EventId, p: &Post| -> Option<agora_core::labels::Verdict> {
            if mine.contains(&p.author) { return None; }
            let blobs: Vec<&str> = p.media.iter().map(|m| m.sha256.as_str()).collect();
            labels.verdict(Some(c), id, &p.author, &blobs).or_else(|| labels.verdict(Some(c), &p.id, &p.author, &blobs))
        };
        let items: Vec<ItemMeta> = posts.iter().filter(|(id, (p, via, _))| {
            let actor = via.map_or(p.author, |v| v.1);
            let listed = !mine.contains(&actor) && (muted.contains(&actor) || muted.contains(&p.author) || verdict(id, p).is_some_and(|v| v.action == agora_core::labels::ListAction::Hide));
            !listed && (show_removed || !(ms.is_hidden(id, &actor) || ms.is_hidden(&p.id, &p.author) || deleted.contains(id) || deleted.contains(&p.id)))
        }).map(|(id, (p, via, ts))| ItemMeta { id: *id, author: via.map_or(p.author, |v| v.1), ts: *ts, comments: comments.get(&p.id).copied().unwrap_or(0) }).collect();
        let t = now();
        let mut scored = rank::score_all(model, &items, votes, t);
        let mut mult: HashMap<EventId, f64> = HashMap::new();
        let mut hidden: HashSet<EventId> = HashSet::new();
        for s in &scored {
            let (p, _, _) = &posts[&s.id];
            let link = p.link.as_deref().and_then(links::sanitize);
            let ri = RuleInput {
                title: p.title.clone(), body: p.body.clone(), domain: link.as_ref().map(|l| l.host.clone()).unwrap_or_default(), author: p.author.to_hex(),
                community: String::new(), age_hours: t.saturating_sub(s.ts) as f64 / 3600.0, score: s.score(), comments: s.comments as f64,
                author_age_days: model.age_factor(&p.author) * model.params.ramp_days + if model.age_factor(&p.author) > 0.0 { model.params.min_age_days } else { 0.0 },
                author_trust: model.trust(&p.author), upvotes: s.tally.up, downvotes: s.tally.down, has_media: !p.media.is_empty(), has_link: p.link.is_some(),
            };
            let d = self.rules.apply(&ri);
            let mut m = d.multiplier;
            if d.hidden { hidden.insert(s.id); }
            for pl in self.plugins.iter_mut() {
                match pl.score(&PluginInput { score: s.score(), age_hours: ri.age_hours, comments: ri.comments, author_trust: ri.author_trust, has_media: ri.has_media, title_len: p.title.chars().count() as f64, upvotes: s.tally.up, downvotes: s.tally.down }) {
                    PluginVerdict::Hide => { hidden.insert(s.id); }
                    PluginVerdict::Multiply(x) => m *= x,
                    PluginVerdict::Error => {}
                }
            }
            mult.insert(s.id, m);
        }
        scored.retain(|s| !hidden.contains(&s.id));
        rank::sort_with(&mut scored, sort, &|id| mult.get(id).copied().unwrap_or(1.0));
        if matches!(sort, Sort::Hot | Sort::Rising) { scored = rank::diversify(scored, 3); }
        scored.truncate(limit);
        Ok(scored.into_iter().map(|s| {
            let (p, via, _) = posts[&s.id].clone();
            let label = verdict(&s.id, &p).map(|v| label_text(&v));
            FeedItem {
                label,
                removed: ms.is_hidden(&s.id, &s.author) || ms.is_hidden(&p.id, &p.author) || deleted.contains(&s.id),
                saved: saved.contains(&p.id), link: p.link.as_deref().and_then(links::sanitize), author_trust: model.trust(&p.author),
                score: s.score(), up: s.tally.up, down: s.tally.down, raw_up: s.tally.raw_up, raw_down: s.tally.raw_down, comments: s.comments,
                multiplier: mult.get(&s.id).copied().unwrap_or(1.0), post: p, via,
            }
        }).collect())
    }

    /// Comment tree under a post, siblings ordered by Best (trust-weighted Wilson).
    pub fn thread(&self, post: &EventId) -> Result<Vec<ThreadNode>> {
        let pe = self.store.get(post).ok_or_else(|| Error::Msg("unknown post".into()))?;
        let p = model::parse_post(&pe.ev).map_err(|e| Error::Msg(e.to_string()))?;
        let c = p.community;
        let tb = self.trust_model(&c)?;
        let (model, votes, ms) = (&tb.0, &tb.1, &tb.2);
        let deleted = self.deleted(&c);
        let cms: Vec<_> = self.events_of_kind(&c, COMMENT).filter_map(|e| model::parse_comment(e).ok()).filter(|cm| cm.root == *post).collect();
        let labels = self.label_state();
        let mine = self.my_pubkeys();
        let items: Vec<ItemMeta> = cms.iter().map(|cm| ItemMeta { id: cm.id, author: cm.author, ts: cm.created_at, comments: 0 }).collect();
        let scored: HashMap<EventId, rank::Scored> = rank::score_all(model, &items, votes, now()).into_iter().map(|s| (s.id, s)).collect();
        let mut children: HashMap<EventId, Vec<&model::Comment>> = HashMap::new();
        for cm in &cms { children.entry(cm.parent).or_default().push(cm); }
        for v in children.values_mut() {
            v.sort_by(|a, b| scored[&b.id].best.partial_cmp(&scored[&a.id].best).unwrap_or(std::cmp::Ordering::Equal).then(a.created_at.cmp(&b.created_at)).then(a.id.cmp(&b.id)));
        }
        let mut out = Vec::new();
        let mut stack: Vec<(EventId, usize)> = children.get(post).map(|v| v.iter().rev().map(|c| (c.id, 0)).collect()).unwrap_or_default();
        let by_id: HashMap<EventId, &model::Comment> = cms.iter().map(|c| (c.id, c)).collect();
        while let Some((id, depth)) = stack.pop() {
            if out.len() > 10_000 || depth > 200 { break; }
            let cm = by_id[&id];
            let removed = ms.is_hidden(&cm.id, &cm.author) || deleted.contains(&cm.id);
            let own = mine.contains(&cm.author);
            let v = if own { None } else { labels.verdict(Some(&c), &cm.id, &cm.author, &[]) };
            let hidden = !own && (self.store.data.muted.contains(&cm.author) || v.as_ref().is_some_and(|v| v.action == agora_core::labels::ListAction::Hide));
            let body = if removed && !self.store.data.settings.show_removed { "[removed]".to_string() } else if hidden { "[hidden by your mutes or lists]".to_string() } else { cm.body.clone() };
            out.push(ThreadNode { id, author: cm.author, parent: cm.parent, body, depth, score: scored[&id].score(), removed, created_at: cm.created_at, label: v.map(|v| label_text(&v)) });
            if let Some(ch) = children.get(&id) { for c in ch.iter().rev() { stack.push((c.id, depth + 1)); } }
        }
        Ok(out)
    }

    pub fn mod_queue(&self, c: &EventId) -> Result<Vec<ReportGroup>> {
        let tb = self.trust_model(c)?;
        let model = &tb.0;
        let reports: Vec<_> = self.events_of_kind(c, REPORT).filter_map(|e| model::parse_report(e).ok()).collect();
        Ok(rank::triage_reports(model, &reports))
    }

    // ------------------------------------------------------------ actions

    pub async fn post(&mut self, persona: u32, c: EventId, title: &str, body: &str, link: Option<&str>, attachments: &[Vec<u8>]) -> Result<PublishReport> {
        let relays = self.relays_of(&c)?;
        let mut media = Vec::new();
        let strip = self.store.data.settings.strip_audio;
        for a in attachments { media.push(self.upload_media_with(persona, &c, a, strip).await?); }
        let keys = self.keys(persona)?;
        let u = model::post(keys.public(), 0, c, title, body, link, &media);
        self.publish(persona, u, relays).await
    }

    pub async fn comment(&mut self, persona: u32, parent: EventId, body: &str) -> Result<PublishReport> {
        let pe = self.store.get(&parent).ok_or_else(|| Error::Msg("unknown parent".into()))?.ev.clone();
        let (c, root) = match pe.kind {
            POST => (model::parse_post(&pe).map_err(|e| Error::Msg(e.to_string()))?.community, pe.id),
            COMMENT => { let cm = model::parse_comment(&pe).map_err(|e| Error::Msg(e.to_string()))?; (cm.community, cm.root) }
            _ => return msg("can only reply to posts and comments"),
        };
        let relays = self.relays_of(&c)?;
        let keys = self.keys(persona)?;
        self.publish(persona, model::comment(keys.public(), 0, c, root, parent, body), relays).await
    }

    pub async fn vote(&mut self, persona: u32, target: EventId, dir: i8) -> Result<PublishReport> {
        let te = self.store.get(&target).ok_or_else(|| Error::Msg("unknown target".into()))?.ev.clone();
        let c = crate::store::community_of(&te).ok_or_else(|| Error::Msg("target has no community".into()))?;
        let keys = self.keys(persona)?;
        if te.pubkey == keys.public() { return msg("cannot vote on your own content"); }
        let relays = self.relays_of(&c)?;
        self.publish(persona, model::vote(keys.public(), 0, c, target, te.pubkey, dir), relays).await
    }

    /// Repost into the same community, or crosspost into another joined one.
    pub async fn repost(&mut self, persona: u32, original: EventId, dest: EventId) -> Result<PublishReport> {
        let oe = self.store.get(&original).ok_or_else(|| Error::Msg("unknown post".into()))?.ev.clone();
        if oe.kind != POST { return msg("only posts can be reposted"); }
        let relays = self.relays_of(&dest)?;
        let keys = self.keys(persona)?;
        self.publish(persona, model::repost(keys.public(), 0, dest, &oe), relays).await
    }

    pub async fn delete(&mut self, persona: u32, id: EventId) -> Result<PublishReport> {
        let e = self.store.get(&id).ok_or_else(|| Error::Msg("unknown event".into()))?.ev.clone();
        let keys = self.keys(persona)?;
        if e.pubkey != keys.public() { return msg("can only delete your own events (with the persona that wrote them)"); }
        let c = crate::store::community_of(&e).ok_or_else(|| Error::Msg("no community".into()))?;
        let relays = self.relays_of(&c)?;
        let mut u = model::deletion(keys.public(), 0, &[id]);
        u.tags.push(vec!["h".into(), c.to_hex()]);
        self.publish(persona, u, relays).await
    }

    pub async fn report(&mut self, persona: u32, target: EventId, reason: ReportReason, text: &str) -> Result<PublishReport> {
        let te = self.store.get(&target).ok_or_else(|| Error::Msg("unknown target".into()))?.ev.clone();
        let c = crate::store::community_of(&te).ok_or_else(|| Error::Msg("no community".into()))?;
        let relays = self.relays_of(&c)?;
        let keys = self.keys(persona)?;
        self.publish(persona, model::report(keys.public(), 0, c, target, te.pubkey, reason, text), relays).await
    }

    pub async fn mod_action(&mut self, persona: u32, c: EventId, action: ModActionKind, target: ModTarget, reason: &str, appeal: Option<EventId>) -> Result<PublishReport> {
        let relays = self.relays_of(&c)?;
        let keys = self.keys(persona)?;
        self.publish(persona, model::mod_action(keys.public(), 0, c, action, target, reason, appeal), relays).await
    }

    pub async fn appeal(&mut self, persona: u32, c: EventId, action: EventId, text: &str) -> Result<PublishReport> {
        let relays = self.relays_of(&c)?;
        let keys = self.keys(persona)?;
        self.publish(persona, model::appeal(keys.public(), 0, c, action, text), relays).await
    }

    pub async fn propose_charter(&mut self, persona: u32, c: EventId, charter: Charter) -> Result<PublishReport> {
        let st = self.community_state(&c)?;
        let mut relays = self.relays_of(&c)?;
        for r in &charter.relays { if !relays.contains(r) { relays.push(r.clone()); } }
        let keys = self.keys(persona)?;
        self.publish(persona, model::revision(keys.public(), 0, c, st.rev + 1, st.head, &charter), relays).await
    }

    pub async fn endorse_charter(&mut self, persona: u32, c: EventId, revision: EventId) -> Result<PublishReport> {
        let relays = self.relays_of(&c)?;
        let keys = self.keys(persona)?;
        self.publish(persona, model::endorsement(keys.public(), 0, c, revision), relays).await
    }

    /// Local fork view: override the moderator set for this device only.
    pub fn set_mod_override(&mut self, c: &EventId, mods: Option<Vec<PubKey>>) -> Result<()> {
        self.store.data.communities.get_mut(c).ok_or_else(|| Error::Msg("not joined".into()))?.mod_override = mods;
        self.save()
    }

    // ------------------------------------------------------------ private, local-only

    pub fn save_post(&mut self, id: EventId) -> Result<()> {
        if !self.store.data.saved.iter().any(|s| s.0 == id) { self.store.data.saved.push((id, now())); }
        if let Some(c) = self.store.data.events.get_mut(&id) { c.pinned = true; }
        self.save()
    }
    pub fn unsave_post(&mut self, id: &EventId) -> Result<()> { self.store.data.saved.retain(|s| s.0 != *id); self.save() }
    pub fn saved_posts(&self) -> Vec<Post> {
        self.store.data.saved.iter().filter_map(|(id, _)| self.store.get(id)).filter_map(|c| model::parse_post(&c.ev).ok()).collect()
    }
    pub fn trust_key(&mut self, k: PubKey) -> Result<()> { if !self.store.data.trusted.contains(&k) { self.store.data.trusted.push(k); } self.save() }
    pub fn set_rules(&mut self, src: &str) -> Result<()> {
        self.rules = RuleSet::parse(src).map_err(|e| Error::Msg(e.to_string()))?;
        self.store.data.settings.rules = src.to_string();
        self.save()
    }
    pub fn add_plugin(&mut self, path: &Path) -> Result<()> {
        let b = std::fs::read(path).map_err(|e| Error::Msg(e.to_string()))?;
        self.plugins.push(Plugin::load(&b).map_err(|e| Error::Msg(e.to_string()))?);
        self.store.data.settings.plugins.push(path.to_path_buf());
        self.save()
    }
    /// Install a WASM ranking plugin from bytes; it is validated (no imports,
    /// fuel/memory caps) and stored inside the encrypted store.
    pub fn add_plugin_bytes(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        let pl = Plugin::load(bytes).map_err(|e| Error::Msg(e.to_string()))?;
        self.store.data.settings.plugin_blobs.push((name.chars().filter(|c| !c.is_control()).take(60).collect(), hex::encode(bytes)));
        self.reload_plugins(Some(pl));
        self.save()
    }
    /// Names of installed plugins (file-path plugins first, then stored ones).
    pub fn plugin_names(&self) -> Vec<String> {
        self.store.data.settings.plugins.iter().map(|p| p.display().to_string()).chain(self.store.data.settings.plugin_blobs.iter().map(|b| b.0.clone())).collect()
    }
    /// Remove plugin number i (in plugin_names() order).
    pub fn remove_plugin(&mut self, i: usize) -> Result<()> {
        let np = self.store.data.settings.plugins.len();
        if i < np { self.store.data.settings.plugins.remove(i); } else if i - np < self.store.data.settings.plugin_blobs.len() { self.store.data.settings.plugin_blobs.remove(i - np); } else { return msg("no such plugin"); }
        self.reload_plugins(None);
        self.save()
    }
    fn reload_plugins(&mut self, _added: Option<Plugin>) {
        let mut v = Vec::new();
        for p in &self.store.data.settings.plugins { if let Ok(b) = std::fs::read(p) { if let Ok(pl) = Plugin::load(&b) { v.push(pl); } } }
        for (_, hx) in &self.store.data.settings.plugin_blobs { if let Ok(b) = hex::decode(hx) { if let Ok(pl) = Plugin::load(&b) { v.push(pl); } } }
        self.plugins = v;
    }
    pub fn set_data_saver(&mut self, on: bool) -> Result<()> { self.store.data.settings.data_saver = on; self.save() }

    // ------------------------------------------------------------ media

    pub async fn upload_media(&mut self, persona: u32, c: &EventId, bytes: &[u8]) -> Result<MediaRef> {
        let strip = self.store.data.settings.strip_audio;
        self.upload_media_with(persona, c, bytes, strip).await
    }

    /// Upload one attachment; strip_audio removes every audio track from videos.
    pub async fn upload_media_with(&mut self, persona: u32, c: &EventId, bytes: &[u8], strip_audio: bool) -> Result<MediaRef> {
        let worker = self.opts.media_worker.clone().ok_or_else(|| Error::Msg("agora-media-worker not found".into()))?;
        let servers = self.joined(c)?.media.clone();
        if servers.is_empty() { return msg("community has no media servers"); }
        let b = bytes.to_vec();
        let s = tokio::task::spawn_blocking(move || media::prepare_with(&worker, &b, Some(4096), strip_audio)).await.map_err(|e| Error::Msg(e.to_string()))??;
        let keys = self.keys(persona)?;
        let iso = self.persona(persona)?.iso.clone();
        Ok(media::upload(self.pool.transport().as_ref(), &servers, &iso, &keys, &s).await?)
    }

    pub async fn fetch_media(&self, c: &EventId, m: &MediaRef) -> Result<Vec<u8>> {
        if self.store.data.settings.data_saver { return Err(media::MediaClientError::DataSaver.into()); }
        self.fetch_media_now(c, m).await
    }

    /// Fetch regardless of data-saver mode: for media the user explicitly asked to load.
    pub async fn fetch_media_now(&self, c: &EventId, m: &MediaRef) -> Result<Vec<u8>> {
        if self.store.data.settings.text_only { return msg("text-only mode is on: images and video are never loaded"); }
        if self.label_state().blob_hidden(Some(c), &m.sha256) { return msg("this media is hidden by a list you subscribe to"); }
        let servers = self.joined(c)?.media.clone();
        Ok(media::fetch(self.pool.transport().as_ref(), m, &servers, &self.media_iso, 64 << 20).await?)
    }
}
