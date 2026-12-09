//! Product features on top of the core client: onboarding/offline state,
//! burner and per-community personas, identity recovery, composable label lists,
//! directories, starter packs and invite links, private search, recommendations,
//! and read-only public Nostr feeds.
//!
//! Privacy rules followed throughout (see docs/THREAT_MODEL.md):
//! * reads that could fingerprint a lurker (list, directory, search, Nostr
//!   fetches) each use a fresh Tor isolation token and never a persona's;
//! * nothing here publishes on the user's behalf unless they ask to;
//! * starter-pack trust anchors are only honoured when the pack is signed by a
//!   current moderator of the community, verified after syncing its charter.
use super::*;
use crate::recovery::{self, KitCommunity, KitPayload};
use crate::store::{NostrFeed, Secret};
use agora_core::labels::{LabelState, ListAction, Subscription};
use agora_core::recommend::{self, Candidate, Recommendation, Signals};
use agora_core::search::{Doc, DocKind, Index};
use agora_proto::social::{self, AgoraLink, DirEntry, LabelEntry, ObjRef, PackSpec, StarterPack};
use zeroize::Zeroizing;

/// (removed events, banned keys) of one community, for filtering search results.
type ModSets = (HashSet<EventId>, HashSet<PubKey>);

pub const MAX_DISCOVERY_RELAYS: usize = 32;
pub const MAX_SUBSCRIPTIONS: usize = 64;
pub const MAX_BUNDLE_EVENTS: usize = 5000;
pub const MAX_ANCHORS: usize = 32;
pub const MAX_NOSTR_FEEDS: usize = 16;

#[derive(Clone, Debug)]
pub struct SearchResult { pub id: EventId, pub kind: DocKind, pub community: Option<EventId>, pub community_name: String, pub title: String, pub snippet: String, pub score: f64 }

/// A result from opt-in relay search (not stored; the user decides what to open).
#[derive(Clone, Debug)]
pub struct RemoteHit { pub event: Event, pub relays: Vec<String> }

#[derive(Clone, Debug)]
pub struct DirectoryListing { pub entry: DirEntry, pub sources: Vec<String>, pub joined: bool }

#[derive(Clone, Debug)]
pub struct InvitePreview { pub event: Event, pub pack: StarterPack, pub signer_is_mod: Option<bool> }

#[derive(Clone, Debug)]
pub enum LinkPreview { Community { id: EventId, relays: Vec<String>, name: Option<String> }, Invite(Box<InvitePreview>) }

#[derive(Clone, Debug, Default)]
pub struct InviteReport {
    pub joined: Vec<EventId>,
    /// Waiting for the network (applied automatically when it is up).
    pub pending: bool,
    /// The pack is signed by a current moderator of the community.
    pub verified: bool,
    pub anchors: usize,
    pub lists: usize,
    pub directories: usize,
    pub imported: usize,
}

#[derive(Clone, Debug)]
pub struct NostrNote { pub id: EventId, pub author: PubKey, pub created_at: u64, pub content: String, pub hashtags: Vec<String>, pub content_warning: Option<String> }

/// Options for creating an invite (starter pack).
#[derive(Clone, Debug, Default)]
pub struct InviteOpts { pub title: String, pub about: String, pub anchors: Vec<PubKey>, pub lists: Vec<ObjRef>, pub directories: Vec<ObjRef>, pub include_mods: bool }

fn push_unique<T: PartialEq>(v: &mut Vec<T>, x: T, cap: usize) -> bool { if v.contains(&x) || v.len() >= cap { false } else { v.push(x); true } }
fn relay_url(u: &str) -> bool { model::valid_url(u) && (u.starts_with("ws://") || u.starts_with("wss://")) }

impl Agora {
    // ------------------------------------------------------------ network state

    /// Offline mode: actions are signed and queued, reads come from the cache.
    pub fn set_online(&mut self, on: bool) { self.online = on; }
    pub fn is_online(&self) -> bool { self.online }

    /// The network just became ready: apply invites accepted offline, send what
    /// is queued, and sync everything. Errors on individual relays don't fail it.
    pub async fn go_online(&mut self) -> Result<()> {
        self.online = true;
        let packs = std::mem::take(&mut self.store.data.pending_packs);
        for p in packs { if let Err(e) = self.accept_pack(&p, 0).await { self.store.data.pending_packs.push(p); let _ = e; } }
        self.flush_outbox().await?;
        for (c, _) in self.joined_communities() { let _ = self.sync(&c).await; }
        let _ = self.sync_lists().await;
        let _ = self.sync_directories().await;
        self.save()
    }

    // ------------------------------------------------------------ personas

    /// A burner persona: a fresh random key, not derived from the seed and
    /// therefore never included in recovery kits or shards.
    pub fn new_burner_persona(&mut self, label: &str) -> Result<PersonaInfo> {
        let index = self.store.data.personas.iter().map(|p| p.index + 1).max().unwrap_or(0);
        let k = Keys::generate();
        let secret = Secret(hex::encode(k.secret_bytes().as_ref()));
        self.store.data.personas.push(PersonaRec { index, label: label.chars().take(64).collect(), iso: keystore::isolation_token("p"), created: now(), burner: Some(secret) });
        self.save()?;
        Ok(PersonaInfo { index, label: label.into(), pubkey: k.public(), burner: true })
    }

    /// The persona to act as in a community: its own identity if one was set.
    pub fn persona_for(&self, c: &EventId, fallback: u32) -> u32 {
        self.store.data.communities.get(c).and_then(|j| j.persona).filter(|p| self.persona(*p).is_ok()).unwrap_or(fallback)
    }
    pub fn set_community_persona(&mut self, c: &EventId, persona: Option<u32>) -> Result<()> {
        if let Some(p) = persona { self.persona(p)?; }
        self.store.data.communities.get_mut(c).ok_or_else(|| Error::Msg("not joined".into()))?.persona = persona;
        self.save()
    }
    /// "Use a separate identity in this community": a new persona, bound to it.
    pub fn separate_identity(&mut self, c: &EventId, burner: bool) -> Result<PersonaInfo> {
        let name = self.community_state(c).map(|s| s.charter.name).unwrap_or_else(|_| "community".into());
        let label = format!("{} identity", name.chars().take(40).collect::<String>());
        let p = if burner { self.new_burner_persona(&label)? } else { self.new_persona(&label)? };
        self.set_community_persona(c, Some(p.index))?;
        Ok(p)
    }
    /// Community an event belongs to (from the local cache).
    pub fn community_of_event(&self, id: &EventId) -> Option<EventId> { self.store.get(id).and_then(|c| crate::store::community_of(&c.ev)) }

    // ------------------------------------------------------------ recovery

    fn kit_payload(&self) -> KitPayload {
        let d = &self.store.data;
        KitPayload {
            v: 1,
            seed: d.seed.clone(),
            personas: d.personas.iter().filter(|p| p.burner.is_none()).map(|p| (p.index, p.label.clone())).collect(),
            communities: d.communities.iter().map(|(id, j)| KitCommunity { id: *id, relays: j.relays.clone(), media: j.media.clone(),
                persona: j.persona.filter(|p| d.personas.iter().any(|x| x.index == *p && x.burner.is_none())) }).collect(),
            lists: d.list_subs.clone(),
            directories: d.dir_subs.clone(),
            discovery_relays: d.discovery_relays.clone(),
        }
    }

    /// An encrypted recovery kit and the recovery code that opens it.
    /// Burner personas are never included.
    pub fn recovery_kit(&self) -> (String, Zeroizing<String>) { recovery::seal_kit(&self.kit_payload()) }

    /// Split the seed into n shards, any k of which restore every non-burner persona.
    pub fn recovery_shards(&self, k: u8, n: u8) -> Result<Vec<Zeroizing<String>>> {
        let max = self.store.data.personas.iter().filter(|p| p.burner.is_none()).map(|p| p.index).max().unwrap_or(0);
        recovery::make_shards(&self.seed(), max, k, n).map_err(|e| Error::Msg(e.to_string()))
    }

    fn restore_with(path: &Path, pass: &[u8], opts: Options, seed: &[u8; 32], personas: Vec<(u32, String)>) -> Result<Self> {
        let mut data = Data { version: 1, seed: crate::store::Secret(hex::encode(seed)), ..Default::default() };
        // Restored keys may be new to relays we haven't used; created = now keeps PoW conservative.
        for (index, label) in personas { data.personas.push(PersonaRec { index, label, iso: keystore::isolation_token("p"), created: now(), burner: None }); }
        if data.personas.is_empty() { data.personas.push(PersonaRec { index: 0, label: "default".into(), iso: keystore::isolation_token("p"), created: now(), burner: None }); }
        data.onboarded = true;
        let store = Store::create(path, pass, opts.kdf, data)?;
        Self::from_store(store, opts)
    }

    /// Recreate a store from a recovery kit (new device, or after loss).
    pub fn restore_from_kit(path: &Path, pass: &[u8], opts: Options, kit: &str, code: &str) -> Result<Self> {
        let p = recovery::open_kit(kit, code).map_err(|e| Error::Msg(e.to_string()))?;
        let mut seed = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(&p.seed.0, seed.as_mut()).map_err(|_| Error::Msg("damaged kit".into()))?;
        let mut a = Self::restore_with(path, pass, opts, &seed, p.personas.clone())?;
        for kc in &p.communities {
            let relays: Vec<String> = kc.relays.iter().filter(|r| relay_url(r)).take(16).cloned().collect();
            a.store.data.communities.insert(kc.id, Joined { relays, media: kc.media.clone(), persona: kc.persona, ..Default::default() });
        }
        a.store.data.list_subs = p.lists.into_iter().take(MAX_SUBSCRIPTIONS).collect();
        a.store.data.dir_subs = p.directories.into_iter().take(MAX_SUBSCRIPTIONS).collect();
        a.store.data.discovery_relays = p.discovery_relays.into_iter().filter(|r| relay_url(r)).take(MAX_DISCOVERY_RELAYS).collect();
        a.save()?;
        Ok(a)
    }

    /// Recreate a store from k shards. Restores every seed-derived persona up to
    /// the highest index; communities must be rejoined (invites or links).
    pub fn restore_from_shards(path: &Path, pass: &[u8], opts: Options, shards: &[&str]) -> Result<Self> {
        let (seed, max) = recovery::restore_shards(shards).map_err(|e| Error::Msg(e.to_string()))?;
        let max = max.min(1024);
        Self::restore_with(path, pass, opts, &seed, (0..=max).map(|i| (i, if i == 0 { "default".to_string() } else { format!("persona {i}") })).collect())
    }

    // ------------------------------------------------------------ label lists (composable moderation)

    pub fn subscribe_list(&mut self, sub: Subscription) -> Result<()> {
        self.store.data.list_subs.retain(|s| !(s.list == sub.list && s.scope == sub.scope));
        if self.store.data.list_subs.len() >= MAX_SUBSCRIPTIONS { return msg("too many list subscriptions"); }
        self.store.data.list_subs.push(sub);
        self.save()
    }
    pub fn unsubscribe_list(&mut self, list: &ObjRef, scope: Option<EventId>) -> Result<()> {
        self.store.data.list_subs.retain(|s| !(s.list == *list && s.scope == scope));
        self.save()
    }
    /// Private mute: stays on this device, never published.
    pub fn mute(&mut self, k: PubKey) -> Result<()> { push_unique(&mut self.store.data.muted, k, 10_000); self.save() }
    pub fn unmute(&mut self, k: &PubKey) -> Result<()> { self.store.data.muted.retain(|x| x != k); self.save() }
    /// Opt out of (or back into) the label lists a community's charter adopts.
    pub fn set_ignore_charter_lists(&mut self, c: &EventId, ignore: bool) -> Result<()> {
        self.store.data.communities.get_mut(c).ok_or_else(|| Error::Msg("not joined".into()))?.ignore_charter_lists = ignore;
        self.save()
    }
    pub fn add_discovery_relay(&mut self, url: &str) -> Result<()> {
        if !relay_url(url) { return msg("relay addresses look like ws://….onion"); }
        push_unique(&mut self.store.data.discovery_relays, url.to_string(), MAX_DISCOVERY_RELAYS);
        self.save()
    }

    /// Latest cached version of a replaceable object.
    pub fn latest_obj(&self, kind: u32, r: &ObjRef) -> Option<&Event> {
        social::latest(self.store.data.events.values().map(|c| &c.ev).filter(|e| e.kind == kind && e.pubkey == r.author && e.tag("d") == Some(r.d.as_str())))
    }

    /// All active subscriptions: the user's own plus lists adopted by joined communities' charters.
    pub fn effective_subscriptions(&self) -> Vec<Subscription> {
        let mut subs = self.store.data.list_subs.clone();
        for (c, j) in &self.store.data.communities {
            if j.ignore_charter_lists { continue; }
            if let Ok(st) = self.community_state(c) {
                for l in st.charter.lists { subs.push(Subscription { list: l, action: ListAction::Hide, labels: None, scope: Some(*c) }); }
            }
        }
        subs
    }

    /// Evaluated label lists (cached until events or subscriptions change).
    pub fn label_state(&self) -> Arc<LabelState> {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        let subs = self.effective_subscriptions();
        (self.store.version, serde_json::to_string(&subs).unwrap_or_default()).hash(&mut h);
        let key = h.finish();
        if let Some((k, s)) = self.label_cache.lock().unwrap_or_else(|e| e.into_inner()).as_ref() { if *k == key { return s.clone(); } }
        let lists: Vec<social::LabelList> = subs.iter().filter_map(|s| self.latest_obj(LABEL_LIST, &s.list)).filter_map(|e| social::parse_label_list(e).ok()).collect();
        let st = Arc::new(agora_core::labels::evaluate(&subs, &lists));
        *self.label_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((key, st.clone()));
        st
    }

    /// (subscription, latest list if fetched) for every active subscription.
    pub fn label_lists(&self) -> Vec<(Subscription, Option<social::LabelList>)> {
        self.effective_subscriptions().into_iter().map(|s| { let l = self.latest_obj(LABEL_LIST, &s.list).and_then(|e| social::parse_label_list(e).ok()); (s, l) }).collect()
    }

    /// Publish (or replace) one of your own label lists.
    pub async fn publish_label_list(&mut self, persona: u32, d: &str, title: &str, about: &str, entries: &[LabelEntry], relays: Vec<String>) -> Result<PublishReport> {
        if !social::valid_d(d) { return msg("list name: 1-64 characters"); }
        let relays = if relays.is_empty() { self.store.data.discovery_relays.clone() } else { relays };
        if relays.is_empty() { return msg("no relay to publish to: add a discovery relay"); }
        let keys = self.keys(persona)?;
        self.publish(persona, social::label_list(keys.public(), 0, d, title, about, entries), relays).await
    }

    /// Relays to look an object up on: discovery relays plus (for community-scoped
    /// objects) that community's relays, else all joined communities' relays.
    fn lookup_relays(&self, scope: Option<&EventId>) -> Vec<String> {
        let mut v = self.store.data.discovery_relays.clone();
        match scope.and_then(|c| self.store.data.communities.get(c)) {
            Some(j) => for r in &j.relays { push_unique(&mut v, r.clone(), 48); },
            None => for j in self.store.data.communities.values() { for r in &j.relays { push_unique(&mut v, r.clone(), 48); } },
        }
        v
    }

    /// Fetch the latest version of each object, one fresh Tor circuit per object, so
    /// no relay sees the user's whole set of subscriptions on one connection.
    async fn fetch_objs(&mut self, kind: u32, refs: Vec<(ObjRef, Vec<String>)>) -> usize {
        if !self.online { return 0; }
        let mut n = 0;
        for (r, relays) in refs {
            if relays.is_empty() { continue; }
            let f = Filter::new().kinds([kind]).authors([r.author]).tag('d', [r.d.clone()]).limit(4);
            let iso = keystore::isolation_token("l");
            let q = self.pool.query(vec![f], &iso, &relays).await;
            let t = now();
            for (_, (ev, from)) in q.events { for rl in &from { if self.store.insert(ev.clone(), Some(rl), t, false) { n += 1; } } }
        }
        n
    }

    /// Refresh every subscribed list (own and charter-adopted).
    pub async fn sync_lists(&mut self) -> Result<usize> {
        let refs: Vec<(ObjRef, Vec<String>)> = self.effective_subscriptions().into_iter().map(|s| { let rl = self.lookup_relays(s.scope.as_ref()); (s.list, rl) }).collect();
        let n = self.fetch_objs(LABEL_LIST, refs).await;
        self.save()?;
        Ok(n)
    }

    // ------------------------------------------------------------ directories

    pub fn subscribe_directory(&mut self, r: ObjRef) -> Result<()> { push_unique(&mut self.store.data.dir_subs, r, MAX_SUBSCRIPTIONS); self.save() }
    pub fn unsubscribe_directory(&mut self, r: &ObjRef) -> Result<()> { self.store.data.dir_subs.retain(|x| x != r); self.save() }

    pub async fn sync_directories(&mut self) -> Result<usize> {
        let refs: Vec<(ObjRef, Vec<String>)> = self.store.data.dir_subs.clone().into_iter().map(|r| (r, self.lookup_relays(None))).collect();
        let n = self.fetch_objs(DIRECTORY, refs).await;
        self.save()?;
        Ok(n)
    }

    /// Publish (or replace) a community directory you maintain.
    pub async fn publish_directory(&mut self, persona: u32, d: &str, title: &str, about: &str, entries: &[DirEntry], relays: Vec<String>) -> Result<PublishReport> {
        if !social::valid_d(d) { return msg("directory name: 1-64 characters"); }
        let relays = if relays.is_empty() { self.store.data.discovery_relays.clone() } else { relays };
        if relays.is_empty() { return msg("no relay to publish to: add a discovery relay"); }
        let keys = self.keys(persona)?;
        self.publish(persona, social::directory(keys.public(), 0, d, title, about, entries), relays).await
    }

    /// Directory entry for a joined community (for publishing it in a directory).
    pub fn dir_entry(&self, c: &EventId) -> Result<DirEntry> {
        let st = self.community_state(c)?;
        Ok(DirEntry { community: *c, name: st.charter.name, about: st.charter.about, relays: self.relays_of(c)? })
    }

    /// Everything the user's subscribed directories list, merged.
    pub fn directory(&self) -> Vec<DirectoryListing> {
        let mut out: Vec<DirectoryListing> = Vec::new();
        for r in &self.store.data.dir_subs {
            let Some(d) = self.latest_obj(DIRECTORY, r).and_then(|e| social::parse_directory(e).ok()) else { continue };
            let src = if d.title.is_empty() { d.d.clone() } else { d.title.clone() };
            for e in d.entries {
                if let Some(x) = out.iter_mut().find(|x| x.entry.community == e.community) {
                    push_unique(&mut x.sources, src.clone(), 64);
                    for rl in e.relays { push_unique(&mut x.entry.relays, rl, social::MAX_ENTRY_RELAYS); }
                } else {
                    let joined = self.store.data.communities.contains_key(&e.community);
                    out.push(DirectoryListing { entry: e, sources: vec![src.clone()], joined });
                }
            }
        }
        out.sort_by(|a, b| b.sources.len().cmp(&a.sources.len()).then(a.entry.name.cmp(&b.entry.name)));
        out
    }

    // ------------------------------------------------------------ invites and starter packs

    /// Create a signed starter pack inviting people to a community. Signing as one of
    /// the community's moderators makes the trust anchors count for recipients.
    pub fn make_invite(&self, persona: u32, c: &EventId, o: &InviteOpts) -> Result<Event> {
        let keys = self.keys(persona)?;
        let st = self.community_state(c)?;
        let mut anchors = o.anchors.clone();
        if o.include_mods { for m in &st.charter.mods { push_unique(&mut anchors, *m, MAX_ANCHORS); } }
        let mut relays = self.store.data.discovery_relays.clone();
        for r in self.relays_of(c)? { push_unique(&mut relays, r, social::MAX_PACK_ITEMS); }
        let spec = PackSpec {
            d: format!("invite-{}", &c.to_hex()[..16]),
            title: if o.title.is_empty() { format!("Join {}", st.charter.name) } else { o.title.clone() },
            about: o.about.clone(),
            communities: vec![self.dir_entry(c)?],
            anchors, lists: o.lists.clone(), directories: o.directories.clone(), relays,
            media: self.joined(c)?.media.clone(),
        };
        social::starter_pack(keys.public(), now(), &spec).sign(&keys).map_err(|e| Error::Msg(e.to_string()))
    }

    pub fn invite_uri(ev: &Event) -> String { AgoraLink::Invite(Box::new(ev.clone())).to_uri() }

    /// An invite file: the signed pack, optionally with a snapshot of the community
    /// (signed events, so recipients can browse at once, before Tor is ready).
    pub fn invite_file(&self, ev: &Event, snapshot: bool) -> String {
        let mut events: Vec<&Event> = Vec::new();
        if snapshot {
            if let Ok(p) = social::parse_starter_pack(ev) {
                for e in &p.communities {
                    let mut evs: Vec<&Event> = self.store.community_events(&e.community).map(|c| &c.ev).filter(|e| e.kind != VOTE && e.kind != REPORT).collect();
                    evs.sort_by_key(|a| std::cmp::Reverse(a.created_at));
                    if let Some(g) = self.store.get(&e.community) { events.push(&g.ev); }
                    events.extend(evs.into_iter().take(1500));
                }
            }
        }
        serde_json::json!({ "agora_invite": 1, "pack": ev, "events": events }).to_string()
    }

    pub fn preview_link(&self, s: &str) -> Result<LinkPreview> {
        match AgoraLink::parse(s).map_err(|e| Error::Msg(e.to_string()))? {
            AgoraLink::Community { id, relays } => {
                let name = self.community_state(&id).ok().map(|s| s.charter.name).or_else(|| self.directory().into_iter().find(|d| d.entry.community == id).map(|d| d.entry.name));
                Ok(LinkPreview::Community { id, relays, name })
            }
            AgoraLink::Invite(ev) => Ok(LinkPreview::Invite(Box::new(self.preview_pack(&ev)?))),
        }
    }

    fn preview_pack(&self, ev: &Event) -> Result<InvitePreview> {
        let pack = social::parse_starter_pack(ev).map_err(|e| Error::Msg(e.to_string()))?;
        let signer_is_mod = pack.communities.first().and_then(|c| self.community_state(&c.community).ok()).map(|st| st.charter.mods.contains(&ev.pubkey));
        Ok(InvitePreview { event: ev.clone(), pack, signer_is_mod })
    }

    /// Open an agora:// link (community link or invite).
    pub async fn accept_link(&mut self, s: &str) -> Result<InviteReport> {
        match AgoraLink::parse(s).map_err(|e| Error::Msg(e.to_string()))? {
            AgoraLink::Community { id, relays } => {
                let mut rep = InviteReport::default();
                if self.store.data.communities.contains_key(&id) { rep.joined.push(id); return Ok(rep); }
                if relays.is_empty() { return msg("this link has no server address; ask for an invite"); }
                if self.online { self.join(id, relays).await?; rep.joined.push(id); }
                else if self.store.get(&id).is_some() { self.store.data.communities.insert(id, Joined { relays, ..Default::default() }); rep.joined.push(id); self.save()?; }
                else {
                    // Remember it as a minimal pack-less join: retried when online.
                    self.store.data.communities.insert(id, Joined { relays, ..Default::default() });
                    rep.pending = true;
                    self.save()?;
                }
                Ok(rep)
            }
            AgoraLink::Invite(ev) => self.accept_pack(&ev, 0).await,
        }
    }

    /// Open an invite file (pack + optional signed snapshot).
    pub async fn accept_invite_file(&mut self, json: &str) -> Result<InviteReport> {
        if json.len() > 16 << 20 { return msg("invite file too large"); }
        let v: serde_json::Value = serde_json::from_str(json).map_err(|_| Error::Msg("not an Agora invite file".into()))?;
        if v["agora_invite"].as_u64() != Some(1) { return msg("not an Agora invite file"); }
        let pack = Event::from_value(v["pack"].clone()).map_err(|e| Error::Msg(e.to_string()))?;
        pack.verify().map_err(|_| Error::Msg("invite signature invalid".into()))?;
        let p = social::parse_starter_pack(&pack).map_err(|e| Error::Msg(e.to_string()))?;
        let allowed: HashSet<EventId> = p.communities.iter().map(|c| c.community).collect();
        let evs: Vec<Event> = v["events"].as_array().map(|a| a.iter().take(MAX_BUNDLE_EVENTS).filter_map(|x| Event::from_value(x.clone()).ok()).collect()).unwrap_or_default();
        // Only events of the invited communities; each is signature-checked on import.
        let evs: Vec<Event> = evs.into_iter().filter(|e| crate::store::community_of(e).is_some_and(|c| allowed.contains(&c))).collect();
        let imported = self.import_events(evs);
        self.accept_pack(&pack, imported).await
    }

    /// Import signed events from a file (verified; Agora kinds only). Returns how many were new.
    pub fn import_events(&mut self, evs: Vec<Event>) -> usize {
        let t = now();
        let mut n = 0;
        for ev in evs.into_iter().take(MAX_BUNDLE_EVENTS) {
            if !STORED.contains(&ev.kind) || ev.verify().is_err() || model::parse_item(&ev).is_err() { continue; }
            if self.store.insert(ev, None, t, false) { n += 1; }
        }
        n
    }

    async fn accept_pack(&mut self, ev: &Event, imported: usize) -> Result<InviteReport> {
        let p = social::parse_starter_pack(ev).map_err(|e| Error::Msg(e.to_string()))?;
        let mut rep = InviteReport { imported, ..Default::default() };
        for r in &p.relays { push_unique(&mut self.store.data.discovery_relays, r.clone(), MAX_DISCOVERY_RELAYS); }
        for d in &p.directories { if push_unique(&mut self.store.data.dir_subs, d.clone(), MAX_SUBSCRIPTIONS) { rep.directories += 1; } }
        let mut verified_any = false;
        for e in &p.communities {
            let c = e.community;
            let known = self.store.get(&c).is_some();
            if self.online {
                if let Err(err) = self.join(c, e.relays.clone()).await {
                    if !known { return Err(err); }
                    self.store.data.communities.entry(c).or_insert_with(|| Joined { relays: e.relays.clone(), ..Default::default() });
                }
            } else if known {
                self.store.data.communities.entry(c).or_insert_with(|| Joined { relays: e.relays.clone(), ..Default::default() });
            } else {
                rep.pending = true;
                continue;
            }
            rep.joined.push(c);
            // Anchors and charter-scoped lists only from a CURRENT moderator, checked against
            // the charter chain we just verified, never from the pack's own claims.
            let mods = self.community_state(&c).map(|s| s.charter.mods).unwrap_or_default();
            if mods.contains(&ev.pubkey) {
                verified_any = true;
                let j = self.store.data.communities.get_mut(&c).expect("joined above");
                for a in &p.anchors { if push_unique(&mut j.anchors, *a, MAX_ANCHORS) { rep.anchors += 1; } }
                for l in &p.lists {
                    let sub = Subscription { list: l.clone(), action: ListAction::Hide, labels: None, scope: Some(c) };
                    if !self.store.data.list_subs.contains(&sub) && self.store.data.list_subs.len() < MAX_SUBSCRIPTIONS { self.store.data.list_subs.push(sub); rep.lists += 1; }
                }
            } else {
                // Unverified packs may still suggest lists, but only as warnings.
                for l in &p.lists {
                    let sub = Subscription { list: l.clone(), action: ListAction::Warn, labels: None, scope: Some(c) };
                    if !self.store.data.list_subs.contains(&sub) && self.store.data.list_subs.len() < MAX_SUBSCRIPTIONS { self.store.data.list_subs.push(sub); rep.lists += 1; }
                }
            }
        }
        rep.verified = verified_any;
        if rep.pending { if !self.store.data.pending_packs.iter().any(|x| x.id == ev.id) { self.store.data.pending_packs.push(ev.clone()); } }
        else { push_unique(&mut self.store.data.accepted_packs, ev.id, 256); }
        self.store.insert(ev.clone(), None, now(), true);
        if self.online { let _ = self.sync_lists().await; let _ = self.sync_directories().await; }
        self.save()?;
        Ok(rep)
    }

    // ------------------------------------------------------------ private search

    fn search_index(&self) -> Arc<Index> {
        let v = self.store.version;
        if let Some((k, ix)) = self.search_cache.lock().unwrap_or_else(|e| e.into_inner()).as_ref() { if *k == v { return ix.clone(); } }
        let docs = self.store.data.events.values().filter_map(|c| {
            let e = &c.ev;
            match e.kind {
                POST => model::parse_post(e).ok().map(|p| Doc { id: e.id, kind: DocKind::Post, community: Some(p.community), title: p.title, body: p.body, ts: e.created_at }),
                COMMENT => model::parse_comment(e).ok().map(|cm| Doc { id: e.id, kind: DocKind::Comment, community: Some(cm.community), title: String::new(), body: cm.body, ts: e.created_at }),
                COMMUNITY_GENESIS => model::parse_genesis(e).ok().map(|ch| Doc { id: e.id, kind: DocKind::Community, community: Some(e.id), title: ch.name, body: ch.about, ts: e.created_at }),
                NOTE => Some(Doc { id: e.id, kind: DocKind::Note, community: None, title: String::new(), body: e.content.clone(), ts: e.created_at }),
                _ => None,
            }
        });
        let ix = Arc::new(Index::build(docs));
        *self.search_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((v, ix.clone()));
        ix
    }

    /// Full-text search over everything cached on this device. No network at all.
    pub fn search_local(&self, q: &str, limit: usize) -> Vec<SearchResult> {
        let ix = self.search_index();
        let labels = self.label_state();
        let mine = self.my_pubkeys();
        let terms = Filter::new().search(q).search.map(|s| agora_proto::filter::search_terms(&s)).unwrap_or_default();
        let mut mod_cache: HashMap<EventId, Option<ModSets>> = HashMap::new();
        let mut out = Vec::new();
        for h in ix.query(q, limit.saturating_mul(3).max(limit)) {
            let Some(c) = self.store.get(&h.id) else { continue };
            let e = &c.ev;
            if !mine.contains(&e.pubkey) && (self.store.data.muted.contains(&e.pubkey) || labels.verdict(h.community.as_ref(), &e.id, &e.pubkey, &[]).is_some_and(|v| v.action == ListAction::Hide)) { continue; }
            if let (Some(cm), DocKind::Post | DocKind::Comment) = (h.community, h.kind) {
                let ms = mod_cache.entry(cm).or_insert_with(|| self.moderation(&cm).ok().map(|(_, m)| (m.removed, m.banned)));
                if let Some((removed, banned)) = ms { if removed.contains(&e.id) || banned.contains(&e.pubkey) { continue; } }
            }
            let (title, body) = match h.kind {
                DocKind::Post => model::parse_post(e).map(|p| (p.title, p.body)).unwrap_or_default(),
                DocKind::Community => model::parse_genesis(e).map(|c| (c.name, c.about)).unwrap_or_default(),
                _ => (String::new(), e.content.clone()),
            };
            let community_name = h.community.and_then(|c| self.community_state(&c).ok()).map(|s| s.charter.name).unwrap_or_default();
            out.push(SearchResult { id: h.id, kind: h.kind, community: h.community, community_name, title, snippet: snippet(&body, &terms), score: h.score });
            if out.len() >= limit { break; }
        }
        out
    }

    /// Opt-in search on relays (NIP-50) for communities and posts this device doesn't
    /// have yet. Each search uses a brand-new Tor circuit and no persona key, so a relay
    /// sees only an anonymous query; results are verified and NOT stored.
    pub async fn search_remote(&self, q: &str, relays: &[String]) -> Result<Vec<RemoteHit>> {
        if !self.store.data.settings.remote_search { return msg("server search is off (Settings → Privacy)"); }
        if !self.online { return msg("not connected yet"); }
        if agora_proto::filter::search_terms(q).is_empty() { return Ok(vec![]); }
        let relays: Vec<String> = if relays.is_empty() { self.lookup_relays(None) } else { relays.to_vec() };
        let f = Filter::new().kinds([COMMUNITY_GENESIS, POST, DIRECTORY]).search(q).limit(50);
        let iso = keystore::isolation_token("s");
        let qr = self.pool.query(vec![f], &iso, &relays).await;
        let mut hits: Vec<RemoteHit> = qr.events.into_values().filter(|(e, _)| model::parse_item(e).is_ok()).map(|(event, rl)| RemoteHit { event, relays: rl.into_iter().collect() }).collect();
        hits.sort_by(|a, b| b.relays.len().cmp(&a.relays.len()).then(b.event.created_at.cmp(&a.event.created_at)));
        Ok(hits)
    }

    // ------------------------------------------------------------ recommendations

    /// Communities you may like, computed only from data already on this device.
    pub fn recommendations(&self, limit: usize) -> Vec<Recommendation> {
        let joined: HashSet<EventId> = self.store.data.communities.keys().copied().collect();
        let mine: HashSet<PubKey> = self.my_pubkeys().into_iter().collect();
        let saved: HashSet<EventId> = self.store.data.saved.iter().map(|s| s.0).collect();
        let mut liked: HashSet<EventId> = saved.clone();
        for c in self.store.data.events.values() {
            if c.ev.kind == VOTE && mine.contains(&c.ev.pubkey) { if let Ok(v) = model::parse_vote(&c.ev) { if v.dir > 0 { liked.insert(v.target); } } }
        }
        let mut cands: HashMap<EventId, Candidate> = HashMap::new();
        fn get<'a>(cands: &'a mut HashMap<EventId, Candidate>, id: EventId, name: &str, about: &str) -> &'a mut Candidate {
            let e = cands.entry(id).or_insert_with(|| Candidate { id, name: name.to_string(), about: about.to_string(), signals: Signals::default() });
            if e.name.is_empty() && !name.is_empty() { e.name = name.to_string(); e.about = about.to_string(); }
            e
        }
        for d in self.directory() { get(&mut cands, d.entry.community, &d.entry.name, &d.entry.about).signals.directory_listings = d.sources.len() as u32; }
        for pid in &self.store.data.accepted_packs {
            if let Some(p) = self.store.get(pid).and_then(|c| social::parse_starter_pack(&c.ev).ok()) {
                for e in p.communities { get(&mut cands, e.community, &e.name, &e.about).signals.in_starter_pack = true; }
            }
        }
        let mut texts: Vec<String> = Vec::new();
        for c in &joined {
            for x in self.store.community_events(c) {
                match x.ev.kind {
                    REPOST => if let Ok(r) = model::parse_repost(&x.ev) {
                        if let Some(o) = r.original.as_ref().and_then(|o| model::parse_post(o).ok()) {
                            let cand = get(&mut cands, o.community, "", "");
                            cand.signals.crossposts_in += 1;
                            if liked.contains(&r.id) || liked.contains(&o.id) { cand.signals.crossposts_liked += 1; }
                        }
                    },
                    POST => if let Ok(p) = model::parse_post(&x.ev) {
                        for l in AgoraLink::find_in(&p.body) { if let AgoraLink::Community { id, .. } = l { get(&mut cands, id, "", "").signals.linked += 1; } }
                        if liked.contains(&p.id) || mine.contains(&p.author) { texts.push(format!("{} {}", p.title, p.body)); }
                    },
                    _ => {}
                }
            }
        }
        // Names for candidates we only know by id.
        let ids: Vec<EventId> = cands.keys().copied().collect();
        for id in ids {
            if let Some(ch) = self.store.get(&id).and_then(|g| model::parse_genesis(&g.ev).ok()) {
                if let Some(c) = cands.get_mut(&id) { if c.name.is_empty() { c.name = ch.name; c.about = ch.about; } }
            }
        }
        let profile = recommend::interest_profile(texts.iter().map(String::as_str));
        let cands: Vec<Candidate> = cands.into_values().map(|mut c| { if c.name.is_empty() { c.name = format!("community {}", &c.id.to_hex()[..8]); } c }).collect();
        recommend::recommend(&cands, &joined, &profile, limit)
    }

    // ------------------------------------------------------------ read-only public Nostr feeds

    /// Follow hashtags on public Nostr relays, read-only and over Tor. Agora never
    /// publishes there; notes are shown as plain text (no images, no link previews).
    pub fn add_nostr_feed(&mut self, name: &str, relays: &[String], hashtags: &[String]) -> Result<()> {
        let relays: Vec<String> = relays.iter().map(|r| r.trim().to_string()).filter(|r| relay_url(r)).take(8).collect();
        let tags: Vec<String> = hashtags.iter().map(|h| h.trim().trim_start_matches('#').to_lowercase()).filter(|h| !h.is_empty() && h.len() <= 32 && h.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-')).take(8).collect();
        if relays.is_empty() || tags.is_empty() { return msg("a feed needs at least one relay (wss://…) and one hashtag"); }
        if self.store.data.nostr_feeds.len() >= MAX_NOSTR_FEEDS { return msg("too many feeds"); }
        self.store.data.nostr_feeds.push(NostrFeed { name: name.chars().filter(|c| !c.is_control()).take(40).collect(), relays, hashtags: tags });
        self.save()
    }
    pub fn remove_nostr_feed(&mut self, i: usize) -> Result<()> {
        if i >= self.store.data.nostr_feeds.len() { return msg("no such feed"); }
        self.store.data.nostr_feeds.remove(i);
        self.save()
    }
    pub async fn sync_nostr_feeds(&mut self) -> Result<usize> {
        if !self.online { return Ok(0); }
        let mut n = 0;
        let since = now().saturating_sub(7 * 86_400);
        for feed in self.store.data.nostr_feeds.clone() {
            let f = Filter::new().kinds([NOTE]).tag('t', feed.hashtags.clone()).since(since).limit(200);
            let q = self.pool.query(vec![f], &self.nostr_iso, &feed.relays).await;
            let t = now();
            for (_, (ev, rl)) in q.events { if self.store.insert(ev, rl.iter().next().map(String::as_str), t, false) { n += 1; } }
        }
        self.store.enforce_budget();
        self.save()?;
        Ok(n)
    }
    pub fn nostr_notes(&self, i: usize, limit: usize) -> Vec<NostrNote> {
        let Some(feed) = self.store.data.nostr_feeds.get(i) else { return vec![] };
        let labels = self.label_state();
        let mut v: Vec<NostrNote> = self.store.data.events.values().map(|c| &c.ev).filter(|e| e.kind == NOTE)
            .filter(|e| e.tag_values("t").any(|t| feed.hashtags.iter().any(|h| h.eq_ignore_ascii_case(t))))
            .filter(|e| !self.store.data.muted.contains(&e.pubkey) && !labels.key_hidden(None, &e.pubkey) && labels.verdict(None, &e.id, &e.pubkey, &[]).is_none_or(|v| v.action != ListAction::Hide))
            .map(|e| NostrNote { id: e.id, author: e.pubkey, created_at: e.created_at, content: e.content.chars().take(4000).collect(), hashtags: e.tag_values("t").take(8).map(String::from).collect(), content_warning: e.tag("content-warning").map(|s| s.chars().take(200).collect()) })
            .collect();
        v.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
        v.truncate(limit);
        v
    }
}

/// An agora://c/ link for a community id (hex) and relays; empty string for a bad id.
pub fn community_link(id_hex: &str, relays: &[String]) -> String {
    EventId::from_hex(id_hex).map(|id| AgoraLink::Community { id, relays: relays.iter().filter(|r| relay_url(r)).take(social::MAX_ENTRY_RELAYS).cloned().collect() }.to_uri()).unwrap_or_default()
}
pub use agora_proto::kinds::COMMUNITY_GENESIS;

/// Parse list entries written one per line as "key|post|media <id> <label> [reason]".
pub fn parse_label_lines(s: &str) -> std::result::Result<Vec<LabelEntry>, String> {
    use agora_proto::social::{Label, LabelTarget};
    let mut v = Vec::new();
    for (n, l) in s.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).enumerate() {
        if v.len() >= social::MAX_ENTRIES { return Err(format!("at most {} entries", social::MAX_ENTRIES)); }
        let mut it = l.splitn(4, char::is_whitespace);
        let (kind, id, label, reason) = (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or("other"), it.next().unwrap_or("").trim());
        let target = match kind {
            "key" => LabelTarget::Key(PubKey::from_hex(id).ok_or_else(|| format!("line {}: bad key", n + 1))?),
            "post" => LabelTarget::Event(EventId::from_hex(id).ok_or_else(|| format!("line {}: bad post id", n + 1))?),
            "media" if id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()) => LabelTarget::Blob(id.to_ascii_lowercase()),
            _ => return Err(format!("line {}: start with key, post or media", n + 1)),
        };
        v.push(LabelEntry { target, label: Label::parse(label), reason: reason.chars().take(300).collect() });
    }
    Ok(v)
}

/// Up to ~160 characters of text around the first matching term.
fn snippet(body: &str, terms: &[String]) -> String {
    let lower = body.to_lowercase();
    let pos = terms.iter().filter_map(|t| lower.find(t.as_str())).min().unwrap_or(0);
    // Map the byte offset in the lowercased text to a char index (approximate for exotic casing).
    let ci = lower[..pos.min(lower.len())].chars().count();
    let start = ci.saturating_sub(40);
    let s: String = body.chars().skip(start).take(160).filter(|c| !c.is_control() || *c == ' ').collect();
    if start > 0 { format!("…{s}") } else { s }
}
