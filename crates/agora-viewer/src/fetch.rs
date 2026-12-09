//! Fetching from untrusted relays. Everything here comes through the pool, which
//! verifies every event (id, signature, filter match) before we ever see it.
use crate::Viewer;
use agora_core::governance::{self, CommunityState, ModState};
use agora_core::labels::{self, LabelState, ListAction, Subscription};
use agora_core::rank::{self, ItemMeta, Scored};
use agora_core::trust::{self, TrustModel, VoteRec};
use agora_proto::kinds::*;
use agora_proto::limits::MAX_FILTER_VALUES;
use agora_proto::model::{self, unix_now};
use agora_proto::{social, Event, EventId, Filter, PubKey};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Verified events by id (immutable, so safe to keep), bounded by bytes.
#[derive(Default)]
pub struct EventCache { map: HashMap<EventId, Event>, order: VecDeque<EventId>, bytes: usize }
const CACHE_BYTES: usize = 32 << 20;

impl EventCache {
    fn insert(&mut self, ev: Event) {
        if self.map.contains_key(&ev.id) { return; }
        let n = ev.content.len() + 512;
        while self.bytes + n > CACHE_BYTES {
            let Some(old) = self.order.pop_front() else { break };
            if let Some(e) = self.map.remove(&old) { self.bytes = self.bytes.saturating_sub(e.content.len() + 512); }
        }
        self.bytes += n;
        self.order.push_back(ev.id);
        self.map.insert(ev.id, ev);
    }
}

/// What one round of queries returned.
#[derive(Default)]
pub struct Fetched {
    pub events: Vec<Event>,
    /// How many relays answered.
    pub answered: usize,
}

/// A community as the app would see it: verified charter (m-of-n revisions applied),
/// moderation state from the signed mod log, and the filter lists its charter adopts.
pub struct Community {
    pub id: EventId,
    pub st: CommunityState,
    pub ms: ModState,
    pub labels: LabelState,
}

/// Seconds a community's governance state is reused.
const COMMUNITY_TTL: Duration = Duration::from_secs(20);

/// "Now" for display and ranking: relays can't push content into the future.
pub fn clamp_ts(ts: u64) -> u64 { ts.min(unix_now()) }

impl Viewer {
    pub(crate) async fn query(&self, filters: Vec<Filter>) -> Fetched {
        if filters.is_empty() { return Fetched::default(); }
        let Ok(_slot) = self.fetch_slots.acquire().await else { return Fetched::default() };
        let qr = self.pool.query(filters, &self.iso, &self.cfg.relays).await;
        let events: Vec<Event> = qr.events.into_values().map(|(e, _)| e).collect();
        let mut c = self.events.lock().unwrap_or_else(|p| p.into_inner());
        for e in &events { c.insert(e.clone()); }
        Fetched { events, answered: qr.answered.len() }
    }

    /// Events by id: from the verified cache, else from relays.
    pub(crate) async fn get_ids(&self, ids: &[EventId]) -> HashMap<EventId, Event> {
        let mut out = HashMap::new();
        let mut missing = Vec::new();
        {
            let c = self.events.lock().unwrap_or_else(|p| p.into_inner());
            for id in ids { match c.map.get(id) { Some(e) => { out.insert(*id, e.clone()); } None => missing.push(*id) } }
        }
        for chunk in missing.chunks(MAX_FILTER_VALUES) {
            for e in self.query(vec![Filter::new().ids(chunk.iter().copied())]).await.events { out.insert(e.id, e); }
        }
        out
    }

    /// Verified governance state of a community (cached briefly).
    pub(crate) async fn community(&self, c: &EventId) -> Option<Arc<Community>> {
        if let Some((t, x)) = self.communities.lock().unwrap_or_else(|p| p.into_inner()).get(c) {
            if t.elapsed() < COMMUNITY_TTL { return Some(x.clone()); }
        }
        let f = self.query(vec![
            Filter::new().ids([*c]),
            Filter::new().tag('h', [c.to_hex()]).kinds([CHARTER_REVISION, CHARTER_ENDORSE, MOD_ACTION]).limit(agora_proto::limits::MAX_LIMIT),
        ]).await;
        let g = f.events.iter().find(|e| e.id == *c && e.kind == COMMUNITY_GENESIS)?;
        let charter = model::parse_genesis(g).ok()?;
        let of = |k: u32| f.events.iter().filter(move |e| e.kind == k && e.tag("h") == Some(c.to_hex().as_str()));
        let revs: Vec<_> = of(CHARTER_REVISION).filter_map(|e| model::parse_revision(e).ok()).collect();
        let ends: Vec<_> = of(CHARTER_ENDORSE).filter_map(|e| model::parse_endorsement(e).ok()).collect();
        let mut ever: HashSet<PubKey> = charter.mods.iter().copied().collect();
        for r in &revs { ever.extend(r.charter.mods.iter().copied()); }
        let st = governance::resolve_charter(*c, g.pubkey, charter, &revs, &ends);
        ever.extend(st.charter.mods.iter().copied());
        let actions: Vec<_> = of(MOD_ACTION).filter_map(|e| model::parse_mod_action(e).ok()).filter(|a| a.community == *c).collect();
        let ms = governance::evaluate_moderation(*c, &st.charter.mods, &ever, &actions);
        // Filter lists the charter adopts (m-of-n, like any charter change) hide content
        // here just as they do in members' apps.
        let subs: Vec<Subscription> = st.charter.lists.iter().map(|l| Subscription { list: l.clone(), action: ListAction::Hide, labels: None, scope: Some(*c) }).collect();
        let lists = if subs.is_empty() { vec![] } else {
            let fl: Vec<Filter> = subs.iter().take(agora_proto::limits::MAX_FILTERS_PER_REQ).map(|s| Filter::new().kinds([LABEL_LIST]).authors([s.list.author]).tag('d', [s.list.d.clone()])).collect();
            let got = self.query(fl).await.events;
            subs.iter().filter_map(|s| social::latest(got.iter().filter(|e| e.kind == LABEL_LIST && e.pubkey == s.list.author && e.tag("d") == Some(s.list.d.as_str()))))
                .filter_map(|e| social::parse_label_list(e).ok()).collect()
        };
        let labels = labels::evaluate(&subs, &lists);
        let x = Arc::new(Community { id: *c, st, ms, labels });
        let mut m = self.communities.lock().unwrap_or_else(|p| p.into_inner());
        if m.len() > 256 { m.clear(); }
        m.insert(*c, (Instant::now(), x.clone()));
        Some(x)
    }

    /// Votes and author deletions for some targets (chunked to relay filter limits).
    pub(crate) async fn reactions(&self, ids: &[EventId]) -> (Vec<Event>, Vec<Event>) {
        let mut filters = Vec::new();
        for chunk in ids.chunks(MAX_FILTER_VALUES) {
            let v: Vec<String> = chunk.iter().map(|i| i.to_hex()).collect();
            filters.push(Filter::new().kinds([VOTE]).tag('e', v.clone()).limit(agora_proto::limits::MAX_LIMIT));
            filters.push(Filter::new().kinds([DELETION]).tag('e', v).limit(agora_proto::limits::MAX_LIMIT));
        }
        let mut votes = Vec::new();
        let mut dels = Vec::new();
        for batch in filters.chunks(agora_proto::limits::MAX_FILTERS_PER_REQ) {
            for e in self.query(batch.to_vec()).await.events { if e.kind == VOTE { votes.push(e) } else { dels.push(e) } }
        }
        (votes, dels)
    }
}

/// Ids whose author deleted them (a deletion counts only from the target's author).
pub fn deleted(dels: &[Event], author_of: &HashMap<EventId, PubKey>) -> HashSet<EventId> {
    let mut out = HashSet::new();
    for d in dels { for id in model::deletion_targets(d) { if author_of.get(&id) == Some(&d.pubkey) { out.insert(id); } } }
    out
}

/// Trust-weighted scores, anchored at the community's moderators (the viewer has
/// no user of its own). Account ages come from the earliest event seen per key.
pub fn score(c: &Community, items: &[ItemMeta], vote_events: &[Event], seen: &[&Event]) -> HashMap<EventId, Scored> {
    let now = unix_now();
    let mut first: HashMap<PubKey, u64> = HashMap::new();
    for e in seen.iter().copied().chain(vote_events.iter()) { let t = first.entry(e.pubkey).or_insert(u64::MAX); *t = (*t).min(clamp_ts(e.created_at)); }
    let targets: HashSet<EventId> = items.iter().map(|i| i.id).collect();
    let votes: Vec<VoteRec> = trust::latest_votes(vote_events.iter().filter_map(|e| model::parse_vote(e).ok().filter(|v| v.community == c.id && targets.contains(&v.target)).map(|v| (v, clamp_ts(e.created_at)))))
        .into_iter().filter(|v| !c.ms.banned.contains(&v.voter)).collect();
    let tm = TrustModel::build(trust::Params::default(), now, &c.st.charter.mods, &first, &votes);
    rank::score_all(&tm, items, &votes, now).into_iter().map(|s| (s.id, s)).collect()
}
