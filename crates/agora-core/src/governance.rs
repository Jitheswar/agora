//! Community governance.
//!
//! * The genesis event fixes the community id and the initial charter.
//! * Revision r+1 is adopted only if endorsed by >= threshold(r) distinct
//!   moderators of revision r (the proposer counts if they are a mod). Among
//!   competing valid revisions, the one with most endorsements wins, ties broken
//!   by lowest event id: every client computes the same head.
//! * Moderation actions are evaluated against the CURRENT mod set: removing a
//!   coerced or compromised moderator instantly voids all of their actions.
//! * For each target, each current moderator's latest action counts as +1
//!   (remove/ban) or -1 (reinstate/unban); the target is restricted iff the
//!   sum is > 0. A single coerced moderator can therefore always be countered
//!   by a single honest one, and nobody can delete content from relays.
//! * Users may apply a local mod-set override ("fork view") if the governance
//!   itself is captured.
use agora_proto::model::{Appeal, Charter, Endorsement, ModAction, ModActionKind, ModTarget, Revision};
use agora_proto::{EventId, PubKey};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CharterStep { pub rev: u32, pub id: EventId, pub proposer: PubKey, pub endorsers: Vec<PubKey> }

#[derive(Clone, Debug)]
pub struct CommunityState {
    pub id: EventId,
    pub founder: PubKey,
    pub charter: Charter,
    pub rev: u32,
    pub head: EventId,
    pub history: Vec<CharterStep>,
}

/// Resolve the current charter from genesis + revisions + endorsements.
pub fn resolve_charter(id: EventId, founder: PubKey, genesis: Charter, revisions: &[Revision], endorsements: &[Endorsement]) -> CommunityState {
    let mut endorse: HashMap<EventId, HashSet<PubKey>> = HashMap::new();
    for e in endorsements.iter().filter(|e| e.community == id) {
        endorse.entry(e.revision).or_default().insert(e.by);
    }
    let mut st = CommunityState { id, founder, charter: genesis, rev: 0, head: id, history: vec![] };
    for _ in 0..10_000 {
        let mut best: Option<(&Revision, Vec<PubKey>)> = None;
        for r in revisions.iter().filter(|r| r.community == id && r.rev == st.rev + 1 && r.prev == st.head) {
            let mut who: Vec<PubKey> = endorse.get(&r.id).into_iter().flatten().copied().filter(|p| st.charter.mods.contains(p)).collect();
            if st.charter.mods.contains(&r.proposer) && !who.contains(&r.proposer) { who.push(r.proposer); }
            who.sort();
            if (who.len() as u32) < st.charter.threshold { continue; }
            let better = match &best {
                None => true,
                Some((b, bw)) => who.len() > bw.len() || (who.len() == bw.len() && r.id < b.id),
            };
            if better { best = Some((r, who)); }
        }
        let Some((r, who)) = best else { break };
        st.history.push(CharterStep { rev: r.rev, id: r.id, proposer: r.proposer, endorsers: who });
        st.charter = r.charter.clone();
        st.rev = r.rev;
        st.head = r.id;
    }
    st
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogStatus { Effective, Countered, FormerModerator, NotModerator }

#[derive(Clone, Debug)]
pub struct LogEntry { pub action: ModAction, pub status: LogStatus }

#[derive(Clone, Debug, Default)]
pub struct ModState {
    pub removed: HashSet<EventId>,
    pub banned: HashSet<PubKey>,
    /// Full public log, oldest first, with each entry's current status.
    pub log: Vec<LogEntry>,
}

impl ModState {
    pub fn is_hidden(&self, id: &EventId, author: &PubKey) -> bool { self.removed.contains(id) || self.banned.contains(author) }
}

/// Evaluate mod actions. ever_mods = everyone who was a mod in any charter
/// revision (for labelling log entries of removed moderators).
pub fn evaluate_moderation(community: EventId, mods: &[PubKey], ever_mods: &HashSet<PubKey>, actions: &[ModAction]) -> ModState {
    let mods: HashSet<PubKey> = mods.iter().copied().collect();
    // latest action per (target, moderator)
    let mut latest: BTreeMap<(ModTarget, PubKey), &ModAction> = BTreeMap::new();
    for a in actions.iter().filter(|a| a.community == community && mods.contains(&a.moderator)) {
        let k = (a.target, a.moderator);
        match latest.get(&k) {
            Some(prev) if (prev.created_at, prev.id) >= (a.created_at, a.id) => {}
            _ => { latest.insert(k, a); }
        }
    }
    let mut net: BTreeMap<ModTarget, i32> = BTreeMap::new();
    for ((t, _), a) in &latest { *net.entry(*t).or_default() += a.action.polarity() as i32; }
    let mut st = ModState::default();
    for (t, n) in &net {
        if *n > 0 {
            match t { ModTarget::Event(e) => { st.removed.insert(*e); } ModTarget::Key(k) => { st.banned.insert(*k); } }
        }
    }
    let effective_ids: HashSet<EventId> = latest.values().map(|a| a.id).collect();
    let mut log: Vec<LogEntry> = actions.iter().filter(|a| a.community == community).map(|a| {
        let status = if !mods.contains(&a.moderator) {
            if ever_mods.contains(&a.moderator) { LogStatus::FormerModerator } else { LogStatus::NotModerator }
        } else if effective_ids.contains(&a.id) {
            let restricted = net.get(&a.target).copied().unwrap_or(0) > 0;
            if restricted == (a.action.polarity() > 0) { LogStatus::Effective } else { LogStatus::Countered }
        } else { LogStatus::Countered };
        LogEntry { action: a.clone(), status }
    }).filter(|e| e.status != LogStatus::NotModerator).collect();
    log.sort_by_key(|e| (e.action.created_at, e.action.id));
    st.log = log;
    st
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppealStatus { Pending, Granted, Denied }

#[derive(Clone, Debug)]
pub struct AppealView { pub appeal: Appeal, pub status: AppealStatus }

/// Valid appeals: only by the affected party (author of removed content /
/// banned key), at most one (the latest) per action and appellant. Status comes
/// from mod actions that reference the appeal.
pub fn evaluate_appeals(appeals: &[Appeal], actions: &[ModAction], author_of: &dyn Fn(&EventId) -> Option<PubKey>, mods: &[PubKey]) -> Vec<AppealView> {
    let by_id: HashMap<EventId, &ModAction> = actions.iter().map(|a| (a.id, a)).collect();
    let mut latest: HashMap<(EventId, PubKey), &Appeal> = HashMap::new();
    for ap in appeals {
        let Some(action) = by_id.get(&ap.action) else { continue };
        if action.action.polarity() <= 0 { continue; }
        let affected = match action.target { ModTarget::Key(k) => Some(k), ModTarget::Event(e) => author_of(&e) };
        if affected != Some(ap.by) { continue; }
        let k = (ap.action, ap.by);
        if latest.get(&k).is_none_or(|p| (p.created_at, p.id) < (ap.created_at, ap.id)) { latest.insert(k, ap); }
    }
    let mut out: Vec<AppealView> = latest.into_values().map(|ap| {
        let resp = actions.iter().filter(|a| a.appeal == Some(ap.id) && mods.contains(&a.moderator)).max_by_key(|a| (a.created_at, a.id));
        let status = match resp {
            None => AppealStatus::Pending,
            Some(a) if matches!(a.action, ModActionKind::Reinstate | ModActionKind::Unban) => AppealStatus::Granted,
            Some(_) => AppealStatus::Denied,
        };
        AppealView { appeal: ap.clone(), status }
    }).collect();
    out.sort_by_key(|v| (v.appeal.created_at, v.appeal.id));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use agora_proto::model::*;
    use agora_proto::Keys;

    fn ch(mods: &[&Keys], threshold: u32) -> Charter {
        Charter { name: "c".into(), about: String::new(), rules: String::new(), mods: mods.iter().map(|k| k.public()).collect(), threshold, relays: vec![], media: vec![], lists: vec![] }
    }

    #[test]
    fn threshold_chain_survives_mod_loss_and_resists_single_coerced_mod() {
        let (a, b, c, d, evil) = (Keys::generate(), Keys::generate(), Keys::generate(), Keys::generate(), Keys::generate());
        let g = genesis(a.public(), 1, &ch(&[&a, &b, &c], 2)).sign(&a).unwrap();
        let gc = parse_genesis(&g).unwrap();
        // Coerced single mod b tries to hand the community to evil: only 1 of 2 needed.
        let bad = parse_revision(&revision(b.public(), 2, g.id, 1, g.id, &ch(&[&evil], 1)).sign(&b).unwrap()).unwrap();
        // a is lost (key gone); b and c replace a with d: 2-of-3 suffices.
        let good = parse_revision(&revision(c.public(), 3, g.id, 1, g.id, &ch(&[&b, &c, &d], 2)).sign(&c).unwrap()).unwrap();
        let en = parse_endorsement(&endorsement(b.public(), 4, g.id, good.id).sign(&b).unwrap()).unwrap();
        let st = resolve_charter(g.id, a.public(), gc.clone(), &[bad.clone(), good.clone()], std::slice::from_ref(&en));
        assert_eq!(st.rev, 1);
        assert_eq!(st.head, good.id);
        assert!(st.charter.mods.contains(&d.public()) && !st.charter.mods.contains(&evil.public()));
        // Without b's endorsement nothing changes.
        let st = resolve_charter(g.id, a.public(), gc, &[bad, good], &[]);
        assert_eq!(st.rev, 0);
    }

    #[test]
    fn moderation_counterbalance_and_mod_removal_voids_actions() {
        let (a, b) = (Keys::generate(), Keys::generate());
        let cid = EventId([9; 32]);
        let post = EventId([1; 32]);
        let rm = parse_mod_action(&mod_action(a.public(), 10, cid, ModActionKind::Remove, ModTarget::Event(post), "x", None).sign(&a).unwrap()).unwrap();
        let ever: HashSet<_> = [a.public(), b.public()].into();
        let st = evaluate_moderation(cid, &[a.public(), b.public()], &ever, std::slice::from_ref(&rm));
        assert!(st.removed.contains(&post));
        let rein = parse_mod_action(&mod_action(b.public(), 11, cid, ModActionKind::Reinstate, ModTarget::Event(post), "no", None).sign(&b).unwrap()).unwrap();
        let st = evaluate_moderation(cid, &[a.public(), b.public()], &ever, &[rm.clone(), rein.clone()]);
        assert!(!st.removed.contains(&post));
        assert_eq!(st.log.iter().find(|e| e.action.id == rm.id).unwrap().status, LogStatus::Countered);
        // a removed from mod set: its action no longer counts
        let st = evaluate_moderation(cid, &[b.public()], &ever, std::slice::from_ref(&rm));
        assert!(st.removed.is_empty());
        assert_eq!(st.log[0].status, LogStatus::FormerModerator);
    }
}
