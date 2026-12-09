//! Composable, subscribable moderation: evaluate signed label lists on the device.
//!
//! A subscription names a list (author, d), what to do with matches (hide or
//! warn), optionally which labels to honour, and optionally a community scope
//! (lists adopted by a community's charter apply only inside it). Evaluation is
//! pure and deterministic. Lists only ever affect the subscriber's own view:
//! nothing is sent anywhere, and a list author cannot change anyone's trust or
//! ranking for people who don't subscribe.
use agora_proto::social::{Label, LabelList, LabelTarget, ObjRef};
use agora_proto::{EventId, PubKey};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub enum ListAction { Warn, Hide }

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Subscription {
    pub list: ObjRef,
    pub action: ListAction,
    /// Only these labels (None = all).
    #[serde(default)]
    pub labels: Option<Vec<Label>>,
    /// Apply only inside this community (lists adopted through a charter).
    #[serde(default)]
    pub scope: Option<EventId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mark { pub list: ObjRef, pub list_title: String, pub label: Label, pub reason: String, pub action: ListAction, pub scope: Option<EventId> }

#[derive(Clone, Debug, Default)]
pub struct LabelState { by_target: HashMap<LabelTarget, Vec<Mark>>, pub entries: usize }

/// The strongest action over the marks that apply, plus those marks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict { pub action: ListAction, pub marks: Vec<Mark> }

impl LabelState {
    fn marks_for(&self, t: &LabelTarget, community: Option<&EventId>) -> impl Iterator<Item = &Mark> {
        let c = community.copied();
        self.by_target.get(t).into_iter().flatten().filter(move |m| m.scope.is_none() || m.scope == c)
    }
    /// Verdict for one piece of content (its id, author and media hashes) inside a community.
    pub fn verdict(&self, community: Option<&EventId>, id: &EventId, author: &PubKey, blobs: &[&str]) -> Option<Verdict> {
        let mut marks: Vec<Mark> = self.marks_for(&LabelTarget::Event(*id), community).cloned().collect();
        marks.extend(self.marks_for(&LabelTarget::Key(*author), community).cloned());
        for b in blobs { marks.extend(self.marks_for(&LabelTarget::Blob(b.to_string()), community).cloned()); }
        let action = marks.iter().map(|m| m.action).max()?;
        Some(Verdict { action, marks })
    }
    /// Is this key hidden (e.g. to drop its votes from the viewer's own ranking)?
    pub fn key_hidden(&self, community: Option<&EventId>, k: &PubKey) -> bool {
        self.marks_for(&LabelTarget::Key(*k), community).any(|m| m.action == ListAction::Hide)
    }
    pub fn blob_hidden(&self, community: Option<&EventId>, sha256: &str) -> bool {
        self.marks_for(&LabelTarget::Blob(sha256.to_string()), community).any(|m| m.action == ListAction::Hide)
    }
}

/// Combine subscriptions with the latest version of each list.
pub fn evaluate(subs: &[Subscription], lists: &[LabelList]) -> LabelState {
    let by_ref: HashMap<ObjRef, &LabelList> = lists.iter().map(|l| (ObjRef { author: l.author, d: l.d.clone() }, l)).collect();
    let mut st = LabelState::default();
    for s in subs {
        let Some(l) = by_ref.get(&s.list) else { continue };
        for e in &l.entries {
            if let Some(only) = &s.labels { if !only.contains(&e.label) { continue; } }
            st.entries += 1;
            st.by_target.entry(e.target.clone()).or_default().push(Mark { list: s.list.clone(), list_title: l.title.clone(), label: e.label, reason: e.reason.clone(), action: s.action, scope: s.scope });
        }
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;
    use agora_proto::social::LabelEntry;
    #[test]
    fn hide_beats_warn_and_scope_applies() {
        let author = PubKey([1; 32]);
        let spammer = PubKey([2; 32]);
        let post = EventId([3; 32]);
        let c1 = EventId([7; 32]);
        let c2 = EventId([8; 32]);
        let l = LabelList { id: EventId([0; 32]), author, d: "m".into(), title: "Mutes".into(), about: String::new(), created_at: 1, entries: vec![
            LabelEntry { target: LabelTarget::Key(spammer), label: Label::Spam, reason: String::new() },
            LabelEntry { target: LabelTarget::Event(post), label: Label::Nsfw, reason: String::new() },
        ] };
        let r = ObjRef { author, d: "m".into() };
        let subs = vec![
            Subscription { list: r.clone(), action: ListAction::Warn, labels: None, scope: None },
            Subscription { list: r.clone(), action: ListAction::Hide, labels: Some(vec![Label::Spam]), scope: Some(c1) },
        ];
        let st = evaluate(&subs, &[l]);
        assert_eq!(st.verdict(Some(&c1), &EventId([9; 32]), &spammer, &[]).unwrap().action, ListAction::Hide);
        assert_eq!(st.verdict(Some(&c2), &EventId([9; 32]), &spammer, &[]).unwrap().action, ListAction::Warn, "scoped hide only in c1");
        assert_eq!(st.verdict(Some(&c1), &post, &PubKey([5; 32]), &[]).unwrap().action, ListAction::Warn, "label filter: nsfw not hidden");
        assert!(st.verdict(None, &EventId([4; 32]), &PubKey([6; 32]), &[]).is_none());
        assert!(st.key_hidden(Some(&c1), &spammer) && !st.key_hidden(Some(&c2), &spammer));
        let none = evaluate(&[Subscription { list: ObjRef { author: PubKey([9; 32]), d: "m".into() }, action: ListAction::Hide, labels: None, scope: None }], &[]);
        assert_eq!(none.entries, 0, "unknown lists do nothing");
    }
}
