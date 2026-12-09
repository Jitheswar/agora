//! Typed builders and strict parsers for Agora's community data model.
//!
//! Builders return UnsignedEvents (the caller adds PoW and signs). Parsers take
//! an already-verified Event and either return a typed view or a ModelError.
//! Parsers never panic on attacker-controlled tags.
use crate::event::{Event, Tag, UnsignedEvent};
use crate::hexbytes::{EventId, PubKey};
use crate::kinds::*;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("model: {0}")]
pub struct ModelError(pub &'static str);
type R<T> = Result<T, ModelError>;

pub const MAX_TITLE: usize = 300;
pub const MAX_NAME: usize = 64;
pub const MAX_MODS: usize = 64;
pub const MAX_REASON: usize = 500;

fn t(parts: &[&str]) -> Tag { parts.iter().map(|s| s.to_string()).collect() }

fn req_kind(ev: &Event, k: u32) -> R<()> { if ev.kind == k { Ok(()) } else { Err(ModelError("wrong kind")) } }
fn id_tag(ev: &Event, name: &str) -> R<EventId> {
    ev.tag(name).and_then(EventId::from_hex).ok_or(ModelError("missing/invalid event reference"))
}
fn community(ev: &Event) -> R<EventId> { id_tag(ev, "h") }

// ---------------------------------------------------------------- charter

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Charter {
    pub name: String,
    pub about: String,
    pub rules: String,
    pub mods: Vec<PubKey>,
    /// Endorsements (from the current mod set) needed to adopt a revision.
    pub threshold: u32,
    /// Relays (ws:// / wss://, typically .onion) where the community lives.
    pub relays: Vec<String>,
    /// Blossom media servers for the community.
    pub media: Vec<String>,
    /// Label lists the community adopts (m-of-n, like any charter change).
    /// Members' clients apply them inside this community unless they opt out.
    pub lists: Vec<crate::social::ObjRef>,
}

/// Max label lists a charter can adopt.
pub const MAX_CHARTER_LISTS: usize = 16;

impl Charter {
    fn tags(&self) -> Vec<Tag> {
        let mut tags = vec![t(&["name", &self.name]), t(&["about", &self.about]), t(&["threshold", &self.threshold.to_string()])];
        tags.extend(self.mods.iter().map(|m| t(&["p", &m.to_hex(), "moderator"])));
        tags.extend(self.relays.iter().map(|r| t(&["relay", r])));
        tags.extend(self.media.iter().map(|r| t(&["media", r])));
        tags.extend(self.lists.iter().take(MAX_CHARTER_LISTS).map(|l| t(&["list", &l.author.to_hex(), &l.d])));
        tags
    }
    fn parse(ev: &Event) -> R<Self> {
        let name = ev.tag("name").ok_or(ModelError("missing name"))?.to_string();
        if name.is_empty() || name.chars().count() > MAX_NAME { return Err(ModelError("bad name")); }
        let mut mods: Vec<PubKey> = Vec::new();
        for tg in ev.tags_named("p") {
            if tg.get(2).map(String::as_str) == Some("moderator") {
                let pk = tg.get(1).and_then(|s| PubKey::from_hex(s)).ok_or(ModelError("bad moderator key"))?;
                if !mods.contains(&pk) { mods.push(pk); }
            }
        }
        if mods.is_empty() || mods.len() > MAX_MODS { return Err(ModelError("bad moderator set")); }
        let threshold: u32 = ev.tag("threshold").and_then(|s| s.parse().ok()).ok_or(ModelError("bad threshold"))?;
        if threshold == 0 || threshold as usize > mods.len() { return Err(ModelError("threshold out of range")); }
        let urls = |n: &str| ev.tag_values(n).filter(|u| valid_url(u)).map(String::from).take(32).collect::<Vec<_>>();
        Ok(Charter {
            name,
            about: ev.tag("about").unwrap_or("").to_string(),
            rules: ev.content.clone(),
            mods,
            threshold,
            relays: urls("relay"),
            media: urls("media"),
            lists: ev.tags_named("list").filter_map(|tg| {
                let author = PubKey::from_hex(tg.get(1)?)?;
                let d = tg.get(2).filter(|d| crate::social::valid_d(d))?;
                Some(crate::social::ObjRef { author, d: d.clone() })
            }).take(MAX_CHARTER_LISTS).collect(),
        })
    }
}

pub fn valid_url(u: &str) -> bool {
    let ok_scheme = ["ws://", "wss://", "http://", "https://"].iter().any(|s| u.starts_with(s));
    ok_scheme && u.len() <= 512 && !u.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub fn genesis(pk: PubKey, ts: u64, c: &Charter) -> UnsignedEvent {
    UnsignedEvent::new(pk, ts, COMMUNITY_GENESIS, c.tags(), c.rules.clone())
}
pub fn parse_genesis(ev: &Event) -> R<Charter> {
    req_kind(ev, COMMUNITY_GENESIS)?;
    let c = Charter::parse(ev)?;
    // The founder must be one of the initial moderators.
    if !c.mods.contains(&ev.pubkey) { return Err(ModelError("founder not in mod set")); }
    Ok(c)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revision { pub id: EventId, pub proposer: PubKey, pub community: EventId, pub rev: u32, pub prev: EventId, pub charter: Charter }

pub fn revision(pk: PubKey, ts: u64, community_id: EventId, rev: u32, prev: EventId, c: &Charter) -> UnsignedEvent {
    let mut tags = vec![t(&["h", &community_id.to_hex()]), t(&["rev", &rev.to_string()]), t(&["prev", &prev.to_hex()])];
    tags.extend(c.tags());
    UnsignedEvent::new(pk, ts, CHARTER_REVISION, tags, c.rules.clone())
}
pub fn parse_revision(ev: &Event) -> R<Revision> {
    req_kind(ev, CHARTER_REVISION)?;
    let rev: u32 = ev.tag("rev").and_then(|s| s.parse().ok()).filter(|r| *r >= 1).ok_or(ModelError("bad rev"))?;
    Ok(Revision { id: ev.id, proposer: ev.pubkey, community: community(ev)?, rev, prev: id_tag(ev, "prev")?, charter: Charter::parse(ev)? })
}

pub fn endorsement(pk: PubKey, ts: u64, community_id: EventId, revision_id: EventId) -> UnsignedEvent {
    UnsignedEvent::new(pk, ts, CHARTER_ENDORSE, vec![t(&["h", &community_id.to_hex()]), t(&["e", &revision_id.to_hex()])], "")
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endorsement { pub by: PubKey, pub community: EventId, pub revision: EventId }
pub fn parse_endorsement(ev: &Event) -> R<Endorsement> {
    req_kind(ev, CHARTER_ENDORSE)?;
    Ok(Endorsement { by: ev.pubkey, community: community(ev)?, revision: id_tag(ev, "e")? })
}

// ---------------------------------------------------------------- media

/// A content-addressed media attachment (NIP-92 imeta + Blossom).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MediaRef {
    /// Lowercase hex sha256 of the (sanitized) blob. Clients MUST verify fetched bytes.
    pub sha256: String,
    pub mime: String,
    pub size: u64,
    pub dim: Option<(u32, u32)>,
    /// Mirrors on several Blossom servers; any one suffices.
    pub urls: Vec<String>,
}

pub const ALLOWED_MIME: &[&str] = &["image/png", "image/jpeg", "image/gif", "image/webp", "video/mp4"];

impl MediaRef {
    pub fn to_tag(&self) -> Tag {
        let mut tg = vec!["imeta".to_string()];
        let mut urls = self.urls.iter();
        if let Some(u) = urls.next() { tg.push(format!("url {u}")); }
        tg.push(format!("x {}", self.sha256));
        tg.push(format!("m {}", self.mime));
        tg.push(format!("size {}", self.size));
        if let Some((w, h)) = self.dim { tg.push(format!("dim {w}x{h}")); }
        for u in urls { tg.push(format!("fallback {u}")); }
        tg
    }
    pub fn from_tag(tg: &[String]) -> R<Self> {
        if tg.first().map(String::as_str) != Some("imeta") { return Err(ModelError("not imeta")); }
        let (mut sha, mut mime, mut size, mut dim, mut urls) = (None, None, 0u64, None, Vec::new());
        for item in &tg[1..] {
            let (k, v) = item.split_once(' ').ok_or(ModelError("bad imeta item"))?;
            match k {
                "url" | "fallback" => if valid_url(v) && urls.len() < 8 { urls.push(v.to_string()) },
                "x" => sha = EventId::from_hex(v).map(|_| v.to_string()),
                "m" => mime = ALLOWED_MIME.iter().find(|m| **m == v).map(|m| m.to_string()),
                "size" => size = v.parse().map_err(|_| ModelError("bad size"))?,
                "dim" => dim = v.split_once('x').and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?))),
                _ => {}
            }
        }
        Ok(MediaRef { sha256: sha.ok_or(ModelError("imeta missing hash"))?, mime: mime.ok_or(ModelError("imeta bad mime"))?, size, dim, urls })
    }
}

// ---------------------------------------------------------------- posts & comments

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Post {
    pub id: EventId, pub author: PubKey, pub community: EventId, pub created_at: u64,
    pub title: String, pub body: String, pub link: Option<String>, pub media: Vec<MediaRef>,
}

pub fn post(pk: PubKey, ts: u64, community_id: EventId, title: &str, body: &str, link: Option<&str>, media: &[MediaRef]) -> UnsignedEvent {
    let mut tags = vec![t(&["h", &community_id.to_hex()]), t(&["title", title])];
    if let Some(l) = link { tags.push(t(&["r", l])); }
    tags.extend(media.iter().map(MediaRef::to_tag));
    UnsignedEvent::new(pk, ts, POST, tags, body)
}
pub fn parse_post(ev: &Event) -> R<Post> {
    req_kind(ev, POST)?;
    let title = ev.tag("title").ok_or(ModelError("missing title"))?;
    if title.trim().is_empty() || title.chars().count() > MAX_TITLE { return Err(ModelError("bad title")); }
    let media = ev.tags_named("imeta").take(16).map(|tg| MediaRef::from_tag(tg)).collect::<R<Vec<_>>>()?;
    Ok(Post {
        id: ev.id, author: ev.pubkey, community: community(ev)?, created_at: ev.created_at,
        title: title.to_string(), body: ev.content.clone(),
        link: ev.tag("r").filter(|u| valid_url(u)).map(String::from), media,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comment { pub id: EventId, pub author: PubKey, pub community: EventId, pub root: EventId, pub parent: EventId, pub body: String, pub created_at: u64 }

pub fn comment(pk: PubKey, ts: u64, community_id: EventId, root: EventId, parent: EventId, body: &str) -> UnsignedEvent {
    UnsignedEvent::new(pk, ts, COMMENT, vec![
        t(&["h", &community_id.to_hex()]), t(&["E", &root.to_hex()]), t(&["e", &parent.to_hex()]), t(&["K", &POST.to_string()]),
    ], body)
}
pub fn parse_comment(ev: &Event) -> R<Comment> {
    req_kind(ev, COMMENT)?;
    if ev.content.trim().is_empty() { return Err(ModelError("empty comment")); }
    Ok(Comment { id: ev.id, author: ev.pubkey, community: community(ev)?, root: id_tag(ev, "E")?, parent: id_tag(ev, "e")?, body: ev.content.clone(), created_at: ev.created_at })
}

// ---------------------------------------------------------------- votes & reposts

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vote { pub id: EventId, pub voter: PubKey, pub community: EventId, pub target: EventId, pub target_author: PubKey, pub dir: i8, pub created_at: u64 }

pub fn vote(pk: PubKey, ts: u64, community_id: EventId, target: EventId, target_author: PubKey, dir: i8) -> UnsignedEvent {
    let content = match dir.signum() { 1 => "+", -1 => "-", _ => "" };
    UnsignedEvent::new(pk, ts, VOTE, vec![t(&["h", &community_id.to_hex()]), t(&["e", &target.to_hex()]), t(&["p", &target_author.to_hex()])], content)
}
pub fn parse_vote(ev: &Event) -> R<Vote> {
    req_kind(ev, VOTE)?;
    let dir = match ev.content.as_str() { "+" => 1, "-" => -1, "" => 0, _ => return Err(ModelError("bad vote")) };
    let target_author = ev.tag("p").and_then(PubKey::from_hex).ok_or(ModelError("bad p"))?;
    if target_author == ev.pubkey { return Err(ModelError("self vote")); }
    Ok(Vote { id: ev.id, voter: ev.pubkey, community: community(ev)?, target: id_tag(ev, "e")?, target_author, dir, created_at: ev.created_at })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repost { pub id: EventId, pub by: PubKey, pub community: EventId, pub original_id: EventId, pub original: Option<Event>, pub created_at: u64 }

/// Repost (same community) or crosspost (other community). Embeds the signed
/// original so it survives even if the source relays drop it.
pub fn repost(pk: PubKey, ts: u64, dest_community: EventId, original: &Event) -> UnsignedEvent {
    UnsignedEvent::new(pk, ts, REPOST, vec![
        t(&["h", &dest_community.to_hex()]), t(&["e", &original.id.to_hex()]), t(&["k", &original.kind.to_string()]),
    ], original.to_json())
}
pub fn parse_repost(ev: &Event) -> R<Repost> {
    req_kind(ev, REPOST)?;
    let original_id = id_tag(ev, "e")?;
    // The embedded original must verify and match the referenced id; otherwise ignore it.
    let original = Event::from_json(&ev.content).ok().filter(|o| o.id == original_id && o.kind == POST && o.verify().is_ok());
    Ok(Repost { id: ev.id, by: ev.pubkey, community: community(ev)?, original_id, original, created_at: ev.created_at })
}

// ---------------------------------------------------------------- reports, moderation, appeals

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReportReason { Spam, Illegal, Harassment, OffTopic, Other }
impl ReportReason {
    pub fn as_str(&self) -> &'static str {
        match self { Self::Spam => "spam", Self::Illegal => "illegal", Self::Harassment => "harassment", Self::OffTopic => "offtopic", Self::Other => "other" }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s { "spam" => Self::Spam, "illegal" => Self::Illegal, "harassment" => Self::Harassment, "offtopic" => Self::OffTopic, "other" => Self::Other, _ => return None })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report { pub id: EventId, pub reporter: PubKey, pub community: EventId, pub target: EventId, pub target_author: PubKey, pub reason: ReportReason, pub text: String, pub created_at: u64 }

pub fn report(pk: PubKey, ts: u64, community_id: EventId, target: EventId, target_author: PubKey, reason: ReportReason, text: &str) -> UnsignedEvent {
    UnsignedEvent::new(pk, ts, REPORT, vec![
        t(&["h", &community_id.to_hex()]), t(&["e", &target.to_hex(), reason.as_str()]), t(&["p", &target_author.to_hex(), reason.as_str()]),
    ], text)
}
pub fn parse_report(ev: &Event) -> R<Report> {
    req_kind(ev, REPORT)?;
    let e = ev.tags_named("e").next().ok_or(ModelError("missing e"))?;
    let target = e.get(1).and_then(|s| EventId::from_hex(s)).ok_or(ModelError("bad e"))?;
    let reason = e.get(2).and_then(|s| ReportReason::parse(s)).ok_or(ModelError("bad reason"))?;
    let target_author = ev.tag("p").and_then(PubKey::from_hex).ok_or(ModelError("bad p"))?;
    Ok(Report { id: ev.id, reporter: ev.pubkey, community: community(ev)?, target, target_author, reason, text: ev.content.chars().take(MAX_REASON).collect(), created_at: ev.created_at })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModActionKind { Remove, Reinstate, Ban, Unban }
impl ModActionKind {
    pub fn as_str(&self) -> &'static str { match self { Self::Remove => "remove", Self::Reinstate => "reinstate", Self::Ban => "ban", Self::Unban => "unban" } }
    pub fn parse(s: &str) -> Option<Self> { Some(match s { "remove" => Self::Remove, "reinstate" => Self::Reinstate, "ban" => Self::Ban, "unban" => Self::Unban, _ => return None }) }
    /// +1 for restrictive actions, -1 for their inverse.
    pub fn polarity(&self) -> i8 { match self { Self::Remove | Self::Ban => 1, Self::Reinstate | Self::Unban => -1 } }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ModTarget { Event(EventId), Key(PubKey) }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModAction { pub id: EventId, pub moderator: PubKey, pub community: EventId, pub action: ModActionKind, pub target: ModTarget, pub reason: String, pub appeal: Option<EventId>, pub created_at: u64 }

pub fn mod_action(pk: PubKey, ts: u64, community_id: EventId, action: ModActionKind, target: ModTarget, reason: &str, appeal: Option<EventId>) -> UnsignedEvent {
    let mut tags = vec![t(&["h", &community_id.to_hex()]), t(&["action", action.as_str()])];
    match (action, target) {
        (ModActionKind::Remove | ModActionKind::Reinstate, ModTarget::Event(e)) => tags.push(t(&["e", &e.to_hex()])),
        (ModActionKind::Ban | ModActionKind::Unban, ModTarget::Key(p)) => tags.push(t(&["p", &p.to_hex()])),
        _ => panic!("mod action/target mismatch"),
    }
    if let Some(a) = appeal { tags.push(t(&["appeal", &a.to_hex()])); }
    UnsignedEvent::new(pk, ts, MOD_ACTION, tags, reason.chars().take(MAX_REASON).collect::<String>())
}
pub fn parse_mod_action(ev: &Event) -> R<ModAction> {
    req_kind(ev, MOD_ACTION)?;
    let action = ev.tag("action").and_then(ModActionKind::parse).ok_or(ModelError("bad action"))?;
    let target = match action {
        ModActionKind::Remove | ModActionKind::Reinstate => ModTarget::Event(id_tag(ev, "e")?),
        ModActionKind::Ban | ModActionKind::Unban => ModTarget::Key(ev.tag("p").and_then(PubKey::from_hex).ok_or(ModelError("bad p"))?),
    };
    Ok(ModAction {
        id: ev.id, moderator: ev.pubkey, community: community(ev)?, action, target,
        reason: ev.content.chars().take(MAX_REASON).collect(), appeal: ev.tag("appeal").and_then(EventId::from_hex), created_at: ev.created_at,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Appeal { pub id: EventId, pub by: PubKey, pub community: EventId, pub action: EventId, pub text: String, pub created_at: u64 }

pub fn appeal(pk: PubKey, ts: u64, community_id: EventId, action: EventId, text: &str) -> UnsignedEvent {
    UnsignedEvent::new(pk, ts, APPEAL, vec![t(&["h", &community_id.to_hex()]), t(&["e", &action.to_hex()])], text.chars().take(MAX_REASON * 4).collect::<String>())
}
pub fn parse_appeal(ev: &Event) -> R<Appeal> {
    req_kind(ev, APPEAL)?;
    Ok(Appeal { id: ev.id, by: ev.pubkey, community: community(ev)?, action: id_tag(ev, "e")?, text: ev.content.clone(), created_at: ev.created_at })
}

// ---------------------------------------------------------------- deletion & blossom auth

pub fn deletion(pk: PubKey, ts: u64, ids: &[EventId]) -> UnsignedEvent {
    UnsignedEvent::new(pk, ts, DELETION, ids.iter().map(|i| t(&["e", &i.to_hex()])).collect(), "")
}
pub fn deletion_targets(ev: &Event) -> Vec<EventId> {
    if ev.kind != DELETION { return vec![]; }
    ev.tag_values("e").filter_map(EventId::from_hex).take(256).collect()
}

/// Blossom authorization (BUD-01): verb is "upload" | "delete".
pub fn blossom_auth(pk: PubKey, ts: u64, verb: &str, sha256_hex: &str, expiration: u64) -> UnsignedEvent {
    UnsignedEvent::new(pk, ts, BLOSSOM_AUTH, vec![t(&["t", verb]), t(&["x", sha256_hex]), t(&["expiration", &expiration.to_string()])], format!("{verb} blob"))
}

/// Seconds since the Unix epoch (0 if the clock is before 1970).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Generic dispatch used by stores/rankers.
#[derive(Clone, Debug)]
pub enum Item { Post(Post), Comment(Comment), Vote(Vote), Repost(Repost), Report(Report), ModAction(ModAction), Appeal(Appeal), Genesis(Charter), Revision(Revision), Endorsement(Endorsement), Deletion(Vec<EventId>),
    LabelList(Box<crate::social::LabelList>), Directory(Box<crate::social::Directory>), StarterPack(Box<crate::social::StarterPack>) }

pub fn parse_item(ev: &Event) -> R<Item> {
    Ok(match ev.kind {
        POST => Item::Post(parse_post(ev)?),
        COMMENT => Item::Comment(parse_comment(ev)?),
        VOTE => Item::Vote(parse_vote(ev)?),
        REPOST => Item::Repost(parse_repost(ev)?),
        REPORT => Item::Report(parse_report(ev)?),
        MOD_ACTION => Item::ModAction(parse_mod_action(ev)?),
        APPEAL => Item::Appeal(parse_appeal(ev)?),
        COMMUNITY_GENESIS => Item::Genesis(parse_genesis(ev)?),
        CHARTER_REVISION => Item::Revision(parse_revision(ev)?),
        CHARTER_ENDORSE => Item::Endorsement(parse_endorsement(ev)?),
        DELETION => Item::Deletion(deletion_targets(ev)),
        LABEL_LIST => Item::LabelList(Box::new(crate::social::parse_label_list(ev)?)),
        DIRECTORY => Item::Directory(Box::new(crate::social::parse_directory(ev)?)),
        STARTER_PACK => Item::StarterPack(Box::new(crate::social::parse_starter_pack(ev)?)),
        _ => return Err(ModelError("unsupported kind")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Keys;

    fn charter(mods: Vec<PubKey>) -> Charter {
        Charter { name: "rust".into(), about: "a".into(), rules: "be nice".into(), mods, threshold: 1, relays: vec!["ws://abc.onion".into()], media: vec!["http://abc.onion".into()], lists: vec![] }
    }

    #[test]
    fn full_model_roundtrip() {
        let k = Keys::generate();
        let g = genesis(k.public(), 10, &charter(vec![k.public()])).sign(&k).unwrap();
        assert_eq!(parse_genesis(&g).unwrap(), charter(vec![k.public()]));
        let m = MediaRef { sha256: "ab".repeat(32), mime: "image/png".into(), size: 10, dim: Some((2, 3)), urls: vec!["http://a.onion/x".into(), "http://b.onion/x".into()] };
        let p = post(k.public(), 11, g.id, "Hello", "body", Some("https://example.org"), std::slice::from_ref(&m)).sign(&k).unwrap();
        let pv = parse_post(&p).unwrap();
        assert_eq!(pv.media, vec![m]);
        assert_eq!(pv.community, g.id);
        let c = comment(k.public(), 12, g.id, p.id, p.id, "hi").sign(&k).unwrap();
        assert_eq!(parse_comment(&c).unwrap().root, p.id);
        let other = Keys::generate();
        let v = vote(other.public(), 13, g.id, p.id, k.public(), -1).sign(&other).unwrap();
        assert_eq!(parse_vote(&v).unwrap().dir, -1);
        let selfv = vote(k.public(), 13, g.id, p.id, k.public(), 1).sign(&k).unwrap();
        assert!(parse_vote(&selfv).is_err());
        let r = repost(other.public(), 14, g.id, &p).sign(&other).unwrap();
        assert_eq!(parse_repost(&r).unwrap().original.unwrap(), p);
        let rep = report(other.public(), 15, g.id, p.id, k.public(), ReportReason::Spam, "spam").sign(&other).unwrap();
        assert_eq!(parse_report(&rep).unwrap().reason, ReportReason::Spam);
        let ma = mod_action(k.public(), 16, g.id, ModActionKind::Ban, ModTarget::Key(other.public()), "spam", None).sign(&k).unwrap();
        assert_eq!(parse_mod_action(&ma).unwrap().target, ModTarget::Key(other.public()));
        let ap = appeal(other.public(), 17, g.id, ma.id, "not spam").sign(&other).unwrap();
        assert_eq!(parse_appeal(&ap).unwrap().action, ma.id);
        let rv = revision(k.public(), 18, g.id, 1, g.id, &charter(vec![k.public(), other.public()])).sign(&k).unwrap();
        assert_eq!(parse_revision(&rv).unwrap().charter.mods.len(), 2);
    }

    #[test]
    fn rejects_bad_charter() {
        let k = Keys::generate();
        let mut c = charter(vec![k.public()]);
        c.threshold = 2;
        let g = genesis(k.public(), 1, &c).sign(&k).unwrap();
        assert!(parse_genesis(&g).is_err());
        let other = Keys::generate();
        let g = genesis(k.public(), 1, &charter(vec![other.public()])).sign(&k).unwrap();
        assert!(parse_genesis(&g).is_err(), "founder must be a mod");
    }
}
