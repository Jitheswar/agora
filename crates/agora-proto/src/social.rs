//! Signed, composable discovery and safety objects (Agora protocol v2 additions):
//!
//! * **Label lists** (kind 4565): a key's public, signed list of labelled keys,
//!   events and media hashes ("spam", "nsfw", ...). Anyone can subscribe; the
//!   client applies them on the device. Latest version per (author, d) wins.
//! * **Directories** (kind 4566): a signed list of communities with their relays.
//!   Many independent directories can exist; none is authoritative.
//! * **Starter packs** (kind 4567): a signed bundle of communities, relays,
//!   initial trust anchors, label lists and directories, shared as an invite
//!   URI / QR code / file. Anchors only take effect when the signer is a
//!   current moderator of the community (checked by the client after sync).
//!
//! All parsers are strict about what they keep and never panic; anything
//! malformed is skipped or rejected, and every collection is bounded.
use crate::event::{Event, Tag, UnsignedEvent};
use crate::hexbytes::{EventId, PubKey};
use crate::kinds::{DIRECTORY, LABEL_LIST, STARTER_PACK};
use crate::model::{valid_url, ModelError};

type R<T> = Result<T, ModelError>;

/// Max entries kept from one label list / directory (MAX_TAGS is 256).
pub const MAX_ENTRIES: usize = 240;
pub const MAX_D: usize = 64;
pub const MAX_TEXT: usize = 300;
pub const MAX_ABOUT: usize = 2000;
/// Relays carried per directory entry.
pub const MAX_ENTRY_RELAYS: usize = 8;

fn t(parts: &[&str]) -> Tag { parts.iter().map(|s| s.to_string()).collect() }
fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control() || *c == '\n').take(n).collect() }

/// The list/directory name ("d" tag): 1..=64 chars, no control characters.
pub fn valid_d(d: &str) -> bool { !d.is_empty() && d.chars().count() <= MAX_D && !d.chars().any(char::is_control) }

fn d_tag(ev: &Event) -> R<String> {
    let d = ev.tag("d").ok_or(ModelError("missing d"))?;
    if !valid_d(d) { return Err(ModelError("bad d")); }
    Ok(d.to_string())
}

// ---------------------------------------------------------------- references

/// Reference to a replaceable object: (author, d). Serialized as
/// ["list"|"dir", author, d, relay?].
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct ObjRef { pub author: PubKey, pub d: String }

impl ObjRef {
    fn tag(&self, name: &str) -> Tag { t(&[name, &self.author.to_hex(), &self.d]) }
    fn from_tag(tg: &[String]) -> Option<Self> {
        let author = PubKey::from_hex(tg.get(1)?)?;
        let d = tg.get(2)?;
        valid_d(d).then(|| ObjRef { author, d: d.clone() })
    }
}

// ---------------------------------------------------------------- label lists

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum Label { Spam, Nsfw, Illegal, Harassment, Impersonation, Scam, Other }

impl Label {
    pub const ALL: [Label; 7] = [Label::Spam, Label::Nsfw, Label::Illegal, Label::Harassment, Label::Impersonation, Label::Scam, Label::Other];
    pub fn as_str(&self) -> &'static str {
        match self { Self::Spam => "spam", Self::Nsfw => "nsfw", Self::Illegal => "illegal", Self::Harassment => "harassment", Self::Impersonation => "impersonation", Self::Scam => "scam", Self::Other => "other" }
    }
    /// Unknown labels from newer clients map to Other (forward compatible).
    pub fn parse(s: &str) -> Self {
        match s { "spam" => Self::Spam, "nsfw" => Self::Nsfw, "illegal" => Self::Illegal, "harassment" => Self::Harassment, "impersonation" => Self::Impersonation, "scam" => Self::Scam, _ => Self::Other }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum LabelTarget {
    Key(PubKey),
    Event(EventId),
    /// Lowercase hex SHA-256 of a media blob.
    Blob(String),
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LabelEntry { pub target: LabelTarget, pub label: Label, pub reason: String }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelList { pub id: EventId, pub author: PubKey, pub d: String, pub title: String, pub about: String, pub entries: Vec<LabelEntry>, pub created_at: u64 }

pub fn label_list(pk: PubKey, ts: u64, d: &str, title: &str, about: &str, entries: &[LabelEntry]) -> UnsignedEvent {
    let mut tags = vec![t(&["d", d]), t(&["title", &clip(title, MAX_TEXT)])];
    for e in entries.iter().take(MAX_ENTRIES) {
        let (name, v) = match &e.target { LabelTarget::Key(k) => ("p", k.to_hex()), LabelTarget::Event(i) => ("e", i.to_hex()), LabelTarget::Blob(x) => ("x", x.clone()) };
        tags.push(t(&[name, &v, e.label.as_str(), &clip(&e.reason, MAX_TEXT)]));
    }
    UnsignedEvent::new(pk, ts, LABEL_LIST, tags, clip(about, MAX_ABOUT))
}

pub fn parse_label_list(ev: &Event) -> R<LabelList> {
    if ev.kind != LABEL_LIST { return Err(ModelError("wrong kind")); }
    let d = d_tag(ev)?;
    let mut entries = Vec::new();
    for tg in &ev.tags {
        if entries.len() >= MAX_ENTRIES { break; }
        let v = match tg.get(1) { Some(v) => v, None => continue };
        let target = match tg[0].as_str() {
            "p" => PubKey::from_hex(v).map(LabelTarget::Key),
            "e" => EventId::from_hex(v).map(LabelTarget::Event),
            "x" => EventId::from_hex(v).map(|_| LabelTarget::Blob(v.clone())),
            _ => continue,
        };
        let Some(target) = target else { continue };
        let label = tg.get(2).map(|l| Label::parse(l)).unwrap_or(Label::Other);
        entries.push(LabelEntry { target, label, reason: tg.get(3).map(|r| clip(r, MAX_TEXT)).unwrap_or_default() });
    }
    Ok(LabelList { id: ev.id, author: ev.pubkey, d, title: ev.tag("title").map(|s| clip(s, MAX_TEXT)).unwrap_or_default(), about: clip(&ev.content, MAX_ABOUT), entries, created_at: ev.created_at })
}

// ---------------------------------------------------------------- directories

/// One community in a directory or starter pack: ["c", id, name, about, relay...].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirEntry { pub community: EventId, pub name: String, pub about: String, pub relays: Vec<String> }

impl DirEntry {
    fn tag(&self) -> Tag {
        let mut tg = vec!["c".to_string(), self.community.to_hex(), clip(&self.name, 64), clip(&self.about, MAX_TEXT)];
        tg.extend(self.relays.iter().filter(|r| valid_url(r)).take(MAX_ENTRY_RELAYS).cloned());
        tg
    }
    fn from_tag(tg: &[String]) -> Option<Self> {
        if tg.first().map(String::as_str) != Some("c") { return None; }
        let community = EventId::from_hex(tg.get(1)?)?;
        let relays: Vec<String> = tg.iter().skip(4).filter(|r| valid_url(r) && (r.starts_with("ws://") || r.starts_with("wss://"))).take(MAX_ENTRY_RELAYS).cloned().collect();
        Some(DirEntry { community, name: clip(tg.get(2).map(String::as_str).unwrap_or(""), 64), about: clip(tg.get(3).map(String::as_str).unwrap_or(""), MAX_TEXT), relays })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directory { pub id: EventId, pub author: PubKey, pub d: String, pub title: String, pub about: String, pub entries: Vec<DirEntry>, pub created_at: u64 }

pub fn directory(pk: PubKey, ts: u64, d: &str, title: &str, about: &str, entries: &[DirEntry]) -> UnsignedEvent {
    let mut tags = vec![t(&["d", d]), t(&["title", &clip(title, MAX_TEXT)])];
    tags.extend(entries.iter().take(MAX_ENTRIES).map(DirEntry::tag));
    UnsignedEvent::new(pk, ts, DIRECTORY, tags, clip(about, MAX_ABOUT))
}

pub fn parse_directory(ev: &Event) -> R<Directory> {
    if ev.kind != DIRECTORY { return Err(ModelError("wrong kind")); }
    let d = d_tag(ev)?;
    let mut entries: Vec<DirEntry> = Vec::new();
    for tg in &ev.tags {
        if entries.len() >= MAX_ENTRIES { break; }
        if let Some(e) = DirEntry::from_tag(tg) { if !entries.iter().any(|x| x.community == e.community) { entries.push(e); } }
    }
    Ok(Directory { id: ev.id, author: ev.pubkey, d, title: ev.tag("title").map(|s| clip(s, MAX_TEXT)).unwrap_or_default(), about: clip(&ev.content, MAX_ABOUT), entries, created_at: ev.created_at })
}

// ---------------------------------------------------------------- starter packs

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarterPack {
    pub id: EventId,
    pub author: PubKey,
    pub d: String,
    pub title: String,
    pub about: String,
    pub communities: Vec<DirEntry>,
    /// Suggested trust anchors (honoured only if the signer moderates the community).
    pub anchors: Vec<PubKey>,
    pub lists: Vec<ObjRef>,
    pub directories: Vec<ObjRef>,
    /// Relays where the lists and directories live.
    pub relays: Vec<String>,
    /// Media mirrors (Blossom), informational; the charter is authoritative.
    pub media: Vec<String>,
    pub created_at: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackSpec { pub d: String, pub title: String, pub about: String, pub communities: Vec<DirEntry>, pub anchors: Vec<PubKey>, pub lists: Vec<ObjRef>, pub directories: Vec<ObjRef>, pub relays: Vec<String>, pub media: Vec<String> }

pub const MAX_PACK_ITEMS: usize = 32;

pub fn starter_pack(pk: PubKey, ts: u64, s: &PackSpec) -> UnsignedEvent {
    let mut tags = vec![t(&["d", &s.d]), t(&["title", &clip(&s.title, MAX_TEXT)])];
    tags.extend(s.communities.iter().take(MAX_PACK_ITEMS).map(DirEntry::tag));
    tags.extend(s.anchors.iter().take(MAX_PACK_ITEMS).map(|a| t(&["p", &a.to_hex(), "anchor"])));
    tags.extend(s.lists.iter().take(MAX_PACK_ITEMS).map(|l| l.tag("list")));
    tags.extend(s.directories.iter().take(MAX_PACK_ITEMS).map(|l| l.tag("dir")));
    tags.extend(s.relays.iter().filter(|r| valid_url(r)).take(MAX_PACK_ITEMS).map(|r| t(&["relay", r])));
    tags.extend(s.media.iter().filter(|r| valid_url(r)).take(MAX_PACK_ITEMS).map(|r| t(&["media", r])));
    UnsignedEvent::new(pk, ts, STARTER_PACK, tags, clip(&s.about, MAX_ABOUT))
}

pub fn parse_starter_pack(ev: &Event) -> R<StarterPack> {
    if ev.kind != STARTER_PACK { return Err(ModelError("wrong kind")); }
    let d = d_tag(ev)?;
    let mut p = StarterPack { id: ev.id, author: ev.pubkey, d, title: ev.tag("title").map(|s| clip(s, MAX_TEXT)).unwrap_or_default(), about: clip(&ev.content, MAX_ABOUT),
        communities: vec![], anchors: vec![], lists: vec![], directories: vec![], relays: vec![], media: vec![], created_at: ev.created_at };
    for tg in &ev.tags {
        match tg[0].as_str() {
            "c" if p.communities.len() < MAX_PACK_ITEMS => { if let Some(e) = DirEntry::from_tag(tg) { if !p.communities.iter().any(|x| x.community == e.community) { p.communities.push(e); } } }
            "p" if p.anchors.len() < MAX_PACK_ITEMS && tg.get(2).map(String::as_str) == Some("anchor") => { if let Some(k) = tg.get(1).and_then(|s| PubKey::from_hex(s)) { if !p.anchors.contains(&k) { p.anchors.push(k); } } }
            "list" if p.lists.len() < MAX_PACK_ITEMS => { if let Some(r) = ObjRef::from_tag(tg) { p.lists.push(r); } }
            "dir" if p.directories.len() < MAX_PACK_ITEMS => { if let Some(r) = ObjRef::from_tag(tg) { p.directories.push(r); } }
            "relay" if p.relays.len() < MAX_PACK_ITEMS => { if let Some(u) = tg.get(1).filter(|u| valid_url(u) && (u.starts_with("ws://") || u.starts_with("wss://"))) { p.relays.push(u.clone()); } }
            "media" if p.media.len() < MAX_PACK_ITEMS => { if let Some(u) = tg.get(1).filter(|u| valid_url(u) && (u.starts_with("http://") || u.starts_with("https://"))) { p.media.push(u.clone()); } }
            _ => {}
        }
    }
    if p.communities.is_empty() && p.directories.is_empty() && p.lists.is_empty() { return Err(ModelError("empty starter pack")); }
    Ok(p)
}

/// Latest version of a replaceable object among candidates: highest created_at,
/// ties broken by lowest id (deterministic across clients).
pub fn latest<'a>(evs: impl IntoIterator<Item = &'a Event>) -> Option<&'a Event> {
    evs.into_iter().max_by(|a, b| a.created_at.cmp(&b.created_at).then(b.id.cmp(&a.id)))
}

// ---------------------------------------------------------------- links and invites

/// Max length of an invite URI we will parse (fits a QR code).
pub const MAX_URI: usize = 8 * 1024;

/// Shareable links. Everything is self-verifying: a community link carries the
/// genesis id (a hash), an invite carries a signed starter pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgoraLink {
    /// agora://c/<community id>?r=<relay>&r=<relay>
    Community { id: EventId, relays: Vec<String> },
    /// agora://invite/<base64url(starter-pack event JSON)>
    Invite(Box<Event>),
}

fn b64url_encode(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut o = String::with_capacity(b.len() * 4 / 3 + 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        o.push(A[(n >> 18) as usize & 63] as char);
        o.push(A[(n >> 12) as usize & 63] as char);
        if c.len() > 1 { o.push(A[(n >> 6) as usize & 63] as char); }
        if c.len() > 2 { o.push(A[n as usize & 63] as char); }
    }
    o
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> { Some(match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'-' => 62, b'_' => 63, _ => return None } as u32) };
    let b = s.as_bytes();
    if b.len() % 4 == 1 { return None; }
    let mut o = Vec::with_capacity(b.len() * 3 / 4);
    for c in b.chunks(4) {
        let mut n = 0u32;
        for (i, x) in c.iter().enumerate() { n |= val(*x)? << (18 - 6 * i); }
        o.push((n >> 16) as u8);
        if c.len() > 2 { o.push((n >> 8) as u8); }
        if c.len() > 3 { o.push(n as u8); }
    }
    Some(o)
}

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            o.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else { o.push(b[i]); i += 1; }
    }
    String::from_utf8(o).ok()
}

fn pct_encode(s: &str) -> String {
    s.bytes().map(|c| if c.is_ascii_alphanumeric() || b"-_.~/:".contains(&c) { (c as char).to_string() } else { format!("%{c:02X}") }).collect()
}

impl AgoraLink {
    pub fn to_uri(&self) -> String {
        match self {
            Self::Community { id, relays } => {
                let q: Vec<String> = relays.iter().take(MAX_ENTRY_RELAYS).map(|r| format!("r={}", pct_encode(r))).collect();
                if q.is_empty() { format!("agora://c/{id}") } else { format!("agora://c/{id}?{}", q.join("&")) }
            }
            Self::Invite(ev) => format!("agora://invite/{}", b64url_encode(ev.to_json().as_bytes())),
        }
    }

    /// Parse an untrusted link. Invites are signature-checked and must parse as a starter pack.
    pub fn parse(s: &str) -> R<Self> {
        let s = s.trim();
        if s.len() > MAX_URI { return Err(ModelError("link too long")); }
        let rest = s.strip_prefix("agora://").ok_or(ModelError("not an agora link"))?;
        if let Some(c) = rest.strip_prefix("c/") {
            let (id, q) = c.split_once('?').unwrap_or((c, ""));
            let id = EventId::from_hex(id).ok_or(ModelError("bad community id"))?;
            let mut relays = Vec::new();
            for kv in q.split('&').filter(|x| !x.is_empty()) {
                if let Some(v) = kv.strip_prefix("r=") {
                    let u = pct_decode(v).ok_or(ModelError("bad relay"))?;
                    if valid_url(&u) && (u.starts_with("ws://") || u.starts_with("wss://")) && relays.len() < MAX_ENTRY_RELAYS { relays.push(u); }
                }
            }
            return Ok(Self::Community { id, relays });
        }
        if let Some(p) = rest.strip_prefix("invite/") {
            let raw = b64url_decode(p).ok_or(ModelError("bad invite encoding"))?;
            let js = std::str::from_utf8(&raw).map_err(|_| ModelError("bad invite encoding"))?;
            let ev = Event::from_json(js).map_err(|_| ModelError("bad invite event"))?;
            ev.verify().map_err(|_| ModelError("invite signature invalid"))?;
            parse_starter_pack(&ev)?;
            return Ok(Self::Invite(Box::new(ev)));
        }
        Err(ModelError("unknown agora link"))
    }

    /// Find agora:// links in free text (post bodies). Bounded.
    pub fn find_in(text: &str) -> Vec<AgoraLink> {
        text.split(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == '"' || c == '(' || c == ')')
            .filter(|w| w.starts_with("agora://"))
            .take(16)
            .filter_map(|w| AgoraLink::parse(w.trim_end_matches(['.', ',', ';', '!'])).ok())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Keys;

    fn entry(i: u8) -> DirEntry { DirEntry { community: EventId([i; 32]), name: format!("c{i}"), about: "about".into(), relays: vec!["ws://a.onion".into(), "wss://b.example".into()] } }

    #[test]
    fn label_list_roundtrip_and_bounds() {
        let k = Keys::generate();
        let other = Keys::generate().public();
        let entries = vec![
            LabelEntry { target: LabelTarget::Key(other), label: Label::Spam, reason: "bot".into() },
            LabelEntry { target: LabelTarget::Event(EventId([3; 32])), label: Label::Nsfw, reason: String::new() },
            LabelEntry { target: LabelTarget::Blob("ab".repeat(32)), label: Label::Illegal, reason: "hash".into() },
        ];
        let ev = label_list(k.public(), 5, "mutes", "My mutes", "about", &entries).sign(&k).unwrap();
        let l = parse_label_list(&ev).unwrap();
        assert_eq!(l.entries, entries);
        assert_eq!(l.d, "mutes");
        // unknown labels become Other; junk entries are skipped
        let mut u = label_list(k.public(), 5, "x", "t", "", &[]);
        u.tags.push(vec!["p".into(), other.to_hex(), "brand-new-label".into()]);
        u.tags.push(vec!["p".into(), "zz".into()]);
        u.tags.push(vec!["e".into()]);
        let l = parse_label_list(&u.sign(&k).unwrap()).unwrap();
        assert_eq!(l.entries.len(), 1);
        assert_eq!(l.entries[0].label, Label::Other);
        let bad = UnsignedEvent::new(k.public(), 1, LABEL_LIST, vec![], "").sign(&k).unwrap();
        assert!(parse_label_list(&bad).is_err(), "d is required");
    }

    #[test]
    fn directory_and_pack_roundtrip() {
        let k = Keys::generate();
        let d = directory(k.public(), 7, "main", "Main", "", &[entry(1), entry(2), entry(1)]).sign(&k).unwrap();
        let dir = parse_directory(&d).unwrap();
        assert_eq!(dir.entries.len(), 2, "duplicates collapse");
        let spec = PackSpec { d: "welcome".into(), title: "Welcome".into(), about: "hi".into(), communities: vec![entry(1)], anchors: vec![k.public()],
            lists: vec![ObjRef { author: k.public(), d: "mutes".into() }], directories: vec![ObjRef { author: k.public(), d: "main".into() }],
            relays: vec!["ws://dir.onion".into(), "javascript:alert(1)".into()], media: vec!["http://m.onion".into()] };
        let ev = starter_pack(k.public(), 9, &spec).sign(&k).unwrap();
        let p = parse_starter_pack(&ev).unwrap();
        assert_eq!(p.communities, spec.communities);
        assert_eq!(p.anchors, vec![k.public()]);
        assert_eq!(p.relays, vec!["ws://dir.onion".to_string()], "bad urls dropped");
        assert_eq!(p.lists.len(), 1);
        assert_eq!(p.directories.len(), 1);
    }

    #[test]
    fn links_roundtrip_and_reject_tampering() {
        let k = Keys::generate();
        let c = AgoraLink::Community { id: EventId([9; 32]), relays: vec!["ws://abc.onion".into(), "wss://x.example/r?a=b".into()] };
        assert_eq!(AgoraLink::parse(&c.to_uri()).unwrap(), c);
        let spec = PackSpec { d: "i".into(), communities: vec![entry(4)], ..Default::default() };
        let ev = starter_pack(k.public(), 9, &spec).sign(&k).unwrap();
        let inv = AgoraLink::Invite(Box::new(ev.clone()));
        let uri = inv.to_uri();
        assert!(uri.len() < 2000, "fits a QR code: {}", uri.len());
        assert_eq!(AgoraLink::parse(&uri).unwrap(), inv);
        // tamper: change the pack content but keep the signature
        let mut forged = ev.clone();
        forged.tags.push(vec!["p".into(), Keys::generate().public().to_hex(), "anchor".into()]);
        assert!(AgoraLink::parse(&AgoraLink::Invite(Box::new(forged)).to_uri()).is_err());
        assert!(AgoraLink::parse("agora://invite/!!!").is_err());
        assert!(AgoraLink::parse("https://evil").is_err());
        assert!(AgoraLink::parse(&format!("agora://c/{}?r=javascript:x", "ab".repeat(32))).unwrap() == AgoraLink::Community { id: EventId([0xab; 32]), relays: vec![] });
        let found = AgoraLink::find_in(&format!("see {} and (agora://c/{}).", c.to_uri(), "cd".repeat(32)));
        assert_eq!(found.len(), 2);
        for n in 0..10usize { let v: Vec<u8> = (0..n as u8).collect(); assert_eq!(b64url_decode(&b64url_encode(&v)).unwrap(), v); }
    }

    #[test]
    fn latest_is_deterministic() {
        let k = Keys::generate();
        let a = label_list(k.public(), 10, "m", "a", "", &[]).sign(&k).unwrap();
        let b = label_list(k.public(), 20, "m", "b", "", &[]).sign(&k).unwrap();
        assert_eq!(latest([&a, &b]).unwrap().id, b.id);
        assert_eq!(latest([&b, &a]).unwrap().id, b.id);
    }
}
