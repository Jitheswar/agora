//! NIP-01 events.
use crate::hexbytes::{EventId, PubKey, Sig};
use crate::keys::{verify32, Keys};
use crate::limits::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EventError {
    #[error("event too large")]
    TooLarge,
    #[error("malformed json: {0}")]
    Json(String),
    #[error("bad shape: {0}")]
    Shape(&'static str),
    #[error("id does not match content")]
    BadId,
    #[error("invalid signature")]
    BadSig,
}

pub type Tag = Vec<String>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub id: EventId,
    pub pubkey: PubKey,
    pub created_at: u64,
    pub kind: u32,
    pub tags: Vec<Tag>,
    pub content: String,
    pub sig: Sig,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedEvent {
    pub pubkey: PubKey,
    pub created_at: u64,
    pub kind: u32,
    pub tags: Vec<Tag>,
    pub content: String,
}

/// Canonical NIP-01 serialization: [0,pubkey,created_at,kind,tags,content].
/// serde_json escapes exactly like JSON.stringify, which is what NIP-01 implementations use.
pub fn canonical_json(pubkey: &PubKey, created_at: u64, kind: u32, tags: &[Tag], content: &str) -> String {
    serde_json::to_string(&(0u8, pubkey.to_hex(), created_at, kind, tags, content))
        .expect("serializing plain strings/numbers cannot fail")
}

pub fn compute_id(pubkey: &PubKey, created_at: u64, kind: u32, tags: &[Tag], content: &str) -> EventId {
    EventId(Sha256::digest(canonical_json(pubkey, created_at, kind, tags, content).as_bytes()).into())
}

fn check_shape(tags: &[Tag], content: &str) -> Result<(), EventError> {
    if content.len() > MAX_CONTENT_BYTES { return Err(EventError::Shape("content too long")); }
    if tags.len() > MAX_TAGS { return Err(EventError::Shape("too many tags")); }
    for t in tags {
        if t.is_empty() { return Err(EventError::Shape("empty tag")); }
        if t.len() > MAX_TAG_ITEMS { return Err(EventError::Shape("tag too long")); }
        if t.iter().any(|s| s.len() > MAX_TAG_ITEM_BYTES) { return Err(EventError::Shape("tag item too long")); }
    }
    Ok(())
}

impl UnsignedEvent {
    pub fn new(pubkey: PubKey, created_at: u64, kind: u32, tags: Vec<Tag>, content: impl Into<String>) -> Self {
        Self { pubkey, created_at, kind, tags, content: content.into() }
    }
    pub fn id(&self) -> EventId { compute_id(&self.pubkey, self.created_at, self.kind, &self.tags, &self.content) }

    /// Sign. Panics only if keys don't match pubkey (programming error).
    pub fn sign(self, keys: &Keys) -> Result<Event, EventError> {
        assert_eq!(keys.public(), self.pubkey, "signing key does not match event pubkey");
        check_shape(&self.tags, &self.content)?;
        let id = self.id();
        let sig = Sig(keys.sign32(&id.0));
        let ev = Event { id, pubkey: self.pubkey, created_at: self.created_at, kind: self.kind, tags: self.tags, content: self.content, sig };
        if ev.to_json().len() > MAX_EVENT_BYTES { return Err(EventError::TooLarge); }
        Ok(ev)
    }
}

impl Event {
    /// Parse untrusted JSON. Checks size and shape but NOT id/signature (call verify()).
    pub fn from_json(s: &str) -> Result<Self, EventError> {
        if s.len() > MAX_EVENT_BYTES { return Err(EventError::TooLarge); }
        let ev: Event = serde_json::from_str(s).map_err(|e| EventError::Json(e.to_string()))?;
        check_shape(&ev.tags, &ev.content)?;
        Ok(ev)
    }
    pub fn from_value(v: serde_json::Value) -> Result<Self, EventError> {
        let ev: Event = serde_json::from_value(v).map_err(|e| EventError::Json(e.to_string()))?;
        check_shape(&ev.tags, &ev.content)?;
        Ok(ev)
    }
    pub fn to_json(&self) -> String { serde_json::to_string(self).expect("event serializes") }

    /// Full verification: shape, id = sha256(canonical), BIP-340 signature.
    pub fn verify(&self) -> Result<(), EventError> {
        check_shape(&self.tags, &self.content)?;
        if compute_id(&self.pubkey, self.created_at, self.kind, &self.tags, &self.content) != self.id {
            return Err(EventError::BadId);
        }
        if !verify32(&self.pubkey, &self.id.0, &self.sig.0) { return Err(EventError::BadSig); }
        Ok(())
    }

    /// First value of the first tag named name.
    pub fn tag(&self, name: &str) -> Option<&str> {
        self.tags.iter().find(|t| t[0] == name).and_then(|t| t.get(1)).map(|s| s.as_str())
    }
    pub fn tags_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Tag> + 'a {
        self.tags.iter().filter(move |t| t[0] == name)
    }
    pub fn tag_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.tags_named(name).filter_map(|t| t.get(1)).map(|s| s.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip_and_tamper() {
        let k = Keys::generate();
        let ev = UnsignedEvent::new(k.public(), 1_700_000_000, 1, vec![vec!["t".into(), "x".into()]], "hi\n\"q\" \x01")
            .sign(&k).unwrap();
        ev.verify().unwrap();
        let back = Event::from_json(&ev.to_json()).unwrap();
        assert_eq!(back, ev);
        back.verify().unwrap();
        let mut t = ev.clone(); t.content.push('!');
        assert_eq!(t.verify(), Err(EventError::BadId));
        let mut t = ev.clone(); t.sig.0[5] ^= 1;
        assert_eq!(t.verify(), Err(EventError::BadSig));
        let other = Keys::generate();
        let mut t = ev.clone(); t.pubkey = other.public();
        assert!(t.verify().is_err());
    }

    /// Known-answer test: canonical form must match NIP-01 / JSON.stringify escaping.
    #[test]
    fn canonical_escaping() {
        let pk = PubKey([0x11; 32]);
        let j = canonical_json(&pk, 1, 1, &[vec!["a".into(), "é/\t".into()]], "line\nq\"\x08\x0c\x1f");
        let bs = '\\';
        let expect = format!("[0,\"{}\",1,1,[[\"a\",\"é/{bs}t\"]],\"line{bs}nq{bs}\"{bs}b{bs}f{bs}{}\"]", "11".repeat(32), concat!("u", "001f"));
        assert_eq!(j, expect);
    }

    #[test]
    fn rejects_uppercase_hex_and_unknown_fields() {
        let k = Keys::generate();
        let ev = UnsignedEvent::new(k.public(), 1, 1, vec![], "").sign(&k).unwrap();
        let j = ev.to_json().replace(&ev.id.to_hex(), &ev.id.to_hex().to_uppercase());
        assert!(Event::from_json(&j).is_err());
        let j = ev.to_json().replacen('{', "{\"extra\":1,", 1);
        assert!(Event::from_json(&j).is_err());
    }
}
