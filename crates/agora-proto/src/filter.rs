//! NIP-01 filters with strict, bounded parsing.
use crate::event::Event;
use crate::hexbytes::{EventId, PubKey};
use crate::limits::*;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub ids: Option<Vec<EventId>>,
    pub authors: Option<Vec<PubKey>>,
    pub kinds: Option<Vec<u32>>,
    pub since: Option<u64>,
    pub until: Option<u64>,
    pub limit: Option<u32>,
    /// Single-letter tag queries, e.g. 'h' -> community ids.
    pub tags: BTreeMap<char, Vec<String>>,
    /// NIP-50 full-text search (relays that support it). Bounded; see search_terms().
    pub search: Option<String>,
}

/// Max bytes of a NIP-50 search string.
pub const MAX_SEARCH_BYTES: usize = 256;
/// Max distinct search terms honoured.
pub const MAX_SEARCH_TERMS: usize = 8;

/// Normalized search terms: lowercase alphanumeric words of 2..=64 chars, at most 8.
pub fn search_terms(q: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in q.split(|c: char| !c.is_alphanumeric()) {
        let w: String = w.chars().flat_map(char::to_lowercase).collect();
        let n = w.chars().count();
        if (2..=64).contains(&n) && !out.contains(&w) { out.push(w); }
        if out.len() >= MAX_SEARCH_TERMS { break; }
    }
    out
}

/// Searchable text of an event: content plus human-readable tag values.
pub fn searchable_text(ev: &Event) -> String {
    let mut s = String::with_capacity(ev.content.len() + 64);
    for t in &ev.tags {
        if matches!(t[0].as_str(), "title" | "name" | "about" | "c" | "t") {
            for v in t.iter().skip(1).take(3) { s.push_str(v); s.push(' '); }
        }
    }
    s.push_str(&ev.content);
    s
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid filter: {0}")]
pub struct FilterError(pub &'static str);

fn arr<'a>(v: &'a Value, what: &'static str) -> Result<&'a Vec<Value>, FilterError> {
    let a = v.as_array().ok_or(FilterError(what))?;
    if a.len() > MAX_FILTER_VALUES { return Err(FilterError("too many values")); }
    Ok(a)
}

impl Filter {
    pub fn new() -> Self { Self::default() }
    pub fn ids(mut self, v: impl IntoIterator<Item = EventId>) -> Self { self.ids = Some(v.into_iter().collect()); self }
    pub fn authors(mut self, v: impl IntoIterator<Item = PubKey>) -> Self { self.authors = Some(v.into_iter().collect()); self }
    pub fn kinds(mut self, v: impl IntoIterator<Item = u32>) -> Self { self.kinds = Some(v.into_iter().collect()); self }
    pub fn since(mut self, t: u64) -> Self { self.since = Some(t); self }
    pub fn until(mut self, t: u64) -> Self { self.until = Some(t); self }
    pub fn limit(mut self, n: u32) -> Self { self.limit = Some(n); self }
    pub fn tag(mut self, c: char, v: impl IntoIterator<Item = String>) -> Self { self.tags.insert(c, v.into_iter().collect()); self }
    pub fn search(mut self, q: &str) -> Self { self.search = Some(q.chars().take(MAX_SEARCH_BYTES / 4).collect()); self }

    pub fn from_value(v: &Value) -> Result<Self, FilterError> {
        let obj = v.as_object().ok_or(FilterError("not an object"))?;
        let mut f = Filter::default();
        for (k, val) in obj {
            match k.as_str() {
                "ids" => f.ids = Some(arr(val, "ids")?.iter().map(|x| x.as_str().and_then(EventId::from_hex).ok_or(FilterError("bad id"))).collect::<Result<_, _>>()?),
                "authors" => f.authors = Some(arr(val, "authors")?.iter().map(|x| x.as_str().and_then(PubKey::from_hex).ok_or(FilterError("bad author"))).collect::<Result<_, _>>()?),
                "kinds" => f.kinds = Some(arr(val, "kinds")?.iter().map(|x| x.as_u64().filter(|k| *k <= u32::MAX as u64).map(|k| k as u32).ok_or(FilterError("bad kind"))).collect::<Result<_, _>>()?),
                "since" => f.since = Some(val.as_u64().ok_or(FilterError("bad since"))?),
                "until" => f.until = Some(val.as_u64().ok_or(FilterError("bad until"))?),
                "limit" => f.limit = Some(val.as_u64().ok_or(FilterError("bad limit"))?.min(MAX_LIMIT as u64) as u32),
                "search" => {
                    let q = val.as_str().ok_or(FilterError("bad search"))?;
                    if q.len() > MAX_SEARCH_BYTES { return Err(FilterError("search too long")); }
                    f.search = Some(q.to_string());
                }
                k if k.len() == 2 && k.starts_with('#') => {
                    let c = k.chars().nth(1).ok_or(FilterError("bad tag key"))?;
                    if !c.is_ascii_alphabetic() { return Err(FilterError("bad tag key")); }
                    let vals = arr(val, "tag values")?.iter()
                        .map(|x| x.as_str().filter(|s| s.len() <= MAX_TAG_ITEM_BYTES).map(String::from).ok_or(FilterError("bad tag value")))
                        .collect::<Result<_, _>>()?;
                    f.tags.insert(c, vals);
                }
                _ => return Err(FilterError("unknown field")),
            }
        }
        Ok(f)
    }

    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        if let Some(v) = &self.ids { m.insert("ids".into(), v.iter().map(|x| Value::String(x.to_hex())).collect()); }
        if let Some(v) = &self.authors { m.insert("authors".into(), v.iter().map(|x| Value::String(x.to_hex())).collect()); }
        if let Some(v) = &self.kinds { m.insert("kinds".into(), v.iter().map(|x| Value::from(*x)).collect()); }
        if let Some(v) = self.since { m.insert("since".into(), v.into()); }
        if let Some(v) = self.until { m.insert("until".into(), v.into()); }
        if let Some(v) = self.limit { m.insert("limit".into(), v.into()); }
        if let Some(q) = &self.search { m.insert("search".into(), Value::String(q.clone())); }
        for (c, vals) in &self.tags { m.insert(format!("#{c}"), vals.iter().cloned().map(Value::String).collect()); }
        Value::Object(m)
    }

    pub fn matches(&self, ev: &Event) -> bool {
        if let Some(ids) = &self.ids { if !ids.contains(&ev.id) { return false; } }
        if let Some(a) = &self.authors { if !a.contains(&ev.pubkey) { return false; } }
        if let Some(k) = &self.kinds { if !k.contains(&ev.kind) { return false; } }
        if let Some(s) = self.since { if ev.created_at < s { return false; } }
        if let Some(u) = self.until { if ev.created_at > u { return false; } }
        for (c, vals) in &self.tags {
            let mut buf = [0u8; 4];
            let name: &str = c.encode_utf8(&mut buf);
            if !ev.tags.iter().any(|t| t[0] == name && t.get(1).is_some_and(|v| vals.contains(v))) { return false; }
        }
        if let Some(q) = &self.search {
            // A relay may rank however it likes, but every result must contain a
            // query term, so a relay cannot inject unrelated events into results.
            let terms = search_terms(q);
            if !terms.is_empty() {
                let text: String = searchable_text(ev).chars().flat_map(char::to_lowercase).collect();
                if !terms.iter().any(|t| text.contains(t.as_str())) { return false; }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let f = Filter::new().kinds([1, 7]).since(5).limit(10).tag('h', ["ab".to_string()]);
        let v = f.to_value();
        assert_eq!(Filter::from_value(&v).unwrap(), f);
        assert!(Filter::from_value(&serde_json::json!({"#hh": []})).is_err());
        assert!(Filter::from_value(&serde_json::json!({"kinds": [-1]})).is_err());
        assert!(Filter::from_value(&serde_json::json!({"x": 1})).is_err());
        let s = Filter::new().kinds([11]).search("Rust privacy");
        assert_eq!(Filter::from_value(&s.to_value()).unwrap(), s);
        assert!(Filter::from_value(&serde_json::json!({"search": "x".repeat(300)})).is_err());
        assert_eq!(search_terms("Hello, WORLD hello a"), vec!["hello".to_string(), "world".to_string()]);
    }
}
