//! On-device full-text search (BM25) over the local encrypted cache.
//!
//! Nothing here touches the network: the index is built from events the client
//! already holds, so searching reveals nothing to any server. Inputs are bounded
//! (tokens per document, token length, documents) so a hostile event can't blow
//! up memory or time.
use agora_proto::EventId;
use std::collections::HashMap;

pub const MAX_TOKENS_PER_DOC: usize = 4000;
pub const MAX_TOKEN_CHARS: usize = 40;
pub const MAX_DOCS: usize = 200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum DocKind { Community, Post, Comment, Note }

#[derive(Clone, Debug)]
pub struct Doc { pub id: EventId, pub kind: DocKind, pub community: Option<EventId>, pub title: String, pub body: String, pub ts: u64 }

#[derive(Clone, Debug, PartialEq)]
pub struct Hit { pub id: EventId, pub kind: DocKind, pub community: Option<EventId>, pub score: f64 }

struct Meta { id: EventId, kind: DocKind, community: Option<EventId>, len: u32, ts: u64 }

/// Inverted index: term -> (doc, term frequency). Title terms count 3x.
#[derive(Default)]
pub struct Index { postings: HashMap<String, Vec<(u32, u16)>>, docs: Vec<Meta>, avg_len: f64 }

/// Lowercased alphanumeric tokens of 2..=40 characters, bounded per input.
pub fn tokenize(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|w| { let n = w.chars().count(); (2..=MAX_TOKEN_CHARS).contains(&n) })
        .map(|w| w.chars().flat_map(char::to_lowercase).collect::<String>())
        .take(MAX_TOKENS_PER_DOC)
}

impl Index {
    pub fn build(docs: impl IntoIterator<Item = Doc>) -> Self {
        let mut ix = Index::default();
        let mut total = 0u64;
        for d in docs.into_iter().take(MAX_DOCS) {
            let n = ix.docs.len() as u32;
            let mut tf: HashMap<String, u32> = HashMap::new();
            let mut len = 0u32;
            for t in tokenize(&d.title) { *tf.entry(t).or_default() += 3; len += 1; }
            for t in tokenize(&d.body) { *tf.entry(t).or_default() += 1; len += 1; }
            total += len as u64;
            for (t, f) in tf { ix.postings.entry(t).or_default().push((n, f.min(u16::MAX as u32) as u16)); }
            ix.docs.push(Meta { id: d.id, kind: d.kind, community: d.community, len: len.max(1), ts: d.ts });
        }
        ix.avg_len = if ix.docs.is_empty() { 1.0 } else { (total as f64 / ix.docs.len() as f64).max(1.0) };
        ix
    }

    pub fn len(&self) -> usize { self.docs.len() }
    pub fn is_empty(&self) -> bool { self.docs.is_empty() }

    /// BM25 (k1 = 1.2, b = 0.75). The last query word also matches as a prefix
    /// (search-as-you-type). Documents matching more query terms rank first.
    pub fn query(&self, q: &str, limit: usize) -> Vec<Hit> {
        let terms: Vec<String> = tokenize(q).take(8).collect();
        if terms.is_empty() || self.docs.is_empty() { return vec![]; }
        let n = self.docs.len() as f64;
        let (k1, b) = (1.2, 0.75);
        let mut score: HashMap<u32, (u32, f64)> = HashMap::new();
        for (i, t) in terms.iter().enumerate() {
            let last = i + 1 == terms.len();
            let mut lists: Vec<&Vec<(u32, u16)>> = self.postings.get(t).into_iter().collect();
            if last && t.chars().count() >= 3 {
                lists.extend(self.postings.iter().filter(|(k, _)| k.len() > t.len() && k.starts_with(t.as_str())).take(64).map(|(_, v)| v));
            }
            let mut seen: HashMap<u32, f64> = HashMap::new();
            for pl in lists {
                let idf = ((n - pl.len() as f64 + 0.5) / (pl.len() as f64 + 0.5) + 1.0).ln();
                for &(d, f) in pl {
                    let dl = self.docs[d as usize].len as f64;
                    let f = f as f64;
                    let s = idf * f * (k1 + 1.0) / (f + k1 * (1.0 - b + b * dl / self.avg_len));
                    let e = seen.entry(d).or_insert(0.0);
                    if s > *e { *e = s; }
                }
            }
            for (d, s) in seen { let e = score.entry(d).or_insert((0, 0.0)); e.0 += 1; e.1 += s; }
        }
        let mut v: Vec<(u32, u32, f64)> = score.into_iter().map(|(d, (m, s))| (d, m, s)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal)).then(self.docs[b.0 as usize].ts.cmp(&self.docs[a.0 as usize].ts)).then(a.0.cmp(&b.0)));
        v.into_iter().take(limit).map(|(d, _, s)| { let m = &self.docs[d as usize]; Hit { id: m.id, kind: m.kind, community: m.community, score: s } }).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn doc(i: u8, title: &str, body: &str) -> Doc { Doc { id: EventId([i; 32]), kind: DocKind::Post, community: None, title: title.into(), body: body.into(), ts: i as u64 } }

    #[test]
    fn ranks_title_and_all_terms_first() {
        let ix = Index::build(vec![
            doc(1, "Gardening tips", "tomatoes need sun"),
            doc(2, "Rust async runtimes", "tokio and smol compared"),
            doc(3, "Weekly thread", "anything about rust goes, even gardening"),
            doc(4, "Privacy in Rust", "tor, async networking and rust"),
        ]);
        let h = ix.query("rust async", 10);
        assert_eq!(h.len(), 3);
        assert!(h[0].id == EventId([2; 32]) || h[0].id == EventId([4; 32]));
        assert_eq!(h.last().unwrap().id, EventId([3; 32]), "partial matches rank after full matches");
        assert_eq!(ix.query("garden", 10).len(), 2, "prefix match on last word");
        assert!(ix.query("", 10).is_empty());
        assert!(ix.query("zzz", 10).is_empty());
        assert_eq!(ix.query("ÜBER", 5).len(), 0);
    }

    #[test]
    fn bounded_on_hostile_input() {
        let big = "a1 ".repeat(100_000) + &"x".repeat(100_000);
        let ix = Index::build(vec![doc(1, &big, &big)]);
        assert!(ix.postings.len() <= 2);
        assert_eq!(ix.query("a1", 1).len(), 1);
    }
}
