//! SQLite storage (WAL). One writer connection, a small pool of readers, and a
//! progress-handler deadline on every query so no REQ can pin a CPU.
use agora_proto::{Event, EventId, Filter, PubKey};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub struct Db {
    writer: Mutex<Connection>,
    readers: Vec<(Mutex<Connection>, Arc<AtomicU64>)>,
    next: AtomicUsize,
    epoch: Instant,
}

const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS events(id BLOB PRIMARY KEY, pubkey BLOB NOT NULL, kind INTEGER NOT NULL, created_at INTEGER NOT NULL,
  received_at INTEGER NOT NULL, json TEXT NOT NULL, deleted INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ev_kind_time ON events(kind, created_at);
CREATE INDEX IF NOT EXISTS ev_pk_time ON events(pubkey, created_at);
CREATE INDEX IF NOT EXISTS ev_time ON events(created_at);
CREATE TABLE IF NOT EXISTS tags(event_id BLOB NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS tags_nv ON tags(name, value, event_id);
CREATE INDEX IF NOT EXISTS tags_ev ON tags(event_id);
CREATE TABLE IF NOT EXISTS pubkeys(pubkey BLOB PRIMARY KEY, first_received INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS banned_pubkeys(pubkey BLOB PRIMARY KEY, reason TEXT, at INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS blocked_events(id BLOB PRIMARY KEY, reason TEXT, at INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS denied_communities(id BLOB PRIMARY KEY, reason TEXT, at INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS content_hashes(hash BLOB PRIMARY KEY, first_pubkey BLOB, first_at INTEGER, copies INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS blobs(sha256 TEXT PRIMARY KEY, size INTEGER, mime TEXT, uploaded_at INTEGER, uploader BLOB) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS blocked_blobs(sha256 TEXT PRIMARY KEY, reason TEXT, at INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hashlist_exact(sha256 TEXT PRIMARY KEY, source TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hashlist_phash(phash INTEGER NOT NULL, source TEXT);
CREATE TABLE IF NOT EXISTS screening_hits(at INTEGER, kind TEXT);
";

#[derive(Debug, PartialEq, Eq)]
pub enum Insert { Stored, Duplicate }

fn open(path: &Path) -> rusqlite::Result<Connection> {
    let c = Connection::open(path)?;
    c.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(c)
}

impl Db {
    pub fn open(dir: &Path) -> anyhow::Result<Arc<Self>> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("relay.sqlite3");
        let w = open(&path)?;
        w.execute_batch(SCHEMA)?;
        let epoch = Instant::now();
        let mut readers = Vec::new();
        for _ in 0..4 {
            let mut r = open(&path)?;
            let deadline = Arc::new(AtomicU64::new(u64::MAX));
            let d = deadline.clone();
            r.progress_handler(2000, Some(move || epoch.elapsed().as_millis() as u64 > d.load(Ordering::Relaxed)))?;
            readers.push((Mutex::new(r), deadline));
        }
        Ok(Arc::new(Self { writer: Mutex::new(w), readers, next: AtomicUsize::new(0), epoch }))
    }

    pub fn with_writer<T>(&self, f: impl FnOnce(&mut Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        let mut c = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut c)
    }

    /// Run a read-only closure with a deadline (query aborted when exceeded).
    pub fn with_reader<T>(&self, timeout_ms: u64, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        let i = self.next.fetch_add(1, Ordering::Relaxed) % self.readers.len();
        let (c, d) = &self.readers[i];
        let c = c.lock().unwrap_or_else(|p| p.into_inner());
        d.store(self.epoch.elapsed().as_millis() as u64 + timeout_ms, Ordering::Relaxed);
        let r = f(&c);
        d.store(u64::MAX, Ordering::Relaxed);
        r
    }

    pub fn first_received(&self, pk: &PubKey) -> rusqlite::Result<Option<u64>> {
        self.with_reader(1000, |c| c.query_row("SELECT first_received FROM pubkeys WHERE pubkey=?", [&pk.0[..]], |r| r.get::<_, i64>(0)).optional().map(|o| o.map(|v| v as u64)))
    }
    pub fn is_banned(&self, pk: &PubKey) -> rusqlite::Result<bool> {
        self.with_reader(1000, |c| c.query_row("SELECT 1 FROM banned_pubkeys WHERE pubkey=?", [&pk.0[..]], |_| Ok(())).optional().map(|o| o.is_some()))
    }
    pub fn is_blocked_event(&self, id: &EventId) -> rusqlite::Result<bool> {
        self.with_reader(1000, |c| c.query_row("SELECT 1 FROM blocked_events WHERE id=?", [&id.0[..]], |_| Ok(())).optional().map(|o| o.is_some()))
    }
    pub fn is_denied_community(&self, id: &EventId) -> rusqlite::Result<bool> {
        self.with_reader(1000, |c| c.query_row("SELECT 1 FROM denied_communities WHERE id=?", [&id.0[..]], |_| Ok(())).optional().map(|o| o.is_some()))
    }

    /// Record a content hash; returns how many DIFFERENT keys already posted it within 24h.
    pub fn note_content(&self, hash: &[u8; 32], pk: &PubKey, now: u64) -> rusqlite::Result<u32> {
        self.with_writer(|c| {
            let row: Option<(Vec<u8>, i64, i64)> = c.query_row("SELECT first_pubkey, first_at, copies FROM content_hashes WHERE hash=?", [&hash[..]], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
            match row {
                Some((first, at, copies)) if (at as u64) + 86_400 > now => {
                    if first == pk.0 { return Ok(0); }
                    c.execute("UPDATE content_hashes SET copies=copies+1 WHERE hash=?", [&hash[..]])?;
                    Ok((copies.max(1) - 1) as u32) // copies by other keys so far
                }
                _ => {
                    c.execute("INSERT OR REPLACE INTO content_hashes(hash, first_pubkey, first_at, copies) VALUES(?,?,?,1)", params![&hash[..], &pk.0[..], now as i64])?;
                    Ok(0)
                }
            }
        })
    }

    pub fn insert(&self, ev: &Event, now: u64) -> rusqlite::Result<Insert> {
        self.with_writer(|c| {
            let tx = c.transaction()?;
            let n = tx.execute("INSERT OR IGNORE INTO events(id,pubkey,kind,created_at,received_at,json) VALUES(?,?,?,?,?,?)",
                params![&ev.id.0[..], &ev.pubkey.0[..], ev.kind as i64, ev.created_at as i64, now as i64, ev.to_json()])?;
            if n == 0 { return Ok(Insert::Duplicate); }
            {
                let mut st = tx.prepare_cached("INSERT INTO tags(event_id,name,value) VALUES(?,?,?)")?;
                for t in &ev.tags {
                    if t[0].len() == 1 && t[0].as_bytes()[0].is_ascii_alphabetic() {
                        if let Some(v) = t.get(1) { st.execute(params![&ev.id.0[..], &t[0], v])?; }
                    }
                }
            }
            tx.execute("INSERT OR IGNORE INTO pubkeys(pubkey, first_received) VALUES(?,?)", params![&ev.pubkey.0[..], now as i64])?;
            if ev.kind == agora_proto::kinds::DELETION {
                for id in agora_proto::model::deletion_targets(ev) {
                    tx.execute("UPDATE events SET deleted=1 WHERE id=? AND pubkey=?", params![&id.0[..], &ev.pubkey.0[..]])?;
                }
            }
            tx.commit()?;
            Ok(Insert::Stored)
        })
    }

    pub fn query(&self, filters: &[Filter], default_limit: u32, timeout_ms: u64) -> rusqlite::Result<Vec<String>> {
        let mut out: Vec<(i64, Vec<u8>, String)> = Vec::new();
        for f in filters {
            let mut sql = String::from("SELECT e.created_at, e.id, e.json FROM events e WHERE e.deleted=0 \
                AND NOT EXISTS(SELECT 1 FROM banned_pubkeys b WHERE b.pubkey=e.pubkey) AND NOT EXISTS(SELECT 1 FROM blocked_events x WHERE x.id=e.id)");
            let mut args: Vec<rusqlite::types::Value> = Vec::new();
            let mut list = |sql: &mut String, col: &str, vals: Vec<rusqlite::types::Value>| {
                if vals.is_empty() { sql.push_str(" AND 0"); return; }
                sql.push_str(&format!(" AND {col} IN ({})", vec!["?"; vals.len()].join(",")));
                args.extend(vals);
            };
            if let Some(ids) = &f.ids { list(&mut sql, "e.id", ids.iter().map(|i| i.0.to_vec().into()).collect()); }
            if let Some(a) = &f.authors { list(&mut sql, "e.pubkey", a.iter().map(|i| i.0.to_vec().into()).collect()); }
            if let Some(k) = &f.kinds { list(&mut sql, "e.kind", k.iter().map(|i| (*i as i64).into()).collect()); }
            if let Some(s) = f.since { sql.push_str(" AND e.created_at >= ?"); args.push((s.min(i64::MAX as u64) as i64).into()); }
            if let Some(u) = f.until { sql.push_str(" AND e.created_at <= ?"); args.push((u.min(i64::MAX as u64) as i64).into()); }
            for (c, vals) in &f.tags {
                if vals.is_empty() { sql.push_str(" AND 0"); continue; }
                sql.push_str(&format!(" AND EXISTS(SELECT 1 FROM tags t WHERE t.event_id=e.id AND t.name=? AND t.value IN ({}))", vec!["?"; vals.len()].join(",")));
                args.push(c.to_string().into());
                args.extend(vals.iter().map(|v| v.clone().into()));
            }
            let limit = f.limit.unwrap_or(default_limit).min(agora_proto::limits::MAX_LIMIT);
            sql.push_str(" ORDER BY e.created_at DESC LIMIT ?");
            args.push((limit as i64).into());
            let rows = self.with_reader(timeout_ms, |c| {
                let mut st = c.prepare(&sql)?;
                let rows = st.query_map(params_from_iter(args.iter()), |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, String>(2)?)))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })?;
            out.extend(rows);
        }
        out.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        out.dedup_by(|a, b| a.1 == b.1);
        Ok(out.into_iter().map(|x| x.2).collect())
    }

    // ---- operator controls
    pub fn ban_pubkey(&self, pk: &PubKey, reason: &str, now: u64) -> rusqlite::Result<()> {
        self.with_writer(|c| c.execute("INSERT OR REPLACE INTO banned_pubkeys VALUES(?,?,?)", params![&pk.0[..], reason, now as i64]).map(|_| ()))
    }
    pub fn unban_pubkey(&self, pk: &PubKey) -> rusqlite::Result<()> {
        self.with_writer(|c| c.execute("DELETE FROM banned_pubkeys WHERE pubkey=?", [&pk.0[..]]).map(|_| ()))
    }
    pub fn block_event(&self, id: &EventId, reason: &str, now: u64) -> rusqlite::Result<()> {
        self.with_writer(|c| c.execute("INSERT OR REPLACE INTO blocked_events VALUES(?,?,?)", params![&id.0[..], reason, now as i64]).map(|_| ()))
    }
    pub fn deny_community(&self, id: &EventId, reason: &str, now: u64) -> rusqlite::Result<()> {
        self.with_writer(|c| c.execute("INSERT OR REPLACE INTO denied_communities VALUES(?,?,?)", params![&id.0[..], reason, now as i64]).map(|_| ()))
    }
    pub fn allow_community(&self, id: &EventId) -> rusqlite::Result<()> {
        self.with_writer(|c| c.execute("DELETE FROM denied_communities WHERE id=?", [&id.0[..]]).map(|_| ()))
    }
    pub fn stats(&self) -> rusqlite::Result<serde_json::Value> {
        self.with_reader(5000, |c| {
            let n = |q: &str| c.query_row(q, [], |r| r.get::<_, i64>(0));
            Ok(serde_json::json!({
                "events": n("SELECT count(*) FROM events WHERE deleted=0")?,
                "pubkeys": n("SELECT count(*) FROM pubkeys")?,
                "banned_pubkeys": n("SELECT count(*) FROM banned_pubkeys")?,
                "blocked_events": n("SELECT count(*) FROM blocked_events")?,
                "denied_communities": n("SELECT count(*) FROM denied_communities")?,
                "blobs": n("SELECT count(*) FROM blobs")?,
                "blocked_blobs": n("SELECT count(*) FROM blocked_blobs")?,
                "hashlist_exact": n("SELECT count(*) FROM hashlist_exact")?,
                "hashlist_phash": n("SELECT count(*) FROM hashlist_phash")?,
                "screening_hits": n("SELECT count(*) FROM screening_hits")?,
            }))
        })
    }
}
