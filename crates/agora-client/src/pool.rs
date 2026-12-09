//! Relay pool with seamless failover.
//!
//! * One connection actor per (relay, isolation token); Tor circuits are thus
//!   separated per persona (publishing) and for anonymous reading.
//! * Every event a relay returns is signature-verified AND re-checked against
//!   the filter it was requested for; relays cannot forge, alter or inject.
//! * Publishing fans out to all relays concurrently; a single acceptance is
//!   success. Unreachable relays go to the persisted outbox and are retried.
//! * Queries fan out to all healthy relays and merge by event id, remembering
//!   which relays returned each event (used for repair and age quorum).
//! * Failing relays back off exponentially (capped); when every relay is in
//!   backoff, all are tried anyway so the client never stalls.
use agora_net::{ws, Transport};
use agora_proto::{ClientMessage, Event, EventId, Filter, RelayMessage};
use futures_util::{SinkExt, StreamExt};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use agora_net::ws::Message;

#[derive(Clone, Debug)]
pub struct PoolOpts { pub connect_timeout: Duration, pub op_timeout: Duration, pub max_backoff: Duration, pub max_events_per_query: usize }
impl Default for PoolOpts {
    fn default() -> Self { Self { connect_timeout: Duration::from_secs(45), op_timeout: Duration::from_secs(60), max_backoff: Duration::from_secs(300), max_events_per_query: 20_000 } }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayResult { Accepted(String), Rejected(String), Failed(String) }

#[derive(Debug, Default)]
struct Health { fails: u32, down_until: Option<Instant>, misbehaved: u32 }

enum Cmd {
    Publish(Box<Event>, oneshot::Sender<(bool, String)>),
    Query(Vec<Filter>, oneshot::Sender<Result<Vec<Event>, String>>),
}

pub struct Pool {
    transport: Arc<dyn Transport>,
    conns: tokio::sync::Mutex<HashMap<(String, String), mpsc::Sender<Cmd>>>,
    health: Mutex<HashMap<String, Health>>,
    pub opts: PoolOpts,
}

#[derive(Debug, Default)]
pub struct QueryResult {
    pub events: HashMap<EventId, (Event, BTreeSet<String>)>,
    pub answered: Vec<String>,
    pub failed: Vec<(String, String)>,
    /// Relays that returned forged/off-filter events.
    pub misbehaving: Vec<String>,
}

impl Pool {
    pub fn new(transport: Arc<dyn Transport>, opts: PoolOpts) -> Self {
        Self { transport, conns: tokio::sync::Mutex::new(HashMap::new()), health: Mutex::new(HashMap::new()), opts }
    }
    pub fn transport(&self) -> &Arc<dyn Transport> { &self.transport }

    fn usable(&self, relays: &[String]) -> Vec<String> {
        let h = self.health.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        let up: Vec<String> = relays.iter().filter(|r| h.get(*r).and_then(|x| x.down_until).is_none_or(|t| t <= now)).cloned().collect();
        if up.is_empty() { relays.to_vec() } else { up }
    }
    fn mark(&self, relay: &str, ok: bool) {
        let mut h = self.health.lock().unwrap_or_else(|p| p.into_inner());
        let e = h.entry(relay.to_string()).or_default();
        if ok { e.fails = 0; e.down_until = None; } else {
            e.fails = e.fails.saturating_add(1);
            let secs = (1u64 << e.fails.min(16)).min(self.opts.max_backoff.as_secs().max(1));
            e.down_until = Some(Instant::now() + Duration::from_secs(secs));
        }
    }
    fn misbehave(&self, relay: &str) {
        let mut h = self.health.lock().unwrap_or_else(|p| p.into_inner());
        h.entry(relay.to_string()).or_default().misbehaved += 1;
    }
    /// Forget backoff state (e.g. user pressed "retry now").
    pub fn reset_health(&self) { self.health.lock().unwrap_or_else(|p| p.into_inner()).clear(); }
    pub fn health_report(&self, relays: &[String]) -> Vec<(String, u32, bool, u32)> {
        let h = self.health.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        relays.iter().map(|r| { let x = h.get(r); (r.clone(), x.map_or(0, |x| x.fails), x.and_then(|x| x.down_until).is_some_and(|t| t > now), x.map_or(0, |x| x.misbehaved)) }).collect()
    }

    async fn conn(&self, relay: &str, iso: &str) -> Result<mpsc::Sender<Cmd>, String> {
        let key = (relay.to_string(), iso.to_string());
        {
            let m = self.conns.lock().await;
            if let Some(tx) = m.get(&key) { if !tx.is_closed() { return Ok(tx.clone()); } }
        }
        let fut = ws::connect(self.transport.as_ref(), relay, iso, agora_proto::limits::MAX_MESSAGE_BYTES);
        let w = tokio::time::timeout(self.opts.connect_timeout, fut).await.map_err(|_| "connect timeout".to_string())?.map_err(|e| e.to_string())?;
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(actor(w, rx, self.opts.max_events_per_query));
        self.conns.lock().await.insert(key, tx.clone());
        Ok(tx)
    }

    /// Drop all connections (e.g. on "new identity" / network change).
    pub async fn disconnect_all(&self) { self.conns.lock().await.clear(); }

    pub async fn publish_one(&self, relay: &str, ev: &Event, iso: &str) -> RelayResult {
        let r = async {
            let tx = self.conn(relay, iso).await?;
            let (otx, orx) = oneshot::channel();
            tx.send(Cmd::Publish(Box::new(ev.clone()), otx)).await.map_err(|_| "connection closed".to_string())?;
            tokio::time::timeout(self.opts.op_timeout, orx).await.map_err(|_| "timeout".to_string())?.map_err(|_| "connection lost".to_string())
        }.await;
        match r {
            Ok((true, m)) => { self.mark(relay, true); RelayResult::Accepted(m) }
            Ok((false, m)) => { self.mark(relay, true); RelayResult::Rejected(m) }
            Err(e) => { self.mark(relay, false); RelayResult::Failed(e) }
        }
    }

    pub async fn publish(&self, ev: &Event, iso: &str, relays: &[String]) -> Vec<(String, RelayResult)> {
        let futs = relays.iter().map(|r| async move { (r.clone(), self.publish_one(r, ev, iso).await) });
        futures_util::future::join_all(futs).await
    }

    pub async fn query(&self, filters: Vec<Filter>, iso: &str, relays: &[String]) -> QueryResult {
        let targets = self.usable(relays);
        let futs = targets.iter().map(|r| {
            let filters = filters.clone();
            async move {
                let res = async {
                    let tx = self.conn(r, iso).await?;
                    let (otx, orx) = oneshot::channel();
                    tx.send(Cmd::Query(filters, otx)).await.map_err(|_| "connection closed".to_string())?;
                    tokio::time::timeout(self.opts.op_timeout, orx).await.map_err(|_| "timeout".to_string())?.map_err(|_| "connection lost".to_string())?
                }.await;
                (r.clone(), res)
            }
        });
        let mut out = QueryResult::default();
        for (relay, res) in futures_util::future::join_all(futs).await {
            match res {
                Ok(evs) => {
                    self.mark(&relay, true);
                    out.answered.push(relay.clone());
                    let mut bad = false;
                    for ev in evs {
                        if ev.verify().is_err() || !filters.iter().any(|f| f.matches(&ev)) { bad = true; continue; }
                        out.events.entry(ev.id).or_insert_with(|| (ev.clone(), BTreeSet::new())).1.insert(relay.clone());
                    }
                    if bad { self.misbehave(&relay); out.misbehaving.push(relay); }
                }
                Err(e) => { self.mark(&relay, false); out.failed.push((relay, e)); }
            }
        }
        out
    }
}

async fn actor(w: ws::Ws, mut rx: mpsc::Receiver<Cmd>, max_events: usize) {
    let (mut sink, mut stream) = w.split();
    let mut pending_ok: HashMap<EventId, oneshot::Sender<(bool, String)>> = HashMap::new();
    type Pending = (Vec<Event>, oneshot::Sender<Result<Vec<Event>, String>>);
    let mut pending_q: HashMap<String, Pending> = HashMap::new();
    let mut n: u64 = 0;
    loop {
        tokio::select! {
            cmd = rx.recv() => {
                let Some(cmd) = cmd else { break };
                let msg = match cmd {
                    Cmd::Publish(ev, tx) => { let m = ClientMessage::Event(ev.clone()).to_json(); pending_ok.insert(ev.id, tx); m }
                    Cmd::Query(filters, tx) => {
                        n += 1;
                        let sid = format!("q{n}");
                        let m = ClientMessage::Req { sub_id: sid.clone(), filters }.to_json();
                        pending_q.insert(sid, (Vec::new(), tx));
                        m
                    }
                };
                if sink.send(Message::Text(msg)).await.is_err() { break; }
            }
            msg = stream.next() => {
                let text = match msg {
                    Some(Ok(Message::Text(t))) => t,
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                    Some(Ok(Message::Binary(_))) => continue,
                    _ => break,
                };
                let Ok(m) = RelayMessage::parse(&text) else { continue };
                match m {
                    RelayMessage::Event { sub_id, event } => {
                        if let Some((v, _)) = pending_q.get_mut(&sub_id) { if v.len() < max_events { v.push(*event); } }
                    }
                    RelayMessage::Eose(sid) => {
                        if let Some((v, tx)) = pending_q.remove(&sid) {
                            let _ = tx.send(Ok(v));
                            if sink.send(Message::Text(ClientMessage::Close(sid).to_json())).await.is_err() { break; }
                        }
                    }
                    RelayMessage::Closed { sub_id, message } => {
                        if let Some((_, tx)) = pending_q.remove(&sub_id) { let _ = tx.send(Err(message)); }
                    }
                    RelayMessage::Ok { id, accepted, message } => {
                        if let Some(tx) = pending_ok.remove(&id) { let _ = tx.send((accepted, message)); }
                    }
                    RelayMessage::Notice(_) => {}
                }
            }
        }
    }
    // Dropping pending senders signals "connection lost" to waiters.
}
