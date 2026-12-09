//! NIP-01 WebSocket relay endpoint.
use crate::ratelimit::Bucket;
use crate::AppState;
use agora_proto::{ClientMessage, Event, Filter, RelayMessage};
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const IDLE: Duration = Duration::from_secs(600);

pub async fn handle(socket: WebSocket, st: AppState) {
    st.conns.fetch_add(1, Ordering::Relaxed);
    let _guard = ConnGuard(st.clone());
    let (mut tx, mut rx) = socket.split();
    let mut live = st.live.subscribe();
    let mut subs: HashMap<String, Vec<Filter>> = HashMap::new();
    let lim = st.policy.cfg.limits.clone();
    let mut ev_bucket = Bucket::full(lim.conn_events_per_min as f64);
    let mut req_bucket = Bucket::full(lim.conn_reqs_per_min as f64);
    let (ev_rate, req_rate) = (lim.conn_events_per_min as f64 / 60.0, lim.conn_reqs_per_min as f64 / 60.0);

    loop {
        let msg = tokio::select! {
            m = tokio::time::timeout(IDLE, rx.next()) => match m { Ok(Some(Ok(m))) => m, _ => break },
            ev = live.recv() => {
                match ev {
                    Ok(ev) => {
                        for (sid, fs) in &subs {
                            if fs.iter().any(|f| f.matches(&ev)) {
                                let m = RelayMessage::Event { sub_id: sid.clone(), event: Box::new((*ev).clone()) };
                                if tx.send(Message::Text(m.to_json())).await.is_err() { return; }
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => return,
                }
                continue;
            }
        };
        let text = match msg {
            Message::Text(t) => t,
            Message::Close(_) => break,
            Message::Binary(_) => { let _ = tx.send(Message::Text(RelayMessage::Notice("binary frames not supported".into()).to_json())).await; continue; }
            _ => continue,
        };
        let reply: Vec<RelayMessage> = match ClientMessage::parse(&text) {
            Err(e) => vec![RelayMessage::Notice(format!("invalid: {}", e.0.chars().take(200).collect::<String>()))],
            Ok(ClientMessage::Event(ev)) => {
                let id = ev.id;
                if !ev_bucket.take(ev_rate, lim.conn_events_per_min as f64) {
                    vec![RelayMessage::Ok { id, accepted: false, message: "rate-limited: too many events on this connection".into() }]
                } else {
                    let p = st.policy.clone();
                    let ev2 = ev.clone();
                    let out = tokio::task::spawn_blocking(move || p.ingest(&ev2, agora_proto::model::unix_now())).await;
                    match out {
                        Ok(o) => {
                            if o.stored { let _ = st.live.send(Arc::new(*ev)); }
                            vec![RelayMessage::Ok { id, accepted: o.accepted, message: o.message }]
                        }
                        Err(_) => vec![RelayMessage::Ok { id, accepted: false, message: "error: internal".into() }],
                    }
                }
            }
            Ok(ClientMessage::Req { sub_id, filters }) => {
                if !req_bucket.take(req_rate, lim.conn_reqs_per_min as f64) {
                    vec![RelayMessage::Closed { sub_id, message: "rate-limited: too many requests".into() }]
                } else if !subs.contains_key(&sub_id) && subs.len() >= lim.max_subs_per_conn {
                    vec![RelayMessage::Closed { sub_id, message: "error: too many subscriptions".into() }]
                } else {
                    let db = st.policy.db.clone();
                    let fs = filters.clone();
                    let (dl, to) = (lim.default_limit, lim.query_timeout_ms);
                    match tokio::task::spawn_blocking(move || db.query(&fs, dl, to)).await {
                        Ok(Ok(rows)) => {
                            let mut v: Vec<RelayMessage> = rows.into_iter().filter_map(|j| Event::from_json(&j).ok())
                                .map(|e| RelayMessage::Event { sub_id: sub_id.clone(), event: Box::new(e) }).collect();
                            v.push(RelayMessage::Eose(sub_id.clone()));
                            subs.insert(sub_id, filters);
                            v
                        }
                        _ => vec![RelayMessage::Closed { sub_id, message: "error: query failed or timed out".into() }],
                    }
                }
            }
            Ok(ClientMessage::Close(sid)) => { subs.remove(&sid); vec![] }
        };
        for m in reply {
            if tx.send(Message::Text(m.to_json())).await.is_err() { return; }
        }
    }
}

struct ConnGuard(AppState);
impl Drop for ConnGuard {
    fn drop(&mut self) { self.0.conns.fetch_sub(1, Ordering::Relaxed); }
}
