//! NIP-01 wire messages. Parsers enforce size limits before touching JSON.
use crate::event::Event;
use crate::filter::Filter;
use crate::hexbytes::EventId;
use crate::limits::*;
use serde_json::{json, Value};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid message: {0}")]
pub struct MsgError(pub String);

fn e(s: impl Into<String>) -> MsgError { MsgError(s.into()) }

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientMessage {
    Event(Box<Event>),
    Req { sub_id: String, filters: Vec<Filter> },
    Close(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayMessage {
    Event { sub_id: String, event: Box<Event> },
    Ok { id: EventId, accepted: bool, message: String },
    Eose(String),
    Closed { sub_id: String, message: String },
    Notice(String),
}

fn parse_array(s: &str) -> Result<Vec<Value>, MsgError> {
    if s.len() > MAX_MESSAGE_BYTES { return Err(e("message too large")); }
    let v: Value = serde_json::from_str(s).map_err(|x| e(x.to_string()))?;
    match v { Value::Array(a) if !a.is_empty() => Ok(a), _ => Err(e("expected non-empty array")) }
}

fn sub_id(v: Option<&Value>) -> Result<String, MsgError> {
    let s = v.and_then(Value::as_str).ok_or_else(|| e("missing subscription id"))?;
    if s.is_empty() || s.len() > MAX_SUB_ID_BYTES { return Err(e("bad subscription id")); }
    Ok(s.to_string())
}

impl ClientMessage {
    pub fn parse(s: &str) -> Result<Self, MsgError> {
        let mut a = parse_array(s)?;
        let tag = a[0].as_str().ok_or_else(|| e("bad type"))?.to_string();
        match tag.as_str() {
            "EVENT" if a.len() == 2 => Ok(Self::Event(Box::new(Event::from_value(a.swap_remove(1)).map_err(|x| e(x.to_string()))?))),
            "REQ" if a.len() >= 3 => {
                let sid = sub_id(a.get(1))?;
                if a.len() - 2 > MAX_FILTERS_PER_REQ { return Err(e("too many filters")); }
                let filters = a[2..].iter().map(Filter::from_value).collect::<Result<_, _>>().map_err(|x| e(x.to_string()))?;
                Ok(Self::Req { sub_id: sid, filters })
            }
            "CLOSE" if a.len() == 2 => Ok(Self::Close(sub_id(a.get(1))?)),
            _ => Err(e("unknown or malformed message")),
        }
    }
    pub fn to_json(&self) -> String {
        match self {
            Self::Event(ev) => json!(["EVENT", ev]).to_string(),
            Self::Req { sub_id, filters } => {
                let mut v = vec![json!("REQ"), json!(sub_id)];
                v.extend(filters.iter().map(Filter::to_value));
                Value::Array(v).to_string()
            }
            Self::Close(s) => json!(["CLOSE", s]).to_string(),
        }
    }
}

impl RelayMessage {
    pub fn parse(s: &str) -> Result<Self, MsgError> {
        let mut a = parse_array(s)?;
        let tag = a[0].as_str().ok_or_else(|| e("bad type"))?.to_string();
        let st = |v: Option<&Value>| v.and_then(Value::as_str).map(|s| s.chars().take(1024).collect::<String>()).ok_or_else(|| e("expected string"));
        match tag.as_str() {
            "EVENT" if a.len() == 3 => {
                let sid = sub_id(a.get(1))?;
                let ev = Event::from_value(a.swap_remove(2)).map_err(|x| e(x.to_string()))?;
                Ok(Self::Event { sub_id: sid, event: Box::new(ev) })
            }
            "OK" if a.len() == 4 => Ok(Self::Ok {
                id: a[1].as_str().and_then(EventId::from_hex).ok_or_else(|| e("bad id"))?,
                accepted: a[2].as_bool().ok_or_else(|| e("bad bool"))?,
                message: st(a.get(3))?,
            }),
            "EOSE" if a.len() == 2 => Ok(Self::Eose(sub_id(a.get(1))?)),
            "CLOSED" if a.len() == 3 => Ok(Self::Closed { sub_id: sub_id(a.get(1))?, message: st(a.get(2))? }),
            "NOTICE" if a.len() == 2 => Ok(Self::Notice(st(a.get(1))?)),
            _ => Err(e("unknown or malformed message")),
        }
    }
    pub fn to_json(&self) -> String {
        match self {
            Self::Event { sub_id, event } => json!(["EVENT", sub_id, event]).to_string(),
            Self::Ok { id, accepted, message } => json!(["OK", id.to_hex(), accepted, message]).to_string(),
            Self::Eose(s) => json!(["EOSE", s]).to_string(),
            Self::Closed { sub_id, message } => json!(["CLOSED", sub_id, message]).to_string(),
            Self::Notice(m) => json!(["NOTICE", m]).to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Keys, UnsignedEvent};
    #[test]
    fn roundtrips() {
        let k = Keys::generate();
        let ev = UnsignedEvent::new(k.public(), 1, 11, vec![], "x").sign(&k).unwrap();
        for m in [
            ClientMessage::Event(Box::new(ev.clone())),
            ClientMessage::Req { sub_id: "s".into(), filters: vec![Filter::new().kinds([11])] },
            ClientMessage::Close("s".into()),
        ] { assert_eq!(ClientMessage::parse(&m.to_json()).unwrap(), m); }
        for m in [
            RelayMessage::Event { sub_id: "s".into(), event: Box::new(ev.clone()) },
            RelayMessage::Ok { id: ev.id, accepted: false, message: "pow: need 20".into() },
            RelayMessage::Eose("s".into()),
            RelayMessage::Closed { sub_id: "s".into(), message: "m".into() },
            RelayMessage::Notice("n".into()),
        ] { assert_eq!(RelayMessage::parse(&m.to_json()).unwrap(), m); }
        assert!(ClientMessage::parse("[]").is_err());
        assert!(ClientMessage::parse("[\"REQ\",\"s\"]").is_err());
    }
}
