//! Token buckets. Over Tor every client arrives from 127.0.0.1, so limits are
//! keyed by connection, by pubkey, and globally — never by IP.
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;
use std::time::Instant;

#[derive(Clone, Debug)]
pub struct Bucket { tokens: f64, last: Instant }

impl Bucket {
    pub fn full(cap: f64) -> Self { Self { tokens: cap, last: Instant::now() } }
    /// Refill at rate tokens/sec up to cap, then try to take one token.
    pub fn take(&mut self, rate: f64, cap: f64) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * rate).min(cap);
        self.last = now;
        if self.tokens >= 1.0 { self.tokens -= 1.0; true } else { false }
    }
}

pub struct Keyed<K> { map: Mutex<HashMap<K, Bucket>>, rate: f64, cap: f64 }

impl<K: Eq + Hash + Clone> Keyed<K> {
    pub fn per_minute(n: u32) -> Self { Self::new(n as f64 / 60.0, n.max(1) as f64) }
    pub fn per_hour(n: u32) -> Self { Self::new(n as f64 / 3600.0, n.max(1) as f64) }
    pub fn new(rate: f64, cap: f64) -> Self { Self { map: Mutex::new(HashMap::new()), rate, cap } }
    pub fn take(&self, k: &K) -> bool {
        let mut m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        if m.len() > 200_000 {
            // Drop idle (refilled) buckets to bound memory.
            let (rate, cap) = (self.rate, self.cap);
            m.retain(|_, b| { let mut c = b.clone(); c.take(rate, cap); c.tokens < cap - 1.0 });
        }
        let (rate, cap) = (self.rate, self.cap);
        m.entry(k.clone()).or_insert_with(|| Bucket::full(cap)).take(rate, cap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bucket_limits() {
        let k: Keyed<u8> = Keyed::per_minute(3);
        assert!(k.take(&1) && k.take(&1) && k.take(&1));
        assert!(!k.take(&1));
        assert!(k.take(&2));
    }
}
