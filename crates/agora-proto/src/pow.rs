//! NIP-13 proof of work.
//!
//! The nonce tag commits to a target: ["nonce", "<n>", "<target>"]. Effective
//! difficulty = min(leading zero bits of id, committed target), so a lucky
//! low-target event cannot claim more work than its author intended to spend.
use crate::event::{UnsignedEvent, Tag};
use crate::hexbytes::EventId;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub fn leading_zero_bits(id: &[u8; 32]) -> u32 {
    let mut n = 0;
    for b in id {
        if *b == 0 { n += 8; } else { n += b.leading_zeros(); break; }
    }
    n
}

/// Effective committed difficulty of an event's id given its tags.
pub fn difficulty(id: &EventId, tags: &[Tag]) -> u32 {
    let lz = leading_zero_bits(&id.0);
    let target = tags.iter()
        .find(|t| t[0] == "nonce" && t.len() >= 3)
        .and_then(|t| t[2].parse::<u32>().ok());
    match target { Some(t) => lz.min(t), None => 0 }
}

const MARK: &str = "\u{1}agora-nonce\u{1}";

/// Mine a nonce so the event id has >= difficulty leading zero bits.
/// Uses a SHA-256 midstate over the fixed prefix and all available cores.
/// Any existing nonce tag is replaced. Returns None if cancelled.
pub fn mine(mut ev: UnsignedEvent, difficulty: u32, cancel: Option<&AtomicBool>) -> Option<UnsignedEvent> {
    ev.tags.retain(|t| t[0] != "nonce");
    if difficulty == 0 { return Some(ev); }
    let dstr = difficulty.to_string();
    ev.tags.push(vec!["nonce".into(), MARK.into(), dstr.clone()]);
    let tags_json = serde_json::to_string(&ev.tags).ok()?;
    let mark_json = serde_json::to_string(MARK).ok()?;
    // The nonce tag is last, so its marker is the last occurrence.
    let pos = tags_json.rfind(&mark_json)?;
    let head = format!("[0,\"{}\",{},{},{}\"", ev.pubkey.to_hex(), ev.created_at, ev.kind, &tags_json[..pos]);
    let tail = format!("\"{},{}]", &tags_json[pos + mark_json.len()..], serde_json::to_string(&ev.content).ok()?);
    let mut mid = Sha256::new();
    mid.update(head.as_bytes());

    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(16) as u64;
    let found = AtomicU64::new(u64::MAX);
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        for t in 0..threads {
            let (mid, tail, found, done) = (mid.clone(), &tail, &found, &done);
            s.spawn(move || {
                let mut n = t;
                let mut buf = itoa_buf();
                loop {
                    if n % 4096 < threads {
                        if done.load(Ordering::Relaxed) || cancel.map_or(false, |c| c.load(Ordering::Relaxed)) { return; }
                    }
                    let ns = fmt_u64(n, &mut buf);
                    let mut h = mid.clone();
                    h.update(ns);
                    h.update(tail.as_bytes());
                    let id: [u8; 32] = h.finalize().into();
                    if leading_zero_bits(&id) >= difficulty {
                        found.fetch_min(n, Ordering::Relaxed);
                        done.store(true, Ordering::Relaxed);
                        return;
                    }
                    n += threads;
                }
            });
        }
    });
    let n = found.load(Ordering::Relaxed);
    if n == u64::MAX { return None; }
    let last = ev.tags.last_mut()?;
    last[1] = n.to_string();
    debug_assert!(leading_zero_bits(&ev.id().0) >= difficulty);
    Some(ev)
}

fn itoa_buf() -> [u8; 20] { [0u8; 20] }
fn fmt_u64(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = 20;
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 { break; }
    }
    &buf[i..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Keys;

    #[test]
    fn mine_and_check() {
        let k = Keys::generate();
        let ev = UnsignedEvent::new(k.public(), 1_700_000_000, 1, vec![vec!["t".into(), "x\"y".into()]], "body \"quoted\"");
        let mined = mine(ev, 14, None).unwrap();
        let id = mined.id();
        assert!(leading_zero_bits(&id.0) >= 14);
        assert!(difficulty(&id, &mined.tags) >= 14);
        let signed = mined.sign(&k).unwrap();
        signed.verify().unwrap();
        // committed target caps the claim
        assert_eq!(difficulty(&signed.id, &signed.tags), 14.min(leading_zero_bits(&signed.id.0)));
        assert_eq!(difficulty(&signed.id, &[]), 0);
    }

    #[test]
    fn lz_bits() {
        let mut a = [0xffu8; 32];
        assert_eq!(leading_zero_bits(&a), 0);
        a[0] = 0; a[1] = 0x0f;
        assert_eq!(leading_zero_bits(&a), 12);
        assert_eq!(leading_zero_bits(&[0; 32]), 256);
    }
}
