//! Identity: one random master seed on the device, unlimited personas.
//!
//! Persona secret = HKDF-SHA256(ikm = seed, salt = "agora/persona/v1", info = index_be32),
//! rejected-and-retried (counter appended) in the ~2^-128 case of an invalid scalar.
//! Personas are unlinkable to anyone without the seed: HKDF outputs are
//! independent pseudorandom keys. No email, phone or name is ever involved.
use agora_proto::Keys;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

pub type Seed = Zeroizing<[u8; 32]>;

pub fn new_seed() -> Seed {
    let mut s = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, s.as_mut());
    s
}

pub fn persona_keys(seed: &[u8; 32], index: u32) -> Keys {
    let hk = Hkdf::<Sha256>::new(Some(b"agora/persona/v1"), seed);
    for ctr in 0u32.. {
        let mut okm = Zeroizing::new([0u8; 32]);
        let mut info = [0u8; 8];
        info[..4].copy_from_slice(&index.to_be_bytes());
        info[4..].copy_from_slice(&ctr.to_be_bytes());
        hk.expand(&info, okm.as_mut()).expect("32 bytes is a valid HKDF length");
        if let Some(k) = Keys::from_secret_bytes(&okm) { return k; }
    }
    unreachable!()
}

/// Random per-persona network isolation token (never derived from keys, never sent to relays).
pub fn isolation_token(prefix: &str) -> String {
    let mut b = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    format!("{prefix}-{}", hex::encode(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deterministic_and_distinct() {
        let s = new_seed();
        let a = persona_keys(&s, 0);
        assert_eq!(a.public(), persona_keys(&s, 0).public());
        assert_ne!(a.public(), persona_keys(&s, 1).public());
        assert_ne!(a.public(), persona_keys(&new_seed(), 0).public());
    }
}
