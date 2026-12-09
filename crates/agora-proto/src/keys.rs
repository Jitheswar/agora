//! Secp256k1 x-only keypairs (BIP-340). Secret material is zeroized on drop
//! by k256::schnorr::SigningKey.
use crate::hexbytes::PubKey;
use k256::schnorr::SigningKey;
use rand::rngs::OsRng;

#[derive(Clone)]
pub struct Keys {
    sk: SigningKey,
    pk: PubKey,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Keys({:?}, secret: <redacted>)", self.pk)
    }
}

impl Keys {
    pub fn generate() -> Self {
        // Rejection-sample: an invalid scalar (zero or >= n) has probability ~2^-128.
        loop {
            let mut b = zeroize::Zeroizing::new([0u8; 32]);
            rand::RngCore::fill_bytes(&mut OsRng, b.as_mut());
            if let Some(k) = Self::from_secret_bytes(&b) { return k; }
        }
    }
    /// Build from 32 secret bytes. Fails for zero / out-of-range scalars.
    pub fn from_secret_bytes(b: &[u8; 32]) -> Option<Self> {
        let fb = zeroize::Zeroizing::new(k256::FieldBytes::from(*b));
        SigningKey::from_bytes(&fb).ok().map(Self::from_signing_key)
    }
    fn from_signing_key(sk: SigningKey) -> Self {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&sk.verifying_key().to_bytes());
        Self { sk, pk: PubKey(pk) }
    }
    pub fn public(&self) -> PubKey { self.pk }
    /// Secret bytes, wrapped so they are wiped when dropped.
    pub fn secret_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        let mut out = zeroize::Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&self.sk.to_bytes());
        out
    }
    /// BIP-340 sign a 32-byte message with fresh auxiliary randomness.
    pub fn sign32(&self, msg: &[u8; 32]) -> [u8; 64] {
        let mut aux = [0u8; 32];
        rand::RngCore::fill_bytes(&mut OsRng, &mut aux);
        let sig = self.sk.sign_raw(msg, &aux).expect("sign_raw with 32-byte msg cannot fail");
        sig.to_bytes()
    }
}

/// Verify a BIP-340 signature. Never panics on malformed input.
pub fn verify32(pk: &PubKey, msg: &[u8; 32], sig: &[u8; 64]) -> bool {
    let Ok(vk) = k256::schnorr::VerifyingKey::from_bytes(&k256::FieldBytes::from(pk.0)) else { return false };
    let Ok(sig) = k256::schnorr::Signature::try_from(&sig[..]) else { return false };
    vk.verify_raw(msg, &sig).is_ok()
}
