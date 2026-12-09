//! Release signing.
//!
//! dist/SHA256SUMS      "<sha256-hex>  <file name>" per artifact, sorted by name
//! dist/SHA256SUMS.sig  "agora-release-sig-v1 <ed25519 signature hex>"
//! The signature covers the domain-separated manifest bytes, so verifying one
//! small file authenticates every artifact. The release public key is published
//! in docs/RELEASES.md and pinned by updaters.
use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::path::Path;

const DOMAIN: &[u8] = b"agora-release-sig-v1\n";

pub fn keygen(secret_out: &Path) -> Result<String> {
    if secret_out.exists() { bail!("{} exists; refusing to overwrite a signing key", secret_out.display()); }
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, seed.as_mut());
    let sk = SigningKey::from_bytes(&seed);
    let hexsk = zeroize::Zeroizing::new(hex::encode(sk.to_bytes()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(secret_out)?;
        f.write_all(hexsk.as_bytes())?;
    }
    #[cfg(not(unix))]
    std::fs::write(secret_out, hexsk.as_bytes())?;
    Ok(hex::encode(sk.verifying_key().to_bytes()))
}

fn load_sk(p: &Path) -> Result<SigningKey> {
    let s = zeroize::Zeroizing::new(std::fs::read_to_string(p).context("reading signing key")?);
    let mut b = zeroize::Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(s.trim(), b.as_mut()).context("bad key file")?;
    Ok(SigningKey::from_bytes(&b))
}

pub fn manifest(dir: &Path) -> Result<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)?.filter_map(|e| e.ok()).filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n != "SHA256SUMS" && n != "SHA256SUMS.sig").collect();
    names.sort();
    let mut out = String::new();
    for n in names {
        let h = Sha256::digest(std::fs::read(dir.join(&n))?);
        out.push_str(&format!("{}  {}\n", hex::encode(h), n));
    }
    Ok(out)
}

pub fn sign_dir(dir: &Path, key: &Path) -> Result<()> {
    let sk = load_sk(key)?;
    let m = manifest(dir)?;
    if m.is_empty() { bail!("nothing to sign in {}", dir.display()); }
    let sig = sk.sign(&[DOMAIN, m.as_bytes()].concat());
    std::fs::write(dir.join("SHA256SUMS"), &m)?;
    std::fs::write(dir.join("SHA256SUMS.sig"), format!("agora-release-sig-v1 {}\n", hex::encode(sig.to_bytes())))?;
    Ok(())
}

/// Verify signature AND that every listed file matches, and that no unlisted file is present.
pub fn verify_dir(dir: &Path, pubkey_hex: &str) -> Result<usize> {
    let mut pk = [0u8; 32];
    hex::decode_to_slice(pubkey_hex.trim(), &mut pk).context("bad public key")?;
    let vk = VerifyingKey::from_bytes(&pk).context("bad public key")?;
    let m = std::fs::read_to_string(dir.join("SHA256SUMS")).context("missing SHA256SUMS")?;
    let s = std::fs::read_to_string(dir.join("SHA256SUMS.sig")).context("missing SHA256SUMS.sig")?;
    let sig_hex = s.trim().strip_prefix("agora-release-sig-v1 ").context("bad signature file")?;
    let mut sb = [0u8; 64];
    hex::decode_to_slice(sig_hex, &mut sb).context("bad signature")?;
    vk.verify(&[DOMAIN, m.as_bytes()].concat(), &Signature::from_bytes(&sb)).context("SIGNATURE INVALID")?;
    let actual = manifest(dir)?;
    if actual != m { bail!("artifacts do not match the signed manifest"); }
    Ok(m.lines().count())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sign_verify_tamper() {
        let d = tempfile::tempdir().unwrap();
        let dist = d.path().join("dist");
        std::fs::create_dir(&dist).unwrap();
        std::fs::write(dist.join("agora"), b"binary-a").unwrap();
        std::fs::write(dist.join("agora-relay"), b"binary-b").unwrap();
        let pk = keygen(&d.path().join("key")).unwrap();
        assert!(keygen(&d.path().join("key")).is_err(), "never overwrite keys");
        sign_dir(&dist, &d.path().join("key")).unwrap();
        assert_eq!(verify_dir(&dist, &pk).unwrap(), 2);
        let other = keygen(&d.path().join("key2")).unwrap();
        assert!(verify_dir(&dist, &other).is_err(), "wrong key");
        std::fs::write(dist.join("agora"), b"binary-A").unwrap();
        assert!(verify_dir(&dist, &pk).is_err(), "tampered binary");
        std::fs::write(dist.join("agora"), b"binary-a").unwrap();
        std::fs::write(dist.join("extra"), b"x").unwrap();
        assert!(verify_dir(&dist, &pk).is_err(), "unlisted file");
        std::fs::remove_file(dist.join("extra")).unwrap();
        let m = std::fs::read_to_string(dist.join("SHA256SUMS")).unwrap().replace("agora-relay", "agora-relaz");
        std::fs::write(dist.join("SHA256SUMS"), m).unwrap();
        assert!(verify_dir(&dist, &pk).is_err(), "tampered manifest");
    }
}
