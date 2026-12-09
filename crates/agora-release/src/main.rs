use anyhow::{bail, Result};
use std::path::PathBuf;

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keygen", out] => { println!("{}", agora_release::keygen(&PathBuf::from(out))?); }
        ["sign", dir, key] => { agora_release::sign_dir(&PathBuf::from(dir), &PathBuf::from(key))?; println!("signed {dir}"); }
        ["verify", dir, pubkey] => { let n = agora_release::verify_dir(&PathBuf::from(dir), pubkey)?; println!("OK: signature valid, {n} artifacts verified"); }
        _ => bail!("usage: agora-release keygen <secret-key-file> | sign <dist-dir> <secret-key-file> | verify <dist-dir> <pubkey-hex>"),
    }
    Ok(())
}
