//! Illegal-content screening hooks for operators.
//!
//! * hash-list directory: operator-supplied lists (*.sha256 exact hashes,
//!   *.phash perceptual hashes) are imported at start and every 10 minutes, so a
//!   list provider's feed can simply be dropped into a directory;
//! * screening command: an optional local program consulted for every upload.
//!   It runs with no special privileges, gets the (already sanitized) blob on
//!   stdin, and decides by exit code. It fails closed by default.
//!
//! Screening runs on the relay only. Lists and verdicts never reach clients.
use crate::config::Media;
use crate::db::Db;
use std::path::Path;
use std::time::Duration;

/// Parse one hash-list file body. Invalid lines are ignored.
pub fn parse_list(name: &str, body: &str) -> (Vec<String>, Vec<u64>) {
    let (mut exact, mut ph) = (Vec::new(), Vec::new());
    for l in body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if name.ends_with(".sha256") && agora_proto::EventId::from_hex(l).is_some() { exact.push(l.to_string()); }
        if name.ends_with(".phash") && l.len() == 16 { if let Ok(v) = u64::from_str_radix(l, 16) { ph.push(v); } }
    }
    (exact, ph)
}

/// Import every *.sha256 / *.phash file in dir. Returns how many new entries were added.
pub fn import_dir(db: &Db, dir: &Path) -> anyhow::Result<usize> {
    let mut n = 0;
    for e in std::fs::read_dir(dir)?.flatten() {
        let p = e.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
        if !(name.ends_with(".sha256") || name.ends_with(".phash")) { continue; }
        if e.metadata().map(|m| m.len() > 512 << 20).unwrap_or(true) { continue; }
        let body = std::fs::read_to_string(&p)?;
        let (exact, ph) = parse_list(&name, &body);
        n += db.import_hashes(&exact, &ph, &name)?;
    }
    Ok(n)
}

/// Run the operator's screening command. true = allowed.
pub async fn run_hook(cfg: &Media, body: &[u8], sha256: &str, mime: &str, phash: Option<u64>) -> bool {
    let Some((prog, args)) = cfg.screen_command.split_first() else { return true };
    let fail = !cfg.screen_fail_closed;
    let mut cmd = tokio::process::Command::new(prog);
    cmd.args(args).env_clear().env("AGORA_SHA256", sha256).env("AGORA_MIME", mime).env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).kill_on_drop(true);
    if let Some(p) = phash { cmd.env("AGORA_PHASH", format!("{p:016x}")); }
    let Ok(mut child) = cmd.spawn() else { return fail };
    let run = async {
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(body).await; // a hook may decide without reading everything
        }
        child.wait().await
    };
    match tokio::time::timeout(Duration::from_secs(cfg.screen_timeout_secs.max(1)), run).await {
        Ok(Ok(st)) => match st.code() { Some(0) => true, Some(1) => false, _ => fail },
        _ => fail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_lists() {
        let (e, p) = parse_list("a.sha256", &format!("# comment\n{}\nnot-a-hash\n", "ab".repeat(32)));
        assert_eq!((e.len(), p.len()), (1, 0));
        let (e, p) = parse_list("b.phash", "00ff00ff00ff00ff\nzz\n");
        assert_eq!((e.len(), p), (0, vec![0x00ff00ff00ff00ff]));
    }
    #[tokio::test]
    async fn hook_exit_codes_and_fail_closed() {
        let mut m = Media { screen_command: vec!["/bin/sh".into(), "-c".into(), "test \"$AGORA_SHA256\" = ok".into()], ..Default::default() };
        assert!(run_hook(&m, b"x", "ok", "image/png", None).await);
        assert!(!run_hook(&m, b"x", "bad", "image/png", None).await);
        m.screen_command = vec!["/bin/sh".into(), "-c".into(), "exit 7".into()];
        assert!(!run_hook(&m, b"x", "a", "image/png", None).await, "fail closed");
        m.screen_fail_closed = false;
        assert!(run_hook(&m, b"x", "a", "image/png", None).await);
        m.screen_command = vec!["/nonexistent/hook".into()];
        m.screen_fail_closed = true;
        assert!(!run_hook(&m, b"x", "a", "image/png", None).await);
    }
}
