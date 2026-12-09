//! External links are never fetched automatically (no previews, no favicons,
//! no prefetch): a preview fetch is a read receipt for whoever controls the
//! URL. Links are shown as a punycode host plus a tracking-stripped URL, and
//! opening one is an explicit user action that the UI routes through Tor.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeLink {
    /// ASCII (punycode) host, so homograph domains are visible.
    pub host: String,
    pub url: String,
    /// Host contained non-ASCII (IDN) characters or is a raw IP.
    pub suspicious: bool,
    pub onion: bool,
}

const TRACKING: &[&str] = &["fbclid", "gclid", "dclid", "msclkid", "mc_eid", "mc_cid", "igshid", "yclid", "_hsenc", "_hsmi", "ref_src", "si"];

pub fn sanitize(raw: &str) -> Option<SafeLink> {
    let mut u = url::Url::parse(raw).ok()?;
    if !matches!(u.scheme(), "http" | "https") { return None; }
    if !u.username().is_empty() || u.password().is_some() { return None; }
    let host = u.host_str()?.to_ascii_lowercase();
    let suspicious = host.split('.').any(|l| l.starts_with("xn--")) || host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[');
    let pairs: Vec<(String, String)> = u.query_pairs().filter(|(k, _)| !k.starts_with("utm_") && !TRACKING.contains(&k.as_ref())).map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    if pairs.is_empty() { u.set_query(None); } else { u.query_pairs_mut().clear().extend_pairs(pairs); }
    u.set_fragment(None);
    Some(SafeLink { onion: host.ends_with(".onion"), host, url: u.to_string(), suspicious })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strips_and_flags() {
        let l = sanitize("https://Example.com/a?utm_source=x&id=3&fbclid=y#frag").unwrap();
        assert_eq!(l.url, "https://example.com/a?id=3");
        assert!(!l.suspicious);
        assert!(sanitize("https://xn--pple-43d.com/").unwrap().suspicious);
        assert!(sanitize("https://аpple.com/").unwrap().suspicious, "cyrillic a becomes punycode");
        assert!(sanitize("javascript:alert(1)").is_none());
        assert!(sanitize("https://u:p@x.com").is_none());
        assert!(sanitize("http://1.2.3.4/").unwrap().suspicious);
    }
}
