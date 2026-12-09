//! Agora networking.
//!
//! Everything the client sends goes through a Transport. There is deliberately
//! NO general clearnet transport in this crate:
//!
//! * TorSocks - SOCKS5 to a Tor client. Hostnames are always sent to Tor
//!   (ATYP=DOMAIN), never resolved locally, so there are no DNS leaks. Each
//!   isolation token becomes the SOCKS username, and Tor's IsolateSOCKSAuth
//!   (on by default) gives each persona its own circuits.
//! * EmbeddedTor (feature "embedded-tor") - Tor inside the process (Arti), so
//!   no tor program is needed. Same isolation and remote-DNS guarantees.
//! * Loopback - development/tests only; refuses every non-loopback destination.
//!
//! A new network (e.g. Alternet, I2P, a mixnet) only has to implement Transport:
//! the WebSocket and HTTP layers above it are transport-agnostic.
#[cfg(feature = "embedded-tor")]
pub mod embedded;
pub mod http;
pub mod socks;
pub mod tor;
pub mod ws;

use std::future::Future;
use std::io;
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}
pub type BoxStream = Box<dyn Stream>;
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait Transport: Send + Sync + 'static {
    /// Open a byte stream to host:port. isolation separates circuits/identities:
    /// streams with different tokens must not be linkable by the network.
    fn connect<'a>(&'a self, host: &'a str, port: u16, isolation: &'a str) -> BoxFut<'a, io::Result<BoxStream>>;
    fn name(&self) -> &'static str;
    /// True if the transport hides the user's network location.
    fn is_anonymous(&self) -> bool;
}

/// Tor via SOCKS5.
pub struct TorSocks { pub proxy: std::net::SocketAddr }

impl Transport for TorSocks {
    fn connect<'a>(&'a self, host: &'a str, port: u16, isolation: &'a str) -> BoxFut<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            let s = socks::connect(self.proxy, host, port, isolation).await?;
            Ok(Box::new(s) as BoxStream)
        })
    }
    fn name(&self) -> &'static str { "tor" }
    fn is_anonymous(&self) -> bool { true }
}

/// Loopback-only direct TCP, for local development and tests. Not anonymous.
pub struct Loopback;

pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h == "localhost" || h.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

impl Transport for Loopback {
    fn connect<'a>(&'a self, host: &'a str, port: u16, _isolation: &'a str) -> BoxFut<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            if !is_loopback_host(host) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "loopback transport refuses non-loopback destinations"));
            }
            let h = host.trim_start_matches('[').trim_end_matches(']');
            let ip: std::net::IpAddr = if h == "localhost" { std::net::Ipv4Addr::LOCALHOST.into() } else { h.parse().map_err(|_| io::Error::other("bad ip"))? };
            let s = tokio::net::TcpStream::connect((ip, port)).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxStream)
        })
    }
    fn name(&self) -> &'static str { "loopback" }
    fn is_anonymous(&self) -> bool { false }
}

/// For servers (the public web viewer on a relay node): relays on this machine are
/// reached directly, everything else only through Tor (or not at all without it).
pub struct LoopbackOrTor { pub tor: Option<TorSocks> }

impl Transport for LoopbackOrTor {
    fn connect<'a>(&'a self, host: &'a str, port: u16, isolation: &'a str) -> BoxFut<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            if is_loopback_host(host) { return Loopback.connect(host, port, isolation).await; }
            match &self.tor {
                Some(t) => t.connect(host, port, isolation).await,
                None => Err(io::Error::new(io::ErrorKind::PermissionDenied, "non-local relay but no Tor configured (viewer.tor_socks)")),
            }
        })
    }
    fn name(&self) -> &'static str { "loopback+tor" }
    fn is_anonymous(&self) -> bool { false }
}

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("bad url: {0}")]
    Url(String),
    #[error("websocket: {0}")]
    Ws(String),
    #[error("http: {0}")]
    Http(String),
    #[error("timeout")]
    Timeout,
}

/// Parsed endpoint (scheme, host, port, tls).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint { pub host: String, pub port: u16, pub tls: bool, pub path: String }

pub fn endpoint(u: &str) -> Result<Endpoint, NetError> {
    let url = url::Url::parse(u).map_err(|e| NetError::Url(e.to_string()))?;
    let tls = match url.scheme() { "wss" | "https" => true, "ws" | "http" => false, s => return Err(NetError::Url(format!("unsupported scheme {s}"))) };
    let host = url.host_str().ok_or_else(|| NetError::Url("missing host".into()))?.to_string();
    if !url.username().is_empty() || url.password().is_some() { return Err(NetError::Url("credentials in url".into())); }
    let port = url.port_or_known_default().ok_or_else(|| NetError::Url("missing port".into()))?;
    let mut path = url.path().to_string();
    if let Some(q) = url.query() { path.push('?'); path.push_str(q); }
    Ok(Endpoint { host, port, tls, path })
}

/// Connect, wrapping in TLS (webpki roots, SNI) when the endpoint needs it.
#[allow(deprecated)] // ring provider: no PQ key exchange; aws-lc-rs would need a C toolchain on phones
pub async fn connect_endpoint(t: &dyn Transport, ep: &Endpoint, isolation: &str) -> Result<BoxStream, NetError> {
    let s = t.connect(&ep.host, ep.port, isolation).await?;
    if !ep.tls { return Ok(s); }
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().map_err(|e| NetError::Http(e.to_string()))?
        .with_root_certificates(roots).with_no_client_auth();
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from(ep.host.clone()).map_err(|e| NetError::Url(e.to_string()))?;
    let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg)).connect(name, s).await?;
    Ok(Box::new(tls))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn loopback_refuses_remote() {
        let e = Loopback.connect("example.com", 80, "x").await.err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        let e = Loopback.connect("10.0.0.1", 80, "x").await.err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(is_loopback_host("127.0.0.1") && is_loopback_host("[::1]") && !is_loopback_host("127.example.com"));
        let e = LoopbackOrTor { tor: None }.connect("abc.onion", 80, "x").await.err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "no clearnet fallback for remote relays");
    }
    #[test]
    fn endpoints() {
        assert_eq!(endpoint("ws://abc.onion").unwrap(), Endpoint { host: "abc.onion".into(), port: 80, tls: false, path: "/".into() });
        assert!(endpoint("wss://h:1/x?y").unwrap().tls);
        assert!(endpoint("ftp://x").is_err());
        assert!(endpoint("ws://u:p@x").is_err());
    }
}
