//! Minimal SOCKS5 client (RFC 1928 + RFC 1929 username/password) for Tor.
//! Always uses ATYP=DOMAINNAME so the proxy (Tor) resolves names.
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn err(m: &str) -> io::Error { io::Error::other(format!("socks: {m}")) }

/// Build the username/password sub-negotiation for an isolation token.
pub fn auth_request(isolation: &str) -> io::Result<Vec<u8>> {
    let user = isolation.as_bytes();
    if user.is_empty() || user.len() > 255 { return Err(err("isolation token must be 1..=255 bytes")); }
    let pass = b"agora";
    let mut v = vec![1u8, user.len() as u8];
    v.extend_from_slice(user);
    v.push(pass.len() as u8);
    v.extend_from_slice(pass);
    Ok(v)
}

pub fn connect_request(host: &str, port: u16) -> io::Result<Vec<u8>> {
    let h = host.trim_start_matches('[').trim_end_matches(']').as_bytes();
    if h.is_empty() || h.len() > 255 { return Err(err("bad host")); }
    let mut v = vec![5u8, 1, 0, 3, h.len() as u8];
    v.extend_from_slice(h);
    v.extend_from_slice(&port.to_be_bytes());
    Ok(v)
}

/// Parse a CONNECT reply header; returns how many more address bytes follow.
pub fn reply_tail_len(head: &[u8; 5]) -> io::Result<usize> {
    if head[0] != 5 { return Err(err("bad version")); }
    if head[1] != 0 {
        let m = match head[1] { 1 => "general failure", 2 => "not allowed", 3 => "network unreachable", 4 => "host unreachable", 5 => "connection refused", 6 => "ttl expired", 7 => "command not supported", 8 => "address type not supported", _ => "error" };
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("socks: {m}")));
    }
    // head[3] = ATYP, head[4] = first address byte
    Ok(match head[3] { 1 => 4 - 1 + 2, 4 => 16 - 1 + 2, 3 => head[4] as usize + 2, _ => return Err(err("bad atyp")) })
}

pub async fn connect(proxy: std::net::SocketAddr, host: &str, port: u16, isolation: &str) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy).await?;
    s.set_nodelay(true)?;
    s.write_all(&[5, 1, 2]).await?; // offer only username/password
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    if r != [5, 2] { return Err(err("proxy refused username/password auth")); }
    s.write_all(&auth_request(isolation)?).await?;
    s.read_exact(&mut r).await?;
    if r[1] != 0 { return Err(err("auth rejected")); }
    s.write_all(&connect_request(host, port)?).await?;
    let mut head = [0u8; 5];
    s.read_exact(&mut head).await?;
    let mut tail = vec![0u8; reply_tail_len(&head)?];
    s.read_exact(&mut tail).await?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encodes_domain_not_ip() {
        let r = connect_request("abcdef.onion", 80).unwrap();
        assert_eq!(&r[..5], &[5, 1, 0, 3, 12]);
        assert_eq!(&r[5..17], b"abcdef.onion");
        assert!(auth_request("").is_err());
        assert!(reply_tail_len(&[5, 0, 0, 1, 0]).unwrap() == 5);
        assert!(reply_tail_len(&[5, 5, 0, 1, 0]).is_err());
    }
}
