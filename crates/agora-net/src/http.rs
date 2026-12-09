//! Minimal HTTP/1.1 client over any Transport (for Blossom media).
//! Sends no User-Agent, cookies, Referer or Accept-Language: nothing to fingerprint.
use crate::{connect_endpoint, endpoint, NetError, Transport};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper_util::rt::TokioIo;

pub struct Response { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8> }
impl Response {
    pub fn header(&self, name: &str) -> Option<&str> { self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()) }
}

pub async fn request(t: &dyn Transport, method: &str, url: &str, isolation: &str, headers: &[(&str, String)], body: Vec<u8>, max_response: usize) -> Result<Response, NetError> {
    let ep = endpoint(url)?;
    if !url.starts_with("http://") && !url.starts_with("https://") { return Err(NetError::Url("media url must be http(s)".into())); }
    let s = connect_endpoint(t, &ep, isolation).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s)).await.map_err(|e| NetError::Http(e.to_string()))?;
    let conn_task = tokio::spawn(async move { let _ = conn.await; });
    let host = if (ep.port == 80 && !ep.tls) || (ep.port == 443 && ep.tls) { ep.host.clone() } else { format!("{}:{}", ep.host, ep.port) };
    let mut b = Request::builder().method(method).uri(&ep.path).header("Host", host);
    for (k, v) in headers { b = b.header(*k, v); }
    let req = b.body(Full::new(Bytes::from(body))).map_err(|e| NetError::Http(e.to_string()))?;
    let resp = sender.send_request(req).await.map_err(|e| NetError::Http(e.to_string()))?;
    let status = resp.status().as_u16();
    let headers = resp.headers().iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string())).collect();
    let body = Limited::new(resp.into_body(), max_response).collect().await.map_err(|e| NetError::Http(e.to_string()))?.to_bytes().to_vec();
    conn_task.abort();
    Ok(Response { status, headers, body })
}
