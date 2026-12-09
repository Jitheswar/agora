//! WebSocket client over any Transport.
use crate::{connect_endpoint, endpoint, BoxStream, NetError, Transport};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::WebSocketStream;

pub type Ws = WebSocketStream<BoxStream>;
pub use tokio_tungstenite::tungstenite::Message;

pub async fn connect(t: &dyn Transport, url: &str, isolation: &str, max_message: usize) -> Result<Ws, NetError> {
    let ep = endpoint(url)?;
    if !url.starts_with("ws://") && !url.starts_with("wss://") { return Err(NetError::Url("relay url must be ws:// or wss://".into())); }
    let s = connect_endpoint(t, &ep, isolation).await?;
    let mut cfg = WebSocketConfig::default();
    cfg.max_message_size = Some(max_message);
    cfg.max_frame_size = Some(max_message);
    let (ws, _resp) = tokio_tungstenite::client_async_with_config(url, s, Some(cfg)).await.map_err(|e| NetError::Ws(e.to_string()))?;
    Ok(ws)
}
