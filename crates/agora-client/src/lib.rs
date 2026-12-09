//! Agora client core. The CLI (and any future GUI) is a thin layer over [app::Agora].
pub mod app;
pub mod html;
pub mod keystore;
pub mod links;
pub mod media;
pub mod pool;
pub mod api;
pub mod qr;
pub mod recovery;
pub mod store;
pub mod theme;

pub use app::{Agora, FeedItem, Network, Options, ThreadNode};
