//! Fixed-size byte arrays that (de)serialize as lowercase hex.
use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

macro_rules! hex_array {
    ($name:ident, $n:expr) => {
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub [u8; $n]);

        impl $name {
            /// Parse lowercase hex only, so every value has exactly one encoding.
            pub fn from_hex(s: &str) -> Option<Self> {
                if s.len() != $n * 2 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                    return None;
                }
                let mut out = [0u8; $n];
                hex::decode_to_slice(s, &mut out).ok()?;
                Some(Self(out))
            }
            pub fn to_hex(&self) -> String { hex::encode(self.0) }
            pub fn as_bytes(&self) -> &[u8; $n] { &self.0 }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}({})", stringify!($name), &self.to_hex()[..16]) }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.to_hex()) }
        }
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(&self.to_hex()) }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = std::borrow::Cow::<'de, str>::deserialize(d)?;
                Self::from_hex(&s).ok_or_else(|| D::Error::custom(concat!("invalid ", stringify!($name))))
            }
        }
    };
}

hex_array!(EventId, 32);
hex_array!(PubKey, 32);
hex_array!(Sig, 64);
