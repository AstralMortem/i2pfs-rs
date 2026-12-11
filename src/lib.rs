//! I2PFS: an anonymous, content-addressed distributed file system for the I2P network.
//!
//! Implements specification v1.1. Wire formats, chunk size, epochs and KDF contexts
//! follow the spec byte for byte and are not configurable.

/// `Debug` that prints only the type name: for types holding keys, ACIs, DHT keys or
/// Destinations, which must never reach logs.
macro_rules! redacted_debug {
    ($($t:ty),*) => {$(
        impl core::fmt::Debug for $t {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($t), "(<redacted>)"))
            }
        }
    )*};
}

pub mod aci;
pub mod anonswap;
pub mod app;
pub mod bootstrap;
pub mod clock;
pub mod consts;
pub mod crypto;
pub mod dag;
pub mod dht;
pub mod filetype;
#[cfg(any(test, feature = "gui"))]
pub mod gui;
pub mod identity;
pub mod kdf;
pub mod node;
pub mod pointer;
pub mod records;
pub mod replicate;
pub mod sched;
pub mod store;
pub mod transport;
