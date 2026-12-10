//! AnonSwap: pull-only block exchange over Noise_NKpsk0 on I2P streams.
//!
//! A session serves one root's DAG. The consumer stays anonymous (no static key); only a
//! party that knows the root ACI can complete the handshake.

pub mod fetch;
pub mod provider;
pub mod session;
pub mod wire;

pub use fetch::{FetchConfig, FetchError, FetchStats, fetch_dag};
pub use provider::Provider;

#[cfg(test)]
mod tests;
