//! QUIC packet protection from the published `rustls-graviola-quic` provider.
//!
//! `rustls-graviola-quic` is the crates.io stop-gap for `rustls-graviola` that
//! ships the same Graviola-backed TLS 1.3 suites with `quic::Algorithm`
//! attached, so this module only selects the provider and the Initial packet
//! suite instead of rebuilding rustls cipher suites here.

#[cfg(any(test, feature = "test-support"))]
use rustls::crypto::CryptoProvider;
use rustls::quic::Suite;
use rustls_graviola_quic::suites::TLS13_AES_128_GCM_SHA256;

use crate::error::{Error, Result};

/// Returns the graviola provider with QUIC packet protection attached.
#[cfg(any(test, feature = "test-support"))]
pub fn provider() -> CryptoProvider {
  rustls_graviola_quic::default_provider()
}

/// Returns the AES-128-GCM-SHA256 suite used to protect Initial packets.
pub fn initial_suite() -> Result<Suite> {
  TLS13_AES_128_GCM_SHA256
    .tls13()
    .and_then(|suite| suite.quic_suite())
    .ok_or(Error::Protocol("AES-128-GCM is not a QUIC TLS 1.3 suite"))
}
