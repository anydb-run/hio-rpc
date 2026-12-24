//! QUIC transport for hio.
//!
//! The crate implements RFC 9000 transport, RFC 9001 TLS integration and
//! RFC 9002 recovery on top of the encryption-free [`hio_quic_core`] state
//! machine and the hio thread-per-core runtime. Every packet is protected by
//! rustls `rustls-graviola-quic` QUIC keys.

mod config;
mod conn;
mod endpoint;
mod handle;

// The integration suites drive packet protection, frame codecs, recovery and
// path validation through these modules. They stay private in production and
// become public only for tests or the `test-support` dev-dependency feature.
macro_rules! test_api {
  ($($name:ident),* $(,)?) => {$(
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub mod $name;
    #[cfg(not(any(test, feature = "test-support")))]
    mod $name;
  )*};
}

macro_rules! reexport_core_test_api {
  ($($name:ident),* $(,)?) => {$(
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub use hio_quic_core::$name;
    #[cfg(not(any(test, feature = "test-support")))]
    use hio_quic_core::$name;
  )*};
}

test_api!(crypto, dcid, packet);
reexport_core_test_api!(frame, recovery, stream, transport);
pub mod error;
pub use config::{ClientCfg, EndpointCfg, ServerCfg};
pub use conn::ConnStat;
pub use dcid::Dcid;
pub use endpoint::Endpoint;
pub use error::{Error, Result};
pub use handle::{QuicConn, QuicRecvStream, QuicSendStream, QuicStream};
#[doc(hidden)]
pub use hio_quic_core::varint;
pub use hio_quic_core::{
  Error as CoreError,
  recovery::{CcMode, PathTelemetry},
};
