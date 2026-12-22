//! Failure vocabulary of the TLS-enabled QUIC stack.
//!
//! Wraps [`hio_quic_core::error::Error`] with the `rustls` handshake error.

use core::result::Result as CoreResult;
use std::io::Error as StdIoError;

pub use hio_quic_core::error::{Error as CoreError, code};
use hio_trait::IoError;
use rustls::Error as RustlsError;
use thiserror::Error as ThisError;

/// Why a QUIC operation failed.
#[derive(Debug, ThisError)]
pub enum Error {
  /// An operating-system or driver call failed; forwarded unchanged.
  #[error(transparent)]
  Io(#[from] StdIoError),
  /// The TLS state machine rejected the handshake.
  #[error(transparent)]
  Rustls(#[from] RustlsError),
  /// A peer frame or packet violated RFC 9000.
  #[error("protocol violation: {0}")]
  Protocol(&'static str),
  /// A transport parameter was malformed or not allowed for its sender.
  #[error("transport parameter error: {0}")]
  TransportParam(&'static str),
  /// Endpoint policy is outside the range the stack supports.
  #[error("invalid configuration: {0}")]
  Config(&'static str),
  /// The handshake crypto stream exceeded its receive window.
  #[error("crypto buffer exceeded")]
  CryptoBuffer,
  /// A stream operation has no data yet and may be retried after a wake-up.
  #[error("operation pending")]
  Pending,
  /// The peer reset a stream.
  #[error("stream reset: {0}")]
  StreamReset(u64),
  /// The peer asked for a stream to stop.
  #[error("stream stopped: {0}")]
  StreamStop(u64),
  /// The connection is already closed.
  #[error("connection closed")]
  Closed,
  /// A packet or frame ended before its declared size.
  #[error("truncated wire data")]
  Short,
  /// The connection is draining after a shutdown request.
  #[error("endpoint is draining")]
  Draining,
  /// A stream operation is not allowed in the current state.
  #[error("invalid stream state")]
  StreamState,
  /// No stream slot is available yet.
  #[error("stream limit reached")]
  StreamLimit,
  /// The peer exceeded a flow-control window.
  #[error("flow control limit exceeded")]
  FlowControl,
  /// A retransmission changed the established final size of a stream.
  #[error("stream final size changed")]
  FinalSize,
  /// The connection has no keys for the requested packet space.
  #[error("packet space has no keys")]
  NoKey,
  /// The packet could not be decrypted or authenticated.
  #[error("packet authentication failed")]
  Decrypt,
}

/// Convenience alias shared by the QUIC layer.
pub type Result<T> = CoreResult<T, Error>;

impl From<IoError> for Error {
  #[inline]
  fn from(err: IoError) -> Self {
    Self::Io(err.into())
  }
}

impl From<CoreError> for Error {
  #[inline]
  fn from(err: CoreError) -> Self {
    match err {
      CoreError::Io(e) => Self::Io(e),
      CoreError::Protocol(m) => Self::Protocol(m),
      CoreError::TransportParam(m) => Self::TransportParam(m),
      CoreError::Config(m) => Self::Config(m),
      CoreError::CryptoBuffer => Self::CryptoBuffer,
      CoreError::Pending => Self::Pending,
      CoreError::StreamReset(c) => Self::StreamReset(c),
      CoreError::StreamStop(c) => Self::StreamStop(c),
      CoreError::Closed => Self::Closed,
      CoreError::Short => Self::Short,
      CoreError::Draining => Self::Draining,
      CoreError::StreamState => Self::StreamState,
      CoreError::StreamLimit => Self::StreamLimit,
      CoreError::FlowControl => Self::FlowControl,
      CoreError::FinalSize => Self::FinalSize,
      CoreError::NoKey => Self::NoKey,
      CoreError::Decrypt => Self::Decrypt,
    }
  }
}

impl Error {
  /// RFC 9000 transport error code the peer should observe, when there is one.
  #[inline]
  pub fn transport_code(&self) -> Option<u64> {
    match self {
      Self::Protocol(_) => Some(code::PROTOCOL_VIOLATION),
      Self::TransportParam(_) => Some(code::TRANSPORT_PARAMETER_ERROR),
      Self::CryptoBuffer => Some(code::CRYPTO_BUFFER_EXCEEDED),
      Self::Short | Self::Decrypt => Some(code::PROTOCOL_VIOLATION),
      Self::FlowControl => Some(code::FLOW_CONTROL_ERROR),
      Self::FinalSize => Some(code::FINAL_SIZE_ERROR),
      Self::StreamState => Some(code::STREAM_STATE_ERROR),
      Self::StreamLimit => Some(code::STREAM_LIMIT_ERROR),
      _ => None,
    }
  }
}
