//! Failure vocabulary of the encryption-free QUIC transport core.

use core::result::Result as CoreResult;
use std::io::Error as StdIoError;

use hio_trait::IoError;
use thiserror::Error as ThisError;

/// RFC 9000 transport error codes raised by the stack.
pub mod code {
  /// No error; used by a close that carries an application error.
  pub const NO_ERROR: u64 = 0x0;
  /// An internal implementation limit was exceeded.
  pub const INTERNAL_ERROR: u64 = 0x1;
  /// A stream carried more data than its flow-control window allows.
  pub const FLOW_CONTROL_ERROR: u64 = 0x3;
  /// The peer opened more streams than the advertised limit allows.
  pub const STREAM_LIMIT_ERROR: u64 = 0x4;
  /// A frame referenced a stream in the wrong direction or state.
  pub const STREAM_STATE_ERROR: u64 = 0x5;
  /// A retransmission changed the final size of a stream.
  pub const FINAL_SIZE_ERROR: u64 = 0x6;
  /// A transport parameter was malformed or not allowed for the sender.
  pub const TRANSPORT_PARAMETER_ERROR: u64 = 0x8;
  /// A frame was not valid in the packet space it arrived in.
  pub const PROTOCOL_VIOLATION: u64 = 0xa;
  /// An application close that could not be sent before 1-RTT keys existed.
  pub const APPLICATION_ERROR: u64 = 0xc;
  /// The handshake crypto stream exceeded its receive window.
  pub const CRYPTO_BUFFER_EXCEEDED: u64 = 0xd;
  /// The handshake did not complete in time.
  pub const HANDSHAKE_TIMEOUT: u64 = 0x42;
  /// The peer stopped responding.
  pub const IDLE_TIMEOUT: u64 = 0x47;
  /// A packet arrived for a connection that no longer exists.
  pub const STATELESS_RESET: u64 = 0x48;
}

/// Core QUIC transport error without TLS crate dependencies.
#[derive(Debug, ThisError)]
pub enum Error {
  /// An operating-system or driver call failed; forwarded unchanged.
  #[error(transparent)]
  Io(#[from] StdIoError),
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

/// Convenience alias shared by the QUIC core layer.
pub type Result<T> = CoreResult<T, Error>;

impl From<IoError> for Error {
  #[inline]
  fn from(err: IoError) -> Self {
    Self::Io(err.into())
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
