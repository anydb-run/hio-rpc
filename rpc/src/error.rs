//! Structured error vocabulary and status codes for `hio_rpc`.

use thiserror::Error;

/// Status code indicating caller or peer cancellation.
pub const ERR_CANCELED: u16 = 499;
/// Status code indicating server concurrency or byte-budget overload.
pub const ERR_OVERLOADED: u16 = 503;
/// Status code indicating an expired call budget before or during execution.
pub const ERR_DEADLINE_EXCEEDED: u16 = 504;

/// Compact structured RPC error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RpcErr {
  /// Application-level error returned by the remote method.
  #[error("rpc status {code}: {msg}")]
  Status {
    /// Application or protocol status code.
    code: u16,
    /// Human-readable error detail.
    msg: Box<str>,
  },
  /// Explicit deadline expired before completion.
  #[error("rpc timeout")]
  Timeout,
  /// Call canceled by the peer or caller.
  #[error("rpc canceled")]
  Canceled,
  /// Server rejected the call due to stream or byte capacity limits.
  #[error("rpc overloaded")]
  Overloaded,
  /// Server generation is draining; caller should open a new connection.
  #[error("rpc peer draining")]
  Draining,
  /// `icode` or frame codec error.
  #[error("rpc codec error: {0}")]
  Codec(Box<str>),
  /// Underlying QUIC transport error.
  #[error("rpc transport error: {0}")]
  Transport(Box<str>),
  /// Connection or stream closed unexpectedly.
  #[error("rpc closed")]
  Closed,
}

/// Convenience result alias for RPC calls.
pub type RpcResult<T> = Result<T, RpcErr>;
