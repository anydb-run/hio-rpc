//! Error type of the restart subsystem.

use core::result::Result as CoreResult;

use hio_trait::IoError;
use thiserror::Error;

/// Failure reported by a restart control exchange or listener handover.
#[derive(Debug, Error)]
pub enum RestartError {
  /// The control directory or peer is outside the service identity.
  #[error("restart requires a private directory and a same-UID peer")]
  Unauthorized,
  /// Transport failure on the control channel.
  #[error(transparent)]
  Io(#[from] IoError),
  /// A control header, command or descriptor set violated the protocol.
  #[error("restart protocol: {0}")]
  Protocol(&'static str),
  /// Graceful reload, drain, or signal handling failed.
  #[error(transparent)]
  Reload(#[from] sd_reload::Error),
}

/// Result alias of the restart crate.
pub type Result<T> = CoreResult<T, RestartError>;
