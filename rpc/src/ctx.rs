//! Single-core monotonic call budgets, cooperative cancellation, and request context.

use std::time::{Duration, Instant};

use hio_ctrl::DeadlineCheck;
use hio_sync::{AbortFut, AbortToken};

use crate::error::{RpcErr, RpcResult};

/// Monotonic deadline shared across stream setup, transport, and retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallBudget {
  deadline: Instant,
}

impl CallBudget {
  /// Creates a budget expiring `dur` from the current monotonic instant.
  #[inline]
  pub fn from_timeout(dur: Duration) -> Self {
    Self {
      deadline: Instant::now() + dur,
    }
  }

  /// Creates a budget anchored at an existing monotonic `deadline`.
  #[inline]
  pub const fn from_deadline(deadline: Instant) -> Self {
    Self { deadline }
  }

  /// Returns a [`DeadlineCheck`] view anchored at this budget's deadline.
  #[inline]
  pub const fn as_check(self) -> DeadlineCheck {
    DeadlineCheck::at(self.deadline)
  }

  /// Returns the underlying monotonic deadline instant.
  #[inline]
  pub const fn deadline(self) -> Instant {
    self.deadline
  }

  /// Returns `true` when the monotonic deadline has been reached or passed.
  #[inline]
  pub fn is_expired(self) -> bool {
    self.as_check().is_expired(Instant::now())
  }

  /// Returns the remaining duration, or `None` once expired.
  #[inline]
  pub fn remaining(self) -> Option<Duration> {
    let now = Instant::now();
    let check = self.as_check();
    (!check.is_expired(now))
      .then(|| check.remaining(now))
      .flatten()
  }

  /// Returns remaining budget encoded in milliseconds for wire transport.
  ///
  /// Live sub-millisecond budgets round up to `Some(1)` so they are never
  /// mistaken for `Some(0)` (already expired).
  #[inline]
  pub fn remaining_ms(self) -> Option<u64> {
    let rem = self.remaining()?;
    let ms = rem.as_nanos().saturating_add(999_999) / 1_000_000;
    let clamped = ms.min(u64::MAX as u128) as u64;
    Some(clamped.max(1))
  }
}

/// Per-call execution context passed to [`crate::RpcHandler::handle`].
#[derive(Clone)]
pub struct CallCtx {
  deadline: DeadlineCheck,
  cancel: AbortToken,
  idem_key: Option<u64>,
}

impl CallCtx {
  /// Constructs a server-side call context.
  pub fn new(deadline: Option<Instant>, cancel: AbortToken, idem_key: Option<u64>) -> Self {
    Self {
      deadline: DeadlineCheck::new(deadline),
      cancel,
      idem_key,
    }
  }

  /// Returns the local monotonic deadline derived from the wire timeout budget.
  #[inline]
  pub const fn deadline(&self) -> Option<Instant> {
    self.deadline.deadline()
  }

  /// Returns a [`DeadlineCheck`] view over the server-side deadline.
  #[inline]
  pub const fn deadline_check(&self) -> DeadlineCheck {
    self.deadline
  }

  /// Returns the remaining duration before deadline expiry, if bounded.
  #[inline]
  pub fn remaining(&self) -> Option<Duration> {
    let now = Instant::now();
    (!self.deadline.is_expired(now))
      .then(|| self.deadline.remaining(now))
      .flatten()
  }

  /// Returns `true` when a deadline is set and has already elapsed.
  #[inline]
  pub fn is_expired(&self) -> bool {
    self.deadline.is_expired(Instant::now())
  }

  /// Returns `true` when cancellation was requested or the timer fired.
  #[inline]
  pub fn is_canceled(&self) -> bool {
    self.cancel.is_aborted()
  }

  /// Returns a future resolving when cancellation is signaled.
  #[inline]
  pub fn cancelled(&self) -> AbortFut<'_> {
    self.cancel.aborted()
  }

  /// Returns the optional caller-supplied idempotency key.
  #[inline]
  pub const fn idem_key(&self) -> Option<u64> {
    self.idem_key
  }

  /// Checks cancellation and expiry before committing side effects.
  pub fn check(&self) -> RpcResult<()> {
    if self.is_expired() {
      return Err(RpcErr::Timeout);
    }
    if self.is_canceled() {
      return Err(RpcErr::Canceled);
    }
    Ok(())
  }
}
