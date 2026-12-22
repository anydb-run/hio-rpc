//! Single-core monotonic call budgets, cooperative cancellation, and request context.

use std::{
  cell::{Cell, RefCell},
  future::Future,
  pin::Pin,
  rc::Rc,
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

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

  /// Returns the underlying monotonic deadline instant.
  #[inline]
  pub const fn deadline(self) -> Instant {
    self.deadline
  }

  /// Returns `true` when the monotonic deadline has been reached or passed.
  #[inline]
  pub fn is_expired(self) -> bool {
    Instant::now() >= self.deadline
  }

  /// Returns the remaining duration, or `None` once expired.
  #[inline]
  pub fn remaining(self) -> Option<Duration> {
    let now = Instant::now();
    (self.deadline > now).then(|| self.deadline.duration_since(now))
  }

  /// Returns remaining budget encoded in milliseconds for wire transport.
  ///
  /// Live sub-millisecond budgets round up to `Some(1)` so they are never
  /// mistaken for `Some(0)` (already expired).
  #[inline]
  pub fn remaining_ms(self) -> Option<u64> {
    let rem = self.remaining()?;
    let ms = rem.as_millis();
    let clamped = ms.min(u64::MAX as u128) as u64;
    Some(clamped.max(1))
  }
}

struct CancelInner {
  canceled: Cell<bool>,
  waiters: RefCell<Vec<Option<Waker>>>,
}

impl CancelInner {
  fn new() -> Self {
    Self {
      canceled: Cell::new(false),
      waiters: RefCell::new(Vec::new()),
    }
  }

  fn trigger(&self) {
    if self.canceled.replace(true) {
      return;
    }
    let pending: Vec<Waker> = self.waiters.borrow_mut().drain(..).flatten().collect();
    for waker in pending {
      waker.wake();
    }
  }

  fn register(&self, slot: &mut Option<usize>, waker: &Waker) {
    let mut waiters = self.waiters.borrow_mut();
    if let Some(idx) = *slot
      && let Some(entry) = waiters.get_mut(idx)
    {
      if entry.as_ref().is_some_and(|cur| cur.will_wake(waker)) {
        return;
      }
      *entry = Some(waker.clone());
      return;
    }
    let idx = waiters.len();
    waiters.push(Some(waker.clone()));
    *slot = Some(idx);
  }

  fn unregister(&self, slot: &mut Option<usize>) {
    if let Some(idx) = slot.take()
      && let Some(entry) = self.waiters.borrow_mut().get_mut(idx)
    {
      *entry = None;
    }
  }
}

/// Producer side of a single-core cooperative cancellation signal.
#[derive(Clone)]
pub struct CancelHandle {
  inner: Rc<CancelInner>,
}

impl CancelHandle {
  /// Creates a new `(handle, token)` pair.
  pub fn new() -> (Self, CancelToken) {
    let inner = Rc::new(CancelInner::new());
    (
      Self {
        inner: Rc::clone(&inner),
      },
      CancelToken { inner },
    )
  }

  /// Triggers cancellation and wakes every parked [`CancelFut`].
  pub fn cancel(&self) {
    self.inner.trigger();
  }

  /// Returns `true` if cancellation has already been triggered.
  #[inline]
  pub fn is_canceled(&self) -> bool {
    self.inner.canceled.get()
  }

  /// Returns a cloned observer token.
  #[inline]
  pub fn token(&self) -> CancelToken {
    CancelToken {
      inner: Rc::clone(&self.inner),
    }
  }
}

/// Cloneable single-core observer of a [`CancelHandle`].
#[derive(Clone)]
pub struct CancelToken {
  inner: Rc<CancelInner>,
}

impl CancelToken {
  /// Returns `true` if cancellation has already been triggered.
  #[inline]
  pub fn is_canceled(&self) -> bool {
    self.inner.canceled.get()
  }

  /// Returns a future resolving once cancellation is triggered.
  #[inline]
  pub fn cancelled(&self) -> CancelFut {
    CancelFut {
      inner: Rc::clone(&self.inner),
      slot: None,
    }
  }
}

/// Cancel-safe future resolving when the associated [`CancelHandle`] fires.
pub struct CancelFut {
  inner: Rc<CancelInner>,
  slot: Option<usize>,
}

impl Future for CancelFut {
  type Output = ();

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    if this.inner.canceled.get() {
      this.inner.unregister(&mut this.slot);
      return Poll::Ready(());
    }
    this.inner.register(&mut this.slot, cx.waker());
    Poll::Pending
  }
}

impl Drop for CancelFut {
  fn drop(&mut self) {
    self.inner.unregister(&mut self.slot);
  }
}

/// Per-call execution context passed to [`crate::RpcHandler::handle`].
#[derive(Clone)]
pub struct CallCtx {
  deadline: Option<Instant>,
  cancel: CancelToken,
  idem_key: Option<u64>,
}

impl CallCtx {
  /// Constructs a server-side call context.
  pub fn new(deadline: Option<Instant>, cancel: CancelToken, idem_key: Option<u64>) -> Self {
    Self {
      deadline,
      cancel,
      idem_key,
    }
  }

  /// Returns the local monotonic deadline derived from the wire timeout budget.
  #[inline]
  pub const fn deadline(&self) -> Option<Instant> {
    self.deadline
  }

  /// Returns the remaining duration before deadline expiry, if bounded.
  #[inline]
  pub fn remaining(&self) -> Option<Duration> {
    let deadline = self.deadline?;
    let now = Instant::now();
    (deadline > now).then(|| deadline.duration_since(now))
  }

  /// Returns `true` when a deadline is set and has already elapsed.
  #[inline]
  pub fn is_expired(&self) -> bool {
    self.deadline.is_some_and(|d| Instant::now() >= d)
  }

  /// Returns `true` when cancellation was requested or the timer fired.
  #[inline]
  pub fn is_canceled(&self) -> bool {
    self.cancel.is_canceled()
  }

  /// Returns a future resolving when cancellation is signaled.
  #[inline]
  pub fn cancelled(&self) -> CancelFut {
    self.cancel.cancelled()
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
