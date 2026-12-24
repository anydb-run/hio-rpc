//! Cancel-safe single-core `!Send` synchronization waiters backed by `hio_sync::Notify`.

use std::{
  cell::Cell,
  future::Future,
  pin::Pin,
  task::{Context, Poll, Waker},
};

struct ActiveWaitGuard<'a>(&'a Cell<usize>);

impl Drop for ActiveWaitGuard<'_> {
  #[inline]
  fn drop(&mut self) {
    self.0.set(self.0.get() - 1);
  }
}

/// Multi-waiter broadcast primitive backed by [`hio_sync::Notify`] (zero heap
/// allocation, O(1) intrusive drop unlink) with an active-waiter count.
#[derive(Default)]
pub(crate) struct WaitNotify {
  notify: hio_sync::Notify,
  active: Cell<usize>,
}

impl WaitNotify {
  /// Suspends until the next [`Self::wake_all`] broadcast, unlinking in O(1)
  /// without heap allocation when canceled.
  #[inline]
  pub(crate) async fn wait(&self) {
    self.active.set(self.active.get() + 1);
    let _guard = ActiveWaitGuard(&self.active);
    self.notify.notified().await;
  }

  /// Wakes every waiter queued at the time of the call.
  #[inline]
  pub(crate) fn wake_all(&self) {
    self.notify.notify_waiter_li();
  }

  /// Number of currently parked waiters.
  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.active.get()
  }
}

/// Single-owner waiter slot used by `&mut self` stream read/write operations.
#[derive(Default)]
pub(crate) struct SingleWaiter {
  waker: Option<Waker>,
}

impl SingleWaiter {
  /// Stores `waker`, replacing any previous waker only when it differs.
  #[inline]
  pub(crate) fn set(&mut self, waker: &Waker) {
    match &mut self.waker {
      Some(existing) if existing.will_wake(waker) => {}
      Some(existing) => existing.clone_from(waker),
      None => self.waker = Some(waker.clone()),
    }
  }

  /// Clears any armed waker without waking it.
  #[inline]
  pub(crate) fn clear(&mut self) {
    self.waker = None;
  }

  /// Takes and wakes the armed waker, if any.
  #[inline]
  pub(crate) fn wake(&mut self) {
    if let Some(w) = self.waker.take() {
      w.wake();
    }
  }

  /// Returns `true` when a waiter is currently armed.
  #[inline]
  pub(crate) fn is_armed(&self) -> bool {
    self.waker.is_some()
  }
}

/// Cooperative single-poll yield so `rx_task` runs between large transmit bursts.
pub(crate) struct YieldOnce(pub(crate) bool);

impl Future for YieldOnce {
  type Output = ();

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    if self.0 {
      self.0 = false;
      cx.waker().wake_by_ref();
      Poll::Pending
    } else {
      Poll::Ready(())
    }
  }
}
