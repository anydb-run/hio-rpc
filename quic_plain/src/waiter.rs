//! Cancel-safe waiter registries for single-core `!Send` futures.

use std::{
  future::Future,
  pin::Pin,
  task::{Context, Poll, Waker},
};

use ihash::HashMap;

/// Multi-waiter registry supporting O(1) in-place updates and cancellation.
#[derive(Default)]
pub(crate) struct WaiterSet {
  next_id: u64,
  slots: HashMap<u64, Waker>,
}

impl WaiterSet {
  /// Inserts a new waker or updates the existing entry for `slot` in place.
  pub(crate) fn register(&mut self, slot: &mut Option<u64>, waker: &Waker) {
    if let Some(id) = *slot
      && let Some(existing) = self.slots.get_mut(&id)
    {
      if !existing.will_wake(waker) {
        existing.clone_from(waker);
      }
      return;
    }
    let id = self.next_id;
    self.next_id = self.next_id.wrapping_add(1);
    self.slots.insert(id, waker.clone());
    *slot = Some(id);
  }

  /// Removes the waiter identified by `id` if still present.
  pub(crate) fn remove(&mut self, id: u64) {
    self.slots.remove(&id);
  }

  /// Drains and wakes every registered waiter.
  pub(crate) fn wake_all(&mut self) {
    let drained: Vec<Waker> = self.slots.drain().map(|(_, w)| w).collect();
    for w in drained {
      w.wake();
    }
  }

  /// Number of currently parked waiters.
  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.slots.len()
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
