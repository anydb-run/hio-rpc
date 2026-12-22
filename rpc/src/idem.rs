//! Single-core bounded idempotency table for deduplicating retried mutating RPCs.

use std::{
  cell::RefCell,
  collections::VecDeque,
  future::Future,
  pin::Pin,
  rc::Rc,
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

use ihash::{HashMap, HashMapExt};

/// Committed terminal outcome recorded for an idempotency key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdemOutcome {
  /// Successful encoded response bytes.
  Ok(Vec<u8>),
  /// Deterministic application error status and message.
  Err {
    /// Application or protocol status code.
    code: u16,
    /// Error message string.
    msg: Box<str>,
  },
}

/// Public snapshot of an idempotency key's lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdemState {
  /// First attempt is still executing.
  InFlight,
  /// First attempt committed a terminal outcome.
  Done(IdemOutcome),
}

enum EntryState {
  InFlight { waiters: Vec<Option<Waker>> },
  Done(IdemOutcome),
}

struct Entry {
  state: EntryState,
  expires_at: Instant,
}

struct IdemInner {
  max_entries: usize,
  ttl: Duration,
  entries: HashMap<u64, Entry>,
  order: VecDeque<(u64, Instant)>,
}

impl IdemInner {
  fn evict_expired(&mut self, now: Instant) {
    while let Some(&(key, exp)) = self.order.front() {
      if exp > now {
        break;
      }
      self.order.pop_front();
      if let Some(entry) = self.entries.get(&key)
        && entry.expires_at == exp
        && matches!(entry.state, EntryState::Done(_))
      {
        self.entries.remove(&key);
      }
    }
  }

  fn evict_one_done(&mut self) {
    let mut skipped = VecDeque::new();
    while let Some((key, exp)) = self.order.pop_front() {
      let remove = self
        .entries
        .get(&key)
        .is_some_and(|e| e.expires_at == exp && matches!(e.state, EntryState::Done(_)));
      if remove {
        self.entries.remove(&key);
        break;
      }
      skipped.push_back((key, exp));
    }
    while let Some(item) = skipped.pop_back() {
      self.order.push_front(item);
    }
  }

  fn notify_waiters(&mut self, key: u64) {
    let pending: Vec<Waker> = match self.entries.get_mut(&key) {
      Some(Entry {
        state: EntryState::InFlight { waiters },
        ..
      }) => waiters.drain(..).flatten().collect(),
      _ => Vec::new(),
    };
    for waker in pending {
      waker.wake();
    }
  }
}

/// Result of attempting to acquire ownership of an idempotency key.
pub enum IdemBegin {
  /// Caller is the first executor and must commit or drop the guard.
  Execute(IdemGuard),
  /// A prior attempt already committed this terminal outcome.
  Cached(IdemOutcome),
  /// Another attempt is currently executing; await its outcome.
  InFlight(IdemWait),
}

/// RAII guard for an executing idempotent request.
///
/// Dropping without calling [`Self::commit`] removes the in-flight entry and
/// wakes waiters with `None` so transient failures do not wedge future retries.
pub struct IdemGuard {
  inner: Rc<RefCell<IdemInner>>,
  key: u64,
  committed: bool,
}

impl IdemGuard {
  /// Records `outcome` as terminal for this key and wakes all waiters.
  pub fn commit(mut self, outcome: IdemOutcome) {
    self.committed = true;
    let now = Instant::now();
    let waiters: Vec<Waker> = {
      let mut inner = self.inner.borrow_mut();
      let exp = now + inner.ttl;
      let drained = match inner.entries.get_mut(&self.key) {
        Some(entry) => {
          entry.expires_at = exp;
          match &mut entry.state {
            EntryState::InFlight { waiters } => waiters.drain(..).flatten().collect(),
            EntryState::Done(_) => Vec::new(),
          }
        }
        None => Vec::new(),
      };
      inner.entries.insert(
        self.key,
        Entry {
          state: EntryState::Done(outcome),
          expires_at: exp,
        },
      );
      inner.order.push_back((self.key, exp));
      drained
    };
    for waker in waiters {
      waker.wake();
    }
  }
}

impl Drop for IdemGuard {
  fn drop(&mut self) {
    if self.committed {
      return;
    }
    let waiters: Vec<Waker> = {
      let mut inner = self.inner.borrow_mut();
      let drained = match inner.entries.get_mut(&self.key) {
        Some(Entry {
          state: EntryState::InFlight { waiters },
          ..
        }) => waiters.drain(..).flatten().collect(),
        _ => Vec::new(),
      };
      inner.entries.remove(&self.key);
      drained
    };
    for waker in waiters {
      waker.wake();
    }
  }
}

/// Cancel-safe waiter for an in-flight idempotent execution.
pub struct IdemWait {
  inner: Rc<RefCell<IdemInner>>,
  key: u64,
  slot: Option<usize>,
}

impl Future for IdemWait {
  type Output = Option<IdemOutcome>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    let mut inner = this.inner.borrow_mut();
    match inner.entries.get_mut(&this.key) {
      Some(Entry {
        state: EntryState::Done(outcome),
        ..
      }) => Poll::Ready(Some(outcome.clone())),
      Some(Entry {
        state: EntryState::InFlight { waiters },
        ..
      }) => {
        if let Some(idx) = this.slot
          && let Some(entry) = waiters.get_mut(idx)
        {
          if !entry.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            *entry = Some(cx.waker().clone());
          }
        } else {
          let idx = waiters.len();
          waiters.push(Some(cx.waker().clone()));
          this.slot = Some(idx);
        }
        Poll::Pending
      }
      None => Poll::Ready(None),
    }
  }
}

impl Drop for IdemWait {
  fn drop(&mut self) {
    if let Some(idx) = self.slot.take()
      && let Some(Entry {
        state: EntryState::InFlight { waiters },
        ..
      }) = self.inner.borrow_mut().entries.get_mut(&self.key)
      && let Some(entry) = waiters.get_mut(idx)
    {
      *entry = None;
    }
  }
}

/// Cloneable single-core table tracking in-flight and committed idempotency keys.
#[derive(Clone)]
pub struct IdemTable {
  inner: Rc<RefCell<IdemInner>>,
}

impl IdemTable {
  /// Creates a bounded table keeping committed entries for `ttl`.
  pub fn new(max_entries: usize, ttl: Duration) -> Self {
    Self {
      inner: Rc::new(RefCell::new(IdemInner {
        max_entries: max_entries.max(1),
        ttl,
        entries: HashMap::new(),
        order: VecDeque::new(),
      })),
    }
  }

  /// Begins or deduplicates execution for `key`.
  pub fn begin(&self, key: u64) -> IdemBegin {
    let now = Instant::now();
    let mut inner = self.inner.borrow_mut();
    inner.evict_expired(now);
    if let Some(entry) = inner.entries.get(&key) {
      return match &entry.state {
        EntryState::Done(outcome) => IdemBegin::Cached(outcome.clone()),
        EntryState::InFlight { .. } => IdemBegin::InFlight(IdemWait {
          inner: Rc::clone(&self.inner),
          key,
          slot: None,
        }),
      };
    }
    if inner.entries.len() >= inner.max_entries {
      inner.evict_one_done();
    }
    inner.notify_waiters(key);
    let exp = now + inner.ttl;
    inner.entries.insert(
      key,
      Entry {
        state: EntryState::InFlight {
          waiters: Vec::new(),
        },
        expires_at: exp,
      },
    );
    IdemBegin::Execute(IdemGuard {
      inner: Rc::clone(&self.inner),
      key,
      committed: false,
    })
  }

  /// Queries the current state of `key` after pruning expired entries.
  pub fn query(&self, key: u64) -> Option<IdemState> {
    let now = Instant::now();
    let mut inner = self.inner.borrow_mut();
    inner.evict_expired(now);
    inner.entries.get(&key).map(|entry| match &entry.state {
      EntryState::InFlight { .. } => IdemState::InFlight,
      EntryState::Done(outcome) => IdemState::Done(outcome.clone()),
    })
  }

  /// Number of tracked entries (in-flight and uncommitted/unexpired done).
  #[inline]
  pub fn len(&self) -> usize {
    self.inner.borrow().entries.len()
  }

  /// Returns `true` when no entries are currently tracked.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.inner.borrow().entries.is_empty()
  }
}
