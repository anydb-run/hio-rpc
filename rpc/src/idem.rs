//! Single-core bounded idempotency table for deduplicating retried mutating RPCs.

use std::{
  cell::RefCell,
  future::Future,
  mem,
  pin::Pin,
  rc::Rc,
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

use hio_slab::Slab;
use ihash::{HashMap, HashMapExt};

/// Default maximum tracked idempotency entries per server slot.
pub const DEFAULT_IDEM_CAP: usize = 4096;
/// Default retention window for committed idempotency outcomes.
pub const DEFAULT_IDEM_TTL: Duration = Duration::from_secs(60);

/// Wire lifecycle state: unknown or expired.
pub const IDEM_UNKNOWN: u8 = 0;
/// Wire lifecycle state: first attempt currently executing.
pub const IDEM_IN_FLIGHT: u8 = 1;
/// Wire lifecycle state: committed with success.
pub const IDEM_DONE_OK: u8 = 2;
/// Wire lifecycle state: committed with deterministic error.
pub const IDEM_DONE_ERR: u8 = 3;

/// Sentinel index for empty links in the intrusive `Done` FIFO list.
const NONE_IDX: u32 = u32::MAX;

/// Wire-ready idempotency query status mapped from [`IdemTable::query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdemQueryStatus {
  /// Lifecycle state (`IDEM_UNKNOWN` / `IDEM_IN_FLIGHT` / `IDEM_DONE_OK` / `IDEM_DONE_ERR`).
  pub state: u8,
  /// Status code when `state == IDEM_DONE_ERR`.
  pub err_code: u16,
  /// Error detail when `state == IDEM_DONE_ERR`.
  pub err_msg: String,
}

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
  InFlight { waiters: Slab<Waker> },
  Done(IdemOutcome),
}

struct Entry {
  key: u64,
  state: EntryState,
  expires_at: Instant,
  done_prev: u32,
  done_next: u32,
}

struct IdemInner {
  max_entries: usize,
  ttl: Duration,
  entries: HashMap<u64, u32>,
  slab: Slab<Entry>,
  done_head: u32,
  done_tail: u32,
}

impl IdemInner {
  /// Appends a committed entry at the tail of the `Done` expiration FIFO.
  #[inline]
  fn push_done_tail(&mut self, idx: u32) {
    let tail = self.done_tail;
    if let Some(entry) = self.slab.get_mut(idx) {
      entry.done_prev = tail;
      entry.done_next = NONE_IDX;
    }
    if tail == NONE_IDX {
      self.done_head = idx;
    } else if let Some(prev) = self.slab.get_mut(tail) {
      prev.done_next = idx;
    }
    self.done_tail = idx;
  }

  /// Removes `idx` from the `Done` expiration FIFO in O(1).
  #[inline]
  fn unlink_done(&mut self, idx: u32) {
    let Some(entry) = self.slab.get_mut(idx) else {
      return;
    };
    let prev = entry.done_prev;
    let next = entry.done_next;
    entry.done_prev = NONE_IDX;
    entry.done_next = NONE_IDX;
    if prev == NONE_IDX {
      self.done_head = next;
    } else if let Some(p) = self.slab.get_mut(prev) {
      p.done_next = next;
    }
    if next == NONE_IDX {
      self.done_tail = prev;
    } else if let Some(n) = self.slab.get_mut(next) {
      n.done_prev = prev;
    }
  }

  /// Pops expired `Done` entries from the FIFO head in O(k_expired).
  fn evict_expired(&mut self, now: Instant) {
    while self.done_head != NONE_IDX {
      let idx = self.done_head;
      let Some(entry) = self.slab.get(idx) else {
        self.done_head = NONE_IDX;
        self.done_tail = NONE_IDX;
        break;
      };
      if entry.expires_at > now {
        break;
      }
      let key = entry.key;
      self.unlink_done(idx);
      self.entries.remove(&key);
      self.slab.remove(idx);
    }
  }

  /// Evicts the oldest committed `Done` entry in strict O(1), returning whether
  /// a slot was reclaimed.
  fn evict_one_done(&mut self) -> bool {
    let idx = self.done_head;
    if idx == NONE_IDX {
      return false;
    }
    let Some(entry) = self.slab.get(idx) else {
      self.done_head = NONE_IDX;
      self.done_tail = NONE_IDX;
      return false;
    };
    let key = entry.key;
    self.unlink_done(idx);
    self.entries.remove(&key);
    self.slab.remove(idx);
    true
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
  /// Table reached `max_entries` with no expired or committed entries to evict.
  Full,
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
      let Some(&idx) = inner.entries.get(&self.key) else {
        return;
      };
      let drained = match inner.slab.get_mut(idx) {
        Some(entry) if matches!(entry.state, EntryState::InFlight { .. }) => {
          entry.expires_at = exp;
          let prev = mem::replace(&mut entry.state, EntryState::Done(outcome));
          if let EntryState::InFlight { mut waiters } = prev {
            waiters.drain_vec()
          } else {
            Vec::new()
          }
        }
        _ => return,
      };
      inner.push_done_tail(idx);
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
      let Some(idx) = inner.entries.remove(&self.key) else {
        return;
      };
      match inner.slab.remove(idx) {
        Some(Entry {
          state: EntryState::InFlight { mut waiters },
          ..
        }) => waiters.drain_vec(),
        Some(entry) => {
          // Restore committed entries if somehow already finalized.
          let key = entry.key;
          let restored = inner.slab.insert(entry);
          inner.entries.insert(key, restored);
          Vec::new()
        }
        None => Vec::new(),
      }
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
  slot: Option<u32>,
}

impl Future for IdemWait {
  type Output = Option<IdemOutcome>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    let mut inner = this.inner.borrow_mut();
    let Some(&idx) = inner.entries.get(&this.key) else {
      this.slot = None;
      return Poll::Ready(None);
    };
    let Some(entry) = inner.slab.get_mut(idx) else {
      this.slot = None;
      return Poll::Ready(None);
    };
    match &mut entry.state {
      EntryState::Done(outcome) => {
        this.slot = None;
        Poll::Ready(Some(outcome.clone()))
      }
      EntryState::InFlight { waiters } => {
        if let Some(slot_idx) = this.slot
          && let Some(waker) = waiters.get_mut(slot_idx)
        {
          if !waker.will_wake(cx.waker()) {
            *waker = cx.waker().clone();
          }
        } else {
          let slot_idx = waiters.insert(cx.waker().clone());
          this.slot = Some(slot_idx);
        }
        Poll::Pending
      }
    }
  }
}

impl Drop for IdemWait {
  fn drop(&mut self) {
    if let Some(slot_idx) = self.slot.take() {
      let mut inner = self.inner.borrow_mut();
      if let Some(&idx) = inner.entries.get(&self.key)
        && let Some(Entry {
          state: EntryState::InFlight { waiters },
          ..
        }) = inner.slab.get_mut(idx)
      {
        let _ = waiters.remove(slot_idx);
      }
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
        slab: Slab::new(),
        done_head: NONE_IDX,
        done_tail: NONE_IDX,
      })),
    }
  }

  /// Begins or deduplicates execution for `key`.
  pub fn begin(&self, key: u64) -> IdemBegin {
    let now = Instant::now();
    let mut inner = self.inner.borrow_mut();
    inner.evict_expired(now);
    if let Some(&idx) = inner.entries.get(&key)
      && let Some(entry) = inner.slab.get(idx)
    {
      return match &entry.state {
        EntryState::Done(outcome) => IdemBegin::Cached(outcome.clone()),
        EntryState::InFlight { .. } => IdemBegin::InFlight(IdemWait {
          inner: Rc::clone(&self.inner),
          key,
          slot: None,
        }),
      };
    }
    if inner.entries.len() >= inner.max_entries && !inner.evict_one_done() {
      return IdemBegin::Full;
    }
    let exp = now + inner.ttl;
    let idx = inner.slab.insert(Entry {
      key,
      state: EntryState::InFlight {
        waiters: Slab::new(),
      },
      expires_at: exp,
      done_prev: NONE_IDX,
      done_next: NONE_IDX,
    });
    inner.entries.insert(key, idx);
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
    let idx = inner.entries.get(&key).copied()?;
    inner.slab.get(idx).map(|entry| match &entry.state {
      EntryState::InFlight { .. } => IdemState::InFlight,
      EntryState::Done(outcome) => IdemState::Done(outcome.clone()),
    })
  }

  /// Queries `key` and maps its lifecycle state into wire-ready status fields.
  pub fn query_status(&self, key: u64) -> IdemQueryStatus {
    match self.query(key) {
      None => IdemQueryStatus {
        state: IDEM_UNKNOWN,
        err_code: 0,
        err_msg: String::new(),
      },
      Some(IdemState::InFlight) => IdemQueryStatus {
        state: IDEM_IN_FLIGHT,
        err_code: 0,
        err_msg: String::new(),
      },
      Some(IdemState::Done(IdemOutcome::Ok(_))) => IdemQueryStatus {
        state: IDEM_DONE_OK,
        err_code: 0,
        err_msg: String::new(),
      },
      Some(IdemState::Done(IdemOutcome::Err { code, msg })) => IdemQueryStatus {
        state: IDEM_DONE_ERR,
        err_code: code,
        err_msg: msg.into_string(),
      },
    }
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

impl Default for IdemTable {
  fn default() -> Self {
    Self::new(DEFAULT_IDEM_CAP, DEFAULT_IDEM_TTL)
  }
}
