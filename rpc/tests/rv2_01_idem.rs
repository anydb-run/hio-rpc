//! Regression tests for RV2_01 (`IdemTable` hard capacity, O(1) eviction, and
//! waiter slot reclamation on cancellation).

use std::{
  alloc::{GlobalAlloc, Layout, System},
  cell::Cell,
  future::Future,
  pin::pin,
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

use hio_rpc::{IdemBegin, IdemOutcome, IdemState, IdemTable};

struct TrackingAlloc;

thread_local! {
  static ALLOC_CNT: Cell<u64> = const { Cell::new(0) };
}

// SAFETY: Delegates all allocation and deallocation operations directly to `System`.
unsafe impl GlobalAlloc for TrackingAlloc {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    ALLOC_CNT.with(|c| c.set(c.get().saturating_add(1)));
    // SAFETY: Caller upholds `GlobalAlloc::alloc` layout contract.
    unsafe { System.alloc(layout) }
  }

  unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
    // SAFETY: Caller upholds `GlobalAlloc::dealloc` pointer and layout contract.
    unsafe { System.dealloc(ptr, layout) }
  }
}

#[global_allocator]
static GLOBAL: TrackingAlloc = TrackingAlloc;

#[test]
fn hard_capacity_rejects_new_keys_when_all_slots_in_flight() {
  let table = IdemTable::new(16, Duration::from_secs(60));
  let mut guards = Vec::with_capacity(16);
  for key in 0..16_u64 {
    match table.begin(key) {
      IdemBegin::Execute(g) => guards.push(g),
      _ => panic!("expected Execute for slot {key}"),
    }
  }
  assert_eq!(table.len(), 16);

  // 17th key must fail admission cleanly without exceeding max_entries.
  assert!(matches!(table.begin(16), IdemBegin::Full));
  assert_eq!(table.len(), 16);

  // Duplicate in-flight key still deduplicates instead of failing full.
  assert!(matches!(table.begin(0), IdemBegin::InFlight(_)));
  assert_eq!(table.len(), 16);

  // Committing one slot makes a Done entry evictable by subsequent keys.
  let g0 = guards.remove(0);
  g0.commit(IdemOutcome::Ok(vec![1]));
  match table.begin(16) {
    IdemBegin::Execute(g16) => {
      assert_eq!(table.len(), 16);
      assert!(table.query(0).is_none());
      drop(g16);
    }
    _ => panic!("expected Execute after evicting committed slot"),
  }
}

#[test]
fn o1_eviction_over_mixed_inflight_and_done_entries() {
  let cap = 4096;
  let table = IdemTable::new(cap, Duration::from_secs(60));

  // Pin half the table as long-lived InFlight guards and half as Done entries.
  let mut pinned = Vec::with_capacity(cap / 2);
  for key in 0..(cap as u64 / 2) {
    match table.begin(key) {
      IdemBegin::Execute(g) => pinned.push(g),
      _ => panic!("expected Execute for pinned {key}"),
    }
  }
  for key in (cap as u64 / 2)..(cap as u64) {
    match table.begin(key) {
      IdemBegin::Execute(g) => g.commit(IdemOutcome::Ok(vec![key as u8])),
      _ => panic!("expected Execute for done {key}"),
    }
  }
  assert_eq!(table.len(), cap);

  // Drive 10_000 new keys committing immediately: O(1) FIFO eviction finishes fast
  // while preserving all 2048 InFlight guards.
  let started = Instant::now();
  for key in (cap as u64)..(cap as u64 + 10_000) {
    match table.begin(key) {
      IdemBegin::Execute(g) => g.commit(IdemOutcome::Ok(vec![42])),
      _ => panic!("expected Execute with evictable Done entries at {key}"),
    }
  }
  assert_eq!(table.len(), cap);
  assert!(
    started.elapsed() < Duration::from_millis(500),
    "10_000 O(1) evictions took {:?}",
    started.elapsed()
  );
  // Every pinned InFlight key must still exist and accept deduplicating waiters.
  assert!(matches!(table.begin(0), IdemBegin::InFlight(_)));
  drop(pinned);
  assert!(table.query(0).is_none());
}

#[test]
fn waiter_cancel_and_drop_10000_times_completes_cleanly_and_wakes_real_waiter() {
  let table = IdemTable::new(8, Duration::from_secs(60));
  let guard = match table.begin(99) {
    IdemBegin::Execute(g) => g,
    _ => panic!("expected Execute"),
  };

  let waker = Waker::noop();
  let mut cx = Context::from_waker(waker);

  // Poll and drop 10_000 waiters without committing; slot reuse keeps O(1).
  let started = Instant::now();
  for _ in 0..10_000 {
    let waiter = match table.begin(99) {
      IdemBegin::InFlight(w) => w,
      _ => panic!("expected InFlight"),
    };
    let mut fut = pin!(waiter.wait());
    assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
  }
  assert!(started.elapsed() < Duration::from_millis(500));

  // A live waiter still resolves immediately on commit without walking dead slots.
  let live = match table.begin(99) {
    IdemBegin::InFlight(w) => w,
    _ => panic!("expected InFlight"),
  };
  let mut live_fut = pin!(live.wait());
  assert!(matches!(live_fut.as_mut().poll(&mut cx), Poll::Pending));

  guard.commit(IdemOutcome::Ok(vec![7, 8, 9]));
  assert_eq!(
    live_fut.as_mut().poll(&mut cx),
    Poll::Ready(Some(IdemOutcome::Ok(vec![7, 8, 9])))
  );
}

#[test]
fn waiter_across_abort_and_reacquire_resolves_to_none_without_hanging() {
  let table = IdemTable::new(8, Duration::from_secs(60));
  let guard_a = match table.begin(42) {
    IdemBegin::Execute(g) => g,
    _ => panic!("expected Execute for A"),
  };
  let waiter_b = match table.begin(42) {
    IdemBegin::InFlight(w) => w,
    _ => panic!("expected InFlight for B"),
  };

  let waker = Waker::noop();
  let mut cx = Context::from_waker(waker);
  let mut fut_b = pin!(waiter_b.wait());
  assert!(matches!(fut_b.as_mut().poll(&mut cx), Poll::Pending));

  // A aborts (drops guard), and C immediately starts a fresh InFlight attempt on key 42
  // before B gets polled again. B must observe A's abort (`None`) rather than waiting on C.
  drop(guard_a);
  let guard_c = match table.begin(42) {
    IdemBegin::Execute(g) => g,
    _ => panic!("expected Execute for C"),
  };

  assert_eq!(fut_b.as_mut().poll(&mut cx), Poll::Ready(None));
  drop(guard_c);
}

#[test]
fn waiter_across_commit_evict_and_reacquire_resolves_original_outcome() {
  let table = IdemTable::new(1, Duration::from_secs(60));
  let guard_a = match table.begin(7) {
    IdemBegin::Execute(g) => g,
    _ => panic!("expected Execute for A"),
  };
  let waiter_b = match table.begin(7) {
    IdemBegin::InFlight(w) => w,
    _ => panic!("expected InFlight for B"),
  };

  let waker = Waker::noop();
  let mut cx = Context::from_waker(waker);
  let mut fut_b = pin!(waiter_b.wait());
  assert!(matches!(fut_b.as_mut().poll(&mut cx), Poll::Pending));

  // A commits, then key 8 evicts key 7's Done entry, then key 7 is re-acquired as C InFlight
  // (evicting key 8) before B is polled again. B must resolve immediately with A's outcome.
  let expected = IdemOutcome::Ok(vec![11, 22, 33]);
  guard_a.commit(expected.clone());
  match table.begin(8) {
    IdemBegin::Execute(g8) => g8.commit(IdemOutcome::Ok(vec![88])),
    _ => panic!("expected Execute for evictor key 8"),
  }
  let guard_c = match table.begin(7) {
    IdemBegin::Execute(g) => g,
    _ => panic!("expected Execute for C re-acquiring key 7"),
  };

  assert_eq!(fut_b.as_mut().poll(&mut cx), Poll::Ready(Some(expected)));
  drop(guard_c);
}

#[test]
fn commit_without_waiter_skips_payload_clone_and_preserves_cached_outcome() {
  let table = IdemTable::new(16, Duration::from_secs(60));
  let guard = match table.begin(100) {
    IdemBegin::Execute(g) => g,
    _ => panic!("expected Execute"),
  };
  let payload = vec![0x5a_u8; 4096];

  // Even after a transient waiter was constructed and dropped before commit,
  // strong_count returns to 2 so commit performs 0 heap allocations.
  let dropped_waiter = match table.begin(100) {
    IdemBegin::InFlight(w) => w,
    _ => panic!("expected InFlight"),
  };
  drop(dropped_waiter);

  ALLOC_CNT.with(|c| c.set(0));
  guard.commit(IdemOutcome::Ok(payload));
  let commit_allocs = ALLOC_CNT.with(Cell::get);
  assert_eq!(
    commit_allocs, 0,
    "commit without waiters must not clone payload"
  );

  assert_eq!(
    table.query(100),
    Some(IdemState::Done(IdemOutcome::Ok(vec![0x5a_u8; 4096])))
  );
}

#[test]
fn commit_with_multiple_concurrent_waiters_wakes_all_with_exact_payload() {
  let table = IdemTable::new(16, Duration::from_secs(60));
  let guard = match table.begin(200) {
    IdemBegin::Execute(g) => g,
    _ => panic!("expected Execute"),
  };
  let w1 = match table.begin(200) {
    IdemBegin::InFlight(w) => w,
    _ => panic!("expected InFlight w1"),
  };
  let w2 = match table.begin(200) {
    IdemBegin::InFlight(w) => w,
    _ => panic!("expected InFlight w2"),
  };
  let w3 = match table.begin(200) {
    IdemBegin::InFlight(w) => w,
    _ => panic!("expected InFlight w3"),
  };
  let w_drop = match table.begin(200) {
    IdemBegin::InFlight(w) => w,
    _ => panic!("expected InFlight w_drop"),
  };

  let waker = Waker::noop();
  let mut cx = Context::from_waker(waker);
  let mut f1 = pin!(w1.wait());
  let mut f2 = pin!(w2.wait());
  let mut f3 = pin!(w3.wait());
  assert!(matches!(f1.as_mut().poll(&mut cx), Poll::Pending));
  assert!(matches!(f2.as_mut().poll(&mut cx), Poll::Pending));
  assert!(matches!(f3.as_mut().poll(&mut cx), Poll::Pending));
  {
    let mut f_drop = pin!(w_drop.wait());
    assert!(matches!(f_drop.as_mut().poll(&mut cx), Poll::Pending));
  }

  let expected = IdemOutcome::Ok(vec![0x33_u8; 1024]);
  guard.commit(expected.clone());
  assert_eq!(
    f1.as_mut().poll(&mut cx),
    Poll::Ready(Some(expected.clone()))
  );
  assert_eq!(
    f2.as_mut().poll(&mut cx),
    Poll::Ready(Some(expected.clone()))
  );
  assert_eq!(f3.as_mut().poll(&mut cx), Poll::Ready(Some(expected)));
}
