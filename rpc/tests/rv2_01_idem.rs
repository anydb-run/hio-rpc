//! Regression tests for RV2_01 (`IdemTable` hard capacity, O(1) eviction, and
//! waiter slot reclamation on cancellation).

use std::{
  future::Future,
  pin::pin,
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

use hio_rpc::{IdemBegin, IdemOutcome, IdemTable};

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
    let mut fut = pin!(waiter);
    assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
  }
  assert!(started.elapsed() < Duration::from_millis(500));

  // A live waiter still resolves immediately on commit without walking dead slots.
  let live = match table.begin(99) {
    IdemBegin::InFlight(w) => w,
    _ => panic!("expected InFlight"),
  };
  let mut live_fut = pin!(live);
  assert!(matches!(live_fut.as_mut().poll(&mut cx), Poll::Pending));

  guard.commit(IdemOutcome::Ok(vec![7, 8, 9]));
  assert_eq!(
    live_fut.as_mut().poll(&mut cx),
    Poll::Ready(Some(IdemOutcome::Ok(vec![7, 8, 9])))
  );
}
