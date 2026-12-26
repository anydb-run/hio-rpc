//! Receive reassembly compaction must stay amortised: consuming a window in
//! small reads may move each buffered byte only a constant number of times.

use hio_quic_core::{
  error::Error,
  stream::{Assembler, MAX_SPARSE_CHUNKS, RetiredSet},
};

/// Flow-control window used by the scenario.
const WINDOW: usize = 256 * 1024;
/// Application read size, matching the H3 body chunk.
const READ: usize = 16 * 1024;

#[test]
fn small_reads_compact_amortised_constant() {
  let expected: Vec<u8> = (0..WINDOW).map(|idx| idx as u8).collect();
  let mut asm = Assembler::default();
  asm.insert(0, &expected, true).expect("full window");

  let mut out = vec![0_u8; READ];
  let mut moved = 0_usize;
  let mut peak = 0_usize;
  let mut consumed = 0_usize;
  loop {
    let base = asm.base();
    let len = asm.buf_len();
    let n = asm.read(&mut out);
    if n == 0 {
      break;
    }
    assert_eq!(&out[..n], &expected[consumed..consumed + n]);
    consumed += n;
    // `compact` only runs when `base` advances, and it memmoves the unread
    // tail: `len` minus every byte consumed since the previous base.
    if asm.base() != base {
      moved += len - (asm.read_off - base) as usize;
    }
    peak = peak.max(asm.buf_len());
  }

  assert_eq!(consumed, WINDOW);
  assert!(
    moved <= 2 * WINDOW,
    "moved {moved} bytes for a {WINDOW}-byte window"
  );
  assert!(
    peak <= 2 * WINDOW,
    "buffered {peak} bytes for a {WINDOW}-byte window"
  );
}

#[test]
fn rl2_03_sparse_oob_allocates_only_received_bytes_and_merges_cleanly() {
  let mut asm = Assembler::default();
  // 1-byte OOB frame at end of 256 KiB window must not preallocate the 256 KiB gap.
  asm.insert(WINDOW as u64 - 1, &[0xAB], false).unwrap();
  assert!(asm.buf_len() <= 64, "buf_len was {}", asm.buf_len());
  assert_eq!(asm.readable(), 0);

  // Overlaps and adjacent out-of-order chunks merge cleanly and reject inconsistent FIN.
  asm.insert(10, b"0123456789", false).unwrap();
  asm.insert(15, b"56789ABCDE", false).unwrap();
  asm.insert(5, b"VWXYZ01", false).unwrap();
  assert_eq!(asm.buf_len(), 1 + 20);
  assert!(matches!(asm.insert(20, b"", true), Err(Error::FinalSize)));

  // Fill the missing prefixes and verify contiguous byte-exact read + FIN completion.
  let mut prefix = vec![0_u8; WINDOW - 1];
  for (i, b) in prefix.iter_mut().enumerate() {
    *b = (i & 0xFF) as u8;
  }
  prefix[5..25].copy_from_slice(b"VWXYZ0123456789ABCDE");
  asm.insert(0, &prefix, false).unwrap();
  asm.insert(WINDOW as u64, &[], true).unwrap();

  let mut got = Vec::with_capacity(WINDOW);
  let mut scratch = [0_u8; 4096];
  loop {
    let n = asm.read(&mut scratch);
    if n == 0 {
      break;
    }
    got.extend_from_slice(&scratch[..n]);
  }
  assert_eq!(got.len(), WINDOW);
  assert_eq!(&got[..WINDOW - 1], &prefix[..]);
  assert_eq!(got[WINDOW - 1], 0xAB);
  assert!(asm.complete());
  assert_eq!(asm.buf_len(), 0);
}

#[test]
fn rl2_03_repeated_oob_peaks_drop_memory_to_zero() {
  let mut asm = Assembler::default();
  let mut off = 0_u64;
  let mut buf = [0_u8; 128];
  for round in 0..1_000_u64 {
    let tail_off = off + 64 * 1024;
    asm.insert(tail_off, &[round as u8; 8], false).unwrap();
    assert_eq!(asm.buf_len(), 8);
    let head = vec![0x11_u8; 64 * 1024];
    asm.insert(off, &head, false).unwrap();
    let mut read = 0;
    while read < 64 * 1024 + 8 {
      let n = asm.read(&mut buf);
      assert!(n > 0);
      read += n;
    }
    assert_eq!(asm.buf_len(), 0);
    assert_eq!(asm.readable(), 0);
    off = tail_off + 8;
  }
}

#[test]
fn r2l2_04_sparse_single_byte_fragments_bounded_by_max_sparse_chunks() {
  let mut asm = Assembler::default();
  let mut accepted = 0_usize;
  let mut rejected = 0_usize;

  for idx in 0..100_000_u64 {
    let offset = 1 + idx * 2;
    match asm.insert(offset, &[idx as u8], false) {
      Ok(()) => accepted += 1,
      Err(Error::FlowControl) => rejected += 1,
      Err(other) => panic!("unexpected assembler error: {other:?}"),
    }
    assert!(
      asm.sparse_chunk_cnt() <= MAX_SPARSE_CHUNKS,
      "sparse_chunk_cnt {} exceeded limit {}",
      asm.sparse_chunk_cnt(),
      MAX_SPARSE_CHUNKS
    );
  }

  assert_eq!(accepted, MAX_SPARSE_CHUNKS);
  assert_eq!(rejected, 100_000 - MAX_SPARSE_CHUNKS);
  assert_eq!(asm.buf_len(), MAX_SPARSE_CHUNKS);

  // Contiguous prefix delivery still succeeds at the sparse limit and frees chunks.
  asm.insert(0, &[0xAA], false).unwrap();
  assert_eq!(asm.sparse_chunk_cnt(), MAX_SPARSE_CHUNKS - 1);
  assert_eq!(asm.readable(), 2);
}

#[test]
fn r2l2_04_reverse_adjacent_chunks_coalesce_to_single_chunk() {
  let mut asm = Assembler::default();

  // Reverse delivery of 100 adjacent 16-byte chunks above offset 0 must backward-coalesce into 1 chunk.
  for i in (1..=100_u64).rev() {
    let payload = [i as u8; 16];
    asm.insert(i * 16, &payload, false).unwrap();
    assert_eq!(
      asm.sparse_chunk_cnt(),
      1,
      "expected 1 coalesced chunk at reverse step {i}, got {}",
      asm.sparse_chunk_cnt()
    );
  }
  assert_eq!(asm.buf_len(), 1600);

  // Also test bridging an interior gap between two existing chunks.
  let gap_base = 200 * 16_u64;
  asm.insert(gap_base, &[0x11; 16], false).unwrap();
  asm.insert(gap_base + 32, &[0x33; 16], false).unwrap();
  assert_eq!(asm.sparse_chunk_cnt(), 3);
  asm.insert(gap_base + 16, &[0x22; 16], false).unwrap();
  assert_eq!(asm.sparse_chunk_cnt(), 2);

  // Filling [0..16) promotes the entire reverse-coalesced run into contiguous head.
  asm.insert(0, &[0xEE; 16], false).unwrap();
  assert_eq!(asm.sparse_chunk_cnt(), 1);
  assert_eq!(asm.readable(), 1616);
  let mut out = vec![0_u8; 1616];
  assert_eq!(asm.read(&mut out), 1616);
  assert_eq!(&out[..16], &[0xEE; 16]);
  for i in 1..=100_usize {
    assert_eq!(&out[i * 16..(i + 1) * 16], &[i as u8; 16]);
  }
}

#[test]
fn r3l2_02_reverse_single_byte_64k_coalesces_within_merge_cap() {
  const MERGE_CAP: u64 = 64 * 1024;
  let mut asm = Assembler::default();

  // Reverse 1-byte frames over the full 64 KiB merge window must coalesce into 1 sparse chunk.
  for off in (1..=MERGE_CAP).rev() {
    let byte = ((off * 131 + 17) & 0xFF) as u8;
    asm.insert(off, &[byte], false).unwrap();
    assert_eq!(asm.sparse_chunk_cnt(), 1);
  }
  assert_eq!(asm.buf_len(), MERGE_CAP as usize);

  // One more adjacent byte beyond 64 KiB must stay a separate chunk instead of exceeding the cap.
  let extra_off = MERGE_CAP + 1;
  let extra_byte = ((extra_off * 131 + 17) & 0xFF) as u8;
  asm.insert(extra_off, &[extra_byte], true).unwrap();
  assert_eq!(asm.sparse_chunk_cnt(), 2);

  // Delivering byte 0 promotes both chunks cleanly in order.
  let byte0 = 17_u8;
  asm.insert(0, &[byte0], false).unwrap();
  assert_eq!(asm.sparse_chunk_cnt(), 0);
  let total = (MERGE_CAP + 2) as usize;
  assert_eq!(asm.readable(), total);

  let mut out = vec![0_u8; total];
  assert_eq!(asm.read(&mut out), total);
  assert!(asm.complete());
  assert_eq!(asm.buf_len(), 0);
  for (idx, &got) in out.iter().enumerate() {
    let expected = ((idx as u64 * 131 + 17) & 0xFF) as u8;
    assert_eq!(got, expected, "mismatch at offset {idx}");
  }
}

#[test]
fn r3l2_02_right_to_left_bridge_and_wrapped_promote_preserve_exact_bytes() {
  let mut asm = Assembler::default();

  // Large right-hand tail (32 KiB) preceded by alternating 1B chunks and 1B holes.
  const TAIL_OFF: u64 = 32 * 1024;
  const TAIL_LEN: usize = 32 * 1024;
  let tail: Vec<u8> = (0..TAIL_LEN)
    .map(|i| (((TAIL_OFF + i as u64) * 73 + 5) & 0xFF) as u8)
    .collect();
  asm.insert(TAIL_OFF, &tail, false).unwrap();

  const PAIR_CNT: u64 = 2048;
  const PREFIX_START: u64 = TAIL_OFF - PAIR_CNT * 2;
  for idx in 0..PAIR_CNT {
    let off = PREFIX_START + idx * 2;
    let byte = ((off * 73 + 5) & 0xFF) as u8;
    asm.insert(off, &[byte], false).unwrap();
  }
  assert_eq!(asm.sparse_chunk_cnt(), PAIR_CNT as usize + 1);

  // Fill every 1-byte hole from right to left so each bridge merges a tiny prefix into the large tail.
  for idx in (0..PAIR_CNT).rev() {
    let hole_off = PREFIX_START + idx * 2 + 1;
    let byte = ((hole_off * 73 + 5) & 0xFF) as u8;
    asm.insert(hole_off, &[byte], false).unwrap();
    assert_eq!(asm.sparse_chunk_cnt(), idx as usize + 1);
  }
  assert_eq!(asm.sparse_chunk_cnt(), 1);

  // Also cover partial overlap inside the front wrapped slice (`skip < head.len()`) during
  // promotion, plus `new_len >= next_len` bridging when `prev + slice` outweighs `next`.
  let prefix_len = PREFIX_START as usize;
  let prefix: Vec<u8> = (0..prefix_len + 64)
    .map(|i| ((i as u64 * 73 + 5) & 0xFF) as u8)
    .collect();
  asm.insert(0, &prefix, false).unwrap();
  assert_eq!(asm.sparse_chunk_cnt(), 0);

  let big_prev_off = TAIL_OFF + TAIL_LEN as u64 + 16;
  asm.insert(big_prev_off, &[0x44; 1024], false).unwrap();
  asm.insert(big_prev_off + 1025, &[0x66; 8], false).unwrap();
  asm.insert(big_prev_off + 1024, &[0x55], false).unwrap();
  assert_eq!(asm.sparse_chunk_cnt(), 1);

  let gap = [0x33_u8; 16];
  asm.insert(TAIL_OFF + TAIL_LEN as u64, &gap, false).unwrap();
  asm.insert(big_prev_off + 1033, &[], true).unwrap();

  let total = (big_prev_off + 1033) as usize;
  let mut out = vec![0_u8; total];
  assert_eq!(asm.read(&mut out), total);
  assert!(asm.complete());
  assert_eq!(asm.buf_len(), 0);

  let mid_end = (TAIL_OFF + TAIL_LEN as u64) as usize;
  for (idx, &got) in out[..mid_end].iter().enumerate() {
    let expected = ((idx as u64 * 73 + 5) & 0xFF) as u8;
    assert_eq!(got, expected, "mismatch at offset {idx}");
  }
  assert_eq!(&out[mid_end..mid_end + 16], &[0x33; 16]);
  assert_eq!(&out[mid_end + 16..mid_end + 16 + 1024], &[0x44; 1024]);
  assert_eq!(out[mid_end + 16 + 1024], 0x55);
  assert_eq!(&out[mid_end + 16 + 1025..], &[0x66; 8]);
}

#[test]
fn ar11_01_promote_wrapped_chunk_skips_past_head_into_tail_slice() {
  let mut asm = Assembler::default();

  // Exact power-of-2 tail (`32 KiB`) starts at `VecDeque` ring index 0 (`cap == 32 KiB`).
  const TAIL_OFF: u64 = 32 * 1024;
  const TAIL_LEN: usize = 32 * 1024;
  let tail: Vec<u8> = (0..TAIL_LEN)
    .map(|i| (((TAIL_OFF + i as u64) * 97 + 13) & 0xFF) as u8)
    .collect();
  asm.insert(TAIL_OFF, &tail, true).unwrap();

  // Prepend 4096 bytes backwards so `VecDeque` doubles capacity to 64 KiB and wraps `head`
  // to `[61440..65536)` (`head.len() == 4096`), leaving `tail` in `[0..32768)`.
  const PREPEND_LEN: u64 = 4096;
  const CHUNK_START: u64 = TAIL_OFF - PREPEND_LEN;
  for off in (CHUNK_START..TAIL_OFF).rev() {
    let byte = ((off * 97 + 13) & 0xFF) as u8;
    asm.insert(off, &[byte], false).unwrap();
  }
  assert_eq!(asm.sparse_chunk_cnt(), 1);

  // Overlap past the entire 4096-byte `head` slice and 1234 bytes into `tail` (`skip == 5330 >= 4096`),
  // exercising `promote_chunks`'s `skip >= head.len()` branch.
  const TAIL_OVERLAP: usize = 1234;
  let prefix_len = TAIL_OFF as usize + TAIL_OVERLAP;
  let prefix: Vec<u8> = (0..prefix_len)
    .map(|i| ((i as u64 * 97 + 13) & 0xFF) as u8)
    .collect();
  asm.insert(0, &prefix, false).unwrap();
  assert_eq!(asm.sparse_chunk_cnt(), 0);

  let total = TAIL_OFF as usize + TAIL_LEN;
  assert_eq!(asm.readable(), total);
  let mut out = vec![0_u8; total];
  assert_eq!(asm.read(&mut out), total);
  assert!(asm.complete());
  assert_eq!(asm.buf_len(), 0);

  for (idx, &got) in out.iter().enumerate() {
    let expected = ((idx as u64 * 97 + 13) & 0xFF) as u8;
    assert_eq!(got, expected, "mismatch at offset {idx}");
  }
}

#[test]
fn r5l2_22_retired_set_coalesces_ranges_and_bounds_memory() {
  let mut set = RetiredSet::default();

  // Hold index 0 unretired while retiring 1..=100_000 sequentially.
  for idx in 1..=100_000_u64 {
    assert!(set.insert(idx));
  }
  assert_eq!(set.front(), 0);
  assert_eq!(set.count(), 100_000);
  assert_eq!(set.range_cnt(), 1);
  assert!(!set.contains(0));
  assert!(set.contains(1));
  assert!(set.contains(50_000));
  assert!(set.contains(100_000));
  assert!(!set.contains(100_001));

  // Duplicate insertion must remain idempotent.
  assert!(!set.insert(50_000));
  assert_eq!(set.count(), 100_000);
  assert_eq!(set.range_cnt(), 1);

  // Retiring index 0 folds the entire run into the contiguous prefix.
  assert!(set.insert(0));
  assert_eq!(set.front(), 100_001);
  assert_eq!(set.range_cnt(), 0);
  assert_eq!(set.count(), 100_001);
  assert!(set.contains(0));

  // Even/odd interleaved insertions must coalesce rather than retain singletons.
  let base = 100_002_u64;
  for i in 0..100_u64 {
    assert!(set.insert(base + i * 2));
  }
  assert_eq!(set.range_cnt(), 100);
  assert_eq!(set.count(), 100_101);
  assert!(!set.contains(100_001));

  for i in (0..100_u64).rev() {
    assert!(set.insert(base + i * 2 - 1));
    assert_eq!(set.range_cnt(), i as usize);
  }
  // `100_001` (`i == 0`) bridged `[0, 100_001)` directly with `[100_002, 100_200]`.
  assert_eq!(set.front(), 100_201);
  assert_eq!(set.range_cnt(), 0);
  assert_eq!(set.count(), 100_201);
  for idx in 0..=100_200_u64 {
    assert!(set.contains(idx));
  }

  // Reverse sequential insertion above a gap also coalesces into 1 range, then folds.
  for idx in (100_202..=200_000_u64).rev() {
    assert!(set.insert(idx));
    assert_eq!(set.range_cnt(), 1);
  }
  assert!(!set.contains(100_201));
  assert!(set.insert(100_201));
  assert_eq!(set.front(), 200_001);
  assert_eq!(set.range_cnt(), 0);
  assert_eq!(set.count(), 200_001);

  // Boundary: retiring u64::MAX and u64::MAX - 1 in either order remains idempotent.
  let mut max_first = RetiredSet::default();
  assert!(max_first.insert(u64::MAX));
  assert!(max_first.contains(u64::MAX));
  assert!(!max_first.insert(u64::MAX));
  assert_eq!(max_first.count(), 1);
  assert!(max_first.insert(u64::MAX - 1));
  assert!(max_first.contains(u64::MAX - 1));
  assert!(max_first.contains(u64::MAX));
  assert!(!max_first.insert(u64::MAX));
  assert!(!max_first.insert(u64::MAX - 1));
  assert_eq!(max_first.count(), 2);
  assert_eq!(max_first.range_cnt(), 1);

  let mut max_second = RetiredSet::default();
  assert!(max_second.insert(u64::MAX - 1));
  assert!(max_second.insert(u64::MAX));
  assert!(max_second.contains(u64::MAX - 1));
  assert!(max_second.contains(u64::MAX));
  assert!(!max_second.insert(u64::MAX));
  assert_eq!(max_second.count(), 2);
  assert_eq!(max_second.range_cnt(), 1);
}
