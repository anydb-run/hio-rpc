//! Receive reassembly compaction must stay amortised: consuming a window in
//! small reads may move each buffered byte only a constant number of times.

use hio_quic_core::{
  error::Error,
  stream::{Assembler, MAX_SPARSE_CHUNKS},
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
