//! Receive reassembly compaction must stay amortised: consuming a window in
//! small reads may move each buffered byte only a constant number of times.

use hio_quic_core::stream::Assembler;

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
