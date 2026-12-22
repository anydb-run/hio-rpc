//! Stream reassembly under duplicate, overlapping and out-of-order frames.

use hio_quic::stream::Assembler;

/// Small deterministic generator.
struct Rng {
  /// State.
  state: u64,
}

impl Rng {
  /// Next value.
  fn next(&mut self) -> u64 {
    let mut val = self.state;
    val ^= val << 13;
    val ^= val >> 7;
    val ^= val << 17;
    self.state = val;
    val
  }

  /// Value below `bound`.
  fn below(&mut self, bound: usize) -> usize {
    (self.next() as usize) % bound
  }
}

#[test]
fn out_of_order_overlapping_frame_reassembles_exactly() {
  let len = 4096;
  let expected: Vec<u8> = (0..len).map(|idx| (idx as u8).wrapping_mul(7)).collect();
  let mut piece_li: Vec<(usize, Vec<u8>)> = Vec::new();
  // Overlapping windows of random size, inserted in a shuffled order.
  let mut rng = Rng { state: 0x1234_5678 };
  let mut off = 0_usize;
  while off < len {
    let size = 1 + rng.below(300);
    let start = off.saturating_sub(rng.below(40));
    let end = (start + size).min(len);
    piece_li.push((start, expected[start..end].to_vec()));
    off = end.max(off + 1);
  }
  // Duplicate a few frames to exercise idempotence.
  for _ in 0..8 {
    let pick = rng.below(piece_li.len());
    piece_li.push(piece_li[pick].clone());
  }
  for idx in (1..piece_li.len()).rev() {
    let swap = rng.below(idx + 1);
    piece_li.swap(idx, swap);
  }
  let mut asm = Assembler::default();
  for (start, data) in &piece_li {
    asm.insert(*start as u64, data, false).expect("insert");
  }
  let mut out = Vec::new();
  let mut buf = [0_u8; 97];
  loop {
    let n = asm.read(&mut buf);
    if n == 0 {
      break;
    }
    out.extend_from_slice(&buf[..n]);
  }
  assert_eq!(out.len(), expected.len());
  assert_eq!(out, expected);
}

#[test]
fn interleaved_retransmission_never_repeats_consumed_byte() {
  let len = 8192;
  let expected: Vec<u8> = (0..len).map(|idx| (idx as u8).wrapping_mul(13)).collect();
  // Pieces delivered in random order, many duplicated, while reads happen
  // between insertions just like a live CRYPTO stream.
  let mut rng = Rng { state: 0xdead_beef };
  let mut piece_li: Vec<(usize, Vec<u8>)> = Vec::new();
  let mut off = 0_usize;
  while off < len {
    let size = 1 + rng.below(700);
    let start = off.saturating_sub(rng.below(120));
    let end = (start + size).min(len);
    piece_li.push((start, expected[start..end].to_vec()));
    off = end.max(off + 1);
  }
  for _ in 0..40 {
    let pick = rng.below(piece_li.len());
    piece_li.push(piece_li[pick].clone());
  }
  let mut asm = Assembler::default();
  let mut fed = Vec::new();
  let mut buf = [0_u8; 211];
  for (start, data) in &piece_li {
    asm.insert(*start as u64, data, false).expect("insert");
    if rng.below(3) == 0 {
      loop {
        let n = asm.read(&mut buf);
        if n == 0 {
          break;
        }
        fed.extend_from_slice(&buf[..n]);
        if rng.below(3) == 0 {
          break;
        }
      }
    }
  }
  loop {
    let n = asm.read(&mut buf);
    if n == 0 {
      break;
    }
    fed.extend_from_slice(&buf[..n]);
  }
  assert_eq!(fed.len(), expected.len());
  assert_eq!(fed, expected);
}

#[test]
fn final_size_cannot_change() {
  let mut asm = Assembler::default();
  asm.insert(0, b"abc", true).expect("first fin");
  assert_eq!(asm.final_size, Some(3));
  assert!(asm.insert(0, b"abcd", false).is_err());
  assert!(asm.insert(1, b"xyz", true).is_err());
  assert!(asm.insert(0, b"abc", true).is_ok());
}

#[test]
fn fin_below_buffered_or_consumed_data_is_rejected() {
  let mut asm = Assembler::default();
  // Out-of-order data beyond the proposed final size.
  asm.insert(10, b"late", false).expect("out-of-order data");
  assert!(asm.insert(0, b"abc", true).is_err());
  assert_eq!(asm.final_size, None);

  // A final size behind bytes already consumed.
  let mut asm = Assembler::default();
  asm.insert(0, b"abcdef", false).expect("insert");
  let mut buf = [0_u8; 6];
  assert_eq!(asm.read(&mut buf), 6);
  assert!(asm.insert(0, b"ab", true).is_err());

  // A chunk that begins exactly at the final size is consistent.
  let mut asm = Assembler::default();
  asm.insert(5, b"x", false).expect("suffix");
  asm.insert(0, b"abcdef", true).expect("fin covers suffix");
  assert_eq!(asm.final_size, Some(6));
}

#[test]
fn consumed_prefix_is_ignored() {
  let mut asm = Assembler::default();
  asm.insert(0, b"abcdef", false).expect("insert");
  let mut buf = [0_u8; 3];
  assert_eq!(asm.read(&mut buf), 3);
  assert_eq!(&buf, b"abc");
  assert_eq!(asm.read_off, 3);
  // A duplicate of the consumed prefix and a crossing range both collapse.
  asm.insert(1, b"bcdefg", false).expect("overlap");
  assert_eq!(asm.read(&mut buf), 3);
  assert_eq!(&buf, b"def");
  assert_eq!(asm.read(&mut buf), 1);
  assert_eq!(&buf[..1], b"g");
}

#[test]
fn single_byte_out_of_order_frames_reassemble_once() {
  let len = 8192;
  let expected: Vec<u8> = (0..len).map(|idx| (idx as u8).wrapping_mul(31)).collect();
  let mut asm = Assembler::default();
  // Odd bytes first; the hole at offset zero must keep everything unreadable.
  for idx in (1..len).step_by(2) {
    asm
      .insert(idx as u64, &expected[idx..idx + 1], false)
      .expect("odd byte");
  }
  assert_eq!(asm.readable(), 0);
  for idx in (0..len).step_by(2) {
    asm
      .insert(idx as u64, &expected[idx..idx + 1], false)
      .expect("even byte");
  }
  assert_eq!(asm.readable(), len);
  let mut out = vec![0_u8; len];
  assert_eq!(asm.read(&mut out), len);
  assert_eq!(out, expected);
}
