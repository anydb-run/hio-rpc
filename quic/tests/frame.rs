//! PADDING decoding: a run of zero bytes collapses into one frame.

use hio_quic::{
  frame::{self, Frame, FrameRef},
  varint::Reader,
};

/// Decodes every frame of `payload`, rejecting borrowed payload frames.
fn decode_all(payload: &[u8]) -> Vec<Frame> {
  let mut rd = Reader::new(payload);
  let mut li = Vec::new();
  while !rd.is_empty() {
    match frame::decode_ref(&mut rd).expect("decode frame") {
      FrameRef::Owned(frame) => li.push(frame),
      FrameRef::Crypto { .. } | FrameRef::Stream { .. } => {
        panic!("padding payload decoded as a borrowed frame")
      }
    }
  }
  li
}

#[test]
fn full_initial_padding_run_decodes_in_one_iteration() {
  let payload = [0_u8; 1200];
  let mut rd = Reader::new(&payload);
  let mut cnt = 0;
  while !rd.is_empty() {
    assert!(matches!(
      frame::decode_ref(&mut rd).expect("decode frame"),
      FrameRef::Owned(Frame::Padding)
    ));
    cnt += 1;
  }
  assert_eq!(cnt, 1);
  assert!(rd.is_empty());
}

#[test]
fn padding_run_at_the_start_is_one_frame() {
  assert_eq!(decode_all(&[0, 0, 0, 0x01]), [Frame::Padding, Frame::Ping]);
}

#[test]
fn padding_run_in_the_middle_is_one_frame() {
  assert_eq!(
    decode_all(&[0x01, 0, 0, 0x01]),
    [Frame::Ping, Frame::Padding, Frame::Ping]
  );
}

#[test]
fn padding_run_at_the_tail_is_one_frame() {
  assert_eq!(decode_all(&[0x01, 0, 0, 0]), [Frame::Ping, Frame::Padding]);
}

#[test]
fn padding_runs_surrounding_a_frame_stay_separate() {
  assert_eq!(
    decode_all(&[0x00, 0x01, 0x00]),
    [Frame::Padding, Frame::Ping, Frame::Padding]
  );
}

#[test]
fn padding_runs_between_frames_are_bounded_by_non_zero_bytes() {
  assert_eq!(
    decode_all(&[0x01, 0, 0, 0x01, 0, 0, 0, 0, 0x01]),
    [
      Frame::Ping,
      Frame::Padding,
      Frame::Ping,
      Frame::Padding,
      Frame::Ping,
    ]
  );
}
