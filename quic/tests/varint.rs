//! Length fields decoded from the wire must never truncate to the pointer width.
//!
//! An eight-byte variable-length integer can carry up to `2^62 - 1`. On a
//! 32-bit target the old `as usize` conversion silently wrapped such a length,
//! letting a short slice pass as a huge frame or transport parameter. Every
//! decoder now compares the length against the bytes left before casting, so
//! the value is rejected as `Short` on every pointer width and the cast cannot
//! truncate.

use hio_quic::{CoreError as Error, frame, packet, transport::TransportParam, varint::Reader};

/// `2^32 + 1` encoded as an eight-byte variable-length integer.
const HUGE: [u8; 8] = [0xc0, 0, 0, 0, 1, 0, 0, 1];

fn assert_short(bytes: &[u8]) {
  let mut rd = Reader::new(bytes);
  assert!(matches!(frame::decode_ref(&mut rd), Err(Error::Short)));
}

#[test]
fn var_usize_rejects_a_length_larger_than_the_buffer() {
  let mut huge = Reader::new(&HUGE);
  assert!(matches!(huge.var_usize(), Err(Error::Short)));
  assert_eq!(huge.pos(), 8, "the length field is consumed once");

  // A two-byte length equal to the bytes left is the accepted boundary.
  let mut exact = Reader::new(&[0x40, 0x02, 0xaa, 0xbb]);
  assert_eq!(exact.var_usize().expect("fits the buffer"), 2);
}

#[test]
fn frame_lengths_beyond_the_pointer_width_are_short() {
  // CRYPTO: type, offset zero, oversized length.
  let mut crypto = vec![0x06, 0x00];
  crypto.extend_from_slice(&HUGE);
  assert_short(&crypto);
  // STREAM with an explicit length: type, id zero, oversized length.
  let mut stream = vec![0x0a, 0x00];
  stream.extend_from_slice(&HUGE);
  assert_short(&stream);
  // NEW_TOKEN: type, oversized token length.
  let mut new_token = vec![0x07];
  new_token.extend_from_slice(&HUGE);
  assert_short(&new_token);
  // Transport CONNECTION_CLOSE: type, code, frame type, oversized reason.
  let mut close = vec![0x1c, 0x00, 0x00];
  close.extend_from_slice(&HUGE);
  assert_short(&close);
}

#[test]
fn transport_parameter_length_beyond_the_pointer_width_is_invalid() {
  // MAX_DATA with an oversized body length.
  let mut param = vec![0x04];
  param.extend_from_slice(&HUGE);
  assert!(matches!(
    TransportParam::decode(&param),
    Err(Error::TransportParam(_))
  ));
}

#[test]
fn initial_token_length_beyond_the_pointer_width_is_short() {
  let mut pkt = vec![0xc0];
  pkt.extend_from_slice(&1_u32.to_be_bytes());
  pkt.push(8);
  pkt.extend_from_slice(&[1_u8; 8]);
  pkt.push(8);
  pkt.extend_from_slice(&[2_u8; 8]);
  pkt.extend_from_slice(&HUGE);
  assert!(matches!(packet::parse(&pkt, 0, 0), Err(Error::Short)));
}

#[test]
fn version_negotiation_token_offset_is_absolute() {
  // A Version Negotiation packet behind a coalesced prefix; every offset is
  // relative to the datagram until `rebase` moves it to the packet start.
  let mut pkt = vec![0xaa_u8; 4];
  pkt.extend_from_slice(&[0x80]);
  pkt.extend_from_slice(&0_u32.to_be_bytes());
  pkt.push(8);
  pkt.extend_from_slice(&[1_u8; 8]);
  pkt.push(8);
  pkt.extend_from_slice(&[2_u8; 8]);
  let mut meta = packet::parse(&pkt, 4, 0).expect("version negotiation");
  assert_eq!(meta.token_off, 4);
  meta.rebase(4);
  assert_eq!(meta.token_off, 0);
}
