//! RFC 9000 §18 transport parameter decoding, with the preferred-address
//! layout checked against the exact byte order the specification defines.

use hio_quic::{CoreError as Error, transport::TransportParam, varint};

/// Identifier of `preferred_address`.
const PREFERRED_ADDRESS: u64 = 0xd;

/// Appends one transport parameter.
fn param_block(id: u64, body: &[u8]) -> Vec<u8> {
  let mut out = Vec::new();
  varint::put(&mut out, id);
  varint::put(&mut out, body.len() as u64);
  out.extend_from_slice(body);
  out
}

/// Builds the fixed part of a preferred address up to the connection ID.
fn preferred_head(ipv6_port: [u8; 2], cid_len: u8) -> Vec<u8> {
  let mut body = Vec::with_capacity(24 + 1 + 20 + 16);
  body.extend_from_slice(&[192, 0, 2, 1]);
  body.extend_from_slice(&[0x1f, 0x90]);
  body.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
  body.extend_from_slice(&ipv6_port);
  body.push(cid_len);
  body
}

/// Complete preferred-address body with `cid` and an optional extra tail.
fn preferred_body(ipv6_port: [u8; 2], cid: &[u8], tail: &[u8]) -> Vec<u8> {
  let mut body = preferred_head(ipv6_port, cid.len() as u8);
  body.extend_from_slice(cid);
  body.extend_from_slice(tail);
  body
}

/// A stateless reset token of the form the parameter carries.
fn token() -> [u8; 16] {
  [0x5a; 16]
}

#[test]
fn preferred_address_follows_the_ipv6_port_layout() {
  // The IPv6 port leads with 0x00. Reading the connection ID length at the old
  // offset (22) would see zero and reject this legal parameter.
  let body = preferred_body([0x00, 0x08], &[0x33; 8], &token());
  let param = TransportParam::decode(&param_block(PREFERRED_ADDRESS, &body))
    .expect("valid preferred address");
  assert!(param.preferred_address);
}

#[test]
fn preferred_address_accepts_the_largest_connection_id() {
  let body = preferred_body([0x1f, 0x91], &[0x44; 20], &token());
  let param =
    TransportParam::decode(&param_block(PREFERRED_ADDRESS, &body)).expect("20-byte connection id");
  assert!(param.preferred_address);
}

#[test]
fn preferred_address_rejects_malformed_body() {
  for bad in [
    // A zero-length connection ID is forbidden.
    preferred_body([0x1f, 0x91], &[], &token()),
    // Missing one token byte.
    preferred_body([0x1f, 0x91], &[0x55; 8], &[0; 15]),
    // One trailing byte after the token.
    preferred_body([0x1f, 0x91], &[0x55; 8], &[0; 17]),
    // A body that ends before the token.
    preferred_head([0x1f, 0x91], 8),
  ] {
    let err = TransportParam::decode(&param_block(PREFERRED_ADDRESS, &bad))
      .expect_err("malformed preferred address");
    assert!(matches!(err, Error::TransportParam(_)), "got {err:?}");
  }
}

#[test]
fn malformed_parameter_block_fails_as_transport_parameter() {
  let mut truncated = Vec::new();
  varint::put(&mut truncated, PREFERRED_ADDRESS);
  varint::put(&mut truncated, 40);
  truncated.extend_from_slice(&[0; 8]);
  let err = TransportParam::decode(&truncated).expect_err("truncated block");
  assert!(matches!(err, Error::TransportParam(_)), "got {err:?}");
}

#[test]
fn many_high_identifiers_are_rejected_as_duplicates_in_linear_time() {
  // A 64 KiB block can carry about 20 thousand distinct high identifiers; the
  // duplicate check must not rescan the seen set for each one.
  let mut block = Vec::new();
  for id in 64..20_064 {
    block.extend_from_slice(&param_block(id, b""));
  }
  TransportParam::decode(&block).expect("unique high identifiers");
  block.extend_from_slice(&param_block(64, b""));
  let err = TransportParam::decode(&block).expect_err("duplicate identifier");
  assert!(matches!(err, Error::TransportParam(_)), "got {err:?}");
}
