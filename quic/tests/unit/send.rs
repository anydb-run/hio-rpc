#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc<ClientConfig>"
)]
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, RootCertStore};

use super::*;
use crate::{
  config::{ClientCfg, EndpointCfg},
  crypto::{Side, initial_key_set, provider},
  error::code,
  packet,
  varint::Reader,
};

/// Client policy with a TLS configuration that never dials.
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc<ClientConfig>"
)]
fn client_cfg() -> ClientCfg {
  let tls = ClientConfig::builder_with_provider(Arc::new(provider()))
    .with_safe_default_protocol_versions()
    .expect("safe protocol versions")
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth();
  ClientCfg {
    cfg: EndpointCfg::default(),
    tls: Arc::new(tls),
  }
}

#[test]
fn application_space_crypto_is_packed_after_the_handshake() {
  let now = Instant::now();
  let addr = "127.0.0.1:4433".parse().expect("loopback address");
  let mut conn =
    Conn::new_client(&client_cfg(), addr, "localhost", now).expect("client connection");
  conn.established = true;
  conn.state = State::Established;
  conn.crypto_send[SPACE_DATA] = b"ticket".to_vec();
  let mut record = Vec::new();
  let mut ack_eliciting = false;
  conn.pack_crypto(SPACE_DATA, 1000, &mut record, &mut ack_eliciting);
  assert!(ack_eliciting);
  assert_eq!(conn.crypto_sent[SPACE_DATA], 6);
  assert!(matches!(
    record.as_slice(),
    [Frame::CryptoRef { offset: 0, len: 6 }]
  ));
  let mut decoded = Reader::new(&conn.frame_scratch);
  assert!(matches!(
    frame::decode_ref(&mut decoded).expect("decode"),
    frame::FrameRef::Crypto { offset: 0, data } if data == b"ticket"
  ));
}

#[test]
fn only_streams_with_work_are_queued_and_reaped() {
  use crate::stream::Stream;

  let now = Instant::now();
  let addr = "127.0.0.1:4433".parse().expect("loopback address");
  let mut conn =
    Conn::new_client(&client_cfg(), addr, "localhost", now).expect("client connection");
  conn.established = true;
  conn.send_max_data = u64::MAX;
  // A large table whose streams have nothing to send must not be scanned.
  for index in 0..10_000_u64 {
    let id = index * 4 + 1;
    conn.stream.insert(id, Stream::recv_only(id, 64 * 1024));
  }
  for index in 0..3_u64 {
    let id = index * 4;
    conn.stream.insert(id, Stream::send_only(id, u64::MAX));
    conn.write_stream(id, b"payload").expect("write");
  }
  assert_eq!(conn.send_ready.len(), 3);
  let mut record = Vec::new();
  let mut ack_eliciting = false;
  conn.pack_stream(10_000, &mut record, &mut ack_eliciting);
  assert!(ack_eliciting);
  assert_eq!(record.len(), 3);
  assert!(
    record
      .iter()
      .all(|frame| matches!(frame, Frame::StreamRef { .. }))
  );
  assert!(conn.send_ready.is_empty());

  // Reclaiming follows state transitions too, not the table size.
  conn.mark_done(1);
  assert_eq!(conn.done_cand.len(), 1);
  conn.reap_stream();
  assert!(conn.done_cand.is_empty());
  assert!(conn.stream.contains_key(&1));
}

/// Client connection with one send stream blocked by the given limits.
fn blocked_send(conn_max: u64, stream_max: u64) -> Conn {
  use crate::stream::Stream;

  let now = Instant::now();
  let addr = "127.0.0.1:4433".parse().expect("loopback address");
  let mut conn =
    Conn::new_client(&client_cfg(), addr, "localhost", now).expect("client connection");
  conn.established = true;
  conn.state = State::Established;
  conn.send_max_data = conn_max;
  conn.stream.insert(0, Stream::send_only(0, stream_max));
  conn.write_stream(0, b"payload").expect("write");
  let mut record = Vec::new();
  let mut ack_eliciting = false;
  conn.pack_stream(4096, &mut record, &mut ack_eliciting);
  assert!(ack_eliciting, "blocked frame must be ack-eliciting");
  conn
}

/// Decodes every frame left in the connection's frame scratch.
fn scratch_frames(conn: &Conn) -> Vec<Frame> {
  let mut rd = Reader::new(&conn.frame_scratch);
  let mut li = Vec::new();
  while !rd.is_empty() {
    li.push(owned(frame::decode_ref(&mut rd).expect("decode")));
  }
  li
}

/// Materializes a borrowed frame so tests can compare it with [`Frame`].
fn owned(frame: frame::FrameRef<'_>) -> Frame {
  match frame {
    frame::FrameRef::Crypto { offset, data } => Frame::Crypto {
      offset,
      data: data.to_vec(),
    },
    frame::FrameRef::Stream {
      id,
      offset,
      fin,
      data,
    } => Frame::Stream {
      id,
      offset,
      fin,
      data: data.to_vec(),
    },
    frame::FrameRef::Owned(frame) => frame,
  }
}

/// Decrypts `datagram` with the sender's own keys for `space` and returns its
/// frames, so a test sees exactly what the wire carries.
fn packet_frames(conn: &Conn, space: usize, datagram: &mut [u8]) -> Vec<Frame> {
  let dcid_len = if space == SPACE_DATA {
    conn.peer_cid.len()
  } else {
    0
  };
  let meta = packet::parse(datagram, 0, dcid_len).expect("parse packet");
  let key_set = conn.key_li[space].as_ref().expect("sender keys");
  let pn =
    packet::unprotect(key_set.local_hp.as_ref(), datagram, &meta, None).expect("unprotect packet");
  let header_len = packet::payload_off(&meta, datagram);
  let end = meta.end;
  let plain = packet::decrypt(
    key_set.local_pkt.as_ref(),
    &mut datagram[..end],
    header_len,
    pn,
  )
  .expect("decrypt packet");
  let mut rd = Reader::new(plain);
  let mut li = Vec::new();
  while !rd.is_empty() {
    li.push(owned(frame::decode_ref(&mut rd).expect("decode frame")));
  }
  li
}

#[test]
fn application_close_without_1rtt_keys_uses_a_transport_close() {
  let now = Instant::now();
  let addr = "127.0.0.1:4433".parse().expect("loopback address");
  let mut conn =
    Conn::new_client(&client_cfg(), addr, "localhost", now).expect("client connection");
  assert!(
    conn.key_li[SPACE_DATA].is_none(),
    "handshake is not done yet"
  );
  conn.close_app(0x100, b"stop", now);

  let mut out = Vec::new();
  let mut pool = Vec::new();
  conn
    .poll_transmit(now, &mut out, &mut pool)
    .expect("transmit close");
  let (_, mut datagram) = out.pop().expect("one close datagram");
  let frame_li = packet_frames(&conn, SPACE_INITIAL, &mut datagram);

  assert!(
    matches!(
      frame_li.as_slice(),
      [Frame::ConnectionClose { app: false, code: code::APPLICATION_ERROR, frame_type: Some(0), reason }, ..]
        if reason == "stop"
    ),
    "RFC 9000 §10.2.3 requires a transport close before 1-RTT keys: {frame_li:?}"
  );
  assert_eq!(
    conn.close_cause(),
    Some((true, 0x100, "stop".to_string())),
    "the local close cause keeps the application code"
  );
}

#[test]
fn application_close_with_1rtt_keys_stays_an_application_close() {
  let now = Instant::now();
  let addr = "127.0.0.1:4433".parse().expect("loopback address");
  let mut conn =
    Conn::new_client(&client_cfg(), addr, "localhost", now).expect("client connection");
  let cid = conn.local_cid.clone();
  // A real 1-RTT key set is not needed to check the frame choice.
  conn.key_li[SPACE_DATA] = Some(initial_key_set(&cid, Side::Client).expect("initial keys"));
  conn.close_app(0x100, b"stop", now);

  let mut out = Vec::new();
  let mut pool = Vec::new();
  conn
    .poll_transmit(now, &mut out, &mut pool)
    .expect("transmit close");
  let (_, mut datagram) = out.pop().expect("one close datagram");
  let frame_li = packet_frames(&conn, SPACE_DATA, &mut datagram);
  assert!(
    matches!(
      frame_li.as_slice(),
      [
        Frame::ConnectionClose {
          app: true,
          code: 0x100,
          frame_type: None,
          ..
        },
        ..
      ]
    ),
    "1-RTT keys let the application close travel unchanged: {frame_li:?}"
  );
}

#[test]
fn connection_block_reports_only_data_blocked() {
  let conn = blocked_send(0, 1000);
  let frames = scratch_frames(&conn);
  assert_eq!(frames, [Frame::DataBlocked(0)]);
}

#[test]
fn stream_block_reports_only_stream_data_blocked() {
  let conn = blocked_send(1000, 0);
  let frames = scratch_frames(&conn);
  assert_eq!(frames, [Frame::StreamDataBlocked { id: 0, limit: 0 }]);
}

#[test]
fn datagram_buffer_is_reused_after_recycling() {
  let mut pool = Vec::new();
  let mut datagram = take_buf(&mut pool, 1200);
  datagram.extend_from_slice(b"payload");
  let ptr = datagram.as_ptr();
  let capacity = datagram.capacity();
  recycle_buf(&mut pool, datagram);
  let reused = take_buf(&mut pool, 1200);
  assert_eq!(reused.as_ptr(), ptr, "the pooled allocation is reused");
  assert_eq!(reused.capacity(), capacity);
  assert!(reused.is_empty());
}

#[test]
fn too_small_buffer_is_rebuilt_instead_of_grown() {
  let mut pool = vec![Vec::with_capacity(8)];
  let buf = take_buf(&mut pool, 1200);
  assert!(buf.capacity() >= 1200);
  assert!(pool.is_empty());
}

#[test]
fn both_path_validation_frames_pad_to_the_minimum_initial_size() {
  let min = packet::MIN_INITIAL_DATAGRAM;
  assert_eq!(path_pad(&Frame::PathChallenge([0; 8])), min);
  assert_eq!(path_pad(&Frame::PathResponse([0; 8])), min);
  assert_eq!(path_pad(&Frame::Ping), 0);
}

/// Established client connection with synthetic 1-RTT keys for send-path tests.
fn data_conn(now: Instant) -> Conn {
  let addr = "127.0.0.1:4433".parse().expect("loopback address");
  let mut conn =
    Conn::new_client(&client_cfg(), addr, "localhost", now).expect("client connection");
  let cid = conn.local_cid.clone();
  conn.discard_space(SPACE_INITIAL);
  conn.discard_space(SPACE_HANDSHAKE);
  conn.key_li[SPACE_DATA] = Some(initial_key_set(&cid, Side::Client).expect("initial keys"));
  conn.established = true;
  conn.state = State::Established;
  conn.handshake_confirmed = true;
  conn.recovery.confirm_handshake();
  conn.peer_max_stream_bidi = 4;
  conn.peer_param.initial_max_stream_data_bidi_remote = 1 << 20;
  conn.send_max_data = 1 << 20;
  conn
}

#[test]
fn pto_after_stream_reset_emits_ping_and_recovers_prior_flight() {
  let now = Instant::now();
  let mut conn = data_conn(now);
  let id = conn.open_bidi().expect("open bidi");
  conn.write_stream(id, b"hello").expect("write stream");

  let mut out = Vec::new();
  let mut pool = Vec::new();
  conn
    .poll_transmit(now, &mut out, &mut pool)
    .expect("transmit stream");
  assert_eq!(out.len(), 1);
  assert!(conn.recovery.space[SPACE_DATA].sent.contains_key(&0));

  conn.reset_stream(id, 7).expect("reset stream");
  let pto = conn
    .recovery
    .pto_time(SPACE_DATA)
    .expect("armed PTO deadline");
  conn.on_timeout(pto);
  assert_eq!(
    conn.probe_li[SPACE_DATA].front(),
    Some(&Frame::Ping),
    "stale StreamRef must fall back to Frame::Ping"
  );

  out.clear();
  conn
    .poll_transmit(pto, &mut out, &mut pool)
    .expect("transmit PTO probe");
  assert_eq!(out.len(), 1);
  let (_, mut datagram) = out.pop().expect("probe datagram");
  let frame_li = packet_frames(&conn, SPACE_DATA, &mut datagram);
  assert!(
    frame_li.contains(&Frame::Ping),
    "probe datagram must carry Frame::Ping: {frame_li:?}"
  );
  let probe_pkt = conn.recovery.space[SPACE_DATA]
    .sent
    .get(&1)
    .expect("probe packet must be recorded in sent");
  assert!(probe_pkt.ack_eliciting);
  let next = conn.next_deadline(pto).expect("next PTO deadline");
  assert!(
    next > pto,
    "next_deadline must advance beyond the probe timestamp"
  );

  let ack_at = pto + Duration::from_millis(1);
  conn
    .handle_frame(
      ack_at,
      SPACE_DATA,
      Frame::Ack {
        delay: 0,
        range_li: vec![frame::AckRange {
          smallest: 1,
          largest: 1,
        }],
      },
      conn.peer_addr,
      false,
    )
    .expect("handle ACK of probe");
  assert_eq!(conn.recovery.pto_count, 0, "ACK must reset pto_count");
  assert!(
    !conn.recovery.space[SPACE_DATA].sent.contains_key(&0),
    "prior unacked packet must be declared lost on probe ACK"
  );
  assert_eq!(conn.recovery.inflight_byte, 0);
}

#[test]
fn pure_ping_in_flight_still_triggers_subsequent_pto() {
  let now = Instant::now();
  let mut conn = data_conn(now);
  conn.probe_li[SPACE_DATA].push_back(Frame::Ping);

  let mut out = Vec::new();
  let mut pool = Vec::new();
  conn
    .poll_transmit(now, &mut out, &mut pool)
    .expect("transmit pure PING");
  assert_eq!(out.len(), 1);
  let first = conn.recovery.space[SPACE_DATA]
    .sent
    .get(&0)
    .expect("pure PING must be tracked in sent");
  assert!(first.ack_eliciting);
  assert!(first.frame_li.is_empty());

  let pto1 = conn.recovery.pto_time(SPACE_DATA).expect("first PTO");
  conn.on_timeout(pto1);
  out.clear();
  conn
    .poll_transmit(pto1, &mut out, &mut pool)
    .expect("transmit second PING");
  assert_eq!(out.len(), 1);

  let pto2 = conn.recovery.pto_time(SPACE_DATA).expect("second PTO");
  let loss = conn.recovery.on_loss_timeout(pto2);
  assert_eq!(
    loss.probe_space,
    Some(SPACE_DATA),
    "pure PING in-flight must still identify probe_space on subsequent PTO"
  );
  assert!(loss.frame_li.is_empty());
}

#[test]
fn blocked_frames_record_ack_eliciting_flight_packets() {
  for (conn_max, stream_max, expected) in [
    (0, 1000, Frame::DataBlocked(0)),
    (1000, 0, Frame::StreamDataBlocked { id: 0, limit: 0 }),
  ] {
    let now = Instant::now();
    let mut conn = data_conn(now);
    conn.send_max_data = conn_max;
    conn.peer_param.initial_max_stream_data_bidi_remote = stream_max;
    let id = conn.open_bidi().expect("open bidi");
    conn.write_stream(id, b"payload").expect("write");

    let mut out = Vec::new();
    let mut pool = Vec::new();
    conn
      .poll_transmit(now, &mut out, &mut pool)
      .expect("transmit blocked frame");
    assert_eq!(out.len(), 1);
    let (_, mut datagram) = out.pop().expect("blocked datagram");
    let frame_li = packet_frames(&conn, SPACE_DATA, &mut datagram);
    assert!(
      frame_li.contains(&expected),
      "expected {expected:?} in {frame_li:?}"
    );
    let pkt = conn.recovery.space[SPACE_DATA]
      .sent
      .get(&0)
      .expect("blocked packet must be tracked in sent");
    assert!(pkt.ack_eliciting);
    assert!(pkt.in_flight);
  }
}

#[test]
fn emit_path_to_candidate_address_does_not_pollute_main_recovery() {
  let now = Instant::now();
  let mut conn = data_conn(now);
  let alt: SocketAddr = "127.0.0.2:4433".parse().expect("alternate address");
  conn
    .path_reply
    .push_back((alt, Frame::PathChallenge([1_u8; 8])));

  let mut out = Vec::new();
  let mut pool = Vec::new();
  conn
    .poll_transmit(now, &mut out, &mut pool)
    .expect("transmit off-path challenge");
  assert_eq!(out.len(), 1);
  assert_eq!(out[0].0, alt);
  assert!(
    conn.recovery.space[SPACE_DATA].sent.is_empty(),
    "off-path probe must not enter main-path sent map"
  );
  assert_eq!(conn.recovery.inflight_byte, 0);
  assert!(conn.recovery.pto_time(SPACE_DATA).is_none());

  // Same frame to the active peer address is tracked normally.
  conn
    .path_reply
    .push_back((conn.peer_addr, Frame::PathChallenge([2_u8; 8])));
  out.clear();
  conn
    .poll_transmit(now, &mut out, &mut pool)
    .expect("transmit on-path challenge");
  assert_eq!(out.len(), 1);
  assert!(conn.recovery.space[SPACE_DATA].sent.contains_key(&1));
  assert!(conn.recovery.inflight_byte > 0);
}
