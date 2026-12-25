use std::{
  net::SocketAddr,
  sync,
  time::{Duration, Instant},
};

use rustls::{ClientConfig, RootCertStore};
#[cfg(not(miri))]
use rustls::{
  ServerConfig,
  pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc<ClientConfig>"
)]
use sync::Arc;

use super::{
  super::{PATH_REPLY_MAX, send::BURST},
  *,
};
#[cfg(not(miri))]
use crate::{
  config::ServerCfg,
  crypto::{ResetKey, TlsSession},
};
use crate::{
  config::{ClientCfg, EndpointCfg},
  crypto::{Side, initial_key_set, provider},
  frame::Frame,
  packet::{self, PacketKind, SPACE_DATA, SPACE_HANDSHAKE, SPACE_INITIAL},
  recovery::SentPacket,
  stream::SendSide,
};

/// Client policy with a TLS configuration that never dials.
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc<ClientConfig>"
)]
fn client_cfg_of(cfg: EndpointCfg) -> ClientCfg {
  let tls = ClientConfig::builder_with_provider(Arc::new(provider()))
    .with_safe_default_protocol_versions()
    .expect("safe protocol versions")
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth();
  ClientCfg {
    cfg,
    tls: Arc::new(tls),
  }
}

/// Client policy with the default endpoint configuration.
fn client_cfg() -> ClientCfg {
  client_cfg_of(EndpointCfg::default())
}

/// Client policy trusting the fixture certificate so a full handshake can run
/// in memory.
#[cfg(not(miri))]
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc<ClientConfig>"
)]
fn trusted_client_cfg() -> ClientCfg {
  let cert = CertificateDer::from(hio_fixture::LOCALHOST_CERT_DER);
  let mut root = RootCertStore::empty();
  root.add(cert).expect("trust anchor");
  let tls = ClientConfig::builder_with_provider(Arc::new(provider()))
    .with_safe_default_protocol_versions()
    .expect("safe protocol versions")
    .with_root_certificates(root)
    .with_no_client_auth();
  ClientCfg {
    cfg: EndpointCfg::default(),
    tls: Arc::new(tls),
  }
}

/// Bare client connection with no handshake progress.
fn client() -> Conn {
  Conn::new_client(&client_cfg(), addr(), "localhost", Instant::now()).expect("client connection")
}

/// Address the synthetic connection pretends to talk to.
fn addr() -> SocketAddr {
  "127.0.0.1:4433".parse().expect("loopback address")
}

/// Connection with a completed handshake for tests that need one.
fn established() -> Conn {
  let now = Instant::now();
  let mut conn =
    Conn::new_client(&client_cfg(), addr(), "localhost", now).expect("client connection");
  conn.established = true;
  conn.state = State::Established;
  conn.peer_max_stream_bidi = 1;
  conn.peer_param.initial_max_stream_data_bidi_remote = 1 << 20;
  conn
}

#[test]
fn crypto_stream_window_is_bounded() {
  let now = Instant::now();
  let mut conn =
    Conn::new_client(&client_cfg(), addr(), "localhost", now).expect("client connection");
  let err = conn
    .handle_crypto(now, SPACE_INITIAL, CRYPTO_RECV_MAX, b"x")
    .expect_err("offset past the window");
  assert!(matches!(err, Error::CryptoBuffer));
  // The last byte inside the window is still accepted.
  conn
    .handle_crypto(now, SPACE_INITIAL, CRYPTO_RECV_MAX - 1, b"x")
    .expect("inside the window");
}

#[test]
fn application_frame_is_rejected_in_initial_space() {
  let now = Instant::now();
  let mut conn =
    Conn::new_client(&client_cfg(), addr(), "localhost", now).expect("client connection");
  let err = conn
    .handle_frame(
      now,
      SPACE_INITIAL,
      Frame::Stream {
        id: 0,
        offset: 0,
        fin: false,
        data: Vec::new(),
      },
      addr(),
      false,
    )
    .expect_err("STREAM in Initial");
  assert!(matches!(err, Error::Protocol(_)));
  let err = conn
    .handle_frame(
      now,
      SPACE_INITIAL,
      Frame::ConnectionClose {
        app: true,
        code: 0,
        frame_type: None,
        reason: String::new(),
      },
      addr(),
      false,
    )
    .expect_err("application close in Initial");
  assert!(matches!(err, Error::Protocol(_)));
}

#[test]
fn reset_reports_only_bytes_that_were_sent() {
  let mut conn = established();
  let id = conn.open_bidi().expect("open bidi");
  conn.write_stream(id, b"abcdef").expect("buffer");
  {
    let send = conn
      .stream
      .get_mut(&id)
      .and_then(|stream| stream.send.as_mut())
      .expect("send half");
    send.sent_off = 3;
  }
  conn.reset_stream(id, 7).expect("reset");
  let frame = conn.ctrl_li.back().expect("queued reset");
  match frame {
    Frame::ResetStream {
      id: reset_id,
      code,
      final_size,
    } => {
      assert_eq!((*reset_id, *code, *final_size), (id, 7, 3));
    }
    other => panic!("unexpected frame {other:?}"),
  }
  let send = conn
    .stream
    .get(&id)
    .and_then(|stream| stream.send.as_ref())
    .expect("send half");
  assert_eq!(send.buf.len(), 3, "unsent tail is truncated");
  assert!(conn.retry_li.iter().all(|queue| queue.is_empty()));
}

#[test]
fn out_of_order_ack_only_packet_does_not_arm_a_deadline() {
  let now = Instant::now();
  let mut conn = established();
  conn.largest_recv[SPACE_DATA] = Some(10);
  let out_of_order = conn.on_packet(now, SPACE_DATA, 5);
  assert!(out_of_order);
  conn
    .handle_frame(now, SPACE_DATA, Frame::Padding, addr(), out_of_order)
    .expect("padding frame");
  assert!(!conn.ack_pending[SPACE_DATA]);
  assert!(
    conn.ack_deadline.is_none(),
    "ACK-only traffic must not wake"
  );
}

#[test]
fn out_of_order_ack_eliciting_packet_arms_an_immediate_deadline() {
  let now = Instant::now();
  let mut conn = established();
  conn.largest_recv[SPACE_DATA] = Some(10);
  let out_of_order = conn.on_packet(now, SPACE_DATA, 5);
  assert!(out_of_order);
  conn
    .handle_frame(now, SPACE_DATA, Frame::Ping, addr(), out_of_order)
    .expect("ping frame");
  assert!(conn.ack_pending[SPACE_DATA]);
  assert_eq!(conn.ack_deadline, Some(now));
}

#[test]
fn established_connection_ignores_a_stale_handshake_deadline() {
  let now = Instant::now();
  let mut conn = established();
  conn.handshake_deadline = now - Duration::from_secs(15);
  conn.idle_deadline = None;
  assert_eq!(
    conn.next_deadline(now),
    None,
    "an established connection must not wake for an expired handshake timer"
  );
}

#[test]
fn closing_connection_ignores_open_timers() {
  let now = Instant::now();
  let mut conn = established();
  conn.ack_deadline = Some(now);
  conn.recovery.space[SPACE_DATA].loss_time = Some(now);
  conn.path.challenge = Some((addr(), [0; 8], now));
  conn.close_transport(code::INTERNAL_ERROR, b"done", now);
  assert_eq!(conn.state, State::Closing);
  assert!(conn.ack_deadline.is_none());
  assert!(conn.path.challenge.is_none());
  assert_eq!(
    conn.next_deadline(now),
    Some(now + super::super::CLOSE_REPLY_INTERVAL),
    "only the bounded close reply may wake a closing connection"
  );
}

/// Number of CONNECTION_CLOSE frames queued for transmission.
fn close_cnt(conn: &Conn) -> usize {
  conn
    .ctrl_li
    .iter()
    .filter(|frame| matches!(frame, Frame::ConnectionClose { .. }))
    .count()
}

#[test]
fn closing_connection_sends_no_close_without_peer_packets() {
  let now = Instant::now();
  let mut conn = established();
  conn.close_app(0, b"bye", now);
  assert_eq!(close_cnt(&conn), 1);
  // Advancing through the whole drain window must not produce another close.
  for step in 0..75 {
    let at = now + Duration::from_millis(40) * step;
    conn.on_timeout(at);
  }
  assert_eq!(close_cnt(&conn), 1, "no unsolicited close replies");
}

#[test]
fn closing_connection_answers_peer_packets_at_a_bounded_rate() {
  let now = Instant::now();
  let mut conn = established();
  conn.close_app(0, b"bye", now);
  let interval = super::super::CLOSE_REPLY_INTERVAL;
  // Two pings during the initial cooldown add nothing.
  for _ in 0..2 {
    conn
      .handle_frame(now, SPACE_DATA, Frame::Ping, addr(), false)
      .expect("ping");
  }
  assert_eq!(close_cnt(&conn), 1);
  // The first ping after the cooldown owes one reply; the second is rate
  // limited even though it arrives at the same instant.
  let at = now + interval;
  for _ in 0..2 {
    conn
      .handle_frame(at, SPACE_DATA, Frame::Ping, addr(), false)
      .expect("ping");
  }
  assert_eq!(close_cnt(&conn), 2);
  // A later ping after another interval owes the next reply.
  conn
    .handle_frame(at + interval, SPACE_DATA, Frame::Ping, addr(), false)
    .expect("ping");
  assert_eq!(close_cnt(&conn), 3);
}

#[test]
fn close_reason_is_bounded_to_fit_one_datagram() {
  let now = Instant::now();
  let mut conn = established();
  conn.close_app(0, &[b'x'; 4096], now);
  let (_, _, reason) = conn.close_cause().expect("close cause");
  assert!(reason.len() <= 256, "reason is clamped");
  let frame = conn.ctrl_li.back().expect("close frame").clone();
  let mut wire = Vec::new();
  frame.encode(&mut wire);
  assert!(
    wire.len() <= conn.max_dgram,
    "close frame fits one datagram"
  );
}

#[test]
fn close_reason_truncation_keeps_a_char_boundary() {
  let now = Instant::now();
  let mut conn = established();
  let mut reason = vec![b'x'; 255];
  reason.extend_from_slice("€".as_bytes());
  conn.close_app(0, &reason, now);
  let (_, _, reason) = conn.close_cause().expect("close cause");
  assert_eq!(reason.len(), 255, "multi-byte char is not split");
}

#[test]
fn draining_connection_only_waits_for_the_drain_deadline() {
  let now = Instant::now();
  let mut conn = established();
  conn.ack_deadline = Some(now);
  conn.recovery.space[SPACE_DATA].loss_time = Some(now);
  conn.path.challenge = Some((addr(), [0; 8], now));
  conn.enter_drain(false, code::INTERNAL_ERROR, "peer close".to_owned(), now);
  assert_eq!(conn.state, State::Draining);
  assert!(conn.ack_deadline.is_none());
  assert!(conn.path.challenge.is_none());
  let drain = conn.close.as_ref().expect("close cause").deadline;
  assert_eq!(
    conn.next_deadline(now),
    Some(drain),
    "a draining connection must only wait for its drain deadline"
  );
}

#[test]
fn disabled_idle_timeout_never_closes_the_connection() {
  let now = Instant::now();
  let mut conn = Conn::new_client(
    &client_cfg_of(EndpointCfg::default().with_idle_ms(0)),
    addr(),
    "localhost",
    now,
  )
  .expect("client connection");
  conn.established = true;
  conn.state = State::Established;
  conn.peer_param.max_idle_timeout = 0;
  assert_eq!(conn.idle_timeout(), None);
  conn.on_timeout(now + Duration::from_secs(60));
  assert_eq!(conn.state, State::Established);
  assert_eq!(conn.next_deadline(now + Duration::from_secs(60)), None);
}

/// Builds a Retry datagram for `conn`'s current identifiers.
fn retry_of(conn: &Conn, dcid: &[u8], scid: &[u8], token: &[u8], corrupt: bool) -> Vec<u8> {
  let mut retry = Vec::new();
  packet::encode_retry(dcid, scid, &conn.orig_dcid, token, &mut retry);
  if corrupt {
    let last = retry.len() - 1;
    retry[last] ^= 0x01;
  }
  retry
}

#[test]
fn forged_retry_is_dropped_instead_of_aborting() {
  let now = Instant::now();
  let mut conn = client();
  let scid = [0x93_u8, 1, 2, 3, 4, 5, 6, 7];
  let retry = retry_of(&conn, &conn.local_cid.clone(), &scid, b"token", true);
  conn
    .on_datagram(now, &retry, addr())
    .expect("forged Retry must be dropped");
  assert!(!conn.retry_done);
  assert!(conn.retry_scid.is_none());
  assert_eq!(conn.state, State::Handshaking);
}

#[test]
fn retry_with_illegal_field_is_dropped() {
  let scid = [0x93_u8, 1, 2, 3, 4, 5, 6, 7];
  for (wrong_dcid, use_orig_scid, token) in [
    // Destination connection ID does not match this client.
    (true, false, b"token".as_slice()),
    // Empty token.
    (false, false, b"".as_slice()),
    // Source connection ID equal to the client's original DCID.
    (false, true, b"token".as_slice()),
  ] {
    let now = Instant::now();
    let mut conn = client();
    let dcid = if wrong_dcid {
      [0x77_u8; 8].to_vec()
    } else {
      conn.local_cid.clone()
    };
    let scid = if use_orig_scid {
      conn.orig_dcid.clone()
    } else {
      scid.to_vec()
    };
    let retry = retry_of(&conn, &dcid, &scid, token, false);
    conn
      .on_datagram(now, &retry, addr())
      .expect("illegal Retry must be dropped");
    assert!(!conn.retry_done, "token={token:?}");
  }
}

#[test]
fn valid_retry_rekeys_the_initial_space() {
  let now = Instant::now();
  let mut conn = client();
  let scid = [0x93_u8, 1, 2, 3, 4, 5, 6, 7];
  let retry = retry_of(&conn, &conn.local_cid.clone(), &scid, b"token", false);
  conn.on_datagram(now, &retry, addr()).expect("valid Retry");
  assert!(conn.retry_done);
  assert_eq!(conn.retry_scid.as_deref(), Some(scid.as_slice()));
  assert_eq!(conn.peer_cid, scid);
  assert_eq!(conn.initial_token, b"token");
  assert!(conn.key_li[SPACE_INITIAL].is_some());
}

/// Builds a Version Negotiation datagram.
fn version_negotiation(dcid: &[u8], scid: &[u8], version_li: &[u32]) -> Vec<u8> {
  let mut out = vec![0x80_u8];
  out.extend_from_slice(&0_u32.to_be_bytes());
  out.push(dcid.len() as u8);
  out.extend_from_slice(dcid);
  out.push(scid.len() as u8);
  out.extend_from_slice(scid);
  for version in version_li {
    out.extend_from_slice(&version.to_be_bytes());
  }
  out
}

#[test]
fn version_negotiation_checks_the_original_scid_and_the_version_list() {
  let now = Instant::now();
  let mut conn = client();
  let dcid = conn.local_cid.clone();
  let orig = conn.orig_dcid.clone();
  let mut unaligned = version_negotiation(&dcid, &orig, &[2]);
  unaligned.pop();
  for pkt in [
    // Source connection ID does not echo the client's original DCID.
    version_negotiation(&dcid, &[0_u8; 8], &[2]),
    // Empty version list.
    version_negotiation(&dcid, &orig, &[]),
    // Version list not aligned to four bytes.
    unaligned,
    // Version list offering the version the client already chose.
    version_negotiation(&dcid, &orig, &[VERSION_1]),
  ] {
    conn
      .on_datagram(now, &pkt, addr())
      .expect("invalid Version Negotiation must be dropped");
  }
  let pkt = version_negotiation(&dcid, &orig, &[2]);
  assert!(matches!(
    conn.on_datagram(now, &pkt, addr()),
    Err(Error::Protocol(_))
  ));
}

#[test]
fn application_space_crypto_requires_established() {
  let now = Instant::now();
  let mut conn = client();
  let err = conn
    .handle_crypto(now, SPACE_DATA, 0, b"x")
    .expect_err("1-RTT CRYPTO before the handshake");
  assert!(matches!(err, Error::Protocol(_)));

  let mut conn = established();
  conn
    .handle_crypto(now, SPACE_DATA, 0, b"x")
    .expect("1-RTT CRYPTO is forwarded to rustls");
  assert_eq!(conn.crypto_recv[SPACE_DATA].readable(), 0);
}

#[test]
fn late_frame_for_a_reclaimed_local_stream_is_ignored() {
  let mut conn = established();
  let id = conn.open_bidi().expect("open bidi");
  conn.stream.remove(&id);
  conn
    .handle_stream(id, 0, false, b"stale")
    .expect("late STREAM");
  conn.handle_reset(id, 7, 10).expect("late RESET_STREAM");
  // A stream this endpoint never opened is still a violation.
  assert!(matches!(
    conn.handle_stream(id + 4, 0, false, b"x"),
    Err(Error::Protocol(_))
  ));
}

#[test]
fn stop_code_survives_reclaiming_a_unidirectional_stream() {
  let mut conn = established();
  conn.peer_max_stream_uni = 1;
  let id = conn.open_uni().expect("open uni");
  conn.handle_stop(id, 9).expect("STOP_SENDING");
  assert!(
    !conn.stream.contains_key(&id),
    "send-only stream is reclaimed"
  );
  assert!(matches!(conn.stop_signal(id), Some(Ok(9))));
  assert!(matches!(
    conn.write_stream(id, b"x"),
    Err(Error::StreamStop(9))
  ));
}

#[test]
fn local_stop_sending_keeps_a_peer_stream_until_the_final_size() {
  let mut conn = established();
  conn
    .ensure_peer_stream(3)
    .expect("peer unidirectional stream");
  conn.stop_stream(3, 5).expect("STOP_SENDING");
  assert!(
    conn.stream.contains_key(&3),
    "an unknown final size must keep the stream for late credit"
  );
  conn
    .handle_reset(3, 5, 0)
    .expect("RESET_STREAM fixes the final size");
  assert!(
    !conn.stream.contains_key(&3),
    "a fixed final size retires the stream"
  );
}

#[test]
fn stop_sending_returns_credit_after_the_send_side_acknowledges() {
  let mut conn = established();
  conn
    .handle_stream(1, 0, false, b"abcd")
    .expect("first bytes");
  assert_eq!(conn.recv_read, 0);
  // The request side of a cancelled response stream is already acked.
  let send = conn
    .stream
    .get_mut(&1)
    .expect("stream")
    .send
    .as_mut()
    .expect("send side");
  send.fin_off = Some(0);
  send.fin_sent = true;
  send.fin_acked = true;
  conn.stop_stream(1, 0x10).expect("stop");
  assert_eq!(conn.recv_read, 4);
  assert!(
    conn.stream.contains_key(&1),
    "unknown final size must keep the stream"
  );
  conn
    .handle_stream(1, 4, false, b"efghij")
    .expect("late bytes");
  assert_eq!(conn.recv_read, 10, "late bytes must return their credit");
  conn.handle_stream(1, 0, false, b"abcd").expect("duplicate");
  assert_eq!(
    conn.recv_read, 10,
    "a duplicate below recv_hi is not credited again"
  );
  conn.handle_stream(1, 10, true, b"").expect("late fin");
  assert_eq!(
    conn.recv_read, 10,
    "a FIN at the high-water mark credits nothing"
  );
  conn.reap_stream();
  assert!(
    !conn.stream.contains_key(&1),
    "a fixed final size retires the stream"
  );
}

#[test]
fn stopped_stream_late_bytes_still_charge_the_connection_window() {
  let mut conn = established();
  conn
    .handle_stream(3, 0, false, b"abcd")
    .expect("first bytes");
  assert_eq!(conn.recv_used, 4);
  conn.stop_stream(3, 5).expect("STOP_SENDING");
  assert_eq!(conn.recv_read, 4, "buffered bytes are released once");
  conn
    .handle_stream(3, 4, false, b"efghij")
    .expect("late bytes");
  assert_eq!(
    conn.recv_used, 10,
    "late bytes are charged before their credit is returned"
  );
  assert_eq!(
    conn.recv_read, 10,
    "the same bytes are credited as read exactly once"
  );
}

#[test]
fn stopped_stream_late_bytes_respect_the_connection_limit() {
  let mut conn = established();
  conn.ensure_peer_stream(3).expect("peer stream");
  conn.stop_stream(3, 5).expect("STOP_SENDING");
  conn.recv_max_data = 8;
  conn.recv_window = 8;
  conn.recv_used = 8;
  assert!(matches!(
    conn.handle_stream(3, 0, false, b"x"),
    Err(Error::FlowControl)
  ));
}

#[test]
fn stop_sending_preserves_the_final_size_and_credits_only_the_tail() {
  let mut conn = established();
  let id = conn.open_bidi().expect("open bidi");
  conn
    .handle_stream(id, 0, false, &[7_u8; 100])
    .expect("100 bytes");
  let mut buf = [0_u8; 40];
  assert_eq!(conn.read_stream(id, &mut buf).expect("read"), 40);
  assert_eq!(conn.recv_read, 40);
  conn.stop_stream(id, 6).expect("stop sending");
  assert_eq!(conn.recv_read, 100, "buffered bytes are released once");
  let recv = conn
    .stream
    .get(&id)
    .and_then(|stream| stream.recv.as_ref())
    .expect("receive half");
  assert_eq!(recv.asm.final_size, None, "no fabricated final size");

  conn
    .handle_reset(id, 7, 150)
    .expect("a larger final size after STOP_SENDING is legal");
  assert_eq!(conn.recv_read, 150, "the tail is credited once, not twice");
  let recv = conn
    .stream
    .get(&id)
    .and_then(|stream| stream.recv.as_ref())
    .expect("receive half");
  assert_eq!(recv.recv_hi, 150);
  assert_eq!(recv.reset, Some(7));
}

#[test]
fn stop_sending_keeps_an_already_known_final_size() {
  let mut conn = established();
  let id = conn.open_bidi().expect("open bidi");
  conn
    .handle_stream(id, 0, true, &[0_u8; 5])
    .expect("FIN at 5");
  conn.stop_stream(id, 1).expect("stop sending");
  let recv = conn
    .stream
    .get(&id)
    .and_then(|stream| stream.recv.as_ref())
    .expect("receive half");
  assert_eq!(recv.asm.final_size, Some(5));
  conn.handle_reset(id, 1, 5).expect("matching RESET_STREAM");
  assert!(matches!(conn.handle_reset(id, 1, 6), Err(Error::FinalSize)));
}

#[test]
fn repeated_reset_is_idempotent_and_blocks_in_flight_replay() {
  let now = Instant::now();
  let mut conn = established();
  let id = conn.open_bidi().expect("open bidi");
  conn.write_stream(id, b"abcdef").expect("write");
  {
    let send = conn
      .stream
      .get_mut(&id)
      .and_then(|stream| stream.send.as_mut())
      .expect("send half");
    send.sent_off = 3;
  }
  conn.recovery.on_sent(
    now,
    SPACE_DATA,
    SentPacket {
      pn: 0,
      time: now,
      size: 100,
      ack_eliciting: true,
      in_flight: true,
      frame_li: vec![Frame::StreamRef {
        id,
        offset: 0,
        len: 3,
        fin: false,
      }],
    },
  );
  conn.retry_li[SPACE_DATA].push_back(Frame::Stream {
    id,
    offset: 0,
    fin: false,
    data: b"abc".to_vec(),
  });
  conn.reset_stream(id, 7).expect("reset");
  conn.reset_stream(id, 7).expect("idempotent reset");
  let reset_cnt = conn
    .ctrl_li
    .iter()
    .filter(|frame| matches!(frame, Frame::ResetStream { .. }))
    .count();
  assert_eq!(reset_cnt, 1, "one RESET_STREAM per stream");
  assert!(
    conn.retry_li.iter().all(|queue| queue.is_empty()),
    "queued replay frames of the reset stream must be dropped"
  );
  assert!(
    conn
      .materialize(
        SPACE_DATA,
        Frame::StreamRef {
          id,
          offset: 0,
          len: 3,
          fin: false,
        }
      )
      .is_none(),
    "an in-flight reference must not be replayed after a reset"
  );
}

#[test]
fn finish_is_rejected_after_a_reset_or_stop() {
  let mut conn = established();
  let id = conn.open_bidi().expect("open bidi");
  conn.handle_stop(id, 9).expect("STOP_SENDING");
  assert!(matches!(conn.finish_stream(id), Err(Error::StreamState)));
}

#[test]
fn stop_sending_for_an_unopened_local_stream_is_a_state_error() {
  let mut conn = established();
  let id = conn.open_bidi().expect("open bidi");
  assert!(matches!(
    conn.handle_stop(id + 4, 1),
    Err(Error::StreamState)
  ));
  conn
    .ensure_peer_stream(3)
    .expect("peer unidirectional stream");
  assert!(matches!(conn.handle_stop(3, 1), Err(Error::StreamState)));
  // RFC 9000 §2.1: STOP_SENDING implicitly opens a peer-initiated
  // bidirectional stream even before its STREAM frame arrives.
  conn
    .handle_stop(1, 3)
    .expect("peer bidi stream opens implicitly");
  assert!(matches!(conn.stop_signal(1), Some(Ok(3))));
}

#[test]
fn stop_after_peer_reset_does_not_double_credit_flow_control() {
  let mut conn = established();
  let id = conn.open_bidi().expect("open bidi");
  conn
    .handle_stream(id, 0, false, &[0_u8; 100])
    .expect("100 bytes");
  let mut buf = [0_u8; 40];
  assert_eq!(conn.read_stream(id, &mut buf).expect("read"), 40);
  conn.handle_reset(id, 7, 100).expect("RESET_STREAM");
  assert_eq!(conn.recv_read, 100);
  // The application may still stop the receive side after observing the
  // reset; every unconsumed byte was already credited by handle_reset.
  conn.stop_stream(id, 5).expect("stop after reset");
  assert_eq!(conn.recv_read, 100);
  assert!(
    conn
      .ctrl_li
      .iter()
      .all(|frame| !matches!(frame, Frame::StopSending { .. })),
    "a reset stream needs no STOP_SENDING"
  );
}

#[test]
fn finish_after_data_is_acked_still_needs_a_sent_and_acked_fin() {
  let mut conn = established();
  let id = conn.open_bidi().expect("open bidi");
  conn.write_stream(id, b"hello").expect("write");
  {
    let send = conn
      .stream
      .get_mut(&id)
      .and_then(|stream| stream.send.as_mut())
      .expect("send half");
    send.sent_off = 5;
  }
  conn.on_frame_acked(Frame::Stream {
    id,
    offset: 0,
    fin: false,
    data: b"hello".to_vec(),
  });
  conn.finish_stream(id).expect("finish");
  assert!(
    !send_done(&conn, id),
    "FIN was not sent yet, so the stream is not done"
  );
  conn.reap_stream();
  assert!(
    conn.stream.contains_key(&id),
    "stream must not be reclaimed"
  );

  let fin = conn
    .stream
    .get_mut(&id)
    .and_then(|stream| stream.send.as_mut())
    .expect("send half")
    .take(0)
    .expect("FIN frame");
  assert_eq!(fin, (5, 0, true));
  assert!(!send_done(&conn, id), "FIN is not acknowledged yet");
  conn.on_frame_acked(Frame::Stream {
    id,
    offset: 5,
    fin: true,
    data: Vec::new(),
  });
  assert!(send_done(&conn, id));
}

fn send_done(conn: &Conn, id: u64) -> bool {
  conn
    .stream
    .get(&id)
    .and_then(|stream| stream.send.as_ref())
    .is_none_or(SendSide::all_acked)
}

#[test]
fn datagram_too_long_halves_the_path_and_replays_the_flight() {
  let now = Instant::now();
  let mut conn = client();
  conn.max_dgram = 8192;
  conn.recovery.set_max_datagram(8192);
  let frame = Frame::Stream {
    id: 0,
    offset: 0,
    fin: false,
    data: b"inflight".to_vec(),
  };
  conn.recovery.on_sent(
    now,
    SPACE_DATA,
    SentPacket {
      pn: 0,
      time: now,
      size: 8192,
      ack_eliciting: true,
      in_flight: true,
      frame_li: vec![frame.clone()],
    },
  );

  assert!(conn.shrink_path(now));
  assert_eq!(conn.max_dgram, 4096);
  assert_eq!(conn.recovery.cwnd(), 14_720);
  assert_eq!(conn.recovery.inflight_byte, 0);
  assert_eq!(conn.retry_li[SPACE_DATA].pop_front(), Some(frame));

  // A size between the floor and twice the floor lands on the floor, then the
  // next rejection cannot shrink further.
  conn.max_dgram = 2_400;
  assert!(conn.shrink_path(now));
  assert_eq!(conn.max_dgram, 1_200);
  conn.max_dgram = 1200;
  assert!(!conn.shrink_path(now));
  assert_eq!(conn.max_dgram, 1200);
}

#[test]
fn path_validation_replays_the_flight_and_clears_probes() {
  let now = Instant::now();
  let mut conn = client();
  let frame = Frame::Stream {
    id: 0,
    offset: 0,
    fin: false,
    data: b"inflight".to_vec(),
  };
  conn.recovery.on_sent(
    now,
    SPACE_DATA,
    SentPacket {
      pn: 0,
      time: now,
      size: 1200,
      ack_eliciting: true,
      in_flight: true,
      frame_li: vec![frame.clone()],
    },
  );
  conn.probe_li[SPACE_DATA].push_back(Frame::Ping);
  let next: SocketAddr = "127.0.0.2:4433".parse().expect("loopback address");

  conn.validate_path(next, now);

  assert_eq!(conn.peer_addr, next);
  assert!(conn.probe_li[SPACE_DATA].is_empty());
  assert_eq!(conn.recovery.inflight_byte, 0);
  assert_eq!(conn.retry_li[SPACE_DATA].pop_front(), Some(frame));
  assert!(conn.retry_li[SPACE_DATA].is_empty());
}

/// Installs a data-space key set so `poll_transmit` can emit path frames.
///
/// `emit_path` only needs some data-space keys; the Initial suite is a
/// convenient stand-in for a unit test that never decodes the datagram.
fn install_data_key_set(conn: &mut Conn) {
  let keys = initial_key_set(&conn.peer_cid, Side::Client).expect("initial keys");
  conn.key_li[SPACE_DATA] = Some(keys);
}

#[test]
fn peer_path_challenges_are_capped_by_the_transmit_burst() {
  let now = Instant::now();
  let mut conn = established();
  install_data_key_set(&mut conn);
  for token in 0_u64..PATH_REPLY_MAX as u64 * 4 {
    conn
      .handle_frame(
        now,
        SPACE_DATA,
        Frame::PathChallenge(token.to_be_bytes()),
        addr(),
        false,
      )
      .expect("path challenge");
  }
  assert_eq!(conn.path_reply.len(), PATH_REPLY_MAX);
  assert!(conn.has_send_work(now, SPACE_DATA));

  let mut out = Vec::new();
  let mut pool = Vec::new();
  let more = conn
    .poll_transmit(now, &mut out, &mut pool)
    .expect("transmit");
  assert!(more, "a capped queue still advertises work");
  assert_eq!(out.len(), BURST, "one poll drains the whole budget");
  assert_eq!(conn.path_reply.len(), PATH_REPLY_MAX - BURST);
}

#[test]
fn new_path_challenges_share_the_capped_reply_queue() {
  let now = Instant::now();
  let mut conn = established();
  install_data_key_set(&mut conn);
  for index in 0..PATH_REPLY_MAX * 4 {
    let from = SocketAddr::from(([127, 0, 0, 2], 4000 + index as u16));
    conn
      .handle_frame(
        now,
        SPACE_DATA,
        Frame::PathChallenge([index as u8; 8]),
        from,
        false,
      )
      .expect("path challenge");
  }
  assert_eq!(conn.path_reply.len(), PATH_REPLY_MAX);

  // The pending validation must name the address of a challenge that was
  // actually queued, never an address whose frame the cap rejected.
  let (pending, token, _) = conn.path.challenge.expect("a local challenge is pending");
  assert!(
    conn
      .path_reply
      .iter()
      .any(|(target, frame)| *target == pending
        && matches!(frame, Frame::PathChallenge(queued) if *queued == token)),
    "the pending challenge must match a queued frame"
  );
  let response_cnt = conn
    .path_reply
    .iter()
    .filter(|(_, frame)| matches!(frame, Frame::PathResponse(_)))
    .count();
  assert_eq!(response_cnt, PATH_REPLY_MAX / 2);
  assert_eq!(conn.path_reply.len() - response_cnt, PATH_REPLY_MAX / 2);

  let mut out = Vec::new();
  let mut pool = Vec::new();
  conn
    .poll_transmit(now, &mut out, &mut pool)
    .expect("transmit");
  assert_eq!(out.len(), BURST);
  assert_eq!(conn.path_reply.len(), PATH_REPLY_MAX - BURST);
  assert!(
    out
      .iter()
      .all(|(_, datagram)| datagram.len() == packet::MIN_INITIAL_DATAGRAM)
  );
}

/// Server TLS policy trusting the fixture certificate.
#[cfg(not(miri))]
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc<ServerConfig>"
)]
fn server_cfg() -> ServerCfg {
  let cert = CertificateDer::from(hio_fixture::LOCALHOST_CERT_DER);
  let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(hio_fixture::KEY_DER));
  let tls = ServerConfig::builder_with_provider(Arc::new(provider()))
    .with_safe_default_protocol_versions()
    .expect("safe protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .expect("server configuration");
  ServerCfg {
    cfg: EndpointCfg::default(),
    tls: Arc::new(tls),
  }
}

/// Server connection with Initial keys and a lifted amplification budget.
#[cfg(not(miri))]
fn server_with(dcid: &[u8], scid: &[u8]) -> Conn {
  let cfg = server_cfg();
  let mut conn = Conn::new_server(
    &cfg,
    (dcid, scid),
    addr(),
    &ResetKey::new(&[7; 32]),
    Instant::now(),
    initial_key_set(dcid, Side::Server).expect("initial keys"),
  )
  .expect("server connection");
  conn.anti.validated = true;
  conn
}

/// Post-Retry server connection using `retry_scid` for Initial keys and
/// `server_cid` as its own source connection ID.
#[cfg(not(miri))]
fn retry_server_with(
  orig_dcid: &[u8],
  retry_scid: &[u8],
  server_cid: &[u8],
  client_scid: &[u8],
  now: Instant,
) -> Conn {
  let cfg = server_cfg();
  let mut local_param = cfg.cfg.base_param();
  local_param.original_dcid = Some(orig_dcid.to_vec());
  local_param.initial_scid = Some(server_cid.to_vec());
  local_param.retry_scid = Some(retry_scid.to_vec());
  local_param.stateless_reset_token = Some(ResetKey::new(&[7; 32]).token(server_cid));
  let tls = TlsSession::server(cfg.tls.clone(), &local_param.encode()).expect("server tls");
  let mut conn = Conn::empty(Side::Server, cfg.cfg, tls, local_param, now);
  conn.local_cid = server_cid.to_vec();
  conn.peer_cid = client_scid.to_vec();
  conn.orig_dcid = orig_dcid.to_vec();
  conn.peer_addr = addr();
  conn.key_li[SPACE_INITIAL] =
    Some(initial_key_set(retry_scid, Side::Server).expect("initial keys"));
  conn.anti.validated = true;
  conn
}

/// Server connection paired with `client`'s identifiers.
#[cfg(not(miri))]
fn server_for(client: &Conn) -> Conn {
  server_with(&client.orig_dcid, &client.local_cid)
}

/// Server connection with fixed synthetic identifiers.
#[cfg(not(miri))]
fn server() -> Conn {
  server_with(b"client-dcid", b"client-scid")
}

#[cfg(not(miri))]
#[test]
fn server_keeps_initial_keys_until_a_client_handshake_packet() {
  let now = Instant::now();
  let mut conn = server();
  conn.crypto_send[SPACE_INITIAL] = b"server hello".to_vec();
  let mut out = Vec::new();
  let mut pool = Vec::new();
  conn
    .poll_transmit(now, &mut out, &mut pool)
    .expect("transmit Initial flight");
  assert!(!out.is_empty(), "the Initial flight must leave the server");
  assert!(
    !conn.recovery.space[SPACE_INITIAL].sent.is_empty(),
    "the ServerHello stays retransmittable"
  );

  // Sending Handshake bytes alone must not release the Initial space: a lost
  // ServerHello still has to be retransmittable (RFC 9001 §4.9.1).
  conn.crypto_sent[SPACE_HANDSHAKE] = 1;
  conn.maybe_discard_space();
  assert!(conn.key_li[SPACE_INITIAL].is_some());
  assert!(!conn.recovery.space[SPACE_INITIAL].sent.is_empty());

  // Successfully processing a client Handshake packet releases it.
  conn.on_packet(now, SPACE_HANDSHAKE, 0);
  conn.maybe_discard_space();
  assert!(conn.key_li[SPACE_INITIAL].is_none());
  assert!(conn.recovery.space[SPACE_INITIAL].sent.is_empty());
}

#[cfg(not(miri))]
#[test]
fn client_discards_initial_keys_after_its_handshake_flight() {
  let mut conn = client();
  conn.crypto_sent[SPACE_HANDSHAKE] = 1;
  conn.maybe_discard_space();
  assert!(conn.key_li[SPACE_INITIAL].is_none());
}

/// Builds a server-protected Initial carrying `payload`.
#[cfg(not(miri))]
fn server_initial(dcid: &[u8], scid: &[u8], orig_dcid: &[u8], payload: &[u8]) -> Vec<u8> {
  let keys = initial_key_set(orig_dcid, Side::Server).expect("initial keys");
  let cfg = packet::EncodeCfg {
    kind: PacketKind::Initial,
    dcid,
    scid,
    token: &[],
    pn: 0,
    pn_len: 2,
    pad_to: 0,
  };
  let mut out = Vec::new();
  packet::encode(&keys, &cfg, payload, &mut out).expect("encode server Initial");
  out
}

/// Builds a server-style Initial, then damages its AEAD tag so it parses but
/// fails authentication.
#[cfg(not(miri))]
fn forged_initial(dcid: &[u8], scid: &[u8], orig_dcid: &[u8]) -> Vec<u8> {
  let mut out = server_initial(dcid, scid, orig_dcid, b"forged");
  let last = out.len() - 1;
  out[last] ^= 0xff;
  out
}

/// Relays datagrams between an in-memory client and server until both stop
/// transmitting.
#[cfg(not(miri))]
fn drive(client: &mut Conn, server: &mut Conn, now: Instant) {
  let mut pool = Vec::new();
  for _ in 0..32 {
    let mut out = Vec::new();
    client
      .poll_transmit(now, &mut out, &mut pool)
      .expect("client transmit");
    for (_, datagram) in &out {
      server
        .on_datagram(now, datagram, addr())
        .expect("server receive");
    }
    let mut reply = Vec::new();
    server
      .poll_transmit(now, &mut reply, &mut pool)
      .expect("server transmit");
    for (_, datagram) in &reply {
      client
        .on_datagram(now, datagram, addr())
        .expect("client receive");
    }
    if out.is_empty() && reply.is_empty() {
      break;
    }
  }
}

#[cfg(not(miri))]
#[test]
fn unauthenticated_initial_cannot_hijack_peer_cid() {
  let now = Instant::now();
  let mut client =
    Conn::new_client(&trusted_client_cfg(), addr(), "localhost", now).expect("client connection");
  let orig = client.orig_dcid.clone();
  let local = client.local_cid.clone();

  // An off-path attacker echoes the client's cleartext SCID as the DCID and
  // claims a bogus source connection ID. The bad tag makes it unauthenticated.
  let forged = forged_initial(&local, &[0xaa; 8], &orig);
  client
    .on_datagram(now, &forged, addr())
    .expect("forged Initial must be dropped");
  assert_eq!(
    client.peer_cid, orig,
    "an unauthenticated Initial must not change peer_cid"
  );

  let mut server = server_for(&client);
  let server_cid = server.local_cid.clone();
  drive(&mut client, &mut server, now);
  assert_eq!(
    client.peer_cid, server_cid,
    "the first authenticated Initial fixes peer_cid"
  );
  assert!(client.established, "the handshake still completes");
  assert!(server.established);
}

#[cfg(not(miri))]
#[test]
fn authenticated_initial_with_empty_scid_is_adopted() {
  let now = Instant::now();
  let mut client =
    Conn::new_client(&trusted_client_cfg(), addr(), "localhost", now).expect("client connection");
  let orig = client.orig_dcid.clone();
  let local = client.local_cid.clone();
  // RFC 9000 §7.2 permits a server to choose a zero-length source connection ID.
  // A padding-only payload authenticates without advancing the handshake.
  let initial = server_initial(&local, &[], &orig, &[]);
  client
    .on_datagram(now, &initial, addr())
    .expect("authenticated empty-SCID Initial");
  assert!(
    client.peer_cid.is_empty(),
    "an authenticated empty server SCID must be adopted"
  );
  assert!(!client.established);
}

/// Runs a Retry (`R`) followed by a server Initial carrying `server_cid` (`S`)
/// and verifies handshake completion and subsequent 1-RTT DCID selection.
#[cfg(not(miri))]
fn assert_retry_adopts_server_scid(server_cid: &[u8]) {
  let now = Instant::now();
  let mut client =
    Conn::new_client(&trusted_client_cfg(), addr(), "localhost", now).expect("client connection");
  let retry_scid = [0x93_u8, 1, 2, 3, 4, 5, 6, 7];
  let retry = retry_of(
    &client,
    &client.local_cid.clone(),
    &retry_scid,
    b"token",
    false,
  );
  client
    .on_datagram(now, &retry, addr())
    .expect("valid Retry");

  let mut server = retry_server_with(
    &client.orig_dcid,
    &retry_scid,
    server_cid,
    &client.local_cid,
    now,
  );
  drive(&mut client, &mut server, now);

  assert!(client.established, "client handshake must complete");
  assert!(server.established, "server handshake must complete");
  assert_eq!(client.peer_cid, server_cid);
  assert_eq!(client.retry_scid.as_deref(), Some(retry_scid.as_slice()));

  // Subsequent 1-RTT packets from the client must target the server's SCID.
  client.ctrl_li.push_back(Frame::Ping);
  let mut out = Vec::new();
  let mut pool = Vec::new();
  client
    .poll_transmit(now, &mut out, &mut pool)
    .expect("transmit post-handshake packet");
  assert!(!out.is_empty());
  for (_, datagram) in &out {
    let meta = packet::parse(datagram, 0, server_cid.len()).expect("parse 1-RTT packet");
    assert_eq!(meta.kind, PacketKind::Short);
    assert_eq!(meta.dcid(datagram), server_cid);
    server
      .on_datagram(now, datagram, addr())
      .expect("server accepts packet addressed to its SCID");
  }
}

#[cfg(not(miri))]
#[test]
fn retry_followed_by_distinct_server_scid_completes_handshake() {
  assert_retry_adopts_server_scid(&[0x55_u8; 8]);
}

#[cfg(not(miri))]
#[test]
fn retry_followed_by_empty_server_scid_completes_handshake() {
  assert_retry_adopts_server_scid(&[]);
}
