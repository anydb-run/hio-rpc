use std::time::{Duration, Instant};

use hio_quic::{
  EndpointCfg,
  conn::{
    CLOSE_REPLY_INTERVAL, Conn, MAX_ACK_RANGES, MAX_RECV_PN_TRACK, State, recv::CRYPTO_RECV_MAX,
  },
  crypto::{PacketKeySet, Side, VERSION_1, initial_key_set},
  error::{Error, code},
  frame::{AckRange, Frame},
  packet::{self, EncodeCfg, PacketKind, SPACE_DATA, SPACE_INITIAL},
};

use super::conn_helper::{addr, client, client_cfg_of, established, retry_of, version_negotiation};

#[test]
fn crypto_stream_window_is_bounded() {
  let now = Instant::now();
  let mut conn = client();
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
  let mut conn = client();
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
    Some(now + CLOSE_REPLY_INTERVAL),
    "a closing connection ignores every open-state deadline"
  );
}

fn close_cnt(conn: &Conn) -> usize {
  conn
    .ctrl_li
    .iter()
    .filter(|frame| matches!(frame, Frame::ConnectionClose { .. }))
    .count()
}

#[test]
fn closing_connection_does_not_reply_to_unsolicited_timeouts() {
  let now = Instant::now();
  let mut conn = established();
  conn.close_app(0, b"bye", now);
  assert_eq!(close_cnt(&conn), 1);
  for step in 1..=10 {
    let at = now + CLOSE_REPLY_INTERVAL * step;
    conn.on_timeout(at);
  }
  assert_eq!(close_cnt(&conn), 1, "no unsolicited close replies");
}

#[test]
fn closing_connection_answers_peer_packets_at_a_bounded_rate() {
  let now = Instant::now();
  let mut conn = established();
  conn.close_app(0, b"bye", now);
  let interval = CLOSE_REPLY_INTERVAL;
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

fn encode_short_data_pkt(
  sender_keys: &PacketKeySet,
  dcid: &[u8],
  pn: u64,
  payload: &[u8],
) -> Vec<u8> {
  let cfg = EncodeCfg {
    kind: PacketKind::Short,
    dcid,
    scid: &[],
    token: &[],
    pn,
    pn_len: 2,
    pad_to: 0,
  };
  let mut out = Vec::new();
  packet::encode(sender_keys, &cfg, payload, &mut out).expect("encode 1-RTT packet");
  out
}

#[test]
fn r2l2_02_pure_ack_and_padding_do_not_grow_recv_pn_when_ack_pending() {
  let now = Instant::now();
  let mut conn = established();
  conn.next_pn[SPACE_DATA] = 1;
  let cid = conn.local_cid.clone();
  conn.key_li[SPACE_DATA] = Some(initial_key_set(&cid, Side::Client).expect("client 1-rtt keys"));
  let sender_keys = initial_key_set(&cid, Side::Server).expect("server 1-rtt keys");

  let mut ping_payload = Vec::new();
  Frame::Ping.encode(&mut ping_payload);
  let pkt0 = encode_short_data_pkt(&sender_keys, &cid, 0, &ping_payload);
  conn.on_datagram(now, &pkt0, addr()).expect("ping packet");
  assert!(conn.ack_pending[SPACE_DATA]);
  assert_eq!(conn.recv_pn[SPACE_DATA].len(), 1);
  assert!(conn.recv_pn[SPACE_DATA].contains(&0));

  let mut ack_payload = Vec::new();
  Frame::Ack {
    delay: 0,
    range_li: vec![AckRange {
      smallest: 0,
      largest: 0,
    }],
  }
  .encode(&mut ack_payload);
  let pad_payload = vec![0_u8; 8];

  // With ack_pending == true, 2048 spaced pure ACK / PADDING packets must not
  // pollute recv_pn or push out pn=0.
  for i in 1..=2048_u64 {
    let pn = i * 2;
    let payload = if i % 2 == 0 {
      &ack_payload
    } else {
      &pad_payload
    };
    let pkt = encode_short_data_pkt(&sender_keys, &cid, pn, payload);
    conn
      .on_datagram(now, &pkt, addr())
      .expect("pure ACK/PADDING packet");
  }
  assert_eq!(conn.recv_pn[SPACE_DATA].len(), 1);
  assert!(conn.recv_pn[SPACE_DATA].contains(&0));
}

#[test]
fn r2l2_02_burst_pings_bound_recv_pn_and_ack_ranges() {
  let now = Instant::now();
  let mut conn = established();
  conn.next_pn[SPACE_DATA] = 1;
  let cid = conn.local_cid.clone();
  conn.key_li[SPACE_DATA] = Some(initial_key_set(&cid, Side::Client).expect("client 1-rtt keys"));
  let sender_keys = initial_key_set(&cid, Side::Server).expect("server 1-rtt keys");

  let mut ping_payload = Vec::new();
  Frame::Ping.encode(&mut ping_payload);

  // Inject 4096 gapped Ping packets (even PNs) without flushing build_ack.
  for i in 0..4096_u64 {
    let pkt = encode_short_data_pkt(&sender_keys, &cid, i * 2, &ping_payload);
    conn.on_datagram(now, &pkt, addr()).expect("ping packet");
    assert!(
      conn.recv_pn[SPACE_DATA].len() <= MAX_RECV_PN_TRACK,
      "recv_pn len {} exceeded cap {}",
      conn.recv_pn[SPACE_DATA].len(),
      MAX_RECV_PN_TRACK
    );
  }

  let Some(Frame::Ack { range_li, .. }) = conn.build_ack(now, SPACE_DATA) else {
    panic!("expected pending ACK frame");
  };
  assert!(
    range_li.len() <= MAX_ACK_RANGES,
    "range_li len {} exceeded cap {}",
    range_li.len(),
    MAX_ACK_RANGES
  );
  assert_eq!(range_li.len(), MAX_ACK_RANGES);
}
