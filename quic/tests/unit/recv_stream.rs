use std::time::Instant;

use hio_quic::{
  conn::Conn, error::Error, frame::Frame, packet::SPACE_DATA, recovery::SentPacket,
  stream::SendSide,
};

use super::conn_helper::established;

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

#[test]
fn late_retransmit_after_full_ack_does_not_reopen_a_retired_stream() {
  let mut conn = established();
  let id = conn.open_bidi().expect("open bidi");
  conn.write_stream(id, b"hello").expect("write");
  conn.finish_stream(id).expect("finish");
  {
    let send = conn
      .stream
      .get_mut(&id)
      .and_then(|stream| stream.send.as_mut())
      .expect("send half");
    send.sent_off = 5;
    send.fin_sent = true;
  }
  conn.on_frame_acked(Frame::Stream {
    id,
    offset: 0,
    fin: true,
    data: b"hello".to_vec(),
  });
  assert!(send_done(&conn, id));

  // A stale retransmission frame arriving after full acknowledgement must not
  // undo `fin_acked`.
  conn.on_frame_acked(Frame::Stream {
    id,
    offset: 0,
    fin: false,
    data: b"hello".to_vec(),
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
