use super::*;

#[test]
fn path_reset_requeues_unacknowledged_frame() {
  let now = Instant::now();
  let mut recovery = Recovery::new(now, Duration::from_millis(25));
  let frame = Frame::Stream {
    id: 0,
    offset: 0,
    fin: false,
    data: b"inflight".to_vec(),
  };
  recovery.on_sent(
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
  assert_eq!(recovery.inflight_byte, 1200);

  // A path whose datagrams exceed the default MTU must keep its MSS and
  // initial window across the migration, not fall back to 1200/12000.
  recovery.set_max_datagram(1472);
  let replay = recovery.reset_path(now);
  assert_eq!(recovery.cubic.max_datagram, 1472);
  assert_eq!(recovery.cubic.cwnd, 14_720);
  assert_eq!(replay, vec![(SPACE_DATA, frame)]);
  assert!(recovery.space[SPACE_DATA].sent.is_empty());
  assert!(recovery.space[SPACE_DATA].latest.is_none());
  assert!(recovery.space[SPACE_DATA].largest_acked.is_none());
  assert!(recovery.space[SPACE_DATA].loss_time.is_none());
  assert!(recovery.next_timeout(now, MAX_DATAGRAM).is_none());
  assert_eq!(recovery.inflight_byte, 0);
}
