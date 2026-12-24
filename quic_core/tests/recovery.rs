use std::time::{Duration, Instant};

use hio_quic_core::{
  frame::Frame,
  packet::SPACE_DATA,
  recovery::{CcMode, CongestionSpi, MAX_DATAGRAM, Recovery, SentPacket},
};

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
  assert_eq!(recovery.max_datagram(), 1472);
  assert_eq!(recovery.cwnd(), 14_720);
  assert_eq!(replay, vec![(SPACE_DATA, frame)]);
  assert!(recovery.space[SPACE_DATA].sent.is_empty());
  assert!(!recovery.space[SPACE_DATA].has_latest());
  assert!(recovery.space[SPACE_DATA].largest_acked.is_none());
  assert!(recovery.space[SPACE_DATA].loss_time.is_none());
  assert!(recovery.next_timeout(now, MAX_DATAGRAM).is_none());
  assert_eq!(recovery.inflight_byte, 0);
}

#[test]
fn cc_engines_and_telemetry_behave_across_loss_ecn_and_yield() {
  let t0 = Instant::now();

  // 1. IntraDcCubic grows in slow start and exposes PathTelemetry.
  let mut cubic_rec = Recovery::new_with_mode(t0, Duration::from_millis(5), CcMode::IntraDcCubic);
  cubic_rec.confirm_handshake();
  cubic_rec.on_sent(
    t0,
    SPACE_DATA,
    SentPacket {
      pn: 0,
      time: t0,
      size: 1200,
      ack_eliciting: true,
      in_flight: true,
      frame_li: vec![],
    },
  );
  let t1 = t0 + Duration::from_millis(2);
  cubic_rec.on_ack(
    t1,
    SPACE_DATA,
    &[hio_quic_core::frame::AckRange {
      smallest: 0,
      largest: 0,
    }],
    Duration::ZERO,
  );
  let tel = cubic_rec.telemetry();
  assert!(tel.srtt_us >= 2000);
  assert!(tel.min_rtt_us >= 2000);
  assert_eq!(tel.inflight_byte, 0);
  assert!(tel.cwnd_avail >= 12_000);

  // 2. WanHighspeed decouples isolated 1% random loss from queue buildup and responds gently to ECN.
  let mut hs = hio_quic_core::recovery::CcEngine::new(CcMode::WanHighspeed, t0);
  let rtt = Duration::from_millis(40);
  let mut now = t0;
  for i in 0..40_u64 {
    hs.on_sent(now, 1200, false);
    now += Duration::from_millis(1);
    hs.on_ack(now, now - Duration::from_millis(1), 1200, rtt, false);
    if i == 25 {
      // Isolated random loss with flat queue delay must not halve cwnd.
      hs.on_sent(now, 1200, false);
      hs.on_loss(now + Duration::from_millis(1), now, 1200);
    }
  }
  let cwnd_before_ecn = hs.cwnd();
  assert!(cwnd_before_ecn >= 12_000);
  hs.on_ecn_ce(now + Duration::from_millis(50));
  assert!(hs.cwnd() <= cwnd_before_ecn);

  // 3. BulkSmooth yields window when queueing delay rises above target (10 ms).
  let mut smooth = hio_quic_core::recovery::CcEngine::new(CcMode::BulkSmooth, t0);
  let mut sim_t = t0;
  for _ in 0..10 {
    smooth.on_sent(sim_t, 1200, false);
    sim_t += Duration::from_millis(10);
    smooth.on_ack(
      sim_t,
      sim_t - Duration::from_millis(10),
      1200,
      Duration::from_millis(10),
      false,
    );
  }
  let peak_cwnd = smooth.cwnd();
  for _ in 0..15 {
    smooth.on_sent(sim_t, 1200, false);
    sim_t += Duration::from_millis(5);
    smooth.on_ack(
      sim_t,
      sim_t - Duration::from_millis(5),
      1200,
      Duration::from_millis(50),
      false,
    );
  }
  assert!(
    smooth.cwnd() < peak_cwnd,
    "BulkSmooth should yield cwnd under elevated queue delay: peak={peak_cwnd}, after={}",
    smooth.cwnd()
  );
}
