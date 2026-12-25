use std::time::{Duration, Instant};

use hio_quic_core::{
  frame::{AckRange, Frame},
  packet::SPACE_DATA,
  recovery::{
    CcEngine, CcMode, CcPhase, CongestionSpi, MAX_DATAGRAM, Recovery, SentPacket, advance_cwnd_inc,
  },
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
    &[AckRange {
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
  let mut hs = CcEngine::new(CcMode::WanHighspeed, t0);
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
  let mut smooth = CcEngine::new(CcMode::BulkSmooth, t0);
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

#[test]
fn rl2_01_hystart_counts_rounds_not_acks_and_cubic_steps_by_mss() {
  let t0 = Instant::now();
  let mut cubic = match CcEngine::new(CcMode::IntraDcCubic, t0) {
    CcEngine::IntraDcCubic(c) => c,
    _ => unreachable!(),
  };

  // Round 0: complete one cwnd (12_000 bytes) at baseline 10 ms RTT so last_round_min_us = 10_000.
  let mut now = t0;
  for _ in 0..10 {
    cubic.on_sent(now, 1200, false);
    now += Duration::from_millis(1);
    cubic.on_ack(
      now,
      now - Duration::from_millis(1),
      1200,
      Duration::from_millis(10),
      false,
    );
  }
  assert_eq!(cubic.core.state, CcPhase::SlowStart);

  // Within Round 1 (< current cwnd), deliver 20 ACK samples with elevated 25 ms RTT:
  // HyStart++ enters CSS at sample 8 but must stay in SlowStart rather than incrementing css_rounds per ACK.
  for _ in 0..20 {
    cubic.on_sent(now, 200, false);
    now += Duration::from_millis(1);
    cubic.on_ack(
      now,
      now - Duration::from_millis(1),
      200,
      Duration::from_millis(25),
      false,
    );
  }
  assert_eq!(cubic.core.state, CcPhase::SlowStart);
  assert_eq!(cubic.core.ssthresh, u64::MAX);

  // Advance 5 full RTT rounds with sustained elevated delay -> CongestionAvoidance.
  for _round in 0..6 {
    let target = cubic.cwnd();
    let mut acked = 0_u64;
    while acked < target && cubic.core.state == CcPhase::SlowStart {
      let chunk = 1200;
      cubic.on_sent(now, chunk, false);
      now += Duration::from_millis(1);
      cubic.on_ack(
        now,
        now - Duration::from_millis(1),
        chunk,
        Duration::from_millis(25),
        false,
      );
      acked += chunk;
    }
    if cubic.core.state == CcPhase::CongestionAvoidance {
      break;
    }
  }
  assert_eq!(cubic.core.state, CcPhase::CongestionAvoidance);

  // Loss #1 sets peak; loss #2 below peak triggers fast convergence (w_max drops), and CA grows in 1-MSS quanta.
  let sent1 = now;
  cubic.on_sent(sent1, 1200, false);
  cubic.on_loss(now + Duration::from_millis(2), sent1, 1200);
  assert_eq!(cubic.core.state, CcPhase::Recovery);
  let cwnd_after_loss = cubic.cwnd();
  now += Duration::from_millis(50);
  for _ in 0..4 {
    let s = now;
    cubic.on_sent(s, 600, false);
    now += Duration::from_millis(20);
    cubic.on_ack(now, s, 600, Duration::from_millis(20), false);
    assert_eq!(
      (cubic.cwnd() - cwnd_after_loss) % MAX_DATAGRAM,
      0,
      "CUBIC CA growth must step in exact MSS increments, cwnd={} base={}",
      cubic.cwnd(),
      cwnd_after_loss
    );
  }
}

#[test]
fn rl2_01_rfc9002_rtt_sampling_smooth_ttl_and_detect_lost_no_overflow() {
  let t0 = Instant::now();
  let mut rec = Recovery::new_with_mode(t0, Duration::from_millis(5), CcMode::BulkSmooth);
  rec.confirm_handshake();

  // Send pn 0 (old), pn 1 (newer, ack-eliciting), pn 2 (non-ack-eliciting).
  rec.on_sent(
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
  let t_pn1 = t0 + Duration::from_millis(10);
  rec.on_sent(
    t_pn1,
    SPACE_DATA,
    SentPacket {
      pn: 1,
      time: t_pn1,
      size: 1200,
      ack_eliciting: true,
      in_flight: true,
      frame_li: vec![],
    },
  );
  let t_ack1 = t_pn1 + Duration::from_millis(10);
  rec.on_ack(
    t_ack1,
    SPACE_DATA,
    &[AckRange {
      smallest: 1,
      largest: 1,
    }],
    Duration::ZERO,
  );
  assert_eq!(rec.rtt.srtt(), Duration::from_millis(10));

  // Reordered late ACK for older pn=0 must not inflate srtt (largest <= largest_acked).
  rec.on_ack(
    t0 + Duration::from_millis(500),
    SPACE_DATA,
    &[AckRange {
      smallest: 0,
      largest: 0,
    }],
    Duration::ZERO,
  );
  assert_eq!(rec.rtt.srtt(), Duration::from_millis(10));

  // Pure non-ack-eliciting packet (even past 120s TTL) must not poison BulkSmooth min_rtt to 0 or u32::MAX.
  let t_late = t0 + Duration::from_secs(200);
  rec.on_sent(
    t_late - Duration::from_millis(5),
    SPACE_DATA,
    SentPacket {
      pn: 2,
      time: t_late - Duration::from_millis(5),
      size: 64,
      ack_eliciting: false,
      in_flight: true,
      frame_li: vec![],
    },
  );
  rec.on_ack(
    t_late,
    SPACE_DATA,
    &[AckRange {
      smallest: 2,
      largest: 2,
    }],
    Duration::ZERO,
  );
  let tel = rec.telemetry();
  assert!(tel.min_rtt_us > 0 && tel.min_rtt_us < 1_000_000);

  // Near-u64::MAX packet numbers must not overflow in detect_lost.
  let mut high_rec = Recovery::new(t0, Duration::from_millis(5));
  let base_pn = u64::MAX - 5;
  for offset in 0..=5 {
    high_rec.on_sent(
      t0,
      SPACE_DATA,
      SentPacket {
        pn: base_pn + offset,
        time: t0,
        size: 1200,
        ack_eliciting: true,
        in_flight: true,
        frame_li: vec![Frame::Ping],
      },
    );
  }
  let outcome = high_rec.on_ack(
    t0 + Duration::from_millis(1),
    SPACE_DATA,
    &[AckRange {
      smallest: u64::MAX,
      largest: u64::MAX,
    }],
    Duration::ZERO,
  );
  // pn <= u64::MAX - 3 (i.e., base_pn..=u64::MAX-3 -> 3 packets) declared lost by packet threshold.
  assert_eq!(outcome.lost.len(), 3);
}

fn ref_advance_cwnd_inc(mut cwnd: u64, mut cwnd_inc: u64, mss: u64) -> (u64, u64) {
  while cwnd_inc >= cwnd && cwnd > 0 {
    cwnd_inc -= cwnd;
    cwnd = cwnd.saturating_add(mss);
  }
  (cwnd, cwnd_inc)
}

#[test]
fn r2l2_05_cubic_closed_form_matches_iterative_steps_and_handles_extremes() {
  let mss = MAX_DATAGRAM;
  let base_cwnd = 2 * mss;

  for steps in [0_u64, 1, 5, 500, 100_000] {
    let exact_inc = (u128::from(steps) * u128::from(base_cwnd)
      + u128::from(mss) * (u128::from(steps) * u128::from(steps.saturating_sub(1)) / 2))
      as u64;
    for delta in [-1_i64, 0, 1, 777] {
      let inc = exact_inc.saturating_add_signed(delta);
      let expected = ref_advance_cwnd_inc(base_cwnd, inc, mss);
      let actual = advance_cwnd_inc(base_cwnd, inc, mss);
      assert_eq!(
        actual, expected,
        "mismatch at steps={steps}, delta={delta}, inc={inc}"
      );
    }
  }

  // Test 2*cwnd < mss and large u64::MAX inputs without overflow or slow iteration.
  assert_eq!(
    advance_cwnd_inc(100, 10_000, 1200),
    ref_advance_cwnd_inc(100, 10_000, 1200)
  );
  assert_eq!(
    advance_cwnd_inc(u64::MAX - 500, u64::MAX, 1200),
    ref_advance_cwnd_inc(u64::MAX - 500, u64::MAX, 1200)
  );
  assert_eq!(
    advance_cwnd_inc(1 << 61, u64::MAX, 1 << 59),
    ref_advance_cwnd_inc(1 << 61, u64::MAX, 1 << 59)
  );
  let (big_cwnd, big_rem) = advance_cwnd_inc(base_cwnd, u64::MAX, mss);
  assert_eq!((big_cwnd - base_cwnd) % mss, 0);
  let k = u128::from((big_cwnd - base_cwnd) / mss);
  let spent = k * u128::from(base_cwnd) + u128::from(mss) * (k * k.saturating_sub(1) / 2);
  assert_eq!(spent + u128::from(big_rem), u128::from(u64::MAX));
  assert!(big_rem < big_cwnd);
}
