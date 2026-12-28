use super::*;

#[test]
fn h12_scene3_multi_nic_bandwidth_aggregation() {
  let base = Instant::now();
  let mut rng = SimRng::with_seed(0x5EED_0003);
  let profile = LinkProfile {
    prop_delay: Duration::from_micros(500),
    bw_bps: 1_250_000_000, // 10 Gbps = 1.25 GB/s
    ..Default::default()
  };
  let mut paths = [
    SimPath::new(
      PathMeta::new(addr_v4(20, 9000))
        .with_planes(PlaneMask::BULK)
        .with_nic_group(1),
      CcMode::WanHighspeed,
      profile,
      base,
    ),
    SimPath::new(
      PathMeta::new(addr_v4(21, 9000))
        .with_planes(PlaneMask::BULK)
        .with_nic_group(2),
      CcMode::WanHighspeed,
      profile,
      base,
    ),
  ];

  // Warm up both NIC paths.
  for p in &mut paths {
    let _ = run_sim_rpc(p, base, 0, 4 * 1200, &mut rng).unwrap();
  }

  let mut sel = EcfBlestPathSelector::new().with_cold_probe_interval(1000);
  let chunk_bytes = 64 * 1024_u64;
  let mut queued = [0_u64; 2];
  let mut inflight = [0_u32; 2];
  let mut dispatched = [0_u64; 2];

  for _ in 0..100 {
    let cands = [
      PathSlotView {
        index: 0,
        meta: paths[0].meta,
        state: PathState::ActiveFresh,
        telemetry: paths[0].conn.telemetry(),
        inflight_rpcs: inflight[0],
        queued_bytes: queued[0],
        cold_probes: 1,
        last_sample_age_ms: 0,
      },
      PathSlotView {
        index: 1,
        meta: paths[1].meta,
        state: PathState::ActiveFresh,
        telemetry: paths[1].conn.telemetry(),
        inflight_rpcs: inflight[1],
        queued_bytes: queued[1],
        cold_probes: 1,
        last_sample_age_ms: 0,
      },
    ];
    let idx = sel
      .select(
        &cands,
        SchedMode::BandwidthWeighted,
        chunk_bytes as usize,
        true,
      )
      .unwrap();
    queued[idx] += chunk_bytes;
    inflight[idx] += 1;
    dispatched[idx] += chunk_bytes;
  }

  // Both NICs carry nearly 50/50 load -> aggregate throughput >= 1.85x single-NIC bottleneck.
  let min_load = dispatched[0].min(dispatched[1]) as f64;
  let total_load = (dispatched[0] + dispatched[1]) as f64;
  let max_load = dispatched[0].max(dispatched[1]) as f64;
  let agg_ratio = total_load / max_load;
  assert!(
    agg_ratio >= 1.85,
    "expected >= 1.85x aggregation, got {agg_ratio:.2}x (min={min_load}, max={max_load})"
  );
  assert_eq!(
    paths[0].fwd.stat.drop_random + paths[1].fwd.stat.drop_random,
    0
  );
}

#[test]
fn h12_scene4_sub200ms_failover_and_smooth_recovery() {
  let base = Instant::now();
  let mut rng = SimRng::with_seed(0x5EED_0004);
  let fast_prof = LinkProfile {
    prop_delay: Duration::from_micros(500),
    bw_bps: 1_250_000_000,
    ..Default::default()
  };
  let backup_prof = LinkProfile {
    prop_delay: Duration::from_millis(2),
    bw_bps: 1_250_000_000,
    ..Default::default()
  };

  let mut paths = [
    SimPath::new(
      PathMeta::new(addr_v4(30, 9000)).with_nic_group(1),
      CcMode::WanHighspeed,
      fast_prof,
      base,
    ),
    SimPath::new(
      PathMeta::new(addr_v4(31, 9000)).with_nic_group(2),
      CcMode::WanHighspeed,
      backup_prof,
      base,
    ),
  ];

  let mp = MultiPathRpcClient::new(
    MultiPathCfg {
      fail_threshold: 1,
      circuit_base_backoff: Duration::from_millis(100),
      circuit_max_backoff: Duration::from_millis(500),
      ..MultiPathCfg::default()
    },
    EcfBlestPathSelector::new().with_cold_probe_interval(10),
  );
  for p in &paths {
    mp.add_path(p.meta, p.conn.clone()).unwrap();
  }

  let mut now_us = 0_u64;
  // Warm up both paths.
  for _ in 0..4 {
    let idx = mp
      .select_slot_at(
        Plane::Data,
        SchedMode::LowestRtt,
        512,
        false,
        base + Duration::from_micros(now_us),
      )
      .unwrap();
    now_us = run_sim_rpc(&mut paths[idx], base, now_us, 512, &mut rng).unwrap();
    mp.record_success_at(idx, base + Duration::from_micros(now_us));
    now_us += 2_000;
  }

  // Inject 100% blackout on primary path 0.
  paths[0].fwd.profile.blackout = true;
  paths[0].rev.profile.blackout = true;
  let failover_start_us = now_us;
  let chosen = mp
    .select_slot_at(
      Plane::Data,
      SchedMode::LowestRtt,
      512,
      false,
      base + Duration::from_micros(now_us),
    )
    .unwrap();
  assert_eq!(chosen, 0);
  assert!(run_sim_rpc(&mut paths[0], base, now_us, 512, &mut rng).is_err());
  now_us += 30_000; // simulated timeout detection < 200ms
  mp.record_failure_at(0, base + Duration::from_micros(now_us), true);

  let backup = mp
    .select_slot_at(
      Plane::Data,
      SchedMode::LowestRtt,
      512,
      false,
      base + Duration::from_micros(now_us),
    )
    .unwrap();
  assert_eq!(backup, 1);
  now_us = run_sim_rpc(&mut paths[1], base, now_us, 512, &mut rng).unwrap();
  mp.record_success_at(1, base + Duration::from_micros(now_us));
  let failover_us = now_us - failover_start_us;
  assert!(failover_us < 200_000, "failover took {failover_us}us");

  // Keep running on backup while primary recovers at +600ms.
  now_us += 600_000;
  paths[0].fwd.profile.blackout = false;
  paths[0].rev.profile.blackout = false;

  let mut switch_cnt = 0_u32;
  let mut tail_switches = 0_u32;
  let mut prev = 1_usize;
  for step in 0..80_u32 {
    let idx = mp
      .select_slot_at(
        Plane::Data,
        SchedMode::LowestRtt,
        512,
        false,
        base + Duration::from_micros(now_us),
      )
      .unwrap();
    if idx != prev {
      switch_cnt += 1;
      if step >= 40 {
        tail_switches += 1;
      }
      prev = idx;
    }
    now_us = run_sim_rpc(&mut paths[idx], base, now_us, 512, &mut rng).unwrap();
    mp.record_success_at(idx, base + Duration::from_micros(now_us));
    now_us += 25_000;
  }
  assert_eq!(prev, 0, "primary must recover once blackout clears");
  assert!(switch_cnt <= 3, "must switch back smoothly: {switch_cnt}");
  assert_eq!(
    tail_switches, 0,
    "steady-state tail must have zero oscillation"
  );
}

#[test]
fn h12_scene5_foreground_highspeed_vs_background_smooth_and_loss_ecn_policer() {
  let base = Instant::now();
  let mut rng = SimRng::with_seed(0x5EED_0005);

  // 1. Shared bottleneck simulation: WanHighspeed foreground vs BulkSmooth background.
  let mut fg = CcEngine::new(CcMode::WanHighspeed, base);
  let mut bg = CcEngine::new(CcMode::BulkSmooth, base);
  let mut link = ChannelShaper::new(LinkProfile {
    prop_delay: Duration::from_millis(10),
    bw_bps: 12_500_000, // 100 Mbps bottleneck
    queue_byte_cap: 120_000,
    codel_target: Duration::from_millis(12),
    codel_ecn: true,
    ..Default::default()
  });

  let mut t_us = 0_u64;
  let mut fg_rtts = Vec::new();
  for round in 0..60_u64 {
    // Background sends up to its BulkSmooth cwnd, foreground sends small RPC packets.
    let bg_pkts = (bg.cwnd() / 1200).clamp(1, 16);
    for _ in 0..bg_pkts {
      if bg.can_send(base + Duration::from_micros(t_us), 1200) {
        let send_t = base + Duration::from_micros(t_us);
        bg.on_sent(send_t, 1200, false);
        if let Some((arr_us, ecn)) = link.schedule_packet(t_us, 1200, &mut rng) {
          let rtt = Duration::from_micros((arr_us - t_us) + 10_000);
          bg.on_ack(base + Duration::from_micros(arr_us), send_t, 1200, rtt, ecn);
        }
      }
      t_us += 50;
    }

    let fg_send_t = base + Duration::from_micros(t_us);
    fg.on_sent(fg_send_t, 1200, false);
    if let Some((arr_us, ecn)) = link.schedule_packet(t_us, 1200, &mut rng) {
      let rtt = Duration::from_micros((arr_us - t_us) + 10_000);
      if round >= 10 {
        fg_rtts.push(rtt.as_micros() as u64);
      }
      fg.on_ack(
        base + Duration::from_micros(arr_us),
        fg_send_t,
        1200,
        rtt,
        ecn,
      );
    }
    t_us += 15_000;
  }

  fg_rtts.sort_unstable();
  let p99 = fg_rtts[(fg_rtts.len() * 99) / 100];
  assert!(
    p99 < 45_000,
    "foreground WanHighspeed P99 RTT ({p99}us) must stay bounded while BulkSmooth yields"
  );

  // 2. Verify WanHighspeed sustains throughput under 1% random loss and ISP token-bucket policer.
  let mut wan = SimPath::new(
    PathMeta::new(addr_v4(40, 9000)).with_net_class(NetClass::Public),
    CcMode::WanHighspeed,
    LinkProfile {
      prop_delay: Duration::from_millis(20),
      loss_ppm: 10_000,       // 1% random loss
      policer_bps: 6_250_000, // 50 Mbps ISP policer
      policer_burst_byte: 32 * 1024,
      policer_ecn: true,
      ..Default::default()
    },
    base,
  );
  let mut sim_us = 0_u64;
  for _ in 0..25 {
    sim_us = run_sim_rpc(&mut wan, base, sim_us, 8 * 1200, &mut rng).unwrap();
    sim_us += 1_000;
  }
  let tel = wan.conn.telemetry();
  assert!(tel.srtt_us >= 40_000);
  assert!(tel.bw_bps > 0);
  assert!(wan.fwd.stat.drop_random + wan.fwd.stat.mark_ecn > 0);
}
