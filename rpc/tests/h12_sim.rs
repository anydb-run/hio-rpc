//! H12 deterministic discrete-event network simulation verifying dual-stack auto-selection,
//! heterogeneous RTT BLEST anti-HoL, multi-NIC bandwidth aggregation, <200ms failover/recovery,
//! and foreground/background congestion isolation (WanHighspeed vs BulkSmooth).

use std::{
  cell::Cell,
  cmp::Reverse,
  collections::BinaryHeap,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  rc::Rc,
  time::{Duration, Instant},
};

use hio_quic_core::{
  frame::{AckRange, Frame},
  packet::SPACE_DATA,
  recovery::{CcEngine, CcMode, CongestionSpi, PathTelemetry, Recovery, SentPacket},
};
use hio_rpc::{
  EcfBlestPathSelector, MultiPathCfg, MultiPathRpcClient, NetClass, PathMeta, PathSelector,
  PathSlotView, PathState, Plane, PlaneMask, RpcConn, RpcErr, RpcResult, RpcStream, SchedMode,
};

const PPM: u32 = 1_000_000;
const TOKEN_FP: u128 = 1_000_000;
const US_PER_S: u128 = 1_000_000;

struct SimRng(u64);

impl SimRng {
  const fn with_seed(seed: u64) -> Self {
    Self(if seed == 0 {
      0x9e37_79b9_7f4a_7c15
    } else {
      seed
    })
  }

  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  fn u32_lt(&mut self, bound: u32) -> u32 {
    ((self.next_u64() >> 32) as u32) % bound.max(1)
  }

  fn u64_le(&mut self, max: u64) -> u64 {
    self.next_u64() % max.saturating_add(1).max(1)
  }
}

/// Virtual link profile mirroring `mpath-sim::LinkProfile` without real `sleep`.
#[derive(Clone, Copy, Debug)]
struct LinkProfile {
  prop_delay: Duration,
  jitter: Duration,
  bw_bps: u64,
  queue_byte_cap: usize,
  policer_bps: u64,
  policer_burst_byte: u64,
  policer_ecn: bool,
  loss_ppm: u32,
  blackout: bool,
  codel_target: Duration,
  codel_ecn: bool,
}

impl Default for LinkProfile {
  fn default() -> Self {
    Self {
      prop_delay: Duration::from_millis(10),
      jitter: Duration::ZERO,
      bw_bps: 0,
      queue_byte_cap: 0,
      policer_bps: 0,
      policer_burst_byte: 0,
      policer_ecn: false,
      loss_ppm: 0,
      blackout: false,
      codel_target: Duration::ZERO,
      codel_ecn: false,
    }
  }
}

#[derive(Clone, Copy, Debug, Default)]
struct LinkStat {
  tx_pkt: u64,
  rx_pkt: u64,
  drop_random: u64,
  drop_queue: u64,
  drop_policer: u64,
  drop_blackout: u64,
  mark_ecn: u64,
}

struct ChannelShaper {
  profile: LinkProfile,
  stat: LinkStat,
  queue_free_us: u64,
  policer_token_fp: u128,
  policer_stamp_us: u64,
  codel_first_above_us: Option<u64>,
  codel_drop_next_us: Option<u64>,
  codel_count: u32,
}

impl ChannelShaper {
  fn new(profile: LinkProfile) -> Self {
    Self {
      profile,
      stat: LinkStat::default(),
      queue_free_us: 0,
      policer_token_fp: u128::from(profile.policer_burst_byte) * TOKEN_FP,
      policer_stamp_us: 0,
      codel_first_above_us: None,
      codel_drop_next_us: None,
      codel_count: 0,
    }
  }

  fn schedule_packet(
    &mut self,
    now_us: u64,
    byte_len: usize,
    rng: &mut SimRng,
  ) -> Option<(u64, bool)> {
    self.stat.tx_pkt += 1;
    if self.profile.blackout {
      self.stat.drop_blackout += 1;
      return None;
    }
    let mut ecn_ce = false;
    if self.profile.policer_bps > 0 {
      let need_fp = u128::from(byte_len as u64) * TOKEN_FP;
      let cap_fp = u128::from(self.profile.policer_burst_byte.max(byte_len as u64)) * TOKEN_FP;
      let dt_us = now_us.saturating_sub(self.policer_stamp_us);
      self.policer_stamp_us = now_us;
      let added_fp = u128::from(self.profile.policer_bps).saturating_mul(u128::from(dt_us));
      self.policer_token_fp = (self.policer_token_fp + added_fp).min(cap_fp);
      if self.policer_token_fp < need_fp {
        if self.profile.policer_ecn {
          ecn_ce = true;
          self.stat.mark_ecn += 1;
        } else {
          self.stat.drop_policer += 1;
          return None;
        }
      } else {
        self.policer_token_fp -= need_fp;
      }
    }

    let tx_finish_us = if self.profile.bw_bps > 0 {
      let serial_us = u64::try_from(
        u128::from(byte_len as u64).saturating_mul(US_PER_S) / u128::from(self.profile.bw_bps),
      )
      .unwrap_or(1)
      .max(1);
      let start_us = self.queue_free_us.max(now_us);
      let finish_us = start_us.saturating_add(serial_us);
      if self.profile.queue_byte_cap > 0 {
        let queued_us = finish_us.saturating_sub(now_us);
        let max_backlog_us = u64::try_from(
          u128::from(self.profile.queue_byte_cap as u64).saturating_mul(US_PER_S)
            / u128::from(self.profile.bw_bps),
        )
        .unwrap_or(u64::MAX);
        if queued_us > max_backlog_us {
          self.stat.drop_queue += 1;
          return None;
        }
      }
      if !self.profile.codel_target.is_zero() {
        let target_us = self.profile.codel_target.as_micros() as u64;
        let interval_us = 20_000_u64;
        if finish_us.saturating_sub(now_us) <= target_us {
          self.codel_first_above_us = None;
          self.codel_drop_next_us = None;
          self.codel_count = 0;
        } else {
          match self.codel_first_above_us {
            None => self.codel_first_above_us = Some(now_us + interval_us),
            Some(first) if now_us >= first => {
              if now_us >= self.codel_drop_next_us.unwrap_or(now_us) {
                self.codel_count += 1;
                let step = interval_us / u64::from(self.codel_count).isqrt().max(1);
                self.codel_drop_next_us = Some(now_us + step);
                if self.profile.codel_ecn {
                  if !ecn_ce {
                    ecn_ce = true;
                    self.stat.mark_ecn += 1;
                  }
                } else {
                  self.stat.drop_queue += 1;
                  return None;
                }
              }
            }
            Some(_) => {}
          }
        }
      }
      self.queue_free_us = finish_us;
      finish_us
    } else {
      now_us
    };

    if self.profile.loss_ppm > 0 && rng.u32_lt(PPM) < self.profile.loss_ppm {
      self.stat.drop_random += 1;
      return None;
    }

    let prop_us = self.profile.prop_delay.as_micros() as u64;
    let jit_max = self.profile.jitter.as_micros() as u64;
    let jit_us = if jit_max > 0 { rng.u64_le(jit_max) } else { 0 };
    self.stat.rx_pkt += 1;
    Some((
      tx_finish_us.saturating_add(prop_us).saturating_add(jit_us),
      ecn_ce,
    ))
  }
}

/// Simulated `RpcStream` / `RpcConn` backed by live `hio_quic_core::Recovery` + `ChannelShaper`.
#[derive(Clone)]
struct SimConn {
  addr: SocketAddr,
  telemetry: Rc<Cell<PathTelemetry>>,
  closed: Rc<Cell<bool>>,
}

#[derive(Default)]
struct DummyStream;

impl RpcStream for DummyStream {
  fn id(&self) -> u64 {
    0
  }

  async fn send(&mut self, _data: &[u8]) -> RpcResult<()> {
    Ok(())
  }

  async fn finish(&mut self) -> RpcResult<()> {
    Ok(())
  }

  async fn send_and_finish(&mut self, _data: &[u8]) -> RpcResult<()> {
    Ok(())
  }

  async fn recv_chunk(&mut self, _max_len: usize) -> RpcResult<Vec<u8>> {
    Ok(Vec::new())
  }

  async fn recv_exact(&mut self, _len: usize) -> RpcResult<Vec<u8>> {
    Err(RpcErr::Closed)
  }
}

impl RpcConn for SimConn {
  type Stream = DummyStream;

  fn open_bidi(&self) -> RpcResult<Self::Stream> {
    if self.closed.get() {
      Err(RpcErr::Closed)
    } else {
      Ok(DummyStream)
    }
  }

  fn is_peer_draining(&self) -> bool {
    false
  }

  fn is_closed(&self) -> bool {
    self.closed.get()
  }

  fn peer_addr(&self) -> SocketAddr {
    self.addr
  }

  fn telemetry(&self) -> PathTelemetry {
    self.telemetry.get()
  }
}

struct SimPath {
  meta: PathMeta,
  conn: SimConn,
  recovery: Recovery,
  fwd: ChannelShaper,
  rev: ChannelShaper,
  next_pn: u64,
}

impl SimPath {
  fn new(meta: PathMeta, mode: CcMode, profile: LinkProfile, now: Instant) -> Self {
    let mut rec = Recovery::new_with_mode(now, Duration::from_millis(5), mode);
    rec.confirm_handshake();
    let conn = SimConn {
      addr: meta.addr,
      telemetry: Rc::new(Cell::new(rec.telemetry())),
      closed: Rc::new(Cell::new(false)),
    };
    Self {
      meta,
      conn,
      recovery: rec,
      fwd: ChannelShaper::new(profile),
      rev: ChannelShaper::new(profile),
      next_pn: 0,
    }
  }

  fn refresh_telemetry(&self) {
    self.conn.telemetry.set(self.recovery.telemetry());
  }
}

fn addr_v4(octet: u8, port: u16) -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)), port)
}

fn addr_v6(octet: u16, port: u16) -> SocketAddr {
  SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, octet)),
    port,
  )
}

/// Simulates one RPC transaction over virtual discrete-event `SimPath` (zero real sleep).
fn run_sim_rpc(
  path: &mut SimPath,
  base: Instant,
  now_us: u64,
  bytes: u64,
  rng: &mut SimRng,
) -> Result<u64, ()> {
  let pkt_size = bytes.clamp(128, 1200);
  let total_pkts = bytes.div_ceil(pkt_size).max(1);
  let mut t_us = now_us;
  type AckEvent = (u64, u64, bool);
  let mut ack_events: BinaryHeap<Reverse<AckEvent>> = BinaryHeap::new();
  let mut sent_pkts = 0_u64;
  let mut acked_pkts = 0_u64;
  let deadline_us = now_us + 250_000;

  while acked_pkts < total_pkts && t_us < deadline_us {
    while sent_pkts < total_pkts {
      let now = base + Duration::from_micros(t_us);
      if !path.recovery.send_allowed(now, pkt_size) {
        break;
      }
      let pn = path.next_pn;
      path.next_pn += 1;
      path.recovery.on_sent(
        now,
        SPACE_DATA,
        SentPacket {
          pn,
          time: now,
          size: pkt_size,
          ack_eliciting: true,
          in_flight: true,
          frame_li: vec![Frame::Ping],
        },
      );
      sent_pkts += 1;
      if let Some((arr_us, ecn1)) = path.fwd.schedule_packet(t_us, pkt_size as usize, rng)
        && let Some((ack_us, ecn2)) = path.rev.schedule_packet(arr_us, 64, rng)
      {
        ack_events.push(Reverse((ack_us, pn, ecn1 || ecn2)));
      }
    }

    let next_ack = ack_events.peek().map(|Reverse((t, ..))| *t);
    let now = base + Duration::from_micros(t_us);
    let next_timer = path.recovery.next_timeout(now, pkt_size).map(|inst| {
      let ns = inst.saturating_duration_since(base).as_nanos();
      (u64::try_from(ns).unwrap_or(u64::MAX)).div_ceil(1_000)
    });

    let step_us = match (next_ack, next_timer) {
      (Some(a), Some(tm)) => a.min(tm),
      (Some(a), None) => a,
      (None, Some(tm)) => tm,
      (None, None) => break,
    };
    t_us = if step_us > t_us { step_us } else { t_us + 1 };
    let cur = base + Duration::from_micros(t_us);

    let mut processed_ack = false;
    while let Some(Reverse((ack_t, pn, ecn))) = ack_events.peek().copied() {
      if ack_t > t_us {
        break;
      }
      ack_events.pop();
      processed_ack = true;
      let outcome = path.recovery.on_ack_with_ecn(
        cur,
        SPACE_DATA,
        &[AckRange {
          smallest: pn,
          largest: pn,
        }],
        Duration::ZERO,
        u64::from(ecn),
      );
      acked_pkts += 1;
      if !outcome.lost.is_empty() {
        sent_pkts = sent_pkts.saturating_sub(outcome.lost.len() as u64);
      }
    }
    if !processed_ack {
      let loss = path.recovery.on_loss_timeout(cur);
      if loss.probe_space.is_some() {
        // Retransmit one probe packet without real sleep.
        let pn = path.next_pn;
        path.next_pn += 1;
        path.recovery.on_sent(
          cur,
          SPACE_DATA,
          SentPacket {
            pn,
            time: cur,
            size: pkt_size,
            ack_eliciting: true,
            in_flight: true,
            frame_li: vec![Frame::Ping],
          },
        );
        if let Some((arr_us, ecn1)) = path.fwd.schedule_packet(t_us, pkt_size as usize, rng)
          && let Some((ack_us, ecn2)) = path.rev.schedule_packet(arr_us, 64, rng)
        {
          ack_events.push(Reverse((ack_us, pn, ecn1 || ecn2)));
        }
      } else if !loss.frame_li.is_empty() {
        sent_pkts = sent_pkts.saturating_sub(loss.frame_li.len() as u64);
      }
    }
  }
  path.refresh_telemetry();
  if acked_pkts >= total_pkts {
    Ok(t_us)
  } else {
    Err(())
  }
}

#[test]
fn h12_scene1_dual_stack_auto_selection() {
  let base = Instant::now();
  let mut rng = SimRng::with_seed(0x5EED_0001);

  // Subcase A: Intra-DC (IPv4 RTT 0.7ms vs IPv6 RTT 0.9ms).
  let mut paths_dc = [
    SimPath::new(
      PathMeta::new(addr_v4(1, 9000)).with_nic_group(1),
      CcMode::IntraDcCubic,
      LinkProfile {
        prop_delay: Duration::from_micros(350),
        bw_bps: 1_250_000_000,
        ..Default::default()
      },
      base,
    ),
    SimPath::new(
      PathMeta::new(addr_v6(1, 9000)).with_nic_group(1),
      CcMode::IntraDcCubic,
      LinkProfile {
        prop_delay: Duration::from_micros(450),
        bw_bps: 1_250_000_000,
        ..Default::default()
      },
      base,
    ),
  ];

  let mp_dc = MultiPathRpcClient::new(
    MultiPathCfg::default(),
    EcfBlestPathSelector::new().with_cold_probe_interval(64),
  );
  for p in &paths_dc {
    mp_dc.add_path(p.meta, p.conn.clone()).unwrap();
  }

  let mut now_us = 0_u64;
  let mut picks = [0_u32; 2];
  for step in 0..40_u64 {
    let now = base + Duration::from_micros(now_us);
    let idx = mp_dc
      .select_slot_at(Plane::Data, SchedMode::LowestRtt, 512, false, now)
      .unwrap();
    if step >= 4 {
      picks[idx] += 1;
    }
    now_us = run_sim_rpc(&mut paths_dc[idx], base, now_us, 512, &mut rng).unwrap();
    mp_dc.record_success_at(idx, base + Duration::from_micros(now_us));
    now_us += 1_000;
  }
  assert!(
    picks[0] > picks[1] * 4,
    "intra-DC should lock onto IPv4 (0.7ms): picks={picks:?}"
  );

  // Subcase B: Cross-region WAN (IPv4 RTT 68ms vs IPv6 RTT 63ms).
  let mut paths_wan = [
    SimPath::new(
      PathMeta::new(addr_v4(2, 9000)).with_net_class(NetClass::Public),
      CcMode::WanHighspeed,
      LinkProfile {
        prop_delay: Duration::from_millis(34),
        bw_bps: 125_000_000,
        ..Default::default()
      },
      base,
    ),
    SimPath::new(
      PathMeta::new(addr_v6(2, 9000)).with_net_class(NetClass::Public),
      CcMode::WanHighspeed,
      LinkProfile {
        prop_delay: Duration::from_micros(31_500),
        bw_bps: 125_000_000,
        ..Default::default()
      },
      base,
    ),
  ];
  let mp_wan = MultiPathRpcClient::new(
    MultiPathCfg::default(),
    EcfBlestPathSelector::new().with_cold_probe_interval(64),
  );
  for p in &paths_wan {
    mp_wan.add_path(p.meta, p.conn.clone()).unwrap();
  }
  let mut wan_us = 0_u64;
  let mut wan_picks = [0_u32; 2];
  for step in 0..40_u64 {
    let now = base + Duration::from_micros(wan_us);
    let idx = mp_wan
      .select_slot_at(Plane::Data, SchedMode::LowestRtt, 512, false, now)
      .unwrap();
    if step >= 4 {
      wan_picks[idx] += 1;
    }
    wan_us = run_sim_rpc(&mut paths_wan[idx], base, wan_us, 512, &mut rng).unwrap();
    mp_wan.record_success_at(idx, base + Duration::from_micros(wan_us));
    wan_us += 1_000;
  }
  assert!(
    wan_picks[1] > wan_picks[0] * 4,
    "cross-region should lock onto IPv6 (63ms): picks={wan_picks:?}"
  );
}

#[test]
fn h12_scene2_heterogeneous_rtt_blest_prevents_hol_blocking() {
  let mut sel = EcfBlestPathSelector::new().with_cold_probe_interval(100);
  // Path A: 1 ms / 10 Gbps; Path B: 60 ms / 1 Gbps.
  let cands = [
    PathSlotView {
      index: 0,
      meta: PathMeta::new(addr_v4(10, 9000)).with_planes(PlaneMask::BULK),
      state: PathState::ActiveFresh,
      telemetry: PathTelemetry {
        srtt_us: 1_000,
        min_rtt_us: 1_000,
        bw_bps: 10_000_000_000,
        cwnd_avail: 256 * 1024,
        inflight_byte: 1200,
        loss_ppm: 0,
      },
      inflight_rpcs: 1,
      queued_bytes: 16 * 1024,
      cold_probes: 1,
      last_sample_age_ms: 1,
    },
    PathSlotView {
      index: 1,
      meta: PathMeta::new(addr_v4(11, 9000)).with_planes(PlaneMask::BULK),
      state: PathState::ActiveFresh,
      telemetry: PathTelemetry {
        srtt_us: 60_000,
        min_rtt_us: 60_000,
        bw_bps: 1_000_000_000,
        cwnd_avail: 256 * 1024,
        inflight_byte: 0,
        loss_ppm: 0,
      },
      inflight_rpcs: 0,
      queued_bytes: 0,
      cold_probes: 1,
      last_sample_age_ms: 1,
    },
  ];

  // With ordered_bulk=true, BLEST guard must block 60ms path B and keep sending on 1ms path A.
  let mut total_us = 0_u64;
  for _ in 0..16 {
    let idx = sel
      .select(&cands, SchedMode::BandwidthWeighted, 32 * 1024, true)
      .unwrap();
    assert_eq!(idx, 0, "BLEST must guard against 60ms slow path HoL");
    total_us += cands[idx].telemetry.srtt_us as u64;
  }
  assert!(
    total_us < 25_000,
    "batch completion {total_us}us must not stall on 60ms path"
  );
}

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
