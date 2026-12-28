//! H12 deterministic discrete-event network simulation verifying dual-stack auto-selection,
//! heterogeneous RTT BLEST anti-HoL, multi-NIC bandwidth aggregation, <200ms failover/recovery,
//! and foreground/background congestion isolation (WanHighspeed vs BulkSmooth).

pub(crate) use std::{
  cell::Cell,
  cmp::Reverse,
  collections::BinaryHeap,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  rc::Rc,
  time::{Duration, Instant},
};

pub(crate) use hio_quic_core::{
  frame::{AckRange, Frame},
  packet::SPACE_DATA,
  recovery::{CcEngine, CcMode, CongestionSpi, PathTelemetry, Recovery, SentPacket},
};
pub(crate) use hio_rpc::{
  EcfBlestPathSelector, MultiPathCfg, MultiPathRpcClient, NetClass, PathMeta, PathSelector,
  PathSlotView, PathState, Plane, PlaneMask, RpcConn, RpcErr, RpcResult, RpcStream, SchedMode,
};

pub(crate) const PPM: u32 = 1_000_000;
pub(crate) const TOKEN_FP: u128 = 1_000_000;
pub(crate) const US_PER_S: u128 = 1_000_000;

pub(crate) struct SimRng(u64);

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
pub(crate) struct LinkProfile {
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
pub(crate) struct LinkStat {
  tx_pkt: u64,
  rx_pkt: u64,
  drop_random: u64,
  drop_queue: u64,
  drop_policer: u64,
  drop_blackout: u64,
  mark_ecn: u64,
}

pub(crate) struct ChannelShaper {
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
pub(crate) struct SimConn {
  addr: SocketAddr,
  telemetry: Rc<Cell<PathTelemetry>>,
  closed: Rc<Cell<bool>>,
}

#[derive(Default)]
pub(crate) struct DummyStream;

impl RpcStream for DummyStream {
  fn id(&self) -> u64 {
    0
  }

  async fn send_pair(&mut self, _head: &[u8], _body: &[u8], _finish: bool) -> RpcResult<()> {
    Ok(())
  }

  async fn recv_chunk_into(&mut self, _dst: &mut [u8]) -> RpcResult<usize> {
    Ok(0)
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

pub(crate) struct SimPath {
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

pub(crate) fn addr_v4(octet: u8, port: u16) -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)), port)
}

pub(crate) fn addr_v6(octet: u16, port: u16) -> SocketAddr {
  SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, octet)),
    port,
  )
}

/// Simulates one RPC transaction over virtual discrete-event `SimPath` (zero real sleep).
pub(crate) fn run_sim_rpc(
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

mod part2;
