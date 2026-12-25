//! Background yielding congestion controller (RFC 6817 LEDBAT++ delay-gradient lane).

use std::time::{Duration, Instant};

use super::{
  core_state::{
    AckSample, CcConfig, CcPhase, CoreState, ECN_BETA_PPM, LossSample, MSS_BYTE, UNSET_US,
  },
  rate::{RateSample, byte_per_sec, micro, mul_div, mul_div_ppm},
  spi::CongestionSpi,
};

const BASE_SLOT_US: u64 = 60_000_000;
const BASE_SLOT_CNT: usize = 10;
const BASE_SLOT_TTL_US: u64 = 120_000_000;
const CURRENT_FILTER_CNT: usize = 4;
const CUR_SAMPLE_TTL_US: u64 = 60_000_000;

const PROBE_SPAN_US: u64 = 200_000;
const INITIAL_BURST_BYTE_MAX: u32 = 8 * 1024;
const BURST_BYTE_MAX: u32 = 32 * 1024;
const GAIN_CAP: u64 = 16;
const LOSS_DECAY_NUM: u64 = 3;
const LOSS_DECAY_DEN: u64 = 5;
const MIN_COOLDOWN_US: u64 = 10_000;
const SLOW_START_EXIT_NUM: u64 = 3;
const SLOW_START_EXIT_DEN: u64 = 4;
const SLOWDOWN_SPAN_US: u64 = 200_000;
const INITIAL_SLOWDOWN_US: u64 = 30_000_000;
const SLOWDOWN_MIN_US: u64 = 60_000_000;

#[derive(Clone, Copy, Debug)]
struct DelayFilter {
  base_ring: [u32; BASE_SLOT_CNT],
  base_stamp_ms: [u64; BASE_SLOT_CNT],
  base_pos: usize,
  base_epoch_us: u64,
  cur_ring: [u32; CURRENT_FILTER_CNT],
  cur_stamp_ms: [u64; CURRENT_FILTER_CNT],
  cur_pos: usize,
  sample_stamp_us: u64,
}

impl DelayFilter {
  const fn new(now_us: u64) -> Self {
    let now_ms = now_us / 1_000;
    Self {
      base_ring: [u32::MAX; BASE_SLOT_CNT],
      base_stamp_ms: [now_ms; BASE_SLOT_CNT],
      base_pos: 0,
      base_epoch_us: now_us,
      cur_ring: [u32::MAX; CURRENT_FILTER_CNT],
      cur_stamp_ms: [now_ms; CURRENT_FILTER_CNT],
      cur_pos: 0,
      sample_stamp_us: now_us,
    }
  }

  fn note(&mut self, now_us: u64, value_us: u32) -> (Option<u32>, Option<u32>) {
    let now_ms = now_us / 1_000;
    self.cur_ring[self.cur_pos] = value_us;
    self.cur_stamp_ms[self.cur_pos] = now_ms;
    self.cur_pos = (self.cur_pos + 1) % CURRENT_FILTER_CNT;
    let current = self.cur_min(now_ms);

    let elapsed = now_us.saturating_sub(self.base_epoch_us);
    let slot = elapsed / BASE_SLOT_US;
    if slot > 0 {
      let step_cnt = slot.min(BASE_SLOT_CNT as u64);
      for offset in 1..=step_cnt {
        let idx = (self.base_pos + offset as usize) % BASE_SLOT_CNT;
        self.base_ring[idx] = u32::MAX;
        self.base_stamp_ms[idx] = now_ms;
      }
      self.base_pos = (self.base_pos + step_cnt as usize) % BASE_SLOT_CNT;
      self.base_epoch_us = self
        .base_epoch_us
        .saturating_add(slot.saturating_mul(BASE_SLOT_US));
    }
    self.base_ring[self.base_pos] = self.base_ring[self.base_pos].min(value_us);
    self.base_stamp_ms[self.base_pos] = now_ms;
    let base = self.base_min(now_ms);
    (current, base)
  }

  fn cur_min(&self, now_ms: u64) -> Option<u32> {
    let ttl_ms = CUR_SAMPLE_TTL_US / 1_000;
    self
      .cur_ring
      .iter()
      .zip(self.cur_stamp_ms.iter())
      .filter(|&(&value, &stamp_ms)| value != u32::MAX && now_ms.saturating_sub(stamp_ms) < ttl_ms)
      .map(|(&value, _)| value)
      .min()
  }

  fn base_min(&self, now_ms: u64) -> Option<u32> {
    let ttl_ms = BASE_SLOT_TTL_US / 1_000;
    self
      .base_ring
      .iter()
      .zip(self.base_stamp_ms.iter())
      .filter(|&(&value, &stamp_ms)| value != u32::MAX && now_ms.saturating_sub(stamp_ms) < ttl_ms)
      .map(|(&value, _)| value)
      .min()
  }
}

/// Delay-sensitive background congestion controller that yields queue depth to foreground flows.
#[derive(Clone, Debug)]
pub struct BulkSmooth {
  /// Hoisted core state (`cwnd`, `inflight`, `pacing_rate`, `srtt`, `loss_ppm`).
  pub core: CoreState,
  filter: DelayFilter,
  queue_delay_us: u32,
  slowdown_until_us: u64,
  slowdown_stamp_us: u64,
  probe_until_us: u64,
  prior_cwnd: u64,
  loss_until_us: u64,
  recovery_start: Option<Instant>,
  delivered: u64,
  delivery_rate_byte_s: u64,
}

impl BulkSmooth {
  /// Creates a new background yielding controller anchored at `now`.
  #[must_use]
  pub fn new(now: Instant) -> Self {
    let mut core = CoreState::new(CcConfig::default(), now, CcPhase::SlowStart);
    let now_us = core.rel_us(now);
    core.set_burst_cap(INITIAL_BURST_BYTE_MAX);
    Self {
      core,
      filter: DelayFilter::new(now_us),
      queue_delay_us: 0,
      slowdown_until_us: UNSET_US,
      slowdown_stamp_us: now_us,
      probe_until_us: UNSET_US,
      prior_cwnd: 0,
      loss_until_us: UNSET_US,
      recovery_start: None,
      delivered: 0,
      delivery_rate_byte_s: 0,
    }
  }

  /// Updates maximum datagram size and RFC 9002 initial congestion window.
  pub fn set_max_datagram(&mut self, max_datagram: u64) {
    let mss = max_datagram.max(MSS_BYTE);
    self.core.max_datagram = mss;
    self.core.cwnd = (mss * 10).min((mss * 2).max(14_720));
    self.core.cfg.min_cwnd = mss * 2;
  }

  /// Returns the filtered queueing delay observed by this background lane.
  #[must_use]
  #[inline]
  pub const fn queue_delay(&self) -> Duration {
    Duration::from_micros(self.queue_delay_us as u64)
  }

  /// Processes an ACK sample with an optional delivery rate sample.
  pub fn on_ack_rate(&mut self, sample: &AckSample, rate: Option<RateSample>) {
    let now_us = self.core.rel_us(sample.now);
    self.delivered = self.delivered.saturating_add(sample.acked_byte);
    self.core.note_ack(sample);
    if let Some(rs) = rate
      && rs.valid
      && rs.delivery_rate > 0
      && (!rs.is_app_limited || rs.delivery_rate >= self.delivery_rate_byte_s)
    {
      self.delivery_rate_byte_s = rs.delivery_rate;
    } else if self.delivery_rate_byte_s == 0 && !sample.rtt.is_zero() && sample.acked_byte > 0 {
      self.delivery_rate_byte_s = byte_per_sec(sample.acked_byte, sample.rtt);
    }

    let probing = self.check_probe(now_us);
    let rtt_us = micro(sample.rtt);
    let (current_us, base_us) = if rtt_us > 0 {
      let value_us = u32::try_from(rtt_us).unwrap_or(u32::MAX - 1);
      self.filter.sample_stamp_us = now_us;
      self.filter.note(now_us, value_us)
    } else {
      let now_ms = now_us / 1_000;
      (self.filter.cur_min(now_ms), self.filter.base_min(now_ms))
    };
    let (Some(current_us), Some(base_us)) = (current_us, base_us) else {
      self.finish();
      return;
    };
    let queuing_us = current_us.saturating_sub(base_us);
    self.queue_delay_us = queuing_us;
    self.core.min_rtt = Some(Duration::from_micros(u64::from(base_us)));
    self.exit_slowdown(now_us);
    if probing {
      self.finish();
      return;
    }

    let target_us = Self::target_delay_us(&self.core);
    if self.core.state == CcPhase::SlowStart {
      if u64::from(queuing_us) >= mul_div(target_us, SLOW_START_EXIT_NUM, SLOW_START_EXIT_DEN) {
        self.core.state = CcPhase::CongestionAvoidance;
        self.core.ssthresh = self.core.cwnd;
      } else {
        if sample.acked_byte > 0 {
          let half = sample.acked_byte / 2;
          self.core.cwnd = self.core.cwnd.saturating_add(half.max(1));
        }
        self.finish();
        return;
      }
    }
    if self.slowdown_until_us != UNSET_US {
      self.finish();
      return;
    }
    let q_u64 = u64::from(queuing_us);
    let acked = sample.acked_byte;
    if q_u64 > target_us {
      if acked > 0 {
        let excess = q_u64 - target_us;
        let span = target_us.max(1);
        let cwnd = self.core.cwnd.max(1);
        let dec = mul_div(acked, excess, span).min(cwnd / 2).max(1);
        self.core.cwnd = self.core.cwnd.saturating_sub(dec);
      }
    } else if acked > 0 {
      let head = target_us - q_u64;
      let span = target_us.max(1);
      let cwnd = self.core.cwnd.max(1);
      let unit = mul_div(MSS_BYTE, acked, cwnd);
      let gain = Self::adaptive_gain(target_us, u64::from(base_us));
      let inc = mul_div(mul_div(unit, head, span), 1, gain);
      self.core.cwnd = self.core.cwnd.saturating_add(inc.min(acked));
    }
    self.maybe_slowdown(now_us);
    self.finish();
  }

  /// Processes a loss event.
  pub fn on_loss_sample(&mut self, sample: &LossSample) {
    self.core.note_loss(sample);
    let now_us = self.core.rel_us(sample.now);
    let ready = self.loss_until_us == UNSET_US || now_us >= self.loss_until_us;
    if !sample.persistent && !ready {
      return;
    }
    self.recovery_start = Some(sample.sent_at);
    self.slowdown_until_us = UNSET_US;
    self.probe_until_us = UNSET_US;
    self.prior_cwnd = 0;
    let floor = self.core.cfg.min_cwnd.max(1);
    if sample.persistent {
      self.core.cwnd = floor;
    } else {
      self.core.cwnd = (self.core.cwnd.saturating_mul(LOSS_DECAY_NUM) / LOSS_DECAY_DEN).max(floor);
    }
    self.core.ssthresh = self.core.cwnd;
    self.core.state = CcPhase::CongestionAvoidance;
    let span_us = micro(self.core.srtt).max(MIN_COOLDOWN_US);
    self.loss_until_us = now_us.saturating_add(span_us);
    self.finish();
  }

  /// Applies gentle ECN-CE 0.85x backoff once per RTT.
  pub fn on_ecn_ce(&mut self, now: Instant) {
    let now_us = self.core.rel_us(now);
    if self.loss_until_us != UNSET_US && now_us < self.loss_until_us {
      return;
    }
    self.slowdown_until_us = UNSET_US;
    self.probe_until_us = UNSET_US;
    self.prior_cwnd = 0;
    let floor = self.core.cfg.min_cwnd.max(1);
    let trimmed = mul_div_ppm(self.core.cwnd, ECN_BETA_PPM).max(floor);
    self.core.cwnd = trimmed;
    self.core.ssthresh = trimmed;
    self.core.state = CcPhase::CongestionAvoidance;
    let span_us = micro(self.core.srtt).max(MIN_COOLDOWN_US);
    self.loss_until_us = now_us.saturating_add(span_us);
    self.finish();
  }

  /// Resets state after a path reset or persistent timeout.
  pub fn reset(&mut self, now: Instant) {
    let max_datagram = self.core.max_datagram;
    *self = Self::new(now);
    self.set_max_datagram(max_datagram);
  }

  #[inline]
  fn finish(&mut self) {
    self.core.set_burst_cap(BURST_BYTE_MAX);
    self.core.clamp_cwnd();
    self.core.pace_from_cwnd(self.core.cfg.pacing_gain_ppm);
  }

  #[inline]
  fn target_delay_us(core: &CoreState) -> u64 {
    micro(core.cfg.target_queue_delay).max(1)
  }

  fn adaptive_gain(target_us: u64, base_us: u64) -> u64 {
    let step = base_us.max(1);
    let scaled = target_us.saturating_mul(2).saturating_add(step - 1);
    GAIN_CAP.min(mul_div(scaled, 1, step))
  }

  fn check_probe(&mut self, now_us: u64) -> bool {
    if self.probe_until_us != UNSET_US {
      if now_us >= self.probe_until_us {
        let floor = self.core.cfg.min_cwnd.max(1);
        self.core.cwnd = self.prior_cwnd.max(floor);
        self.core.clamp_cwnd();
        self.probe_until_us = UNSET_US;
        self.prior_cwnd = 0;
        self.core.state = CcPhase::CongestionAvoidance;
        self.core.pace_from_cwnd(self.core.cfg.pacing_gain_ppm);
        self.slowdown_stamp_us = now_us;
        return false;
      }
      return true;
    }
    if self.slowdown_until_us == UNSET_US
      && now_us.saturating_sub(self.filter.sample_stamp_us) >= BASE_SLOT_US
    {
      let floor = self.core.cfg.min_cwnd.max(1);
      if self.core.cwnd > floor {
        self.prior_cwnd = self.core.cwnd;
        self.core.cwnd = floor;
        self.core.state = CcPhase::ProbeRtt;
        self.probe_until_us = now_us.saturating_add(PROBE_SPAN_US);
        self.core.pace_from_cwnd(self.core.cfg.pacing_gain_ppm);
        return true;
      }
    }
    false
  }

  fn maybe_slowdown(&mut self, now_us: u64) {
    if self.slowdown_until_us != UNSET_US {
      return;
    }
    let rhythm = INITIAL_SLOWDOWN_US.saturating_mul(2).max(SLOWDOWN_MIN_US);
    if now_us.saturating_sub(self.slowdown_stamp_us) < rhythm {
      return;
    }
    self.slowdown_stamp_us = now_us;
    let floor = self.core.cfg.min_cwnd.max(1);
    let drain_floor = floor.saturating_mul(2);
    if self.core.cwnd > drain_floor {
      self.prior_cwnd = self.core.cwnd;
      self.core.cwnd = drain_floor;
      self.core.ssthresh = self.core.cwnd;
      self.slowdown_until_us = now_us.saturating_add(SLOWDOWN_SPAN_US);
    }
  }

  fn exit_slowdown(&mut self, now_us: u64) {
    if self.slowdown_until_us != UNSET_US && now_us >= self.slowdown_until_us {
      let floor = self.core.cfg.min_cwnd.max(1);
      self.core.cwnd = self.prior_cwnd.max(floor);
      self.core.clamp_cwnd();
      self.slowdown_until_us = UNSET_US;
      self.prior_cwnd = 0;
    }
  }
}

impl CongestionSpi for BulkSmooth {
  fn on_sent(&mut self, now: Instant, bytes: u64, _app_limited: bool) {
    self.core.on_sent_at(bytes, now);
  }

  fn on_ack(&mut self, now: Instant, sent_at: Instant, acked_bytes: u64, rtt: Duration, ecn: bool) {
    let sample = AckSample {
      now,
      sent_at,
      acked_byte: acked_bytes,
      rtt,
      ack_delay: Duration::ZERO,
      delivered: self.delivered.saturating_add(acked_bytes),
      delivered_time: now,
    };
    self.on_ack_rate(&sample, None);
    if ecn {
      self.on_ecn_ce(now);
    }
  }

  fn on_loss(&mut self, now: Instant, sent_at: Instant, lost_bytes: u64) {
    self.on_loss_sample(&LossSample {
      now,
      sent_at,
      lost_byte: lost_bytes,
      persistent: false,
    });
  }

  #[inline]
  fn cwnd(&self) -> u64 {
    self.core.cwnd
  }

  #[inline]
  fn inflight(&self) -> u64 {
    self.core.inflight
  }

  #[inline]
  fn cwnd_avail(&self) -> u64 {
    self.core.cwnd.saturating_sub(self.core.inflight)
  }

  #[inline]
  fn pacing_rate_bps(&self) -> u64 {
    self.core.pacing_rate.saturating_mul(8)
  }

  #[inline]
  fn delivery_rate_bps(&self) -> u64 {
    if self.delivery_rate_byte_s > 0 {
      self.delivery_rate_byte_s.saturating_mul(8)
    } else {
      self.core.pacing_rate.saturating_mul(8)
    }
  }

  #[inline]
  fn loss_ppm(&self) -> u32 {
    self.core.loss_ppm
  }

  #[inline]
  fn can_send(&mut self, now: Instant, bytes: u64) -> bool {
    self.core.can_send(now, bytes)
  }

  #[inline]
  fn pacing_deadline(&self, now: Instant, bytes: u64) -> Option<Instant> {
    self.core.pacing_deadline(now, bytes)
  }

  #[inline]
  fn in_recovery(&self, sent_at: Instant) -> bool {
    self.recovery_start.is_some_and(|start| sent_at <= start)
  }
}
