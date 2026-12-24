//! Highspeed WAN congestion controller (BBRv3 + delay gradient + random-loss decoupling + trTCM).

use std::time::{Duration, Instant};

use super::{
  core_state::{AckSample, CcConfig, CcPhase, CoreState, ECN_BETA_PPM, LossSample, MSS_BYTE, UNSET_US},
  rate::{MinMax, RateSample, byte_per_sec, micro, mul_div, mul_div_ppm},
  spi::CongestionSpi,
};

mod win;
pub(crate) use win::{
  BW_SAMPLE_MIN_CEIL_US, BW_SAMPLE_MIN_FLOOR_US, BW_SLOT_SPAN_MIN_US, BW_WIN, CRUISE_GAIN_PPM,
  DRAIN_GAIN_PPM, ExtraAcked, FULL_BW_STEP_MAX, HsPhase, IDLE_INTERVAL_US, INFLIGHT_LO_RECOVER_DIV,
  LADR_REPEAT_LOSS_MIN_PPM, LADR_REPEAT_THRESH, LADR_TRIM_PPM, LT_BW_SAFETY_DEN, LT_BW_SAFETY_NUM,
  LT_CLEAN_BASE_MAX_PPM, LT_CLIFF_DELTA_PPM, LT_CLIFF_LOSS_PPM, LT_HALF_SPAN_CEIL_US,
  LT_HALF_SPAN_FLOOR_US, LT_LIVE_MIN_BYTE, LT_LIVE_SPAN_FLOOR_US, LT_LOCK_MIN_ROUNDS, LT_MIN_BYTE,
  LT_PROBE_STEP_MAX, LT_RAMP_BASE_MAX_PPM, LT_RAMP_CLIFF_PPM, LT_RAMP_DELTA_PPM,
  LT_REFINE_LOSS_PPM, LT_SAMPLE_SPAN_FLOOR_US, LT_SETTLE_FLOOR_MS, LT_VERIFY_FAIL_PPM,
  PROBE_UP_STEP_CAP, PROBE_WAIT_MAX_MS, PROBE_WAIT_MIN_MS, RANDOM_LOSS_CAP_PPM,
  RANDOM_LOSS_GAIN_MAX, RANDOM_LOSS_MAX_PPM, RANDOM_LOSS_QUEUE_MAX_US, RANDOM_LOSS_REPEAT_MAX,
  RANDOM_LOSS_SPIKE_DELTA_PPM, STARTUP_POLICER_LOSS_PPM, STARTUP_QUEUE_LOSS_PPM,
  STORM_LOSS_DELTA_PPM, UP_SPAN_MAX, VIVACE_GRAD_THRESH_PPM, VIVACE_QUEUE_FLOOR_US, bw_grew,
};

const UNSET_MS: u64 = u64::MAX;
const UNSET_U32: u32 = u32::MAX;
const MIN_RTT_WINDOW_MS: u64 = 10_000;
const PROBE_RTT_SPAN_MS: u64 = 200;
const LT_LOCK_MIN_SPAN_MS: u64 = 3_000;
const LT_COOLDOWN_SPAN_MS: u64 = 4_000;

#[inline]
const fn us_to_ms(us: u64) -> u64 {
  us / 1_000
}

#[inline]
fn clamp_sub_rtt_bw(core: &CoreState, sample: &AckSample, estimate: u64, span_us: u64) -> u64 {
  let min_rtt = core.min_rtt();
  let min_rtt_us = micro(min_rtt);
  if min_rtt_us > 0 && span_us < min_rtt_us {
    let pipe_byte = core
      .cwnd
      .max(core.inflight.saturating_add(sample.acked_byte));
    let max_bw = mul_div(byte_per_sec(pipe_byte, min_rtt), 5, 4).max(1);
    estimate.min(max_bw)
  } else {
    estimate
  }
}

/// WAN congestion controller decoupling random loss from queue buildup and locking ISP policers.
#[derive(Clone, Debug)]
pub struct WanHighspeed {
  /// Hoisted core state (`cwnd`, `inflight`, `pacing_rate`, `srtt`, `loss_ppm`).
  pub core: CoreState,
  phase: HsPhase,
  using_delivery_round: bool,
  round_start: bool,
  full_bw_step: u8,
  loss_streak: u8,
  probe_up_step: u8,
  repeat_loss_cnt: u8,
  lt_is_locked: bool,
  lt_lock_round_cnt: u8,
  lt_lock_refine_cnt: u8,
  lt_probe_mul: u8,
  pre_lt_phase: HsPhase,
  round_cnt: u32,
  rtt_win_us: u32,
  prev_round_srtt_us: u32,
  prev_round_loss_ppm: u32,
  queue_grad_ppm: i32,
  loss_delta_ppm: i32,
  random_loss_ppm: u32,
  round_stamp_ms: u64,
  rtt_win_stamp_ms: u64,
  rtt_stamp_ms: u64,
  lo_stamp_ms: u64,
  ecn_stamp_ms: u64,
  cycle_stamp_ms: u64,
  probe_rtt_until_ms: u64,
  probe_wait_ms: u32,
  rng: u32,
  loss_round_stamp_ms: u64,
  lt_lock_stamp_ms: u64,
  lt_settle_until_ms: u64,
  lt_cooldown_until_ms: u64,
  lt_lock_acked: u32,
  lt_lock_lost: u32,
  bw: u64,
  bw_win: MinMax,
  next_round_delivered: u64,
  full_bw: u64,
  extra: ExtraAcked,
  inflight_hi: u64,
  inflight_lo: u64,
  probe_up_cnt: u64,
  probe_up_byte: u64,
  prior_cwnd: u64,
  last_delivered: u64,
  last_delivered_time_us: u64,
  lt_interval_start_us: u64,
  lt_interval_base: u64,
  lt_prev_start_us: u64,
  lt_prev_base: u64,
  lt_last_delivered: u64,
  lt_sustained_bw: u64,
  lt_bw: u64,
  pre_lt_bw: u64,
  pre_lt_inflight_hi: u64,
  lt_verify_stamp_us: u64,
  recovery_start: Option<Instant>,
  delivered: u64,
}

impl WanHighspeed {
  /// Creates a new highspeed WAN congestion controller anchored at `now`.
  #[must_use]
  pub fn new(now: Instant) -> Self {
    let core = CoreState::new(CcConfig::default(), now, CcPhase::SlowStart);
    let now_us = core.rel_us(now);
    let now_ms = us_to_ms(now_us);
    Self {
      core,
      phase: HsPhase::Startup,
      using_delivery_round: false,
      round_start: false,
      full_bw_step: 0,
      loss_streak: 0,
      probe_up_step: 0,
      repeat_loss_cnt: 0,
      lt_is_locked: false,
      lt_lock_round_cnt: 0,
      lt_lock_refine_cnt: 0,
      lt_probe_mul: 1,
      pre_lt_phase: HsPhase::Startup,
      round_cnt: 0,
      rtt_win_us: UNSET_U32,
      prev_round_srtt_us: 0,
      prev_round_loss_ppm: 0,
      queue_grad_ppm: 0,
      loss_delta_ppm: 0,
      random_loss_ppm: 0,
      round_stamp_ms: now_ms,
      rtt_win_stamp_ms: now_ms,
      rtt_stamp_ms: now_ms,
      lo_stamp_ms: now_ms,
      ecn_stamp_ms: UNSET_MS,
      cycle_stamp_ms: now_ms,
      probe_rtt_until_ms: UNSET_MS,
      probe_wait_ms: PROBE_WAIT_MIN_MS,
      rng: (now_us as u32) | 1,
      loss_round_stamp_ms: now_ms,
      lt_lock_stamp_ms: now_ms,
      lt_settle_until_ms: now_ms,
      lt_cooldown_until_ms: now_ms,
      lt_lock_acked: 0,
      lt_lock_lost: 0,
      bw: 0,
      bw_win: MinMax::new(BW_WIN as u64),
      next_round_delivered: 0,
      full_bw: 0,
      extra: ExtraAcked::new(),
      inflight_hi: u64::MAX,
      inflight_lo: u64::MAX,
      probe_up_cnt: 0,
      probe_up_byte: 0,
      prior_cwnd: 0,
      last_delivered: 0,
      last_delivered_time_us: UNSET_US,
      lt_interval_start_us: UNSET_US,
      lt_interval_base: 0,
      lt_prev_start_us: UNSET_US,
      lt_prev_base: 0,
      lt_last_delivered: 0,
      lt_sustained_bw: 0,
      lt_bw: 0,
      pre_lt_bw: 0,
      pre_lt_inflight_hi: u64::MAX,
      lt_verify_stamp_us: now_us,
      recovery_start: None,
      delivered: 0,
    }
  }

  /// Updates maximum datagram size and RFC 9002 initial congestion window.
  pub fn set_max_datagram(&mut self, max_datagram: u64) {
    let mss = max_datagram.max(MSS_BYTE);
    self.core.max_datagram = mss;
    self.core.cwnd = (mss * 10).min((mss * 2).max(14_720));
    self.core.cfg.min_cwnd = mss * 2;
  }

  /// Processes an ACK sample with an optional delivery rate sample.
  pub fn on_ack_rate(&mut self, sample: &AckSample, rate: Option<RateSample>, app_limited: bool) {
    let now_us = self.core.rel_us(sample.now);
    let now_ms = us_to_ms(now_us);
    let is_app_limited = match rate {
      Some(rs) if rs.valid => rs.is_app_limited,
      _ => app_limited,
    };
    self.delivered = self.delivered.saturating_add(sample.acked_byte);
    self.core.note_ack(sample);
    self.advance_round(now_ms, rate);
    self.check_probe_rtt(now_ms);
    self.update_min_rtt(now_ms, sample.rtt);
    self.update_bw(sample, rate, is_app_limited);
    self.update_lt_sampler(sample, is_app_limited);
    self.update_extra(sample, is_app_limited);
    self.check_startup(now_ms, is_app_limited);
    self.check_drain(now_ms);
    self.update_probe_bw(now_ms, sample.acked_byte, is_app_limited);
    self.grow_window(sample);
    if self.round_start {
      if self.lt_is_locked {
        self.verify_lt_lock(now_us);
      } else {
        self.maybe_lock_policer(now_us);
      }
      self.recover_inflight_lo();
      self.maybe_trim_ladr_vivace(now_us);
      self.repeat_loss_cnt = 0;
    }
    self.core.clamp_cwnd();
    self.bound_cwnd();
    self.update_pacing();
  }

  /// Processes a loss event, decoupling random loss from queue buildup.
  pub fn on_loss_sample(&mut self, sample: &LossSample, repeat_loss: bool) {
    let now_us = self.core.rel_us(sample.now);
    let now_ms = us_to_ms(now_us);
    self.core.note_loss(sample);
    if self.lt_is_locked && !sample.persistent {
      let lost = u32::try_from(sample.lost_byte).unwrap_or(u32::MAX);
      self.lt_lock_lost = self.lt_lock_lost.saturating_add(lost);
    }
    if !sample.persistent {
      self.maybe_lock_policer(now_us);
    }
    if repeat_loss {
      self.repeat_loss_cnt = self.repeat_loss_cnt.saturating_add(1);
    }
    if self.phase == HsPhase::ProbeRtt {
      self.abort_probe_rtt(now_ms);
    }
    let queue_spike = self.is_queue_spike();
    let congestion_coupled = sample.persistent || (self.phase != HsPhase::Startup && queue_spike);
    if !congestion_coupled {
      self.maybe_trim_ladr_vivace(now_us);
      self.core.clamp_cwnd();
      self.bound_cwnd();
      return;
    }
    self.recovery_start = Some(sample.sent_at);
    self.tighten_inflight_lo(now_ms);
    self.advance_loss_round(now_ms);
    let tuning = self.core.tuning;
    if self.loss_streak >= tuning.loss_round_streak_min
      && self.core.loss_ppm >= tuning.loss_thresh_ppm
    {
      self.back_down_inflight_hi(now_ms);
    }
    self.core.clamp_cwnd();
    self.bound_cwnd();
    self.update_pacing();
  }

  /// Applies gentle ECN-CE 0.85x backoff once per RTT without inflating loss counters.
  pub fn on_ecn_ce(&mut self, now: Instant) {
    let now_ms = us_to_ms(self.core.rel_us(now));
    let span_ms = us_to_ms(micro(self.core.srtt)).max(10);
    if self.ecn_stamp_ms != UNSET_MS && now_ms.saturating_sub(self.ecn_stamp_ms) < span_ms {
      return;
    }
    self.ecn_stamp_ms = now_ms;
    self.lo_stamp_ms = now_ms;
    if self.phase == HsPhase::ProbeRtt {
      self.abort_probe_rtt(now_ms);
    } else if self.phase == HsPhase::Startup {
      self.set_phase(HsPhase::ProbeBwDown);
      self.cycle_stamp_ms = now_ms;
    }
    let floor = self.core.cfg.min_cwnd.max(1);
    let base = self.core.cwnd.min(self.inflight_lo);
    let trimmed = mul_div_ppm(base, ECN_BETA_PPM).max(floor);
    self.inflight_lo = trimmed;
    self.core.cwnd = trimmed;
    self.core.clamp_cwnd();
    self.bound_cwnd();
    self.update_pacing();
  }

  /// Resets state after a path reset or persistent timeout.
  pub fn reset(&mut self, now: Instant) {
    let max_datagram = self.core.max_datagram;
    *self = Self::new(now);
    self.set_max_datagram(max_datagram);
  }

  pub(crate) fn set_phase(&mut self, phase: HsPhase) {
    self.phase = phase;
    self.core.state = match phase {
      HsPhase::Startup => CcPhase::SlowStart,
      HsPhase::ProbeRtt => CcPhase::ProbeRtt,
      _ => CcPhase::ProbeBw,
    };
  }

  #[inline]
  pub(crate) fn effective_bw(&self) -> u64 {
    if self.lt_is_locked && self.lt_bw > 0 {
      self.lt_bw
    } else {
      self.bw
    }
  }

  fn advance_round(&mut self, now_ms: u64, rate: Option<RateSample>) {
    if let Some(rs) = rate
      && rs.valid
    {
      if !self.using_delivery_round {
        self.using_delivery_round = true;
        self.bw_win.set_window(BW_WIN as u64);
        self.bw_win.reset_time(u64::from(self.round_cnt));
      }
      if rs.prior_delivered >= self.next_round_delivered {
        self.next_round_delivered = rs.prior_delivered.saturating_add(rs.delivered);
        self.round_cnt = self.round_cnt.saturating_add(1);
        self.round_start = true;
      } else {
        self.round_start = false;
      }
    } else {
      let span_ms = us_to_ms(micro(self.core.srtt)).max(1);
      self.round_start = now_ms.saturating_sub(self.round_stamp_ms) >= span_ms;
      if self.round_start {
        self.round_stamp_ms = now_ms;
        self.round_cnt = self.round_cnt.saturating_add(1);
      }
    }
    if self.round_start {
      let cur_srtt_us = micro(self.core.srtt);
      let min_rtt_us = micro(self.core.min_rtt()).max(1);
      self.queue_grad_ppm = if self.prev_round_srtt_us > 0 {
        let cur = i64::try_from(cur_srtt_us).unwrap_or(i64::MAX);
        let prev = i64::from(self.prev_round_srtt_us);
        let diff = cur.saturating_sub(prev);
        let den = i64::try_from(min_rtt_us).unwrap_or(i64::MAX).max(1);
        let grad = diff.saturating_mul(1_000_000) / den;
        i32::try_from(grad.clamp(i64::from(i32::MIN), i64::from(i32::MAX))).unwrap_or(0)
      } else {
        0
      };
      self.loss_delta_ppm =
        (i64::from(self.core.loss_ppm) - i64::from(self.prev_round_loss_ppm)) as i32;
      let queue_free =
        micro(self.core.queue_delay()) < RANDOM_LOSS_QUEUE_MAX_US && self.queue_grad_ppm <= 0;
      let policer_safe = !self.lt_is_locked
        && now_ms >= self.lt_cooldown_until_ms
        && self.core.loss_ppm <= RANDOM_LOSS_MAX_PPM
        && self.loss_delta_ppm < RANDOM_LOSS_SPIKE_DELTA_PPM
        && u32::from(self.repeat_loss_cnt) < RANDOM_LOSS_REPEAT_MAX;
      self.random_loss_ppm = if queue_free && policer_safe {
        self.core.loss_ppm
      } else {
        0
      };
      self.prev_round_srtt_us = u32::try_from(cur_srtt_us).unwrap_or(u32::MAX - 1);
      self.prev_round_loss_ppm = self.core.loss_ppm;
    }
  }

  fn record_bw(&mut self, estimate: u64, now_us: u64) {
    if self.using_delivery_round {
      self.bw_win.set_window(BW_WIN as u64);
      self.bw_win.update_max(u64::from(self.round_cnt), estimate);
      self.bw = self.bw_win.value();
    } else {
      let slot_span_us = micro(self.core.srtt).max(BW_SLOT_SPAN_MIN_US);
      self
        .bw_win
        .set_window((BW_WIN as u64).saturating_mul(slot_span_us.max(1)));
      self.bw = self.bw_win.update_max(now_us, estimate);
    }
  }

  #[inline]
  fn seed_initial_bw(&mut self, sample: &AckSample, deliv_us: u64, app_limited: bool) {
    if !app_limited && sample.acked_byte > 0 && !sample.rtt.is_zero() {
      let estimate = byte_per_sec(sample.acked_byte, sample.rtt);
      if estimate > 0 {
        self.record_bw(estimate, deliv_us);
      }
    }
  }

  fn update_bw(&mut self, sample: &AckSample, rate: Option<RateSample>, app_limited: bool) {
    let deliv_us = self.core.rel_us(sample.delivered_time);
    if let Some(rs) = rate
      && rs.valid
    {
      if rs.delivery_rate > 0 && (!rs.is_app_limited || rs.delivery_rate >= self.bw) {
        let estimate = clamp_sub_rtt_bw(&self.core, sample, rs.delivery_rate, rs.interval_us);
        if estimate > 0 {
          self.record_bw(estimate, deliv_us);
        }
      } else if self.bw == 0 {
        self.seed_initial_bw(sample, deliv_us, app_limited);
      }
      return;
    }

    let min_span_us =
      (micro(self.core.min_rtt()) / 8).clamp(BW_SAMPLE_MIN_FLOOR_US, BW_SAMPLE_MIN_CEIL_US);
    if self.last_delivered_time_us == UNSET_US {
      self.last_delivered = sample.delivered;
      self.last_delivered_time_us = deliv_us;
      self.seed_initial_bw(sample, deliv_us, app_limited);
      return;
    }
    let interval_us = deliv_us.saturating_sub(self.last_delivered_time_us);
    if app_limited || interval_us > IDLE_INTERVAL_US {
      self.last_delivered = sample.delivered;
      self.last_delivered_time_us = deliv_us;
      if self.bw == 0 {
        self.seed_initial_bw(sample, deliv_us, app_limited);
      }
      return;
    }
    if interval_us < min_span_us {
      return;
    }
    let delivered = sample.delivered.saturating_sub(self.last_delivered);
    self.last_delivered = sample.delivered;
    self.last_delivered_time_us = deliv_us;
    if delivered > 0 {
      let raw = byte_per_sec(delivered, Duration::from_micros(interval_us));
      let estimate = clamp_sub_rtt_bw(&self.core, sample, raw, interval_us);
      if estimate > 0 {
        self.record_bw(estimate, deliv_us);
      }
    }
  }

  fn update_min_rtt(&mut self, now_ms: u64, rtt: Duration) {
    let rtt_us = u32::try_from(micro(rtt)).unwrap_or(u32::MAX - 1);
    let win_expired = now_ms.saturating_sub(self.rtt_win_stamp_ms) >= MIN_RTT_WINDOW_MS;
    if rtt_us > 0 && (self.rtt_win_us == UNSET_U32 || rtt_us < self.rtt_win_us || win_expired) {
      self.rtt_win_us = rtt_us;
      self.rtt_win_stamp_ms = now_ms;
    }
    if self.rtt_win_us == UNSET_U32 {
      return;
    }
    let stale = now_ms.saturating_sub(self.rtt_stamp_ms) >= MIN_RTT_WINDOW_MS;
    if self.core.min_rtt.is_none_or(|d| d.is_zero())
      || u64::from(self.rtt_win_us) <= micro(self.core.min_rtt())
      || stale
    {
      self.core.min_rtt = Some(Duration::from_micros(u64::from(self.rtt_win_us)));
      self.rtt_stamp_ms = self.rtt_win_stamp_ms;
    }
  }

  fn update_extra(&mut self, sample: &AckSample, app_limited: bool) {
    if app_limited {
      self.extra.on_app_limited();
      return;
    }
    let now_us = self.core.rel_us(sample.now);
    self.extra.update(
      now_us,
      sample.acked_byte,
      self.effective_bw(),
      self.core.cwnd,
      u64::from(self.round_cnt),
    );
  }

  fn check_startup(&mut self, now_ms: u64, app_limited: bool) {
    let bw = self.effective_bw();
    if self.phase != HsPhase::Startup || app_limited || bw == 0 || !self.round_start {
      return;
    }
    let (win_ppm, win_total) = self.core.round_loss();
    let min_rtt_us = micro(self.core.min_rtt());
    let q_delay_us = micro(self.core.queue_delay());
    let queue_buildup_loss = min_rtt_us > 0
      && q_delay_us >= VIVACE_QUEUE_FLOOR_US
      && q_delay_us > min_rtt_us / 2
      && win_ppm >= STARTUP_QUEUE_LOSS_PPM;
    let policer_cliff_loss = win_total >= LT_MIN_BYTE
      && win_ppm >= STARTUP_POLICER_LOSS_PPM
      && (self.loss_delta_ppm >= STORM_LOSS_DELTA_PPM || !bw_grew(self.full_bw, bw));
    if queue_buildup_loss || policer_cliff_loss {
      self.enter_drain(now_ms);
      return;
    }
    if bw_grew(self.full_bw, bw) {
      self.full_bw = bw;
      self.full_bw_step = 0;
      return;
    }
    self.full_bw_step = self.full_bw_step.saturating_add(1);
    if self.full_bw_step >= FULL_BW_STEP_MAX {
      self.enter_drain(now_ms);
    }
  }

  fn check_drain(&mut self, now_ms: u64) {
    if self.phase != HsPhase::Drain {
      return;
    }
    let pipe = self
      .core
      .bdp_byte(self.effective_bw())
      .max(self.core.cfg.min_cwnd.max(1));
    if self.core.inflight <= pipe {
      if self.lt_is_locked {
        self.set_phase(HsPhase::ProbeBwCruise);
        self.cycle_stamp_ms = now_ms;
        self.arm_lt_settle(now_ms.saturating_mul(1_000));
      } else {
        self.start_probe_down(now_ms);
      }
    }
  }

  pub(crate) fn start_probe_down(&mut self, now_ms: u64) {
    self.set_phase(HsPhase::ProbeBwDown);
    self.pick_probe_wait(now_ms);
    self.cycle_stamp_ms = now_ms;
  }

  fn pick_probe_wait(&mut self, now_ms: u64) {
    self.rng ^= (now_ms as u32)
      .rotate_left(13)
      .wrapping_add((self.core.inflight as u32).rotate_left(7))
      .wrapping_add(self.core.cwnd as u32)
      | 1;
    self.rng ^= self.rng << 13;
    self.rng ^= self.rng >> 17;
    self.rng ^= self.rng << 5;
    let span = PROBE_WAIT_MAX_MS - PROBE_WAIT_MIN_MS;
    self.probe_wait_ms = PROBE_WAIT_MIN_MS + self.rng % span;
  }

  fn start_probe_refill(&mut self, now_ms: u64) {
    self.inflight_lo = u64::MAX;
    self.set_phase(HsPhase::ProbeBwRefill);
    self.cycle_stamp_ms = now_ms;
  }

  pub(crate) fn enter_drain(&mut self, now_ms: u64) {
    let floor = self.core.cfg.min_cwnd.max(1);
    let filled = self.core.cwnd.max(self.core.bdp_byte(self.effective_bw()));
    self.inflight_hi = self.inflight_hi.min(filled).max(floor);
    self.set_phase(HsPhase::Drain);
    self.cycle_stamp_ms = now_ms;
    self.update_pacing();
  }

  fn update_probe_bw(&mut self, now_ms: u64, acked: u64, app_limited: bool) {
    match self.phase {
      HsPhase::ProbeBwDown => {
        if !self.lt_is_locked
          && now_ms.saturating_sub(self.cycle_stamp_ms) >= u64::from(self.probe_wait_ms)
        {
          self.start_probe_refill(now_ms);
        } else {
          let pipe = self
            .core
            .bdp_byte(self.effective_bw())
            .max(self.core.cfg.min_cwnd.max(1));
          if self.core.inflight <= pipe && self.core.cwnd <= self.inflight_with_headroom() {
            self.set_phase(HsPhase::ProbeBwCruise);
          }
        }
      }
      HsPhase::ProbeBwCruise => {
        if !self.lt_is_locked
          && now_ms.saturating_sub(self.cycle_stamp_ms) >= u64::from(self.probe_wait_ms)
        {
          self.start_probe_refill(now_ms);
        }
      }
      HsPhase::ProbeBwRefill => {
        if !self.lt_is_locked && self.round_start {
          self.set_phase(HsPhase::ProbeBwUp);
          self.probe_up_step = 0;
          self.start_probe_up();
          self.cycle_stamp_ms = now_ms;
        }
      }
      HsPhase::ProbeBwUp => {
        self.probe_inflight_hi_upward(acked, app_limited);
        if app_limited {
          return;
        }
        let bw = self.effective_bw();
        if self.round_start
          && !bw_grew(self.full_bw, bw)
          && self.loss_delta_ppm >= RANDOM_LOSS_SPIKE_DELTA_PPM
        {
          self.start_probe_down(now_ms);
          return;
        }
        let span_ms = us_to_ms(micro(self.core.min_rtt())).max(1);
        let elapsed_ms = now_ms.saturating_sub(self.cycle_stamp_ms);
        let pipe = mul_div_ppm(
          self.core.bdp_byte(bw),
          u64::from(self.core.tuning.up_gain_ppm),
        );
        let queue_full = elapsed_ms >= span_ms && self.core.inflight > pipe;
        let overdue = elapsed_ms >= span_ms.saturating_mul(UP_SPAN_MAX);
        if queue_full || overdue {
          self.start_probe_down(now_ms);
        }
      }
      _ => {}
    }
  }

  pub(crate) fn start_probe_up(&mut self) {
    self.full_bw = self.effective_bw();
    let quota = 1_u64 << u32::from(self.probe_up_step.min(PROBE_UP_STEP_CAP));
    self.probe_up_cnt = (self.core.cwnd / quota).max(1);
    self.probe_up_byte = 0;
    self.probe_up_step = self.probe_up_step.saturating_add(1).min(PROBE_UP_STEP_CAP);
  }

  fn probe_inflight_hi_upward(&mut self, acked: u64, app_limited: bool) {
    if app_limited || self.core.cwnd < self.inflight_hi {
      return;
    }
    self.probe_up_byte = self.probe_up_byte.saturating_add(acked);
    if self.probe_up_byte >= self.probe_up_cnt.max(1) {
      let cnt = self.probe_up_cnt.max(1);
      let delta = (self.probe_up_byte / cnt).min(1);
      self.probe_up_byte = 0;
      let floor = self.core.cfg.min_cwnd.max(1);
      let max = self.core.cfg.max_cwnd.max(floor);
      self.inflight_hi = self
        .inflight_hi
        .saturating_add(delta.saturating_mul(MSS_BYTE))
        .min(max);
    }
    if self.round_start {
      self.start_probe_up();
    }
  }

  fn check_probe_rtt(&mut self, now_ms: u64) {
    if self.phase == HsPhase::ProbeRtt {
      if self.probe_rtt_until_ms == UNSET_MS || now_ms >= self.probe_rtt_until_ms {
        let floor = self.core.cfg.min_cwnd.max(1);
        self.core.cwnd = self.prior_cwnd.max(floor);
        self.prior_cwnd = 0;
        self.probe_rtt_until_ms = UNSET_MS;
        self.inflight_lo = u64::MAX;
        if self.full_bw == 0 {
          self.set_phase(HsPhase::Startup);
        } else {
          self.start_probe_down(now_ms);
        }
      }
      return;
    }
    let due = now_ms.saturating_sub(self.rtt_stamp_ms) >= MIN_RTT_WINDOW_MS;
    if due {
      self.prior_cwnd = self.core.cwnd;
      self.core.cwnd = self.core.cfg.min_cwnd.max(1);
      self.set_phase(HsPhase::ProbeRtt);
      self.probe_rtt_until_ms = now_ms.saturating_add(PROBE_RTT_SPAN_MS);
      self.update_pacing();
    }
  }

  fn abort_probe_rtt(&mut self, now_ms: u64) {
    self.probe_rtt_until_ms = UNSET_MS;
    self.prior_cwnd = 0;
    self.set_phase(HsPhase::ProbeBwDown);
    self.cycle_stamp_ms = now_ms;
    self.update_pacing();
  }
}

impl CongestionSpi for WanHighspeed {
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
    self.on_ack_rate(&sample, None, false);
    if ecn {
      self.on_ecn_ce(now);
    }
  }

  fn on_loss(&mut self, now: Instant, sent_at: Instant, lost_bytes: u64) {
    self.on_loss_sample(
      &LossSample {
        now,
        sent_at,
        lost_byte: lost_bytes,
        persistent: false,
      },
      false,
    );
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
    self.effective_bw().saturating_mul(8)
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
