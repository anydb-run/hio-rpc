//! Window bounds, pacing, Vivace/LADR trimming, and trTCM policer locking for `WanHighspeed`.

use std::time::Duration;

use super::{
  super::{
    core_state::{AckSample, MSS_BYTE, UNSET_US},
    rate::{MinMax, byte_per_sec, micro, mul_div, mul_div_ppm},
  },
  LT_COOLDOWN_SPAN_MS, LT_LOCK_MIN_SPAN_MS, WanHighspeed, us_to_ms,
};

pub(crate) const BW_WIN: usize = 10;
pub(crate) const BW_SLOT_SPAN_MIN_US: u64 = 250_000;
pub(crate) const BW_SAMPLE_MIN_FLOOR_US: u64 = 10_000;
pub(crate) const BW_SAMPLE_MIN_CEIL_US: u64 = 20_000;
pub(crate) const FULL_BW_STEP_MAX: u8 = 3;
pub(crate) const LT_MIN_BYTE: u64 = 32 * MSS_BYTE;
pub(crate) const LT_CLIFF_LOSS_PPM: u32 = 150_000;
pub(crate) const LT_CLEAN_BASE_MAX_PPM: u32 = 40_000;
pub(crate) const LT_CLIFF_DELTA_PPM: u32 = 120_000;
pub(crate) const LT_RAMP_BASE_MAX_PPM: u32 = 200_000;
pub(crate) const LT_RAMP_CLIFF_PPM: u32 = 320_000;
pub(crate) const LT_RAMP_DELTA_PPM: u32 = 160_000;
pub(crate) const LT_BW_SAFETY_NUM: u64 = 95;
pub(crate) const LT_BW_SAFETY_DEN: u64 = 100;
pub(crate) const LT_REFINE_LOSS_PPM: u32 = 60_000;
pub(crate) const LT_VERIFY_FAIL_PPM: u32 = 120_000;
pub(crate) const LT_LOCK_MIN_ROUNDS: u8 = 16;
pub(crate) const LT_SETTLE_FLOOR_MS: u64 = 30;
pub(crate) const LT_SAMPLE_SPAN_FLOOR_US: u64 = 30_000;
pub(crate) const LT_HALF_SPAN_FLOOR_US: u64 = 20_000;
pub(crate) const LT_HALF_SPAN_CEIL_US: u64 = 50_000;
pub(crate) const LT_LIVE_SPAN_FLOOR_US: u64 = 20_000;
pub(crate) const LT_LIVE_MIN_BYTE: u64 = 16 * MSS_BYTE;
pub(crate) const STARTUP_QUEUE_LOSS_PPM: u32 = 50_000;
pub(crate) const STARTUP_POLICER_LOSS_PPM: u32 = 200_000;
pub(crate) const RANDOM_LOSS_MAX_PPM: u32 = 260_000;
pub(crate) const RANDOM_LOSS_SPIKE_DELTA_PPM: i32 = 80_000;
pub(crate) const RANDOM_LOSS_REPEAT_MAX: u32 = 2;
const FULL_BW_GROWTH_NUM: u64 = 5;
const FULL_BW_GROWTH_DEN: u64 = 4;
pub(crate) const UP_SPAN_MAX: u64 = 4;
pub(crate) const DRAIN_GAIN_PPM: u32 = 500_000;
pub(crate) const CRUISE_GAIN_PPM: u32 = 1_000_000;
pub(crate) const IDLE_INTERVAL_US: u64 = 1_000_000;
pub(crate) const PROBE_UP_STEP_CAP: u8 = 30;
const EXTRA_ACKED_WIN: u64 = 8;
pub(crate) const VIVACE_QUEUE_FLOOR_US: u64 = 25_000;
pub(crate) const VIVACE_GRAD_THRESH_PPM: i32 = 200_000;
pub(crate) const STORM_LOSS_DELTA_PPM: i32 = 150_000;
pub(crate) const LADR_REPEAT_THRESH: u32 = 4;
pub(crate) const LADR_REPEAT_LOSS_MIN_PPM: u32 = 100_000;
pub(crate) const LADR_TRIM_PPM: u64 = 900_000;
pub(crate) const RANDOM_LOSS_QUEUE_MAX_US: u64 = 10_000;
pub(crate) const RANDOM_LOSS_GAIN_MAX: u64 = 1_250_000;
pub(crate) const RANDOM_LOSS_CAP_PPM: u32 = 400_000;
pub(crate) const INFLIGHT_LO_RECOVER_DIV: u64 = 8;
pub(crate) const LT_PROBE_STEP_MAX: u32 = 8;
pub(crate) const PROBE_WAIT_MIN_MS: u32 = 2_000;
pub(crate) const PROBE_WAIT_MAX_MS: u32 = 3_000;

#[inline]
pub(crate) fn bw_grew(full_bw: u64, bw: u64) -> bool {
  full_bw == 0 || bw >= mul_div(full_bw, FULL_BW_GROWTH_NUM, FULL_BW_GROWTH_DEN)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HsPhase {
  Startup,
  Drain,
  ProbeBwDown,
  ProbeBwCruise,
  ProbeBwRefill,
  ProbeBwUp,
  ProbeRtt,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ExtraAcked {
  max: MinMax,
  interval_start_us: u64,
  interval_byte: u64,
}

impl ExtraAcked {
  pub(crate) const fn new() -> Self {
    Self {
      max: MinMax::new(EXTRA_ACKED_WIN),
      interval_start_us: UNSET_US,
      interval_byte: 0,
    }
  }

  #[inline]
  pub(crate) const fn on_app_limited(&mut self) {
    self.interval_byte = 0;
    self.interval_start_us = UNSET_US;
  }

  pub(crate) fn update(
    &mut self,
    now_us: u64,
    acked_byte: u64,
    bw: u64,
    cwnd: u64,
    round_cnt: u64,
  ) {
    let interval_us = if self.interval_start_us == UNSET_US {
      0
    } else {
      now_us.saturating_sub(self.interval_start_us)
    };
    let mut expected = mul_div_ppm(bw, interval_us);
    if self.interval_byte <= expected {
      self.interval_byte = 0;
      self.interval_start_us = now_us;
      expected = 0;
    }
    self.interval_byte = self.interval_byte.saturating_add(acked_byte);
    let extra = self.interval_byte.saturating_sub(expected).min(cwnd);
    self.max.update_max(round_cnt, extra);
  }

  #[must_use]
  #[inline]
  pub(crate) const fn value(&self) -> u64 {
    self.max.value()
  }
}

impl WanHighspeed {
  #[inline]
  pub(crate) fn is_queue_spike(&self) -> bool {
    let min_rtt_us = micro(self.core.min_rtt());
    let q_delay_us = micro(self.core.queue_delay());
    min_rtt_us > 0
      && q_delay_us >= VIVACE_QUEUE_FLOOR_US
      && q_delay_us > min_rtt_us / 3
      && self.queue_grad_ppm > VIVACE_GRAD_THRESH_PPM
  }

  #[inline]
  pub(crate) fn arm_lt_settle(&mut self, now_us: u64) {
    let now_ms = us_to_ms(now_us);
    let settle_ms = us_to_ms(micro(self.core.srtt).saturating_mul(2)).max(LT_SETTLE_FLOOR_MS);
    self.lt_settle_until_ms = now_ms.saturating_add(settle_ms);
    self.lt_lock_acked = 0;
    self.lt_lock_lost = 0;
    self.lt_verify_stamp_us = now_us;
  }

  fn apply_lt_bw(&mut self, bw: u64, now_us: u64) {
    let floor = self.core.cfg.min_cwnd.max(1);
    let cap = self.target_cwnd().max(floor);
    self.core.cwnd = self.core.cwnd.min(cap);
    let pipe_ceil = self.core.bdp_byte(bw).max(floor).saturating_mul(3) / 2;
    if self.core.inflight > pipe_ceil {
      self.set_phase(HsPhase::Drain);
    } else {
      self.set_phase(HsPhase::ProbeBwCruise);
    }
    self.arm_lt_settle(now_us);
  }

  fn target_cwnd(&self) -> u64 {
    let floor = self.core.cfg.min_cwnd.max(1);
    let max = self.core.cfg.max_cwnd.max(floor);
    let bdp = mul_div_ppm(
      self.core.bdp_byte(self.effective_bw()),
      u64::from(self.core.tuning.cwnd_gain_ppm),
    );
    bdp.saturating_add(self.extra.value()).max(floor).min(max)
  }

  pub(crate) fn grow_window(&mut self, sample: &AckSample) {
    if self.phase == HsPhase::ProbeRtt {
      return;
    }
    if self.phase == HsPhase::Startup {
      self.core.cwnd = self.core.cwnd.saturating_add(sample.acked_byte);
      return;
    }
    let target = self.target_cwnd();
    if target > self.core.cwnd && sample.acked_byte > 0 {
      let grow = (target - self.core.cwnd).min(sample.acked_byte);
      self.core.cwnd = self.core.cwnd.saturating_add(grow);
    }
  }

  pub(crate) fn inflight_with_headroom(&self) -> u64 {
    if self.inflight_hi == u64::MAX {
      return u64::MAX;
    }
    let floor = self.core.cfg.min_cwnd.max(1);
    mul_div_ppm(self.inflight_hi, u64::from(self.core.tuning.headroom_ppm)).max(floor)
  }

  pub(crate) fn bound_cwnd(&mut self) {
    let cap = match self.phase {
      HsPhase::ProbeBwUp | HsPhase::ProbeBwRefill | HsPhase::Drain | HsPhase::Startup => {
        self.inflight_hi
      }
      HsPhase::ProbeBwDown | HsPhase::ProbeBwCruise | HsPhase::ProbeRtt => {
        self.inflight_with_headroom()
      }
    }
    .min(self.inflight_lo);
    if cap == u64::MAX {
      return;
    }
    let floor = self.core.cfg.min_cwnd.max(1);
    self.core.cwnd = self.core.cwnd.min(cap.max(floor));
  }

  pub(crate) fn update_pacing(&mut self) {
    let phase_gain = match self.phase {
      HsPhase::Startup => self.core.tuning.startup_gain_ppm,
      HsPhase::Drain => DRAIN_GAIN_PPM,
      HsPhase::ProbeBwDown => self.core.tuning.down_gain_ppm,
      HsPhase::ProbeBwCruise | HsPhase::ProbeBwRefill | HsPhase::ProbeRtt => CRUISE_GAIN_PPM,
      HsPhase::ProbeBwUp => self.core.tuning.up_gain_ppm,
    };
    let scaled = mul_div_ppm(
      u64::from(self.core.cfg.pacing_gain_ppm),
      u64::from(phase_gain),
    );
    let gain = u32::try_from(scaled).unwrap_or(u32::MAX);
    let srtt_us = micro(self.core.srtt);
    let eff_bw = self.effective_bw();
    let min_floor = if srtt_us == 0 {
      0
    } else {
      mul_div(self.core.cfg.min_cwnd.max(1), 1_000_000, srtt_us)
    };
    let cwnd_rate = if srtt_us == 0 {
      0
    } else {
      mul_div(self.core.cwnd, 1_000_000, srtt_us)
    };
    if self.phase == HsPhase::Startup {
      if srtt_us == 0 && eff_bw == 0 {
        self.core.pace_from_cwnd(gain);
      } else if self.core.cwnd <= self.core.cfg.initial_cwnd.saturating_mul(2) {
        let base_bw = eff_bw.max(cwnd_rate);
        self
          .core
          .set_pacing_rate(mul_div_ppm(base_bw, u64::from(gain)).max(1));
      } else {
        let from_bw = mul_div_ppm(eff_bw.max(min_floor), u64::from(gain));
        self.core.set_pacing_rate(from_bw.max(cwnd_rate).max(1));
      }
    } else {
      let mut base_bw = eff_bw.max(min_floor);
      if !self.lt_is_locked
        && self.random_loss_ppm > 0
        && micro(self.core.queue_delay()) < RANDOM_LOSS_QUEUE_MAX_US
      {
        let loss = u64::from(self.random_loss_ppm.min(RANDOM_LOSS_CAP_PPM));
        let factor = mul_div(1_000_000, 1_000_000, 1_000_000 - loss).min(RANDOM_LOSS_GAIN_MAX);
        base_bw = mul_div_ppm(base_bw, factor);
      }
      let min_rtt = self.core.min_rtt();
      if self.phase != HsPhase::ProbeRtt && !min_rtt.is_zero() {
        let cwnd_cap = mul_div(byte_per_sec(self.core.cwnd, min_rtt), 5, 4).max(min_floor);
        base_bw = base_bw.min(cwnd_cap);
      }
      if base_bw > 0 {
        self
          .core
          .set_pacing_rate(mul_div_ppm(base_bw, u64::from(gain)).max(1));
      } else {
        self.core.pace_from_cwnd(gain);
      }
    }
  }

  pub(crate) fn recover_inflight_lo(&mut self) {
    if self.inflight_lo == u64::MAX || self.core.loss_ppm >= self.core.tuning.loss_thresh_ppm {
      return;
    }
    let floor = self.core.cfg.min_cwnd.max(1);
    let ceiling = self.inflight_with_headroom();
    if ceiling == u64::MAX {
      self.inflight_lo = u64::MAX;
      return;
    }
    let step = (self.inflight_lo / INFLIGHT_LO_RECOVER_DIV).max(MSS_BYTE);
    self.inflight_lo = self.inflight_lo.saturating_add(step);
    if self.inflight_lo >= ceiling {
      self.inflight_lo = u64::MAX;
    } else {
      self.inflight_lo = self.inflight_lo.max(floor);
    }
  }

  pub(crate) fn tighten_inflight_lo(&mut self, now_ms: u64) {
    let span_ms = us_to_ms(micro(self.core.srtt)).max(10);
    if now_ms.saturating_sub(self.lo_stamp_ms) < span_ms {
      return;
    }
    self.lo_stamp_ms = now_ms;
    self.queue_grad_ppm = 0;
    self.loss_delta_ppm = 0;
    self.repeat_loss_cnt = 0;
    let floor = self.core.cfg.min_cwnd.max(1);
    let base = self.core.cwnd.min(self.inflight_lo);
    self.inflight_lo = mul_div_ppm(base, u64::from(self.core.tuning.beta_ppm)).max(floor);
    self.core.cwnd = self.core.cwnd.min(self.inflight_lo);
  }

  pub(crate) fn advance_loss_round(&mut self, now_ms: u64) {
    let span_ms = us_to_ms(micro(self.core.srtt)).max(10);
    if now_ms.saturating_sub(self.loss_round_stamp_ms) < span_ms {
      return;
    }
    self.loss_round_stamp_ms = now_ms;
    if self.core.loss_ppm >= self.core.tuning.loss_thresh_ppm {
      self.loss_streak = self.loss_streak.saturating_add(1);
    } else {
      self.loss_streak = 0;
    }
  }

  pub(crate) fn back_down_inflight_hi(&mut self, now_ms: u64) {
    self.loss_streak = 0;
    let floor = self.core.cfg.min_cwnd.max(1);
    let base = self.core.cwnd.min(self.inflight_hi);
    self.inflight_hi = mul_div_ppm(base, u64::from(self.core.tuning.beta_ppm)).max(floor);
    self.inflight_lo = self.inflight_lo.min(self.inflight_hi);
    self.core.ssthresh = self.inflight_hi;
    self.core.cwnd = self.core.cwnd.min(self.inflight_hi).max(floor);
    match self.phase {
      HsPhase::Startup => self.enter_drain(now_ms),
      HsPhase::ProbeBwUp => self.start_probe_down(now_ms),
      _ => {}
    }
    self.update_pacing();
  }

  pub(crate) fn maybe_trim_ladr_vivace(&mut self, now_us: u64) {
    if self.phase == HsPhase::Startup {
      return;
    }
    let now_ms = us_to_ms(now_us);
    let span_ms = us_to_ms(micro(self.core.srtt)).max(10);
    if now_ms.saturating_sub(self.lo_stamp_ms) < span_ms {
      return;
    }
    let min_rtt_us = micro(self.core.min_rtt());
    let q_delay_us = micro(self.core.queue_delay());
    let queue_spike = self.is_queue_spike();
    let queue_rising = min_rtt_us > 0 && q_delay_us >= RANDOM_LOSS_QUEUE_MAX_US;
    let loss_jump = queue_rising
      && self.loss_delta_ppm >= STORM_LOSS_DELTA_PPM
      && self.core.loss_ppm >= self.core.tuning.loss_thresh_ppm;
    let repeat_burst = u32::from(self.repeat_loss_cnt) >= LADR_REPEAT_THRESH
      && self.core.loss_ppm >= LADR_REPEAT_LOSS_MIN_PPM;
    if !queue_spike && !loss_jump && !repeat_burst {
      return;
    }
    self.lo_stamp_ms = now_ms;
    self.queue_grad_ppm = 0;
    self.loss_delta_ppm = 0;
    self.repeat_loss_cnt = 0;
    let floor = self.core.cfg.min_cwnd.max(1);
    let trim_floor = if queue_spike {
      floor
    } else {
      self.core.bdp_byte(self.effective_bw()).max(floor)
    };
    let base = self.core.cwnd.min(self.inflight_lo);
    let trimmed = mul_div_ppm(base, LADR_TRIM_PPM).max(trim_floor);
    self.inflight_lo = trimmed;
    self.core.cwnd = self.core.cwnd.min(trimmed).max(floor);
    if self.phase == HsPhase::ProbeBwUp && (queue_spike || loss_jump) {
      self.start_probe_down(now_ms);
    }
    self.update_pacing();
  }

  fn live_lt_bw(&self, now_us: u64) -> u64 {
    let cap = |rate: u64| if self.bw > 0 { rate.min(self.bw) } else { rate };
    let cur_rate = if self.lt_interval_start_us != UNSET_US {
      let elapsed_us = now_us.saturating_sub(self.lt_interval_start_us);
      let delta = self.lt_last_delivered.saturating_sub(self.lt_interval_base);
      if delta >= LT_LIVE_MIN_BYTE && elapsed_us >= LT_LIVE_SPAN_FLOOR_US {
        cap(byte_per_sec(delta, Duration::from_micros(elapsed_us)))
      } else {
        0
      }
    } else {
      0
    };
    let prev_rate = if self.lt_prev_start_us != UNSET_US {
      let elapsed_us = now_us.saturating_sub(self.lt_prev_start_us);
      let delta = self.lt_last_delivered.saturating_sub(self.lt_prev_base);
      if delta >= LT_MIN_BYTE && elapsed_us >= LT_LIVE_SPAN_FLOOR_US {
        cap(byte_per_sec(delta, Duration::from_micros(elapsed_us)))
      } else {
        0
      }
    } else {
      0
    };
    let live = cur_rate.max(prev_rate);
    if live > 0 {
      live
    } else {
      cap(self.lt_sustained_bw)
    }
  }

  pub(crate) fn update_lt_sampler(&mut self, sample: &AckSample, app_limited: bool) {
    if self.lt_is_locked {
      let acked = u32::try_from(sample.acked_byte).unwrap_or(u32::MAX);
      self.lt_lock_acked = self.lt_lock_acked.saturating_add(acked);
    }
    if app_limited {
      self.lt_interval_start_us = UNSET_US;
      self.lt_prev_start_us = UNSET_US;
      self.lt_sustained_bw = 0;
      return;
    }
    let deliv_us = self.core.rel_us(sample.delivered_time);
    self.lt_last_delivered = sample.delivered;
    if self.lt_interval_start_us == UNSET_US {
      self.lt_interval_start_us = deliv_us;
      self.lt_interval_base = sample.delivered;
      return;
    }
    let start_us = self.lt_interval_start_us;
    let elapsed_us = deliv_us.saturating_sub(start_us);
    let delta = sample.delivered.saturating_sub(self.lt_interval_base);
    let half_span_us =
      (micro(self.core.srtt) / 2).clamp(LT_HALF_SPAN_FLOOR_US, LT_HALF_SPAN_CEIL_US);
    if elapsed_us >= half_span_us && delta >= LT_LIVE_MIN_BYTE {
      let (anchor_start_us, anchor_base) = if self.lt_prev_start_us != UNSET_US {
        (self.lt_prev_start_us, self.lt_prev_base)
      } else {
        (start_us, self.lt_interval_base)
      };
      let span_us = deliv_us.saturating_sub(anchor_start_us);
      if span_us > 0 {
        let span_delta = sample.delivered.saturating_sub(anchor_base);
        let rate = byte_per_sec(span_delta, Duration::from_micros(span_us));
        if rate > 0 {
          self.lt_sustained_bw = rate;
        }
      }
      self.lt_prev_start_us = self.lt_interval_start_us;
      self.lt_prev_base = self.lt_interval_base;
      self.lt_interval_start_us = deliv_us;
      self.lt_interval_base = sample.delivered;
    }
  }

  pub(crate) fn maybe_lock_policer(&mut self, now_us: u64) {
    let now_ms = us_to_ms(now_us);
    if self.lt_is_locked || now_ms < self.lt_cooldown_until_ms || self.prev_round_srtt_us == 0 {
      return;
    }
    let live = self.live_lt_bw(now_us);
    let measured = if live > 0 {
      live
    } else {
      mul_div(self.bw, 75, 100)
    };
    if measured == 0 {
      return;
    }
    let min_rtt_us = micro(self.core.min_rtt());
    let q_delay_us = micro(self.core.queue_delay());
    let queueing =
      min_rtt_us > 0 && q_delay_us >= VIVACE_QUEUE_FLOOR_US && q_delay_us > min_rtt_us / 3;
    if queueing {
      return;
    }
    let (live_ppm, live_total) = self.core.live_round_loss();
    let base_ppm = self.core.base_loss_ppm();
    let clean_cliff = base_ppm <= LT_CLEAN_BASE_MAX_PPM
      && live_ppm >= LT_CLIFF_LOSS_PPM
      && live_ppm.saturating_sub(base_ppm) >= LT_CLIFF_DELTA_PPM;
    let ramp_cliff = base_ppm <= LT_RAMP_BASE_MAX_PPM
      && live_ppm >= LT_RAMP_CLIFF_PPM
      && live_ppm.saturating_sub(base_ppm) >= LT_RAMP_DELTA_PPM
      && self.core.pacing_rate >= mul_div(measured, 13, 10);
    let trigger = live_total >= LT_MIN_BYTE && (clean_cliff || ramp_cliff);
    if !trigger {
      return;
    }
    let locked = mul_div(measured, LT_BW_SAFETY_NUM, LT_BW_SAFETY_DEN).max(1);
    self.pre_lt_bw = self.bw.max(measured);
    self.pre_lt_inflight_hi = self.inflight_hi;
    self.pre_lt_phase = self.phase;
    self.bw = locked;
    self.lt_is_locked = true;
    self.random_loss_ppm = 0;
    self.lt_bw = locked;
    self.lt_lock_stamp_ms = now_ms;
    self.lt_lock_round_cnt = 0;
    self.lt_lock_refine_cnt = 0;
    self.apply_lt_bw(locked, now_us);
    self.cycle_stamp_ms = now_ms;
    self.update_pacing();
  }

  pub(crate) fn verify_lt_lock(&mut self, now_us: u64) {
    if !self.lt_is_locked {
      return;
    }
    let now_ms = us_to_ms(now_us);
    if self.phase == HsPhase::Drain || self.core.inflight > self.target_cwnd() {
      self.arm_lt_settle(now_us);
      return;
    }
    self.lt_lock_round_cnt = self.lt_lock_round_cnt.saturating_add(1);
    if now_ms < self.lt_settle_until_ms {
      self.lt_lock_acked = 0;
      self.lt_lock_lost = 0;
      self.lt_verify_stamp_us = now_us;
      return;
    }
    let elapsed_us = now_us.saturating_sub(self.lt_verify_stamp_us);
    let total = u64::from(self.lt_lock_acked).saturating_add(u64::from(self.lt_lock_lost));
    let verify_span_us = micro(self.core.srtt).max(LT_SAMPLE_SPAN_FLOOR_US);
    if total >= LT_MIN_BYTE && elapsed_us >= verify_span_us {
      let post_bw = byte_per_sec(
        u64::from(self.lt_lock_acked),
        Duration::from_micros(elapsed_us),
      );
      let loss_ppm =
        u32::try_from(mul_div(u64::from(self.lt_lock_lost), 1_000_000, total)).unwrap_or(1_000_000);
      self.lt_lock_acked = 0;
      self.lt_lock_lost = 0;
      self.lt_verify_stamp_us = now_us;
      if self.lt_lock_refine_cnt == 0 && loss_ppm >= LT_REFINE_LOSS_PPM {
        self.lt_lock_refine_cnt = 1;
        let cap_step = mul_div(self.lt_bw, 88, 100);
        let floor_step = mul_div(self.lt_bw, 70, 100);
        let by_post = if post_bw > 0 {
          mul_div(post_bw, LT_BW_SAFETY_NUM, LT_BW_SAFETY_DEN)
        } else {
          cap_step
        };
        let refined = cap_step.min(by_post).max(floor_step).max(1);
        self.lt_bw = refined;
        self.bw = refined;
        self.apply_lt_bw(refined, now_us);
        self.update_pacing();
        return;
      }
      if self.lt_lock_refine_cnt >= 1 && loss_ppm >= LT_VERIFY_FAIL_PPM {
        let restored = self.pre_lt_bw.max(self.lt_sustained_bw);
        if restored > 0 {
          self.record_bw(restored, now_us);
        }
        self.release_lock(now_us, false);
        return;
      }
    }
    if self.lt_lock_round_cnt >= LT_LOCK_MIN_ROUNDS
      && now_ms.saturating_sub(self.lt_lock_stamp_ms) >= LT_LOCK_MIN_SPAN_MS
    {
      self.release_lock(now_us, true);
    }
  }

  fn release_lock(&mut self, now_us: u64, probe: bool) {
    let now_ms = us_to_ms(now_us);
    let pre_bw = self.pre_lt_bw;
    let base = self.lt_bw.max(self.bw);
    let pre_phase = self.pre_lt_phase;
    let pre_hi = self.pre_lt_inflight_hi;
    let target = pre_bw.max(base);
    self.lt_is_locked = false;
    self.random_loss_ppm = 0;
    self.lt_bw = 0;
    self.lt_lock_round_cnt = 0;
    self.lt_lock_refine_cnt = 0;
    self.lt_settle_until_ms = now_ms;
    self.lt_interval_start_us = UNSET_US;
    self.lt_interval_base = 0;
    self.lt_prev_start_us = UNSET_US;
    self.lt_prev_base = 0;
    self.lt_sustained_bw = 0;
    self.lt_cooldown_until_ms = now_ms.saturating_add(LT_COOLDOWN_SPAN_MS);
    self.pre_lt_bw = 0;
    self.pre_lt_inflight_hi = u64::MAX;
    self.pre_lt_phase = HsPhase::Startup;
    self.inflight_hi = self.inflight_hi.max(pre_hi);
    let mul = u64::from(u32::from(self.lt_probe_mul).clamp(1, LT_PROBE_STEP_MAX));
    if probe {
      let raw_step = base.max(1).saturating_mul(mul);
      let step = if pre_bw > mul_div(base.max(1), 5, 4) {
        raw_step.min(target.max(1))
      } else {
        raw_step
      };
      self.record_bw(step, now_us);
      self.lt_probe_mul = if step >= target && pre_bw > base {
        1
      } else {
        let next = u32::from(self.lt_probe_mul).saturating_mul(2);
        if next > LT_PROBE_STEP_MAX {
          1
        } else {
          next as u8
        }
      };
      if pre_phase == HsPhase::Startup {
        self.set_phase(HsPhase::Startup);
      } else {
        self.set_phase(HsPhase::ProbeBwUp);
        self.start_probe_up();
      }
    } else {
      self.lt_probe_mul = 1;
      if pre_phase == HsPhase::Startup {
        self.set_phase(HsPhase::Startup);
      }
    }
    self.update_pacing();
  }
}
