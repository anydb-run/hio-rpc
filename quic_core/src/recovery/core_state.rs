//! Shared core state, RTT-window loss rate tracking, and EDT pacing hoisted above congestion modes.

use std::time::{Duration, Instant};

use super::rate::{micro, mul_div, mul_div_ns, nano};

/// Reference segment size in bytes.
pub const MSS_BYTE: u64 = 1_200;
/// Default burst cap for one pacing window.
pub const DEFAULT_BURST_BYTE_MAX: u32 = 64 * 1024;
/// Gentle ECN-CE multiplicative backoff factor (`0.85x`).
pub(crate) const ECN_BETA_PPM: u64 = 850_000;
pub(crate) const UNSET_US: u64 = u64::MAX;

const DEFAULT_INITIAL_CWND: u64 = 12_000;
const DEFAULT_MIN_CWND: u64 = 2 * MSS_BYTE;
const DEFAULT_MAX_CWND: u64 = 64 * 1024 * 1024;
const DEFAULT_PACING_GAIN_PPM: u32 = 1_000_000;
const DEFAULT_TARGET_QUEUE_DELAY: Duration = Duration::from_millis(10);
const MAX_CWND_SANE: u64 = 1 << 30;
const MIN_TARGET_QUEUE_DELAY: Duration = Duration::from_micros(100);
const MAX_TARGET_QUEUE_DELAY: Duration = Duration::from_secs(1);

const MAX_RTT: Duration = Duration::from_secs(3_600);
const NANO_PER_SEC: u64 = 1_000_000_000;
const RECIP_SHIFT: u32 = 32;
const RECIP_NUM: u64 = NANO_PER_SEC << RECIP_SHIFT;
const EDT_UNTOUCHED: i64 = i64::MIN / 2;

const LOSS_WIN_FLOOR_NS: u64 = 20_000_000;
const QUIET_DECAY_CAP: u64 = 16;
const QUIET_RESET_THRESHOLD: u64 = 8;

/// Phase of the hoisted congestion controller state machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CcPhase {
  /// Initial exponential window growth.
  #[default]
  SlowStart,
  /// Linear or model-driven avoidance.
  CongestionAvoidance,
  /// Fast loss recovery.
  Recovery,
  /// Bandwidth probing cycle.
  ProbeBw,
  /// Minimum RTT probing window.
  ProbeRtt,
}

/// Loss, gain, and backoff knobs for [`super::WanHighspeed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HighspeedTuning {
  /// Per-round delivered-loss rate above which probing backs off (ppm).
  pub loss_thresh_ppm: u32,
  /// Multiplicative backoff applied under sustained congestion loss (ppm).
  pub beta_ppm: u32,
  /// Consecutive loss rounds required before `inflight_hi` retreats.
  pub loss_round_streak_min: u8,
  /// Startup pacing gain (ppm).
  pub startup_gain_ppm: u32,
  /// ProbeBW up-phase pacing gain (ppm).
  pub up_gain_ppm: u32,
  /// ProbeBW down-phase pacing gain (ppm).
  pub down_gain_ppm: u32,
  /// Congestion-window gain over BDP (ppm).
  pub cwnd_gain_ppm: u32,
  /// Fraction of `inflight_hi` retained while cruising (ppm).
  pub headroom_ppm: u32,
}

impl Default for HighspeedTuning {
  fn default() -> Self {
    Self {
      loss_thresh_ppm: 20_000,
      beta_ppm: 800_000,
      loss_round_streak_min: 2,
      startup_gain_ppm: 2_000_000,
      up_gain_ppm: 1_250_000,
      down_gain_ppm: 900_000,
      cwnd_gain_ppm: 2_000_000,
      headroom_ppm: 850_000,
    }
  }
}

impl HighspeedTuning {
  /// Clamps tuning parameters into safe operational ranges.
  #[must_use]
  pub fn sanitized(mut self) -> Self {
    self.loss_thresh_ppm = self.loss_thresh_ppm.clamp(1_000, 100_000);
    self.beta_ppm = self.beta_ppm.clamp(100_000, 990_000);
    self.loss_round_streak_min = self.loss_round_streak_min.max(1);
    self.startup_gain_ppm = self.startup_gain_ppm.clamp(1_000_000, 10_000_000);
    self.up_gain_ppm = self.up_gain_ppm.clamp(1_000_000, 5_000_000);
    self.down_gain_ppm = self.down_gain_ppm.clamp(100_000, 1_000_000);
    self.cwnd_gain_ppm = self.cwnd_gain_ppm.clamp(1_000_000, 10_000_000);
    self.headroom_ppm = self.headroom_ppm.clamp(100_000, 1_000_000);
    self
  }
}

/// Shared congestion controller tuning configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CcConfig {
  /// Initial congestion window in bytes.
  pub initial_cwnd: u64,
  /// Minimum congestion window in bytes.
  pub min_cwnd: u64,
  /// Maximum congestion window in bytes.
  pub max_cwnd: u64,
  /// Pacing gain in parts per million (`1_000_000` = 1.0x).
  pub pacing_gain_ppm: u32,
  /// Maximum pacing burst size in bytes.
  pub burst_byte_max: u32,
  /// Target queueing delay for [`super::BulkSmooth`] background yielding.
  pub target_queue_delay: Duration,
  /// Tuning parameters for [`super::WanHighspeed`].
  pub tuning: HighspeedTuning,
}

impl Default for CcConfig {
  fn default() -> Self {
    Self {
      initial_cwnd: DEFAULT_INITIAL_CWND,
      min_cwnd: DEFAULT_MIN_CWND,
      max_cwnd: DEFAULT_MAX_CWND,
      pacing_gain_ppm: DEFAULT_PACING_GAIN_PPM,
      burst_byte_max: DEFAULT_BURST_BYTE_MAX,
      target_queue_delay: DEFAULT_TARGET_QUEUE_DELAY,
      tuning: HighspeedTuning::default(),
    }
  }
}

impl CcConfig {
  /// Clamps bounds into ranges the congestion controllers assume.
  #[must_use]
  pub fn sanitized(mut self) -> Self {
    self.max_cwnd = self.max_cwnd.clamp(1, MAX_CWND_SANE);
    self.min_cwnd = self.min_cwnd.clamp(1, self.max_cwnd);
    self.initial_cwnd = self.initial_cwnd.clamp(self.min_cwnd, self.max_cwnd);
    if self.pacing_gain_ppm == 0 || self.pacing_gain_ppm > 10_000_000 {
      self.pacing_gain_ppm = DEFAULT_PACING_GAIN_PPM;
    }
    self.burst_byte_max = self.burst_byte_max.max(1);
    self.target_queue_delay = self
      .target_queue_delay
      .clamp(MIN_TARGET_QUEUE_DELAY, MAX_TARGET_QUEUE_DELAY);
    self.tuning = self.tuning.sanitized();
    self
  }
}

/// Acknowledgement feedback sample passed to congestion controllers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckSample {
  /// Arrival timestamp of the ACK.
  pub now: Instant,
  /// Send timestamp of the newest acknowledged packet.
  pub sent_at: Instant,
  /// Bytes newly acknowledged.
  pub acked_byte: u64,
  /// Measured RTT sample.
  pub rtt: Duration,
  /// Peer-reported acknowledgement delay.
  pub ack_delay: Duration,
  /// Total delivered bytes on the path when this ACK arrived.
  pub delivered: u64,
  /// Delivery timestamp anchor.
  pub delivered_time: Instant,
}

/// Loss event sample passed to congestion controllers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LossSample {
  /// Detection timestamp.
  pub now: Instant,
  /// Send timestamp of the newest lost packet.
  pub sent_at: Instant,
  /// Lost bytes declared in this event.
  pub lost_byte: u64,
  /// True when the loss indicates persistent congestion or repeat retransmission loss.
  pub persistent: bool,
}

#[inline]
fn ratio_ppm(lost: u64, total: u64) -> u32 {
  let raw = mul_div(lost, 1_000_000, total.max(1));
  u32::try_from(raw.min(1_000_000)).unwrap_or(1_000_000)
}

#[inline]
const fn ewma_step(prev: u32, sample: u32) -> u32 {
  (prev.saturating_mul(7).saturating_add(sample)) / 8
}

#[inline]
fn span_ns(srtt: Duration) -> u64 {
  u64::try_from(srtt.as_nanos())
    .unwrap_or(u64::MAX)
    .max(LOSS_WIN_FLOOR_NS)
}

/// Shared state hoisted above individual congestion algorithms.
#[derive(Clone, Copy, Debug)]
pub struct CoreState {
  /// Tunable limits and target queue delay.
  pub cfg: CcConfig,
  /// Maximum datagram size in bytes.
  pub max_datagram: u64,
  /// Active congestion window in bytes.
  pub cwnd: u64,
  /// Slow-start threshold in bytes.
  pub ssthresh: u64,
  /// Smoothed RTT.
  pub srtt: Duration,
  /// RTT mean deviation.
  pub rttvar: Duration,
  /// Observed minimum RTT.
  pub min_rtt: Option<Duration>,
  /// Bytes currently in flight.
  pub inflight: u64,
  /// Pacing rate in bytes per second (`0` means unpaced).
  pub pacing_rate: u64,
  /// Current controller phase.
  pub state: CcPhase,
  /// Smoothed packet loss rate in parts per million.
  pub loss_ppm: u32,
  /// Most recent peer ACK delay.
  pub ack_delay: Duration,
  /// Highspeed tuning knobs.
  pub tuning: HighspeedTuning,
  base: Instant,
  sample_cnt: u32,
  loss_win_start_ns: u64,
  win_acked: u64,
  win_lost: u64,
  prev_win_acked: u64,
  last_win_loss_ppm: u32,
  last_win_total: u64,
  ewma_loss_ppm: u32,
  next_send_ns: i64,
  burst_cap: u32,
  ns_per_byte_q32: u64,
}

impl CoreState {
  /// Creates hoisted core state anchored at `now`.
  #[must_use]
  pub fn new(cfg: CcConfig, now: Instant, state: CcPhase) -> Self {
    let cfg = cfg.sanitized();
    let min = cfg.min_cwnd.max(1);
    let max = cfg.max_cwnd.max(min);
    let burst_cap = cfg.burst_byte_max;
    Self {
      cfg,
      max_datagram: MSS_BYTE,
      cwnd: cfg.initial_cwnd.clamp(min, max),
      ssthresh: u64::MAX,
      srtt: Duration::ZERO,
      rttvar: Duration::ZERO,
      min_rtt: None,
      inflight: 0,
      pacing_rate: 0,
      state,
      loss_ppm: 0,
      ack_delay: Duration::ZERO,
      tuning: cfg.tuning,
      base: now,
      sample_cnt: 0,
      loss_win_start_ns: 0,
      win_acked: 0,
      win_lost: 0,
      prev_win_acked: 0,
      last_win_loss_ppm: 0,
      last_win_total: 0,
      ewma_loss_ppm: 0,
      next_send_ns: EDT_UNTOUCHED,
      burst_cap,
      ns_per_byte_q32: 0,
    }
  }

  /// Sets the pacing rate in bytes per second and refreshes the reciprocal.
  #[inline]
  pub fn set_pacing_rate(&mut self, rate: u64) {
    self.pacing_rate = rate;
    self.ns_per_byte_q32 = RECIP_NUM.checked_div(rate).unwrap_or(0);
  }

  #[inline]
  fn byte_to_ns(&self, byte: u64) -> u64 {
    if self.ns_per_byte_q32 == 0 {
      return 0;
    }
    let ns = (u128::from(byte) * u128::from(self.ns_per_byte_q32)) >> RECIP_SHIFT;
    u64::try_from(ns).unwrap_or(u64::MAX)
  }

  #[inline]
  pub(crate) fn rel_ns(&self, now: Instant) -> u64 {
    nano(now.saturating_duration_since(self.base))
  }

  #[inline]
  pub(crate) fn rel_us(&self, now: Instant) -> u64 {
    micro(now.saturating_duration_since(self.base))
  }

  #[inline]
  fn rel_ns_i64(&self, now: Instant) -> i64 {
    i64::try_from(self.rel_ns(now)).unwrap_or(i64::MAX)
  }

  /// Tightens the burst cap for the current controller without exceeding `cfg.burst_byte_max`.
  #[inline]
  pub fn set_burst_cap(&mut self, cap: u32) {
    self.burst_cap = cap.min(self.cfg.burst_byte_max);
  }

  /// Returns the effective pacing burst bucket capacity in bytes.
  #[must_use]
  #[inline]
  pub fn bucket_cap(&self) -> u64 {
    let hard = u64::from(self.burst_cap.min(self.cfg.burst_byte_max));
    if self.pacing_rate == 0 {
      return hard;
    }
    let floor = if self.pacing_rate < 150_000 {
      2 * MSS_BYTE
    } else {
      4 * MSS_BYTE
    };
    let paced_2ms = (self.pacing_rate / 500).max(floor);
    hard.min(paced_2ms)
  }

  #[inline]
  fn burst_ns(&self, cap: u64) -> u64 {
    if self.pacing_rate == 0 {
      0
    } else {
      self.byte_to_ns(cap)
    }
  }

  /// Records transmitted bytes and advances EDT pacing debt.
  #[inline]
  pub fn on_sent_at(&mut self, byte: u64, now: Instant) {
    if self.pacing_rate > 0 {
      let cap = self.bucket_cap();
      let now_ns = self.rel_ns_i64(now);
      let burst_ns = i64::try_from(self.burst_ns(cap)).unwrap_or(i64::MAX);
      let floor_ns = now_ns.saturating_sub(burst_ns);
      let send_ns = i64::try_from(self.byte_to_ns(byte)).unwrap_or(i64::MAX);
      let next = self.next_send_ns.max(floor_ns).saturating_add(send_ns);
      let ceiling = now_ns.saturating_add(burst_ns.saturating_mul(2));
      self.next_send_ns = next.min(ceiling);
    }
    self.inflight = self.inflight.saturating_add(byte);
  }

  /// Resets pacing credit after an idle restart or timeout.
  #[inline]
  pub fn restart_pacing(&mut self, now: Instant) {
    if self.pacing_rate == 0 {
      self.next_send_ns = EDT_UNTOUCHED;
      return;
    }
    let cap = self.bucket_cap();
    let burst_ns = i64::try_from(self.burst_ns(cap)).unwrap_or(i64::MAX);
    self.next_send_ns = self.rel_ns_i64(now).saturating_sub(burst_ns);
  }

  /// Returns the minimum observed RTT, or `Duration::ZERO` when unsampled.
  #[must_use]
  #[inline]
  pub fn min_rtt(&self) -> Duration {
    self.min_rtt.unwrap_or(Duration::ZERO)
  }

  /// Updates smoothed RTT and minimum RTT; returns true if `min_rtt` improved.
  #[inline]
  pub fn note_rtt(&mut self, rtt: Duration) -> bool {
    if rtt.is_zero() {
      return false;
    }
    let rtt = rtt.min(MAX_RTT);
    let rtt_us = micro(rtt);
    if self.sample_cnt == 0 {
      self.srtt = rtt;
      self.rttvar = Duration::from_micros(rtt_us / 2);
    } else {
      let srtt_us = micro(self.srtt);
      let delta = srtt_us.abs_diff(rtt_us);
      let var_us = micro(self.rttvar).saturating_mul(3).saturating_add(delta) / 4;
      self.rttvar = Duration::from_micros(var_us);
      let next = srtt_us.saturating_mul(7).saturating_add(rtt_us) / 8;
      self.srtt = Duration::from_micros(next);
    }
    let (improved, next) = match self.min_rtt {
      Some(old) => (rtt < old, old.min(rtt)),
      None => (true, rtt),
    };
    self.min_rtt = Some(next);
    self.sample_cnt = self.sample_cnt.saturating_add(1);
    improved
  }

  /// Clamps `cwnd` within `[min_cwnd, max_cwnd]`.
  #[inline]
  pub fn clamp_cwnd(&mut self) {
    let min = self.cfg.min_cwnd.max(1);
    let max = self.cfg.max_cwnd.max(min);
    self.cwnd = self.cwnd.clamp(min, max);
  }

  /// Returns whether `bytes` can be transmitted right now under cwnd and EDT pacing.
  #[must_use]
  #[inline]
  pub fn can_send(&self, now: Instant, bytes: u64) -> bool {
    if self.inflight.saturating_add(bytes) > self.cwnd {
      return false;
    }
    if self.pacing_rate == 0 || bytes == 0 {
      return true;
    }
    let cap = self.bucket_cap();
    let avail = self.token_available(now, cap);
    avail >= bytes.min(cap) || avail >= cap / 2
  }

  /// Returns the earliest instant when EDT pacing will admit `bytes`, or `None` if ready now.
  #[must_use]
  #[inline]
  pub fn pacing_deadline(&self, now: Instant, bytes: u64) -> Option<Instant> {
    if self.pacing_rate == 0 || bytes == 0 {
      return None;
    }
    let cap = self.bucket_cap();
    let avail = self.token_available(now, cap);
    let target = bytes.min(cap / 2).max(1);
    if avail >= target {
      return None;
    }
    let now_ns = self.rel_ns_i64(now);
    let need_ns = i64::try_from(self.byte_to_ns(target)).unwrap_or(i64::MAX);
    let target_ns = self.next_send_ns.saturating_add(need_ns);
    if now_ns >= target_ns {
      None
    } else {
      let wait_ns = u64::try_from(target_ns - now_ns).unwrap_or(1_000_000_000);
      Some(now + Duration::from_nanos(wait_ns.min(1_000_000_000)))
    }
  }

  #[must_use]
  #[inline]
  fn token_available(&self, now: Instant, cap: u64) -> u64 {
    if self.pacing_rate == 0 {
      return cap;
    }
    let now_ns = self.rel_ns_i64(now);
    let diff = i128::from(now_ns) - i128::from(self.next_send_ns);
    if diff <= 0 {
      return 0;
    }
    let burst_ns = self.burst_ns(cap);
    let credit_ns = u64::try_from(diff).unwrap_or(u64::MAX);
    if credit_ns >= burst_ns {
      cap
    } else {
      mul_div_ns(self.pacing_rate, credit_ns).min(cap)
    }
  }

  /// Computes bytes in flight at `rate` bytes/sec over one minimum RTT.
  #[must_use]
  #[inline]
  pub fn bdp_byte(&self, rate: u64) -> u64 {
    self
      .min_rtt
      .map_or(0, |rtt| mul_div(rate, micro(rtt), 1_000_000))
  }

  /// Recomputes pacing rate from `cwnd` and smoothed RTT.
  #[inline]
  pub fn pace_from_cwnd(&mut self, gain_ppm: u32) {
    let srtt_us = micro(self.srtt);
    if srtt_us == 0 {
      return;
    }
    self.set_pacing_rate(mul_div(self.cwnd, u64::from(gain_ppm), srtt_us).max(1));
  }

  /// Returns current queueing delay (`srtt - min_rtt`).
  #[must_use]
  #[inline]
  pub fn queue_delay(&self) -> Duration {
    self.srtt.saturating_sub(self.min_rtt())
  }

  fn maybe_roll_loss_window(&mut self, now: Instant) {
    let span = span_ns(self.srtt);
    let now_ns = self.rel_ns(now);
    let elapsed = now_ns.saturating_sub(self.loss_win_start_ns);
    if elapsed < span {
      return;
    }
    let win_cnt = (elapsed / span.max(1)).max(1);
    if self.win_acked > 0 || self.win_lost > 0 {
      let denom_acked = if self.win_acked > 0 {
        self.win_acked
      } else {
        self.prev_win_acked
      };
      let total = denom_acked.saturating_add(self.win_lost);
      let sample_ppm = ratio_ppm(self.win_lost, total);
      self.last_win_loss_ppm = sample_ppm;
      self.last_win_total = total;
      self.ewma_loss_ppm = ewma_step(self.ewma_loss_ppm, sample_ppm);
      if self.win_acked > 0 {
        self.prev_win_acked = self.win_acked;
      }
      self.win_acked = 0;
      self.win_lost = 0;
    }
    let extra_quiet = win_cnt.saturating_sub(1);
    if extra_quiet > 0 {
      let decay_step = extra_quiet.min(QUIET_DECAY_CAP);
      for _ in 0..decay_step {
        self.ewma_loss_ppm = ewma_step(self.ewma_loss_ppm, 0);
      }
      self.last_win_loss_ppm = 0;
      self.last_win_total = 0;
      if extra_quiet >= QUIET_RESET_THRESHOLD {
        self.prev_win_acked = 0;
      }
    }
    self.loss_win_start_ns = now_ns;
    self.loss_ppm = self.ewma_loss_ppm;
  }

  fn refresh_loss_ppm(&mut self) {
    if self.win_lost == 0 {
      self.loss_ppm = self.ewma_loss_ppm;
      return;
    }
    let denom_acked = self.win_acked.max(self.prev_win_acked);
    let cur_total = self.win_lost.saturating_add(denom_acked);
    let cur_ppm = ratio_ppm(self.win_lost, cur_total);
    self.loss_ppm = ewma_step(self.ewma_loss_ppm, cur_ppm);
  }

  /// Unsmoothed `(loss_ppm, total_byte)` of the active RTT loss window.
  #[must_use]
  #[inline]
  pub fn round_loss(&self) -> (u32, u64) {
    if self.win_lost > 0 {
      let denom_acked = self.win_acked.max(self.prev_win_acked);
      let total = self.win_lost.saturating_add(denom_acked);
      (ratio_ppm(self.win_lost, total), total)
    } else {
      (self.last_win_loss_ppm, self.last_win_total)
    }
  }

  /// Unsmoothed `(loss_ppm, total_byte)` strictly from the live active RTT window.
  #[must_use]
  #[inline]
  pub fn live_round_loss(&self) -> (u32, u64) {
    if self.win_acked > 0 && self.win_lost > 0 {
      let total = self.win_acked.saturating_add(self.win_lost);
      (ratio_ppm(self.win_lost, total), total)
    } else {
      (0, 0)
    }
  }

  /// Baseline prior-window loss rate in ppm.
  #[must_use]
  #[inline]
  pub const fn base_loss_ppm(&self) -> u32 {
    if self.last_win_loss_ppm >= self.ewma_loss_ppm {
      self.last_win_loss_ppm
    } else {
      self.ewma_loss_ppm
    }
  }

  /// Records an ACK sample across RTT smoothing and the RTT-window loss tracker.
  #[inline]
  pub fn note_ack(&mut self, sample: &AckSample) -> bool {
    self.inflight = self.inflight.saturating_sub(sample.acked_byte);
    self.ack_delay = sample.ack_delay;
    let improved = self.note_rtt(sample.rtt);
    self.maybe_roll_loss_window(sample.now);
    self.win_acked = self.win_acked.saturating_add(sample.acked_byte);
    self.refresh_loss_ppm();
    improved
  }

  /// Aggregates lost bytes inside the current RTT window.
  #[inline]
  pub fn note_loss(&mut self, sample: &LossSample) {
    self.inflight = self.inflight.saturating_sub(sample.lost_byte);
    self.maybe_roll_loss_window(sample.now);
    self.win_lost = self.win_lost.saturating_add(sample.lost_byte);
    self.refresh_loss_ppm();
  }
}
