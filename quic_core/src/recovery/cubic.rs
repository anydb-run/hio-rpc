//! Intra-datacenter RFC 9438 CUBIC + HyStart++ congestion controller and token-bucket pacer.

use std::time::{Duration, Instant};

use super::{
  core_state::{AckSample, CcConfig, CcPhase, CoreState, ECN_BETA_PPM, LossSample},
  rate::{RateSample, byte_per_sec, micro, mul_div_ppm},
  spi::CongestionSpi,
};

/// Datagram size congestion control assumes when sizing windows.
pub const MAX_DATAGRAM: u64 = 1200;
/// Initial congestion window with a 1200-byte datagram (RFC 9002 §7.2).
pub const INIT_CWND: u64 = 12_000;
const INIT_CWND_FLOOR: u64 = 14_720;
const CUBIC_C: f64 = 0.4;
const CUBIC_BETA: f64 = 0.7;
const PACING_GAIN: f64 = 1.25;
const HYSTART_MIN_SAMPLES: u8 = 8;
const HYSTART_MIN_ETA_US: u64 = 4_000;
const HYSTART_MAX_ETA_US: u64 = 16_000;
const HYSTART_CSS_ROUNDS: u8 = 5;

/// Token-bucket pacer that smooths bursts while the congestion window is small.
#[derive(Clone, Debug)]
pub struct Pacer {
  token: f64,
  last: Instant,
  rate: f64,
}

impl Pacer {
  /// Creates a pacer seeded with one initial window of credit.
  #[must_use]
  pub fn new(now: Instant) -> Self {
    Self {
      token: INIT_CWND as f64,
      last: now,
      rate: f64::INFINITY,
    }
  }

  /// Sets the pacing rate from the congestion window and smoothed RTT.
  pub fn update(&mut self, cwnd: u64, srtt: Duration) {
    let secs = srtt.as_secs_f64().max(0.001);
    self.rate = (cwnd as f64 / secs) * PACING_GAIN;
  }

  /// Returns current pacing rate in bits per second (`0` if unpaced).
  #[must_use]
  pub fn rate_bps(&self) -> u64 {
    if !self.rate.is_finite() || self.rate <= 0.0 {
      0
    } else {
      (self.rate * 8.0).min(u64::MAX as f64) as u64
    }
  }

  fn refill(&mut self, now: Instant, cwnd: u64) {
    let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
    self.token = (self.token + elapsed * self.rate).min(cwnd as f64);
    self.last = now;
  }

  /// Whether `byte` may be released now.
  pub fn allow(&mut self, now: Instant, cwnd: u64, byte: u64) -> bool {
    self.refill(now, cwnd);
    self.token >= byte as f64 || self.token >= cwnd as f64 / 2.0
  }

  /// Records that `byte` left the pacer.
  pub fn on_sent(&mut self, now: Instant, cwnd: u64, byte: u64) {
    self.refill(now, cwnd);
    self.token -= byte as f64;
  }

  /// Earliest time the pacer will have credit for another datagram.
  #[must_use]
  pub fn deadline(&self, now: Instant, cwnd: u64, byte: u64) -> Option<Instant> {
    if !self.rate.is_finite() {
      return None;
    }
    let target = (cwnd as f64 / 2.0).min(byte as f64);
    if self.token >= target {
      return None;
    }
    let wait = ((target - self.token) / self.rate).min(1.0);
    Some(now + Duration::from_secs_f64(wait))
  }
}

#[derive(Clone, Debug, Default)]
struct CubicEpoch {
  start: Option<Instant>,
  w_max: f64,
  k: f64,
}

#[derive(Clone, Debug, Default)]
struct HyStart {
  last_round_min_us: u64,
  curr_round_min_us: u64,
  css_baseline_us: u64,
  sample_cnt: u8,
  css_rounds: u8,
  in_css: bool,
  round_end_delivered: u64,
}

impl HyStart {
  fn on_round_end(&mut self, delivered: u64, cwnd: u64) -> bool {
    let mut exit_ss = false;
    if self.in_css {
      if self.curr_round_min_us > 0 && self.curr_round_min_us < self.css_baseline_us {
        self.in_css = false;
        self.css_rounds = 0;
        self.css_baseline_us = 0;
      } else {
        self.css_rounds = self.css_rounds.saturating_add(1);
        if self.css_rounds >= HYSTART_CSS_ROUNDS {
          self.in_css = false;
          self.css_rounds = 0;
          self.css_baseline_us = 0;
          exit_ss = true;
        }
      }
    }
    if self.curr_round_min_us > 0 {
      self.last_round_min_us = self.curr_round_min_us;
    }
    self.curr_round_min_us = 0;
    self.sample_cnt = 0;
    self.round_end_delivered = delivered.saturating_add(cwnd);
    exit_ss
  }

  /// Records one RTT sample within the current round; enters Conservative Slow Start
  /// when minimum round delay rises, while actual `css_rounds` advance once per RTT round.
  fn on_rtt(&mut self, rtt_us: u64) {
    if rtt_us == 0 {
      return;
    }
    if self.curr_round_min_us == 0 || rtt_us < self.curr_round_min_us {
      self.curr_round_min_us = rtt_us;
    }
    self.sample_cnt = self.sample_cnt.saturating_add(1);
    if self.sample_cnt < HYSTART_MIN_SAMPLES || self.last_round_min_us == 0 || self.in_css {
      return;
    }
    let thresh = (self.last_round_min_us / 8).clamp(HYSTART_MIN_ETA_US, HYSTART_MAX_ETA_US);
    if self.curr_round_min_us >= self.last_round_min_us.saturating_add(thresh) {
      self.in_css = true;
      self.css_rounds = 0;
      self.css_baseline_us = self.curr_round_min_us;
    }
  }
}

/// Low-overhead RFC 9438 CUBIC + HyStart++ congestion controller for intra-DC paths.
#[derive(Clone, Debug)]
pub struct IntraDcCubic {
  /// Hoisted core state (`cwnd`, `inflight`, `srtt`, `loss_ppm`).
  pub core: CoreState,
  /// Token-bucket pacer.
  pub pacer: Pacer,
  /// Send timestamp of the last congestion reduction.
  pub recovery_start: Option<Instant>,
  epoch: CubicEpoch,
  hystart: HyStart,
  cwnd_inc: u64,
  delivered: u64,
  delivery_rate_byte_s: u64,
  ecn_stamp: Option<Instant>,
}

impl IntraDcCubic {
  /// Creates a new intra-DC CUBIC controller anchored at `now`.
  #[must_use]
  pub fn new(now: Instant) -> Self {
    Self {
      core: CoreState::new(CcConfig::default(), now, CcPhase::SlowStart),
      pacer: Pacer::new(now),
      recovery_start: None,
      epoch: CubicEpoch::default(),
      hystart: HyStart::default(),
      cwnd_inc: 0,
      delivered: 0,
      delivery_rate_byte_s: 0,
      ecn_stamp: None,
    }
  }

  /// Updates maximum datagram size and RFC 9002 initial congestion window.
  pub fn set_max_datagram(&mut self, max_datagram: u64) {
    let mss = max_datagram.max(MAX_DATAGRAM);
    self.core.max_datagram = mss;
    self.core.cwnd = (mss * 10).min((mss * 2).max(INIT_CWND_FLOOR));
    self.core.cfg.min_cwnd = mss * 2;
  }

  /// Processes an ACK with an optional [`RateSample`].
  pub fn on_ack_rate(&mut self, sample: &AckSample, rate: Option<RateSample>) {
    self.core.note_ack(sample);
    self.delivered = self.delivered.saturating_add(sample.acked_byte);
    if let Some(rs) = rate
      && rs.valid
      && rs.delivery_rate > 0
      && (!rs.is_app_limited || rs.delivery_rate >= self.delivery_rate_byte_s)
    {
      self.delivery_rate_byte_s = rs.delivery_rate;
    } else if self.delivery_rate_byte_s == 0 && !sample.rtt.is_zero() && sample.acked_byte > 0 {
      self.delivery_rate_byte_s = byte_per_sec(sample.acked_byte, sample.rtt);
    }

    if self.in_recovery(sample.sent_at) {
      self.pacer.update(self.core.cwnd, self.core.srtt);
      return;
    }

    if self.core.cwnd < self.core.ssthresh {
      if self.hystart.round_end_delivered == 0 {
        self.hystart.round_end_delivered = self.core.cwnd;
      }
      let rtt_us = micro(sample.rtt);
      self.hystart.on_rtt(rtt_us);
      let grow = if self.hystart.in_css {
        (sample.acked_byte / 4).max(1)
      } else {
        sample.acked_byte
      };
      self.core.cwnd = self.core.cwnd.saturating_add(grow);
      if self.delivered >= self.hystart.round_end_delivered
        && self.hystart.on_round_end(self.delivered, self.core.cwnd)
      {
        self.core.ssthresh = self.core.cwnd;
        self.core.state = CcPhase::CongestionAvoidance;
      }
    } else {
      self.core.state = CcPhase::CongestionAvoidance;
      let mss = self.core.max_datagram as f64;
      let cwnd_seg = self.core.cwnd as f64 / mss;
      let epoch = &mut self.epoch;
      let start = *epoch.start.get_or_insert(sample.now);
      if epoch.k == 0.0 && epoch.w_max > cwnd_seg {
        epoch.k = ((epoch.w_max - cwnd_seg) / CUBIC_C).cbrt();
      }
      let t = sample.now.saturating_duration_since(start).as_secs_f64();
      let target_seg = epoch.w_max + CUBIC_C * (t - epoch.k).powi(3);
      let target = target_seg * mss;
      let mss_u64 = self.core.max_datagram.max(1);
      if target > self.core.cwnd as f64 {
        let delta = ((target - self.core.cwnd as f64) as u64).clamp(mss_u64, self.core.cwnd);
        let scaled = u64::try_from(
          u128::from(sample.acked_byte).saturating_mul(u128::from(delta)) / u128::from(mss_u64),
        )
        .unwrap_or(u64::MAX);
        self.cwnd_inc = self.cwnd_inc.saturating_add(scaled);
      } else {
        // RFC 9002 §7.3.3: Reno-friendly growth steps by at most 1 MSS per cwnd.
        self.cwnd_inc = self.cwnd_inc.saturating_add(sample.acked_byte);
      }
      (self.core.cwnd, self.cwnd_inc) = advance_cwnd_inc(self.core.cwnd, self.cwnd_inc, mss_u64);
    }
    self.core.clamp_cwnd();
    self.pacer.update(self.core.cwnd, self.core.srtt);
  }

  /// Applies multiplicative decrease on loss.
  pub fn on_loss_sample(&mut self, sample: &LossSample) {
    self.core.note_loss(sample);
    if self.in_recovery(sample.sent_at) {
      return;
    }
    let mss = self.core.max_datagram as f64;
    let cwnd_seg = self.core.cwnd as f64 / mss;
    // RFC 9438 §4.7: fast convergence shrinks w_max when loss repeats below previous peak.
    if cwnd_seg < self.epoch.w_max {
      self.epoch.w_max = cwnd_seg * (1.0 + CUBIC_BETA) / 2.0;
    } else {
      self.epoch.w_max = cwnd_seg;
    }
    self.epoch.start = None;
    self.epoch.k = 0.0;
    self.cwnd_inc = 0;
    let floor = (2 * self.core.max_datagram).max(self.core.cfg.min_cwnd);
    let reduced = ((self.core.cwnd as f64) * CUBIC_BETA) as u64;
    self.core.cwnd = reduced.max(floor);
    self.core.ssthresh = self.core.cwnd;
    self.core.state = CcPhase::Recovery;
    self.recovery_start = Some(sample.sent_at);
    self.pacer.update(self.core.cwnd, self.core.srtt);
  }

  /// Handles gentle ECN-CE signal once per RTT.
  pub fn on_ecn_ce(&mut self, now: Instant) {
    let span = self.core.srtt.max(Duration::from_millis(10));
    if self
      .ecn_stamp
      .is_some_and(|prev| now.saturating_duration_since(prev) < span)
    {
      return;
    }
    self.ecn_stamp = Some(now);
    let floor = (2 * self.core.max_datagram).max(self.core.cfg.min_cwnd);
    self.core.cwnd = mul_div_ppm(self.core.cwnd, ECN_BETA_PPM).max(floor);
    self.core.ssthresh = self.core.cwnd;
    self.pacer.update(self.core.cwnd, self.core.srtt);
  }

  /// Resets state after an idle/PTO timeout or path reset.
  pub fn reset(&mut self, now: Instant) {
    let max_datagram = self.core.max_datagram;
    *self = Self::new(now);
    self.set_max_datagram(max_datagram);
  }
}

impl CongestionSpi for IntraDcCubic {
  fn on_sent(&mut self, now: Instant, bytes: u64, _app_limited: bool) {
    self.core.inflight = self.core.inflight.saturating_add(bytes);
    self.pacer.on_sent(now, self.core.cwnd, bytes);
    self.pacer.update(self.core.cwnd, self.core.srtt);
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
    self.pacer.rate_bps()
  }

  #[inline]
  fn delivery_rate_bps(&self) -> u64 {
    if self.delivery_rate_byte_s > 0 {
      self.delivery_rate_byte_s.saturating_mul(8)
    } else {
      self.pacer.rate_bps()
    }
  }

  #[inline]
  fn loss_ppm(&self) -> u32 {
    self.core.loss_ppm
  }

  #[inline]
  fn can_send(&mut self, now: Instant, bytes: u64) -> bool {
    if self.core.inflight.saturating_add(bytes) > self.core.cwnd {
      return false;
    }
    self.pacer.allow(now, self.core.cwnd, bytes)
  }

  #[inline]
  fn pacing_deadline(&self, now: Instant, bytes: u64) -> Option<Instant> {
    self.pacer.deadline(now, self.core.cwnd, bytes)
  }

  #[inline]
  fn in_recovery(&self, sent_at: Instant) -> bool {
    self.recovery_start.is_some_and(|start| sent_at <= start)
  }
}

/// Advances `(cwnd, cwnd_inc)` in O(1) time without looping, matching the
/// arithmetic progression `while cwnd_inc >= cwnd { cwnd_inc -= cwnd; cwnd += mss; }`.
#[must_use]
pub fn advance_cwnd_inc(mut cwnd: u64, mut cwnd_inc: u64, mss: u64) -> (u64, u64) {
  if cwnd == 0 || cwnd_inc < cwnd {
    return (cwnd, cwnd_inc);
  }
  if mss == 0 {
    return (cwnd, cwnd_inc % cwnd);
  }
  let c = u128::from(cwnd);
  let m = u128::from(mss);
  let inc = u128::from(cwnd_inc);
  let two_c = 2 * c;
  let b_abs = two_c.abs_diff(m);
  let disc = b_abs.checked_mul(b_abs).and_then(|b2| {
    m.checked_mul(8)
      .and_then(|m8| m8.checked_mul(inc))
      .and_then(|p| b2.checked_add(p))
  });
  let Some(disc) = disc else {
    // Only reachable when `cwnd >= 2^60` or `mss >= 2^58`, so <= 65 steps fit in `u64`.
    for _ in 0..66 {
      if cwnd_inc < cwnd {
        break;
      }
      cwnd_inc -= cwnd;
      cwnd = cwnd.saturating_add(mss);
    }
    return (cwnd, cwnd_inc);
  };
  let root = disc.isqrt();
  let num = if two_c >= m {
    root.saturating_sub(b_abs)
  } else {
    root + b_abs
  };
  let k_fit = num / (2 * m);
  let max_pre_sat_steps = (u128::from(u64::MAX) - c) / m;
  let k = k_fit.min(max_pre_sat_steps);
  let spent = k * c + m * (k * k.saturating_sub(1) / 2);
  let mut next_cwnd = (c + k * m) as u64;
  let mut next_inc = (inc - spent) as u64;
  if k_fit > max_pre_sat_steps {
    // At most two final steps can occur before `next_cwnd == u64::MAX > next_inc`.
    for _ in 0..2 {
      if next_inc < next_cwnd {
        break;
      }
      next_inc -= next_cwnd;
      next_cwnd = next_cwnd.saturating_add(mss);
    }
  }
  (next_cwnd, next_inc)
}
