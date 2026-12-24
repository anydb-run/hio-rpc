//! Integer arithmetic, O(1) sliding-window extrema, and BBRv3 delivery rate estimation.

use std::time::Duration;

const PPM_DEN: u64 = 1_000_000;
const NS_DEN: u64 = 1_000_000_000;

/// Converts `Duration` into whole microseconds, saturating at `u64::MAX`.
#[inline]
#[must_use]
pub fn micro(value: Duration) -> u64 {
  u64::try_from(value.as_micros()).unwrap_or(u64::MAX)
}

/// Converts `Duration` into whole nanoseconds, saturating at `u64::MAX`.
#[inline]
#[must_use]
pub fn nano(value: Duration) -> u64 {
  u64::try_from(value.as_nanos()).unwrap_or(u64::MAX)
}

/// Divides the 128-bit product `hi:lo` by `den` using shift/subtract without `__udivti3`.
#[inline]
fn div_wide(hi: u64, lo: u64, den: u64) -> u64 {
  let den = den.max(1);
  if hi >= den {
    return u64::MAX;
  }
  let den = u128::from(den);
  let mut rem = u128::from(hi);
  let mut quo = 0_u64;
  for shift in (0..64).rev() {
    rem = (rem << 1) | u128::from((lo >> shift) & 1);
    quo <<= 1;
    if rem >= den {
      rem -= den;
      quo |= 1;
    }
  }
  quo
}

#[inline]
fn mul_wide_div(a: u64, b: u64, den: u64) -> u64 {
  let prod = u128::from(a) * u128::from(b);
  div_wide((prod >> 64) as u64, prod as u64, den)
}

/// Computes `a * b / c` with 128-bit intermediate precision, clamping zero divisors to 1.
#[inline]
#[must_use]
pub fn mul_div(a: u64, b: u64, c: u64) -> u64 {
  let d = c.max(1);
  if let Some(prod) = a.checked_mul(b) {
    return prod / d;
  }
  mul_wide_div(a, b, d)
}

/// Computes `a * b / 1_000_000` without emitting `__udivti3`.
#[inline]
#[must_use]
pub fn mul_div_ppm(a: u64, b: u64) -> u64 {
  if let Some(prod) = a.checked_mul(b) {
    return prod / PPM_DEN;
  }
  mul_wide_div(a, b, PPM_DEN)
}

/// Computes `a * b / 1_000_000_000` without emitting `__udivti3`.
#[inline]
#[must_use]
pub fn mul_div_ns(a: u64, b: u64) -> u64 {
  if let Some(prod) = a.checked_mul(b) {
    return prod / NS_DEN;
  }
  mul_wide_div(a, b, NS_DEN)
}

/// Computes bytes per second for `byte` transferred over `dur`.
#[inline]
#[must_use]
pub fn byte_per_sec(byte: u64, dur: Duration) -> u64 {
  mul_div(byte, 1_000_000, micro(dur))
}

/// Timestamped observation tracked inside [`MinMax`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MinMaxSample {
  /// Timestamp in caller-defined units (rounds or microseconds).
  pub time: u64,
  /// Observed extrema candidate value.
  pub value: u64,
}

/// Kathleen Nichols 3-sample O(1) sliding-window extrema filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinMax {
  window: u64,
  sample_arr: [MinMaxSample; 3],
  initialized: bool,
}

impl MinMax {
  /// Creates an empty filter with sliding span `window`.
  #[must_use]
  pub const fn new(window: u64) -> Self {
    Self {
      window,
      sample_arr: [MinMaxSample { time: 0, value: 0 }; 3],
      initialized: false,
    }
  }

  /// Creates a pre-seeded filter initialized to `value` at `time`.
  #[must_use]
  pub const fn filled(value: u64, time: u64, window: u64) -> Self {
    let s = MinMaxSample { time, value };
    Self {
      window,
      sample_arr: [s; 3],
      initialized: value > 0,
    }
  }

  /// Updates the sliding window span.
  #[inline]
  pub const fn set_window(&mut self, window: u64) {
    self.window = window;
  }

  /// Resets the filter to a single sample `(time, value)`.
  #[inline]
  pub const fn reset(&mut self, time: u64, value: u64) {
    let s = MinMaxSample { time, value };
    self.sample_arr = [s; 3];
    self.initialized = true;
  }

  #[inline]
  fn subwin_update(&mut self, sample: MinMaxSample) {
    let dt = sample.time.saturating_sub(self.sample_arr[0].time);
    if dt > self.window {
      self.sample_arr[0] = self.sample_arr[1];
      self.sample_arr[1] = self.sample_arr[2];
      self.sample_arr[2] = sample;
      if sample.time.saturating_sub(self.sample_arr[0].time) > self.window {
        self.sample_arr[0] = self.sample_arr[1];
        self.sample_arr[1] = self.sample_arr[2];
        self.sample_arr[2] = sample;
      }
    } else if self.sample_arr[1].time == self.sample_arr[0].time && dt > self.window / 4 {
      self.sample_arr[2] = sample;
      self.sample_arr[1] = sample;
    } else if self.sample_arr[2].time == self.sample_arr[1].time && dt > self.window / 2 {
      self.sample_arr[2] = sample;
    }
  }

  /// Inserts `(time, value)` into the max tracker in O(1) and returns current maximum.
  #[inline]
  pub fn update_max(&mut self, time: u64, value: u64) -> u64 {
    if self.initialized && time < self.sample_arr[2].time {
      return self.sample_arr[0].value;
    }
    let sample = MinMaxSample { time, value };
    if !self.initialized
      || value >= self.sample_arr[0].value
      || time.saturating_sub(self.sample_arr[2].time) > self.window
    {
      self.reset(time, value);
      return value;
    }
    if value >= self.sample_arr[1].value {
      self.sample_arr[2] = sample;
      self.sample_arr[1] = sample;
    } else if value >= self.sample_arr[2].value {
      self.sample_arr[2] = sample;
    }
    self.subwin_update(sample);
    self.sample_arr[0].value
  }

  /// Re-anchors tracked timestamps after an idle period without losing peak value.
  #[inline]
  pub const fn reset_time(&mut self, time: u64) {
    if self.initialized {
      let mut idx = 0;
      while idx < 3 {
        self.sample_arr[idx].time = time;
        idx += 1;
      }
    }
  }

  /// Returns the current tracked extremum (`0` when uninitialized).
  #[must_use]
  #[inline]
  pub const fn value(&self) -> u64 {
    if self.initialized {
      self.sample_arr[0].value
    } else {
      0
    }
  }
}

/// Per-packet delivery-rate snapshot captured at transmission time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PktRateState {
  /// Cumulative delivered bytes when the packet was sent.
  pub delivered: u64,
  /// Elapsed microseconds since `first_sent_ns`.
  pub first_sent_delta_us: u32,
  /// Elapsed microseconds since `delivered_ns`.
  pub delivered_delta_us: u32,
  /// Whether the connection was application-limited at send time.
  pub app_limited: bool,
}

/// Input tuple describing one acknowledged packet for [`DeliveryRateEstimator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckedPktRate {
  /// Monotonic send sequence number.
  pub seq: u32,
  /// Wire size in bytes.
  pub size: u64,
  /// Send timestamp in nanoseconds relative to session start.
  pub sent_ns: u64,
  /// Per-packet baseline captured at send time.
  pub pkt_state: PktRateState,
}

/// Completed delivery-rate measurement for one ACK batch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RateSample {
  /// Estimated delivery rate in bytes per second.
  pub delivery_rate: u64,
  /// Bytes delivered during the measurement interval.
  pub delivered: u64,
  /// Prior delivered baseline of the sampled packet.
  pub prior_delivered: u64,
  /// Measurement interval in microseconds (`max(send_elapsed, ack_elapsed)`).
  pub interval_us: u64,
  /// Send-side elapsed time in microseconds.
  pub send_elapsed_us: u64,
  /// ACK-side elapsed time in microseconds.
  pub ack_elapsed_us: u64,
  /// Whether the sample was collected while application-limited.
  pub is_app_limited: bool,
  /// Whether the sample contains a valid measurement.
  pub valid: bool,
}

#[inline]
const fn seq_gt(a: u32, b: u32) -> bool {
  (a.wrapping_sub(b) as i32) > 0
}

/// ACK-compression-immune BBRv3 delivery rate estimator without heap allocation.
#[derive(Clone, Copy, Debug)]
pub struct DeliveryRateEstimator {
  delivered: u64,
  delivered_ns: u64,
  first_sent_ns: u64,
  app_limited_seq: u32,
  largest_acked_seq: u32,
  last_sent_seq: u32,
  is_app_limited: bool,
  has_largest_acked: bool,
  has_sent: bool,
}

impl Default for DeliveryRateEstimator {
  fn default() -> Self {
    Self::new()
  }
}

impl DeliveryRateEstimator {
  /// Creates a fresh delivery-rate estimator.
  #[must_use]
  pub const fn new() -> Self {
    Self {
      delivered: 0,
      delivered_ns: 0,
      first_sent_ns: 0,
      app_limited_seq: 0,
      largest_acked_seq: 0,
      last_sent_seq: 0,
      is_app_limited: false,
      has_largest_acked: false,
      has_sent: false,
    }
  }

  /// Total delivered bytes accumulated across acknowledged packets.
  #[must_use]
  #[inline]
  pub const fn delivered(&self) -> u64 {
    self.delivered
  }

  /// True while the path is application-limited until `largest_acked` passes `app_limited_seq`.
  #[must_use]
  #[inline]
  pub const fn is_app_limited(&self) -> bool {
    self.is_app_limited
  }

  /// Marks or clears application-limited flight starting after the latest sent seq.
  #[inline]
  pub const fn set_app_limited(&mut self, app_limited: bool) {
    self.is_app_limited = app_limited;
    if app_limited {
      self.app_limited_seq = self.last_sent_seq;
    }
  }

  /// Captures connection delivery baselines onto the packet right as it leaves the sender.
  #[inline]
  pub fn on_packet_sent(&mut self, seq: u32, sent_ns: u64, inflight_zero: bool) -> PktRateState {
    if inflight_zero || !self.has_sent {
      self.first_sent_ns = sent_ns;
      self.delivered_ns = sent_ns;
      self.has_sent = true;
    }
    self.last_sent_seq = seq;
    let first_sent_delta_us =
      (sent_ns.saturating_sub(self.first_sent_ns) / 1_000).min(u64::from(u32::MAX)) as u32;
    let delivered_delta_us =
      (sent_ns.saturating_sub(self.delivered_ns) / 1_000).min(u64::from(u32::MAX)) as u32;
    PktRateState {
      delivered: self.delivered,
      first_sent_delta_us,
      delivered_delta_us,
      app_limited: self.is_app_limited,
    }
  }

  /// Advances `delivered` and updates `rs` from the newest-sent packet acknowledged in this batch.
  #[inline]
  pub fn on_packet_acked(
    &mut self,
    pkt: AckedPktRate,
    ack_now_ns: u64,
    rs: &mut RateSample,
  ) {
    self.delivered = self.delivered.saturating_add(pkt.size);
    self.delivered_ns = ack_now_ns;

    if !rs.valid
      || pkt.pkt_state.delivered > rs.prior_delivered
      || (pkt.pkt_state.delivered == rs.prior_delivered
        && u64::from(pkt.pkt_state.first_sent_delta_us) >= rs.send_elapsed_us)
    {
      rs.prior_delivered = pkt.pkt_state.delivered;
      rs.is_app_limited = pkt.pkt_state.app_limited;
      rs.send_elapsed_us = u64::from(pkt.pkt_state.first_sent_delta_us);
      let pkt_deliv_ns =
        pkt.sent_ns.saturating_sub(u64::from(pkt.pkt_state.delivered_delta_us) * 1_000);
      rs.ack_elapsed_us = ack_now_ns.saturating_sub(pkt_deliv_ns) / 1_000;
      rs.valid = true;
      self.first_sent_ns = self.first_sent_ns.max(pkt.sent_ns);
    }

    if !self.has_largest_acked || seq_gt(pkt.seq, self.largest_acked_seq) {
      self.largest_acked_seq = pkt.seq;
      self.has_largest_acked = true;
    }
  }

  /// Finalizes `rs.delivery_rate` across `max(send_elapsed, ack_elapsed)`.
  #[inline]
  pub fn finalize_sample(&mut self, rs: &mut RateSample) {
    if self.is_app_limited
      && self.has_largest_acked
      && seq_gt(self.largest_acked_seq, self.app_limited_seq)
    {
      self.is_app_limited = false;
    }
    if !rs.valid {
      return;
    }
    rs.delivered = self.delivered.saturating_sub(rs.prior_delivered);
    rs.interval_us = rs.send_elapsed_us.max(rs.ack_elapsed_us);
    if rs.interval_us > 0 && rs.delivered > 0 {
      rs.delivery_rate = mul_div(rs.delivered, 1_000_000, rs.interval_us);
    } else {
      rs.delivery_rate = 0;
    }
  }

  /// Resets anchor timestamps after a path-wide timeout.
  #[inline]
  pub const fn on_timeout(&mut self, now_ns: u64) {
    self.first_sent_ns = now_ns;
    self.delivered_ns = now_ns;
    self.is_app_limited = false;
    self.has_sent = true;
  }
}
