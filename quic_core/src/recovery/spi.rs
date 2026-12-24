//! Zero-allocation `!Send` congestion control SPI, static `CcEngine` dispatch, and `PathTelemetry`.

use std::time::{Duration, Instant};

use super::{
  core_state::{AckSample, LossSample},
  cubic::IntraDcCubic,
  highspeed::WanHighspeed,
  rate::RateSample,
  smooth::BulkSmooth,
};

/// Congestion control strategy selected for a QUIC path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CcMode {
  /// Low-CPU RFC 9438 CUBIC + HyStart++ for trusted intra-DC networks.
  #[default]
  IntraDcCubic,
  /// Delay-gradient & random-loss-decoupled BBRv3/Vivace/trTCM for WAN foreground traffic.
  WanHighspeed,
  /// RFC 6817 LEDBAT++ yielding controller for background compaction and repair traffic.
  BulkSmooth,
}

/// Zero-overhead read-only congestion and RTT snapshot exposed to multi-path RPC schedulers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathTelemetry {
  /// Smoothed RTT in microseconds (`0` before first sample).
  pub srtt_us: u32,
  /// Minimum observed RTT in microseconds (`0` before first sample).
  pub min_rtt_us: u32,
  /// Estimated path bandwidth in bits per second.
  pub bw_bps: u64,
  /// Remaining congestion window capacity in bytes (`cwnd.saturating_sub(inflight)`).
  pub cwnd_avail: u64,
  /// Bytes currently in flight on this path.
  pub inflight_byte: u64,
  /// Smoothed packet loss rate in parts per million.
  pub loss_ppm: u32,
}

/// Zero-allocation `!Send` congestion control service provider interface.
pub trait CongestionSpi {
  /// Records an in-flight packet transmission of `bytes` at `now`.
  fn on_sent(&mut self, now: Instant, bytes: u64, app_limited: bool);

  /// Updates window and pacing upon acknowledgement of `acked_bytes` sent at `sent_at`.
  fn on_ack(&mut self, now: Instant, sent_at: Instant, acked_bytes: u64, rtt: Duration, ecn: bool);

  /// Updates window and recovery state upon declaring `lost_bytes` sent at `sent_at` lost.
  fn on_loss(&mut self, now: Instant, sent_at: Instant, lost_bytes: u64);

  /// Current congestion window in bytes.
  fn cwnd(&self) -> u64;

  /// Current in-flight bytes tracked by the congestion controller.
  fn inflight(&self) -> u64;

  /// Available congestion window headroom in bytes.
  fn cwnd_avail(&self) -> u64;

  /// Current pacing rate in bits per second (`0` if unpaced).
  fn pacing_rate_bps(&self) -> u64;

  /// Current estimated delivery rate in bits per second.
  fn delivery_rate_bps(&self) -> u64;

  /// Current smoothed loss rate in parts per million.
  fn loss_ppm(&self) -> u32;

  /// Returns `true` when both `cwnd` and pacer allow sending `bytes` at `now`.
  fn can_send(&mut self, now: Instant, bytes: u64) -> bool;

  /// Earliest pacing wakeup deadline for `bytes` if currently pace-limited.
  fn pacing_deadline(&self, now: Instant, bytes: u64) -> Option<Instant>;

  /// Returns `true` when a packet sent at `sent_at` belongs to an active recovery epoch.
  fn in_recovery(&self, sent_at: Instant) -> bool;
}

/// Static zero-overhead congestion controller dispatch enum (no `Box<dyn>`).
#[derive(Clone, Debug)]
pub enum CcEngine {
  /// Intra-datacenter RFC 9438 CUBIC + HyStart++.
  IntraDcCubic(IntraDcCubic),
  /// Cross-DC / WAN highspeed BBRv3/Vivace/trTCM foreground controller.
  WanHighspeed(WanHighspeed),
  /// Background yielding LEDBAT++ controller for bulk/repair planes.
  BulkSmooth(BulkSmooth),
}

impl CcEngine {
  /// Constructs a [`CcEngine`] for `mode` anchored at `now`.
  #[must_use]
  pub fn new(mode: CcMode, now: Instant) -> Self {
    match mode {
      CcMode::IntraDcCubic => Self::IntraDcCubic(IntraDcCubic::new(now)),
      CcMode::WanHighspeed => Self::WanHighspeed(WanHighspeed::new(now)),
      CcMode::BulkSmooth => Self::BulkSmooth(BulkSmooth::new(now)),
    }
  }

  /// Returns the active [`CcMode`].
  #[must_use]
  #[inline]
  pub const fn mode(&self) -> CcMode {
    match self {
      Self::IntraDcCubic(_) => CcMode::IntraDcCubic,
      Self::WanHighspeed(_) => CcMode::WanHighspeed,
      Self::BulkSmooth(_) => CcMode::BulkSmooth,
    }
  }

  /// Updates maximum datagram size and RFC 9002 initial congestion window.
  pub fn set_max_datagram(&mut self, max_datagram: u64) {
    match self {
      Self::IntraDcCubic(c) => c.set_max_datagram(max_datagram),
      Self::WanHighspeed(c) => c.set_max_datagram(max_datagram),
      Self::BulkSmooth(c) => c.set_max_datagram(max_datagram),
    }
  }

  /// Returns the configured maximum datagram size in bytes.
  #[must_use]
  #[inline]
  pub const fn max_datagram(&self) -> u64 {
    match self {
      Self::IntraDcCubic(c) => c.core.max_datagram,
      Self::WanHighspeed(c) => c.core.max_datagram,
      Self::BulkSmooth(c) => c.core.max_datagram,
    }
  }

  /// Processes an ACK sample together with an exact [`RateSample`].
  pub fn on_ack_rate(&mut self, sample: &AckSample, rate: Option<RateSample>, app_limited: bool) {
    match self {
      Self::IntraDcCubic(c) => c.on_ack_rate(sample, rate),
      Self::WanHighspeed(c) => c.on_ack_rate(sample, rate, app_limited),
      Self::BulkSmooth(c) => c.on_ack_rate(sample, rate),
    }
  }

  /// Processes a loss sample with optional repeat-retransmission signal.
  pub fn on_loss_detail(&mut self, sample: &LossSample, repeat_loss: bool) {
    match self {
      Self::IntraDcCubic(c) => c.on_loss_sample(sample),
      Self::WanHighspeed(c) => c.on_loss_sample(sample, repeat_loss),
      Self::BulkSmooth(c) => c.on_loss_sample(sample),
    }
  }

  /// Handles an ECN Congestion Experienced signal.
  pub fn on_ecn_ce(&mut self, now: Instant) {
    match self {
      Self::IntraDcCubic(c) => c.on_ecn_ce(now),
      Self::WanHighspeed(c) => c.on_ecn_ce(now),
      Self::BulkSmooth(c) => c.on_ecn_ce(now),
    }
  }

  /// Adjusts `inflight` when a packet space is discarded.
  pub(crate) fn on_space_discard(&mut self, discarded_bytes: u64) {
    match self {
      Self::IntraDcCubic(c) => c.core.inflight = c.core.inflight.saturating_sub(discarded_bytes),
      Self::WanHighspeed(c) => c.core.inflight = c.core.inflight.saturating_sub(discarded_bytes),
      Self::BulkSmooth(c) => c.core.inflight = c.core.inflight.saturating_sub(discarded_bytes),
    }
  }

  /// Resets congestion state for a newly validated path.
  pub fn reset(&mut self, now: Instant) {
    match self {
      Self::IntraDcCubic(c) => c.reset(now),
      Self::WanHighspeed(c) => c.reset(now),
      Self::BulkSmooth(c) => c.reset(now),
    }
  }
}

impl CongestionSpi for CcEngine {
  #[inline]
  fn on_sent(&mut self, now: Instant, bytes: u64, app_limited: bool) {
    match self {
      Self::IntraDcCubic(c) => c.on_sent(now, bytes, app_limited),
      Self::WanHighspeed(c) => c.on_sent(now, bytes, app_limited),
      Self::BulkSmooth(c) => c.on_sent(now, bytes, app_limited),
    }
  }

  #[inline]
  fn on_ack(&mut self, now: Instant, sent_at: Instant, acked_bytes: u64, rtt: Duration, ecn: bool) {
    match self {
      Self::IntraDcCubic(c) => c.on_ack(now, sent_at, acked_bytes, rtt, ecn),
      Self::WanHighspeed(c) => c.on_ack(now, sent_at, acked_bytes, rtt, ecn),
      Self::BulkSmooth(c) => c.on_ack(now, sent_at, acked_bytes, rtt, ecn),
    }
  }

  #[inline]
  fn on_loss(&mut self, now: Instant, sent_at: Instant, lost_bytes: u64) {
    match self {
      Self::IntraDcCubic(c) => c.on_loss(now, sent_at, lost_bytes),
      Self::WanHighspeed(c) => c.on_loss(now, sent_at, lost_bytes),
      Self::BulkSmooth(c) => c.on_loss(now, sent_at, lost_bytes),
    }
  }

  #[inline]
  fn cwnd(&self) -> u64 {
    match self {
      Self::IntraDcCubic(c) => c.cwnd(),
      Self::WanHighspeed(c) => c.cwnd(),
      Self::BulkSmooth(c) => c.cwnd(),
    }
  }

  #[inline]
  fn inflight(&self) -> u64 {
    match self {
      Self::IntraDcCubic(c) => c.inflight(),
      Self::WanHighspeed(c) => c.inflight(),
      Self::BulkSmooth(c) => c.inflight(),
    }
  }

  #[inline]
  fn cwnd_avail(&self) -> u64 {
    match self {
      Self::IntraDcCubic(c) => c.cwnd_avail(),
      Self::WanHighspeed(c) => c.cwnd_avail(),
      Self::BulkSmooth(c) => c.cwnd_avail(),
    }
  }

  #[inline]
  fn pacing_rate_bps(&self) -> u64 {
    match self {
      Self::IntraDcCubic(c) => c.pacing_rate_bps(),
      Self::WanHighspeed(c) => c.pacing_rate_bps(),
      Self::BulkSmooth(c) => c.pacing_rate_bps(),
    }
  }

  #[inline]
  fn delivery_rate_bps(&self) -> u64 {
    match self {
      Self::IntraDcCubic(c) => c.delivery_rate_bps(),
      Self::WanHighspeed(c) => c.delivery_rate_bps(),
      Self::BulkSmooth(c) => c.delivery_rate_bps(),
    }
  }

  #[inline]
  fn loss_ppm(&self) -> u32 {
    match self {
      Self::IntraDcCubic(c) => c.loss_ppm(),
      Self::WanHighspeed(c) => c.loss_ppm(),
      Self::BulkSmooth(c) => c.loss_ppm(),
    }
  }

  #[inline]
  fn can_send(&mut self, now: Instant, bytes: u64) -> bool {
    match self {
      Self::IntraDcCubic(c) => c.can_send(now, bytes),
      Self::WanHighspeed(c) => c.can_send(now, bytes),
      Self::BulkSmooth(c) => c.can_send(now, bytes),
    }
  }

  #[inline]
  fn pacing_deadline(&self, now: Instant, bytes: u64) -> Option<Instant> {
    match self {
      Self::IntraDcCubic(c) => c.pacing_deadline(now, bytes),
      Self::WanHighspeed(c) => c.pacing_deadline(now, bytes),
      Self::BulkSmooth(c) => c.pacing_deadline(now, bytes),
    }
  }

  #[inline]
  fn in_recovery(&self, sent_at: Instant) -> bool {
    match self {
      Self::IntraDcCubic(c) => c.in_recovery(sent_at),
      Self::WanHighspeed(c) => c.in_recovery(sent_at),
      Self::BulkSmooth(c) => c.in_recovery(sent_at),
    }
  }
}
