//! RFC 9002 loss detection, RTT estimation, and pluggable [`CcEngine`] congestion control.

mod core_state;
mod cubic;
mod highspeed;
mod rate;
mod smooth;
mod spi;

use std::{
  collections::BTreeMap,
  mem::take,
  time::{Duration, Instant},
};

pub use core_state::{
  AckSample, CcConfig, CcPhase, CoreState, HighspeedTuning, LossSample, MSS_BYTE,
};
pub use cubic::{INIT_CWND, IntraDcCubic, MAX_DATAGRAM, Pacer, advance_cwnd_inc};
pub use highspeed::WanHighspeed;
use ihash::HashMap;
pub use rate::{
  AckedPktRate, DeliveryRateEstimator, MinMax, MinMaxSample, PktRateState, RateSample,
  byte_per_sec, micro, mul_div, mul_div_ns, mul_div_ppm,
};
pub use smooth::BulkSmooth;
pub use spi::{CcEngine, CcMode, CongestionSpi, PathTelemetry};

use crate::{
  frame::{AckRange, Frame},
  packet::{SPACE_CNT, SPACE_DATA},
};

/// Packet threshold after which a missing packet is declared lost.
pub const PACKET_THRESHOLD: u64 = 3;
/// Timer granularity below which no RTT variance is trusted.
pub const GRANULARITY: Duration = Duration::from_millis(1);

/// A packet that was sent and is waiting for an acknowledgement.
pub struct SentPacket {
  /// Packet number.
  pub pn: u64,
  /// Send time.
  pub time: Instant,
  /// Bytes the packet occupied on the wire.
  pub size: u64,
  /// Whether the packet requires an acknowledgement.
  pub ack_eliciting: bool,
  /// Whether the packet counts against the congestion window.
  pub in_flight: bool,
  /// Frames to replay if the packet is lost.
  pub frame_li: Vec<Frame>,
}

type PktRateMeta = (u32, PktRateState);

/// Per-space sent-packet bookkeeping.
#[derive(Default)]
pub struct LossSpace {
  /// Packets awaiting acknowledgement, keyed by packet number.
  pub sent: BTreeMap<u64, SentPacket>,
  /// Largest packet number the peer acknowledged.
  pub largest_acked: Option<u64>,
  /// Earliest time a packet may cross the time threshold.
  pub loss_time: Option<Instant>,
  /// Newest ack-eliciting packet, cached so the PTO never rescans the map.
  latest: Option<(Instant, u64)>,
  /// Reused packet-number buffer for removals.
  removed: Vec<u64>,
  /// Per-packet delivery rate snapshots keyed by packet number.
  rate_meta: HashMap<u64, PktRateMeta>,
}

impl LossSpace {
  /// Drops every packet, returning its retransmittable frames.
  pub fn discard(&mut self) -> Vec<Frame> {
    let mut out = Vec::new();
    for (_, pkt) in take(&mut self.sent) {
      out.extend(pkt.frame_li);
    }
    self.largest_acked = None;
    self.loss_time = None;
    self.latest = None;
    self.removed.clear();
    self.rate_meta.clear();
    out
  }

  /// Returns `true` when an ack-eliciting packet is currently cached for PTO.
  #[must_use]
  #[inline]
  pub const fn has_latest(&self) -> bool {
    self.latest.is_some()
  }

  #[inline]
  fn on_sent(&mut self, pkt: &SentPacket, rate: Option<PktRateMeta>) {
    if pkt.ack_eliciting {
      self.latest = Some((pkt.time, pkt.pn));
    }
    if let Some(meta) = rate {
      self.rate_meta.insert(pkt.pn, meta);
    }
  }

  fn remove(&mut self, pn: u64) -> Option<(SentPacket, Option<PktRateMeta>)> {
    let pkt = self.sent.remove(&pn)?;
    let rate = self.rate_meta.remove(&pn);
    if self.latest.is_some_and(|(_, latest)| latest == pn) {
      self.latest = None;
    }
    Some((pkt, rate))
  }

  fn refresh_latest(&mut self) {
    if self.latest.is_none() {
      self.latest = self
        .sent
        .values()
        .rev()
        .find(|pkt| pkt.ack_eliciting)
        .map(|pkt| (pkt.time, pkt.pn));
    }
  }
}

/// Smoothed round-trip time estimator (RFC 9002 §5).
#[derive(Debug, Clone)]
pub struct Rtt {
  /// Most recent sample.
  pub latest: Duration,
  /// Smoothed RTT.
  pub smoothed: Duration,
  /// Mean deviation.
  pub var: Duration,
  /// Smallest observed RTT.
  pub min: Duration,
  /// Whether any sample has been taken.
  pub has_sample: bool,
}

impl Default for Rtt {
  fn default() -> Self {
    Self {
      latest: Duration::ZERO,
      smoothed: Duration::ZERO,
      var: Duration::ZERO,
      min: Duration::MAX,
      has_sample: false,
    }
  }
}

impl Rtt {
  /// Incorporates a new sample, subtracting the peer's ACK delay after handshake confirmation.
  pub fn on_sample(&mut self, latest: Duration, ack_delay: Duration, max_ack_delay: Duration) {
    self.latest = latest;
    if !self.has_sample {
      self.has_sample = true;
      self.min = latest;
      self.smoothed = latest;
      self.var = latest / 2;
      return;
    }
    self.min = self.min.min(latest);
    let ack_delay = ack_delay.min(max_ack_delay);
    let adjusted = if latest > ack_delay.saturating_add(self.min) {
      latest - ack_delay
    } else {
      latest
    };
    let diff = self.smoothed.abs_diff(adjusted);
    self.var = (self.var * 3 + diff) / 4;
    self.smoothed = (self.smoothed * 7 + adjusted) / 8;
  }

  /// Smoothed RTT, or the timer granularity before the first sample.
  #[inline]
  #[must_use]
  pub fn srtt(&self) -> Duration {
    if self.has_sample {
      self.smoothed
    } else {
      GRANULARITY
    }
  }

  /// Probe timeout base for one space.
  #[must_use]
  pub fn pto(&self, max_ack_delay: Duration, include_ack_delay: bool) -> Duration {
    let var = (self.var * 4).max(GRANULARITY);
    let base = self.srtt() + var;
    if include_ack_delay {
      base + max_ack_delay
    } else {
      base
    }
  }
}

/// Frames returned by a timer expiry.
pub struct LossOutcome {
  /// Lost or probed frames, tagged with their packet number space.
  pub frame_li: Vec<(usize, Frame)>,
  /// Space whose PTO fired, if a probe is needed instead of loss replay.
  pub probe_space: Option<usize>,
}

/// Frames an acknowledgement retired or declared lost.
pub struct AckOutcome {
  /// Frames of newly acknowledged packets.
  pub acked: Vec<Frame>,
  /// Frames of packets declared lost.
  pub lost: Vec<Frame>,
}

type ProbeOutcome = (Option<usize>, Vec<(usize, Frame)>);

/// Loss detection and congestion control state across all packet number spaces.
pub struct Recovery {
  /// RTT estimator.
  pub rtt: Rtt,
  /// Active congestion control engine.
  pub engine: CcEngine,
  /// Delivery rate estimator for ACK-compression-immune throughput samples.
  rate_est: DeliveryRateEstimator,
  base: Instant,
  pkt_seq: u32,
  /// Bytes currently in flight.
  pub inflight_byte: u64,
  /// Consecutive probe timeouts.
  pub pto_count: u32,
  /// Per-space sent packets.
  pub space: [LossSpace; SPACE_CNT],
  /// Peer's maximum ACK delay.
  pub max_ack_delay: Duration,
  /// Whether the handshake is confirmed, which enables ACK delay subtraction.
  pub handshake_confirmed: bool,
}

impl Recovery {
  /// Creates empty recovery state using the default intra-DC CUBIC controller.
  #[must_use]
  pub fn new(now: Instant, max_ack_delay: Duration) -> Self {
    Self::new_with_mode(now, max_ack_delay, CcMode::IntraDcCubic)
  }

  /// Creates empty recovery state configured with `mode`.
  #[must_use]
  pub fn new_with_mode(now: Instant, max_ack_delay: Duration, mode: CcMode) -> Self {
    Self {
      rtt: Rtt::default(),
      engine: CcEngine::new(mode, now),
      rate_est: DeliveryRateEstimator::new(),
      base: now,
      pkt_seq: 0,
      inflight_byte: 0,
      pto_count: 0,
      space: Default::default(),
      max_ack_delay,
      handshake_confirmed: false,
    }
  }

  /// Returns current congestion window in bytes.
  #[must_use]
  #[inline]
  pub fn cwnd(&self) -> u64 {
    self.engine.cwnd()
  }

  /// Returns configured maximum datagram size in bytes.
  #[must_use]
  #[inline]
  pub const fn max_datagram(&self) -> u64 {
    self.engine.max_datagram()
  }

  /// Returns a zero-overhead read-only path telemetry snapshot.
  #[must_use]
  pub fn telemetry(&self) -> PathTelemetry {
    let srtt_us = if self.rtt.has_sample {
      u32::try_from(micro(self.rtt.srtt())).unwrap_or(u32::MAX)
    } else {
      0
    };
    let min_rtt_us = if self.rtt.has_sample {
      u32::try_from(micro(self.rtt.min)).unwrap_or(u32::MAX)
    } else {
      0
    };
    let bw_bps = self
      .engine
      .delivery_rate_bps()
      .max(self.engine.pacing_rate_bps());
    PathTelemetry {
      srtt_us,
      min_rtt_us,
      bw_bps,
      cwnd_avail: self.engine.cwnd_avail(),
      inflight_byte: self.inflight_byte,
      loss_ppm: self.engine.loss_ppm(),
    }
  }

  /// Marks the transport as application-limited when no further queued bytes await pacing.
  #[inline]
  pub fn set_app_limited(&mut self, app_limited: bool) {
    self.rate_est.set_app_limited(app_limited);
  }

  #[inline]
  fn rel_ns(&self, now: Instant) -> u64 {
    rate::nano(now.saturating_duration_since(self.base))
  }

  /// Records a sent packet and updates congestion flight and delivery rate baselines.
  pub fn on_sent(&mut self, now: Instant, space: usize, packet: SentPacket) {
    let rate_meta = if packet.in_flight {
      let inflight_zero = self.inflight_byte == 0;
      let seq = self.pkt_seq;
      self.pkt_seq = self.pkt_seq.wrapping_add(1);
      let sent_ns = self.rel_ns(now);
      let state = self.rate_est.on_packet_sent(seq, sent_ns, inflight_zero);
      self.inflight_byte = self.inflight_byte.saturating_add(packet.size);
      self
        .engine
        .on_sent(now, packet.size, self.rate_est.is_app_limited());
      Some((seq, state))
    } else {
      None
    };
    self.space[space].on_sent(&packet, rate_meta);
    self.space[space].sent.insert(packet.pn, packet);
  }

  /// Resizes the initial congestion window for a path whose largest datagram is `max_datagram`.
  pub fn set_max_datagram(&mut self, max_datagram: u64) {
    self.engine.set_max_datagram(max_datagram);
  }

  /// Whether the congestion window and pacer allow another datagram of `byte` bytes.
  pub fn send_allowed(&mut self, now: Instant, byte: u64) -> bool {
    self.engine.can_send(now, byte)
  }

  /// Processes an ACK frame without ECN marks.
  pub fn on_ack(
    &mut self,
    now: Instant,
    space: usize,
    range_li: &[AckRange],
    ack_delay: Duration,
  ) -> AckOutcome {
    self.on_ack_with_ecn(now, space, range_li, ack_delay, 0)
  }

  /// Processes an ACK frame with optional ECN-CE mark count.
  pub fn on_ack_with_ecn(
    &mut self,
    now: Instant,
    space: usize,
    range_li: &[AckRange],
    ack_delay: Duration,
    ecn_ce_cnt: u64,
  ) -> AckOutcome {
    let largest = range_li.iter().map(|r| r.largest).max();
    let Some(largest) = largest else {
      return AckOutcome {
        acked: Vec::new(),
        lost: Vec::new(),
      };
    };
    let prev_largest = self.space[space].largest_acked;
    let mut acked_byte = 0_u64;
    let mut acked_frame = Vec::new();
    let mut largest_sent_at: Option<Instant> = None;
    let mut any_ack_eliciting = false;
    let mut latest_ae: Option<(u64, Instant)> = None;
    let mut newly_acked = false;
    let mut rate_sample = RateSample::default();
    let ack_now_ns = self.rel_ns(now);
    {
      let loss = &mut self.space[space];
      for range in range_li {
        loss.removed.clear();
        loss.removed.extend(
          loss
            .sent
            .range(range.smallest..=range.largest)
            .map(|(pn, _)| *pn),
        );
        for idx in 0..loss.removed.len() {
          let pn = loss.removed[idx];
          let Some((pkt, rate_meta)) = loss.remove(pn) else {
            continue;
          };
          newly_acked = true;
          if pn == largest {
            largest_sent_at = Some(pkt.time);
          }
          if pkt.in_flight {
            acked_byte = acked_byte.saturating_add(pkt.size);
            self.inflight_byte = self.inflight_byte.saturating_sub(pkt.size);
            if let Some((seq, pkt_state)) = rate_meta {
              let sent_ns = rate::nano(pkt.time.saturating_duration_since(self.base));
              self.rate_est.on_packet_acked(
                AckedPktRate {
                  seq,
                  size: pkt.size,
                  sent_ns,
                  pkt_state,
                },
                ack_now_ns,
                &mut rate_sample,
              );
            }
          }
          if pkt.ack_eliciting {
            any_ack_eliciting = true;
            if latest_ae.is_none_or(|(best, _)| pn > best) {
              latest_ae = Some((pn, pkt.time));
            }
          }
          acked_frame.extend(pkt.frame_li);
        }
      }
      loss.refresh_latest();
      loss.largest_acked = Some(loss.largest_acked.map_or(largest, |old| old.max(largest)));
    }
    let delay = if self.handshake_confirmed {
      ack_delay
    } else {
      Duration::ZERO
    };
    // RFC 9002 §5.1: sample RTT only when the largest acknowledged packet is newly
    // acknowledged and at least one newly acknowledged packet is ack-eliciting.
    let rtt_sample = if prev_largest.is_none_or(|old| largest > old) && any_ack_eliciting {
      largest_sent_at.map(|sent_at| now.saturating_duration_since(sent_at))
    } else {
      None
    };
    if let Some(latest) = rtt_sample {
      self.rtt.on_sample(latest, delay, self.max_ack_delay);
    }
    if newly_acked {
      self.pto_count = 0;
      self.rate_est.finalize_sample(&mut rate_sample);
      let sent_at = largest_sent_at
        .or_else(|| latest_ae.map(|(_, t)| t))
        .unwrap_or(now);
      let ack_sample = AckSample {
        now,
        sent_at,
        acked_byte,
        rtt: rtt_sample.unwrap_or(Duration::ZERO),
        ack_delay: delay,
        delivered: self.rate_est.delivered(),
        delivered_time: now,
      };
      self.engine.on_ack_rate(
        &ack_sample,
        rate_sample.valid.then_some(rate_sample),
        self.rate_est.is_app_limited(),
      );
      if ecn_ce_cnt > 0 {
        self.engine.on_ecn_ce(now);
      }
    }
    let lost = self.detect_lost(now, space);
    AckOutcome {
      acked: acked_frame,
      lost,
    }
  }

  /// Declares packets lost in `space` by packet and time threshold.
  pub fn detect_lost(&mut self, now: Instant, space: usize) -> Vec<Frame> {
    let mut lost = Vec::new();
    let Some(largest_acked) = self.space[space].largest_acked else {
      return lost;
    };
    let mut threshold = (self.rtt.srtt().max(self.rtt.latest) * 9 / 8).max(GRANULARITY);
    if space == SPACE_DATA {
      threshold += self.max_ack_delay;
    }
    let lost_before = now.checked_sub(threshold);
    let mut loss_time = None;
    let mut lost_pkt: Option<Instant> = None;
    let mut lost_bytes = 0_u64;
    {
      let loss = &mut self.space[space];
      loss.removed.clear();
      for (pn, pkt) in loss.sent.range(..largest_acked) {
        let packet_lost = *pn <= largest_acked.saturating_sub(PACKET_THRESHOLD);
        let time_lost = lost_before.is_some_and(|before| pkt.time <= before);
        if packet_lost || time_lost {
          loss.removed.push(*pn);
        } else if loss_time.is_none_or(|time| pkt.time + threshold < time) {
          loss_time = Some(pkt.time + threshold);
        }
      }
    }
    {
      let loss = &mut self.space[space];
      for idx in 0..loss.removed.len() {
        if let Some((pkt, _)) = loss.remove(loss.removed[idx]) {
          if pkt.in_flight {
            self.inflight_byte = self.inflight_byte.saturating_sub(pkt.size);
            lost_bytes = lost_bytes.saturating_add(pkt.size);
          }
          if pkt.ack_eliciting {
            lost_pkt = Some(lost_pkt.map_or(pkt.time, |time| time.max(pkt.time)));
          }
          lost.extend(pkt.frame_li);
        }
      }
      loss.refresh_latest();
    }
    self.space[space].loss_time = loss_time;
    if let Some(sent_at) = lost_pkt {
      self.engine.on_loss_detail(
        &LossSample {
          now,
          sent_at,
          lost_byte: lost_bytes,
          persistent: false,
        },
        false,
      );
    }
    lost
  }

  /// Runs every space's loss timer, returning frames to replay with their space.
  pub fn on_loss_timeout(&mut self, now: Instant) -> LossOutcome {
    let mut frame_li = Vec::new();
    let mut loss_fired = false;
    for space in 0..SPACE_CNT {
      if self.space[space].loss_time.is_some_and(|time| time <= now) {
        loss_fired = true;
        frame_li.extend(
          self
            .detect_lost(now, space)
            .into_iter()
            .map(|frame| (space, frame)),
        );
      }
    }
    if loss_fired {
      return LossOutcome {
        frame_li,
        probe_space: None,
      };
    }
    let (probe_space, frame_li) = self.probe(now);
    LossOutcome {
      frame_li,
      probe_space,
    }
  }

  fn probe(&mut self, now: Instant) -> ProbeOutcome {
    let mut best: Option<(Instant, usize)> = None;
    for space in 0..SPACE_CNT {
      if let Some(time) = self.pto_time(space)
        && best.is_none_or(|(earliest, _)| time < earliest)
      {
        best = Some((time, space));
      }
    }
    let Some((time, space)) = best else {
      return (None, Vec::new());
    };
    if time > now {
      return (None, Vec::new());
    }
    self.pto_count = self.pto_count.saturating_add(1);
    let loss = &self.space[space];
    let Some((_, pkt)) = loss.sent.iter().find(|(_, pkt)| pkt.ack_eliciting) else {
      return (Some(space), Vec::new());
    };
    let frame_li = pkt
      .frame_li
      .iter()
      .cloned()
      .map(|frame| (space, frame))
      .collect();
    (Some(space), frame_li)
  }

  /// PTO deadline of `space`, including exponential backoff.
  #[must_use]
  pub fn pto_time(&self, space: usize) -> Option<Instant> {
    let loss = &self.space[space];
    let (time, _) = loss.latest?;
    let include_ack = space == SPACE_DATA && self.handshake_confirmed;
    let base = self.rtt.pto(self.max_ack_delay, include_ack);
    let backoff = 1_u32 << self.pto_count.min(16);
    Some(time + base * backoff)
  }

  /// Earliest timer this connection needs to wake for.
  #[must_use]
  pub fn next_timeout(&self, now: Instant, byte: u64) -> Option<Instant> {
    let mut earliest: Option<Instant> = None;
    for space in 0..SPACE_CNT {
      for time in [self.space[space].loss_time, self.pto_time(space)]
        .into_iter()
        .flatten()
      {
        earliest = Some(earliest.map_or(time, |old| old.min(time)));
      }
    }
    if let Some(time) = self.engine.pacing_deadline(now, byte) {
      earliest = Some(earliest.map_or(time, |old| old.min(time)));
    }
    earliest
  }

  /// Forgets every packet of `space` after its keys are discarded.
  pub fn discard_space(&mut self, space: usize) -> Vec<Frame> {
    let mut in_flight = 0_u64;
    for pkt in self.space[space].sent.values() {
      if pkt.in_flight {
        in_flight = in_flight.saturating_add(pkt.size);
      }
    }
    self.inflight_byte = self.inflight_byte.saturating_sub(in_flight);
    self.engine.on_space_discard(in_flight);
    self.pto_count = 0;
    self.space[space].discard()
  }

  /// Marks the handshake confirmed, enabling ACK delay subtraction.
  #[inline]
  pub fn confirm_handshake(&mut self) {
    self.handshake_confirmed = true;
    self.pto_count = 0;
  }

  /// Resets congestion control and RTT estimation for a newly validated path.
  pub fn reset_path(&mut self, now: Instant) -> Vec<(usize, Frame)> {
    self.rtt = Rtt::default();
    self.engine.reset(now);
    self.rate_est = DeliveryRateEstimator::new();
    self.base = now;
    self.pkt_seq = 0;
    self.inflight_byte = 0;
    self.pto_count = 0;
    let mut frame_li = Vec::new();
    for (space, loss) in self.space.iter_mut().enumerate() {
      frame_li.extend(loss.discard().into_iter().map(|frame| (space, frame)));
    }
    frame_li
  }
}
