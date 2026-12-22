//! RFC 9002 loss detection, RTT estimation and RFC 9438 CUBIC congestion
//! control, plus a token-bucket pacer.
//!
//! The connection keeps one [`LossSpace`] per packet number space. A sent packet
//! remembers the frames it carried so a loss can requeue exactly those frames;
//! ACK processing updates the RTT sample, retires acknowledged packets and
//! declares losses by both the packet and the time threshold. Congestion control
//! lives here too, so the send path asks one object both "may I send?" and "what
//! must I resend?".

use std::{
  collections::BTreeMap,
  mem::take,
  time::{Duration, Instant},
};

use crate::{
  frame::{AckRange, Frame},
  packet::{SPACE_CNT, SPACE_DATA},
};

/// Datagram size congestion control assumes when sizing windows.
pub const MAX_DATAGRAM: u64 = 1200;

/// Initial congestion window with a 1200-byte datagram (RFC 9002 §7.2).
pub const INIT_CWND: u64 = 12_000;
/// RFC 9002 §7.2 floor of the initial window for a larger datagram size.
const INIT_CWND_FLOOR: u64 = 14_720;

/// Packet threshold after which a missing packet is declared lost.
pub const PACKET_THRESHOLD: u64 = 3;

/// Timer granularity below which no RTT variance is trusted.
pub const GRANULARITY: Duration = Duration::from_millis(1);

/// CUBIC growth constant.
const CUBIC_C: f64 = 0.4;

/// CUBIC multiplicative decrease factor.
const CUBIC_BETA: f64 = 0.7;

/// Pacing gain above the congestion window rate.
const PACING_GAIN: f64 = 1.25;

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
    out
  }

  /// Records a sent packet in the PTO base cache.
  #[inline]
  fn on_sent(&mut self, pkt: &SentPacket) {
    if pkt.ack_eliciting {
      self.latest = Some((pkt.time, pkt.pn));
    }
  }

  /// Removes `pn`, invalidating the PTO cache when it was the newest packet.
  fn remove(&mut self, pn: u64) -> Option<SentPacket> {
    let pkt = self.sent.remove(&pn)?;
    if self.latest.is_some_and(|(_, latest)| latest == pn) {
      self.latest = None;
    }
    Some(pkt)
  }

  /// Recomputes the PTO cache after removing its newest packet.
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
  /// Incorporates a new sample, subtracting the peer's ACK delay after the
  /// handshake is confirmed.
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
    // RFC 9002 §5.3 limits the reported delay to the peer's maximum and
    // subtracts it only when the result stays above the minimum RTT.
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
  pub fn srtt(&self) -> Duration {
    if self.has_sample {
      self.smoothed
    } else {
      GRANULARITY
    }
  }

  /// Probe timeout base for one space.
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

/// Pacer that smooths bursts while the congestion window is small.
pub struct Pacer {
  /// Available byte credit.
  token: f64,
  /// Last refill time.
  last: Instant,
  /// Refill rate in bytes per second.
  rate: f64,
}

impl Pacer {
  /// Creates a pacer that starts with one initial window of credit.
  pub fn new(now: Instant) -> Self {
    Self {
      token: INIT_CWND as f64,
      last: now,
      rate: f64::INFINITY,
    }
  }

  /// Sets the pacing rate from the congestion window and RTT.
  pub fn update(&mut self, cwnd: u64, srtt: Duration) {
    let secs = srtt.as_secs_f64().max(0.001);
    self.rate = (cwnd as f64 / secs) * PACING_GAIN;
  }

  /// Refills credit up to one congestion window.
  fn refill(&mut self, now: Instant, cwnd: u64) {
    let elapsed = now.duration_since(self.last).as_secs_f64();
    self.token = (self.token + elapsed * self.rate).min(cwnd as f64);
    self.last = now;
  }

  /// Whether `bytes` may be released now.
  pub fn allow(&mut self, now: Instant, cwnd: u64, byte: u64) -> bool {
    self.refill(now, cwnd);
    self.token >= byte as f64 || self.token >= cwnd as f64 / 2.0
  }

  /// Records that `bytes` left the pacer.
  pub fn on_sent(&mut self, now: Instant, cwnd: u64, byte: u64) {
    self.refill(now, cwnd);
    self.token -= byte as f64;
  }

  /// Time at which the pacer will have credit for another datagram.
  ///
  /// [`Self::allow`] also releases when the credit reaches half the congestion
  /// window, so the deadline tracks that threshold instead of waiting for the
  /// token to turn positive. A token between the two would otherwise block a
  /// send without arming any timer.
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

/// One CUBIC epoch.
#[derive(Default)]
struct CubicEpoch {
  /// Start of the epoch.
  start: Option<Instant>,
  /// Window immediately before the last reduction, in segments.
  w_max: f64,
  /// Time the cubic function needs to return to `w_max`.
  k: f64,
}

/// CUBIC congestion controller.
pub struct Cubic {
  /// Congestion window in bytes.
  pub cwnd: u64,
  /// Slow-start threshold in bytes.
  pub ssthresh: u64,
  /// Time the last reduction happened; ACKs before it do not grow the window.
  pub recovery_start: Option<Instant>,
  /// Largest datagram on this path, in bytes. Window arithmetic uses it as the
  /// segment size, so a path with large datagrams never drops below two of
  /// them.
  max_datagram: u64,
  /// Current epoch.
  epoch: CubicEpoch,
}

impl Default for Cubic {
  fn default() -> Self {
    Self::new()
  }
}

impl Cubic {
  /// Creates a controller at the RFC 9002 initial window.
  pub fn new() -> Self {
    Self {
      cwnd: INIT_CWND,
      ssthresh: u64::MAX,
      recovery_start: None,
      max_datagram: MAX_DATAGRAM,
      epoch: CubicEpoch::default(),
    }
  }

  /// Whether a packet sent at `sent_at` still falls inside fast recovery.
  ///
  /// RFC 9002 §7.3 compares the send time of the acknowledged packet with
  /// `recovery_start`, not the current time.
  #[inline]
  pub fn in_recovery(&self, sent_at: Instant) -> bool {
    self.recovery_start.is_some_and(|start| sent_at <= start)
  }

  /// Grows the window for `acked` acknowledged bytes.
  pub fn on_ack(&mut self, sent_at: Instant, acked: u64) {
    if self.in_recovery(sent_at) {
      return;
    }
    if self.cwnd < self.ssthresh {
      self.cwnd += acked;
      return;
    }
    let mss = self.max_datagram as f64;
    let cwnd_seg = self.cwnd as f64 / mss;
    let epoch = &mut self.epoch;
    let start = *epoch.start.get_or_insert(sent_at);
    if epoch.k == 0.0 && epoch.w_max > cwnd_seg {
      epoch.k = ((epoch.w_max - cwnd_seg) / CUBIC_C).cbrt();
    }
    let t = sent_at.duration_since(start).as_secs_f64();
    let target_seg = epoch.w_max + CUBIC_C * (t - epoch.k).powi(3);
    let target = target_seg * mss;
    let inc = if target > self.cwnd as f64 {
      ((target - self.cwnd as f64) * acked as f64 / self.cwnd as f64) as u64
    } else {
      // Reno-friendly region keeps the window moving when CUBIC is below its
      // previous maximum.
      (acked * self.max_datagram) / self.cwnd.max(self.max_datagram)
    };
    self.cwnd += inc.max(1);
  }

  /// Applies a multiplicative decrease.
  pub fn on_congestion(&mut self, now: Instant) {
    if self.in_recovery(now) {
      return;
    }
    let mss = self.max_datagram as f64;
    let cwnd_seg = self.cwnd as f64 / mss;
    self.epoch.w_max = self.epoch.w_max.max(cwnd_seg);
    self.epoch.start = None;
    self.epoch.k = 0.0;
    let reduced = ((self.cwnd as f64) * CUBIC_BETA) as u64;
    self.cwnd = reduced.max(2 * self.max_datagram);
    self.ssthresh = self.cwnd;
    self.recovery_start = Some(now);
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

/// Loss detection state of all packet number spaces.
pub struct Recovery {
  /// RTT estimator.
  pub rtt: Rtt,
  /// Congestion controller.
  pub cubic: Cubic,
  /// Pacing state.
  pub pacer: Pacer,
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

/// Space whose PTO fired and the frames of its oldest ack-eliciting packet.
type ProbeOutcome = (Option<usize>, Vec<(usize, Frame)>);

impl Recovery {
  /// Creates empty recovery state.
  pub fn new(now: Instant, max_ack_delay: Duration) -> Self {
    Self {
      rtt: Rtt::default(),
      cubic: Cubic::new(),
      pacer: Pacer::new(now),
      inflight_byte: 0,
      pto_count: 0,
      space: Default::default(),
      max_ack_delay,
      handshake_confirmed: false,
    }
  }

  /// Records a packet the congestion controller now counts in flight.
  pub fn on_sent(&mut self, now: Instant, space: usize, packet: SentPacket) {
    if packet.in_flight {
      self.inflight_byte += packet.size;
      self.pacer.on_sent(now, self.cubic.cwnd, packet.size);
      self.pacer.update(self.cubic.cwnd, self.rtt.srtt());
    }
    self.space[space].on_sent(&packet);
    self.space[space].sent.insert(packet.pn, packet);
  }

  /// Resizes the initial congestion window for a path whose largest datagram
  /// is `max_datagram`.
  ///
  /// RFC 9002 §7.2 derives the initial window from the maximum datagram size,
  /// so a path that negotiated datagrams above the default 1200 bytes must not
  /// start with a window too small to carry even one of them.
  pub fn set_max_datagram(&mut self, max_datagram: u64) {
    self.cubic.max_datagram = max_datagram;
    self.cubic.cwnd = (max_datagram * 10).min((max_datagram * 2).max(INIT_CWND_FLOOR));
  }

  /// Whether the congestion window and pacer allow another datagram.
  pub fn send_allowed(&mut self, now: Instant, byte: u64) -> bool {
    if self.inflight_byte + byte > self.cubic.cwnd {
      return false;
    }
    self.pacer.allow(now, self.cubic.cwnd, byte)
  }

  /// Processes an ACK frame, returning frames of packets newly declared lost.
  pub fn on_ack(
    &mut self,
    now: Instant,
    space: usize,
    range_li: &[AckRange],
    ack_delay: Duration,
  ) -> AckOutcome {
    let largest = range_li.iter().map(|r| r.largest).max();
    let Some(largest) = largest else {
      return AckOutcome {
        acked: Vec::new(),
        lost: Vec::new(),
      };
    };
    let mut acked_byte = 0_u64;
    let mut acked_frame = Vec::new();
    let mut sample: Option<(u64, Instant)> = None;
    let mut newly_acked = false;
    {
      let loss = &mut self.space[space];
      for range in range_li {
        // Walk only the packets actually in flight, so a forged ACK covering a
        // huge range costs nothing.
        loss.removed.clear();
        loss.removed.extend(
          loss
            .sent
            .range(range.smallest..=range.largest)
            .map(|(pn, _)| *pn),
        );
        for idx in 0..loss.removed.len() {
          let pn = loss.removed[idx];
          let Some(pkt) = loss.remove(pn) else {
            continue;
          };
          newly_acked = true;
          if pkt.in_flight {
            acked_byte += pkt.size;
            self.inflight_byte -= pkt.size;
          }
          if pkt.ack_eliciting && sample.is_none_or(|(best, _)| pn > best) {
            sample = Some((pn, pkt.time));
          }
          acked_frame.extend(pkt.frame_li);
        }
      }
      loss.refresh_latest();
      loss.largest_acked = Some(loss.largest_acked.map_or(largest, |old| old.max(largest)));
    }
    if let Some((_, sent_at)) = sample {
      let latest = now.saturating_duration_since(sent_at);
      let delay = if self.handshake_confirmed {
        ack_delay
      } else {
        Duration::ZERO
      };
      self.rtt.on_sample(latest, delay, self.max_ack_delay);
    }
    if newly_acked {
      self.pto_count = 0;
      // The growth is credited with the bytes actually acknowledged, and the
      // CUBIC check compares the acknowledged packet's send time with the
      // recovery start as RFC 9002 §7.3 requires.
      let sent_at = sample.map_or(now, |(_, sent_at)| sent_at);
      self.cubic.on_ack(sent_at, acked_byte);
      self.pacer.update(self.cubic.cwnd, self.rtt.srtt());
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
    // RFC 9002 section 6.1.2 floors the time threshold at the timer
    // granularity; without it a loopback RTT would declare packets lost a few
    // microseconds after they leave.
    let mut threshold = (self.rtt.srtt().max(self.rtt.latest) * 9 / 8).max(GRANULARITY);
    if space == SPACE_DATA {
      // A peer may legitimately hold an acknowledgement for up to its maximum
      // ACK delay; declaring the packet lost before that window closes would
      // only multiply retransmissions.
      threshold += self.max_ack_delay;
    }
    let lost_before = now.checked_sub(threshold);
    let mut loss_time = None;
    let mut lost_pkt: Option<Instant> = None;
    {
      let loss = &mut self.space[space];
      loss.removed.clear();
      // Only packets older than the largest acknowledged one can be lost.
      // Treating a packet at or above it as lost makes an in-flight packet
      // look missing and arms a spurious loss timer (RFC 9002 §6.1).
      for (pn, pkt) in loss.sent.range(..largest_acked) {
        let packet_lost = *pn + PACKET_THRESHOLD <= largest_acked;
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
        if let Some(pkt) = loss.remove(loss.removed[idx]) {
          if pkt.in_flight {
            self.inflight_byte -= pkt.size;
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
      // RFC 9002 §7.3: recovery starts at the send time of the newest lost
      // packet, and a later loss inside the same window does not reduce twice.
      self.cubic.on_congestion(sent_at);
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

  /// Replays the oldest ack-eliciting packet of the earliest armed PTO space.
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
  pub fn pto_time(&self, space: usize) -> Option<Instant> {
    let loss = &self.space[space];
    // RFC 9002 §6.2.1 bases the probe on the latest ack-eliciting packet.
    let (time, _) = loss.latest?;
    let include_ack = space == SPACE_DATA && self.handshake_confirmed;
    let base = self.rtt.pto(self.max_ack_delay, include_ack);
    let backoff = 1_u32 << self.pto_count.min(16);
    Some(time + base * backoff)
  }

  /// Earliest timer this connection needs to wake for.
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
    if let Some(time) = self.pacer.deadline(now, self.cubic.cwnd, byte) {
      earliest = Some(earliest.map_or(time, |old| old.min(time)));
    }
    earliest
  }

  /// Forgets every packet of `space` after its keys are discarded.
  pub fn discard_space(&mut self, space: usize) -> Vec<Frame> {
    let mut in_flight = 0_u64;
    for pkt in self.space[space].sent.values() {
      if pkt.in_flight {
        in_flight += pkt.size;
      }
    }
    self.inflight_byte -= in_flight;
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
  ///
  /// RFC 9000 §9.4 requires the sender to forget the old path's congestion and
  /// RTT state; bytes still in flight are dropped with it, because their
  /// acknowledgement no longer says anything about the new path. Their
  /// retransmittable frames are returned so the caller can replay them on the
  /// new path instead of silently losing data.
  ///
  /// The path MTU is not congestion state: keep it so the fresh window and MSS
  /// still match the datagram size negotiated for this path.
  pub fn reset_path(&mut self, now: Instant) -> Vec<(usize, Frame)> {
    let max_datagram = self.cubic.max_datagram;
    self.rtt = Rtt::default();
    self.cubic = Cubic::new();
    self.set_max_datagram(max_datagram);
    self.pacer = Pacer::new(now);
    self.inflight_byte = 0;
    self.pto_count = 0;
    let mut frame_li = Vec::new();
    for (space, loss) in self.space.iter_mut().enumerate() {
      frame_li.extend(loss.discard().into_iter().map(|frame| (space, frame)));
    }
    frame_li
  }
}

#[cfg(test)]
#[path = "../tests/unit/recovery.rs"]
mod test;
