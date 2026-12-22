//! Path validation and its diagnostics.

use super::*;
use crate::dcid::fill_random;

impl Conn {
  /// Resets recovery for a new path and replays its in-flight frames.
  ///
  /// Probes clone frames from the packets the reset just discarded; replaying
  /// the originals through `retry_li` covers them without duplicates.
  fn reset_recovery(&mut self, now: Instant) {
    let frame_li = self.recovery.reset_path(now);
    for queue in &mut self.probe_li {
      queue.clear();
    }
    for (space, frame) in frame_li {
      if let Some(frame) = self.materialize(space, frame) {
        self.retry_li[space].push_back(frame);
      }
    }
  }

  /// Marks the peer address validated and resets the path's congestion state.
  pub(super) fn validate_path(&mut self, addr: SocketAddr, now: Instant) {
    self.peer_addr = addr;
    self.anti.validated = true;
    self.stat.validated = true;
    self.path.challenge = None;
    self.stat.path_validated += 1;
    // RFC 9000 §9.4: a validated new path starts with fresh congestion and RTT
    // state, because the old path's measurements say nothing about it. Frames
    // of the abandoned path are replayed on the new one instead of vanishing.
    self.reset_recovery(now);
  }

  /// Halves the datagram size after the socket rejected one as too large.
  ///
  /// Returns `false` once the size would fall below [`MIN_MAX_UDP`], so the
  /// caller closes the connection instead of retrying a size no path can carry.
  /// The congestion window is resized for the new MTU before the path reset,
  /// because the reset preserves the value it finds.
  pub(crate) fn shrink_path(&mut self, now: Instant) -> bool {
    let floor = MIN_MAX_UDP as usize;
    if self.max_dgram <= floor {
      return false;
    }
    let next = (self.max_dgram / 2).max(floor);
    self.max_dgram = next;
    self.recovery.set_max_datagram(next as u64);
    self.reset_recovery(now);
    true
  }

  /// Challenge token of the pending path validation.
  #[cfg(any(test, feature = "test-support"))]
  pub fn challenge_token(&self) -> Option<[u8; 8]> {
    self.path.challenge.as_ref().map(|(_, token, _)| *token)
  }

  /// Queues a path-validation frame unless the reply queue already holds
  /// [`PATH_REPLY_MAX`] entries.
  ///
  /// Dropping the newest frame under overload keeps the queue bounded: a lost
  /// PATH_RESPONSE only makes the peer retry with a fresh token, and a dropped
  /// local challenge leaves that address unvalidated until the peer challenges
  /// again.
  pub(super) fn queue_path(&mut self, addr: SocketAddr, frame: Frame) -> bool {
    if self.path_reply.len() >= PATH_REPLY_MAX {
      return false;
    }
    self.path_reply.push_back((addr, frame));
    true
  }

  /// Starts validating a new peer address.
  pub(super) fn start_path_challenge(&mut self, addr: SocketAddr, now: Instant) -> Result<()> {
    if addr == self.peer_addr {
      return Ok(());
    }
    if let Some((pending, ..)) = &self.path.challenge
      && *pending == addr
    {
      return Ok(());
    }
    let mut token = [0_u8; 8];
    fill_random(&mut token)?;
    // Queue before recording the challenge so the pending state and the queued
    // frame always agree; a full queue leaves no address awaiting a frame that
    // was never sent.
    if !self.queue_path(addr, Frame::PathChallenge(token)) {
      return Ok(());
    }
    self.path.challenge = Some((addr, token, now));
    Ok(())
  }

  /// Completes path validation when a challenge is echoed back.
  pub(super) fn on_path_response(&mut self, from: SocketAddr, data: &[u8; 8], now: Instant) {
    let Some((addr, token, _)) = &self.path.challenge else {
      return;
    };
    if *addr == from && token == data {
      self.validate_path(from, now);
    }
  }
}
