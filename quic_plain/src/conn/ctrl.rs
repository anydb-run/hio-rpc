//! O(1) deduplicating control-frame queue for `ConnState`.

use std::collections::VecDeque;

use hio_quic_core::frame::{Dir, Frame};
use ihash::HashSet;

use super::{ConnState, TxScratch};

/// Priority-bucketed, deduplicated control-frame queue with O(1) enqueue/update.
///
/// Connection-level and stream-level flow-control updates (`HandshakeDone`,
/// `MaxData`, `MaxStreams`, `MaxStreamData`) stay isolated from lower-priority
/// reset/stop/blocked traffic and always emit first without linear scanning.
#[derive(Default)]
pub(crate) struct CtrlQueue {
  pub(crate) handshake_done: bool,
  pub(crate) max_data: Option<u64>,
  pub(crate) max_streams_bidi: Option<u64>,
  pub(crate) max_stream_data_q: VecDeque<u64>,
  pub(crate) reset_stream_q: VecDeque<(u64, u64, u64)>,
  pub(crate) stop_sending_q: VecDeque<(u64, u64)>,
  pub(crate) stop_sending_set: HashSet<u64>,
  pub(crate) data_blocked: Option<u64>,
  pub(crate) streams_blocked_bidi: Option<u64>,
  pub(crate) stream_data_blocked_q: VecDeque<u64>,
  pub(crate) misc_q: VecDeque<Frame>,
}

impl CtrlQueue {
  /// Returns `true` when no control frames are waiting for transmission.
  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    !self.handshake_done
      && self.max_data.is_none()
      && self.max_streams_bidi.is_none()
      && self.max_stream_data_q.is_empty()
      && self.reset_stream_q.is_empty()
      && self.stop_sending_q.is_empty()
      && self.data_blocked.is_none()
      && self.streams_blocked_bidi.is_none()
      && self.stream_data_blocked_q.is_empty()
      && self.misc_q.is_empty()
  }

  /// Returns the number of queued control entries in O(1).
  #[inline]
  pub(crate) fn len(&self) -> usize {
    usize::from(self.handshake_done)
      + usize::from(self.max_data.is_some())
      + usize::from(self.max_streams_bidi.is_some())
      + self.max_stream_data_q.len()
      + self.reset_stream_q.len()
      + self.stop_sending_q.len()
      + usize::from(self.data_blocked.is_some())
      + usize::from(self.streams_blocked_bidi.is_some())
      + self.stream_data_blocked_q.len()
      + self.misc_q.len()
  }

  /// Drops all queued control frames (used on connection close/reset).
  pub(crate) fn clear(&mut self) {
    self.handshake_done = false;
    self.max_data = None;
    self.max_streams_bidi = None;
    self.max_stream_data_q.clear();
    self.reset_stream_q.clear();
    self.stop_sending_q.clear();
    self.stop_sending_set.clear();
    self.data_blocked = None;
    self.streams_blocked_bidi = None;
    self.stream_data_blocked_q.clear();
    self.misc_q.clear();
  }
}

impl ConnState {
  /// Enqueues a control frame in O(1), keeping only the latest state per key.
  pub(crate) fn push_ctrl_dedup(&mut self, frame: Frame) {
    match frame {
      Frame::MaxData(max) => {
        if self.ctrl.max_data.is_none_or(|old| max > old) {
          self.ctrl.max_data = Some(max);
        }
      }
      Frame::MaxStreamData { id, max } => {
        if let Some(st) = self.stream_map.get_mut(&id) {
          match st.pending_max_stream_data {
            Some(old) if old >= max => {}
            Some(_) => st.pending_max_stream_data = Some(max),
            None => {
              st.pending_max_stream_data = Some(max);
              self.ctrl.max_stream_data_q.push_back(id);
            }
          }
        }
      }
      Frame::MaxStreams { dir, max } => {
        if dir == Dir::Bidi && self.ctrl.max_streams_bidi.is_none_or(|old| max > old) {
          self.ctrl.max_streams_bidi = Some(max);
        }
      }
      Frame::HandshakeDone => {
        self.ctrl.handshake_done = true;
      }
      Frame::DataBlocked(limit) => {
        self.ctrl.data_blocked = Some(limit);
      }
      Frame::StreamDataBlocked { id, limit } => {
        if let Some(st) = self.stream_map.get_mut(&id)
          && st.pending_stream_blocked.replace(limit).is_none()
        {
          self.ctrl.stream_data_blocked_q.push_back(id);
        }
      }
      Frame::StreamsBlocked { dir, limit } => {
        if dir == Dir::Bidi {
          self.ctrl.streams_blocked_bidi = Some(limit);
        } else {
          self
            .ctrl
            .misc_q
            .push_back(Frame::StreamsBlocked { dir, limit });
        }
      }
      Frame::ResetStream {
        id,
        code,
        final_size,
      } => {
        if let Some(st) = self.stream_map.get_mut(&id)
          && !st.ctrl_reset_queued
        {
          st.ctrl_reset_queued = true;
          self.ctrl.reset_stream_q.push_back((id, code, final_size));
        }
      }
      Frame::StopSending { id, code } => {
        if self.ctrl.stop_sending_set.insert(id) {
          self.ctrl.stop_sending_q.push_back((id, code));
        }
      }
      other => self.ctrl.misc_q.push_back(other),
    }
  }

  /// Packs priority-ordered control frames directly from [`CtrlQueue`] in O(1) per frame.
  pub(crate) fn pack_ctrl_frames(
    &mut self,
    cap: usize,
    scratch: &mut TxScratch,
    ack_eliciting: &mut bool,
  ) {
    if self.ctrl.handshake_done {
      match try_pack_ctrl_frame(&Frame::HandshakeDone, cap, scratch, ack_eliciting) {
        PackStep::Packed => self.ctrl.handshake_done = false,
        PackStep::PackedFull => {
          self.ctrl.handshake_done = false;
          return;
        }
        PackStep::Deferred => return,
      }
    }
    if let Some(max) = self.ctrl.max_data {
      match try_pack_ctrl_frame(&Frame::MaxData(max), cap, scratch, ack_eliciting) {
        PackStep::Packed => self.ctrl.max_data = None,
        PackStep::PackedFull => {
          self.ctrl.max_data = None;
          return;
        }
        PackStep::Deferred => return,
      }
    }
    if let Some(max) = self.ctrl.max_streams_bidi {
      match try_pack_ctrl_frame(
        &Frame::MaxStreams {
          dir: Dir::Bidi,
          max,
        },
        cap,
        scratch,
        ack_eliciting,
      ) {
        PackStep::Packed => self.ctrl.max_streams_bidi = None,
        PackStep::PackedFull => {
          self.ctrl.max_streams_bidi = None;
          return;
        }
        PackStep::Deferred => return,
      }
    }
    while let Some(id) = self.ctrl.max_stream_data_q.front().copied() {
      let max = self
        .stream_map
        .get(&id)
        .filter(|st| !st.recv.stop_sent && st.recv.reset.is_none())
        .and_then(|st| st.pending_max_stream_data);
      let Some(max) = max else {
        self.ctrl.max_stream_data_q.pop_front();
        if let Some(st) = self.stream_map.get_mut(&id) {
          st.pending_max_stream_data = None;
        }
        continue;
      };
      match try_pack_ctrl_frame(
        &Frame::MaxStreamData { id, max },
        cap,
        scratch,
        ack_eliciting,
      ) {
        PackStep::Packed => {
          self.ctrl.max_stream_data_q.pop_front();
          if let Some(st) = self.stream_map.get_mut(&id) {
            st.pending_max_stream_data = None;
          }
        }
        PackStep::PackedFull => {
          self.ctrl.max_stream_data_q.pop_front();
          if let Some(st) = self.stream_map.get_mut(&id) {
            st.pending_max_stream_data = None;
          }
          return;
        }
        PackStep::Deferred => return,
      }
    }
    while let Some((id, code, final_size)) = self.ctrl.reset_stream_q.front().copied() {
      if self.stream_map.get(&id).is_some_and(|st| st.reset_acked) {
        self.ctrl.reset_stream_q.pop_front();
        if let Some(st) = self.stream_map.get_mut(&id) {
          st.ctrl_reset_queued = false;
        }
        continue;
      }
      match try_pack_ctrl_frame(
        &Frame::ResetStream {
          id,
          code,
          final_size,
        },
        cap,
        scratch,
        ack_eliciting,
      ) {
        PackStep::Packed => {
          self.ctrl.reset_stream_q.pop_front();
          if let Some(st) = self.stream_map.get_mut(&id) {
            st.ctrl_reset_queued = false;
          }
        }
        PackStep::PackedFull => {
          self.ctrl.reset_stream_q.pop_front();
          if let Some(st) = self.stream_map.get_mut(&id) {
            st.ctrl_reset_queued = false;
          }
          return;
        }
        PackStep::Deferred => return,
      }
    }
    while let Some((id, code)) = self.ctrl.stop_sending_q.front().copied() {
      match try_pack_ctrl_frame(
        &Frame::StopSending { id, code },
        cap,
        scratch,
        ack_eliciting,
      ) {
        PackStep::Packed => {
          self.ctrl.stop_sending_q.pop_front();
          self.ctrl.stop_sending_set.remove(&id);
        }
        PackStep::PackedFull => {
          self.ctrl.stop_sending_q.pop_front();
          self.ctrl.stop_sending_set.remove(&id);
          return;
        }
        PackStep::Deferred => return,
      }
    }
    if let Some(limit) = self.ctrl.data_blocked {
      match try_pack_ctrl_frame(&Frame::DataBlocked(limit), cap, scratch, ack_eliciting) {
        PackStep::Packed => self.ctrl.data_blocked = None,
        PackStep::PackedFull => {
          self.ctrl.data_blocked = None;
          return;
        }
        PackStep::Deferred => return,
      }
    }
    if let Some(limit) = self.ctrl.streams_blocked_bidi {
      match try_pack_ctrl_frame(
        &Frame::StreamsBlocked {
          dir: Dir::Bidi,
          limit,
        },
        cap,
        scratch,
        ack_eliciting,
      ) {
        PackStep::Packed => self.ctrl.streams_blocked_bidi = None,
        PackStep::PackedFull => {
          self.ctrl.streams_blocked_bidi = None;
          return;
        }
        PackStep::Deferred => return,
      }
    }
    while let Some(id) = self.ctrl.stream_data_blocked_q.front().copied() {
      let limit = self
        .stream_map
        .get(&id)
        .filter(|st| st.send.reset.is_none())
        .and_then(|st| st.pending_stream_blocked);
      let Some(limit) = limit else {
        self.ctrl.stream_data_blocked_q.pop_front();
        if let Some(st) = self.stream_map.get_mut(&id) {
          st.pending_stream_blocked = None;
        }
        continue;
      };
      match try_pack_ctrl_frame(
        &Frame::StreamDataBlocked { id, limit },
        cap,
        scratch,
        ack_eliciting,
      ) {
        PackStep::Packed => {
          self.ctrl.stream_data_blocked_q.pop_front();
          if let Some(st) = self.stream_map.get_mut(&id) {
            st.pending_stream_blocked = None;
          }
        }
        PackStep::PackedFull => {
          self.ctrl.stream_data_blocked_q.pop_front();
          if let Some(st) = self.stream_map.get_mut(&id) {
            st.pending_stream_blocked = None;
          }
          return;
        }
        PackStep::Deferred => return,
      }
    }
    while let Some(frame) = self.ctrl.misc_q.front() {
      match try_pack_ctrl_frame(frame, cap, scratch, ack_eliciting) {
        PackStep::Packed => {
          self.ctrl.misc_q.pop_front();
        }
        PackStep::PackedFull => {
          self.ctrl.misc_q.pop_front();
          return;
        }
        PackStep::Deferred => return,
      }
    }
  }
}

#[derive(Clone, Copy)]
enum PackStep {
  Packed,
  PackedFull,
  Deferred,
}

fn try_pack_ctrl_frame(
  frame: &Frame,
  cap: usize,
  scratch: &mut TxScratch,
  ack_eliciting: &mut bool,
) -> PackStep {
  let room = cap.saturating_sub(scratch.payload.len());
  if room == 0 {
    return PackStep::Deferred;
  }
  scratch.ctrl_tmp.clear();
  frame.encode(&mut scratch.ctrl_tmp);
  let full = if scratch.ctrl_tmp.len() > room {
    if !scratch.payload.is_empty() {
      return PackStep::Deferred;
    }
    true
  } else {
    false
  };
  scratch.payload.extend_from_slice(&scratch.ctrl_tmp);
  if frame.ack_eliciting() {
    *ack_eliciting = true;
  }
  if frame.retransmittable() {
    scratch.record.push(frame.clone());
  }
  if full {
    PackStep::PackedFull
  } else {
    PackStep::Packed
  }
}
