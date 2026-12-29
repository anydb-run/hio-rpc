//! Receive path for plaintext QUIC connections: ACK tracking, loss/ACK
//! dispatch, bounded stream reassembly, and flow-control frame handling.

use std::{
  collections::BTreeSet,
  net::SocketAddr,
  time::{Duration, Instant},
};

use hio_quic_core::{
  error::Error,
  frame::{self, AckRange, Dir, Frame, FrameRef},
  packet::{KEY_PHASE_BIT, SPACE_DATA},
  stream::MAX_SEND_BUF,
  varint::Reader,
};

use super::{
  CloseKind, ConnPhase, ConnState, MAX_ACK_RANGES, MAX_RECV_PN_SPAN, MAX_RECV_PN_TRACK, StreamEntry,
};

/// Builds descending contiguous `AckRange` entries capped at `max_ranges`.
pub(crate) fn build_ack_ranges(set: &BTreeSet<u64>, max_ranges: usize) -> Vec<AckRange> {
  let mut out = Vec::new();
  let mut it = set.iter().rev().copied();
  let Some(first) = it.next() else {
    return out;
  };
  let mut smallest = first;
  let mut largest = first;
  for pn in it {
    if pn + 1 == smallest {
      smallest = pn;
      continue;
    }
    out.push(AckRange { smallest, largest });
    if out.len() >= max_ranges {
      return out;
    }
    smallest = pn;
    largest = pn;
  }
  out.push(AckRange { smallest, largest });
  out
}

/// Parsed metadata for an incoming 1-RTT short-header packet.
pub(crate) struct ShortPkt<'a> {
  pub(crate) now: Instant,
  pub(crate) first: u8,
  pub(crate) pn: u64,
  pub(crate) payload: &'a [u8],
  pub(crate) from: SocketAddr,
  pub(crate) endpoint_draining: bool,
}

/// Decoded incoming `STREAM` frame with connection receive context.
struct StreamFrameIn<'a> {
  now: Instant,
  id: u64,
  offset: u64,
  fin: bool,
  data: &'a [u8],
  endpoint_draining: bool,
}

/// Caps queued drain-triggered `STOP_SENDING` frames so a single draining peer
/// burst cannot grow `ctrl_li` without bound or starve existing in-flight streams.
const MAX_DRAIN_STOP_QUEUE: usize = 64;

impl ConnState {
  /// Updates `largest_recv[space]` for packet-number decoding and returns
  /// `(out_of_order, is_new_largest)` without mutating `recv_pn` or `ack_base`.
  fn note_recv_pn(&mut self, space: usize, pn: u64) -> (bool, bool) {
    let prev = self.largest_recv[space];
    match prev {
      Some(max_pn) if pn > max_pn => {
        self.largest_recv[space] = Some(pn);
        (pn > max_pn + 1, true)
      }
      Some(max_pn) => (pn < max_pn, false),
      None => {
        self.largest_recv[space] = Some(pn);
        (false, true)
      }
    }
  }

  /// Records an ack-eliciting packet number into the bounded `recv_pn` window
  /// and advances `ack_base` when it becomes the highest ack-eliciting packet.
  fn record_ack_eliciting_pn(&mut self, space: usize, pn: u64, now: Instant, is_new_largest: bool) {
    let set = &mut self.recv_pn[space];
    if is_new_largest || set.last().is_none_or(|&last| pn > last) {
      self.ack_base[space] = now;
    }
    set.insert(pn);
    if let Some(largest) = self.largest_recv[space] {
      let floor = largest.saturating_sub(MAX_RECV_PN_SPAN);
      while let Some(&first) = set.first() {
        if first < floor || set.len() > MAX_RECV_PN_TRACK {
          set.pop_first();
        } else {
          break;
        }
      }
    }
  }

  /// Processes one authenticated 1-RTT short-header packet.
  pub(crate) fn on_short_packet(&mut self, pkt: ShortPkt<'_>) {
    let ShortPkt {
      now,
      first,
      pn,
      payload,
      from,
      endpoint_draining,
    } = pkt;
    self.last_activity = now;
    self.peer_addr = from;
    if self.phase == ConnPhase::Closing {
      // Reply at most once per 10 ms to avoid close-packet reflection storms.
      if self
        .last_close_sent
        .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(10))
      {
        self.close_sent = false;
      }
      return;
    }
    if self.phase == ConnPhase::Closed {
      return;
    }
    if self.is_server && !self.recovery.handshake_confirmed {
      self.recovery.confirm_handshake();
    }
    if endpoint_draining {
      self.local_draining = true;
    }
    if !self.is_server && first & KEY_PHASE_BIT != 0 {
      self.peer_draining = true;
    }

    let (out_of_order, is_new_largest) = self.note_recv_pn(SPACE_DATA, pn);
    let mut ack_eliciting = false;
    let mut rd = Reader::new(payload);
    while rd.remaining() > 0 {
      let fr = match frame::decode_ref(&mut rd) {
        Ok(fr) => fr,
        Err(err) => {
          self.close_with_error(&err, now, true);
          return;
        }
      };
      match fr {
        FrameRef::Owned(Frame::Padding) => {}
        FrameRef::Owned(Frame::Ping) => ack_eliciting = true,
        FrameRef::Owned(Frame::HandshakeDone) => {
          ack_eliciting = true;
          self.recovery.confirm_handshake();
        }
        FrameRef::Owned(Frame::Ack { delay, range_li }) => {
          let delay_dur = Duration::from_micros(delay.saturating_mul(8));
          if !self.on_ack_frame(now, SPACE_DATA, &range_li, delay_dur) {
            return;
          }
        }
        FrameRef::Stream {
          id,
          offset,
          fin,
          data,
        } => {
          ack_eliciting = true;
          if !self.on_stream_frame(StreamFrameIn {
            now,
            id,
            offset,
            fin,
            data,
            endpoint_draining,
          }) {
            return;
          }
        }
        FrameRef::Owned(Frame::MaxData(max)) => {
          ack_eliciting = true;
          if max > self.conn_send_max {
            self.conn_send_max = max;
            self.conn_blocked_at = None;
            while let Some(id) = self.conn_blocked_streams.pop_front() {
              let wake = self.stream_map.get_mut(&id).is_some_and(|st| {
                st.send.queued = false;
                st.send_waker.wake();
                st.send.has_new() && st.send.sent_off < st.send.max_data
              });
              if wake {
                self.queue_send(id);
              }
            }
          }
        }
        FrameRef::Owned(Frame::MaxStreamData { id, max }) => {
          ack_eliciting = true;
          let wake = self.stream_map.get_mut(&id).is_some_and(|st| {
            if max > st.send.max_data {
              st.send.max_data = max;
              st.send.blocked_at = None;
              st.send_waker.wake();
              st.send.has_new()
            } else {
              false
            }
          });
          if wake {
            self.queue_send(id);
          }
        }
        FrameRef::Owned(Frame::ResetStream {
          id,
          code,
          final_size,
        }) => {
          ack_eliciting = true;
          if !self.on_reset_stream(now, id, code, final_size) {
            return;
          }
        }
        FrameRef::Owned(Frame::StopSending { id, code }) => {
          ack_eliciting = true;
          self.on_stop_sending(id, code);
        }
        FrameRef::Owned(
          Frame::DataBlocked(_) | Frame::StreamDataBlocked { .. } | Frame::StreamsBlocked { .. },
        ) => {
          ack_eliciting = true;
        }
        FrameRef::Owned(Frame::MaxStreams { dir, max }) => {
          ack_eliciting = true;
          if dir == Dir::Bidi && max > self.peer_max_streams_bidi {
            self.peer_max_streams_bidi = max;
            self.streams_blocked_at = None;
          }
        }
        FrameRef::Owned(Frame::ConnectionClose { .. }) => {
          self.close_with_kind(CloseKind::Closed, now, false);
          return;
        }
        _ => {
          ack_eliciting = true;
        }
      }
    }

    if ack_eliciting {
      self.record_ack_eliciting_pn(SPACE_DATA, pn, now, is_new_largest);
      self.ack_pending[SPACE_DATA] = true;
      self.ack_eliciting_since_ack[SPACE_DATA] =
        self.ack_eliciting_since_ack[SPACE_DATA].saturating_add(1);
      if out_of_order || self.ack_eliciting_since_ack[SPACE_DATA] >= 2 {
        self.ack_deadline = Some(now);
      } else {
        self
          .ack_deadline
          .get_or_insert(now + self.cfg.max_ack_delay);
      }
    }
  }

  /// Processes an ACK frame, retiring acknowledged data and requeuing lost frames.
  fn on_ack_frame(
    &mut self,
    now: Instant,
    space: usize,
    range_li: &[AckRange],
    delay: Duration,
  ) -> bool {
    if range_li
      .iter()
      .map(|r| r.largest)
      .max()
      .is_some_and(|largest| largest >= self.next_pn[space])
    {
      self.close_with_error(&Error::Protocol("ACK for a packet never sent"), now, true);
      return false;
    }
    let outcome = self.recovery.on_ack(now, space, range_li, delay);
    for frame in outcome.acked {
      match frame {
        Frame::StreamRef {
          id,
          offset,
          len,
          fin,
        } => {
          let end = offset.saturating_add(len);
          if let Some(st) = self.stream_map.get_mut(&id) {
            st.send.on_ack(offset, end);
            if fin {
              st.send.fin_acked = true;
            }
            if st.send.buf.len() < MAX_SEND_BUF {
              st.send_waker.wake();
            }
          }
          self.try_reclaim_stream(id);
        }
        Frame::ResetStream { id, .. } => {
          if let Some(st) = self.stream_map.get_mut(&id) {
            st.reset_acked = true;
          }
          self.try_reclaim_stream(id);
        }
        Frame::StopSending { id, .. } => {
          self.remove_drain_stop_pending(id);
        }
        _ => {}
      }
    }
    for frame in outcome.lost {
      self.requeue_lost(space, frame);
    }
    true
  }

  /// Returns `true` if a previously transmitted frame is still valid to retransmit.
  pub(crate) fn is_frame_fresh(&self, frame: &Frame) -> bool {
    match frame {
      Frame::StreamRef {
        id,
        offset,
        len,
        fin,
      } => self.stream_map.get(id).is_some_and(|st| {
        if st.send.reset.is_some() {
          return false;
        }
        let end = offset.saturating_add(*len);
        end > st.send.acked_off || (*fin && !st.send.fin_acked)
      }),
      Frame::ResetStream { id, .. } => self
        .stream_map
        .get(id)
        .is_some_and(|st| st.send.reset.is_some() && !st.reset_acked),
      Frame::StopSending { id, .. } => {
        self.drain_stop_pending.contains(id)
          || self.stream_map.get(id).is_some_and(|st| {
            st.recv.stop_sent && st.recv.asm.final_size.is_none() && st.recv.reset.is_none()
          })
      }
      Frame::DataBlocked(limit) => self.conn_blocked_at == Some(*limit),
      Frame::StreamDataBlocked { id, limit } => self
        .stream_map
        .get(id)
        .is_some_and(|st| st.send.reset.is_none() && st.send.blocked_at == Some(*limit)),
      Frame::StreamsBlocked { dir, limit } => {
        *dir == Dir::Bidi && self.streams_blocked_at == Some(*limit)
      }
      Frame::MaxData(max) => *max >= self.conn_recv_max,
      Frame::MaxStreamData { id, max } => self.stream_map.get(id).is_some_and(|st| {
        !st.recv.stop_sent && st.recv.reset.is_none() && *max >= st.recv.max_data
      }),
      Frame::MaxStreams { dir, max } => *dir == Dir::Bidi && *max >= self.local_max_streams_bidi,
      _ => true,
    }
  }

  /// Enqueues a lost frame back into its control or data retry queue, skipping stale entries.
  pub(crate) fn requeue_lost(&mut self, space: usize, frame: Frame) {
    if !self.is_frame_fresh(&frame) {
      return;
    }
    match frame {
      Frame::StreamRef { .. } => self.retry_li[space].push_back(frame),
      Frame::ResetStream { .. }
      | Frame::StopSending { .. }
      | Frame::DataBlocked(_)
      | Frame::StreamDataBlocked { .. }
      | Frame::StreamsBlocked { .. }
      | Frame::MaxData(_)
      | Frame::MaxStreamData { .. }
      | Frame::MaxStreams { .. }
      | Frame::HandshakeDone => {
        if space == SPACE_DATA {
          self.push_ctrl_dedup(frame);
        } else {
          self.retry_li[space].push_back(frame);
        }
      }
      _ => {}
    }
  }

  /// Validates and inserts one incoming `STREAM` frame with bounded reassembly.
  fn on_stream_frame(&mut self, frame: StreamFrameIn<'_>) -> bool {
    let StreamFrameIn {
      now,
      id,
      offset,
      fin,
      data,
      endpoint_draining,
    } = frame;
    if (id & 0x2) != 0 {
      self.close_with_error(&Error::StreamState, now, true);
      return false;
    }
    let peer_initiated = if self.is_server {
      (id & 0x1) == 0
    } else {
      (id & 0x1) == 1
    };
    if self.is_reclaimed(id) {
      return true;
    }
    let is_new = !self.stream_map.contains_key(&id);
    if is_new {
      if !peer_initiated {
        self.close_with_error(&Error::StreamState, now, true);
        return false;
      }
      if id / 4 >= self.local_max_streams_bidi {
        self.close_with_error(&Error::StreamLimit, now, true);
        return false;
      }
      if self.is_server && endpoint_draining {
        let seq = id / 4;
        if !self.drain_rejected.contains(seq) && self.ctrl.len() < MAX_DRAIN_STOP_QUEUE {
          self.drain_rejected.insert(seq);
          self.track_drain_stop_pending(id);
          self.push_ctrl_dedup(Frame::StopSending { id, code: 0 });
        }
        return true;
      }
      self.stream_map.insert(
        id,
        StreamEntry::new(self.peer_stream_max, self.cfg.stream_window),
      );
      self.accept_q.push_back(id);
      self.accept_notify.wake_all();
    }

    let Some(end) = offset.checked_add(data.len() as u64) else {
      self.close_with_error(&Error::Protocol("stream offset overflow"), now, true);
      return false;
    };

    let (prev_hi, max_data, skip_buf, existing_final) = {
      let Some(st) = self.stream_map.get(&id) else {
        return true;
      };
      (
        st.recv.recv_hi,
        st.recv.max_data,
        st.recv.stop_sent || st.recv.reset.is_some(),
        st.recv.asm.final_size,
      )
    };

    if end > max_data {
      self.close_with_error(&Error::FlowControl, now, true);
      return false;
    }
    let delta = end.saturating_sub(prev_hi);
    if delta > 0 {
      let Some(new_conn_hi) = self.conn_recv_hi.checked_add(delta) else {
        self.close_with_error(&Error::FlowControl, now, true);
        return false;
      };
      if new_conn_hi > self.conn_recv_max {
        self.close_with_error(&Error::FlowControl, now, true);
        return false;
      }
      self.conn_recv_hi = new_conn_hi;
    }

    if skip_buf {
      if let Some(final_size) = existing_final
        && (end > final_size || (fin && end != final_size))
      {
        self.close_with_error(&Error::FinalSize, now, true);
        return false;
      }
      if fin && end < prev_hi {
        self.close_with_error(&Error::FinalSize, now, true);
        return false;
      }
      if let Some(st) = self.stream_map.get_mut(&id) {
        st.recv.recv_hi = st.recv.recv_hi.max(end);
        if fin {
          st.recv.asm.final_size = Some(end);
        }
      }
      self.credit_conn_read(delta);
      self.try_reclaim_stream(id);
      return true;
    }

    let insert_res = {
      let Some(st) = self.stream_map.get_mut(&id) else {
        return true;
      };
      let res = st.recv.asm.insert(offset, data, fin);
      if res.is_ok() {
        st.recv.recv_hi = st.recv.recv_hi.max(end);
        st.recv_waker.wake();
      }
      res
    };
    if let Err(err) = insert_res {
      self.close_with_error(&err, now, true);
      return false;
    }
    self.try_reclaim_stream(id);
    true
  }

  /// Handles a peer `RESET_STREAM` frame.
  fn on_reset_stream(&mut self, now: Instant, id: u64, code: u64, final_size: u64) -> bool {
    if self.is_reclaimed(id) {
      return true;
    }
    let Some(st) = self.stream_map.get_mut(&id) else {
      return true;
    };
    if final_size > st.recv.max_data {
      self.close_with_error(&Error::FlowControl, now, true);
      return false;
    }
    if final_size < st.recv.recv_hi
      || st
        .recv
        .asm
        .final_size
        .is_some_and(|existing| existing != final_size)
    {
      self.close_with_error(&Error::FinalSize, now, true);
      return false;
    }
    if st.recv.reset.is_some() {
      return true;
    }
    let delta = final_size.saturating_sub(st.recv.recv_hi);
    if delta > 0 {
      let Some(new_conn_hi) = self.conn_recv_hi.checked_add(delta) else {
        self.close_with_error(&Error::FlowControl, now, true);
        return false;
      };
      if new_conn_hi > self.conn_recv_max {
        self.close_with_error(&Error::FlowControl, now, true);
        return false;
      }
      self.conn_recv_hi = new_conn_hi;
    }
    let read_off = st.recv.asm.read_off;
    let released = if st.recv.stop_sent {
      delta
    } else {
      final_size.saturating_sub(read_off)
    };
    st.recv.recv_hi = final_size;
    st.recv.asm = Default::default();
    st.recv.asm.final_size = Some(final_size);
    st.recv.reset = Some(code);
    st.recv_waker.wake();
    self.credit_conn_read(released);
    self.try_reclaim_stream(id);
    true
  }

  /// Handles a peer `STOP_SENDING` frame by truncating unsent data and emitting `RESET_STREAM`.
  fn on_stop_sending(&mut self, id: u64, code: u64) {
    if self.is_reclaimed(id) {
      return;
    }
    let mut emit_reset = None;
    if let Some(st) = self.stream_map.get_mut(&id) {
      st.send.stop_sending = Some(code);
      st.send.truncate_unsent();
      if st.send.reset.is_none() {
        st.send.reset = Some(code);
        emit_reset = Some(st.send.sent_off);
      }
      st.send_waker.wake();
      if !self.is_server && self.peer_draining {
        st.recv_waker.wake();
      }
    }
    if let Some(final_size) = emit_reset {
      self.push_ctrl_dedup(Frame::ResetStream {
        id,
        code,
        final_size,
      });
    }
    self.try_reclaim_stream(id);
  }
}

/// Helper building an `ACK` frame for `space`, resetting pending state.
pub(crate) fn take_ack_frame(conn: &mut ConnState, now: Instant, space: usize) -> Option<Frame> {
  if !conn.ack_pending[space] || conn.recv_pn[space].is_empty() {
    return None;
  }
  let range_li = build_ack_ranges(&conn.recv_pn[space], MAX_ACK_RANGES);
  if range_li.is_empty() {
    return None;
  }
  let delay_us = now
    .saturating_duration_since(conn.ack_base[space])
    .as_micros() as u64;
  conn.ack_pending[space] = false;
  conn.ack_eliciting_since_ack[space] = 0;
  if space == SPACE_DATA {
    conn.ack_deadline = None;
  }
  Some(Frame::Ack {
    delay: delay_us / 8,
    range_li,
  })
}
