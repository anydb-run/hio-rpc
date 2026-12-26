//! Transmit scheduling, recovery timers, congestion & flow control for plaintext QUIC.

use std::{
  collections::VecDeque,
  mem,
  net::SocketAddr,
  time::{Duration, Instant},
};

use hio_quic_core::{
  frame::{self, Frame},
  packet::{
    EncodeCfg, MIN_PAYLOAD, PacketKind, SAMPLE_LEN, SPACE_DATA, SPACE_INITIAL, encode_with,
    header_len, pn_len,
  },
  recovery::SentPacket,
};

use super::{CloseKind, ConnPhase, ConnState, encode_hello, recv::take_ack_frame};
use crate::{batch::PacketPool, protect::PlainProtect};

/// Maximum datagrams emitted per connection per transmit pass.
const BURST: usize = 16;
/// Worst-case wire overhead of a `STREAM` frame header.
const STREAM_HEAD_MAX: usize = 24;
/// Base retry interval for Initial handshake packets.
const INIT_RETRY_BASE: Duration = Duration::from_millis(25);
/// Interval between proactive `CONNECTION_CLOSE` retransmissions during close drain.
const CLOSE_RETRY_INTERVAL: Duration = Duration::from_millis(25);

/// Shared mutable transmit pass context passed from `EndpointInner::drive_timers_and_tx`.
pub(crate) struct TxCtx<'a> {
  pub(crate) now: Instant,
  pub(crate) protect: &'a PlainProtect,
  pub(crate) mark_drain: bool,
  pub(crate) pool: &'a mut PacketPool,
  pub(crate) scratch: &'a mut TxScratch,
  pub(crate) out: &'a mut VecDeque<(SocketAddr, Vec<u8>)>,
}

/// Reusable scratch buffers held by the endpoint transmit loop to avoid per-packet
/// payload and control-frame scratch heap allocations in `emit_short`.
pub(crate) struct TxScratch {
  pub(crate) payload: Vec<u8>,
  pub(crate) ctrl_tmp: Vec<u8>,
  pub(crate) record: Vec<Frame>,
}

impl TxScratch {
  pub(crate) fn new() -> Self {
    Self {
      payload: Vec::with_capacity(1400),
      ctrl_tmp: Vec::with_capacity(64),
      record: Vec::with_capacity(8),
    }
  }
}

impl ConnState {
  /// Drives handshake, idle, close-drain, and RFC 9002 recovery timers.
  pub(crate) fn on_timeout(&mut self, now: Instant) {
    match self.phase {
      ConnPhase::Closed => {}
      ConnPhase::Closing => {
        if self.close_deadline.is_some_and(|d| now >= d) {
          self.phase = ConnPhase::Closed;
          self.close_frame = None;
          self.wake_all_waiters();
          return;
        }
        if self
          .last_close_sent
          .is_some_and(|t| now.saturating_duration_since(t) >= CLOSE_RETRY_INTERVAL)
        {
          self.close_sent = false;
        }
      }
      ConnPhase::Handshaking => {
        if now >= self.handshake_deadline {
          self.close_with_kind(CloseKind::TimedOut("handshake timeout"), now, false);
          return;
        }
        if self.handshake_retry_at.is_some_and(|t| now >= t) {
          self.initial_pending = true;
        }
      }
      ConnPhase::Established => {
        if !self.cfg.idle_timeout.is_zero()
          && now.saturating_duration_since(self.last_activity) >= self.cfg.idle_timeout
        {
          self.close_with_kind(CloseKind::TimedOut("idle timeout"), now, false);
          return;
        }
        let outcome = self.recovery.on_loss_timeout(now);
        if let Some(space) = outcome.probe_space {
          let mut pushed = false;
          for (sp, frame) in outcome.frame_li {
            if self.is_frame_fresh(&frame) {
              self.probe_li[sp].push_back(frame);
              pushed = true;
            }
          }
          if !pushed {
            self.probe_li[space].push_back(Frame::Ping);
          }
        } else {
          for (sp, frame) in outcome.frame_li {
            self.requeue_lost(sp, frame);
          }
        }
      }
    }
  }

  /// Earliest timer deadline needed to wake this connection.
  pub(crate) fn next_deadline(&self, now: Instant) -> Option<Instant> {
    let mut earliest: Option<Instant> = None;
    let mut consider = |t: Instant| {
      earliest = Some(earliest.map_or(t, |cur| cur.min(t)));
    };
    match self.phase {
      ConnPhase::Closed => {}
      ConnPhase::Closing => {
        if let Some(d) = self.close_deadline {
          consider(d);
        }
        if let Some(last) = self.last_close_sent {
          consider(last + CLOSE_RETRY_INTERVAL);
        }
      }
      ConnPhase::Handshaking => {
        consider(self.handshake_deadline);
        if let Some(t) = self.handshake_retry_at {
          consider(t);
        }
      }
      ConnPhase::Established => {
        if !self.cfg.idle_timeout.is_zero() {
          consider(self.last_activity + self.cfg.idle_timeout);
        }
        if let Some(t) = self.ack_deadline {
          consider(t);
        }
        if let Some(t) = self.recovery.next_timeout(now, self.cfg.max_udp as u64) {
          consider(t);
        }
      }
    }
    earliest
  }

  /// Emits pending datagrams into `ctx.out`, returning `true` if more work remains.
  pub(crate) fn poll_transmit(&mut self, ctx: &mut TxCtx<'_>) -> bool {
    match self.phase {
      ConnPhase::Closed => false,
      ConnPhase::Closing => {
        if !self.close_sent
          && let Some(frame) = self.close_frame.clone()
          && let Some(pkt) = self.encode_close_packet(
            ctx.protect,
            ctx.mark_drain,
            &frame,
            ctx.pool,
            &mut ctx.scratch.payload,
          )
        {
          self.close_sent = true;
          self.last_close_sent = Some(ctx.now);
          ctx.out.push_back((self.peer_addr, pkt));
          self.ready_notify.wake_all();
        }
        false
      }
      ConnPhase::Handshaking => {
        if self.initial_pending {
          self.emit_initial(ctx.now, ctx.protect, ctx.pool, ctx.out);
        }
        false
      }
      ConnPhase::Established => {
        if ctx.mark_drain {
          self.local_draining = true;
        }
        if self.is_server && self.initial_pending {
          self.emit_initial(ctx.now, ctx.protect, ctx.pool, ctx.out);
        }
        let mut ctrl_over_cwnd_left = 1_usize;
        let mut hit_burst = false;
        for _ in 0..BURST {
          hit_burst = false;
          if !self.emit_short(ctx, &mut ctrl_over_cwnd_left) {
            break;
          }
          hit_burst = true;
        }
        hit_burst && self.has_send_work(ctx.now)
      }
    }
  }

  /// Returns `true` when there is immediate data or control work waiting.
  fn has_send_work(&self, now: Instant) -> bool {
    let ack_due = self.ack_pending[SPACE_DATA] && self.ack_deadline.is_some_and(|d| d <= now);
    ack_due
      || !self.probe_li[SPACE_DATA].is_empty()
      || !self.retry_li[SPACE_DATA].is_empty()
      || !self.ctrl_li.is_empty()
      || !self.send_ready.is_empty()
  }

  /// Encodes one Initial hello datagram and arms client retry backoff.
  fn emit_initial(
    &mut self,
    now: Instant,
    protect: &PlainProtect,
    pool: &mut PacketPool,
    out: &mut VecDeque<(SocketAddr, Vec<u8>)>,
  ) {
    let pn = self.next_pn[SPACE_INITIAL];
    let width = pn_len(pn, None);
    let payload = encode_hello(&self.cfg);
    let mut cfg = EncodeCfg {
      kind: PacketKind::Initial,
      dcid: &self.peer_dcid,
      scid: &self.local_dcid,
      token: &[],
      pn,
      pn_len: width,
      pad_to: 0,
    };
    let hlen = header_len(&cfg);
    cfg.pad_to = hlen + 4 + SAMPLE_LEN;
    let mut pkt = pool.take(cfg.pad_to.max(hlen + payload.len().max(MIN_PAYLOAD)) + 8);
    if encode_with(protect, protect, false, &cfg, &payload, &mut pkt).is_ok() {
      self.next_pn[SPACE_INITIAL] += 1;
      self.initial_pending = false;
      if !self.is_server {
        let shift = self.handshake_attempts.min(5);
        self.handshake_attempts = self.handshake_attempts.saturating_add(1);
        self.handshake_retry_at = Some(now + INIT_RETRY_BASE * (1_u32 << shift));
      }
      out.push_back((self.peer_addr, pkt));
    } else {
      pool.put(pkt);
    }
  }

  /// Encodes a `CONNECTION_CLOSE` short-header packet.
  fn encode_close_packet(
    &mut self,
    protect: &PlainProtect,
    mark_drain: bool,
    frame: &Frame,
    pool: &mut PacketPool,
    payload: &mut Vec<u8>,
  ) -> Option<Vec<u8>> {
    let pn = self.next_pn[SPACE_DATA];
    let width = pn_len(pn, self.recovery.space[SPACE_DATA].largest_acked);
    payload.clear();
    frame.encode(payload);
    let mut cfg = EncodeCfg {
      kind: PacketKind::Short,
      dcid: &self.peer_dcid,
      scid: &[],
      token: &[],
      pn,
      pn_len: width,
      pad_to: 0,
    };
    let hlen = header_len(&cfg);
    cfg.pad_to = hlen + 4 + SAMPLE_LEN;
    let mut pkt = pool.take(cfg.pad_to.max(hlen + payload.len().max(MIN_PAYLOAD)) + 8);
    if encode_with(protect, protect, mark_drain, &cfg, payload, &mut pkt).is_err() {
      pool.put(pkt);
      return None;
    }
    self.next_pn[SPACE_DATA] += 1;
    Some(pkt)
  }

  /// Enqueues a control frame while deduplicating and keeping only the latest per key.
  pub(crate) fn push_ctrl_dedup(&mut self, frame: Frame) {
    match frame {
      Frame::MaxData(max) => {
        if self
          .ctrl_li
          .iter()
          .any(|f| matches!(f, Frame::MaxData(old) if *old >= max))
        {
          return;
        }
        self
          .ctrl_li
          .retain(|f| !matches!(f, Frame::MaxData(old) if *old < max));
        self.ctrl_li.push_front(Frame::MaxData(max));
      }
      Frame::MaxStreamData { id, max } => {
        if self.ctrl_li.iter().any(
          |f| matches!(f, Frame::MaxStreamData { id: eid, max: old } if *eid == id && *old >= max),
        ) {
          return;
        }
        self.ctrl_li.retain(
          |f| !matches!(f, Frame::MaxStreamData { id: eid, max: old } if *eid == id && *old < max),
        );
        self.ctrl_li.push_front(Frame::MaxStreamData { id, max });
      }
      Frame::MaxStreams { dir, max } => {
        if self.ctrl_li.iter().any(
          |f| matches!(f, Frame::MaxStreams { dir: ed, max: old } if *ed == dir && *old >= max),
        ) {
          return;
        }
        self.ctrl_li.retain(
          |f| !matches!(f, Frame::MaxStreams { dir: ed, max: old } if *ed == dir && *old < max),
        );
        self.ctrl_li.push_front(Frame::MaxStreams { dir, max });
      }
      Frame::HandshakeDone => {
        if !self
          .ctrl_li
          .iter()
          .any(|f| matches!(f, Frame::HandshakeDone))
        {
          self.ctrl_li.push_front(Frame::HandshakeDone);
        }
      }
      Frame::DataBlocked(limit) => {
        self.ctrl_li.retain(|f| !matches!(f, Frame::DataBlocked(_)));
        self.ctrl_li.push_back(Frame::DataBlocked(limit));
      }
      Frame::StreamDataBlocked { id, limit } => {
        self
          .ctrl_li
          .retain(|f| !matches!(f, Frame::StreamDataBlocked { id: eid, .. } if *eid == id));
        self
          .ctrl_li
          .push_back(Frame::StreamDataBlocked { id, limit });
      }
      Frame::StreamsBlocked { dir, limit } => {
        self
          .ctrl_li
          .retain(|f| !matches!(f, Frame::StreamsBlocked { dir: ed, .. } if *ed == dir));
        self.ctrl_li.push_back(Frame::StreamsBlocked { dir, limit });
      }
      Frame::ResetStream { id, .. } => {
        if !self
          .ctrl_li
          .iter()
          .any(|f| matches!(f, Frame::ResetStream { id: eid, .. } if *eid == id))
        {
          self.ctrl_li.push_back(frame);
        }
      }
      Frame::StopSending { id, .. } => {
        if !self
          .ctrl_li
          .iter()
          .any(|f| matches!(f, Frame::StopSending { id: eid, .. } if *eid == id))
        {
          self.ctrl_li.push_back(frame);
        }
      }
      other => self.ctrl_li.push_back(other),
    }
  }

  /// Packs and emits one 1-RTT short-header packet, returning `true` if emitted.
  fn emit_short(&mut self, ctx: &mut TxCtx<'_>, ctrl_over_cwnd_left: &mut usize) -> bool {
    let pn = self.next_pn[SPACE_DATA];
    let width = pn_len(pn, self.recovery.space[SPACE_DATA].largest_acked);
    let hlen = 1 + self.peer_dcid.len() + width;
    let tag_len = ctx.protect.mode.tag_len();
    let max_udp = self.cfg.max_udp.max(hlen + tag_len + 64);
    let cap = max_udp.saturating_sub(hlen + tag_len);

    ctx.scratch.payload.clear();
    ctx.scratch.record.clear();
    let mut ack_eliciting = false;

    let cwnd_ok = self.recovery.send_allowed(ctx.now, max_udp as u64);
    let allow_ctrl = cwnd_ok || *ctrl_over_cwnd_left > 0;
    let other_work = !self.probe_li[SPACE_DATA].is_empty()
      || (cwnd_ok && !self.retry_li[SPACE_DATA].is_empty())
      || (allow_ctrl && !self.ctrl_li.is_empty())
      || (cwnd_ok && !self.send_ready.is_empty());
    let ack_due = self.ack_pending[SPACE_DATA] && self.ack_deadline.is_some_and(|d| d <= ctx.now);
    if (ack_due || (self.ack_pending[SPACE_DATA] && other_work))
      && let Some(ack) = take_ack_frame(self, ctx.now, SPACE_DATA)
    {
      ack.encode(&mut ctx.scratch.payload);
    }

    // PTO probes bypass the congestion window so loss recovery cannot deadlock.
    let mut probe_q = mem::take(&mut self.probe_li[SPACE_DATA]);
    self.pack_frame_queue(&mut probe_q, cap, ctx.scratch, &mut ack_eliciting);
    self.probe_li[SPACE_DATA] = probe_q;

    if cwnd_ok {
      let mut retry_q = mem::take(&mut self.retry_li[SPACE_DATA]);
      self.pack_frame_queue(&mut retry_q, cap, ctx.scratch, &mut ack_eliciting);
      self.retry_li[SPACE_DATA] = retry_q;
    }

    // Control frames bypass full cwnd with a bounded single-pass packet budget,
    // and cap per-packet byte share while data streams are queued so bulk resets
    // cannot starve active streams or inflate bytes_in_flight unchecked.
    if allow_ctrl && !self.ctrl_li.is_empty() {
      let has_data = !self.retry_li[SPACE_DATA].is_empty() || !self.send_ready.is_empty();
      let ctrl_cap = if cwnd_ok && has_data {
        cap.min(ctx.scratch.payload.len().saturating_add((cap / 2).max(128)))
      } else {
        cap
      };
      let before_ctrl = ctx.scratch.payload.len();
      let mut ctrl_q = mem::take(&mut self.ctrl_li);
      self.pack_frame_queue(&mut ctrl_q, ctrl_cap, ctx.scratch, &mut ack_eliciting);
      self.ctrl_li = ctrl_q;
      if !cwnd_ok && ctx.scratch.payload.len() > before_ctrl {
        *ctrl_over_cwnd_left -= 1;
      }
    }

    if cwnd_ok {
      self.pack_new_streams(
        cap,
        &mut ctx.scratch.payload,
        &mut ctx.scratch.record,
        &mut ack_eliciting,
      );
    }

    if ctx.scratch.payload.is_empty() {
      return false;
    }

    let mut cfg = EncodeCfg {
      kind: PacketKind::Short,
      dcid: &self.peer_dcid,
      scid: &[],
      token: &[],
      pn,
      pn_len: width,
      pad_to: 0,
    };
    cfg.pad_to = header_len(&cfg) + 4 + SAMPLE_LEN;
    let mut pkt = ctx.pool.take(
      cfg
        .pad_to
        .max(hlen + ctx.scratch.payload.len().max(MIN_PAYLOAD))
        + tag_len,
    );
    if encode_with(
      ctx.protect,
      ctx.protect,
      ctx.mark_drain,
      &cfg,
      &ctx.scratch.payload,
      &mut pkt,
    )
    .is_err()
    {
      ctx.pool.put(pkt);
      return false;
    }
    self.next_pn[SPACE_DATA] += 1;
    let size = pkt.len() as u64;
    let frame_li = if ctx.scratch.record.is_empty() {
      Vec::new()
    } else {
      mem::take(&mut ctx.scratch.record)
    };
    self.recovery.on_sent(
      ctx.now,
      SPACE_DATA,
      SentPacket {
        pn,
        time: ctx.now,
        size,
        ack_eliciting,
        in_flight: ack_eliciting,
        frame_li,
      },
    );
    ctx.out.push_back((self.peer_addr, pkt));
    true
  }

  /// Packs control and retransmission frames (resolving `StreamRef` from live buffers).
  fn pack_frame_queue(
    &mut self,
    queue: &mut VecDeque<Frame>,
    cap: usize,
    scratch: &mut TxScratch,
    ack_eliciting: &mut bool,
  ) {
    let mut deferred = VecDeque::new();
    while let Some(frame) = queue.pop_front() {
      let room = cap.saturating_sub(scratch.payload.len());
      if room == 0 {
        deferred.push_back(frame);
        break;
      }
      match frame {
        Frame::StreamRef {
          id,
          offset,
          len,
          fin,
        } => {
          let Some(st) = self.stream_map.get(&id) else {
            continue;
          };
          if st.send.reset.is_some() {
            continue;
          }
          let end = offset.saturating_add(len);
          let start = offset.max(st.send.base).max(st.send.acked_off);
          let data_end = end.min(st.send.base + st.send.buf.len() as u64);
          let avail = data_end.saturating_sub(start) as usize;
          if avail == 0 && !(fin && !st.send.fin_acked) {
            continue;
          }
          if room < STREAM_HEAD_MAX && avail > 0 {
            deferred.push_back(Frame::StreamRef {
              id,
              offset: start,
              len: data_end.saturating_sub(start),
              fin,
            });
            continue;
          }
          let take = avail.min(room.saturating_sub(STREAM_HEAD_MAX));
          let send_fin = fin && take == avail;
          let buf_start = (start.saturating_sub(st.send.base)) as usize;
          let slice = &st.send.buf[buf_start..buf_start + take];
          frame::encode_stream(&mut scratch.payload, id, start, send_fin, slice);
          scratch.record.push(Frame::StreamRef {
            id,
            offset: start,
            len: take as u64,
            fin: send_fin,
          });
          *ack_eliciting = true;
          if take < avail {
            deferred.push_back(Frame::StreamRef {
              id,
              offset: start + take as u64,
              len: (avail - take) as u64,
              fin,
            });
            break;
          }
        }
        other => {
          scratch.ctrl_tmp.clear();
          other.encode(&mut scratch.ctrl_tmp);
          if scratch.ctrl_tmp.len() > room {
            if scratch.payload.is_empty() {
              scratch.payload.extend_from_slice(&scratch.ctrl_tmp);
              if other.ack_eliciting() {
                *ack_eliciting = true;
              }
              if other.retransmittable() {
                scratch.record.push(other);
              }
              break;
            }
            deferred.push_back(other);
            continue;
          }
          scratch.payload.extend_from_slice(&scratch.ctrl_tmp);
          if other.ack_eliciting() {
            *ack_eliciting = true;
          }
          if other.retransmittable() {
            scratch.record.push(other);
          }
        }
      }
    }
    while let Some(f) = queue.pop_front() {
      deferred.push_back(f);
    }
    *queue = deferred;
  }

  /// Packs new stream data round-robin while respecting stream and connection windows.
  fn pack_new_streams(
    &mut self,
    cap: usize,
    payload: &mut Vec<u8>,
    record: &mut Vec<Frame>,
    ack_eliciting: &mut bool,
  ) {
    let mut visited = 0_usize;
    let total = self.send_ready.len();
    while visited < total {
      let room = cap.saturating_sub(payload.len());
      if room < STREAM_HEAD_MAX {
        break;
      }
      let Some(id) = self.send_ready.pop_front() else {
        break;
      };
      visited += 1;
      let mut requeue = false;
      let mut conn_blocked = false;
      let mut emit_blocked_stream = None;
      let mut emit_blocked_conn = None;
      if let Some(st) = self.stream_map.get_mut(&id) {
        st.send.queued = false;
        if st.send.reset.is_none() && st.send.has_new() {
          let max_by_stream = st.send.max_data.saturating_sub(st.send.sent_off);
          let max_by_conn = self.conn_send_max.saturating_sub(self.conn_send_used);
          let max_payload = (room - STREAM_HEAD_MAX) as u64;
          let allow = max_by_stream.min(max_by_conn).min(max_payload) as usize;
          if allow == 0 && st.send.pending() > 0 {
            if max_by_stream == 0 && st.send.blocked_at != Some(st.send.max_data) {
              st.send.blocked_at = Some(st.send.max_data);
              emit_blocked_stream = Some(st.send.max_data);
            }
            if max_by_conn == 0 {
              if self.conn_blocked_at != Some(self.conn_send_max) {
                self.conn_blocked_at = Some(self.conn_send_max);
                emit_blocked_conn = Some(self.conn_send_max);
              }
              if max_by_stream > 0 {
                st.send.queued = true;
                conn_blocked = true;
              }
            } else if max_by_stream > 0 {
              requeue = true;
            }
          } else if let Some((off, len, fin)) = st.send.take(allow) {
            let buf_start = (off.saturating_sub(st.send.base)) as usize;
            let slice = &st.send.buf[buf_start..buf_start + len];
            frame::encode_stream(payload, id, off, fin, slice);
            self.conn_send_used = self.conn_send_used.saturating_add(len as u64);
            record.push(Frame::StreamRef {
              id,
              offset: off,
              len: len as u64,
              fin,
            });
            *ack_eliciting = true;
            if st.send.has_new() {
              requeue = true;
            }
          }
        }
      }
      if let Some(limit) = emit_blocked_stream {
        self.push_ctrl_dedup(Frame::StreamDataBlocked { id, limit });
      }
      if let Some(limit) = emit_blocked_conn {
        self.push_ctrl_dedup(Frame::DataBlocked(limit));
      }
      if conn_blocked {
        self.conn_blocked_streams.push_back(id);
      } else if requeue {
        self.queue_send(id);
      }
    }
  }
}
