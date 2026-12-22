//! Transmit path: chooses the next packet space, packs acknowledgements,
//! handshake bytes, control frames and stream data into datagrams, and records
//! what may need replay under loss.

use std::{collections::VecDeque, net::SocketAddr, time::Instant};

use super::{Conn, State};
use crate::{
  endpoint::recycle_buf,
  error::Error,
  frame::{self, Frame},
  packet::{self, EncodeCfg, PacketKind, SPACE_DATA, SPACE_HANDSHAKE, SPACE_INITIAL},
  recovery::SentPacket,
  varint,
};

/// Worst-case CRYPTO frame header before the payload.
const CRYPTO_HEADER_MAX: usize = 24;

/// Largest CRYPTO payload one frame carries.
const CRYPTO_CHUNK_MAX: usize = 1000;

/// Datagrams one connection may emit per poll.
pub(super) const BURST: usize = 8;

/// A frame smaller than this always fits the reservation arithmetic.
const MIN_ROOM: usize = 32;

/// Worst-case wire length of a STREAM_DATA_BLOCKED frame.
const STREAM_DATA_BLOCKED_LEN: usize = 1 + 8 + 8;

/// Worst-case wire length of a DATA_BLOCKED frame.
const DATA_BLOCKED_LEN: usize = 1 + 8;

/// Metadata of one encoded datagram passed to [`Conn::record_sent`].
struct SentMeta {
  /// Packet number space.
  space: usize,
  /// Packet number.
  pn: u64,
  /// Wire size in bytes.
  size: u64,
  /// Whether any encoded frame requires an acknowledgement.
  ack_eliciting: bool,
}

impl Conn {
  /// Emits every datagram this connection can send right now.
  ///
  /// Returns whether the [`BURST`] cap stopped the connection with more work
  /// still queued; the endpoint re-arms it immediately instead of waiting for a
  /// timer, since no deadline describes "stream data left to send".
  pub(crate) fn poll_transmit(
    &mut self,
    now: Instant,
    out: &mut Vec<(SocketAddr, Vec<u8>)>,
    pool: &mut Vec<Vec<u8>>,
  ) -> Result<bool, Error> {
    if matches!(self.state, State::Closed | State::Draining) {
      return Ok(false);
    }
    let mut more = false;
    for _ in 0..BURST {
      more = false;
      if let Some((addr, frame)) = self.path_reply.pop_front() {
        if self.emit_path(now, addr, &frame, out, pool)? {
          more = true;
          continue;
        }
        // A budget-limited path frame stays queued; the timer retries it once
        // the socket's window opens or the anti-amplification budget grows.
        self.path_reply.push_front((addr, frame));
        break;
      }
      let Some(space) = self.choose_space(now) else {
        break;
      };
      if !self.emit(now, space, out, pool)? {
        break;
      }
      more = true;
    }
    Ok(more)
  }

  /// Picks the highest-priority space that has something to send.
  fn choose_space(&self, now: Instant) -> Option<usize> {
    if self.close.is_some() {
      // RFC 9000 §10.2: a close uses the highest encryption level this endpoint
      // has negotiated, so the peer can always read it.
      return [SPACE_DATA, SPACE_HANDSHAKE, SPACE_INITIAL]
        .into_iter()
        .find(|space| self.key_li[*space].is_some());
    }
    for space in [SPACE_INITIAL, SPACE_HANDSHAKE] {
      if self.key_li[space].is_some() && (self.ack_pending[space] || self.has_send_work(now, space))
      {
        return Some(space);
      }
    }
    let ack_due =
      self.ack_pending[SPACE_DATA] && self.ack_deadline.is_some_and(|deadline| deadline <= now);
    if self.key_li[SPACE_DATA].is_some() && (ack_due || self.has_send_work(now, SPACE_DATA)) {
      return Some(SPACE_DATA);
    }
    None
  }

  /// Sends one path-validation frame to `addr` in its own datagram.
  ///
  /// A datagram carrying PATH_CHALLENGE or PATH_RESPONSE is padded to the
  /// minimum Initial size, as RFC 9000 §8.2.1 requires, unless the
  /// anti-amplification budget cannot afford it; in that case the frame stays
  /// queued.
  fn emit_path(
    &mut self,
    now: Instant,
    addr: SocketAddr,
    frame: &Frame,
    out: &mut Vec<(SocketAddr, Vec<u8>)>,
    pool: &mut Vec<Vec<u8>>,
  ) -> Result<bool, Error> {
    let Some(key_set) = self.key_li[SPACE_DATA].as_ref() else {
      return Ok(false);
    };
    let pn = self.next_pn[SPACE_DATA];
    let pn_len = packet::pn_len(pn, self.recovery.space[SPACE_DATA].largest_acked);
    let pad_to = path_pad(frame);
    let budget = self.anti.budget();
    let cfg = EncodeCfg {
      kind: PacketKind::Short,
      dcid: &self.peer_cid,
      scid: &[],
      token: &[],
      pn,
      pn_len,
      pad_to,
    };
    let floor = if pad_to > 0 {
      pad_to
    } else {
      packet::header_len(&cfg) + key_set.tag_len() + 1
    };
    if budget < floor as u64 {
      return Ok(false);
    }
    let mut payload = take_buf(pool, 16);
    frame.encode(&mut payload);
    let mut datagram = take_buf(pool, floor.max(64));
    let encoded = packet::encode(key_set, &cfg, &payload, &mut datagram);
    recycle_buf(pool, payload);
    encoded?;
    debug_assert!(datagram.len() as u64 <= budget);
    self.next_pn[SPACE_DATA] += 1;
    let record = if frame.retransmittable() {
      vec![frame.clone()]
    } else {
      Vec::new()
    };
    // Path validation packets sent to an unvalidated peer address must not
    // pollute main-path recovery or congestion state (RFC 9000 §9.4).
    self.record_sent(
      now,
      SentMeta {
        space: SPACE_DATA,
        pn,
        size: datagram.len() as u64,
        ack_eliciting: addr == self.peer_addr && frame.ack_eliciting(),
      },
      record,
    );
    self.stat.sent_byte += datagram.len() as u64;
    self.stat.datagram_sent += 1;
    self.anti.sent += datagram.len() as u64;
    out.push((addr, datagram));
    Ok(true)
  }

  /// Builds and records one datagram in `space`.
  fn emit(
    &mut self,
    now: Instant,
    space: usize,
    out: &mut Vec<(SocketAddr, Vec<u8>)>,
    pool: &mut Vec<Vec<u8>>,
  ) -> Result<bool, Error> {
    let closing = self.close.is_some();
    let max_dgram = self.max_dgram as u64;
    let cwnd_ok = self.recovery.send_allowed(now, max_dgram);
    // Acknowledgements, window updates and probes are never blocked by the
    // congestion window; only new stream bytes are.
    let budget = self.anti.budget();
    let max_size = if budget == u64::MAX {
      self.max_dgram
    } else {
      (budget as usize).min(self.max_dgram)
    };
    if space == SPACE_INITIAL && max_size < packet::MIN_INITIAL_DATAGRAM {
      return Ok(false);
    }
    let pn = self.next_pn[space];
    let pn_len = packet::pn_len(pn, self.recovery.space[space].largest_acked);
    let kind = kind_of(space);
    let pad_to = if space == SPACE_INITIAL {
      if budget == u64::MAX {
        packet::MIN_INITIAL_DATAGRAM
      } else {
        max_size
      }
    } else {
      0
    };
    let Some(tag_len) = self.key_li[space].as_ref().map(|key_set| key_set.tag_len()) else {
      return Ok(false);
    };
    // Reserving the exact header and tag keeps `packet::encode` from ever
    // dropping a frame it has already consumed from a queue. The borrows end in
    // this block so the packing helpers can mutate the connection.
    let header = {
      let token = if space == SPACE_INITIAL {
        self.initial_token.as_slice()
      } else {
        &[]
      };
      let cfg = EncodeCfg {
        kind,
        dcid: &self.peer_cid,
        scid: &self.local_cid,
        token,
        pn,
        pn_len,
        pad_to,
      };
      packet::header_len(&cfg)
    };
    let cap = max_size.saturating_sub(header + tag_len);
    if cap < MIN_ROOM {
      return Ok(false);
    }
    self.frame_scratch.clear();
    let mut record = Vec::new();
    let mut ack_eliciting = false;
    // Acknowledgements first, then replays and new data. A Data-space ACK waits
    // for its delay unless another frame already wakes the connection.
    if !closing && self.ack_pending[space] {
      let due = space != SPACE_DATA || self.ack_deadline.is_some_and(|deadline| deadline <= now);
      if (due || self.has_send_work(now, space))
        && let Some(ack) = self.build_ack(now, space)
      {
        ack.encode(&mut self.frame_scratch);
      }
    }
    if closing {
      self.pack_close(cap, &mut record);
    } else {
      pack_control(
        &mut self.probe_li[space],
        cap,
        &mut self.frame_scratch,
        &mut record,
        &mut ack_eliciting,
      );
      if cwnd_ok {
        // Lost frames are ordinary congestion-controlled traffic; only a PTO
        // probe may exceed the window.
        pack_control(
          &mut self.retry_li[space],
          cap,
          &mut self.frame_scratch,
          &mut record,
          &mut ack_eliciting,
        );
      }
      self.pack_crypto(space, cap, &mut record, &mut ack_eliciting);
      if space == SPACE_DATA {
        pack_control(
          &mut self.ctrl_li,
          cap,
          &mut self.frame_scratch,
          &mut record,
          &mut ack_eliciting,
        );
        if cwnd_ok {
          self.pack_stream(cap, &mut record, &mut ack_eliciting);
        }
      }
    }
    if self.frame_scratch.is_empty() {
      return Ok(false);
    }
    let token = if space == SPACE_INITIAL {
      self.initial_token.as_slice()
    } else {
      &[]
    };
    let cfg = EncodeCfg {
      kind,
      dcid: &self.peer_cid,
      scid: &self.local_cid,
      token,
      pn,
      pn_len,
      pad_to,
    };
    let Some(key_set) = self.key_li[space].as_ref() else {
      return Ok(false);
    };
    let mut datagram = take_buf(pool, max_size.max(64));
    packet::encode(key_set, &cfg, &self.frame_scratch, &mut datagram)?;
    debug_assert!(datagram.len() <= max_size);
    self.next_pn[space] += 1;
    let size = datagram.len() as u64;
    let sent_space = space;
    self.record_sent(
      now,
      SentMeta {
        space: sent_space,
        pn,
        size,
        ack_eliciting,
      },
      record,
    );
    self.stat.sent_byte += size;
    self.stat.datagram_sent += 1;
    self.anti.sent += size;
    out.push((self.peer_addr, datagram));
    if sent_space == SPACE_HANDSHAKE {
      // The peer can finish the handshake without the Initial keys now.
      self.maybe_discard_space();
    }
    Ok(true)
  }

  /// Moves fresh handshake bytes of `space` into the payload.
  ///
  /// 1-RTT crypto is legal after the handshake and carries post-handshake
  /// TLS messages such as `NewSessionTicket` (RFC 9000 §12.4).
  fn pack_crypto(
    &mut self,
    space: usize,
    cap: usize,
    record: &mut Vec<Frame>,
    ack_eliciting: &mut bool,
  ) {
    if space == SPACE_DATA && !self.established {
      return;
    }
    let sent = self.crypto_sent[space];
    let total = self.crypto_send[space].len() as u64;
    if sent >= total {
      return;
    }
    let avail = (total - sent) as usize;
    // CRYPTO frame header: type, offset and length.
    let room = cap.saturating_sub(self.frame_scratch.len());
    let take = avail
      .min(room.saturating_sub(CRYPTO_HEADER_MAX))
      .min(CRYPTO_CHUNK_MAX);
    if take == 0 {
      return;
    }
    let start = self.frame_scratch.len();
    let data = &self.crypto_send[space][sent as usize..sent as usize + take];
    frame::encode_crypto(&mut self.frame_scratch, sent, data);
    if self.frame_scratch.len() > cap {
      self.frame_scratch.truncate(start);
      return;
    }
    self.crypto_sent[space] += take as u64;
    *ack_eliciting = true;
    record.push(Frame::CryptoRef {
      offset: sent,
      len: take as u64,
    });
  }

  /// Moves one queued CONNECTION_CLOSE into the packet.
  fn pack_close(&mut self, cap: usize, record: &mut Vec<Frame>) {
    let Some(idx) = self
      .ctrl_li
      .iter()
      .position(|frame| matches!(frame, Frame::ConnectionClose { .. }))
    else {
      return;
    };
    let Some(frame) = self.ctrl_li.remove(idx) else {
      return;
    };
    let start = self.frame_scratch.len();
    frame.encode(&mut self.frame_scratch);
    if self.frame_scratch.len() > cap {
      self.frame_scratch.truncate(start);
      self.ctrl_li.insert(idx, frame);
      return;
    }
    if frame.retransmittable() {
      record.push(frame);
    }
  }

  /// Fills the remaining payload with new stream bytes.
  ///
  /// Streams come from the connection's send-ready queue, so the cost tracks
  /// the streams that actually have work rather than the whole stream table.
  /// Bytes are encoded straight from each send buffer and only a
  /// [`Frame::StreamRef`] is recorded for loss recovery.
  fn pack_stream(&mut self, cap: usize, record: &mut Vec<Frame>, ack_eliciting: &mut bool) {
    let conn_max = self.send_max_data;
    let mut conn_avail = conn_max.saturating_sub(self.send_data);
    // One frame per stream per datagram keeps a single large stream from
    // monopolizing the payload when others are also ready.
    let rounds = self.send_ready.len();
    for _ in 0..rounds {
      let Some(id) = self.send_ready.pop_front() else {
        break;
      };
      let Some(stream) = self.stream.get_mut(&id) else {
        continue;
      };
      let Some(send) = stream.send.as_mut() else {
        continue;
      };
      send.queued = false;
      if send.stop_sending.is_some() || send.reset.is_some() || !send.has_new() {
        continue;
      }
      let start = send.sent_off;
      let stream_avail = send.max_data.saturating_sub(start);
      let avail = stream_avail.min(conn_avail);
      // A FIN carries no data and therefore needs no flow-control credit.
      let fin_only =
        avail == 0 && send.pending() == 0 && send.fin_off == Some(start) && !send.fin_sent;
      let room = cap.saturating_sub(self.frame_scratch.len());
      if avail == 0 && !fin_only {
        if send.pending() > 0 {
          // A block is reported only for the limit that actually stopped the
          // stream: a full connection window must not masquerade as a stream
          // window and vice versa.
          if stream_avail == 0 && room >= STREAM_DATA_BLOCKED_LEN {
            let limit = send.max_data;
            if send.blocked_at != Some(limit) {
              send.blocked_at = Some(limit);
              Frame::StreamDataBlocked { id, limit }.encode(&mut self.frame_scratch);
              *ack_eliciting = true;
            }
          }
          if conn_avail == 0
            && self.send_blocked_at != Some(conn_max)
            && cap.saturating_sub(self.frame_scratch.len()) >= DATA_BLOCKED_LEN
          {
            // Report the connection-level block once per granted limit; a
            // repeated DATA_BLOCKED in every packet would turn a stalled
            // transfer into a packet storm.
            self.send_blocked_at = Some(conn_max);
            Frame::DataBlocked(conn_max).encode(&mut self.frame_scratch);
            *ack_eliciting = true;
          }
        }
        continue;
      }
      // STREAM type, stream id, optional offset and a length that never needs
      // more than eight bytes.
      let header = 1 + varint::len(stream.id) + varint::len(start) + 8;
      if room <= header {
        // The datagram is full; keep the stream queued for the next one.
        send.queued = true;
        self.send_ready.push_back(id);
        break;
      }
      let max_len = (room - header).min(avail as usize);
      let Some((offset, len, fin)) = send.take(max_len) else {
        continue;
      };
      let skip = (offset - send.base) as usize;
      frame::encode_stream(
        &mut self.frame_scratch,
        stream.id,
        offset,
        fin,
        &send.buf[skip..skip + len],
      );
      conn_avail -= len as u64;
      self.send_data += len as u64;
      *ack_eliciting = true;
      record.push(Frame::StreamRef {
        id: stream.id,
        offset,
        len: len as u64,
        fin,
      });
      if send.has_new() {
        send.queued = true;
        self.send_ready.push_back(id);
      }
    }
  }

  /// Encodes one frame into a protected 1-RTT datagram without queueing it.
  ///
  /// Used by tests to drive path validation; the packet number and recovery
  /// entry are recorded like a normal send.
  #[cfg(any(test, feature = "test-support"))]
  pub(crate) fn encode_test_frame(&mut self, now: Instant, frame: Frame) -> Result<Vec<u8>, Error> {
    let Some(key_set) = self.key_li[SPACE_DATA].as_ref() else {
      return Err(Error::NoKey);
    };
    let pn = self.next_pn[SPACE_DATA];
    let pn_len = packet::pn_len(pn, self.recovery.space[SPACE_DATA].largest_acked);
    let cfg = EncodeCfg {
      kind: PacketKind::Short,
      dcid: &self.peer_cid,
      scid: &[],
      token: &[],
      pn,
      pn_len,
      pad_to: 0,
    };
    let mut payload = Vec::new();
    frame.encode(&mut payload);
    let mut datagram = Vec::with_capacity(128);
    packet::encode(key_set, &cfg, &payload, &mut datagram)?;
    self.next_pn[SPACE_DATA] += 1;
    self.record_sent(
      now,
      SentMeta {
        space: SPACE_DATA,
        pn,
        size: datagram.len() as u64,
        ack_eliciting: frame.ack_eliciting(),
      },
      vec![frame],
    );
    Ok(datagram)
  }

  /// Records the sent packet for loss detection and congestion accounting.
  fn record_sent(&mut self, now: Instant, meta: SentMeta, frame_li: Vec<Frame>) {
    // A packet that neither elicits an acknowledgement nor carries replayable
    // frames (an acknowledgement-only or off-path packet) needs no loss
    // bookkeeping and must not linger in the flight table.
    if !meta.ack_eliciting && frame_li.is_empty() {
      return;
    }
    self.recovery.on_sent(
      now,
      meta.space,
      SentPacket {
        pn: meta.pn,
        time: now,
        size: meta.size,
        ack_eliciting: meta.ack_eliciting,
        in_flight: meta.ack_eliciting,
        frame_li,
      },
    );
  }
}

/// Takes a cleared buffer of at least `cap` bytes from the datagram pool.
fn take_buf(pool: &mut Vec<Vec<u8>>, cap: usize) -> Vec<u8> {
  match pool.pop() {
    Some(buf) if buf.capacity() >= cap => buf,
    _ => Vec::with_capacity(cap),
  }
}

/// Padding a path-validation datagram must carry (RFC 9000 §8.2.1).
fn path_pad(frame: &Frame) -> usize {
  if matches!(frame, Frame::PathChallenge(_) | Frame::PathResponse(_)) {
    packet::MIN_INITIAL_DATAGRAM
  } else {
    0
  }
}

/// Moves queued control or replay frames into the payload, stopping at the
/// first that does not fit.
fn pack_control(
  ctrl_li: &mut VecDeque<Frame>,
  cap: usize,
  scratch: &mut Vec<u8>,
  record: &mut Vec<Frame>,
  ack_eliciting: &mut bool,
) {
  while let Some(frame) = ctrl_li.pop_front() {
    let start = scratch.len();
    frame.encode(scratch);
    if scratch.len() > cap {
      scratch.truncate(start);
      ctrl_li.push_front(frame);
      break;
    }
    *ack_eliciting |= frame.ack_eliciting();
    if frame.retransmittable() {
      record.push(frame);
    }
  }
}

/// Packet kind used to reach `space`.
fn kind_of(space: usize) -> PacketKind {
  match space {
    SPACE_INITIAL => PacketKind::Initial,
    SPACE_HANDSHAKE => PacketKind::Handshake,
    _ => PacketKind::Short,
  }
}

#[cfg(test)]
#[path = "../../tests/unit/send.rs"]
mod test;
