//! Packet-number-space frame dispatch, ACK handling and stream control frames.

use rustls::quic::Space as TlsSpace;

use super::{
  recv::{CRYPTO_RECV_MAX, PAYLOAD_CAP},
  *,
};
use crate::{
  frame::{self, AckRange},
  varint::Reader,
};

impl Conn {
  /// Records a successfully authenticated packet number and returns whether
  /// the packet arrived out of order.
  ///
  /// Only an acknowledged packet with an `ack_eliciting` frame enters
  /// `recv_pn[space]`, arms `ack_deadline`, or advances `ack_base`.
  #[cfg(any(test, feature = "test-support"))]
  pub fn on_packet(&mut self, now: Instant, space: usize, pn: u64) -> bool {
    self.on_packet_header(now, space, pn).0
  }

  /// Updates connection liveness and `largest_recv[space]` before decoding
  /// frames, returning `(out_of_order, new_largest)` without touching
  /// `recv_pn` or `ack_base`.
  pub(super) fn on_packet_header(&mut self, now: Instant, space: usize, pn: u64) -> (bool, bool) {
    self.stat.datagram_recv += 1;
    self.last_recv = now;
    self.refresh_idle(now);
    if self.side.is_server()
      && !self.anti.validated
      && (space == SPACE_HANDSHAKE || (space == SPACE_DATA && self.established))
    {
      self.anti.validated = true;
      self.stat.validated = true;
    }
    let previous = self.largest_recv[space];
    let out_of_order = previous.is_some_and(|largest| pn < largest);
    let new_largest = previous.is_none_or(|old| pn > old);
    self.largest_recv[space] = Some(previous.map_or(pn, |old| old.max(pn)));
    (out_of_order, new_largest)
  }

  /// Records an ack-eliciting packet number into the bounded `recv_pn` window
  /// and advances `ack_base` when it is the highest ack-eliciting packet.
  pub(super) fn record_ack_eliciting_pn(
    &mut self,
    now: Instant,
    space: usize,
    pn: u64,
    new_largest: bool,
  ) {
    let set = &mut self.recv_pn[space];
    if space == SPACE_DATA && (new_largest || set.last().is_none_or(|&last| pn > last)) {
      self.ack_base = now;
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

  /// Extends the idle deadline after a valid packet.
  pub(super) fn refresh_idle(&mut self, now: Instant) {
    if let Some(idle) = self.idle_timeout() {
      self.idle_deadline = Some(now + idle);
    }
  }

  /// Decodes and dispatches every frame of one authenticated plaintext,
  /// returning `true` when at least one frame was ack-eliciting.
  pub(super) fn handle_plaintext(
    &mut self,
    now: Instant,
    space: usize,
    plain: &[u8],
    from: SocketAddr,
    out_of_order: bool,
  ) -> Result<bool> {
    let mut rd = Reader::new(plain);
    let mut ack_eliciting = false;
    while !rd.is_empty() {
      let frame = frame::decode_ref(&mut rd)?;
      ack_eliciting |= self.handle_frame_ref(now, space, frame, from, out_of_order)?;
    }
    Ok(ack_eliciting)
  }

  /// Dispatches one borrowed frame, copying STREAM and CRYPTO payload exactly
  /// once into its reassembly buffer, returning `true` if ack-eliciting.
  fn handle_frame_ref(
    &mut self,
    now: Instant,
    space: usize,
    frame: frame::FrameRef<'_>,
    from: SocketAddr,
    out_of_order: bool,
  ) -> Result<bool> {
    match frame {
      frame::FrameRef::Crypto { offset, data } => {
        if matches!(self.state, State::Closing) {
          self.reply_close(now);
          return Ok(false);
        }
        self.note_ack(now, space, out_of_order);
        self.handle_crypto(now, space, offset, data)?;
        Ok(true)
      }
      frame::FrameRef::Stream {
        id,
        offset,
        fin,
        data,
      } => {
        if matches!(self.state, State::Closing) {
          self.reply_close(now);
          return Ok(false);
        }
        if space != SPACE_DATA {
          return Err(Error::Protocol("frame not allowed in handshake space"));
        }
        self.note_ack(now, space, out_of_order);
        self.handle_stream(id, offset, fin, data)?;
        Ok(true)
      }
      frame::FrameRef::Owned(frame) => {
        self.handle_frame_in_pkt(now, space, frame, from, out_of_order)
      }
    }
  }

  /// Marks that `space` owes an acknowledgement for an ack-eliciting frame.
  pub(super) fn note_ack(&mut self, now: Instant, space: usize, out_of_order: bool) {
    self.ack_pending[space] = true;
    if space == SPACE_DATA {
      // Acknowledge every second packet immediately; a lone packet may wait
      // for the advertised delay. Reordering is a loss signal, so it also
      // asks for an immediate acknowledgement. Shortening an existing
      // deadline matters: otherwise a whole burst would acknowledge only
      // after the first packet's delay and the peer's congestion window could
      // not grow.
      let immediate = out_of_order || !self.recv_pn[space].is_empty();
      let deadline = now
        + if immediate {
          Duration::ZERO
        } else {
          Duration::from_millis(self.cfg.max_ack_delay_ms)
        };
      self.ack_deadline = Some(match self.ack_deadline {
        Some(old) if old <= deadline => old,
        _ => deadline,
      });
    }
  }

  /// Dispatches one authenticated frame.
  #[cfg(any(test, feature = "test-support"))]
  pub fn handle_frame(
    &mut self,
    now: Instant,
    space: usize,
    frame: Frame,
    from: SocketAddr,
    out_of_order: bool,
  ) -> Result<()> {
    let _ = self.handle_frame_in_pkt(now, space, frame, from, out_of_order)?;
    Ok(())
  }

  fn handle_frame_in_pkt(
    &mut self,
    now: Instant,
    space: usize,
    frame: Frame,
    from: SocketAddr,
    out_of_order: bool,
  ) -> Result<bool> {
    // A Closing connection only answers with CONNECTION_CLOSE; every other
    // frame is discarded and the close is re-armed at a bounded rate.
    if matches!(self.state, State::Closing) {
      match frame {
        Frame::ConnectionClose {
          app, code, reason, ..
        } => {
          self.enter_drain(app, code, reason, now);
        }
        Frame::Padding | Frame::Ack { .. } => {}
        _ => self.reply_close(now),
      }
      return Ok(false);
    }
    // RFC 9000 §12.4 Table 3: the handshake spaces carry only PADDING, PING,
    // ACK, CRYPTO and a transport CONNECTION_CLOSE.
    if space != SPACE_DATA && !frame.allowed_in_handshake() {
      return Err(Error::Protocol("frame not allowed in handshake space"));
    }
    let ack_eliciting = frame.ack_eliciting();
    if ack_eliciting {
      self.note_ack(now, space, out_of_order);
    }
    match frame {
      // Ref frames are loss-recovery bookkeeping and never reach the wire.
      Frame::Padding | Frame::Ping | Frame::StreamRef { .. } | Frame::CryptoRef { .. } => {}
      Frame::NewToken { .. } => {
        if self.side.is_server() {
          return Err(Error::Protocol("NEW_TOKEN from a client"));
        }
      }
      Frame::Ack { delay, range_li } => {
        self.handle_ack(now, space, &range_li, delay)?;
      }
      Frame::Crypto { offset, data } => self.handle_crypto(now, space, offset, &data)?,
      Frame::Stream {
        id,
        offset,
        fin,
        data,
      } => self.handle_stream(id, offset, fin, &data)?,
      Frame::ResetStream {
        id,
        code,
        final_size,
      } => self.handle_reset(id, code, final_size)?,
      Frame::StopSending { id, code } => self.handle_stop(id, code)?,
      Frame::MaxData(max) => {
        self.grant_data(max);
      }
      Frame::MaxStreamData { id, max } => {
        let mut unlocked = false;
        if let Some(send) = self.stream.get_mut(&id).and_then(|s| s.send.as_mut()) {
          unlocked = max > send.max_data;
          send.max_data = send.max_data.max(max);
          send.blocked_at = None;
        }
        if unlocked {
          self.queue_send(id);
        }
      }
      Frame::MaxStreams { dir, max } => {
        self.grant_stream(dir, max);
      }
      Frame::DataBlocked(_) | Frame::StreamDataBlocked { .. } | Frame::StreamsBlocked { .. } => {}
      Frame::NewConnectionId {
        seq, reset_token, ..
      } => {
        if seq == 0 {
          self.peer_reset_token = Some(reset_token);
        }
      }
      Frame::RetireConnectionId(_) => {}
      Frame::PathChallenge(data) => {
        self.queue_path(from, Frame::PathResponse(data));
        self.start_path_challenge(from, now)?;
      }
      Frame::PathResponse(data) => self.on_path_response(from, &data, now),
      Frame::ConnectionClose {
        app, code, reason, ..
      } => {
        self.enter_drain(app, code, reason, now);
      }
      Frame::HandshakeDone => {
        if self.side.is_server() {
          return Err(Error::Protocol("HANDSHAKE_DONE from a client"));
        }
        self.handshake_confirmed = true;
        self.recovery.confirm_handshake();
        self.maybe_discard_space();
      }
    }
    Ok(ack_eliciting)
  }

  /// Processes an ACK frame.
  pub(super) fn handle_ack(
    &mut self,
    now: Instant,
    space: usize,
    range_li: &[AckRange],
    delay: u64,
  ) -> Result<()> {
    if let Some(largest) = range_li.iter().map(|range| range.largest).max()
      && largest >= self.next_pn[space]
    {
      return Err(Error::Protocol("ACK for a packet never sent"));
    }
    let exp = self.peer_ack_exp;
    let delay = Duration::from_micros(delay.saturating_mul(1_u64 << exp));
    let outcome = self.recovery.on_ack(now, space, range_li, delay);
    for frame in outcome.acked {
      self.on_frame_acked(frame);
    }
    for frame in outcome.lost {
      if let Some(frame) = self.materialize(space, frame) {
        self.retry_li[space].push_back(frame);
      }
    }
    self.maybe_discard_space();
    Ok(())
  }

  /// Applies the acknowledgement of one previously sent frame.
  pub fn on_frame_acked(&mut self, frame: Frame) {
    let (id, offset, len, fin) = match frame {
      Frame::Stream {
        id,
        offset,
        fin,
        data,
      } => (id, offset, data.len() as u64, fin),
      Frame::StreamRef {
        id,
        offset,
        len,
        fin,
      } => (id, offset, len, fin),
      _ => return,
    };
    if let Some(send) = self.stream.get_mut(&id).and_then(|s| s.send.as_mut()) {
      send.on_ack(offset, offset + len);
      if fin {
        send.fin_acked = true;
      }
    }
    self.mark_done(id);
  }

  /// Forgets one packet space and everything queued for it.
  pub fn discard_space(&mut self, space: usize) {
    if self.key_li[space].is_none() {
      return;
    }
    self.recovery.discard_space(space);
    self.key_li[space] = None;
    self.crypto_send[space].clear();
    self.crypto_recv[space] = Assembler::default();
    self.recv_pn[space].clear();
    self.ack_pending[space] = false;
    self.retry_li[space].clear();
    self.probe_li[space].clear();
  }

  /// Feeds CRYPTO bytes into rustls and drains whatever it produces.
  pub fn handle_crypto(
    &mut self,
    now: Instant,
    space: usize,
    offset: u64,
    data: &[u8],
  ) -> Result<()> {
    if space == SPACE_DATA && !self.established {
      // RFC 9000 §12.4 Table 3: 1-RTT CRYPTO is legal, but only after the
      // handshake; before that the space has no keys at all.
      return Err(Error::Protocol("CRYPTO frame in application space"));
    }
    if space != SPACE_DATA && self.established && !self.tls.is_handshaking() {
      // The TLS handshake is complete. Late or retransmitted handshake bytes
      // add nothing; dropping them keeps a duplicate from confusing rustls.
      // Post-handshake messages (NewSessionTicket) still arrive in 1-RTT.
      return Ok(());
    }
    let end = offset
      .checked_add(data.len() as u64)
      .ok_or(Error::Protocol("CRYPTO offset overflow"))?;
    if end > CRYPTO_RECV_MAX {
      return Err(Error::CryptoBuffer);
    }
    self.crypto_recv[space].insert(offset, data, false)?;
    let tls_space = match space {
      SPACE_INITIAL => TlsSpace::Initial,
      SPACE_HANDSHAKE => TlsSpace::Handshake,
      _ => TlsSpace::ApplicationData,
    };
    loop {
      let readable = self.crypto_recv[space].readable();
      if readable == 0 {
        break;
      }
      let readable = readable.min(PAYLOAD_CAP);
      self.frame_scratch.resize(readable, 0);
      let copied = self.crypto_recv[space].read(&mut self.frame_scratch[..readable]);
      if copied == 0 {
        break;
      }
      let ready = self.tls.read_hs(&self.frame_scratch[..copied], tls_space)?;
      if ready {
        self.alpn = self.tls.alpn();
      }
    }
    self.drive_tls(now)
  }

  /// Handles a STREAM frame.
  pub fn handle_stream(&mut self, id: u64, offset: u64, fin: bool, data: &[u8]) -> Result<()> {
    if !Self::receivable(id, self.side) {
      return Err(Error::Protocol("STREAM frame in the wrong direction"));
    }
    let kind = StreamKind::of(id);
    // The common path is one lookup: a frame for a stream that already exists.
    let stream = if let Some(stream) = self.stream.get_mut(&id) {
      stream
    } else {
      if kind.client_opened() == self.side.is_client() {
        if kind.is_bidi() && self.local_stream_opened(id) {
          // A locally opened stream that already finished both directions was
          // reclaimed; a retransmitted frame carries nothing the peer needs.
          return Ok(());
        }
        return Err(Error::Protocol("STREAM frame for an unopened local stream"));
      }
      self.ensure_peer_stream(id)?;
      let Some(stream) = self.stream.get_mut(&id) else {
        // The stream was already retired; a retransmission carries nothing new.
        return Ok(());
      };
      stream
    };
    let (late, sealed) = {
      let Some(recv) = stream.recv.as_mut() else {
        return Err(Error::Protocol("STREAM frame on a send-only stream"));
      };
      let end = offset
        .checked_add(data.len() as u64)
        .ok_or(Error::Protocol("stream offset overflow"))?;
      if end > recv.max_data {
        return Err(Error::FlowControl);
      }
      if recv.stop_sent {
        // The bytes are discarded, so they never occupy receive memory; return
        // the connection-level credit the peer already spent on them.
        if let Some(known) = recv.asm.final_size {
          if end > known || (fin && end != known) {
            return Err(Error::FinalSize);
          }
        } else if fin {
          if end < recv.recv_hi {
            return Err(Error::FinalSize);
          }
          recv.asm.final_size = Some(end);
        }
        let new = end.saturating_sub(recv.recv_hi);
        if new > 0 {
          // Discarded bytes still consumed the peer's connection window until
          // they are read, so charge them before returning the credit below.
          self.recv_used += new;
          if self.recv_used > self.recv_max_data {
            return Err(Error::FlowControl);
          }
          recv.recv_hi = end;
        }
        (Some(new), recv.asm.final_size.is_some())
      } else {
        let old_hi = recv.recv_hi;
        if end > old_hi {
          self.recv_used += end - old_hi;
          if self.recv_used > self.recv_max_data {
            return Err(Error::FlowControl);
          }
          recv.recv_hi = end;
        }
        recv.asm.insert(offset, data, fin)?;
        (None, false)
      }
    };
    if let Some(new) = late {
      self.credit_read(new);
    }
    if sealed {
      // The peer fixed its final size on a stopped stream; the packet loop reaps it.
      self.mark_done(id);
    }
    Ok(())
  }

  /// Handles a RESET_STREAM frame.
  pub fn handle_reset(&mut self, id: u64, code: u64, final_size: u64) -> Result<()> {
    if !self.stream.contains_key(&id) {
      let kind = StreamKind::of(id);
      if kind.is_bidi() && self.local_stream_opened(id) {
        // A late RESET_STREAM retransmission for a locally opened stream that
        // was already reclaimed is harmless noise.
        return Ok(());
      }
      self.ensure_peer_stream(id)?;
      if !self.stream.contains_key(&id) {
        return Ok(());
      }
    }
    let released = {
      let stream = self.stream.get_mut(&id).ok_or(Error::StreamState)?;
      let recv = stream
        .recv
        .as_mut()
        .ok_or(Error::Protocol("RESET_STREAM on a send-only stream"))?;
      // A final size fixed by an earlier FIN or RESET must not change.
      if let Some(known) = recv.asm.final_size
        && known != final_size
      {
        return Err(Error::FinalSize);
      }
      if final_size < recv.recv_hi {
        return Err(Error::FinalSize);
      }
      if final_size > recv.max_data {
        return Err(Error::FlowControl);
      }
      if recv.reset.is_some() {
        // A retransmitted RESET carries no new credit.
        return Ok(());
      }
      // Bytes up to `recv_hi` were already credited when this endpoint sent
      // STOP_SENDING; only the newly declared tail may be counted again.
      let released = if recv.stop_sent {
        final_size - recv.recv_hi
      } else {
        final_size.saturating_sub(recv.asm.read_off)
      };
      self.recv_used += final_size - recv.recv_hi;
      recv.recv_hi = final_size;
      if self.recv_used > self.recv_max_data {
        return Err(Error::FlowControl);
      }
      let read_off = recv.asm.read_off;
      recv.asm = Assembler::default();
      recv.asm.read_off = read_off;
      recv.asm.final_size = Some(final_size);
      recv.reset = Some(code);
      released
    };
    self.credit_read(released);
    self.mark_done(id);
    self.reap_stream();
    Ok(())
  }

  /// Handles a STOP_SENDING frame by resetting our send direction.
  pub fn handle_stop(&mut self, id: u64, code: u64) -> Result<()> {
    if !self.stream.contains_key(&id) {
      let kind = StreamKind::of(id);
      if kind.client_opened() == self.side.is_client() {
        // RFC 9000 §19.5: a locally initiated stream that was never created
        // must raise STREAM_STATE_ERROR; a retired one may ignore the frame.
        return if self.local_stream_opened(id) {
          Ok(())
        } else {
          Err(Error::StreamState)
        };
      }
      if self.peer_retired(kind.is_bidi(), id / 4) {
        return Ok(());
      }
      if !kind.is_bidi() {
        // A peer-initiated unidirectional stream has no send side here.
        return Err(Error::StreamState);
      }
      // RFC 9000 §2.1: receiving STOP_SENDING opens a peer-initiated
      // bidirectional stream, even when its STREAM frame arrives later.
      self.ensure_peer_stream(id)?;
      if !self.stream.contains_key(&id) {
        return Ok(());
      }
    }
    let final_size = {
      let stream = self.stream.get_mut(&id).ok_or(Error::StreamState)?;
      let Some(send) = stream.send.as_mut() else {
        return Err(Error::StreamState);
      };
      if send.stop_sending.is_some() {
        return Ok(());
      }
      send.stop_sending = Some(code);
      send.reset = Some(code);
      send.truncate_unsent();
      send.sent_off
    };
    // A unidirectional stream is reclaimed immediately below; remember the code
    // so a parked `stopped().await` can still observe it.
    self.remember_stop(id, code);
    self.drop_stream_replay(id);
    self.ctrl_li.push_back(Frame::ResetStream {
      id,
      code,
      final_size,
    });
    self.mark_done(id);
    self.reap_stream();
    Ok(())
  }
}
