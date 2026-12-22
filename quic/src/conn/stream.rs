//! Stream opening, flow control, send/read halves and reclamation.

use super::*;

impl Conn {
  /// Allocates and registers a locally opened bidirectional stream.
  pub fn open_bidi(&mut self) -> Result<u64> {
    self.check_open()?;
    if self.next_bidi >= self.peer_max_stream_bidi {
      return Err(Error::StreamLimit);
    }
    let id = self.next_bidi * 4 + if self.side.is_client() { 0 } else { 1 };
    self.next_bidi += 1;
    let send_max = self.peer_param.initial_max_stream_data_bidi_remote;
    let recv_win = self.local_param.initial_max_stream_data_bidi_local;
    self.insert_stream(Stream::bidi(id, send_max, recv_win));
    Ok(id)
  }

  /// Allocates and registers a locally opened unidirectional stream.
  pub fn open_uni(&mut self) -> Result<u64> {
    self.check_open()?;
    if self.next_uni >= self.peer_max_stream_uni {
      return Err(Error::StreamLimit);
    }
    let id = self.next_uni * 4 + if self.side.is_client() { 2 } else { 3 };
    self.next_uni += 1;
    let send_max = self.peer_param.initial_max_stream_data_uni;
    self.insert_stream(Stream::send_only(id, send_max));
    Ok(id)
  }

  /// Registers `stream` and bumps the counter.
  ///
  /// Every caller derives a stream id it has not inserted yet, so the map
  /// cannot already hold this key.
  pub(super) fn insert_stream(&mut self, stream: Stream) {
    self.stat.stream_cnt += 1;
    self.stream.insert(stream.id, stream);
  }

  /// Rejects opening before the handshake finished.
  pub(super) fn check_open(&self) -> Result<()> {
    if !self.established {
      return Err(Error::StreamLimit);
    }
    if !self.is_open() {
      return Err(Error::Closed);
    }
    Ok(())
  }

  /// Appends as much of `data` as the send buffer can take, returning the count.
  pub fn write_stream(&mut self, id: u64, data: &[u8]) -> Result<usize> {
    let taken = {
      let Some(stream) = self.stream.get_mut(&id) else {
        // A unidirectional send stream disappears as soon as the peer stops it;
        // report the cached code instead of a generic state error.
        return Err(
          self
            .stop_code(id)
            .map_or(Error::StreamState, Error::StreamStop),
        );
      };
      let send = stream.send.as_mut().ok_or(Error::StreamState)?;
      if let Some(code) = send.stop_sending {
        return Err(Error::StreamStop(code));
      }
      if send.reset.is_some() || send.fin_off.is_some() {
        return Err(Error::StreamState);
      }
      let used = send.buf.len();
      if used >= MAX_SEND_BUF {
        0
      } else {
        let take = data.len().min(MAX_SEND_BUF - used);
        send.push(&data[..take]);
        take
      }
    };
    if taken > 0 {
      self.queue_send(id);
    }
    Ok(taken)
  }

  /// Marks the send side of `id` finished.
  ///
  /// A direction that was reset, or that the peer already stopped, has no
  /// meaningful FIN left to request.
  pub fn finish_stream(&mut self, id: u64) -> Result<()> {
    {
      let stream = self.stream.get_mut(&id).ok_or(Error::StreamState)?;
      let send = stream.send.as_mut().ok_or(Error::StreamState)?;
      if send.reset.is_some() || send.stop_sending.is_some() {
        return Err(Error::StreamState);
      }
      send.finish();
    }
    self.queue_send(id);
    Ok(())
  }

  /// Aborts the send side and queues a RESET_STREAM frame.
  ///
  /// The final size is the highest offset that actually reached the wire, not
  /// the buffered length: the peer only accounts for bytes it may have seen, and
  /// reporting a larger size would exceed its `max_stream_data` and trigger
  /// `FLOW_CONTROL_ERROR`.
  pub fn reset_stream(&mut self, id: u64, code: u64) -> Result<()> {
    let final_size = {
      let stream = self.stream.get_mut(&id).ok_or(Error::StreamState)?;
      let send = stream.send.as_mut().ok_or(Error::StreamState)?;
      if send.reset.is_some() {
        // Idempotent: a repeated reset must not queue a second frame.
        return Ok(());
      }
      send.reset = Some(code);
      send.truncate_unsent();
      send.sent_off
    };
    self.drop_stream_replay(id);
    self.ctrl_li.push_back(Frame::ResetStream {
      id,
      code,
      final_size,
    });
    self.mark_done(id);
    Ok(())
  }

  /// Drops every queued or in-flight STREAM frame of a send side that was
  /// aborted, so loss recovery cannot replay data past the RESET_STREAM.
  pub(super) fn drop_stream_replay(&mut self, id: u64) {
    let matches = |frame: &Frame| matches!(frame, Frame::Stream { id: stream, .. } | Frame::StreamRef { id: stream, .. } if *stream == id);
    for queue in &mut self.retry_li {
      queue.retain(|frame| !matches(frame));
    }
    for queue in &mut self.probe_li {
      queue.retain(|frame| !matches(frame));
    }
  }

  /// Aborts the receive side and queues a STOP_SENDING frame.
  pub fn stop_stream(&mut self, id: u64, code: u64) -> Result<()> {
    let released = {
      let stream = self.stream.get_mut(&id).ok_or(Error::StreamState)?;
      let recv = stream.recv.as_mut().ok_or(Error::StreamState)?;
      if recv.stop_sent {
        return Ok(());
      }
      if recv.reset.is_some() {
        // A peer RESET_STREAM already consumed the whole stream and credited
        // every unconsumed byte; stopping it again would double count.
        return Ok(());
      }
      recv.stop_sent = true;
      let read_off = recv.asm.read_off;
      let released = recv.recv_hi.saturating_sub(read_off);
      // Release the buffered bytes but keep the final size the peer already
      // fixed: a later RESET_STREAM carrying a larger final size is legal and
      // must not be mistaken for a changed stream size.
      let final_size = recv.asm.final_size;
      recv.asm = Assembler::default();
      recv.asm.read_off = read_off;
      recv.asm.final_size = final_size;
      released
    };
    self.ctrl_li.push_back(Frame::StopSending { id, code });
    self.credit_read(released);
    self.mark_done(id);
    self.reap_stream();
    Ok(())
  }

  /// Credits `cnt` bytes as consumed for connection-level flow control.
  pub(super) fn credit_read(&mut self, cnt: u64) {
    if cnt == 0 {
      return;
    }
    self.recv_read += cnt;
    if self.recv_read + self.recv_window - self.recv_max_data >= self.recv_window / 2 {
      self.recv_max_data = self.recv_read + self.recv_window;
      let max = self.recv_max_data;
      self.ctrl_li.push_back(Frame::MaxData(max));
    }
  }

  /// Copies readable bytes of `id` into `out`.
  ///
  /// Returns zero at end of stream, [`Error::Pending`] when the stream is open
  /// but has no bytes yet, and a terminal error for a reset, stopped or illegal
  /// stream. The caller parks only on [`Error::Pending`].
  pub fn read_stream(&mut self, id: u64, out: &mut [u8]) -> Result<usize> {
    let (result, done) = {
      let stream = self.stream.get_mut(&id).ok_or(Error::Closed)?;
      let recv = stream.recv.as_mut().ok_or(Error::StreamState)?;
      if let Some(code) = recv.reset {
        recv.reported = true;
        (Err(Error::StreamReset(code)), true)
      } else if recv.stop_sent {
        recv.reported = true;
        (Err(Error::StreamStop(0)), true)
      } else if recv.asm.readable() == 0 {
        if recv.asm.complete() {
          recv.reported = true;
          (Ok(0), true)
        } else {
          (Err(Error::Pending), false)
        }
      } else {
        let read = recv.asm.read(out);
        if read > 0 {
          let read_off = recv.asm.read_off;
          let window = recv.window;
          if read_off + window - recv.max_data >= window / 2 {
            recv.max_data = read_off + window;
            let max = recv.max_data;
            self.ctrl_li.push_back(Frame::MaxStreamData { id, max });
          }
        }
        (Ok(read), false)
      }
    };
    if let Ok(read) = &result {
      self.credit_read(*read as u64);
    }
    if done {
      self.mark_done(id);
    }
    self.reap_stream();
    result
  }

  /// Whether the send side of `id` is fully acknowledged.
  #[cfg(test)]
  pub fn send_done(&self, id: u64) -> bool {
    self
      .stream
      .get(&id)
      .and_then(|stream| stream.send.as_ref())
      .is_none_or(SendSide::all_acked)
  }

  /// Pops the next peer-initiated bidirectional stream.
  #[inline]
  pub fn take_bidi(&mut self) -> Option<u64> {
    self.accept_bidi_li.pop_front()
  }

  /// Pops the next peer-initiated unidirectional stream.
  #[inline]
  pub fn take_uni(&mut self) -> Option<u64> {
    self.accept_uni_li.pop_front()
  }

  /// Registers a peer-initiated stream on first use.
  pub(super) fn ensure_peer_stream(&mut self, id: u64) -> Result<()> {
    if self.stream.contains_key(&id) {
      return Ok(());
    }
    let kind = StreamKind::of(id);
    if kind.client_opened() == self.side.is_client() {
      return Err(Error::Protocol("stream id for the wrong initiator"));
    }
    let index = id / 4;
    let bidi = kind.is_bidi();
    // RFC 9000 §4.6: a stream that was already consumed is ignored instead of
    // re-accepted. Streams may be first seen out of order, so the retired set
    // cannot be replaced by a single high-water counter.
    if self.peer_retired(bidi, index) {
      return Ok(());
    }
    let limit = if bidi {
      self.granted_bidi
    } else {
      self.granted_uni
    };
    if index >= limit {
      return Err(Error::StreamLimit);
    }
    // The credit is indexed by stream number, so `opened` is the high-water
    // mark of the peer's indices, not the number of streams created.
    if bidi {
      self.opened_bidi = self.opened_bidi.max(index + 1);
    } else {
      self.opened_uni = self.opened_uni.max(index + 1);
    }
    let stream = if bidi {
      let recv_win = self.local_param.initial_max_stream_data_bidi_remote;
      let send_max = self.peer_param.initial_max_stream_data_bidi_local;
      Stream::bidi(id, send_max, recv_win)
    } else {
      let recv_win = self.local_param.initial_max_stream_data_uni;
      Stream::recv_only(id, recv_win)
    };
    self.insert_stream(stream);
    if bidi {
      self.accept_bidi_li.push_back(id);
    } else {
      self.accept_uni_li.push_back(id);
    }
    Ok(())
  }

  /// Retires streams whose candidate transition made them reclaimable.
  pub(crate) fn reap_stream(&mut self) {
    while let Some(id) = self.done_cand.pop() {
      let done = match self.stream.get_mut(&id) {
        Some(stream) => {
          stream.done_queued = false;
          Self::stream_done(stream)
        }
        None => false,
      };
      if done {
        self.retire_stream(id);
      }
    }
  }

  /// Queues `id` for the send path when it has new data or a FIN.
  pub(super) fn queue_send(&mut self, id: u64) {
    if let Some(send) = self
      .stream
      .get_mut(&id)
      .and_then(|stream| stream.send.as_mut())
      && !send.queued
      && send.reset.is_none()
      && send.stop_sending.is_none()
      && send.has_new()
    {
      send.queued = true;
      self.send_ready.push_back(id);
    }
  }

  /// Marks `id` as possibly reclaimable; `reap_stream` rechecks the full state.
  pub(super) fn mark_done(&mut self, id: u64) {
    if let Some(stream) = self.stream.get_mut(&id)
      && !stream.done_queued
    {
      stream.done_queued = true;
      self.done_cand.push(id);
    }
  }

  /// Queues every stream with unsent bytes after a connection-level window
  /// increase. Window updates are rare, so the scan does not touch the hot
  /// path.
  pub(super) fn queue_all_pending(&mut self) {
    for (id, stream) in &mut self.stream {
      let Some(send) = stream.send.as_mut() else {
        continue;
      };
      if send.queued || send.reset.is_some() || send.stop_sending.is_some() || !send.has_new() {
        continue;
      }
      send.queued = true;
      self.send_ready.push_back(*id);
    }
  }

  /// Reconstructs a lost STREAM or CRYPTO frame from its send buffer.
  ///
  /// Returns `None` when the stream no longer exists, was reset, or the bytes
  /// were already reclaimed. A reset therefore drops every in-flight reference
  /// at replay time instead of forcing a scan of the whole flight table.
  pub(crate) fn materialize(&self, space: usize, frame: Frame) -> Option<Frame> {
    match frame {
      Frame::StreamRef {
        id,
        offset,
        len,
        fin,
      } => {
        let send = self.stream.get(&id)?.send.as_ref()?;
        if send.reset.is_some() {
          return None;
        }
        let skip = (offset.checked_sub(send.base)?) as usize;
        let end = skip.checked_add(len as usize)?;
        let data = send.buf.get(skip..end)?.to_vec();
        Some(Frame::Stream {
          id,
          offset,
          fin,
          data,
        })
      }
      Frame::CryptoRef { offset, len } => {
        let start = offset as usize;
        let end = start.checked_add(len as usize)?;
        let data = self.crypto_send[space].get(start..end)?.to_vec();
        Some(Frame::Crypto { offset, data })
      }
      frame => Some(frame),
    }
  }

  /// Whether neither direction of `stream` can make further progress.
  pub(super) fn stream_done(stream: &Stream) -> bool {
    let send_done = stream.send.as_ref().is_none_or(SendSide::all_acked);
    let recv_done = match stream.recv.as_ref() {
      None => true,
      Some(recv) => {
        if recv.stop_sent {
          // A stopped stream may only retire once the peer fixed its final
          // size: late STREAM or RESET_STREAM bytes must still return credit.
          recv.asm.final_size.is_some()
        } else if recv.reset.is_some() {
          // A peer reset must still reach the application once.
          recv.reported
        } else {
          // The application still needs one zero-length read to observe EOF.
          recv.asm.complete() && recv.asm.readable() == 0 && recv.reported
        }
      }
    };
    send_done && recv_done
  }

  /// Drops one stream and refunds its concurrency slot to the peer.
  pub(super) fn retire_stream(&mut self, id: u64) {
    if self.stream.remove(&id).is_none() {
      return;
    }
    let kind = StreamKind::of(id);
    if kind.client_opened() == self.side.is_client() {
      // Only peer-initiated streams consume the limit this endpoint grants.
      return;
    }
    let index = id / 4;
    if kind.is_bidi() {
      self.mark_retired(true, index);
      self.closed_bidi += 1;
      self.maybe_grant_stream(Dir::Bidi);
    } else {
      self.mark_retired(false, index);
      self.closed_uni += 1;
      self.maybe_grant_stream(Dir::Uni);
    }
  }

  /// Whether a peer-initiated stream index was fully consumed earlier.
  pub(super) fn peer_retired(&self, bidi: bool, index: u64) -> bool {
    if bidi {
      index < self.retired_bidi_front || self.retired_bidi.contains(&index)
    } else {
      index < self.retired_uni_front || self.retired_uni.contains(&index)
    }
  }

  /// Records a retired peer stream index and advances the contiguous prefix.
  pub(super) fn mark_retired(&mut self, bidi: bool, index: u64) {
    let (front, set) = if bidi {
      (&mut self.retired_bidi_front, &mut self.retired_bidi)
    } else {
      (&mut self.retired_uni_front, &mut self.retired_uni)
    };
    set.insert(index);
    loop {
      let next = *front;
      if !set.remove(&next) {
        break;
      }
      *front = next + 1;
    }
  }

  /// Sends a MAX_STREAMS update once the peer has used half its credit.
  pub(super) fn maybe_grant_stream(&mut self, dir: Dir) {
    let (initial, closed, opened, granted) = match dir {
      Dir::Bidi => (
        self.local_param.initial_max_streams_bidi,
        self.closed_bidi,
        self.opened_bidi,
        self.granted_bidi,
      ),
      Dir::Uni => (
        self.local_param.initial_max_streams_uni,
        self.closed_uni,
        self.opened_uni,
        self.granted_uni,
      ),
    };
    let max = initial.saturating_add(closed).min(MAX_STREAM_CNT);
    // The peer's remaining credit is measured against what it was last
    // granted, not against the target limit, or closing streams would keep the
    // credit pinned at its initial size.
    if max <= granted || granted.saturating_sub(opened).saturating_mul(2) > initial {
      return;
    }
    match dir {
      Dir::Bidi => self.granted_bidi = max,
      Dir::Uni => self.granted_uni = max,
    }
    self.ctrl_li.push_back(Frame::MaxStreams { dir, max });
  }

  /// Whether `id` is a stream this endpoint may receive on.
  pub(super) fn receivable(id: u64, side: Side) -> bool {
    match StreamKind::of(id) {
      StreamKind::ClientBidi | StreamKind::ServerBidi => true,
      StreamKind::ClientUni => !side.is_client(),
      StreamKind::ServerUni => side.is_client(),
    }
  }

  /// Registers a MAX_STREAMS grant for one direction.
  pub(super) fn grant_stream(&mut self, dir: Dir, max: u64) {
    match dir {
      Dir::Bidi => self.peer_max_stream_bidi = self.peer_max_stream_bidi.max(max),
      Dir::Uni => self.peer_max_stream_uni = self.peer_max_stream_uni.max(max),
    }
  }

  /// Peer STOP_SENDING code of `id`.
  ///
  /// `None` means the stream is open and no stop arrived; `Some(Err(_))` means
  /// the send direction is already closed or the stream was reclaimed.
  pub fn stop_signal(&self, id: u64) -> Option<Result<u64>> {
    let Some(stream) = self.stream.get(&id) else {
      // The stream may have been reclaimed right after the peer stopped it.
      return Some(match self.stop_code(id) {
        Some(code) => Ok(code),
        None => Err(Error::Closed),
      });
    };
    let Some(send) = stream.send.as_ref() else {
      return Some(Err(Error::StreamState));
    };
    if let Some(code) = send.stop_sending {
      return Some(Ok(code));
    }
    if send.reset.is_some() || !self.is_open() {
      return Some(Err(Error::Closed));
    }
    None
  }

  /// Peer STOP_SENDING code remembered after the stream was reclaimed.
  pub(super) fn stop_code(&self, id: u64) -> Option<u64> {
    self
      .stop_li
      .iter()
      .rev()
      .find(|(stream, _)| *stream == id)
      .map(|(_, code)| *code)
  }

  /// Remembers a STOP_SENDING code in the bounded cache.
  pub(super) fn remember_stop(&mut self, id: u64, code: u64) {
    if self.stop_li.len() >= STOP_CACHE_MAX {
      self.stop_li.pop_front();
    }
    self.stop_li.push_back((id, code));
  }

  /// Whether `id` names a stream this endpoint already opened locally.
  pub(super) fn local_stream_opened(&self, id: u64) -> bool {
    let kind = StreamKind::of(id);
    if kind.client_opened() != self.side.is_client() {
      return false;
    }
    let index = id / 4;
    if kind.is_bidi() {
      index < self.next_bidi
    } else {
      index < self.next_uni
    }
  }

  /// Resets the connection-level send cursor after a MAX_DATA update.
  pub(super) fn grant_data(&mut self, max: u64) {
    if max > self.send_max_data {
      self.send_blocked_at = None;
      self.send_max_data = max;
      self.queue_all_pending();
    }
  }
}
