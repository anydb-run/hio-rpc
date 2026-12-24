//! RFC 9000 §2 stream identifiers, send buffers, receive reassembly and
//! per-stream flow-control counters.
//!
//! A connection owns one [`Stream`] per identifier. A locally opened
//! bidirectional stream has both a send and a receive side; a locally opened
//! unidirectional stream has only a send side; the two mirrored shapes cover
//! peer-opened streams. Receive data lands in an [`Assembler`], a contiguous
//! buffer plus a received bitmap, so duplicate, overlapping and out-of-order
//! frames all collapse into one ordered byte stream.

use std::collections::BTreeMap;

use crate::error::{Error, Result};

/// Send buffer ceiling before a writer waits for acknowledgements.
pub const MAX_SEND_BUF: usize = 1 << 20;

/// Direction and initiator of a stream identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
  /// Bidirectional stream the client opened.
  ClientBidi,
  /// Bidirectional stream the server opened.
  ServerBidi,
  /// Unidirectional stream the client opened.
  ClientUni,
  /// Unidirectional stream the server opened.
  ServerUni,
}

impl StreamKind {
  /// Classifies a stream identifier.
  #[inline]
  pub const fn of(id: u64) -> Self {
    match id & 0x3 {
      0 => Self::ClientBidi,
      1 => Self::ServerBidi,
      2 => Self::ClientUni,
      _ => Self::ServerUni,
    }
  }

  /// Whether the stream is bidirectional.
  #[inline]
  pub const fn is_bidi(self) -> bool {
    matches!(self, Self::ClientBidi | Self::ServerBidi)
  }

  /// Whether the client opened the stream.
  #[inline]
  pub const fn client_opened(self) -> bool {
    matches!(self, Self::ClientBidi | Self::ClientUni)
  }
}

/// Received stream bytes as a contiguous buffer plus a received bitmap.
///
/// Bit `i` of `bitmap` is set when byte `base + i` arrived; `buf[..]` holds the
/// bytes themselves with holes left as zero. A received window is bounded by
/// flow control, so the buffer span stays small and no per-fragment structure
/// or copy is needed.
#[derive(Default)]
pub struct Assembler {
  /// Bytes from `base`, indexed by the same offsets as `bitmap`.
  buf: Vec<u8>,
  /// Bit `i` set when byte `base + i` arrived.
  bitmap: Vec<u64>,
  /// Absolute offset of `buf[0]`.
  base: u64,
  /// Highest offset ever received, used to validate a late final size.
  recv_hi: u64,
  /// First byte the application has not consumed.
  pub read_off: u64,
  /// Final size once a FIN or RESET_STREAM fixed it.
  pub final_size: Option<u64>,
}

impl Assembler {
  /// Inserts a frame's bytes, clipping overlap with what is already buffered.
  ///
  /// Rejects a range that contradicts an already fixed final size.
  pub fn insert(&mut self, offset: u64, data: &[u8], fin: bool) -> Result<()> {
    let end = offset
      .checked_add(data.len() as u64)
      .ok_or(Error::Protocol("stream offset overflow"))?;
    if let Some(final_size) = self.final_size
      && (end > final_size || (fin && end != final_size))
    {
      return Err(Error::FinalSize);
    }
    if fin {
      // RFC 9000 §4.5: the final size may not be below data already consumed
      // nor below any range already buffered out of order.
      if end < self.read_off || end < self.recv_hi {
        return Err(Error::FinalSize);
      }
      match self.final_size {
        Some(final_size) if final_size != end => return Err(Error::FinalSize),
        _ => self.final_size = Some(end),
      }
    }
    if end <= self.read_off || data.is_empty() {
      return Ok(());
    }
    let start = offset.max(self.read_off);
    // An empty assembler has no anchor worth keeping, so rebase it at the read
    // cursor: a far out-of-order frame then never allocates the hole before it.
    if self.buf.is_empty() {
      self.base = self.read_off;
    }
    let end_idx = (end - self.base) as usize;
    if end_idx > self.buf.len() {
      self.buf.resize(end_idx, 0);
      self.bitmap.resize(end_idx.div_ceil(64), 0);
    }
    self.recv_hi = self.recv_hi.max(end);
    self.fill(
      (start - self.base) as usize,
      end_idx,
      &data[(start - offset) as usize..],
    );
    Ok(())
  }

  /// Copies the bytes of `[idx, end)` the bitmap still marks missing, then
  /// marks the whole range received. `src[i]` is the byte at absolute
  /// `base + idx + i`, so overlapping frames copy nothing for known bytes.
  fn fill(&mut self, idx: usize, end: usize, src: &[u8]) {
    let first = idx;
    let mut idx = idx;
    while idx < end {
      let word = idx / 64;
      let bit = idx % 64;
      let avail = (end - idx).min(64 - bit);
      let cur = self.bitmap[word];
      let zeros = (cur >> bit).trailing_zeros() as usize;
      if zeros == 0 {
        // Leading bits already present: skip the whole set run in one step.
        idx += ((cur >> bit).trailing_ones() as usize).min(avail);
        continue;
      }
      let run = zeros.min(avail);
      let src_off = idx - first;
      self.buf[idx..idx + run].copy_from_slice(&src[src_off..src_off + run]);
      self.bitmap[word] |= (u64::MAX >> (64 - run)) << bit;
      idx += run;
    }
  }

  /// Copies contiguous readable bytes into `out`, returning the count.
  pub fn read(&mut self, out: &mut [u8]) -> usize {
    let mut copied = 0;
    while copied < out.len() {
      let rel = (self.read_off - self.base) as usize;
      let run = self.contig(rel);
      if run == 0 {
        break;
      }
      let take = run.min(out.len() - copied);
      out[copied..copied + take].copy_from_slice(&self.buf[rel..rel + take]);
      copied += take;
      self.read_off += take as u64;
    }
    // Compact only once the consumed prefix is at least half the buffer, so
    // each byte moves an amortised constant number of times. The unread tail
    // stays bounded by the flow-control window.
    let drop = (self.read_off - self.base) as usize;
    if drop > 0 && drop * 2 >= self.buf.len() {
      self.compact();
    }
    copied
  }

  /// Bytes readable without waiting for another frame.
  pub fn readable(&self) -> usize {
    self.contig((self.read_off - self.base) as usize)
  }

  /// Number of consecutive received bits starting at bit index `idx`.
  fn contig(&self, idx: usize) -> usize {
    let words = self.bitmap.len();
    let mut word = idx / 64;
    if word >= words {
      return 0;
    }
    let bit = idx % 64;
    let mut run = (self.bitmap[word] >> bit).trailing_ones() as usize;
    if bit + run < 64 {
      return run;
    }
    word += 1;
    while word < words && self.bitmap[word] == u64::MAX {
      run += 64;
      word += 1;
    }
    if word < words {
      run += self.bitmap[word].trailing_ones() as usize;
    }
    run
  }

  /// Drops the consumed prefix and shifts the bitmap to match.
  fn compact(&mut self) {
    let drop = (self.read_off - self.base) as usize;
    self.base = self.read_off;
    self.buf.drain(..drop);
    let words = drop / 64;
    let bits = drop % 64;
    if words >= self.bitmap.len() {
      self.bitmap.clear();
    } else {
      self.bitmap.drain(..words);
      if bits != 0 {
        for idx in 0..self.bitmap.len() {
          let cur = self.bitmap[idx];
          let next = self.bitmap.get(idx + 1).copied().unwrap_or(0);
          self.bitmap[idx] = (cur >> bits) | (next << (64 - bits));
        }
      }
      while self.bitmap.last() == Some(&0) {
        self.bitmap.pop();
      }
    }
  }

  /// Whether every byte up to the final size has arrived.
  pub fn complete(&self) -> bool {
    self.final_size == Some(self.read_off)
  }

  /// Absolute offset of the first buffered byte.
  #[must_use]
  #[inline]
  pub const fn base(&self) -> u64 {
    self.base
  }

  /// Current internal buffer length in bytes.
  #[must_use]
  #[inline]
  pub fn buf_len(&self) -> usize {
    self.buf.len()
  }
}

/// Offset, length and FIN flag of one new stream frame.
pub type StreamChunk = (u64, usize, bool);

/// Send half of a stream.
pub struct SendSide {
  /// Buffered bytes; `base` is the absolute offset of the first byte.
  pub buf: Vec<u8>,
  /// Absolute offset of `buf[0]`.
  pub base: u64,
  /// Absolute offset of the first byte not yet placed in a packet.
  pub sent_off: u64,
  /// Absolute offset below which every byte was acknowledged.
  pub acked_off: u64,
  /// Peer's stream-level send limit.
  pub max_data: u64,
  /// Absolute final size once `finish` was called.
  pub fin_off: Option<u64>,
  /// Whether a frame carrying FIN was sent.
  pub fin_sent: bool,
  /// Whether that FIN frame was acknowledged.
  pub fin_acked: bool,
  /// Application error code of a RESET_STREAM this endpoint sent.
  pub reset: Option<u64>,
  /// Application error code of a STOP_SENDING this endpoint sent.
  pub stop_sending: Option<u64>,
  /// Limit reported by the last STREAM_DATA_BLOCKED frame.
  pub blocked_at: Option<u64>,
  /// Whether this stream is already in the connection's send-ready queue.
  pub queued: bool,
  /// Disjoint acknowledged ranges above `acked_off`, keyed by range start.
  acked: BTreeMap<u64, u64>,
}

impl SendSide {
  /// Creates an empty send half with the peer's initial limit.
  pub fn new(max_data: u64) -> Self {
    Self {
      buf: Vec::new(),
      base: 0,
      sent_off: 0,
      acked_off: 0,
      max_data,
      fin_off: None,
      fin_sent: false,
      fin_acked: false,
      reset: None,
      stop_sending: None,
      blocked_at: None,
      queued: false,
      acked: BTreeMap::new(),
    }
  }

  /// Appends application bytes.
  #[inline]
  pub fn push(&mut self, data: &[u8]) {
    self.buf.extend_from_slice(data);
  }

  /// Bytes buffered but not yet sent.
  #[inline]
  pub fn pending(&self) -> u64 {
    self.base + self.buf.len() as u64 - self.sent_off
  }

  /// Marks the current end of buffered data as the final size.
  #[inline]
  pub fn finish(&mut self) {
    if self.fin_off.is_none() {
      self.fin_off = Some(self.base + self.buf.len() as u64);
    }
  }

  /// Whether new data or a FIN frame is waiting.
  #[inline]
  pub fn has_new(&self) -> bool {
    self.pending() > 0
      || self
        .fin_off
        .is_some_and(|off| !self.fin_sent && self.sent_off >= off)
  }

  /// Takes up to `max_len` new bytes, reporting the offset and FIN flag.
  ///
  /// Only `sent_off` and `fin_sent` advance; the caller encodes the bytes
  /// straight from [`Self::buf`], so no intermediate buffer is allocated.
  /// Returns `None` when no new data and no FIN can go out right now.
  pub fn take(&mut self, max_len: usize) -> Option<StreamChunk> {
    let start = self.sent_off;
    let available = self.pending().min(max_len as u64) as usize;
    let fin_at_end = self
      .fin_off
      .is_some_and(|off| off == start + available as u64);
    if available == 0 && !(fin_at_end && !self.fin_sent) {
      return None;
    }
    self.sent_off += available as u64;
    if fin_at_end {
      self.fin_sent = true;
    }
    Some((start, available, fin_at_end))
  }

  /// Drops the unsent tail after a local reset, keeping the bytes already sent.
  #[inline]
  pub fn truncate_unsent(&mut self) {
    self
      .buf
      .truncate((self.sent_off.saturating_sub(self.base)) as usize);
    self.fin_off = None;
    self.fin_sent = false;
    self.fin_acked = false;
  }

  /// Records an acknowledgement for a sent range.
  pub fn on_ack(&mut self, start: u64, end: u64) {
    if end <= self.acked_off {
      return;
    }
    // Merge the new range with at most one predecessor and a run of successors
    // that touch or overlap it, so an ACK costs O(log k) instead of a sort.
    let mut lo = start.max(self.acked_off);
    let mut hi = end;
    let prev = self
      .acked
      .range(..=lo)
      .next_back()
      .map(|(&lo, &hi)| (lo, hi));
    if let Some((prev_lo, prev_hi)) = prev
      && prev_hi >= lo
    {
      lo = prev_lo;
      hi = hi.max(prev_hi);
      self.acked.remove(&prev_lo);
    }
    while let Some((next_lo, next_hi)) =
      { self.acked.range(lo..).next().map(|(&lo, &hi)| (lo, hi)) }
    {
      if next_lo > hi {
        break;
      }
      hi = hi.max(next_hi);
      self.acked.remove(&next_lo);
    }
    self.acked.insert(lo, hi);
    // Retire every range that is now contiguous with the acknowledged prefix.
    while let Some((lo, hi)) = self.acked.first_key_value().map(|(&lo, &hi)| (lo, hi)) {
      if lo > self.acked_off {
        break;
      }
      self.acked_off = self.acked_off.max(hi);
      self.acked.remove(&lo);
    }
    self.compact();
  }

  /// Drops acknowledged bytes once half the buffer is reclaimable.
  fn compact(&mut self) {
    if self.acked_off <= self.base {
      return;
    }
    let drop = (self.acked_off - self.base) as usize;
    if drop * 2 >= self.buf.len() && drop <= self.buf.len() {
      self.buf.drain(..drop);
      self.base = self.acked_off;
    }
  }

  /// Whether the whole send direction is finished and acknowledged.
  ///
  /// A stream with no requested FIN is still writable, so it never counts as
  /// done. A reset stream is done as soon as the reset is queued; the
  /// `RESET_STREAM` frame itself lives in the recovery queue, independent of
  /// the stream table. A FIN that was never put on the wire keeps the stream
  /// alive even when every data byte is already acknowledged.
  pub fn all_acked(&self) -> bool {
    if self.reset.is_some() {
      return true;
    }
    if self.fin_off.is_none() {
      return false;
    }
    let data_done = self.base + self.buf.len() as u64 <= self.acked_off;
    data_done && self.fin_sent && self.fin_acked
  }
}

/// Receive half of a stream.
pub struct RecvSide {
  /// Reassembly of out-of-order frames.
  pub asm: Assembler,
  /// Absolute stream-level limit this endpoint advertised.
  pub max_data: u64,
  /// Receive window size, added to the read offset on window updates.
  pub window: u64,
  /// Whether a STOP_SENDING was sent for this stream.
  pub stop_sent: bool,
  /// Highest offset the peer has sent, for connection flow control.
  pub recv_hi: u64,
  /// Application error code the peer reset the stream with.
  pub reset: Option<u64>,
  /// Whether the application already observed a reset or stop error.
  pub reported: bool,
}

impl RecvSide {
  /// Creates a receive half with `window` bytes of credit.
  pub fn new(window: u64) -> Self {
    Self {
      asm: Assembler::default(),
      max_data: window,
      window,
      stop_sent: false,
      recv_hi: 0,
      reset: None,
      reported: false,
    }
  }
}

/// One stream of a connection.
pub struct Stream {
  /// Stream identifier.
  pub id: u64,
  /// Send half for locally writable streams.
  pub send: Option<SendSide>,
  /// Receive half for remotely writable streams.
  pub recv: Option<RecvSide>,
  /// Whether this stream is already in the connection's reclaim queue.
  pub done_queued: bool,
}

impl Stream {
  /// Bidirectional stream both endpoints opened a half of.
  pub fn bidi(id: u64, send_max: u64, recv_window: u64) -> Self {
    Self {
      id,
      send: Some(SendSide::new(send_max)),
      recv: Some(RecvSide::new(recv_window)),
      done_queued: false,
    }
  }

  /// Stream with only a send half.
  pub fn send_only(id: u64, send_max: u64) -> Self {
    Self {
      id,
      send: Some(SendSide::new(send_max)),
      recv: None,
      done_queued: false,
    }
  }

  /// Stream with only a receive half.
  pub fn recv_only(id: u64, recv_window: u64) -> Self {
    Self {
      id,
      send: None,
      recv: Some(RecvSide::new(recv_window)),
      done_queued: false,
    }
  }
}
