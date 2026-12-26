//! RFC 9000 §2 stream identifiers, send buffers, receive reassembly and
//! per-stream flow-control counters.
//!
//! A connection owns one [`Stream`] per identifier. A locally opened
//! bidirectional stream has both a send and a receive side; a locally opened
//! unidirectional stream has only a send side; the two mirrored shapes cover
//! peer-opened streams. Receive data lands in an [`Assembler`], a contiguous
//! buffer plus sparse out-of-order chunks, so duplicate, overlapping and out-of-order
//! frames all collapse into one ordered byte stream.

use std::collections::{BTreeMap, VecDeque};

use crate::error::{Error, Result};

/// Bounded-node interval tracker for retired stream indices.
///
/// Contiguous retired indices below `front` collapse into `[0, front)`, while
/// out-of-order indices above `front` coalesce into disjoint, non-adjacent
/// closed `[lo, hi]` ranges so memory scales with the active concurrency
/// window rather than lifetime stream count.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct RetiredSet {
  /// Contiguous prefix `[0, front)` of retired indices (or `[0, u64::MAX]` when `full` is set).
  front: u64,
  /// Set once every `u64` up to and including `u64::MAX` has been retired.
  full: bool,
  /// Disjoint, non-adjacent closed intervals `[lo, hi]` with `lo > front`.
  ranges: BTreeMap<u64, u64>,
  /// Total number of distinct retired indices.
  count: u64,
}

impl RetiredSet {
  /// Inserts `index`, returning `true` if it was not already retired.
  pub fn insert(&mut self, index: u64) -> bool {
    if self.full || index < self.front {
      return false;
    }
    if index == self.front {
      let next_hi = index
        .checked_add(1)
        .and_then(|next| self.ranges.remove(&next));
      let tail = match next_hi {
        Some(hi) => hi,
        None => index,
      };
      match tail.checked_add(1) {
        Some(new_front) => self.front = new_front,
        None => {
          self.front = u64::MAX;
          self.full = true;
        }
      }
      self.count = self.count.saturating_add(1);
      return true;
    }
    let prev = self
      .ranges
      .range(..=index)
      .next_back()
      .map(|(&lo, &hi)| (lo, hi));
    if let Some((_, prev_hi)) = prev
      && index <= prev_hi
    {
      return false;
    }
    self.count = self.count.saturating_add(1);
    let merge_prev = prev.filter(|&(_, prev_hi)| prev_hi.checked_add(1) == Some(index));
    let next_hi = index
      .checked_add(1)
      .and_then(|next| self.ranges.remove(&next));
    match (merge_prev, next_hi) {
      (Some((prev_lo, _)), Some(hi)) => {
        self.ranges.insert(prev_lo, hi);
      }
      (Some((prev_lo, _)), None) => {
        self.ranges.insert(prev_lo, index);
      }
      (None, Some(hi)) => {
        self.ranges.insert(index, hi);
      }
      (None, None) => {
        self.ranges.insert(index, index);
      }
    }
    true
  }

  /// Returns `true` when `index` has been retired.
  #[inline]
  #[must_use]
  pub fn contains(&self, index: u64) -> bool {
    if self.full || index < self.front {
      return true;
    }
    self
      .ranges
      .range(..=index)
      .next_back()
      .is_some_and(|(_, &hi)| index <= hi)
  }

  /// Contiguous retired prefix upper bound (`[0, front)` are all retired).
  #[inline]
  #[must_use]
  pub const fn front(&self) -> u64 {
    self.front
  }

  /// Total number of retired stream indices recorded so far.
  #[inline]
  #[must_use]
  pub const fn count(&self) -> u64 {
    self.count
  }

  /// Number of non-adjacent out-of-order intervals currently stored.
  #[inline]
  #[must_use]
  pub fn range_cnt(&self) -> usize {
    self.ranges.len()
  }
}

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

const MAX_CHUNK_MERGE_BYTES: usize = 64 * 1024;
const SHRINK_HEAD_CAP_THRESHOLD: usize = 64 * 1024;
/// Maximum number of disjoint out-of-order chunks kept in [`Assembler`].
pub const MAX_SPARSE_CHUNKS: usize = 4096;

/// Received stream bytes as a contiguous head buffer plus sparse non-overlapping
/// out-of-order chunks, allocating only for bytes actually received.
#[derive(Default)]
pub struct Assembler {
  /// Contiguous unread bytes anchored at `base`.
  buf: Vec<u8>,
  /// Sparse out-of-order byte chunks keyed by absolute start offset (`> base + buf.len()`).
  chunks: BTreeMap<u64, VecDeque<u8>>,
  /// Total bytes currently held across `chunks`.
  chunk_bytes: usize,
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
    if self.buf.is_empty() {
      self.base = self.read_off;
    }
    let contig_end = self.base + self.buf.len() as u64;
    if end <= contig_end {
      self.recv_hi = self.recv_hi.max(end);
      return Ok(());
    }
    let start = offset.max(contig_end);
    let slice = &data[(start - offset) as usize..];
    if start == contig_end {
      self.recv_hi = self.recv_hi.max(end);
      self.buf.extend_from_slice(slice);
      self.promote_chunks();
    } else {
      self.insert_sparse(start, slice)?;
      self.recv_hi = self.recv_hi.max(end);
    }
    Ok(())
  }

  /// Promotes any sparse chunks that have become contiguous with `self.buf`.
  fn promote_chunks(&mut self) {
    loop {
      let contig_end = self.base + self.buf.len() as u64;
      let Some((&chunk_off, _)) = self.chunks.first_key_value() else {
        break;
      };
      if chunk_off > contig_end {
        break;
      }
      let Some(chunk) = self.chunks.remove(&chunk_off) else {
        break;
      };
      self.chunk_bytes -= chunk.len();
      let chunk_end = chunk_off + chunk.len() as u64;
      if chunk_end > contig_end {
        let mut skip = (contig_end - chunk_off) as usize;
        let (head, tail) = chunk.as_slices();
        if skip < head.len() {
          self.buf.extend_from_slice(&head[skip..]);
          self.buf.extend_from_slice(tail);
        } else {
          skip -= head.len();
          self.buf.extend_from_slice(&tail[skip..]);
        }
      }
    }
  }

  /// Inserts a strictly out-of-order range `[start, start + data.len())` into
  /// non-overlapping `chunks` without allocating zero-filled holes.
  fn insert_sparse(&mut self, mut start: u64, mut data: &[u8]) -> Result<()> {
    let end = start + data.len() as u64;
    if let Some((&prev_off, prev_buf)) = self.chunks.range(..=start).next_back() {
      let prev_end = prev_off + prev_buf.len() as u64;
      if prev_end >= end {
        return Ok(());
      }
      if prev_end > start {
        let skip = (prev_end - start) as usize;
        data = &data[skip..];
        start = prev_end;
      }
    }

    while start < end {
      let next_overlap = self
        .chunks
        .range(start..end)
        .next()
        .map(|(&off, buf)| (off, off + buf.len() as u64));
      let (seg_end, next_end) = match next_overlap {
        Some((off, n_end)) => (off, Some(n_end)),
        None => (end, None),
      };
      if seg_end > start {
        let seg_len = (seg_end - start) as usize;
        self.push_disjoint_chunk(start, &data[..seg_len])?;
        self.recv_hi = self.recv_hi.max(seg_end);
        data = &data[seg_len..];
        start = seg_end;
      }
      if let Some(n_end) = next_end {
        if n_end >= end {
          break;
        }
        let skip = (n_end - start) as usize;
        data = &data[skip..];
        start = n_end;
      }
    }
    Ok(())
  }

  fn prepend_slice(dq: &mut VecDeque<u8>, slice: &[u8]) {
    dq.reserve(slice.len());
    for &byte in slice.iter().rev() {
      dq.push_front(byte);
    }
  }

  fn append_deque(dst: &mut VecDeque<u8>, src: &VecDeque<u8>) {
    let (head, tail) = src.as_slices();
    dst.reserve(src.len());
    dst.extend(head.iter().copied());
    dst.extend(tail.iter().copied());
  }

  fn prepend_deque(dst: &mut VecDeque<u8>, src: &VecDeque<u8>) {
    let (head, tail) = src.as_slices();
    dst.reserve(src.len());
    for &byte in tail.iter().rev() {
      dst.push_front(byte);
    }
    for &byte in head.iter().rev() {
      dst.push_front(byte);
    }
  }

  fn push_disjoint_chunk(&mut self, start: u64, slice: &[u8]) -> Result<()> {
    let next_off = start + slice.len() as u64;
    let merged_prev_len =
      self
        .chunks
        .range(..start)
        .next_back()
        .and_then(|(&prev_off, prev_buf)| {
          let len = prev_buf.len().saturating_add(slice.len());
          (prev_off + prev_buf.len() as u64 == start && len <= MAX_CHUNK_MERGE_BYTES)
            .then_some((prev_off, len))
        });
    if let Some((prev_off, new_len)) = merged_prev_len {
      let next_len = self
        .chunks
        .get(&next_off)
        .filter(|next_buf| new_len.saturating_add(next_buf.len()) <= MAX_CHUNK_MERGE_BYTES)
        .map(VecDeque::len);
      if let Some(next_len) = next_len {
        if new_len >= next_len {
          if let Some(next_buf) = self.chunks.remove(&next_off)
            && let Some(prev_mut) = self.chunks.get_mut(&prev_off)
          {
            prev_mut.reserve(slice.len() + next_buf.len());
            prev_mut.extend(slice.iter().copied());
            Self::append_deque(prev_mut, &next_buf);
          }
        } else if let Some(prev_buf) = self.chunks.remove(&prev_off)
          && let Some(mut next_buf) = self.chunks.remove(&next_off)
        {
          Self::prepend_slice(&mut next_buf, slice);
          Self::prepend_deque(&mut next_buf, &prev_buf);
          self.chunks.insert(prev_off, next_buf);
        }
      } else if let Some(prev_mut) = self.chunks.get_mut(&prev_off) {
        prev_mut.extend(slice.iter().copied());
      }
      self.chunk_bytes += slice.len();
      return Ok(());
    }

    let can_merge_next = self
      .chunks
      .get(&next_off)
      .is_some_and(|next_buf| slice.len().saturating_add(next_buf.len()) <= MAX_CHUNK_MERGE_BYTES);
    if can_merge_next && let Some(mut next_buf) = self.chunks.remove(&next_off) {
      Self::prepend_slice(&mut next_buf, slice);
      self.chunk_bytes += slice.len();
      self.chunks.insert(start, next_buf);
      return Ok(());
    }

    if self.chunks.len() >= MAX_SPARSE_CHUNKS {
      return Err(Error::FlowControl);
    }
    self.chunk_bytes += slice.len();
    self.chunks.insert(start, VecDeque::from(slice.to_vec()));
    Ok(())
  }

  /// Copies contiguous readable bytes into `out`, returning the count.
  pub fn read(&mut self, out: &mut [u8]) -> usize {
    let rel = (self.read_off - self.base) as usize;
    let avail = self.buf.len().saturating_sub(rel);
    let take = avail.min(out.len());
    if take > 0 {
      out[..take].copy_from_slice(&self.buf[rel..rel + take]);
      self.read_off += take as u64;
    }
    let drop = (self.read_off - self.base) as usize;
    if drop == self.buf.len() {
      self.base = self.read_off;
      self.buf.clear();
      if self.buf.capacity() > SHRINK_HEAD_CAP_THRESHOLD {
        self.buf = Vec::new();
      }
    } else if drop > 0 && drop * 2 >= self.buf.len() {
      self.base = self.read_off;
      self.buf.drain(..drop);
    }
    take
  }

  /// Bytes readable without waiting for another frame.
  pub fn readable(&self) -> usize {
    self
      .buf
      .len()
      .saturating_sub((self.read_off - self.base) as usize)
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

  /// Current internal buffered byte count across contiguous head and sparse chunks.
  #[must_use]
  #[inline]
  pub fn buf_len(&self) -> usize {
    self.buf.len() + self.chunk_bytes
  }

  /// Current number of disjoint out-of-order chunks retained.
  #[must_use]
  #[inline]
  pub fn sparse_chunk_cnt(&self) -> usize {
    self.chunks.len()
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
