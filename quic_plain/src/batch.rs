//! Batched UDP send/receive helpers, GSO/GRO offload, packet buffer recycling,
//! and explicit runtime capability/telemetry reporting for `hio_quic_plain`.

use std::{collections::VecDeque, net::SocketAddr, slice::Chunks, time::Duration};

use hio_buf::SizeClass;
use hio_exec::timeout;
use hio_trait::{ErrorKind, IoSliceRaw, IoVecBuf, ReactorKind, UdpBatch, UdpDriver};
use hio_udp::{BATCH_CAP, SegSize, UdpError, UdpSock};

/// Maximum number of recycled datagram buffers kept per endpoint.
pub(crate) const POOL_CAP: usize = BATCH_CAP * 4;
/// Explicit timeout applied to async batched send fallbacks.
pub(crate) const SEND_TIMEOUT: Duration = Duration::from_millis(200);

/// Observed runtime capabilities of a bound [`PlainEndpoint`](crate::PlainEndpoint).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointCaps {
  /// Reactor backend powering the endpoint socket.
  pub reactor: ReactorKind,
  /// Whether `set_gro(true)` succeeded on the underlying socket.
  pub gro_enabled: bool,
  /// Maximum GSO segment payload reported by the socket (`1` = disabled).
  pub gso_max_seg: u16,
  /// Whether multi-segment GSO offload is active (`gso_max_seg > 1`).
  pub gso_enabled: bool,
  /// Whether the backend uses registered sparse/fixed file descriptors.
  pub fixed_fd: bool,
  /// Whether the backend uses registered fixed transfer buffers.
  pub fixed_buf: bool,
  /// Whether the driver-managed buffer ring/pool is initialized.
  pub buf_ring_active: bool,
  /// Maximum datagrams submitted or harvested per batch call.
  pub batch_cap: usize,
}

/// Cumulative batching, offload, pool reuse, and timeout statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EndpointStats {
  /// Number of `recv_batch` completions.
  pub rx_batches: u64,
  /// Number of datagram slots harvested from `recv_batch`.
  pub rx_datagrams: u64,
  /// Number of logical segments produced after GRO splitting.
  pub rx_gro_segments: u64,
  /// Total outbound batch/GSO/fallback submit calls.
  pub tx_submits: u64,
  /// Total outbound datagrams accepted across all paths.
  pub tx_datagrams: u64,
  /// Number of `try_send_gso_vec` submissions.
  pub tx_gso_submits: u64,
  /// Number of segments accepted via GSO.
  pub tx_gso_segments: u64,
  /// Number of `try_send_slice_batch` submissions.
  pub tx_batch_submits: u64,
  /// Number of datagrams accepted via `try_send_slice_batch`.
  pub tx_batch_datagrams: u64,
  /// Number of async `send_batch` fallback submissions.
  pub tx_fallback_submits: u64,
  /// Outbound packet buffer allocations satisfied from the recycle pool.
  pub pool_hits: u64,
  /// Outbound packet buffer allocations that allocated a fresh `Vec<u8>`.
  pub pool_misses: u64,
  /// Number of async batched sends aborted by timeout.
  pub send_timeouts: u64,
  /// Number of permanent datagram send failures observed.
  pub tx_send_errs: u64,
  /// Number of outbound datagrams dropped after permanent failures or send timeouts.
  pub tx_dropped_pkts: u64,
  /// Cumulative per-connection timer/transmit visits by the transmit loop.
  pub tx_conn_polls: u64,
  /// Inbound Initial handshakes rejected due to reaching `max_conn`.
  pub rx_conn_rejected: u64,
}

impl EndpointStats {
  /// Average outbound datagrams delivered per submit call.
  pub fn avg_tx_pkts_per_submit(&self) -> f64 {
    if self.tx_submits == 0 {
      0.0
    } else {
      self.tx_datagrams as f64 / self.tx_submits as f64
    }
  }

  /// Average inbound datagrams harvested per batch completion.
  pub fn avg_rx_pkts_per_batch(&self) -> f64 {
    if self.rx_batches == 0 {
      0.0
    } else {
      self.rx_datagrams as f64 / self.rx_batches as f64
    }
  }

  /// Copies transmit-side counters from `src` without overwriting receive-side counters.
  pub(crate) fn copy_tx_from(&mut self, src: &Self) {
    self.tx_submits = src.tx_submits;
    self.tx_datagrams = src.tx_datagrams;
    self.tx_gso_submits = src.tx_gso_submits;
    self.tx_gso_segments = src.tx_gso_segments;
    self.tx_batch_submits = src.tx_batch_submits;
    self.tx_batch_datagrams = src.tx_batch_datagrams;
    self.tx_fallback_submits = src.tx_fallback_submits;
    self.pool_hits = src.pool_hits;
    self.pool_misses = src.pool_misses;
    self.send_timeouts = src.send_timeouts;
    self.tx_send_errs = src.tx_send_errs;
    self.tx_dropped_pkts = src.tx_dropped_pkts;
  }
}

/// Reusable per-endpoint datagram buffer pool.
pub(crate) struct PacketPool {
  free: Vec<Vec<u8>>,
  hits: u64,
  misses: u64,
}

impl PacketPool {
  pub(crate) fn new() -> Self {
    Self {
      free: Vec::with_capacity(POOL_CAP),
      hits: 0,
      misses: 0,
    }
  }

  /// Borrows a cleared buffer with at least `min_cap` capacity.
  pub(crate) fn take(&mut self, min_cap: usize) -> Vec<u8> {
    if let Some(mut buf) = self.free.pop() {
      buf.clear();
      if buf.capacity() < min_cap {
        buf.reserve(min_cap - buf.capacity());
      }
      self.hits = self.hits.saturating_add(1);
      buf
    } else {
      self.misses = self.misses.saturating_add(1);
      Vec::with_capacity(min_cap)
    }
  }

  /// Returns `buf` to the pool if below [`POOL_CAP`].
  pub(crate) fn put(&mut self, mut buf: Vec<u8>) {
    buf.clear();
    if self.free.len() < POOL_CAP {
      self.free.push(buf);
    }
  }

  /// Copies cumulative pool hit/miss counters into `stats`.
  pub(crate) fn sync_stats(&self, stats: &mut EndpointStats) {
    stats.pool_hits = self.hits;
    stats.pool_misses = self.misses;
  }
}

/// Probes explicit socket and driver capabilities at endpoint bind time.
pub(crate) fn probe_caps<D: UdpDriver>(sock: &UdpSock<D>) -> EndpointCaps {
  let gro_enabled = sock.set_gro(true).is_ok();
  let gso_max_seg = sock.gso_max_seg();
  let drv_cap = sock.net_core().driver().cap();
  let buf_ring_active = sock.net_core().pool().is_driver_init();
  EndpointCaps {
    reactor: drv_cap.reactor,
    gro_enabled,
    gso_max_seg,
    gso_enabled: gso_max_seg > 1,
    fixed_fd: drv_cap.fixed_fd,
    fixed_buf: drv_cap.fixed_buf,
    buf_ring_active,
    batch_cap: BATCH_CAP,
  }
}

/// Selects the pool size class covering `max_udp` datagrams.
#[inline]
pub(crate) fn recv_batch_class(max_udp: usize) -> SizeClass {
  SizeClass::for_size(max_udp.max(1)).unwrap_or(SizeClass::K16)
}

/// Splits a GRO-coalesced datagram payload into zero-allocation segment slices.
///
/// When `gso_seg` is zero or at least `data.len()`, yields `data` unchanged (or
/// an empty iterator when `data` is empty).
pub fn split_gro_segments(data: &[u8], gso_seg: u16) -> Chunks<'_, u8> {
  let seg = usize::from(gso_seg);
  let width = if seg == 0 || seg >= data.len() {
    data.len().max(1)
  } else {
    seg
  };
  data.chunks(width)
}

#[inline]
fn is_transient_send_err(err: &UdpError) -> bool {
  matches!(
    err,
    UdpError::Io(io) if matches!(io.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
  )
}

struct RecycleSendBatch {
  buf_li: Vec<Vec<u8>>,
  addr_li: Vec<SocketAddr>,
}

impl RecycleSendBatch {
  fn new(cap: usize) -> Self {
    let cap = cap.min(BATCH_CAP);
    Self {
      buf_li: Vec::with_capacity(cap),
      addr_li: Vec::with_capacity(cap),
    }
  }

  #[inline]
  fn len(&self) -> usize {
    self.buf_li.len()
  }

  #[inline]
  const fn cap(&self) -> usize {
    BATCH_CAP
  }

  #[inline]
  fn push(&mut self, dest: SocketAddr, buf: Vec<u8>) {
    self.buf_li.push(buf);
    self.addr_li.push(dest);
  }
}

// SAFETY: Every payload buffer in `buf_li` is decomposed via
// `<Vec<Vec<u8>> as IoVecBuf>::into_raw_vec`, keeping all owner tokens alive in
// `Raw`, and `addr_li` is paired 1-to-1 up to `cnt`. `from_raw_batch` restores
// `buf_li` strictly from that un-restored token table.
unsafe impl UdpBatch for RecycleSendBatch {
  type Raw = (<Vec<Vec<u8>> as IoVecBuf>::Raw, Vec<SocketAddr>);

  #[inline]
  fn batch_len(&self) -> usize {
    self.buf_li.len()
  }

  #[inline]
  fn batch_cap(&self) -> usize {
    BATCH_CAP
  }

  fn into_raw_batch(
    self,
    slice_li: &mut [IoSliceRaw],
    addr_li: &mut [SocketAddr],
  ) -> (Self::Raw, usize) {
    let Self {
      buf_li,
      addr_li: queued_addrs,
    } = self;
    let cnt = buf_li.len().min(slice_li.len()).min(addr_li.len());
    let (raw, wrote) = buf_li.into_raw_vec(&mut slice_li[..cnt]);
    for (slot, addr) in addr_li.iter_mut().take(cnt).zip(&queued_addrs) {
      *slot = *addr;
    }
    ((raw, queued_addrs), wrote)
  }

  /// # Safety
  /// Inherits the contract of [`UdpBatch::from_raw_batch`].
  unsafe fn from_raw_batch(raw: Self::Raw) -> Self {
    let (raw, addr_li) = raw;
    // SAFETY: `raw` is an un-restored token table produced by `into_raw_batch`.
    let buf_li = unsafe { <Vec<Vec<u8>> as IoVecBuf>::from_raw(raw) };
    Self { buf_li, addr_li }
  }
}

fn requeue_front(
  pending: &mut VecDeque<(SocketAddr, Vec<u8>)>,
  addrs: Vec<SocketAddr>,
  bufs: Vec<Vec<u8>>,
) {
  for (dest, buf) in addrs.into_iter().zip(bufs).rev() {
    pending.push_front((dest, buf));
  }
}

/// Drains `pending` using GSO coalescing, non-blocking batch send, and timed
/// async batch fallback, recycling every accepted buffer into `pool`.
pub(crate) async fn flush_batch<D: UdpDriver>(
  sock: &UdpSock<D>,
  gso_max_seg: u16,
  pending: &mut VecDeque<(SocketAddr, Vec<u8>)>,
  pool: &mut PacketPool,
  stats: &mut EndpointStats,
) {
  while !pending.is_empty() {
    let take = pending.len().min(BATCH_CAP);
    let addr = pending[0].0;
    let mut addr_cnt = 1;
    while addr_cnt < take && pending[addr_cnt].0 == addr {
      addr_cnt += 1;
    }
    let first_len = pending[0].1.len();
    let mut same_len_cnt = 1;
    while same_len_cnt < addr_cnt && pending[same_len_cnt].1.len() == first_len {
      same_len_cnt += 1;
    }

    let gso_ok = same_len_cnt >= 2 && first_len >= 2 && first_len <= usize::from(gso_max_seg);
    let try_res = {
      let mut seg_li: [&[u8]; BATCH_CAP] = [&[]; BATCH_CAP];
      for (slot, (_, pkt)) in seg_li.iter_mut().zip(pending.iter().take(addr_cnt)) {
        *slot = pkt.as_slice();
      }
      if gso_ok && let Some(seg) = SegSize::new(first_len as u16) {
        sock
          .try_send_gso_vec(&seg_li[..same_len_cnt], addr, seg)
          .map(|r| {
            r.map(|byte_cnt| {
              let segs = (byte_cnt / first_len).min(same_len_cnt);
              (segs, true)
            })
          })
      } else {
        sock
          .try_send_slice_batch(&seg_li[..addr_cnt], &[addr])
          .map(|r| r.map(|cnt| (cnt.min(addr_cnt), false)))
      }
    };

    match try_res {
      Some(Ok((sent, used_gso))) => {
        if sent == 0 {
          break;
        }
        stats.tx_submits = stats.tx_submits.saturating_add(1);
        stats.tx_datagrams = stats.tx_datagrams.saturating_add(sent as u64);
        if used_gso {
          stats.tx_gso_submits = stats.tx_gso_submits.saturating_add(1);
          stats.tx_gso_segments = stats.tx_gso_segments.saturating_add(sent as u64);
        } else {
          stats.tx_batch_submits = stats.tx_batch_submits.saturating_add(1);
          stats.tx_batch_datagrams = stats.tx_batch_datagrams.saturating_add(sent as u64);
        }
        for _ in 0..sent {
          if let Some((_, buf)) = pending.pop_front() {
            pool.put(buf);
          }
        }
      }
      Some(Err(err)) => {
        if is_transient_send_err(&err) {
          break;
        }
        stats.tx_send_errs = stats.tx_send_errs.saturating_add(1);
        // Drop the failing destination prefix so one unreachable peer cannot
        // starve other connections sharing this endpoint.
        let mut dropped = 0_u64;
        for _ in 0..addr_cnt {
          if let Some((_, buf)) = pending.pop_front() {
            pool.put(buf);
            dropped = dropped.saturating_add(1);
          }
        }
        stats.tx_dropped_pkts = stats.tx_dropped_pkts.saturating_add(dropped);
      }
      None => {
        // Socket buffer full: fall back to a timed async `send_batch`.
        let mut batch = RecycleSendBatch::new(addr_cnt);
        while batch.len() < addr_cnt && batch.len() < batch.cap() {
          let Some((dest, buf)) = pending.pop_front() else {
            break;
          };
          batch.push(dest, buf);
        }
        let batch_cnt = batch.len();
        if batch_cnt == 0 {
          break;
        }
        stats.tx_fallback_submits = stats.tx_fallback_submits.saturating_add(1);
        match timeout(SEND_TIMEOUT, sock.send_batch(batch)).await {
          Ok((Ok(sent), mut returned)) => {
            let sent = sent.min(returned.len());
            stats.tx_submits = stats.tx_submits.saturating_add(1);
            stats.tx_datagrams = stats.tx_datagrams.saturating_add(sent as u64);
            let tail_addrs = returned.addr_li.split_off(sent);
            let tail_bufs = returned.buf_li.split_off(sent);
            for buf in returned.buf_li {
              pool.put(buf);
            }
            if !tail_bufs.is_empty() {
              requeue_front(pending, tail_addrs, tail_bufs);
              break;
            }
          }
          Ok((Err(err), returned)) => {
            if is_transient_send_err(&err) {
              requeue_front(pending, returned.addr_li, returned.buf_li);
              break;
            }
            stats.tx_send_errs = stats.tx_send_errs.saturating_add(1);
            stats.tx_dropped_pkts = stats.tx_dropped_pkts.saturating_add(returned.len() as u64);
            for buf in returned.buf_li {
              pool.put(buf);
            }
          }
          Err(_) => {
            stats.send_timeouts = stats.send_timeouts.saturating_add(1);
            stats.tx_dropped_pkts = stats.tx_dropped_pkts.saturating_add(batch_cnt as u64);
            break;
          }
        }
      }
    }
  }
  pool.sync_stats(stats);
}
