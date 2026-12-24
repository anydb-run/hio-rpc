//! Datagram send queue flushing (GSO & batching), buffer recycling, and
//! path-MTU / permanent send failure handling.

use std::{collections::VecDeque, mem, net::SocketAddr, time::Instant};

use hio_trait::{ErrorKind, UdpDriver};
use hio_udp::{BATCH_CAP, SegSize, UdpError};

use super::Endpoint;
use crate::error::{Error, Result};

/// Datagrams flushed in one system call.
const FLUSH_CAP: usize = BATCH_CAP;

/// Upper bound on recycled datagram buffers held by one endpoint.
pub(super) const POOL_CAP: usize = FLUSH_CAP * 4;

/// Returns `buf` to the datagram pool unless it already holds [`POOL_CAP`].
#[inline]
pub(crate) fn recycle_buf(pool: &mut Vec<Vec<u8>>, mut buf: Vec<u8>) {
  buf.clear();
  if pool.len() < POOL_CAP {
    pool.push(buf);
  }
}

impl<D: UdpDriver> Endpoint<D> {
  /// Drains the queue, preferring GSO when every datagram in a
  /// same-destination prefix also shares one size.
  ///
  /// Only the accepted prefix leaves the queue, so the remaining datagrams stay
  /// in FIFO order instead of being appended behind newer ones. A send that
  /// cannot proceed leaves the queue untouched and hands the first socket error,
  /// with the size of the rejected datagram, to the caller; `None` reports a
  /// non-blocking socket that would have waited.
  pub(super) fn flush(
    &self,
    pending: &mut VecDeque<(SocketAddr, Vec<u8>)>,
  ) -> Option<(SocketAddr, usize, UdpError)> {
    while !pending.is_empty() {
      let take = pending.len().min(FLUSH_CAP);
      let addr = pending[0].0;
      let mut addr_cnt = 1;
      while addr_cnt < take && pending[addr_cnt].0 == addr {
        addr_cnt += 1;
      }
      let len = pending[0].1.len();
      let mut same_len_cnt = 1;
      while same_len_cnt < addr_cnt && pending[same_len_cnt].1.len() == len {
        same_len_cnt += 1;
      }
      let gso_seg = if same_len_cnt >= 2 && len <= usize::from(self.sock.gso_max_seg()) {
        u16::try_from(len).ok().and_then(SegSize::new)
      } else {
        None
      };
      let mut seg_li: [&[u8]; FLUSH_CAP] = [&[]; FLUSH_CAP];
      for (slot, (_, datagram)) in seg_li.iter_mut().zip(pending.iter()) {
        *slot = datagram.as_slice();
      }
      let sent = if let Some(seg) = gso_seg {
        match self
          .sock
          .try_send_gso_vec(&seg_li[..same_len_cnt], addr, seg)
        {
          Some(Ok(byte_cnt)) => (byte_cnt / len).min(same_len_cnt),
          Some(Err(err)) => return Some((addr, pending[0].1.len(), err)),
          None => return None,
        }
      } else {
        // One address broadcasts to every payload in the call.
        match self.sock.try_send_slice_batch(&seg_li[..addr_cnt], &[addr]) {
          Some(Ok(cnt)) => cnt.min(addr_cnt),
          Some(Err(err)) => return Some((addr, pending[0].1.len(), err)),
          None => return None,
        }
      };
      if sent == 0 {
        return None;
      }
      {
        let mut inner = self.inner.borrow_mut();
        for _ in 0..sent {
          let Some((_, buf)) = pending.pop_front() else {
            break;
          };
          recycle_buf(&mut inner.pool, buf);
        }
      }
    }
    None
  }

  /// Converges on errors that retrying the same datagram cannot fix.
  pub(super) fn on_send_failure(
    &self,
    addr: SocketAddr,
    rejected: usize,
    err: UdpError,
    pending: &mut VecDeque<(SocketAddr, Vec<u8>)>,
    now: Instant,
  ) -> Result<()> {
    if is_transient_send_err(&err) {
      return Ok(());
    }
    let mut inner = self.inner.borrow_mut();
    drop_pending(&mut inner.pool, pending, addr);
    if is_message_too_long(&err) {
      if inner.shrink_peer(addr, rejected, now) {
        return Err(Error::Closed);
      }
      return Ok(());
    }
    // A permanent error means the path to this peer is gone. Drain only its
    // connections so one unreachable peer cannot starve the others.
    inner.drain_peer(addr, &err.to_string(), now);
    Ok(())
  }
}

/// Drops every queued datagram bound for `addr`, recycling its buffer.
pub(super) fn drop_pending(
  pool: &mut Vec<Vec<u8>>,
  pending: &mut VecDeque<(SocketAddr, Vec<u8>)>,
  addr: SocketAddr,
) {
  pending.retain_mut(|(dst, buf)| {
    if *dst != addr {
      return true;
    }
    recycle_buf(pool, mem::take(buf));
    false
  });
}

/// Whether retrying the same datagram may succeed once the socket is ready.
#[inline]
pub(super) fn is_transient_send_err(err: &UdpError) -> bool {
  matches!(
    err,
    UdpError::Io(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
  )
}

/// Whether the socket rejected a datagram because it exceeds the path MTU.
#[inline]
pub(super) fn is_message_too_long(err: &UdpError) -> bool {
  matches!(err, UdpError::Io(err) if err.kind() == ErrorKind::MessageTooLong)
}
