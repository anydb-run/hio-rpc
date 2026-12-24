//! Bidirectional stream handle and cancel-safe read/write guards over [`EndpointInner`].

use std::{future::poll_fn, rc::Rc, task::Poll, time::Instant};

use hio_quic_core::{
  error::{Error, Result},
  stream::MAX_SEND_BUF,
};
use hio_trait::UdpDriver;

use crate::endpoint::{ConnRef, EndpointInner};

struct StreamRecvGuard<'a> {
  conn: &'a ConnRef,
  id: u64,
  armed: bool,
}

impl Drop for StreamRecvGuard<'_> {
  fn drop(&mut self) {
    if self.armed
      && let Some(st) = self.conn.borrow_mut().stream_map.get_mut(&self.id)
    {
      st.recv_waker.clear();
    }
  }
}

struct StreamSendGuard<'a> {
  conn: &'a ConnRef,
  id: u64,
  armed: bool,
}

impl Drop for StreamSendGuard<'_> {
  fn drop(&mut self) {
    if self.armed
      && let Some(st) = self.conn.borrow_mut().stream_map.get_mut(&self.id)
    {
      st.send_waker.clear();
    }
  }
}

/// Bidirectional stream over a plaintext QUIC connection.
pub struct PlainStream<D: UdpDriver> {
  inner: Rc<EndpointInner<D>>,
  conn: ConnRef,
  id: u64,
}

impl<D: UdpDriver> PlainStream<D> {
  pub(crate) fn new(inner: Rc<EndpointInner<D>>, conn: ConnRef, id: u64) -> Self {
    Self { inner, conn, id }
  }
}

impl<D: UdpDriver> Drop for PlainStream<D> {
  fn drop(&mut self) {
    self.conn.borrow_mut().on_stream_handle_drop(self.id);
    self.inner.schedule_conn(&self.conn, Instant::now());
  }
}

impl<D: UdpDriver + 'static> PlainStream<D> {
  /// Returns the RFC 9000 stream identifier.
  pub fn id(&self) -> u64 {
    self.id
  }

  /// Sends bytes on this stream with bounded send-buffer backpressure.
  pub async fn send(&mut self, data: &[u8]) -> Result<()> {
    if data.is_empty() {
      return Ok(());
    }
    let mut written = 0_usize;
    while written < data.len() {
      let mut guard = StreamSendGuard {
        conn: &self.conn,
        id: self.id,
        armed: false,
      };
      let n = poll_fn(|cx| {
        let mut conn = self.conn.borrow_mut();
        if conn.is_closing_or_closed() {
          return Poll::Ready(Err(conn.close_err_or_closed()));
        }
        let Some(st) = conn.stream_map.get_mut(&self.id) else {
          return Poll::Ready(Err(Error::StreamState));
        };
        if let Some(code) = st.send.stop_sending {
          return Poll::Ready(Err(Error::StreamStop(code)));
        }
        if let Some(code) = st.send.reset {
          return Poll::Ready(Err(Error::StreamReset(code)));
        }
        if st.send.fin_off.is_some() {
          return Poll::Ready(Err(Error::StreamState));
        }
        let room = MAX_SEND_BUF.saturating_sub(st.send.buf.len());
        if room == 0 {
          st.send_waker.set(cx.waker());
          guard.armed = true;
          return Poll::Pending;
        }
        let take = room.min(data.len() - written);
        st.send.push(&data[written..written + take]);
        st.send_waker.clear();
        guard.armed = false;
        conn.queue_send(self.id);
        Poll::Ready(Ok(take))
      })
      .await?;
      drop(guard);
      written += n;
      self.inner.schedule_conn(&self.conn, Instant::now());
    }
    Ok(())
  }

  /// Marks the send half finished (`FIN`).
  pub async fn finish(&mut self) -> Result<()> {
    let mut conn = self.conn.borrow_mut();
    if conn.is_closing_or_closed() {
      return Err(conn.close_err_or_closed());
    }
    let st = conn
      .stream_map
      .get_mut(&self.id)
      .ok_or(Error::StreamState)?;
    if let Some(code) = st.send.stop_sending {
      return Err(Error::StreamStop(code));
    }
    if let Some(code) = st.send.reset {
      return Err(Error::StreamReset(code));
    }
    st.send.finish();
    conn.queue_send(self.id);
    drop(conn);
    self.inner.schedule_conn(&self.conn, Instant::now());
    Ok(())
  }

  /// Sends bytes followed by `FIN`.
  pub async fn send_and_finish(&mut self, data: &[u8]) -> Result<()> {
    self.send(data).await?;
    self.finish().await
  }

  /// Reads the next contiguous chunk without allocating before data is ready.
  pub async fn recv_chunk(&mut self, max_len: usize) -> Result<Vec<u8>> {
    if max_len == 0 {
      return Ok(Vec::new());
    }
    let mut guard = StreamRecvGuard {
      conn: &self.conn,
      id: self.id,
      armed: false,
    };
    let (res, need_tx) = poll_fn(|cx| {
      let mut conn = self.conn.borrow_mut();
      let is_closed = conn.is_closing_or_closed();
      let close_err = if is_closed {
        Some(conn.close_err_or_closed())
      } else {
        None
      };
      let Some(st) = conn.stream_map.get_mut(&self.id) else {
        return Poll::Ready((
          match close_err {
            Some(err) if !is_clean_close(&err) => Err(err),
            _ => Ok(Vec::new()),
          },
          false,
        ));
      };
      let avail = st.recv.asm.readable();
      if avail > 0 {
        let mut buf = vec![0_u8; avail.min(max_len)];
        let n = st.recv.asm.read(&mut buf);
        buf.truncate(n);
        st.recv_waker.clear();
        guard.armed = false;
        let prev_ctrl = conn.ctrl_li.len();
        conn.on_stream_bytes_read(self.id, n as u64);
        let notify = conn.ctrl_li.len() > prev_ctrl;
        return Poll::Ready((Ok(buf), notify));
      }
      if st.recv.asm.complete() {
        st.recv_waker.clear();
        guard.armed = false;
        return Poll::Ready((Ok(Vec::new()), false));
      }
      if let Some(code) = st.recv.reset {
        st.recv_waker.clear();
        guard.armed = false;
        return if st.recv_reported {
          Poll::Ready((Ok(Vec::new()), false))
        } else {
          st.recv_reported = true;
          Poll::Ready((Err(Error::StreamReset(code)), false))
        };
      }
      if let Some(err) = close_err {
        st.recv_waker.clear();
        guard.armed = false;
        return if is_clean_close(&err) {
          Poll::Ready((Ok(Vec::new()), false))
        } else {
          Poll::Ready((Err(err), false))
        };
      }
      st.recv_waker.set(cx.waker());
      guard.armed = true;
      Poll::Pending
    })
    .await;
    drop(guard);
    if need_tx {
      self.inner.schedule_conn(&self.conn, Instant::now());
    }
    res
  }

  /// Reads exactly `len` bytes unless the stream ends early.
  pub async fn recv_exact(&mut self, len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
      let chunk = self.recv_chunk(len - out.len()).await?;
      if chunk.is_empty() {
        return Err(Error::Short);
      }
      out.extend_from_slice(&chunk);
    }
    Ok(out)
  }

  /// Reads until the peer sends `FIN`.
  pub async fn read_to_end(&mut self) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
      let chunk = self.recv_chunk(4096).await?;
      if chunk.is_empty() {
        return Ok(out);
      }
      out.extend_from_slice(&chunk);
    }
  }
}

#[inline]
fn is_clean_close(err: &Error) -> bool {
  matches!(err, Error::Closed)
}
