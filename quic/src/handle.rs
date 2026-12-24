//! Application handles over the endpoint's shared state.
//!
//! A handle holds the endpoint's `Rc<RefCell<Inner>>` and a connection id; the
//! endpoint loop is the only writer that touches the socket, while handle
//! methods mutate protocol state directly and then bump the notification
//! generation. Waiting is a condition check followed by a park on that
//! generation, so no lock, atomic or channel sits on the path.

#[cfg(any(test, feature = "test-support"))]
use std::array::from_fn;
use std::{cell::RefCell, net::SocketAddr, rc::Rc, time::Instant};

use hio_quic_core::recovery::PathTelemetry;

use crate::{
  conn::{Conn, ConnStat},
  endpoint::{Inner, Notify, Wait},
  error::{Error, Result},
};
#[cfg(any(test, feature = "test-support"))]
use crate::{frame::Frame, packet::SPACE_CNT};

/// One accepted or dialled QUIC connection.
#[derive(Clone)]
pub struct QuicConn {
  /// Endpoint state.
  inner: Rc<RefCell<Inner>>,
  /// Connection identity inside the endpoint.
  id: u64,
  /// Wakes tasks waiting on this connection only.
  notify: Rc<RefCell<Notify>>,
}

impl QuicConn {
  /// Wraps an endpoint state, connection id and its notification state.
  pub(crate) fn new(inner: Rc<RefCell<Inner>>, id: u64, notify: Rc<RefCell<Notify>>) -> Self {
    Self { inner, id, notify }
  }

  /// Notification state of this connection.
  fn notify(&self) -> Rc<RefCell<Notify>> {
    Rc::clone(&self.notify)
  }

  /// Current notification generation of this connection, for wake-up tests.
  #[cfg(any(test, feature = "test-support"))]
  #[doc(hidden)]
  pub fn notify_generation(&self) -> u64 {
    self.notify.borrow().generation()
  }

  /// Parks until the endpoint changes state.
  pub(crate) async fn wait(&self) {
    Wait::new(self.notify()).await;
  }

  /// Parks until the endpoint changes state, from outside a handle.
  pub(crate) async fn wait_notify(inner: &Rc<RefCell<Inner>>) {
    let notify = {
      let state = inner.borrow();
      Rc::clone(&state.notify)
    };
    Wait::new(notify).await;
  }

  /// Wakes this connection's waiters and the endpoint loop.
  fn wake(&self) {
    self.notify.borrow_mut().bump();
    let mut inner = self.inner.borrow_mut();
    inner.schedule(self.id, Instant::now());
    inner.notify.borrow_mut().bump();
  }

  /// Runs `f` on the connection, or reports that it is gone.
  fn with<T>(&self, f: impl FnOnce(&mut Conn) -> Result<T>) -> Result<T> {
    let mut inner = self.inner.borrow_mut();
    let entry = inner.conn.get_mut(&self.id).ok_or(Error::Closed)?;
    f(&mut entry.conn)
  }

  /// Runs `f` on the connection without requiring an open state.
  fn read<T>(&self, f: impl FnOnce(&Conn) -> T) -> Option<T> {
    self
      .inner
      .borrow()
      .conn
      .get(&self.id)
      .map(|entry| f(&entry.conn))
  }

  /// Observable counters.
  pub fn stat(&self) -> Option<ConnStat> {
    self.read(|conn| conn.stat)
  }

  /// Negotiated ALPN protocol.
  pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
    self.read(|conn| conn.alpn().map(<[u8]>::to_vec)).flatten()
  }

  /// Primary peer address.
  pub fn peer_addr(&self) -> Option<SocketAddr> {
    self.read(Conn::peer_addr)
  }

  /// Whether the handshake completed.
  pub fn is_established(&self) -> bool {
    self.read(Conn::established).unwrap_or(false)
  }

  /// Returns `true` when the connection is draining or closed.
  #[must_use]
  pub fn is_closed(&self) -> bool {
    !self.read(Conn::is_open).unwrap_or(false)
  }

  /// Returns a zero-overhead read-only congestion and RTT telemetry snapshot.
  #[must_use]
  pub fn telemetry(&self) -> Option<PathTelemetry> {
    self.read(|conn| conn.recovery.telemetry())
  }

  /// Encodes one frame into a protected 1-RTT datagram without queueing it.
  ///
  /// This is a test and diagnostics hook; normal sends go through the endpoint
  /// loop.
  #[cfg(any(test, feature = "test-support"))]
  #[doc(hidden)]
  pub fn encode_test_frame(&self, frame: Frame) -> Result<Vec<u8>> {
    let now = Instant::now();
    self.with(|conn| conn.encode_test_frame(now, frame))
  }

  /// Starts a local 1-RTT key update; used by tests and diagnostics.
  #[cfg(any(test, feature = "test-support"))]
  #[doc(hidden)]
  pub fn update_key_phase(&self) -> Result<()> {
    self.with(Conn::update_key_phase)?;
    self.wake();
    Ok(())
  }

  /// Current 1-RTT Key Phase, or `None` before the keys are installed.
  #[cfg(any(test, feature = "test-support"))]
  #[doc(hidden)]
  pub fn key_phase(&self) -> Option<bool> {
    self
      .read(|conn| conn.key_data().map(|key_set| key_set.phase))
      .flatten()
  }

  /// Which packet spaces currently hold keys, for diagnostics and tests.
  #[cfg(any(test, feature = "test-support"))]
  #[doc(hidden)]
  pub fn key_space(&self) -> Option<[bool; SPACE_CNT]> {
    self.read(|conn| from_fn(|idx| conn.key_li[idx].is_some()))
  }

  /// Challenge token of the pending path validation.
  #[cfg(any(test, feature = "test-support"))]
  #[doc(hidden)]
  pub fn challenge_token(&self) -> Option<[u8; 8]> {
    self.read(Conn::challenge_token).flatten()
  }

  /// Stateless reset token the peer bound to its current connection ID.
  pub fn reset_token(&self) -> Option<[u8; 16]> {
    self.read(Conn::peer_reset_token).flatten()
  }

  /// Whether the connection is closed and why.
  ///
  /// The cause outlives the connection object, so a handle that was parked when
  /// the endpoint reclaimed its state still observes why it ended.
  pub fn close_reason(&self) -> Option<(bool, u64, String)> {
    let live = self.read(Conn::close_cause).flatten();
    if live.is_some() {
      return live;
    }
    self.inner.borrow().closed_note.get(&self.id).cloned()
  }

  /// Opens a bidirectional stream, waiting for the peer's stream grant.
  pub async fn open_bidi(&self) -> Result<QuicStream> {
    let id = self.open(true).await?;
    Ok(QuicStream {
      conn: self.clone(),
      id,
    })
  }

  /// Opens a unidirectional stream, waiting for the peer's stream grant.
  pub async fn open_uni(&self) -> Result<QuicSendStream> {
    let id = self.open(false).await?;
    Ok(QuicSendStream {
      conn: self.clone(),
      id,
    })
  }

  /// Allocates a stream id once the peer's grant and handshake allow it.
  async fn open(&self, bidi: bool) -> Result<u64> {
    loop {
      let res = self.with(|conn| {
        if bidi {
          conn.open_bidi()
        } else {
          conn.open_uni()
        }
      });
      match res {
        Ok(id) => {
          self.wake();
          return Ok(id);
        }
        Err(Error::StreamLimit) => {
          if self.read(|conn| conn.is_open()) == Some(false) {
            return Err(Error::Closed);
          }
          self.wait().await;
        }
        Err(err) => return Err(err),
      }
    }
  }

  /// Accepts the next peer-initiated bidirectional stream.
  pub async fn accept_bidi(&self) -> Result<QuicStream> {
    let id = self.accept(true).await?;
    Ok(QuicStream {
      conn: self.clone(),
      id,
    })
  }

  /// Accepts the next peer-initiated unidirectional stream.
  pub async fn accept_uni(&self) -> Result<QuicRecvStream> {
    let id = self.accept(false).await?;
    Ok(QuicRecvStream {
      conn: self.clone(),
      id,
    })
  }

  /// Pops an accepted stream, parking until one arrives.
  async fn accept(&self, bidi: bool) -> Result<u64> {
    loop {
      let taken = self.with(|conn| {
        let id = if bidi {
          conn.take_bidi()
        } else {
          conn.take_uni()
        };
        Ok(id)
      })?;
      if let Some(id) = taken {
        return Ok(id);
      }
      if !self.read(Conn::is_open).unwrap_or(false) {
        return Err(Error::Closed);
      }
      self.wait().await;
    }
  }

  /// Queues `data` on `id`, waiting for buffer and flow-control space.
  pub(crate) async fn write(&self, id: u64, data: &[u8]) -> Result<usize> {
    let mut off = 0;
    while off < data.len() {
      let n = self.with(|conn| conn.write_stream(id, &data[off..]))?;
      if n == 0 {
        if !self.read(Conn::is_open).unwrap_or(false) {
          return Err(Error::Closed);
        }
        self.wake();
        self.wait().await;
        continue;
      }
      off += n;
      self.wake();
    }
    Ok(off)
  }

  /// Queues a FIN on `id`.
  pub(crate) fn finish(&self, id: u64) -> Result<()> {
    self.with(|conn| conn.finish_stream(id))?;
    self.wake();
    Ok(())
  }

  /// Aborts the send direction of `id`.
  pub(crate) fn reset(&self, id: u64, code: u64) -> Result<()> {
    self.with(|conn| conn.reset_stream(id, code))?;
    self.wake();
    Ok(())
  }

  /// Aborts the receive direction of `id`.
  pub(crate) fn stop_sending(&self, id: u64, code: u64) -> Result<()> {
    self.with(|conn| conn.stop_stream(id, code))?;
    self.wake();
    Ok(())
  }

  /// Waits until the peer stops the send direction of `id`.
  ///
  /// Returns the peer's application error code. A local reset, a closed
  /// connection or a reclaimed stream ends the wait with the matching error.
  pub(crate) async fn stopped(&self, id: u64) -> Result<u64> {
    loop {
      match self.with(|conn| Ok(conn.stop_signal(id)))? {
        Some(result) => return result,
        None => {
          if !self.read(Conn::is_open).unwrap_or(false) {
            return Err(Error::Closed);
          }
          self.wait().await;
        }
      }
    }
  }

  /// Reads stream bytes, parking until data, EOF or an error arrives.
  pub(crate) async fn read_stream(&self, id: u64, out: &mut [u8]) -> Result<usize> {
    if out.is_empty() {
      return Ok(0);
    }
    loop {
      let res = self.with(|conn| conn.read_stream(id, out));
      match res {
        Ok(0) => return Ok(0),
        Ok(n) => {
          self.wake();
          return Ok(n);
        }
        Err(Error::Pending) => {
          if !self.read(Conn::is_open).unwrap_or(false) {
            return Err(Error::Closed);
          }
          self.wait().await;
        }
        Err(err) => return Err(err),
      }
    }
  }

  /// Closes the connection with an application error code.
  pub fn close(&self, app_err: u64, reason: &[u8]) -> Result<()> {
    let now = Instant::now();
    self.with(|conn| {
      conn.close_app(app_err, reason, now);
      Ok(())
    })?;
    self.wake();
    Ok(())
  }
}

/// A bidirectional stream with both directions available.
#[derive(Clone)]
pub struct QuicStream {
  /// Owning connection handle.
  conn: QuicConn,
  /// Stream identifier.
  id: u64,
}

impl QuicStream {
  /// Stream identifier.
  #[inline]
  pub fn id(&self) -> u64 {
    self.id
  }

  /// Owning connection.
  #[inline]
  pub fn conn(&self) -> &QuicConn {
    &self.conn
  }

  /// Writes every byte of `data`.
  pub async fn send(&self, data: &[u8]) -> Result<usize> {
    self.conn.write(self.id, data).await
  }

  /// Queues a FIN after the bytes written so far.
  pub fn finish(&self) -> Result<()> {
    self.conn.finish(self.id)
  }

  /// Reads at most `out.len()` bytes; zero means end of stream.
  pub async fn recv(&self, out: &mut [u8]) -> Result<usize> {
    self.conn.read_stream(self.id, out).await
  }

  /// Aborts the send direction.
  pub fn reset(&self, code: u64) -> Result<()> {
    self.conn.reset(self.id, code)
  }

  /// Waits until the peer stops this send direction, returning its error code.
  ///
  /// An HTTP/3 writer can await this while no chunk is pending, so a peer
  /// `STOP_SENDING` or a connection close wakes it immediately instead of
  /// waiting for the next write.
  pub async fn stopped(&self) -> Result<u64> {
    self.conn.stopped(self.id).await
  }

  /// Asks the peer to stop sending.
  pub fn stop_sending(&self, code: u64) -> Result<()> {
    self.conn.stop_sending(self.id, code)
  }

  /// Splits the stream into its two directions.
  pub fn split(&self) -> (QuicSendStream, QuicRecvStream) {
    (
      QuicSendStream {
        conn: self.conn.clone(),
        id: self.id,
      },
      QuicRecvStream {
        conn: self.conn.clone(),
        id: self.id,
      },
    )
  }
}

/// Send half of a unidirectional or bidirectional stream.
#[derive(Clone)]
pub struct QuicSendStream {
  /// Owning connection handle.
  conn: QuicConn,
  /// Stream identifier.
  id: u64,
}

impl QuicSendStream {
  /// Stream identifier.
  #[inline]
  pub fn id(&self) -> u64 {
    self.id
  }

  /// Writes every byte of `data`.
  pub async fn send(&self, data: &[u8]) -> Result<usize> {
    self.conn.write(self.id, data).await
  }

  /// Queues a FIN after the bytes written so far.
  pub fn finish(&self) -> Result<()> {
    self.conn.finish(self.id)
  }

  /// Aborts the send direction.
  pub fn reset(&self, code: u64) -> Result<()> {
    self.conn.reset(self.id, code)
  }

  /// Waits until the peer stops this send direction, returning its error code.
  ///
  /// A peer `STOP_SENDING` wakes the wait with `Ok(code)`; a local reset or a
  /// dropped connection returns the matching error. This is what lets an
  /// HTTP/3 sender notice a cancelled response while it has no chunk in flight.
  pub async fn stopped(&self) -> Result<u64> {
    self.conn.stopped(self.id).await
  }
}

/// Receive half of a bidirectional stream or a peer-opened unidirectional
/// stream.
#[derive(Clone)]
pub struct QuicRecvStream {
  /// Owning connection handle.
  conn: QuicConn,
  /// Stream identifier.
  id: u64,
}

impl QuicRecvStream {
  /// Stream identifier.
  #[inline]
  pub fn id(&self) -> u64 {
    self.id
  }

  /// Reads at most `out.len()` bytes; zero means end of stream.
  pub async fn recv(&self, out: &mut [u8]) -> Result<usize> {
    self.conn.read_stream(self.id, out).await
  }

  /// Asks the peer to stop sending.
  pub fn stop_sending(&self, code: u64) -> Result<()> {
    self.conn.stop_sending(self.id, code)
  }
}
