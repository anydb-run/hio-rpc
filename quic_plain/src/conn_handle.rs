//! Active plaintext QUIC connection handle (`PlainConn`).

use std::{
  cell::RefCell,
  net::SocketAddr,
  pin::pin,
  rc::Rc,
  time::{Duration, Instant},
};

use hio_exec::{Either, select, sleep};
use hio_quic_core::{
  dcid::DCID_LEN,
  error::{Error, Result},
  frame::{Dir, Frame},
  recovery::PathTelemetry,
};
use hio_trait::UdpDriver;

use crate::{
  conn::{CloseKind, ConnPhase, ConnState, StreamEntry},
  endpoint::EndpointInner,
  stream::PlainStream,
};

/// Active plaintext QUIC connection handle.
pub struct PlainConn<D: UdpDriver> {
  pub(crate) inner: Rc<EndpointInner<D>>,
  pub(crate) conn: Rc<RefCell<ConnState>>,
}

impl<D: UdpDriver> Clone for PlainConn<D> {
  fn clone(&self) -> Self {
    Self {
      inner: Rc::clone(&self.inner),
      conn: Rc::clone(&self.conn),
    }
  }
}

impl<D: UdpDriver + 'static> PlainConn<D> {
  /// Returns the remote socket address.
  pub fn peer_addr(&self) -> SocketAddr {
    self.conn.borrow().peer_addr
  }

  /// Returns `true` when the remote server has signaled hot-restart draining.
  pub fn is_peer_draining(&self) -> bool {
    self.conn.borrow().peer_draining
  }

  /// Returns `true` when the connection is closing or closed.
  #[must_use]
  pub fn is_closing_or_closed(&self) -> bool {
    self.conn.borrow().is_closing_or_closed()
  }

  /// Returns a zero-overhead read-only congestion and RTT telemetry snapshot.
  #[must_use]
  pub fn telemetry(&self) -> PathTelemetry {
    self.conn.borrow().recovery.telemetry()
  }

  /// Returns this side's local destination connection ID.
  pub fn local_dcid(&self) -> [u8; DCID_LEN] {
    self.conn.borrow().local_dcid
  }

  /// Returns the peer's destination connection ID.
  pub fn peer_dcid(&self) -> [u8; DCID_LEN] {
    self.conn.borrow().peer_dcid
  }

  /// Returns the number of live streams tracked on this connection.
  pub fn active_stream_cnt(&self) -> usize {
    self.conn.borrow().active_stream_cnt()
  }

  /// Returns the number of currently parked connection and stream waiters.
  pub fn pending_waiter_cnt(&self) -> usize {
    self.conn.borrow().pending_waiter_cnt()
  }

  /// Returns `(pending_cnt, order_queue_len)` for drain-rejected `STOP_SENDING` tracking.
  #[cfg(feature = "test-support")]
  #[doc(hidden)]
  #[must_use]
  pub fn drain_stop_queue_lens(&self) -> (usize, usize) {
    self.conn.borrow().drain_stop_queue_lens()
  }

  /// Opens a new bidirectional stream.
  pub fn open_bidi(&self) -> Result<PlainStream<D>> {
    let mut conn = self.conn.borrow_mut();
    if conn.is_closing_or_closed() {
      return Err(conn.close_err_or_closed());
    }
    if !conn.is_server && conn.peer_draining {
      return Err(Error::Draining);
    }
    if conn.next_bidi_id / 4 >= conn.peer_max_streams_bidi {
      let limit = conn.peer_max_streams_bidi;
      if conn.streams_blocked_at != Some(limit) {
        conn.streams_blocked_at = Some(limit);
        conn.push_ctrl_dedup(Frame::StreamsBlocked {
          dir: Dir::Bidi,
          limit,
        });
        let dcid = conn.local_dcid;
        self.inner.schedule_locked(dcid, &mut conn, Instant::now());
      }
      return Err(Error::StreamLimit);
    }
    let id = conn.next_bidi_id;
    conn.next_bidi_id += 4;
    let send_max = conn.peer_stream_max;
    let recv_win = conn.cfg.stream_window;
    conn
      .stream_map
      .insert(id, StreamEntry::new(send_max, recv_win));
    Ok(PlainStream::new(
      Rc::clone(&self.inner),
      Rc::clone(&self.conn),
      id,
    ))
  }

  /// Accepts the next peer-initiated bidirectional stream.
  pub async fn accept_bidi(&self) -> Result<PlainStream<D>> {
    let notify = Rc::clone(&self.conn.borrow().accept_notify);
    let id = loop {
      {
        let mut conn = self.conn.borrow_mut();
        if let Some(id) = conn.accept_q.pop_front() {
          break id;
        }
        if conn.is_closing_or_closed() {
          return Err(conn.close_err_or_closed());
        }
      }
      notify.wait().await;
    };
    Ok(PlainStream::new(
      Rc::clone(&self.inner),
      Rc::clone(&self.conn),
      id,
    ))
  }

  /// Closes the connection, queues `CONNECTION_CLOSE`, and drains briefly for delivery.
  pub async fn close(&self) {
    let now = Instant::now();
    {
      let mut conn = self.conn.borrow_mut();
      if conn.is_closing_or_closed() {
        return;
      }
      conn.close_with_kind(CloseKind::Closed, now, true);
      let dcid = conn.local_dcid;
      self.inner.schedule_locked(dcid, &mut conn, now);
    }
    let notify = Rc::clone(&self.conn.borrow().ready_notify);
    let mut deadline = pin!(sleep(Duration::from_millis(5)));
    loop {
      let mut wait = pin!(notify.wait());
      let done = {
        let conn = self.conn.borrow();
        conn.close_sent || conn.phase == ConnPhase::Closed
      };
      if done {
        break;
      }
      match select(wait.as_mut(), deadline.as_mut()).await {
        Either::Left(()) => {}
        Either::Right(()) => break,
      }
    }
  }
}
