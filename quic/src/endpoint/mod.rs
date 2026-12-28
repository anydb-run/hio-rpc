//! Single-core endpoint: UDP batch receive, async `connect`/`accept`/`run`
//! loop, and connection lifecycle entry points.

pub mod demux;
pub mod flush;
pub mod inner;
pub mod timer;
pub mod wake;

use std::{
  cell::RefCell,
  collections::VecDeque,
  net::SocketAddr,
  pin::pin,
  rc::Rc,
  time::{Duration, Instant},
};

pub(crate) use flush::recycle_buf;
use hio_exec::{Either, select, sleep};
use hio_signal::ShutdownFlag;
use hio_trait::UdpDriver;
use hio_udp::{BATCH_CAP, UdpRecvBatch, UdpSock};
pub use inner::Inner;
pub use wake::ConnNotify;

use crate::{
  config::{ClientCfg, ServerCfg},
  error::{Error, Result},
  handle::QuicConn,
};

/// Consecutive receive failures before the endpoint gives up.
const RECV_FAIL_MAX: u32 = 10;

/// Longest backoff after repeated receive failures.
const RECV_BACKOFF_MAX: Duration = Duration::from_millis(64);

/// One thread-per-core QUIC endpoint.
pub struct Endpoint<D: UdpDriver> {
  /// Bound datagram socket.
  pub(super) sock: UdpSock<D>,
  /// Protocol state shared with handles.
  pub(super) inner: Rc<RefCell<Inner>>,
}

impl<D: UdpDriver> Endpoint<D> {
  /// Creates a server endpoint that accepts new connections.
  pub fn server(sock: UdpSock<D>, cfg: ServerCfg) -> Result<Self> {
    Ok(Self {
      sock,
      inner: Inner::new(cfg.cfg.clone(), None, Some(cfg))?,
    })
  }

  /// Creates a client endpoint that only dials out.
  pub fn client(sock: UdpSock<D>, cfg: ClientCfg) -> Result<Self> {
    Ok(Self {
      sock,
      inner: Inner::new(cfg.cfg.clone(), Some(cfg), None)?,
    })
  }

  /// Local address of the datagram socket.
  pub fn local_addr(&self) -> Result<SocketAddr> {
    Ok(self.sock.local_addr()?)
  }

  /// Number of pending entries in the endpoint timer heap, for test bounds.
  #[cfg(any(test, feature = "test-support"))]
  #[doc(hidden)]
  pub fn timer_len(&self) -> usize {
    self.inner.borrow().timers.len()
  }

  /// Runs the event loop until `shutdown` drains the endpoint.
  ///
  /// The receive future is pinned across iterations and only ever raced by
  /// reference, so a timer or a handle command never drops an in-flight
  /// `UdpRecvBatch`: every wake-up either processes a published batch or leaves
  /// the pending receive untouched.
  pub async fn run(&self, shutdown: &ShutdownFlag) -> Result<()> {
    let class = self.inner.borrow().udp_size_class;
    let recv = UdpRecvBatch::from_net_pool(self.sock.net_core().pool(), BATCH_CAP, class);
    let mut recv_fut = pin!(self.sock.recv_batch(recv));
    let mut parked_batch: Option<UdpRecvBatch> = None;
    let mut recv_retry_at: Option<Instant> = None;
    let mut pending: VecDeque<(SocketAddr, Vec<u8>)> = VecDeque::new();
    let mut out: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    let mut recv_fail = 0_u32;
    loop {
      let now = Instant::now();
      if let Some(until) = recv_retry_at
        && now >= until
        && let Some(batch) = parked_batch.take()
      {
        recv_retry_at = None;
        recv_fut.as_mut().set(self.sock.recv_batch(batch));
      }
      if shutdown.hit() {
        self.inner.borrow_mut().start_drain(now);
      }
      out.clear();
      self.poll_conn(now, &mut out);
      pending.extend(out.drain(..));
      if let Some((addr, rejected, err)) = self.flush(&mut pending) {
        self.on_send_failure(addr, rejected, err, &mut pending, now)?;
      }
      if self.inner.borrow().drain_done() {
        return Ok(());
      }
      let draining = self.inner.borrow().draining;
      let mut wait = self
        .inner
        .borrow()
        .wait_hint(Instant::now(), !pending.is_empty());
      if let Some(until) = recv_retry_at {
        let rem = until.saturating_duration_since(Instant::now());
        wait = Some(wait.map_or(rem, |cur| cur.min(rem)));
      }
      let notify = Rc::clone(&self.inner.borrow().notify);
      let mut wait_fut = pin!(notify.notified());
      wait_fut.as_mut().enable();
      // Park with zero polling timers: handle commands wake via intrusive
      // `Notified`, datagrams wake via `recv_fut`, and `shutdown.wait()` wakes
      // immediately once `ShutdownFlag` flips while not yet draining.
      let recv_ready = if recv_retry_at.is_none() {
        match (draining, wait) {
          (false, Some(dur)) => match select(
            select(recv_fut.as_mut(), wait_fut),
            select(shutdown.wait(), sleep(dur)),
          )
          .await
          {
            Either::Left(Either::Left(pkt)) => Some(pkt),
            _ => None,
          },
          (false, None) => {
            match select(select(recv_fut.as_mut(), wait_fut), shutdown.wait()).await {
              Either::Left(Either::Left(pkt)) => Some(pkt),
              _ => None,
            }
          }
          (true, Some(dur)) => {
            match select(select(recv_fut.as_mut(), wait_fut), sleep(dur)).await {
              Either::Left(Either::Left(pkt)) => Some(pkt),
              _ => None,
            }
          }
          (true, None) => match select(recv_fut.as_mut(), wait_fut).await {
            Either::Left(pkt) => Some(pkt),
            Either::Right(()) => None,
          },
        }
      } else {
        match (draining, wait) {
          (false, Some(dur)) => {
            let _ = select(wait_fut, select(shutdown.wait(), sleep(dur))).await;
          }
          (false, None) => {
            let _ = select(wait_fut, shutdown.wait()).await;
          }
          (true, Some(dur)) => {
            let _ = select(wait_fut, sleep(dur)).await;
          }
          (true, None) => wait_fut.await,
        }
        None
      };
      if let Some((res, mut batch)) = recv_ready {
        let now = Instant::now();
        match res {
          Ok(cnt) => {
            recv_fail = 0;
            let mut inner = self.inner.borrow_mut();
            for idx in 0..cnt {
              if let Some((data, meta)) = batch.pkt(idx) {
                inner.on_datagram(now, data, meta.addr);
              }
            }
            batch.reset();
            recv_fut.as_mut().set(self.sock.recv_batch(batch));
          }
          Err(err) => {
            recv_fail = recv_fail.saturating_add(1);
            if recv_fail >= RECV_FAIL_MAX {
              return Err(Error::from(err));
            }
            let backoff = Duration::from_millis(1_u64 << recv_fail.min(6)).min(RECV_BACKOFF_MAX);
            batch.reset();
            parked_batch = Some(batch);
            recv_retry_at = Some(now + backoff);
          }
        }
      }
    }
  }

  /// Polls state without holding the `RefCell` borrow across a statement.
  fn poll_conn(&self, now: Instant, out: &mut Vec<(SocketAddr, Vec<u8>)>) {
    self.inner.borrow_mut().poll(now, out);
  }

  /// Connects to `addr` and waits until the handshake completes.
  pub async fn connect(&self, addr: SocketAddr, server_name: &str) -> Result<QuicConn> {
    let now = Instant::now();
    let (id, notify) = {
      let mut inner = self.inner.borrow_mut();
      let Some(cfg) = inner.client.clone() else {
        return Err(Error::Protocol("endpoint is not a client"));
      };
      inner.start_client(&cfg, now, addr, server_name)?
    };
    let conn = QuicConn::new(Rc::clone(&self.inner), id, notify);
    loop {
      {
        let inner = self.inner.borrow();
        let Some(entry) = inner.conn.get(&id) else {
          return Err(Error::Closed);
        };
        if entry.conn.established() {
          return Ok(conn);
        }
        if !entry.conn.is_open() {
          return Err(Error::Closed);
        }
      }
      conn.wait().await;
    }
  }

  /// Accepts the next server connection after its handshake completes.
  pub async fn accept(&self) -> Result<QuicConn> {
    loop {
      if let Some((id, notify)) = self.inner.borrow_mut().accept_pop() {
        return Ok(QuicConn::new(Rc::clone(&self.inner), id, notify));
      }
      if self.inner.borrow().draining {
        return Err(Error::Draining);
      }
      QuicConn::wait_notify(&self.inner).await;
    }
  }
}
