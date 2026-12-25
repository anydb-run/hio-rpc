//! Multi-socket plaintext QUIC listener bound to explicit local IPv4/IPv6 addresses.

use std::{
  cell::{Cell, RefCell},
  collections::VecDeque,
  io::{Error as StdIoError, ErrorKind},
  net::SocketAddr,
  pin::pin,
  rc::Rc,
};

use hio_exec::{JoinHandle, spawn_local};
use hio_net::NetCore;
use hio_quic_core::error::{Error, Result};
use hio_sync::Notify;
use hio_trait::UdpDriver;

use crate::{
  conn_handle::PlainConn,
  endpoint::{PlainCfg, PlainEndpoint},
};

/// Default bounded capacity of the shared accept queue across [`PlainEndpointSet`].
pub const DEFAULT_ACCEPT_QUEUE_CAP: usize = 256;

struct SetInner<D: UdpDriver> {
  accept_q: RefCell<VecDeque<PlainConn<D>>>,
  accept_cap: usize,
  accept_notify: Notify,
  space_notify: Notify,
  fatal_err: RefCell<Option<Error>>,
  draining: Cell<bool>,
  closed: Cell<bool>,
  active_tasks: Cell<usize>,
}

impl<D: UdpDriver> SetInner<D> {
  fn record_fatal_err(&self, err: Error) {
    let mut slot = self.fatal_err.borrow_mut();
    if slot.is_none() {
      *slot = Some(err);
    }
  }

  fn fatal_err_snapshot(&self) -> Option<Error> {
    self.fatal_err.borrow().as_ref().map(clone_error)
  }
}

fn clone_error(err: &Error) -> Error {
  match err {
    Error::Io(io) => Error::Io(StdIoError::new(io.kind(), io.to_string())),
    Error::Protocol(msg) => Error::Protocol(msg),
    Error::TransportParam(msg) => Error::TransportParam(msg),
    Error::Config(msg) => Error::Config(msg),
    Error::CryptoBuffer => Error::CryptoBuffer,
    Error::Pending => Error::Pending,
    Error::StreamReset(code) => Error::StreamReset(*code),
    Error::StreamStop(code) => Error::StreamStop(*code),
    Error::Closed => Error::Closed,
    Error::Short => Error::Short,
    Error::Draining => Error::Draining,
    Error::StreamState => Error::StreamState,
    Error::StreamLimit => Error::StreamLimit,
    Error::FlowControl => Error::FlowControl,
    Error::FinalSize => Error::FinalSize,
    Error::NoKey => Error::NoKey,
    Error::Decrypt => Error::Decrypt,
  }
}

/// Multi-homed plaintext QUIC listener binding one socket per explicit local address.
///
/// Each bound socket replies strictly from the local IP that received the client
/// datagram, preventing asymmetric routing and Linux `rp_filter` drops.
pub struct PlainEndpointSet<D: UdpDriver> {
  endpoints: Vec<Rc<PlainEndpoint<D>>>,
  inner: Rc<SetInner<D>>,
  tasks: Vec<JoinHandle<()>>,
}

impl<D: UdpDriver> Drop for PlainEndpointSet<D> {
  fn drop(&mut self) {
    self.inner.draining.set(true);
    self.inner.closed.set(true);
    self.inner.accept_notify.notify_waiter_li();
    self.inner.space_notify.notify_waiter_li();
    for task in self.tasks.drain(..) {
      task.abort();
    }
    for ep in &self.endpoints {
      ep.begin_drain();
    }
  }
}

impl<D: UdpDriver + 'static> PlainEndpointSet<D> {
  /// Binds one [`PlainEndpoint`] per explicit local socket address in `addrs`
  /// using [`DEFAULT_ACCEPT_QUEUE_CAP`].
  pub fn bind_all(core: NetCore<D>, addrs: &[SocketAddr], cfg: PlainCfg) -> Result<Self> {
    Self::bind_all_with_cap(core, addrs, cfg, DEFAULT_ACCEPT_QUEUE_CAP)
  }

  /// Binds one [`PlainEndpoint`] per explicit local socket address in `addrs`
  /// with a bounded accept queue capacity of at least 1.
  pub fn bind_all_with_cap(
    core: NetCore<D>,
    addrs: &[SocketAddr],
    cfg: PlainCfg,
    accept_queue_cap: usize,
  ) -> Result<Self> {
    if addrs.is_empty() {
      return Err(Error::Io(StdIoError::new(
        ErrorKind::InvalidInput,
        "PlainEndpointSet requires at least one local address",
      )));
    }
    let cap = accept_queue_cap.max(1);
    let mut endpoints = Vec::with_capacity(addrs.len());
    for &addr in addrs {
      endpoints.push(Rc::new(PlainEndpoint::bind(core.clone(), addr, cfg)?));
    }
    let inner = Rc::new(SetInner {
      accept_q: RefCell::new(VecDeque::with_capacity(cap.min(DEFAULT_ACCEPT_QUEUE_CAP))),
      accept_cap: cap,
      accept_notify: Notify::new(),
      space_notify: Notify::new(),
      fatal_err: RefCell::new(None),
      draining: Cell::new(false),
      closed: Cell::new(false),
      active_tasks: Cell::new(endpoints.len()),
    });
    let mut tasks = Vec::with_capacity(endpoints.len());
    for ep in &endpoints {
      let ep_ref = Rc::clone(ep);
      let st = Rc::clone(&inner);
      let task = spawn_local(async move {
        loop {
          // Pause accepting from the underlying endpoint while the shared queue
          // is at capacity so incoming connections exert backpressure cleanly.
          loop {
            let mut space = pin!(st.space_notify.notified());
            space.as_mut().enable();
            if st.closed.get() || st.draining.get() || st.accept_q.borrow().len() < st.accept_cap {
              break;
            }
            space.await;
          }
          if st.closed.get() {
            break;
          }
          match ep_ref.accept().await {
            Ok(conn) => loop {
              let mut space = pin!(st.space_notify.notified());
              space.as_mut().enable();
              if st.closed.get() {
                break;
              }
              {
                let mut q = st.accept_q.borrow_mut();
                if q.len() < st.accept_cap {
                  q.push_back(conn);
                  drop(q);
                  st.accept_notify.notify_waiter_li();
                  break;
                }
              }
              space.await;
            },
            Err(Error::Draining) => break,
            Err(err) => {
              st.record_fatal_err(err);
              st.accept_notify.notify_waiter_li();
              break;
            }
          }
        }
        let rem = st.active_tasks.get().saturating_sub(1);
        st.active_tasks.set(rem);
        st.accept_notify.notify_waiter_li();
      });
      tasks.push(task);
    }
    Ok(Self {
      endpoints,
      inner,
      tasks,
    })
  }

  /// Returns all local bound socket addresses in binding order.
  pub fn local_addr_li(&self) -> Result<Vec<SocketAddr>> {
    let mut out = Vec::with_capacity(self.endpoints.len());
    for ep in &self.endpoints {
      out.push(ep.local_addr()?);
    }
    Ok(out)
  }

  /// Returns the number of bound endpoints in this set.
  #[must_use]
  pub fn len(&self) -> usize {
    self.endpoints.len()
  }

  /// Returns `true` if no endpoints are bound.
  #[must_use]
  pub fn is_empty(&self) -> bool {
    self.endpoints.is_empty()
  }

  /// Returns the number of accepted connections currently buffered in the shared queue.
  #[must_use]
  pub fn pending_accept_len(&self) -> usize {
    self.inner.accept_q.borrow().len()
  }

  /// Signals every endpoint in the set to stop accepting new connections and drain gracefully.
  pub fn begin_drain(&self) {
    self.inner.draining.set(true);
    for ep in &self.endpoints {
      ep.begin_drain();
    }
    self.inner.accept_notify.notify_waiter_li();
    self.inner.space_notify.notify_waiter_li();
  }

  /// Returns `true` after [`Self::begin_drain`] has been called.
  #[must_use]
  pub fn is_draining(&self) -> bool {
    self.inner.draining.get()
  }

  /// Accepts the next incoming connection from any socket in the set.
  pub async fn accept(&self) -> Result<PlainConn<D>> {
    loop {
      let mut accepted = pin!(self.inner.accept_notify.notified());
      accepted.as_mut().enable();
      if let Some(c) = self.inner.accept_q.borrow_mut().pop_front() {
        self.inner.space_notify.notify_waiter_li();
        return Ok(c);
      }
      if self.inner.draining.get() {
        return Err(Error::Draining);
      }
      if let Some(err) = self.inner.fatal_err_snapshot() {
        return Err(err);
      }
      if self.inner.closed.get() || self.inner.active_tasks.get() == 0 {
        return Err(Error::Closed);
      }
      accepted.await;
    }
  }
}
