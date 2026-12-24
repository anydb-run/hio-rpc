//! Multi-socket plaintext QUIC listener bound to explicit local IPv4/IPv6 addresses.

use std::{
  cell::{Cell, RefCell},
  collections::VecDeque,
  future::poll_fn,
  io::{Error as StdIoError, ErrorKind},
  net::SocketAddr,
  rc::Rc,
  task::Poll,
};

use hio_exec::{JoinHandle, spawn_local};
use hio_net::NetCore;
use hio_quic_core::error::{Error, Result};
use hio_trait::UdpDriver;

use crate::{
  endpoint::{PlainCfg, PlainConn, PlainEndpoint},
  waiter::WaiterSet,
};

struct SetInner<D: UdpDriver> {
  accept_q: RefCell<VecDeque<PlainConn<D>>>,
  accept_wakers: RefCell<WaiterSet>,
  draining: Cell<bool>,
  closed: Cell<bool>,
  active_tasks: Cell<usize>,
}

struct SetAcceptGuard<'a, D: UdpDriver> {
  inner: &'a SetInner<D>,
  token: Option<u64>,
}

impl<D: UdpDriver> Drop for SetAcceptGuard<'_, D> {
  fn drop(&mut self) {
    if let Some(id) = self.token.take() {
      self.inner.accept_wakers.borrow_mut().remove(id);
    }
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
    self.inner.accept_wakers.borrow_mut().wake_all();
    for task in self.tasks.drain(..) {
      task.abort();
    }
    for ep in &self.endpoints {
      ep.begin_drain();
    }
  }
}

impl<D: UdpDriver + 'static> PlainEndpointSet<D> {
  /// Binds one [`PlainEndpoint`] per explicit local socket address in `addrs`.
  pub fn bind_all(core: NetCore<D>, addrs: &[SocketAddr], cfg: PlainCfg) -> Result<Self> {
    if addrs.is_empty() {
      return Err(Error::Io(StdIoError::new(
        ErrorKind::InvalidInput,
        "PlainEndpointSet requires at least one local address",
      )));
    }
    let mut endpoints = Vec::with_capacity(addrs.len());
    for &addr in addrs {
      endpoints.push(Rc::new(PlainEndpoint::bind(core.clone(), addr, cfg)?));
    }
    let inner = Rc::new(SetInner {
      accept_q: RefCell::new(VecDeque::new()),
      accept_wakers: RefCell::new(WaiterSet::default()),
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
          match ep_ref.accept().await {
            Ok(conn) => {
              st.accept_q.borrow_mut().push_back(conn);
              st.accept_wakers.borrow_mut().wake_all();
            }
            Err(_) => break,
          }
        }
        let rem = st.active_tasks.get().saturating_sub(1);
        st.active_tasks.set(rem);
        st.accept_wakers.borrow_mut().wake_all();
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

  /// Signals every endpoint in the set to stop accepting new connections and drain gracefully.
  pub fn begin_drain(&self) {
    self.inner.draining.set(true);
    for ep in &self.endpoints {
      ep.begin_drain();
    }
    self.inner.accept_wakers.borrow_mut().wake_all();
  }

  /// Returns `true` after [`Self::begin_drain`] has been called.
  #[must_use]
  pub fn is_draining(&self) -> bool {
    self.inner.draining.get()
  }

  /// Accepts the next incoming connection from any socket in the set.
  pub async fn accept(&self) -> Result<PlainConn<D>> {
    let mut guard = SetAcceptGuard {
      inner: &self.inner,
      token: None,
    };
    let conn = poll_fn(|cx| {
      if let Some(c) = self.inner.accept_q.borrow_mut().pop_front() {
        return Poll::Ready(Ok(c));
      }
      if self.inner.draining.get() {
        return Poll::Ready(Err(Error::Draining));
      }
      if self.inner.closed.get() || self.inner.active_tasks.get() == 0 {
        return Poll::Ready(Err(Error::Closed));
      }
      self
        .inner
        .accept_wakers
        .borrow_mut()
        .register(&mut guard.token, cx.waker());
      Poll::Pending
    })
    .await?;
    drop(guard);
    Ok(conn)
  }
}
