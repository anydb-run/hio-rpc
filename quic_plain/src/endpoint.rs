//! Per-core `!Send` plaintext QUIC endpoint, connection, and bidirectional streams.

use std::{
  cell::{Cell, RefCell},
  collections::VecDeque,
  future::{Future, poll_fn},
  net::SocketAddr,
  pin::Pin,
  rc::Rc,
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

use hio_exec::{Either, JoinHandle, select, sleep, spawn_local};
use hio_net::NetCore;
use hio_quic_core::{
  MAX_UDP,
  dcid::{DCID_LEN, DCID_TAG, Dcid, DcidRoute, SUFFIX_LEN},
  error::{Error, Result},
  packet::{self, PacketKind, PacketMeta, SPACE_DATA, decode_pn},
};
use hio_trait::UdpDriver;
use hio_udp::{BATCH_CAP, UdpRecvBatch, UdpSock};
use ihash::{HashMap, HashMapExt};

pub use crate::conn::PlainCfg;
use crate::{
  batch::{
    EndpointCaps, EndpointStats, PacketPool, RECV_TIMEOUT, flush_batch, probe_caps,
    recv_batch_class, split_gro_segments,
  },
  conn::{CloseKind, ConnPhase, ConnState, DEFAULT_MAX_UDP, ShortPkt, StreamEntry, decode_hello},
  protect::PlainProtect,
  stream::PlainStream,
  waiter::WaiterSet,
};

/// Maximum sleep wait between transmit loop polls when idle.
const MAX_IDLE_WAIT: Duration = Duration::from_secs(60);

pub(crate) type ConnRef = Rc<RefCell<ConnState>>;
type ConnMap = HashMap<[u8; DCID_LEN], ConnRef>;
type CidMap = HashMap<[u8; DCID_LEN], [u8; DCID_LEN]>;

pub(crate) struct EndpointInner<D: UdpDriver> {
  sock: Rc<UdpSock<D>>,
  cfg: PlainCfg,
  caps: EndpointCaps,
  stats: RefCell<EndpointStats>,
  protect: PlainProtect,
  draining: Cell<bool>,
  endpoint_dropped: Cell<bool>,
  closed: Cell<bool>,
  detached_rx: RefCell<Option<JoinHandle<()>>>,
  conn_map: RefCell<ConnMap>,
  rr_order: RefCell<VecDeque<[u8; DCID_LEN]>>,
  orig_client_map: RefCell<CidMap>,
  accept_q: RefCell<VecDeque<ConnRef>>,
  accept_wakers: RefCell<WaiterSet>,
  tx_dirty: Cell<bool>,
  tx_waker: RefCell<Option<Waker>>,
}

impl<D: UdpDriver + 'static> EndpointInner<D> {
  #[inline]
  pub(crate) fn notify_tx(&self) {
    self.tx_dirty.set(true);
    if let Some(w) = self.tx_waker.borrow_mut().take() {
      w.wake();
    }
  }

  fn wait_tx_dirty(&self) -> impl Future<Output = ()> + '_ {
    poll_fn(|cx| {
      if self.closed.get() || self.tx_dirty.replace(false) {
        return Poll::Ready(());
      }
      let mut slot = self.tx_waker.borrow_mut();
      match slot.as_mut() {
        Some(existing) if existing.will_wake(cx.waker()) => {}
        Some(existing) => existing.clone_from(cx.waker()),
        None => *slot = Some(cx.waker().clone()),
      }
      Poll::Pending
    })
  }

  fn on_datagram(self: &Rc<Self>, now: Instant, buf: &mut [u8], from: SocketAddr) {
    let Ok(meta) = packet::parse(buf, 0, DCID_LEN) else {
      return;
    };
    match meta.kind {
      PacketKind::Initial => self.handle_initial(now, buf, &meta, from),
      PacketKind::Short => self.handle_short(now, buf, &meta, from),
      _ => {}
    }
  }

  fn handle_initial(
    self: &Rc<Self>,
    now: Instant,
    buf: &mut [u8],
    meta: &PacketMeta,
    from: SocketAddr,
  ) {
    if meta.dcid_len != DCID_LEN || meta.scid_len != DCID_LEN {
      return;
    }
    let mut dcid = [0_u8; DCID_LEN];
    let mut scid = [0_u8; DCID_LEN];
    dcid.copy_from_slice(meta.dcid(buf));
    scid.copy_from_slice(meta.scid(buf));
    let pn_len = usize::from(buf[0] & 0x3) + 1;
    let mut truncated = 0_u64;
    let Some(pn_bytes) = buf.get(meta.pn_off..meta.pn_off + pn_len) else {
      return;
    };
    for b in pn_bytes {
      truncated = (truncated << 8) | u64::from(*b);
    }
    let pn = decode_pn(None, truncated, pn_len);
    let hlen = meta.pn_off + pn_len;
    let Ok(plain) = packet::decrypt(&self.protect, &mut buf[..meta.end], hlen, pn) else {
      return;
    };
    let Some(peer_params) = decode_hello(plain) else {
      return;
    };

    // Server reply matching an existing client connection.
    let existing = self.conn_map.borrow().get(&dcid).cloned();
    if let Some(conn_rc) = existing {
      let mut conn = conn_rc.borrow_mut();
      if !conn.is_server {
        if conn.phase == ConnPhase::Handshaking {
          conn.peer_dcid = scid;
          conn.peer_addr = from;
          conn.phase = ConnPhase::Established;
          conn.initial_pending = false;
          conn.handshake_retry_at = None;
          conn.last_activity = now;
          conn.apply_peer_params(&peer_params);
          conn.recovery.confirm_handshake();
          conn.ready_wakers.wake_all();
        }
        return;
      }
    }

    // Idempotent handling for retransmitted client Initial packets.
    if let Some(server_dcid) = self.orig_client_map.borrow().get(&scid).copied()
      && let Some(conn_rc) = self.conn_map.borrow().get(&server_dcid).cloned()
    {
      let mut conn = conn_rc.borrow_mut();
      if conn.phase == ConnPhase::Established {
        conn.peer_addr = from;
        conn.initial_pending = true;
        conn.last_activity = now;
        self.notify_tx();
      }
      return;
    }

    if self.draining.get() {
      return;
    }
    let local_dcid = fresh_routed_dcid(self.cfg.route);
    let mut state = ConnState::new(from, local_dcid, scid, true, self.cfg, now);
    state.orig_client_scid = Some(scid);
    state.apply_peer_params(&peer_params);
    state.initial_pending = true;
    let conn = Rc::new(RefCell::new(state));
    self
      .conn_map
      .borrow_mut()
      .insert(local_dcid, Rc::clone(&conn));
    self.rr_order.borrow_mut().push_back(local_dcid);
    self.orig_client_map.borrow_mut().insert(scid, local_dcid);
    self.accept_q.borrow_mut().push_back(conn);
    self.accept_wakers.borrow_mut().wake_all();
    self.notify_tx();
  }

  fn handle_short(
    self: &Rc<Self>,
    now: Instant,
    buf: &mut [u8],
    meta: &PacketMeta,
    from: SocketAddr,
  ) {
    if meta.dcid_len != DCID_LEN {
      return;
    }
    let mut dcid = [0_u8; DCID_LEN];
    dcid.copy_from_slice(meta.dcid(buf));
    let Some(conn_rc) = self.conn_map.borrow().get(&dcid).cloned() else {
      return;
    };
    let first = buf[0];
    let pn_len = usize::from(first & 0x3) + 1;
    let Some(pn_bytes) = buf.get(meta.pn_off..meta.pn_off + pn_len) else {
      return;
    };
    let mut truncated = 0_u64;
    for b in pn_bytes {
      truncated = (truncated << 8) | u64::from(*b);
    }
    let largest = conn_rc.borrow().largest_recv[SPACE_DATA];
    let pn = decode_pn(largest, truncated, pn_len);
    let hlen = meta.pn_off + pn_len;
    let Ok(payload) = packet::decrypt(&self.protect, &mut buf[..meta.end], hlen, pn) else {
      return;
    };
    conn_rc.borrow_mut().on_short_packet(ShortPkt {
      now,
      first,
      pn,
      payload,
      from,
      endpoint_draining: self.draining.get(),
    });
    self.notify_tx();
  }

  fn drive_timers_and_tx(
    &self,
    now: Instant,
    pool: &mut PacketPool,
    out: &mut VecDeque<(SocketAddr, Vec<u8>)>,
  ) -> (bool, Option<Instant>) {
    let conn_cnt = self.rr_order.borrow().len();
    let mark_drain = self.draining.get();
    let mut more = false;
    let mut earliest: Option<Instant> = None;
    let mut reaped = Vec::new();

    // Rotate one turn per connection in round-robin order for fairness.
    for _ in 0..conn_cnt {
      let Some(dcid) = self.rr_order.borrow_mut().pop_front() else {
        break;
      };
      let Some(conn_rc) = self.conn_map.borrow().get(&dcid).cloned() else {
        continue;
      };
      let mut conn = conn_rc.borrow_mut();
      conn.on_timeout(now);
      if conn.phase == ConnPhase::Closed {
        reaped.push((dcid, conn.orig_client_scid));
        continue;
      }
      if conn.poll_transmit(now, &self.protect, mark_drain, pool, out) {
        more = true;
      }
      if let Some(d) = conn.next_deadline(now) {
        earliest = Some(earliest.map_or(d, |cur| cur.min(d)));
      }
      drop(conn);
      self.rr_order.borrow_mut().push_back(dcid);
    }

    if !reaped.is_empty() {
      let mut map = self.conn_map.borrow_mut();
      let mut orig = self.orig_client_map.borrow_mut();
      for (dcid, orig_scid) in reaped {
        map.remove(&dcid);
        if let Some(scid) = orig_scid
          && orig.get(&scid).copied() == Some(dcid)
        {
          orig.remove(&scid);
        }
      }
    }
    (more, earliest)
  }

  fn close_all_conns(&self, now: Instant) {
    let conn_li: Vec<ConnRef> = self.conn_map.borrow().values().cloned().collect();
    for conn_rc in conn_li {
      conn_rc
        .borrow_mut()
        .close_with_kind(CloseKind::Closed, now, false);
    }
    self.conn_map.borrow_mut().clear();
    self.rr_order.borrow_mut().clear();
    self.orig_client_map.borrow_mut().clear();
    self.accept_q.borrow_mut().clear();
    self.accept_wakers.borrow_mut().wake_all();
  }
}

struct AcceptGuard<'a, D: UdpDriver> {
  inner: &'a EndpointInner<D>,
  token: Option<u64>,
}

impl<D: UdpDriver> Drop for AcceptGuard<'_, D> {
  fn drop(&mut self) {
    if let Some(id) = self.token.take() {
      self.inner.accept_wakers.borrow_mut().remove(id);
    }
  }
}

struct ConnectGuard<'a, D: UdpDriver> {
  inner: &'a EndpointInner<D>,
  conn: &'a ConnRef,
  local_dcid: [u8; DCID_LEN],
  token: Option<u64>,
  completed: bool,
}

impl<D: UdpDriver + 'static> Drop for ConnectGuard<'_, D> {
  fn drop(&mut self) {
    if let Some(id) = self.token.take() {
      self.conn.borrow_mut().ready_wakers.remove(id);
    }
    if !self.completed {
      let mut conn = self.conn.borrow_mut();
      if conn.phase == ConnPhase::Handshaking {
        conn.close_with_kind(CloseKind::Closed, Instant::now(), false);
        drop(conn);
        self.inner.conn_map.borrow_mut().remove(&self.local_dcid);
        self.inner.notify_tx();
      }
    }
  }
}

struct AcceptBidiGuard<'a> {
  conn: &'a ConnRef,
  token: Option<u64>,
}

impl Drop for AcceptBidiGuard<'_> {
  fn drop(&mut self) {
    if let Some(id) = self.token.take() {
      self.conn.borrow_mut().accept_wakers.remove(id);
    }
  }
}

/// Cooperative single-poll yield so `rx_task` runs between large transmit bursts.
struct YieldOnce(bool);

impl Future for YieldOnce {
  type Output = ();

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    if self.0 {
      self.0 = false;
      cx.waker().wake_by_ref();
      Poll::Pending
    } else {
      Poll::Ready(())
    }
  }
}

/// Per-core `!Send` plaintext QUIC endpoint.
pub struct PlainEndpoint<D: UdpDriver> {
  inner: Rc<EndpointInner<D>>,
  rx_task: Option<JoinHandle<()>>,
  tx_task: Option<JoinHandle<()>>,
}

impl<D: UdpDriver> Drop for PlainEndpoint<D> {
  fn drop(&mut self) {
    self.inner.draining.set(true);
    self.inner.accept_q.borrow_mut().clear();
    self.inner.accept_wakers.borrow_mut().wake_all();
    if self.inner.conn_map.borrow().is_empty() {
      self.inner.closed.set(true);
      if let Some(w) = self.inner.tx_waker.borrow_mut().take() {
        w.wake();
      }
      if let Some(rx) = self.rx_task.take() {
        rx.abort();
      }
      if let Some(tx) = self.tx_task.take() {
        tx.abort();
      }
      return;
    }
    // Keep driving active/closing connections until they drain or time out so
    // servers returning right after `send_and_finish` still deliver & retransmit.
    self.inner.endpoint_dropped.set(true);
    if let Some(rx) = self.rx_task.take() {
      *self.inner.detached_rx.borrow_mut() = Some(rx);
    }
    if let Some(w) = self.inner.tx_waker.borrow_mut().take() {
      w.wake();
    }
    // Dropping `tx_task` detaches it; it aborts `detached_rx` once drained.
    drop(self.tx_task.take());
  }
}

impl<D: UdpDriver + 'static> PlainEndpoint<D> {
  /// Binds a plaintext QUIC endpoint onto `addr` using `core`.
  pub fn bind(core: NetCore<D>, addr: SocketAddr, mut cfg: PlainCfg) -> Result<Self> {
    if cfg.max_udp == 0 || cfg.max_udp > MAX_UDP {
      cfg.max_udp = DEFAULT_MAX_UDP;
    }
    let sock = Rc::new(UdpSock::bind(core, addr)?);
    let caps = probe_caps(&sock);
    let recv_class = recv_batch_class(cfg.max_udp);
    let inner = Rc::new(EndpointInner {
      sock: Rc::clone(&sock),
      cfg,
      caps,
      stats: RefCell::new(EndpointStats::default()),
      protect: PlainProtect::new(cfg.mode),
      draining: Cell::new(false),
      endpoint_dropped: Cell::new(false),
      closed: Cell::new(false),
      detached_rx: RefCell::new(None),
      conn_map: RefCell::new(HashMap::new()),
      rr_order: RefCell::new(VecDeque::new()),
      orig_client_map: RefCell::new(HashMap::new()),
      accept_q: RefCell::new(VecDeque::new()),
      accept_wakers: RefCell::new(WaiterSet::default()),
      tx_dirty: Cell::new(false),
      tx_waker: RefCell::new(None),
    });

    let rx_inner = Rc::clone(&inner);
    let rx_task = spawn_local(async move {
      let recv_batch =
        UdpRecvBatch::from_net_pool(rx_inner.sock.net_core().pool(), BATCH_CAP, recv_class);
      let mut recv_fut = Box::pin(rx_inner.sock.recv_batch(recv_batch));
      let mut scratch = Vec::with_capacity(cfg.max_udp.max(1500));
      loop {
        if rx_inner.closed.get() {
          break;
        }
        match select(&mut recv_fut, sleep(RECV_TIMEOUT)).await {
          Either::Left((res, mut batch)) => {
            let Ok(cnt) = res else {
              break;
            };
            let now = Instant::now();
            let mut seg_total = 0_u64;
            for idx in 0..cnt {
              if let Some((data, meta)) = batch.pkt(idx) {
                for seg in split_gro_segments(data, meta.gso_seg) {
                  scratch.clear();
                  scratch.extend_from_slice(seg);
                  rx_inner.on_datagram(now, &mut scratch, meta.addr);
                  seg_total = seg_total.saturating_add(1);
                }
              }
            }
            {
              let mut stats = rx_inner.stats.borrow_mut();
              stats.rx_batches = stats.rx_batches.saturating_add(1);
              stats.rx_datagrams = stats.rx_datagrams.saturating_add(cnt as u64);
              stats.rx_gro_segments = stats.rx_gro_segments.saturating_add(seg_total);
            }
            batch.reset();
            recv_fut = Box::pin(rx_inner.sock.recv_batch(batch));
          }
          Either::Right(()) => {
            let mut stats = rx_inner.stats.borrow_mut();
            stats.recv_timeouts = stats.recv_timeouts.saturating_add(1);
          }
        }
      }
    });

    let tx_inner = Rc::clone(&inner);
    let tx_task = spawn_local(async move {
      let mut out = VecDeque::with_capacity(BATCH_CAP);
      let mut pool = PacketPool::new();
      let gso_max_seg = tx_inner.caps.gso_max_seg;
      loop {
        if tx_inner.closed.get() {
          break;
        }
        let now = Instant::now();
        let (more, deadline) = tx_inner.drive_timers_and_tx(now, &mut pool, &mut out);
        let sent_any = !out.is_empty();
        if sent_any {
          let mut stats = *tx_inner.stats.borrow();
          flush_batch(&tx_inner.sock, gso_max_seg, &mut out, &mut pool, &mut stats).await;
          let mut target = tx_inner.stats.borrow_mut();
          target.tx_submits = stats.tx_submits;
          target.tx_datagrams = stats.tx_datagrams;
          target.tx_gso_submits = stats.tx_gso_submits;
          target.tx_gso_segments = stats.tx_gso_segments;
          target.tx_batch_submits = stats.tx_batch_submits;
          target.tx_batch_datagrams = stats.tx_batch_datagrams;
          target.tx_fallback_submits = stats.tx_fallback_submits;
          target.pool_hits = stats.pool_hits;
          target.pool_misses = stats.pool_misses;
          target.send_timeouts = stats.send_timeouts;
        }
        if tx_inner.closed.get() {
          break;
        }
        if tx_inner.endpoint_dropped.get()
          && tx_inner.conn_map.borrow().is_empty()
          && out.is_empty()
        {
          tx_inner.closed.set(true);
          break;
        }
        if more {
          YieldOnce(true).await;
          continue;
        }
        if tx_inner.tx_dirty.replace(false) {
          if sent_any {
            YieldOnce(true).await;
          }
          continue;
        }
        match deadline {
          Some(d) => {
            let wait = d
              .saturating_duration_since(Instant::now())
              .min(MAX_IDLE_WAIT);
            if wait.is_zero() {
              YieldOnce(true).await;
            } else {
              let _ = select(tx_inner.wait_tx_dirty(), sleep(wait)).await;
            }
          }
          None => {
            tx_inner.wait_tx_dirty().await;
          }
        }
      }
      tx_inner.close_all_conns(Instant::now());
      if let Some(rx) = tx_inner.detached_rx.borrow_mut().take() {
        rx.abort();
      }
    });

    Ok(Self {
      inner,
      rx_task: Some(rx_task),
      tx_task: Some(tx_task),
    })
  }

  /// Returns the probed runtime capabilities of this endpoint.
  pub fn caps(&self) -> EndpointCaps {
    self.inner.caps
  }

  /// Returns cumulative batch/offload/pool statistics for this endpoint.
  pub fn stats(&self) -> EndpointStats {
    *self.inner.stats.borrow()
  }

  /// Local UDP socket address bound by this endpoint.
  pub fn local_addr(&self) -> Result<SocketAddr> {
    Ok(self.inner.sock.local_addr()?)
  }

  /// Marks this endpoint draining: rejects new connections/streams while existing streams finish.
  pub fn begin_drain(&self) {
    self.inner.draining.set(true);
    self.inner.accept_wakers.borrow_mut().wake_all();
    self.inner.notify_tx();
  }

  /// Returns `true` after [`Self::begin_drain`] has been called.
  pub fn is_draining(&self) -> bool {
    self.inner.draining.get()
  }

  /// Number of established or handshaking connections on this endpoint.
  pub fn active_conn_cnt(&self) -> usize {
    self
      .inner
      .conn_map
      .borrow()
      .values()
      .filter(|c| !c.borrow().is_closing_or_closed())
      .count()
  }

  /// Number of tracked connections including those in closing drain.
  pub fn tracked_conn_cnt(&self) -> usize {
    self.inner.conn_map.borrow().len()
  }

  /// Number of waiters currently parked in [`Self::accept`].
  pub fn pending_accept_waiter_cnt(&self) -> usize {
    self.inner.accept_wakers.borrow().len()
  }

  /// Accepts the next incoming client connection, or returns `Err(Error::Draining)`.
  pub async fn accept(&self) -> Result<PlainConn<D>> {
    let mut guard = AcceptGuard {
      inner: &self.inner,
      token: None,
    };
    let conn_rc = poll_fn(|cx| {
      if let Some(c) = self.inner.accept_q.borrow_mut().pop_front() {
        return Poll::Ready(Ok(c));
      }
      if self.inner.draining.get() {
        return Poll::Ready(Err(Error::Draining));
      }
      if self.inner.closed.get() {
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
    Ok(PlainConn {
      inner: Rc::clone(&self.inner),
      conn: conn_rc,
    })
  }

  /// Connects to a remote plaintext QUIC server endpoint with handshake recovery and timeout.
  pub async fn connect(&self, server_addr: SocketAddr) -> Result<PlainConn<D>> {
    let local_dcid = fresh_client_dcid();
    let placeholder_peer = fresh_client_dcid();
    let now = Instant::now();
    let conn_rc = Rc::new(RefCell::new(ConnState::new(
      server_addr,
      local_dcid,
      placeholder_peer,
      false,
      self.inner.cfg,
      now,
    )));
    self
      .inner
      .conn_map
      .borrow_mut()
      .insert(local_dcid, Rc::clone(&conn_rc));
    self.inner.rr_order.borrow_mut().push_back(local_dcid);
    self.inner.notify_tx();

    let mut guard = ConnectGuard {
      inner: &self.inner,
      conn: &conn_rc,
      local_dcid,
      token: None,
      completed: false,
    };
    let res = poll_fn(|cx| {
      let mut conn = conn_rc.borrow_mut();
      if conn.phase == ConnPhase::Established {
        return Poll::Ready(Ok(()));
      }
      if conn.is_closing_or_closed() {
        return Poll::Ready(Err(conn.close_err_or_closed()));
      }
      conn.ready_wakers.register(&mut guard.token, cx.waker());
      Poll::Pending
    })
    .await;
    guard.completed = res.is_ok();
    drop(guard);
    res?;

    Ok(PlainConn {
      inner: Rc::clone(&self.inner),
      conn: conn_rc,
    })
  }
}

/// Active plaintext QUIC connection handle.
pub struct PlainConn<D: UdpDriver> {
  inner: Rc<EndpointInner<D>>,
  conn: Rc<RefCell<ConnState>>,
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
    let mut guard = AcceptBidiGuard {
      conn: &self.conn,
      token: None,
    };
    let id = poll_fn(|cx| {
      let mut conn = self.conn.borrow_mut();
      if let Some(id) = conn.accept_q.pop_front() {
        return Poll::Ready(Ok(id));
      }
      if conn.is_closing_or_closed() {
        return Poll::Ready(Err(conn.close_err_or_closed()));
      }
      conn.accept_wakers.register(&mut guard.token, cx.waker());
      Poll::Pending
    })
    .await?;
    drop(guard);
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
    }
    self.inner.notify_tx();
    let deadline = now + Duration::from_millis(5);
    loop {
      let done = {
        let conn = self.conn.borrow();
        conn.close_sent || conn.phase == ConnPhase::Closed
      };
      if done || Instant::now() >= deadline {
        break;
      }
      YieldOnce(true).await;
    }
  }
}

fn fresh_routed_dcid(route: DcidRoute) -> [u8; DCID_LEN] {
  let mut suffix = [0_u8; SUFFIX_LEN];
  fastrand::fill(&mut suffix);
  Dcid::from_suffix(route, suffix).encode()
}

fn fresh_client_dcid() -> [u8; DCID_LEN] {
  let mut out = [0_u8; DCID_LEN];
  fastrand::fill(&mut out);
  if out[0] == DCID_TAG {
    out[0] ^= 0x80;
  }
  out
}
