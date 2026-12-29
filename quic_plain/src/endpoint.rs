//! Per-core `!Send` plaintext QUIC endpoint, connection, and bidirectional streams.

use std::{
  cell::{Cell, RefCell},
  cmp::Reverse,
  collections::{BinaryHeap, VecDeque},
  net::SocketAddr,
  pin::pin,
  rc::Rc,
  time::{Duration, Instant},
};

use hio_exec::{JoinHandle, select, sleep, spawn_local, yield_now};
use hio_net::NetCore;
use hio_quic_core::{
  MAX_UDP,
  dcid::DCID_LEN,
  error::{Error, Result},
  packet::{self, PacketKind, PacketMeta, SPACE_DATA, decode_pn},
};
use hio_sync::Notify;
use hio_trait::UdpDriver;
use hio_udp::{BATCH_CAP, UdpRecvBatch, UdpSock};
use ihash::{HashMap, HashMapExt};

pub use crate::conn::PlainCfg;
use crate::{
  batch::{
    EndpointCaps, EndpointStats, PacketPool, flush_batch, probe_caps, recv_batch_class,
    split_gro_segments,
  },
  conn::{
    CloseKind, ConnPhase, ConnState, DEFAULT_MAX_UDP, ShortPkt, TxCtx, TxScratch, decode_hello,
    fresh_client_dcid, fresh_routed_dcid,
  },
  conn_handle::PlainConn,
  protect::PlainProtect,
  waiter::WaitNotify,
};

/// Maximum sleep wait between transmit loop polls when idle.
const MAX_IDLE_WAIT: Duration = Duration::from_secs(60);
/// Maximum consecutive UDP recv failures before closing the endpoint.
const RECV_FAIL_MAX: u32 = 10;
/// Maximum exponential backoff delay between transient UDP recv errors.
const RECV_BACKOFF_MAX: Duration = Duration::from_millis(64);

/// Scheduled wake-up entry: `(deadline, timer_seq, dcid)`.
type TimerEntry = (Instant, u64, [u8; DCID_LEN]);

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
  ready_q: RefCell<VecDeque<[u8; DCID_LEN]>>,
  timers: RefCell<BinaryHeap<Reverse<TimerEntry>>>,
  orig_client_map: RefCell<CidMap>,
  accept_q: RefCell<VecDeque<ConnRef>>,
  accept_notify: WaitNotify,
  tx_dirty: Cell<bool>,
  tx_notify: hio_sync::Notify,
  rx_stop: hio_sync::Notify,
}

impl<D: UdpDriver + 'static> EndpointInner<D> {
  #[inline]
  pub(crate) fn notify_tx(&self) {
    self.tx_dirty.set(true);
    self.tx_notify.notify_waiter_li();
  }

  /// Marks this endpoint closed and wakes receive, transmit, and accept loops.
  #[inline]
  fn mark_closed(&self) {
    self.closed.set(true);
    self.rx_stop.notify_waiter_li();
    self.accept_notify.wake_all();
    self.notify_tx();
  }

  /// Arms `dcid` only when its next deadline is earlier than the armed slot.
  #[inline]
  fn arm_timer_locked(&self, dcid: [u8; DCID_LEN], conn: &mut ConnState, now: Instant) {
    let Some(deadline) = conn.next_deadline(now) else {
      return;
    };
    if conn.timer_at.is_some_and(|armed| armed <= deadline) {
      return;
    }
    conn.timer_seq = conn.timer_seq.wrapping_add(1);
    conn.timer_at = Some(deadline);
    self
      .timers
      .borrow_mut()
      .push(Reverse((deadline, conn.timer_seq, dcid)));
  }

  /// Marks an already-borrowed connection as needing a transmit poll and timer check.
  #[inline]
  pub(crate) fn schedule_locked(&self, dcid: [u8; DCID_LEN], conn: &mut ConnState, now: Instant) {
    if !conn.tx_queued {
      conn.tx_queued = true;
      self.ready_q.borrow_mut().push_back(dcid);
    }
    self.arm_timer_locked(dcid, conn, now);
    self.notify_tx();
  }

  /// Schedules `conn_rc` for transmit and timer progression after a state change.
  #[inline]
  pub(crate) fn schedule_conn(&self, conn_rc: &ConnRef, now: Instant) {
    let mut conn = conn_rc.borrow_mut();
    let dcid = conn.local_dcid;
    self.schedule_locked(dcid, &mut conn, now);
  }

  /// Schedules `dcid` for transmit and timer progression.
  #[inline]
  fn schedule(&self, dcid: [u8; DCID_LEN], now: Instant) {
    if let Some(conn_rc) = self.conn_map.borrow().get(&dcid).cloned() {
      self.schedule_conn(&conn_rc, now);
    }
  }

  async fn wait_tx_dirty(&self) {
    loop {
      if self.closed.get() || self.tx_dirty.replace(false) {
        return;
      }
      self.tx_notify.notified().await;
    }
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
          conn.ready_notify.wake_all();
          self.schedule_locked(dcid, &mut conn, now);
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
        self.schedule_locked(server_dcid, &mut conn, now);
      }
      return;
    }

    if self.draining.get() {
      return;
    }
    if self.conn_map.borrow().len() >= self.cfg.max_conn {
      let mut stats = self.stats.borrow_mut();
      stats.rx_conn_rejected = stats.rx_conn_rejected.saturating_add(1);
      return;
    }
    let local_dcid = fresh_routed_dcid(self.cfg.route);
    let mut state = ConnState::new(from, local_dcid, scid, true, self.cfg, now);
    state.orig_client_scid = Some(scid);
    state.apply_peer_params(&peer_params);
    state.initial_pending = true;
    self.schedule_locked(local_dcid, &mut state, now);
    let conn = Rc::new(RefCell::new(state));
    self
      .conn_map
      .borrow_mut()
      .insert(local_dcid, Rc::clone(&conn));
    self.orig_client_map.borrow_mut().insert(scid, local_dcid);
    self.accept_q.borrow_mut().push_back(conn);
    self.accept_notify.wake_all();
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
    let mut conn = conn_rc.borrow_mut();
    conn.on_short_packet(ShortPkt {
      now,
      first,
      pn,
      payload,
      from,
      endpoint_draining: self.draining.get(),
    });
    self.schedule_locked(dcid, &mut conn, now);
  }

  fn drive_timers_and_tx(
    &self,
    now: Instant,
    pool: &mut PacketPool,
    scratch: &mut TxScratch,
    out: &mut VecDeque<(SocketAddr, Vec<u8>)>,
  ) -> (bool, Option<Instant>) {
    let mark_drain = self.draining.get();
    let mut more = false;
    let mut visits = 0_u64;
    let mut reaped = Vec::new();

    // Advance only due timers whose sequence matches the connection's armed entry.
    loop {
      let item = {
        let mut timers = self.timers.borrow_mut();
        match timers.peek().copied() {
          Some(Reverse((deadline, seq, dcid))) if deadline <= now => {
            timers.pop();
            Some((seq, dcid))
          }
          _ => None,
        }
      };
      let Some((seq, dcid)) = item else {
        break;
      };
      let Some(conn_rc) = self.conn_map.borrow().get(&dcid).cloned() else {
        continue;
      };
      let mut conn = conn_rc.borrow_mut();
      if conn.timer_seq != seq {
        continue;
      }
      conn.timer_at = None;
      conn.on_timeout(now);
      visits = visits.saturating_add(1);
      if conn.phase == ConnPhase::Closed {
        reaped.push((dcid, conn.orig_client_scid));
        continue;
      }
      if !conn.tx_queued {
        conn.tx_queued = true;
        self.ready_q.borrow_mut().push_back(dcid);
      }
    }

    // Drain only connections queued with pending transmit/timer work.
    let mut tx_ctx = TxCtx {
      now,
      protect: &self.protect,
      mark_drain,
      pool,
      scratch,
      out,
    };
    let mut ready_cnt = self.ready_q.borrow().len();
    while ready_cnt > 0 {
      ready_cnt -= 1;
      let Some(dcid) = self.ready_q.borrow_mut().pop_front() else {
        break;
      };
      let Some(conn_rc) = self.conn_map.borrow().get(&dcid).cloned() else {
        continue;
      };
      let mut conn = conn_rc.borrow_mut();
      if !conn.tx_queued {
        continue;
      }
      conn.tx_queued = false;
      if conn.phase == ConnPhase::Closed {
        reaped.push((dcid, conn.orig_client_scid));
        continue;
      }
      visits = visits.saturating_add(1);
      if conn.poll_transmit(&mut tx_ctx) {
        more = true;
        conn.tx_queued = true;
        self.ready_q.borrow_mut().push_back(dcid);
      }
      if conn.phase == ConnPhase::Closed {
        reaped.push((dcid, conn.orig_client_scid));
      } else {
        self.arm_timer_locked(dcid, &mut conn, now);
      }
    }

    if visits > 0 {
      let mut stats = self.stats.borrow_mut();
      stats.tx_conn_polls = stats.tx_conn_polls.saturating_add(visits);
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

    let earliest = loop {
      let mut timers = self.timers.borrow_mut();
      let Some(&Reverse((deadline, seq, dcid))) = timers.peek() else {
        break None;
      };
      let valid = self
        .conn_map
        .borrow()
        .get(&dcid)
        .is_some_and(|c| c.borrow().timer_seq == seq);
      if valid {
        break Some(deadline);
      }
      timers.pop();
    };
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
    self.ready_q.borrow_mut().clear();
    self.timers.borrow_mut().clear();
    self.orig_client_map.borrow_mut().clear();
    self.accept_q.borrow_mut().clear();
    self.accept_notify.wake_all();
  }
}

struct ConnectGuard<'a, D: UdpDriver> {
  inner: &'a EndpointInner<D>,
  conn: &'a ConnRef,
  local_dcid: [u8; DCID_LEN],
  completed: bool,
}

impl<D: UdpDriver + 'static> Drop for ConnectGuard<'_, D> {
  fn drop(&mut self) {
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

/// Per-core `!Send` plaintext QUIC endpoint.
pub struct PlainEndpoint<D: UdpDriver> {
  inner: Rc<EndpointInner<D>>,
  rx_task: RefCell<Option<JoinHandle<()>>>,
  tx_task: RefCell<Option<JoinHandle<()>>>,
}

impl<D: UdpDriver> Drop for PlainEndpoint<D> {
  fn drop(&mut self) {
    self.inner.draining.set(true);
    self.inner.accept_q.borrow_mut().clear();
    self.inner.accept_notify.wake_all();
    if self.inner.closed.get() || self.inner.conn_map.borrow().is_empty() {
      self.inner.mark_closed();
      if let Some(rx) = self.rx_task.borrow_mut().take() {
        rx.abort();
      }
      if let Some(tx) = self.tx_task.borrow_mut().take() {
        tx.abort();
      }
      return;
    }
    // Keep driving active/closing connections until they drain or time out so
    // servers returning right after `send_and_finish` still deliver & retransmit.
    self.inner.endpoint_dropped.set(true);
    if let Some(rx) = self.rx_task.borrow_mut().take() {
      *self.inner.detached_rx.borrow_mut() = Some(rx);
    }
    self.inner.notify_tx();
    // Dropping `tx_task` detaches it; it aborts `detached_rx` once drained.
    drop(self.tx_task.borrow_mut().take());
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
      ready_q: RefCell::new(VecDeque::new()),
      timers: RefCell::new(BinaryHeap::new()),
      orig_client_map: RefCell::new(HashMap::new()),
      accept_q: RefCell::new(VecDeque::new()),
      accept_notify: WaitNotify::default(),
      tx_dirty: Cell::new(false),
      tx_notify: Notify::new(),
      rx_stop: Notify::new(),
    });

    let rx_inner = Rc::clone(&inner);
    let rx_task = spawn_local(async move {
      let mut recv_batch =
        UdpRecvBatch::from_net_pool(rx_inner.sock.net_core().pool(), BATCH_CAP, recv_class);
      let mut scratch = Vec::with_capacity(cfg.max_udp.max(1500));
      let mut recv_fail = 0_u32;
      let mut backoff = Duration::from_millis(1);
      loop {
        if rx_inner.closed.get() {
          break;
        }
        let (res, mut batch) = rx_inner.sock.recv_batch(recv_batch).await;
        let cnt = match res {
          Ok(cnt) => {
            recv_fail = 0;
            backoff = Duration::from_millis(1);
            cnt
          }
          Err(_) => {
            batch.reset();
            recv_batch = batch;
            if rx_inner.closed.get() {
              break;
            }
            recv_fail = recv_fail.saturating_add(1);
            if recv_fail >= RECV_FAIL_MAX {
              rx_inner.mark_closed();
              break;
            }
            let mut stop = pin!(rx_inner.rx_stop.notified());
            stop.as_mut().enable();
            if rx_inner.closed.get() {
              break;
            }
            let _ = select(sleep(backoff), stop).await;
            backoff = (backoff * 2).min(RECV_BACKOFF_MAX);
            continue;
          }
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
        recv_batch = batch;
      }
    });

    let tx_inner = Rc::clone(&inner);
    let tx_task = spawn_local(async move {
      let mut out = VecDeque::with_capacity(BATCH_CAP);
      let mut pool = PacketPool::new();
      let mut scratch = TxScratch::new();
      let gso_max_seg = tx_inner.caps.gso_max_seg;
      loop {
        if tx_inner.closed.get() {
          break;
        }
        let now = Instant::now();
        let (more, deadline) = tx_inner.drive_timers_and_tx(now, &mut pool, &mut scratch, &mut out);
        let sent_any = !out.is_empty();
        if sent_any {
          let mut stats = *tx_inner.stats.borrow();
          flush_batch(&tx_inner.sock, gso_max_seg, &mut out, &mut pool, &mut stats).await;
          tx_inner.stats.borrow_mut().copy_tx_from(&stats);
        }
        if tx_inner.closed.get() {
          break;
        }
        if tx_inner.endpoint_dropped.get()
          && tx_inner.conn_map.borrow().is_empty()
          && out.is_empty()
        {
          tx_inner.mark_closed();
          break;
        }
        if more {
          yield_now().await;
          continue;
        }
        if !out.is_empty() {
          let _ = select(tx_inner.wait_tx_dirty(), sleep(Duration::from_millis(1))).await;
          continue;
        }
        if tx_inner.tx_dirty.replace(false) {
          if sent_any {
            yield_now().await;
          }
          continue;
        }
        match deadline {
          Some(d) => {
            let wait = d
              .saturating_duration_since(Instant::now())
              .min(MAX_IDLE_WAIT);
            if wait.is_zero() {
              yield_now().await;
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
      rx_task: RefCell::new(Some(rx_task)),
      tx_task: RefCell::new(Some(tx_task)),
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
    if !self.inner.draining.replace(true) {
      let now = Instant::now();
      let dcid_li: Vec<[u8; DCID_LEN]> = self.inner.conn_map.borrow().keys().copied().collect();
      for dcid in dcid_li {
        self.inner.schedule(dcid, now);
      }
    }
    self.inner.accept_notify.wake_all();
    self.inner.notify_tx();
  }

  /// Immediately closes this endpoint, clears active connections, and aborts background tasks.
  pub fn close_now(&self) {
    self.inner.draining.set(true);
    self.inner.mark_closed();
    self.inner.close_all_conns(Instant::now());
    if let Some(rx) = self.inner.detached_rx.borrow_mut().take() {
      rx.abort();
    }
    if let Some(rx) = self.rx_task.borrow_mut().take() {
      rx.abort();
    }
    if let Some(tx) = self.tx_task.borrow_mut().take() {
      tx.abort();
    }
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
    self.inner.accept_notify.len()
  }

  /// Accepts the next incoming client connection, or returns `Err(Error::Draining)`.
  pub async fn accept(&self) -> Result<PlainConn<D>> {
    loop {
      if let Some(c) = self.inner.accept_q.borrow_mut().pop_front() {
        return Ok(PlainConn {
          inner: Rc::clone(&self.inner),
          conn: c,
        });
      }
      if self.inner.draining.get() {
        return Err(Error::Draining);
      }
      if self.inner.closed.get() {
        return Err(Error::Closed);
      }
      self.inner.accept_notify.wait().await;
    }
  }

  /// Connects to a remote plaintext QUIC server endpoint with handshake recovery and timeout.
  pub async fn connect(&self, server_addr: SocketAddr) -> Result<PlainConn<D>> {
    let local_dcid = fresh_client_dcid();
    let placeholder_peer = fresh_client_dcid();
    let now = Instant::now();
    let mut state = ConnState::new(
      server_addr,
      local_dcid,
      placeholder_peer,
      false,
      self.inner.cfg,
      now,
    );
    let notify = Rc::clone(&state.ready_notify);
    self.inner.schedule_locked(local_dcid, &mut state, now);
    let conn_rc = Rc::new(RefCell::new(state));
    self
      .inner
      .conn_map
      .borrow_mut()
      .insert(local_dcid, Rc::clone(&conn_rc));

    let mut guard = ConnectGuard {
      inner: &self.inner,
      conn: &conn_rc,
      local_dcid,
      completed: false,
    };
    loop {
      {
        let conn = conn_rc.borrow();
        if conn.phase == ConnPhase::Established {
          guard.completed = true;
          break;
        }
        if conn.is_closing_or_closed() {
          return Err(conn.close_err_or_closed());
        }
      }
      notify.wait().await;
    }
    drop(guard);

    Ok(PlainConn {
      inner: Rc::clone(&self.inner),
      conn: conn_rc,
    })
  }
}
