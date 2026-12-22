//! Single-core endpoint: UDP batch receive, connection demultiplexing, packet
//! emission with batch/GSO send and the timer that drives every connection.

use std::{
  cell::RefCell,
  cmp::Reverse,
  collections::{BinaryHeap, VecDeque},
  future::{Future, poll_fn},
  hash::{Hash, Hasher},
  mem,
  net::SocketAddr,
  pin::Pin,
  rc::Rc,
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

use hio_buf::SizeClass;
use hio_exec::{Either, select, sleep, timeout};
use hio_signal::ShutdownFlag;
use hio_trait::{ErrorKind, UdpDriver};
use hio_udp::{BATCH_CAP, SegSize, UdpError, UdpRecvBatch, UdpSock};
use ihash::{HashMap, HashMapExt};

use crate::{
  config::{ClientCfg, EndpointCfg, MAX_UDP, ServerCfg},
  conn::{Conn, State},
  crypto::{ResetKey, VERSION_1},
  dcid::{DCID_LEN, STATELESS_RESET_MIN, fill_random, is_long_header},
  error::{Error, Result, code},
  handle::QuicConn,
  packet::{self, PacketKind},
  transport::MIN_MAX_UDP,
};

/// Upper bound on sleeping while waiting for the shutdown latch, which has no
/// wake-up path of its own. Every other timer is exact.
const SHUTDOWN_POLL: Duration = Duration::from_millis(20);

/// Delay before retrying datagrams the socket could not accept.
const SEND_RETRY: Duration = Duration::from_micros(500);

/// Smallest wait, so an armed timer does not spin the loop.
const MIN_WAIT: Duration = Duration::from_micros(50);

/// Datagrams flushed in one system call.
const FLUSH_CAP: usize = BATCH_CAP;

/// Upper bound on recycled datagram buffers held by one endpoint.
const POOL_CAP: usize = FLUSH_CAP * 4;

/// Consecutive receive failures before the endpoint gives up.
const RECV_FAIL_MAX: u32 = 10;

/// Longest backoff after repeated receive failures.
const RECV_BACKOFF_MAX: Duration = Duration::from_millis(64);

/// Sentinel for an absent neighbour in the accept queue.
const NO_ID: u64 = u64::MAX;

/// Returns `buf` to the datagram pool unless it already holds [`POOL_CAP`].
#[inline]
pub(crate) fn recycle_buf(pool: &mut Vec<Vec<u8>>, mut buf: Vec<u8>) {
  buf.clear();
  if pool.len() < POOL_CAP {
    pool.push(buf);
  }
}

/// Close causes retained for handles whose connection state was reclaimed.
const CLOSED_NOTE_MAX: usize = 256;

/// Connection ID key held entirely on the stack, so demultiplexing a datagram
/// never allocates. Connection IDs are at most 20 bytes on the wire.
struct DcidKey {
  /// CID bytes padded to the maximum length.
  buf: [u8; packet::MAX_CID_LEN],
  /// Valid prefix of `buf`.
  len: u8,
}

impl DcidKey {
  /// Copies `cid` into a fixed-size key, or rejects an over-long ID.
  #[inline]
  fn new(cid: &[u8]) -> Option<Self> {
    if cid.len() > packet::MAX_CID_LEN {
      return None;
    }
    let mut buf = [0_u8; packet::MAX_CID_LEN];
    buf[..cid.len()].copy_from_slice(cid);
    Some(Self {
      buf,
      len: cid.len() as u8,
    })
  }

  /// Valid bytes of the key.
  #[inline]
  fn slice(&self) -> &[u8] {
    &self.buf[..self.len as usize]
  }
}

impl PartialEq for DcidKey {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    self.slice() == other.slice()
  }
}

impl Eq for DcidKey {}

impl Hash for DcidKey {
  #[inline]
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.slice().hash(state);
  }
}

/// Wake state shared by the endpoint loop and every connection handle.
#[derive(Default)]
pub struct Notify {
  /// Bumped on every state change that a waiter may care about.
  generation: u64,
  /// Tasks parked on the current generation.
  waker_li: Vec<Waker>,
}

impl Notify {
  /// Current generation, bumped on every wake-up.
  #[cfg(any(test, feature = "test-support"))]
  #[inline]
  pub fn generation(&self) -> u64 {
    self.generation
  }

  /// Registers `waker` for the next wake-up.
  pub(crate) fn register(&mut self, waker: &Waker) {
    if !self.waker_li.iter().any(|old| old.will_wake(waker)) {
      self.waker_li.push(waker.clone());
    }
  }

  /// Wakes every parked task and moves to a new generation.
  pub fn bump(&mut self) {
    self.generation = self.generation.wrapping_add(1);
    for waker in self.waker_li.drain(..) {
      waker.wake();
    }
  }
}

/// Shared wake state of one connection.
pub type ConnNotify = Rc<RefCell<Notify>>;

/// One scheduled wake-up: `(deadline, timer_seq, connection id)`.
type TimerEntry = (Instant, u64, u64);

/// One connection plus the notification state its handles park on.
pub struct ConnEntry {
  /// Protocol state.
  pub conn: Conn,
  /// Wakes only the tasks waiting on this connection.
  pub notify: ConnNotify,
  /// Peer stateless reset token this endpoint last registered in
  /// [`Inner::reset_map`], so rotation can retire the previous one.
  reset_tok: Option<[u8; 16]>,
  /// Previous connection in the accept queue, or [`NO_ID`].
  accept_prev: u64,
  /// Next connection in the accept queue, or [`NO_ID`].
  accept_next: u64,
  /// Whether this connection already reached the application's accept, so
  /// the accept queue must never hand it out again.
  accepted: bool,
  /// Whether this connection sits in [`Inner::ready`] and needs a transmit
  /// poll.
  ready: bool,
  /// Generation of the timer entry currently valid for this connection.
  timer_seq: u64,
  /// Deadline of that valid entry, so a later deadline needs no new entry.
  timer_at: Option<Instant>,
}

impl ConnEntry {
  fn new(conn: Conn) -> Self {
    Self {
      conn,
      notify: Rc::new(RefCell::new(Notify::default())),
      reset_tok: None,
      accept_prev: NO_ID,
      accept_next: NO_ID,
      accepted: false,
      ready: false,
      timer_seq: 0,
      timer_at: None,
    }
  }

  /// Whether this connection waits to be handed to the application.
  ///
  /// A queued connection is already covered, and a delivered one must never
  /// return, so both states exclude the entry.
  #[inline]
  fn wants_accept(&self, is_server: bool) -> bool {
    is_server
      && !self.accepted
      && !self.conn.accept_queued
      && self.conn.established()
      && self.conn.is_open()
  }
}

/// Arms `id` only when its next deadline is earlier than the armed one.
///
/// Every datagram refreshes the idle deadline to `now + idle`, which is later
/// than the entry already in the heap. Pushing that entry would grow the heap
/// with one stale item per datagram, so a later or equal deadline leaves the
/// heap untouched and the armed entry re-arms the connection when it fires.
fn arm_timer(
  conn: &mut ihash::HashMap<u64, ConnEntry>,
  timers: &mut BinaryHeap<Reverse<TimerEntry>>,
  id: u64,
  now: Instant,
) {
  let Some(entry) = conn.get_mut(&id) else {
    return;
  };
  let Some(deadline) = entry.conn.next_deadline(now) else {
    return;
  };
  if entry.timer_at.is_some_and(|armed| armed <= deadline) {
    return;
  }
  entry.timer_seq = entry.timer_seq.wrapping_add(1);
  entry.timer_at = Some(deadline);
  timers.push(Reverse((deadline, entry.timer_seq, id)));
}

/// Shared state of one endpoint core.
pub struct Inner {
  /// Connections keyed by endpoint-local id.
  pub conn: ihash::HashMap<u64, ConnEntry>,
  /// Connection IDs this endpoint issued, mapped to connection ids.
  cid: ihash::HashMap<DcidKey, u64>,
  /// Original client-chosen DCIDs of server connections, until the client
  /// adopts the server's source connection ID.
  orig_cid: ihash::HashMap<DcidKey, u64>,
  /// Peer stateless reset tokens mapped to their connection.
  reset_map: ihash::HashMap<[u8; 16], u64>,
  /// Next connection id.
  next_id: u64,
  /// First connection waiting for the application to accept it, or [`NO_ID`].
  accept_head: u64,
  /// Last connection waiting for the application to accept it, or [`NO_ID`].
  accept_tail: u64,
  /// Number of connections currently in the accept queue.
  #[cfg(any(test, feature = "test-support"))]
  accept_cnt: usize,
  /// Connections that may have packets to emit, in arrival order.
  ready: VecDeque<u64>,
  /// Per-connection deadlines, `(deadline, timer_seq, id)`.
  timers: BinaryHeap<Reverse<TimerEntry>>,
  /// Wake state shared with handles.
  pub notify: Rc<RefCell<Notify>>,
  /// Datagrams produced by connections and not yet handed to the socket.
  out: VecDeque<(SocketAddr, Vec<u8>)>,
  /// Cleared datagram buffers waiting to be reused by the next emit.
  pool: Vec<Vec<u8>>,
  /// Preprocessed static key for stateless reset tokens.
  reset_key: ResetKey,
  /// Endpoint policy.
  cfg: EndpointCfg,
  /// Client TLS configuration, when this endpoint dials out.
  client: Option<ClientCfg>,
  /// Server TLS configuration, when this endpoint accepts.
  server: Option<ServerCfg>,
  /// Whether a shutdown request was observed.
  draining: bool,
  /// Whether new Initial packets may create connections.
  accept_new: bool,
  /// Deadline at which open connections are forced closed.
  drain_deadline: Option<Instant>,
  /// Stateless resets this endpoint recognised, for diagnostics.
  #[cfg(any(test, feature = "test-support"))]
  pub(crate) reset_hit: u64,
  /// Close causes of recently removed connections, for diagnostics.
  #[cfg(any(test, feature = "test-support"))]
  pub(crate) note_li: VecDeque<String>,
  /// Close causes retained for handles whose connection was already reclaimed.
  pub(crate) closed_note: ihash::HashMap<u64, (bool, u64, String)>,
  /// Close-cause ids in insertion order, so the oldest is evicted first.
  closed_order: VecDeque<u64>,
}

impl Inner {
  /// Builds shared state for a client or server endpoint.
  fn new(
    cfg: EndpointCfg,
    client: Option<ClientCfg>,
    server: Option<ServerCfg>,
  ) -> Result<Rc<RefCell<Self>>> {
    if !(MIN_MAX_UDP as usize..=MAX_UDP).contains(&cfg.max_udp) {
      return Err(Error::Config("max_udp outside 1200..=16383"));
    }
    let mut key = [0_u8; 32];
    fill_random(&mut key)?;
    let notify = Rc::new(RefCell::new(Notify::default()));
    Ok(Rc::new(RefCell::new(Self {
      conn: HashMap::new(),
      cid: HashMap::new(),
      orig_cid: HashMap::new(),
      reset_map: HashMap::new(),
      next_id: 0,
      accept_head: NO_ID,
      accept_tail: NO_ID,
      #[cfg(any(test, feature = "test-support"))]
      accept_cnt: 0,
      ready: VecDeque::new(),
      timers: BinaryHeap::new(),
      notify,
      out: VecDeque::new(),
      pool: Vec::new(),
      reset_key: ResetKey::new(&key),
      cfg,
      client,
      server,
      draining: false,
      accept_new: true,
      drain_deadline: None,
      #[cfg(any(test, feature = "test-support"))]
      reset_hit: 0,
      #[cfg(any(test, feature = "test-support"))]
      note_li: VecDeque::new(),
      closed_note: HashMap::new(),
      closed_order: VecDeque::new(),
    })))
  }

  /// Marks `id` as needing a transmit poll and refreshes its timer.
  ///
  /// Every path that changes a connection calls this once after the mutation,
  /// so the loop only visits connections that actually changed instead of
  /// scanning the whole table. The timer sequence makes stale heap entries
  /// expire lazily.
  pub(crate) fn schedule(&mut self, id: u64, now: Instant) {
    let queue = {
      let Some(entry) = self.conn.get_mut(&id) else {
        return;
      };
      let queue = !entry.ready;
      if queue {
        entry.ready = true;
      }
      queue
    };
    arm_timer(&mut self.conn, &mut self.timers, id, now);
    if queue {
      self.ready.push_back(id);
    }
  }

  /// Shrinks every connection on `addr` after the socket rejected a datagram
  /// of `rejected` bytes, returning whether the address is now unusable.
  ///
  /// Only the rejected datagram decides whether the address is hopeless: a
  /// datagram above [`MIN_MAX_UDP`] can still converge by shrinking, while one
  /// already at the floor has no path left. A connection sitting at the floor
  /// never emitted the rejected datagram, so shrinking it is a no-op.
  fn shrink_peer(&mut self, addr: SocketAddr, rejected: usize, now: Instant) -> bool {
    let hopeless = rejected <= MIN_MAX_UDP as usize;
    let id_li: Vec<u64> = self
      .conn
      .iter()
      .filter(|(_, entry)| entry.conn.peer_addr() == addr)
      .map(|(id, _)| *id)
      .collect();
    for id in id_li {
      let shrunk = {
        let entry = self
          .conn
          .get_mut(&id)
          .expect("connection id came from the connection map");
        if hopeless {
          entry.conn.abort(&Error::Closed, now);
          false
        } else {
          entry.conn.shrink_path(now)
        }
      };
      if shrunk {
        self.schedule(id, now);
      }
    }
    hopeless
  }

  /// Puts every open connection on `addr` into Draining after a permanent
  /// send error, so a dead path cannot keep the endpoint polling.
  fn drain_peer(&mut self, addr: SocketAddr, reason: &str, now: Instant) {
    let id_li: Vec<u64> = self
      .conn
      .iter()
      .filter(|(_, entry)| entry.conn.is_open() && entry.conn.peer_addr() == addr)
      .map(|(id, _)| *id)
      .collect();
    for id in id_li {
      let entry = self
        .conn
        .get_mut(&id)
        .expect("connection id came from the connection map");
      entry
        .conn
        .enter_drain(false, code::INTERNAL_ERROR, reason.to_owned(), now);
      // A waiter parked on the connection must observe the drain immediately.
      entry.notify.borrow_mut().bump();
      self.schedule(id, now);
    }
  }

  /// Mirrors the peer's current stateless reset token into `reset_map`.
  ///
  /// A new connection ID may carry a new token, so the previous mapping is
  /// retired here instead of being left behind for a later table-wide sweep.
  fn sync_reset_token(&mut self, id: u64) {
    let Some(entry) = self.conn.get_mut(&id) else {
      return;
    };
    let token = entry.conn.peer_reset_token();
    if entry.reset_tok == token {
      return;
    }
    let old = mem::replace(&mut entry.reset_tok, token);
    if let Some(old) = old {
      self.reset_map.remove(&old);
    }
    if let Some(token) = token {
      self.reset_map.insert(token, id);
    }
  }

  /// Removes the routing entries of a connection that was just dropped.
  ///
  /// Each key is removed directly instead of sweeping the whole table, so a
  /// batch of closed connections costs O(batch) rather than O(connections).
  fn unlink(&mut self, local_cid: &[u8], orig_dcid: &[u8], reset_tok: Option<[u8; 16]>) {
    if let Some(key) = DcidKey::new(local_cid) {
      self.cid.remove(&key);
    }
    if let Some(key) = DcidKey::new(orig_dcid) {
      self.orig_cid.remove(&key);
    }
    if let Some(token) = reset_tok {
      self.reset_map.remove(&token);
    }
  }

  /// Records a close cause, evicting the oldest entry when the ring is full.
  fn note_closed(&mut self, id: u64, cause: (bool, u64, String)) {
    if self.closed_order.len() >= CLOSED_NOTE_MAX
      && let Some(old) = self.closed_order.pop_front()
    {
      self.closed_note.remove(&old);
    }
    self.closed_order.push_back(id);
    self.closed_note.insert(id, cause);
  }

  /// Appends `id` to the accept queue.
  fn accept_push(&mut self, id: u64) {
    let prev = self.accept_tail;
    let Some(entry) = self.conn.get_mut(&id) else {
      return;
    };
    entry.accept_prev = prev;
    entry.accept_next = NO_ID;
    entry.conn.accept_queued = true;
    if prev == NO_ID {
      self.accept_head = id;
    } else if let Some(tail) = self.conn.get_mut(&prev) {
      tail.accept_next = id;
    }
    self.accept_tail = id;
    #[cfg(any(test, feature = "test-support"))]
    {
      self.accept_cnt += 1;
    }
  }

  /// Removes the accept-queue node between `prev` and `next`.
  ///
  /// A closed connection unlinks itself with the neighbours it recorded, so no
  /// queue position has to be searched for.
  fn accept_unlink(&mut self, prev: u64, next: u64) {
    if prev == NO_ID {
      self.accept_head = next;
    } else if let Some(entry) = self.conn.get_mut(&prev) {
      entry.accept_next = next;
    }
    if next == NO_ID {
      self.accept_tail = prev;
    } else if let Some(entry) = self.conn.get_mut(&next) {
      entry.accept_prev = prev;
    }
    #[cfg(any(test, feature = "test-support"))]
    {
      self.accept_cnt -= 1;
    }
  }

  /// Pops the earliest established server connection.
  ///
  /// A connection that closed after it was queued leaves the queue here, so
  /// the application never receives one that can no longer exchange data.
  fn accept_pop(&mut self) -> Option<(u64, ConnNotify)> {
    loop {
      let id = self.accept_head;
      if id == NO_ID {
        return None;
      }
      let entry = self.conn.get_mut(&id)?;
      if !entry.conn.is_open() {
        let (prev, next) = (entry.accept_prev, entry.accept_next);
        entry.conn.accept_queued = false;
        entry.accept_prev = NO_ID;
        entry.accept_next = NO_ID;
        self.accept_unlink(prev, next);
        continue;
      }
      let notify = Rc::clone(&entry.notify);
      let next = entry.accept_next;
      entry.accept_prev = NO_ID;
      entry.accept_next = NO_ID;
      entry.conn.accept_queued = false;
      entry.accepted = true;
      if next == NO_ID {
        self.accept_tail = NO_ID;
      } else if let Some(entry) = self.conn.get_mut(&next) {
        entry.accept_prev = NO_ID;
      }
      self.accept_head = next;
      #[cfg(any(test, feature = "test-support"))]
      {
        self.accept_cnt -= 1;
      }
      return Some((id, notify));
    }
  }

  /// Connection lookup by the destination connection ID of a datagram.
  #[inline]
  fn lookup(&self, dcid: &[u8]) -> Option<u64> {
    self.cid.get(&DcidKey::new(dcid)?).copied()
  }

  /// Feeds one datagram to the matching connection, or starts a connection for
  /// an unknown Initial packet.
  fn on_datagram(&mut self, now: Instant, data: &[u8], from: SocketAddr) {
    let Some(first) = data.first().copied() else {
      return;
    };
    if !is_long_header(first) {
      // A short header always carries this endpoint's fixed-length connection
      // ID, so an unknown one may be a stateless reset even when the datagram is
      // too short to be a protected packet.
      if data.len() < 1 + DCID_LEN {
        return;
      }
      let dcid = &data[1..1 + DCID_LEN];
      self.handle_short(now, data, dcid, from);
      return;
    }
    let Ok(meta) = packet::parse(data, 0, DCID_LEN) else {
      return;
    };
    if meta.kind != PacketKind::VersionNegotiation && meta.version != VERSION_1 {
      // Answer an unsupported version with the versions this endpoint speaks,
      // but only to a long header large enough to be a real Initial (RFC 9000
      // §6.1), which keeps a tiny forged packet from triggering a reply.
      if data.len() < packet::MIN_INITIAL_DATAGRAM {
        return;
      }
      let mut reply = Vec::with_capacity(32);
      packet::encode_version_negotiation(meta.scid(data), meta.dcid(data), &mut reply);
      self.out.push_back((from, reply));
      return;
    }
    let dcid = meta.dcid(data);
    let known = self.lookup(dcid).or_else(|| {
      (meta.kind == PacketKind::Initial)
        .then(|| self.orig_cid.get(&DcidKey::new(dcid)?).copied())
        .flatten()
    });
    if let Some(id) = known {
      let mut accepted = false;
      if let Some(entry) = self.conn.get_mut(&id) {
        if let Err(err) = entry.conn.on_datagram(now, data, from) {
          entry.conn.abort(&err, now);
        }
        accepted = entry.wants_accept(self.server.is_some());
        entry.notify.borrow_mut().bump();
      }
      self.sync_reset_token(id);
      if accepted {
        self.accept_push(id);
        self.notify.borrow_mut().bump();
      }
      self.schedule(id, now);
      return;
    }
    if meta.kind == PacketKind::Initial
      && self.accept_new
      && let Some(cfg) = &self.server
    {
      // A server only starts a connection from an Initial that is at least
      // `MIN_INITIAL_DATAGRAM` long and carries a DCID of at least `DCID_LEN`
      // bytes (RFC 9000 §7.2). The client chooses that DCID, so no routing tag
      // is required here; the eBPF program reads the hio tag, generation and
      // core from the short-header packets this stack issues later.
      if data.len() < packet::MIN_INITIAL_DATAGRAM || meta.dcid_len < DCID_LEN {
        return;
      }
      // Admission control sits before every allocation so a rejected Initial
      // leaves no session, connection ID or table entry behind. The connection
      // table is the only count: inserts and removals stay paired by
      // construction, including the timeout path through `gc`.
      if self.conn.len() >= self.cfg.max_conn {
        return;
      }
      let mut scratch = self.pool.pop().unwrap_or_default();
      let Some(conn) =
        Conn::accept_initial(cfg, &self.reset_key, now, from, (data, &meta), &mut scratch)
      else {
        recycle_buf(&mut self.pool, scratch);
        return;
      };
      let Some(cid) = DcidKey::new(&conn.local_cid) else {
        return;
      };
      let Some(orig) = DcidKey::new(dcid) else {
        return;
      };
      let id = self.next_id;
      self.next_id += 1;
      self.cid.insert(cid, id);
      // A retransmitted Initial still addresses the client's original DCID, so
      // it must keep reaching the same connection until the client adopts the
      // server's source connection ID.
      self.orig_cid.insert(orig, id);
      self.conn.insert(id, ConnEntry::new(conn));
      self.schedule(id, now);
    }
  }

  /// Handles a short-header datagram whose connection id is not in the table.
  fn handle_short(&mut self, now: Instant, data: &[u8], dcid: &[u8], from: SocketAddr) {
    if let Some(id) = self.lookup(dcid)
      && let Some(entry) = self.conn.get_mut(&id)
    {
      if let Err(err) = entry.conn.on_datagram(now, data, from) {
        entry.conn.abort(&err, now);
      }
      entry.notify.borrow_mut().bump();
      self.sync_reset_token(id);
      self.schedule(id, now);
      return;
    }
    if let Some(token) = reset_probe(data)
      && let Some(id) = self.reset_map.get(&token).copied()
      && let Some(entry) = self.conn.get_mut(&id)
    {
      entry.conn.on_stateless_reset(now);
      entry.notify.borrow_mut().bump();
      #[cfg(any(test, feature = "test-support"))]
      {
        self.reset_hit += 1;
      }
      self.schedule(id, now);
      return;
    }
    // RFC 9000 section 10.3: never answer a short-header packet below the
    // minimum reset size, and never send more bytes than were received.
    if data.len() < STATELESS_RESET_MIN {
      return;
    }
    if self.server.is_some()
      && self.cfg.stateless_reset
      && let Ok(reset) = self.reset_key.stateless_reset(dcid, data.len())
    {
      self.out.push_back((from, reset));
    }
  }

  /// Starts the server half of a connection for `connect`.
  fn start_client(
    &mut self,
    cfg: &ClientCfg,
    now: Instant,
    addr: SocketAddr,
    name: &str,
  ) -> Result<(u64, ConnNotify)> {
    if self.draining {
      return Err(Error::Draining);
    }
    let id = self.next_id;
    self.next_id += 1;
    let conn = Conn::new_client(cfg, addr, name, now)?;
    let Some(cid) = DcidKey::new(&conn.local_cid) else {
      return Err(Error::Protocol("connection id too long"));
    };
    self.cid.insert(cid, id);
    let entry = ConnEntry::new(conn);
    let notify = Rc::clone(&entry.notify);
    self.conn.insert(id, entry);
    self.schedule(id, now);
    self.notify.borrow_mut().bump();
    Ok((id, notify))
  }

  /// Removes the connections that reached the closed state this iteration.
  fn gc(&mut self, closed: &[u64]) {
    if closed.is_empty() {
      return;
    }
    for id in closed.iter().copied() {
      if let Some(entry) = self.conn.remove(&id) {
        // Wake waiters while the entry is still theirs, so they observe the
        // removal instead of parking forever.
        entry.notify.borrow_mut().bump();
        if entry.conn.accept_queued {
          self.accept_unlink(entry.accept_prev, entry.accept_next);
        }
        self.unlink(
          &entry.conn.local_cid,
          &entry.conn.orig_dcid,
          entry.reset_tok,
        );
        let cause = entry.conn.close_cause();
        #[cfg(any(test, feature = "test-support"))]
        {
          if self.note_li.len() >= 32 {
            self.note_li.pop_front();
          }
          self.note_li.push_back(format!("id={id} close={cause:?}"));
        }
        if let Some(cause) = cause {
          self.note_closed(id, cause);
        }
      }
    }
    self.notify.borrow_mut().bump();
  }

  /// Applies a shutdown request: stop accepting and bound the drain.
  fn start_drain(&mut self, now: Instant) {
    if self.draining {
      return;
    }
    self.draining = true;
    self.accept_new = false;
    self.drain_deadline = Some(now + Duration::from_millis(self.cfg.drain_ms));
    // A waiter parked in `accept` must observe the drain without waiting for a
    // datagram.
    self.notify.borrow_mut().bump();
  }

  /// Advances timers and collects every datagram connections want to emit.
  fn poll(&mut self, now: Instant, out: &mut Vec<(SocketAddr, Vec<u8>)>) {
    if let Some(deadline) = self.drain_deadline
      && now >= deadline
    {
      self.drain_deadline = None;
      let mut woke = Vec::new();
      for (id, entry) in &mut self.conn {
        if entry.conn.is_open() {
          entry.conn.close_app(code::NO_ERROR, b"drain", now);
        }
        if !entry.ready {
          entry.ready = true;
          woke.push(*id);
        }
      }
      self.ready.extend(woke);
    }
    let mut closed = Vec::new();
    // Run every timer that fired, then poll only the connections that have
    // something to transmit.
    while let Some(&Reverse((deadline, seq, id))) = self.timers.peek() {
      if deadline > now {
        break;
      }
      self.timers.pop();
      let Some(entry) = self.conn.get_mut(&id) else {
        continue;
      };
      if entry.timer_seq != seq {
        continue;
      }
      entry.timer_at = None;
      entry.conn.on_timeout(now);
      if matches!(entry.conn.state, State::Closed) {
        closed.push(id);
      } else if !entry.ready {
        entry.ready = true;
        self.ready.push_back(id);
      }
    }
    {
      let Self {
        conn,
        ready,
        timers,
        pool,
        ..
      } = self;
      // Connections cut off by the BURST cap are pushed back onto the queue
      // tail, so the next turn (no sooner than MIN_WAIT) finishes them instead
      // of letting one connection starve its peers within this poll. Bounding
      // the loop by the initial length keeps them out of this turn.
      let mut left = ready.len();
      while left > 0 {
        left -= 1;
        let Some(id) = ready.pop_front() else {
          break;
        };
        let Some(entry) = conn.get_mut(&id) else {
          continue;
        };
        if !entry.ready {
          continue;
        }
        entry.ready = false;
        if matches!(entry.conn.state, State::Closed) {
          closed.push(id);
          continue;
        }
        let more = match entry.conn.poll_transmit(now, out, pool) {
          Ok(more) => more,
          Err(err) => {
            // An error on an open connection queues CONNECTION_CLOSE. Re-arm it
            // so the close is actually emitted; the drain deadline would
            // otherwise reclaim the connection without telling the peer.
            let queued_close = entry.conn.is_open();
            entry.conn.abort(&err, now);
            queued_close
          }
        };
        if matches!(entry.conn.state, State::Closed) {
          closed.push(id);
          continue;
        }
        if more {
          // No deadline describes "stream data left to send", so the flag keeps
          // the connection ready for the next loop turn.
          entry.ready = true;
          ready.push_back(id);
          continue;
        }
        arm_timer(conn, timers, id, now);
      }
    }
    self.gc(&closed);
    out.extend(self.out.drain(..));
  }

  /// Next time the loop must wake.
  ///
  /// Connection deadlines are honoured to the microsecond; only the shutdown
  /// latch, which has no wake-up source, needs a polling bound. A blocked send
  /// adds its own short retry interval.
  fn wait_hint(&self, now: Instant, pending: bool) -> Duration {
    let mut wait = SHUTDOWN_POLL;
    if pending {
      wait = wait.min(SEND_RETRY);
    }
    if !self.ready.is_empty() {
      wait = wait.min(MIN_WAIT);
    }
    if let Some(&Reverse((deadline, ..))) = self.timers.peek() {
      wait = wait.min(deadline.saturating_duration_since(now));
    }
    wait.max(MIN_WAIT)
  }

  /// Whether the loop may stop after a shutdown request.
  fn drain_done(&self) -> bool {
    self.draining && self.conn.is_empty()
  }
}

/// One thread-per-core QUIC endpoint.
pub struct Endpoint<D: UdpDriver> {
  /// Bound datagram socket.
  sock: UdpSock<D>,
  /// Protocol state shared with handles.
  inner: Rc<RefCell<Inner>>,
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

  /// Stateless reset token this endpoint would attach to `dcid`.
  #[cfg(any(test, feature = "test-support"))]
  #[doc(hidden)]
  pub fn reset_token(&self, dcid: &[u8]) -> [u8; 16] {
    self.inner.borrow().reset_key.token(dcid)
  }

  /// Human-readable snapshot of every connection, for tests and debugging.
  #[cfg(any(test, feature = "test-support"))]
  #[doc(hidden)]
  pub fn debug_li(&self) -> Vec<String> {
    let state = self.inner.borrow();
    let mut line_li: Vec<String> = vec![format!(
      "reset_hit={} accept={} ready={} timers={} notes={:?}",
      state.reset_hit,
      state.accept_cnt,
      state.ready.len(),
      state.timers.len(),
      state.note_li
    )];
    line_li.extend(state
      .conn
      .iter()
      .map(|(id, entry)| {
        let conn = &entry.conn;
        let now = Instant::now();
        let ndl = conn
          .next_deadline(now)
          .map(|deadline| deadline.saturating_duration_since(now));
        let sent_li: Vec<usize> = conn.recovery.space.iter().map(|s| s.sent.len()).collect();
        let recv_li: Vec<usize> = conn.recv_pn.iter().map(|s| s.len()).collect();
        let stream_li: Vec<String> = conn
          .stream
          .iter()
          .map(|(sid, st)| {
            let send = st
              .send
              .as_ref()
              .map(|s| format!("s(p={},so={},md={},fin={:?})", s.pending(), s.sent_off, s.max_data, s.fin_off));
            let recv = st
              .recv
              .as_ref()
              .map(|r| format!("r(ro={},fin={:?})", r.asm.read_off, r.asm.final_size));
            format!("{sid}:{send:?}/{recv:?}")
          })
          .collect();
        format!(
          "id={id} inready={} max_dgram={} ndl={:?} state={:?} est={} handshaking={} key={:?} high={} crypto_sent={:?} crypto_len={:?} ack={:?} sent={:?} recv={:?} retry={} probe={} ctrl={} sready={} validated={} ack_dl={:?} pto={} inflight={} cwnd={} sdata={}/{} rdata={}/{} stream={:?} close={:?} stat={:?}",
          entry.ready,
          conn.max_dgram,
          ndl,
          conn.state,
          conn.established,
          conn.tls.is_handshaking(),
          conn.key_li.iter().map(|k| k.is_some()).collect::<Vec<_>>(),
          conn.highest_space,
          conn.crypto_sent,
          conn.crypto_send.iter().map(|c| c.len()).collect::<Vec<_>>(),
          conn.ack_pending,
          sent_li,
          recv_li,
          conn.retry_li.iter().map(VecDeque::len).sum::<usize>(),
          conn.probe_li.iter().map(VecDeque::len).sum::<usize>(),
          conn.ctrl_li.len(),
          conn.send_ready.len(),
          conn.stat.validated,
          conn.ack_deadline,
          conn.recovery.pto_count,
          conn.recovery.inflight_byte,
          conn.recovery.cubic.cwnd,
          conn.send_data,
          conn.send_max_data,
          conn.recv_read,
          conn.recv_max_data,
          stream_li,
          conn.close_cause(),
          conn.stat,
        )
      }));
    line_li
  }

  /// Runs the event loop until `shutdown` drains the endpoint.
  ///
  /// The receive future is pinned across iterations and only ever raced by
  /// reference, so a timer or a handle command never drops an in-flight
  /// `UdpRecvBatch`: every wake-up either processes a published batch or leaves
  /// the pending receive untouched.
  pub async fn run(&self, shutdown: &ShutdownFlag) -> Result<()> {
    let class = SizeClass::for_size(self.inner.borrow().cfg.max_udp)
      .expect("validated max_udp fits one pool block");
    let recv = UdpRecvBatch::from_net_pool(self.sock.net_core().pool(), BATCH_CAP, class);
    let mut recv_fut = Box::pin(self.sock.recv_batch(recv));
    let mut pending: VecDeque<(SocketAddr, Vec<u8>)> = VecDeque::new();
    let mut out: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    let mut recv_fail = 0_u32;
    loop {
      let now = Instant::now();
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
      let wait = self
        .inner
        .borrow()
        .wait_hint(Instant::now(), !pending.is_empty());
      let notify = Rc::clone(&self.inner.borrow().notify);
      // A handle command or a timer wakes the loop exactly; a datagram wakes the
      // pinned receive future. Only the shutdown latch needs the polling bound
      // inside `wait_hint`.
      let wake = select(
        select(&mut recv_fut, Wait::new(notify)),
        timeout(wait, sleep_once()),
      )
      .await;
      if let Either::Left(Either::Left((res, batch))) = wake {
        let now = Instant::now();
        let mut batch = batch;
        match res {
          Ok(cnt) => {
            recv_fail = 0;
            let mut inner = self.inner.borrow_mut();
            for idx in 0..cnt {
              if let Some((data, meta)) = batch.pkt(idx) {
                inner.on_datagram(now, data, meta.addr);
              }
            }
          }
          Err(err) => {
            // A socket that keeps failing would otherwise be re-polled in a hot
            // loop, because the completed receive future is always ready.
            recv_fail = recv_fail.saturating_add(1);
            if recv_fail >= RECV_FAIL_MAX {
              return Err(Error::from(err));
            }
            let backoff = Duration::from_millis(1_u64 << recv_fail.min(6));
            sleep(backoff.min(RECV_BACKOFF_MAX)).await;
          }
        }
        // The batch is reset and handed back to a fresh receive future; the old
        // future completed, so nothing was lost.
        batch.reset();
        recv_fut = Box::pin(self.sock.recv_batch(batch));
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
        // The queue only holds established server connections.
        return Ok(QuicConn::new(Rc::clone(&self.inner), id, notify));
      }
      if self.inner.borrow().draining {
        return Err(Error::Draining);
      }
      QuicConn::wait_notify(&self.inner).await;
    }
  }

  /// Drains the queue, preferring GSO when every datagram in a
  /// same-destination prefix also shares one size.
  ///
  /// Only the accepted prefix leaves the queue, so the remaining datagrams stay
  /// in FIFO order instead of being appended behind newer ones. A send that
  /// cannot proceed leaves the queue untouched and hands the first socket error,
  /// with the size of the rejected datagram, to the caller; `None` reports a
  /// non-blocking socket that would have waited.
  fn flush(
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
      let gso_ok = same_len_cnt >= 2 && len >= 2 && len <= usize::from(self.sock.gso_max_seg());
      let mut seg_li: [&[u8]; FLUSH_CAP] = [&[]; FLUSH_CAP];
      for (slot, (_, datagram)) in seg_li.iter_mut().zip(pending.iter()) {
        *slot = datagram.as_slice();
      }
      let sent = if gso_ok {
        let seg = SegSize::new(len as u16).expect("a GSO datagram is at least two bytes");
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
  ///
  /// A transient failure keeps the queue for the next `SEND_RETRY`. Every
  /// other failure drops the datagrams queued for `addr`, since the socket
  /// rejects all of them alike. A datagram the transport rejects as too long
  /// additionally halves the datagram size of every connection on the peer and
  /// replays its in-flight frames; only a datagram already at [`MIN_MAX_UDP`]
  /// is hopeless, so only then does the endpoint close every connection on the
  /// address and fail instead of spinning. Any other permanent error drains the
  /// affected connections without taking the shared endpoint down.
  fn on_send_failure(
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
fn drop_pending(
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
fn is_transient_send_err(err: &UdpError) -> bool {
  matches!(
    err,
    UdpError::Io(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
  )
}

/// Whether the socket rejected a datagram because it exceeds the path MTU.
#[inline]
fn is_message_too_long(err: &UdpError) -> bool {
  matches!(err, UdpError::Io(err) if err.kind() == ErrorKind::MessageTooLong)
}

/// A future that never completes; paired with a timeout as a plain sleep.
fn sleep_once() -> impl Future<Output = ()> {
  poll_fn(|_| Poll::Pending)
}

/// Extracts the token of a stateless reset candidate.
fn reset_probe(data: &[u8]) -> Option<[u8; 16]> {
  if data.len() < STATELESS_RESET_MIN {
    return None;
  }
  let mut token = [0_u8; 16];
  token.copy_from_slice(&data[data.len() - 16..]);
  Some(token)
}

/// Completes on the next state change a handle or the loop produces.
pub(crate) struct Wait {
  /// Shared notification state.
  notify: Rc<RefCell<Notify>>,
  /// Generation observed when the wait was created.
  seen: u64,
}

impl Wait {
  /// Creates a wait for the next bump after the current generation.
  pub(crate) fn new(notify: Rc<RefCell<Notify>>) -> Self {
    let seen = notify.borrow().generation;
    Self { notify, seen }
  }
}

impl Future for Wait {
  type Output = ();

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    let mut state = self.notify.borrow_mut();
    if state.generation != self.seen {
      return Poll::Ready(());
    }
    state.register(cx.waker());
    Poll::Pending
  }
}

#[cfg(test)]
#[path = "../tests/unit/endpoint.rs"]
mod test;
