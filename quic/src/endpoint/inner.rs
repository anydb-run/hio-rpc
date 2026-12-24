//! Endpoint shared state, connection table management, intrusive accept queue,
//! peer shrinking/draining, and reclamation.

use std::{
  cell::RefCell,
  cmp::Reverse,
  collections::{BinaryHeap, VecDeque},
  mem,
  net::SocketAddr,
  rc::Rc,
  time::{Duration, Instant},
};

use hio_buf::SizeClass;
use ihash::{HashMap, HashMapExt};

use super::{
  timer::TimerEntry,
  wake::{ConnEntry, ConnNotify, ConnWake, DcidKey, NO_ID},
};
use crate::{
  config::{ClientCfg, EndpointCfg, MAX_UDP, ServerCfg},
  conn::Conn,
  crypto::ResetKey,
  dcid::fill_random,
  error::{Error, Result, code},
  transport::MIN_MAX_UDP,
};

/// Close causes retained for handles whose connection state was reclaimed.
pub(super) const CLOSED_NOTE_MAX: usize = 256;

/// Shared state of one endpoint core.
pub struct Inner {
  /// Connections keyed by endpoint-local id.
  pub conn: HashMap<u64, ConnEntry>,
  /// Connection IDs this endpoint issued, mapped to connection ids.
  pub(super) cid: HashMap<DcidKey, u64>,
  /// Original client-chosen DCIDs of server connections, until the client
  /// adopts the server's source connection ID.
  pub(super) orig_cid: HashMap<DcidKey, u64>,
  /// Peer stateless reset tokens mapped to their connection.
  pub(super) reset_map: HashMap<[u8; 16], u64>,
  /// Next connection id.
  pub(super) next_id: u64,
  /// First connection waiting for the application to accept it, or [`NO_ID`].
  accept_head: u64,
  /// Last connection waiting for the application to accept it, or [`NO_ID`].
  accept_tail: u64,
  /// Number of connections currently in the accept queue.
  #[cfg(any(test, feature = "test-support"))]
  pub(super) accept_cnt: usize,
  /// Connections that may have packets to emit, in arrival order.
  pub(super) ready: VecDeque<u64>,
  /// Per-connection deadlines, `(deadline, timer_seq, id)`.
  pub(super) timers: BinaryHeap<Reverse<TimerEntry>>,
  /// Wake state shared with handles.
  pub notify: ConnNotify,
  /// Datagrams produced by connections and not yet handed to the socket.
  pub(super) out: VecDeque<(SocketAddr, Vec<u8>)>,
  /// Cleared datagram buffers waiting to be reused by the next emit.
  pub(super) pool: Vec<Vec<u8>>,
  /// Preprocessed static key for stateless reset tokens.
  pub(super) reset_key: ResetKey,
  /// Endpoint policy.
  pub(super) cfg: EndpointCfg,
  /// Validated pool size class matching `cfg.max_udp`.
  pub(super) udp_size_class: SizeClass,
  /// Client TLS configuration, when this endpoint dials out.
  pub(super) client: Option<ClientCfg>,
  /// Server TLS configuration, when this endpoint accepts.
  pub(super) server: Option<ServerCfg>,
  /// Whether a shutdown request was observed.
  pub(super) draining: bool,
  /// Whether new Initial packets may create connections.
  pub(super) accept_new: bool,
  /// Deadline at which open connections are forced closed.
  pub(super) drain_deadline: Option<Instant>,
  /// Stateless resets this endpoint recognised, for diagnostics.
  #[cfg(any(test, feature = "test-support"))]
  pub(crate) reset_hit: u64,
  /// Close causes of recently removed connections, for diagnostics.
  #[cfg(any(test, feature = "test-support"))]
  pub(crate) note_li: VecDeque<String>,
  /// Close causes retained for handles whose connection was already reclaimed.
  pub(crate) closed_note: HashMap<u64, (bool, u64, String)>,
  /// Close-cause ids in insertion order, so the oldest is evicted first.
  pub(super) closed_order: VecDeque<u64>,
}

impl Inner {
  /// Builds shared state for a client or server endpoint.
  pub(super) fn new(
    cfg: EndpointCfg,
    client: Option<ClientCfg>,
    server: Option<ServerCfg>,
  ) -> Result<Rc<RefCell<Self>>> {
    if !(MIN_MAX_UDP as usize..=MAX_UDP).contains(&cfg.max_udp) {
      return Err(Error::Config("max_udp outside 1200..=16383"));
    }
    let udp_size_class =
      SizeClass::for_size(cfg.max_udp).ok_or(Error::Config("max_udp exceeds pool block class"))?;
    let mut key = [0_u8; 32];
    fill_random(&mut key)?;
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
      notify: Rc::new(ConnWake::default()),
      out: VecDeque::new(),
      pool: Vec::new(),
      reset_key: ResetKey::new(&key),
      cfg,
      udp_size_class,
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

  /// Shrinks every connection on `addr` after the socket rejected a datagram
  /// of `rejected` bytes, returning whether the address is now unusable.
  pub(super) fn shrink_peer(&mut self, addr: SocketAddr, rejected: usize, now: Instant) -> bool {
    let hopeless = rejected <= MIN_MAX_UDP as usize;
    let mut shrunk_li = Vec::new();
    for (&id, entry) in &mut self.conn {
      if entry.conn.peer_addr() != addr {
        continue;
      }
      let shrunk = if hopeless {
        entry.conn.abort(&Error::Closed, now);
        false
      } else {
        entry.conn.shrink_path(now)
      };
      if shrunk {
        shrunk_li.push(id);
      }
    }
    for id in shrunk_li {
      self.schedule(id, now);
    }
    hopeless
  }

  /// Puts every open connection on `addr` into Draining after a permanent
  /// send error, so a dead path cannot keep the endpoint polling.
  pub(super) fn drain_peer(&mut self, addr: SocketAddr, reason: &str, now: Instant) {
    let mut drained_li = Vec::new();
    for (&id, entry) in &mut self.conn {
      if entry.conn.is_open() && entry.conn.peer_addr() == addr {
        entry
          .conn
          .enter_drain(false, code::INTERNAL_ERROR, reason.to_owned(), now);
        entry.notify.bump();
        drained_li.push(id);
      }
    }
    for id in drained_li {
      self.schedule(id, now);
    }
  }

  /// Mirrors the peer's current stateless reset token into `reset_map`.
  pub(super) fn sync_reset_token(&mut self, id: u64) {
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
  pub(super) fn unlink(&mut self, local_cid: &[u8], orig_dcid: &[u8], reset_tok: Option<[u8; 16]>) {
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
  pub(super) fn note_closed(&mut self, id: u64, cause: (bool, u64, String)) {
    if self.closed_order.len() >= CLOSED_NOTE_MAX
      && let Some(old) = self.closed_order.pop_front()
    {
      self.closed_note.remove(&old);
    }
    self.closed_order.push_back(id);
    self.closed_note.insert(id, cause);
  }

  /// Appends `id` to the accept queue.
  pub(super) fn accept_push(&mut self, id: u64) {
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
  pub(super) fn accept_pop(&mut self) -> Option<(u64, ConnNotify)> {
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

  /// Starts the client half of a connection for `connect`.
  pub(super) fn start_client(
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
    self.notify.bump();
    Ok((id, notify))
  }

  /// Removes the connections that reached the closed state this iteration.
  pub(super) fn gc(&mut self, closed: &[u64]) {
    if closed.is_empty() {
      return;
    }
    for id in closed.iter().copied() {
      if let Some(entry) = self.conn.remove(&id) {
        entry.notify.bump();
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
    self.notify.bump();
  }

  /// Applies a shutdown request: stop accepting and bound the drain.
  pub(super) fn start_drain(&mut self, now: Instant) {
    if self.draining {
      return;
    }
    self.draining = true;
    self.accept_new = false;
    self.drain_deadline = Some(now + Duration::from_millis(self.cfg.drain_ms));
    self.notify.bump();
  }
}
