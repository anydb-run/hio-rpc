//! Intrusive wake handle (`hio_sync::Notify`), stack-allocated connection ID
//! keys, and per-connection endpoint entry metadata.

#[cfg(any(test, feature = "test-support"))]
use std::cell::Cell;
use std::{
  hash::{Hash, Hasher},
  rc::Rc,
  time::Instant,
};

use crate::{conn::Conn, dcid::STATELESS_RESET_MIN, packet};

/// Sentinel for an absent neighbour in the accept queue.
pub(super) const NO_ID: u64 = u64::MAX;

/// Shared wake state of one connection or endpoint loop, backed by
/// [`hio_sync::Notify`] so registration and cancellation never allocate.
#[derive(Default)]
pub struct ConnWake {
  /// Intrusive waiter list from `hio_sync`.
  notify: hio_sync::Notify,
  /// Monotonic bump counter observed by wake-isolation tests.
  #[cfg(any(test, feature = "test-support"))]
  generation: Cell<u64>,
}

impl ConnWake {
  /// Bumps the wake state and notifies all currently parked waiters.
  #[inline]
  pub fn bump(&self) {
    #[cfg(any(test, feature = "test-support"))]
    self.generation.set(self.generation.get().wrapping_add(1));
    self.notify.notify_waiter_li();
  }

  /// Parks until the next wake bump, unlinking cleanly in O(1) on drop.
  #[inline]
  pub(crate) async fn wait(&self) {
    self.notify.notified().await;
  }

  /// Returns an intrusive [`hio_sync::Notified`] future for `select!` branches.
  #[inline]
  pub(super) fn notified(&self) -> hio_sync::Notified<'_> {
    self.notify.notified()
  }

  /// Current generation, bumped on every wake-up.
  #[cfg(any(test, feature = "test-support"))]
  #[inline]
  pub fn generation(&self) -> u64 {
    self.generation.get()
  }
}

/// Shared wake handle of one connection.
pub type ConnNotify = Rc<ConnWake>;

/// Connection ID key held entirely on the stack, so demultiplexing a datagram
/// never allocates. Connection IDs are at most 20 bytes on the wire.
pub(super) struct DcidKey {
  /// CID bytes padded to the maximum length.
  buf: [u8; packet::MAX_CID_LEN],
  /// Valid prefix of `buf`.
  len: u8,
}

impl DcidKey {
  /// Copies `cid` into a fixed-size key, or rejects an over-long ID.
  #[inline]
  pub(super) fn new(cid: &[u8]) -> Option<Self> {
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

/// One connection plus the notification state its handles park on.
pub struct ConnEntry {
  /// Protocol state.
  pub conn: Conn,
  /// Wakes only the tasks waiting on this connection.
  pub notify: ConnNotify,
  /// Peer stateless reset token this endpoint last registered in
  /// [`super::inner::Inner::reset_map`], so rotation can retire the previous one.
  pub(super) reset_tok: Option<[u8; 16]>,
  /// Previous connection in the accept queue, or [`NO_ID`].
  pub(super) accept_prev: u64,
  /// Next connection in the accept queue, or [`NO_ID`].
  pub(super) accept_next: u64,
  /// Whether this connection already reached the application's accept, so
  /// the accept queue must never hand it out again.
  pub(super) accepted: bool,
  /// Whether this connection sits in [`super::inner::Inner::ready`] and needs
  /// a transmit poll.
  pub(super) ready: bool,
  /// Generation of the timer entry currently valid for this connection.
  pub(super) timer_seq: u64,
  /// Deadline of that valid entry, so a later deadline needs no new entry.
  pub(super) timer_at: Option<Instant>,
}

impl ConnEntry {
  /// Wraps `conn` with a fresh notification handle and unlinked metadata.
  pub(super) fn new(conn: Conn) -> Self {
    Self {
      conn,
      notify: Rc::new(ConnWake::default()),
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
  pub(super) fn wants_accept(&self, is_server: bool) -> bool {
    is_server
      && !self.accepted
      && !self.conn.accept_queued
      && self.conn.established()
      && self.conn.is_open()
  }
}

/// Extracts the token of a stateless reset candidate.
pub(super) fn reset_probe(data: &[u8]) -> Option<[u8; 16]> {
  if data.len() < STATELESS_RESET_MIN {
    return None;
  }
  let mut token = [0_u8; 16];
  token.copy_from_slice(&data[data.len() - 16..]);
  Some(token)
}
