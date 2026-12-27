//! Per-connection state machine for plaintext QUIC transport.

mod ctrl;
mod recv;
mod send;

use std::{
  collections::{BTreeSet, VecDeque},
  io::{Error as StdIoError, ErrorKind},
  net::SocketAddr,
  rc::Rc,
  time::{Duration, Instant},
};

use ctrl::CtrlQueue;
use hio_quic_core::{
  dcid::{DCID_LEN, DCID_TAG, Dcid, DcidRoute, SUFFIX_LEN},
  error::Error,
  frame::{Dir, Frame},
  packet::{SPACE_CNT, SPACE_DATA},
  recovery::{CcMode, Recovery},
  stream::{RecvSide, RetiredSet, SendSide},
  transport::{MAX_STREAM_CNT, TransportParam},
};
use ihash::{HashMap, HashMapExt, HashSet, HashSetExt};
pub(crate) use recv::ShortPkt;
pub(crate) use send::{TxCtx, TxScratch};

use crate::{
  protect::PlainMode,
  waiter::{SingleWaiter, WaitNotify},
};

/// Default UDP payload ceiling for plaintext QUIC packets.
pub(crate) const DEFAULT_MAX_UDP: usize = 1400;
/// Default maximum active/draining connections accepted by a server endpoint.
pub(crate) const DEFAULT_MAX_CONN: usize = 1 << 14;
/// Minimal 1-byte marker sent in an Initial handshake packet.
pub(crate) const HELLO_MAGIC: u8 = 0x50;
/// Legacy hello format version carrying no transport parameters.
pub(crate) const HELLO_VER_LEGACY: u8 = 0;
/// Hello format version carrying encoded RFC 9000 transport parameters.
pub(crate) const HELLO_VER_PARAMS: u8 = 1;
/// Default handshake timeout duration.
pub(crate) const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default connection-level receive flow-control window.
pub(crate) const DEFAULT_MAX_DATA: u64 = 1 << 20;
/// Default per-stream receive flow-control window.
pub(crate) const DEFAULT_STREAM_WINDOW: u64 = 256 * 1024;
/// Default maximum concurrent peer-initiated bidirectional streams.
pub(crate) const DEFAULT_MAX_STREAMS_BIDI: u64 = 1024;
/// Default maximum acknowledgement delay.
pub(crate) const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(5);
/// Default closing drain duration before reaping connection state.
pub(crate) const DEFAULT_CLOSE_DRAIN: Duration = Duration::from_millis(100);
/// Largest datagram payload budget for handshake pacing/window calculations.
pub(crate) const MAX_ACK_RANGES: usize = 32;
/// Maximum tracked packet numbers in a single receive window.
pub(crate) const MAX_RECV_PN_TRACK: usize = 512;
/// Maximum distance behind `largest_recv` retained in `recv_pn`.
pub(crate) const MAX_RECV_PN_SPAN: u64 = 2048;
/// Bounded capacity for unacked drain-rejected `STOP_SENDING` stream IDs.
const MAX_DRAIN_STOP_PENDING: usize = 256;

/// Configuration for a plaintext QUIC endpoint.
#[derive(Debug, Clone, Copy)]
pub struct PlainCfg {
  /// Hot-restart routing prefix `(gen, core)` embedded in every server DCID.
  pub route: DcidRoute,
  /// Optional CRC32C packet integrity mode.
  pub mode: PlainMode,
  /// Maximum UDP datagram payload size.
  pub max_udp: usize,
  /// Connection idle timeout duration (`Duration::ZERO` disables idle expiry).
  pub idle_timeout: Duration,
  /// Handshake completion timeout duration.
  pub handshake_timeout: Duration,
  /// Connection-level receive flow-control window in bytes.
  pub max_data: u64,
  /// Per-stream receive flow-control window in bytes.
  pub stream_window: u64,
  /// Maximum concurrent peer-initiated bidirectional streams.
  pub max_streams_bidi: u64,
  /// Maximum delay before emitting a standalone ACK packet.
  pub max_ack_delay: Duration,
  /// Drain window kept after sending `CONNECTION_CLOSE`.
  pub close_drain: Duration,
  /// Maximum concurrent connections tracked by a server endpoint.
  pub max_conn: usize,
  /// Congestion control strategy for connections on this endpoint.
  pub cc_mode: CcMode,
}

impl PlainCfg {
  /// Constructs a default configuration for the given routing slot.
  pub fn new(route: DcidRoute) -> Self {
    Self {
      route,
      mode: PlainMode::Crc32c,
      max_udp: DEFAULT_MAX_UDP,
      idle_timeout: Duration::from_secs(30),
      handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
      max_data: DEFAULT_MAX_DATA,
      stream_window: DEFAULT_STREAM_WINDOW,
      max_streams_bidi: DEFAULT_MAX_STREAMS_BIDI,
      max_ack_delay: DEFAULT_MAX_ACK_DELAY,
      close_drain: DEFAULT_CLOSE_DRAIN,
      max_conn: DEFAULT_MAX_CONN,
      cc_mode: CcMode::IntraDcCubic,
    }
  }

  /// Sets the integrity protection mode.
  pub fn with_mode(mut self, mode: PlainMode) -> Self {
    self.mode = mode;
    self
  }

  /// Sets the maximum UDP datagram payload size.
  pub fn with_max_udp(mut self, max_udp: usize) -> Self {
    self.max_udp = max_udp;
    self
  }

  /// Sets the connection idle timeout (`Duration::ZERO` disables expiry).
  pub fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
    self.idle_timeout = idle_timeout;
    self
  }

  /// Sets the handshake completion timeout.
  pub fn with_handshake_timeout(mut self, handshake_timeout: Duration) -> Self {
    self.handshake_timeout = handshake_timeout;
    self
  }

  /// Sets the connection-level receive window in bytes.
  pub fn with_max_data(mut self, max_data: u64) -> Self {
    self.max_data = max_data.max(1024);
    self
  }

  /// Sets the per-stream receive window in bytes.
  pub fn with_stream_window(mut self, stream_window: u64) -> Self {
    self.stream_window = stream_window.max(1024);
    self
  }

  /// Sets the maximum peer-initiated bidirectional stream count.
  pub fn with_max_streams_bidi(mut self, max_streams_bidi: u64) -> Self {
    self.max_streams_bidi = max_streams_bidi.max(1);
    self
  }

  /// Sets the maximum ACK delay.
  pub fn with_max_ack_delay(mut self, max_ack_delay: Duration) -> Self {
    self.max_ack_delay = max_ack_delay;
    self
  }

  /// Sets the close drain duration after sending `CONNECTION_CLOSE`.
  pub fn with_close_drain(mut self, close_drain: Duration) -> Self {
    self.close_drain = close_drain;
    self
  }

  /// Sets the maximum concurrent connections accepted by this endpoint.
  pub fn with_max_conn(mut self, max_conn: usize) -> Self {
    self.max_conn = max_conn.max(1);
    self
  }

  /// Sets the congestion control mode for connections on this endpoint.
  pub fn with_cc_mode(mut self, cc_mode: CcMode) -> Self {
    self.cc_mode = cc_mode;
    self
  }

  /// Encodes local transport parameters advertised in Initial hello packets.
  pub(crate) fn transport_params(&self) -> TransportParam {
    let max_ack_ms = (self.max_ack_delay.as_millis() as u64).min((1 << 14) - 1);
    TransportParam {
      max_idle_timeout: self.idle_timeout.as_millis() as u64,
      max_udp_payload_size: (self.max_udp as u64).max(1200),
      initial_max_data: self.max_data,
      initial_max_stream_data_bidi_local: self.stream_window,
      initial_max_stream_data_bidi_remote: self.stream_window,
      initial_max_stream_data_uni: self.stream_window,
      initial_max_streams_bidi: self.max_streams_bidi,
      initial_max_streams_uni: 0,
      max_ack_delay: max_ack_ms,
      ..TransportParam::default()
    }
  }
}

/// Lifecycle phase of a plaintext QUIC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnPhase {
  /// Waiting for Initial handshake completion.
  Handshaking,
  /// Handshake complete; streams exchange frames.
  Established,
  /// Local `CONNECTION_CLOSE` queued or sent; draining peer retransmissions.
  Closing,
  /// Connection terminated and ready to be reaped from endpoint maps.
  Closed,
}

/// Cloneable close reason retained after transitioning to `Closing`/`Closed`.
#[derive(Debug, Clone)]
pub(crate) enum CloseKind {
  /// Clean close or peer-initiated close.
  Closed,
  /// Explicit timeout (handshake or idle).
  TimedOut(&'static str),
  /// Protocol violation.
  Protocol(&'static str),
  /// Flow-control violation.
  FlowControl,
  /// Stream final size violation.
  FinalSize,
  /// Stream state error.
  StreamState,
  /// Stream concurrency limit exceeded.
  StreamLimit,
}

impl CloseKind {
  /// Converts this stored reason into a fresh transport [`Error`].
  pub(crate) fn to_error(&self) -> Error {
    match self {
      Self::Closed => Error::Closed,
      Self::TimedOut(msg) => Error::Io(StdIoError::new(ErrorKind::TimedOut, *msg)),
      Self::Protocol(msg) => Error::Protocol(msg),
      Self::FlowControl => Error::FlowControl,
      Self::FinalSize => Error::FinalSize,
      Self::StreamState => Error::StreamState,
      Self::StreamLimit => Error::StreamLimit,
    }
  }

  /// Classifies a transport [`Error`] into a cloneable [`CloseKind`].
  pub(crate) fn from_error(err: &Error) -> Self {
    match err {
      Error::Protocol(msg) => Self::Protocol(msg),
      Error::FlowControl => Self::FlowControl,
      Error::FinalSize => Self::FinalSize,
      Error::StreamState => Self::StreamState,
      Error::StreamLimit => Self::StreamLimit,
      Error::Io(io) if io.kind() == ErrorKind::TimedOut => Self::TimedOut("io timeout"),
      _ => Self::Closed,
    }
  }
}

/// Bidirectional stream state pairing `hio_quic_core` halves with single-owner waiters.
pub(crate) struct StreamEntry {
  pub(crate) send: SendSide,
  pub(crate) recv: RecvSide,
  pub(crate) recv_waker: SingleWaiter,
  pub(crate) send_waker: SingleWaiter,
  pub(crate) handle_dropped: bool,
  pub(crate) recv_reported: bool,
  pub(crate) reset_acked: bool,
  pub(crate) pending_max_stream_data: Option<u64>,
  pub(crate) pending_stream_blocked: Option<u64>,
  pub(crate) ctrl_reset_queued: bool,
}

impl StreamEntry {
  pub(crate) fn new(send_max: u64, recv_window: u64) -> Self {
    Self {
      send: SendSide::new(send_max),
      recv: RecvSide::new(recv_window),
      recv_waker: SingleWaiter::default(),
      send_waker: SingleWaiter::default(),
      handle_dropped: false,
      recv_reported: false,
      reset_acked: false,
      pending_max_stream_data: None,
      pending_stream_blocked: None,
      ctrl_reset_queued: false,
    }
  }

  #[inline]
  pub(crate) fn wake_all(&mut self) {
    self.recv_waker.wake();
    self.send_waker.wake();
  }
}

/// Internal per-connection state machine driven synchronously by the endpoint loop.
pub(crate) struct ConnState {
  pub(crate) peer_addr: SocketAddr,
  pub(crate) local_dcid: [u8; DCID_LEN],
  pub(crate) peer_dcid: [u8; DCID_LEN],
  pub(crate) orig_client_scid: Option<[u8; DCID_LEN]>,
  pub(crate) is_server: bool,
  pub(crate) phase: ConnPhase,
  pub(crate) peer_draining: bool,
  pub(crate) local_draining: bool,
  pub(crate) close_kind: Option<CloseKind>,
  pub(crate) close_frame: Option<Frame>,
  pub(crate) close_sent: bool,
  pub(crate) close_deadline: Option<Instant>,
  pub(crate) last_close_sent: Option<Instant>,
  pub(crate) next_pn: [u64; SPACE_CNT],
  pub(crate) largest_recv: [Option<u64>; SPACE_CNT],
  pub(crate) recv_pn: [BTreeSet<u64>; SPACE_CNT],
  pub(crate) ack_pending: [bool; SPACE_CNT],
  pub(crate) ack_eliciting_since_ack: [u32; SPACE_CNT],
  pub(crate) ack_deadline: Option<Instant>,
  pub(crate) ack_base: [Instant; SPACE_CNT],
  pub(crate) recovery: Recovery,
  pub(crate) probe_li: [VecDeque<Frame>; SPACE_CNT],
  pub(crate) retry_li: [VecDeque<Frame>; SPACE_CNT],
  pub(crate) ctrl: CtrlQueue,
  pub(crate) initial_pending: bool,
  pub(crate) handshake_retry_at: Option<Instant>,
  pub(crate) handshake_deadline: Instant,
  pub(crate) handshake_attempts: u32,
  pub(crate) last_activity: Instant,
  pub(crate) cfg: PlainCfg,
  pub(crate) conn_send_max: u64,
  pub(crate) conn_send_used: u64,
  pub(crate) conn_recv_max: u64,
  pub(crate) conn_recv_hi: u64,
  pub(crate) conn_recv_read: u64,
  pub(crate) peer_stream_max: u64,
  pub(crate) peer_max_streams_bidi: u64,
  pub(crate) local_max_streams_bidi: u64,
  pub(crate) conn_blocked_at: Option<u64>,
  pub(crate) streams_blocked_at: Option<u64>,
  pub(crate) next_bidi_id: u64,
  pub(crate) stream_map: HashMap<u64, StreamEntry>,
  pub(crate) reclaimed_client: RetiredSet,
  pub(crate) reclaimed_server: RetiredSet,
  pub(crate) drain_rejected: RetiredSet,
  pub(crate) drain_stop_pending: HashSet<u64>,
  pub(crate) drain_stop_order: VecDeque<u64>,
  pub(crate) send_ready: VecDeque<u64>,
  pub(crate) conn_blocked_streams: VecDeque<u64>,
  pub(crate) accept_q: VecDeque<u64>,
  pub(crate) accept_notify: Rc<WaitNotify>,
  pub(crate) ready_notify: Rc<WaitNotify>,
  pub(crate) tx_queued: bool,
  pub(crate) timer_seq: u64,
  pub(crate) timer_at: Option<Instant>,
}

impl ConnState {
  /// Creates a new connection state initialized at `now`.
  pub(crate) fn new(
    peer_addr: SocketAddr,
    local_dcid: [u8; DCID_LEN],
    peer_dcid: [u8; DCID_LEN],
    is_server: bool,
    cfg: PlainCfg,
    now: Instant,
  ) -> Self {
    let mut recovery = Recovery::new_with_mode(now, cfg.max_ack_delay, cfg.cc_mode);
    recovery.set_max_datagram((cfg.max_udp as u64).max(1200));
    let defaults = TransportParam::default();
    Self {
      peer_addr,
      local_dcid,
      peer_dcid,
      orig_client_scid: None,
      is_server,
      phase: if is_server {
        ConnPhase::Established
      } else {
        ConnPhase::Handshaking
      },
      peer_draining: false,
      local_draining: false,
      close_kind: None,
      close_frame: None,
      close_sent: false,
      close_deadline: None,
      last_close_sent: None,
      next_pn: [1; SPACE_CNT],
      largest_recv: [None; SPACE_CNT],
      recv_pn: Default::default(),
      ack_pending: [false; SPACE_CNT],
      ack_eliciting_since_ack: [0; SPACE_CNT],
      ack_deadline: None,
      ack_base: [now; SPACE_CNT],
      recovery,
      probe_li: Default::default(),
      retry_li: Default::default(),
      ctrl: CtrlQueue::default(),
      initial_pending: true,
      handshake_retry_at: None,
      handshake_deadline: now + cfg.handshake_timeout,
      handshake_attempts: 0,
      last_activity: now,
      cfg,
      conn_send_max: defaults.initial_max_data,
      conn_send_used: 0,
      conn_recv_max: cfg.max_data,
      conn_recv_hi: 0,
      conn_recv_read: 0,
      peer_stream_max: defaults.initial_max_stream_data_bidi_remote,
      peer_max_streams_bidi: defaults.initial_max_streams_bidi,
      local_max_streams_bidi: cfg.max_streams_bidi.clamp(1, MAX_STREAM_CNT),
      conn_blocked_at: None,
      streams_blocked_at: None,
      // RFC 9000: client-initiated bidi streams = 0, 4, 8...; server = 1, 5, 9...
      next_bidi_id: if is_server { 1 } else { 0 },
      stream_map: HashMap::new(),
      reclaimed_client: RetiredSet::default(),
      reclaimed_server: RetiredSet::default(),
      drain_rejected: RetiredSet::default(),
      drain_stop_pending: HashSet::new(),
      drain_stop_order: VecDeque::new(),
      send_ready: VecDeque::new(),
      conn_blocked_streams: VecDeque::new(),
      accept_q: VecDeque::new(),
      accept_notify: Rc::new(WaitNotify::default()),
      ready_notify: Rc::new(WaitNotify::default()),
      tx_queued: false,
      timer_seq: 0,
      timer_at: None,
    }
  }

  /// Applies negotiated peer transport parameters from an Initial hello packet.
  pub(crate) fn apply_peer_params(&mut self, param: &TransportParam) {
    self.conn_send_max = param.initial_max_data;
    self.peer_stream_max = if self.is_server {
      param.initial_max_stream_data_bidi_local
    } else {
      param.initial_max_stream_data_bidi_remote
    };
    self.peer_max_streams_bidi = param.initial_max_streams_bidi.max(1);
    let max_ack = Duration::from_millis(param.max_ack_delay.min(100));
    self.recovery.max_ack_delay = max_ack;
    self
      .recovery
      .set_max_datagram((param.max_udp_payload_size.min(self.cfg.max_udp as u64)).max(1200));
  }

  /// Returns `true` when the connection is closing or fully closed.
  #[inline]
  pub(crate) fn is_closing_or_closed(&self) -> bool {
    matches!(self.phase, ConnPhase::Closing | ConnPhase::Closed)
  }

  /// Returns the stored close error or `Error::Closed`.
  pub(crate) fn close_err_or_closed(&self) -> Error {
    self
      .close_kind
      .as_ref()
      .map_or(Error::Closed, CloseKind::to_error)
  }

  /// Wakes every connection-level and stream-level waiter.
  pub(crate) fn wake_all_waiters(&mut self) {
    self.ready_notify.wake_all();
    self.accept_notify.wake_all();
    for st in self.stream_map.values_mut() {
      st.wake_all();
    }
  }

  /// Transitions the connection to `Closing` or `Closed` and wakes all waiters.
  pub(crate) fn close_with_kind(&mut self, kind: CloseKind, now: Instant, send_frame: bool) {
    if matches!(self.phase, ConnPhase::Closed) {
      return;
    }
    if self.close_kind.is_none() {
      self.close_kind = Some(kind.clone());
    }
    if send_frame && !matches!(self.phase, ConnPhase::Closing) {
      let err = kind.to_error();
      let (app, code) = match err.transport_code() {
        Some(code) => (false, code),
        None => (true, 0),
      };
      self.close_frame = Some(Frame::ConnectionClose {
        app,
        code,
        frame_type: None,
        reason: String::new(),
      });
      self.close_sent = false;
      self.close_deadline = Some(now + self.cfg.close_drain);
      self.phase = ConnPhase::Closing;
      self.probe_li[SPACE_DATA].clear();
      self.retry_li[SPACE_DATA].clear();
      self.ctrl.clear();
      self.drain_stop_pending.clear();
      self.drain_stop_order.clear();
      self.send_ready.clear();
    } else if !send_frame {
      self.phase = ConnPhase::Closed;
      self.close_frame = None;
      self.close_deadline = None;
      self.probe_li[SPACE_DATA].clear();
      self.retry_li[SPACE_DATA].clear();
      self.ctrl.clear();
      self.drain_stop_pending.clear();
      self.drain_stop_order.clear();
      self.send_ready.clear();
    }
    self.wake_all_waiters();
  }

  /// Convenience wrapper closing on a transport [`Error`].
  pub(crate) fn close_with_error(&mut self, err: &Error, now: Instant, send_frame: bool) {
    let kind = CloseKind::from_error(err);
    self.close_with_kind(kind, now, send_frame);
  }

  /// Records a drain-rejected stream ID whose `STOP_SENDING` awaits peer ACK.
  pub(crate) fn track_drain_stop_pending(&mut self, id: u64) {
    if !self.drain_stop_pending.insert(id) {
      return;
    }
    self.drain_stop_order.push_back(id);
    while self.drain_stop_pending.len() > MAX_DRAIN_STOP_PENDING {
      let Some(evict) = self.drain_stop_order.pop_front() else {
        break;
      };
      self.drain_stop_pending.remove(&evict);
    }
    if self.drain_stop_order.len() > MAX_DRAIN_STOP_PENDING * 2 {
      self
        .drain_stop_order
        .retain(|pending| self.drain_stop_pending.contains(pending));
    }
  }

  /// Clears a drain-rejected stream ID once its `STOP_SENDING` has been ACKed.
  #[inline]
  pub(crate) fn remove_drain_stop_pending(&mut self, id: u64) {
    self.drain_stop_pending.remove(&id);
    if self.drain_stop_pending.is_empty() {
      self.drain_stop_order.clear();
    }
  }

  /// Returns `(pending_cnt, order_queue_len)` for drain-rejected `STOP_SENDING` tracking.
  #[cfg(feature = "test-support")]
  #[doc(hidden)]
  #[inline]
  pub(crate) fn drain_stop_queue_lens(&self) -> (usize, usize) {
    (self.drain_stop_pending.len(), self.drain_stop_order.len())
  }

  /// Returns whether `id` has already been reclaimed.
  #[inline]
  pub(crate) fn is_reclaimed(&self, id: u64) -> bool {
    let seq = id / 4;
    if (id & 0x1) == 0 {
      self.reclaimed_client.contains(seq)
    } else {
      self.reclaimed_server.contains(seq)
    }
  }

  /// Marks `id` reclaimed once its handle is dropped and both halves are done.
  pub(crate) fn try_reclaim_stream(&mut self, id: u64) {
    let ready = self.stream_map.get(&id).is_some_and(|st| {
      let send_done = st.send.all_acked() && (st.send.reset.is_none() || st.reset_acked);
      let recv_done = if st.recv.stop_sent {
        st.recv.asm.final_size.is_some()
      } else if st.recv.reset.is_some() {
        true
      } else {
        st.recv.asm.complete()
      };
      st.handle_dropped && send_done && recv_done
    });
    if !ready {
      return;
    }
    self.stream_map.remove(&id);
    let peer_initiated = if self.is_server {
      (id & 0x1) == 0
    } else {
      (id & 0x1) == 1
    };
    let seq = id / 4;
    if (id & 0x1) == 0 {
      self.reclaimed_client.insert(seq);
    } else {
      self.reclaimed_server.insert(seq);
    }
    if peer_initiated {
      self.maybe_grant_streams_bidi();
    }
  }

  /// Grants additional peer-initiated bidirectional stream credits as reclaimed streams advance.
  pub(crate) fn maybe_grant_streams_bidi(&mut self) {
    if self.is_closing_or_closed() || self.local_draining {
      return;
    }
    let reclaimed = if self.is_server {
      self.reclaimed_client.count()
    } else {
      self.reclaimed_server.count()
    };
    let window = self.cfg.max_streams_bidi.max(1);
    let target = reclaimed.saturating_add(window).min(MAX_STREAM_CNT);
    let threshold = (window / 2).max(1);
    if target.saturating_sub(self.local_max_streams_bidi) >= threshold {
      self.local_max_streams_bidi = target;
      self.push_ctrl_dedup(Frame::MaxStreams {
        dir: Dir::Bidi,
        max: target,
      });
    }
  }

  /// Enqueues `id` in `send_ready` if not already queued.
  #[inline]
  pub(crate) fn queue_send(&mut self, id: u64) {
    if let Some(st) = self.stream_map.get_mut(&id)
      && !st.send.queued
    {
      st.send.queued = true;
      self.send_ready.push_back(id);
    }
  }

  /// Releases stream resources and signals reset/stop when a stream handle drops early.
  pub(crate) fn on_stream_handle_drop(&mut self, id: u64) {
    let mut need_reset = None;
    let mut need_stop = false;
    let mut released = 0_u64;
    let active = !self.is_closing_or_closed();
    if let Some(st) = self.stream_map.get_mut(&id) {
      st.recv_waker.clear();
      st.send_waker.clear();
      st.handle_dropped = true;
      if active {
        if st.send.fin_off.is_none() && st.send.reset.is_none() {
          st.send.reset = Some(0);
          st.send.truncate_unsent();
          need_reset = Some(st.send.sent_off);
        }
        if !st.recv.asm.complete() && !st.recv.stop_sent && st.recv.reset.is_none() {
          st.recv.stop_sent = true;
          let read_off = st.recv.asm.read_off;
          let final_size = st.recv.asm.final_size;
          released = st.recv.recv_hi.saturating_sub(read_off);
          // Preserve `read_off` and `final_size` so a late RESET_STREAM credits
          // only newly declared trailing bytes without double counting.
          st.recv.asm = Default::default();
          st.recv.asm.read_off = read_off;
          st.recv.asm.final_size = final_size;
          need_stop = true;
        }
      }
    }
    if let Some(final_size) = need_reset {
      self.push_ctrl_dedup(Frame::ResetStream {
        id,
        code: 0,
        final_size,
      });
    }
    if need_stop {
      self.push_ctrl_dedup(Frame::StopSending { id, code: 0 });
    }
    self.credit_conn_read(released);
    self.try_reclaim_stream(id);
  }

  /// Credits `bytes` as freed from receive buffering and emits `MAX_DATA`
  /// once at least half the connection receive window has been released.
  pub(crate) fn credit_conn_read(&mut self, bytes: u64) {
    if bytes == 0 || self.is_closing_or_closed() {
      return;
    }
    self.conn_recv_read = self.conn_recv_read.saturating_add(bytes);
    let conn_target = self.conn_recv_read.saturating_add(self.cfg.max_data);
    if conn_target.saturating_sub(self.conn_recv_max) >= self.cfg.max_data / 2 {
      self.conn_recv_max = conn_target;
      self.push_ctrl_dedup(Frame::MaxData(conn_target));
    }
  }

  /// Number of live streams currently held in `stream_map`.
  #[inline]
  pub(crate) fn active_stream_cnt(&self) -> usize {
    self.stream_map.len()
  }

  /// Number of currently armed connection-level and stream-level waiters.
  pub(crate) fn pending_waiter_cnt(&self) -> usize {
    let mut cnt = self.ready_notify.len() + self.accept_notify.len();
    for st in self.stream_map.values() {
      if st.recv_waker.is_armed() {
        cnt += 1;
      }
      if st.send_waker.is_armed() {
        cnt += 1;
      }
    }
    cnt
  }

  /// Emits connection/stream flow-control updates after consuming `read_bytes`.
  pub(crate) fn on_stream_bytes_read(&mut self, id: u64, read_bytes: u64) {
    if read_bytes == 0 || self.is_closing_or_closed() {
      return;
    }
    self.credit_conn_read(read_bytes);
    let stream_update = self.stream_map.get_mut(&id).and_then(|st| {
      let target = st.recv.asm.read_off.saturating_add(st.recv.window);
      if target.saturating_sub(st.recv.max_data) >= st.recv.window / 2 {
        st.recv.max_data = target;
        Some(target)
      } else {
        None
      }
    });
    if let Some(max) = stream_update {
      self.push_ctrl_dedup(Frame::MaxStreamData { id, max });
    }
  }
}

/// Encodes an Initial hello payload carrying local transport parameters.
pub(crate) fn encode_hello(cfg: &PlainCfg) -> Vec<u8> {
  let params = cfg.transport_params().encode();
  let mut out = Vec::with_capacity(4 + params.len());
  out.push(HELLO_MAGIC);
  out.push(HELLO_VER_PARAMS);
  out.extend_from_slice(&(params.len() as u16).to_le_bytes());
  out.extend_from_slice(&params);
  out
}

/// Decodes peer transport parameters from an Initial hello payload.
pub(crate) fn decode_hello(plain: &[u8]) -> Option<TransportParam> {
  if plain.first().copied() != Some(HELLO_MAGIC) || plain.len() < 4 {
    return None;
  }
  match plain[1] {
    HELLO_VER_LEGACY => Some(TransportParam::default()),
    HELLO_VER_PARAMS => {
      let len = u16::from_le_bytes([plain[2], plain[3]]) as usize;
      let body = plain.get(4..4 + len)?;
      TransportParam::decode(body).ok()
    }
    _ => None,
  }
}

/// Generates a fresh server DCID embedding `route`.
pub(crate) fn fresh_routed_dcid(route: DcidRoute) -> [u8; DCID_LEN] {
  let mut suffix = [0_u8; SUFFIX_LEN];
  fastrand::fill(&mut suffix);
  Dcid::from_suffix(route, suffix).encode()
}

/// Generates a fresh client DCID guaranteed not to collide with routed DCID tag.
pub(crate) fn fresh_client_dcid() -> [u8; DCID_LEN] {
  let mut out = [0_u8; DCID_LEN];
  fastrand::fill(&mut out);
  if out[0] == DCID_TAG {
    out[0] ^= 0x80;
  }
  out
}
