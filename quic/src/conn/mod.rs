//! One QUIC connection: handshake, stream table, flow-control windows, path
//! validation and timers.
//!
//! The connection is a plain single-threaded state machine. It never touches a
//! socket; the endpoint feeds it datagrams and drains the packets it wants to
//! send. Application handles mutate the same object through the endpoint's
//! `RefCell`, so every method here can be called synchronously.

pub mod close;
pub mod frame;
pub mod handshake;
pub mod path;
pub mod recv;
pub mod send;
pub mod stream;

use std::{
  array::from_fn,
  collections::{BTreeSet, VecDeque},
  net::{IpAddr, Ipv4Addr, SocketAddr},
  time::{Duration, Instant},
};

use ihash::{HashMap, HashMapExt};
use rustls::quic::KeyChange;

use self::send::BURST;
use crate::{
  config::{ClientCfg, EndpointCfg, ServerCfg},
  crypto::{NextKey, PacketKeySet, ResetKey, Side, TlsSession, initial_key_set, key_set_of},
  dcid::{self, DCID_LEN, random_cid},
  error::{Error, Result, code},
  frame::{Dir, Frame},
  packet::{SPACE_CNT, SPACE_DATA, SPACE_HANDSHAKE, SPACE_INITIAL},
  recovery::{MAX_DATAGRAM, Recovery},
  stream::{Assembler, MAX_SEND_BUF, SendSide, Stream, StreamKind},
  transport::{MAX_STREAM_CNT, MIN_MAX_UDP, TransportParam},
};

/// Placeholder peer address until the first datagram names one.
const UNSPEC: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// Lifecycle of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
  /// TLS handshake in progress.
  Handshaking,
  /// Handshake complete; application data flows.
  Established,
  /// A close frame is queued or sent and the peer has not drained yet.
  Closing,
  /// The peer closed or the local drain deadline passed.
  Draining,
  /// Nothing remains to send.
  Closed,
}

/// Counters a caller can read without disturbing the connection.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConnStat {
  /// Bytes received from the peer, including headers.
  pub recv_byte: u64,
  /// Bytes sent to the peer, including headers.
  pub sent_byte: u64,
  /// Whether the peer proved its address before the handshake finished.
  pub validated: bool,
  /// Datagrams that decrypted successfully.
  pub datagram_recv: u64,
  /// Datagrams emitted.
  pub datagram_sent: u64,
  /// Streams created in either direction.
  pub stream_cnt: u64,
  /// Path validation challenges that completed.
  pub path_validated: u64,
}

/// Anti-amplification budget of a server that has not validated the client yet.
#[derive(Debug, Clone, Copy, Default)]
pub struct AntiAmp {
  /// Bytes received from the peer.
  pub recv: u64,
  /// Bytes sent to the peer.
  pub sent: u64,
  /// Whether the three-times limit is lifted.
  pub validated: bool,
}

impl AntiAmp {
  /// Bytes this endpoint may still send.
  #[inline]
  fn budget(&self) -> u64 {
    if self.validated {
      u64::MAX
    } else {
      self.recv.saturating_mul(3).saturating_sub(self.sent)
    }
  }
}

/// Address, token and send time of a pending path challenge.
pub type PathChallenge = (SocketAddr, [u8; 8], Instant);

/// How long a path challenge waits for its response before being abandoned.
pub const PATH_CHALLENGE_TIMEOUT: Duration = Duration::from_secs(3);

/// Minimum interval between CONNECTION_CLOSE replies in the Closing state.
pub const CLOSE_REPLY_INTERVAL: Duration = Duration::from_millis(25);

/// Bounded memory of peer STOP_SENDING codes for streams already reclaimed.
const STOP_CACHE_MAX: usize = 256;

/// Frames the path-validation queue may hold: one transmit burst, so a single
/// poll always drains a queue that input filled at any rate.
pub const PATH_REPLY_MAX: usize = BURST;

/// Maximum ACK ranges encoded in a single ACK frame.
pub const MAX_ACK_RANGES: usize = 32;
/// Maximum tracked packet numbers in a single receive window.
pub const MAX_RECV_PN_TRACK: usize = 512;
/// Maximum distance behind `largest_recv` retained in `recv_pn`.
pub const MAX_RECV_PN_SPAN: u64 = 2048;

/// Pending path validation.
#[derive(Debug, Clone, Default)]
pub struct PathState {
  /// Challenge sent to a new address and awaiting a response.
  pub challenge: Option<PathChallenge>,
}

/// Reason a connection is shutting down.
#[derive(Debug, Clone)]
pub struct CloseInfo {
  /// Whether the code is an application error code.
  pub app: bool,
  /// Error code.
  pub code: u64,
  /// Reason phrase.
  pub reason: String,
  /// When the drain completes.
  pub deadline: Instant,
}

/// One QUIC connection.
pub struct Conn {
  /// Which endpoint this process runs.
  pub side: Side,
  /// Connection ID this endpoint issues and the peer sends back.
  pub local_cid: Vec<u8>,
  /// Connection ID this endpoint sends to.
  pub peer_cid: Vec<u8>,
  /// Retry token a client echoes in its next Initial packets.
  pub initial_token: Vec<u8>,
  /// Whether a Retry packet was already accepted; a second one is ignored.
  pub retry_done: bool,
  /// Source connection ID of the Retry this client accepted.
  pub retry_scid: Option<Vec<u8>>,
  /// Destination connection ID of the client's first Initial packet.
  pub orig_dcid: Vec<u8>,
  /// Current primary peer address.
  pub peer_addr: SocketAddr,
  /// Lifecycle state.
  pub state: State,
  /// rustls handshake state.
  pub tls: TlsSession,
  /// Packet protection keys per space.
  pub key_li: [Option<PacketKeySet>; SPACE_CNT],
  /// Next 1-RTT packet keys derived but not yet installed.
  pub next_key: Option<NextKey>,
  /// Next packet number per space.
  pub next_pn: [u64; SPACE_CNT],
  /// Largest packet number received per space.
  pub largest_recv: [Option<u64>; SPACE_CNT],
  /// Packet numbers received but not acknowledged yet.
  pub recv_pn: [BTreeSet<u64>; SPACE_CNT],
  /// Whether an ACK frame is owed for a space.
  pub ack_pending: [bool; SPACE_CNT],
  /// Deadline of the delayed acknowledgement of application data.
  pub ack_deadline: Option<Instant>,
  /// Time the largest acknowledged packet arrived.
  pub ack_base: Instant,
  /// Plaintext handshake bytes waiting to be sent, per space.
  pub crypto_send: [Vec<u8>; SPACE_CNT],
  /// Bytes of `crypto_send` already placed in packets.
  pub crypto_sent: [u64; SPACE_CNT],
  /// Reassembly of received handshake bytes per space.
  pub crypto_recv: [Assembler; SPACE_CNT],
  /// Highest space that has keys.
  pub highest_space: usize,
  /// RTT, loss detection and congestion control.
  pub recovery: Recovery,
  /// Streams keyed by identifier.
  pub stream: HashMap<u64, Stream>,
  /// Streams holding new data or a FIN that may be sent now.
  pub send_ready: VecDeque<u64>,
  /// Streams whose state changed such that they may be reclaimable.
  pub done_cand: Vec<u64>,
  /// Next locally opened bidirectional stream index.
  pub next_bidi: u64,
  /// Next locally opened unidirectional stream index.
  pub next_uni: u64,
  /// Peer-initiated bidirectional streams the application has not accepted.
  pub accept_bidi_li: VecDeque<u64>,
  /// Peer-initiated unidirectional streams the application has not accepted.
  pub accept_uni_li: VecDeque<u64>,
  /// Bidirectional streams the peer allows this endpoint to open.
  pub peer_max_stream_bidi: u64,
  /// Unidirectional streams the peer allows this endpoint to open.
  pub peer_max_stream_uni: u64,
  /// Peer-initiated bidirectional streams ever opened, retired included.
  pub opened_bidi: u64,
  /// Peer-initiated unidirectional streams ever opened, retired included.
  pub opened_uni: u64,
  /// Peer-initiated bidirectional streams fully consumed and retired.
  pub closed_bidi: u64,
  /// Peer-initiated unidirectional streams fully consumed and retired.
  pub closed_uni: u64,
  /// Contiguous prefix of retired bidirectional stream indices.
  retired_bidi_front: u64,
  /// Contiguous prefix of retired unidirectional stream indices.
  retired_uni_front: u64,
  /// Retired bidirectional stream indices above the prefix.
  retired_bidi: BTreeSet<u64>,
  /// Retired unidirectional stream indices above the prefix.
  retired_uni: BTreeSet<u64>,
  /// Bidirectional stream limit currently advertised to the peer.
  pub granted_bidi: u64,
  /// Unidirectional stream limit currently advertised to the peer.
  pub granted_uni: u64,
  /// Parameters this endpoint advertised.
  pub local_param: TransportParam,
  /// Parameters the peer advertised.
  pub peer_param: TransportParam,
  /// Connection-level send credit granted by the peer.
  pub send_max_data: u64,
  /// Highest connection-level offset assigned to a stream.
  pub send_data: u64,
  /// Connection-level limit reported by the last DATA_BLOCKED frame.
  pub send_blocked_at: Option<u64>,
  /// Connection-level receive credit advertised to the peer.
  pub recv_max_data: u64,
  /// Connection-level receive window size.
  pub recv_window: u64,
  /// Sum of per-stream highest offsets received.
  pub recv_used: u64,
  /// Bytes the application has consumed across every stream.
  pub recv_read: u64,
  /// Control frames waiting for the next 1-RTT packet.
  pub ctrl_li: VecDeque<Frame>,
  /// Frames of lost packets waiting to be replayed.
  pub retry_li: [VecDeque<Frame>; SPACE_CNT],
  /// Probe frames a PTO produced; they may bypass the congestion window.
  pub probe_li: [VecDeque<Frame>; SPACE_CNT],
  /// PATH_RESPONSE frames bound for the address their challenge came from.
  pub path_reply: VecDeque<(SocketAddr, Frame)>,
  /// Anti-amplification budget.
  pub anti: AntiAmp,
  /// Path validation state.
  pub path: PathState,
  /// Idle deadline, armed only once the handshake established the connection.
  pub idle_deadline: Option<Instant>,
  /// Handshake deadline.
  pub handshake_deadline: Instant,
  /// Shutdown details.
  pub close: Option<CloseInfo>,
  /// Whether the handshake completed.
  pub established: bool,
  /// Negotiated application protocol.
  pub alpn: Option<Vec<u8>>,
  /// Whether the endpoint already queued this connection for `accept`.
  pub accept_queued: bool,
  /// Last time a close reply was queued in the Closing state.
  pub close_reply_at: Option<Instant>,
  /// Whether the handshake was confirmed by HANDSHAKE_DONE or the server.
  pub handshake_confirmed: bool,
  /// Stateless reset token the peer bound to its current connection ID.
  pub peer_reset_token: Option<[u8; 16]>,
  /// Peer's ACK delay exponent.
  pub peer_ack_exp: u32,
  /// Largest datagram both endpoints accept, in bytes.
  pub max_dgram: usize,
  /// Endpoint policy shared by this connection.
  pub cfg: EndpointCfg,
  /// Observable counters.
  pub stat: ConnStat,
  /// Receive scratch into which a datagram is copied before decryption.
  pub scratch: Vec<u8>,
  /// Scratch used to encode one frame before appending it to a packet.
  pub frame_scratch: Vec<u8>,
  /// Last time a valid packet arrived.
  pub last_recv: Instant,
  /// Peer STOP_SENDING codes of streams that were already reclaimed.
  stop_li: VecDeque<(u64, u64)>,
}

impl Conn {
  /// Creates the client half of a connection and queues its ClientHello.
  pub fn new_client(
    cfg: &ClientCfg,
    peer_addr: SocketAddr,
    server_name: &str,
    now: Instant,
  ) -> Result<Self> {
    let local_cid = random_cid(DCID_LEN)?;
    let orig_dcid = random_cid(DCID_LEN)?;
    let mut local_param = cfg.cfg.base_param();
    local_param.initial_scid = Some(local_cid.clone());
    let tls = TlsSession::client(cfg.tls.clone(), server_name, &local_param.encode())?;
    let mut conn = Self::empty(Side::Client, cfg.cfg.clone(), tls, local_param, now);
    conn.local_cid = local_cid;
    conn.peer_cid = orig_dcid.clone();
    conn.orig_dcid = orig_dcid.clone();
    conn.peer_addr = peer_addr;
    conn.key_li[SPACE_INITIAL] = Some(initial_key_set(&orig_dcid, Side::Client)?);
    // Only a server is limited by the three-times rule.
    conn.anti.validated = true;
    conn.drive_tls(now)?;
    Ok(conn)
  }

  /// Creates the server half of a connection for an incoming Initial packet.
  pub fn new_server(
    cfg: &ServerCfg,
    (dcid, scid): (&[u8], &[u8]),
    from: SocketAddr,
    reset_key: &ResetKey,
    now: Instant,
    initial: PacketKeySet,
  ) -> Result<Self> {
    let local = dcid::generate(cfg.cfg.route)?.encode();
    let mut local_param = cfg.cfg.base_param();
    let token = reset_key.token(&local);
    local_param.original_dcid = Some(dcid.to_vec());
    local_param.initial_scid = Some(local.to_vec());
    local_param.stateless_reset_token = Some(token);
    let tls = TlsSession::server(cfg.tls.clone(), &local_param.encode())?;
    let mut conn = Self::empty(Side::Server, cfg.cfg.clone(), tls, local_param, now);
    conn.local_cid = local.to_vec();
    conn.peer_cid = scid.to_vec();
    conn.orig_dcid = dcid.to_vec();
    conn.peer_addr = from;
    conn.key_li[SPACE_INITIAL] = Some(initial);
    Ok(conn)
  }

  /// Builds the parts shared by both roles.
  pub fn empty(
    side: Side,
    cfg: EndpointCfg,
    tls: TlsSession,
    local_param: TransportParam,
    now: Instant,
  ) -> Self {
    Self {
      side,
      local_cid: Vec::new(),
      peer_cid: Vec::new(),
      initial_token: Vec::new(),
      retry_done: false,
      retry_scid: None,
      orig_dcid: Vec::new(),
      peer_addr: UNSPEC,
      state: State::Handshaking,
      tls,
      key_li: from_fn(|_| None),
      next_key: None,
      next_pn: [0; SPACE_CNT],
      largest_recv: [None; SPACE_CNT],
      recv_pn: from_fn(|_| BTreeSet::new()),
      ack_pending: [false; SPACE_CNT],
      ack_deadline: None,
      ack_base: now,
      crypto_send: from_fn(|_| Vec::new()),
      crypto_sent: [0; SPACE_CNT],
      crypto_recv: from_fn(|_| Assembler::default()),
      highest_space: SPACE_INITIAL,
      recovery: Recovery::new_with_mode(
        now,
        Duration::from_millis(cfg.max_ack_delay_ms),
        cfg.cc_mode,
      ),
      stream: HashMap::new(),
      send_ready: VecDeque::new(),
      done_cand: Vec::new(),
      next_bidi: 0,
      next_uni: 0,
      accept_bidi_li: VecDeque::new(),
      accept_uni_li: VecDeque::new(),
      peer_max_stream_bidi: 0,
      peer_max_stream_uni: 0,
      opened_bidi: 0,
      opened_uni: 0,
      closed_bidi: 0,
      closed_uni: 0,
      retired_bidi_front: 0,
      retired_uni_front: 0,
      retired_bidi: BTreeSet::new(),
      retired_uni: BTreeSet::new(),
      granted_bidi: local_param.initial_max_streams_bidi,
      granted_uni: local_param.initial_max_streams_uni,
      local_param,
      peer_param: TransportParam::default(),
      send_max_data: 0,
      send_data: 0,
      send_blocked_at: None,
      recv_max_data: cfg.initial_max_data,
      recv_window: cfg.initial_max_data,
      recv_used: 0,
      recv_read: 0,
      ctrl_li: VecDeque::new(),
      retry_li: from_fn(|_| VecDeque::new()),
      probe_li: from_fn(|_| VecDeque::new()),
      path_reply: VecDeque::new(),
      anti: AntiAmp::default(),
      path: PathState::default(),
      idle_deadline: None,
      handshake_deadline: now + Duration::from_millis(cfg.handshake_ms),
      close: None,
      established: false,
      alpn: None,
      accept_queued: false,
      close_reply_at: None,
      handshake_confirmed: false,
      peer_reset_token: None,
      peer_ack_exp: 3,
      max_dgram: MAX_DATAGRAM as usize,
      cfg,
      stat: ConnStat::default(),
      scratch: Vec::new(),
      frame_scratch: Vec::new(),
      last_recv: now,
      stop_li: VecDeque::new(),
    }
  }

  /// Whether the connection can still exchange application data.
  #[inline]
  pub fn is_open(&self) -> bool {
    matches!(self.state, State::Handshaking | State::Established)
  }

  /// Whether the handshake completed.
  #[inline]
  pub fn established(&self) -> bool {
    self.established
  }

  /// Negotiated application protocol.
  #[inline]
  pub fn alpn(&self) -> Option<&[u8]> {
    self.alpn.as_deref()
  }

  /// Peer address of the primary path.
  #[inline]
  pub fn peer_addr(&self) -> SocketAddr {
    self.peer_addr
  }

  /// Stateless reset token the peer bound to its current connection ID.
  #[inline]
  pub fn peer_reset_token(&self) -> Option<[u8; 16]> {
    self.peer_reset_token
  }

  /// Closes the connection because a stateless reset arrived.
  pub fn on_stateless_reset(&mut self, now: Instant) {
    self.enter_drain(
      false,
      code::STATELESS_RESET,
      "stateless reset".to_owned(),
      now,
    );
  }

  /// Whether the connection is closed and why.
  pub fn close_cause(&self) -> Option<(bool, u64, String)> {
    self
      .close
      .as_ref()
      .map(|close| (close.app, close.code, close.reason.clone()))
  }
}
