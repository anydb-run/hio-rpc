//! Endpoint policy: identity in the routing layout, advertised flow-control
//! windows, timers and the ALPN list.

#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc configuration"
)]
use std::sync::Arc;

use hio_quic_core::recovery::CcMode;
use rustls::{ClientConfig, ServerConfig};

use crate::{
  dcid::DcidRoute,
  transport::{
    DEFAULT_MAX_ACK_DELAY_MS, DEFAULT_MAX_IDLE_MS, DEFAULT_MAX_STREAMS, DEFAULT_MAX_UDP,
    TransportParam,
  },
  varint,
};

/// Default drain window after a shutdown request, in milliseconds.
pub const DEFAULT_DRAIN_MS: u64 = 3_000;

/// Default handshake deadline, in milliseconds.
pub const DEFAULT_HANDSHAKE_MS: u64 = 10_000;

/// Default cap on the connections one endpoint admits.
///
/// A connection waiting for the handshake already holds a rustls session and a
/// dozen containers, so this bounds the memory an endpoint can be made to
/// allocate from unauthenticated Initial packets.
pub const MAX_CONN: usize = 1 << 14;

/// Largest datagram a two-byte long-header length field can describe.
pub const MAX_UDP: usize = varint::MAX_2 as usize;

/// Policy shared by every connection of one endpoint.
#[derive(Debug, Clone)]
pub struct EndpointCfg {
  /// Generation and core this process serves in the hot-restart layout.
  pub route: DcidRoute,
  /// Idle timeout advertised, in milliseconds.
  pub max_idle_ms: u64,
  /// Largest datagram this endpoint accepts.
  ///
  /// Must be inside `MIN_MAX_UDP..=MAX_UDP`; endpoint construction
  /// fails otherwise. The upper bound is the two-byte long-header length field.
  pub max_udp: usize,
  /// Connection-level receive window.
  pub initial_max_data: u64,
  /// Stream-level receive window for bidirectional streams.
  pub initial_max_stream_data_bidi: u64,
  /// Stream-level receive window for unidirectional streams.
  pub initial_max_stream_data_uni: u64,
  /// Bidirectional streams a peer may open.
  pub max_stream_bidi: u64,
  /// Unidirectional streams a peer may open.
  pub max_stream_uni: u64,
  /// Maximum acknowledgement delay advertised, in milliseconds.
  pub max_ack_delay_ms: u64,
  /// How long established connections drain after shutdown, in milliseconds.
  pub drain_ms: u64,
  /// Handshake deadline, in milliseconds.
  pub handshake_ms: u64,
  /// Largest number of connections this endpoint keeps at once.
  ///
  /// The cap covers handshaking and established connections alike, because
  /// both own the same per-connection state. A server drops an Initial that
  /// would exceed it; clients are not limited here.
  pub max_conn: usize,
  /// Whether an unknown destination connection ID earns a stateless reset.
  pub stateless_reset: bool,
  /// Congestion control strategy for connections on this endpoint.
  pub cc_mode: CcMode,
}

impl Default for EndpointCfg {
  fn default() -> Self {
    Self {
      route: DcidRoute::new(0, 0),
      max_idle_ms: DEFAULT_MAX_IDLE_MS,
      max_udp: DEFAULT_MAX_UDP as usize,
      initial_max_data: 1 << 20,
      initial_max_stream_data_bidi: 1 << 18,
      initial_max_stream_data_uni: 1 << 18,
      max_stream_bidi: DEFAULT_MAX_STREAMS,
      max_stream_uni: DEFAULT_MAX_STREAMS,
      max_ack_delay_ms: DEFAULT_MAX_ACK_DELAY_MS,
      drain_ms: DEFAULT_DRAIN_MS,
      handshake_ms: DEFAULT_HANDSHAKE_MS,
      max_conn: MAX_CONN,
      stateless_reset: true,
      cc_mode: CcMode::IntraDcCubic,
    }
  }
}

impl EndpointCfg {
  /// Binds the endpoint identity used for hot-restart DCIDs.
  #[inline]
  pub fn with_identity(mut self, route: DcidRoute) -> Self {
    self.route = route;
    self
  }

  /// Overrides the connection-level receive window.
  #[inline]
  pub fn with_max_data(mut self, byte: u64) -> Self {
    self.initial_max_data = byte;
    self
  }

  /// Overrides the per-stream receive windows.
  #[inline]
  pub fn with_stream_window(mut self, byte: u64) -> Self {
    self.initial_max_stream_data_bidi = byte;
    self.initial_max_stream_data_uni = byte;
    self
  }

  /// Overrides the stream concurrency limits.
  #[inline]
  pub fn with_max_stream(mut self, bidi: u64, uni: u64) -> Self {
    self.max_stream_bidi = bidi;
    self.max_stream_uni = uni;
    self
  }

  /// Overrides the idle timeout.
  #[inline]
  pub fn with_idle_ms(mut self, ms: u64) -> Self {
    self.max_idle_ms = ms;
    self
  }

  /// Overrides the drain window used after shutdown.
  #[inline]
  pub fn with_drain_ms(mut self, ms: u64) -> Self {
    self.drain_ms = ms;
    self
  }

  /// Overrides the number of connections this endpoint admits.
  #[inline]
  pub fn with_max_conn(mut self, cnt: usize) -> Self {
    self.max_conn = cnt;
    self
  }

  /// Overrides the congestion control mode used by connections on this endpoint.
  #[inline]
  pub fn with_cc_mode(mut self, cc_mode: CcMode) -> Self {
    self.cc_mode = cc_mode;
    self
  }

  /// Transport parameters this endpoint advertises before role-specific fields
  /// are filled in.
  pub fn base_param(&self) -> TransportParam {
    TransportParam {
      max_idle_timeout: self.max_idle_ms,
      max_udp_payload_size: self.max_udp as u64,
      initial_max_data: self.initial_max_data,
      initial_max_stream_data_bidi_local: self.initial_max_stream_data_bidi,
      initial_max_stream_data_bidi_remote: self.initial_max_stream_data_bidi,
      initial_max_stream_data_uni: self.initial_max_stream_data_uni,
      initial_max_streams_bidi: self.max_stream_bidi,
      initial_max_streams_uni: self.max_stream_uni,
      max_ack_delay: self.max_ack_delay_ms,
      ..TransportParam::default()
    }
  }
}

/// Client TLS configuration paired with endpoint policy.
#[derive(Clone)]
pub struct ClientCfg {
  /// Endpoint policy.
  pub cfg: EndpointCfg,
  /// rustls configuration shared by every connection.
  #[expect(
    clippy::disallowed_types,
    reason = "rustls QUIC constructors take a shared Arc<ClientConfig>"
  )]
  pub tls: Arc<ClientConfig>,
}

/// Server TLS configuration paired with endpoint policy.
#[derive(Clone)]
pub struct ServerCfg {
  /// Endpoint policy.
  pub cfg: EndpointCfg,
  /// rustls configuration shared by every connection.
  #[expect(
    clippy::disallowed_types,
    reason = "rustls QUIC constructors take a shared Arc<ServerConfig>"
  )]
  pub tls: Arc<ServerConfig>,
}
