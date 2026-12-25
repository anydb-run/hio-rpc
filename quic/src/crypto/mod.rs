//! RFC 9001 packet protection and the rustls TLS 1.3 handshake bridge.
//!
//! Initial secrets come from the QUIC v1 salt and the client's destination
//! connection ID; handshake and 1-RTT secrets come from rustls through
//! [`rustls::quic::KeyChange`]. Header protection and AEAD run through the
//! graviola-backed provider in `suite`, so this module never reimplements a
//! cipher primitive. The Retry integrity tag and the stateless reset token are
//! the two fixed-key operations rustls does not expose, and they use
//! graviola-quic directly.
//!
//! A 1-RTT key update replaces the whole [`PacketKeySet`]: RFC 9001 §6 rotates
//! both directions together, so the local sending keys and the remote receiving
//! keys advance in step. The previous remote half stays in the set until the
//! next update, which lets a packet sent before the peer rotated still decrypt.

use rustls::Side as RustlsSide;
mod suite;

use core::hint::black_box;
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc configuration"
)]
use std::sync::Arc;

use graviola_quic::{
  aead::AesGcm,
  hashing::{Sha256, hmac::Hmac},
};
use rustls::{
  ClientConfig, ServerConfig,
  pki_types::ServerName,
  quic::{
    ClientConnection as QuicClient, Connection as TlsConn, HeaderProtectionKey, KeyChange, Keys,
    PacketKey, Secrets, ServerConnection as QuicServer, Space as TlsSpace, Version,
  },
};
pub use suite::initial_suite;
#[cfg(any(test, feature = "test-support"))]
pub use suite::provider;

use crate::{
  dcid::{STATELESS_RESET_MIN, fill_random},
  error::{Error, Result},
  packet::MAX_CID_LEN,
};

/// Key of the QUIC v1 Retry integrity tag (RFC 9001 §5.8).
pub const RETRY_KEY_V1: [u8; 16] = [
  0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];

/// Nonce of the QUIC v1 Retry integrity tag (RFC 9001 §5.8).
pub const RETRY_NONCE_V1: [u8; 12] = [
  0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// QUIC version 1 on the wire.
pub const VERSION_1: u32 = 0x0000_0001;

/// Which endpoint of the connection this process runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
  /// Client endpoint.
  Client,
  /// Server endpoint.
  Server,
}

impl Side {
  /// Whether this side opened the connection.
  #[inline]
  pub const fn is_client(self) -> bool {
    matches!(self, Self::Client)
  }

  /// Whether this endpoint is the server.
  #[inline]
  pub const fn is_server(self) -> bool {
    matches!(self, Self::Server)
  }

  /// rustls spelling of the side.
  #[inline]
  fn tls_side(self) -> rustls::Side {
    match self {
      Self::Client => RustlsSide::Client,
      Self::Server => RustlsSide::Server,
    }
  }
}

/// Keys of one packet space and the RFC 9001 §6 key-phase state.
///
/// A key update replaces the packet keys only: RFC 9001 §6 leaves header
/// protection unchanged, which is exactly the shape rustls exposes through
/// `Secrets::next_packet_keys`.
pub struct PacketKeySet {
  /// Header protection for packets this endpoint sends.
  pub local_hp: Box<dyn HeaderProtectionKey>,
  /// AEAD protection for packets this endpoint sends.
  pub local_pkt: Box<dyn PacketKey>,
  /// Header protection for packets this endpoint receives.
  pub remote_hp: Box<dyn HeaderProtectionKey>,
  /// AEAD protection for packets this endpoint receives.
  pub remote_pkt: Box<dyn PacketKey>,
  /// Key Phase bit of the current generation; always false outside 1-RTT.
  pub phase: bool,
  /// Remote packet key of the previous generation, for reordered packets.
  pub prev_remote: Option<Box<dyn PacketKey>>,
}

impl PacketKeySet {
  /// Splits the rustls key set into local and remote halves.
  pub(crate) fn from_rustls(key: Keys) -> Self {
    Self {
      local_hp: key.local.header,
      local_pkt: key.local.packet,
      remote_hp: key.remote.header,
      remote_pkt: key.remote.packet,
      phase: false,
      prev_remote: None,
    }
  }

  /// AEAD tag length of this packet space.
  #[inline]
  pub fn tag_len(&self) -> usize {
    self.local_pkt.tag_len()
  }
}

/// Packet keys of one 1-RTT key generation, as rustls derives them.
pub type NextKey = (Box<dyn PacketKey>, Box<dyn PacketKey>);

/// rustls handshake state plus the secrets needed for a future key update.
pub struct TlsSession {
  /// rustls QUIC state machine.
  conn: TlsConn,
  /// Secrets the next key update derives packet keys from.
  next: Option<Secrets>,
  /// Whether the application protocol has been negotiated.
  ready: bool,
}

impl TlsSession {
  /// Starts a client handshake against `name`.
  #[expect(
    clippy::disallowed_types,
    reason = "rustls QUIC constructors take a shared Arc<ClientConfig>"
  )]
  pub fn client(config: Arc<ClientConfig>, name: &str, param: &[u8]) -> Result<Self> {
    let server_name =
      ServerName::try_from(name.to_owned()).map_err(|_| Error::Protocol("invalid server name"))?;
    let conn = QuicClient::new(config, Version::V1, server_name, param.to_vec())?;
    Ok(Self {
      conn: TlsConn::Client(conn),
      next: None,
      ready: false,
    })
  }

  /// Starts a server handshake for the parameters this endpoint advertises.
  #[expect(
    clippy::disallowed_types,
    reason = "rustls QUIC constructors take a shared Arc<ServerConfig>"
  )]
  pub fn server(config: Arc<ServerConfig>, param: &[u8]) -> Result<Self> {
    let conn = QuicServer::new(config, Version::V1, param.to_vec())?;
    Ok(Self {
      conn: TlsConn::Server(conn),
      next: None,
      ready: false,
    })
  }

  /// Feeds handshake bytes received in `space`'s crypto stream.
  ///
  /// Reports whether the negotiated application protocol just became readable.
  pub fn read_hs(&mut self, data: &[u8], space: TlsSpace) -> Result<bool> {
    self.conn.read_hs_in_space(data, space)?;
    if !self.ready
      && (self.conn.alpn_protocol().is_some()
        || (!self.is_handshaking() && self.server_name_known()))
    {
      self.ready = true;
      return Ok(true);
    }
    Ok(false)
  }

  /// Whether rustls still needs handshake bytes.
  #[inline]
  pub fn is_handshaking(&self) -> bool {
    self.conn.is_handshaking()
  }

  /// Application protocol negotiated by ALPN.
  #[inline]
  pub fn alpn(&self) -> Option<Vec<u8>> {
    self.conn.alpn_protocol().map(<[u8]>::to_vec)
  }

  /// Transport parameters the peer sent.
  #[inline]
  pub fn peer_param(&self) -> Option<&[u8]> {
    self.conn.quic_transport_parameters()
  }

  /// Whether the server has processed a ClientHello with a server name.
  fn server_name_known(&self) -> bool {
    match &self.conn {
      TlsConn::Client(_) => true,
      TlsConn::Server(conn) => conn.server_name().is_some(),
    }
  }

  /// Writes queued handshake bytes and reports a key upgrade when one happens.
  #[inline]
  pub fn write_hs(&mut self, out: &mut Vec<u8>) -> Option<KeyChange> {
    self.conn.write_hs(out)
  }

  /// Derives the next 1-RTT key set for a key update.
  ///
  /// Each call advances the rustls traffic secret, so the caller keeps the
  /// result until it actually installs the generation.
  pub fn next_1rtt(&mut self) -> Option<NextKey> {
    let key = self.next.as_mut()?.next_packet_keys();
    Some((key.local, key.remote))
  }

  /// Stores the secrets rustls returned with the first 1-RTT keys.
  #[inline]
  pub fn stash_next(&mut self, secret: Secrets) {
    self.next = Some(secret);
  }
}

/// Derives the Initial packet keys of `side` from the client's destination
/// connection ID.
pub fn initial_key_set(dcid: &[u8], side: Side) -> Result<PacketKeySet> {
  let key_set = initial_suite()?.keys(dcid, side.tls_side(), Version::V1);
  Ok(PacketKeySet::from_rustls(key_set))
}

/// Converts a rustls key change into packet keys.
pub fn key_set_of(change: KeyChange) -> (PacketKeySet, Option<Secrets>) {
  match change {
    KeyChange::Handshake { keys: key } => (PacketKeySet::from_rustls(key), None),
    KeyChange::OneRtt { keys: key, next } => (PacketKeySet::from_rustls(key), Some(next)),
  }
}

/// Largest pseudo-packet copied onto the stack; a longer Retry packet falls
/// back to a heap buffer, which never happens for a real endpoint token.
const MAX_RETRY: usize = 1472;

/// Stack capacity of one Retry pseudo-packet.
const PSEUDO_CAP: usize = 1 + MAX_CID_LEN + MAX_RETRY;

thread_local! {
  /// Retry AEAD key schedule, built once per thread instead of per packet.
  static RETRY_AEAD: AesGcm = AesGcm::new(&RETRY_KEY_V1);
}

/// Writes the pseudo-packet into `buf`, returning its filled length.
///
/// The pseudo-packet is the original DCID length, the original DCID and the
/// Retry packet without its tag.
fn retry_pseudo_into(buf: &mut [u8], orig_dcid: &[u8], packet: &[u8]) -> Option<usize> {
  let rest = 1 + orig_dcid.len();
  let len = rest + packet.len();
  let out = buf.get_mut(..len)?;
  out[0] = orig_dcid.len() as u8;
  out[1..rest].copy_from_slice(orig_dcid);
  out[rest..].copy_from_slice(packet);
  Some(len)
}

/// Computes the Retry integrity tag over a header and payload without a tag.
pub fn retry_tag(orig_dcid: &[u8], packet_no_tag: &[u8]) -> [u8; 16] {
  let mut tag = [0_u8; 16];
  RETRY_AEAD.with(|aead| {
    let mut stack = [0_u8; PSEUDO_CAP];
    match retry_pseudo_into(&mut stack, orig_dcid, packet_no_tag) {
      Some(len) => aead.encrypt(&RETRY_NONCE_V1, &stack[..len], &mut [], &mut tag),
      None => {
        let mut pseudo = Vec::with_capacity(1 + orig_dcid.len() + packet_no_tag.len());
        pseudo.push(orig_dcid.len() as u8);
        pseudo.extend_from_slice(orig_dcid);
        pseudo.extend_from_slice(packet_no_tag);
        aead.encrypt(&RETRY_NONCE_V1, &pseudo, &mut [], &mut tag);
      }
    }
  });
  tag
}

/// Verifies the integrity tag of a received Retry packet.
pub fn verify_retry(orig_dcid: &[u8], packet: &[u8]) -> bool {
  let Some(split) = packet.len().checked_sub(16) else {
    return false;
  };
  let (body, tag) = packet.split_at(split);
  let expected = retry_tag(orig_dcid, body);
  constant_time_eq(&expected, tag)
}

/// Compares two byte strings without an early exit.
#[inline]
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
  if left.len() != right.len() {
    return false;
  }
  let mut diff = 0_u8;
  for (a, b) in left.iter().zip(right) {
    // Keep the optimizer from folding the loop into a short-circuiting memcmp.
    diff = black_box(diff | (a ^ b));
  }
  diff == 0
}

/// Preprocessed stateless reset key, cloned per token instead of rebuilding
/// the HMAC key schedule.
#[derive(Clone)]
pub struct ResetKey {
  /// Prepared inner and outer hash states for the endpoint key.
  mac: Hmac<Sha256>,
}

impl ResetKey {
  /// Preprocesses `key` for one endpoint.
  pub fn new(key: &[u8; 32]) -> Self {
    Self {
      mac: Hmac::new(key),
    }
  }

  /// Derives the stateless reset token bound to `cid`.
  #[inline]
  pub fn token(&self, cid: &[u8]) -> [u8; 16] {
    let mut mac = self.mac.clone();
    mac.update(cid);
    let tag = mac.finish();
    let mut out = [0_u8; 16];
    out.copy_from_slice(&tag.as_ref()[..16]);
    out
  }

  /// Builds a stateless reset datagram for an unknown destination connection
  /// ID.
  ///
  /// The first byte is short-header shaped with a random payload long enough
  /// that an observer cannot distinguish it from a protected 1-RTT packet; the
  /// last 16 bytes carry the token the peer already knows.
  pub fn stateless_reset(&self, dcid: &[u8], len: usize) -> Result<Vec<u8>> {
    let len = len.clamp(STATELESS_RESET_MIN, 47);
    let mut out = vec![0_u8; len];
    fill_random(&mut out)?;
    // A short header has bit 7 clear and the fixed bit set.
    out[0] = (out[0] & 0x3f) | 0x40;
    let split = len - 16;
    out[split..].copy_from_slice(&self.token(dcid));
    Ok(out)
  }
}
