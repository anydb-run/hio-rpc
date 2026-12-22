//! RFC 9000 §18 transport parameters.
//!
//! Every parameter is a variable-length identifier followed by a
//! variable-length body. Unknown identifiers are skipped, which keeps a
//! connection working when the peer advertises an extension this stack does not
//! implement, while the parameters RFC 9000 makes mandatory for the handshake
//! are validated here. A parameter that appears twice is rejected, because the
//! specification allows one value per identifier.

use ihash::{HashSet, HashSetExt};

use crate::{
  error::{Error, Result},
  packet::MAX_CID_LEN,
  varint::{self, Reader},
};

/// Identifier of `original_destination_connection_id`.
const ID_ORIGINAL_DCID: u64 = 0x0;
/// Identifier of `max_idle_timeout`.
const ID_MAX_IDLE: u64 = 0x1;
/// Identifier of `stateless_reset_token`.
const ID_RESET_TOKEN: u64 = 0x2;
/// Identifier of `max_udp_payload_size`.
const ID_MAX_UDP: u64 = 0x3;
/// Identifier of `initial_max_data`.
const ID_MAX_DATA: u64 = 0x4;
/// Identifier of `initial_max_stream_data_bidi_local`.
const ID_MAX_STREAM_BIDI_LOCAL: u64 = 0x5;
/// Identifier of `initial_max_stream_data_bidi_remote`.
const ID_MAX_STREAM_BIDI_REMOTE: u64 = 0x6;
/// Identifier of `initial_max_stream_data_uni`.
const ID_MAX_STREAM_UNI: u64 = 0x7;
/// Identifier of `initial_max_streams_bidi`.
const ID_MAX_STREAMS_BIDI: u64 = 0x8;
/// Identifier of `initial_max_streams_uni`.
const ID_MAX_STREAMS_UNI: u64 = 0x9;
/// Identifier of `ack_delay_exponent`.
const ID_ACK_EXP: u64 = 0xa;
/// Identifier of `max_ack_delay`.
const ID_MAX_ACK_DELAY: u64 = 0xb;
/// Identifier of `disable_active_migration`.
const ID_DISABLE_MIGRATION: u64 = 0xc;
/// Identifier of `preferred_address`.
const ID_PREFERRED_ADDR: u64 = 0xd;
/// Identifier of `active_connection_id_limit`.
const ID_ACTIVE_CID_LIMIT: u64 = 0xe;
/// Identifier of `initial_source_connection_id`.
const ID_INITIAL_SCID: u64 = 0xf;
/// Identifier of `retry_source_connection_id`.
const ID_RETRY_SCID: u64 = 0x10;

/// Default idle timeout advertised, in milliseconds (30 s).
pub const DEFAULT_MAX_IDLE_MS: u64 = 30_000;

/// Default UDP payload size advertised, in bytes.
pub const DEFAULT_MAX_UDP: u64 = 1472;

/// Default stream concurrency limit advertised.
pub const DEFAULT_MAX_STREAMS: u64 = 64;

/// Default maximum acknowledgement delay, in milliseconds.
pub const DEFAULT_MAX_ACK_DELAY_MS: u64 = 25;

/// Default acknowledgement delay exponent.
pub const DEFAULT_ACK_EXP: u64 = 3;

/// Default number of connection IDs a peer may keep active.
pub const DEFAULT_ACTIVE_CID_LIMIT: u64 = 2;

/// Smallest UDP payload size a peer may advertise.
pub const MIN_MAX_UDP: u64 = 1200;

/// Largest value an `initial_max_streams` parameter may carry.
pub const MAX_STREAM_CNT: u64 = 1 << 60;

/// Largest valid `ack_delay_exponent`.
const MAX_ACK_EXP: u64 = 20;

/// Largest valid `max_ack_delay`, in milliseconds.
const MAX_ACK_DELAY: u64 = (1 << 14) - 1;

/// Transport parameters exchanged during the TLS handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportParam {
  /// Destination connection ID of the client's first Initial packet.
  pub original_dcid: Option<Vec<u8>>,
  /// Source connection ID of the server's Retry packet.
  pub retry_scid: Option<Vec<u8>>,
  /// Connection ID the sender puts in the Source Connection ID field.
  pub initial_scid: Option<Vec<u8>>,
  /// Token a peer uses to recognise a stateless reset.
  pub stateless_reset_token: Option<[u8; 16]>,
  /// Whether the sender advertised a preferred address.
  pub preferred_address: bool,
  /// Idle timeout in milliseconds.
  pub max_idle_timeout: u64,
  /// Largest UDP payload the sender accepts.
  pub max_udp_payload_size: u64,
  /// Connection-level receive window.
  pub initial_max_data: u64,
  /// Receive window of a locally opened bidirectional stream.
  pub initial_max_stream_data_bidi_local: u64,
  /// Receive window of a remotely opened bidirectional stream.
  pub initial_max_stream_data_bidi_remote: u64,
  /// Receive window of a unidirectional stream.
  pub initial_max_stream_data_uni: u64,
  /// Bidirectional streams the sender lets the peer open.
  pub initial_max_streams_bidi: u64,
  /// Unidirectional streams the sender lets the peer open.
  pub initial_max_streams_uni: u64,
  /// ACK delay multiplier exponent.
  pub ack_delay_exponent: u64,
  /// Maximum ACK delay in milliseconds.
  pub max_ack_delay: u64,
  /// Whether the peer forbids address migration.
  pub disable_active_migration: bool,
  /// Number of connection IDs the sender is willing to store.
  pub active_connection_id_limit: u64,
}

impl Default for TransportParam {
  fn default() -> Self {
    Self {
      original_dcid: None,
      retry_scid: None,
      initial_scid: None,
      stateless_reset_token: None,
      preferred_address: false,
      max_idle_timeout: DEFAULT_MAX_IDLE_MS,
      max_udp_payload_size: DEFAULT_MAX_UDP,
      initial_max_data: 1 << 20,
      initial_max_stream_data_bidi_local: 1 << 18,
      initial_max_stream_data_bidi_remote: 1 << 18,
      initial_max_stream_data_uni: 1 << 18,
      initial_max_streams_bidi: DEFAULT_MAX_STREAMS,
      initial_max_streams_uni: DEFAULT_MAX_STREAMS,
      ack_delay_exponent: DEFAULT_ACK_EXP,
      max_ack_delay: DEFAULT_MAX_ACK_DELAY_MS,
      disable_active_migration: false,
      active_connection_id_limit: DEFAULT_ACTIVE_CID_LIMIT,
    }
  }
}

impl TransportParam {
  /// Encodes every parameter that is set.
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    if let Some(cid) = &self.original_dcid {
      put_byte_li(&mut out, ID_ORIGINAL_DCID, cid);
    }
    put_var(&mut out, ID_MAX_IDLE, self.max_idle_timeout);
    if let Some(token) = &self.stateless_reset_token {
      put_byte_li(&mut out, ID_RESET_TOKEN, token);
    }
    put_var(&mut out, ID_MAX_UDP, self.max_udp_payload_size);
    put_var(&mut out, ID_MAX_DATA, self.initial_max_data);
    put_var(
      &mut out,
      ID_MAX_STREAM_BIDI_LOCAL,
      self.initial_max_stream_data_bidi_local,
    );
    put_var(
      &mut out,
      ID_MAX_STREAM_BIDI_REMOTE,
      self.initial_max_stream_data_bidi_remote,
    );
    put_var(
      &mut out,
      ID_MAX_STREAM_UNI,
      self.initial_max_stream_data_uni,
    );
    put_var(&mut out, ID_MAX_STREAMS_BIDI, self.initial_max_streams_bidi);
    put_var(&mut out, ID_MAX_STREAMS_UNI, self.initial_max_streams_uni);
    put_var(&mut out, ID_ACK_EXP, self.ack_delay_exponent);
    put_var(&mut out, ID_MAX_ACK_DELAY, self.max_ack_delay);
    if self.disable_active_migration {
      put_empty(&mut out, ID_DISABLE_MIGRATION);
    }
    put_var(
      &mut out,
      ID_ACTIVE_CID_LIMIT,
      self.active_connection_id_limit,
    );
    if let Some(cid) = &self.initial_scid {
      put_byte_li(&mut out, ID_INITIAL_SCID, cid);
    }
    if let Some(cid) = &self.retry_scid {
      put_byte_li(&mut out, ID_RETRY_SCID, cid);
    }
    out
  }

  /// Decodes and validates a parameter block.
  ///
  /// Truncated variable-length fields are reported as a transport parameter
  /// error, because that is the code RFC 9000 §7.4 requires on the wire.
  pub fn decode(buf: &[u8]) -> Result<Self> {
    match Self::decode_inner(buf) {
      Ok(param) => Ok(param),
      Err(Error::Short) => Err(Error::TransportParam("malformed transport parameters")),
      Err(err) => Err(err),
    }
  }

  /// Inner decoder that keeps the precise error for the wrapper to translate.
  fn decode_inner(buf: &[u8]) -> Result<Self> {
    let mut out = Self::default();
    let mut seen = HashSet::new();
    let mut rd = Reader::new(buf);
    while !rd.is_empty() {
      let id = rd.var()?;
      let len = rd.var_usize()?;
      let body = rd.slice(len)?;
      if !seen.insert(id) {
        return Err(Error::TransportParam("duplicate transport parameter"));
      }
      match id {
        ID_ORIGINAL_DCID => out.original_dcid = Some(body.to_vec()),
        ID_MAX_IDLE => out.max_idle_timeout = read_var(body)?,
        ID_RESET_TOKEN => {
          if body.len() != 16 {
            return Err(Error::TransportParam("stateless reset token width"));
          }
          let mut token = [0_u8; 16];
          token.copy_from_slice(body);
          out.stateless_reset_token = Some(token);
        }
        ID_MAX_UDP => out.max_udp_payload_size = read_var(body)?,
        ID_MAX_DATA => out.initial_max_data = read_var(body)?,
        ID_MAX_STREAM_BIDI_LOCAL => {
          out.initial_max_stream_data_bidi_local = read_var(body)?;
        }
        ID_MAX_STREAM_BIDI_REMOTE => {
          out.initial_max_stream_data_bidi_remote = read_var(body)?;
        }
        ID_MAX_STREAM_UNI => out.initial_max_stream_data_uni = read_var(body)?,
        ID_MAX_STREAMS_BIDI => out.initial_max_streams_bidi = read_var(body)?,
        ID_MAX_STREAMS_UNI => out.initial_max_streams_uni = read_var(body)?,
        ID_ACK_EXP => out.ack_delay_exponent = read_var(body)?,
        ID_MAX_ACK_DELAY => out.max_ack_delay = read_var(body)?,
        ID_DISABLE_MIGRATION => {
          if !body.is_empty() {
            return Err(Error::TransportParam(
              "disable_active_migration must be empty",
            ));
          }
          out.disable_active_migration = true;
        }
        // A preferred address is legal but this stack serves one path, so the
        // body is validated and then ignored.
        ID_PREFERRED_ADDR => {
          validate_preferred(body)?;
          out.preferred_address = true;
        }
        ID_ACTIVE_CID_LIMIT => out.active_connection_id_limit = read_var(body)?,
        ID_INITIAL_SCID => out.initial_scid = Some(body.to_vec()),
        ID_RETRY_SCID => out.retry_scid = Some(body.to_vec()),
        // Unknown parameters are skipped as RFC 9000 requires.
        _ => {}
      }
    }
    out.validate()?;
    Ok(out)
  }

  /// Rejects parameters outside the ranges RFC 9000 defines.
  fn validate(&self) -> Result<()> {
    if self.max_udp_payload_size < MIN_MAX_UDP {
      return Err(Error::TransportParam("max_udp_payload_size below 1200"));
    }
    if self.ack_delay_exponent > MAX_ACK_EXP {
      return Err(Error::TransportParam("ack_delay_exponent above 20"));
    }
    if self.max_ack_delay > MAX_ACK_DELAY {
      return Err(Error::TransportParam("max_ack_delay above 2^14-1"));
    }
    if self.active_connection_id_limit < 2 {
      return Err(Error::TransportParam("active_connection_id_limit below 2"));
    }
    if self.initial_max_streams_bidi > MAX_STREAM_CNT
      || self.initial_max_streams_uni > MAX_STREAM_CNT
    {
      return Err(Error::TransportParam("initial_max_streams above 2^60"));
    }
    for cid in [&self.original_dcid, &self.retry_scid, &self.initial_scid] {
      if cid.as_ref().is_some_and(|cid| cid.len() > MAX_CID_LEN) {
        return Err(Error::TransportParam("connection id too long"));
      }
    }
    Ok(())
  }
}

/// Validates the body of a `preferred_address` parameter.
///
/// RFC 9000 §18.2 lays the body out as IPv4 address, IPv4 port, IPv6 address,
/// IPv6 port, connection ID length, connection ID and stateless reset token.
/// The stack does not migrate to the preferred address, but a malformed body
/// is still a transport parameter error.
fn validate_preferred(body: &[u8]) -> Result<()> {
  let mut rd = Reader::new(body);
  rd.skip(4 + 2 + 16 + 2)?;
  let cid_len = rd.u8()? as usize;
  if !(1..=MAX_CID_LEN).contains(&cid_len) {
    return Err(Error::TransportParam("preferred address connection id"));
  }
  rd.skip(cid_len)?;
  if rd.remaining() != 16 {
    return Err(Error::TransportParam("preferred address length"));
  }
  rd.skip(16)?;
  Ok(())
}

/// Appends a variable-length parameter.
fn put_var(out: &mut Vec<u8>, id: u64, val: u64) {
  varint::put(out, id);
  varint::put(out, varint::len(val) as u64);
  varint::put(out, val);
}

/// Appends an empty parameter.
fn put_empty(out: &mut Vec<u8>, id: u64) {
  varint::put(out, id);
  varint::put(out, 0);
}

/// Appends an opaque-byte parameter.
fn put_byte_li(out: &mut Vec<u8>, id: u64, body: &[u8]) {
  varint::put(out, id);
  varint::put(out, body.len() as u64);
  out.extend_from_slice(body);
}

/// Reads the single variable-length integer a numeric parameter must contain.
fn read_var(body: &[u8]) -> Result<u64> {
  let mut rd = Reader::new(body);
  let val = rd.var()?;
  if !rd.is_empty() {
    return Err(Error::TransportParam(
      "trailing bytes in transport parameter",
    ));
  }
  Ok(val)
}
