//! Compact little-endian RPC frame format (v2) over bidirectional QUIC streams.
//!
//! Frame v2 replaces the ambiguous wall-clock deadline slot with an explicit
//! relative remaining timeout budget (`timeout_ms`) and adds an optional
//! idempotency key (`idem_key`) for safe retry deduplication.

use std::io::ErrorKind;

use hio_quic_core::error::Error as QuicErr;
use hio_quic_plain::PlainStream;
use hio_trait::UdpDriver;

use crate::{
  conn::RpcStream,
  error::{RpcErr, RpcResult},
};

/// Wire version byte for RPC frames.
pub const FRAME_VER: u8 = 2;
/// Flag bit indicating an optional relative `timeout_ms: u64` field follows.
const FLAG_TIMEOUT: u8 = 0x01;
/// Flag bit indicating an optional `hlc_ms: u64` field follows.
const FLAG_HLC: u8 = 0x02;
/// Flag bit indicating an optional `idem_key: u64` field follows.
const FLAG_IDEM: u8 = 0x04;
/// Mask of all recognized wire flag bits.
const KNOWN_FLAGS: u8 = FLAG_TIMEOUT | FLAG_HLC | FLAG_IDEM;
/// Fixed header prefix size in bytes (`ver + kind + flags + err_code + service_id + method_id + payload_len`).
const FIXED_HEAD_LEN: usize = 1 + 1 + 1 + 2 + 4 + 4 + 4;
/// Maximum allowed single RPC payload size (16 MiB).
const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// RPC frame message kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgKind {
  /// Single unary request frame.
  UnaryReq,
  /// Streaming request or response item frame.
  StreamItem,
  /// End-of-stream marker with optional empty payload.
  StreamEnd,
  /// Successful unary response frame.
  RespOk,
  /// Error response frame carrying `err_code` and UTF-8 message bytes.
  RespErr,
  /// Cancellation signal from caller.
  Cancel,
}

impl MsgKind {
  const fn code(self) -> u8 {
    match self {
      Self::UnaryReq => 1,
      Self::StreamItem => 2,
      Self::StreamEnd => 3,
      Self::RespOk => 4,
      Self::RespErr => 5,
      Self::Cancel => 6,
    }
  }

  const fn from_code(code: u8) -> Option<Self> {
    match code {
      1 => Some(Self::UnaryReq),
      2 => Some(Self::StreamItem),
      3 => Some(Self::StreamEnd),
      4 => Some(Self::RespOk),
      5 => Some(Self::RespErr),
      6 => Some(Self::Cancel),
      _ => None,
    }
  }
}

/// Decoded RPC frame carrying optional relative timeout, HLC, and idempotency slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcFrame {
  /// Message kind.
  pub kind: MsgKind,
  /// Logical service identifier.
  pub service_id: u32,
  /// Logical method identifier inside the service.
  pub method_id: u32,
  /// Status/error code (`0` for success).
  pub err_code: u16,
  /// Optional relative remaining timeout budget in milliseconds (`Some(0)` means expired).
  pub timeout_ms: Option<u64>,
  /// Optional HLC physical timestamp slot in milliseconds.
  pub hlc_ms: Option<u64>,
  /// Optional caller-supplied idempotency key for mutating operations.
  pub idem_key: Option<u64>,
  /// Encoded payload bytes (typically `icode`).
  pub payload: Vec<u8>,
}

impl RpcFrame {
  /// Creates a frame with zero error code and no optional metadata slots.
  #[inline]
  pub fn new(kind: MsgKind, service_id: u32, method_id: u32, payload: Vec<u8>) -> Self {
    Self {
      kind,
      service_id,
      method_id,
      err_code: 0,
      timeout_ms: None,
      hlc_ms: None,
      idem_key: None,
      payload,
    }
  }

  /// Sets the error/status code.
  #[inline]
  pub fn with_err_code(mut self, err_code: u16) -> Self {
    self.err_code = err_code;
    self
  }

  /// Sets the relative timeout budget in milliseconds.
  #[inline]
  pub fn with_timeout_ms(mut self, timeout_ms: Option<u64>) -> Self {
    self.timeout_ms = timeout_ms;
    self
  }

  /// Sets the optional HLC physical timestamp slot.
  #[inline]
  pub fn with_hlc_ms(mut self, hlc_ms: Option<u64>) -> Self {
    self.hlc_ms = hlc_ms;
    self
  }

  /// Sets the optional idempotency key.
  #[inline]
  pub fn with_idem_key(mut self, idem_key: Option<u64>) -> Self {
    self.idem_key = idem_key;
    self
  }

  /// Encodes this frame into a contiguous little-endian wire buffer.
  pub fn encode(&self) -> RpcResult<Vec<u8>> {
    if self.payload.len() > MAX_PAYLOAD_LEN {
      return Err(RpcErr::Codec(Box::from("rpc payload exceeds limit")));
    }
    let mut flags = 0_u8;
    let mut extra = 0_usize;
    if self.timeout_ms.is_some() {
      flags |= FLAG_TIMEOUT;
      extra += 8;
    }
    if self.hlc_ms.is_some() {
      flags |= FLAG_HLC;
      extra += 8;
    }
    if self.idem_key.is_some() {
      flags |= FLAG_IDEM;
      extra += 8;
    }
    let mut out = Vec::with_capacity(FIXED_HEAD_LEN + extra + self.payload.len());
    out.push(FRAME_VER);
    out.push(self.kind.code());
    out.push(flags);
    out.extend_from_slice(&self.err_code.to_le_bytes());
    out.extend_from_slice(&self.service_id.to_le_bytes());
    out.extend_from_slice(&self.method_id.to_le_bytes());
    out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
    if let Some(t) = self.timeout_ms {
      out.extend_from_slice(&t.to_le_bytes());
    }
    if let Some(h) = self.hlc_ms {
      out.extend_from_slice(&h.to_le_bytes());
    }
    if let Some(k) = self.idem_key {
      out.extend_from_slice(&k.to_le_bytes());
    }
    out.extend_from_slice(&self.payload);
    Ok(out)
  }
}

/// Writes one RPC frame onto any [`RpcStream`].
pub async fn write_rpc_frame<S: RpcStream>(
  stream: &mut S,
  frame: &RpcFrame,
  finish: bool,
) -> RpcResult<()> {
  let bytes = frame.encode()?;
  if finish {
    stream.send_and_finish(&bytes).await
  } else {
    stream.send(&bytes).await
  }
}

/// Writes one RPC frame onto `stream`.
pub async fn write_frame<D: UdpDriver + 'static>(
  stream: &mut PlainStream<D>,
  frame: &RpcFrame,
  finish: bool,
) -> RpcResult<()> {
  write_rpc_frame(stream, frame, finish).await
}

/// Reads the next RPC frame from any [`RpcStream`], rejecting payloads larger than `max_payload_bytes`.
pub async fn read_rpc_frame_limited<S: RpcStream>(
  stream: &mut S,
  max_payload_bytes: usize,
) -> RpcResult<Option<RpcFrame>> {
  let first = stream.recv_chunk(1).await?;
  if first.is_empty() {
    return Ok(None);
  }
  let mut head = Vec::with_capacity(FIXED_HEAD_LEN);
  head.push(first[0]);
  let rest = stream.recv_exact(FIXED_HEAD_LEN - 1).await?;
  head.extend_from_slice(&rest);

  if head[0] != FRAME_VER {
    return Err(RpcErr::Codec(
      format!("unsupported rpc frame version {}", head[0]).into(),
    ));
  }
  let kind = MsgKind::from_code(head[1])
    .ok_or_else(|| RpcErr::Codec(format!("unknown rpc msg kind {}", head[1]).into()))?;
  let flags = head[2];
  if flags & !KNOWN_FLAGS != 0 {
    return Err(RpcErr::Codec(
      format!("unknown rpc frame flags 0x{flags:02x}").into(),
    ));
  }
  let err_code = u16::from_le_bytes([head[3], head[4]]);
  let service_id = u32::from_le_bytes([head[5], head[6], head[7], head[8]]);
  let method_id = u32::from_le_bytes([head[9], head[10], head[11], head[12]]);
  let payload_len = u32::from_le_bytes([head[13], head[14], head[15], head[16]]) as usize;
  let cap = max_payload_bytes.min(MAX_PAYLOAD_LEN);
  if payload_len > cap {
    return Err(RpcErr::Codec(Box::from("rpc payload exceeds limit")));
  }
  let timeout_ms = if flags & FLAG_TIMEOUT != 0 {
    let b = stream.recv_exact(8).await?;
    Some(u64::from_le_bytes([
      b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
  } else {
    None
  };
  let hlc_ms = if flags & FLAG_HLC != 0 {
    let b = stream.recv_exact(8).await?;
    Some(u64::from_le_bytes([
      b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
  } else {
    None
  };
  let idem_key = if flags & FLAG_IDEM != 0 {
    let b = stream.recv_exact(8).await?;
    Some(u64::from_le_bytes([
      b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
  } else {
    None
  };
  let payload = if payload_len > 0 {
    stream.recv_exact(payload_len).await?
  } else {
    Vec::new()
  };

  Ok(Some(RpcFrame {
    kind,
    service_id,
    method_id,
    err_code,
    timeout_ms,
    hlc_ms,
    idem_key,
    payload,
  }))
}

/// Reads the next RPC frame from any [`RpcStream`], or returns `Ok(None)` on clean EOF.
pub async fn read_rpc_frame<S: RpcStream>(stream: &mut S) -> RpcResult<Option<RpcFrame>> {
  read_rpc_frame_limited(stream, MAX_PAYLOAD_LEN).await
}

/// Reads the next RPC frame from `stream`, rejecting payloads larger than `max_payload_bytes`.
pub async fn read_frame_limited<D: UdpDriver + 'static>(
  stream: &mut PlainStream<D>,
  max_payload_bytes: usize,
) -> RpcResult<Option<RpcFrame>> {
  read_rpc_frame_limited(stream, max_payload_bytes).await
}

/// Reads the next RPC frame from `stream`, or returns `Ok(None)` on clean EOF.
pub async fn read_frame<D: UdpDriver + 'static>(
  stream: &mut PlainStream<D>,
) -> RpcResult<Option<RpcFrame>> {
  read_rpc_frame(stream).await
}

pub(crate) fn map_quic_err(err: QuicErr) -> RpcErr {
  match err {
    QuicErr::Draining => RpcErr::Draining,
    QuicErr::Closed => RpcErr::Closed,
    QuicErr::StreamReset(_) | QuicErr::StreamStop(_) => RpcErr::Canceled,
    QuicErr::Io(io) if io.kind() == ErrorKind::TimedOut => RpcErr::Timeout,
    other => RpcErr::Transport(other.to_string().into()),
  }
}
