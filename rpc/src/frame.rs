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
/// Maximum wire header size including all optional 64-bit metadata slots.
const MAX_HEAD_LEN: usize = FIXED_HEAD_LEN + 24;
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

/// Decoded RPC frame header parsed before allocating or reading payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcFrameHead {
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
  /// Declared payload length in bytes.
  pub payload_len: usize,
}

impl RpcFrameHead {
  /// Combines this decoded header with its `payload` into an [`RpcFrame`].
  #[inline]
  pub fn into_frame(self, payload: Vec<u8>) -> RpcFrame {
    RpcFrame {
      kind: self.kind,
      service_id: self.service_id,
      method_id: self.method_id,
      err_code: self.err_code,
      timeout_ms: self.timeout_ms,
      hlc_ms: self.hlc_ms,
      idem_key: self.idem_key,
      payload,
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

  /// Encodes the frame header into stack array `buf`, returning encoded header length.
  pub(crate) fn encode_head_slice(
    &self,
    payload_len: usize,
    buf: &mut [u8; MAX_HEAD_LEN],
  ) -> RpcResult<usize> {
    encode_head_parts(
      &RpcFrameHead {
        kind: self.kind,
        service_id: self.service_id,
        method_id: self.method_id,
        err_code: self.err_code,
        timeout_ms: self.timeout_ms,
        hlc_ms: self.hlc_ms,
        idem_key: self.idem_key,
        payload_len,
      },
      buf,
    )
  }

  /// Encodes this frame into a contiguous little-endian wire buffer.
  pub fn encode(&self) -> RpcResult<Vec<u8>> {
    let mut head = [0_u8; MAX_HEAD_LEN];
    let head_len = self.encode_head_slice(self.payload.len(), &mut head)?;
    let mut out = Vec::with_capacity(head_len + self.payload.len());
    out.extend_from_slice(&head[..head_len]);
    out.extend_from_slice(&self.payload);
    Ok(out)
  }
}

fn encode_head_parts(head: &RpcFrameHead, buf: &mut [u8; MAX_HEAD_LEN]) -> RpcResult<usize> {
  if head.payload_len > MAX_PAYLOAD_LEN {
    return Err(RpcErr::Codec(Box::from("rpc payload exceeds limit")));
  }
  let mut flags = 0_u8;
  if head.timeout_ms.is_some() {
    flags |= FLAG_TIMEOUT;
  }
  if head.hlc_ms.is_some() {
    flags |= FLAG_HLC;
  }
  if head.idem_key.is_some() {
    flags |= FLAG_IDEM;
  }
  buf[0] = FRAME_VER;
  buf[1] = head.kind.code();
  buf[2] = flags;
  buf[3..5].copy_from_slice(&head.err_code.to_le_bytes());
  buf[5..9].copy_from_slice(&head.service_id.to_le_bytes());
  buf[9..13].copy_from_slice(&head.method_id.to_le_bytes());
  buf[13..17].copy_from_slice(&(head.payload_len as u32).to_le_bytes());
  let mut pos = FIXED_HEAD_LEN;
  if let Some(t) = head.timeout_ms {
    buf[pos..pos + 8].copy_from_slice(&t.to_le_bytes());
    pos += 8;
  }
  if let Some(h) = head.hlc_ms {
    buf[pos..pos + 8].copy_from_slice(&h.to_le_bytes());
    pos += 8;
  }
  if let Some(k) = head.idem_key {
    buf[pos..pos + 8].copy_from_slice(&k.to_le_bytes());
    pos += 8;
  }
  Ok(pos)
}

/// Writes one RPC frame onto any [`RpcStream`] without copying `frame.payload`.
pub async fn write_rpc_frame<S: RpcStream>(
  stream: &mut S,
  frame: &RpcFrame,
  finish: bool,
) -> RpcResult<()> {
  let mut head = [0_u8; MAX_HEAD_LEN];
  let head_len = frame.encode_head_slice(frame.payload.len(), &mut head)?;
  stream
    .send_pair(&head[..head_len], &frame.payload, finish)
    .await
}

/// Writes an empty- or short-payload RPC frame from stack slices without heap allocation.
pub(crate) async fn write_rpc_frame_parts<S: RpcStream>(
  stream: &mut S,
  kind: MsgKind,
  service_id: u32,
  method_id: u32,
  payload: &[u8],
  finish: bool,
) -> RpcResult<()> {
  let mut head = [0_u8; MAX_HEAD_LEN];
  let head_len = encode_head_parts(
    &RpcFrameHead {
      kind,
      service_id,
      method_id,
      err_code: 0,
      timeout_ms: None,
      hlc_ms: None,
      idem_key: None,
      payload_len: payload.len(),
    },
    &mut head,
  )?;
  stream.send_pair(&head[..head_len], payload, finish).await
}

/// Writes one RPC frame onto `stream`.
pub async fn write_frame<D: UdpDriver + 'static>(
  stream: &mut PlainStream<D>,
  frame: &RpcFrame,
  finish: bool,
) -> RpcResult<()> {
  write_rpc_frame(stream, frame, finish).await
}

/// Reads only the RPC frame header into stack buffers (`0` heap allocations), validating
/// version, kind, flags, and `payload_len <= max_payload_bytes`.
pub async fn read_rpc_frame_head<S: RpcStream>(
  stream: &mut S,
  max_payload_bytes: usize,
) -> RpcResult<Option<RpcFrameHead>> {
  let mut head = [0_u8; FIXED_HEAD_LEN];
  let n = stream.recv_chunk_into(&mut head[..1]).await?;
  if n == 0 {
    return Ok(None);
  }
  stream.recv_exact_into(&mut head[1..]).await?;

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

  let opt_cnt = usize::from(flags & FLAG_TIMEOUT != 0)
    + usize::from(flags & FLAG_HLC != 0)
    + usize::from(flags & FLAG_IDEM != 0);
  let mut timeout_ms = None;
  let mut hlc_ms = None;
  let mut idem_key = None;
  if opt_cnt > 0 {
    let mut extra = [0_u8; 24];
    let total = opt_cnt * 8;
    stream.recv_exact_into(&mut extra[..total]).await?;
    let mut pos = 0_usize;
    if flags & FLAG_TIMEOUT != 0 {
      timeout_ms = Some(u64::from_le_bytes([
        extra[pos],
        extra[pos + 1],
        extra[pos + 2],
        extra[pos + 3],
        extra[pos + 4],
        extra[pos + 5],
        extra[pos + 6],
        extra[pos + 7],
      ]));
      pos += 8;
    }
    if flags & FLAG_HLC != 0 {
      hlc_ms = Some(u64::from_le_bytes([
        extra[pos],
        extra[pos + 1],
        extra[pos + 2],
        extra[pos + 3],
        extra[pos + 4],
        extra[pos + 5],
        extra[pos + 6],
        extra[pos + 7],
      ]));
      pos += 8;
    }
    if flags & FLAG_IDEM != 0 {
      idem_key = Some(u64::from_le_bytes([
        extra[pos],
        extra[pos + 1],
        extra[pos + 2],
        extra[pos + 3],
        extra[pos + 4],
        extra[pos + 5],
        extra[pos + 6],
        extra[pos + 7],
      ]));
    }
  }

  Ok(Some(RpcFrameHead {
    kind,
    service_id,
    method_id,
    err_code,
    timeout_ms,
    hlc_ms,
    idem_key,
    payload_len,
  }))
}

/// Reads the next RPC frame from any [`RpcStream`], rejecting payloads larger than `max_payload_bytes`.
pub async fn read_rpc_frame_limited<S: RpcStream>(
  stream: &mut S,
  max_payload_bytes: usize,
) -> RpcResult<Option<RpcFrame>> {
  let Some(head) = read_rpc_frame_head(stream, max_payload_bytes).await? else {
    return Ok(None);
  };
  let payload = if head.payload_len > 0 {
    stream.recv_exact(head.payload_len).await?
  } else {
    Vec::new()
  };
  Ok(Some(head.into_frame(payload)))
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
