//! RFC 9000 core frame codec.
//!
//! One enum covers every frame RFC 9000 defines except the datagram and
//! extension frames, which this stack does not negotiate. Encoding always uses
//! the length-bearing STREAM and CRYPTO forms so a decoder never needs the
//! packet boundary to know where a frame ends.

use crate::{
  error::{Error, Result},
  transport::MAX_STREAM_CNT,
  varint::{self, Reader},
};

/// Frame type of `PADDING`.
pub const PADDING: u64 = 0x00;
/// Frame type of `PING`.
pub const PING: u64 = 0x01;
/// Frame type of `ACK` without ECN counts.
pub const ACK: u64 = 0x02;
/// Frame type of `ACK` with ECN counts.
pub const ACK_ECN: u64 = 0x03;
/// Frame type of `RESET_STREAM`.
pub const RESET_STREAM: u64 = 0x04;
/// Frame type of `STOP_SENDING`.
pub const STOP_SENDING: u64 = 0x05;
/// Frame type of `CRYPTO`.
pub const CRYPTO: u64 = 0x06;
/// Frame type of `NEW_TOKEN`.
pub const NEW_TOKEN: u64 = 0x07;
/// First frame type of the `STREAM` family.
pub const STREAM: u64 = 0x08;
/// Frame type of `MAX_DATA`.
pub const MAX_DATA: u64 = 0x10;
/// Frame type of `MAX_STREAM_DATA`.
pub const MAX_STREAM_DATA: u64 = 0x11;
/// Frame type of `MAX_STREAMS` for bidirectional streams.
pub const MAX_STREAMS_BIDI: u64 = 0x12;
/// Frame type of `MAX_STREAMS` for unidirectional streams.
pub const MAX_STREAMS_UNI: u64 = 0x13;
/// Frame type of `DATA_BLOCKED`.
pub const DATA_BLOCKED: u64 = 0x14;
/// Frame type of `STREAM_DATA_BLOCKED`.
pub const STREAM_DATA_BLOCKED: u64 = 0x15;
/// Frame type of `STREAMS_BLOCKED` for bidirectional streams.
pub const STREAMS_BLOCKED_BIDI: u64 = 0x16;
/// Frame type of `STREAMS_BLOCKED` for unidirectional streams.
pub const STREAMS_BLOCKED_UNI: u64 = 0x17;
/// Frame type of `NEW_CONNECTION_ID`.
pub const NEW_CONNECTION_ID: u64 = 0x18;
/// Frame type of `RETIRE_CONNECTION_ID`.
pub const RETIRE_CONNECTION_ID: u64 = 0x19;
/// Frame type of `PATH_CHALLENGE`.
pub const PATH_CHALLENGE: u64 = 0x1a;
/// Frame type of `PATH_RESPONSE`.
pub const PATH_RESPONSE: u64 = 0x1b;
/// Frame type of a transport-level `CONNECTION_CLOSE`.
pub const CONNECTION_CLOSE: u64 = 0x1c;
/// Frame type of an application-level `CONNECTION_CLOSE`.
pub const CONNECTION_CLOSE_APP: u64 = 0x1d;
/// Frame type of `HANDSHAKE_DONE`.
pub const HANDSHAKE_DONE: u64 = 0x1e;

/// Offset bit of the `STREAM` frame type.
const STREAM_OFF: u64 = 0x04;
/// Length bit of the `STREAM` frame type.
const STREAM_LEN: u64 = 0x02;
/// FIN bit of the `STREAM` frame type.
const STREAM_FIN: u64 = 0x01;

/// Stream direction a `MAX_STREAMS` or `STREAMS_BLOCKED` frame refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
  /// Bidirectional streams.
  Bidi,
  /// Unidirectional streams.
  Uni,
}

/// One inclusive range of acknowledged packet numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckRange {
  /// Lowest acknowledged packet number of the range.
  pub smallest: u64,
  /// Highest acknowledged packet number of the range.
  pub largest: u64,
}

/// A decoded QUIC frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
  /// One to many padding bytes.
  Padding,
  /// Round-trip probe.
  Ping,
  /// Acknowledgement of received packets.
  Ack {
    /// Delay from receiving the largest acknowledged packet, in the sender's
    /// ACK delay exponent units.
    delay: u64,
    /// Acknowledged ranges, ordered from the largest packet downward.
    range_li: Vec<AckRange>,
  },
  /// Abrupt termination of a send direction.
  ResetStream {
    /// Stream identifier.
    id: u64,
    /// Application error code.
    code: u64,
    /// Final size of the stream.
    final_size: u64,
  },
  /// Request to stop a receive direction.
  StopSending {
    /// Stream identifier.
    id: u64,
    /// Application error code.
    code: u64,
  },
  /// TLS handshake bytes at an offset in the crypto stream.
  Crypto {
    /// Byte offset in the crypto stream.
    offset: u64,
    /// Handshake bytes.
    data: Vec<u8>,
  },
  /// Bookkeeping reference to CRYPTO bytes kept in the send buffer.
  ///
  /// Loss recovery records this instead of a copy of the payload; the bytes are
  /// sliced back out of the connection's crypto send buffer when replayed. It
  /// is never encoded on the wire.
  CryptoRef {
    /// Byte offset in the crypto stream.
    offset: u64,
    /// Payload length.
    len: u64,
  },
  /// Address validation token a client may present on a future connection.
  NewToken {
    /// Opaque token.
    token: Vec<u8>,
  },
  /// Stream bytes at an offset.
  Stream {
    /// Stream identifier.
    id: u64,
    /// Byte offset in the stream.
    offset: u64,
    /// Whether this frame ends the send direction.
    fin: bool,
    /// Application bytes.
    data: Vec<u8>,
  },
  /// Bookkeeping reference to stream bytes kept in the send buffer.
  ///
  /// Loss recovery records this instead of a copy of the payload; the bytes are
  /// sliced back out of [`crate::stream::SendSide::buf`] when the frame is
  /// replayed. It is never encoded on the wire.
  StreamRef {
    /// Stream identifier.
    id: u64,
    /// Byte offset in the stream.
    offset: u64,
    /// Payload length.
    len: u64,
    /// Whether this frame ends the send direction.
    fin: bool,
  },
  /// Connection-level receive window update.
  MaxData(u64),
  /// Stream-level receive window update.
  MaxStreamData {
    /// Stream identifier.
    id: u64,
    /// New absolute limit.
    max: u64,
  },
  /// Stream concurrency window update.
  MaxStreams {
    /// Direction the limit applies to.
    dir: Dir,
    /// New absolute limit.
    max: u64,
  },
  /// The sender is blocked by the connection-level window.
  DataBlocked(u64),
  /// The sender is blocked by a stream-level window.
  StreamDataBlocked {
    /// Stream identifier.
    id: u64,
    /// Limit the sender reached.
    limit: u64,
  },
  /// The sender is blocked by the stream concurrency window.
  StreamsBlocked {
    /// Direction the limit applies to.
    dir: Dir,
    /// Limit the sender reached.
    limit: u64,
  },
  /// Alternative connection ID a peer may route with.
  NewConnectionId {
    /// Sequence number of the ID.
    seq: u64,
    /// Sequence below which IDs are retired.
    retire_prior_to: u64,
    /// Connection ID bytes.
    cid: Vec<u8>,
    /// Stateless reset token bound to the ID.
    reset_token: [u8; 16],
  },
  /// Retires a connection ID previously issued by the peer.
  RetireConnectionId(u64),
  /// Path validation challenge.
  PathChallenge([u8; 8]),
  /// Path validation response.
  PathResponse([u8; 8]),
  /// Connection termination.
  ConnectionClose {
    /// Whether the code is an application error code.
    app: bool,
    /// Error code.
    code: u64,
    /// Frame type that triggered a transport error.
    frame_type: Option<u64>,
    /// Reason phrase.
    reason: String,
  },
  /// The server confirms the handshake is complete.
  HandshakeDone,
}

impl Frame {
  /// Appends the frame to `out`.
  pub fn encode(&self, out: &mut Vec<u8>) {
    match self {
      Self::Padding => out.push(PADDING as u8),
      Self::Ping => out.push(PING as u8),
      Self::Ack { delay, range_li } => {
        debug_assert!(!range_li.is_empty());
        varint::put(out, ACK);
        let first = &range_li[0];
        varint::put(out, first.largest);
        varint::put(out, *delay);
        varint::put(out, range_li.len() as u64 - 1);
        varint::put(out, first.largest - first.smallest);
        let mut prev_smallest = first.smallest;
        for range in &range_li[1..] {
          varint::put(out, prev_smallest - range.largest - 2);
          varint::put(out, range.largest - range.smallest);
          prev_smallest = range.smallest;
        }
      }
      Self::ResetStream {
        id,
        code,
        final_size,
      } => {
        varint::put(out, RESET_STREAM);
        varint::put(out, *id);
        varint::put(out, *code);
        varint::put(out, *final_size);
      }
      Self::StopSending { id, code } => {
        varint::put(out, STOP_SENDING);
        varint::put(out, *id);
        varint::put(out, *code);
      }
      Self::Crypto { offset, data } => {
        varint::put(out, CRYPTO);
        varint::put(out, *offset);
        varint::put(out, data.len() as u64);
        out.extend_from_slice(data);
      }
      Self::NewToken { token } => {
        varint::put(out, NEW_TOKEN);
        varint::put(out, token.len() as u64);
        out.extend_from_slice(token);
      }
      Self::Stream {
        id,
        offset,
        fin,
        data,
      } => encode_stream(out, *id, *offset, *fin, data),
      Self::StreamRef { .. } => debug_assert!(false, "StreamRef is bookkeeping only"),
      Self::CryptoRef { .. } => debug_assert!(false, "CryptoRef is bookkeeping only"),
      Self::MaxData(max) => {
        varint::put(out, MAX_DATA);
        varint::put(out, *max);
      }
      Self::MaxStreamData { id, max } => {
        varint::put(out, MAX_STREAM_DATA);
        varint::put(out, *id);
        varint::put(out, *max);
      }
      Self::MaxStreams { dir, max } => {
        varint::put(
          out,
          match dir {
            Dir::Bidi => MAX_STREAMS_BIDI,
            Dir::Uni => MAX_STREAMS_UNI,
          },
        );
        varint::put(out, *max);
      }
      Self::DataBlocked(limit) => {
        varint::put(out, DATA_BLOCKED);
        varint::put(out, *limit);
      }
      Self::StreamDataBlocked { id, limit } => {
        varint::put(out, STREAM_DATA_BLOCKED);
        varint::put(out, *id);
        varint::put(out, *limit);
      }
      Self::StreamsBlocked { dir, limit } => {
        varint::put(
          out,
          match dir {
            Dir::Bidi => STREAMS_BLOCKED_BIDI,
            Dir::Uni => STREAMS_BLOCKED_UNI,
          },
        );
        varint::put(out, *limit);
      }
      Self::NewConnectionId {
        seq,
        retire_prior_to,
        cid,
        reset_token,
      } => {
        varint::put(out, NEW_CONNECTION_ID);
        varint::put(out, *seq);
        varint::put(out, *retire_prior_to);
        out.push(cid.len() as u8);
        out.extend_from_slice(cid);
        out.extend_from_slice(reset_token);
      }
      Self::RetireConnectionId(seq) => {
        varint::put(out, RETIRE_CONNECTION_ID);
        varint::put(out, *seq);
      }
      Self::PathChallenge(data) => {
        varint::put(out, PATH_CHALLENGE);
        out.extend_from_slice(data);
      }
      Self::PathResponse(data) => {
        varint::put(out, PATH_RESPONSE);
        out.extend_from_slice(data);
      }
      Self::ConnectionClose {
        app,
        code,
        frame_type,
        reason,
      } => {
        varint::put(
          out,
          if *app {
            CONNECTION_CLOSE_APP
          } else {
            CONNECTION_CLOSE
          },
        );
        varint::put(out, *code);
        if !*app {
          varint::put(out, frame_type.unwrap_or(0));
        }
        varint::put(out, reason.len() as u64);
        out.extend_from_slice(reason.as_bytes());
      }
      Self::HandshakeDone => out.push(HANDSHAKE_DONE as u8),
    }
  }

  /// Whether RFC 9000 §12.4 Table 3 allows this frame in Initial or Handshake.
  #[inline]
  pub fn allowed_in_handshake(&self) -> bool {
    match self {
      Self::Padding | Self::Ping | Self::Ack { .. } | Self::Crypto { .. } => true,
      Self::ConnectionClose { app, .. } => !app,
      _ => false,
    }
  }

  /// Whether receiving this frame requires an acknowledgement.
  #[inline]
  pub fn ack_eliciting(&self) -> bool {
    !matches!(
      self,
      Self::Padding | Self::Ack { .. } | Self::ConnectionClose { .. }
    )
  }

  /// Whether the frame carries information that must be retransmitted after a
  /// loss. Pure acknowledgements and probes are reconstructed, not replayed.
  #[inline]
  pub fn retransmittable(&self) -> bool {
    matches!(
      self,
      Self::Crypto { .. }
        | Self::CryptoRef { .. }
        | Self::Stream { .. }
        | Self::StreamRef { .. }
        | Self::ResetStream { .. }
        | Self::StopSending { .. }
        | Self::MaxData(_)
        | Self::MaxStreamData { .. }
        | Self::MaxStreams { .. }
        | Self::DataBlocked(_)
        | Self::StreamDataBlocked { .. }
        | Self::StreamsBlocked { .. }
        | Self::NewConnectionId { .. }
        | Self::RetireConnectionId(_)
        | Self::NewToken { .. }
        | Self::HandshakeDone
    )
  }
}

/// A decoded frame that borrows stream and CRYPTO payload from the packet.
///
/// The receive path uses this so a STREAM byte is copied exactly once, into
/// the reassembly buffer. Every other frame is small enough to own.
pub enum FrameRef<'a> {
  /// TLS handshake bytes borrowed from the packet.
  Crypto { offset: u64, data: &'a [u8] },
  /// Application stream bytes borrowed from the packet.
  Stream {
    id: u64,
    offset: u64,
    fin: bool,
    data: &'a [u8],
  },
  /// A frame whose payload is tiny or already owned by the decoder.
  Owned(Frame),
}

/// Decodes one frame, borrowing CRYPTO and STREAM payloads from `rd`.
pub fn decode_ref<'a>(rd: &mut Reader<'a>) -> Result<FrameRef<'a>> {
  let kind = rd.var()?;
  Ok(match kind {
    CRYPTO => {
      let offset = rd.var()?;
      let len = rd.var_usize()?;
      FrameRef::Crypto {
        offset,
        data: rd.slice(len)?,
      }
    }
    STREAM..=0x0f => {
      let id = rd.var()?;
      let offset = if kind & STREAM_OFF != 0 { rd.var()? } else { 0 };
      let data = if kind & STREAM_LEN != 0 {
        let len = rd.var_usize()?;
        rd.slice(len)?
      } else {
        rd.rest()
      };
      FrameRef::Stream {
        id,
        offset,
        fin: kind & STREAM_FIN != 0,
        data,
      }
    }
    PADDING => {
      rd.skip_padding();
      FrameRef::Owned(Frame::Padding)
    }
    _ => FrameRef::Owned(decode_body(rd, kind)?),
  })
}

/// Decodes the body of a frame whose type has already been read.
fn decode_body(rd: &mut Reader, kind: u64) -> Result<Frame> {
  Ok(match kind {
    PING => Frame::Ping,
    ACK | ACK_ECN => decode_ack(rd, kind == ACK_ECN)?,
    RESET_STREAM => Frame::ResetStream {
      id: rd.var()?,
      code: rd.var()?,
      final_size: rd.var()?,
    },
    STOP_SENDING => Frame::StopSending {
      id: rd.var()?,
      code: rd.var()?,
    },
    NEW_TOKEN => {
      let len = rd.var_usize()?;
      if len == 0 {
        return Err(Error::Protocol("empty NEW_TOKEN"));
      }
      Frame::NewToken {
        token: rd.slice(len)?.to_vec(),
      }
    }
    MAX_DATA => Frame::MaxData(rd.var()?),
    MAX_STREAM_DATA => Frame::MaxStreamData {
      id: rd.var()?,
      max: rd.var()?,
    },
    MAX_STREAMS_BIDI => Frame::MaxStreams {
      dir: Dir::Bidi,
      max: rd.var_at_most(MAX_STREAM_CNT)?,
    },
    MAX_STREAMS_UNI => Frame::MaxStreams {
      dir: Dir::Uni,
      max: rd.var_at_most(MAX_STREAM_CNT)?,
    },
    DATA_BLOCKED => Frame::DataBlocked(rd.var()?),
    STREAM_DATA_BLOCKED => Frame::StreamDataBlocked {
      id: rd.var()?,
      limit: rd.var()?,
    },
    STREAMS_BLOCKED_BIDI => Frame::StreamsBlocked {
      dir: Dir::Bidi,
      limit: rd.var_at_most(MAX_STREAM_CNT)?,
    },
    STREAMS_BLOCKED_UNI => Frame::StreamsBlocked {
      dir: Dir::Uni,
      limit: rd.var_at_most(MAX_STREAM_CNT)?,
    },
    NEW_CONNECTION_ID => {
      let seq = rd.var()?;
      let retire_prior_to = rd.var()?;
      if retire_prior_to > seq {
        return Err(Error::Protocol("retire_prior_to exceeds sequence"));
      }
      let len = rd.u8()? as usize;
      if !(1..=20).contains(&len) {
        return Err(Error::Protocol("connection id length"));
      }
      let cid = rd.slice(len)?.to_vec();
      let mut reset_token = [0_u8; 16];
      reset_token.copy_from_slice(rd.slice(16)?);
      Frame::NewConnectionId {
        seq,
        retire_prior_to,
        cid,
        reset_token,
      }
    }
    RETIRE_CONNECTION_ID => Frame::RetireConnectionId(rd.var()?),
    PATH_CHALLENGE => {
      let mut data = [0_u8; 8];
      data.copy_from_slice(rd.slice(8)?);
      Frame::PathChallenge(data)
    }
    PATH_RESPONSE => {
      let mut data = [0_u8; 8];
      data.copy_from_slice(rd.slice(8)?);
      Frame::PathResponse(data)
    }
    CONNECTION_CLOSE => Frame::ConnectionClose {
      app: false,
      code: rd.var()?,
      frame_type: Some(rd.var()?),
      reason: reason_text(rd)?,
    },
    CONNECTION_CLOSE_APP => Frame::ConnectionClose {
      app: true,
      code: rd.var()?,
      frame_type: None,
      reason: reason_text(rd)?,
    },
    HANDSHAKE_DONE => Frame::HandshakeDone,
    _ => return Err(Error::Protocol("unknown frame type")),
  })
}

/// Appends a length-bearing STREAM frame whose bytes are copied from `data`.
///
/// The send path calls this with a slice of the send buffer, so the payload is
/// never materialised into an intermediate `Vec`.
pub fn encode_stream(out: &mut Vec<u8>, id: u64, offset: u64, fin: bool, data: &[u8]) {
  let kind = STREAM
    | STREAM_LEN
    | if offset > 0 { STREAM_OFF } else { 0 }
    | if fin { STREAM_FIN } else { 0 };
  varint::put(out, kind);
  varint::put(out, id);
  if offset > 0 {
    varint::put(out, offset);
  }
  varint::put(out, data.len() as u64);
  out.extend_from_slice(data);
}

/// Appends a CRYPTO frame whose bytes are copied from `data`.
///
/// The send path calls this with a slice of the crypto send buffer, so the
/// handshake bytes are never materialised into an intermediate `Vec`.
pub fn encode_crypto(out: &mut Vec<u8>, offset: u64, data: &[u8]) {
  varint::put(out, CRYPTO);
  varint::put(out, offset);
  varint::put(out, data.len() as u64);
  out.extend_from_slice(data);
}

/// Decodes an ACK frame body.
fn decode_ack(rd: &mut Reader, ecn: bool) -> Result<Frame> {
  let largest = rd.var()?;
  let delay = rd.var()?;
  let range_cnt = rd.var()?;
  let first_len = rd.var()?;
  if first_len > largest {
    return Err(Error::Protocol("ACK range exceeds largest"));
  }
  let mut range_li = Vec::with_capacity((range_cnt as usize).min(64));
  let mut smallest = largest - first_len;
  range_li.push(AckRange { smallest, largest });
  for _ in 0..range_cnt {
    let gap = rd.var()?;
    let len = rd.var()?;
    // Every range must stay below the previous smallest with at least one
    // unacknowledged packet between them.
    let next_largest = smallest
      .checked_sub(gap + 2)
      .ok_or(Error::Protocol("ACK gap underflow"))?;
    if len > next_largest {
      return Err(Error::Protocol("ACK range exceeds largest"));
    }
    smallest = next_largest - len;
    range_li.push(AckRange {
      smallest,
      largest: next_largest,
    });
  }
  if ecn {
    // The counters are not used, but their wire representation must be
    // consumed so the next frame starts at the right offset.
    rd.var()?;
    rd.var()?;
    rd.var()?;
  }
  Ok(Frame::Ack { delay, range_li })
}

/// Decodes a reason phrase as lossy UTF-8.
fn reason_text(rd: &mut Reader) -> Result<String> {
  let len = rd.var_usize()?;
  let raw = rd.slice(len)?;
  Ok(String::from_utf8_lossy(raw).into_owned())
}
