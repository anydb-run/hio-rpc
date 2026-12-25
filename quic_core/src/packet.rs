//! RFC 9000 §17 packet formats and RFC 9001 packet protection.
//!
//! Long headers carry the version, both connection IDs and a length that makes
//! coalescing possible; short headers carry only the destination connection ID
//! and rely on the receiver knowing its length. Header protection is removed
//! before the packet number is reconstructed, then the payload is decrypted in
//! place, so a receive path can reuse one scratch buffer for every packet.
//!
//! A short header also carries the Key Phase bit, which selects the current or
//! previous 1-RTT key generation. Callers that support key updates try the
//! current and previous keys, then derive the next generation in `crypto`.

use crate::{
  VERSION_1,
  error::{Error, Result},
  protect::{HeaderProtect, PacketOpen, PacketSeal},
  varint::{self, Reader},
};

/// Number of packet-number spaces a connection tracks.
pub const SPACE_CNT: usize = 3;

/// Packet number space index of Initial packets.
pub const SPACE_INITIAL: usize = 0;

/// Packet number space index of Handshake packets.
pub const SPACE_HANDSHAKE: usize = 1;

/// Packet number space index of 0-RTT and 1-RTT packets.
pub const SPACE_DATA: usize = 2;

/// Largest header protection sample.
pub const SAMPLE_LEN: usize = 16;

/// Bytes a packet needs after the packet number field before protection.
const SAMPLE_OFF: usize = 4;

/// Smallest Initial datagram a client or server sends.
pub const MIN_INITIAL_DATAGRAM: usize = 1200;

/// Frame payload that keeps a header-protection sample available.
pub const MIN_PAYLOAD: usize = 4;

/// Key Phase bit of a short header (RFC 9001 §6).
pub const KEY_PHASE_BIT: u8 = 0x04;

/// Reserved bits of a long header that must be zero after protection removal.
const LONG_RESERVED: u8 = 0x0c;

/// Reserved bits of a short header that must be zero after protection removal.
const SHORT_RESERVED: u8 = 0x18;

/// Fixed bit every packet except Version Negotiation must set.
const FIXED_BIT: u8 = 0x40;

/// Largest connection ID a packet may carry.
pub const MAX_CID_LEN: usize = 20;

/// Kind of packet found at the start of a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketKind {
  /// Initial packet.
  Initial,
  /// 0-RTT packet.
  ZeroRtt,
  /// Handshake packet.
  Handshake,
  /// Retry packet.
  Retry,
  /// Version negotiation packet.
  VersionNegotiation,
  /// 1-RTT short-header packet.
  Short,
}

impl PacketKind {
  /// Packet number space the kind belongs to, if it carries protected frames.
  #[inline]
  pub const fn space(self) -> Option<usize> {
    match self {
      Self::Initial => Some(SPACE_INITIAL),
      Self::Handshake => Some(SPACE_HANDSHAKE),
      Self::ZeroRtt | Self::Short => Some(SPACE_DATA),
      Self::Retry | Self::VersionNegotiation => None,
    }
  }

  /// Whether the packet uses a long header.
  #[inline]
  pub const fn is_long(self) -> bool {
    !matches!(self, Self::Short)
  }
}

/// Location of every field of one packet inside its datagram.
#[derive(Debug, Clone, Copy)]
pub struct PacketMeta {
  /// Packet kind.
  pub kind: PacketKind,
  /// Version field of a long-header packet; zero for short headers.
  pub version: u32,
  /// Offset of the first byte of this packet.
  pub start: usize,
  /// Start of the destination connection ID.
  pub dcid_off: usize,
  /// Destination connection ID length.
  pub dcid_len: usize,
  /// Start of the source connection ID.
  pub scid_off: usize,
  /// Source connection ID length.
  pub scid_len: usize,
  /// Start of an Initial or Retry token.
  pub token_off: usize,
  /// Token length.
  pub token_len: usize,
  /// Offset of the packet number field.
  pub pn_off: usize,
  /// Offset one past the last byte of this packet.
  pub end: usize,
}

impl PacketMeta {
  /// Rebases every offset after the packet was copied out of a coalesced
  /// datagram into a slice starting at the packet.
  #[inline]
  pub fn rebase(&mut self, off: usize) {
    self.start -= off;
    self.dcid_off -= off;
    self.scid_off -= off;
    self.token_off -= off;
    self.pn_off -= off;
    self.end -= off;
  }

  /// Destination connection ID bytes.
  #[inline]
  pub fn dcid<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
    &buf[self.dcid_off..self.dcid_off + self.dcid_len]
  }

  /// Source connection ID bytes.
  #[inline]
  pub fn scid<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
    &buf[self.scid_off..self.scid_off + self.scid_len]
  }

  /// Token bytes.
  #[inline]
  pub fn token<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
    &buf[self.token_off..self.token_off + self.token_len]
  }
}

/// Parses the header of the packet starting at `off`.
///
/// `short_dcid_len` is the length of connection IDs this endpoint issues; a
/// short header carries no length of its own, so the caller supplies it from
/// the connection it is trying to demultiplex.
pub fn parse(buf: &[u8], off: usize, short_dcid_len: usize) -> Result<PacketMeta> {
  let first = *buf.get(off).ok_or(Error::Short)?;
  let mut rd = Reader::new(&buf[off..]);
  let _ = rd.u8()?;
  if first & 0x80 == 0 {
    if first & FIXED_BIT == 0 {
      return Err(Error::Protocol("fixed bit clear"));
    }
    if short_dcid_len > MAX_CID_LEN {
      return Err(Error::Protocol("connection id too long"));
    }
    let dcid_off = off + 1;
    let pn_off = dcid_off + short_dcid_len;
    if pn_off + SAMPLE_OFF + SAMPLE_LEN > buf.len() {
      return Err(Error::Short);
    }
    return Ok(PacketMeta {
      kind: PacketKind::Short,
      version: 0,
      start: off,
      dcid_off,
      dcid_len: short_dcid_len,
      // A short header has no source CID or token. Keep their offsets at the
      // packet start so every field stays an absolute datagram offset and
      // `rebase` only ever subtracts a value that was added here.
      scid_off: off,
      scid_len: 0,
      token_off: off,
      token_len: 0,
      pn_off,
      end: buf.len(),
    });
  }
  let version = rd.u32()?;
  if version != 0 && first & FIXED_BIT == 0 {
    return Err(Error::Protocol("fixed bit clear"));
  }
  let dcid_len = rd.u8()? as usize;
  if dcid_len > MAX_CID_LEN {
    return Err(Error::Protocol("destination connection id too long"));
  }
  let dcid_off = off + rd.pos();
  rd.skip(dcid_len)?;
  let scid_len = rd.u8()? as usize;
  if scid_len > MAX_CID_LEN {
    return Err(Error::Protocol("source connection id too long"));
  }
  let scid_off = off + rd.pos();
  rd.skip(scid_len)?;
  if version == 0 {
    return Ok(PacketMeta {
      kind: PacketKind::VersionNegotiation,
      version,
      start: off,
      dcid_off,
      dcid_len,
      scid_off,
      scid_len,
      token_off: off,
      token_len: 0,
      pn_off: off + rd.pos(),
      end: off + rd.pos(),
    });
  }
  let kind = match (first >> 4) & 0x3 {
    0 => PacketKind::Initial,
    1 => PacketKind::ZeroRtt,
    2 => PacketKind::Handshake,
    _ => PacketKind::Retry,
  };
  if kind == PacketKind::Retry {
    // The last 16 bytes are the integrity tag and the bytes before them the
    // token; a Retry cannot be coalesced, so it ends with the datagram.
    if rd.remaining() < 16 {
      return Err(Error::Short);
    }
    let token_off = off + rd.pos();
    let token_len = rd.remaining() - 16;
    return Ok(PacketMeta {
      kind,
      version,
      start: off,
      dcid_off,
      dcid_len,
      scid_off,
      scid_len,
      token_off,
      token_len,
      pn_off: token_off + token_len,
      end: token_off + token_len + 16,
    });
  }
  let token_off;
  let token_len;
  if kind == PacketKind::Initial {
    let len = rd.var_usize()?;
    token_off = off + rd.pos();
    rd.skip(len)?;
    token_len = len;
  } else {
    token_off = rd.pos() + off;
    token_len = 0;
  }
  let payload_len = rd.var_usize()?;
  let pn_off = off + rd.pos();
  let end = pn_off.checked_add(payload_len).ok_or(Error::Short)?;
  if end > buf.len() || end - pn_off < SAMPLE_OFF + SAMPLE_LEN {
    return Err(Error::Short);
  }
  Ok(PacketMeta {
    kind,
    version,
    start: off,
    dcid_off,
    dcid_len,
    scid_off,
    scid_len,
    token_off,
    token_len,
    pn_off,
    end,
  })
}

/// Removes header protection in place and returns the full packet number.
///
/// The reserved bits of the unprotected first byte are checked here, because
/// only the AEAD owner knows which header format the sample belongs to.
pub fn unprotect(
  hp: &dyn HeaderProtect,
  buf: &mut [u8],
  meta: &PacketMeta,
  largest_recv: Option<u64>,
) -> Result<u64> {
  let sample_off = meta.pn_off + SAMPLE_OFF;
  let mut sample = [0_u8; SAMPLE_LEN];
  sample.copy_from_slice(&buf[sample_off..sample_off + SAMPLE_LEN]);
  let field_end = (meta.pn_off + 4).min(meta.end);
  let (first, pn_field) = {
    let (head, rest) = buf.split_at_mut(meta.pn_off);
    let first = head.first_mut().ok_or(Error::Short)?;
    let field = rest
      .get_mut(..field_end - meta.pn_off)
      .ok_or(Error::Short)?;
    (first, field)
  };
  hp.unprotect_in_place(&sample, first, pn_field)?;
  let mask = if meta.kind.is_long() {
    LONG_RESERVED
  } else {
    SHORT_RESERVED
  };
  if buf[0] & mask != 0 {
    return Err(Error::Protocol("reserved bits not zero"));
  }
  let pn_len = (buf[0] & 0x3) as usize + 1;
  let mut truncated = 0_u64;
  for idx in 0..pn_len {
    truncated = (truncated << 8) | u64::from(buf[meta.pn_off + idx]);
  }
  Ok(decode_pn(largest_recv, truncated, pn_len))
}

/// Key Phase carried by an unprotected short header.
#[inline]
pub fn key_phase(first: u8) -> bool {
  first & KEY_PHASE_BIT != 0
}

/// Offset of the first encrypted payload byte after header protection removal.
#[inline]
pub fn payload_off(meta: &PacketMeta, buf: &[u8]) -> usize {
  meta.pn_off + (buf[0] & 0x3) as usize + 1
}

/// Decrypts or opens the payload in place, returning the plaintext slice.
pub fn decrypt<'a>(
  pkt: &dyn PacketOpen,
  buf: &'a mut [u8],
  header_len: usize,
  pn: u64,
) -> Result<&'a [u8]> {
  let (head, tail) = buf.split_at_mut(header_len);
  pkt.open_in_place(pn, head, tail)
}

/// Reconstructs a full packet number from its truncated wire form.
///
/// RFC 9000 Appendix A.3: the candidate nearest the expected value wins.
pub fn decode_pn(largest: Option<u64>, truncated: u64, pn_len: usize) -> u64 {
  let expected = largest.map_or(0, |pn| pn + 1);
  let win = 1_u64 << (pn_len * 8);
  let hwin = win / 2;
  let mask = win - 1;
  let candidate = (expected & !mask) | truncated;
  if candidate + hwin <= expected && candidate < (1_u64 << 62) - win {
    candidate + win
  } else if candidate > expected + hwin && candidate >= win {
    candidate - win
  } else {
    candidate
  }
}

/// Chooses the shortest packet number field a receiver can decode unambiguously.
pub fn pn_len(pn: u64, largest_acked: Option<u64>) -> usize {
  let unacked = match largest_acked {
    Some(acked) => pn.saturating_sub(acked),
    None => pn + 1,
  };
  let need = 2 * unacked;
  if need < 1 << 8 {
    1
  } else if need < 1 << 16 {
    2
  } else if need < 1 << 24 {
    3
  } else {
    4
  }
}

/// Parameters needed to encode one outgoing packet.
pub struct EncodeCfg<'a> {
  /// Packet kind to build.
  pub kind: PacketKind,
  /// Destination connection ID.
  pub dcid: &'a [u8],
  /// Source connection ID.
  pub scid: &'a [u8],
  /// Initial token.
  pub token: &'a [u8],
  /// Packet number to send.
  pub pn: u64,
  /// Packet number field width.
  pub pn_len: usize,
  /// Minimum datagram size to pad the packet to, zero for no padding.
  pub pad_to: usize,
}

/// Builds one protected packet and appends it to `out`.
pub fn encode_with(
  pkt: &dyn PacketSeal,
  hp: &dyn HeaderProtect,
  phase: bool,
  cfg: &EncodeCfg<'_>,
  payload: &[u8],
  out: &mut Vec<u8>,
) -> Result<()> {
  let start = out.len();
  let header_len = header_len(cfg);
  let tag_len = pkt.tag_len();
  // Padding is plaintext inside the protected payload; it must both reach the
  // caller's datagram floor and leave four bytes before the tag so header
  // protection always has a sample.
  let mut pad = 0;
  if cfg.pad_to > 0 {
    let total = header_len + payload.len() + tag_len;
    pad = cfg.pad_to.saturating_sub(total);
  }
  if payload.len() + pad < MIN_PAYLOAD {
    pad = MIN_PAYLOAD - payload.len();
  }
  write_header(cfg, phase, payload.len() + pad, tag_len, out);
  debug_assert_eq!(out.len() - start, header_len);
  out.extend_from_slice(payload);
  out.resize(out.len() + pad, 0);
  let pn_off = start + header_len - cfg.pn_len;
  let tag_start = out.len();
  out.resize(tag_start + tag_len, 0);
  let (head_and_body, tag_out) = out.split_at_mut(tag_start);
  let (head, body) = head_and_body.split_at_mut(start + header_len);
  pkt.seal_in_place(cfg.pn, &head[start..], body, tag_out)?;
  // Header protection needs a sample four bytes past the packet-number field.
  if out.len() < pn_off + SAMPLE_OFF + SAMPLE_LEN {
    return Err(Error::Short);
  }
  let mut sample = [0_u8; SAMPLE_LEN];
  sample.copy_from_slice(&out[pn_off + SAMPLE_OFF..pn_off + SAMPLE_OFF + SAMPLE_LEN]);
  let (head, rest) = out.split_at_mut(pn_off);
  let first = head.get_mut(start).ok_or(Error::Short)?;
  let field = rest.get_mut(..cfg.pn_len).ok_or(Error::Short)?;
  hp.protect_in_place(&sample, first, field)?;
  Ok(())
}

/// Bytes of the unprotected header, including the packet number field.
pub fn header_len(cfg: &EncodeCfg<'_>) -> usize {
  let mut len = 1;
  match cfg.kind {
    PacketKind::Short => len += cfg.dcid.len(),
    _ => {
      len += 4 + 1 + cfg.dcid.len() + 1 + cfg.scid.len();
      if cfg.kind == PacketKind::Initial {
        len += varint::len(cfg.token.len() as u64) + cfg.token.len();
      }
      len += 2;
    }
  }
  len + cfg.pn_len
}

/// Writes an unprotected header.
pub fn write_header(
  cfg: &EncodeCfg<'_>,
  phase: bool,
  payload_len: usize,
  tag_len: usize,
  out: &mut Vec<u8>,
) {
  let pn_bits = (cfg.pn_len - 1) as u8;
  match cfg.kind {
    PacketKind::Short => {
      out.push(FIXED_BIT | (u8::from(phase) * KEY_PHASE_BIT) | pn_bits);
      out.extend_from_slice(cfg.dcid);
    }
    _ => {
      let type_bits = match cfg.kind {
        PacketKind::Initial => 0xc0,
        PacketKind::ZeroRtt => 0xd0,
        PacketKind::Handshake => 0xe0,
        _ => 0xf0,
      };
      out.push(type_bits | pn_bits);
      out.extend_from_slice(&VERSION_1.to_be_bytes());
      out.push(cfg.dcid.len() as u8);
      out.extend_from_slice(cfg.dcid);
      out.push(cfg.scid.len() as u8);
      out.extend_from_slice(cfg.scid);
      if cfg.kind == PacketKind::Initial {
        varint::put(out, cfg.token.len() as u64);
        out.extend_from_slice(cfg.token);
      }
      // The length field is always two bytes so the header size does not depend
      // on the payload size when padding to a datagram boundary.
      varint::put_fixed(out, (cfg.pn_len + payload_len + tag_len) as u64, 2);
    }
  }
  out.extend_from_slice(&cfg.pn.to_be_bytes()[8 - cfg.pn_len..]);
}

/// Builds a Version Negotiation packet answering an unsupported version.
pub fn encode_version_negotiation(dcid: &[u8], scid: &[u8], out: &mut Vec<u8>) {
  out.push(0x80);
  out.extend_from_slice(&0_u32.to_be_bytes());
  out.push(dcid.len() as u8);
  out.extend_from_slice(dcid);
  out.push(scid.len() as u8);
  out.extend_from_slice(scid);
  out.extend_from_slice(&VERSION_1.to_be_bytes());
}

/// Builds a Retry packet with a caller-computed 16-byte integrity tag.
pub fn encode_retry_with(
  dcid: &[u8],
  scid: &[u8],
  token: &[u8],
  tag_fn: impl FnOnce(&[u8]) -> [u8; 16],
  out: &mut Vec<u8>,
) {
  let start = out.len();
  out.push(0xf0);
  out.extend_from_slice(&VERSION_1.to_be_bytes());
  out.push(dcid.len() as u8);
  out.extend_from_slice(dcid);
  out.push(scid.len() as u8);
  out.extend_from_slice(scid);
  out.extend_from_slice(token);
  let tag = tag_fn(&out[start..]);
  out.extend_from_slice(&tag);
}
