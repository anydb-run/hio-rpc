//! RFC 9000 §16 variable-length integers and the fixed-width reader shared by
//! every frame and transport-parameter decoder.
//!
//! The two high bits of the first byte select the width; the remaining bits
//! carry the value, so the wire length is one, two, four or eight bytes and the
//! largest representable value is `2^62 - 1`.

use crate::error::{Error, Result};

/// Largest value a variable-length integer can carry.
pub const MAX: u64 = (1_u64 << 62) - 1;

/// Largest value a two-byte encoding can carry.
pub const MAX_2: u64 = (1 << 14) - 1;

/// Wire width of `val` in bytes.
#[inline]
pub const fn len(val: u64) -> usize {
  if val < 1 << 6 {
    1
  } else if val < 1 << 14 {
    2
  } else if val < 1 << 30 {
    4
  } else {
    8
  }
}

/// Appends `val` in the shortest encoding.
///
/// Every caller produces values bounded by protocol constants far below
/// [`MAX`]; a larger value is a caller bug, not a value the wire can carry.
#[inline]
pub fn put(out: &mut Vec<u8>, val: u64) {
  let width = len(val);
  let start = out.len();
  out.resize(start + width, 0);
  put_width(&mut out[start..], val, width);
}

/// Appends `val` using exactly `width` bytes, as an ACK delay or a transport
/// parameter sometimes requires a fixed width.
#[inline]
pub fn put_fixed(out: &mut Vec<u8>, val: u64, width: usize) {
  let start = out.len();
  out.resize(start + width, 0);
  put_width(&mut out[start..], val, width);
}

/// Writes `val` in the shortest encoding into the start of `out`, returning the
/// number of bytes written.
///
/// The caller owns a stack buffer, so this prepends a frame head without
/// allocating a vector.
#[inline]
pub fn put_raw(out: &mut [u8], val: u64) -> usize {
  let width = len(val);
  put_width(out, val, width);
  width
}

/// Single encoder behind [`put`] and [`put_fixed`].
#[inline]
fn put_width(out: &mut [u8], val: u64, width: usize) {
  debug_assert!(
    width == 8 || val <= (1_u64 << (width * 7)).wrapping_sub(1),
    "varint value does not fit its width"
  );
  match width {
    1 => out[0] = val as u8,
    2 => out[..2].copy_from_slice(&((val as u16) | 0x4000).to_be_bytes()),
    4 => out[..4].copy_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes()),
    _ => out[..8].copy_from_slice(&(val | 0xc000_0000_0000_0000).to_be_bytes()),
  }
}

/// Bounds-checked reader over one packet or frame body.
pub struct Reader<'a> {
  /// Backing bytes.
  buf: &'a [u8],
  /// Read cursor.
  off: usize,
}

impl<'a> Reader<'a> {
  /// Starts a reader at the beginning of `buf`.
  #[inline]
  pub fn new(buf: &'a [u8]) -> Self {
    Self { buf, off: 0 }
  }

  /// Cursor position.
  #[inline]
  pub fn pos(&self) -> usize {
    self.off
  }

  /// Bytes not read yet.
  #[inline]
  pub fn remaining(&self) -> usize {
    self.buf.len() - self.off
  }

  /// Whether the reader is exhausted.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.off == self.buf.len()
  }

  /// Reads one byte.
  #[inline]
  pub fn u8(&mut self) -> Result<u8> {
    let byte = *self.buf.get(self.off).ok_or(Error::Short)?;
    self.off += 1;
    Ok(byte)
  }

  /// Reads a big-endian `u32`.
  #[inline]
  pub fn u32(&mut self) -> Result<u32> {
    let raw = self.slice(4)?;
    Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
  }

  /// Reads one variable-length integer.
  #[inline]
  pub fn var(&mut self) -> Result<u64> {
    let first = self.u8()?;
    let width = 1 << (first >> 6);
    let mut val = u64::from(first & 0x3f);
    if width > 1 {
      let rest = self.slice(width - 1)?;
      for byte in rest {
        val = (val << 8) | u64::from(*byte);
      }
    }
    Ok(val)
  }

  /// Reads a variable-length integer that must not exceed `max`.
  #[inline]
  pub fn var_at_most(&mut self, max: u64) -> Result<u64> {
    let val = self.var()?;
    if val > max {
      return Err(Error::Protocol("frame value out of range"));
    }
    Ok(val)
  }

  /// Reads a variable-length length field as a byte count.
  ///
  /// The length is compared against the bytes left before the cast, so a value
  /// wider than the pointer or the buffer is rejected instead of truncating.
  #[inline]
  pub fn var_usize(&mut self) -> Result<usize> {
    let len = self.var()?;
    if len > self.remaining() as u64 {
      return Err(Error::Short);
    }
    Ok(len as usize)
  }

  /// Reads exactly `cnt` bytes.
  #[inline]
  pub fn slice(&mut self, cnt: usize) -> Result<&'a [u8]> {
    let end = self.off.checked_add(cnt).ok_or(Error::Short)?;
    let slice = self.buf.get(self.off..end).ok_or(Error::Short)?;
    self.off = end;
    Ok(slice)
  }

  /// Reads the rest of the body.
  #[inline]
  pub fn rest(&mut self) -> &'a [u8] {
    let slice = &self.buf[self.off..];
    self.off = self.buf.len();
    slice
  }

  /// Skips `cnt` bytes.
  #[inline]
  pub fn skip(&mut self, cnt: usize) -> Result<()> {
    self.slice(cnt).map(|_| ())
  }

  /// Advances past the run of zero bytes that follows a PADDING frame type.
  ///
  /// Every zero byte is another PADDING frame, so a whole run collapses into
  /// the single frame the caller already started decoding.
  #[inline]
  pub(crate) fn skip_padding(&mut self) {
    let tail = &self.buf[self.off..];
    self.off += tail
      .iter()
      .position(|&byte| byte != 0)
      .unwrap_or(tail.len());
  }
}
