//! Plaintext packet protection with optional CRC32C integrity checking.
//!
//! Header protection is a deliberate no-op so 1-RTT short headers expose the
//! `hio_quic_dcid::DcidRoute` prefix verbatim at offsets `1..=3` for the Linux
//! eBPF `SK_REUSEPORT` routing program.

use crc32c_simd::Crc32cHasher;
use hio_quic_core::{
  error::{Error, Result},
  protect::{HeaderProtect, PacketOpen, PacketSeal},
};

/// Integrity check mode for plaintext QUIC packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PlainMode {
  /// No trailer checksum (relies on NIC/UDP checksum only).
  None,
  /// Appends a 4-byte little-endian Castagnoli CRC32C checksum over header + body.
  #[default]
  Crc32c,
}

impl PlainMode {
  /// Trailer tag length in bytes.
  #[inline]
  pub const fn tag_len(self) -> usize {
    match self {
      Self::None => 0,
      Self::Crc32c => 4,
    }
  }
}

/// Zero-encryption packet protector implementing [`hio_quic_core::protect`] traits.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlainProtect {
  /// Configured integrity check mode.
  pub mode: PlainMode,
}

impl PlainProtect {
  /// Creates a plaintext protector for `mode`.
  #[inline]
  pub const fn new(mode: PlainMode) -> Self {
    Self { mode }
  }
}

impl PacketSeal for PlainProtect {
  #[inline]
  fn tag_len(&self) -> usize {
    self.mode.tag_len()
  }

  fn seal_in_place(
    &self,
    _pn: u64,
    header: &[u8],
    body: &mut [u8],
    tag_out: &mut [u8],
  ) -> Result<()> {
    match self.mode {
      PlainMode::None => {
        if !tag_out.is_empty() {
          return Err(Error::Short);
        }
        Ok(())
      }
      PlainMode::Crc32c => {
        if tag_out.len() != 4 {
          return Err(Error::Short);
        }
        tag_out.copy_from_slice(&crc32c_tag(header, body));
        Ok(())
      }
    }
  }
}

impl PacketOpen for PlainProtect {
  fn open_in_place<'a>(&self, _pn: u64, header: &[u8], body: &'a mut [u8]) -> Result<&'a [u8]> {
    match self.mode {
      PlainMode::None => Ok(body),
      PlainMode::Crc32c => {
        if body.len() < 4 {
          return Err(Error::Decrypt);
        }
        let split = body.len() - 4;
        let (payload, tag) = body.split_at(split);
        let expected = crc32c_tag(header, payload);
        if tag != expected {
          return Err(Error::Decrypt);
        }
        Ok(payload)
      }
    }
  }
}

impl HeaderProtect for PlainProtect {
  #[inline]
  fn protect_in_place(&self, _sample: &[u8], _first: &mut u8, _pn_field: &mut [u8]) -> Result<()> {
    Ok(())
  }

  #[inline]
  fn unprotect_in_place(
    &self,
    _sample: &[u8],
    _first: &mut u8,
    _pn_field: &mut [u8],
  ) -> Result<()> {
    Ok(())
  }
}

fn crc32c_tag(header: &[u8], body: &[u8]) -> [u8; 4] {
  let mut h = Crc32cHasher::new();
  h.update(header);
  h.update(body);
  h.finalize().to_le_bytes()
}
