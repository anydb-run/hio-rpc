//! Abstract packet protection traits shared by TLS and plaintext QUIC assemblies.

use crate::error::Result;

/// Outbound packet payload sealing (AEAD tag for TLS, optional checksum or none for plaintext).
pub trait PacketSeal {
  /// Number of integrity/authentication tag bytes appended after the payload.
  fn tag_len(&self) -> usize;

  /// Seals `body` in place using `pn` and `header` as associated data, writing
  /// exactly [`Self::tag_len`] bytes into `tag_out`.
  fn seal_in_place(
    &self,
    pn: u64,
    header: &[u8],
    body: &mut [u8],
    tag_out: &mut [u8],
  ) -> Result<()>;
}

/// Inbound packet payload opening and verification.
pub trait PacketOpen {
  /// Opens `body` in place using `pn` and `header`, returning the plaintext slice.
  fn open_in_place<'a>(&self, pn: u64, header: &[u8], body: &'a mut [u8]) -> Result<&'a [u8]>;
}

/// Header protection mask application and removal.
pub trait HeaderProtect {
  /// Masks the first header byte and packet-number field using `sample`.
  fn protect_in_place(&self, sample: &[u8], first: &mut u8, pn_field: &mut [u8]) -> Result<()>;

  /// Unmasks the first header byte and packet-number field using `sample`.
  fn unprotect_in_place(&self, sample: &[u8], first: &mut u8, pn_field: &mut [u8]) -> Result<()>;
}
