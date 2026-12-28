//! TLS 1.3 packet protection adapter over `hio_quic_core::packet`.

pub use hio_quic_core::packet::{
  EncodeCfg, MAX_CID_LEN, MIN_INITIAL_DATAGRAM, PacketKind, PacketMeta, SPACE_CNT, SPACE_DATA,
  SPACE_HANDSHAKE, SPACE_INITIAL, encode_version_negotiation, header_len, key_phase, parse,
  payload_off, pn_len,
};
#[cfg(any(test, feature = "test-support"))]
pub use hio_quic_core::packet::{KEY_PHASE_BIT, MIN_PAYLOAD, SAMPLE_LEN, decode_pn};
use hio_quic_core::{
  error::{Error as CoreError, Result as CoreResult},
  packet as core_pkt,
  protect::{HeaderProtect, PacketOpen, PacketSeal},
};
use rustls::quic::{HeaderProtectionKey, PacketKey};

#[cfg(any(test, feature = "test-support"))]
use crate::crypto::retry_tag;
use crate::{crypto::PacketKeySet, error::Result};

struct RustlsHp<'a>(&'a dyn HeaderProtectionKey);

impl HeaderProtect for RustlsHp<'_> {
  fn protect_in_place(&self, sample: &[u8], first: &mut u8, pn_field: &mut [u8]) -> CoreResult<()> {
    self
      .0
      .encrypt_in_place(sample, first, pn_field)
      .map_err(|_| CoreError::Decrypt)
  }

  fn unprotect_in_place(
    &self,
    sample: &[u8],
    first: &mut u8,
    pn_field: &mut [u8],
  ) -> CoreResult<()> {
    self
      .0
      .decrypt_in_place(sample, first, pn_field)
      .map_err(|_| CoreError::Decrypt)
  }
}

struct RustlsPkt<'a>(&'a dyn PacketKey);

impl PacketSeal for RustlsPkt<'_> {
  fn tag_len(&self) -> usize {
    self.0.tag_len()
  }

  fn seal_in_place(
    &self,
    pn: u64,
    header: &[u8],
    body: &mut [u8],
    tag_out: &mut [u8],
  ) -> CoreResult<()> {
    let tag = self
      .0
      .encrypt_in_place(pn, header, body)
      .map_err(|_| CoreError::Decrypt)?;
    let bytes = tag.as_ref();
    if tag_out.len() != bytes.len() {
      return Err(CoreError::Short);
    }
    tag_out.copy_from_slice(bytes);
    Ok(())
  }
}

impl PacketOpen for RustlsPkt<'_> {
  fn open_in_place<'a>(&self, pn: u64, header: &[u8], body: &'a mut [u8]) -> CoreResult<&'a [u8]> {
    self
      .0
      .decrypt_in_place(pn, header, body)
      .map_err(|_| CoreError::Decrypt)
  }
}

/// Removes header protection in place and returns the full packet number.
pub fn unprotect(
  hp: &dyn HeaderProtectionKey,
  buf: &mut [u8],
  meta: &PacketMeta,
  largest_recv: Option<u64>,
) -> Result<u64> {
  Ok(core_pkt::unprotect(&RustlsHp(hp), buf, meta, largest_recv)?)
}

/// Decrypts the payload in place, returning the authenticated plaintext slice.
pub fn decrypt<'a>(
  pkt: &dyn PacketKey,
  buf: &'a mut [u8],
  header_len: usize,
  pn: u64,
) -> Result<&'a [u8]> {
  Ok(core_pkt::decrypt(&RustlsPkt(pkt), buf, header_len, pn)?)
}

/// Builds one protected packet and appends it to `out`.
pub fn encode(
  key_set: &PacketKeySet,
  cfg: &EncodeCfg<'_>,
  payload: &[u8],
  out: &mut Vec<u8>,
) -> Result<()> {
  Ok(core_pkt::encode_with(
    &RustlsPkt(key_set.local_pkt.as_ref()),
    &RustlsHp(key_set.local_hp.as_ref()),
    key_set.phase,
    cfg,
    payload,
    out,
  )?)
}

/// Builds a Retry packet with the integrity tag of RFC 9001 §5.8.
#[cfg(any(test, feature = "test-support"))]
pub fn encode_retry(dcid: &[u8], scid: &[u8], orig_dcid: &[u8], token: &[u8], out: &mut Vec<u8>) {
  core_pkt::encode_retry_with(
    dcid,
    scid,
    token,
    |prefix| retry_tag(orig_dcid, prefix),
    out,
  );
}
