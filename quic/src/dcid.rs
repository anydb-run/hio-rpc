//! Destination connection ID generation over the shared `hio_quic_core::dcid` layout.

use graviola_quic::random;
#[cfg(any(test, feature = "test-support"))]
pub use hio_quic_core::dcid::SUFFIX_OFF;
pub use hio_quic_core::dcid::{
  DCID_LEN, DCID_TAG, Dcid, DcidRoute, STATELESS_RESET_MIN, SUFFIX_LEN, is_long_header,
};

use crate::error::{Error, Result};

/// Builds a DCID with a fresh cryptographic suffix.
pub fn generate(route: DcidRoute) -> Result<Dcid> {
  let mut suffix = [0_u8; SUFFIX_LEN];
  fill_random(&mut suffix)?;
  Ok(Dcid::from_suffix(route, suffix))
}

/// Fills `out` from the operating-system CSPRNG.
pub fn fill_random(out: &mut [u8]) -> Result<()> {
  random::fill(out).map_err(|_| Error::Protocol("system random source failed"))
}

/// Returns a fresh random connection ID of `len` bytes.
pub fn random_cid(len: usize) -> Result<Vec<u8>> {
  let mut cid = vec![0_u8; len];
  fill_random(&mut cid)?;
  // A client connection ID must not accidentally resemble a server tag.
  if len == DCID_LEN && cid[0] == DCID_TAG {
    cid[0] ^= 0x80;
  }
  Ok(cid)
}
