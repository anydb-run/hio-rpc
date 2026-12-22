//! Destination connection IDs with the fixed-offset hot-restart routing layout.
//!
//! Byte 0 is the magic/version tag `0x41`, byte 1 the generation, byte 2 the
//! owning core, and bytes 3..8 a caller-supplied random suffix. Keeping the
//! layout inside `hio_quic_core` lets both TLS (`hio_quic`) and plaintext
//! (`hio_quic_plain`) assemblies reuse the eBPF `SK_REUSEPORT` router.

pub use hio_quic_dcid::{DCID_LEN, DCID_TAG, DcidRoute, SUFFIX_LEN, SUFFIX_OFF, is_long_header};

/// Smallest datagram a stateless reset can occupy.
pub const STATELESS_RESET_MIN: usize = 21;

/// Server-issued connection ID: a routing prefix plus a random suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Dcid {
  /// Generation and core that own the connection.
  pub route: DcidRoute,
  /// Random anti-correlation suffix.
  pub suffix: [u8; SUFFIX_LEN],
}

impl Dcid {
  /// Constructs a DCID from an explicit routing prefix and caller-supplied random suffix.
  #[inline]
  pub const fn from_suffix(route: DcidRoute, suffix: [u8; SUFFIX_LEN]) -> Self {
    Self { route, suffix }
  }

  /// Encodes the fixed eight-byte wire form.
  #[inline]
  pub fn encode(self) -> [u8; DCID_LEN] {
    let mut out = [0_u8; DCID_LEN];
    out[..SUFFIX_OFF].copy_from_slice(&self.route.encode_prefix());
    out[SUFFIX_OFF..].copy_from_slice(&self.suffix);
    out
  }
}
