//! QUIC destination connection ID layout shared by the userspace stack and the
//! kernel routing program.
//!
//! A server-issued DCID carries the generation and worker core that own the
//! connection, so an eBPF `SK_REUSEPORT` program can steer a 1-RTT packet back
//! to the same core even while a restart switches the active generation. The
//! layout is deliberately tiny and fixed:
//!
//! | byte | meaning |
//! |------|---------|
//! | 0 | magic nibble `0x4` and version `0x1` |
//! | 1 | generation id (`0` or `1`) |
//! | 2 | worker core id |
//! | 3..8 | routing-independent suffix |
//!
//! The suffix is opaque here: the QUIC stack fills it with a random value that
//! keeps two connections on one core distinct, while the routing program never
//! reads it. The encoding is platform independent so the mapping can be unit
//! tested on macOS and reused by the Linux loader unchanged.

/// Length of a server-issued DCID in bytes.
pub const DCID_LEN: usize = 8;

/// High nibble of byte 0, identifying a DCID minted by hio.
pub const DCID_MAGIC: u8 = 0x4;

/// Low nibble of byte 0, the current DCID layout version.
pub const DCID_VER: u8 = 0x1;

/// Combined magic and version byte.
pub const DCID_TAG: u8 = (DCID_MAGIC << 4) | DCID_VER;

/// Number of generations a restart rotates between.
pub const GEN_CNT: u8 = 2;

/// Slots reserved per generation in the socket array.
///
/// It is a power of two so the routing program scales a generation by a shift
/// instead of a multiply.
pub const CORE_SLOT_CNT: u32 = 64;

/// Offset of the opaque suffix inside a server DCID.
pub const SUFFIX_OFF: usize = 3;

/// Length of the opaque suffix.
pub const SUFFIX_LEN: usize = DCID_LEN - SUFFIX_OFF;

/// Offset of the magic/version byte inside a 1-RTT packet.
pub const SHORT_TAG_OFF: usize = 1;

/// Offset of the generation byte inside a 1-RTT packet.
pub const SHORT_GEN_OFF: usize = 2;

/// Offset of the core byte inside a 1-RTT packet.
pub const SHORT_CORE_OFF: usize = 3;

/// Bytes a short-header packet needs for the router to read the DCID prefix.
pub const SHORT_PREFIX_LEN: usize = SHORT_CORE_OFF + 1;

/// Bit that marks a QUIC long-header packet.
pub const LONG_HEADER_BIT: u8 = 0x80;

/// Whether a QUIC first byte marks a long-header packet.
#[inline]
pub const fn is_long_header(first: u8) -> bool {
  first & LONG_HEADER_BIT != 0
}

/// Generation and core encoded in a server-issued DCID.
///
/// This is the routing view: the stack may keep its own suffix beside it, but
/// encode and decode the tag prefix through this type only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DcidRoute {
  /// Generation that owns the connection.
  pub gen_id: u8,
  /// Worker core that owns the connection.
  pub core_id: u8,
}

impl DcidRoute {
  /// Builds the routing view for `gen_id` on `core_id`.
  #[inline]
  pub const fn new(gen_id: u8, core_id: u8) -> Self {
    Self { gen_id, core_id }
  }

  /// Encodes the three-byte tag prefix.
  #[inline]
  pub const fn encode_prefix(self) -> [u8; SUFFIX_OFF] {
    [DCID_TAG, self.gen_id, self.core_id]
  }

  /// Decodes a tag prefix, rejecting a wrong magic or an out-of-range slot.
  #[inline]
  pub fn decode_prefix(buf: &[u8]) -> Option<Self> {
    if buf.len() < SUFFIX_OFF || buf[0] != DCID_TAG {
      return None;
    }
    let gen_id = buf[SHORT_GEN_OFF - SHORT_TAG_OFF];
    let core_id = buf[SHORT_CORE_OFF - SHORT_TAG_OFF];
    if gen_id >= GEN_CNT || (core_id as u32) >= CORE_SLOT_CNT {
      return None;
    }
    Some(Self { gen_id, core_id })
  }

  /// Index of this connection's socket in the dual-generation socket array.
  ///
  /// The routing program scales a generation by the fixed [`CORE_SLOT_CNT`]
  /// stride with a shift, so the index keeps the same stride and does not
  /// follow the live core count.
  #[inline]
  pub const fn sock_index(self) -> u32 {
    self.gen_id as u32 * CORE_SLOT_CNT + self.core_id as u32
  }
}
