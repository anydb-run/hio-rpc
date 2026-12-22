//! Encryption-free RFC 9000/9002 QUIC transport core for hio.
//!
//! Contains packet framing, variable-length integers, frame codecs, stream
//! reassembly and flow control, transport parameters, CUBIC loss recovery, the
//! fixed-offset [`dcid::Dcid`] routing layout, and abstract [`protect`] traits.
//! Both TLS 1.3 (`hio_quic`) and plaintext (`hio_quic_plain`) assemblies reuse
//! this crate without pulling `rustls` or `graviola-quic` into the core tree.

pub mod dcid;
pub mod error;
pub mod frame;
pub mod packet;
pub mod protect;
pub mod recovery;
pub mod stream;
pub mod transport;
pub mod varint;

/// QUIC version 1 (RFC 9000).
pub const VERSION_1: u32 = 0x0000_0001;

/// Maximum UDP payload size encodable in a two-byte varint length field.
pub const MAX_UDP: usize = varint::MAX_2 as usize;

pub use dcid::Dcid;
pub use error::{Error, Result};
pub use protect::{HeaderProtect, PacketOpen, PacketSeal};
