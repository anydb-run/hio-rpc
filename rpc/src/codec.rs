//! `icode` binary serialization helpers for RPC payloads.

use icode::{Decode, Encode, decode, encode};

use crate::error::{RpcErr, RpcResult};

/// Encodes a typed message into deterministic little-endian `icode` bytes.
pub fn encode_msg<T: Encode>(msg: &T) -> RpcResult<Vec<u8>> {
  Ok(encode(msg))
}

/// Decodes a typed message from deterministic little-endian `icode` bytes.
pub fn decode_msg<T: for<'a> Decode<'a>>(bytes: &[u8]) -> RpcResult<T> {
  decode(bytes).map_err(|e| RpcErr::Codec(e.to_string().into()))
}
