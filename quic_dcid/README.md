[![crates.io](https://img.shields.io/crates/v/hio_quic_dcid.svg)](https://crates.io/crates/hio_quic_dcid) [![docs.rs](https://img.shields.io/docsrs/hio_quic_dcid)](https://docs.rs/crate/hio_quic_dcid) [![license](https://img.shields.io/badge/license-MulanPSL--2.0-blue.svg)](https://license.coscl.org.cn/MulanPSL2)

[![English](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/en.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/quic_dcid/README.md) [![简体中文](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/zh.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/quic_dcid/i18n/zh/README.md)

# hio_quic_dcid

Single source of truth for the QUIC destination connection ID layout shared by the userspace stack and the eBPF `SK_REUSEPORT` restart router.

A server-issued DCID carries the generation and worker core that own the connection, so the router can steer a 1-RTT packet back to the same core while a restart switches the active generation. The crate defines only the wire constants, the fixed tag prefixes and the `sock_index` mapping; it has no dependencies, so every layer can use it without pulling in the QUIC stack.

- [Layout](#layout)
- [Usage](#usage)
- [Interfaces](#interfaces)

## Layout

An eight-byte server DCID:

- Byte 0: magic `0x4` in the high nibble and layout version `0x1` in the low nibble, combined as `DCID_TAG`.
- Byte 1: generation, `0` or `1`.
- Byte 2: worker core id.
- Bytes 3 to 7: suffix opaque to routing, filled with a random value by the QUIC stack to keep connections on one core distinct.

Only the three-byte tag prefix is encoded and decoded. `DcidRoute` is the routing view: it encodes and decodes the prefix and computes the slot in the dual-generation socket array. A 1-RTT packet carries the prefix right after its first header byte, so a caller reads it at `SHORT_TAG_OFF`.

## Usage

```rust
use hio_quic_dcid::DcidRoute;

// Encode the tag prefix of a server DCID.
let route = DcidRoute::new(1, 9);
let prefix = route.encode_prefix();

// Decode the prefix, then map it to a socket slot.
let mut raw = [0_u8; 8];
raw[..prefix.len()].copy_from_slice(&prefix);
let parsed = DcidRoute::decode_prefix(&raw).expect("route");
assert_eq!(parsed, route);
assert_eq!(parsed.sock_index(), 64 + 9);
```

## Interfaces

- `DcidRoute`: `new`, `encode_prefix`, `decode_prefix`, `sock_index`.
- `DCID_LEN`, `DCID_MAGIC`, `DCID_VER`, `DCID_TAG`, `SUFFIX_OFF`, `SUFFIX_LEN`: the DCID layout constants.
- `GEN_CNT`, `CORE_SLOT_CNT`: generation count and slots reserved per generation.
- `SHORT_TAG_OFF`, `SHORT_GEN_OFF`, `SHORT_CORE_OFF`, `SHORT_PREFIX_LEN`: prefix positions inside a 1-RTT packet.
- `LONG_HEADER_BIT`, `is_long_header`: long-header detection.
