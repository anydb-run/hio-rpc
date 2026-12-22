[![crates.io](https://img.shields.io/crates/v/hio_quic_dcid.svg)](https://crates.io/crates/hio_quic_dcid) [![docs.rs](https://img.shields.io/docsrs/hio_quic_dcid)](https://docs.rs/crate/hio_quic_dcid) [![license](https://img.shields.io/badge/license-MulanPSL--2.0-blue.svg)](https://license.coscl.org.cn/MulanPSL2)

[![English](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/en.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/quic_dcid/README.md) [![Simplified Chinese](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/zh.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/quic_dcid/i18n/zh/README.md)

# hio_quic_dcid

Single source of truth for the QUIC Destination Connection ID layout, shared between the userspace protocol stack and the eBPF `SK_REUSEPORT` hot-restart routing.

Server-issued DCIDs carry the generation and worker core that own the connection; the router uses this to send 1-RTT packets back to the correct core. When a hot restart switches generations, packets for old connections are still delivered correctly. The crate defines only wire-format constants, the fixed tag prefix, and the `sock_index` mapping. It has no dependencies, so any layer can use it directly without pulling in a QUIC stack.

## Layout

Eight-byte server DCID:

- Byte 0: high nibble is the fixed magic value `0x4`, low nibble is the layout version `0x1`, combined as `DCID_TAG`.
- Byte 1: generation, value is `0` or `1`.
- Byte 2: worker core number.
- Bytes 3–7: opaque suffix to the router, filled with random values by the QUIC stack to distinguish connections on the same core.

Encoding and decoding only involve the leading three-byte tag prefix. `DcidRoute` is the routing view responsible for encoding and decoding the prefix and computing the index into the two-generation socket array. 1-RTT packets place this prefix after the first byte; callers read it at `SHORT_TAG_OFF`.

## Usage

```rust
use hio_quic_dcid::DcidRoute;

// Encode the server DCID tag prefix.
let route = DcidRoute::new(1, 9);
let prefix = route.encode_prefix();

// Decode the prefix, then map it to a socket slot.
let mut raw = [0_u8; 8];
raw[..prefix.len()].copy_from_slice(&prefix);
let parsed = DcidRoute::decode_prefix(&raw).expect("route");
assert_eq!(parsed, route);
assert_eq!(parsed.sock_index(), 64 + 9);
```

## API

- `DcidRoute`: `new`, `encode_prefix`, `decode_prefix`, `sock_index`.
- `DCID_LEN`, `DCID_MAGIC`, `DCID_VER`, `DCID_TAG`, `SUFFIX_OFF`, `SUFFIX_LEN`: DCID layout constants.
- `GEN_CNT`, `CORE_SLOT_CNT`: number of generations and slots reserved per generation.
- `SHORT_TAG_OFF`, `SHORT_GEN_OFF`, `SHORT_CORE_OFF`, `SHORT_PREFIX_LEN`: prefix positions within a 1-RTT packet.
- `LONG_HEADER_BIT`, `is_long_header`: long-header detection.
