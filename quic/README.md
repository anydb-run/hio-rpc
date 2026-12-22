[![license](https://img.shields.io/badge/license-MulanPSL--2.0-blue.svg)](https://license.coscl.org.cn/MulanPSL2)

[![English](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/en.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/quic/README.md) [![简体中文](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/zh.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/quic/i18n/zh/README.md)

# hio_quic

QUIC transport for hio, written from scratch on the thread-per-core runtime.

The crate implements RFC 9000 transport, RFC 9001 packet protection and RFC 9002 loss recovery without a protocol runtime of its own. One endpoint owns one UDP socket on one core; a connection is a plain state machine fed by datagrams and drained for packets. TLS 1.3 keys come from rustls through the QUIC API, so Initial, Handshake and 1-RTT secrets never leave the `rustls-graviola-quic` provider. The same design serves HTTP/3 above it and the hot-restart routing below it.

- [Features](#features)
- [File layout](#file-layout)
- [Usage](#usage)
- [Interfaces](#interfaces)
- [Hot-restart routing](#hot-restart-routing)
- [Testing](#testing)

## Features

- RFC 9000 framing: variable-length integers, transport parameters with duplicate and role checks, acknowledgement ranges, stream, flow-control, connection-ID, path-validation and close frames.
- Frame and transport-parameter validation follows the encryption level: Initial and Handshake spaces accept only padding, ping, acknowledgement, crypto and a transport close, and client-only or server-only parameters are rejected.
- RFC 9001 packet formats: long headers for Initial, 0-RTT, Handshake and Retry with integrity tag verification, short headers with Key Phase rotation and a retained previous-generation key, packet-number truncation and reconstruction, header protection and AEAD payload protection.
- Initial keys derived from the client's destination connection ID with the v1 salt; handshake and application keys installed from `rustls::quic::KeyChange`; ALPN negotiated through the same rustls configuration.
- A client accepts one Retry, verifies its integrity tag and connection IDs, and replays the ClientHello under fresh Initial keys. Version Negotiation and fixed-bit and reserved-bit checks complete the handshake guards.
- RFC 9002 recovery: RTT estimation with the reported ACK delay clamped to the peer's maximum, packet and time threshold loss detection, a loss timer and probe timeout with exponential backoff, CUBIC congestion avoidance with a minimum window of two datagrams, and a token-bucket pacer. Acknowledgement ECN counts are parsed but the stack does not negotiate ECN.
- Four stream kinds with a single `ihash::HashMap`. Receive data is reassembled from disjoint ranges and adjacent ranges are merged, so duplicate, overlapping, out-of-order and fragmented frames collapse into one ordered byte stream; a changed final size is rejected.
- Connection-level and stream-level flow control, automatic `MAX_DATA` and `MAX_STREAM_DATA` updates as the application consumes bytes, and `MAX_STREAMS` grants in both directions as peer streams retire. Streams that finish in both directions are reclaimed from the table.
- Receive frames borrow STREAM and CRYPTO payloads and copy each byte once into the reassembly buffer; the send path encodes straight from the application buffer and loss records keep only stream offsets and lengths; send and reclaim bookkeeping touch only streams with events, so hot-path cost tracks active streams rather than table size.
- `finish`, `reset` and `stop_sending` on every stream, with the peer error code surfaced to the application. `QuicSendStream::stopped` waits for a peer `STOP_SENDING` while no chunk is in flight.
- One UDP socket per core: an asynchronous receive pump over `UdpRecvBatch`, batch send through `try_send_slice_batch`, and coalesced send through `try_send_gso_vec` while a same-destination prefix shares one size. The send queue keeps FIFO order.
- Three-times anti-amplification for a server before the client's address is validated; the budget is checked per datagram and lifted as soon as a Handshake packet proves the address.
- Path migration with an eight-byte `PATH_CHALLENGE`. Probe datagrams are padded to the minimum Initial size, the response is not retransmitted, an unanswered challenge is abandoned after the fixed timeout, and a validated path resets congestion and RTT state.
- Stateless reset generation for unknown connection IDs and detection on the client from the peer's transport parameter token.
- Two-phase shutdown through `hio_signal::ShutdownFlag`: new Initial packets stop creating connections, established connections continue until they close or the drain deadline forces an application close, and the loop wakes immediately through its notification generation.
- Eight-byte server connection IDs laid out as `0x41`, generation, core and a random suffix, byte-compatible with the eBPF `SK_REUSEPORT` decoder of `hio_restart`.

## File layout

- `src/lib.rs`: module declarations and the public re-exports.
- `src/error.rs`: the error vocabulary and the transport error codes the stack raises.
- `src/varint.rs`: RFC 9000 variable-length integers and the fixed-width reader.
- `src/dcid.rs`: the server connection ID built on the shared hot-restart route, and the random client connection ID.
- `src/transport.rs`: transport parameter encoding, decoding and validation.
- `src/frame.rs`: every core frame codec.
- `src/crypto/mod.rs`: Initial key derivation, the rustls handshake bridge, 1-RTT key updates, Retry integrity tags, stateless reset tokens and the random source.
- `src/crypto/suite.rs`: selects the published `rustls-graviola-quic` provider, whose TLS 1.3 suites carry QUIC packet and header protection.
- `src/packet.rs`: header parsing, packet protection, packet-number compression, Key Phase, Version Negotiation and Retry encoding.
- `src/recovery.rs`: RTT estimation, per-space loss detection, CUBIC and pacing.
- `src/stream.rs`: stream identifiers, send buffers, receive reassembly and per-stream flow control.
- `src/conn/mod.rs`: connection state, stream table, flow-control windows, path state and timers.
- `src/conn/recv.rs`: datagram demultiplexing, frame dispatch and the receive-side state machine.
- `src/conn/send.rs`: packet space selection and payload packing.
- `src/endpoint.rs`: the per-core event loop, connection lookup and batch or coalesced sends.
- `src/handle.rs`: `QuicConn`, `QuicStream`, `QuicSendStream` and `QuicRecvStream`.
- `examples/echo.rs`: a server that accepts connections and echoes bidirectional streams.

## Usage

```rust
// Bind one UDP socket on the current core and start a server endpoint.
let sock = UdpSock::bind(current_net_core(), addr).expect("bind UDP socket");
let endpoint = Rc::new(
  Endpoint::server(
    sock,
    ServerCfg {
      cfg: EndpointCfg::default().with_identity(DcidRoute::new(0, 0)),
      tls: sync::Arc::new(tls),
    },
  )
  .expect("server endpoint"),
);

// Drive every connection from one task.
let flag = ShutdownFlag::new();
spawn_local({
  let endpoint = Rc::clone(&endpoint);
  async move {
    let _ = endpoint.run(&flag).await;
  }
});

// Accept a connection after its handshake and echo each bidirectional stream.
let conn = endpoint.accept().await.expect("accept");
while let Ok(stream) = conn.accept_bidi().await {
  let mut buf = vec![0_u8; 16 * 1024];
  loop {
    let cnt = stream.recv(&mut buf).await.expect("recv");
    if cnt == 0 {
      break;
    }
    stream.send(&buf[..cnt]).await.expect("send");
  }
  stream.finish().expect("finish");
}
```

The complete server is `examples/echo.rs`. A client calls `Endpoint::client` with a `ClientCfg`, `Endpoint::connect`, and then uses the same stream methods.

## Interfaces

- `Endpoint::server` and `Endpoint::client` bind the policy and TLS configuration; `Endpoint::run` drives the loop; `Endpoint::accept` waits for a server connection; `Endpoint::connect` dials and waits for the handshake; `Endpoint::local_addr` reports the socket address.
- `QuicConn` exposes `open_bidi`, `open_uni`, `accept_bidi`, `accept_uni`, `alpn_protocol`, `peer_addr`, `is_established`, `stat`, `reset_token`, `close_reason` and `close`.
- `QuicStream` exposes `send`, `recv`, `finish`, `reset`, `stop_sending`, `stopped`, `split`, `id` and `conn`. `QuicSendStream` and `QuicRecvStream` are the unidirectional halves.
- `ConnStat` reports received and sent bytes, successful datagrams, streams created and validated paths; `ConnStat::validated` tells whether the peer proved its address.

## Hot-restart routing

A server connection ID is eight bytes: `0x41` marks the hio layout, the next byte is the generation, the next is the worker core, and the last five are random. A 1-RTT short-header packet carries that ID at offsets 1 to 8, so the eBPF `SK_REUSEPORT` program of `hio_restart` reads the tag, generation and core at packet offsets 1, 2 and 3 and selects the same socket slot. During a restart, packets already in flight keep reaching the process and core that own their keys.

## Testing

The suite checks the RFC 9001 Appendix A Initial packets, the Retry integrity tag and, through the QUIC provider, the ChaCha20-Poly1305 short-header vector byte for byte; it also covers the connection ID layout against the kernel decoder offsets and stream reassembly with overlapping, duplicate and adjacent frames. It runs a real client and server handshake with ALPN, including handshakes pinned to AES-256-GCM and ChaCha20-Poly1305, multi-stream transfers beyond the initial flow-control and stream windows, and a lossy reordering proxy. It also covers a real Retry exchange, the crypto receive bound, frame and parameter space rules, path validation with its padded probe and timeout, a 1-RTT key update, send-stream stop notification, reset and stop propagation, stateless reset, and shutdown draining.
