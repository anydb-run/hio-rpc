[![license](https://img.shields.io/badge/license-MulanPSL--2.0-blue.svg)](https://license.coscl.org.cn/MulanPSL2)

[![English](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/en.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/quic/README.md) [![Simplified Chinese](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/zh.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/quic/i18n/zh/README.md)

# hio_quic

hio's single-core QUIC transport layer, built from the protocol bytes up.

It implements RFC 9000 transport, RFC 9001 packet protection, and RFC 9002 loss recovery without its own protocol runtime. An endpoint holds a single UDP socket on one core; a connection is an ordinary datagram-driven state machine, with outgoing packets collected centrally by the endpoint when needed. TLS 1.3 keys are produced via rustls's QUIC interface — initial, handshake, and 1-RTT keys never leave the `rustls-graviola-quic` provider. Above it can carry HTTP/3; below it can interoperate with hot-restart eBPF routing.

## Core Features

- RFC 9000 codec: variable-length integers, transport parameters with duplicate and role validation, ACK ranges, stream frames, flow control, connection IDs, path validation, and close frames.
- Frames and transport parameters are validated per encryption level: the Initial and Handshake spaces accept only PADDING, PING, ACK, CRYPTO, and transport-layer CONNECTION_CLOSE frames; client-only or server-only parameters are rejected.
- RFC 9001 packet format: Initial, 0-RTT, Handshake, and Retry long headers with integrity tag validation; short headers support Key Phase rotation and retain the previous generation's keys; packet number truncation and restoration; header protection and AEAD payload protection.
- Initial keys are derived from the client's destination connection ID and the v1 salt; handshake and application keys are installed via `rustls::quic::KeyChange`; ALPN and transport parameters share the same rustls configuration.
- The client accepts at most one Retry, validates the integrity tag and connection ID, and replays ClientHello with fresh initial keys; version negotiation, fixed-bit, and reserved-bit checks complete the handshake defense.
- RFC 9002 recovery: RTT estimation clamps the peer's reported ACK delay to its declared maximum; packet-threshold and time-threshold loss detection; loss timer and probe timeout with exponential backoff; CUBIC congestion avoidance with a minimum window of two datagrams; token-bucket smooth sending. ECN counts in ACKs are parsed, but this stack does not negotiate ECN.
- Four stream classes share a single `ihash::HashMap`. The receiver reassembles by disjoint intervals and merges adjacent ones; duplicates, overlaps, out-of-order, and fragmented frames all converge into a single ordered byte stream; if the final length is rewritten, the connection is rejected.
- Connection-level and stream-level flow control; `MAX_DATA` and `MAX_STREAM_DATA` are sent automatically after the application consumes bytes; `MAX_STREAMS` is issued in both directions after the peer closes a stream. Streams that have completed in both directions are reclaimed from the stream table.
- The receive path decodes STREAM and CRYPTO payloads by reference, copying into the reassembly buffer only once; the send path encodes directly from application buffers, and loss records retain only stream offsets and lengths; sending and reclamation touch only streams with events, so hot-path cost scales with active streams rather than table size.
- Every stream supports `finish`, `reset`, and `stop_sending`; peer error codes are propagated to the application. `QuicSendStream::stopped` awaits the peer's `STOP_SENDING` when there is no pending data.
- One UDP socket per core: asynchronous batch receive via `UdpRecvBatch`, batch send via `try_send_slice_batch`; when the prefix length to the same destination is uniform, `try_send_gso_vec` is used for combined sends. The send queue maintains FIFO order.
- Sent datagram buffers are reused within the endpoint; the pool has a fixed capacity upper bound and does not linger after a burst subsides.
- The server enforces a 3× amplification limit before verifying the client address; the budget is checked per datagram, and is lifted immediately upon receiving a Handshake packet that proves the address.
- Path migration uses an eight-byte `PATH_CHALLENGE`. Probe datagrams are padded to the minimum Initial length; response frames are not retransmitted; unanswered challenges are cleared after a fixed timeout; on successful new-path validation, congestion and RTT state are reset.
- Unknown connection IDs can trigger stateless resets; the client identifies a reset via the token in the peer's transport parameters and closes the connection.
- Two-phase shutdown via `hio_signal::ShutdownFlag`: new Initial handshakes are no longer accepted, existing connections continue to drain until all are closed or the drain deadline expires, after which the application closes; a generation change in the notification immediately wakes the event loop.
- The eight-byte server connection ID layout is `0x41`, generation, core number, and a random suffix, byte-for-byte consistent with `hio_restart`'s eBPF `SK_REUSEPORT` decoding.

## File Layout

- `src/lib.rs`: module declarations and public re-exports.
- `src/error.rs`: error types and the transport error codes this stack actively emits.
- `src/varint.rs`: RFC 9000 variable-length integers and fixed-width readers.
- `src/dcid.rs`: server connection IDs based on shared hot-restart routing, and client random connection IDs.
- `src/transport.rs`: encoding, decoding, and validation of transport parameters.
- `src/frame.rs`: core frame codec.
- `src/crypto/mod.rs`: initial key derivation, rustls handshake bridging, 1-RTT key rotation, Retry integrity tags, stateless reset tokens, and the random source.
- `src/crypto/suite.rs`: uses the published `rustls-graviola-quic` provider, whose TLS 1.3 suite ships with QUIC packet and header protection.
- `src/packet.rs`: header parsing, packet protection, packet number compression, Key Phase, version negotiation, and Retry encoding.
- `src/recovery.rs`: RTT estimation, loss detection per packet-number space, CUBIC, and smooth sending.
- `src/stream.rs`: stream identifiers, send buffers, receive reassembly, and per-stream flow control.
- `src/conn/mod.rs`: connection state, flow table, flow-control window, path state, and timers.
- `src/conn/recv.rs`: datagram demultiplexing, frame processing, and the receive-side state machine.
- `src/conn/send.rs`: packet-number-space selection and payload packing.
- `src/endpoint.rs`: single-core event loop, connection lookup, and batched or coalesced sending.
- `src/handle.rs`: `QuicConn`, `QuicStream`, `QuicSendStream`, and `QuicRecvStream`.
- `examples/echo.rs`: a server example that accepts connections and echoes bidirectional streams.

## Usage

```rust
// Bind a UDP socket to the current core and create a server endpoint.
let sock = UdpSock::bind(current_net_core(), addr).expect("bind UDP socket");
let endpoint = Rc::new(
  Endpoint::server(
    sock,
    ServerCfg {
      cfg: EndpointCfg::default().with_identity(DcidRoute::new(0, 0)),
      tls: sync::Arc::new(tls),
    },
  )
  .expect("create server endpoint"),
);

// Drive all connections with a single task.
let flag = ShutdownFlag::new();
spawn_local({
  let endpoint = Rc::clone(&endpoint);
  async move {
    let _ = endpoint.run(&flag).await;
  }
});

// After the handshake completes, accept the connection and echo each bidirectional stream.
let conn = endpoint.accept().await.expect("accept connection");
while let Ok(stream) = conn.accept_bidi().await {
  let mut buf = vec![0_u8; 16 * 1024];
  loop {
    let cnt = stream.recv(&mut buf).await.expect("receive");
    if cnt == 0 {
      break;
    }
    stream.send(&buf[..cnt]).await.expect("send");
  }
  stream.finish().expect("finish sending");
}
```

See `examples/echo.rs` for the complete server. Clients create an endpoint using `Endpoint::client` and `ClientCfg`, then call `Endpoint::connect` and use the same stream interface afterward.

## Interface

- `Endpoint::server` and `Endpoint::client` handle binding policies and TLS configuration; `Endpoint::run` drives the event loop; `Endpoint::accept` waits for incoming server connections; `Endpoint::connect` initiates a connection and waits for the handshake; `Endpoint::local_addr` returns the socket address.
- `QuicConn` provides `open_bidi`, `open_uni`, `accept_bidi`, `accept_uni`, `alpn_protocol`, `peer_addr`, `is_established`, `stat`, `reset_token`, `close_reason`, and `close`.
- `QuicStream` provides `send`, `recv`, `finish`, `reset`, `stop_sending`, `stopped`, `split`, `id`, and `conn`. `QuicSendStream` and `QuicRecvStream` are the two halves of a unidirectional stream.
- `ConnStat` reports bytes sent and received, successfully processed datagrams, created streams, and validated paths; `ConnStat::validated` indicates whether the peer has proven its address.

## Hot-restart routing

The server connection ID is eight bytes: `0x41` identifies the hio layout, followed by the generation number, the worker core number, and five random bytes. A 1-RTT short-header packet places this ID at offsets 1 through 8. The `hio_restart` eBPF `SK_REUSEPORT` program therefore reads the tag, generation, and core number at packet offsets 1, 2, and 3, and selects the same socket slot. Packets still in the network during a restart continue to reach the process and core that hold their keys.

## Testing

Tests verify byte-by-byte the Initial packet and Retry integrity tag in Appendix A of RFC 9001, and validate ChaCha20-Poly1305 short-header vectors through the QUIC provider. They also verify the connection ID layout and kernel decoding offsets, covering stream reassembly for overlapping, duplicate, and adjacent frames. The tests also run actual client-server handshakes and ALPN negotiations, including handshakes that pin AES-256-GCM and ChaCha20-Poly1305, transmit multi-stream data exceeding the initial flow-control and stream windows, and validate recovery through a proxy that drops and scrambles datagrams. The tests further cover actual Retry exchanges, CRYPTO receive limits, space rules for frames and transport parameters, path validation with padding probes and timeouts, 1-RTT key rotation
