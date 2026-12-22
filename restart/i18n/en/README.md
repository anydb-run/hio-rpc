# hio_restart

Zero-downtime restart facility for the hio service, independent of the HTTP layer.

The crate owns the `SK_REUSEPORT` dispatcher program, the QUIC DCID generation layout, `SCM_RIGHTS` listener handoff, and `systemd` readiness signaling. The service hands its listening sockets to it, so connections are always accepted during process replacement.

## Core Features

- Construct and validate a `BPF_PROG_TYPE_SK_REUSEPORT` dispatcher on any platform.
- `KernelRouter` on Linux: creates the config map and the dual-generation socket map, loads and attaches the program, flips `active_gen`, and honors `net.ipv4.tcp_migrate_req`.
- Hand off listener file descriptors over a Unix control channel via `SCM_RIGHTS`; the old instance drains only after receiving the ack.
- `SdNotify` reports `READY=1`, `RELOADING=1`, `STOPPING=1`, `STATUS=`, and `MAINPID=` to `systemd`.
- The routing view of `hio_quic_dcid` encodes `(version, generation, core)` in the QUIC destination connection ID; short-header packets therefore return to the socket that holds their key.
- The `test-support` feature exposes the instruction interpreter only in test builds; production builds neither compile the interpreter nor surface its API.

## Usage

```rust
use hio_quic_dcid::DcidRoute;
use hio_restart::{SdNotify, SdState};

let route = DcidRoute::new(1, 3);
assert_eq!(DcidRoute::decode_prefix(&route.encode_prefix()), Some(route));

SdNotify::from_env().notify(SdState::Ready)?;
```

## API

- `DcidRoute`: Provided by `hio_quic_dcid`, this crate also holds the DCID layout constants that the dispatcher links against; its methods are `new`, `encode_prefix`, `decode_prefix`, `sock_index`.
- `BpfInsn` and `BpfProg`: `reuseport_route`, `encode`, `validate`; `simulate` is available only under `test-support`.
- `KernelRouter`: `create`, `from_fd_li`, `set_active_gen`, `set_core_cnt`, `insert_sock`, `remove_sock`, `clear_gen`, `attach`, `fd_li`, `slot_cnt`; `migrate_req_enabled` and `MIGRATE_REQ_HINT` surface the kernel hint.
- `SdNotify`: `from_env`, `at`, `notify`, `main_pid`, `notify_multi`, `status`, `is_enabled`.
- Handoff: `bind_ctrl`, `handoff_listener`, `recv_listener`, `recv_listener_li`, `recv_fd_li`, `send_fd_li`, `send_ack`, `recv_ack`, `encode_ctrl`, `decode_ctrl`.
- `CtrlKind`, `SdState`, and `RestartError`.

## Kernel Path

When `CAP_BPF` and `CAP_NET_ADMIN` are available, each worker core binds with `SO_REUSEPORT`. `KernelRouter` creates the `active_gen` array map and the dual-generation socket map, loads the program, and attaches it to every listening socket. If the kernel rejects the migration-type attach, the loader retries with the legacy value. The new instance populates the idle generation, flips `active_gen`, then signals ready; once draining is complete, `remove_sock` and `clear_gen` clear the old generation.

## Handoff Path

When these capabilities are absent or on other Unix hosts, the old instance sends the listener file descriptor over a Unix control channel via `SCM_RIGHTS`. `bind_ctrl` tightens the control-socket permissions to `0600`. The new instance takes over the descriptor and acks; the old instance then stops accepting and drains in-flight connections.
