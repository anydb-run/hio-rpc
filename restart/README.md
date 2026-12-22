[![license](https://img.shields.io/badge/license-MulanPSL--2.0-blue.svg)](https://license.coscl.org.cn/MulanPSL2)

[![English](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/en.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/restart/README.md) [![简体中文](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/zh.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/restart/i18n/zh/README.md)

# hio_restart

Zero-downtime listener restart for hio services, independent of the HTTP layer.

The crate owns the `SK_REUSEPORT` routing program, the QUIC DCID generation layout, `SCM_RIGHTS` listener handover and `systemd` readiness reports. A server hands it a listener; it keeps that listener serving across a process replacement.

- [Features](#features)
- [Usage](#usage)
- [Interfaces](#interfaces)
- [Kernel path](#kernel-path)
- [Handover path](#handover-path)

## Features

- A platform-independent builder and validator for the `BPF_PROG_TYPE_SK_REUSEPORT` routing program.
- `KernelRouter` on Linux: creates the configuration and dual-generation socket maps, loads and attaches the program, flips `active_gen`, and follows `net.ipv4.tcp_migrate_req`.
- `SCM_RIGHTS` handover of listening descriptors over a Unix control channel, with an acknowledgement before the old instance drains.
- `SdNotify` reports `READY=1`, `RELOADING=1`, `STOPPING=1`, `STATUS=` and `MAINPID=` to `systemd`.
- The `hio_quic_dcid` routing view encodes `(version, generation, core)` in a QUIC destination connection id, so short-header packets reach the socket that owns their keys.
- The `test-support` feature exposes the instruction interpreter used by the routing tests; production builds compile neither the interpreter nor its API.

## Usage

```rust
use hio_quic_dcid::DcidRoute;
use hio_restart::{SdNotify, SdState};

let route = DcidRoute::new(1, 3);
assert_eq!(DcidRoute::decode_prefix(&route.encode_prefix()), Some(route));

SdNotify::from_env().notify(SdState::Ready)?;
```

## Interfaces

- `DcidRoute`: provided by `hio_quic_dcid`, which also holds the DCID layout constants the routing program links against; `new`, `encode_prefix`, `decode_prefix`, `sock_index`.
- `BpfInsn` and `BpfProg`: `reuseport_route`, `encode`, `validate`; `simulate` is available only with `test-support`.
- `KernelRouter`: `create`, `from_fd_li`, `set_active_gen`, `set_core_cnt`, `insert_sock`, `remove_sock`, `clear_gen`, `attach`, `fd_li`, `slot_cnt`; `migrate_req_enabled` and `MIGRATE_REQ_HINT` expose the kernel hint.
- `SdNotify`: `from_env`, `at`, `notify`, `main_pid`, `notify_multi`, `status`, `is_enabled`.
- Handover: `bind_ctrl`, `handoff_listener`, `recv_listener`, `recv_listener_li`, `recv_fd_li`, `send_fd_li`, `send_ack`, `recv_ack`, `encode_ctrl`, `decode_ctrl`.
- `CtrlKind`, `SdState` and `RestartError`.

## Kernel path

With `CAP_BPF` and `CAP_NET_ADMIN`, each worker binds with `SO_REUSEPORT`. `KernelRouter` creates an `active_gen` array map and a dual-generation socket array, loads the program and attaches it to every listener. If a kernel rejects the migrate-aware attach type, the loader retries with the legacy value. The new instance fills the idle generation, flips `active_gen`, then reports readiness. `remove_sock` and `clear_gen` empty the drained generation again.

## Handover path

Without those capabilities, or on other Unix hosts, the old instance sends its listening descriptors over a Unix control channel with `SCM_RIGHTS`. `bind_ctrl` narrows the control socket to `0600`. The new instance adopts the descriptors, acknowledges, and the old instance stops accepting and drains its in-flight connections.
