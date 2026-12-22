//! Per-core `!Send` multiplexed RPC over [`hio_quic_plain`] and [`icode`].
//!
//! Replaces gRPC/HTTP2/Protobuf on trusted datacenter networks with compact
//! little-endian frame headers (v2), relative monotonic timeout budgets,
//! cooperative cancellation, bounded admission control, optional idempotency
//! keys, deterministic `icode` payloads, and one QUIC bidirectional stream per
//! RPC invocation (zero head-of-line blocking).

mod client;
mod codec;
mod ctx;
mod error;
mod frame;
mod idem;
mod server;

pub use client::{CallOpts, RetryPolicy, RpcClient};
pub use codec::{decode_msg, encode_msg};
pub use ctx::{CallBudget, CallCtx, CancelFut, CancelHandle, CancelToken};
pub use error::{ERR_CANCELED, ERR_DEADLINE_EXCEEDED, ERR_OVERLOADED, RpcErr, RpcResult};
pub use frame::{FRAME_VER, MsgKind, RpcFrame, read_frame, read_frame_limited, write_frame};
pub use idem::{IdemBegin, IdemGuard, IdemOutcome, IdemState, IdemTable, IdemWait};
pub use server::{RpcHandler, RpcServer, ServerLimits, ServerMetrics, send_err};
