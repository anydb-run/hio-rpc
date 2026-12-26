//! Per-core `!Send` multiplexed RPC over [`hio_quic_plain`], [`RpcConn`], and [`icode`].
//!
//! Replaces gRPC/HTTP2/Protobuf on trusted datacenter networks with compact
//! little-endian frame headers (v2), relative monotonic timeout budgets,
//! cooperative cancellation, bounded admission control, optional idempotency
//! keys, deterministic `icode` payloads, one QUIC bidirectional stream per
//! RPC invocation, and plane-isolated multi-path ECF/BLEST scheduling.

mod client;
mod codec;
mod conn;
mod ctx;
mod error;
mod frame;
mod idem;
mod mpath;
mod server;

pub use client::{CallOpts, ConnRpcClient, RetryPolicy, RpcClient};
pub use codec::{decode_msg, encode_msg};
pub use conn::{RpcConn, RpcStream};
pub use ctx::{CallBudget, CallCtx};
pub use error::{ERR_CANCELED, ERR_DEADLINE_EXCEEDED, ERR_OVERLOADED, RpcErr, RpcResult};
pub use frame::{
  FRAME_VER, MsgKind, RpcFrame, RpcFrameHead, read_frame, read_frame_limited, read_rpc_frame,
  read_rpc_frame_head, read_rpc_frame_limited, write_frame, write_rpc_frame,
};
pub use hio_ctrl::ExpBackoff;
pub use hio_sync::{AbortFut, AbortSource, AbortToken};
pub use idem::{
  DEFAULT_IDEM_CAP, DEFAULT_IDEM_TTL, IDEM_DONE_ERR, IDEM_DONE_OK, IDEM_IN_FLIGHT, IDEM_UNKNOWN,
  IdemBegin, IdemGuard, IdemOutcome, IdemQueryStatus, IdemState, IdemTable, IdemWait,
};
pub use mpath::{
  CallPlan, EcfBlestPathSelector, MAX_PATHS, MultiPathCfg, MultiPathRpcClient, NetClass, PathMeta,
  PathSelector, PathSlotView, PathState, Plane, PlaneMask, SchedMode,
};
pub use server::{RpcHandler, RpcServer, RpcSetServer, ServerLimits, ServerMetrics, send_err};
