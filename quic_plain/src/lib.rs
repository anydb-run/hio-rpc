//! Encryption-free plaintext QUIC transport over [`hio_quic_core`].
//!
//! Eliminates TLS handshake and AEAD overhead for trusted datacenter networks
//! while keeping the exact `hio_quic_dcid` short-header byte offsets consumed
//! by `hio_restart`'s Linux eBPF `SK_REUSEPORT` router. Supports optional
//! CRC32C payload integrity checks and graceful connection draining via the
//! short-header flag bit (zero extra wire bytes).

mod batch;
mod conn;
mod conn_handle;
mod endpoint;
mod endpoint_set;
mod protect;
mod stream;
mod waiter;

pub use batch::{EndpointCaps, EndpointStats, split_gro_segments};
pub use conn_handle::PlainConn;
pub use endpoint::{PlainCfg, PlainEndpoint};
pub use endpoint_set::{DEFAULT_ACCEPT_QUEUE_CAP, PlainEndpointSet};
pub use hio_quic_core::{
  dcid::{DCID_LEN, DCID_TAG, Dcid, DcidRoute},
  error::{Error, Result},
  recovery::{CcMode, PathTelemetry},
};
pub use protect::{PlainMode, PlainProtect};
pub use stream::PlainStream;
