//! Zero-allocation `!Send` connection and stream SPI traits for `hio_rpc`.

use std::{future::Future, net::SocketAddr};

use hio_quic_core::{error::Error as QuicErr, recovery::PathTelemetry};
use hio_quic_plain::{PlainConn, PlainStream};
use hio_trait::UdpDriver;

use crate::{
  error::{RpcErr, RpcResult},
  frame::map_quic_err,
};

/// Per-core `!Send` bidirectional RPC byte stream.
pub trait RpcStream {
  /// Returns the transport-local stream identifier.
  fn id(&self) -> u64;

  /// Sends both slices in order. Emit one FIN after both, even when either is empty,
  /// if and only if `finish` is set.
  fn send_pair(
    &mut self,
    head: &[u8],
    body: &[u8],
    finish: bool,
  ) -> impl Future<Output = RpcResult<()>>;

  /// Reads directly into `dst`, returning zero for an empty destination or clean EOF.
  fn recv_chunk_into(&mut self, dst: &mut [u8]) -> impl Future<Output = RpcResult<usize>>;

  /// Reads exactly `len` bytes unless the stream terminates early.
  fn recv_exact(&mut self, len: usize) -> impl Future<Output = RpcResult<Vec<u8>>>;

  /// Reads exactly `dst.len()` bytes into `dst` without allocating, failing on early EOF.
  fn recv_exact_into(&mut self, mut dst: &mut [u8]) -> impl Future<Output = RpcResult<()>> {
    async move {
      while !dst.is_empty() {
        let n = self.recv_chunk_into(dst).await?;
        if n == 0 {
          return Err(RpcErr::Closed);
        }
        dst = &mut dst[n..];
      }
      Ok(())
    }
  }
}

/// Per-core `!Send` multiplexed RPC connection carrying live path telemetry.
pub trait RpcConn: Clone {
  /// Concrete bidirectional stream type opened on this connection.
  type Stream: RpcStream;

  /// Opens a new outbound bidirectional RPC stream.
  fn open_bidi(&self) -> RpcResult<Self::Stream>;

  /// Returns `true` when the remote peer has entered hot-restart drain.
  fn is_peer_draining(&self) -> bool;

  /// Returns `true` when the connection is closing or closed.
  fn is_closed(&self) -> bool;

  /// Returns the remote peer socket address.
  fn peer_addr(&self) -> SocketAddr;

  /// Returns a zero-overhead snapshot of RTT, bandwidth, window, and loss telemetry.
  fn telemetry(&self) -> PathTelemetry;
}

impl<D: UdpDriver + 'static> RpcStream for PlainStream<D> {
  #[inline]
  fn id(&self) -> u64 {
    PlainStream::id(self)
  }

  async fn send_pair(&mut self, head: &[u8], body: &[u8], finish: bool) -> RpcResult<()> {
    PlainStream::send_pair(self, head, body, finish)
      .await
      .map_err(map_quic_err)
  }

  async fn recv_chunk_into(&mut self, dst: &mut [u8]) -> RpcResult<usize> {
    PlainStream::recv_chunk_into(self, dst)
      .await
      .map_err(map_quic_err)
  }

  async fn recv_exact(&mut self, len: usize) -> RpcResult<Vec<u8>> {
    PlainStream::recv_exact(self, len)
      .await
      .map_err(|err| match err {
        QuicErr::Short => RpcErr::Closed,
        other => map_quic_err(other),
      })
  }
}

impl<D: UdpDriver + 'static> RpcConn for PlainConn<D> {
  type Stream = PlainStream<D>;

  #[inline]
  fn open_bidi(&self) -> RpcResult<Self::Stream> {
    PlainConn::open_bidi(self).map_err(map_quic_err)
  }

  #[inline]
  fn is_peer_draining(&self) -> bool {
    PlainConn::is_peer_draining(self)
  }

  #[inline]
  fn is_closed(&self) -> bool {
    PlainConn::is_closing_or_closed(self)
  }

  #[inline]
  fn peer_addr(&self) -> SocketAddr {
    PlainConn::peer_addr(self)
  }

  #[inline]
  fn telemetry(&self) -> PathTelemetry {
    PlainConn::telemetry(self)
  }
}
