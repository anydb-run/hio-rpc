//! Zero-allocation `!Send` connection and stream SPI traits for `hio_rpc`.

use std::{future::Future, net::SocketAddr};

use hio_quic_core::recovery::PathTelemetry;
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

  /// Sends `data` bytes on the stream.
  fn send(&mut self, data: &[u8]) -> impl Future<Output = RpcResult<()>>;

  /// Marks the send half finished (`FIN`).
  fn finish(&mut self) -> impl Future<Output = RpcResult<()>>;

  /// Sends `data` followed by `FIN`.
  fn send_and_finish(&mut self, data: &[u8]) -> impl Future<Output = RpcResult<()>>;

  /// Sends `head` immediately followed by `body` and optional `FIN` without combining buffers.
  fn send_pair(
    &mut self,
    head: &[u8],
    body: &[u8],
    finish: bool,
  ) -> impl Future<Output = RpcResult<()>> {
    async move {
      if !head.is_empty() {
        self.send(head).await?;
      }
      if finish {
        self.send_and_finish(body).await
      } else {
        if !body.is_empty() {
          self.send(body).await?;
        }
        Ok(())
      }
    }
  }

  /// Reads up to `max_len` bytes, returning empty `Vec` on clean EOF.
  fn recv_chunk(&mut self, max_len: usize) -> impl Future<Output = RpcResult<Vec<u8>>>;

  /// Reads up to `dst.len()` contiguous bytes into `dst`, returning `0` on clean EOF.
  fn recv_chunk_into(&mut self, dst: &mut [u8]) -> impl Future<Output = RpcResult<usize>> {
    async move {
      if dst.is_empty() {
        return Ok(0);
      }
      let chunk = self.recv_chunk(dst.len()).await?;
      let n = chunk.len().min(dst.len());
      dst[..n].copy_from_slice(&chunk[..n]);
      Ok(n)
    }
  }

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

  async fn send(&mut self, data: &[u8]) -> RpcResult<()> {
    PlainStream::send(self, data).await.map_err(map_quic_err)
  }

  async fn finish(&mut self) -> RpcResult<()> {
    PlainStream::finish(self).await.map_err(map_quic_err)
  }

  async fn send_and_finish(&mut self, data: &[u8]) -> RpcResult<()> {
    PlainStream::send_and_finish(self, data)
      .await
      .map_err(map_quic_err)
  }

  async fn send_pair(&mut self, head: &[u8], body: &[u8], finish: bool) -> RpcResult<()> {
    PlainStream::send_pair(self, head, body, finish)
      .await
      .map_err(map_quic_err)
  }

  async fn recv_chunk(&mut self, max_len: usize) -> RpcResult<Vec<u8>> {
    PlainStream::recv_chunk(self, max_len)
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
      .map_err(map_quic_err)
  }

  async fn recv_exact_into(&mut self, dst: &mut [u8]) -> RpcResult<()> {
    PlainStream::recv_exact_into(self, dst)
      .await
      .map_err(map_quic_err)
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
