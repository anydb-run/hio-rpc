//! Per-core `!Send` RPC client with monotonic budgets, cancellation, and idempotent retry.

use std::{
  net::SocketAddr,
  time::{Duration, Instant},
};

use hio_exec::{Either, select, sleep, timeout};
use hio_quic_core::recovery::PathTelemetry;
use hio_quic_plain::{PlainConn, PlainStream};
use hio_sync::AbortToken;
use hio_trait::UdpDriver;

use crate::{
  codec::{decode_msg, encode_msg},
  conn::{RpcConn, RpcStream},
  ctx::CallBudget,
  error::{ERR_CANCELED, ERR_DEADLINE_EXCEEDED, ERR_OVERLOADED, RpcErr, RpcResult},
  frame::{MsgKind, RpcFrame, read_rpc_frame, write_rpc_frame, write_rpc_frame_parts},
};

/// Bounded wait for sending a best-effort out-of-band cancel frame.
const CANCEL_SEND_TIMEOUT: Duration = Duration::from_millis(10);

/// Per-call options controlling monotonic budget, cancellation, and metadata slots.
#[derive(Clone, Default)]
pub struct CallOpts {
  /// Monotonic budget covering stream open, transport, and response wait.
  pub budget: Option<CallBudget>,
  /// Optional caller cancellation token.
  pub cancel: Option<AbortToken>,
  /// Optional idempotency key for mutating operations.
  pub idem_key: Option<u64>,
  /// Optional HLC physical timestamp slot in milliseconds.
  pub hlc_ms: Option<u64>,
}

impl CallOpts {
  /// Sets a relative timeout anchored at the current monotonic instant.
  #[inline]
  pub fn with_timeout(mut self, dur: Duration) -> Self {
    self.budget = Some(CallBudget::from_timeout(dur));
    self
  }

  /// Sets an explicit monotonic [`CallBudget`].
  #[inline]
  pub fn with_budget(mut self, budget: CallBudget) -> Self {
    self.budget = Some(budget);
    self
  }

  /// Attaches a cooperative [`AbortToken`].
  #[inline]
  pub fn with_cancel(mut self, cancel: AbortToken) -> Self {
    self.cancel = Some(cancel);
    self
  }

  /// Attaches an idempotency key for safe retry deduplication.
  #[inline]
  pub fn with_idem_key(mut self, idem_key: u64) -> Self {
    self.idem_key = Some(idem_key);
    self
  }

  /// Attaches an HLC physical timestamp metadata slot.
  #[inline]
  pub fn with_hlc_ms(mut self, hlc_ms: u64) -> Self {
    self.hlc_ms = Some(hlc_ms);
    self
  }
}

/// Retry policy for [`RpcClient::unary_idempotent_retry`] and [`ConnRpcClient::unary_idempotent_retry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
  /// Optional per-attempt timeout cap (further bounded by the shared [`CallBudget`]).
  pub per_attempt: Option<Duration>,
  /// Maximum total attempts including the initial call (clamped to `>= 1`).
  pub max_attempts: u32,
  /// Delay between retry attempts (clamped to remaining budget).
  pub backoff: Duration,
}

impl Default for RetryPolicy {
  fn default() -> Self {
    Self {
      per_attempt: None,
      max_attempts: 3,
      backoff: Duration::from_millis(10),
    }
  }
}

impl RetryPolicy {
  /// Creates a policy with explicit per-attempt cap, max attempts, and backoff.
  pub fn new(per_attempt: Option<Duration>, max_attempts: u32, backoff: Duration) -> Self {
    Self {
      per_attempt,
      max_attempts: max_attempts.max(1),
      backoff,
    }
  }
}

/// Generic per-core `!Send` RPC client bound to any [`RpcConn`] implementation.
pub struct ConnRpcClient<C: RpcConn> {
  conn: C,
}

impl<C: RpcConn> Clone for ConnRpcClient<C> {
  fn clone(&self) -> Self {
    Self {
      conn: self.conn.clone(),
    }
  }
}

impl<C: RpcConn> ConnRpcClient<C> {
  /// Wraps an established [`RpcConn`].
  #[must_use]
  pub fn new(conn: C) -> Self {
    Self { conn }
  }

  /// Borrows the underlying [`RpcConn`].
  #[must_use]
  #[inline]
  pub fn conn(&self) -> &C {
    &self.conn
  }

  /// Returns the remote peer socket address.
  #[must_use]
  #[inline]
  pub fn peer_addr(&self) -> SocketAddr {
    self.conn.peer_addr()
  }

  /// Returns a live zero-overhead telemetry snapshot of the underlying path.
  #[must_use]
  #[inline]
  pub fn telemetry(&self) -> PathTelemetry {
    self.conn.telemetry()
  }

  /// Returns `true` when the remote server generation has entered hot-restart drain.
  #[must_use]
  pub fn is_peer_draining(&self) -> bool {
    self.conn.is_peer_draining()
  }

  /// Returns `true` when the underlying connection is closing or closed.
  #[must_use]
  pub fn is_closed(&self) -> bool {
    self.conn.is_closed()
  }

  /// Executes a unary RPC call encoded with `icode`, with optional explicit timeout.
  pub async fn unary<Req: icode::Encode, Resp: for<'a> icode::Decode<'a>>(
    &self,
    service_id: u32,
    method_id: u32,
    req: &Req,
    deadline: Option<Duration>,
  ) -> RpcResult<Resp> {
    let mut opts = CallOpts::default();
    if let Some(dur) = deadline {
      opts = opts.with_timeout(dur);
    }
    self.unary_with_opts(service_id, method_id, req, opts).await
  }

  /// Executes a unary RPC call honoring monotonic budget, cancellation, and metadata options.
  pub async fn unary_with_opts<Req: icode::Encode, Resp: for<'a> icode::Decode<'a>>(
    &self,
    service_id: u32,
    method_id: u32,
    req: &Req,
    opts: CallOpts,
  ) -> RpcResult<Resp> {
    let payload = encode_msg(req)?;
    let bytes = self
      .unary_raw_with_opts(service_id, method_id, payload, opts)
      .await?;
    decode_msg(&bytes)
  }

  /// Executes a pre-encoded unary RPC call honoring budget, cancellation, and metadata options.
  pub(crate) async fn unary_raw_with_opts(
    &self,
    service_id: u32,
    method_id: u32,
    payload: Vec<u8>,
    opts: CallOpts,
  ) -> RpcResult<Vec<u8>> {
    if opts.cancel.as_ref().is_some_and(AbortToken::is_aborted) {
      return Err(RpcErr::Canceled);
    }
    if opts.budget.is_some_and(CallBudget::is_expired) {
      return Err(RpcErr::Timeout);
    }
    let mut stream = self.open_stream()?;
    let target_stream_id = stream.id();
    let timeout_ms = match opts.budget {
      Some(b) => match b.remaining_ms() {
        Some(ms) => Some(ms),
        None => return Err(RpcErr::Timeout),
      },
      None => None,
    };
    let frame = RpcFrame::new(MsgKind::UnaryReq, service_id, method_id, payload)
      .with_timeout_ms(timeout_ms)
      .with_hlc_ms(opts.hlc_ms)
      .with_idem_key(opts.idem_key);

    let call_fut = async {
      write_rpc_frame(&mut stream, &frame, true).await?;
      let resp = read_rpc_frame(&mut stream).await?.ok_or(RpcErr::Closed)?;
      match resp.kind {
        MsgKind::RespOk => Ok(resp.payload),
        MsgKind::RespErr => Err(map_status_err(resp.err_code, &resp.payload)),
        MsgKind::Cancel => Err(RpcErr::Canceled),
        _ => Err(RpcErr::Codec(Box::from("unexpected unary response kind"))),
      }
    };

    let rem_dur = match opts.budget {
      Some(b) => match b.remaining() {
        Some(rem) => Some(rem),
        None => return Err(RpcErr::Timeout),
      },
      None => None,
    };

    let raced = match (rem_dur, opts.cancel) {
      (Some(rem), Some(token)) => match timeout(rem, select(call_fut, token.aborted())).await {
        Ok(Either::Left(res)) => res,
        Ok(Either::Right(())) => Err(RpcErr::Canceled),
        Err(_) => Err(RpcErr::Timeout),
      },
      (Some(rem), None) => match timeout(rem, call_fut).await {
        Ok(res) => res,
        Err(_) => Err(RpcErr::Timeout),
      },
      (None, Some(token)) => match select(call_fut, token.aborted()).await {
        Either::Left(res) => res,
        Either::Right(()) => Err(RpcErr::Canceled),
      },
      (None, None) => call_fut.await,
    };
    drop(stream);
    let final_res = match opts.budget {
      Some(b) if !matches!(raced, Err(RpcErr::Canceled)) => {
        if b.is_expired() && matches!(raced, Err(RpcErr::Closed | RpcErr::Timeout)) {
          Err(RpcErr::Timeout)
        } else {
          raced
        }
      }
      _ => raced,
    };
    if matches!(final_res, Err(RpcErr::Canceled))
      && !self.is_closed()
      && self.conn.telemetry().cwnd_avail > 0
    {
      let _ = timeout(
        CANCEL_SEND_TIMEOUT,
        self.cancel_stream(service_id, method_id, target_stream_id),
      )
      .await;
    }
    final_res
  }

  /// Executes a unary RPC with bounded retries sharing one monotonic [`CallBudget`].
  pub async fn unary_idempotent_retry<Req: icode::Encode, Resp: for<'a> icode::Decode<'a>>(
    &self,
    service_id: u32,
    method_id: u32,
    req: &Req,
    opts: CallOpts,
    policy: RetryPolicy,
  ) -> RpcResult<Resp> {
    let attempts = policy.max_attempts.max(1);
    let mut last_err = RpcErr::Timeout;
    for attempt in 0..attempts {
      if opts.cancel.as_ref().is_some_and(AbortToken::is_aborted) {
        return Err(RpcErr::Canceled);
      }
      if opts.budget.is_some_and(CallBudget::is_expired) {
        return Err(RpcErr::Timeout);
      }
      let attempt_opts = match (opts.budget, policy.per_attempt) {
        (Some(b), Some(per)) => {
          if b.is_expired() {
            return Err(RpcErr::Timeout);
          }
          let cap_deadline = b.deadline().min(Instant::now() + per);
          opts
            .clone()
            .with_budget(CallBudget::from_deadline(cap_deadline))
        }
        (Some(_), None) => opts.clone(),
        (None, Some(per)) => opts.clone().with_budget(CallBudget::from_timeout(per)),
        (None, None) => opts.clone(),
      };
      let res = self
        .unary_with_opts(service_id, method_id, req, attempt_opts)
        .await;
      match res {
        Ok(resp) => return Ok(resp),
        Err(err @ (RpcErr::Canceled | RpcErr::Status { .. } | RpcErr::Codec(_))) => {
          return Err(err);
        }
        Err(err) => {
          last_err = err;
          if attempt + 1 >= attempts {
            break;
          }
          if !policy.backoff.is_zero() {
            let wait_dur = match opts.budget {
              Some(b) => match b.remaining() {
                Some(rem_after) => policy.backoff.min(rem_after),
                None => return Err(RpcErr::Timeout),
              },
              None => policy.backoff,
            };
            match opts.cancel {
              Some(ref token) => match select(sleep(wait_dur), token.aborted()).await {
                Either::Left(()) => {}
                Either::Right(()) => return Err(RpcErr::Canceled),
              },
              None => sleep(wait_dur).await,
            }
          }
        }
      }
    }
    Err(last_err)
  }

  /// Opens a raw bidirectional stream for streaming RPC calls.
  pub fn open_stream(&self) -> RpcResult<C::Stream> {
    self.conn.open_bidi()
  }

  /// Sends a cancellation frame on `stream`.
  pub async fn cancel(
    &self,
    stream: &mut C::Stream,
    service_id: u32,
    method_id: u32,
  ) -> RpcResult<()> {
    write_rpc_frame_parts(stream, MsgKind::Cancel, service_id, method_id, &[], true).await
  }

  /// Sends an out-of-band cancellation frame targeting `target_stream_id`.
  pub async fn cancel_stream(
    &self,
    service_id: u32,
    method_id: u32,
    target_stream_id: u64,
  ) -> RpcResult<()> {
    let mut stream = self.open_stream()?;
    let payload = target_stream_id.to_le_bytes();
    write_rpc_frame_parts(
      &mut stream,
      MsgKind::Cancel,
      service_id,
      method_id,
      &payload,
      true,
    )
    .await
  }
}

/// Client bound to one [`PlainConn`] supporting all 4 gRPC-style call patterns.
pub struct RpcClient<D: UdpDriver> {
  inner: ConnRpcClient<PlainConn<D>>,
}

impl<D: UdpDriver> Clone for RpcClient<D> {
  fn clone(&self) -> Self {
    Self {
      inner: self.inner.clone(),
    }
  }
}

impl<D: UdpDriver + 'static> RpcClient<D> {
  /// Wraps an established plaintext QUIC connection.
  pub fn new(conn: PlainConn<D>) -> Self {
    Self {
      inner: ConnRpcClient::new(conn),
    }
  }

  /// Returns a view of this client as a generic [`ConnRpcClient`].
  #[must_use]
  #[inline]
  pub fn as_conn_client(&self) -> &ConnRpcClient<PlainConn<D>> {
    &self.inner
  }

  /// Returns live path telemetry from the underlying QUIC recovery state.
  #[must_use]
  #[inline]
  pub fn telemetry(&self) -> PathTelemetry {
    self.inner.telemetry()
  }

  /// Returns `true` when the remote server generation has entered hot-restart drain.
  pub fn is_peer_draining(&self) -> bool {
    self.inner.is_peer_draining()
  }

  /// Returns `true` when the underlying connection is closing or closed.
  #[must_use]
  pub fn is_closed(&self) -> bool {
    self.inner.is_closed()
  }

  /// Executes a unary RPC call encoded with `icode`, with optional explicit timeout.
  pub async fn unary<Req: icode::Encode, Resp: for<'a> icode::Decode<'a>>(
    &self,
    service_id: u32,
    method_id: u32,
    req: &Req,
    deadline: Option<Duration>,
  ) -> RpcResult<Resp> {
    self.inner.unary(service_id, method_id, req, deadline).await
  }

  /// Executes a unary RPC call honoring monotonic budget, cancellation, and metadata options.
  pub async fn unary_with_opts<Req: icode::Encode, Resp: for<'a> icode::Decode<'a>>(
    &self,
    service_id: u32,
    method_id: u32,
    req: &Req,
    opts: CallOpts,
  ) -> RpcResult<Resp> {
    self
      .inner
      .unary_with_opts(service_id, method_id, req, opts)
      .await
  }

  /// Executes a unary RPC with bounded retries sharing one monotonic [`CallBudget`].
  pub async fn unary_idempotent_retry<Req: icode::Encode, Resp: for<'a> icode::Decode<'a>>(
    &self,
    service_id: u32,
    method_id: u32,
    req: &Req,
    opts: CallOpts,
    policy: RetryPolicy,
  ) -> RpcResult<Resp> {
    self
      .inner
      .unary_idempotent_retry(service_id, method_id, req, opts, policy)
      .await
  }

  /// Opens a raw bidirectional stream for server-streaming, client-streaming, or bidi-streaming calls.
  pub fn open_stream(&self) -> RpcResult<PlainStream<D>> {
    self.inner.open_stream()
  }

  /// Sends a cancellation frame on `stream`.
  pub async fn cancel(
    &self,
    stream: &mut PlainStream<D>,
    service_id: u32,
    method_id: u32,
  ) -> RpcResult<()> {
    self.inner.cancel(stream, service_id, method_id).await
  }

  /// Sends an out-of-band cancellation frame targeting `target_stream_id` on the same connection.
  pub async fn cancel_stream(
    &self,
    service_id: u32,
    method_id: u32,
    target_stream_id: u64,
  ) -> RpcResult<()> {
    self
      .inner
      .cancel_stream(service_id, method_id, target_stream_id)
      .await
  }
}

pub(crate) fn map_status_err(code: u16, payload: &[u8]) -> RpcErr {
  match code {
    ERR_DEADLINE_EXCEEDED => RpcErr::Timeout,
    ERR_CANCELED => RpcErr::Canceled,
    ERR_OVERLOADED => RpcErr::Overloaded,
    _ => RpcErr::Status {
      code,
      msg: String::from_utf8_lossy(payload).into_owned().into(),
    },
  }
}
