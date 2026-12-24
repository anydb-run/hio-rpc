//! Per-core `!Send` RPC client with monotonic budgets, cancellation, and idempotent retry.

use std::time::{Duration, Instant};

use hio_exec::{Either, select, sleep, timeout};
use hio_quic_plain::{PlainConn, PlainStream};
use hio_trait::UdpDriver;

use crate::{
  codec::{decode_msg, encode_msg},
  ctx::{CallBudget, CancelToken},
  error::{ERR_CANCELED, ERR_DEADLINE_EXCEEDED, ERR_OVERLOADED, RpcErr, RpcResult},
  frame::{MsgKind, RpcFrame, map_quic_err, read_frame, write_frame},
};

/// Bounded wait for sending a best-effort out-of-band cancel frame.
const CANCEL_SEND_TIMEOUT: Duration = Duration::from_millis(10);

/// Per-call options controlling monotonic budget, cancellation, and metadata slots.
#[derive(Clone, Default)]
pub struct CallOpts {
  /// Monotonic budget covering stream open, transport, and response wait.
  pub budget: Option<CallBudget>,
  /// Optional caller cancellation token.
  pub cancel: Option<CancelToken>,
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

  /// Attaches a cooperative [`CancelToken`].
  #[inline]
  pub fn with_cancel(mut self, cancel: CancelToken) -> Self {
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

/// Retry policy for [`RpcClient::unary_idempotent_retry`].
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

/// Client bound to one [`PlainConn`] supporting all 4 gRPC-style call patterns.
pub struct RpcClient<D: UdpDriver> {
  conn: PlainConn<D>,
}

impl<D: UdpDriver> Clone for RpcClient<D> {
  fn clone(&self) -> Self {
    Self {
      conn: self.conn.clone(),
    }
  }
}

impl<D: UdpDriver + 'static> RpcClient<D> {
  /// Wraps an established plaintext QUIC connection.
  pub fn new(conn: PlainConn<D>) -> Self {
    Self { conn }
  }

  /// Returns `true` when the remote server generation has entered hot-restart drain.
  pub fn is_peer_draining(&self) -> bool {
    self.conn.is_peer_draining()
  }

  /// Returns `true` when the underlying connection is closing or closed.
  #[must_use]
  pub fn is_closed(&self) -> bool {
    self.conn.is_closing_or_closed()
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
    if opts.cancel.as_ref().is_some_and(CancelToken::is_canceled) {
      return Err(RpcErr::Canceled);
    }
    if opts.budget.is_some_and(CallBudget::is_expired) {
      return Err(RpcErr::Timeout);
    }
    let payload = encode_msg(req)?;
    let mut stream = self.open_stream()?;
    let target_stream_id = stream.id();
    // Recompute remaining budget after opening the stream so queueing/open delay is deducted.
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
      write_frame(&mut stream, &frame, true).await?;
      let resp = read_frame(&mut stream).await?.ok_or(RpcErr::Closed)?;
      match resp.kind {
        MsgKind::RespOk => decode_msg(&resp.payload),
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
      (Some(rem), Some(token)) => match timeout(rem, select(call_fut, token.cancelled())).await {
        Ok(Either::Left(res)) => res,
        Ok(Either::Right(())) => Err(RpcErr::Canceled),
        Err(_) => Err(RpcErr::Timeout),
      },
      (Some(rem), None) => match timeout(rem, call_fut).await {
        Ok(res) => res,
        Err(_) => Err(RpcErr::Timeout),
      },
      (None, Some(token)) => match select(call_fut, token.cancelled()).await {
        Either::Left(res) => res,
        Either::Right(()) => Err(RpcErr::Canceled),
      },
      (None, None) => call_fut.await,
    };
    drop(stream);
    let final_res = match opts.budget {
      Some(b) if !matches!(raced, Err(RpcErr::Canceled)) => {
        // Re-check monotonic expiry when transport returned an unexpected late result.
        if b.is_expired() && matches!(raced, Err(RpcErr::Closed | RpcErr::Timeout)) {
          Err(RpcErr::Timeout)
        } else {
          raced
        }
      }
      _ => raced,
    };
    if matches!(final_res, Err(RpcErr::Timeout | RpcErr::Canceled)) {
      let _ = timeout(
        CANCEL_SEND_TIMEOUT,
        self.cancel_stream(service_id, method_id, target_stream_id),
      )
      .await;
    }
    final_res
  }

  /// Executes a unary RPC with bounded retries sharing one monotonic [`CallBudget`].
  ///
  /// Only retries transient transport errors (`Timeout`, `Closed`, `Transport`,
  /// `Draining`, `Overloaded`). Always reuses `opts.idem_key` so the server can
  /// deduplicate committed writes.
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
      if opts.cancel.as_ref().is_some_and(CancelToken::is_canceled) {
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
              Some(ref token) => match select(sleep(wait_dur), token.cancelled()).await {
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

  /// Opens a raw bidirectional stream for server-streaming, client-streaming, or bidi-streaming calls.
  pub fn open_stream(&self) -> RpcResult<PlainStream<D>> {
    self.conn.open_bidi().map_err(map_quic_err)
  }

  /// Sends a cancellation frame on `stream`.
  pub async fn cancel(
    &self,
    stream: &mut PlainStream<D>,
    service_id: u32,
    method_id: u32,
  ) -> RpcResult<()> {
    write_frame(
      stream,
      &RpcFrame::new(MsgKind::Cancel, service_id, method_id, Vec::new()),
      true,
    )
    .await
  }

  /// Sends an out-of-band cancellation frame targeting `target_stream_id` on the same connection.
  pub async fn cancel_stream(
    &self,
    service_id: u32,
    method_id: u32,
    target_stream_id: u64,
  ) -> RpcResult<()> {
    let mut stream = self.open_stream()?;
    write_frame(
      &mut stream,
      &RpcFrame::new(
        MsgKind::Cancel,
        service_id,
        method_id,
        target_stream_id.to_le_bytes().to_vec(),
      ),
      true,
    )
    .await
  }
}

fn map_status_err(code: u16, payload: &[u8]) -> RpcErr {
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
