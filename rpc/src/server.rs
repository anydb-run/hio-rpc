//! Per-core `!Send` RPC server with stream/byte limits, deadline checks, and execution cancel.

use std::{
  cell::{Cell, RefCell},
  future::Future,
  mem,
  net::SocketAddr,
  rc::Rc,
  time::{Duration, Instant},
};

use hio_exec::{Either, select, sleep, spawn_local, timeout, yield_now};
use hio_quic_core::error::Error as QuicErr;
use hio_quic_plain::{
  EndpointCaps, EndpointStats, PlainConn, PlainEndpoint, PlainEndpointSet, PlainStream,
};
use hio_sync::{
  AbortSource, AbortToken, MAX_PERMIT, Semaphore, SemaphorePermit, acquire_pair, try_acquire_pair,
};
use hio_trait::UdpDriver;
use ihash::{HashMap, HashMapExt};

use crate::{
  ctx::CallCtx,
  error::{ERR_CANCELED, ERR_DEADLINE_EXCEEDED, ERR_OVERLOADED, RpcErr, RpcResult},
  frame::{MsgKind, RpcFrame, read_rpc_frame_head, write_frame},
};

const DEFAULT_HEAD_TIMEOUT: Duration = Duration::from_secs(5);

/// Server admission and buffering bounds protecting single-core memory and latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerLimits {
  /// Maximum concurrently executing RPC streams across the server.
  pub max_inflight_streams: usize,
  /// Maximum streams allowed to wait in the FIFO admission queue.
  pub max_queued_streams: usize,
  /// Maximum total buffered request payload bytes across executing streams.
  pub max_inflight_bytes: usize,
  /// Maximum allowed single frame payload size on read.
  pub max_frame_bytes: usize,
  /// Maximum time allowed to read the initial frame header (or body when unbounded).
  pub head_timeout: Duration,
}

impl Default for ServerLimits {
  fn default() -> Self {
    Self {
      max_inflight_streams: 1024,
      max_queued_streams: 256,
      max_inflight_bytes: 64 * 1024 * 1024,
      max_frame_bytes: 16 * 1024 * 1024,
      head_timeout: DEFAULT_HEAD_TIMEOUT,
    }
  }
}

impl ServerLimits {
  /// Sets maximum concurrently executing streams.
  pub fn with_max_inflight_streams(mut self, val: usize) -> Self {
    self.max_inflight_streams = val.max(1);
    self
  }

  /// Sets maximum queued waiting streams.
  pub fn with_max_queued_streams(mut self, val: usize) -> Self {
    self.max_queued_streams = val;
    self
  }

  /// Sets maximum total in-flight payload bytes.
  pub fn with_max_inflight_bytes(mut self, val: usize) -> Self {
    self.max_inflight_bytes = val.max(1);
    self
  }

  /// Sets maximum single frame payload bytes accepted by `read_frame_limited`.
  pub fn with_max_frame_bytes(mut self, val: usize) -> Self {
    self.max_frame_bytes = val.max(1);
    self
  }

  /// Sets maximum wait allowed for receiving the initial frame header on an accepted stream.
  pub fn with_head_timeout(mut self, val: Duration) -> Self {
    self.head_timeout = val.max(Duration::from_millis(1));
    self
  }
}

/// Live admission, task, and cancellation counters for [`RpcServer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServerMetrics {
  /// Currently executing RPC streams holding a permit.
  pub inflight_streams: usize,
  /// Currently queued RPC streams awaiting admission.
  pub queued_streams: usize,
  /// Total request payload bytes currently held by executing permits.
  pub inflight_bytes: usize,
  /// Active per-connection accept tasks.
  pub active_conn_tasks: usize,
  /// Requests rejected before dispatch due to expired timeout budget.
  pub rejected_expired: u64,
  /// Requests rejected due to stream/queue/byte capacity limits.
  pub rejected_overloaded: u64,
  /// Requests canceled mid-flight by peer cancel frames.
  pub canceled_mid_flight: u64,
  /// Requests whose application handler returned an error.
  pub handler_errors: u64,
}

struct ServerState {
  limits: ServerLimits,
  read_sem: Semaphore,
  stream_sem: Semaphore,
  byte_sem: Semaphore,
  inflight_streams: Cell<usize>,
  queued_streams: Cell<usize>,
  inflight_bytes: Cell<usize>,
  active_conn_tasks: Cell<usize>,
  rejected_expired: Cell<u64>,
  rejected_overloaded: Cell<u64>,
  canceled_mid_flight: Cell<u64>,
  handler_errors: Cell<u64>,
}

impl ServerState {
  fn new(limits: ServerLimits) -> Self {
    let read_cap = limits
      .max_inflight_streams
      .saturating_add(limits.max_queued_streams)
      .saturating_mul(2)
      .clamp(64, MAX_PERMIT);
    Self {
      limits,
      read_sem: Semaphore::new(read_cap),
      stream_sem: Semaphore::new(limits.max_inflight_streams.min(MAX_PERMIT)),
      byte_sem: Semaphore::new(limits.max_inflight_bytes.min(MAX_PERMIT)),
      inflight_streams: Cell::new(0),
      queued_streams: Cell::new(0),
      inflight_bytes: Cell::new(0),
      active_conn_tasks: Cell::new(0),
      rejected_expired: Cell::new(0),
      rejected_overloaded: Cell::new(0),
      canceled_mid_flight: Cell::new(0),
      handler_errors: Cell::new(0),
    }
  }

  fn metrics(&self) -> ServerMetrics {
    ServerMetrics {
      inflight_streams: self.inflight_streams.get(),
      queued_streams: self.queued_streams.get(),
      inflight_bytes: self.inflight_bytes.get(),
      active_conn_tasks: self.active_conn_tasks.get(),
      rejected_expired: self.rejected_expired.get(),
      rejected_overloaded: self.rejected_overloaded.get(),
      canceled_mid_flight: self.canceled_mid_flight.get(),
      handler_errors: self.handler_errors.get(),
    }
  }
}

struct PermitGuard<'a> {
  state: &'a ServerState,
  _stream: SemaphorePermit<'a>,
  _bytes: SemaphorePermit<'a>,
  bytes: usize,
}

impl<'a> PermitGuard<'a> {
  fn acquire(
    state: &'a ServerState,
    stream_permit: SemaphorePermit<'a>,
    byte_permit: SemaphorePermit<'a>,
    bytes: usize,
  ) -> Self {
    state.inflight_streams.set(state.inflight_streams.get() + 1);
    state.inflight_bytes.set(state.inflight_bytes.get() + bytes);
    Self {
      state,
      _stream: stream_permit,
      _bytes: byte_permit,
      bytes,
    }
  }
}

impl Drop for PermitGuard<'_> {
  fn drop(&mut self) {
    self
      .state
      .inflight_streams
      .set(self.state.inflight_streams.get().saturating_sub(1));
    self
      .state
      .inflight_bytes
      .set(self.state.inflight_bytes.get().saturating_sub(self.bytes));
  }
}

struct QueueGuard<'a> {
  queued: &'a Cell<usize>,
}

impl<'a> QueueGuard<'a> {
  fn enter(queued: &'a Cell<usize>) -> Self {
    queued.set(queued.get() + 1);
    Self { queued }
  }
}

impl Drop for QueueGuard<'_> {
  fn drop(&mut self) {
    self.queued.set(self.queued.get().saturating_sub(1));
  }
}

type CancelMap = Rc<RefCell<HashMap<u64, AbortSource>>>;

struct CancelRegGuard {
  cancels: CancelMap,
  stream_id: u64,
}

impl Drop for CancelRegGuard {
  fn drop(&mut self) {
    self.cancels.borrow_mut().remove(&self.stream_id);
  }
}

struct ConnGuard {
  state: Rc<ServerState>,
  conn_abort: AbortSource,
  cancels: CancelMap,
}

impl Drop for ConnGuard {
  fn drop(&mut self) {
    self.conn_abort.abort();
    let cancels = mem::take(&mut *self.cancels.borrow_mut());
    for (_, source) in cancels {
      source.abort();
    }
    self
      .state
      .active_conn_tasks
      .set(self.state.active_conn_tasks.get().saturating_sub(1));
  }
}

/// Application handler invoked per incoming RPC stream.
pub trait RpcHandler<D: UdpDriver + 'static> {
  /// Handles one RPC call (unary or streaming) over `stream`.
  fn handle(
    &self,
    ctx: CallCtx,
    first: RpcFrame,
    stream: PlainStream<D>,
  ) -> impl Future<Output = RpcResult<()>>;
}

/// Per-core `!Send` RPC server bound to a [`PlainEndpoint`].
pub struct RpcServer<D: UdpDriver> {
  endpoint: Rc<PlainEndpoint<D>>,
  state: Rc<ServerState>,
}

impl<D: UdpDriver + 'static> RpcServer<D> {
  /// Wraps a bound plaintext QUIC endpoint with default [`ServerLimits`].
  pub fn new(endpoint: PlainEndpoint<D>) -> Self {
    Self::with_limits(endpoint, ServerLimits::default())
  }

  /// Wraps a bound plaintext QUIC endpoint with explicit [`ServerLimits`].
  pub fn with_limits(endpoint: PlainEndpoint<D>, limits: ServerLimits) -> Self {
    Self {
      endpoint: Rc::new(endpoint),
      state: Rc::new(ServerState::new(limits)),
    }
  }

  /// Signals graceful hot-restart draining: stops accepting new connections while in-flight RPCs finish.
  pub fn begin_drain(&self) {
    self.endpoint.begin_drain();
  }

  /// Immediately closes the endpoint and waits for active connection tasks to drop.
  pub async fn shutdown(&self) {
    self.endpoint.close_now();
    for _ in 0..128 {
      yield_now().await;
      if self.state.active_conn_tasks.get() == 0 {
        yield_now().await;
        break;
      }
    }
  }

  /// Returns `true` when this server is draining.
  pub fn is_draining(&self) -> bool {
    self.endpoint.is_draining()
  }

  /// Returns the probed batch/GSO/GRO capabilities of the underlying endpoint.
  pub fn caps(&self) -> EndpointCaps {
    self.endpoint.caps()
  }

  /// Returns cumulative batch/offload/pool telemetry of the underlying endpoint.
  pub fn stats(&self) -> EndpointStats {
    self.endpoint.stats()
  }

  /// Returns live admission, cancellation, and connection task counters.
  pub fn metrics(&self) -> ServerMetrics {
    self.state.metrics()
  }

  /// Runs the accept loop until draining or endpoint closure.
  pub async fn serve<H: RpcHandler<D> + Clone + 'static>(&self, handler: H) -> RpcResult<()> {
    loop {
      let conn = match self.endpoint.accept().await {
        Ok(c) => c,
        Err(QuicErr::Draining) => return Ok(()),
        Err(e) => return Err(RpcErr::Transport(e.to_string().into())),
      };
      spawn_conn_task(&self.state, conn, handler.clone());
    }
  }
}

/// Multi-socket per-core `!Send` RPC server backed by a [`PlainEndpointSet`].
pub struct RpcSetServer<D: UdpDriver> {
  set: PlainEndpointSet<D>,
  state: Rc<ServerState>,
}

impl<D: UdpDriver + 'static> RpcSetServer<D> {
  /// Wraps a multi-socket [`PlainEndpointSet`] with default [`ServerLimits`].
  #[must_use]
  pub fn new(set: PlainEndpointSet<D>) -> Self {
    Self::with_limits(set, ServerLimits::default())
  }

  /// Wraps a multi-socket [`PlainEndpointSet`] with explicit [`ServerLimits`].
  #[must_use]
  pub fn with_limits(set: PlainEndpointSet<D>, limits: ServerLimits) -> Self {
    Self {
      set,
      state: Rc::new(ServerState::new(limits)),
    }
  }

  /// Returns all local socket addresses bound by the underlying endpoint set.
  pub fn local_addr_li(&self) -> RpcResult<Vec<SocketAddr>> {
    self
      .set
      .local_addr_li()
      .map_err(|e| RpcErr::Transport(e.to_string().into()))
  }

  /// Signals graceful hot-restart draining across all sockets in the set.
  pub fn begin_drain(&self) {
    self.set.begin_drain();
  }

  /// Returns `true` when the set is draining.
  #[must_use]
  pub fn is_draining(&self) -> bool {
    self.set.is_draining()
  }

  /// Returns live admission, cancellation, and connection task counters.
  #[must_use]
  pub fn metrics(&self) -> ServerMetrics {
    self.state.metrics()
  }

  /// Runs the accept loop across all sockets until draining or closure.
  pub async fn serve<H: RpcHandler<D> + Clone + 'static>(&self, handler: H) -> RpcResult<()> {
    loop {
      let conn = match self.set.accept().await {
        Ok(c) => c,
        Err(QuicErr::Draining) => return Ok(()),
        Err(e) => return Err(RpcErr::Transport(e.to_string().into())),
      };
      spawn_conn_task(&self.state, conn, handler.clone());
    }
  }
}

fn spawn_conn_task<D: UdpDriver + 'static, H: RpcHandler<D> + Clone + 'static>(
  state: &Rc<ServerState>,
  conn: PlainConn<D>,
  handler: H,
) {
  let state = Rc::clone(state);
  spawn_local(async move {
    let cancels = Rc::new(RefCell::new(HashMap::new()));
    let conn_abort = AbortSource::new();
    let conn_token = conn_abort.token();
    state
      .active_conn_tasks
      .set(state.active_conn_tasks.get() + 1);
    let _conn_guard = ConnGuard {
      state: Rc::clone(&state),
      conn_abort,
      cancels: Rc::clone(&cancels),
    };
    while let Ok(stream) = conn.accept_bidi().await {
      let h_inner = handler.clone();
      let st_inner = Rc::clone(&state);
      let cancels_inner = Rc::clone(&cancels);
      let token_inner = conn_token.clone();
      spawn_local(async move {
        let _ = select(
          dispatch_stream(h_inner, st_inner, cancels_inner, stream),
          token_inner.aborted(),
        )
        .await;
      });
    }
  });
}

async fn dispatch_stream<D: UdpDriver + 'static, H: RpcHandler<D> + 'static>(
  handler: H,
  state: Rc<ServerState>,
  cancels: CancelMap,
  mut stream: PlainStream<D>,
) {
  let max_frame = state.limits.max_frame_bytes;
  let head_timeout = state.limits.head_timeout;
  let head = {
    let Ok(Ok(_read_guard)) = timeout(head_timeout, state.read_sem.acquire(1)).await else {
      return;
    };
    let Ok(Ok(Some(head))) =
      timeout(head_timeout, read_rpc_frame_head(&mut stream, max_frame)).await
    else {
      return;
    };
    head
  };
  let arrival = Instant::now();
  if head.kind == MsgKind::Cancel {
    if head.payload_len == 8 {
      let mut target_buf = [0_u8; 8];
      if timeout(head_timeout, stream.recv_exact_into(&mut target_buf))
        .await
        .is_ok_and(|res| res.is_ok())
      {
        let target_id = u64::from_le_bytes(target_buf);
        if let Some(source) = cancels.borrow().get(&target_id) {
          source.abort();
          state
            .canceled_mid_flight
            .set(state.canceled_mid_flight.get() + 1);
        }
      }
    }
    return;
  }

  let deadline = head
    .timeout_ms
    .and_then(|ms| arrival.checked_add(Duration::from_millis(ms)));
  if head.timeout_ms == Some(0) || deadline.is_some_and(|d| Instant::now() >= d) {
    state.rejected_expired.set(state.rejected_expired.get() + 1);
    let _ = send_err(
      &mut stream,
      head.service_id,
      head.method_id,
      ERR_DEADLINE_EXCEEDED,
      "deadline exceeded",
    )
    .await;
    return;
  }

  let cancel_source = AbortSource::new();
  let cancel_token = cancel_source.token();
  let stream_id = stream.id();
  cancels.borrow_mut().insert(stream_id, cancel_source);
  let _cancel_guard = CancelRegGuard {
    cancels: Rc::clone(&cancels),
    stream_id,
  };

  let permit = match acquire_permit(&state, head.payload_len, deadline, &cancel_token).await {
    Ok(p) => p,
    Err(RpcErr::Timeout) => {
      state.rejected_expired.set(state.rejected_expired.get() + 1);
      let _ = send_err(
        &mut stream,
        head.service_id,
        head.method_id,
        ERR_DEADLINE_EXCEEDED,
        "deadline exceeded while queued",
      )
      .await;
      return;
    }
    Err(RpcErr::Canceled) => {
      let _ = send_err(
        &mut stream,
        head.service_id,
        head.method_id,
        ERR_CANCELED,
        "canceled while queued",
      )
      .await;
      return;
    }
    Err(_) => {
      state
        .rejected_overloaded
        .set(state.rejected_overloaded.get() + 1);
      let _ = send_err(
        &mut stream,
        head.service_id,
        head.method_id,
        ERR_OVERLOADED,
        "server overloaded",
      )
      .await;
      return;
    }
  };

  // Re-check deadline right after admission so expired queued calls produce zero side effects.
  if deadline.is_some_and(|d| Instant::now() >= d) {
    drop(permit);
    state.rejected_expired.set(state.rejected_expired.get() + 1);
    let _ = send_err(
      &mut stream,
      head.service_id,
      head.method_id,
      ERR_DEADLINE_EXCEEDED,
      "deadline exceeded before dispatch",
    )
    .await;
    return;
  }
  if cancel_token.is_aborted() {
    drop(permit);
    let _ = send_err(
      &mut stream,
      head.service_id,
      head.method_id,
      ERR_CANCELED,
      "canceled before dispatch",
    )
    .await;
    return;
  }

  let payload = if head.payload_len > 0 {
    let body_timeout = match deadline {
      Some(d) => {
        let now = Instant::now();
        if d <= now {
          drop(permit);
          state.rejected_expired.set(state.rejected_expired.get() + 1);
          let _ = send_err(
            &mut stream,
            head.service_id,
            head.method_id,
            ERR_DEADLINE_EXCEEDED,
            "deadline exceeded before payload",
          )
          .await;
          return;
        }
        head_timeout.min(d.saturating_duration_since(now))
      }
      None => head_timeout,
    };
    match select(
      timeout(body_timeout, stream.recv_exact(head.payload_len)),
      cancel_token.aborted(),
    )
    .await
    {
      Either::Left(Ok(Ok(bytes))) => bytes,
      Either::Left(Ok(Err(_))) => {
        drop(permit);
        return;
      }
      Either::Left(Err(_)) => {
        drop(permit);
        if deadline.is_some_and(|d| Instant::now() >= d) {
          state.rejected_expired.set(state.rejected_expired.get() + 1);
          let _ = send_err(
            &mut stream,
            head.service_id,
            head.method_id,
            ERR_DEADLINE_EXCEEDED,
            "deadline exceeded reading payload",
          )
          .await;
        }
        return;
      }
      Either::Right(()) => {
        drop(permit);
        let _ = send_err(
          &mut stream,
          head.service_id,
          head.method_id,
          ERR_CANCELED,
          "canceled reading payload",
        )
        .await;
        return;
      }
    }
  } else {
    Vec::new()
  };

  let first = head.into_frame(payload);
  let ctx = CallCtx::new(deadline, cancel_token, first.idem_key);
  match deadline {
    Some(d) => {
      let now = Instant::now();
      let dur = if d > now {
        d.duration_since(now)
      } else {
        Duration::ZERO
      };
      match select(handler.handle(ctx, first, stream), sleep(dur)).await {
        Either::Left(Ok(())) => {}
        Either::Left(Err(_)) => {
          state.handler_errors.set(state.handler_errors.get() + 1);
        }
        Either::Right(()) => {
          if let Some(source) = cancels.borrow().get(&stream_id) {
            source.abort();
          }
        }
      }
    }
    None => {
      if handler.handle(ctx, first, stream).await.is_err() {
        state.handler_errors.set(state.handler_errors.get() + 1);
      }
    }
  }
  drop(permit);
}

async fn acquire_permit<'a>(
  state: &'a ServerState,
  bytes: usize,
  deadline: Option<Instant>,
  cancel_token: &AbortToken,
) -> RpcResult<PermitGuard<'a>> {
  if bytes > state.limits.max_inflight_bytes {
    return Err(RpcErr::Overloaded);
  }
  if let Ok((sp, bp)) = try_acquire_pair(&state.stream_sem, 1, &state.byte_sem, bytes) {
    return Ok(PermitGuard::acquire(state, sp, bp, bytes));
  }
  if state.queued_streams.get() >= state.limits.max_queued_streams {
    return Err(RpcErr::Overloaded);
  }
  let rem = match deadline {
    Some(d) => {
      let now = Instant::now();
      if d > now {
        Some(d.duration_since(now))
      } else {
        return Err(RpcErr::Timeout);
      }
    }
    None => None,
  };
  let q_guard = QueueGuard::enter(&state.queued_streams);
  let wait_fut = acquire_pair(&state.stream_sem, 1, &state.byte_sem, bytes);
  let res = match rem {
    Some(dur) => match select(select(wait_fut, sleep(dur)), cancel_token.aborted()).await {
      Either::Left(Either::Left(Ok((sp, bp)))) => Ok((sp, bp)),
      Either::Left(Either::Left(Err(_))) => Err(RpcErr::Overloaded),
      Either::Left(Either::Right(())) => Err(RpcErr::Timeout),
      Either::Right(()) => Err(RpcErr::Canceled),
    },
    None => match select(wait_fut, cancel_token.aborted()).await {
      Either::Left(Ok((sp, bp))) => Ok((sp, bp)),
      Either::Left(Err(_)) => Err(RpcErr::Overloaded),
      Either::Right(()) => Err(RpcErr::Canceled),
    },
  };
  drop(q_guard);
  let (sp, bp) = res?;
  Ok(PermitGuard::acquire(state, sp, bp, bytes))
}

/// Convenience helper sending an error response frame and closing the stream.
pub async fn send_err<D: UdpDriver + 'static>(
  stream: &mut PlainStream<D>,
  service_id: u32,
  method_id: u32,
  code: u16,
  msg: &str,
) -> RpcResult<()> {
  write_frame(
    stream,
    &RpcFrame::new(
      MsgKind::RespErr,
      service_id,
      method_id,
      msg.as_bytes().to_vec(),
    )
    .with_err_code(code),
    true,
  )
  .await
}
