//! Per-core `!Send` RPC server with stream/byte limits, deadline checks, and execution cancel.

use std::{
  cell::RefCell,
  collections::VecDeque,
  future::Future,
  net::SocketAddr,
  pin::Pin,
  rc::Rc,
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

use hio_exec::{Either, JoinHandle, select, sleep, spawn_local};
use hio_quic_core::error::Error as QuicErr;
use hio_quic_plain::{
  EndpointCaps, EndpointStats, PlainConn, PlainEndpoint, PlainEndpointSet, PlainStream,
};
use hio_trait::UdpDriver;
use ihash::{HashMap, HashMapExt};

use crate::{
  ctx::{CallCtx, CancelHandle, CancelToken},
  error::{ERR_CANCELED, ERR_DEADLINE_EXCEEDED, ERR_OVERLOADED, RpcErr, RpcResult},
  frame::{MsgKind, RpcFrame, read_frame_limited, write_frame},
};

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
}

impl Default for ServerLimits {
  fn default() -> Self {
    Self {
      max_inflight_streams: 1024,
      max_queued_streams: 256,
      max_inflight_bytes: 64 * 1024 * 1024,
      max_frame_bytes: 16 * 1024 * 1024,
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
}

struct Waiter {
  bytes: usize,
  waker: Option<Waker>,
  granted: bool,
}

struct ServerState {
  limits: ServerLimits,
  metrics: ServerMetrics,
  next_waiter_id: u64,
  queue: VecDeque<u64>,
  waiters: HashMap<u64, Waiter>,
}

impl ServerState {
  fn new(limits: ServerLimits) -> Self {
    Self {
      limits,
      metrics: ServerMetrics::default(),
      next_waiter_id: 1,
      queue: VecDeque::new(),
      waiters: HashMap::new(),
    }
  }

  fn can_admit(&self, bytes: usize) -> bool {
    if bytes > self.limits.max_inflight_bytes {
      return false;
    }
    self.metrics.inflight_streams < self.limits.max_inflight_streams
      && self.metrics.inflight_bytes.saturating_add(bytes) <= self.limits.max_inflight_bytes
  }

  fn wake_next(&mut self) {
    while let Some(&id) = self.queue.front() {
      let Some(waiter) = self.waiters.get(&id) else {
        self.queue.pop_front();
        continue;
      };
      if !self.can_admit(waiter.bytes) {
        break;
      }
      self.queue.pop_front();
      if let Some(w) = self.waiters.get_mut(&id) {
        w.granted = true;
        self.metrics.inflight_streams += 1;
        self.metrics.inflight_bytes += w.bytes;
        if let Some(waker) = w.waker.take() {
          waker.wake();
        }
      }
    }
  }
}

struct StreamPermit {
  state: Rc<RefCell<ServerState>>,
  bytes: usize,
}

impl Drop for StreamPermit {
  fn drop(&mut self) {
    let mut st = self.state.borrow_mut();
    st.metrics.inflight_streams = st.metrics.inflight_streams.saturating_sub(1);
    st.metrics.inflight_bytes = st.metrics.inflight_bytes.saturating_sub(self.bytes);
    st.wake_next();
  }
}

struct QueueWaiterFut {
  state: Rc<RefCell<ServerState>>,
  id: u64,
  bytes: usize,
  done: bool,
}

impl Future for QueueWaiterFut {
  type Output = StreamPermit;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    let mut st = this.state.borrow_mut();
    if let Some(w) = st.waiters.get_mut(&this.id) {
      if w.granted {
        st.waiters.remove(&this.id);
        st.metrics.queued_streams = st.metrics.queued_streams.saturating_sub(1);
        this.done = true;
        return Poll::Ready(StreamPermit {
          state: Rc::clone(&this.state),
          bytes: this.bytes,
        });
      }
      if !w
        .waker
        .as_ref()
        .is_some_and(|cur| cur.will_wake(cx.waker()))
      {
        w.waker = Some(cx.waker().clone());
      }
    }
    Poll::Pending
  }
}

impl Drop for QueueWaiterFut {
  fn drop(&mut self) {
    if self.done {
      return;
    }
    let mut st = self.state.borrow_mut();
    if let Some(w) = st.waiters.remove(&self.id) {
      st.metrics.queued_streams = st.metrics.queued_streams.saturating_sub(1);
      if w.granted {
        st.metrics.inflight_streams = st.metrics.inflight_streams.saturating_sub(1);
        st.metrics.inflight_bytes = st.metrics.inflight_bytes.saturating_sub(w.bytes);
      }
    }
    st.wake_next();
  }
}

struct AbortOnDrop(Option<JoinHandle<()>>);

impl Drop for AbortOnDrop {
  fn drop(&mut self) {
    if let Some(handle) = self.0.take() {
      handle.abort();
    }
  }
}

type CancelMap = Rc<RefCell<HashMap<u64, CancelHandle>>>;
type StreamTaskMap = Rc<RefCell<HashMap<u64, JoinHandle<()>>>>;

struct CancelRegGuard {
  cancels: CancelMap,
  stream_id: u64,
}

impl Drop for CancelRegGuard {
  fn drop(&mut self) {
    self.cancels.borrow_mut().remove(&self.stream_id);
  }
}

struct StreamTaskGuard {
  tasks: StreamTaskMap,
  stream_id: u64,
}

impl Drop for StreamTaskGuard {
  fn drop(&mut self) {
    self.tasks.borrow_mut().remove(&self.stream_id);
  }
}

struct ConnGuard {
  state: Rc<RefCell<ServerState>>,
  cancels: CancelMap,
  tasks: StreamTaskMap,
}

impl Drop for ConnGuard {
  fn drop(&mut self) {
    let handles: Vec<CancelHandle> = self.cancels.borrow_mut().drain().map(|(_, h)| h).collect();
    for handle in handles {
      handle.cancel();
    }
    let task_li: Vec<JoinHandle<()>> = self.tasks.borrow_mut().drain().map(|(_, t)| t).collect();
    for task in task_li {
      task.abort();
    }
    let mut st = self.state.borrow_mut();
    st.metrics.active_conn_tasks = st.metrics.active_conn_tasks.saturating_sub(1);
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
  state: Rc<RefCell<ServerState>>,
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
      state: Rc::new(RefCell::new(ServerState::new(limits))),
    }
  }

  /// Signals graceful hot-restart draining: stops accepting new connections while in-flight RPCs finish.
  pub fn begin_drain(&self) {
    self.endpoint.begin_drain();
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
    self.state.borrow().metrics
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
  state: Rc<RefCell<ServerState>>,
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
      state: Rc::new(RefCell::new(ServerState::new(limits))),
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
    self.state.borrow().metrics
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
  state: &Rc<RefCell<ServerState>>,
  conn: PlainConn<D>,
  handler: H,
) {
  let state = Rc::clone(state);
  spawn_local(async move {
    let cancels = Rc::new(RefCell::new(HashMap::new()));
    let tasks = Rc::new(RefCell::new(HashMap::new()));
    state.borrow_mut().metrics.active_conn_tasks += 1;
    let _conn_guard = ConnGuard {
      state: Rc::clone(&state),
      cancels: Rc::clone(&cancels),
      tasks: Rc::clone(&tasks),
    };
    while let Ok(stream) = conn.accept_bidi().await {
      let stream_id = stream.id();
      let h_inner = handler.clone();
      let st_inner = Rc::clone(&state);
      let cancels_inner = Rc::clone(&cancels);
      let tasks_inner = Rc::clone(&tasks);
      let handle = spawn_local(async move {
        let _task_guard = StreamTaskGuard {
          tasks: tasks_inner,
          stream_id,
        };
        dispatch_stream(h_inner, st_inner, cancels_inner, stream).await;
      });
      tasks.borrow_mut().insert(stream_id, handle);
    }
  });
}

async fn dispatch_stream<D: UdpDriver + 'static, H: RpcHandler<D> + 'static>(
  handler: H,
  state: Rc<RefCell<ServerState>>,
  cancels: Rc<RefCell<HashMap<u64, CancelHandle>>>,
  mut stream: PlainStream<D>,
) {
  let max_frame = state.borrow().limits.max_frame_bytes;
  let Ok(Some(first)) = read_frame_limited(&mut stream, max_frame).await else {
    return;
  };
  let arrival = Instant::now();
  if first.kind == MsgKind::Cancel {
    if first.payload.len() == 8 {
      let target_id = u64::from_le_bytes([
        first.payload[0],
        first.payload[1],
        first.payload[2],
        first.payload[3],
        first.payload[4],
        first.payload[5],
        first.payload[6],
        first.payload[7],
      ]);
      if let Some(handle) = cancels.borrow().get(&target_id) {
        handle.cancel();
        state.borrow_mut().metrics.canceled_mid_flight += 1;
      }
    }
    return;
  }

  let deadline = first
    .timeout_ms
    .map(|ms| arrival + Duration::from_millis(ms));
  if first.timeout_ms == Some(0) || deadline.is_some_and(|d| Instant::now() >= d) {
    state.borrow_mut().metrics.rejected_expired += 1;
    let _ = send_err(
      &mut stream,
      first.service_id,
      first.method_id,
      ERR_DEADLINE_EXCEEDED,
      "deadline exceeded",
    )
    .await;
    return;
  }

  let (cancel_handle, cancel_token) = CancelHandle::new();
  let stream_id = stream.id();
  cancels
    .borrow_mut()
    .insert(stream_id, cancel_handle.clone());
  let _cancel_guard = CancelRegGuard {
    cancels: Rc::clone(&cancels),
    stream_id,
  };

  let permit = match acquire_permit(&state, first.payload.len(), deadline, &cancel_token).await {
    Ok(p) => p,
    Err(RpcErr::Timeout) => {
      state.borrow_mut().metrics.rejected_expired += 1;
      let _ = send_err(
        &mut stream,
        first.service_id,
        first.method_id,
        ERR_DEADLINE_EXCEEDED,
        "deadline exceeded while queued",
      )
      .await;
      return;
    }
    Err(RpcErr::Canceled) => {
      let _ = send_err(
        &mut stream,
        first.service_id,
        first.method_id,
        ERR_CANCELED,
        "canceled while queued",
      )
      .await;
      return;
    }
    Err(_) => {
      state.borrow_mut().metrics.rejected_overloaded += 1;
      let _ = send_err(
        &mut stream,
        first.service_id,
        first.method_id,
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
    state.borrow_mut().metrics.rejected_expired += 1;
    let _ = send_err(
      &mut stream,
      first.service_id,
      first.method_id,
      ERR_DEADLINE_EXCEEDED,
      "deadline exceeded before dispatch",
    )
    .await;
    return;
  }
  if cancel_token.is_canceled() {
    drop(permit);
    let _ = send_err(
      &mut stream,
      first.service_id,
      first.method_id,
      ERR_CANCELED,
      "canceled before dispatch",
    )
    .await;
    return;
  }

  let _timer_guard = deadline.map(|d| {
    let now = Instant::now();
    let dur = if d > now {
      d.duration_since(now)
    } else {
      Duration::ZERO
    };
    let h = cancel_handle.clone();
    AbortOnDrop(Some(spawn_local(async move {
      sleep(dur).await;
      h.cancel();
    })))
  });

  let ctx = CallCtx::new(deadline, cancel_token, first.idem_key);
  let _ = handler.handle(ctx, first, stream).await;
  drop(permit);
}

async fn acquire_permit(
  state: &Rc<RefCell<ServerState>>,
  bytes: usize,
  deadline: Option<Instant>,
  cancel_token: &CancelToken,
) -> RpcResult<StreamPermit> {
  let wait_id = {
    let mut st = state.borrow_mut();
    if bytes > st.limits.max_inflight_bytes {
      return Err(RpcErr::Overloaded);
    }
    if st.queue.is_empty() && st.can_admit(bytes) {
      st.metrics.inflight_streams += 1;
      st.metrics.inflight_bytes += bytes;
      return Ok(StreamPermit {
        state: Rc::clone(state),
        bytes,
      });
    }
    if st.metrics.queued_streams >= st.limits.max_queued_streams {
      return Err(RpcErr::Overloaded);
    }
    let id = st.next_waiter_id;
    st.next_waiter_id += 1;
    st.queue.push_back(id);
    st.waiters.insert(
      id,
      Waiter {
        bytes,
        waker: None,
        granted: false,
      },
    );
    st.metrics.queued_streams += 1;
    id
  };

  let wait_fut = QueueWaiterFut {
    state: Rc::clone(state),
    id: wait_id,
    bytes,
    done: false,
  };
  match deadline {
    Some(d) => {
      let now = Instant::now();
      let rem = if d > now {
        d.duration_since(now)
      } else {
        return Err(RpcErr::Timeout);
      };
      match select(select(wait_fut, sleep(rem)), cancel_token.cancelled()).await {
        Either::Left(Either::Left(permit)) => Ok(permit),
        Either::Left(Either::Right(())) => Err(RpcErr::Timeout),
        Either::Right(()) => Err(RpcErr::Canceled),
      }
    }
    None => match select(wait_fut, cancel_token.cancelled()).await {
      Either::Left(permit) => Ok(permit),
      Either::Right(()) => Err(RpcErr::Canceled),
    },
  }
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
