//! EX2_16 tests: `hio_ctrl::ExpBackoff`, `AbortableBackoff`, and `DeadlineCheck`
//! integration in `CallBudget`, `CallCtx`, and `unary_idempotent_retry`.

use std::{
  cell::{Cell, RefCell},
  future::Future,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  rc::Rc,
  time::{Duration, Instant},
};

use hio_exec::{Executor, sleep, spawn_local};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
use hio_quic_plain::{DcidRoute, PlainCfg, PlainEndpoint, PlainMode, PlainStream};
use hio_rpc::{
  AbortSource, CallBudget, CallCtx, CallOpts, ExpBackoff, MsgKind, RetryPolicy, RpcClient, RpcErr,
  RpcFrame, RpcHandler, RpcResult, RpcServer, write_frame,
};
use hio_trait::{DriverCfg, UdpDriver};

thread_local! {
  static CURRENT_NET: RefCell<Option<NetCore<PlatDriver>>> = const { RefCell::new(None) };
}

struct NetGuard(Option<NetCore<PlatDriver>>);

impl Drop for NetGuard {
  fn drop(&mut self) {
    let prev = self.0.take();
    CURRENT_NET.with(|slot| {
      *slot.borrow_mut() = prev;
    });
  }
}

fn run<F: Future<Output = ()>>(fut: F) {
  let driver_res = PlatDriver::new(&DriverCfg::new());
  assert!(driver_res.is_ok(), "native driver init failed");
  let Ok((driver, _wake)) = driver_res else {
    return;
  };
  let core = NetCore::new(Rc::clone(&driver));
  let prev = CURRENT_NET.with(|slot| slot.borrow_mut().replace(core));
  let _guard = NetGuard(prev);
  Executor::new(driver).block_on(fut);
}

fn current_net_core() -> Option<NetCore<PlatDriver>> {
  CURRENT_NET.with(|slot| slot.borrow().clone())
}

const SVC: u32 = 88;
const M_IDEM: u32 = 1;

#[derive(Debug, PartialEq, icode::Encode, icode::Decode)]
struct EchoMsg {
  seq: u32,
}

#[derive(Clone)]
struct RetryTestHandler {
  fail_first: Rc<Cell<u32>>,
  reply_delay: Duration,
  hit_times: Rc<RefCell<Vec<Instant>>>,
  first_hit: Rc<Cell<bool>>,
}

impl RetryTestHandler {
  fn new(fail_first: u32, reply_delay: Duration) -> Self {
    Self {
      fail_first: Rc::new(Cell::new(fail_first)),
      reply_delay,
      hit_times: Rc::new(RefCell::new(Vec::new())),
      first_hit: Rc::new(Cell::new(false)),
    }
  }
}

impl<D: UdpDriver + 'static> RpcHandler<D> for RetryTestHandler {
  async fn handle(
    &self,
    ctx: CallCtx,
    first: RpcFrame,
    mut stream: PlainStream<D>,
  ) -> RpcResult<()> {
    self.hit_times.borrow_mut().push(Instant::now());
    self.first_hit.set(true);
    if !self.reply_delay.is_zero() {
      sleep(self.reply_delay).await;
    }
    let rem = self.fail_first.get();
    if rem > 0 {
      self.fail_first.set(rem - 1);
      // Drop stream without a reply so client sees a retryable RpcErr::Closed.
      return Ok(());
    }
    ctx.check()?;
    write_frame(
      &mut stream,
      &RpcFrame::new(
        MsgKind::RespOk,
        first.service_id,
        first.method_id,
        first.payload,
      ),
      true,
    )
    .await
  }
}

fn loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

async fn setup_pair(handler: RetryTestHandler) -> Option<RpcClient<PlatDriver>> {
  let Some(core) = current_net_core() else {
    assert!(current_net_core().is_some(), "missing net core");
    return None;
  };
  let srv_ep_res = PlainEndpoint::bind(
    core.clone(),
    loopback(),
    PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
  );
  assert!(
    srv_ep_res.is_ok(),
    "server bind failed: {:?}",
    srv_ep_res.err()
  );
  let Ok(srv_ep) = srv_ep_res else {
    return None;
  };
  let addr_res = srv_ep.local_addr();
  assert!(addr_res.is_ok(), "local_addr failed: {:?}", addr_res.err());
  let Ok(addr) = addr_res else {
    return None;
  };
  let srv = RpcServer::new(srv_ep);
  let _srv_task = spawn_local(async move {
    let _ = srv.serve(handler).await;
  });

  let cli_ep_res = PlainEndpoint::bind(
    core,
    loopback(),
    PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
  );
  assert!(
    cli_ep_res.is_ok(),
    "client bind failed: {:?}",
    cli_ep_res.err()
  );
  let Ok(cli_ep) = cli_ep_res else {
    return None;
  };
  let conn_res = cli_ep.connect(addr).await;
  assert!(conn_res.is_ok(), "connect failed: {:?}", conn_res.err());
  let Ok(conn) = conn_res else {
    return None;
  };
  Some(RpcClient::new(conn))
}

#[test]
fn call_budget_and_ctx_delegate_to_deadline_check() {
  let live_deadline = Instant::now() + Duration::from_millis(5);
  let live = CallBudget::from_deadline(live_deadline);
  assert_eq!(live.deadline(), live_deadline);
  assert_eq!(live.as_check().deadline(), Some(live_deadline));
  assert!(!live.is_expired());
  assert!(live.remaining().is_some());
  assert!(live.remaining_ms().is_some_and(|ms| ms >= 1));

  let past = Instant::now() - Duration::from_millis(5);
  let expired = CallBudget::from_deadline(past);
  assert!(expired.is_expired());
  assert_eq!(expired.remaining(), None);
  assert_eq!(expired.remaining_ms(), None);

  let sub_ms = CallBudget::from_timeout(Duration::from_micros(250));
  if !sub_ms.is_expired() {
    assert!(sub_ms.remaining_ms().is_some_and(|ms| ms >= 1));
  }

  let abort = AbortSource::new();
  let ctx_live = CallCtx::new(Some(live_deadline), abort.token(), Some(42));
  assert_eq!(ctx_live.deadline(), Some(live_deadline));
  assert_eq!(ctx_live.deadline_check().deadline(), Some(live_deadline));
  assert!(!ctx_live.is_expired());
  assert!(ctx_live.remaining().is_some());
  assert!(ctx_live.check().is_ok());

  let ctx_expired = CallCtx::new(Some(past), abort.token(), None);
  assert!(ctx_expired.is_expired());
  assert_eq!(ctx_expired.remaining(), None);
  assert_eq!(ctx_expired.check(), Err(RpcErr::Timeout));
}

#[test]
fn retry_backoff_grows_with_jitter_and_succeeds() {
  let policy_backoff = ExpBackoff::new(8_000, 32_000, 2);
  assert_eq!(policy_backoff.ceiling_us(0), 8_000);
  assert_eq!(policy_backoff.ceiling_us(1), 16_000);
  assert_eq!(policy_backoff.ceiling_us(2), 32_000);
  assert_eq!(policy_backoff.ceiling_us(3), 32_000);

  let mut min_draw = Duration::MAX;
  let mut max_draw = Duration::ZERO;
  for _ in 0..64 {
    let d = policy_backoff.delay(2);
    assert!(d >= Duration::from_micros(1));
    assert!(d <= Duration::from_micros(32_000));
    min_draw = min_draw.min(d);
    max_draw = max_draw.max(d);
  }
  assert!(min_draw < max_draw, "jittered backoff draws should vary");

  run(async {
    let handler = RetryTestHandler::new(3, Duration::ZERO);
    let hit_times = Rc::clone(&handler.hit_times);
    let Some(client) = setup_pair(handler).await else {
      return;
    };
    let t0 = Instant::now();
    let res: RpcResult<EchoMsg> = client
      .unary_idempotent_retry(
        SVC,
        M_IDEM,
        &EchoMsg { seq: 42 },
        CallOpts::default()
          .with_budget(CallBudget::from_timeout(Duration::from_secs(2)))
          .with_idem_key(101),
        RetryPolicy::new(Some(Duration::from_millis(250)), 4, policy_backoff),
      )
      .await;
    let elapsed = t0.elapsed();
    assert_eq!(res, Ok(EchoMsg { seq: 42 }));
    assert_eq!(hit_times.borrow().len(), 4);
    assert!(
      elapsed < Duration::from_secs(1),
      "bounded retries took {elapsed:?}"
    );
  });
}

#[test]
fn retry_cancel_during_backoff_wait_returns_canceled() {
  run(async {
    let handler = RetryTestHandler::new(8, Duration::ZERO);
    let first_hit = Rc::clone(&handler.first_hit);
    let Some(client) = setup_pair(handler).await else {
      return;
    };

    let src = Rc::new(AbortSource::new());
    let src_task = Rc::clone(&src);
    let _canceler = spawn_local(async move {
      while !first_hit.get() {
        sleep(Duration::from_millis(1)).await;
      }
      sleep(Duration::from_millis(5)).await;
      src_task.abort();
    });

    let t0 = Instant::now();
    let res: RpcResult<EchoMsg> = client
      .unary_idempotent_retry(
        SVC,
        M_IDEM,
        &EchoMsg { seq: 7 },
        CallOpts::default()
          .with_budget(CallBudget::from_timeout(Duration::from_secs(10)))
          .with_cancel(src.token())
          .with_idem_key(202),
        RetryPolicy::new(
          Some(Duration::from_millis(500)),
          5,
          ExpBackoff::new(5_000_000, 5_000_000, 0),
        ),
      )
      .await;
    let elapsed = t0.elapsed();
    assert_eq!(res, Err(RpcErr::Canceled));
    assert!(
      elapsed < Duration::from_millis(500),
      "cancellation during backoff wait took {elapsed:?}"
    );
  });
}

#[test]
fn retry_budget_exhausted_during_backoff_returns_timeout() {
  run(async {
    let handler = RetryTestHandler::new(20, Duration::from_millis(25));
    let hit_times = Rc::clone(&handler.hit_times);
    let Some(client) = setup_pair(handler).await else {
      return;
    };

    let t0 = Instant::now();
    let res: RpcResult<EchoMsg> = client
      .unary_idempotent_retry(
        SVC,
        M_IDEM,
        &EchoMsg { seq: 9 },
        CallOpts::default()
          .with_budget(CallBudget::from_timeout(Duration::from_millis(75)))
          .with_idem_key(303),
        RetryPolicy::new(
          Some(Duration::from_millis(40)),
          10,
          ExpBackoff::new(200_000, 200_000, 0),
        ),
      )
      .await;
    let elapsed = t0.elapsed();
    assert_eq!(res, Err(RpcErr::Timeout));
    assert!(!hit_times.borrow().is_empty());
    assert!(
      elapsed < Duration::from_millis(350),
      "budget-bounded retry took {elapsed:?}"
    );
  });
}
