//! E02 acceptance tests: frame v2, relative timeout budgets, clock skew immunity,
//! first-frame and mid-execution cancellation, idempotent retry deduplication,
//! admission overload rejection, and connection-exit resource cleanup.

use std::{
  cell::{Cell, RefCell},
  future::Future,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  rc::Rc,
  time::Duration,
};

use hio_exec::{Either, Executor, select, sleep, spawn_local};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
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

fn run<F: Future>(fut: F) -> F::Output {
  let (driver, _wake) = PlatDriver::new(&DriverCfg::new()).expect("native driver");
  let core = NetCore::new(Rc::clone(&driver));
  let prev = CURRENT_NET.with(|slot| slot.borrow_mut().replace(core));
  let _guard = NetGuard(prev);
  Executor::new(driver).block_on(fut)
}

fn current_net_core() -> NetCore<PlatDriver> {
  CURRENT_NET.with(|slot| {
    slot
      .borrow()
      .as_ref()
      .expect("current_net_core called outside run")
      .clone()
  })
}
use hio_quic_plain::{DcidRoute, PlainCfg, PlainEndpoint, PlainMode, PlainStream};
use hio_rpc::{
  AbortSource, CallBudget, CallCtx, CallOpts, ExpBackoff, FRAME_VER, IdemBegin, IdemOutcome,
  IdemState, IdemTable, MsgKind, RetryPolicy, RpcClient, RpcErr, RpcFrame, RpcHandler, RpcResult,
  RpcServer, ServerLimits, decode_msg, encode_msg, read_frame, send_err, write_frame,
};

const SVC: u32 = 42;
const M_ECHO: u32 = 1;
const M_HOLD: u32 = 2;
const M_WRITE_IDEM: u32 = 3;

#[derive(Debug, PartialEq, icode::Encode, icode::Decode)]
struct TextMsg {
  text: String,
}

#[derive(Clone)]
struct E02Handler {
  invoked: Rc<Cell<u64>>,
  canceled_inside: Rc<Cell<u64>>,
  commit_cnt: Rc<Cell<u64>>,
  drop_first_reply: Rc<Cell<bool>>,
  idem: IdemTable,
  hold_dur: Duration,
}

impl E02Handler {
  fn new(hold_dur: Duration) -> Self {
    Self {
      invoked: Rc::new(Cell::new(0)),
      canceled_inside: Rc::new(Cell::new(0)),
      commit_cnt: Rc::new(Cell::new(0)),
      drop_first_reply: Rc::new(Cell::new(false)),
      idem: IdemTable::new(64, Duration::from_secs(30)),
      hold_dur,
    }
  }
}

impl<D: UdpDriver + 'static> RpcHandler<D> for E02Handler {
  async fn handle(
    &self,
    ctx: CallCtx,
    first: RpcFrame,
    mut stream: PlainStream<D>,
  ) -> RpcResult<()> {
    self.invoked.set(self.invoked.get() + 1);
    match (first.service_id, first.method_id) {
      (SVC, M_ECHO) => {
        ctx.check()?;
        write_frame(
          &mut stream,
          &RpcFrame::new(MsgKind::RespOk, SVC, M_ECHO, first.payload),
          true,
        )
        .await
      }
      (SVC, M_HOLD) => match select(sleep(self.hold_dur), ctx.cancelled()).await {
        Either::Left(()) => {
          write_frame(
            &mut stream,
            &RpcFrame::new(MsgKind::RespOk, SVC, M_HOLD, first.payload),
            true,
          )
          .await
        }
        Either::Right(()) => {
          self.canceled_inside.set(self.canceled_inside.get() + 1);
          Ok(())
        }
      },
      (SVC, M_WRITE_IDEM) => {
        let Some(key) = ctx.idem_key() else {
          return send_err(&mut stream, SVC, M_WRITE_IDEM, 400, "missing idem key").await;
        };
        let payload = match self.idem.begin(key) {
          IdemBegin::Execute(guard) => {
            ctx.check()?;
            let req: TextMsg = decode_msg(&first.payload)?;
            self.commit_cnt.set(self.commit_cnt.get() + 1);
            let encoded = encode_msg(&TextMsg {
              text: format!("committed:{}", req.text),
            })?;
            guard.commit(IdemOutcome::Ok(encoded.clone()));
            if self.drop_first_reply.replace(false) {
              // Simulate lost reply after commit by closing stream without sending response.
              return Ok(());
            }
            encoded
          }
          IdemBegin::Cached(IdemOutcome::Ok(bytes)) => bytes,
          IdemBegin::Cached(IdemOutcome::Err { code, msg }) => {
            return send_err(&mut stream, SVC, M_WRITE_IDEM, code, &msg).await;
          }
          IdemBegin::InFlight(waiter) => match waiter.wait().await {
            Some(IdemOutcome::Ok(bytes)) => bytes,
            Some(IdemOutcome::Err { code, msg }) => {
              return send_err(&mut stream, SVC, M_WRITE_IDEM, code, &msg).await;
            }
            None => {
              return send_err(&mut stream, SVC, M_WRITE_IDEM, 500, "in-flight aborted").await;
            }
          },
          IdemBegin::Full => {
            return send_err(&mut stream, SVC, M_WRITE_IDEM, 429, "idem table full").await;
          }
        };
        write_frame(
          &mut stream,
          &RpcFrame::new(MsgKind::RespOk, SVC, M_WRITE_IDEM, payload),
          true,
        )
        .await
      }
      _ => {
        send_err(
          &mut stream,
          first.service_id,
          first.method_id,
          404,
          "not found",
        )
        .await
      }
    }
  }
}

fn loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[test]
fn frame_v2_roundtrip_and_rejects_v1_and_unknown_flags() {
  run(async {
    let ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let addr = ep.local_addr().unwrap();
    let srv_task = spawn_local(async move {
      let conn = ep.accept().await.unwrap();
      // 1) v2 valid roundtrip
      let mut s1 = conn.accept_bidi().await.unwrap();
      let f = read_frame(&mut s1).await.unwrap().unwrap();
      assert_eq!(f.timeout_ms, Some(1234));
      assert_eq!(f.hlc_ms, Some(999_999_999));
      assert_eq!(f.idem_key, Some(0xdead_beef_cafe_babe));
      assert_eq!(f.payload, b"ok");
      // 2) v1 frame rejected
      let mut s2 = conn.accept_bidi().await.unwrap();
      let e2 = read_frame(&mut s2).await.unwrap_err();
      assert!(matches!(e2, RpcErr::Codec(_)));
      // 3) unknown flag rejected
      let mut s3 = conn.accept_bidi().await.unwrap();
      let e3 = read_frame(&mut s3).await.unwrap_err();
      assert!(matches!(e3, RpcErr::Codec(_)));
    });

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn = cli_ep.connect(addr).await.unwrap();

    let mut s1 = conn.open_bidi().unwrap();
    write_frame(
      &mut s1,
      &RpcFrame::new(MsgKind::UnaryReq, 1, 2, b"ok".to_vec())
        .with_timeout_ms(Some(1234))
        .with_hlc_ms(Some(999_999_999))
        .with_idem_key(Some(0xdead_beef_cafe_babe)),
      true,
    )
    .await
    .unwrap();

    let mut s2 = conn.open_bidi().unwrap();
    let mut bad_ver = RpcFrame::new(MsgKind::UnaryReq, 1, 2, Vec::new())
      .encode()
      .unwrap();
    bad_ver[0] = 1;
    s2.send_and_finish(&bad_ver).await.unwrap();

    let mut s3 = conn.open_bidi().unwrap();
    let mut bad_flag = RpcFrame::new(MsgKind::UnaryReq, 1, 2, Vec::new())
      .encode()
      .unwrap();
    bad_flag[0] = FRAME_VER;
    bad_flag[2] = 0x80;
    s3.send_and_finish(&bad_flag).await.unwrap();

    srv_task.await.unwrap();
  });
}

#[test]
fn queued_expiry_clock_skew_and_zero_timeout_have_no_side_effects() {
  run(async {
    let handler = E02Handler::new(Duration::from_millis(180));
    let invoked = Rc::clone(&handler.invoked);

    let ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let addr = ep.local_addr().unwrap();
    let srv = RpcServer::with_limits(
      ep,
      ServerLimits::default()
        .with_max_inflight_streams(1)
        .with_max_queued_streams(8),
    );
    let srv_obs = Rc::new(srv);
    let srv_run = Rc::clone(&srv_obs);
    let _srv_task = spawn_local(async move {
      let _ = srv_run.serve(handler).await;
    });

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn = cli_ep.connect(addr).await.unwrap();
    let client = RpcClient::new(conn.clone());

    // Wild past and future HLC values must not affect relative timeout semantics.
    let past_ok: TextMsg = client
      .unary_with_opts(
        SVC,
        M_ECHO,
        &TextMsg {
          text: String::from("skew-past"),
        },
        CallOpts::default()
          .with_timeout(Duration::from_secs(1))
          .with_hlc_ms(1),
      )
      .await
      .unwrap();
    assert_eq!(past_ok.text, "skew-past");

    let future_ok: TextMsg = client
      .unary_with_opts(
        SVC,
        M_ECHO,
        &TextMsg {
          text: String::from("skew-future"),
        },
        CallOpts::default()
          .with_timeout(Duration::from_secs(1))
          .with_hlc_ms(u64::MAX / 2),
      )
      .await
      .unwrap();
    assert_eq!(future_ok.text, "skew-future");

    // Explicit wire timeout_ms = Some(0) is rejected before dispatch with zero side effects.
    let before_zero = invoked.get();
    let mut s_zero = client.open_stream().unwrap();
    write_frame(
      &mut s_zero,
      &RpcFrame::new(
        MsgKind::UnaryReq,
        SVC,
        M_ECHO,
        encode_msg(&TextMsg {
          text: String::from("expired"),
        })
        .unwrap(),
      )
      .with_timeout_ms(Some(0)),
      true,
    )
    .await
    .unwrap();
    let zero_resp = read_frame(&mut s_zero).await.unwrap().unwrap();
    assert_eq!(zero_resp.kind, MsgKind::RespErr);
    assert_eq!(zero_resp.err_code, hio_rpc::ERR_DEADLINE_EXCEEDED);
    assert_eq!(invoked.get(), before_zero);

    // Occupy the single inflight slot, then queue a short-budget call that expires while queued.
    let before_q = invoked.get();
    let cli_hold = client.clone();
    let hold_task = spawn_local(async move {
      let r: RpcResult<TextMsg> = cli_hold
        .unary(
          SVC,
          M_HOLD,
          &TextMsg {
            text: String::from("hold"),
          },
          Some(Duration::from_secs(2)),
        )
        .await;
      assert_eq!(r.unwrap().text, "hold");
    });
    sleep(Duration::from_millis(25)).await;

    let queued_res: RpcResult<TextMsg> = client
      .unary(
        SVC,
        M_ECHO,
        &TextMsg {
          text: String::from("queued-expire"),
        },
        Some(Duration::from_millis(40)),
      )
      .await;
    assert_eq!(queued_res, Err(RpcErr::Timeout));
    hold_task.await.unwrap();
    sleep(Duration::from_millis(30)).await;

    // Only the hold request ran; the queued expired request produced zero invocations.
    assert_eq!(invoked.get(), before_q + 1);
    assert!(srv_obs.metrics().rejected_expired >= 2);
  });
}

#[test]
fn first_frame_and_mid_execution_cancel_and_cleanup() {
  run(async {
    let handler = E02Handler::new(Duration::from_millis(800));
    let invoked = Rc::clone(&handler.invoked);
    let canceled_inside = Rc::clone(&handler.canceled_inside);

    let ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let addr = ep.local_addr().unwrap();
    let srv = Rc::new(RpcServer::new(ep));
    let srv_run = Rc::clone(&srv);
    let _srv_task = spawn_local(async move {
      let _ = srv_run.serve(handler).await;
    });

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn = cli_ep.connect(addr).await.unwrap();
    let client = RpcClient::new(conn.clone());

    // First-frame cancel never invokes handler.
    let mut cs = client.open_stream().unwrap();
    client.cancel(&mut cs, SVC, M_ECHO).await.unwrap();
    drop(cs);
    sleep(Duration::from_millis(20)).await;
    assert_eq!(invoked.get(), 0);

    // Mid-execution cancel wakes handler via ctx.cancelled().
    let cancel_source = AbortSource::new();
    let cancel_token = cancel_source.token();
    let cli_hold = client.clone();
    let call_task = spawn_local(async move {
      cli_hold
        .unary_with_opts::<TextMsg, TextMsg>(
          SVC,
          M_HOLD,
          &TextMsg {
            text: String::from("long"),
          },
          CallOpts::default()
            .with_timeout(Duration::from_secs(3))
            .with_cancel(cancel_token),
        )
        .await
    });
    sleep(Duration::from_millis(40)).await;
    cancel_source.abort();
    assert_eq!(call_task.await.unwrap(), Err(RpcErr::Canceled));
    sleep(Duration::from_millis(60)).await;
    assert_eq!(canceled_inside.get(), 1);
    assert!(srv.metrics().canceled_mid_flight >= 1);

    // Closing client connection zeroes all server task, stream, and byte counters.
    drop(client);
    conn.close().await;
    sleep(Duration::from_millis(80)).await;
    let m = srv.metrics();
    assert_eq!(m.inflight_streams, 0);
    assert_eq!(m.queued_streams, 0);
    assert_eq!(m.inflight_bytes, 0);
    assert_eq!(m.active_conn_tasks, 0);
  });
}

#[test]
fn committed_write_lost_reply_deduplicates_via_idempotency_key() {
  run(async {
    let handler = E02Handler::new(Duration::from_millis(10));
    handler.drop_first_reply.set(true);
    let commit_cnt = Rc::clone(&handler.commit_cnt);
    let idem = handler.idem.clone();

    let ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let addr = ep.local_addr().unwrap();
    let srv = RpcServer::new(ep);
    let _srv_task = spawn_local(async move {
      let _ = srv.serve(handler).await;
    });

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn = cli_ep.connect(addr).await.unwrap();
    let client = RpcClient::new(conn);

    let idem_key = 0x1234_5678_9abc_def0;
    let resp: TextMsg = client
      .unary_idempotent_retry(
        SVC,
        M_WRITE_IDEM,
        &TextMsg {
          text: String::from("op-1"),
        },
        CallOpts::default()
          .with_budget(CallBudget::from_timeout(Duration::from_secs(2)))
          .with_idem_key(idem_key),
        RetryPolicy::new(
          Some(Duration::from_millis(500)),
          3,
          ExpBackoff::new(10_000, 10_000, 0),
        ),
      )
      .await
      .unwrap();
    assert_eq!(resp.text, "committed:op-1");
    assert_eq!(commit_cnt.get(), 1);
    assert!(matches!(
      idem.query(idem_key),
      Some(IdemState::Done(IdemOutcome::Ok(_)))
    ));
  });
}

#[test]
fn server_rejects_overload_when_queue_or_bytes_full() {
  run(async {
    let handler = E02Handler::new(Duration::from_millis(150));

    let ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let addr = ep.local_addr().unwrap();
    let srv = Rc::new(RpcServer::with_limits(
      ep,
      ServerLimits::default()
        .with_max_inflight_streams(1)
        .with_max_queued_streams(0)
        .with_max_inflight_bytes(64),
    ));
    let srv_run = Rc::clone(&srv);
    let _srv_task = spawn_local(async move {
      let _ = srv_run.serve(handler).await;
    });

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn = cli_ep.connect(addr).await.unwrap();
    let client = RpcClient::new(conn.clone());

    // Payload larger than max_inflight_bytes is rejected immediately.
    let big_res: RpcResult<TextMsg> = client
      .unary(
        SVC,
        M_ECHO,
        &TextMsg {
          text: "z".repeat(128),
        },
        Some(Duration::from_secs(1)),
      )
      .await;
    assert_eq!(big_res, Err(RpcErr::Overloaded));

    // Occupy single inflight slot; second concurrent call overflows queue=0.
    let cli_hold = client.clone();
    let hold_task = spawn_local(async move {
      let r: RpcResult<TextMsg> = cli_hold
        .unary(
          SVC,
          M_HOLD,
          &TextMsg {
            text: String::from("h"),
          },
          Some(Duration::from_secs(2)),
        )
        .await;
      assert_eq!(r.unwrap().text, "h");
    });
    sleep(Duration::from_millis(25)).await;
    let overflow_res: RpcResult<TextMsg> = client
      .unary(
        SVC,
        M_ECHO,
        &TextMsg {
          text: String::from("x"),
        },
        Some(Duration::from_secs(1)),
      )
      .await;
    assert_eq!(overflow_res, Err(RpcErr::Overloaded));
    hold_task.await.unwrap();
    assert!(srv.metrics().rejected_overloaded >= 2);
  });
}
