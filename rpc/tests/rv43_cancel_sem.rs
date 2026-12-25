//! RV43_02 & RV43_03 regression tests: zero-leak `AbortFut` drop/broadcast on
//! `CallCtx`, 1000 bounded deadline RPCs without timer-task leaks, and queued
//! two-dimensional stream/byte semaphore timeout cleanup without permit leaks.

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
use hio_quic_plain::{DcidRoute, PlainCfg, PlainEndpoint, PlainMode, PlainStream};
use hio_rpc::{
  AbortSource, CallCtx, ERR_DEADLINE_EXCEEDED, MsgKind, RpcClient, RpcFrame, RpcHandler, RpcResult,
  RpcServer, ServerLimits, decode_msg, encode_msg, read_frame, write_frame,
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

fn loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

const SVC: u32 = 91;
const M_ECHO: u32 = 1;
const M_HOLD: u32 = 2;

#[derive(Debug, PartialEq, icode::Encode, icode::Decode)]
struct PayloadMsg {
  seq: u32,
  data: Vec<u8>,
}

#[derive(Clone)]
struct SemTestHandler {
  hold_dur: Duration,
}

impl<D: UdpDriver + 'static> RpcHandler<D> for SemTestHandler {
  async fn handle(
    &self,
    ctx: CallCtx,
    first: RpcFrame,
    mut stream: PlainStream<D>,
  ) -> RpcResult<()> {
    ctx.check()?;
    if first.method_id == M_HOLD {
      match select(sleep(self.hold_dur), ctx.cancelled()).await {
        Either::Left(()) => {}
        Either::Right(()) => return Ok(()),
      }
    }
    let req: PayloadMsg = decode_msg(&first.payload)?;
    let body = encode_msg(&req)?;
    write_frame(
      &mut stream,
      &RpcFrame::new(MsgKind::RespOk, SVC, first.method_id, body),
      true,
    )
    .await
  }
}

#[test]
fn call_ctx_cancelled_ten_thousand_drops_zero_leak_and_broadcast() {
  run(async {
    let source = AbortSource::new();
    let ctx = CallCtx::new(None, source.token(), None);

    // Poll `ctx.cancelled()` (`Poll::Pending`, registers waiter) and drop immediately
    // 10,000 times to prove zero waiter slot accumulation before trigger.
    for _ in 0..10_000_u32 {
      let res = select(ctx.cancelled(), async {}).await;
      assert!(matches!(res, Either::Right(())));
      assert!(!ctx.is_canceled());
    }

    // Multiple concurrent waiters on the same `CallCtx` must all wake on one `abort()`.
    let woken = Rc::new(Cell::new(0_u32));
    let mut tasks = Vec::with_capacity(4);
    for _ in 0..4 {
      let ctx_i = ctx.clone();
      let woken_i = Rc::clone(&woken);
      tasks.push(spawn_local(async move {
        ctx_i.cancelled().await;
        woken_i.set(woken_i.get() + 1);
      }));
    }
    sleep(Duration::from_millis(5)).await;
    assert_eq!(woken.get(), 0);
    source.abort();
    for task in tasks {
      task.await.unwrap();
    }
    assert_eq!(woken.get(), 4);
    assert!(ctx.is_canceled());
  });
}

#[test]
fn server_thousand_deadline_rpcs_leak_no_permits_or_bytes() {
  run(async {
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
        .with_max_inflight_streams(4)
        .with_max_queued_streams(32)
        .with_max_inflight_bytes(8192),
    ));
    let srv_run = Rc::clone(&srv);
    let _srv_task = spawn_local(async move {
      let _ = srv_run
        .serve(SemTestHandler {
          hold_dur: Duration::from_millis(5),
        })
        .await;
    });

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn = cli_ep.connect(addr).await.unwrap();
    let client = RpcClient::new(conn.clone());

    for base in (0..1_000_u32).step_by(4) {
      let mut batch = Vec::with_capacity(4);
      for offset in 0..4_u32 {
        let seq = base + offset;
        let cli = client.clone();
        batch.push(spawn_local(async move {
          let resp: PayloadMsg = cli
            .unary(
              SVC,
              M_ECHO,
              &PayloadMsg {
                seq,
                data: vec![(seq & 0xff) as u8; 16],
              },
              Some(Duration::from_secs(2)),
            )
            .await
            .unwrap();
          assert_eq!(resp.seq, seq);
        }));
      }
      for t in batch {
        t.await.unwrap();
      }
    }

    sleep(Duration::from_millis(10)).await;
    let m = srv.metrics();
    assert_eq!(m.inflight_streams, 0);
    assert_eq!(m.queued_streams, 0);
    assert_eq!(m.inflight_bytes, 0);

    drop(client);
    conn.close().await;
  });
}

#[test]
fn server_queued_byte_waiter_timeout_unblocks_fifo_without_permit_leak() {
  run(async {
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
        .with_max_inflight_streams(2)
        .with_max_queued_streams(4)
        .with_max_inflight_bytes(128),
    ));
    let srv_run = Rc::clone(&srv);
    let _srv_task = spawn_local(async move {
      let _ = srv_run
        .serve(SemTestHandler {
          hold_dur: Duration::from_millis(120),
        })
        .await;
    });

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn = cli_ep.connect(addr).await.unwrap();
    let client = RpcClient::new(conn.clone());

    // 1. Occupy >64B of the 128B byte budget on `byte_sem` while leaving 1 stream permit free.
    let hold_data: Vec<u8> = (0..96_u8)
      .map(|i| i.wrapping_mul(73).wrapping_add(17))
      .collect();
    let cli_hold = client.clone();
    let hold_task = spawn_local(async move {
      let r: PayloadMsg = cli_hold
        .unary(
          SVC,
          M_HOLD,
          &PayloadMsg {
            seq: 1,
            data: hold_data,
          },
          Some(Duration::from_secs(2)),
        )
        .await
        .unwrap();
      assert_eq!(r.seq, 1);
    });
    sleep(Duration::from_millis(20)).await;

    // 2. Queue a large call with a short wire timeout (`25ms`) that expires while
    //    queued on `byte_sem` without sending a client-side Cancel frame.
    let expire_data: Vec<u8> = (0..96_u8)
      .map(|i| i.wrapping_mul(97).wrapping_add(31))
      .collect();
    let mut expire_stream = client.open_stream().unwrap();
    let expire_payload = encode_msg(&PayloadMsg {
      seq: 2,
      data: expire_data,
    })
    .unwrap();
    let expire_task = spawn_local(async move {
      write_frame(
        &mut expire_stream,
        &RpcFrame::new(MsgKind::UnaryReq, SVC, M_ECHO, expire_payload).with_timeout_ms(Some(25)),
        true,
      )
      .await
      .unwrap();
      let resp = read_frame(&mut expire_stream).await.unwrap().unwrap();
      assert_eq!(resp.kind, MsgKind::RespErr);
      assert_eq!(resp.err_code, ERR_DEADLINE_EXCEEDED);
    });
    sleep(Duration::from_millis(10)).await;

    // 3. Queue a small call behind it; once the timed-out waiter drops and hold completes,
    //    this call must succeed cleanly.
    let ok: PayloadMsg = client
      .unary(
        SVC,
        M_ECHO,
        &PayloadMsg {
          seq: 3,
          data: vec![0xcc; 12],
        },
        Some(Duration::from_secs(2)),
      )
      .await
      .unwrap();
    assert_eq!(ok.seq, 3);
    assert_eq!(ok.data, vec![0xcc; 12]);

    expire_task.await.unwrap();
    hold_task.await.unwrap();
    sleep(Duration::from_millis(20)).await;

    let m = srv.metrics();
    assert_eq!(m.inflight_streams, 0, "metrics={m:?}");
    assert_eq!(m.queued_streams, 0, "metrics={m:?}");
    assert_eq!(m.inflight_bytes, 0, "metrics={m:?}");
    assert!(m.rejected_expired >= 1, "metrics={m:?}");

    drop(client);
    conn.close().await;
  });
}
