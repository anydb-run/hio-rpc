//! R01 integration tests: client-side deadline enforcement against stalled
//! remotes, connection health check (`is_closed`), and >1500 sequential RPCs
//! over a single long-lived connection with sliding `MAX_STREAMS_BIDI`.

use std::{
  cell::{Cell, RefCell},
  future::Future,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  rc::Rc,
  time::{Duration, Instant},
};

use hio_exec::{Executor, sleep, spawn_local, timeout};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
use hio_quic_plain::{DcidRoute, PlainCfg, PlainEndpoint, PlainMode, PlainStream};
use hio_rpc::{
  CallBudget, CallCtx, CallOpts, ExpBackoff, MsgKind, RetryPolicy, RpcClient, RpcErr, RpcFrame,
  RpcHandler, RpcResult, RpcServer, write_frame,
};
use hio_trait::{DriverCfg, UdpDriver};
use hio_udp::UdpSock;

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

const SVC: u32 = 77;
const M_ECHO: u32 = 1;

#[derive(Debug, PartialEq, icode::Encode, icode::Decode)]
struct PingMsg {
  seq: u32,
}

#[derive(Clone)]
struct EchoHandler;

impl<D: UdpDriver + 'static> RpcHandler<D> for EchoHandler {
  async fn handle(
    &self,
    _ctx: CallCtx,
    first: RpcFrame,
    mut stream: PlainStream<D>,
  ) -> RpcResult<()> {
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

#[test]
fn client_deadline_fires_against_silent_stalled_server_and_is_closed_tracks_lifecycle() {
  run(async {
    // 1. Default 30s idle timeout: stalled server must fail with Timeout in < 500ms.
    let srv_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();
    let srv = RpcServer::new(srv_ep);
    let _srv_task = spawn_local(async move {
      let _ = srv.serve(EchoHandler).await;
    });

    let gate = Rc::new(Cell::new(true));
    let front = Rc::new(UdpSock::bind(current_net_core(), loopback()).unwrap());
    let front_addr = front.local_addr().unwrap();
    let back = Rc::new(UdpSock::bind(current_net_core(), loopback()).unwrap());
    let stop = Rc::new(Cell::new(false));
    let caddr = Rc::new(Cell::new(None::<SocketAddr>));

    let f1 = Rc::clone(&front);
    let b1 = Rc::clone(&back);
    let ca1 = Rc::clone(&caddr);
    let g1 = Rc::clone(&gate);
    let s1 = Rc::clone(&stop);
    let t1 = spawn_local(async move {
      let mut buf = vec![0_u8; 4096];
      while !s1.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(20), f1.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, from)) = res else {
          break;
        };
        ca1.set(Some(from));
        if g1.get() {
          let _ = b1.send_to(buf[..n].to_vec(), srv_addr).await;
        }
      }
    });
    let f2 = Rc::clone(&front);
    let b2 = Rc::clone(&back);
    let ca2 = Rc::clone(&caddr);
    let g2 = Rc::clone(&gate);
    let s2 = Rc::clone(&stop);
    let t2 = spawn_local(async move {
      let mut buf = vec![0_u8; 4096];
      while !s2.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(20), b2.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, _)) = res else {
          break;
        };
        if g2.get()
          && let Some(c) = ca2.get()
        {
          let _ = f2.send_to(buf[..n].to_vec(), c).await;
        }
      }
    });

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn = cli_ep.connect(front_addr).await.unwrap();
    let client = RpcClient::new(conn.clone());
    assert!(!client.is_closed());

    let ok: PingMsg = client
      .unary(
        SVC,
        M_ECHO,
        &PingMsg { seq: 1 },
        Some(Duration::from_secs(1)),
      )
      .await
      .unwrap();
    assert_eq!(ok.seq, 1);

    // Silence the remote node without sending CONNECTION_CLOSE.
    gate.set(false);
    let t0 = Instant::now();
    let res: RpcResult<PingMsg> = client
      .unary_with_opts(
        SVC,
        M_ECHO,
        &PingMsg { seq: 2 },
        CallOpts::default().with_budget(CallBudget::from_timeout(Duration::from_millis(150))),
      )
      .await;
    let elapsed = t0.elapsed();
    assert_eq!(res, Err(RpcErr::Timeout));
    assert!(
      elapsed < Duration::from_millis(500),
      "stalled unary call took {elapsed:?}, expected < 500ms"
    );

    // Retry with shared 150ms budget also honors the local deadline promptly.
    let t1_retry = Instant::now();
    let retry_res: RpcResult<PingMsg> = client
      .unary_idempotent_retry(
        SVC,
        M_ECHO,
        &PingMsg { seq: 3 },
        CallOpts::default()
          .with_budget(CallBudget::from_timeout(Duration::from_millis(150)))
          .with_idem_key(99),
        RetryPolicy::new(
          Some(Duration::from_millis(60)),
          5,
          ExpBackoff::new(10_000, 10_000, 0),
        ),
      )
      .await;
    let retry_elapsed = t1_retry.elapsed();
    assert_eq!(retry_res, Err(RpcErr::Timeout));
    assert!(
      retry_elapsed < Duration::from_millis(500),
      "stalled retry took {retry_elapsed:?}, expected < 500ms"
    );

    assert!(!client.is_closed());
    conn.close().await;
    assert!(client.is_closed());

    stop.set(true);
    t1.abort();
    t2.abort();

    // 2. Short idle timeout transitions `is_closed()` to `true` after silence.
    let srv2_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_idle_timeout(Duration::from_secs(5)),
    )
    .unwrap();
    let srv2_addr = srv2_ep.local_addr().unwrap();
    let srv2 = RpcServer::new(srv2_ep);
    let _srv2_task = spawn_local(async move {
      let _ = srv2.serve(EchoHandler).await;
    });

    let blackhole_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_idle_timeout(Duration::from_millis(120)),
    )
    .unwrap();
    let conn2 = blackhole_ep.connect(srv2_addr).await.unwrap();
    let client2 = RpcClient::new(conn2);
    assert!(!client2.is_closed());
    sleep(Duration::from_millis(220)).await;
    assert!(client2.is_closed());
  });
}

#[test]
fn single_connection_exceeds_default_max_streams_bidi_sequentially() {
  run(async {
    let ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let addr = ep.local_addr().unwrap();
    let srv = RpcServer::new(ep);
    let _srv_task = spawn_local(async move {
      let _ = srv.serve(EchoHandler).await;
    });

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn = cli_ep.connect(addr).await.unwrap();
    let client = RpcClient::new(conn.clone());

    const TOTAL_RPCS: u32 = 1600;
    for seq in 0..TOTAL_RPCS {
      let resp: PingMsg = client
        .unary(SVC, M_ECHO, &PingMsg { seq }, Some(Duration::from_secs(2)))
        .await
        .unwrap_or_else(|e| panic!("rpc {seq} failed: {e}"));
      assert_eq!(resp.seq, seq);
    }
    assert!(!client.is_closed());
    sleep(Duration::from_millis(40)).await;
    assert_eq!(conn.active_stream_cnt(), 0);
  });
}
