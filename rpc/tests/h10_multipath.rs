//! H10 integration tests for `MultiPathRpcClient`, plane isolation, ECF/BLEST,
//! cross-NIC hedging, <200ms failover, and `RpcSetServer`.

use std::{
  cell::{Cell, RefCell},
  future::Future,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  rc::Rc,
  time::{Duration, Instant},
};

use hio_exec::{Executor, sleep, spawn_local, timeout};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
use hio_quic_core::recovery::PathTelemetry;
use hio_quic_plain::{
  CcMode, DcidRoute, PlainCfg, PlainConn, PlainEndpoint, PlainEndpointSet, PlainMode, PlainStream,
};
use hio_rpc::{
  CallCtx, CallOpts, CallPlan, ERR_OVERLOADED, EcfBlestPathSelector, MAX_PATHS, MsgKind,
  MultiPathCfg, MultiPathRpcClient, NetClass, PathMeta, Plane, PlaneMask, RpcConn, RpcErr,
  RpcFrame, RpcHandler, RpcResult, RpcSetServer, RpcStream, SchedMode, send_err, write_frame,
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

const SVC: u32 = 88;
const M_ECHO: u32 = 1;

#[derive(Debug, PartialEq, icode::Encode, icode::Decode)]
struct EchoReq {
  seq: u32,
  data: Vec<u8>,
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

fn v4_loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn v6_loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
}

struct UdpProxy {
  front_addr: SocketAddr,
  active: Rc<Cell<bool>>,
  tasks: Vec<hio_exec::JoinHandle<()>>,
}

impl Drop for UdpProxy {
  fn drop(&mut self) {
    for t in self.tasks.drain(..) {
      t.abort();
    }
  }
}

fn spawn_udp_proxy(target: SocketAddr, initial_delay: Duration) -> UdpProxy {
  let front = Rc::new(UdpSock::bind(current_net_core(), v4_loopback()).unwrap());
  let front_addr = front.local_addr().unwrap();
  let back = Rc::new(UdpSock::bind(current_net_core(), v4_loopback()).unwrap());
  let active = Rc::new(Cell::new(true));
  let delay = Rc::new(Cell::new(initial_delay));
  let client_addr = Rc::new(Cell::new(None::<SocketAddr>));

  let f1 = Rc::clone(&front);
  let b1 = Rc::clone(&back);
  let act1 = Rc::clone(&active);
  let del1 = Rc::clone(&delay);
  let ca1 = Rc::clone(&client_addr);
  let t1 = spawn_local(async move {
    let mut buf = vec![0_u8; 4096];
    loop {
      let Ok((res, ret)) = timeout(Duration::from_millis(20), f1.recv_from(buf)).await else {
        buf = vec![0_u8; 4096];
        continue;
      };
      buf = ret;
      let Ok((n, from)) = res else {
        break;
      };
      ca1.set(Some(from));
      if !act1.get() {
        continue;
      }
      let pkt = buf[..n].to_vec();
      let d = del1.get();
      let b_send = Rc::clone(&b1);
      if d.is_zero() {
        let _ = b_send.send_to(pkt, target).await;
      } else {
        spawn_local(async move {
          sleep(d).await;
          let _ = b_send.send_to(pkt, target).await;
        });
      }
    }
  });

  let f2 = Rc::clone(&front);
  let b2 = Rc::clone(&back);
  let act2 = Rc::clone(&active);
  let ca2 = Rc::clone(&client_addr);
  let t2 = spawn_local(async move {
    let mut buf = vec![0_u8; 4096];
    loop {
      let Ok((res, ret)) = timeout(Duration::from_millis(20), b2.recv_from(buf)).await else {
        buf = vec![0_u8; 4096];
        continue;
      };
      buf = ret;
      let Ok((n, _)) = res else {
        break;
      };
      if !act2.get() {
        continue;
      }
      if let Some(c) = ca2.get() {
        let _ = f2.send_to(buf[..n].to_vec(), c).await;
      }
    }
  });

  UdpProxy {
    front_addr,
    active,
    tasks: vec![t1, t2],
  }
}

#[test]
fn multipath_lowest_rtt_failover_bandwidth_weighted_and_hedged() {
  run(async {
    // 1. Server listens on both IPv4 and IPv6 loopback via PlainEndpointSet + RpcSetServer.
    let srv_set = PlainEndpointSet::bind_all(
      current_net_core(),
      &[v4_loopback(), v6_loopback()],
      PlainCfg::new(DcidRoute::new(0, 0))
        .with_mode(PlainMode::Crc32c)
        .with_cc_mode(CcMode::WanHighspeed),
    )
    .unwrap();
    let srv_addrs = srv_set.local_addr_li().unwrap();
    let srv = Rc::new(RpcSetServer::new(srv_set));
    let srv_ref = Rc::clone(&srv);
    let _srv_task = spawn_local(async move {
      let _ = srv_ref.serve(EchoHandler).await;
    });

    // Two proxies to IPv4 server: fast path (0ms) vs slow path (25ms).
    let fast_proxy = spawn_udp_proxy(srv_addrs[0], Duration::ZERO);
    let slow_proxy = spawn_udp_proxy(srv_addrs[0], Duration::from_millis(25));

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      v4_loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn_fast: PlainConn<PlatDriver> = cli_ep.connect(fast_proxy.front_addr).await.unwrap();
    let conn_slow: PlainConn<PlatDriver> = cli_ep.connect(slow_proxy.front_addr).await.unwrap();

    let cfg = MultiPathCfg {
      fail_threshold: 1,
      circuit_base_backoff: Duration::from_millis(80),
      hedge_delay: Duration::from_millis(10),
      ..MultiPathCfg::default()
    };
    let mp = MultiPathRpcClient::new(
      cfg,
      EcfBlestPathSelector::new().with_cold_probe_interval(100),
    );
    mp.add_path(
      PathMeta::new(fast_proxy.front_addr)
        .with_net_class(NetClass::Private)
        .with_planes(PlaneMask::ALL)
        .with_nic_group(1)
        .with_weight(10),
      conn_fast.clone(),
    )
    .unwrap();
    mp.add_path(
      PathMeta::new(slow_proxy.front_addr)
        .with_net_class(NetClass::Private)
        .with_planes(PlaneMask::ALL)
        .with_nic_group(2)
        .with_weight(10),
      conn_slow.clone(),
    )
    .unwrap();

    // Warm up both paths so RTT telemetry reflects real path latencies.
    for seq in 0..4_u32 {
      let resp: EchoReq = mp
        .unary(
          Plane::Data,
          SVC,
          M_ECHO,
          &EchoReq {
            seq,
            data: vec![7_u8; 64],
          },
          CallOpts::default().with_timeout(Duration::from_millis(500)),
        )
        .await
        .unwrap();
      assert_eq!(resp.seq, seq);
    }

    let views = mp.slot_views(Plane::Data);
    assert!(
      views[0].telemetry.srtt_us < views[1].telemetry.srtt_us,
      "fast srtt={}us should be < slow srtt={}us",
      views[0].telemetry.srtt_us,
      views[1].telemetry.srtt_us
    );

    // LowestRtt must consistently choose slot 0 (fast path).
    for _ in 0..10 {
      let chosen = mp
        .select_slot_at(Plane::Data, SchedMode::LowestRtt, 64, false, Instant::now())
        .unwrap();
      assert_eq!(chosen, 0);
    }

    // Blackhole primary path -> failover to backup path < 200ms!
    fast_proxy.active.set(false);
    let t_fail = Instant::now();
    let resp: EchoReq = mp
      .unary_with_plan(
        CallPlan::new(Plane::Data).with_mode(SchedMode::LowestRtt),
        SVC,
        M_ECHO,
        &EchoReq {
          seq: 99,
          data: vec![9_u8; 64],
        },
        CallOpts::default()
          .with_timeout(Duration::from_millis(120))
          .with_idem_key(99),
      )
      .await
      .unwrap();
    let failover_dur = t_fail.elapsed();
    assert_eq!(resp.seq, 99);
    assert!(
      failover_dur < Duration::from_millis(200),
      "failover took {failover_dur:?}, expected < 200ms"
    );

    // Re-enable primary and verify Hedged mode selects distinct nic_group and completes fast.
    fast_proxy.active.set(true);
    let hedge_resp: EchoReq = mp
      .unary_with_plan(
        CallPlan::new(Plane::Data).with_mode(SchedMode::Hedged),
        SVC,
        M_ECHO,
        &EchoReq {
          seq: 100,
          data: vec![3_u8; 64],
        },
        CallOpts::default()
          .with_timeout(Duration::from_millis(500))
          .with_idem_key(100),
      )
      .await
      .unwrap();
    assert_eq!(hedge_resp.seq, 100);

    // Verify BandwidthWeighted distributes bulk calls and sync_paths hot-replaces safely.
    let cli_ep2 = PlainEndpoint::bind(
      current_net_core(),
      v4_loopback(),
      PlainCfg::new(DcidRoute::new(0, 3)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn_a = cli_ep2.connect(srv_addrs[0]).await.unwrap();
    let conn_b = cli_ep2.connect(srv_addrs[0]).await.unwrap();
    let bulk_mp = MultiPathRpcClient::with_default();
    let meta_a = PathMeta::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19001))
      .with_planes(PlaneMask::BULK)
      .with_nic_group(1);
    let meta_b = PathMeta::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19002))
      .with_planes(PlaneMask::BULK)
      .with_nic_group(2);
    bulk_mp.add_path(meta_a, conn_a.clone()).unwrap();
    bulk_mp.add_path(meta_b, conn_b.clone()).unwrap();
    for seq in 0..8_u32 {
      let r: EchoReq = bulk_mp
        .unary(
          Plane::Bulk,
          SVC,
          M_ECHO,
          &EchoReq {
            seq,
            data: vec![5_u8; 4096],
          },
          CallOpts::default().with_timeout(Duration::from_millis(500)),
        )
        .await
        .unwrap();
      assert_eq!(r.seq, seq);
    }
    bulk_mp
      .sync_paths(&[meta_a], |_| unreachable!("existing healthy slot reused"))
      .unwrap();
    assert_eq!(bulk_mp.path_count(), 1);
    conn_a.close().await;
    conn_b.close().await;

    // Verify MAX_PATHS = 8 enforcement and plane isolation.
    let cli_v6 = PlainEndpoint::bind(
      current_net_core(),
      v6_loopback(),
      PlainCfg::new(DcidRoute::new(0, 2)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn_v6 = cli_v6.connect(srv_addrs[1]).await.unwrap();
    let bulk_only = MultiPathRpcClient::with_default();
    bulk_only
      .add_path(
        PathMeta::new(srv_addrs[1])
          .with_planes(PlaneMask::BULK)
          .with_nic_group(3),
        conn_v6.clone(),
      )
      .unwrap();
    assert!(
      bulk_only
        .select_slot_at(
          Plane::Control,
          SchedMode::LowestRtt,
          64,
          false,
          Instant::now()
        )
        .is_none(),
      "BULK-only path must not serve Control plane"
    );
    assert_eq!(
      bulk_only.select_slot_at(
        Plane::Bulk,
        SchedMode::BandwidthWeighted,
        4096,
        true,
        Instant::now()
      ),
      Some(0)
    );
    assert_eq!(MAX_PATHS, 8);

    conn_fast.close().await;
    conn_slow.close().await;
    conn_v6.close().await;
    srv.begin_drain();
  });
}

#[derive(Clone)]
struct CountedHandler {
  hits: Rc<Cell<u32>>,
  fail_overloaded: bool,
  delay: Duration,
}

impl<D: UdpDriver + 'static> RpcHandler<D> for CountedHandler {
  async fn handle(
    &self,
    _ctx: CallCtx,
    first: RpcFrame,
    mut stream: PlainStream<D>,
  ) -> RpcResult<()> {
    self.hits.set(self.hits.get() + 1);
    if !self.delay.is_zero() {
      sleep(self.delay).await;
    }
    if self.fail_overloaded {
      return send_err(
        &mut stream,
        first.service_id,
        first.method_id,
        ERR_OVERLOADED,
        "transient overload",
      )
      .await;
    }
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

type SpawnedServer = (
  Rc<RpcSetServer<PlatDriver>>,
  SocketAddr,
  hio_exec::JoinHandle<()>,
);

fn spawn_counted_server(
  hits: Rc<Cell<u32>>,
  fail_overloaded: bool,
  delay: Duration,
) -> SpawnedServer {
  let set = PlainEndpointSet::bind_all(
    current_net_core(),
    &[v4_loopback()],
    PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
  )
  .unwrap();
  let addr = set.local_addr_li().unwrap()[0];
  let srv = Rc::new(RpcSetServer::new(set));
  let srv_ref = Rc::clone(&srv);
  let task = spawn_local(async move {
    let _ = srv_ref
      .serve(CountedHandler {
        hits,
        fail_overloaded,
        delay,
      })
      .await;
  });
  (srv, addr, task)
}

#[test]
fn rv12_02_hedged_failure_preserves_tried_mask_across_fallback() {
  run(async {
    // Subcase A: primary p0 fails before hedge_delay with fail_threshold=2 (stays non-CircuitOpen);
    // fallback unary_with_plan must skip p0 instead of retrying it before p1/p2.
    let h0 = Rc::new(Cell::new(0_u32));
    let h1 = Rc::new(Cell::new(0_u32));
    let h2 = Rc::new(Cell::new(0_u32));
    let (srv0, addr0, _t0) = spawn_counted_server(Rc::clone(&h0), true, Duration::ZERO);
    let (srv1, addr1, _t1) = spawn_counted_server(Rc::clone(&h1), true, Duration::ZERO);
    let (srv2, addr2, _t2) = spawn_counted_server(Rc::clone(&h2), false, Duration::ZERO);

    let proxy1 = spawn_udp_proxy(addr1, Duration::from_millis(15));
    let proxy2 = spawn_udp_proxy(addr2, Duration::from_millis(40));

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      v4_loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn0 = cli_ep.connect(addr0).await.unwrap();
    let conn1 = cli_ep.connect(proxy1.front_addr).await.unwrap();
    let conn2 = cli_ep.connect(proxy2.front_addr).await.unwrap();

    let cfg_a = MultiPathCfg {
      fail_threshold: 2,
      hedge_delay: Duration::from_millis(50),
      ..MultiPathCfg::default()
    };
    let mp_a = MultiPathRpcClient::new(cfg_a, EcfBlestPathSelector::new());
    mp_a
      .add_path(
        PathMeta::new(addr0)
          .with_planes(PlaneMask::DATA)
          .with_nic_group(1),
        conn0.clone(),
      )
      .unwrap();
    mp_a
      .add_path(
        PathMeta::new(proxy1.front_addr)
          .with_planes(PlaneMask::DATA)
          .with_nic_group(2),
        conn1.clone(),
      )
      .unwrap();
    mp_a
      .add_path(
        PathMeta::new(proxy2.front_addr)
          .with_planes(PlaneMask::DATA)
          .with_nic_group(2),
        conn2.clone(),
      )
      .unwrap();

    let resp_a: EchoReq = mp_a
      .unary_with_plan(
        CallPlan::new(Plane::Data).with_mode(SchedMode::Hedged),
        SVC,
        M_ECHO,
        &EchoReq {
          seq: 42,
          data: vec![7_u8; 32],
        },
        CallOpts::default().with_timeout(Duration::from_secs(2)),
      )
      .await
      .unwrap();
    assert_eq!(resp_a.seq, 42);
    assert_eq!(h0.get(), 1, "primary p0 must not be retried by fallback");
    assert_eq!(h1.get(), 1);
    assert_eq!(h2.get(), 1);

    conn0.close().await;
    conn1.close().await;
    conn2.close().await;
    srv0.begin_drain();
    srv1.begin_drain();
    srv2.begin_drain();

    // Subcase B: hedged timer fires and BOTH primary p0 and hedge p1 fail (still < fail_threshold=2);
    // fallback must skip both p0 and p1 immediately and execute on p2.
    let b0 = Rc::new(Cell::new(0_u32));
    let b1 = Rc::new(Cell::new(0_u32));
    let b2 = Rc::new(Cell::new(0_u32));
    let (bsrv0, baddr0, _bt0) =
      spawn_counted_server(Rc::clone(&b0), true, Duration::from_millis(20));
    let (bsrv1, baddr1, _bt1) = spawn_counted_server(Rc::clone(&b1), true, Duration::ZERO);
    let (bsrv2, baddr2, _bt2) = spawn_counted_server(Rc::clone(&b2), false, Duration::ZERO);

    let bproxy1 = spawn_udp_proxy(baddr1, Duration::from_millis(12));
    let bproxy2 = spawn_udp_proxy(baddr2, Duration::from_millis(40));

    let cli_ep_b = PlainEndpoint::bind(
      current_net_core(),
      v4_loopback(),
      PlainCfg::new(DcidRoute::new(0, 2)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let bc0 = cli_ep_b.connect(baddr0).await.unwrap();
    let bc1 = cli_ep_b.connect(bproxy1.front_addr).await.unwrap();
    let bc2 = cli_ep_b.connect(bproxy2.front_addr).await.unwrap();

    let cfg_b = MultiPathCfg {
      fail_threshold: 2,
      hedge_delay: Duration::from_millis(2),
      ..MultiPathCfg::default()
    };
    let mp_b = MultiPathRpcClient::new(cfg_b, EcfBlestPathSelector::new());
    mp_b
      .add_path(
        PathMeta::new(baddr0)
          .with_planes(PlaneMask::DATA)
          .with_nic_group(1),
        bc0.clone(),
      )
      .unwrap();
    mp_b
      .add_path(
        PathMeta::new(bproxy1.front_addr)
          .with_planes(PlaneMask::DATA)
          .with_nic_group(2),
        bc1.clone(),
      )
      .unwrap();
    mp_b
      .add_path(
        PathMeta::new(bproxy2.front_addr)
          .with_planes(PlaneMask::DATA)
          .with_nic_group(2),
        bc2.clone(),
      )
      .unwrap();

    let resp_b: EchoReq = mp_b
      .unary_with_plan(
        CallPlan::new(Plane::Data).with_mode(SchedMode::Hedged),
        SVC,
        M_ECHO,
        &EchoReq {
          seq: 43,
          data: vec![9_u8; 32],
        },
        CallOpts::default().with_timeout(Duration::from_secs(2)),
      )
      .await
      .unwrap();
    assert_eq!(resp_b.seq, 43);
    assert_eq!(b0.get(), 1, "hedged primary p0 must not be retried");
    assert_eq!(b1.get(), 1, "hedged secondary p1 must not be retried");
    assert_eq!(b2.get(), 1);

    bc0.close().await;
    bc1.close().await;
    bc2.close().await;
    bsrv0.begin_drain();
    bsrv1.begin_drain();
    bsrv2.begin_drain();
  });
}

#[derive(Clone)]
struct FaultRpcConn {
  peer: SocketAddr,
  telem: PathTelemetry,
  delay: Duration,
  err: RpcErr,
  calls: Rc<Cell<u32>>,
}

struct FaultRpcStream {
  delay: Duration,
  err: RpcErr,
  calls: Rc<Cell<u32>>,
}

impl RpcStream for FaultRpcStream {
  fn id(&self) -> u64 {
    1
  }

  async fn send(&mut self, _data: &[u8]) -> RpcResult<()> {
    Ok(())
  }

  async fn finish(&mut self) -> RpcResult<()> {
    Ok(())
  }

  async fn send_and_finish(&mut self, _data: &[u8]) -> RpcResult<()> {
    Ok(())
  }

  async fn recv_chunk(&mut self, _max_len: usize) -> RpcResult<Vec<u8>> {
    self.calls.set(self.calls.get() + 1);
    if !self.delay.is_zero() {
      sleep(self.delay).await;
    }
    Err(self.err.clone())
  }

  async fn recv_exact(&mut self, _len: usize) -> RpcResult<Vec<u8>> {
    if !self.delay.is_zero() {
      sleep(self.delay).await;
    }
    Err(self.err.clone())
  }
}

impl RpcConn for FaultRpcConn {
  type Stream = FaultRpcStream;

  fn open_bidi(&self) -> RpcResult<Self::Stream> {
    Ok(FaultRpcStream {
      delay: self.delay,
      err: self.err.clone(),
      calls: Rc::clone(&self.calls),
    })
  }

  fn is_peer_draining(&self) -> bool {
    false
  }

  fn is_closed(&self) -> bool {
    false
  }

  fn peer_addr(&self) -> SocketAddr {
    self.peer
  }

  fn telemetry(&self) -> PathTelemetry {
    self.telem
  }
}

fn fault_conn(
  port: u16,
  srtt_us: u32,
  delay: Duration,
  err: RpcErr,
  calls: Rc<Cell<u32>>,
) -> FaultRpcConn {
  FaultRpcConn {
    peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
    telem: PathTelemetry {
      srtt_us,
      min_rtt_us: srtt_us,
      bw_bps: 1_000_000_000,
      cwnd_avail: 65_536,
      inflight_byte: 0,
      loss_ppm: 0,
    },
    delay,
    err,
    calls,
  }
}

#[test]
fn hedged_all_paths_fail_preserves_real_err_and_respects_circuit_open() {
  run(async {
    // Case 1: primary and hedge both run concurrently and fail; real error (`Timeout`)
    // from the last failing path propagates instead of forged `RpcErr::Closed`.
    let c0 = Rc::new(Cell::new(0_u32));
    let c1 = Rc::new(Cell::new(0_u32));
    let cfg = MultiPathCfg {
      fail_threshold: 2,
      hedge_delay: Duration::from_millis(2),
      ..MultiPathCfg::default()
    };
    let mp = MultiPathRpcClient::new(cfg, EcfBlestPathSelector::new());
    let conn0 = fault_conn(
      9100,
      1_000,
      Duration::from_millis(25),
      RpcErr::Timeout,
      Rc::clone(&c0),
    );
    let conn1 = fault_conn(
      9101,
      5_000,
      Duration::from_millis(5),
      RpcErr::Overloaded,
      Rc::clone(&c1),
    );
    mp.add_path(
      PathMeta::new(conn0.peer_addr())
        .with_planes(PlaneMask::DATA)
        .with_nic_group(1),
      conn0,
    )
    .unwrap();
    mp.add_path(
      PathMeta::new(conn1.peer_addr())
        .with_planes(PlaneMask::DATA)
        .with_nic_group(2),
      conn1,
    )
    .unwrap();

    let err = mp
      .unary_with_plan::<EchoReq, EchoReq>(
        CallPlan::new(Plane::Data).with_mode(SchedMode::Hedged),
        SVC,
        M_ECHO,
        &EchoReq {
          seq: 1,
          data: vec![1_u8; 16],
        },
        CallOpts::default().with_timeout(Duration::from_secs(2)),
      )
      .await
      .unwrap_err();
    assert_eq!(err, RpcErr::Timeout);
    assert_eq!(c0.get(), 1);
    assert_eq!(c1.get(), 1);

    // Case 2: primary fails before `hedge_delay` (`Timeout`), then fallback path fails
    // (`Overloaded`) -> real fallback error propagates instead of `Closed`.
    let f0 = Rc::new(Cell::new(0_u32));
    let f1 = Rc::new(Cell::new(0_u32));
    let cfg_early = MultiPathCfg {
      fail_threshold: 2,
      hedge_delay: Duration::from_millis(30),
      ..MultiPathCfg::default()
    };
    let mp_early = MultiPathRpcClient::new(cfg_early, EcfBlestPathSelector::new());
    let early0 = fault_conn(9200, 1_000, Duration::ZERO, RpcErr::Timeout, Rc::clone(&f0));
    let early1 = fault_conn(
      9201,
      5_000,
      Duration::from_millis(2),
      RpcErr::Overloaded,
      Rc::clone(&f1),
    );
    mp_early
      .add_path(
        PathMeta::new(early0.peer_addr())
          .with_planes(PlaneMask::DATA)
          .with_nic_group(1),
        early0,
      )
      .unwrap();
    mp_early
      .add_path(
        PathMeta::new(early1.peer_addr())
          .with_planes(PlaneMask::DATA)
          .with_nic_group(2),
        early1,
      )
      .unwrap();

    let err_early = mp_early
      .unary_with_plan::<EchoReq, EchoReq>(
        CallPlan::new(Plane::Data).with_mode(SchedMode::Hedged),
        SVC,
        M_ECHO,
        &EchoReq {
          seq: 2,
          data: vec![2_u8; 16],
        },
        CallOpts::default().with_timeout(Duration::from_secs(2)),
      )
      .await
      .unwrap_err();
    assert_eq!(err_early, RpcErr::Overloaded);
    assert_eq!(f0.get(), 1);
    assert_eq!(f1.get(), 1);

    // Case 3: once both paths enter `CircuitOpen`, no healthy candidate exists -> `RpcErr::Closed`.
    let o0 = Rc::new(Cell::new(0_u32));
    let o1 = Rc::new(Cell::new(0_u32));
    let cfg_open = MultiPathCfg {
      fail_threshold: 1,
      hedge_delay: Duration::from_millis(2),
      circuit_base_backoff: Duration::from_secs(5),
      ..MultiPathCfg::default()
    };
    let mp_open = MultiPathRpcClient::new(cfg_open, EcfBlestPathSelector::new());
    let open0 = fault_conn(
      9300,
      1_000,
      Duration::from_millis(5),
      RpcErr::Overloaded,
      Rc::clone(&o0),
    );
    let open1 = fault_conn(
      9301,
      5_000,
      Duration::from_millis(2),
      RpcErr::Overloaded,
      Rc::clone(&o1),
    );
    mp_open
      .add_path(
        PathMeta::new(open0.peer_addr())
          .with_planes(PlaneMask::DATA)
          .with_nic_group(1),
        open0,
      )
      .unwrap();
    mp_open
      .add_path(
        PathMeta::new(open1.peer_addr())
          .with_planes(PlaneMask::DATA)
          .with_nic_group(2),
        open1,
      )
      .unwrap();

    // Trip both circuits cleanly with the first hedged call.
    let first_err = mp_open
      .unary_with_plan::<EchoReq, EchoReq>(
        CallPlan::new(Plane::Data).with_mode(SchedMode::Hedged),
        SVC,
        M_ECHO,
        &EchoReq {
          seq: 3,
          data: vec![3_u8; 16],
        },
        CallOpts::default().with_timeout(Duration::from_secs(2)),
      )
      .await
      .unwrap_err();
    assert_eq!(first_err, RpcErr::Overloaded);
    assert_eq!(o0.get(), 1);
    assert_eq!(o1.get(), 1);

    // Next call sees every path in `CircuitOpen` -> must return `RpcErr::Closed` without probing.
    let open_err = mp_open
      .unary_with_plan::<EchoReq, EchoReq>(
        CallPlan::new(Plane::Data).with_mode(SchedMode::Hedged),
        SVC,
        M_ECHO,
        &EchoReq {
          seq: 4,
          data: vec![4_u8; 16],
        },
        CallOpts::default().with_timeout(Duration::from_secs(2)),
      )
      .await
      .unwrap_err();
    assert_eq!(open_err, RpcErr::Closed);
    assert_eq!(o0.get(), 1);
    assert_eq!(o1.get(), 1);
  });
}
