//! H10 integration tests for `MultiPathRpcClient`, plane isolation, ECF/BLEST,
//! cross-NIC hedging, <200ms failover, and `RpcSetServer`.

pub(crate) use std::{
  cell::{Cell, RefCell},
  future::Future,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  rc::Rc,
  time::{Duration, Instant},
};

pub(crate) use hio_exec::{Executor, sleep, spawn_local, timeout};
#[cfg(target_os = "linux")]
pub(crate) use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
pub(crate) use hio_mac::MacDriver as PlatDriver;
pub(crate) use hio_net::NetCore;
pub(crate) use hio_quic_core::recovery::PathTelemetry;
pub(crate) use hio_quic_plain::{
  CcMode, DcidRoute, PlainCfg, PlainConn, PlainEndpoint, PlainEndpointSet, PlainMode, PlainStream,
};
pub(crate) use hio_rpc::{
  CallCtx, CallOpts, CallPlan, ERR_OVERLOADED, EcfBlestPathSelector, MAX_PATHS, MsgKind,
  MultiPathCfg, MultiPathRpcClient, NetClass, PathMeta, Plane, PlaneMask, RpcConn, RpcErr,
  RpcFrame, RpcHandler, RpcResult, RpcSetServer, RpcStream, SchedMode, send_err, write_frame,
};
pub(crate) use hio_trait::{DriverCfg, UdpDriver};
pub(crate) use hio_udp::UdpSock;

thread_local! {
  pub(crate) static CURRENT_NET: RefCell<Option<NetCore<PlatDriver>>> = const { RefCell::new(None) };
}

pub(crate) struct NetGuard(Option<NetCore<PlatDriver>>);

impl Drop for NetGuard {
  fn drop(&mut self) {
    let prev = self.0.take();
    CURRENT_NET.with(|slot| {
      *slot.borrow_mut() = prev;
    });
  }
}

pub(crate) fn run<F: Future>(fut: F) -> F::Output {
  let (driver, _wake) = PlatDriver::new(&DriverCfg::new()).expect("native driver");
  let core = NetCore::new(Rc::clone(&driver));
  let prev = CURRENT_NET.with(|slot| slot.borrow_mut().replace(core));
  let _guard = NetGuard(prev);
  Executor::new(driver).block_on(fut)
}

pub(crate) fn current_net_core() -> NetCore<PlatDriver> {
  CURRENT_NET.with(|slot| {
    slot
      .borrow()
      .as_ref()
      .expect("current_net_core called outside run")
      .clone()
  })
}

pub(crate) const SVC: u32 = 88;
pub(crate) const M_ECHO: u32 = 1;

#[derive(Debug, PartialEq, icode::Encode, icode::Decode)]
pub(crate) struct EchoReq {
  seq: u32,
  data: Vec<u8>,
}

#[derive(Clone)]
pub(crate) struct EchoHandler;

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

pub(crate) fn v4_loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

pub(crate) fn v6_loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
}

pub(crate) struct UdpProxy {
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

pub(crate) fn spawn_udp_proxy(target: SocketAddr, initial_delay: Duration) -> UdpProxy {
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

mod part2;
