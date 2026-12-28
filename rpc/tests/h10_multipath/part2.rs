use super::*;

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

  async fn send_pair(&mut self, _head: &[u8], _body: &[u8], _finish: bool) -> RpcResult<()> {
    Ok(())
  }

  async fn recv_chunk_into(&mut self, dst: &mut [u8]) -> RpcResult<usize> {
    if dst.is_empty() {
      return Ok(0);
    }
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
