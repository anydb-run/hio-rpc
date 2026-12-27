//! RL2_04 & RL2_05 regression tests: header-first admission before reading
//! large payloads, `head_timeout` on stalled half-open streams, and zero-alloc
//! stack frame header decoding/encoding via `RpcStream`.

use std::{
  cell::RefCell,
  collections::VecDeque,
  future::Future,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  rc::Rc,
  time::Duration,
};

use hio_exec::{Either, Executor, select, sleep, spawn_local, timeout};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
use hio_quic_plain::{DcidRoute, PlainCfg, PlainEndpoint, PlainMode, PlainStream};
use hio_rpc::{
  CallCtx, ERR_DEADLINE_EXCEEDED, ERR_OVERLOADED, FRAME_VER, MsgKind, RpcClient, RpcErr, RpcFrame,
  RpcHandler, RpcResult, RpcServer, RpcStream, ServerLimits, read_frame, read_rpc_frame,
  read_rpc_frame_head, write_frame, write_rpc_frame,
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

const SVC: u32 = 99;
const M_HOLD: u32 = 1;
const M_ECHO: u32 = 2;

#[derive(Clone)]
struct AdmissionHandler {
  hold_dur: Duration,
}

impl<D: UdpDriver + 'static> RpcHandler<D> for AdmissionHandler {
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
    write_frame(
      &mut stream,
      &RpcFrame::new(MsgKind::RespOk, SVC, first.method_id, first.payload),
      true,
    )
    .await
  }
}

/// Builds a wire RPC frame header (17 bytes + optional timeout) declaring `declared_payload_len`,
/// without appending the payload bytes themselves.
fn encode_header_only(
  kind: MsgKind,
  service_id: u32,
  method_id: u32,
  declared_payload_len: u32,
  timeout_ms: Option<u64>,
) -> Vec<u8> {
  let code = match kind {
    MsgKind::UnaryReq => 1,
    MsgKind::StreamItem => 2,
    MsgKind::StreamEnd => 3,
    MsgKind::RespOk => 4,
    MsgKind::RespErr => 5,
    MsgKind::Cancel => 6,
  };
  let flags = if timeout_ms.is_some() { 0x01_u8 } else { 0_u8 };
  let mut out = Vec::with_capacity(25);
  out.push(FRAME_VER);
  out.push(code);
  out.push(flags);
  out.extend_from_slice(&0_u16.to_le_bytes());
  out.extend_from_slice(&service_id.to_le_bytes());
  out.extend_from_slice(&method_id.to_le_bytes());
  out.extend_from_slice(&declared_payload_len.to_le_bytes());
  if let Some(ms) = timeout_ms {
    out.extend_from_slice(&ms.to_le_bytes());
  }
  out
}

#[test]
fn rl2_04_overloaded_and_expired_reject_from_header_before_reading_payload() {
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
        .with_max_queued_streams(0)
        .with_max_inflight_bytes(64 * 1024),
    ));
    let srv_run = Rc::clone(&srv);
    let _srv_task = spawn_local(async move {
      let _ = srv_run
        .serve(AdmissionHandler {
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

    // 1. Expired timeout_ms = Some(0) declaring 32 KiB payload (body NEVER sent)
    //    must immediately return ERR_DEADLINE_EXCEEDED without waiting for body.
    let mut s_exp = client.open_stream().unwrap();
    let exp_head = encode_header_only(MsgKind::UnaryReq, SVC, M_ECHO, 32 * 1024, Some(0));
    s_exp.send(&exp_head).await.unwrap();
    let exp_resp = timeout(Duration::from_millis(300), read_frame(&mut s_exp))
      .await
      .unwrap()
      .unwrap()
      .unwrap();
    assert_eq!(exp_resp.kind, MsgKind::RespErr);
    assert_eq!(exp_resp.err_code, ERR_DEADLINE_EXCEEDED);
    assert!(srv.metrics().rejected_expired >= 1);

    // 2. Occupy both inflight stream slots (2 x 32 KiB = 64 KiB budget).
    let mut hold_tasks = Vec::new();
    for _ in 0..2 {
      let cli = client.clone();
      hold_tasks.push(spawn_local(async move {
        let mut hs = cli.open_stream().unwrap();
        let req = RpcFrame::new(MsgKind::UnaryReq, SVC, M_HOLD, vec![0x11; 32 * 1024]);
        write_frame(&mut hs, &req, true).await.unwrap();
        let resp = read_frame(&mut hs).await.unwrap().unwrap();
        assert_eq!(resp.kind, MsgKind::RespOk);
      }));
    }
    sleep(Duration::from_millis(20)).await;

    // 3. Concurrently send 16 header-only 32 KiB requests (no payload sent):
    //    all 16 must receive ERR_OVERLOADED immediately before allocating 32 KiB.
    let mut overload_tasks = Vec::new();
    for _ in 0..16 {
      let cli = client.clone();
      overload_tasks.push(spawn_local(async move {
        let mut os = cli.open_stream().unwrap();
        let head = encode_header_only(MsgKind::UnaryReq, SVC, M_ECHO, 32 * 1024, None);
        os.send(&head).await.unwrap();
        let resp = timeout(Duration::from_millis(400), read_frame(&mut os))
          .await
          .unwrap()
          .unwrap()
          .unwrap();
        assert_eq!(resp.kind, MsgKind::RespErr);
        assert_eq!(resp.err_code, ERR_OVERLOADED);
      }));
    }
    for t in overload_tasks {
      t.await.unwrap();
    }
    for t in hold_tasks {
      t.await.unwrap();
    }
    assert!(srv.metrics().rejected_overloaded >= 16);
    sleep(Duration::from_millis(20)).await;
    let m = srv.metrics();
    assert_eq!(m.inflight_streams, 0);
    assert_eq!(m.inflight_bytes, 0);
  });
}

#[test]
fn rl2_04_head_timeout_evicts_stalled_half_open_stream() {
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
      ServerLimits::default().with_head_timeout(Duration::from_millis(50)),
    ));
    let srv_run = Rc::clone(&srv);
    let _srv_task = spawn_local(async move {
      let _ = srv_run
        .serve(AdmissionHandler {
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
    let client = RpcClient::new(conn);

    // Send 1 partial header byte and stall: server drops stream once head_timeout fires.
    let mut stalled = client.open_stream().unwrap();
    stalled.send(&[FRAME_VER]).await.unwrap();
    let eof_or_err = timeout(Duration::from_millis(400), read_frame(&mut stalled))
      .await
      .unwrap();
    assert!(matches!(eof_or_err, Ok(None) | Err(_)));

    // Subsequent clean RPC still completes with zero leaked permits.
    let mut ok_s = client.open_stream().unwrap();
    write_frame(
      &mut ok_s,
      &RpcFrame::new(MsgKind::UnaryReq, SVC, M_ECHO, b"after-stall".to_vec()),
      true,
    )
    .await
    .unwrap();
    let resp = read_frame(&mut ok_s).await.unwrap().unwrap();
    assert_eq!(resp.kind, MsgKind::RespOk);
    assert_eq!(resp.payload, b"after-stall");
  });
}

struct CountingStream {
  buf: VecDeque<u8>,
  send_pair_calls: usize,
  send_pair_head_len: usize,
  send_pair_body_len: usize,
  fin_count: usize,
  max_chunk: usize,
  recv_exact_alloc_calls: usize,
  recv_into_calls: usize,
}

impl CountingStream {
  fn new() -> Self {
    Self {
      buf: VecDeque::new(),
      send_pair_calls: 0,
      send_pair_head_len: 0,
      send_pair_body_len: 0,
      fin_count: 0,
      max_chunk: usize::MAX,
      recv_exact_alloc_calls: 0,
      recv_into_calls: 0,
    }
  }
}

impl RpcStream for CountingStream {
  fn id(&self) -> u64 {
    1
  }

  async fn send_pair(&mut self, head: &[u8], body: &[u8], finish: bool) -> RpcResult<()> {
    self.send_pair_calls += 1;
    self.fin_count += usize::from(finish);
    self.send_pair_head_len = head.len();
    self.send_pair_body_len = body.len();
    self.buf.extend(head);
    self.buf.extend(body);
    Ok(())
  }

  async fn recv_chunk_into(&mut self, dst: &mut [u8]) -> RpcResult<usize> {
    self.recv_into_calls += 1;
    let take = self.buf.len().min(dst.len()).min(self.max_chunk);
    for (slot, byte) in dst[..take].iter_mut().zip(self.buf.drain(..take)) {
      *slot = byte;
    }
    Ok(take)
  }

  async fn recv_exact(&mut self, len: usize) -> RpcResult<Vec<u8>> {
    self.recv_exact_alloc_calls += 1;
    if self.buf.len() < len {
      return Err(RpcErr::Closed);
    }
    Ok(self.buf.drain(..len).collect())
  }
}

#[test]
fn truncated_header_and_body_match_on_plain_and_mock_streams() {
  run(async {
    timeout(Duration::from_secs(5), async {
      let endpoint = |id| {
        PlainEndpoint::bind(
          current_net_core(),
          loopback(),
          PlainCfg::new(DcidRoute::new(0, id)).with_mode(PlainMode::Crc32c),
        )
        .unwrap()
      };
      let server = endpoint(0);
      let client = endpoint(1);
      let sender = client.connect(server.local_addr().unwrap()).await.unwrap();
      let receiver = server.accept().await.unwrap();
      let header = encode_header_only(MsgKind::UnaryReq, SVC, M_ECHO, 2, None);
      for (head, body) in [(&header[..1], &[][..]), (&header[..], &[7][..])] {
        let mut mock = CountingStream::new();
        mock.send_pair(head, body, true).await.unwrap();
        assert!(matches!(
          read_rpc_frame(&mut mock).await,
          Err(RpcErr::Closed)
        ));
        let mut tx = sender.open_bidi().unwrap();
        RpcStream::send_pair(&mut tx, head, body, true)
          .await
          .unwrap();
        let mut rx = receiver.accept_bidi().await.unwrap();
        let result = read_rpc_frame(&mut rx).await;
        assert!(matches!(result, Err(RpcErr::Closed)), "{result:?}");
      }
    })
    .await
    .expect("loopback frame timeout");
  });
}

#[test]
fn fragmented_frame_distinguishes_eof_from_truncation() {
  run(async {
    let mut stream = CountingStream::new();
    stream.max_chunk = 2;
    let frame =
      RpcFrame::new(MsgKind::StreamItem, 7, 11, b"body".to_vec()).with_timeout_ms(Some(10));
    write_rpc_frame(&mut stream, &frame, false).await.unwrap();
    assert_eq!(stream.fin_count, 0);
    let end = RpcFrame::new(MsgKind::RespOk, 7, 11, Vec::new());
    write_rpc_frame(&mut stream, &end, true).await.unwrap();
    assert_eq!(stream.fin_count, 1);
    assert_eq!(stream.send_pair_calls, 2);
    assert_eq!(read_rpc_frame(&mut stream).await.unwrap(), Some(frame));
    assert_eq!(read_rpc_frame(&mut stream).await.unwrap(), Some(end));
    assert_eq!(read_rpc_frame(&mut stream).await.unwrap(), None);
    assert_eq!(stream.recv_exact_alloc_calls, 1);

    let mut short = CountingStream::new();
    short.send_pair(&[], &[FRAME_VER], true).await.unwrap();
    assert!(matches!(
      read_rpc_frame(&mut short).await,
      Err(RpcErr::Closed)
    ));
    assert_eq!(short.recv_exact_alloc_calls, 0);
    assert_eq!(short.fin_count, 1);
  });
}

#[test]
fn rl2_05_frame_write_and_head_decode_use_zero_alloc_paths() {
  run(async {
    // 1. Empty payload + all 3 optional metadata slots -> 0 alloc on write_rpc_frame and 0 alloc on read_rpc_frame.
    let mut s = CountingStream::new();
    let frame = RpcFrame::new(MsgKind::UnaryReq, 7, 11, Vec::new())
      .with_timeout_ms(Some(500))
      .with_hlc_ms(Some(123_456_789))
      .with_idem_key(Some(0xdead_beef_cafe_babe));
    write_rpc_frame(&mut s, &frame, true).await.unwrap();
    assert_eq!(s.send_pair_calls, 1);
    assert_eq!(s.send_pair_head_len, 17 + 24);
    assert_eq!(s.send_pair_body_len, 0);

    let decoded = read_rpc_frame(&mut s).await.unwrap().unwrap();
    assert_eq!(decoded, frame);
    assert_eq!(s.fin_count, 1);
    assert_eq!(s.recv_exact_alloc_calls, 0);
    // Single byte probe + 16B fixed head + 24B optional slots = 3 non-allocating calls.
    assert_eq!(s.recv_into_calls, 3);

    // 2. 4 KiB payload: write_rpc_frame uses send_pair (no whole-frame copy),
    //    and read_rpc_frame_head performs 0 payload allocations.
    let mut s2 = CountingStream::new();
    let big = RpcFrame::new(MsgKind::StreamItem, 1, 2, vec![0x77; 4096]).with_timeout_ms(Some(100));
    write_rpc_frame(&mut s2, &big, false).await.unwrap();
    assert_eq!(s2.send_pair_calls, 1);
    assert_eq!(s2.send_pair_head_len, 17 + 8);
    assert_eq!(s2.send_pair_body_len, 4096);

    let head = read_rpc_frame_head(&mut s2, 4096).await.unwrap().unwrap();
    assert_eq!(head.payload_len, 4096);
    assert_eq!(head.timeout_ms, Some(100));
    assert_eq!(s2.fin_count, 0);
    assert_eq!(s2.recv_exact_alloc_calls, 0);
  });
}

#[test]
fn hp4_01_large_timeout_head_only_does_not_bypass_head_timeout() {
  run(async {
    let ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0))
        .with_mode(PlainMode::Crc32c)
        .with_idle_timeout(Duration::from_millis(250)),
    )
    .unwrap();
    let addr = ep.local_addr().unwrap();
    let srv = Rc::new(RpcServer::with_limits(
      ep,
      ServerLimits::default()
        .with_max_inflight_streams(64)
        .with_max_inflight_bytes(64 * 1024)
        .with_max_frame_bytes(16 * 1024)
        .with_head_timeout(Duration::from_millis(120)),
    ));
    let srv_run = Rc::clone(&srv);
    let _srv_task = spawn_local(async move {
      let _ = srv_run
        .serve(AdmissionHandler {
          hold_dur: Duration::from_millis(5),
        })
        .await;
    });

    let atk_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1))
        .with_mode(PlainMode::Crc32c)
        .with_idle_timeout(Duration::from_millis(250)),
    )
    .unwrap();
    let atk_conn = atk_ep.connect(addr).await.unwrap();
    let atk_client = RpcClient::new(atk_conn.clone());

    // 4 streams each send only a 25B header declaring 16 KiB payload and timeout_ms = u64::MAX,
    // locking the full 64 KiB byte_sem unless server caps body_timeout by head_timeout.
    let mut stalled_streams = Vec::new();
    for _ in 0..4 {
      let mut s = atk_client.open_stream().unwrap();
      let head = encode_header_only(MsgKind::UnaryReq, SVC, M_ECHO, 16 * 1024, Some(u64::MAX));
      s.send(&head).await.unwrap();
      stalled_streams.push(s);
    }
    sleep(Duration::from_millis(30)).await;

    // Keep the attacker connection alive past head_timeout so idle_timeout cannot mask a bug.
    let keepalive_cli = atk_client.clone();
    let _keepalive = spawn_local(async move {
      for _ in 0..10 {
        sleep(Duration::from_millis(60)).await;
        if let Ok(mut ks) = keepalive_cli.open_stream() {
          let cancel = encode_header_only(MsgKind::Cancel, SVC, M_ECHO, 0, None);
          let _ = ks.send_and_finish(&cancel).await;
        }
      }
    });

    // Wait past head_timeout (120ms); stalled streams must be evicted and permits reclaimed.
    sleep(Duration::from_millis(160)).await;
    let m = srv.metrics();
    assert_eq!(m.inflight_streams, 0);
    assert_eq!(m.inflight_bytes, 0);

    // Another independent client must be able to complete a non-empty RPC immediately.
    let leg_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 2)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let leg_conn = leg_ep.connect(addr).await.unwrap();
    let leg_cli = RpcClient::new(leg_conn);
    let mut s = leg_cli.open_stream().unwrap();
    write_frame(
      &mut s,
      &RpcFrame::new(MsgKind::UnaryReq, SVC, M_ECHO, vec![0xAB; 1024]),
      true,
    )
    .await
    .unwrap();
    let resp = timeout(Duration::from_millis(300), read_frame(&mut s))
      .await
      .unwrap()
      .unwrap()
      .unwrap();
    assert_eq!(resp.kind, MsgKind::RespOk);
    assert_eq!(resp.payload, vec![0xAB; 1024]);
  });
}

#[test]
fn hp4_01_valid_max_timeout_request_with_payload_succeeds() {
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
      ServerLimits::default().with_head_timeout(Duration::from_millis(150)),
    ));
    let srv_run = Rc::clone(&srv);
    let _srv_task = spawn_local(async move {
      let _ = srv_run
        .serve(AdmissionHandler {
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
    let client = RpcClient::new(conn);

    let mut s = client.open_stream().unwrap();
    let req = RpcFrame::new(MsgKind::UnaryReq, SVC, M_ECHO, b"max-timeout-ok".to_vec())
      .with_timeout_ms(Some(u64::MAX));
    write_rpc_frame(&mut s, &req, true).await.unwrap();
    let resp = timeout(Duration::from_millis(300), read_rpc_frame(&mut s))
      .await
      .unwrap()
      .unwrap()
      .unwrap();
    assert_eq!(resp.kind, MsgKind::RespOk);
    assert_eq!(resp.payload, b"max-timeout-ok");
  });
}
