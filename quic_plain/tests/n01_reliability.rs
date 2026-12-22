use std::{
  cell::{Cell, RefCell},
  future::Future,
  io::ErrorKind,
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
use hio_trait::DriverCfg;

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
use hio_quic_core::{
  frame,
  packet::{EncodeCfg, MIN_PAYLOAD, PacketKind, SAMPLE_LEN, encode_with, header_len},
};
use hio_quic_dcid::DcidRoute;
use hio_quic_plain::{Error, PlainCfg, PlainEndpoint, PlainMode, PlainProtect};
use hio_udp::UdpSock;

const FRAME_CNT: u32 = 10_000;
const FRAME_BYTES: usize = 24;

fn loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn fnv1a_32(seq: u32, payload: &[u8]) -> u32 {
  let mut h = 0x811c_9dc5_u32;
  for b in seq.to_le_bytes().into_iter().chain(payload.iter().copied()) {
    h ^= u32::from(b);
    h = h.wrapping_mul(0x0100_0193);
  }
  h
}

fn make_frame(seq: u32) -> [u8; FRAME_BYTES] {
  let mut buf = [0_u8; FRAME_BYTES];
  buf[0..4].copy_from_slice(&seq.to_le_bytes());
  for (idx, byte) in buf[8..].iter_mut().enumerate() {
    *byte = seq.wrapping_mul(31).wrapping_add(idx as u32) as u8;
  }
  let crc = fnv1a_32(seq, &buf[8..]);
  buf[4..8].copy_from_slice(&crc.to_le_bytes());
  buf
}

fn check_frame(buf: &[u8], expected_seq: u32) {
  assert_eq!(buf.len(), FRAME_BYTES);
  let seq = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
  assert_eq!(
    seq, expected_seq,
    "frame sequence mismatch (gap or duplicate)"
  );
  let got_crc = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
  let exp_crc = fnv1a_32(seq, &buf[8..]);
  assert_eq!(got_crc, exp_crc, "frame checksum mismatch at seq {seq}");
}

struct Rng(u64);

impl Rng {
  fn next(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.0 = x;
    x
  }

  fn drop_with_pct(&mut self, pct: u64) -> bool {
    self.next() % 100 < pct
  }

  fn hold(&mut self, reorder_pct: u64) -> Duration {
    if self.next() % 100 < reorder_pct {
      Duration::from_micros(200 + self.next() % 600)
    } else {
      Duration::ZERO
    }
  }
}

type DelayQueue = Rc<RefCell<Vec<(Instant, SocketAddr, Vec<u8>)>>>;

async fn lossy_proxy(
  front: Rc<UdpSock<PlatDriver>>,
  back: Rc<UdpSock<PlatDriver>>,
  server_addr: SocketAddr,
  drop_pct: u64,
  reorder_pct: u64,
  stop: Rc<Cell<bool>>,
) {
  let client_addr: Rc<Cell<Option<SocketAddr>>> = Rc::new(Cell::new(None));
  let queue: DelayQueue = Rc::new(RefCell::new(Vec::new()));
  let rng = Rc::new(RefCell::new(Rng(0x9e37_79b9_7f4a_7c15 ^ drop_pct)));

  let c2s_front = Rc::clone(&front);
  let c2s_back = Rc::clone(&back);
  let c2s_caddr = Rc::clone(&client_addr);
  let c2s_q = Rc::clone(&queue);
  let c2s_rng = Rc::clone(&rng);
  let c2s_stop = Rc::clone(&stop);
  let c2s = spawn_local(async move {
    let mut buf = vec![0_u8; 4096];
    while !c2s_stop.get() {
      let Ok((res, ret)) = timeout(Duration::from_millis(20), c2s_front.recv_from(buf)).await
      else {
        buf = vec![0_u8; 4096];
        continue;
      };
      buf = ret;
      let Ok((n, from)) = res else {
        break;
      };
      c2s_caddr.set(Some(from));
      let (dropped, hold) = {
        let mut r = c2s_rng.borrow_mut();
        (r.drop_with_pct(drop_pct), r.hold(reorder_pct))
      };
      if dropped {
        continue;
      }
      let pkt = buf[..n].to_vec();
      if hold.is_zero() {
        let _ = c2s_back.send_to(pkt, server_addr).await;
      } else {
        c2s_q
          .borrow_mut()
          .push((Instant::now() + hold, server_addr, pkt));
      }
    }
  });

  let s2c_front = Rc::clone(&front);
  let s2c_back = Rc::clone(&back);
  let s2c_caddr = Rc::clone(&client_addr);
  let s2c_q = Rc::clone(&queue);
  let s2c_rng = Rc::clone(&rng);
  let s2c_stop = Rc::clone(&stop);
  let s2c = spawn_local(async move {
    let mut buf = vec![0_u8; 4096];
    while !s2c_stop.get() {
      let Ok((res, ret)) = timeout(Duration::from_millis(20), s2c_back.recv_from(buf)).await else {
        buf = vec![0_u8; 4096];
        continue;
      };
      buf = ret;
      let Ok((n, _)) = res else {
        break;
      };
      let Some(caddr) = s2c_caddr.get() else {
        continue;
      };
      let (dropped, hold) = {
        let mut r = s2c_rng.borrow_mut();
        (r.drop_with_pct(drop_pct), r.hold(reorder_pct))
      };
      if dropped {
        continue;
      }
      let pkt = buf[..n].to_vec();
      if hold.is_zero() {
        let _ = s2c_front.send_to(pkt, caddr).await;
      } else {
        s2c_q.borrow_mut().push((Instant::now() + hold, caddr, pkt));
      }
    }
  });

  while !stop.get() {
    let now = Instant::now();
    let mut ready = Vec::new();
    {
      let mut q = queue.borrow_mut();
      let mut idx = 0;
      while idx < q.len() {
        if q[idx].0 <= now {
          ready.push(q.swap_remove(idx));
        } else {
          idx += 1;
        }
      }
    }
    for (_, target, pkt) in ready {
      if target == server_addr {
        let _ = back.send_to(pkt, server_addr).await;
      } else {
        let _ = front.send_to(pkt, target).await;
      }
    }
    sleep(Duration::from_micros(150)).await;
  }
  c2s.abort();
  s2c.abort();
}

async fn run_loss_10k(drop_pct: u64) {
  let srv = PlainEndpoint::bind(
    current_net_core(),
    loopback(),
    PlainCfg::new(DcidRoute::new(0, 0))
      .with_mode(PlainMode::Crc32c)
      .with_max_ack_delay(Duration::from_millis(2))
      .with_idle_timeout(Duration::from_secs(10)),
  )
  .unwrap();
  let srv_addr = srv.local_addr().unwrap();

  let front = Rc::new(UdpSock::bind(current_net_core(), loopback()).unwrap());
  let front_addr = front.local_addr().unwrap();
  let back = Rc::new(UdpSock::bind(current_net_core(), loopback()).unwrap());
  let stop = Rc::new(Cell::new(false));
  let proxy_task = spawn_local(lossy_proxy(
    front,
    back,
    srv_addr,
    drop_pct,
    10,
    Rc::clone(&stop),
  ));

  let srv_task = spawn_local(async move {
    let conn = srv.accept().await.unwrap();
    let mut st = conn.accept_bidi().await.unwrap();
    for seq in 0..FRAME_CNT {
      let frame = st.recv_exact(FRAME_BYTES).await.unwrap();
      check_frame(&frame, seq);
    }
    // Verify clean EOF after all 10,000 frames.
    assert!(st.recv_chunk(64).await.unwrap().is_empty());
    st.send_and_finish(&FRAME_CNT.to_le_bytes()).await.unwrap();
  });

  let cli = PlainEndpoint::bind(
    current_net_core(),
    loopback(),
    PlainCfg::new(DcidRoute::new(0, 1))
      .with_mode(PlainMode::Crc32c)
      .with_max_ack_delay(Duration::from_millis(2))
      .with_idle_timeout(Duration::from_secs(10)),
  )
  .unwrap();

  let result = timeout(Duration::from_secs(30), async {
    let conn = cli.connect(front_addr).await.unwrap();
    let mut st = conn.open_bidi().unwrap();
    for seq in 0..FRAME_CNT {
      let frame = make_frame(seq);
      st.send(&frame).await.unwrap();
    }
    st.finish().await.unwrap();
    let ack = st.recv_exact(4).await.unwrap();
    assert_eq!(
      u32::from_le_bytes([ack[0], ack[1], ack[2], ack[3]]),
      FRAME_CNT
    );
    conn.close().await;
  })
  .await;
  assert!(result.is_ok(), "10k frames at {drop_pct}% loss timed out");
  assert!(timeout(Duration::from_secs(5), srv_task).await.is_ok());

  stop.set(true);
  let _ = timeout(Duration::from_secs(1), proxy_task).await;
}

#[test]
fn loss_and_reorder_10k_frames_1pct_3pct_5pct() {
  run(async {
    for pct in [1_u64, 3, 5] {
      run_loss_10k(pct).await;
    }
  });
}

#[test]
fn handshake_and_close_recovery_under_initial_loss() {
  run(async {
    let srv = Rc::new(
      PlainEndpoint::bind(
        current_net_core(),
        loopback(),
        PlainCfg::new(DcidRoute::new(0, 0))
          .with_close_drain(Duration::from_millis(40))
          .with_idle_timeout(Duration::from_secs(5)),
      )
      .unwrap(),
    );
    let srv_addr = srv.local_addr().unwrap();

    let front = Rc::new(UdpSock::bind(current_net_core(), loopback()).unwrap());
    let front_addr = front.local_addr().unwrap();
    let back = Rc::new(UdpSock::bind(current_net_core(), loopback()).unwrap());
    let stop = Rc::new(Cell::new(false));
    let c2s_drop = Rc::new(Cell::new(2_u32));
    let s2c_drop = Rc::new(Cell::new(2_u32));
    let c2s_close_drop = Rc::new(Cell::new(1_u32));
    let client_addr = Rc::new(Cell::new(None::<SocketAddr>));

    let f1 = Rc::clone(&front);
    let b1 = Rc::clone(&back);
    let ca1 = Rc::clone(&client_addr);
    let st1 = Rc::clone(&stop);
    let d1 = Rc::clone(&c2s_drop);
    let cd1 = Rc::clone(&c2s_close_drop);
    let t1 = spawn_local(async move {
      let mut buf = vec![0_u8; 4096];
      while !st1.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(20), f1.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, from)) = res else {
          break;
        };
        ca1.set(Some(from));
        let is_long = n > 0 && (buf[0] & 0x80) != 0;
        if is_long && d1.get() > 0 {
          d1.set(d1.get() - 1);
          continue;
        }
        if !is_long && cd1.get() > 0 && n < 80 {
          // Drop first small short packet (likely close or final control).
          cd1.set(cd1.get() - 1);
          continue;
        }
        let _ = b1.send_to(buf[..n].to_vec(), srv_addr).await;
      }
    });

    let f2 = Rc::clone(&front);
    let b2 = Rc::clone(&back);
    let ca2 = Rc::clone(&client_addr);
    let st2 = Rc::clone(&stop);
    let d2 = Rc::clone(&s2c_drop);
    let t2 = spawn_local(async move {
      let mut buf = vec![0_u8; 4096];
      while !st2.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(20), b2.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, _)) = res else {
          break;
        };
        let Some(caddr) = ca2.get() else {
          continue;
        };
        let is_long = n > 0 && (buf[0] & 0x80) != 0;
        if is_long && d2.get() > 0 {
          d2.set(d2.get() - 1);
          continue;
        }
        let _ = f2.send_to(buf[..n].to_vec(), caddr).await;
      }
    });

    let srv_accept = Rc::clone(&srv);
    let srv_task = spawn_local(async move {
      let conn = srv_accept.accept().await.unwrap();
      let mut st = conn.accept_bidi().await.unwrap();
      let data = st.read_to_end().await.unwrap();
      assert_eq!(data, b"hello-after-loss");
      st.send_and_finish(b"ack").await.unwrap();
      // Wait for client close retransmission to arrive.
      let res = timeout(Duration::from_millis(500), conn.accept_bidi()).await;
      assert!(matches!(res, Ok(Err(Error::Closed))));
    });

    let cli = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_close_drain(Duration::from_millis(40)),
    )
    .unwrap();
    let conn = timeout(Duration::from_secs(3), cli.connect(front_addr))
      .await
      .unwrap()
      .unwrap();
    assert_eq!(
      srv.active_conn_cnt(),
      1,
      "retransmitted Initial must not duplicate conn"
    );
    let mut st = conn.open_bidi().unwrap();
    st.send_and_finish(b"hello-after-loss").await.unwrap();
    assert_eq!(st.read_to_end().await.unwrap(), b"ack");
    drop(st);
    conn.close().await;

    timeout(Duration::from_secs(2), srv_task)
      .await
      .unwrap()
      .unwrap();
    sleep(Duration::from_millis(120)).await;
    assert_eq!(
      srv.tracked_conn_cnt(),
      0,
      "closed conn must be reaped after drain"
    );

    stop.set(true);
    t1.abort();
    t2.abort();
  });
}

#[test]
fn explicit_handshake_and_idle_timeouts() {
  run(async {
    let blackhole = UdpSock::bind(current_net_core(), loopback()).unwrap();
    let bh_addr = blackhole.local_addr().unwrap();

    let cli = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1))
        .with_handshake_timeout(Duration::from_millis(120))
        .with_idle_timeout(Duration::from_millis(150)),
    )
    .unwrap();

    let res = cli.connect(bh_addr).await;
    assert!(matches!(res, Err(Error::Io(e)) if e.kind() == ErrorKind::TimedOut));
    assert_eq!(cli.active_conn_cnt(), 0);
    assert_eq!(cli.tracked_conn_cnt(), 0);

    // Establish a connection, then silence the peer socket via a gated relay.
    let srv = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_idle_timeout(Duration::from_secs(5)),
    )
    .unwrap();
    let srv_addr = srv.local_addr().unwrap();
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

    let srv_task = spawn_local(async move {
      let _c = srv.accept().await.unwrap();
      sleep(Duration::from_millis(400)).await;
    });

    let conn = cli.connect(front_addr).await.unwrap();
    let mut st = conn.open_bidi().unwrap();
    gate.set(false);
    let err = timeout(Duration::from_secs(2), st.recv_chunk(64))
      .await
      .unwrap();
    assert!(matches!(err, Err(Error::Io(e)) if e.kind() == ErrorKind::TimedOut));

    stop.set(true);
    t1.abort();
    t2.abort();
    srv_task.abort();
    drop(blackhole);
  });
}

fn craft_short_stream(
  dcid: &[u8],
  pn: u64,
  id: u64,
  offset: u64,
  fin: bool,
  data: &[u8],
) -> Vec<u8> {
  let protect = PlainProtect::new(PlainMode::Crc32c);
  let mut payload = Vec::new();
  frame::encode_stream(&mut payload, id, offset, fin, data);
  let mut cfg = EncodeCfg {
    kind: PacketKind::Short,
    dcid,
    scid: &[],
    token: &[],
    pn,
    pn_len: 2,
    pad_to: 0,
  };
  let hlen = header_len(&cfg);
  cfg.pad_to = hlen + 4 + SAMPLE_LEN;
  let mut out = Vec::with_capacity(cfg.pad_to.max(hlen + payload.len().max(MIN_PAYLOAD)) + 8);
  encode_with(&protect, &protect, false, &cfg, &payload, &mut out).unwrap();
  out
}

#[test]
fn bounded_reassembly_and_protocol_error_propagation() {
  run(async {
    // 1. Flow-control overflow closes connection with FlowControl error.
    let srv = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_stream_window(4096),
    )
    .unwrap();
    let srv_addr = srv.local_addr().unwrap();
    let cli = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_stream_window(4096),
    )
    .unwrap();
    let conn = cli.connect(srv_addr).await.unwrap();
    let server_conn = srv.accept().await.unwrap();
    let cli_dcid = conn.local_dcid();
    let st = conn.open_bidi().unwrap();
    let id = st.id();

    let raw_sock = UdpSock::bind(current_net_core(), loopback()).unwrap();
    // Inject a server-side packet onto client's stream with offset beyond 4096 window.
    let srv_dcid = server_conn.local_dcid();
    let bad_flow = craft_short_stream(&srv_dcid, 10, id, 8192, false, b"boom");
    let _ = raw_sock.send_to(bad_flow, srv_addr).await;
    let srv_st = server_conn.accept_bidi().await;
    // Either accept_bidi or recv_chunk surfaces FlowControl (never silently ignored).
    match srv_st {
      Ok(mut s) => {
        let r = s.recv_chunk(64).await;
        assert!(matches!(r, Err(Error::FlowControl)), "got {r:?}");
      }
      Err(err) => assert!(matches!(err, Error::FlowControl), "got {err:?}"),
    }
    drop(st);
    let _ = cli_dcid;

    // 2. FinalSize mismatch closes connection with FinalSize error.
    let srv2 = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_stream_window(4096),
    )
    .unwrap();
    let srv2_addr = srv2.local_addr().unwrap();
    let cli2 = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_stream_window(4096),
    )
    .unwrap();
    let conn2 = cli2.connect(srv2_addr).await.unwrap();
    let server_conn2 = srv2.accept().await.unwrap();
    let st2 = conn2.open_bidi().unwrap();
    let id2 = st2.id();
    let srv2_dcid = server_conn2.local_dcid();
    let p1 = craft_short_stream(&srv2_dcid, 1, id2, 0, true, b"abcd");
    let p2 = craft_short_stream(&srv2_dcid, 2, id2, 0, true, b"abcdef");
    let _ = raw_sock.send_to(p1, srv2_addr).await;
    sleep(Duration::from_millis(10)).await;
    let _ = raw_sock.send_to(p2, srv2_addr).await;
    sleep(Duration::from_millis(10)).await;
    let err2 = server_conn2.accept_bidi().await;
    match err2 {
      Ok(mut s) => {
        let _ = s.read_to_end().await;
        // If data drained before error, the next open_bidi must observe FinalSize.
        assert!(matches!(server_conn2.open_bidi(), Err(Error::FinalSize)));
      }
      Err(err) => assert!(matches!(err, Error::FinalSize), "got {err:?}"),
    }
    drop(st2);
  });
}

#[test]
fn cancellation_returns_state_to_baseline() {
  run(async {
    let srv = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_idle_timeout(Duration::from_secs(5)),
    )
    .unwrap();
    let srv_addr = srv.local_addr().unwrap();
    let blackhole = UdpSock::bind(current_net_core(), loopback()).unwrap();
    let bh_addr = blackhole.local_addr().unwrap();

    // Cancel accept().
    assert!(
      timeout(Duration::from_millis(20), srv.accept())
        .await
        .is_err()
    );
    assert_eq!(srv.pending_accept_waiter_cnt(), 0);
    assert_eq!(srv.active_conn_cnt(), 0);

    let cli = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1))
        .with_handshake_timeout(Duration::from_secs(5))
        .with_idle_timeout(Duration::from_secs(5)),
    )
    .unwrap();

    // Cancel connect() while handshaking.
    assert!(
      timeout(Duration::from_millis(20), cli.connect(bh_addr))
        .await
        .is_err()
    );
    assert_eq!(cli.active_conn_cnt(), 0);
    assert_eq!(cli.tracked_conn_cnt(), 0);

    // Establish live pair and cancel accept_bidi() + recv_chunk() + backpressured send().
    let conn = cli.connect(srv_addr).await.unwrap();
    let sconn = srv.accept().await.unwrap();
    assert!(
      timeout(Duration::from_millis(20), sconn.accept_bidi())
        .await
        .is_err()
    );
    assert_eq!(sconn.pending_waiter_cnt(), 0);

    {
      let mut st = conn.open_bidi().unwrap();
      st.send(b"open").await.unwrap();
      let mut sst = sconn.accept_bidi().await.unwrap();
      let got = sst.recv_exact(4).await.unwrap();
      assert_eq!(got, b"open");
      assert!(
        timeout(Duration::from_millis(20), sst.recv_chunk(64))
          .await
          .is_err()
      );
      assert_eq!(sconn.pending_waiter_cnt(), 0);

      // Fill send buffer beyond MAX_SEND_BUF without reading on peer, then cancel send().
      let big = vec![0x5a_u8; 2 * 1024 * 1024];
      assert!(
        timeout(Duration::from_millis(40), st.send(&big))
          .await
          .is_err()
      );
      assert_eq!(conn.pending_waiter_cnt(), 0);
    }

    // Wait briefly for RESET_STREAM / STOP_SENDING and ACKs to reclaim both sides.
    sleep(Duration::from_millis(120)).await;
    assert_eq!(conn.pending_waiter_cnt(), 0);
    assert_eq!(sconn.pending_waiter_cnt(), 0);
    assert_eq!(conn.active_stream_cnt(), 0);
    assert_eq!(sconn.active_stream_cnt(), 0);

    drop(blackhole);
  });
}
