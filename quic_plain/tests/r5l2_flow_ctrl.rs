//! R5L2_21 and R5L2_23 flow-control credit release and control-queue regression tests.

use std::{
  cell::{Cell, RefCell},
  collections::BTreeMap,
  fmt::Debug,
  future::Future,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  process::abort,
  rc::Rc,
  time::Duration,
};

use hio_exec::{Executor, JoinHandle, sleep, spawn_local, timeout};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
use hio_quic_core::{
  dcid::DCID_LEN,
  frame::{self, Dir, Frame, FrameRef},
  packet::{
    self, EncodeCfg, MIN_PAYLOAD, PacketKind, SAMPLE_LEN, decrypt, encode_with, header_len,
    payload_off, unprotect,
  },
  varint::Reader,
};
use hio_quic_dcid::DcidRoute;
use hio_quic_plain::{Error, PlainCfg, PlainEndpoint, PlainMode, PlainProtect};
use hio_trait::DriverCfg;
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

fn must_ok<T, E: Debug>(res: Result<T, E>, ctx: &str) -> T {
  match res {
    Ok(val) => val,
    Err(err) => {
      let msg = format!("{ctx}: {err:?}");
      assert!(msg.is_empty(), "{msg}");
      abort()
    }
  }
}

fn must_some<T>(opt: Option<T>, ctx: &str) -> T {
  match opt {
    Some(val) => val,
    None => {
      assert!(ctx.is_empty(), "missing value: {ctx}");
      abort()
    }
  }
}

fn run<F: Future>(fut: F) -> F::Output {
  let (driver, _wake) = must_ok(PlatDriver::new(&DriverCfg::new()), "native driver");
  let core = NetCore::new(Rc::clone(&driver));
  let prev = CURRENT_NET.with(|slot| slot.borrow_mut().replace(core));
  let _guard = NetGuard(prev);
  Executor::new(driver).block_on(fut)
}

fn current_net_core() -> NetCore<PlatDriver> {
  CURRENT_NET.with(|slot| must_some(slot.borrow().as_ref().cloned(), "current_net_core"))
}

fn loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn encode_short_frames(
  dcid: &[u8; DCID_LEN],
  pn: u64,
  frame_li: &[Frame],
  mode: PlainMode,
) -> Vec<u8> {
  let protect = PlainProtect::new(mode);
  let mut payload = Vec::new();
  for fr in frame_li {
    fr.encode(&mut payload);
  }
  let mut cfg = EncodeCfg {
    kind: PacketKind::Short,
    dcid,
    scid: &[],
    token: &[],
    pn,
    pn_len: 4,
    pad_to: 0,
  };
  let hlen = header_len(&cfg);
  cfg.pad_to = hlen + 4 + SAMPLE_LEN;
  let mut pkt = Vec::with_capacity(cfg.pad_to.max(hlen + payload.len().max(MIN_PAYLOAD)) + 8);
  must_ok(
    encode_with(&protect, &protect, false, &cfg, &payload, &mut pkt),
    "encode short packet",
  );
  pkt
}

fn decode_short_frames(raw: &[u8], largest: &mut Option<u64>) -> Vec<Frame> {
  let protect = PlainProtect::new(PlainMode::Crc32c);
  let mut off = 0;
  let mut out = Vec::new();
  while off < raw.len() {
    let Ok(mut meta) = packet::parse(raw, off, DCID_LEN) else {
      break;
    };
    let end = meta.end;
    if meta.kind != PacketKind::Short {
      off = end;
      continue;
    }
    let mut pkt = raw[off..end].to_vec();
    meta.rebase(off);
    let Ok(pn) = unprotect(&protect, &mut pkt, &meta, *largest) else {
      off = end;
      continue;
    };
    *largest = Some(largest.map_or(pn, |p| p.max(pn)));
    let hdr_len = payload_off(&meta, &pkt);
    let Ok(plain) = decrypt(&protect, &mut pkt, hdr_len, pn) else {
      off = end;
      continue;
    };
    let mut rd = Reader::new(plain);
    while rd.remaining() > 0 {
      let Ok(fr) = frame::decode_ref(&mut rd) else {
        break;
      };
      match fr {
        FrameRef::Owned(frame) => out.push(frame),
        FrameRef::Stream {
          id,
          offset,
          fin,
          data,
        } => out.push(Frame::Stream {
          id,
          offset,
          fin,
          data: data.to_vec(),
        }),
        FrameRef::Crypto { offset, data } => out.push(Frame::Crypto {
          offset,
          data: data.to_vec(),
        }),
      }
    }
    off = end;
  }
  out
}

struct UdpProxy {
  front_addr: SocketAddr,
  back: Rc<UdpSock<PlatDriver>>,
  server_dcid: Rc<RefCell<Option<[u8; DCID_LEN]>>>,
  srv_frames: Rc<RefCell<Vec<Frame>>>,
  cli_fin_cnt: Rc<Cell<u32>>,
  cli_stream_end: Rc<RefCell<BTreeMap<u64, u64>>>,
  drop_cli_to_srv: Rc<Cell<bool>>,
  drop_stop_sending: Rc<Cell<bool>>,
  stop: Rc<Cell<bool>>,
  t1: JoinHandle<()>,
  t2: JoinHandle<()>,
}

impl UdpProxy {
  fn start(srv_addr: SocketAddr) -> Self {
    let front = Rc::new(must_ok(
      UdpSock::bind(current_net_core(), loopback()),
      "bind proxy front",
    ));
    let front_addr = must_ok(front.local_addr(), "proxy front addr");
    let back = Rc::new(must_ok(
      UdpSock::bind(current_net_core(), loopback()),
      "bind proxy back",
    ));
    let stop = Rc::new(Cell::new(false));
    let client_addr = Rc::new(Cell::new(None::<SocketAddr>));
    let server_dcid = Rc::new(RefCell::new(None::<[u8; DCID_LEN]>));
    let srv_frames = Rc::new(RefCell::new(Vec::<Frame>::new()));
    let cli_fin_cnt = Rc::new(Cell::new(0_u32));
    let cli_stream_end = Rc::new(RefCell::new(BTreeMap::<u64, u64>::new()));
    let drop_cli_to_srv = Rc::new(Cell::new(false));
    let drop_stop_sending = Rc::new(Cell::new(false));

    let f1 = Rc::clone(&front);
    let b1 = Rc::clone(&back);
    let ca1 = Rc::clone(&client_addr);
    let sd1 = Rc::clone(&server_dcid);
    let cf1 = Rc::clone(&cli_fin_cnt);
    let ce1 = Rc::clone(&cli_stream_end);
    let d1 = Rc::clone(&drop_cli_to_srv);
    let s1 = Rc::clone(&stop);
    let t1 = spawn_local(async move {
      let mut buf = vec![0_u8; 4096];
      let mut largest_cli = None;
      while !s1.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(20), f1.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, from)) = res else { break };
        ca1.set(Some(from));
        if (buf[0] & 0x80) == 0 && n > DCID_LEN {
          let mut dcid = [0_u8; DCID_LEN];
          dcid.copy_from_slice(&buf[1..1 + DCID_LEN]);
          *sd1.borrow_mut() = Some(dcid);
        }
        let parsed = decode_short_frames(&buf[..n], &mut largest_cli);
        if !d1.get() {
          let _ = b1.send_to(buf[..n].to_vec(), srv_addr).await;
        }
        let mut fins = 0_u32;
        {
          let mut end_map = ce1.borrow_mut();
          for fr in &parsed {
            if let Frame::Stream {
              id,
              offset,
              fin,
              data,
            } = fr
            {
              let end = offset.saturating_add(data.len() as u64);
              let prev = end_map.get(id).copied().unwrap_or(0);
              end_map.insert(*id, prev.max(end));
              if *fin {
                fins += 1;
              }
            }
          }
        }
        if fins > 0 {
          cf1.set(cf1.get() + fins);
        }
      }
    });

    let f2 = Rc::clone(&front);
    let b2 = Rc::clone(&back);
    let ca2 = Rc::clone(&client_addr);
    let sf2 = Rc::clone(&srv_frames);
    let ds2 = Rc::clone(&drop_stop_sending);
    let s2 = Rc::clone(&stop);
    let t2 = spawn_local(async move {
      let mut buf = vec![0_u8; 4096];
      let mut largest = None;
      while !s2.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(20), b2.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, _)) = res else { break };
        let parsed = decode_short_frames(&buf[..n], &mut largest);
        let has_stop = parsed
          .iter()
          .any(|fr| matches!(fr, Frame::StopSending { .. }));
        if !parsed.is_empty() {
          sf2.borrow_mut().extend(parsed);
        }
        if ds2.get() && has_stop {
          continue;
        }
        if let Some(c) = ca2.get() {
          let _ = f2.send_to(buf[..n].to_vec(), c).await;
        }
      }
    });

    Self {
      front_addr,
      back,
      server_dcid,
      srv_frames,
      cli_fin_cnt,
      cli_stream_end,
      drop_cli_to_srv,
      drop_stop_sending,
      stop,
      t1,
      t2,
    }
  }

  fn finish(self) {
    self.stop.set(true);
    self.t1.abort();
    self.t2.abort();
  }
}

#[test]
fn r5l2_21_drop_reset_and_stop_release_conn_credit_without_deadlock() {
  const MAX_DATA: u64 = 1 << 20;
  const STREAM_WIN: usize = 256 * 1024;
  run(async {
    let srv_ep = must_ok(
      PlainEndpoint::bind(
        current_net_core(),
        loopback(),
        PlainCfg::new(DcidRoute::new(0, 0))
          .with_mode(PlainMode::Crc32c)
          .with_max_data(MAX_DATA)
          .with_stream_window(STREAM_WIN as u64)
          .with_max_streams_bidi(16),
      ),
      "bind srv",
    );
    let srv_addr = must_ok(srv_ep.local_addr(), "srv addr");
    let proxy = UdpProxy::start(srv_addr);

    let cli_ep = must_ok(
      PlainEndpoint::bind(
        current_net_core(),
        loopback(),
        PlainCfg::new(DcidRoute::new(0, 1))
          .with_mode(PlainMode::Crc32c)
          .with_max_data(MAX_DATA)
          .with_stream_window(STREAM_WIN as u64)
          .with_max_streams_bidi(16),
      ),
      "bind cli",
    );
    let cli_conn = must_ok(cli_ep.connect(proxy.front_addr).await, "connect");
    let srv_conn = must_ok(srv_ep.accept().await, "accept conn");

    // Exhaust the full 1 MiB connection receive window across 4 streams.
    // Stream 12 receives STOP_SENDING while `drop_stop_sending` is armed so
    // its trailing bytes keep arriving and exercise the `skip_buf` path.
    let full = vec![0x42_u8; STREAM_WIN];
    let half = vec![0x24_u8; STREAM_WIN / 2];

    let mut c0 = must_ok(cli_conn.open_bidi(), "open 0");
    must_ok(c0.send_and_finish(&full).await, "send 0");
    let mut c4 = must_ok(cli_conn.open_bidi(), "open 4");
    must_ok(c4.send_and_finish(&full).await, "send 4");
    let mut c8 = must_ok(cli_conn.open_bidi(), "open 8");
    must_ok(c8.send(&full).await, "send 8");
    let mut c12 = must_ok(cli_conn.open_bidi(), "open 12");
    must_ok(c12.send(&half).await, "send 12 part1");

    // Wait for the server to accept streams 0, 4, 8, 12 and ingest initial bytes.
    let s0 = must_ok(srv_conn.accept_bidi().await, "accept 0");
    let mut s4 = must_ok(srv_conn.accept_bidi().await, "accept 4");
    let mut s8 = must_ok(srv_conn.accept_bidi().await, "accept 8");
    let s12 = must_ok(srv_conn.accept_bidi().await, "accept 12");
    for _ in 0..100 {
      if proxy.cli_fin_cnt.get() >= 2 {
        break;
      }
      sleep(Duration::from_millis(10)).await;
    }
    sleep(Duration::from_millis(20)).await;

    // 1) Early handle drop on unread stream 0.
    drop(s0);
    // 2) Partial read (128 KiB) then early handle drop on stream 4.
    let mut part = vec![0_u8; STREAM_WIN / 2];
    must_ok(s4.recv_exact_into(&mut part).await, "read 4 half");
    drop(s4);
    // 3) Peer RESET_STREAM(final_size = 256 KiB) on stream 8.
    drop(c8);
    let reset_res = s8.read_to_end().await;
    assert!(matches!(reset_res, Err(Error::StreamReset(0))));
    drop(s8);
    // 4) Server drops stream 12 (`stop_sent = true`), while late STREAM frames
    // finish pushing the second 128 KiB into `skip_buf`.
    proxy.drop_stop_sending.set(true);
    drop(s12);
    sleep(Duration::from_millis(15)).await;
    must_ok(c12.send_and_finish(&half).await, "send 12 part2");

    // Stream 12's trailing 128 KiB must traverse `skip_buf`, pushing total
    // released credit to 1 MiB and advancing MaxData strictly to 2 MiB.
    let mut got_two_mib = false;
    for _ in 0..100 {
      sleep(Duration::from_millis(15)).await;
      if proxy
        .srv_frames
        .borrow()
        .contains(&Frame::MaxData(2 * MAX_DATA))
      {
        got_two_mib = true;
        break;
      }
    }
    proxy.drop_stop_sending.set(false);
    let max_data_li: Vec<u64> = proxy
      .srv_frames
      .borrow()
      .iter()
      .filter_map(|fr| match fr {
        Frame::MaxData(v) => Some(*v),
        _ => None,
      })
      .collect();
    assert!(
      got_two_mib,
      "expected MaxData == {} after stream 12 skip_buf credit release, got {max_data_li:?}",
      2 * MAX_DATA
    );

    // A 5th stream (16) would deadlock forever without released MAX_DATA credit.
    let mut c16 = must_ok(cli_conn.open_bidi(), "open 16");
    must_ok(c16.send_and_finish(b"stream-16-ping").await, "send 16");
    let mut s16 = must_ok(
      must_ok(
        timeout(Duration::from_secs(2), srv_conn.accept_bidi()).await,
        "accept 16 timeout",
      ),
      "accept 16",
    );
    let got = must_ok(
      must_ok(
        timeout(Duration::from_secs(2), s16.read_to_end()).await,
        "read 16 timeout",
      ),
      "read 16",
    );
    assert_eq!(got, b"stream-16-ping");
    must_ok(s16.send_and_finish(b"stream-16-pong").await, "reply 16");
    let reply = must_ok(
      must_ok(
        timeout(Duration::from_secs(2), c16.read_to_end()).await,
        "client read 16 timeout",
      ),
      "client read 16",
    );
    assert_eq!(reply, b"stream-16-pong");

    proxy.finish();
  });
}

#[test]
fn r5l2_21_partial_read_then_reset_and_drop_never_double_counts_max_data() {
  const MAX_DATA: u64 = 1 << 20;
  const STREAM_WIN: usize = 256 * 1024;
  run(async {
    let srv_ep = must_ok(
      PlainEndpoint::bind(
        current_net_core(),
        loopback(),
        PlainCfg::new(DcidRoute::new(0, 0))
          .with_mode(PlainMode::Crc32c)
          .with_max_data(MAX_DATA)
          .with_stream_window(STREAM_WIN as u64)
          .with_max_streams_bidi(16),
      ),
      "bind srv",
    );
    let srv_addr = must_ok(srv_ep.local_addr(), "srv addr");
    let proxy = UdpProxy::start(srv_addr);

    let cli_ep = must_ok(
      PlainEndpoint::bind(
        current_net_core(),
        loopback(),
        PlainCfg::new(DcidRoute::new(0, 1))
          .with_mode(PlainMode::Crc32c)
          .with_max_data(MAX_DATA)
          .with_stream_window(STREAM_WIN as u64)
          .with_max_streams_bidi(16),
      ),
      "bind cli",
    );
    let cli_conn = must_ok(cli_ep.connect(proxy.front_addr).await, "connect");
    let srv_conn = must_ok(srv_ep.accept().await, "accept");

    let full = vec![0x11_u8; STREAM_WIN];
    let half = vec![0x22_u8; STREAM_WIN / 2];

    // Stream 0: read 128 KiB, then client sends 128 KiB + RESET_STREAM(256 KiB).
    // Exact credit released = 256 KiB (< 512 KiB half window) => 0 MaxData yet.
    let mut c0 = must_ok(cli_conn.open_bidi(), "open 0");
    must_ok(c0.send(&half).await, "send 0 half");
    let mut s0 = must_ok(srv_conn.accept_bidi().await, "accept 0");
    let mut buf = vec![0_u8; STREAM_WIN / 2];
    must_ok(s0.recv_exact_into(&mut buf).await, "read 0 half");
    must_ok(c0.send(&half).await, "send 0 tail");
    for _ in 0..500 {
      if proxy.cli_stream_end.borrow().get(&0).copied().unwrap_or(0) >= STREAM_WIN as u64 {
        break;
      }
      sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(
      proxy.cli_stream_end.borrow().get(&0).copied().unwrap_or(0),
      STREAM_WIN as u64
    );
    drop(c0);
    assert!(matches!(s0.read_to_end().await, Err(Error::StreamReset(0))));
    sleep(Duration::from_millis(25)).await;
    let max_data_after_s0: Vec<u64> = proxy
      .srv_frames
      .borrow()
      .iter()
      .filter_map(|fr| match fr {
        Frame::MaxData(v) => Some(*v),
        _ => None,
      })
      .collect();
    assert!(
      max_data_after_s0.is_empty(),
      "256 KiB released must not trigger half-window MaxData or double-count: {max_data_after_s0:?}"
    );

    // Also drop server handle on s0; must not double-count already-reset stream.
    drop(s0);
    sleep(Duration::from_millis(20)).await;
    assert!(
      proxy
        .srv_frames
        .borrow()
        .iter()
        .all(|fr| !matches!(fr, Frame::MaxData(_)))
    );

    // Stream 4: send 256 KiB, read 128 KiB, then drop handle => total freed hits
    // exactly 512 KiB, so MaxData == 1_048_576 + 524_288 == 1_572_864.
    let mut c4 = must_ok(cli_conn.open_bidi(), "open 4");
    must_ok(c4.send_and_finish(&full).await, "send 4");
    let mut s4 = must_ok(srv_conn.accept_bidi().await, "accept 4");
    must_ok(s4.recv_exact_into(&mut buf).await, "read 4 half");
    for _ in 0..500 {
      if proxy.cli_fin_cnt.get() >= 1
        && proxy.cli_stream_end.borrow().get(&4).copied().unwrap_or(0) >= STREAM_WIN as u64
      {
        break;
      }
      sleep(Duration::from_millis(1)).await;
    }
    assert!(
      proxy.cli_fin_cnt.get() >= 1,
      "client must transmit full 256 KiB before drop(s4)"
    );
    drop(s4);
    for _ in 0..500 {
      if proxy
        .srv_frames
        .borrow()
        .iter()
        .any(|fr| matches!(fr, Frame::MaxData(_)))
      {
        break;
      }
      sleep(Duration::from_millis(1)).await;
    }
    sleep(Duration::from_millis(10)).await;

    let max_data_li: Vec<u64> = proxy
      .srv_frames
      .borrow()
      .iter()
      .filter_map(|fr| match fr {
        Frame::MaxData(v) => Some(*v),
        _ => None,
      })
      .collect();
    assert_eq!(max_data_li, vec![MAX_DATA + STREAM_WIN as u64 * 2]);

    proxy.finish();
  });
}

#[test]
fn r5l2_23_ctrl_frames_emit_while_cwnd_full() {
  run(async {
    let srv_ep = must_ok(
      PlainEndpoint::bind(
        current_net_core(),
        loopback(),
        PlainCfg::new(DcidRoute::new(0, 0))
          .with_mode(PlainMode::Crc32c)
          .with_max_udp(1200),
      ),
      "bind srv",
    );
    let srv_addr = must_ok(srv_ep.local_addr(), "srv addr");
    let proxy = UdpProxy::start(srv_addr);

    let cli_ep = must_ok(
      PlainEndpoint::bind(
        current_net_core(),
        loopback(),
        PlainCfg::new(DcidRoute::new(0, 1))
          .with_mode(PlainMode::Crc32c)
          .with_max_udp(1200),
      ),
      "bind cli",
    );
    let cli_conn = must_ok(cli_ep.connect(proxy.front_addr).await, "connect");
    let srv_conn = must_ok(srv_ep.accept().await, "accept");

    let mut c0 = must_ok(cli_conn.open_bidi(), "open 0");
    must_ok(c0.send(b"wake").await, "send wake");
    let mut s0 = must_ok(srv_conn.accept_bidi().await, "accept 0");
    let mut wake_buf = [0_u8; 4];
    must_ok(s0.recv_exact_into(&mut wake_buf).await, "recv wake");

    // Drop client ACKs and push 32 KiB (> initial 12 KB cwnd) so server cwnd is full.
    proxy.drop_cli_to_srv.set(true);
    let burst = vec![0x7E_u8; 32 * 1024];
    must_ok(s0.send(&burst).await, "send 32 KiB");
    sleep(Duration::from_millis(25)).await;
    let telem = srv_conn.telemetry();
    assert!(
      telem.cwnd_avail < 1200,
      "expected saturated cwnd (< 1200), got {telem:?}"
    );

    // Clear observed frames and trigger control frames (`ResetStream` + `StopSending`)
    // via dropping a newly opened stream while cwnd remains saturated.
    proxy.srv_frames.borrow_mut().clear();
    let ctrl_stream = must_ok(srv_conn.open_bidi(), "open ctrl stream");
    let ctrl_id = ctrl_stream.id();
    drop(ctrl_stream);

    let mut got_reset = false;
    let mut got_stop = false;
    for _ in 0..20 {
      sleep(Duration::from_millis(10)).await;
      let frames = proxy.srv_frames.borrow();
      got_reset = frames
        .iter()
        .any(|fr| matches!(fr, Frame::ResetStream { id, .. } if *id == ctrl_id));
      got_stop = frames
        .iter()
        .any(|fr| matches!(fr, Frame::StopSending { id, .. } if *id == ctrl_id));
      if got_reset && got_stop {
        break;
      }
    }
    assert!(
      got_reset && got_stop,
      "control frames must bypass full cwnd: reset={got_reset}, stop={got_stop}"
    );

    proxy.finish();
  });
}

#[test]
fn r5l2_23_blocked_flood_does_not_amplify_or_emit_ctrl_frames() {
  run(async {
    let srv_ep = must_ok(
      PlainEndpoint::bind(
        current_net_core(),
        loopback(),
        PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
      ),
      "bind srv",
    );
    let srv_addr = must_ok(srv_ep.local_addr(), "srv addr");
    let proxy = UdpProxy::start(srv_addr);

    let cli_ep = must_ok(
      PlainEndpoint::bind(
        current_net_core(),
        loopback(),
        PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
      ),
      "bind cli",
    );
    let cli_conn = must_ok(cli_ep.connect(proxy.front_addr).await, "connect");
    let srv_conn = must_ok(srv_ep.accept().await, "accept");

    let mut c0 = must_ok(cli_conn.open_bidi(), "open 0");
    must_ok(c0.send(b"seed").await, "send seed");
    let mut s0 = must_ok(srv_conn.accept_bidi().await, "accept 0");
    let mut seed = [0_u8; 4];
    must_ok(s0.recv_exact_into(&mut seed).await, "recv seed");
    sleep(Duration::from_millis(15)).await;

    let dcid = must_some(*proxy.server_dcid.borrow(), "captured server dcid");
    proxy.drop_cli_to_srv.set(true);
    proxy.srv_frames.borrow_mut().clear();

    // Inject 500 blocked hint frames across 5 UDP packets (100 frames each).
    let mut batch = Vec::with_capacity(100);
    for idx in 0..100_usize {
      let fr = match idx % 3 {
        0 => Frame::DataBlocked(1 << 20),
        1 => Frame::StreamDataBlocked {
          id: 0,
          limit: 256 * 1024,
        },
        _ => Frame::StreamsBlocked {
          dir: Dir::Bidi,
          limit: 1,
        },
      };
      batch.push(fr);
    }
    for seq in 0..5_u64 {
      let pkt = encode_short_frames(&dcid, 500 + seq, &batch, PlainMode::Crc32c);
      let _ = proxy.back.send_to(pkt, srv_addr).await;
    }

    sleep(Duration::from_millis(60)).await;
    let reflected: Vec<Frame> = proxy
      .srv_frames
      .borrow()
      .iter()
      .filter(|fr| {
        matches!(
          fr,
          Frame::MaxData(_) | Frame::MaxStreamData { .. } | Frame::MaxStreams { .. }
        )
      })
      .cloned()
      .collect();
    assert!(
      reflected.is_empty(),
      "BLOCKED flood must not reflect window frames into ctrl_li: {reflected:?}"
    );

    proxy.finish();
  });
}
