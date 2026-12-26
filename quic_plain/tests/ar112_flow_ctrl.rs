//! AR112_01, AR112_02, and AR112_03 flow-control and control-queue regression tests.

use std::{
  cell::{Cell, RefCell},
  collections::BTreeSet,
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
  frame::{self, Frame, FrameRef},
  packet::{
    self, EncodeCfg, MIN_PAYLOAD, PacketKind, SAMPLE_LEN, decrypt, encode_with, header_len,
    payload_off, unprotect,
  },
  varint::Reader,
};
use hio_quic_dcid::DcidRoute;
use hio_quic_plain::{PlainCfg, PlainConn, PlainEndpoint, PlainMode, PlainProtect};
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum LossGate {
  PassAll,
  /// Drops the next `ResetStream(ctrl_id)` packet, passes data packets #1 and #4
  /// of the `s0` burst, and drops all other data packets to keep `cwnd` full.
  TriggerSingleCtrlLoss {
    ctrl_id: u64,
  },
}

struct ProxyCtrl {
  front_addr: SocketAddr,
  back: Rc<UdpSock<PlatDriver>>,
  server_dcid: Rc<RefCell<Option<[u8; DCID_LEN]>>>,
  srv_frames: Rc<RefCell<Vec<Frame>>>,
  drop_cli_to_srv: Rc<Cell<bool>>,
  drop_stop_sending: Rc<Cell<bool>>,
  drop_ack_from: Rc<Cell<Option<u64>>>,
  gate: Rc<Cell<LossGate>>,
  stop: Rc<Cell<bool>>,
  t1: JoinHandle<()>,
  t2: JoinHandle<()>,
}

impl ProxyCtrl {
  fn start(srv_addr: SocketAddr) -> Self {
    let front = Rc::new(must_ok(
      UdpSock::bind(current_net_core(), loopback()),
      "bind front",
    ));
    let front_addr = must_ok(front.local_addr(), "front addr");
    let back = Rc::new(must_ok(
      UdpSock::bind(current_net_core(), loopback()),
      "bind back",
    ));
    let cli_addr: Rc<Cell<Option<SocketAddr>>> = Rc::new(Cell::new(None));
    let server_dcid: Rc<RefCell<Option<[u8; DCID_LEN]>>> = Rc::new(RefCell::new(None));
    let srv_frames: Rc<RefCell<Vec<Frame>>> = Rc::new(RefCell::new(Vec::new()));
    let drop_cli_to_srv = Rc::new(Cell::new(false));
    let drop_stop_sending = Rc::new(Cell::new(false));
    let drop_ack_from: Rc<Cell<Option<u64>>> = Rc::new(Cell::new(None));
    let gate = Rc::new(Cell::new(LossGate::PassAll));
    let ctrl_dropped = Rc::new(Cell::new(false));
    let data_seen = Rc::new(Cell::new(0));
    let stop = Rc::new(Cell::new(false));

    let f1 = Rc::clone(&front);
    let b1 = Rc::clone(&back);
    let c1 = Rc::clone(&cli_addr);
    let dcid1 = Rc::clone(&server_dcid);
    let drop_c2s = Rc::clone(&drop_cli_to_srv);
    let stop1 = Rc::clone(&stop);
    let t1 = spawn_local(async move {
      let mut buf = vec![0_u8; 4096];
      while !stop1.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(20), f1.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, from)) = res else { break };
        c1.set(Some(from));
        if (buf[0] & 0x80) == 0 && n > DCID_LEN {
          let mut dcid = [0_u8; DCID_LEN];
          dcid.copy_from_slice(&buf[1..1 + DCID_LEN]);
          *dcid1.borrow_mut() = Some(dcid);
        }
        if !drop_c2s.get() {
          let _ = b1.send_to(buf[..n].to_vec(), srv_addr).await;
        }
      }
    });

    let f2 = Rc::clone(&front);
    let b2 = Rc::clone(&back);
    let c2 = Rc::clone(&cli_addr);
    let frames2 = Rc::clone(&srv_frames);
    let drop_stop = Rc::clone(&drop_stop_sending);
    let drop_ack = Rc::clone(&drop_ack_from);
    let gate2 = Rc::clone(&gate);
    let dropped2 = Rc::clone(&ctrl_dropped);
    let data2 = Rc::clone(&data_seen);
    let stop2 = Rc::clone(&stop);
    let t2 = spawn_local(async move {
      let mut buf = vec![0_u8; 4096];
      let mut largest_pn = None;
      while !stop2.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(20), b2.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, _)) = res else { break };
        let frames = decode_short_frames(&buf[..n], &mut largest_pn);
        let has_stop = frames
          .iter()
          .any(|fr| matches!(fr, Frame::StopSending { .. }));
        frames2.borrow_mut().extend(frames.iter().cloned());
        if drop_stop.get() && has_stop {
          continue;
        }
        if let Some(min_ack) = drop_ack.get()
          && frames.iter().any(|fr| match fr {
            Frame::Ack { range_li, .. } => range_li.iter().any(|r| r.largest >= min_ack),
            _ => false,
          })
        {
          continue;
        }
        if let LossGate::TriggerSingleCtrlLoss { ctrl_id } = gate2.get() {
          let has_target_reset = frames
            .iter()
            .any(|fr| matches!(fr, Frame::ResetStream { id, .. } if *id == ctrl_id));
          if has_target_reset && !dropped2.replace(true) {
            continue;
          }
          let has_data = frames
            .iter()
            .any(|fr| matches!(fr, Frame::Stream { id: 0, .. }));
          if has_data {
            let idx = data2.get() + 1;
            data2.set(idx);
            if idx != 1 && idx != 4 {
              continue;
            }
          }
        }
        if let Some(cli) = c2.get() {
          let _ = f2.send_to(buf[..n].to_vec(), cli).await;
        }
      }
    });

    Self {
      front_addr,
      back,
      server_dcid,
      srv_frames,
      drop_cli_to_srv,
      drop_stop_sending,
      drop_ack_from,
      gate,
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

struct Pair {
  srv_ep: PlainEndpoint<PlatDriver>,
  srv_addr: SocketAddr,
  _cli_ep: PlainEndpoint<PlatDriver>,
  proxy: ProxyCtrl,
  cli_conn: PlainConn<PlatDriver>,
  srv_conn: PlainConn<PlatDriver>,
}

async fn setup_pair(max_data: u64, stream_win: u64, max_streams_bidi: u64, max_udp: usize) -> Pair {
  let srv_cfg = PlainCfg::new(DcidRoute::new(0, 0))
    .with_mode(PlainMode::Crc32c)
    .with_max_data(max_data)
    .with_stream_window(stream_win)
    .with_max_streams_bidi(max_streams_bidi)
    .with_max_udp(max_udp);
  let srv_ep = must_ok(
    PlainEndpoint::bind(current_net_core(), loopback(), srv_cfg),
    "bind srv",
  );
  let srv_addr = must_ok(srv_ep.local_addr(), "srv addr");
  let proxy = ProxyCtrl::start(srv_addr);
  let cli_cfg = PlainCfg::new(DcidRoute::new(0, 1))
    .with_mode(PlainMode::Crc32c)
    .with_max_data(max_data)
    .with_stream_window(stream_win)
    .with_max_streams_bidi(max_streams_bidi)
    .with_max_udp(max_udp);
  let cli_ep = must_ok(
    PlainEndpoint::bind(current_net_core(), loopback(), cli_cfg),
    "bind cli",
  );
  let cli_conn = must_ok(cli_ep.connect(proxy.front_addr).await, "connect");
  let srv_conn = must_ok(srv_ep.accept().await, "accept");
  Pair {
    srv_ep,
    srv_addr,
    _cli_ep: cli_ep,
    proxy,
    cli_conn,
    srv_conn,
  }
}

#[test]
fn ar112_01_four_streams_delayed_stop_sending_releases_credit_and_unblocks_fifth() {
  const MAX_DATA: u64 = 1 << 20;
  const STREAM_WIN: usize = 256 * 1024;
  run(async {
    let Pair {
      srv_ep: _srv_ep,
      srv_addr: _,
      _cli_ep,
      proxy,
      cli_conn,
      srv_conn,
    } = setup_pair(MAX_DATA, STREAM_WIN as u64, 16, 1200).await;

    // Four streams each send 1 byte first, then server drops all 4 handles
    // immediately while `STOP_SENDING` is withheld so the client pipelines the
    // remaining `256 KiB - 1` bytes per stream, consuming all 1 MiB of MAX_DATA.
    let mut c_streams = Vec::with_capacity(4);
    let mut s_streams = Vec::with_capacity(4);
    for _ in 0..4 {
      let mut cs = must_ok(cli_conn.open_bidi(), "open stream");
      must_ok(cs.send(&[0x5A]).await, "send initial 1B");
      let ss = must_ok(srv_conn.accept_bidi().await, "accept stream");
      c_streams.push(cs);
      s_streams.push(ss);
    }
    sleep(Duration::from_millis(20)).await;

    proxy.drop_stop_sending.set(true);
    drop(s_streams);

    let tail = vec![0xA5_u8; STREAM_WIN - 1];
    for cs in &mut c_streams {
      must_ok(
        cs.send_and_finish(&tail).await,
        "send remaining stream tail",
      );
    }
    let mut got_mid_credit = false;
    for _ in 0..100 {
      sleep(Duration::from_millis(20)).await;
      if proxy
        .srv_frames
        .borrow()
        .iter()
        .any(|fr| matches!(fr, Frame::MaxData(v) if *v >= MAX_DATA + MAX_DATA / 2))
      {
        got_mid_credit = true;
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
      got_mid_credit,
      "late STREAM tails on stopped streams must advance MAX_DATA >= 1.5 MiB: {max_data_li:?}"
    );

    // Without AR112_01, conn_send_used stays pinned at 1 MiB and stream 5 deadlocks.
    let fifth_payload = vec![0x33_u8; 4096];
    let mut c5 = must_ok(cli_conn.open_bidi(), "open 5th stream");
    must_ok(
      must_ok(
        timeout(Duration::from_secs(2), c5.send_and_finish(&fifth_payload)).await,
        "send 5th timeout",
      ),
      "send 5th",
    );
    let mut s5 = must_ok(
      must_ok(
        timeout(Duration::from_secs(2), srv_conn.accept_bidi()).await,
        "accept 5th timeout",
      ),
      "accept 5th",
    );
    let got = must_ok(
      must_ok(
        timeout(Duration::from_secs(2), s5.read_to_end()).await,
        "read 5th timeout",
      ),
      "read 5th",
    );
    assert_eq!(got, fifth_payload);

    proxy.finish();
  });
}

#[test]
fn ar112_01_late_stream_after_drop_enforces_flow_control_and_final_size() {
  const STREAM_WIN: u64 = 64 * 1024;
  run(async {
    // Part A: late STREAM frame exceeding stream max_data on a stopped stream triggers FlowControl.
    let Pair {
      srv_ep: _srv_ep,
      srv_addr,
      _cli_ep,
      proxy,
      cli_conn,
      srv_conn,
    } = setup_pair(1 << 20, STREAM_WIN, 16, 1200).await;

    let mut c0 = must_ok(cli_conn.open_bidi(), "open 0 A");
    must_ok(c0.send(b"a").await, "send 1B A");
    let s0 = must_ok(srv_conn.accept_bidi().await, "accept 0 A");
    sleep(Duration::from_millis(15)).await;
    let dcid = must_some(*proxy.server_dcid.borrow(), "dcid A");
    proxy.drop_cli_to_srv.set(true);
    proxy.srv_frames.borrow_mut().clear();
    drop(s0);

    let over_limit = encode_short_frames(
      &dcid,
      500,
      &[Frame::Stream {
        id: 0,
        offset: STREAM_WIN,
        fin: false,
        data: vec![0xEE],
      }],
      PlainMode::Crc32c,
    );
    let _ = proxy.back.send_to(over_limit, srv_addr).await;
    sleep(Duration::from_millis(30)).await;
    assert!(
      proxy
        .srv_frames
        .borrow()
        .iter()
        .any(|fr| matches!(fr, Frame::ConnectionClose { .. })),
      "stopped stream must reject over-window late STREAM frame with ConnectionClose"
    );
    proxy.finish();

    // Part B: late STREAM frame with fin < prev_hi on a stopped stream triggers FinalSize.
    let Pair {
      srv_ep: _srv_ep2,
      srv_addr: srv_addr2,
      _cli_ep: _cli_ep2,
      proxy: proxy2,
      cli_conn: cli_conn2,
      srv_conn: srv_conn2,
    } = setup_pair(1 << 20, STREAM_WIN, 16, 1200).await;

    let mut c0b = must_ok(cli_conn2.open_bidi(), "open 0 B");
    must_ok(c0b.send(b"0123456789").await, "send 10B B");
    let s0b = must_ok(srv_conn2.accept_bidi().await, "accept 0 B");
    sleep(Duration::from_millis(15)).await;
    let dcid2 = must_some(*proxy2.server_dcid.borrow(), "dcid B");
    proxy2.drop_cli_to_srv.set(true);
    proxy2.srv_frames.borrow_mut().clear();
    drop(s0b);

    let bad_fin = encode_short_frames(
      &dcid2,
      500,
      &[Frame::Stream {
        id: 0,
        offset: 5,
        fin: true,
        data: Vec::new(),
      }],
      PlainMode::Crc32c,
    );
    let _ = proxy2.back.send_to(bad_fin, srv_addr2).await;
    sleep(Duration::from_millis(30)).await;
    assert!(
      proxy2
        .srv_frames
        .borrow()
        .iter()
        .any(|fr| matches!(fr, Frame::ConnectionClose { .. })),
      "stopped stream must reject shrinking final_size with ConnectionClose"
    );
    proxy2.finish();
  });
}

#[test]
fn ar112_02_lost_ctrl_frame_retransmits_while_cwnd_full() {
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
    let proxy = ProxyCtrl::start(srv_addr);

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
    sleep(Duration::from_millis(20)).await;

    // Emit one ResetStream(ctrl_id) packet alone, drop it at the proxy, then
    // fill the 12 KiB initial cwnd with 10 data packets on stream 0.
    // The proxy forwards only data packets #1 and #4 so the client ACKs #4:
    // ResetStream is declared lost (gap >= 3), cwnd shrinks to 8400B while
    // 8 data packets (~9600B) stay in flight => cwnd_ok == false.
    let ctrl_stream = must_ok(srv_conn.open_bidi(), "open ctrl stream");
    let ctrl_id = ctrl_stream.id();
    proxy.srv_frames.borrow_mut().clear();
    proxy.gate.set(LossGate::TriggerSingleCtrlLoss { ctrl_id });
    drop(ctrl_stream);
    sleep(Duration::from_millis(10)).await;

    let burst = vec![0x7E_u8; 16 * 1024];
    must_ok(s0.send(&burst).await, "send data burst");

    let mut reset_cnt = 0_usize;
    for _ in 0..25 {
      sleep(Duration::from_millis(10)).await;
      reset_cnt = proxy
        .srv_frames
        .borrow()
        .iter()
        .filter(|fr| matches!(fr, Frame::ResetStream { id, .. } if *id == ctrl_id))
        .count();
      if reset_cnt >= 2 {
        break;
      }
    }
    let telem = srv_conn.telemetry();
    assert!(
      telem.cwnd_avail < 1200,
      "expected saturated cwnd after loss cut, got {telem:?}"
    );
    assert!(
      reset_cnt >= 2,
      "lost ResetStream must retransmit via ctrl_li even while cwnd_ok == false (seen={reset_cnt})"
    );

    proxy.finish();
  });
}

#[test]
fn ar112_03_draining_stream_burst_bounds_ctrl_queue_and_rejects_limit() {
  run(async {
    // Part A: repeated valid stream IDs during draining emit StopSending once
    // without starving existing in-flight stream data.
    let Pair {
      srv_ep,
      srv_addr,
      _cli_ep,
      proxy,
      cli_conn,
      srv_conn,
    } = setup_pair(1 << 20, 256 * 1024, 128, 1200).await;

    let mut c0 = must_ok(cli_conn.open_bidi(), "open 0");
    must_ok(c0.send(b"init").await, "send init");
    let mut s0 = must_ok(srv_conn.accept_bidi().await, "accept 0");
    let mut init_buf = [0_u8; 4];
    must_ok(s0.recv_exact_into(&mut init_buf).await, "recv init");

    let dcid = must_some(*proxy.server_dcid.borrow(), "dcid");
    srv_ep.begin_drain();
    proxy.drop_ack_from.set(Some(600));
    proxy.srv_frames.borrow_mut().clear();

    // Inject 250 duplicate STREAM frames for valid stream ID 4, plus 100 distinct
    // valid stream IDs (8..=404) in a single packet within `max_streams_bidi = 128`.
    let dup_batch: Vec<Frame> = (0..50)
      .map(|_| Frame::Stream {
        id: 4,
        offset: 0,
        fin: false,
        data: b"x".to_vec(),
      })
      .collect();
    for seq in 0..5_u64 {
      let pkt = encode_short_frames(&dcid, 600 + seq, &dup_batch, PlainMode::Crc32c);
      let _ = proxy.back.send_to(pkt, srv_addr).await;
    }
    let distinct_batch: Vec<Frame> = (0..100_u64)
      .map(|i| Frame::Stream {
        id: 8 + i * 4,
        offset: 0,
        fin: false,
        data: Vec::new(),
      })
      .collect();
    let pkt = encode_short_frames(&dcid, 605, &distinct_batch, PlainMode::Crc32c);
    let _ = proxy.back.send_to(pkt, srv_addr).await;

    must_ok(s0.send_and_finish(b"still-alive").await, "send alive");
    let mut saw_alive = false;
    for _ in 0..40 {
      sleep(Duration::from_millis(10)).await;
      if proxy.srv_frames.borrow().iter().any(|fr| {
        matches!(
          fr,
          Frame::Stream {
            id: 0,
            fin: true,
            data,
            ..
          } if data.as_slice() == b"still-alive"
        )
      }) {
        saw_alive = true;
        break;
      }
    }
    assert!(
      saw_alive,
      "in-flight stream 0 response must emit without starvation during drain burst"
    );

    {
      let frames_a = proxy.srv_frames.borrow();
      let dup_stop_cnt = frames_a
        .iter()
        .filter(|fr| matches!(fr, Frame::StopSending { id: 4, .. }))
        .count();
      assert!(
        (1..=2).contains(&dup_stop_cnt),
        "250 duplicate STREAM frames must enqueue StopSending once (plus <=1 PTO): {dup_stop_cnt}"
      );
      let distinct_stop_ids: BTreeSet<u64> = frames_a
        .iter()
        .filter_map(|fr| match fr {
          Frame::StopSending { id, .. } if *id >= 8 => Some(*id),
          _ => None,
        })
        .collect();
      assert!(
        !distinct_stop_ids.is_empty() && distinct_stop_ids.len() <= 64,
        "distinct drain StopSending burst must stay bounded by MAX_DRAIN_STOP_QUEUE (<=64), got {}",
        distinct_stop_ids.len()
      );
    }
    proxy.finish();

    // Part B: out-of-limit stream IDs during draining close with ConnectionClose (StreamLimit).
    let Pair {
      srv_ep: srv_ep2,
      srv_addr: srv_addr2,
      _cli_ep: _cli_ep2,
      proxy: proxy2,
      cli_conn: cli_conn2,
      srv_conn: srv_conn2,
    } = setup_pair(1 << 20, 256 * 1024, 4, 1200).await;

    let mut c0b = must_ok(cli_conn2.open_bidi(), "open 0 B");
    must_ok(c0b.send(b"seed").await, "send seed B");
    let mut s0b = must_ok(srv_conn2.accept_bidi().await, "accept 0 B");
    let mut seed_buf = [0_u8; 4];
    must_ok(s0b.recv_exact_into(&mut seed_buf).await, "recv seed B");

    let dcid2 = must_some(*proxy2.server_dcid.borrow(), "dcid B");
    srv_ep2.begin_drain();
    proxy2.drop_cli_to_srv.set(true);
    proxy2.srv_frames.borrow_mut().clear();

    // Stream ID 16 violates max_streams_bidi = 4 (seq 4 >= 4).
    let over_stream_pkt = encode_short_frames(
      &dcid2,
      700,
      &[Frame::Stream {
        id: 16,
        offset: 0,
        fin: false,
        data: b"x".to_vec(),
      }],
      PlainMode::Crc32c,
    );
    let _ = proxy2.back.send_to(over_stream_pkt, srv_addr2).await;
    sleep(Duration::from_millis(30)).await;

    let frames2 = proxy2.srv_frames.borrow();
    assert!(
      frames2
        .iter()
        .any(|fr| matches!(fr, Frame::ConnectionClose { .. })),
      "out-of-limit stream ID during drain must trigger ConnectionClose"
    );
    assert!(
      !frames2
        .iter()
        .any(|fr| matches!(fr, Frame::StopSending { id: 16, .. })),
      "out-of-limit stream ID must not enqueue StopSending"
    );
    drop(frames2);
    proxy2.finish();
  });
}
