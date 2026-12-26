//! AR112_01..03 and UR1_23..24 flow-control, draining, and ctrl-queue regression tests.

use std::{
  cell::{Cell, RefCell},
  collections::BTreeSet,
  fmt::Debug,
  future::Future,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  process::abort,
  rc::Rc,
  time::{Duration, Instant},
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
use hio_quic_plain::{PlainCfg, PlainConn, PlainEndpoint, PlainMode, PlainProtect, PlainStream};
use hio_trait::DriverCfg;
use hio_udp::UdpSock;

thread_local! {
  static CURRENT_NET: RefCell<Option<NetCore<PlatDriver>>> = const { RefCell::new(None) };
}

struct NetGuard(Option<NetCore<PlatDriver>>);

impl Drop for NetGuard {
  fn drop(&mut self) {
    let prev = self.0.take();
    CURRENT_NET.with(|slot| *slot.borrow_mut() = prev);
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

async fn timed<T, E: Debug>(fut: impl Future<Output = Result<T, E>>, ctx: &str) -> T {
  must_ok(
    must_ok(timeout(Duration::from_secs(2), fut).await, ctx),
    ctx,
  )
}

async fn wait_until<F: FnMut() -> bool>(mut pred: F, ctx: &str) {
  let deadline = Instant::now() + Duration::from_secs(2);
  while !pred() {
    assert!(Instant::now() < deadline, "timed out waiting for {ctx}");
    sleep(Duration::from_millis(1)).await;
  }
}

fn run<F: Future>(fut: F) -> F::Output {
  let (driver, _wake) = must_ok(PlatDriver::new(&DriverCfg::new()), "native driver");
  let prev = CURRENT_NET.with(|s| s.borrow_mut().replace(NetCore::new(Rc::clone(&driver))));
  let _guard = NetGuard(prev);
  Executor::new(driver).block_on(fut)
}

fn net() -> NetCore<PlatDriver> {
  CURRENT_NET.with(|s| must_ok(s.borrow().as_ref().cloned().ok_or("no net"), "net"))
}

fn loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn stream_batch(ids: impl Iterator<Item = u64>, data: &[u8]) -> Vec<Frame> {
  ids
    .map(|id| Frame::Stream {
      id,
      offset: 0,
      fin: false,
      data: data.to_vec(),
    })
    .collect()
}

async fn ack_gap_probe(
  tx: &mut PlainStream<PlatDriver>,
  rx: &mut PlainStream<PlatDriver>,
  b: &[u8],
) {
  let mut r = vec![0_u8; b.len()];
  for _ in 0..4 {
    must_ok(tx.send(b).await, "probe send");
    must_ok(rx.recv_exact_into(&mut r).await, "probe recv");
  }
}

fn encode_short(dcid: &[u8; DCID_LEN], pn: u64, frame_li: &[Frame]) -> Vec<u8> {
  let protect = PlainProtect::new(PlainMode::Crc32c);
  let mut payload = Vec::new();
  frame_li.iter().for_each(|fr| fr.encode(&mut payload));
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
    "encode short",
  );
  pkt
}

fn decode_short(raw: &[u8], largest: &mut Option<u64>) -> Vec<Frame> {
  let protect = PlainProtect::new(PlainMode::Crc32c);
  let (mut off, mut out) = (0, Vec::new());
  while off < raw.len() {
    let Ok(mut meta) = packet::parse(raw, off, DCID_LEN) else {
      break;
    };
    let end = meta.end;
    if meta.kind == PacketKind::Short {
      let mut pkt = raw[off..end].to_vec();
      meta.rebase(off);
      if let Ok(pn) = unprotect(&protect, &mut pkt, &meta, *largest) {
        *largest = Some(largest.map_or(pn, |p| p.max(pn)));
        let hdr_len = payload_off(&meta, &pkt);
        if let Ok(plain) = decrypt(&protect, &mut pkt, hdr_len, pn) {
          let mut rd = Reader::new(plain);
          while let Ok(fr) = frame::decode_ref(&mut rd) {
            match fr {
              FrameRef::Owned(frame) => out.push(frame),
              FrameRef::Stream {
                id,
                offset,
                fin,
                data,
              } => {
                out.push(Frame::Stream {
                  id,
                  offset,
                  fin,
                  data: data.to_vec(),
                });
              }
              FrameRef::Crypto { .. } => {}
            }
            if rd.remaining() == 0 {
              break;
            }
          }
        }
      }
    }
    off = end;
  }
  out
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum LossGate {
  #[default]
  PassAll,
  TriggerSingleCtrlLoss {
    ctrl_id: u64,
  },
  DropStopOnce {
    stop_id: u64,
  },
}

#[derive(Default)]
struct ProxyState {
  cli_addr: Option<SocketAddr>,
  server_dcid: Option<[u8; DCID_LEN]>,
  srv_frames: Vec<Frame>,
  srv_pkts: Vec<Vec<Frame>>,
  cli_frames: Vec<Frame>,
  drop_cli_to_srv: bool,
  drop_stop_sending: bool,
  drop_cli_blocked_once: bool,
  cli_blocked_dropped: bool,
  drop_srv_max_data_cnt: u32,
  drop_ack_from: Option<u64>,
  gate: LossGate,
  ctrl_dropped: bool,
  data_seen: u32,
}

impl ProxyState {
  fn on_cli(&mut self, raw: &[u8], from: SocketAddr, parsed: Vec<Frame>) -> bool {
    self.cli_addr = Some(from);
    if (raw[0] & 0x80) == 0 && raw.len() > DCID_LEN {
      let mut dcid = [0_u8; DCID_LEN];
      dcid.copy_from_slice(&raw[1..1 + DCID_LEN]);
      self.server_dcid = Some(dcid);
    }
    let has_blk = parsed.iter().any(|fr| matches!(fr, Frame::DataBlocked(_)));
    self.cli_frames.extend(parsed);
    let drop_blk = self.drop_cli_blocked_once && has_blk && !self.cli_blocked_dropped;
    if drop_blk {
      self.cli_blocked_dropped = true;
    }
    self.drop_cli_to_srv || drop_blk
  }

  fn on_srv(&mut self, frames: Vec<Frame>) -> Option<SocketAddr> {
    let has_stop = frames
      .iter()
      .any(|fr| matches!(fr, Frame::StopSending { .. }));
    let has_md = frames.iter().any(|fr| matches!(fr, Frame::MaxData(_)));
    let mut drop_pkt = self.drop_stop_sending && has_stop;
    if !drop_pkt && has_md && self.drop_srv_max_data_cnt > 0 {
      self.drop_srv_max_data_cnt -= 1;
      drop_pkt = true;
    }
    if !drop_pkt
      && let Some(min_ack) = self.drop_ack_from
      && frames.iter().any(|fr| match fr {
        Frame::Ack { range_li, .. } => range_li.iter().any(|r| r.largest >= min_ack),
        _ => false,
      })
    {
      drop_pkt = true;
    }
    if !drop_pkt {
      match self.gate {
        LossGate::PassAll => {}
        LossGate::TriggerSingleCtrlLoss { ctrl_id } => {
          let is_rst = frames
            .iter()
            .any(|fr| matches!(fr, Frame::ResetStream { id, .. } if *id == ctrl_id));
          if is_rst && !self.ctrl_dropped {
            self.ctrl_dropped = true;
            drop_pkt = true;
          } else if frames
            .iter()
            .any(|fr| matches!(fr, Frame::Stream { id: 0, .. }))
          {
            self.data_seen += 1;
            drop_pkt = self.data_seen != 1 && self.data_seen != 4;
          }
        }
        LossGate::DropStopOnce { stop_id } => {
          let is_stop = frames
            .iter()
            .any(|fr| matches!(fr, Frame::StopSending { id, .. } if *id == stop_id));
          if is_stop && !self.ctrl_dropped {
            self.ctrl_dropped = true;
            drop_pkt = true;
          }
        }
      }
    }
    if !frames.is_empty() {
      self.srv_frames.extend(frames.iter().cloned());
      self.srv_pkts.push(frames);
    }
    if drop_pkt { None } else { self.cli_addr }
  }
}

struct ProxyCtrl {
  front_addr: SocketAddr,
  back: Rc<UdpSock<PlatDriver>>,
  st: Rc<RefCell<ProxyState>>,
  stop: Rc<Cell<bool>>,
  t1: JoinHandle<()>,
  t2: JoinHandle<()>,
}

impl ProxyCtrl {
  fn start(srv_addr: SocketAddr) -> Self {
    let front = Rc::new(must_ok(UdpSock::bind(net(), loopback()), "bind front"));
    let front_addr = must_ok(front.local_addr(), "front addr");
    let back = Rc::new(must_ok(UdpSock::bind(net(), loopback()), "bind back"));
    let st = Rc::new(RefCell::new(ProxyState::default()));
    let stop = Rc::new(Cell::new(false));

    let (f1, b1, st1, stop1) = (
      Rc::clone(&front),
      Rc::clone(&back),
      Rc::clone(&st),
      Rc::clone(&stop),
    );
    let t1 = spawn_local(async move {
      let (mut buf, mut largest) = (vec![0_u8; 4096], None);
      while !stop1.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(5), f1.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, from)) = res else { break };
        let parsed = decode_short(&buf[..n], &mut largest);
        if !st1.borrow_mut().on_cli(&buf[..n], from, parsed) {
          let _ = b1.send_to(buf[..n].to_vec(), srv_addr).await;
        }
      }
    });

    let (f2, b2, st2, stop2) = (
      Rc::clone(&front),
      Rc::clone(&back),
      Rc::clone(&st),
      Rc::clone(&stop),
    );
    let t2 = spawn_local(async move {
      let (mut buf, mut largest) = (vec![0_u8; 4096], None);
      while !stop2.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(5), b2.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, _)) = res else { break };
        let frames = decode_short(&buf[..n], &mut largest);
        let cli = st2.borrow_mut().on_srv(frames);
        if let Some(addr) = cli {
          let _ = f2.send_to(buf[..n].to_vec(), addr).await;
        }
      }
    });

    Self {
      front_addr,
      back,
      st,
      stop,
      t1,
      t2,
    }
  }

  fn clear(&self) {
    let mut g = self.st.borrow_mut();
    g.srv_frames.clear();
    g.srv_pkts.clear();
    g.cli_frames.clear();
  }

  fn has_srv(&self, mut f: impl FnMut(&Frame) -> bool) -> bool {
    self.st.borrow().srv_frames.iter().any(&mut f)
  }

  fn cnt_srv(&self, mut f: impl FnMut(&Frame) -> bool) -> usize {
    self.st.borrow().srv_frames.iter().filter(|x| f(x)).count()
  }

  fn has_cli(&self, mut f: impl FnMut(&Frame) -> bool) -> bool {
    self.st.borrow().cli_frames.iter().any(&mut f)
  }

  fn dcid(&self) -> [u8; DCID_LEN] {
    must_ok(self.st.borrow().server_dcid.ok_or("no dcid"), "dcid")
  }

  fn stop_ids(&self, min_id: u64) -> BTreeSet<u64> {
    self
      .st
      .borrow()
      .srv_frames
      .iter()
      .filter_map(|f| match f {
        Frame::StopSending { id, .. } if *id >= min_id => Some(*id),
        _ => None,
      })
      .collect()
  }

  async fn wait_st(&self, mut f: impl FnMut(&ProxyState) -> bool, ctx: &str) {
    wait_until(|| f(&self.st.borrow()), ctx).await;
  }

  async fn wait_srv(&self, mut f: impl FnMut(&Frame) -> bool, ctx: &str) {
    wait_until(|| self.st.borrow().srv_frames.iter().any(&mut f), ctx).await;
  }

  async fn send_raw(&self, dcid: &[u8; DCID_LEN], pn: u64, frames: &[Frame], to: SocketAddr) {
    let _ = self.back.send_to(encode_short(dcid, pn, frames), to).await;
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

impl Pair {
  async fn open_and_recv(&self, data: &[u8]) -> (PlainStream<PlatDriver>, PlainStream<PlatDriver>) {
    let mut cs = must_ok(self.cli_conn.open_bidi(), "open bidi");
    must_ok(cs.send(data).await, "send seed");
    let mut ss = must_ok(self.srv_conn.accept_bidi().await, "accept bidi");
    let mut buf = vec![0_u8; data.len()];
    must_ok(ss.recv_exact_into(&mut buf).await, "recv seed");
    (cs, ss)
  }
}

async fn setup_pair(max_data: u64, stream_win: u64, max_streams_bidi: u64) -> Pair {
  let cfg = |idx| {
    PlainCfg::new(DcidRoute::new(0, idx))
      .with_mode(PlainMode::Crc32c)
      .with_max_data(max_data)
      .with_stream_window(stream_win)
      .with_max_streams_bidi(max_streams_bidi)
      .with_max_udp(1200)
  };
  let srv_ep = must_ok(PlainEndpoint::bind(net(), loopback(), cfg(0)), "bind srv");
  let srv_addr = must_ok(srv_ep.local_addr(), "srv addr");
  let proxy = ProxyCtrl::start(srv_addr);
  let cli_ep = must_ok(PlainEndpoint::bind(net(), loopback(), cfg(1)), "bind cli");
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
    let p = setup_pair(MAX_DATA, STREAM_WIN as u64, 16).await;
    let (mut cs_li, mut ss_li) = (Vec::with_capacity(4), Vec::with_capacity(4));
    for _ in 0..4 {
      let mut cs = must_ok(p.cli_conn.open_bidi(), "open");
      must_ok(cs.send(&[0x5A]).await, "send 1B");
      ss_li.push(must_ok(p.srv_conn.accept_bidi().await, "accept"));
      cs_li.push(cs);
    }
    p.proxy
      .wait_st(
        |g| {
          g.srv_frames.iter().any(|f| matches!(f, Frame::Ack { .. }))
            && g
              .cli_frames
              .iter()
              .filter(|f| matches!(f, Frame::Stream { .. }))
              .count()
              >= 4
        },
        "4x1B acked",
      )
      .await;

    p.proxy.st.borrow_mut().drop_stop_sending = true;
    drop(ss_li);
    let tail = vec![0xA5_u8; STREAM_WIN - 1];
    for cs in &mut cs_li {
      must_ok(cs.send_and_finish(&tail).await, "send tail");
    }
    p.proxy
      .wait_srv(
        |f| matches!(f, Frame::MaxData(v) if *v >= MAX_DATA + MAX_DATA / 2),
        "MAX_DATA >= 1.5 MiB",
      )
      .await;
    p.proxy.st.borrow_mut().drop_stop_sending = false;

    let fifth = vec![0x33_u8; 4096];
    let mut c5 = must_ok(p.cli_conn.open_bidi(), "open 5th");
    timed(c5.send_and_finish(&fifth), "send 5th").await;
    let mut s5 = timed(p.srv_conn.accept_bidi(), "acc 5th").await;
    let got = timed(s5.read_to_end(), "read 5th").await;
    assert_eq!(got, fifth);
    p.proxy.finish();
  });
}

async fn assert_late_stream_closes(seed: &[u8], offset: u64, fin: bool, data: Vec<u8>, ctx: &str) {
  let p = setup_pair(1 << 20, 64 * 1024, 16).await;
  let mut c0 = must_ok(p.cli_conn.open_bidi(), "open 0");
  must_ok(c0.send(seed).await, "send seed");
  let s0 = must_ok(p.srv_conn.accept_bidi().await, "accept 0");
  p.proxy
    .wait_st(
      |g| g.server_dcid.is_some() && !g.srv_frames.is_empty(),
      "dcid",
    )
    .await;
  let dcid = p.proxy.dcid();
  p.proxy.st.borrow_mut().drop_cli_to_srv = true;
  p.proxy.clear();
  drop(s0);

  let fr = Frame::Stream {
    id: 0,
    offset,
    fin,
    data,
  };
  p.proxy.send_raw(&dcid, 500, &[fr], p.srv_addr).await;
  p.proxy
    .wait_srv(|f| matches!(f, Frame::ConnectionClose { .. }), ctx)
    .await;
  p.proxy.finish();
}

#[test]
fn ar112_01_late_stream_after_drop_enforces_flow_control_and_final_size() {
  run(async {
    assert_late_stream_closes(b"a", 64 * 1024, false, vec![0xEE], "FlowControl").await;
    assert_late_stream_closes(b"0123456789", 5, true, Vec::new(), "FinalSize").await;
  });
}

#[test]
fn ar112_02_lost_ctrl_frame_retransmits_while_cwnd_full() {
  run(async {
    let p = setup_pair(1 << 20, 256 * 1024, 16).await;
    let (_c0, mut s0) = p.open_and_recv(b"wake").await;
    let ctrl_stream = must_ok(p.srv_conn.open_bidi(), "open ctrl");
    let ctrl_id = ctrl_stream.id();
    p.proxy.clear();
    {
      let mut g = p.proxy.st.borrow_mut();
      g.ctrl_dropped = false;
      g.gate = LossGate::TriggerSingleCtrlLoss { ctrl_id };
    }
    drop(ctrl_stream);
    p.proxy
      .wait_st(|g| g.ctrl_dropped, "ResetStream dropped")
      .await;

    must_ok(s0.send(&vec![0x7E_u8; 16 * 1024]).await, "send burst");
    p.proxy
      .wait_st(
        |g| {
          g.srv_frames
            .iter()
            .filter(|f| matches!(f, Frame::ResetStream { id, .. } if *id == ctrl_id))
            .count()
            >= 2
        },
        "ResetStream retransmitted",
      )
      .await;
    assert!(p.srv_conn.telemetry().cwnd_avail < 1200);
    p.proxy.finish();
  });
}

#[test]
fn ar112_03_draining_stream_burst_bounds_ctrl_queue_and_rejects_limit() {
  run(async {
    let p = setup_pair(1 << 20, 256 * 1024, 128).await;
    let (_c0, mut s0) = p.open_and_recv(b"init").await;
    let dcid = p.proxy.dcid();
    p.srv_ep.begin_drain();
    p.proxy.st.borrow_mut().drop_ack_from = Some(600);
    p.proxy.clear();

    let dup = stream_batch((0..50).map(|_| 4), b"x");
    for seq in 0..5_u64 {
      p.proxy.send_raw(&dcid, 600 + seq, &dup, p.srv_addr).await;
    }
    let distinct = stream_batch((0..100_u64).map(|i| 8 + i * 4), &[]);
    p.proxy.send_raw(&dcid, 605, &distinct, p.srv_addr).await;

    must_ok(s0.send_and_finish(b"still-alive").await, "send alive");
    p.proxy
      .wait_srv(
        |f| matches!(f, Frame::Stream { id: 0, fin: true, data, .. } if data.as_slice() == b"still-alive"),
        "still-alive emitted",
      )
      .await;
    let dup_stop = p
      .proxy
      .cnt_srv(|f| matches!(f, Frame::StopSending { id: 4, .. }));
    assert!((1..=2).contains(&dup_stop), "dup_stop={dup_stop}");
    let ids = p.proxy.stop_ids(8);
    assert!(!ids.is_empty() && ids.len() <= 64);
    p.proxy.finish();

    let p2 = setup_pair(1 << 20, 256 * 1024, 4).await;
    let (_c0b, _s0b) = p2.open_and_recv(b"seed").await;
    let dcid2 = p2.proxy.dcid();
    p2.srv_ep.begin_drain();
    p2.proxy.st.borrow_mut().drop_cli_to_srv = true;
    p2.proxy.clear();
    p2.proxy
      .send_raw(
        &dcid2,
        700,
        &stream_batch([16].into_iter(), b"x"),
        p2.srv_addr,
      )
      .await;
    p2.proxy
      .wait_srv(
        |f| matches!(f, Frame::ConnectionClose { .. }),
        "StreamLimit",
      )
      .await;
    assert!(
      !p2
        .proxy
        .has_srv(|f| matches!(f, Frame::StopSending { id: 16, .. }))
    );
    p2.proxy.finish();
  });
}

#[test]
fn ur1_23_drain_over_queue_retransmits_stop_sending_without_max_streams() {
  run(async {
    let p = setup_pair(1 << 20, 256 * 1024, 128).await;
    let mut c0 = must_ok(p.cli_conn.open_bidi(), "open 0");
    must_ok(c0.send_and_finish(b"hold").await, "send hold");
    let s0 = must_ok(p.srv_conn.accept_bidi().await, "accept 0");
    p.proxy.wait_st(|g| g.server_dcid.is_some(), "dcid").await;
    let dcid = p.proxy.dcid();

    p.srv_ep.begin_drain();
    p.proxy.st.borrow_mut().drop_ack_from = Some(600);
    p.proxy.clear();

    let burst_100 = stream_batch((1..=100_u64).map(|s| s * 4), &[]);
    p.proxy.send_raw(&dcid, 600, &burst_100, p.srv_addr).await;
    wait_until(
      || p.proxy.cnt_srv(|f| matches!(f, Frame::StopSending { .. })) >= 64,
      "64 StopSending",
    )
    .await;

    // Streams 65..=100 (id 260..=400) were skipped at cap 64; retransmit must emit all 36.
    p.proxy.clear();
    let tail_36 = stream_batch((65..=100_u64).map(|s| s * 4), &[]);
    p.proxy.send_raw(&dcid, 601, &tail_36, p.srv_addr).await;
    wait_until(
      || p.proxy.stop_ids(260).len() == 36,
      "36 retried StopSending",
    )
    .await;

    drop(s0);
    assert!(!p.proxy.has_srv(|f| matches!(f, Frame::MaxStreams { .. })));
    p.proxy
      .send_raw(
        &dcid,
        602,
        &stream_batch([512].into_iter(), b"z"),
        p.srv_addr,
      )
      .await;
    p.proxy
      .wait_srv(
        |f| matches!(f, Frame::ConnectionClose { .. }),
        "StreamLimit 512",
      )
      .await;
    p.proxy.finish();
  });
}

#[test]
fn ur1_24_bulk_ctrl_frames_do_not_starve_active_data_stream() {
  run(async {
    let p = setup_pair(1 << 20, 256 * 1024, 128).await;
    let (mut c0, mut s0) = p.open_and_recv(b"go").await;

    p.proxy.clear();
    for _ in 0..70 {
      drop(must_ok(p.srv_conn.open_bidi(), "open ctrl"));
    }
    let payload = vec![0x55_u8; 8192];
    must_ok(s0.send_and_finish(&payload).await, "send 8 KiB");
    let got = timed(c0.read_to_end(), "read 8 KiB").await;
    assert_eq!(got, payload);

    let first_data = p.proxy.st.borrow().srv_pkts.iter().position(|pkt| {
      pkt
        .iter()
        .any(|fr| matches!(fr, Frame::Stream { id: 0, .. }))
    });
    assert!(
      first_data.is_some_and(|idx| idx < 3),
      "first_data={first_data:?}"
    );
    p.proxy.finish();
  });
}

#[test]
fn ur1_24_stale_ctrl_dropped_and_window_updates_deduped() {
  run(async {
    let p = setup_pair(1 << 20, 256 * 1024, 16).await;
    let mut c_drop = must_ok(p.cli_conn.open_bidi(), "open drop");
    must_ok(c_drop.send(b"hello").await, "send hello");
    let s_drop = must_ok(p.srv_conn.accept_bidi().await, "accept drop");
    let drop_id = s_drop.id();
    let (mut c_probe, mut s_probe) = p.open_and_recv(b"p").await;

    p.proxy.clear();
    {
      let mut g = p.proxy.st.borrow_mut();
      g.gate = LossGate::DropStopOnce { stop_id: drop_id };
      g.ctrl_dropped = false;
    }
    drop(s_drop);
    p.proxy
      .wait_st(|g| g.ctrl_dropped, "StopSending dropped")
      .await;

    must_ok(c_drop.finish().await, "finish c_drop");
    p.proxy.clear();
    ack_gap_probe(&mut s_probe, &mut c_probe, b"abcd").await;
    assert!(
      !p.proxy
        .has_srv(|f| matches!(f, Frame::StopSending { id, .. } if *id == drop_id))
    );
    p.proxy.finish();

    let p2 = setup_pair(4096, 4096, 16).await;
    let mut c1 = must_ok(p2.cli_conn.open_bidi(), "open c1");
    p2.proxy.st.borrow_mut().drop_cli_blocked_once = true;
    must_ok(c1.send(&[0x11_u8; 5000]).await, "saturate 4096");
    let mut s1 = must_ok(p2.srv_conn.accept_bidi().await, "accept s1");
    p2.proxy
      .wait_st(|g| g.cli_blocked_dropped, "DataBlocked dropped")
      .await;

    p2.proxy.st.borrow_mut().drop_srv_max_data_cnt = 2;
    p2.proxy.clear();
    let mut buf = vec![0_u8; 2048];
    must_ok(s1.recv_exact_into(&mut buf).await, "drain 2048 A");
    p2.proxy
      .wait_st(|g| g.drop_srv_max_data_cnt == 1, "MaxData(6144) dropped")
      .await;
    must_ok(s1.recv_exact_into(&mut buf).await, "drain 2048 B");
    p2.proxy
      .wait_st(|g| g.drop_srv_max_data_cnt == 0, "MaxData(8192) dropped")
      .await;

    p2.proxy.clear();
    let (mut c_ack, mut s_ack) = p2.open_and_recv(b"k").await;
    ack_gap_probe(&mut s_ack, &mut c_ack, b"z").await;
    p2.proxy
      .wait_srv(
        |f| matches!(f, Frame::MaxData(v) if *v >= 8192),
        "MaxData >= 8192",
      )
      .await;
    assert!(!p2.proxy.has_srv(|f| matches!(f, Frame::MaxData(6144))));

    p2.proxy.clear();
    ack_gap_probe(&mut c1, &mut s1, b"ok").await;
    assert!(!p2.proxy.has_cli(|f| matches!(f, Frame::DataBlocked(4096))));
    p2.proxy.finish();
  });
}
