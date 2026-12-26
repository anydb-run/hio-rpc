//! Shared UDP proxy and test-pair helpers for `ar112_flow_ctrl`.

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

pub(crate) fn must_ok<T, E: Debug>(res: Result<T, E>, ctx: &str) -> T {
  match res {
    Ok(val) => val,
    Err(err) => {
      let msg = format!("{ctx}: {err:?}");
      assert!(msg.is_empty(), "{msg}");
      abort()
    }
  }
}

pub(crate) async fn timed<T, E: Debug>(fut: impl Future<Output = Result<T, E>>, ctx: &str) -> T {
  must_ok(
    must_ok(timeout(Duration::from_secs(2), fut).await, ctx),
    ctx,
  )
}

pub(crate) async fn wait_until<F: FnMut() -> bool>(mut pred: F, ctx: &str) {
  let deadline = Instant::now() + Duration::from_secs(2);
  while !pred() {
    assert!(Instant::now() < deadline, "timed out waiting for {ctx}");
    sleep(Duration::from_millis(1)).await;
  }
}

pub(crate) fn run<F: Future>(fut: F) -> F::Output {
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

pub(crate) fn stream_batch(ids: impl Iterator<Item = u64>, data: &[u8]) -> Vec<Frame> {
  ids
    .map(|id| Frame::Stream {
      id,
      offset: 0,
      fin: false,
      data: data.to_vec(),
    })
    .collect()
}

pub(crate) async fn ack_gap_probe(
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
pub(crate) enum LossGate {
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
pub(crate) struct ProxyState {
  pub(crate) cli_addr: Option<SocketAddr>,
  pub(crate) server_dcid: Option<[u8; DCID_LEN]>,
  pub(crate) srv_frames: Vec<Frame>,
  pub(crate) srv_pkts: Vec<Vec<Frame>>,
  pub(crate) cli_frames: Vec<Frame>,
  pub(crate) drop_cli_to_srv: bool,
  pub(crate) drop_stop_sending: bool,
  pub(crate) drop_stop_id: Option<u64>,
  pub(crate) drop_cli_blocked_once: bool,
  pub(crate) cli_blocked_dropped: bool,
  pub(crate) drop_srv_max_data_cnt: u32,
  pub(crate) drop_ack_from: Option<u64>,
  pub(crate) gate: LossGate,
  pub(crate) ctrl_dropped: bool,
  pub(crate) data_seen: u32,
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
    let mut drop_pkt = (self.drop_stop_sending && has_stop)
      || self.drop_stop_id.is_some_and(|target| {
        frames
          .iter()
          .any(|fr| matches!(fr, Frame::StopSending { id, .. } if *id == target))
      });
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

pub(crate) struct ProxyCtrl {
  pub(crate) front_addr: SocketAddr,
  back: Rc<UdpSock<PlatDriver>>,
  pub(crate) st: Rc<RefCell<ProxyState>>,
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

  pub(crate) fn clear(&self) {
    let mut g = self.st.borrow_mut();
    g.srv_frames.clear();
    g.srv_pkts.clear();
    g.cli_frames.clear();
  }

  pub(crate) fn has_srv(&self, mut f: impl FnMut(&Frame) -> bool) -> bool {
    self.st.borrow().srv_frames.iter().any(&mut f)
  }

  pub(crate) fn cnt_srv(&self, mut f: impl FnMut(&Frame) -> bool) -> usize {
    self.st.borrow().srv_frames.iter().filter(|x| f(x)).count()
  }

  pub(crate) fn has_cli(&self, mut f: impl FnMut(&Frame) -> bool) -> bool {
    self.st.borrow().cli_frames.iter().any(&mut f)
  }

  pub(crate) fn dcid(&self) -> [u8; DCID_LEN] {
    must_ok(self.st.borrow().server_dcid.ok_or("no dcid"), "dcid")
  }

  pub(crate) fn stop_ids(&self, min_id: u64) -> BTreeSet<u64> {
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

  pub(crate) async fn wait_st(&self, mut f: impl FnMut(&ProxyState) -> bool, ctx: &str) {
    wait_until(|| f(&self.st.borrow()), ctx).await;
  }

  pub(crate) async fn wait_srv(&self, mut f: impl FnMut(&Frame) -> bool, ctx: &str) {
    wait_until(|| self.st.borrow().srv_frames.iter().any(&mut f), ctx).await;
  }

  pub(crate) async fn send_raw(
    &self,
    dcid: &[u8; DCID_LEN],
    pn: u64,
    frames: &[Frame],
    to: SocketAddr,
  ) {
    let _ = self.back.send_to(encode_short(dcid, pn, frames), to).await;
  }

  pub(crate) fn finish(self) {
    self.stop.set(true);
    self.t1.abort();
    self.t2.abort();
  }
}

pub(crate) struct Pair {
  pub(crate) srv_ep: PlainEndpoint<PlatDriver>,
  pub(crate) srv_addr: SocketAddr,
  _cli_ep: PlainEndpoint<PlatDriver>,
  pub(crate) proxy: ProxyCtrl,
  pub(crate) cli_conn: PlainConn<PlatDriver>,
  pub(crate) srv_conn: PlainConn<PlatDriver>,
}

impl Pair {
  pub(crate) async fn open_and_recv(
    &self,
    data: &[u8],
  ) -> (PlainStream<PlatDriver>, PlainStream<PlatDriver>) {
    let mut cs = must_ok(self.cli_conn.open_bidi(), "open bidi");
    must_ok(cs.send(data).await, "send seed");
    let mut ss = must_ok(self.srv_conn.accept_bidi().await, "accept bidi");
    let mut buf = vec![0_u8; data.len()];
    must_ok(ss.recv_exact_into(&mut buf).await, "recv seed");
    (cs, ss)
  }
}

pub(crate) async fn setup_pair(max_data: u64, stream_win: u64, max_streams_bidi: u64) -> Pair {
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
