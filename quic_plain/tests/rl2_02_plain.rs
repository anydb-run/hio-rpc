//! RL2_02 & RL2_05 (`emit_short` scratch) regression tests for `hio_quic_plain`:
//! unsent packet-number ACK rejection, `max_conn` Initial flood bound,
//! pure-ACK isolation from `recv_pn`, and `MaxData` wakeup without scan.

use std::{
  cell::{Cell, RefCell},
  future::Future,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  rc::Rc,
  time::Duration,
};

use hio_exec::{Executor, sleep, spawn_local, timeout};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
use hio_quic_core::{
  dcid::DCID_LEN,
  frame::{AckRange, Frame},
  packet::{EncodeCfg, MIN_PAYLOAD, PacketKind, SAMPLE_LEN, encode_with, header_len},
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

fn encode_short_packet(dcid: &[u8; DCID_LEN], pn: u64, frame: &Frame, mode: PlainMode) -> Vec<u8> {
  let protect = PlainProtect::new(mode);
  let mut payload = Vec::new();
  frame.encode(&mut payload);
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
  let mut pkt = Vec::with_capacity(cfg.pad_to.max(hlen + payload.len().max(MIN_PAYLOAD)) + 8);
  encode_with(&protect, &protect, false, &cfg, &payload, &mut pkt).unwrap();
  pkt
}

#[test]
fn rl2_02_unsent_ack_closes_connection_with_protocol_error() {
  run(async {
    let srv_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();

    let front = Rc::new(UdpSock::bind(current_net_core(), loopback()).unwrap());
    let front_addr = front.local_addr().unwrap();
    let back = Rc::new(UdpSock::bind(current_net_core(), loopback()).unwrap());
    let stop = Rc::new(Cell::new(false));
    let client_addr = Rc::new(Cell::new(None::<SocketAddr>));
    let server_dcid = Rc::new(RefCell::new(None::<[u8; DCID_LEN]>));

    let f1 = Rc::clone(&front);
    let b1 = Rc::clone(&back);
    let ca1 = Rc::clone(&client_addr);
    let sd1 = Rc::clone(&server_dcid);
    let s1 = Rc::clone(&stop);
    let t1 = spawn_local(async move {
      let mut buf = vec![0_u8; 4096];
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
        let _ = b1.send_to(buf[..n].to_vec(), srv_addr).await;
      }
    });
    let f2 = Rc::clone(&front);
    let b2 = Rc::clone(&back);
    let ca2 = Rc::clone(&client_addr);
    let s2 = Rc::clone(&stop);
    let t2 = spawn_local(async move {
      let mut buf = vec![0_u8; 4096];
      while !s2.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(20), b2.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, _)) = res else { break };
        if let Some(c) = ca2.get() {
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
    let mut s = conn.open_bidi().unwrap();
    s.send_and_finish(b"ping").await.unwrap();

    let srv_conn = srv_ep.accept().await.unwrap();
    let mut srv_s = srv_conn.accept_bidi().await.unwrap();
    assert_eq!(srv_s.read_to_end().await.unwrap(), b"ping");

    // Inject forged ACK for unsent packet number 999 -> server must reject with Protocol error.
    let dcid = server_dcid.borrow().expect("captured server dcid");
    let forged = encode_short_packet(
      &dcid,
      50,
      &Frame::Ack {
        delay: 0,
        range_li: vec![AckRange {
          smallest: 999,
          largest: 999,
        }],
      },
      PlainMode::Crc32c,
    );
    let _ = back.send_to(forged, srv_addr).await;

    let srv_res = srv_conn.accept_bidi().await;
    assert!(matches!(srv_res, Err(Error::Protocol(_))));

    stop.set(true);
    t1.abort();
    t2.abort();
  });
}

#[test]
fn rl2_02_max_conn_bounds_initial_flood_and_accept_queue() {
  run(async {
    let srv_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0))
        .with_mode(PlainMode::Crc32c)
        .with_max_conn(4),
    )
    .unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();

    let mut clients = Vec::new();
    for i in 0..4_u8 {
      let cli_ep = PlainEndpoint::bind(
        current_net_core(),
        loopback(),
        PlainCfg::new(DcidRoute::new(0, i + 1)).with_mode(PlainMode::Crc32c),
      )
      .unwrap();
      let c = cli_ep.connect(srv_addr).await.unwrap();
      clients.push((cli_ep, c));
    }
    assert_eq!(srv_ep.tracked_conn_cnt(), 4);

    // Flood 8 more distinct Initial handshakes from an unauthenticated UDP socket.
    let flood = UdpSock::bind(current_net_core(), loopback()).unwrap();
    let protect = PlainProtect::new(PlainMode::Crc32c);
    for idx in 0..8_u8 {
      let dcid = [0x10_u8.wrapping_add(idx); DCID_LEN];
      let scid = [0x20_u8.wrapping_add(idx); DCID_LEN];
      let hello = [0x50_u8, 0, 0, 0];
      let mut cfg = EncodeCfg {
        kind: PacketKind::Initial,
        dcid: &dcid,
        scid: &scid,
        token: &[],
        pn: 1,
        pn_len: 1,
        pad_to: 0,
      };
      let hlen = header_len(&cfg);
      cfg.pad_to = hlen + 4 + SAMPLE_LEN;
      let mut pkt = Vec::with_capacity(cfg.pad_to.max(hlen + MIN_PAYLOAD) + 8);
      encode_with(&protect, &protect, false, &cfg, &hello, &mut pkt).unwrap();
      let _ = flood.send_to(pkt, srv_addr).await;
    }
    sleep(Duration::from_millis(30)).await;
    assert_eq!(srv_ep.tracked_conn_cnt(), 4);
    assert!(srv_ep.stats().rx_conn_rejected >= 8);
  });
}

#[test]
fn rl2_02_pure_ack_flood_does_not_evict_ack_eliciting_packet() {
  run(async {
    let srv_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0))
        .with_mode(PlainMode::Crc32c)
        .with_max_ack_delay(Duration::from_millis(40)),
    )
    .unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();

    let front = Rc::new(UdpSock::bind(current_net_core(), loopback()).unwrap());
    let front_addr = front.local_addr().unwrap();
    let back = Rc::new(UdpSock::bind(current_net_core(), loopback()).unwrap());
    let stop = Rc::new(Cell::new(false));
    let client_addr = Rc::new(Cell::new(None::<SocketAddr>));
    let server_dcid = Rc::new(RefCell::new(None::<[u8; DCID_LEN]>));

    let f1 = Rc::clone(&front);
    let b1 = Rc::clone(&back);
    let ca1 = Rc::clone(&client_addr);
    let sd1 = Rc::clone(&server_dcid);
    let s1 = Rc::clone(&stop);
    let t1 = spawn_local(async move {
      let mut buf = vec![0_u8; 4096];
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
        let _ = b1.send_to(buf[..n].to_vec(), srv_addr).await;
      }
    });
    let f2 = Rc::clone(&front);
    let b2 = Rc::clone(&back);
    let ca2 = Rc::clone(&client_addr);
    let s2 = Rc::clone(&stop);
    let t2 = spawn_local(async move {
      let mut buf = vec![0_u8; 4096];
      while !s2.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(20), b2.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, _)) = res else { break };
        if let Some(c) = ca2.get() {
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
    let srv_conn = srv_ep.accept().await.unwrap();

    // Send 1 ack-eliciting stream packet, then immediately flood 600 pure-ACK packets.
    let mut cs = conn.open_bidi().unwrap();
    cs.send_and_finish(b"must-be-acked").await.unwrap();
    sleep(Duration::from_millis(5)).await;
    let dcid = server_dcid.borrow().expect("captured server dcid");
    for seq in 0..600_u64 {
      let pkt = encode_short_packet(
        &dcid,
        100 + seq,
        &Frame::Ack {
          delay: 0,
          range_li: vec![AckRange {
            smallest: 0,
            largest: 0,
          }],
        },
        PlainMode::Crc32c,
      );
      let _ = back.send_to(pkt, srv_addr).await;
    }

    let mut ss = srv_conn.accept_bidi().await.unwrap();
    assert_eq!(ss.read_to_end().await.unwrap(), b"must-be-acked");
    ss.send_and_finish(b"ack-ok").await.unwrap();
    assert_eq!(cs.read_to_end().await.unwrap(), b"ack-ok");

    stop.set(true);
    t1.abort();
    t2.abort();
  });
}

#[test]
fn rl2_02_max_data_wakes_conn_blocked_streams_cleanly() {
  run(async {
    let srv_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0))
        .with_mode(PlainMode::Crc32c)
        .with_max_data(4096)
        .with_max_streams_bidi(128),
    )
    .unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1))
        .with_mode(PlainMode::Crc32c)
        .with_max_data(4096)
        .with_max_streams_bidi(128),
    )
    .unwrap();
    let cli_conn = cli_ep.connect(srv_addr).await.unwrap();
    let srv_conn = srv_ep.accept().await.unwrap();

    // Open 32 active streams; 30 sit idle while 2 push 8 KiB each across the 4 KiB conn window.
    let mut idle_streams = Vec::new();
    for _ in 0..30 {
      idle_streams.push(cli_conn.open_bidi().unwrap());
    }
    let payload = vec![0x5A_u8; 8192];
    let mut s1 = cli_conn.open_bidi().unwrap();
    let mut s2 = cli_conn.open_bidi().unwrap();
    let p1 = payload.clone();
    let p2 = payload.clone();
    let t1 = spawn_local(async move {
      s1.send_and_finish(&p1).await.unwrap();
    });
    let t2 = spawn_local(async move {
      s2.send_and_finish(&p2).await.unwrap();
    });

    let total_bytes = Rc::new(Cell::new(0_usize));
    let done_cnt = Rc::new(Cell::new(0_u8));
    let total_srv = Rc::clone(&total_bytes);
    let done_srv = Rc::clone(&done_cnt);
    let _accept_task = spawn_local(async move {
      for _ in 0..2 {
        let mut st = srv_conn.accept_bidi().await.unwrap();
        let tb = Rc::clone(&total_srv);
        let dc = Rc::clone(&done_srv);
        spawn_local(async move {
          let data = st.read_to_end().await.unwrap();
          tb.set(tb.get() + data.len());
          dc.set(dc.get() + 1);
        });
      }
    });

    while done_cnt.get() < 2 {
      sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(total_bytes.get(), 16_384);
    t1.await.unwrap();
    t2.await.unwrap();
    drop(idle_streams);
  });
}
