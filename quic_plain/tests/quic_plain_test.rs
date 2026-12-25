use std::{
  cell::RefCell,
  future::Future,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  rc::Rc,
};

use hio_exec::{Executor, spawn_local};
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
  dcid::Dcid,
  packet::{EncodeCfg, PacketKind, encode_with},
  protect::{PacketOpen, PacketSeal},
};
use hio_quic_dcid::{CORE_SLOT_CNT, DcidRoute};
use hio_quic_plain::{Error, PlainCfg, PlainEndpoint, PlainMode, PlainProtect};
use hio_restart::{BpfProg, SimCtx};

fn loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[test]
fn bpf_routes_plaintext_short_header_across_generations() {
  let prog = BpfProg::reuseport_route(3, 4);
  assert!(prog.validate().is_ok());

  let p = PlainProtect::new(PlainMode::Crc32c);
  let route_old = DcidRoute::new(0, 3);
  let dcid_old = Dcid::from_suffix(route_old, [1, 2, 3, 4, 5]).encode();
  let mut pkt = Vec::new();
  encode_with(
    &p,
    &p,
    true, // draining flag must NOT disturb BPF routing offsets
    &EncodeCfg {
      kind: PacketKind::Short,
      dcid: &dcid_old,
      scid: &[],
      token: &[],
      pn: 7,
      pn_len: 2,
      pad_to: 64,
    },
    b"hello",
    &mut pkt,
  )
  .unwrap();

  // Prepend an 8-byte synthetic UDP header as expected by `SimCtx`.
  let mut udp_pkt = vec![0_u8; 8];
  udp_pkt.extend_from_slice(&pkt);

  // Even after active_gen flips to 1, existing gen-0 short-header packets stay on gen 0 core 3.
  let slot = prog.simulate(&SimCtx {
    ip_protocol: 17,
    payload: &udp_pkt,
    hash: 0x1234,
    active_gen: 1,
    core_cnt: 8,
  });
  assert_eq!(slot, Some(3));

  // New gen-1 packet routes to gen 1 core 2.
  let route_new = DcidRoute::new(1, 2);
  let dcid_new = Dcid::from_suffix(route_new, [9, 8, 7, 6, 5]).encode();
  let mut pkt2 = Vec::new();
  encode_with(
    &p,
    &p,
    false,
    &EncodeCfg {
      kind: PacketKind::Short,
      dcid: &dcid_new,
      scid: &[],
      token: &[],
      pn: 1,
      pn_len: 2,
      pad_to: 64,
    },
    b"hi",
    &mut pkt2,
  )
  .unwrap();
  let mut udp_pkt2 = vec![0_u8; 8];
  udp_pkt2.extend_from_slice(&pkt2);
  let slot2 = prog.simulate(&SimCtx {
    ip_protocol: 17,
    payload: &udp_pkt2,
    hash: 0x1234,
    active_gen: 1,
    core_cnt: 8,
  });
  assert_eq!(slot2, Some(CORE_SLOT_CNT + 2));

  // Castagnoli CRC32C matches independent polynomial 0x82F6_3B78 (distinct from IEEE 0xEDB8_8320)
  // and rejects a flipped payload byte.
  let mut body = b"12345\0\0\0\0".to_vec();
  let (payload_part, tag_out) = body.split_at_mut(5);
  p.seal_in_place(1, b"hdr", payload_part, tag_out).unwrap();
  assert_eq!(tag_out, bit_crc32c(b"hdr12345").to_le_bytes());
  assert_ne!(tag_out, bit_crc32_ieee(b"hdr12345").to_le_bytes());
  assert!(p.open_in_place(1, b"hdr", &mut body).is_ok());
  body[0] ^= 0x01;
  assert!(p.open_in_place(1, b"hdr", &mut body).is_err());
}

fn bit_crc(poly: u32, data: &[u8]) -> u32 {
  let mut crc = u32::MAX;
  for &b in data {
    crc ^= u32::from(b);
    for _ in 0..8 {
      let mask = (crc & 1).wrapping_neg();
      crc = (crc >> 1) ^ (poly & mask);
    }
  }
  !crc
}

fn bit_crc32c(data: &[u8]) -> u32 {
  bit_crc(0x82F6_3B78, data)
}

fn bit_crc32_ieee(data: &[u8]) -> u32 {
  bit_crc(0xEDB8_8320, data)
}

#[test]
fn multistream_roundtrip_and_graceful_drain() {
  run(async {
    let srv_old = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let old_addr = srv_old.local_addr().unwrap();

    let srv_new = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(1, 0)).with_mode(PlainMode::None),
    )
    .unwrap();
    let new_addr = srv_new.local_addr().unwrap();

    let old_task = spawn_local(async move {
      let conn = srv_old.accept().await.unwrap();
      let mut s1 = conn.accept_bidi().await.unwrap();
      let mut s2 = conn.accept_bidi().await.unwrap();
      // Enter drain mid-connection; in-flight streams must still complete.
      srv_old.begin_drain();
      let d1 = s1.read_to_end().await.unwrap();
      let d2 = s2.read_to_end().await.unwrap();
      s1.send_and_finish(&d1).await.unwrap();
      s2.send_and_finish(&d2).await.unwrap();
      assert!(srv_old.accept().await.is_err());
    });

    let new_task = spawn_local(async move {
      let conn = srv_new.accept().await.unwrap();
      let mut s = conn.accept_bidi().await.unwrap();
      let d = s.read_to_end().await.unwrap();
      s.send_and_finish(&d).await.unwrap();
    });

    let cli_old = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn_old = cli_old.connect(old_addr).await.unwrap();
    let mut s1 = conn_old.open_bidi().unwrap();
    let mut s2 = conn_old.open_bidi().unwrap();
    s1.send_and_finish(b"stream-one").await.unwrap();
    s2.send_and_finish(b"stream-two").await.unwrap();
    assert_eq!(s1.read_to_end().await.unwrap(), b"stream-one");
    assert_eq!(s2.read_to_end().await.unwrap(), b"stream-two");
    assert!(conn_old.is_peer_draining());

    // New connection goes cleanly to generation 1 endpoint.
    let cli_new = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(1, 1)).with_mode(PlainMode::None),
    )
    .unwrap();
    let conn_new = cli_new.connect(new_addr).await.unwrap();
    let mut sn = conn_new.open_bidi().unwrap();
    sn.send_and_finish(b"gen-one").await.unwrap();
    assert_eq!(sn.read_to_end().await.unwrap(), b"gen-one");

    let _ = old_task.await;
    let _ = new_task.await;
  });
}

#[test]
fn max_streams_bidi_sliding_replenishment_and_health_check() {
  run(async {
    let srv = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0))
        .with_mode(PlainMode::Crc32c)
        .with_max_streams_bidi(4),
    )
    .unwrap();
    let srv_addr = srv.local_addr().unwrap();

    let srv_task = spawn_local(async move {
      let conn = srv.accept().await.unwrap();
      assert!(!conn.is_closing_or_closed());
      // Keep stream 0 open across 30 subsequent streams to test out-of-order reclaim.
      let mut held = conn.accept_bidi().await.unwrap();
      assert_eq!(held.recv_exact(4).await.unwrap(), b"hold");

      for seq in 0..30_u32 {
        let mut st = conn.accept_bidi().await.unwrap();
        let data = st.read_to_end().await.unwrap();
        assert_eq!(data, seq.to_le_bytes());
        st.send_and_finish(&data).await.unwrap();
      }
      held.send_and_finish(b"done").await.unwrap();
      assert!(matches!(conn.accept_bidi().await, Err(Error::Closed)));
      assert!(conn.is_closing_or_closed());
    });

    let cli = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1))
        .with_mode(PlainMode::Crc32c)
        .with_max_streams_bidi(4),
    )
    .unwrap();
    let conn = cli.connect(srv_addr).await.unwrap();
    assert!(!conn.is_closing_or_closed());

    let mut held = conn.open_bidi().unwrap();
    held.send(b"hold").await.unwrap();

    for seq in 0..30_u32 {
      let mut st = conn.open_bidi().unwrap();
      st.send_and_finish(&seq.to_le_bytes()).await.unwrap();
      let got = st.read_to_end().await.unwrap();
      assert_eq!(got, seq.to_le_bytes());
    }

    held.finish().await.unwrap();
    assert_eq!(held.read_to_end().await.unwrap(), b"done");
    drop(held);

    conn.close().await;
    assert!(conn.is_closing_or_closed());
    srv_task.await.unwrap();
  });
}
