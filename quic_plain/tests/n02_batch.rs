use std::{
  cell::RefCell,
  future::Future,
  io::{Write, stderr},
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
use hio_quic_core::{
  dcid::DcidRoute,
  packet::{EncodeCfg, PacketKind, encode_with},
};
use hio_quic_plain::{PlainCfg, PlainEndpoint, PlainMode, PlainProtect, split_gro_segments};
use hio_udp::BATCH_CAP;

fn loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[test]
fn batch_32_same_payload_submits_multiple_pkts_and_recycles() {
  run(async {
    let srv = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0))
        .with_mode(PlainMode::Crc32c)
        .with_max_data(4 * 1024 * 1024)
        .with_stream_window(2 * 1024 * 1024)
        .with_max_ack_delay(Duration::from_millis(2)),
    )
    .unwrap();
    let srv_addr = srv.local_addr().unwrap();

    let cli = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1))
        .with_mode(PlainMode::Crc32c)
        .with_max_data(4 * 1024 * 1024)
        .with_stream_window(2 * 1024 * 1024)
        .with_max_ack_delay(Duration::from_millis(2)),
    )
    .unwrap();

    let caps = cli.caps();
    assert_eq!(caps.batch_cap, BATCH_CAP);
    assert_eq!(caps.gso_enabled, caps.gso_max_seg > 1);
    let _ = writeln!(stderr(), "N02 caps: {caps:?}");

    // 40 full MTU-sized same-payload chunks => >= 32 outbound datagrams.
    const CHUNKS: usize = 40;
    const CHUNK_LEN: usize = 1200;
    let total_len = CHUNKS * CHUNK_LEN;
    let mut payload = vec![0x42_u8; total_len];
    for (idx, chunk) in payload.chunks_mut(CHUNK_LEN).enumerate() {
      chunk[0] = idx as u8;
    }
    let expected = payload.clone();

    let srv_task = spawn_local(async move {
      let conn = srv.accept().await.unwrap();
      let mut st = conn.accept_bidi().await.unwrap();
      let got = st.read_to_end().await.unwrap();
      assert_eq!(got.len(), total_len);
      assert_eq!(got, expected);
      st.send_and_finish(b"ok").await.unwrap();
    });

    let start = Instant::now();
    let conn = cli.connect(srv_addr).await.unwrap();
    let mut st = conn.open_bidi().unwrap();
    st.send_and_finish(&payload).await.unwrap();
    assert_eq!(st.read_to_end().await.unwrap(), b"ok");
    let elapsed = start.elapsed();

    let stats = cli.stats();
    let avg_tx = stats.avg_tx_pkts_per_submit();
    let mib_s = (total_len as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64().max(1e-6);
    let allocs_per_pkt = if stats.tx_datagrams == 0 {
      0.0
    } else {
      stats.pool_misses as f64 / stats.tx_datagrams as f64
    };
    let _ = writeln!(
      stderr(),
      "N02 stats: tx_submits={} tx_datagrams={} avg_tx={avg_tx:.2} gso={} batch={} pool_hits={} pool_misses={} allocs_per_pkt={allocs_per_pkt:.3} throughput={mib_s:.2} MiB/s",
      stats.tx_submits,
      stats.tx_datagrams,
      stats.tx_gso_submits,
      stats.tx_batch_submits,
      stats.pool_hits,
      stats.pool_misses,
    );
    assert!(stats.tx_submits > 0);
    assert!(
      stats.tx_datagrams >= 32,
      "expected >= 32 outbound datagrams, got {} ({stats:?})",
      stats.tx_datagrams
    );
    assert!(
      avg_tx > 1.0,
      "expected batched submission avg > 1.0 pkts/submit, got {avg_tx:.2} ({stats:?})"
    );
    assert!(stats.pool_hits > 0, "expected packet buffer pool reuse");

    conn.close().await;
    timeout(Duration::from_secs(3), srv_task)
      .await
      .unwrap()
      .unwrap();
  });
}

#[test]
fn gro_segment_split_exact_reconstruction() {
  let protect = PlainProtect::new(PlainMode::Crc32c);
  let dcid = [0x51, 0, 0, 1, 2, 3, 4, 5];

  let mut raw_segs = Vec::new();
  let mut seg_len = 0_usize;
  for i in 0..8_u8 {
    let mut pkt = Vec::new();
    let body = vec![i; 48];
    encode_with(
      &protect,
      &protect,
      false,
      &EncodeCfg {
        kind: PacketKind::Short,
        dcid: &dcid,
        scid: &[],
        token: &[],
        pn: u64::from(i + 1),
        pn_len: 2,
        pad_to: 64,
      },
      &body,
      &mut pkt,
    )
    .unwrap();
    if i == 0 {
      seg_len = pkt.len();
    } else {
      assert_eq!(pkt.len(), seg_len);
    }
    raw_segs.push(pkt);
  }

  let mut coalesced = Vec::with_capacity(seg_len * raw_segs.len());
  for seg in &raw_segs {
    coalesced.extend_from_slice(seg);
  }

  // Exact multiple.
  let split: Vec<&[u8]> = split_gro_segments(&coalesced, seg_len as u16).collect();
  assert_eq!(split.len(), raw_segs.len());
  for (got, exp) in split.iter().zip(&raw_segs) {
    assert_eq!(*got, exp.as_slice());
  }

  // Trailing short segment.
  let mut with_tail = coalesced.clone();
  with_tail.extend_from_slice(&[0xaa; 17]);
  let split_tail: Vec<&[u8]> = split_gro_segments(&with_tail, seg_len as u16).collect();
  assert_eq!(split_tail.len(), raw_segs.len() + 1);
  assert_eq!(split_tail.last().copied(), Some(&[0xaa; 17][..]));

  // Zero or oversized `gso_seg` leaves payload intact.
  let intact_zero: Vec<&[u8]> = split_gro_segments(&coalesced, 0).collect();
  assert_eq!(intact_zero, vec![coalesced.as_slice()]);
  let intact_max: Vec<&[u8]> = split_gro_segments(&coalesced, u16::MAX).collect();
  assert_eq!(intact_max, vec![coalesced.as_slice()]);
  assert_eq!(split_gro_segments(&[], 64).count(), 0);
}

#[test]
fn fair_round_robin_and_zero_hanging_after_timeout() {
  run(async {
    let srv = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_idle_timeout(Duration::from_secs(5)),
    )
    .unwrap();
    let srv_addr = srv.local_addr().unwrap();

    let srv_task = spawn_local(async move {
      let mut tasks = Vec::new();
      for _ in 0..4 {
        let conn = srv.accept().await.unwrap();
        tasks.push(spawn_local(async move {
          let mut st = conn.accept_bidi().await.unwrap();
          let data = st.read_to_end().await.unwrap();
          st.send_and_finish(&data).await.unwrap();
        }));
      }
      for t in tasks {
        let _ = t.await;
      }
    });

    let cli = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1))
        .with_handshake_timeout(Duration::from_millis(80))
        .with_close_drain(Duration::from_millis(30))
        .with_idle_timeout(Duration::from_secs(5)),
    )
    .unwrap();

    let mut tasks = Vec::new();
    for idx in 0..4_u8 {
      let conn = cli.connect(srv_addr).await.unwrap();
      let payload = vec![idx + 1; 64 * 1024];
      tasks.push(spawn_local(async move {
        let mut st = conn.open_bidi().unwrap();
        st.send_and_finish(&payload).await.unwrap();
        let echoed = st.read_to_end().await.unwrap();
        assert_eq!(echoed, payload);
        conn.close().await;
      }));
    }
    for t in tasks {
      timeout(Duration::from_secs(5), t).await.unwrap().unwrap();
    }
    timeout(Duration::from_secs(5), srv_task)
      .await
      .unwrap()
      .unwrap();

    // Timeout against blackhole leaves zero hanging active connections or waiters.
    let bh = UdpSock::bind(current_net_core(), loopback()).unwrap();
    let bh_addr = bh.local_addr().unwrap();
    assert!(cli.connect(bh_addr).await.is_err());
    assert_eq!(cli.active_conn_cnt(), 0);
    assert_eq!(cli.pending_accept_waiter_cnt(), 0);
    sleep(Duration::from_millis(80)).await;
    assert_eq!(cli.tracked_conn_cnt(), 0);
  });
}
