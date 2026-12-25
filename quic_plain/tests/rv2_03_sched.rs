//! Integration tests verifying RV2_03: O(active + due) event-driven scheduling
//! across 10,000 idle connections and zero-leak `hio_sync::Notify` waiters.

use std::{
  net::{IpAddr, Ipv4Addr, SocketAddr},
  rc::Rc,
  time::{Duration, Instant},
};

use hio_exec::{Executor, select, sleep, spawn_local, timeout};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
use hio_quic_plain::{DcidRoute, PlainCfg, PlainEndpoint};
use hio_trait::DriverCfg;

#[test]
fn idle_10000_conns_active_1_conn_1000_pkts_is_o_active() {
  let (driver, _wake) = PlatDriver::new(&DriverCfg::new()).expect("driver");
  let core = NetCore::new(driver.clone());
  Executor::new(driver).block_on(async move {
    let mut cfg = PlainCfg::new(DcidRoute::new(0, 0));
    cfg.idle_timeout = Duration::from_secs(120);
    cfg.handshake_timeout = Duration::from_secs(10);
    cfg.max_streams_bidi = 1024;
    let bind: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 0).into();
    let srv = Rc::new(PlainEndpoint::bind(core.clone(), bind, cfg).expect("bind srv"));
    let cli = Rc::new(PlainEndpoint::bind(core, bind, cfg).expect("bind cli"));
    let srv_addr = srv.local_addr().expect("srv addr");

    let srv_accept_ep = Rc::clone(&srv);
    let srv_accept = spawn_local(async move {
      let mut accepted = Vec::with_capacity(10_000);
      for _ in 0..10_000 {
        let conn = srv_accept_ep.accept().await.expect("accept");
        accepted.push(conn);
      }
      accepted
    });

    let mut client_conns = Vec::with_capacity(10_000);
    for _ in 0..100 {
      let mut batch = Vec::with_capacity(100);
      for _ in 0..100 {
        let c = Rc::clone(&cli);
        batch.push(spawn_local(async move {
          c.connect(srv_addr).await.expect("connect")
        }));
      }
      for h in batch {
        client_conns.push(h.await.expect("connect join"));
      }
    }
    let mut server_conns = timeout(Duration::from_secs(20), srv_accept)
      .await
      .expect("accept 10k timed out")
      .expect("accept join");

    assert_eq!(srv.tracked_conn_cnt(), 10_000);
    assert_eq!(cli.tracked_conn_cnt(), 10_000);

    // Let handshake ACK timers settle on the 10k connections before measuring.
    sleep(Duration::from_millis(50)).await;
    let srv_polls_before = srv.stats().tx_conn_polls;
    let cli_polls_before = cli.stats().tx_conn_polls;

    let active_cli = client_conns.pop().expect("active client conn");
    let target_dcid = active_cli.local_dcid();
    let srv_idx = server_conns
      .iter()
      .position(|c| c.peer_dcid() == target_dcid)
      .expect("matching server conn for active_cli");
    let active_srv = server_conns.swap_remove(srv_idx);

    let echo = spawn_local(async move {
      let mut st = active_srv.accept_bidi().await.expect("accept bidi");
      for _ in 0..1_000 {
        let msg = st.recv_exact(8).await.expect("srv recv");
        st.send(&msg).await.expect("srv send");
      }
      st.finish().await.expect("srv finish");
      active_srv
    });

    let started = Instant::now();
    let mut st = active_cli.open_bidi().expect("open bidi");
    for i in 0..1_000_u64 {
      let payload = i.to_le_bytes();
      st.send(&payload).await.expect("cli send");
      let echoed = st.recv_exact(8).await.expect("cli recv");
      assert_eq!(echoed, payload);
    }
    let elapsed = started.elapsed();
    let active_srv = echo.await.expect("echo join");

    let srv_delta = srv.stats().tx_conn_polls - srv_polls_before;
    let cli_delta = cli.stats().tx_conn_polls - cli_polls_before;

    // 1000 RPC ping-pongs on 1 active connection alongside 9999 idle connections
    // must only visit O(1000) connection turns, nowhere near 10_000 * 1_000 = 10M.
    assert!(
      srv_delta < 20_000,
      "server polled too many connections per packet: srv_delta={srv_delta}"
    );
    assert!(
      cli_delta < 20_000,
      "client polled too many connections per packet: cli_delta={cli_delta}"
    );
    assert!(
      elapsed < Duration::from_secs(5),
      "1000 roundtrips took {elapsed:?} (srv_delta={srv_delta}, cli_delta={cli_delta})"
    );

    drop(st);
    drop(active_srv);
    drop(active_cli);
    drop(server_conns);
    drop(client_conns);
    drop(srv);
    drop(cli);
  });
}

#[test]
fn canceled_notify_waiters_10000_times_clean_zero_leaks() {
  let (driver, _wake) = PlatDriver::new(&DriverCfg::new()).expect("driver");
  let core = NetCore::new(driver.clone());
  Executor::new(driver).block_on(async move {
    let cfg = PlainCfg::new(DcidRoute::new(0, 0));
    let bind: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 0).into();
    let srv = Rc::new(PlainEndpoint::bind(core.clone(), bind, cfg).expect("bind srv"));
    let cli = Rc::new(PlainEndpoint::bind(core, bind, cfg).expect("bind cli"));
    let srv_addr = srv.local_addr().expect("srv addr");

    // 10,000 accept cancellations batched 100 at a time.
    for _ in 0..100 {
      let mut batch = Vec::with_capacity(100);
      for _ in 0..100 {
        let ep = Rc::clone(&srv);
        batch.push(spawn_local(async move {
          let _ = select(ep.accept(), sleep(Duration::from_micros(50))).await;
        }));
      }
      for h in batch {
        h.await.expect("accept cancel join");
      }
    }
    assert_eq!(srv.pending_accept_waiter_cnt(), 0);

    let (srv_conn, cli_conn) =
      hio_exec::join(async { srv.accept().await.expect("real accept") }, async {
        cli.connect(srv_addr).await.expect("real connect")
      })
      .await;

    // 10,000 accept_bidi cancellations batched 100 at a time.
    for _ in 0..100 {
      let mut batch = Vec::with_capacity(100);
      for _ in 0..100 {
        let c = srv_conn.clone();
        batch.push(spawn_local(async move {
          let _ = select(c.accept_bidi(), sleep(Duration::from_micros(50))).await;
        }));
      }
      for h in batch {
        h.await.expect("accept_bidi cancel join");
      }
    }
    assert_eq!(srv_conn.pending_waiter_cnt(), 0);
    assert_eq!(cli_conn.pending_waiter_cnt(), 0);

    let srv_task = spawn_local(async move {
      let mut st = srv_conn.accept_bidi().await.expect("accept bidi");
      let data = st.read_to_end().await.expect("read");
      st.send_and_finish(&data).await.expect("echo");
    });
    let mut cli_st = cli_conn.open_bidi().expect("open bidi");
    cli_st.send_and_finish(b"rv2_03_ok").await.expect("send");
    let got = cli_st.read_to_end().await.expect("recv");
    assert_eq!(got, b"rv2_03_ok");
    srv_task.await.expect("srv task");
  });
}

#[test]
fn rv12_01_and_rv12_05_idle_zero_poll_and_event_driven_close() {
  let (driver, _wake) = PlatDriver::new(&DriverCfg::new()).expect("driver");
  let core = NetCore::new(driver.clone());
  Executor::new(driver).block_on(async move {
    let mut cfg = PlainCfg::new(DcidRoute::new(0, 0));
    cfg.idle_timeout = Duration::from_secs(60);
    let bind: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 0).into();
    let srv = Rc::new(PlainEndpoint::bind(core.clone(), bind, cfg).expect("bind srv"));
    let cli = Rc::new(PlainEndpoint::bind(core, bind, cfg).expect("bind cli"));
    let srv_addr = srv.local_addr().expect("srv addr");

    let (srv_conn, cli_conn) =
      hio_exec::join(async { srv.accept().await.expect("accept") }, async {
        cli.connect(srv_addr).await.expect("connect")
      })
      .await;

    // Wait for initial handshake ACKs to settle, then verify zero idle polling over 160ms (> 3x 50ms).
    sleep(Duration::from_millis(50)).await;
    let srv_before = srv.stats();
    let cli_before = cli.stats();
    sleep(Duration::from_millis(160)).await;
    let srv_after = srv.stats();
    let cli_after = cli.stats();

    assert_eq!(
      srv_after.tx_conn_polls - srv_before.tx_conn_polls,
      0,
      "idle PlainEndpoint must not poll connections"
    );
    assert_eq!(
      cli_after.tx_conn_polls - cli_before.tx_conn_polls,
      0,
      "idle client PlainEndpoint must not poll connections"
    );
    assert_eq!(
      srv_after.rx_batches - srv_before.rx_batches,
      0,
      "idle PlainEndpoint must not wake recv_batch"
    );
    assert_eq!(
      cli_after.rx_batches - cli_before.rx_batches,
      0,
      "idle client PlainEndpoint must not wake recv_batch"
    );

    // Event-driven close wakes immediately once close_sent completes.
    let close_t0 = Instant::now();
    timeout(Duration::from_millis(50), cli_conn.close())
      .await
      .expect("event-driven close must complete well under 50ms");
    assert!(
      close_t0.elapsed() < Duration::from_millis(20),
      "close notification woke slowly: {:?}",
      close_t0.elapsed()
    );
    assert!(
      timeout(Duration::from_millis(200), srv_conn.accept_bidi())
        .await
        .expect("peer close propagation timed out")
        .is_err(),
      "peer accept_bidi must fail after close"
    );

    // Deadline branch: dropping endpoint stops tx_task, so close() exits at the 5ms cap cleanly.
    drop(cli);
    drop(srv);
    let stalled_t0 = Instant::now();
    timeout(Duration::from_millis(100), srv_conn.close())
      .await
      .expect("stalled close must honor 5ms cap without spinning");
    assert!(stalled_t0.elapsed() < Duration::from_millis(50));
  });
}
