//! Connection lifecycle coverage over loopback UDP: bounded timer heaps,
//! fairness between connections, accept queue bookkeeping, shutdown and waiter
//! cleanup.

use std::time::{Duration, Instant};

use hio_exec::{select, sleep, spawn_local, timeout};
use hio_quic::{ConnStat, EndpointCfg, Error};

use super::common::{Rig, Runtime, SERVER_NAME, payload, roundtrip_echo, send_small, spawn_echo};

/// Asserts that two snapshots of the same connection saw no traffic at all.
fn assert_stat_unchanged(before: ConnStat, after: ConnStat) {
  assert_eq!(after.recv_byte, before.recv_byte, "recv_byte changed");
  assert_eq!(after.sent_byte, before.sent_byte, "sent_byte changed");
  assert_eq!(
    after.datagram_recv, before.datagram_recv,
    "datagram_recv changed"
  );
  assert_eq!(
    after.datagram_sent, before.datagram_sent,
    "datagram_sent changed"
  );
}

#[test]
fn idle_timer_heap_is_bounded() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    assert_eq!(
      send_small(&client_conn, &server_conn, 10_000, false).await,
      10_000
    );
    sleep(Duration::from_millis(50)).await;
    let timer_len = rig.server.timer_len();
    assert!(
      timer_len <= 4,
      "idle traffic must not grow the endpoint timer heap: {timer_len}"
    );
    rig.shutdown().await;
  });
}

#[test]
fn drain_timer_heap_is_bounded() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(1_000);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    // Traffic during the drain window still refreshes the idle deadline, but
    // must not grow the timer heap past the drain deadline entry.
    rig.server_flag.set();
    let sent = send_small(&client_conn, &server_conn, 2_000, true).await;
    assert!(sent > 0);
    sleep(Duration::from_millis(50)).await;
    let timer_len = rig.server.timer_len();
    assert!(
      timer_len <= 4,
      "drain traffic must not grow the endpoint timer heap: {timer_len}"
    );
    rig.shutdown().await;
  });
}

#[test]
fn burst_truncated_connection_yields_to_next_turn() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (busy_server, busy_client) = rig.connect().await;
    let (small_server, small_client) = rig.connect().await;

    const BIG_LEN: usize = 4 * 1024 * 1024;
    let write_conn = busy_client.clone();
    let big = spawn_local(async move {
      let stream = write_conn.open_bidi().await.expect("open bidi");
      stream.send(&payload(3, BIG_LEN)).await.expect("big send");
      stream.finish().expect("big finish");
    });
    let drain = spawn_local(async move {
      let stream = busy_server.accept_bidi().await.expect("accept bidi");
      let mut buf = vec![0_u8; 16 * 1024];
      let mut total = 0;
      loop {
        let n = stream.recv(&mut buf).await.expect("big recv");
        if n == 0 {
          break;
        }
        total += n;
      }
      assert_eq!(total, BIG_LEN);
    });
    let echo = spawn_echo(small_server);
    let small = spawn_local(async move {
      let stream = small_client.open_bidi().await.expect("open small");
      stream.send(b"ping").await.expect("small send");
      stream.finish().expect("small finish");
      let mut buf = [0_u8; 8];
      let n = stream.recv(&mut buf).await.expect("small recv");
      assert_eq!(&buf[..n], b"ping");
    });

    // While the burst is drained over many turns, the other connection must
    // still get its turn and finish its echo cleanly.
    timeout(Duration::from_secs(30), async {
      big.await.expect("big task");
      drain.await.expect("drain task");
      small.await.expect("small task");
      echo.await.expect("echo task");
    })
    .await
    .expect("burst transfer timed out");
    assert!(
      busy_client.stat().expect("stat").datagram_sent > 64,
      "the burst connection must keep sending datagrams"
    );
    rig.shutdown().await;
  });
}

#[test]
fn idle_connection_ignores_another_connections_datagram() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (busy_server, busy_client) = rig.connect().await;
    let (idle_server, idle_client) = rig.connect().await;
    // Let handshake ACKs settle so only the traffic below can move a counter.
    sleep(Duration::from_millis(100)).await;
    let server_before = idle_server.stat().expect("idle server stat");
    let client_before = idle_client.stat().expect("idle client stat");

    let echo = spawn_echo(busy_server);
    assert_eq!(
      roundtrip_echo(&busy_client, b"only this connection").await,
      b"only this connection"
    );
    timeout(Duration::from_secs(5), echo)
      .await
      .expect("echo timed out")
      .expect("echo task");

    assert_stat_unchanged(server_before, idle_server.stat().expect("idle server stat"));
    assert_stat_unchanged(client_before, idle_client.stat().expect("idle client stat"));
    assert!(!idle_server.is_closed());
    assert!(!idle_client.is_closed());
    rig.shutdown().await;
  });
}

#[test]
fn accept_queue_tracks_live_server_connections() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);

    let client_conn = timeout(
      Duration::from_secs(10),
      rig.client.connect(rig.connect_addr, SERVER_NAME),
    )
    .await
    .expect("handshake timed out")
    .expect("client connect");
    assert!(
      timeout(Duration::from_millis(30), rig.client.accept())
        .await
        .is_err(),
      "a client endpoint has no accept queue"
    );
    client_conn.close(0, b"bye").expect("close");

    let live_client = timeout(
      Duration::from_secs(10),
      rig.client.connect(rig.connect_addr, SERVER_NAME),
    )
    .await
    .expect("handshake timed out")
    .expect("second client connect");
    let accepted = timeout(Duration::from_secs(5), rig.server.accept())
      .await
      .expect("accept timed out")
      .expect("server accept");
    let echo = spawn_echo(accepted);
    assert_eq!(roundtrip_echo(&live_client, b"live").await, b"live");
    timeout(Duration::from_secs(5), echo)
      .await
      .expect("echo timed out")
      .expect("echo task");
    assert!(
      timeout(Duration::from_millis(40), rig.server.accept())
        .await
        .is_err(),
      "the closed connection must not be handed out"
    );
    rig.shutdown().await;
  });
}

#[test]
fn accept_skips_a_connection_closed_before_delivery() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);

    let stale_client = timeout(
      Duration::from_secs(10),
      rig.client.connect(rig.connect_addr, SERVER_NAME),
    )
    .await
    .expect("handshake timed out")
    .expect("client connect");
    // Let the server queue the established connection while it closes.
    sleep(Duration::from_millis(20)).await;
    stale_client.close(0, b"bye").expect("close");

    let live_client = timeout(
      Duration::from_secs(10),
      rig.client.connect(rig.connect_addr, SERVER_NAME),
    )
    .await
    .expect("handshake timed out")
    .expect("second client connect");
    let accepted = timeout(Duration::from_secs(5), rig.server.accept())
      .await
      .expect("accept timed out")
      .expect("server accept");
    let echo = spawn_echo(accepted);
    assert_eq!(roundtrip_echo(&live_client, b"second").await, b"second");
    timeout(Duration::from_secs(5), echo)
      .await
      .expect("echo timed out")
      .expect("echo task");
    assert!(
      timeout(Duration::from_millis(40), rig.server.accept())
        .await
        .is_err(),
      "no further connection is queued"
    );
    rig.shutdown().await;
  });
}

#[test]
fn shutdown_stops_new_handshake_and_drains() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(100);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (_server_conn, _client_conn) = rig.connect().await;
    rig.server_flag.set();

    // The server stops accepting new Initial packets once it observed the
    // shutdown request.
    timeout(Duration::from_secs(3), async {
      loop {
        match rig.server.accept().await {
          Err(Error::Draining) => return,
          Err(err) => panic!("unexpected accept error: {err:?}"),
          Ok(_) => {}
        }
      }
    })
    .await
    .expect("server did not enter the draining state");

    // A fresh Initial can no longer establish a connection.
    let second = timeout(
      Duration::from_millis(600),
      rig.client.connect(rig.server_addr, SERVER_NAME),
    )
    .await;
    assert!(
      second.is_err(),
      "a new handshake was accepted while draining"
    );

    rig.shutdown().await;
  });
}

#[test]
fn rv2_02_canceled_wait_does_not_leak_waiters() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(20);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    for _ in 0..100 {
      let mut batch = Vec::with_capacity(100);
      for _ in 0..100 {
        let conn = server_conn.clone();
        batch.push(spawn_local(async move {
          let _ = select(conn.accept_bidi(), sleep(Duration::from_millis(1))).await;
        }));
      }
      for handle in batch {
        handle.await.expect("select task");
      }
    }
    // Opening a real stream after 10_000 canceled waits must succeed without
    // stalled wakeups or linear dead-waker traversal.
    let echo = spawn_echo(server_conn);
    assert_eq!(
      roundtrip_echo(&client_conn, b"after-cancel").await,
      b"after-cancel"
    );
    timeout(Duration::from_secs(2), echo)
      .await
      .expect("echo timed out")
      .expect("echo task");
    rig.shutdown().await;
  });
}

#[test]
fn rv2_02_drain_deadline_completes_near_drain_ms() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(5);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (_server_conn, _client_conn) = rig.connect().await;
    // Wait until handshake ack/timers settle and only the long idle deadline
    // remains.
    sleep(Duration::from_millis(50)).await;
    let started = Instant::now();
    rig.shutdown().await;
    assert!(
      started.elapsed() < Duration::from_millis(200),
      "short drain_ms must complete cleanly without long hangs (elapsed={:?})",
      started.elapsed()
    );
  });
}

#[test]
fn rv2_04_idle_endpoint_wakes_immediately_on_shutdown_wait() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(1);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    // Let the endpoints settle completely idle with zero active timers and
    // traffic.
    sleep(Duration::from_millis(5)).await;
    let started = Instant::now();
    rig.shutdown().await;
    assert!(
      started.elapsed() < Duration::from_millis(10),
      "event-driven shutdown must wake immediately without a polling delay (elapsed={:?})",
      started.elapsed()
    );
  });
}
