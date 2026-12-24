//! End-to-end QUIC behaviour over real loopback UDP.
//!
//! Each test builds a server and a client endpoint on the current core, drives
//! both loops as tasks and observes only the public handle API plus the
//! documented diagnostics hooks.

#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC configuration is shared through Arc"
)]
use std::sync::Arc;
use std::{
  cell::{Cell, RefCell},
  future::Future,
  net::SocketAddr,
  rc::Rc,
  time::{Duration, Instant},
};

use hio_exec::{Executor, JoinHandle, join, sleep, spawn_local, timeout};
#[cfg(target_os = "linux")]
use hio_linux::{LinuxDriver as PlatDriver, LinuxWake as PlatWake};
#[cfg(target_os = "macos")]
use hio_mac::{MacDriver as PlatDriver, MacWake as PlatWake};
use hio_net::NetCore;
use hio_quic::{
  ClientCfg, ConnStat, Endpoint, EndpointCfg, Error, QuicConn, ServerCfg, crypto::provider,
  frame::Frame,
};
use hio_signal::ShutdownFlag;
use hio_trait::{DriverCfg, IoResult};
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

struct Runtime {
  driver: Rc<PlatDriver>,
  _wake: PlatWake,
}

impl Runtime {
  fn new() -> IoResult<Self> {
    let (driver, wake) = PlatDriver::new(&DriverCfg::new())?;
    Ok(Self {
      driver,
      _wake: wake,
    })
  }

  fn block_on<F: Future>(&self, fut: F) -> F::Output {
    let core = NetCore::new(Rc::clone(&self.driver));
    let prev = CURRENT_NET.with(|slot| slot.borrow_mut().replace(core));
    let _guard = NetGuard(prev);
    Executor::new(Rc::clone(&self.driver)).block_on(fut)
  }
}

fn current_net_core() -> NetCore<PlatDriver> {
  CURRENT_NET.with(|slot| {
    slot
      .borrow()
      .as_ref()
      .expect("current_net_core called outside Runtime::block_on")
      .clone()
  })
}
use rustls::{
  CipherSuite, ClientConfig, RootCertStore, ServerConfig,
  pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};

/// Server name carried by the generated certificate.
const SERVER_NAME: &str = "localhost";

/// ALPN protocol both endpoints negotiate.
const ALPN: &[u8] = b"h3";

/// Connection-level and stream-level windows of the flow-control test.
const CONN_WINDOW: u64 = 256 * 1024;
/// Per-stream window of the flow-control test.
const STREAM_WINDOW: u64 = 128 * 1024;
/// Bidirectional streams opened concurrently.
const BIDI_CNT: usize = 4;
/// Unidirectional streams each side opens.
const UNI_CNT: usize = 2;
/// Bytes per bidirectional stream.
const BIDI_LEN: usize = 400 * 1024;
/// Bytes per unidirectional stream.
const UNI_LEN: usize = 160 * 1024;

/// Largest QUIC datagram a loopback socket carries on this platform.
///
/// Darwin rejects any UDP datagram above `net.inet.udp.maxdgram`, 9216 bytes
/// by default, so the 16383-byte QUIC ceiling cannot leave the socket there.
/// Both values select the same K16 receive slot.
#[cfg(target_os = "macos")]
const LOOPBACK_UDP: usize = 9_216;
/// Largest QUIC datagram a loopback socket carries on this platform.
#[cfg(not(target_os = "macos"))]
const LOOPBACK_UDP: usize = 16_383;

/// Loopback address on an ephemeral port.
fn any_addr() -> SocketAddr {
  "127.0.0.1:0".parse().expect("loopback address")
}

/// Builds a client/server pair from a static fixture certificate.
///
/// `san_cnt` selects the certificate size: any value above one uses the
/// 260-name fixture so the server's first flight crosses the anti-amplification
/// budget. When `only` is set both endpoints negotiate just that cipher suite;
/// the provider keeps AES-128-GCM because rustls derives Initial keys from it.
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC configuration is shared through Arc"
)]
fn tls_pair(san_cnt: usize, only: Option<CipherSuite>) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
  let cert_der = if san_cnt > 1 {
    CertificateDer::from(hio_fixture::LARGE_CERT_DER)
  } else {
    CertificateDer::from(hio_fixture::LOCALHOST_CERT_DER)
  };
  let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(hio_fixture::KEY_DER));
  let mut root = RootCertStore::empty();
  root.add(cert_der.clone()).expect("trust anchor");
  let quic_provider = || {
    let mut quic = provider();
    if let Some(suite) = only {
      // AES-128-GCM must stay in the provider for Initial keys; moving the
      // pinned suite to the front lets the server select it by its own order.
      let pos = quic
        .cipher_suites
        .iter()
        .position(|cs| cs.suite() == suite)
        .expect("provider ships the pinned suite");
      let pinned = quic.cipher_suites.remove(pos);
      quic.cipher_suites.insert(0, pinned);
    }
    quic
  };
  let mut client = ClientConfig::builder_with_provider(Arc::new(quic_provider()))
    .with_safe_default_protocol_versions()
    .expect("safe protocol versions")
    .with_root_certificates(root)
    .with_no_client_auth();
  client.alpn_protocols = vec![ALPN.to_vec()];
  let mut server = ServerConfig::builder_with_provider(Arc::new(quic_provider()))
    .with_safe_default_protocol_versions()
    .expect("safe protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key)
    .expect("server configuration");
  server.alpn_protocols = vec![ALPN.to_vec()];
  if only.is_some() {
    // Select the pinned suite by the server's own order instead of relying on
    // the client-preferred order.
    server.ignore_client_order = true;
  }
  (Arc::new(client), Arc::new(server))
}

/// Binds one datagram socket on the current core.
fn bind() -> UdpSock<PlatDriver> {
  UdpSock::bind(current_net_core(), any_addr()).expect("bind datagram socket")
}

/// Server and client endpoints plus their event-loop tasks.
struct Rig {
  /// Server endpoint.
  server: Rc<Endpoint<PlatDriver>>,
  /// Client endpoint.
  client: Rc<Endpoint<PlatDriver>>,
  /// Address the server listens on.
  server_addr: SocketAddr,
  /// Address the client dials.
  connect_addr: SocketAddr,
  /// Server shutdown latch.
  server_flag: ShutdownFlag,
  /// Client shutdown latch.
  client_flag: ShutdownFlag,
  /// Server loop task.
  server_task: JoinHandle<Result<(), Error>>,
  /// Client loop task.
  client_task: JoinHandle<Result<(), Error>>,
}

impl Rig {
  /// Builds both endpoints and starts their loops.
  fn new(
    server_cfg: EndpointCfg,
    client_cfg: EndpointCfg,
    san_cnt: usize,
    connect_addr: Option<SocketAddr>,
  ) -> Self {
    Self::with_suite(server_cfg, client_cfg, san_cnt, connect_addr, None)
  }

  /// Builds both endpoints on `only`, when a test pins one cipher suite.
  fn with_suite(
    server_cfg: EndpointCfg,
    client_cfg: EndpointCfg,
    san_cnt: usize,
    connect_addr: Option<SocketAddr>,
    only: Option<CipherSuite>,
  ) -> Self {
    let (client_tls, server_tls) = tls_pair(san_cnt, only);
    let server_sock = bind();
    let server_addr = server_sock.local_addr().expect("server address");
    let server = Rc::new(
      Endpoint::server(
        server_sock,
        ServerCfg {
          cfg: server_cfg,
          tls: server_tls,
        },
      )
      .expect("server endpoint"),
    );
    let client = Rc::new(
      Endpoint::client(
        bind(),
        ClientCfg {
          cfg: client_cfg,
          tls: client_tls,
        },
      )
      .expect("client endpoint"),
    );
    let server_flag = ShutdownFlag::new();
    let client_flag = ShutdownFlag::new();
    let server_task = spawn_local({
      let server = Rc::clone(&server);
      let flag = server_flag.clone();
      async move { server.run(&flag).await }
    });
    let client_task = spawn_local({
      let client = Rc::clone(&client);
      let flag = client_flag.clone();
      async move { client.run(&flag).await }
    });
    Self {
      server,
      client,
      server_addr,
      connect_addr: connect_addr.unwrap_or(server_addr),
      server_flag,
      client_flag,
      server_task,
      client_task,
    }
  }

  /// Completes a handshake and returns both sides.
  async fn connect(&self) -> (QuicConn, QuicConn) {
    let pair = timeout(
      Duration::from_secs(10),
      join(
        self.server.accept(),
        self.client.connect(self.connect_addr, SERVER_NAME),
      ),
    )
    .await
    .unwrap_or_else(|_| {
      panic!(
        "handshake timed out; server={:?} client={:?}",
        self.server.debug_li(),
        self.client.debug_li()
      )
    });
    (pair.0.expect("accept"), pair.1.expect("client connect"))
  }

  /// Closes both endpoints and waits for the loops to drain.
  async fn shutdown(self) {
    self.client_flag.set();
    self.server_flag.set();
    let (server, client) = timeout(
      Duration::from_secs(5),
      join(self.server_task, self.client_task),
    )
    .await
    .expect("drain timed out");
    server.expect("server task").expect("server loop");
    client.expect("client task").expect("client loop");
  }
}

/// Deterministic payload of `len` bytes keyed by `seed`.
fn payload(seed: u8, len: usize) -> Vec<u8> {
  (0..len)
    .map(|idx| (idx as u8).wrapping_mul(31).wrapping_add(seed))
    .collect()
}

/// Number of timer-heap entries in one endpoint diagnostics line.
fn timer_cnt(line: &str) -> usize {
  let rest = line.split("timers=").nth(1).expect("timers field");
  rest
    .split_whitespace()
    .next()
    .expect("timer count")
    .parse()
    .expect("numeric timer count")
}

/// Number of connections queued as ready in one endpoint diagnostics line.
fn ready_cnt(line: &str) -> usize {
  let rest = line.split("ready=").nth(1).expect("ready field");
  rest
    .split_whitespace()
    .next()
    .expect("ready count")
    .parse()
    .expect("numeric ready count")
}

/// Streams `cnt` one-byte writes and drains them on the server side.
async fn send_small(
  client: &QuicConn,
  server: &QuicConn,
  cnt: usize,
  stop_on_error: bool,
) -> usize {
  let drain = spawn_local({
    let server = server.clone();
    async move {
      let Ok(stream) = server.accept_bidi().await else {
        return 0;
      };
      let mut buf = [0_u8; 4096];
      let mut total = 0;
      loop {
        match stream.recv(&mut buf).await {
          Ok(0) | Err(_) => break,
          Ok(n) => total += n,
        }
      }
      total
    }
  });
  let stream = client.open_bidi().await.expect("open bidi");
  let mut sent = 0;
  for _ in 0..cnt {
    if stream.send(b"x").await.is_err() {
      if stop_on_error {
        break;
      }
      panic!("stream write failed");
    }
    sent += 1;
  }
  let _ = stream.finish();
  let _ = drain.await;
  sent
}

#[test]
fn handshake_alpn_and_echo() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let rig = Rig::new(
      EndpointCfg::default().with_drain_ms(50),
      EndpointCfg::default().with_drain_ms(50),
      1,
      None,
    );
    let (server_conn, client_conn) = rig.connect().await;
    assert!(client_conn.is_established());
    assert!(server_conn.is_established());
    assert_eq!(client_conn.alpn_protocol().as_deref(), Some(ALPN));
    assert_eq!(server_conn.alpn_protocol().as_deref(), Some(ALPN));
    assert_eq!(
      client_conn.peer_addr(),
      Some(rig.server.local_addr().expect("server address"))
    );

    let echo = spawn_local(async move {
      let stream = server_conn.accept_bidi().await.expect("accept bidi");
      let mut buf = [0_u8; 64];
      let mut text = Vec::new();
      loop {
        let n = stream.recv(&mut buf).await.expect("server recv");
        if n == 0 {
          break;
        }
        text.extend_from_slice(&buf[..n]);
      }
      stream.send(&text).await.expect("server echo");
      stream.finish().expect("server finish");
      text
    });

    let stream = client_conn.open_bidi().await.expect("open bidi");
    stream.send(b"hello quic").await.expect("client send");
    stream.finish().expect("client finish");
    let mut buf = [0_u8; 64];
    let mut echoed = Vec::new();
    loop {
      let n = stream.recv(&mut buf).await.unwrap_or_else(|err| {
        panic!(
          "client recv: {err:?} close={:?} client={:?}",
          client_conn.close_reason(),
          rig.client.debug_li()
        )
      });
      if n == 0 {
        break;
      }
      echoed.extend_from_slice(&buf[..n]);
    }
    assert_eq!(echoed, b"hello quic");
    assert_eq!(echo.await.expect("echo task"), b"hello quic");
    rig.shutdown().await;
  });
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
    let line = &rig.server.debug_li()[0];
    assert!(
      timer_cnt(line) <= 4,
      "one datagram must not add a timer entry: {line}"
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
    let done = Rc::new(Cell::new(false));
    let big = spawn_local(async move {
      let stream = busy_client.open_bidi().await.expect("open bidi");
      stream.send(&payload(3, BIG_LEN)).await.expect("big send");
      stream.finish().expect("big finish");
    });
    let drain = spawn_local({
      let done = done.clone();
      async move {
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
        done.set(true);
      }
    });
    let echo = spawn_local(async move {
      let stream = small_server.accept_bidi().await.expect("accept small");
      echo_stream(stream).await;
    });
    let small = spawn_local(async move {
      let stream = small_client.open_bidi().await.expect("open small");
      stream.send(b"ping").await.expect("small send");
      stream.finish().expect("small finish");
      let mut buf = [0_u8; 8];
      let n = stream.recv(&mut buf).await.expect("small recv");
      assert_eq!(&buf[..n], b"ping");
    });

    // While the burst is being drained over many turns, the truncated
    // connection must stay queued instead of being re-polled inside one poll.
    let mut seen_ready = false;
    while !done.get() {
      if ready_cnt(&rig.client.debug_li()[0]) > 0 {
        seen_ready = true;
      }
      sleep(Duration::from_millis(1)).await;
    }
    big.await.expect("big task");
    drain.await.expect("drain task");
    small.await.expect("small task");
    echo.await.expect("echo task");
    assert!(
      seen_ready,
      "a BURST-truncated connection must stay queued for the next loop turn"
    );
    rig.shutdown().await;
  });
}

#[test]
fn invalid_max_udp_is_rejected_at_construction() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let (client_tls, server_tls) = tls_pair(1, None);
    for max_udp in [16_384, 1_000] {
      let cfg = EndpointCfg {
        max_udp,
        ..EndpointCfg::default()
      };
      let Err(err) = Endpoint::server(
        bind(),
        ServerCfg {
          cfg: cfg.clone(),
          tls: server_tls.clone(),
        },
      ) else {
        panic!("max_udp outside 1200..=16383 must fail");
      };
      assert!(matches!(err, Error::Config(_)), "{err:?}");
      let Err(err) = Endpoint::client(
        bind(),
        ClientCfg {
          cfg,
          tls: client_tls.clone(),
        },
      ) else {
        panic!("max_udp outside 1200..=16383 must fail");
      };
      assert!(matches!(err, Error::Config(_)), "{err:?}");
    }
  });
}

#[test]
fn max_udp_transfers_large_payload() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg {
      max_udp: LOOPBACK_UDP,
      ..EndpointCfg::default().with_drain_ms(50)
    };
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    let server_li = rig.server.debug_li();
    let client_li = rig.client.debug_li();
    let negotiated = format!("max_dgram={LOOPBACK_UDP}");
    for line in server_li.iter().chain(client_li.iter()) {
      if line.starts_with("id=") {
        assert!(line.contains(&negotiated), "{line}");
      }
    }
    let data = payload(7, 128 * 1024);
    let drain = spawn_local(async move {
      let stream = server_conn.accept_bidi().await.unwrap_or_else(|err| {
        panic!(
          "accept bidi: {err:?} close={:?}",
          server_conn.close_reason()
        )
      });
      let mut got = Vec::new();
      let mut buf = [0_u8; 16 * 1024];
      loop {
        let n = stream.recv(&mut buf).await.unwrap_or_else(|err| {
          panic!(
            "server recv: {err:?} close={:?}",
            server_conn.close_reason()
          )
        });
        if n == 0 {
          break;
        }
        got.extend_from_slice(&buf[..n]);
      }
      got
    });
    let stream = client_conn.open_bidi().await.expect("open bidi");
    stream.send(&data).await.expect("client send");
    stream.finish().expect("client finish");
    let got = drain.await.expect("drain task");
    assert_eq!(got, data);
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
    let line = &rig.server.debug_li()[0];
    assert!(
      timer_cnt(line) <= 4,
      "drain traffic must not add timer entries: {line}"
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
    let mut pair_li = Vec::new();
    for _ in 0..2 {
      let pair = timeout(
        Duration::from_secs(10),
        join(
          rig.server.accept(),
          rig.client.connect(rig.connect_addr, SERVER_NAME),
        ),
      )
      .await
      .expect("handshake timed out");
      pair_li.push((pair.0.expect("accept"), pair.1.expect("connect")));
    }
    let (busy_server, busy_client) = pair_li.remove(0);
    let (idle_server, idle_client) = pair_li.remove(0);
    // Let handshake ACKs settle so only the traffic below can move a
    // generation.
    sleep(Duration::from_millis(200)).await;
    let before = idle_server.notify_generation();
    let idle_before = idle_client.notify_generation();

    let echo = spawn_local(async move {
      let stream = busy_server.accept_bidi().await.expect("accept bidi");
      echo_stream(stream).await;
    });
    let stream = busy_client.open_bidi().await.expect("open bidi");
    stream.send(b"only this connection").await.expect("send");
    stream.finish().expect("finish");
    let mut buf = [0_u8; 32];
    let mut echoed = Vec::new();
    loop {
      let n = stream.recv(&mut buf).await.expect("recv echo");
      if n == 0 {
        break;
      }
      echoed.extend_from_slice(&buf[..n]);
    }
    assert_eq!(echoed, b"only this connection");
    let _ = timeout(Duration::from_secs(5), echo)
      .await
      .expect("echo task");

    assert_eq!(idle_server.notify_generation(), before);
    assert_eq!(idle_client.notify_generation(), idle_before);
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
    for _ in 0..200 {
      if rig.server.debug_li()[0].contains("accept=1") {
        break;
      }
      sleep(Duration::from_millis(5)).await;
    }
    assert!(
      rig.server.debug_li()[0].contains("accept=1"),
      "server must queue the established connection: {:?}",
      rig.server.debug_li()
    );
    assert!(
      rig.client.debug_li()[0].contains("accept=0"),
      "a client endpoint has no accept queue: {:?}",
      rig.client.debug_li()
    );

    // Closing before the application accepts must drop the queue entry.
    client_conn.close(0, b"bye").expect("close");
    for _ in 0..200 {
      if rig.server.debug_li()[0].contains("accept=0") {
        break;
      }
      sleep(Duration::from_millis(5)).await;
    }
    assert!(
      rig.server.debug_li()[0].contains("accept=0"),
      "closed connection must leave the accept queue: {:?}",
      rig.server.debug_li()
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

    // Complete the handshake without accepting it, so the connection sits in
    // the accept queue when it closes.
    let client_conn = timeout(
      Duration::from_secs(10),
      rig.client.connect(rig.connect_addr, SERVER_NAME),
    )
    .await
    .expect("handshake timed out")
    .expect("client connect");
    for _ in 0..200 {
      if rig.server.debug_li()[0].contains("accept=1") {
        break;
      }
      sleep(Duration::from_millis(5)).await;
    }
    assert!(
      rig.server.debug_li()[0].contains("accept=1"),
      "server must queue the established connection: {:?}",
      rig.server.debug_li()
    );

    // Closing while queued must keep the connection out of `accept`.
    client_conn.close(0, b"bye").expect("client close");
    for _ in 0..200 {
      if rig
        .server
        .debug_li()
        .iter()
        .any(|line| line.contains("state=Draining"))
      {
        break;
      }
      sleep(Duration::from_millis(5)).await;
    }

    assert!(
      timeout(Duration::from_millis(500), rig.server.accept())
        .await
        .is_err(),
      "accept handed out a connection that was already closing: {:?}",
      rig.server.debug_li()
    );
    assert!(
      rig.server.debug_li()[0].contains("accept=0"),
      "the closed connection must leave the accept queue: {:?}",
      rig.server.debug_li()
    );

    rig.shutdown().await;
  });
}

#[test]
fn handshake_under_aes256_and_chacha20() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    for suite in [
      CipherSuite::TLS13_AES_256_GCM_SHA384,
      CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    ] {
      let cfg = EndpointCfg::default().with_drain_ms(50);
      let rig = Rig::with_suite(cfg.clone(), cfg, 1, None, Some(suite));
      let (server_conn, client_conn) = rig.connect().await;
      assert!(client_conn.is_established());
      assert!(server_conn.is_established());

      let server = spawn_local(async move {
        let stream = server_conn.accept_bidi().await.expect("accept bidi");
        echo_stream(stream).await;
      });
      let stream = client_conn.open_bidi().await.expect("open bidi");
      stream.send(b"suite roundtrip").await.expect("send");
      stream.finish().expect("finish");
      let mut buf = [0_u8; 32];
      let mut got = Vec::new();
      loop {
        let n = stream.recv(&mut buf).await.expect("recv");
        if n == 0 {
          break;
        }
        got.extend_from_slice(&buf[..n]);
      }
      assert_eq!(got, b"suite roundtrip");
      timeout(Duration::from_secs(5), server)
        .await
        .expect("server timed out")
        .expect("server task");
      rig.shutdown().await;
    }
  });
}

/// Echoes one bidirectional stream back to its peer.
async fn echo_stream(stream: hio_quic::QuicStream) {
  let mut buf = vec![0_u8; 16 * 1024];
  let mut all = Vec::new();
  loop {
    let n = stream.recv(&mut buf).await.expect("echo recv");
    if n == 0 {
      break;
    }
    all.extend_from_slice(&buf[..n]);
  }
  stream.send(&all).await.expect("echo send");
  stream.finish().expect("echo finish");
}

/// Compares two payloads without dumping them on failure.
fn assert_payload(actual: &[u8], expected: &[u8]) {
  assert_eq!(actual.len(), expected.len(), "payload length");
  if let Some(idx) = actual.iter().zip(expected).position(|(a, b)| a != b) {
    panic!(
      "payload differs at {idx}: got {:#x} want {:#x}",
      actual[idx], expected[idx]
    );
  }
}

/// Reads a peer-opened unidirectional stream and checks its bytes.
async fn drain_uni(stream: hio_quic::QuicRecvStream, len: usize) {
  let seed = stream.id() as u8;
  let mut buf = vec![0_u8; 16 * 1024];
  let mut all = Vec::new();
  loop {
    let n = stream.recv(&mut buf).await.expect("uni recv");
    if n == 0 {
      break;
    }
    all.extend_from_slice(&buf[..n]);
  }
  assert_payload(&all, &payload(seed, len));
}

#[test]
fn multi_stream_flow_control_and_backpressure() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default()
      .with_max_data(CONN_WINDOW)
      .with_stream_window(STREAM_WINDOW)
      .with_max_stream(16, 16)
      .with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let body = async {
      let (server_conn, client_conn) = rig.connect().await;

      let bidi_conn = server_conn.clone();
      let bidi_task = spawn_local(async move {
        let mut task_li = Vec::new();
        for _ in 0..BIDI_CNT {
          let stream = bidi_conn.accept_bidi().await.expect("accept bidi");
          task_li.push(spawn_local(echo_stream(stream)));
        }
        for task in task_li {
          timeout(Duration::from_secs(20), task)
            .await
            .expect("server bidi timed out")
            .expect("server bidi task");
        }
      });
      let uni_conn = server_conn.clone();
      let uni_task = spawn_local(async move {
        let mut task_li = Vec::new();
        for _ in 0..UNI_CNT {
          let stream = uni_conn.accept_uni().await.expect("accept uni");
          task_li.push(spawn_local(drain_uni(stream, UNI_LEN)));
        }
        for _ in 0..UNI_CNT {
          let stream = uni_conn.open_uni().await.expect("server open uni");
          let seed = stream.id() as u8;
          stream
            .send(&payload(seed, UNI_LEN))
            .await
            .expect("server uni send");
          stream.finish().expect("server uni finish");
        }
        for task in task_li {
          timeout(Duration::from_secs(20), task)
            .await
            .expect("server uni timed out")
            .expect("server uni task");
        }
      });

      let mut task_li = Vec::new();
      for _ in 0..BIDI_CNT {
        let conn = client_conn.clone();
        task_li.push(spawn_local(async move {
          let stream = conn.open_bidi().await.expect("client open bidi");
          let data = payload(stream.id() as u8, BIDI_LEN);
          stream.send(&data).await.expect("client bidi send");
          stream.finish().expect("client bidi finish");
          let mut buf = vec![0_u8; 16 * 1024];
          let mut echoed = Vec::with_capacity(BIDI_LEN);
          loop {
            let n = stream.recv(&mut buf).await.expect("client bidi recv");
            if n == 0 {
              break;
            }
            echoed.extend_from_slice(&buf[..n]);
          }
          assert_payload(&echoed, &data);
        }));
      }
      for _ in 0..UNI_CNT {
        let conn = client_conn.clone();
        task_li.push(spawn_local(async move {
          let stream = conn.open_uni().await.expect("client open uni");
          let seed = stream.id() as u8;
          stream
            .send(&payload(seed, UNI_LEN))
            .await
            .expect("client uni send");
          stream.finish().expect("client uni finish");
        }));
      }
      for _ in 0..UNI_CNT {
        let stream = client_conn.accept_uni().await.expect("client accept uni");
        let expected = payload(stream.id() as u8, UNI_LEN);
        let mut buf = vec![0_u8; 16 * 1024];
        let mut all = Vec::with_capacity(UNI_LEN);
        loop {
          let n = stream.recv(&mut buf).await.expect("client uni recv");
          if n == 0 {
            break;
          }
          all.extend_from_slice(&buf[..n]);
        }
        assert_payload(&all, &expected);
      }

      for task in task_li {
        match timeout(Duration::from_secs(20), task).await {
          Ok(res) => res.expect("client stream task"),
          Err(_) => panic!(
            "client stream timed out; client={:?} server={:?}",
            rig.client.debug_li(),
            rig.server.debug_li()
          ),
        }
      }
      let (bidi, uni) = join(bidi_task, uni_task).await;
      bidi.expect("server bidi task");
      uni.expect("server uni task");
    };
    if timeout(Duration::from_secs(40), body).await.is_err() {
      panic!(
        "multi-stream timed out; client={:?} server={:?}",
        rig.client.debug_li(),
        rig.server.debug_li()
      );
    }
    rig.shutdown().await;
  });
}

/// Small xorshift generator for the lossy proxy.
struct Rng {
  /// Generator state.
  state: u64,
}

impl Rng {
  /// Advances the state and returns the next value.
  fn next(&mut self) -> u64 {
    let mut val = self.state;
    val ^= val << 13;
    val ^= val >> 7;
    val ^= val << 17;
    self.state = val;
    val
  }

  /// Drops roughly one packet in six.
  fn drop_pkt(&mut self) -> bool {
    self.next() % 100 < 18
  }

  /// Random hold time; a non-zero value reorders this packet behind the next.
  fn hold(&mut self) -> Duration {
    if self.next() % 100 < 15 {
      Duration::from_micros(400 + self.next() % 900)
    } else {
      Duration::ZERO
    }
  }
}

/// Datagram waiting for its release time and destination.
type PendingPkt = (Instant, SocketAddr, Vec<u8>);

/// Forwards datagrams between a client and a server, dropping and reordering.
async fn lossy_proxy(
  front: UdpSock<PlatDriver>,
  back: UdpSock<PlatDriver>,
  server_addr: SocketAddr,
  stop: ShutdownFlag,
) {
  let mut client_addr = None;
  let mut queue: Vec<PendingPkt> = Vec::new();
  let mut rng = Rng {
    state: 0x9e37_79b9_7f4a_7c15,
  };
  let mut buf = [0_u8; 2048];
  while !stop.hit() {
    let now = Instant::now();
    let mut idx = 0;
    while idx < queue.len() {
      if queue[idx].0 <= now {
        let (_, target, pkt) = queue.swap_remove(idx);
        let _ = if target == server_addr {
          back.try_send_to(&pkt, server_addr)
        } else {
          front.try_send_to(&pkt, target)
        };
      } else {
        idx += 1;
      }
    }
    if let Some(Ok((n, from))) = front.try_recv_from(&mut buf) {
      client_addr = Some(from);
      if !rng.drop_pkt() {
        queue.push((now + rng.hold(), server_addr, buf[..n].to_vec()));
      }
    }
    if let Some(caddr) = client_addr
      && let Some(Ok((n, _))) = back.try_recv_from(&mut buf)
      && !rng.drop_pkt()
    {
      queue.push((now + rng.hold(), caddr, buf[..n].to_vec()));
    }
    sleep(Duration::from_micros(100)).await;
  }
}

/// Forwards datagrams arriving on `probe` by source: client traffic to the
/// server and server traffic to the client. Both peers end up seeing
/// `probe_addr` as the remote path after migrating to it.
async fn path_probe_relay(
  probe: UdpSock<PlatDriver>,
  client_addr: SocketAddr,
  server_addr: SocketAddr,
  stop: ShutdownFlag,
) {
  let mut buf = vec![0_u8; 16 * 1024];
  while !stop.hit() {
    if let Some(Ok((n, from))) = probe.try_recv_from(&mut buf) {
      let target = if from == client_addr {
        server_addr
      } else {
        client_addr
      };
      let _ = probe.try_send_to(&buf[..n], target);
    } else {
      sleep(Duration::from_micros(100)).await;
    }
  }
}

#[test]
fn loss_and_reordering_recover() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default()
      .with_max_data(CONN_WINDOW)
      .with_stream_window(STREAM_WINDOW)
      .with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let front = bind();
    let front_addr = front.local_addr().expect("front address");
    let back = bind();
    let proxy_flag = ShutdownFlag::new();
    let proxy_task = spawn_local({
      let flag = proxy_flag.clone();
      let server_addr = rig.server_addr;
      async move { lossy_proxy(front, back, server_addr, flag).await }
    });

    let (server_conn, client_conn) = timeout(
      Duration::from_secs(15),
      join(
        rig.server.accept(),
        rig.client.connect(front_addr, SERVER_NAME),
      ),
    )
    .await
    .expect("lossy handshake timed out");
    let server_conn = server_conn.expect("accept");
    let client_conn = client_conn.expect("connect");

    let server_task = spawn_local(async move {
      let stream = server_conn.accept_bidi().await.expect("accept bidi");
      echo_stream(stream).await;
    });
    let stream = client_conn.open_bidi().await.expect("open bidi");
    let data = payload(7, 96 * 1024);
    stream.send(&data).await.expect("send");
    stream.finish().expect("finish");
    let mut buf = vec![0_u8; 16 * 1024];
    let mut echoed = Vec::with_capacity(data.len());
    loop {
      let res = match timeout(Duration::from_secs(20), stream.recv(&mut buf)).await {
        Ok(res) => res,
        Err(_) => panic!(
          "lossy recv timed out; client={:?} server={:?}",
          rig.client.debug_li(),
          rig.server.debug_li()
        ),
      };
      let n = match res {
        Ok(n) => n,
        Err(err) => panic!(
          "lossy recv {err:?} close={:?} client={:?} server={:?}",
          client_conn.close_reason(),
          rig.client.debug_li(),
          rig.server.debug_li()
        ),
      };
      if n == 0 {
        break;
      }
      echoed.extend_from_slice(&buf[..n]);
    }
    assert_payload(&echoed, &data);
    timeout(Duration::from_secs(20), server_task)
      .await
      .expect("server task timed out")
      .expect("server task");
    rig.shutdown().await;
    proxy_flag.set();
    timeout(Duration::from_secs(2), proxy_task)
      .await
      .expect("proxy did not stop")
      .expect("proxy task");
  });
}

#[test]
fn anti_amplification_caps_the_first_flight() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    // A certificate chain this large forces the server flight past three times
    // the single client Initial.
    let rig = Rig::new(cfg.clone(), cfg, 260, None);
    let (server_conn, client_conn) = rig.connect().await;
    // `accept` returns right after the packet that validates the client, so the
    // totals still cover only the pre-validation flight: the server has not
    // emitted any post-validation datagram yet.
    let stat = server_conn.stat().expect("server stat");
    assert!(
      stat.sent_byte <= stat.recv_byte * 3,
      "sent {} exceeds 3 x {}",
      stat.sent_byte,
      stat.recv_byte
    );
    assert!(
      stat.sent_byte >= 2400,
      "the server should have used most of its budget before validation: {}",
      stat.sent_byte
    );
    // The handshake still completes because the client's first Handshake
    // acknowledgement validates the address and lifts the limit.
    let stream = client_conn.open_bidi().await.expect("open bidi");
    stream.send(b"after validation").await.expect("send");
    stream.finish().expect("finish");
    let stream = server_conn.accept_bidi().await.expect("accept bidi");
    let mut buf = [0_u8; 32];
    let n = stream.recv(&mut buf).await.expect("recv");
    assert_eq!(&buf[..n], b"after validation");
    rig.shutdown().await;
  });
}

#[test]
fn path_challenge_response_migrates_the_primary_path() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    let probe = bind();
    let probe_addr = probe.local_addr().expect("probe address");

    let challenge = [0x5a_u8; 8];
    let pkt = client_conn
      .encode_test_frame(Frame::PathChallenge(challenge))
      .expect("challenge packet");
    assert!(probe.try_send_to(&pkt, rig.server_addr).is_some());

    let server_token = timeout(Duration::from_secs(3), async {
      loop {
        if let Some(token) = server_conn.challenge_token() {
          return token;
        }
        sleep(Duration::from_millis(1)).await;
      }
    })
    .await
    .expect("server did not challenge the new path");

    let response = client_conn
      .encode_test_frame(Frame::PathResponse(server_token))
      .expect("response packet");
    assert!(probe.try_send_to(&response, rig.server_addr).is_some());

    timeout(Duration::from_secs(3), async {
      loop {
        if server_conn.peer_addr() == Some(probe_addr) {
          return;
        }
        sleep(Duration::from_millis(1)).await;
      }
    })
    .await
    .expect("path was not validated");
    let stat: ConnStat = server_conn.stat().expect("server stat");
    assert!(stat.path_validated >= 1);
    rig.shutdown().await;
  });
}

#[test]
fn path_migration_keeps_negotiated_max_datagram() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg {
      max_udp: LOOPBACK_UDP,
      ..EndpointCfg::default().with_drain_ms(50)
    };
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    let client_addr = rig.client.local_addr().expect("client address");
    let server_addr = rig.server_addr;
    let probe = bind();
    let probe_addr = probe.local_addr().expect("probe address");

    // A challenge sourced from `probe` makes the client validate it as the new
    // peer path; the relay then moves the server's path there as well.
    let challenge = server_conn
      .encode_test_frame(Frame::PathChallenge([0x5a; 8]))
      .expect("challenge packet");
    assert!(probe.try_send_to(&challenge, client_addr).is_some());

    let stop = ShutdownFlag::new();
    let relay = spawn_local({
      let stop = stop.clone();
      async move { path_probe_relay(probe, client_addr, server_addr, stop).await }
    });

    timeout(Duration::from_secs(5), async {
      loop {
        if client_conn.peer_addr() == Some(probe_addr)
          && server_conn.peer_addr() == Some(probe_addr)
        {
          return;
        }
        sleep(Duration::from_millis(1)).await;
      }
    })
    .await
    .unwrap_or_else(|_| {
      panic!(
        "path did not migrate; client={:?} server={:?}",
        rig.client.debug_li(),
        rig.server.debug_li()
      )
    });

    let negotiated = format!("max_dgram={LOOPBACK_UDP}");
    for line in rig
      .client
      .debug_li()
      .iter()
      .chain(rig.server.debug_li().iter())
    {
      if line.starts_with("id=") {
        assert!(line.contains(&negotiated), "{line}");
      }
    }

    // A migrated path must still carry payloads far larger than the datagram
    // size, which it cannot do if the window fell back to the 1200-byte MSS.
    let data = payload(9, 512 * 1024);
    let drain = spawn_local({
      let server_conn = server_conn.clone();
      async move {
        let stream = server_conn.accept_bidi().await.expect("accept bidi");
        let mut got = Vec::new();
        let mut buf = vec![0_u8; 16 * 1024];
        loop {
          let n = stream.recv(&mut buf).await.expect("server recv");
          if n == 0 {
            break;
          }
          got.extend_from_slice(&buf[..n]);
        }
        got
      }
    });
    let stream = client_conn.open_bidi().await.expect("open bidi");
    stream.send(&data).await.expect("client send");
    stream.finish().expect("client finish");
    let got = timeout(Duration::from_secs(20), drain)
      .await
      .unwrap_or_else(|_| {
        panic!(
          "migrated transfer stalled; client={:?} server={:?}",
          rig.client.debug_li(),
          rig.server.debug_li()
        )
      })
      .expect("drain task");
    assert_eq!(got, data);

    rig.shutdown().await;
    stop.set();
    timeout(Duration::from_secs(2), relay)
      .await
      .expect("relay did not stop")
      .expect("relay task");
  });
}

#[test]
fn reset_and_stop_sending_propagate() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    let server_task = spawn_local(async move {
      let reset_stream = server_conn
        .accept_bidi()
        .await
        .expect("accept reset stream");
      let stop_stream = server_conn.accept_bidi().await.expect("accept stop stream");
      let mut buf = [0_u8; 16];
      let err = loop {
        match reset_stream.recv(&mut buf).await {
          Ok(0) => panic!("unexpected EOF"),
          Ok(_) => {}
          Err(err) => break err,
        }
      };
      assert!(matches!(err, Error::StreamReset(42)), "got {err:?}");
      stop_stream.stop_sending(7).expect("stop sending");
    });

    let reset_stream = client_conn.open_bidi().await.expect("open reset");
    reset_stream.send(b"discard me").await.expect("send");
    reset_stream.reset(42).expect("reset");
    let stop_stream = client_conn.open_bidi().await.expect("open stop");
    timeout(Duration::from_secs(3), async {
      loop {
        match stop_stream.send(b"more").await {
          Err(Error::StreamStop(7)) => return,
          Ok(_) => sleep(Duration::from_millis(2)).await,
          Err(err) => panic!("unexpected send error: {err:?}"),
        }
      }
    })
    .await
    .expect("STOP_SENDING did not reach the sender");

    timeout(Duration::from_secs(3), server_task)
      .await
      .expect("server task timed out")
      .expect("server task");
    rig.shutdown().await;
  });
}

#[test]
fn stateless_reset_is_generated_and_detected() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let probe = bind();
    let dcid = [0x71_u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut unknown = Vec::with_capacity(32);
    unknown.push(0x40_u8);
    unknown.extend_from_slice(&dcid);
    unknown.extend_from_slice(&[0xaa; 16]);
    assert!(probe.try_send_to(&unknown, rig.server_addr).is_some());
    let expected = rig.server.reset_token(&dcid);
    let mut buf = [0_u8; 128];
    let reply = timeout(Duration::from_secs(3), async {
      loop {
        if let Some(Ok((n, _))) = probe.try_recv_from(&mut buf) {
          return buf[..n].to_vec();
        }
        sleep(Duration::from_millis(1)).await;
      }
    })
    .await
    .expect("no stateless reset");
    assert!(reply.len() >= 21);
    assert_eq!(reply[0] & 0x80, 0);
    assert_eq!(&reply[reply.len() - 16..], &expected);

    // A client recognises a reset addressed to an unknown connection ID when
    // the trailing token matches the peer's transport parameter.
    let (_server_conn, client_conn) = rig.connect().await;
    let token = client_conn.reset_token().expect("peer reset token");
    let client_addr = rig.client.local_addr().expect("client address");
    let mut forged = vec![0x40_u8];
    forged.extend_from_slice(&[0x99_u8; 8]);
    forged.extend_from_slice(&[0x11_u8; 4]);
    forged.extend_from_slice(&token);
    assert!(probe.try_send_to(&forged, client_addr).is_some());
    timeout(Duration::from_secs(3), async {
      loop {
        if let Some((app, code, _)) = client_conn.close_reason() {
          assert!(!app);
          assert_eq!(code, 0x48);
          return;
        }
        sleep(Duration::from_millis(1)).await;
      }
    })
    .await
    .unwrap_or_else(|_| {
      panic!(
        "client did not honour the stateless reset; token={token:?} client={:?}",
        rig.client.debug_li()
      )
    });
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
fn large_transfer_uses_flow_control_update() {
  // Covered by the multi-stream test; this one pins the connection-level
  // backpressure on a single stream that exceeds the initial window many times.
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default()
      .with_max_data(64 * 1024)
      .with_stream_window(32 * 1024)
      .with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    let server_task = spawn_local(async move {
      let stream = server_conn.accept_bidi().await.expect("accept bidi");
      echo_stream(stream).await;
    });
    let stream = client_conn.open_bidi().await.expect("open bidi");
    let data = payload(3, 300 * 1024);
    stream.send(&data).await.expect("send");
    stream.finish().expect("finish");
    let mut buf = vec![0_u8; 16 * 1024];
    let mut echoed = Vec::with_capacity(data.len());
    loop {
      let n = match timeout(Duration::from_secs(20), stream.recv(&mut buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(err)) => panic!(
          "recv {err:?} close={:?} client={:?} server={:?}",
          client_conn.close_reason(),
          rig.client.debug_li(),
          rig.server.debug_li()
        ),
        Err(_) => panic!(
          "recv timed out; client={:?} server={:?}",
          rig.client.debug_li(),
          rig.server.debug_li()
        ),
      };
      if n == 0 {
        break;
      }
      echoed.extend_from_slice(&buf[..n]);
    }
    assert_payload(&echoed, &data);
    timeout(Duration::from_secs(20), server_task)
      .await
      .expect("server task timed out")
      .expect("server task");
    rig.shutdown().await;
  });
}

#[test]
fn stream_grants_recycle_beyond_initial_limit() {
  const TOTAL: usize = 70;
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default()
      .with_max_data(CONN_WINDOW)
      .with_stream_window(STREAM_WINDOW)
      .with_max_stream(4, 4)
      .with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    let server = spawn_local(async move {
      let mut task_li = Vec::new();
      for _ in 0..TOTAL {
        let stream = server_conn.accept_bidi().await.expect("accept bidi");
        task_li.push(spawn_local(echo_stream(stream)));
      }
      for task in task_li {
        task.await.expect("echo task");
      }
    });
    for _ in 0..TOTAL {
      let stream = client_conn.open_bidi().await.expect("open bidi");
      stream.send(b"recycle").await.expect("send");
      stream.finish().expect("finish");
      let mut buf = [0_u8; 32];
      let mut got = Vec::new();
      loop {
        let n = stream.recv(&mut buf).await.expect("recv");
        if n == 0 {
          break;
        }
        got.extend_from_slice(&buf[..n]);
      }
      assert_eq!(got, b"recycle");
    }
    timeout(Duration::from_secs(20), server)
      .await
      .expect("server timed out")
      .expect("server task");
    rig.shutdown().await;
  });
}

#[test]
fn one_rtt_key_update_round_trip() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    // A key update may only start when no 1-RTT packet is in flight.
    timeout(Duration::from_secs(5), async {
      loop {
        match client_conn.update_key_phase() {
          Ok(()) => break,
          Err(Error::StreamState) => sleep(Duration::from_millis(1)).await,
          Err(err) => panic!("key update failed: {err:?}"),
        }
      }
    })
    .await
    .expect("key update did not start");
    assert_eq!(client_conn.key_phase(), Some(true));

    let server = spawn_local(async move {
      let stream = server_conn.accept_bidi().await.expect("accept bidi");
      echo_stream(stream).await;
    });
    let stream = client_conn.open_bidi().await.expect("open bidi");
    stream.send(b"after update").await.expect("send");
    stream.finish().expect("finish");
    let mut buf = [0_u8; 32];
    let mut got = Vec::new();
    loop {
      let n = stream.recv(&mut buf).await.expect("recv");
      if n == 0 {
        break;
      }
      got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, b"after update");
    timeout(Duration::from_secs(5), server)
      .await
      .expect("server timed out")
      .expect("server task");
    assert_eq!(client_conn.key_phase(), Some(true));
    rig.shutdown().await;
  });
}

#[test]
fn path_challenge_is_padded_and_times_out() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    let probe = bind();
    let challenge = [0x3c_u8; 8];
    let pkt = client_conn
      .encode_test_frame(Frame::PathChallenge(challenge))
      .expect("challenge packet");
    assert!(probe.try_send_to(&pkt, rig.server_addr).is_some());

    // The server answers on the new path with a padded challenge.
    let mut buf = [0_u8; 2048];
    let reply_len = timeout(Duration::from_secs(3), async {
      let mut best = 0;
      loop {
        if let Some(Ok((n, _))) = probe.try_recv_from(&mut buf) {
          best = best.max(n);
          if best >= 1200 {
            return best;
          }
        }
        sleep(Duration::from_millis(1)).await;
      }
    })
    .await
    .expect("server did not challenge the new path");
    assert_eq!(reply_len, 1200, "PATH_CHALLENGE must be padded");

    timeout(Duration::from_secs(3), async {
      loop {
        if server_conn.challenge_token().is_some() {
          return;
        }
        sleep(Duration::from_millis(1)).await;
      }
    })
    .await
    .expect("no pending challenge recorded");

    // An unanswered challenge is abandoned after the RFC timeout.
    timeout(Duration::from_secs(6), async {
      loop {
        if server_conn.challenge_token().is_none() {
          return;
        }
        sleep(Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("challenge was never cleared");
    rig.shutdown().await;
  });
}

#[test]
fn send_stream_stopped_wakes_on_stop_sending() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    let server = spawn_local(async move {
      let stream = server_conn.accept_bidi().await.expect("accept bidi");
      stream.stop_sending(9).expect("stop sending");
      stream.conn().is_established()
    });
    let stream = client_conn.open_bidi().await.expect("open bidi");
    let (send, _recv) = stream.split();
    // A stream only reaches the peer once a frame names it.
    send.send(b"pending").await.expect("open on the wire");
    let code = timeout(Duration::from_secs(3), send.stopped())
      .await
      .expect("stopped did not wake")
      .expect("stopped");
    assert_eq!(code, 9);
    assert!(matches!(send.send(b"x").await, Err(Error::StreamStop(9))));
    timeout(Duration::from_secs(3), server)
      .await
      .expect("server timed out")
      .expect("server task");
    rig.shutdown().await;
  });
}

#[test]
fn unidirectional_stop_sending_reaches_parked_stopped() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    let server = spawn_local(async move {
      let stream = server_conn.accept_uni().await.expect("accept uni");
      stream.stop_sending(11).expect("stop sending");
    });
    let send = client_conn.open_uni().await.expect("open uni");
    send.send(b"pending").await.expect("open on the wire");
    // The unidirectional send stream is reclaimed as soon as the peer stops it,
    // so the error code must outlive the stream table entry.
    let code = timeout(Duration::from_secs(3), send.stopped())
      .await
      .expect("stopped did not wake")
      .expect("stopped");
    assert_eq!(code, 11);
    assert!(matches!(send.send(b"x").await, Err(Error::StreamStop(11))));
    timeout(Duration::from_secs(3), server)
      .await
      .expect("server timed out")
      .expect("server task");
    rig.shutdown().await;
  });
}

#[test]
fn finish_after_acked_data_delivers_eof() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    let got = Rc::new(Cell::new(false));
    let server_got = Rc::clone(&got);
    let server = spawn_local(async move {
      let stream = server_conn.accept_bidi().await.expect("accept bidi");
      let mut buf = [0_u8; 64];
      let mut all = Vec::new();
      loop {
        let n = stream.recv(&mut buf).await.expect("server recv");
        if n == 0 {
          break;
        }
        all.extend_from_slice(&buf[..n]);
        server_got.set(true);
      }
      all
    });
    let stream = client_conn.open_bidi().await.expect("open bidi");
    stream.send(b"streaming body").await.expect("send");
    timeout(Duration::from_secs(3), async {
      while !got.get() {
        sleep(Duration::from_millis(2)).await;
      }
    })
    .await
    .expect("server never saw the body");
    // Let the acknowledgement of the data frame arrive before the FIN exists;
    // this is the state where a premature all-acked check used to reclaim the
    // stream and drop the FIN forever.
    sleep(Duration::from_millis(200)).await;
    stream.finish().expect("finish");
    let all = timeout(Duration::from_secs(5), server)
      .await
      .expect("server timed out")
      .expect("server task");
    assert_eq!(all, b"streaming body");
    rig.shutdown().await;
  });
}

#[test]
fn post_handshake_crypto_does_not_close_the_connection() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    // The server's TLS stack queues NewSessionTicket messages after the
    // handshake; they arrive in 1-RTT CRYPTO frames and must not be rejected.
    sleep(Duration::from_millis(200)).await;
    assert!(
      client_conn.close_reason().is_none(),
      "client closed after post-handshake crypto: {:?}",
      client_conn.close_reason()
    );
    assert!(
      server_conn.close_reason().is_none(),
      "server closed after post-handshake crypto: {:?}",
      server_conn.close_reason()
    );
    let server = spawn_local(async move {
      let stream = server_conn.accept_bidi().await.expect("accept bidi");
      echo_stream(stream).await;
    });
    let stream = client_conn.open_bidi().await.expect("open bidi");
    stream.send(b"after ticket").await.expect("send");
    stream.finish().expect("finish");
    let mut buf = [0_u8; 32];
    let mut got = Vec::new();
    loop {
      let n = stream.recv(&mut buf).await.expect("recv");
      if n == 0 {
        break;
      }
      got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, b"after ticket");
    timeout(Duration::from_secs(5), server)
      .await
      .expect("server timed out")
      .expect("server task");
    rig.shutdown().await;
  });
}

#[test]
fn handshake_keys_are_discarded_after_confirmation() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    let discarded = |conn: &QuicConn| conn.key_space().is_some_and(|key| !key[1]);
    timeout(Duration::from_secs(3), async {
      while !(discarded(&server_conn) && discarded(&client_conn)) {
        sleep(Duration::from_millis(2)).await;
      }
    })
    .await
    .unwrap_or_else(|_| {
      panic!(
        "Handshake keys kept: server={:?} client={:?}",
        server_conn.key_space(),
        client_conn.key_space()
      )
    });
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
          let _ = hio_exec::select(conn.accept_bidi(), sleep(Duration::from_millis(1))).await;
        }));
      }
      for h in batch {
        h.await.expect("select task");
      }
    }
    // Opening a real stream after 10_000 canceled waits must succeed without
    // stalled wakeups or linear dead-waker traversal.
    let srv_echo = spawn_local(async move {
      let stream = server_conn.accept_bidi().await.expect("accept bidi");
      echo_stream(stream).await;
    });
    let stream = client_conn.open_bidi().await.expect("open bidi");
    stream.send(b"after-cancel").await.expect("send");
    stream.finish().expect("finish");
    let mut buf = [0_u8; 32];
    let mut got = Vec::new();
    loop {
      let n = stream.recv(&mut buf).await.expect("recv");
      if n == 0 {
        break;
      }
      got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, b"after-cancel");
    timeout(Duration::from_secs(2), srv_echo)
      .await
      .expect("echo task")
      .expect("echo join");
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
    // Wait until handshake ack/timers settle and only long idle deadline remains.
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
    // Let the endpoints settle completely idle with zero active timers/traffic.
    sleep(Duration::from_millis(5)).await;
    let started = Instant::now();
    rig.shutdown().await;
    assert!(
      started.elapsed() < Duration::from_millis(10),
      "event-driven shutdown must wake immediately without SHUTDOWN_POLL delay (elapsed={:?})",
      started.elapsed()
    );
  });
}
