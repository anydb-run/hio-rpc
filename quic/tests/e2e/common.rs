//! Shared runtime and endpoint harness for the end-to-end QUIC suites.
//!
//! Every suite builds a server and a client endpoint on the current core,
//! drives both loops as tasks and observes only the public handle API.

use std::{cell::RefCell, future::Future, net::SocketAddr, rc::Rc, time::Duration};

use hio_exec::{Executor, JoinHandle, join, spawn_local, timeout};
#[cfg(target_os = "linux")]
pub use hio_linux::{LinuxDriver as PlatDriver, LinuxWake as PlatWake};
#[cfg(target_os = "macos")]
pub use hio_mac::{MacDriver as PlatDriver, MacWake as PlatWake};
use hio_net::NetCore;
use hio_quic::{
  ClientCfg, Endpoint, EndpointCfg, Error, QuicConn, QuicRecvStream, QuicStream, ServerCfg,
  crypto::provider,
};
use hio_signal::ShutdownFlag;
use hio_trait::{DriverCfg, IoResult};
use hio_udp::UdpSock;
use rustls::{
  CipherSuite, ClientConfig, RootCertStore, ServerConfig,
  pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};

thread_local! {
  // Net core of the runtime that is running on this thread.
  static CURRENT_NET: RefCell<Option<NetCore<PlatDriver>>> = const { RefCell::new(None) };
}

/// Restores the previous net core when one runtime scope ends.
pub struct NetGuard(Option<NetCore<PlatDriver>>);

impl Drop for NetGuard {
  fn drop(&mut self) {
    let prev = self.0.take();
    CURRENT_NET.with(|slot| {
      *slot.borrow_mut() = prev;
    });
  }
}

/// Kernel driver plus the executor that runs one test body.
pub struct Runtime {
  /// Shared driver state.
  driver: Rc<PlatDriver>,
  /// Wake handle kept alive for the whole runtime.
  _wake: PlatWake,
}

impl Runtime {
  /// Creates a driver and its wake handle.
  pub fn new() -> IoResult<Self> {
    let (driver, wake) = PlatDriver::new(&DriverCfg::new())?;
    Ok(Self {
      driver,
      _wake: wake,
    })
  }

  /// Runs `fut` to completion with this runtime's net core installed.
  pub fn block_on<F: Future>(&self, fut: F) -> F::Output {
    let core = NetCore::new(Rc::clone(&self.driver));
    let prev = CURRENT_NET.with(|slot| slot.borrow_mut().replace(core));
    let _guard = NetGuard(prev);
    Executor::new(Rc::clone(&self.driver)).block_on(Box::pin(fut))
  }
}

/// Net core installed by the runtime that is running on this thread.
pub fn current_net_core() -> NetCore<PlatDriver> {
  CURRENT_NET.with(|slot| {
    slot
      .borrow()
      .as_ref()
      .expect("current_net_core called outside Runtime::block_on")
      .clone()
  })
}

/// Server name carried by the generated certificate.
pub const SERVER_NAME: &str = "localhost";

/// ALPN protocol both endpoints negotiate.
pub const ALPN: &[u8] = b"h3";

/// Connection-level window of the flow-control suites.
pub const CONN_WINDOW: u64 = 256 * 1024;
/// Per-stream window of the flow-control suites.
pub const STREAM_WINDOW: u64 = 128 * 1024;
/// Bidirectional streams opened concurrently.
pub const BIDI_CNT: usize = 4;
/// Unidirectional streams each side opens.
pub const UNI_CNT: usize = 2;
/// Bytes per bidirectional stream.
pub const BIDI_LEN: usize = 400 * 1024;
/// Bytes per unidirectional stream.
pub const UNI_LEN: usize = 160 * 1024;

/// Largest QUIC datagram a loopback socket carries on this platform.
///
/// Darwin rejects any UDP datagram above `net.inet.udp.maxdgram`, 9216 bytes
/// by default, so the 16383-byte QUIC ceiling cannot leave the socket there.
/// Both values select the same K16 receive slot.
#[cfg(target_os = "macos")]
pub const LOOPBACK_UDP: usize = 9_216;
/// Largest QUIC datagram a loopback socket carries on this platform.
#[cfg(not(target_os = "macos"))]
pub const LOOPBACK_UDP: usize = 16_383;

/// Loopback address on an ephemeral port.
pub fn any_addr() -> SocketAddr {
  "127.0.0.1:0".parse().expect("loopback address")
}

/// Builds a client/server pair from a static fixture certificate.
///
/// `san_cnt` selects the certificate size: any value above one uses the
/// 260-name fixture so the server's first flight crosses the anti-amplification
/// budget. When `only` is set both endpoints negotiate just that cipher suite;
/// the provider keeps AES-128-GCM because rustls derives Initial keys from it.
pub fn tls_pair(san_cnt: usize, only: Option<CipherSuite>) -> (ClientConfig, ServerConfig) {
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
  let mut client = ClientConfig::builder_with_provider(quic_provider().into())
    .with_safe_default_protocol_versions()
    .expect("safe protocol versions")
    .with_root_certificates(root)
    .with_no_client_auth();
  client.alpn_protocols = vec![ALPN.to_vec()];
  let mut server = ServerConfig::builder_with_provider(quic_provider().into())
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
  (client, server)
}

/// Binds one datagram socket on the current core.
pub fn bind() -> UdpSock<PlatDriver> {
  UdpSock::bind(current_net_core(), any_addr()).expect("bind datagram socket")
}

/// Server and client endpoints plus their event-loop tasks.
pub struct Rig {
  /// Server endpoint.
  pub server: Rc<Endpoint<PlatDriver>>,
  /// Client endpoint.
  pub client: Rc<Endpoint<PlatDriver>>,
  /// Address the server listens on.
  pub server_addr: SocketAddr,
  /// Address the client dials.
  pub connect_addr: SocketAddr,
  /// Server shutdown latch.
  pub server_flag: ShutdownFlag,
  /// Client shutdown latch.
  pub client_flag: ShutdownFlag,
  /// Server loop task.
  server_task: JoinHandle<Result<(), Error>>,
  /// Client loop task.
  client_task: JoinHandle<Result<(), Error>>,
}

impl Rig {
  /// Builds both endpoints and starts their loops.
  pub fn new(
    server_cfg: EndpointCfg,
    client_cfg: EndpointCfg,
    san_cnt: usize,
    connect_addr: Option<SocketAddr>,
  ) -> Self {
    Self::with_suite(server_cfg, client_cfg, san_cnt, connect_addr, None)
  }

  /// Builds both endpoints on `only`, when a suite pins one cipher suite.
  pub fn with_suite(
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
          tls: server_tls.into(),
        },
      )
      .expect("server endpoint"),
    );
    let client = Rc::new(
      Endpoint::client(
        bind(),
        ClientCfg {
          cfg: client_cfg,
          tls: client_tls.into(),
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
  pub async fn connect(&self) -> (QuicConn, QuicConn) {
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
        "handshake timed out: server={} client={}",
        self.server_addr, self.connect_addr
      )
    });
    (pair.0.expect("accept"), pair.1.expect("client connect"))
  }

  /// Closes both endpoints and waits for the loops to drain.
  pub async fn shutdown(self) {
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
pub fn payload(seed: u8, len: usize) -> Vec<u8> {
  (0..len)
    .map(|idx| (idx as u8).wrapping_mul(31).wrapping_add(seed))
    .collect()
}

/// Echoes one bidirectional stream back to its peer.
pub async fn echo_stream(stream: QuicStream) {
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

/// Spawns a task that echoes the next bidirectional stream the server accepts.
pub fn spawn_echo(server: QuicConn) -> JoinHandle<()> {
  spawn_local(async move {
    let stream = server.accept_bidi().await.expect("accept bidi");
    echo_stream(stream).await;
  })
}

/// Sends `data` on a fresh bidirectional stream and returns the peer's echo.
pub async fn roundtrip_echo(client_conn: &QuicConn, data: &[u8]) -> Vec<u8> {
  let stream = client_conn.open_bidi().await.expect("open bidi");
  stream.send(data).await.expect("client send");
  stream.finish().expect("client finish");
  let mut buf = vec![0_u8; 16 * 1024];
  let mut echoed = Vec::with_capacity(data.len());
  loop {
    let n = stream.recv(&mut buf).await.unwrap_or_else(|err| {
      panic!(
        "client recv: {err:?} close={:?}",
        client_conn.close_reason()
      )
    });
    if n == 0 {
      break;
    }
    echoed.extend_from_slice(&buf[..n]);
  }
  echoed
}

/// Compares two payloads without dumping them on failure.
pub fn assert_payload(actual: &[u8], expected: &[u8]) {
  assert_eq!(actual.len(), expected.len(), "payload length");
  if let Some(idx) = actual.iter().zip(expected).position(|(a, b)| a != b) {
    panic!(
      "payload differs at {idx}: got {:#x} want {:#x}",
      actual[idx], expected[idx]
    );
  }
}

/// Reads a peer-opened unidirectional stream and checks its bytes.
pub async fn drain_uni(stream: QuicRecvStream, len: usize) {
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

/// Streams `cnt` one-byte writes and drains them on the server side.
pub async fn send_small(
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
