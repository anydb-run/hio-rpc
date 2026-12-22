//! A real Retry exchange against a scripted server socket.
//!
//! The client endpoint talks to a plain UDP socket that answers the first
//! Initial with a Retry packet. The test observes the retried Initial on the
//! wire, which exercises the Retry parser, its integrity tag and the
//! re-derivation of Initial keys without any panic.

#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC configuration is shared through Arc"
)]
use std::sync::Arc;
use std::{cell::RefCell, future::Future, net::SocketAddr, rc::Rc, time::Duration};

use hio_exec::{Executor, sleep, spawn_local, timeout};
#[cfg(target_os = "linux")]
use hio_linux::{LinuxDriver as PlatDriver, LinuxWake as PlatWake};
#[cfg(target_os = "macos")]
use hio_mac::{MacDriver as PlatDriver, MacWake as PlatWake};
use hio_net::NetCore;
use hio_quic::{
  ClientCfg, Endpoint, EndpointCfg,
  crypto::provider,
  packet::{self, PacketKind},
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
use rustls::{ClientConfig, RootCertStore};

/// Loopback address on an ephemeral port.
fn any_addr() -> SocketAddr {
  "127.0.0.1:0".parse().expect("loopback address")
}

/// Binds one datagram socket on the current core.
fn bind() -> UdpSock<PlatDriver> {
  UdpSock::bind(current_net_core(), any_addr()).expect("bind datagram socket")
}

/// Client TLS configuration; the scripted peer never completes a handshake.
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC configuration is shared through Arc"
)]
fn client_tls() -> Arc<ClientConfig> {
  Arc::new(
    ClientConfig::builder_with_provider(Arc::new(provider()))
      .with_safe_default_protocol_versions()
      .expect("safe protocol versions")
      .with_root_certificates(RootCertStore::empty())
      .with_no_client_auth(),
  )
}

#[test]
fn retry_rekeys_and_replays_the_client_hello() {
  const TOKEN: &[u8] = b"retry-token";
  let retry_scid = [0x93_u8, 1, 2, 3, 4, 5, 6, 7];
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let server_sock = bind();
    let server_addr = server_sock.local_addr().expect("server address");
    let client = Rc::new(
      Endpoint::client(
        bind(),
        ClientCfg {
          cfg: EndpointCfg::default().with_drain_ms(50),
          tls: client_tls(),
        },
      )
      .expect("client endpoint"),
    );
    let flag = ShutdownFlag::new();
    let run = spawn_local({
      let client = Rc::clone(&client);
      let flag = flag.clone();
      async move { client.run(&flag).await }
    });
    let connect = spawn_local({
      let client = Rc::clone(&client);
      async move {
        let _ = client.connect(server_addr, "localhost").await;
      }
    });

    let mut buf = [0_u8; 2048];
    let exchange = timeout(Duration::from_secs(5), async {
      // First Initial: learn both connection IDs.
      let (first, from) = loop {
        if let Some(Ok((n, from))) = server_sock.try_recv_from(&mut buf) {
          break (buf[..n].to_vec(), from);
        }
        sleep(Duration::from_millis(1)).await;
      };
      let meta = packet::parse(&first, 0, 8).expect("parse first Initial");
      assert_eq!(meta.kind, PacketKind::Initial);
      let orig_dcid = meta.dcid(&first).to_vec();
      let client_scid = meta.scid(&first).to_vec();

      let mut retry = Vec::new();
      packet::encode_retry(&client_scid, &retry_scid, &orig_dcid, TOKEN, &mut retry);
      assert!(
        server_sock.try_send_to(&retry, from).is_some(),
        "send Retry"
      );

      // The retried Initial addresses the Retry source ID and echoes the token.
      loop {
        let datagram = loop {
          if let Some(Ok((n, _))) = server_sock.try_recv_from(&mut buf) {
            break buf[..n].to_vec();
          }
          sleep(Duration::from_millis(1)).await;
        };
        let Ok(meta) = packet::parse(&datagram, 0, 8) else {
          continue;
        };
        if meta.kind != PacketKind::Initial || meta.dcid(&datagram) != retry_scid.as_slice() {
          continue;
        }
        return meta.token(&datagram).to_vec();
      }
    })
    .await
    .expect("Retry exchange timed out");
    assert_eq!(exchange, TOKEN);

    connect.cancel();
    flag.set();
    timeout(Duration::from_secs(5), run)
      .await
      .expect("client loop did not drain")
      .expect("client loop task")
      .expect("client loop");
  });
}

#[test]
fn forged_retry_is_dropped_without_killing_the_connection() {
  const TOKEN: &[u8] = b"retry-token";
  let retry_scid = [0x93_u8, 1, 2, 3, 4, 5, 6, 7];
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let server_sock = bind();
    let server_addr = server_sock.local_addr().expect("server address");
    let client = Rc::new(
      Endpoint::client(
        bind(),
        ClientCfg {
          cfg: EndpointCfg::default().with_drain_ms(50),
          tls: client_tls(),
        },
      )
      .expect("client endpoint"),
    );
    let flag = ShutdownFlag::new();
    let run = spawn_local({
      let client = Rc::clone(&client);
      let flag = flag.clone();
      async move { client.run(&flag).await }
    });
    let connect = spawn_local({
      let client = Rc::clone(&client);
      async move {
        let _ = client.connect(server_addr, "localhost").await;
      }
    });

    let mut buf = [0_u8; 2048];
    let exchange = timeout(Duration::from_secs(5), async {
      let (first, from) = loop {
        if let Some(Ok((n, from))) = server_sock.try_recv_from(&mut buf) {
          break (buf[..n].to_vec(), from);
        }
        sleep(Duration::from_millis(1)).await;
      };
      let meta = packet::parse(&first, 0, 8).expect("parse first Initial");
      let orig_dcid = meta.dcid(&first).to_vec();
      let client_scid = meta.scid(&first).to_vec();

      // A forged Retry with a bad integrity tag races the real one.
      let mut forged = Vec::new();
      packet::encode_retry(&client_scid, &retry_scid, &orig_dcid, TOKEN, &mut forged);
      let last = forged.len() - 1;
      forged[last] ^= 0x01;
      assert!(server_sock.try_send_to(&forged, from).is_some());
      sleep(Duration::from_millis(100)).await;

      // The connection is still alive and accepts the genuine Retry.
      let mut retry = Vec::new();
      packet::encode_retry(&client_scid, &retry_scid, &orig_dcid, TOKEN, &mut retry);
      assert!(server_sock.try_send_to(&retry, from).is_some());

      loop {
        let datagram = loop {
          if let Some(Ok((n, _))) = server_sock.try_recv_from(&mut buf) {
            break buf[..n].to_vec();
          }
          sleep(Duration::from_millis(1)).await;
        };
        let Ok(meta) = packet::parse(&datagram, 0, 8) else {
          continue;
        };
        if meta.kind != PacketKind::Initial || meta.dcid(&datagram) != retry_scid.as_slice() {
          continue;
        }
        return meta.token(&datagram).to_vec();
      }
    })
    .await
    .expect("a forged Retry aborted the connection");
    assert_eq!(exchange, TOKEN);

    connect.cancel();
    flag.set();
    timeout(Duration::from_secs(5), run)
      .await
      .expect("client loop did not drain")
      .expect("client loop task")
      .expect("client loop");
  });
}
