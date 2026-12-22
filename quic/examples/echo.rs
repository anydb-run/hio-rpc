//! Starts a QUIC echo server on the current core.

use std::{cell::RefCell, future::Future, net::SocketAddr, rc::Rc, sync};

use hio_exec::{Executor, spawn_local};
#[cfg(target_os = "linux")]
use hio_linux::{LinuxDriver as PlatDriver, LinuxWake as PlatWake};
#[cfg(target_os = "macos")]
use hio_mac::{MacDriver as PlatDriver, MacWake as PlatWake};
use hio_net::NetCore;
use hio_quic::{Endpoint, EndpointCfg, ServerCfg, crypto::provider};
use hio_quic_dcid::DcidRoute;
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
  ServerConfig,
  pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC configuration is shared through Arc"
)]
use sync::Arc;

/// Loopback address the example listens on.
const LISTEN: &str = "127.0.0.1:4433";

#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC configuration is shared through Arc"
)]
fn main() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async {
    let cert_der = CertificateDer::from(hio_fixture::LOCALHOST_CERT_DER);
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(hio_fixture::KEY_DER));
    let mut tls = ServerConfig::builder_with_provider(Arc::new(provider()))
      .with_safe_default_protocol_versions()
      .expect("safe protocol versions")
      .with_no_client_auth()
      .with_single_cert(vec![cert_der], key)
      .expect("server TLS configuration");
    tls.alpn_protocols = vec![b"h3".to_vec()];

    let addr: SocketAddr = LISTEN.parse().expect("listen address");
    let sock = UdpSock::bind(current_net_core(), addr).expect("bind UDP socket");
    let endpoint = Rc::new(
      Endpoint::server(
        sock,
        ServerCfg {
          cfg: EndpointCfg::default().with_identity(DcidRoute::new(0, 0)),
          tls: Arc::new(tls),
        },
      )
      .expect("server endpoint"),
    );
    let flag = ShutdownFlag::new();
    spawn_local({
      let endpoint = Rc::clone(&endpoint);
      async move {
        let _ = endpoint.run(&flag).await;
      }
    });

    // Accept connections forever and echo every bidirectional stream.
    loop {
      let conn = endpoint.accept().await.expect("accept");
      spawn_local(async move {
        while let Ok(stream) = conn.accept_bidi().await {
          spawn_local(async move {
            let mut buf = vec![0_u8; 16 * 1024];
            loop {
              let Ok(cnt) = stream.recv(&mut buf).await else {
                break;
              };
              if cnt == 0 {
                break;
              }
              if stream.send(&buf[..cnt]).await.is_err() {
                break;
              }
            }
            let _ = stream.finish();
          });
        }
      });
    }
  });
}
