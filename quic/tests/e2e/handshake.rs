//! Handshake coverage over loopback UDP: ALPN and echo, pinned cipher suites,
//! the anti-amplification budget, post-handshake crypto, a 1-RTT key update and
//! the discard of the Handshake keys once the handshake is confirmed.

use std::{
  cell::{Cell, RefCell},
  mem,
  net::SocketAddr,
  rc::Rc,
  time::Duration,
};

use hio_buf::LocalBufMut;
use hio_exec::{Either, select, sleep, spawn_local, timeout};
use hio_quic::{
  EndpointCfg,
  dcid::DCID_LEN,
  packet::{self, PacketKind},
};
use hio_signal::ShutdownFlag;
use hio_udp::UdpSock;
use rustls::CipherSuite;

use super::common::{
  ALPN, LOOPBACK_UDP, PlatDriver, Rig, Runtime, bind, roundtrip_echo, spawn_echo,
};

#[test]
fn handshake_alpn_and_echo() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    assert!(client_conn.is_established());
    assert!(server_conn.is_established());
    assert_eq!(client_conn.alpn_protocol().as_deref(), Some(ALPN));
    assert_eq!(server_conn.alpn_protocol().as_deref(), Some(ALPN));
    assert_eq!(
      client_conn.peer_addr(),
      Some(rig.server.local_addr().expect("server address"))
    );

    let echo = spawn_echo(server_conn);
    let echoed = roundtrip_echo(&client_conn, b"hello quic").await;
    assert_eq!(echoed, b"hello quic");
    timeout(Duration::from_secs(5), echo)
      .await
      .expect("echo timed out")
      .expect("echo task");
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

      let server = spawn_echo(server_conn);
      let echoed = roundtrip_echo(&client_conn, b"suite roundtrip").await;
      assert_eq!(echoed, b"suite roundtrip");
      timeout(Duration::from_secs(5), server)
        .await
        .expect("server timed out")
        .expect("server task");
      rig.shutdown().await;
    }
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
fn post_handshake_crypto_does_not_close_the_connection() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
    // The server's TLS stack queues NewSessionTicket messages after the
    // handshake; they arrive in 1-RTT CRYPTO frames and must not be rejected.
    sleep(Duration::from_millis(200)).await;
    let client_closed = client_conn.close_reason();
    assert!(
      client_closed.is_none(),
      "client closed after post-handshake crypto: {client_closed:?}"
    );
    let server_closed = server_conn.close_reason();
    assert!(
      server_closed.is_none(),
      "server closed after post-handshake crypto: {server_closed:?}"
    );

    let server = spawn_echo(server_conn);
    let echoed = roundtrip_echo(&client_conn, b"after ticket").await;
    assert_eq!(echoed, b"after ticket");
    timeout(Duration::from_secs(5), server)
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
    // Confirm the handshake and acknowledge the client's 1-RTT packet before
    // updating keys, leaving no 1-RTT packet in flight.
    let before = spawn_echo(server_conn.clone());
    assert_eq!(
      roundtrip_echo(&client_conn, b"before update").await,
      b"before update"
    );
    timeout(Duration::from_secs(5), before)
      .await
      .expect("before echo timed out")
      .expect("before echo task");
    client_conn.update_key_phase().expect("key update failed");

    let server = spawn_echo(server_conn.clone());
    let echoed = roundtrip_echo(&client_conn, b"after update").await;
    assert_eq!(echoed, b"after update");
    timeout(Duration::from_secs(5), server)
      .await
      .expect("server timed out")
      .expect("server task");
    assert!(
      client_conn.close_reason().is_none(),
      "client closed after the key update: {:?}",
      client_conn.close_reason()
    );
    assert!(
      server_conn.close_reason().is_none(),
      "server closed after the key update: {:?}",
      server_conn.close_reason()
    );
    rig.shutdown().await;
  });
}

/// What an observer saw on the wire during the handshake-key suite.
struct WireWatch {
  /// Set once the handshake is confirmed; later Handshake packets are counted.
  watch_post_confirm: Cell<bool>,
  /// Handshake datagrams seen on the wire after confirmation.
  post_confirm_hs: Cell<usize>,
  /// First client-to-server Handshake datagram captured during the handshake.
  c2s_hs: RefCell<Option<Vec<u8>>>,
  /// First server-to-client Handshake datagram captured during the handshake.
  s2c_hs: RefCell<Option<Vec<u8>>>,
}

impl WireWatch {
  /// Starts with counting disabled and no packet captured.
  fn new() -> Self {
    Self {
      watch_post_confirm: Cell::new(false),
      post_confirm_hs: Cell::new(0),
      c2s_hs: RefCell::new(None),
      s2c_hs: RefCell::new(None),
    }
  }

  /// Records one datagram travelling in the given direction.
  fn observe(&self, to_server: bool, data: &[u8]) {
    if !carries_handshake(data) {
      return;
    }
    if self.watch_post_confirm.get() {
      self.post_confirm_hs.set(self.post_confirm_hs.get() + 1);
      return;
    }
    let slot = if to_server {
      &self.c2s_hs
    } else {
      &self.s2c_hs
    };
    if slot.borrow().is_none() {
      *slot.borrow_mut() = Some(data.to_vec());
    }
  }

  /// Captured client-to-server Handshake datagram.
  fn captured_c2s(&self) -> Option<Vec<u8>> {
    self.c2s_hs.borrow().as_ref().cloned()
  }

  /// Captured server-to-client Handshake datagram.
  fn captured_s2c(&self) -> Option<Vec<u8>> {
    self.s2c_hs.borrow().as_ref().cloned()
  }
}

/// Whether any packet of a coalesced datagram is a Handshake packet.
fn carries_handshake(data: &[u8]) -> bool {
  let mut off = 0;
  while off < data.len() {
    let Ok(meta) = packet::parse(data, off, DCID_LEN) else {
      return false;
    };
    if meta.kind == PacketKind::Handshake {
      return true;
    }
    if meta.end <= off {
      return false;
    }
    off = meta.end;
  }
  false
}

/// Forwards client datagrams to the server, watching the client-to-server side.
async fn relay_to_server(
  front: Rc<UdpSock<PlatDriver>>,
  back: Rc<UdpSock<PlatDriver>>,
  server_addr: SocketAddr,
  stop: ShutdownFlag,
  watch: Rc<WireWatch>,
) {
  let mut rx = LocalBufMut::with_cap(LOOPBACK_UDP);
  loop {
    let (res, buf) = match select(front.recv_from(mem::take(&mut rx)), stop.wait()).await {
      Either::Left(pair) => pair,
      Either::Right(()) => return,
    };
    rx = buf;
    let Ok((n, _)) = res else {
      continue;
    };
    watch.observe(true, &rx[..n]);
    let _ = back.send_to(rx[..n].to_vec(), server_addr).await;
  }
}

/// Forwards server datagrams to the client, watching the server-to-client side.
async fn relay_to_client(
  front: Rc<UdpSock<PlatDriver>>,
  back: Rc<UdpSock<PlatDriver>>,
  client_addr: SocketAddr,
  stop: ShutdownFlag,
  watch: Rc<WireWatch>,
) {
  let mut rx = LocalBufMut::with_cap(LOOPBACK_UDP);
  loop {
    let (res, buf) = match select(back.recv_from(mem::take(&mut rx)), stop.wait()).await {
      Either::Left(pair) => pair,
      Either::Right(()) => return,
    };
    rx = buf;
    let Ok((n, _)) = res else {
      continue;
    };
    watch.observe(false, &rx[..n]);
    let _ = front.send_to(rx[..n].to_vec(), client_addr).await;
  }
}

#[test]
fn handshake_keys_are_discarded_after_confirmation() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let front = Rc::new(bind());
    let back = Rc::new(bind());
    let front_addr = front.local_addr().expect("front address");
    let rig = Rig::new(cfg.clone(), cfg, 1, Some(front_addr));
    let client_addr = rig.client.local_addr().expect("client address");
    let server_addr = rig.server_addr;
    let stop = ShutdownFlag::new();
    let watch = Rc::new(WireWatch::new());
    let c2s = spawn_local(relay_to_server(
      Rc::clone(&front),
      Rc::clone(&back),
      server_addr,
      stop.clone(),
      Rc::clone(&watch),
    ));
    let s2c = spawn_local(relay_to_client(
      Rc::clone(&front),
      Rc::clone(&back),
      client_addr,
      stop.clone(),
      Rc::clone(&watch),
    ));

    let (server_conn, client_conn) = rig.connect().await;
    let echo = spawn_echo(server_conn.clone());
    assert_eq!(roundtrip_echo(&client_conn, b"confirm").await, b"confirm");
    timeout(Duration::from_secs(5), echo)
      .await
      .expect("confirm echo timed out")
      .expect("confirm echo task");

    // The client has processed HANDSHAKE_DONE, so both sides have dropped the
    // Handshake keys. From here on no Handshake packet may reach the wire.
    watch.watch_post_confirm.set(true);
    let c2s_hs = watch
      .captured_c2s()
      .expect("client Handshake packet captured");
    let s2c_hs = watch
      .captured_s2c()
      .expect("server Handshake packet captured");
    let _ = back.send_to(c2s_hs, server_addr).await;
    let _ = front.send_to(s2c_hs, client_addr).await;

    let echo = spawn_echo(server_conn);
    assert_eq!(
      roundtrip_echo(&client_conn, b"after-replay").await,
      b"after-replay"
    );
    timeout(Duration::from_secs(5), echo)
      .await
      .expect("replay echo timed out")
      .expect("replay echo task");
    assert_eq!(
      watch.post_confirm_hs.get(),
      0,
      "a side emitted a Handshake packet after handshake confirmation"
    );

    rig.shutdown().await;
    stop.set();
    timeout(Duration::from_secs(2), c2s)
      .await
      .expect("relay did not stop")
      .expect("relay task");
    timeout(Duration::from_secs(2), s2c)
      .await
      .expect("relay did not stop")
      .expect("relay task");
  });
}
