//! Path coverage over loopback UDP: NAT rebinding, padded path frames, a
//! challenge that times out and stateless resets.

use std::{cell::Cell, mem, net::SocketAddr, rc::Rc, time::Duration};

use hio_buf::LocalBufMut;
use hio_exec::{Either, JoinHandle, select, sleep, spawn_local, timeout};
use hio_quic::{
  EndpointCfg, Error, conn::PATH_CHALLENGE_TIMEOUT, dcid::is_long_header,
  packet::MIN_INITIAL_DATAGRAM,
};
use hio_signal::ShutdownFlag;
use hio_sync::Notify;
use hio_udp::UdpSock;

use super::common::{
  LOOPBACK_UDP, PlatDriver, Rig, Runtime, bind, payload, roundtrip_echo, spawn_echo,
};

/// Whether `pkt` is a short-header datagram padded to the Initial minimum.
fn is_padded_short(pkt: &[u8]) -> bool {
  let Some(&first) = pkt.first() else {
    return false;
  };
  !is_long_header(first) && pkt.len() >= MIN_INITIAL_DATAGRAM
}

/// Sends one datagram and panics on a transport error.
async fn send_pkt(sock: &UdpSock<PlatDriver>, pkt: Vec<u8>, to: SocketAddr) {
  let (res, _) = sock.send_to(pkt, to).await;
  res.expect("send datagram");
}

/// Receives one datagram, returning its buffer, payload and source address.
async fn recv_pkt(
  sock: &UdpSock<PlatDriver>,
  rx: LocalBufMut,
) -> (LocalBufMut, Vec<u8>, SocketAddr) {
  let (res, buf) = sock.recv_from(rx).await;
  let (n, from) = res.expect("recv datagram");
  let pkt = buf[..n].to_vec();
  (buf, pkt, from)
}

/// Stops every relay task within the drain window.
async fn stop_relay_tasks(handles: Vec<JoinHandle<()>>) {
  for handle in handles {
    timeout(Duration::from_secs(2), handle)
      .await
      .expect("relay did not stop")
      .expect("relay task");
  }
}

/// NAT-rebind relay: `front` faces the client while `back_old` and `back_new`
/// face the server, so flipping `migrated` changes the client source address
/// the server observes.
struct Rebind {
  /// Client-facing socket.
  front: Rc<UdpSock<PlatDriver>>,
  /// Server-facing socket before the rebind.
  back_old: Rc<UdpSock<PlatDriver>>,
  /// Server-facing socket after the rebind, whose address is the new path.
  back_new: Rc<UdpSock<PlatDriver>>,
  /// Server address every client datagram is forwarded to.
  server_addr: SocketAddr,
  /// Client address learned from its first datagram.
  client_addr: Cell<Option<SocketAddr>>,
  /// Whether client datagrams now leave through `back_new`.
  migrated: Cell<bool>,
  /// Latch that ends every relay loop.
  stop: ShutdownFlag,
  /// Fires once a padded path packet leaves through `back_new`.
  notify: Rc<Notify>,
}

impl Rebind {
  /// Builds the relay state around already bound sockets.
  fn new(
    front: Rc<UdpSock<PlatDriver>>,
    back_old: Rc<UdpSock<PlatDriver>>,
    back_new: Rc<UdpSock<PlatDriver>>,
    server_addr: SocketAddr,
    notify: Rc<Notify>,
  ) -> Rc<Self> {
    Rc::new(Self {
      front,
      back_old,
      back_new,
      server_addr,
      client_addr: Cell::new(None),
      migrated: Cell::new(false),
      stop: ShutdownFlag::new(),
      notify,
    })
  }

  /// Forwards client datagrams to the server through the current back socket.
  async fn client_side(self: Rc<Self>) {
    let mut rx = LocalBufMut::with_cap(LOOPBACK_UDP);
    loop {
      let (res, buf) =
        match select(self.front.recv_from(mem::take(&mut rx)), self.stop.wait()).await {
          Either::Left(pair) => pair,
          Either::Right(()) => return,
        };
      rx = buf;
      let Ok((n, from)) = res else {
        continue;
      };
      self.client_addr.set(Some(from));
      let pkt = rx[..n].to_vec();
      if self.migrated.get() {
        if is_padded_short(&pkt) {
          self.notify.notify_one();
        }
        let _ = self.back_new.send_to(pkt, self.server_addr).await;
      } else {
        let _ = self.back_old.send_to(pkt, self.server_addr).await;
      }
    }
  }

  /// Forwards server datagrams arriving on the old path back to the client.
  async fn old_side(self: Rc<Self>) {
    let mut rx = LocalBufMut::with_cap(LOOPBACK_UDP);
    loop {
      let (res, buf) = match select(
        self.back_old.recv_from(mem::take(&mut rx)),
        self.stop.wait(),
      )
      .await
      {
        Either::Left(pair) => pair,
        Either::Right(()) => return,
      };
      rx = buf;
      let Ok((n, _)) = res else {
        continue;
      };
      if let Some(addr) = self.client_addr.get() {
        let _ = self.front.send_to(rx[..n].to_vec(), addr).await;
      }
    }
  }

  /// Forwards server datagrams arriving on the new path back to the client.
  async fn new_side(self: Rc<Self>) {
    let mut rx = LocalBufMut::with_cap(LOOPBACK_UDP);
    loop {
      let (res, buf) = match select(
        self.back_new.recv_from(mem::take(&mut rx)),
        self.stop.wait(),
      )
      .await
      {
        Either::Left(pair) => pair,
        Either::Right(()) => return,
      };
      rx = buf;
      let Ok((n, _)) = res else {
        continue;
      };
      if let Some(addr) = self.client_addr.get() {
        let _ = self.front.send_to(rx[..n].to_vec(), addr).await;
      }
    }
  }
}

#[test]
fn path_challenge_response_migrates_the_primary_path() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let front = Rc::new(bind());
    let front_addr = front.local_addr().expect("front address");
    let back_old = Rc::new(bind());
    let back_new = Rc::new(bind());
    let probe_addr = back_new.local_addr().expect("probe address");
    let rig = Rig::new(cfg.clone(), cfg, 1, Some(front_addr));
    let notify = Rc::new(Notify::new());
    let relay = Rebind::new(
      front,
      back_old,
      back_new,
      rig.server_addr,
      Rc::clone(&notify),
    );
    let client_side = spawn_local(Rc::clone(&relay).client_side());
    let old_side = spawn_local(Rc::clone(&relay).old_side());
    let new_side = spawn_local(Rc::clone(&relay).new_side());

    let (server_conn, client_conn) = rig.connect().await;
    relay.migrated.set(true);

    let echo1 = spawn_echo(server_conn.clone());
    assert_eq!(roundtrip_echo(&client_conn, b"migrate").await, b"migrate");
    timeout(Duration::from_secs(5), notify.notified())
      .await
      .expect("no padded path packet left through the new back socket");
    let echo2 = spawn_echo(server_conn.clone());
    assert_eq!(
      roundtrip_echo(&client_conn, b"on-new-path").await,
      b"on-new-path"
    );
    timeout(Duration::from_secs(5), echo1)
      .await
      .expect("echo1 timed out")
      .expect("echo1 task");
    timeout(Duration::from_secs(5), echo2)
      .await
      .expect("echo2 timed out")
      .expect("echo2 task");

    assert_eq!(server_conn.peer_addr(), Some(probe_addr));
    let stat = server_conn.stat().expect("server stat");
    assert!(
      stat.path_validated >= 1,
      "path_validated={}",
      stat.path_validated
    );

    rig.shutdown().await;
    relay.stop.set();
    stop_relay_tasks(vec![client_side, old_side, new_side]).await;
  });
}

/// NAT-rebind relay that hands client traffic to a second server-facing socket
/// which then carries both directions.
struct Migrate {
  /// Client-facing socket.
  front: Rc<UdpSock<PlatDriver>>,
  /// Server-facing socket before the migration.
  back: Rc<UdpSock<PlatDriver>>,
  /// Server-facing socket after the migration, used in both directions.
  relay: Rc<UdpSock<PlatDriver>>,
  /// Server address every client datagram is forwarded to.
  server_addr: SocketAddr,
  /// Client address learned from its first datagram.
  client_addr: Cell<Option<SocketAddr>>,
  /// Whether client traffic is routed through `relay`.
  migrated: Cell<bool>,
  /// Padded short-header datagrams forwarded from client to server.
  c2s_padded: Cell<usize>,
  /// Padded short-header datagrams forwarded from server to client.
  s2c_padded: Cell<usize>,
  /// Latch that ends every relay loop.
  stop: ShutdownFlag,
  /// Fires once both directions carried at least two padded packets.
  both_migrated: Rc<Notify>,
}

impl Migrate {
  /// Builds the relay state around already bound sockets.
  fn new(
    front: Rc<UdpSock<PlatDriver>>,
    back: Rc<UdpSock<PlatDriver>>,
    relay: Rc<UdpSock<PlatDriver>>,
    server_addr: SocketAddr,
    both_migrated: Rc<Notify>,
  ) -> Rc<Self> {
    Rc::new(Self {
      front,
      back,
      relay,
      server_addr,
      client_addr: Cell::new(None),
      migrated: Cell::new(false),
      c2s_padded: Cell::new(0),
      s2c_padded: Cell::new(0),
      stop: ShutdownFlag::new(),
      both_migrated,
    })
  }

  /// Counts one padded short-header datagram in the given direction.
  fn note_padded(&self, to_server: bool, pkt: &[u8]) {
    if !is_padded_short(pkt) {
      return;
    }
    if to_server {
      self.c2s_padded.set(self.c2s_padded.get() + 1);
    } else {
      self.s2c_padded.set(self.s2c_padded.get() + 1);
    }
    if self.c2s_padded.get() >= 2 && self.s2c_padded.get() >= 2 {
      self.both_migrated.notify_one();
    }
  }

  /// Forwards client datagrams to the server, switching to `relay` on migration.
  async fn client_side(self: Rc<Self>) {
    let mut rx = LocalBufMut::with_cap(LOOPBACK_UDP);
    loop {
      let (res, buf) =
        match select(self.front.recv_from(mem::take(&mut rx)), self.stop.wait()).await {
          Either::Left(pair) => pair,
          Either::Right(()) => return,
        };
      rx = buf;
      let Ok((n, from)) = res else {
        continue;
      };
      self.client_addr.set(Some(from));
      let pkt = rx[..n].to_vec();
      if self.migrated.get() {
        self.note_padded(true, &pkt);
        let _ = self.relay.send_to(pkt, self.server_addr).await;
      } else {
        let _ = self.back.send_to(pkt, self.server_addr).await;
      }
    }
  }

  /// Forwards server datagrams arriving on the old path back to the client.
  async fn back_side(self: Rc<Self>) {
    let mut rx = LocalBufMut::with_cap(LOOPBACK_UDP);
    loop {
      let (res, buf) = match select(self.back.recv_from(mem::take(&mut rx)), self.stop.wait()).await
      {
        Either::Left(pair) => pair,
        Either::Right(()) => return,
      };
      rx = buf;
      let Ok((n, _)) = res else {
        continue;
      };
      if let Some(addr) = self.client_addr.get() {
        let _ = self.front.send_to(rx[..n].to_vec(), addr).await;
      }
    }
  }

  /// Forwards datagrams arriving on the migrated socket in both directions.
  async fn relay_side(self: Rc<Self>) {
    let mut rx = LocalBufMut::with_cap(LOOPBACK_UDP);
    loop {
      let (res, buf) =
        match select(self.relay.recv_from(mem::take(&mut rx)), self.stop.wait()).await {
          Either::Left(pair) => pair,
          Either::Right(()) => return,
        };
      rx = buf;
      let Ok((n, from)) = res else {
        continue;
      };
      let pkt = rx[..n].to_vec();
      if from == self.server_addr {
        self.note_padded(false, &pkt);
        if let Some(addr) = self.client_addr.get() {
          let _ = self.relay.send_to(pkt, addr).await;
        }
      } else {
        self.client_addr.set(Some(from));
        self.note_padded(true, &pkt);
        let _ = self.relay.send_to(pkt, self.server_addr).await;
      }
    }
  }
}

#[test]
fn path_migration_keeps_negotiated_max_datagram() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg {
      max_udp: LOOPBACK_UDP,
      ..EndpointCfg::default().with_drain_ms(50)
    };
    let front = Rc::new(bind());
    let front_addr = front.local_addr().expect("front address");
    let back = Rc::new(bind());
    let relay2 = Rc::new(bind());
    let probe_addr = relay2.local_addr().expect("probe address");
    let rig = Rig::new(cfg.clone(), cfg, 1, Some(front_addr));
    let both_migrated = Rc::new(Notify::new());
    let relay = Migrate::new(
      front,
      back,
      relay2,
      rig.server_addr,
      Rc::clone(&both_migrated),
    );
    let client_side = spawn_local(Rc::clone(&relay).client_side());
    let back_side = spawn_local(Rc::clone(&relay).back_side());
    let relay_side = spawn_local(Rc::clone(&relay).relay_side());

    let (server_conn, client_conn) = rig.connect().await;
    relay.migrated.set(true);

    let trigger_echo = spawn_echo(server_conn.clone());
    assert_eq!(roundtrip_echo(&client_conn, b"trigger").await, b"trigger");
    timeout(Duration::from_secs(5), both_migrated.notified())
      .await
      .expect("both directions did not migrate");
    let check_echo = spawn_echo(server_conn.clone());
    assert_eq!(roundtrip_echo(&client_conn, b"check").await, b"check");
    timeout(Duration::from_secs(5), trigger_echo)
      .await
      .expect("trigger echo timed out")
      .expect("trigger echo task");
    timeout(Duration::from_secs(5), check_echo)
      .await
      .expect("check echo timed out")
      .expect("check echo task");

    let data = payload(9, 512 * 1024);
    let drain_conn = server_conn.clone();
    let drain = spawn_local(async move {
      let stream = drain_conn.accept_bidi().await.expect("accept bidi");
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
    });
    let stream = client_conn.open_bidi().await.expect("open bidi");
    stream.send(&data).await.expect("client send");
    stream.finish().expect("client finish");
    let got = timeout(Duration::from_secs(20), drain)
      .await
      .expect("migrated transfer timed out")
      .expect("drain task");
    assert_eq!(got, data);

    assert_eq!(client_conn.peer_addr(), Some(probe_addr));
    assert_eq!(server_conn.peer_addr(), Some(probe_addr));
    let stat = client_conn.stat().expect("client stat");
    assert!(
      stat.sent_byte > stat.datagram_sent * 1500,
      "sent {} bytes in {} datagrams: migrated path must keep jumbo datagrams",
      stat.sent_byte,
      stat.datagram_sent
    );

    rig.shutdown().await;
    relay.stop.set();
    stop_relay_tasks(vec![client_side, back_side, relay_side]).await;
  });
}

/// Relay that keeps forwarding both directions and can send one client
/// datagram to the server from the probe socket.
struct ProbeRelay {
  /// Client-facing socket.
  front: Rc<UdpSock<PlatDriver>>,
  /// Server-facing socket.
  back: Rc<UdpSock<PlatDriver>>,
  /// Probe socket whose address is the unvalidated path.
  probe: Rc<UdpSock<PlatDriver>>,
  /// Server address every client datagram is forwarded to.
  server_addr: SocketAddr,
  /// Client address learned from its first datagram.
  client_addr: Cell<Option<SocketAddr>>,
  /// Whether the next client datagram leaves from `probe`.
  probe_next: Cell<bool>,
  /// Latch that ends every relay loop.
  stop: ShutdownFlag,
}

impl ProbeRelay {
  /// Builds the relay state around already bound sockets.
  fn new(
    front: Rc<UdpSock<PlatDriver>>,
    back: Rc<UdpSock<PlatDriver>>,
    probe: Rc<UdpSock<PlatDriver>>,
    server_addr: SocketAddr,
  ) -> Rc<Self> {
    Rc::new(Self {
      front,
      back,
      probe,
      server_addr,
      client_addr: Cell::new(None),
      probe_next: Cell::new(false),
      stop: ShutdownFlag::new(),
    })
  }

  /// Forwards client datagrams, sending the armed one from `probe`.
  async fn client_side(self: Rc<Self>) {
    let mut rx = LocalBufMut::with_cap(LOOPBACK_UDP);
    loop {
      let (res, buf) =
        match select(self.front.recv_from(mem::take(&mut rx)), self.stop.wait()).await {
          Either::Left(pair) => pair,
          Either::Right(()) => return,
        };
      rx = buf;
      let Ok((n, from)) = res else {
        continue;
      };
      self.client_addr.set(Some(from));
      let pkt = rx[..n].to_vec();
      if self.probe_next.replace(false) {
        let _ = self.probe.send_to(pkt, self.server_addr).await;
      } else {
        let _ = self.back.send_to(pkt, self.server_addr).await;
      }
    }
  }

  /// Forwards server datagrams arriving on the old path back to the client.
  async fn server_side(self: Rc<Self>) {
    let mut rx = LocalBufMut::with_cap(LOOPBACK_UDP);
    loop {
      let (res, buf) = match select(self.back.recv_from(mem::take(&mut rx)), self.stop.wait()).await
      {
        Either::Left(pair) => pair,
        Either::Right(()) => return,
      };
      rx = buf;
      let Ok((n, _)) = res else {
        continue;
      };
      if let Some(addr) = self.client_addr.get() {
        let _ = self.front.send_to(rx[..n].to_vec(), addr).await;
      }
    }
  }
}

#[test]
fn path_challenge_is_padded_and_times_out() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let front = Rc::new(bind());
    let front_addr = front.local_addr().expect("front address");
    let back = Rc::new(bind());
    let probe = Rc::new(bind());
    let probe_addr = probe.local_addr().expect("probe address");
    let rig = Rig::new(cfg.clone(), cfg, 1, Some(front_addr));
    let client_addr = rig.client.local_addr().expect("client address");
    let relay = ProbeRelay::new(front, back, Rc::clone(&probe), rig.server_addr);
    let client_side = spawn_local(Rc::clone(&relay).client_side());
    let server_side = spawn_local(Rc::clone(&relay).server_side());

    let (server_conn, client_conn) = rig.connect().await;
    relay.probe_next.set(true);
    let probe_echo = spawn_echo(server_conn.clone());
    let stream = client_conn.open_bidi().await.expect("open bidi");
    stream.send(b"probe").await.expect("client send");
    stream.finish().expect("client finish");

    // The server answers the new path with a padded challenge.
    let rx = LocalBufMut::with_cap(2048);
    let (rx, challenge, _) = timeout(Duration::from_secs(3), recv_pkt(&probe, rx))
      .await
      .expect("server did not challenge the new path");
    assert_eq!(
      challenge.len(),
      MIN_INITIAL_DATAGRAM,
      "PATH_CHALLENGE must be padded"
    );

    // The client answers from the new path with a padded response and starts
    // its own challenge; neither is forwarded to the server yet.
    send_pkt(&probe, challenge, client_addr).await;
    let (rx, response, from) = timeout(Duration::from_secs(3), recv_pkt(&probe, rx))
      .await
      .expect("no client PATH_RESPONSE");
    assert_eq!(from, client_addr);
    assert_eq!(
      response.len(),
      MIN_INITIAL_DATAGRAM,
      "PATH_RESPONSE must be padded"
    );
    let (_, client_challenge, from) = timeout(Duration::from_secs(3), recv_pkt(&probe, rx))
      .await
      .expect("no client PATH_CHALLENGE");
    assert_eq!(from, client_addr);
    assert_eq!(
      client_challenge.len(),
      MIN_INITIAL_DATAGRAM,
      "PATH_CHALLENGE must be padded"
    );

    // Hold both responses past the challenge timeout, then release them: the
    // server has already abandoned the challenge, so the path never validates.
    sleep(PATH_CHALLENGE_TIMEOUT + Duration::from_millis(250)).await;
    send_pkt(&probe, response, rig.server_addr).await;
    send_pkt(&probe, client_challenge, rig.server_addr).await;

    // Drain the probe stream so server stream 0 is fully consumed before the
    // next echo opens a fresh stream.
    let mut probe_buf = vec![0_u8; 16 * 1024];
    let mut probe_got = Vec::new();
    loop {
      let n = stream.recv(&mut probe_buf).await.expect("probe recv");
      if n == 0 {
        break;
      }
      probe_got.extend_from_slice(&probe_buf[..n]);
    }
    assert_eq!(probe_got, b"probe");
    timeout(Duration::from_secs(5), probe_echo)
      .await
      .expect("probe echo timed out")
      .expect("probe echo task");

    let echo = spawn_echo(server_conn.clone());
    assert_eq!(
      roundtrip_echo(&client_conn, b"still-open").await,
      b"still-open"
    );
    timeout(Duration::from_secs(5), echo)
      .await
      .expect("echo timed out")
      .expect("echo task");

    let stat = server_conn.stat().expect("server stat");
    assert_eq!(stat.path_validated, 0);
    assert_ne!(server_conn.peer_addr(), Some(probe_addr));
    assert!(!server_conn.is_closed());

    rig.shutdown().await;
    relay.stop.set();
    stop_relay_tasks(vec![client_side, server_side]).await;
  });
}

/// Builds an unknown short-header datagram addressed to `dcid`.
fn unknown_short(dcid: &[u8; 8]) -> Vec<u8> {
  let mut pkt = Vec::with_capacity(25);
  pkt.push(0x40_u8);
  pkt.extend_from_slice(dcid);
  pkt.extend_from_slice(&[0xaa_u8; 16]);
  pkt
}

#[test]
fn stateless_reset_is_generated_and_detected() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg::default().with_drain_ms(50);
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let probe = bind();
    let mut rx = LocalBufMut::with_cap(64);

    let dcid_a = [0x71_u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let pkt_a = unknown_short(&dcid_a);
    let mut token_li = Vec::new();
    for _ in 0..2 {
      send_pkt(&probe, pkt_a.clone(), rig.server_addr).await;
      let (buf, reply, _) = timeout(Duration::from_secs(3), recv_pkt(&probe, rx))
        .await
        .expect("no stateless reset");
      rx = buf;
      assert!(reply.len() >= 21, "short reset: {}", reply.len());
      assert_eq!(reply[0] & 0x80, 0);
      token_li.push(reply[reply.len() - 16..].to_vec());
    }
    assert_eq!(
      token_li[0], token_li[1],
      "the same DCID must keep the same reset token"
    );

    let dcid_b = [0x12_u8, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89];
    send_pkt(&probe, unknown_short(&dcid_b), rig.server_addr).await;
    let (_, reply_b, _) = timeout(Duration::from_secs(3), recv_pkt(&probe, rx))
      .await
      .expect("no stateless reset for the second DCID");
    assert!(reply_b.len() >= 21);
    assert_eq!(reply_b[0] & 0x80, 0);
    assert_ne!(
      &reply_b[reply_b.len() - 16..],
      token_li[0].as_slice(),
      "a different DCID must yield a different reset token"
    );

    // A client recognises a reset addressed to an unknown connection ID when
    // the trailing token matches the peer's transport parameter.
    let (_server_conn, client_conn) = rig.connect().await;
    let token = client_conn.reset_token().expect("peer reset token");
    let client_addr = rig.client.local_addr().expect("client address");
    let mut forged = Vec::with_capacity(29);
    forged.push(0x40_u8);
    forged.extend_from_slice(&[0x99_u8; 8]);
    forged.extend_from_slice(&[0x11_u8; 4]);
    forged.extend_from_slice(&token);
    send_pkt(&probe, forged, client_addr).await;

    let res = timeout(Duration::from_secs(3), client_conn.accept_bidi())
      .await
      .expect("forged reset did not wake accept_bidi");
    assert!(matches!(res, Err(Error::Closed)));
    let reason = client_conn.close_reason().expect("close reason");
    assert!(
      matches!(reason, (false, 0x48, _)),
      "unexpected close reason: {reason:?}"
    );

    rig.shutdown().await;
  });
}
