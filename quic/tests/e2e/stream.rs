//! Stream coverage over loopback UDP: flow control and backpressure, stream
//! grants, reset and stop-sending propagation, jumbo datagrams and a lossy,
//! reordering proxy between the two endpoints.

use std::{
  cell::{Cell, RefCell},
  mem,
  net::SocketAddr,
  rc::Rc,
  time::Duration,
};

use hio_buf::LocalBufMut;
use hio_exec::{Either, join, select, sleep, spawn_local, timeout};
use hio_quic::{ClientCfg, Endpoint, EndpointCfg, Error, ServerCfg};
use hio_signal::ShutdownFlag;
use hio_sync::Notify;
use hio_udp::UdpSock;

use super::common::{
  BIDI_CNT, BIDI_LEN, CONN_WINDOW, LOOPBACK_UDP, PlatDriver, Rig, Runtime, SERVER_NAME,
  STREAM_WINDOW, UNI_CNT, UNI_LEN, assert_payload, bind, drain_uni, echo_stream, payload,
  spawn_echo, tls_pair,
};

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
            client_conn.close_reason(),
            server_conn.close_reason()
          ),
        }
      }
      let (bidi, uni) = join(bidi_task, uni_task).await;
      bidi.expect("server bidi task");
      uni.expect("server uni task");
    };
    if timeout(Duration::from_secs(40), body).await.is_err() {
      panic!(
        "multi-stream timed out: server={} client={}",
        rig.server_addr, rig.connect_addr
      );
    }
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
    let server_task = spawn_echo(server_conn);
    let stream = client_conn.open_bidi().await.expect("open bidi");
    let data = payload(3, 300 * 1024);
    stream.send(&data).await.expect("send");
    stream.finish().expect("finish");
    let mut buf = vec![0_u8; 16 * 1024];
    let mut echoed = Vec::with_capacity(data.len());
    loop {
      let n = match timeout(Duration::from_secs(20), stream.recv(&mut buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(err)) => panic!("recv {err:?} close={:?}", client_conn.close_reason()),
        Err(_) => panic!("recv timed out; client={:?}", client_conn.close_reason()),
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
      // The stream only reaches the peer once a frame names it, so the client
      // sends an opening byte before it waits for the stop signal.
      let n = stop_stream.recv(&mut buf).await.expect("stop stream recv");
      assert_eq!(&buf[..n], b"init");
      stop_stream.stop_sending(7).expect("stop sending");
    });

    let reset_stream = client_conn.open_bidi().await.expect("open reset");
    reset_stream.send(b"discard me").await.expect("send");
    reset_stream.reset(42).expect("reset");
    let stop_stream = client_conn.open_bidi().await.expect("open stop");
    stop_stream.send(b"init").await.expect("open on the wire");
    let res = timeout(Duration::from_secs(3), stop_stream.stopped()).await;
    assert!(
      matches!(res, Ok(Ok(7))),
      "STOP_SENDING did not reach the sender: {res:?}"
    );
    assert!(matches!(
      stop_stream.send(b"more").await,
      Err(Error::StreamStop(7))
    ));

    timeout(Duration::from_secs(3), server_task)
      .await
      .expect("server task timed out")
      .expect("server task");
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
    let got_notify = Rc::new(Notify::new());
    let server_notify = Rc::clone(&got_notify);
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
        server_notify.notify_one();
      }
      all
    });
    let stream = client_conn.open_bidi().await.expect("open bidi");
    stream.send(b"streaming body").await.expect("send");
    timeout(Duration::from_secs(3), got_notify.notified())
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

/// Both directions of the lossy proxy over one pair of datagram sockets.
struct Lossy {
  /// Socket the client sends to and the proxy replies from.
  front: Rc<UdpSock<PlatDriver>>,
  /// Socket the proxy forwards client datagrams to the server from.
  back: Rc<UdpSock<PlatDriver>>,
  /// Server address every client datagram is forwarded to.
  server_addr: SocketAddr,
  /// Client address learned from the first client datagram.
  client_addr: Cell<Option<SocketAddr>>,
  /// Latch that ends every receive loop and every delayed send.
  stop: ShutdownFlag,
  /// Drop and hold decisions of both directions.
  rng: RefCell<Rng>,
}

impl Lossy {
  /// Drops one packet in six and holds a few of the rest.
  fn decision(&self) -> Option<Duration> {
    let mut rng = self.rng.borrow_mut();
    if rng.drop_pkt() {
      return None;
    }
    Some(rng.hold())
  }

  /// Sends `pkt` to `target`, holding it for `hold` when it reorders.
  async fn forward(
    &self,
    tx: Rc<UdpSock<PlatDriver>>,
    pkt: Vec<u8>,
    target: SocketAddr,
    hold: Duration,
  ) {
    if hold.is_zero() {
      let _ = tx.send_to(pkt, target).await;
      return;
    }
    // A held packet leaves from its own task so this receive loop keeps
    // draining the socket while the delay runs.
    let stop = self.stop.clone();
    spawn_local(async move {
      if matches!(select(sleep(hold), stop.wait()).await, Either::Right(())) {
        return;
      }
      let _ = tx.send_to(pkt, target).await;
    });
  }

  /// Relays client datagrams to the server.
  async fn to_server(self: Rc<Self>) {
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
      let Some(hold) = self.decision() else {
        continue;
      };
      let pkt = rx[..n].to_vec();
      self
        .forward(Rc::clone(&self.back), pkt, self.server_addr, hold)
        .await;
    }
  }

  /// Relays server datagrams to the client address learned from the client.
  async fn to_client(self: Rc<Self>) {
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
      let Some(client_addr) = self.client_addr.get() else {
        continue;
      };
      let Some(hold) = self.decision() else {
        continue;
      };
      let pkt = rx[..n].to_vec();
      self
        .forward(Rc::clone(&self.front), pkt, client_addr, hold)
        .await;
    }
  }
}

/// Forwards datagrams between a client and a server, dropping and reordering.
async fn lossy_proxy(
  front: Rc<UdpSock<PlatDriver>>,
  back: Rc<UdpSock<PlatDriver>>,
  server_addr: SocketAddr,
  stop: ShutdownFlag,
) {
  let proxy = Rc::new(Lossy {
    front,
    back,
    server_addr,
    client_addr: Cell::new(None),
    stop: stop.clone(),
    rng: RefCell::new(Rng {
      state: 0x9e37_79b9_7f4a_7c15,
    }),
  });
  let c2s = spawn_local(Rc::clone(&proxy).to_server());
  let s2c = spawn_local(proxy.to_client());
  let (c2s, s2c) = join(c2s, s2c).await;
  c2s.expect("client-to-server proxy task");
  s2c.expect("server-to-client proxy task");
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
    let front = Rc::new(bind());
    let front_addr = front.local_addr().expect("front address");
    let back = Rc::new(bind());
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

    let server_task = spawn_echo(server_conn);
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
          "lossy recv timed out; client={:?}",
          client_conn.close_reason()
        ),
      };
      let n = match res {
        Ok(n) => n,
        Err(err) => panic!("lossy recv {err:?} close={:?}", client_conn.close_reason()),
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
fn max_udp_transfers_large_payload() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let cfg = EndpointCfg {
      max_udp: LOOPBACK_UDP,
      ..EndpointCfg::default().with_drain_ms(50)
    };
    let rig = Rig::new(cfg.clone(), cfg, 1, None);
    let (server_conn, client_conn) = rig.connect().await;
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
    // Without the debug line the negotiated datagram size shows up on the wire:
    // a payload this size fits only if the datagrams are far larger than the
    // 1200-byte minimum.
    let stat = client_conn.stat().expect("client stat");
    assert!(stat.datagram_sent > 0, "the client sent no datagram");
    assert!(
      stat.sent_byte > stat.datagram_sent * 1500,
      "sent {} bytes in {} datagrams: jumbo datagrams must average above 1500 bytes",
      stat.sent_byte,
      stat.datagram_sent
    );
    rig.shutdown().await;
  });
}

#[test]
fn invalid_max_udp_is_rejected_at_construction() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    for max_udp in [16_384, 1_000] {
      let cfg = EndpointCfg {
        max_udp,
        ..EndpointCfg::default()
      };
      let (client_tls, server_tls) = tls_pair(1, None);
      let Err(err) = Endpoint::server(
        bind(),
        ServerCfg {
          cfg: cfg.clone(),
          tls: server_tls.into(),
        },
      ) else {
        panic!("max_udp outside 1200..=16383 must fail");
      };
      assert!(matches!(err, Error::Config(_)), "{err:?}");
      let Err(err) = Endpoint::client(
        bind(),
        ClientCfg {
          cfg,
          tls: client_tls.into(),
        },
      ) else {
        panic!("max_udp outside 1200..=16383 must fail");
      };
      assert!(matches!(err, Error::Config(_)), "{err:?}");
    }
  });
}
