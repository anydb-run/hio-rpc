//! H10 integration tests for `PlainEndpointSet` dual-stack binding, telemetry, and drain.

use std::{
  cell::{Cell, RefCell},
  future::Future,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
  rc::Rc,
  time::Duration,
};

use hio_exec::{Executor, select, sleep, spawn_local, timeout, yield_now};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
use hio_quic_plain::{
  CcMode, DcidRoute, Error, PlainCfg, PlainEndpoint, PlainEndpointSet, PlainMode,
};
use hio_trait::{
  BufResult, Cap, Domain, DriverCfg, ErrorKind, IoBuf, IoBufMut, IoDriver, IoError, IoResult,
  NetDriver, SockCfg, SockType, UdpBatch, UdpBatchMut, UdpDriver, UdpPktMeta,
};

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

#[test]
fn plain_endpoint_set_dual_stack_accept_telemetry_and_drain() {
  run(async {
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);
    let set = PlainEndpointSet::bind_all(
      current_net_core(),
      &[v4, v6],
      PlainCfg::new(DcidRoute::new(0, 0))
        .with_mode(PlainMode::Crc32c)
        .with_cc_mode(CcMode::WanHighspeed),
    )
    .expect("bind dual-stack endpoint set");
    let addrs = set.local_addr_li().expect("local_addr_li");
    assert_eq!(addrs.len(), 2);
    assert!(addrs[0].is_ipv4());
    assert!(addrs[1].is_ipv6());

    let set = Rc::new(set);
    let srv_set = Rc::clone(&set);
    let srv_task = spawn_local(async move {
      let mut served = 0_u32;
      while let Ok(conn) = srv_set.accept().await {
        served += 1;
        spawn_local(async move {
          while let Ok(mut st) = conn.accept_bidi().await {
            let data = st.read_to_end().await.unwrap();
            st.send_and_finish(&data).await.unwrap();
          }
        });
      }
      assert_eq!(served, 2);
    });

    let cli_v4 = PlainEndpoint::bind(
      current_net_core(),
      v4,
      PlainCfg::new(DcidRoute::new(0, 1)).with_cc_mode(CcMode::IntraDcCubic),
    )
    .unwrap();
    let conn4 = cli_v4.connect(addrs[0]).await.unwrap();
    let mut st4 = conn4.open_bidi().unwrap();
    st4.send_and_finish(b"hello-v4").await.unwrap();
    assert_eq!(st4.read_to_end().await.unwrap(), b"hello-v4");
    let tel4 = conn4.telemetry();
    assert!(tel4.srtt_us > 0);
    assert!(tel4.cwnd_avail > 0);

    let cli_v6 = PlainEndpoint::bind(
      current_net_core(),
      v6,
      PlainCfg::new(DcidRoute::new(0, 2)).with_cc_mode(CcMode::BulkSmooth),
    )
    .unwrap();
    let conn6 = cli_v6.connect(addrs[1]).await.unwrap();
    let mut st6 = conn6.open_bidi().unwrap();
    st6.send_and_finish(b"hello-v6").await.unwrap();
    assert_eq!(st6.read_to_end().await.unwrap(), b"hello-v6");
    let tel6 = conn6.telemetry();
    assert!(tel6.srtt_us > 0);

    conn4.close().await;
    conn6.close().await;
    set.begin_drain();
    assert!(set.is_draining());
    timeout(Duration::from_secs(2), srv_task)
      .await
      .expect("srv_task drain exit")
      .unwrap();
  });
}

#[test]
fn plain_endpoint_set_bounds_accept_queue_and_resumes_cleanly() {
  run(async {
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let set = PlainEndpointSet::bind_all_with_cap(
      current_net_core(),
      &[v4],
      PlainCfg::new(DcidRoute::new(0, 0)),
      2,
    )
    .expect("bind bounded set");
    let srv_addr = set.local_addr_li().expect("local_addr_li")[0];

    let cli =
      PlainEndpoint::bind(current_net_core(), v4, PlainCfg::new(DcidRoute::new(0, 1))).unwrap();

    // Connect 6 clients concurrently before calling `set.accept()`.
    let mut conns = Vec::with_capacity(6);
    for idx in 0..6_u8 {
      let c = cli.connect(srv_addr).await.expect("connect");
      let mut st = c.open_bidi().expect("open bidi");
      st.send_and_finish(&[idx; 16]).await.expect("send");
      conns.push((c, st, idx));
    }

    // Let endpoint set acceptor tasks run: queue must stay strictly <= cap (2).
    for _ in 0..5 {
      yield_now().await;
      assert!(
        set.pending_accept_len() <= 2,
        "accept_q exceeded bounded cap 2: {}",
        set.pending_accept_len()
      );
    }
    assert_eq!(set.pending_accept_len(), 2);

    // Resume consuming: all 6 accepted connections and streams drain intact.
    for _ in 0..6 {
      let srv_conn = timeout(Duration::from_secs(2), set.accept())
        .await
        .expect("accept timeout")
        .expect("accept conn");
      let mut srv_st = srv_conn.accept_bidi().await.expect("accept bidi");
      let data = srv_st.read_to_end().await.expect("read");
      srv_st.send_and_finish(&data).await.expect("echo");
    }
    assert_eq!(set.pending_accept_len(), 0);

    for (c, mut st, idx) in conns {
      assert_eq!(st.read_to_end().await.expect("reply"), vec![idx; 16]);
      c.close().await;
    }

    set.begin_drain();
    assert!(matches!(set.accept().await, Err(Error::Draining)));
  });
}

struct FaultSetDriver {
  inner: Rc<PlatDriver>,
  target_addr: RefCell<Option<SocketAddr>>,
  inject_left: Cell<u32>,
}

impl FaultSetDriver {
  fn new(inner: Rc<PlatDriver>) -> Self {
    Self {
      inner,
      target_addr: RefCell::new(None),
      inject_left: Cell::new(0),
    }
  }

  fn arm(&self, addr: SocketAddr, cnt: u32) {
    *self.target_addr.borrow_mut() = Some(addr);
    self.inject_left.set(cnt);
  }

  fn should_inject(&self, sock: &<PlatDriver as NetDriver>::Sock) -> bool {
    let left = self.inject_left.get();
    if left == 0 {
      return false;
    }
    let Some(target) = *self.target_addr.borrow() else {
      return false;
    };
    if self.inner.udp_local_addr(sock).ok() != Some(target) {
      return false;
    }
    self.inject_left.set(left - 1);
    true
  }
}

impl IoDriver for FaultSetDriver {
  type Wake = <PlatDriver as IoDriver>::Wake;
  const CAP: Cap = <PlatDriver as IoDriver>::CAP;

  fn cap(&self) -> Cap {
    self.inner.cap()
  }

  fn flush_submit(&self) -> IoResult<usize> {
    self.inner.flush_submit()
  }

  fn submit_wait(&self, timeout: Option<Duration>) -> IoResult<usize> {
    self.inner.submit_wait(timeout)
  }

  fn reclaim_idle(&self) {
    self.inner.reclaim_idle();
  }

  fn has_dirty_reclaim(&self) -> bool {
    self.inner.has_dirty_reclaim()
  }

  fn raw_poll_handle(&self) -> Option<usize> {
    self.inner.raw_poll_handle()
  }

  fn local_wake(&self) -> Self::Wake {
    self.inner.local_wake()
  }
}

impl NetDriver for FaultSetDriver {
  type UnboundSock = <PlatDriver as NetDriver>::UnboundSock;
  type Sock = <PlatDriver as NetDriver>::Sock;
  type BufPool = <PlatDriver as NetDriver>::BufPool;
  type ManagedBuf = <PlatDriver as NetDriver>::ManagedBuf;

  fn sock_open(&self, domain: Domain, ty: SockType, cfg: &SockCfg) -> IoResult<Self::UnboundSock> {
    self.inner.sock_open(domain, ty, cfg)
  }

  fn sock_adopt(&self, unbound: Self::UnboundSock) -> IoResult<Self::Sock> {
    self.inner.sock_adopt(unbound)
  }

  fn buf_pool_new(&self, buf_cap: u16, buf_len: u32) -> IoResult<Self::BufPool> {
    self.inner.buf_pool_new(buf_cap, buf_len)
  }

  fn buf_acquire(&self, pool: &Self::BufPool) -> IoResult<Self::ManagedBuf> {
    self.inner.buf_acquire(pool)
  }

  fn sock_close<'a>(&'a self, sock: Self::Sock) -> impl Future<Output = IoResult<()>> + use<'a> {
    self.inner.sock_close(sock)
  }

  fn sock_drop(&self, sock: Self::Sock) {
    self.inner.sock_drop(sock);
  }
}

impl UdpDriver for FaultSetDriver {
  fn udp_bind(&self, sock: &Self::Sock, addr: SocketAddr) -> IoResult<()> {
    self.inner.udp_bind(sock, addr)
  }

  fn udp_connect(&self, sock: &Self::Sock, addr: SocketAddr) -> IoResult<()> {
    self.inner.udp_connect(sock, addr)
  }

  fn udp_local_addr(&self, sock: &Self::Sock) -> IoResult<SocketAddr> {
    self.inner.udp_local_addr(sock)
  }

  fn set_gro(&self, sock: &Self::Sock, enabled: bool) -> IoResult<()> {
    self.inner.set_gro(sock, enabled)
  }

  fn gso_max_seg(&self, sock: &Self::Sock) -> u16 {
    self.inner.gso_max_seg(sock)
  }

  fn set_tos_ecn(&self, sock: &Self::Sock, tos: u8) -> IoResult<()> {
    self.inner.set_tos_ecn(sock, tos)
  }

  fn udp_recv_from<'a, B: IoBufMut>(
    &'a self,
    sock: &'a Self::Sock,
    buf: B,
  ) -> impl Future<Output = BufResult<(usize, SocketAddr), B>> + use<'a, B> {
    self.inner.udp_recv_from(sock, buf)
  }

  fn udp_recv_connected<'a, B: IoBufMut>(
    &'a self,
    sock: &'a Self::Sock,
    buf: B,
  ) -> impl Future<Output = BufResult<usize, B>> + use<'a, B> {
    self.inner.udp_recv_connected(sock, buf)
  }

  fn udp_send_to<'a, B: IoBuf>(
    &'a self,
    sock: &'a Self::Sock,
    buf: B,
    addr: SocketAddr,
  ) -> impl Future<Output = BufResult<usize, B>> + use<'a, B> {
    self.inner.udp_send_to(sock, buf, addr)
  }

  fn udp_recv_batch<'a, B: UdpBatchMut>(
    &'a self,
    sock: &'a Self::Sock,
    batch: B,
  ) -> impl Future<Output = BufResult<usize, B>> + use<'a, B> {
    let inject = self.should_inject(sock);
    async move {
      if inject {
        return (Err(IoError::new(ErrorKind::BrokenPipe)), batch);
      }
      self.inner.udp_recv_batch(sock, batch).await
    }
  }

  fn udp_send_batch<'a, B: UdpBatch>(
    &'a self,
    sock: &'a Self::Sock,
    batch: B,
  ) -> impl Future<Output = BufResult<usize, B>> + use<'a, B> {
    self.inner.udp_send_batch(sock, batch)
  }

  fn udp_send_gso<'a, B: IoBuf>(
    &'a self,
    sock: &'a Self::Sock,
    buf: B,
    addr: SocketAddr,
    seg_size: u16,
  ) -> impl Future<Output = BufResult<usize, B>> + use<'a, B> {
    self.inner.udp_send_gso(sock, buf, addr, seg_size)
  }

  fn try_recv_from(
    &self,
    sock: &Self::Sock,
    buf: &mut [u8],
  ) -> Option<IoResult<(usize, SocketAddr)>> {
    self.inner.try_recv_from(sock, buf)
  }

  fn try_recv_connected(&self, sock: &Self::Sock, buf: &mut [u8]) -> Option<IoResult<usize>> {
    self.inner.try_recv_connected(sock, buf)
  }

  fn try_send_to(
    &self,
    sock: &Self::Sock,
    buf: &[u8],
    addr: SocketAddr,
  ) -> Option<IoResult<usize>> {
    self.inner.try_send_to(sock, buf, addr)
  }

  fn try_recv_batch(
    &self,
    sock: &Self::Sock,
    buf_li: &mut [&mut [u8]],
    meta_li: &mut [UdpPktMeta],
  ) -> Option<IoResult<usize>> {
    if self.should_inject(sock) {
      return Some(Err(IoError::new(ErrorKind::BrokenPipe)));
    }
    self.inner.try_recv_batch(sock, buf_li, meta_li)
  }

  fn try_send_batch(
    &self,
    sock: &Self::Sock,
    pkt_li: &[&[u8]],
    addr_li: &[SocketAddr],
  ) -> Option<IoResult<usize>> {
    self.inner.try_send_batch(sock, pkt_li, addr_li)
  }

  fn try_send_gso(
    &self,
    sock: &Self::Sock,
    seg_li: &[&[u8]],
    addr: SocketAddr,
    seg_size: u16,
  ) -> Option<IoResult<usize>> {
    self.inner.try_send_gso(sock, seg_li, addr, seg_size)
  }
}

#[test]
fn plain_endpoint_set_surfaces_fatal_error_while_sibling_endpoint_is_alive() {
  let (raw, _wake) = PlatDriver::new(&DriverCfg::new()).expect("native driver");
  let drv = Rc::new(FaultSetDriver::new(raw));
  let core = NetCore::new(Rc::clone(&drv));
  Executor::new(Rc::clone(&drv)).block_on(async move {
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let set = PlainEndpointSet::bind_all(core, &[v4, v4], PlainCfg::new(DcidRoute::new(0, 0)))
      .expect("bind 2-endpoint set");
    let addrs = set.local_addr_li().expect("addrs");
    drv.arm(addrs[0], 10);
    let wake = UdpSocket::bind(v4).expect("wake udp");
    wake.send_to(b"wake", addrs[0]).expect("wake send");

    let res = match select(set.accept(), sleep(Duration::from_secs(3))).await {
      hio_exec::Either::Left(res) => res,
      hio_exec::Either::Right(()) => panic!("set.accept hung when endpoint 0 failed fatally"),
    };
    assert!(matches!(res, Err(Error::Closed)));
  });
}
