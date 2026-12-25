use std::{
  cell::{Cell, RefCell},
  future::Future,
  net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
  rc::Rc,
  time::Duration,
};

use hio_exec::{Executor, select, sleep, spawn_local};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
use hio_quic_plain::{DcidRoute, Error, PlainCfg, PlainEndpoint};
use hio_trait::{
  BufResult, Cap, Domain, DriverCfg, ErrorKind, IoBuf, IoBufMut, IoDriver, IoError, IoResult,
  NetDriver, SockCfg, SockType, UdpBatch, UdpBatchMut, UdpDriver, UdpPktMeta,
};

struct FaultRecvDriver {
  inner: Rc<PlatDriver>,
  target_addr: RefCell<Option<SocketAddr>>,
  inject_left: Cell<u32>,
  injected_cnt: Cell<u32>,
  err_kind: Cell<ErrorKind>,
}

impl FaultRecvDriver {
  fn new(inner: Rc<PlatDriver>) -> Self {
    Self {
      inner,
      target_addr: RefCell::new(None),
      inject_left: Cell::new(0),
      injected_cnt: Cell::new(0),
      err_kind: Cell::new(ErrorKind::Other),
    }
  }

  fn arm_recv_err(&self, addr: SocketAddr, cnt: u32, kind: ErrorKind) {
    *self.target_addr.borrow_mut() = Some(addr);
    self.inject_left.set(cnt);
    self.injected_cnt.set(0);
    self.err_kind.set(kind);
  }

  fn injected_cnt(&self) -> u32 {
    self.injected_cnt.get()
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
    self.injected_cnt.set(self.injected_cnt.get() + 1);
    true
  }
}

impl IoDriver for FaultRecvDriver {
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

impl NetDriver for FaultRecvDriver {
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

impl UdpDriver for FaultRecvDriver {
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
    let injected = self.should_inject(sock).then(|| self.err_kind.get());
    async move {
      if let Some(kind) = injected {
        return (Err(IoError::new(kind)), batch);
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
      return Some(Err(IoError::new(self.err_kind.get())));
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

fn run_fault<F, Fut>(f: F) -> Fut::Output
where
  F: FnOnce(Rc<FaultRecvDriver>, NetCore<FaultRecvDriver>) -> Fut,
  Fut: Future,
{
  let (raw, _wake) = PlatDriver::new(&DriverCfg::new()).expect("native driver");
  let drv = Rc::new(FaultRecvDriver::new(raw));
  let core = NetCore::new(Rc::clone(&drv));
  Executor::new(Rc::clone(&drv)).block_on(f(drv, core))
}

fn loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[test]
fn transient_recv_batch_errors_recover_and_complete_handshake_and_echo() {
  run_fault(|drv, core| async move {
    let srv_cfg = PlainCfg::new(DcidRoute::new(0, 1));
    let cli_cfg = PlainCfg::new(DcidRoute::new(0, 2));
    let srv = PlainEndpoint::bind(core.clone(), loopback(), srv_cfg).expect("bind srv");
    let srv_addr = srv.local_addr().expect("srv addr");
    drv.arm_recv_err(srv_addr, 3, ErrorKind::Other);

    let srv_task = spawn_local(async move {
      let conn = srv
        .accept()
        .await
        .expect("accept after transient recv errs");
      let mut st = conn.accept_bidi().await.expect("accept bidi");
      let mut data = st.read_to_end().await.expect("read_to_end");
      data.reverse();
      st.send_and_finish(&data).await.expect("send reply");
    });

    let cli = PlainEndpoint::bind(core, loopback(), cli_cfg).expect("bind cli");
    let conn = cli.connect(srv_addr).await.expect("connect");
    let mut st = conn.open_bidi().expect("open bidi");
    st.send_and_finish(b"abcde").await.expect("send");
    let reply = st.read_to_end().await.expect("recv reply");
    assert_eq!(reply, b"edcba");

    srv_task.await.expect("srv task");
    assert_eq!(drv.injected_cnt(), 3);
  });
}

#[test]
fn fatal_recv_batch_errors_close_endpoint_and_wake_waiters() {
  run_fault(|drv, core| async move {
    let srv_cfg = PlainCfg::new(DcidRoute::new(0, 1));
    let cli_cfg = PlainCfg::new(DcidRoute::new(0, 2));
    let srv = PlainEndpoint::bind(core.clone(), loopback(), srv_cfg).expect("bind srv");
    let srv_addr = srv.local_addr().expect("srv addr");

    let cli = PlainEndpoint::bind(core, loopback(), cli_cfg).expect("bind cli");
    let cli_conn = cli.connect(srv_addr).await.expect("initial connect");
    let srv_conn = srv.accept().await.expect("initial accept");
    let mut cli_st = cli_conn.open_bidi().expect("open bidi");
    cli_st.send(b"ping").await.expect("send ping");
    let mut srv_st = srv_conn.accept_bidi().await.expect("srv accept_bidi");
    let first = srv_st.recv_chunk(16).await.expect("recv ping");
    assert_eq!(first, b"ping");

    // Exhaust RECV_FAIL_MAX (= 10) consecutive errors -> rx_task marks endpoint closed,
    // wakes accept_notify and notifies tx_task to run close_all_conns.
    // Send one tiny UDP datagram first to wake the already-parked kernel `recv_batch`
    // so `rx_task` loops into the newly armed `FaultRecvDriver` fault sequence.
    drv.arm_recv_err(srv_addr, 10, ErrorKind::BrokenPipe);
    let wake_sock = UdpSocket::bind(loopback()).expect("wake udp");
    wake_sock.send_to(b"wake", srv_addr).expect("wake send_to");

    let accept_res = match select(srv.accept(), sleep(Duration::from_secs(3))).await {
      hio_exec::Either::Left(res) => res,
      hio_exec::Either::Right(()) => panic!("srv.accept hung after consecutive recv errors"),
    };
    assert!(matches!(accept_res, Err(Error::Closed)));
    assert_eq!(drv.injected_cnt(), 10);

    // Existing server-side stream must wake with clean EOF without hanging once tx_task drains.
    let recv_res = match select(srv_st.recv_chunk(16), sleep(Duration::from_secs(3))).await {
      hio_exec::Either::Left(res) => res,
      hio_exec::Either::Right(()) => {
        panic!("existing server stream hung after rx_task fatal error")
      }
    };
    assert_eq!(recv_res.expect("EOF on closed endpoint"), Vec::<u8>::new());
    assert!(srv_conn.is_closing_or_closed());
    assert!(matches!(srv_conn.open_bidi(), Err(Error::Closed)));
    assert_eq!(srv.tracked_conn_cnt(), 0);
  });
}
