use std::{
  alloc::{GlobalAlloc, Layout, System},
  cell::{Cell, RefCell},
  collections::VecDeque,
  future::Future,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  rc::Rc,
  time::Duration,
};

use hio_exec::{Executor, spawn_local};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
use hio_quic_plain::{DcidRoute, PlainCfg, PlainEndpoint, split_gro_segments};
use hio_trait::{
  BufResult, Cap, Domain, DriverCfg, ErrorKind, IoBuf, IoBufMut, IoDriver, IoError, IoResult,
  NetDriver, SockCfg, SockType, UdpBatch, UdpBatchMut, UdpDriver, UdpPktMeta,
};

struct TrackingAlloc;

thread_local! {
  static ALLOC_CNT: Cell<u64> = const { Cell::new(0) };
}

// SAFETY: Delegates all allocation and deallocation operations directly to `System`.
unsafe impl GlobalAlloc for TrackingAlloc {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    ALLOC_CNT.with(|c| c.set(c.get().saturating_add(1)));
    // SAFETY: Caller upholds `GlobalAlloc::alloc` layout contract.
    unsafe { System.alloc(layout) }
  }

  unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
    // SAFETY: Caller upholds `GlobalAlloc::dealloc` pointer and layout contract.
    unsafe { System.dealloc(ptr, layout) }
  }
}

#[global_allocator]
static GLOBAL: TrackingAlloc = TrackingAlloc;

#[derive(Clone, Copy)]
enum TxFault {
  TryErr(ErrorKind, Option<SocketAddr>),
  BatchErr(ErrorKind),
}

struct FaultTxDriver {
  inner: Rc<PlatDriver>,
  client_addr: RefCell<Option<SocketAddr>>,
  force_fallback: Cell<bool>,
  faults: RefCell<VecDeque<TxFault>>,
}

impl FaultTxDriver {
  fn new(inner: Rc<PlatDriver>) -> Self {
    Self {
      inner,
      client_addr: RefCell::new(None),
      force_fallback: Cell::new(false),
      faults: RefCell::new(VecDeque::new()),
    }
  }

  fn set_client(&self, addr: SocketAddr) {
    *self.client_addr.borrow_mut() = Some(addr);
  }

  fn set_force_fallback(&self, enabled: bool) {
    self.force_fallback.set(enabled);
  }

  fn push_fault(&self, f: TxFault) {
    self.faults.borrow_mut().push_back(f);
  }

  fn is_client_sock(&self, sock: &<PlatDriver as NetDriver>::Sock) -> bool {
    let Some(target) = *self.client_addr.borrow() else {
      return false;
    };
    self.inner.udp_local_addr(sock).ok() == Some(target)
  }

  fn next_try_fault(
    &self,
    sock: &<PlatDriver as NetDriver>::Sock,
    dest: Option<SocketAddr>,
  ) -> Option<Option<IoError>> {
    if !self.is_client_sock(sock) {
      return None;
    }
    let mut faults = self.faults.borrow_mut();
    if let Some(front) = faults.front().copied() {
      match front {
        TxFault::TryErr(kind, match_dest) if match_dest.is_none() || match_dest == dest => {
          faults.pop_front();
          return Some(Some(IoError::new(kind)));
        }
        _ => {}
      }
    }
    if self.force_fallback.get() {
      return Some(None);
    }
    None
  }

  fn next_batch_err(&self, sock: &<PlatDriver as NetDriver>::Sock) -> Option<ErrorKind> {
    if !self.is_client_sock(sock) {
      return None;
    }
    let mut faults = self.faults.borrow_mut();
    if let Some(TxFault::BatchErr(kind)) = faults.front().copied() {
      faults.pop_front();
      return Some(kind);
    }
    None
  }
}

impl IoDriver for FaultTxDriver {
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

impl NetDriver for FaultTxDriver {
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

impl UdpDriver for FaultTxDriver {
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
    self.inner.udp_recv_batch(sock, batch)
  }

  fn udp_send_batch<'a, B: UdpBatch>(
    &'a self,
    sock: &'a Self::Sock,
    batch: B,
  ) -> impl Future<Output = BufResult<usize, B>> + use<'a, B> {
    let injected = self.next_batch_err(sock);
    async move {
      if let Some(kind) = injected {
        return (Err(IoError::new(kind)), batch);
      }
      self.inner.udp_send_batch(sock, batch).await
    }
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
    self.inner.try_recv_batch(sock, buf_li, meta_li)
  }

  fn try_send_batch(
    &self,
    sock: &Self::Sock,
    pkt_li: &[&[u8]],
    addr_li: &[SocketAddr],
  ) -> Option<IoResult<usize>> {
    let dest = addr_li.first().copied();
    if let Some(res) = self.next_try_fault(sock, dest) {
      return res.map(Err);
    }
    self.inner.try_send_batch(sock, pkt_li, addr_li)
  }

  fn try_send_gso(
    &self,
    sock: &Self::Sock,
    seg_li: &[&[u8]],
    addr: SocketAddr,
    seg_size: u16,
  ) -> Option<IoResult<usize>> {
    if let Some(res) = self.next_try_fault(sock, Some(addr)) {
      return res.map(Err);
    }
    self.inner.try_send_gso(sock, seg_li, addr, seg_size)
  }
}

fn run_fault<F, Fut>(f: F) -> Fut::Output
where
  F: FnOnce(Rc<FaultTxDriver>, NetCore<FaultTxDriver>) -> Fut,
  Fut: Future,
{
  let (raw, _wake) = PlatDriver::new(&DriverCfg::new()).expect("native driver");
  let drv = Rc::new(FaultTxDriver::new(raw));
  let core = NetCore::new(Rc::clone(&drv));
  Executor::new(Rc::clone(&drv)).block_on(f(drv, core))
}

fn loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[test]
fn fallback_send_batch_recycles_buffers_and_preserves_queue() {
  run_fault(|drv, core| async move {
    let srv_cfg = PlainCfg::new(DcidRoute::new(0, 1));
    let cli_cfg = PlainCfg::new(DcidRoute::new(0, 2));
    let srv = PlainEndpoint::bind(core.clone(), loopback(), srv_cfg).expect("bind srv");
    let srv_addr = srv.local_addr().expect("srv addr");

    let srv_task = spawn_local(async move {
      let conn = srv.accept().await.expect("accept");
      for _ in 0..80 {
        let mut st = conn.accept_bidi().await.expect("accept bidi");
        let data = st.read_to_end().await.expect("read");
        st.send_and_finish(&data).await.expect("echo");
      }
    });

    let cli = PlainEndpoint::bind(core, loopback(), cli_cfg).expect("bind cli");
    let cli_addr = cli.local_addr().expect("cli addr");
    drv.set_client(cli_addr);
    drv.set_force_fallback(true);
    drv.push_fault(TxFault::BatchErr(ErrorKind::WouldBlock));
    drv.push_fault(TxFault::BatchErr(ErrorKind::Interrupted));

    let conn = cli.connect(srv_addr).await.expect("connect via fallback");
    for round in 0..80_u8 {
      let payload = vec![round; 512];
      let mut st = conn.open_bidi().expect("open bidi");
      st.send_and_finish(&payload).await.expect("send");
      let echoed = st.read_to_end().await.expect("recv");
      assert_eq!(echoed, payload);
    }

    srv_task.await.expect("srv task");
    let stats = cli.stats();
    assert!(
      stats.tx_fallback_submits >= 3,
      "expected fallback submits >= 3, got {stats:?}"
    );
    assert!(
      stats.pool_hits >= 40,
      "expected PacketPool recycling across fallback submits, got {stats:?}"
    );
    assert_eq!(stats.tx_send_errs, 0);
    assert_eq!(stats.tx_dropped_pkts, 0);
  });
}

#[test]
fn send_error_classification_retains_transient_and_isolates_permanent_peer() {
  run_fault(|drv, core| async move {
    let srv_good = PlainEndpoint::bind(
      core.clone(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)),
    )
    .expect("bind good srv");
    let good_addr = srv_good.local_addr().expect("good addr");

    let srv_bad = PlainEndpoint::bind(
      core.clone(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 2)),
    )
    .expect("bind bad srv");
    let bad_addr = srv_bad.local_addr().expect("bad addr");

    let good_task = spawn_local(async move {
      let conn = srv_good.accept().await.expect("accept good");
      for _ in 0..2 {
        let mut st = conn.accept_bidi().await.expect("accept bidi");
        let data = st.read_to_end().await.expect("read");
        st.send_and_finish(&data).await.expect("echo");
      }
    });

    let bad_accept = spawn_local(async move {
      let _conn = srv_bad.accept().await;
    });

    let cli =
      PlainEndpoint::bind(core, loopback(), PlainCfg::new(DcidRoute::new(0, 3))).expect("bind cli");
    drv.set_client(cli.local_addr().expect("cli addr"));

    // 1. Transient `WouldBlock` / `Interrupted` must NOT drop packets or bump error counts.
    drv.push_fault(TxFault::TryErr(ErrorKind::WouldBlock, Some(good_addr)));
    drv.push_fault(TxFault::TryErr(ErrorKind::Interrupted, Some(good_addr)));
    let conn_good = cli.connect(good_addr).await.expect("connect good");
    let mut st1 = conn_good.open_bidi().expect("open bidi 1");
    let msg1 = vec![0x5a_u8; 4096];
    st1.send_and_finish(&msg1).await.expect("send 1");
    assert_eq!(st1.read_to_end().await.expect("recv 1"), msg1);

    let after_transient = cli.stats();
    assert_eq!(after_transient.tx_send_errs, 0);
    assert_eq!(after_transient.tx_dropped_pkts, 0);

    // 2. Permanent `BrokenPipe` targeting `bad_addr` drops only `bad_addr` prefix and increments
    // error stats, leaving `conn_good` completely healthy.
    let conn_bad = cli.connect(bad_addr).await.expect("connect bad");
    drv.push_fault(TxFault::TryErr(ErrorKind::BrokenPipe, Some(bad_addr)));
    let mut bad_st = conn_bad.open_bidi().expect("open bad bidi");
    bad_st
      .send_and_finish(b"will hit permanent error")
      .await
      .expect("queue bad");

    let mut st2 = conn_good.open_bidi().expect("open bidi 2");
    let msg2 = vec![0x7c_u8; 2048];
    st2.send_and_finish(&msg2).await.expect("send 2");
    assert_eq!(st2.read_to_end().await.expect("recv 2"), msg2);

    let after_perm = cli.stats();
    assert!(
      after_perm.tx_send_errs >= 1,
      "expected permanent tx_send_errs >= 1, got {after_perm:?}"
    );
    assert!(
      after_perm.tx_dropped_pkts >= 1,
      "expected permanent tx_dropped_pkts >= 1, got {after_perm:?}"
    );

    good_task.await.expect("good task");
    drop(conn_bad);
    bad_accept.abort();
  });
}

#[test]
fn split_gro_segments_performs_zero_heap_allocations() {
  let payload = [0x42_u8; 512];

  ALLOC_CNT.with(|c| c.set(0));
  let mut single_cnt = 0_usize;
  let mut single_bytes = 0_usize;
  for seg in split_gro_segments(&payload, 0) {
    single_cnt += 1;
    single_bytes += seg.len();
  }
  assert_eq!(ALLOC_CNT.with(Cell::get), 0);
  assert_eq!(single_cnt, 1);
  assert_eq!(single_bytes, 512);

  ALLOC_CNT.with(|c| c.set(0));
  let mut chunk_cnt = 0_usize;
  let mut chunk_bytes = 0_usize;
  for seg in split_gro_segments(&payload, 64) {
    chunk_cnt += 1;
    chunk_bytes += seg.len();
  }
  assert_eq!(ALLOC_CNT.with(Cell::get), 0);
  assert_eq!(chunk_cnt, 8);
  assert_eq!(chunk_bytes, 512);
}
