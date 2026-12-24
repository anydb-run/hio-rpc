//! H10 integration tests for `PlainEndpointSet` dual-stack binding, telemetry, and drain.

use std::{
  cell::RefCell,
  future::Future,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  rc::Rc,
  time::Duration,
};

use hio_exec::{Executor, spawn_local, timeout};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
use hio_quic_plain::{CcMode, DcidRoute, PlainCfg, PlainEndpoint, PlainEndpointSet, PlainMode};
use hio_trait::DriverCfg;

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
