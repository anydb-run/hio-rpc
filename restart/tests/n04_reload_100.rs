//! 100-round async drain reload, deadline timeout, and no-false-ready tests (`N04`).

#![cfg(unix)]

use core::{future::Future, time::Duration};
use std::{
  env, fs,
  io::{Error as IoError, ErrorKind},
  os::unix::net::UnixDatagram,
  path::PathBuf,
  process,
  rc::Rc,
  time::{SystemTime, UNIX_EPOCH},
};

use hio_exec::{Executor, sleep, spawn_local};
#[cfg(target_os = "linux")]
use hio_linux::{LinuxDriver as PlatDriver, LinuxWake as PlatWake};
#[cfg(target_os = "macos")]
use hio_mac::{MacDriver as PlatDriver, MacWake as PlatWake};
use hio_restart::{CoreDrainAck, ReloadCfg, RestartController, RestartError, SdNotify, SdState};
use hio_trait::{DriverCfg, IoResult};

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
    Executor::new(Rc::clone(&self.driver)).block_on(fut)
  }
}

fn temp_sock(tag: &str) -> PathBuf {
  let nanos = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_nanos())
    .unwrap_or_default();
  env::temp_dir().join(format!("hio-n04-{tag}-{}-{nanos}.sock", process::id()))
}

struct CleanPath(PathBuf);

impl Drop for CleanPath {
  fn drop(&mut self) {
    let _ = fs::remove_file(&self.0);
  }
}

#[test]
fn hundred_reload_rounds_drop_zero_inflight_and_ack_all_cores() {
  let rt = Runtime::new().expect("runtime");
  rt.block_on(async {
    let ctrl = Rc::new(RestartController::new(ReloadCfg::with_drain_timeout(
      Duration::from_secs(2),
    )));
    let ack = CoreDrainAck::new(4);

    let mut completed = 0_usize;
    for round in 0..100_usize {
      ack.reset();
      assert!(!ack.all_acked());

      // Spawn 3 in-flight requests per round completing asynchronously.
      let mut handles = Vec::new();
      for core_id in 0..3_usize {
        let guard = ctrl.enter().expect("open gate must admit request");
        let ack_c = ack.clone();
        handles.push(spawn_local(async move {
          sleep(Duration::from_millis((round % 2) as u64)).await;
          ack_c.ack(core_id);
          drop(guard);
          1_usize
        }));
      }
      assert_eq!(ctrl.in_flight(), 3);

      // Drain asynchronously without blocking the event loop.
      ctrl.drain_async().await.expect("all in-flight must finish");
      ack.ack(3);
      assert!(ack.all_acked());
      assert_eq!(ack.acked_cnt(), 4);
      assert_eq!(ctrl.in_flight(), 0);
      assert!(ctrl.enter().is_none());

      for h in handles {
        completed += h.await.expect("join");
      }
      ctrl.cancel_drain();
      assert!(!ctrl.is_draining());
    }
    assert_eq!(completed, 300);
  });
}

#[test]
fn drain_deadline_timeout_is_observable_and_no_false_ready_on_failure() {
  let sock_path = CleanPath(temp_sock("notify"));
  let sock = UnixDatagram::bind(&sock_path.0).expect("bind notify");
  sock.set_nonblocking(true).expect("nonblocking");
  let notify = SdNotify::at(&sock_path.0);

  let rt = Runtime::new().expect("runtime");
  rt.block_on(async {
    let ctrl = RestartController::new(ReloadCfg::with_drain_timeout(Duration::from_millis(20)));
    let stuck_guard = ctrl.enter().expect("guard");
    let err = ctrl.drain_async().await.expect_err("must time out");
    assert!(matches!(
      err,
      RestartError::Reload(sd_reload::Error::DrainTimeout { remaining: 1 })
    ));
    drop(stuck_guard);
    ctrl.cancel_drain();

    // Bind / handover failure must cancel drain and emit ZERO READY=1 datagrams.
    let fail_res = ctrl
      .reload_async(|| {
        Err(sd_reload::Error::Io(IoError::new(
          ErrorKind::AddrInUse,
          "bind failed",
        )))
      })
      .await;
    assert!(fail_res.is_err());
    assert!(!ctrl.is_draining());

    let mut buf = [0_u8; 128];
    assert!(
      sock.recv(&mut buf).is_err(),
      "bind/handover failure must never emit READY=1"
    );

    // Explicit notify only after genuine success works.
    notify.notify(SdState::Ready).expect("explicit ready");
    let n = sock.recv(&mut buf).expect("ready datagram");
    assert_eq!(&buf[..n], b"READY=1");
  });
}
