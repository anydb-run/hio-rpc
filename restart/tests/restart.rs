//! Restart primitives and a real listener-handover integration test.
//!
//! The handover test runs on the host driver: the old instance serves HTTP/1.1
//! while a peer receives its listening descriptor over `SCM_RIGHTS`, adopts it
//! and keeps serving. Clients issue concurrent requests across the switch and
//! every request must receive exactly one `200` response.

#![cfg(unix)]

use core::{
  cell::{Cell, RefCell},
  future::Future,
  time::Duration,
};
use std::{
  env, fs,
  net::SocketAddr,
  os::{
    fd::AsRawFd,
    unix::{fs::PermissionsExt, net::UnixDatagram},
  },
  path::{Path, PathBuf},
  process,
  rc::Rc,
  time::{SystemTime, UNIX_EPOCH},
};

use fs::Permissions;
use hio_buf::{LocalBufMut, WriteRentExt};
use hio_exec::{Executor, spawn_local, yield_now};
#[cfg(target_os = "linux")]
use hio_linux::{LinuxDriver as PlatDriver, LinuxWake as PlatWake};
#[cfg(target_os = "macos")]
use hio_mac::{MacDriver as PlatDriver, MacWake as PlatWake};
use hio_net::NetCore;
use hio_quic_dcid::{CORE_SLOT_CNT, DcidRoute, GEN_CNT};
#[cfg(feature = "test-support")]
use hio_restart::SimCtx;
#[cfg(target_os = "linux")]
use hio_restart::migrate_req_enabled;
use hio_restart::{
  BpfInsn, BpfProg, CtrlKind, ReloadCfg, ReloadOutcome, RestartController, RestartError, SdNotify,
  SdState, bind_ctrl, decode_ctrl, encode_ctrl, parse_listen_env, recv_ack, recv_listener,
  send_ack, send_fd_li,
};
use hio_signal::ShutdownFlag;
use hio_srv::{Response, Router, Server, SrvCfg};
use hio_tcp::{TcpListener, TcpStream};
use hio_trait::{AsyncReadRent, DriverCfg, IoResult};
use hio_uds::UnixStream;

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
    Executor::new(Rc::clone(&self.driver)).block_on(Box::pin(fut))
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

/// Unique filesystem path for a test socket.
fn temp_sock(tag: &str) -> PathBuf {
  let nanos = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .expect("clock")
    .as_nanos();
  env::temp_dir().join(format!("hio-{tag}-{}-{nanos}", process::id()))
}

/// Socket path removed when the test scope ends, including on a panic.
struct TempSock {
  /// Bound filesystem path.
  path: PathBuf,
}

impl TempSock {
  /// Reserves a unique path without creating it.
  fn new(tag: &str) -> Self {
    Self {
      path: temp_sock(tag),
    }
  }

  /// Filesystem path of the reserved socket.
  fn path(&self) -> &Path {
    &self.path
  }
}

impl Drop for TempSock {
  fn drop(&mut self) {
    let _ = fs::remove_file(&self.path);
  }
}

/// Sends one request on a fresh connection and reports whether the response was
/// a complete `200`.
async fn request_once(core: &NetCore<PlatDriver>, addr: SocketAddr) -> bool {
  let Ok(mut stream) = TcpStream::connect(core.clone(), addr).await else {
    return false;
  };
  let req = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
  let (res, _) = stream.write_all(req.to_vec()).await;
  if res.is_err() {
    return false;
  }
  let mut buf = Vec::new();
  loop {
    let chunk = LocalBufMut::with_cap(4096);
    let (res, back) = stream.read(chunk).await;
    match res {
      Ok(0) => break,
      Ok(cnt) => buf.extend_from_slice(&back.as_slice()[..cnt]),
      Err(_) => return false,
    }
  }
  buf.starts_with(b"HTTP/1.1 200 OK")
}

#[test]
fn dcid_roundtrip() {
  for gen_id in 0..GEN_CNT {
    for core_id in [0_u8, 1, 63] {
      let dcid = DcidRoute::new(gen_id, core_id);
      let prefix = dcid.encode_prefix();
      assert_eq!(DcidRoute::decode_prefix(&prefix), Some(dcid));
      assert_eq!(
        dcid.sock_index(),
        gen_id as u32 * CORE_SLOT_CNT + core_id as u32
      );
    }
  }
}

#[test]
fn dcid_rejects_foreign_or_out_of_range() {
  let mut prefix = DcidRoute::new(1, 3).encode_prefix();
  let tag = prefix[0];
  assert!(DcidRoute::decode_prefix(&prefix).is_some());
  prefix[0] ^= 0xff;
  assert_eq!(DcidRoute::decode_prefix(&prefix), None);
  assert_eq!(DcidRoute::decode_prefix(&[tag, GEN_CNT, 0]), None);
  assert_eq!(
    DcidRoute::decode_prefix(&[tag, 0, CORE_SLOT_CNT as u8]),
    None
  );
}

#[test]
#[cfg(feature = "test-support")]
fn bpf_route_program_selects_generation_and_core() {
  let prog = BpfProg::reuseport_route(3, 4);
  prog.validate().expect("valid program");
  assert!(!prog.encode().is_empty());

  let tcp = SimCtx {
    ip_protocol: 6,
    payload: &[],
    hash: 13,
    active_gen: 1,
    core_cnt: 4,
  };
  assert_eq!(prog.simulate(&tcp), Some(64 + 13 % 4));

  let mut long = [0_u8; 13];
  long[8] = 0x80;
  let long_ctx = SimCtx {
    ip_protocol: 17,
    payload: &long,
    hash: 9,
    active_gen: 0,
    core_cnt: 2,
  };
  assert_eq!(prog.simulate(&long_ctx), Some(9 % 2));

  let prefix = DcidRoute::new(1, 3).encode_prefix();
  let mut short = [0_u8; 13];
  short[8] = 0x40;
  short[9..12].copy_from_slice(&prefix);
  let short_ctx = SimCtx {
    ip_protocol: 17,
    payload: &short,
    hash: 0,
    active_gen: 0,
    core_cnt: 4,
  };
  assert_eq!(
    prog.simulate(&short_ctx),
    Some(DcidRoute::new(1, 3).sock_index())
  );

  // A foreign tag must fall back instead of selecting a DCID slot.
  let mut foreign = short;
  foreign[9] ^= 0xff;
  let foreign_ctx = SimCtx {
    payload: &foreign,
    ..short_ctx
  };
  assert_eq!(prog.simulate(&foreign_ctx), None);

  let truncated = SimCtx {
    ip_protocol: 17,
    payload: &[0_u8; 10],
    hash: 0,
    active_gen: 0,
    core_cnt: 4,
  };
  assert_eq!(prog.simulate(&truncated), None);
}

#[test]
fn bpf_validate_rejects_malformed_branches() {
  let exit = BpfInsn {
    code: 0x95,
    dst: 0,
    src: 0,
    off: 0,
    imm: 0,
  };
  let prog = |insn_li| BpfProg {
    insn_li,
    cfg_map_fd: -1,
    sock_map_fd: -1,
  };

  let backward = prog(vec![
    BpfInsn {
      code: 0x05,
      dst: 0,
      src: 0,
      off: -2,
      imm: 0,
    },
    exit,
  ]);
  assert_eq!(backward.validate(), Err("jump is not forward"));

  let jmp32 = prog(vec![
    BpfInsn {
      code: 0x16,
      dst: 0,
      src: 0,
      off: 0,
      imm: 0,
    },
    exit,
  ]);
  assert_eq!(
    jmp32.validate(),
    Err("jmp32 instructions are not supported")
  );

  let into_imm = prog(vec![
    BpfInsn {
      code: 0x05,
      dst: 0,
      src: 0,
      off: 1,
      imm: 0,
    },
    BpfInsn {
      code: 0x18,
      dst: 1,
      src: 1,
      off: 0,
      imm: 0,
    },
    BpfInsn {
      code: 0,
      dst: 0,
      src: 0,
      off: 0,
      imm: 0,
    },
    exit,
  ]);
  assert_eq!(
    into_imm.validate(),
    Err("jump enters the second half of ld_imm64")
  );

  let truncated = prog(vec![
    BpfInsn {
      code: 0x18,
      dst: 1,
      src: 1,
      off: 0,
      imm: 0,
    },
    exit,
  ]);
  assert_eq!(truncated.validate(), Err("program ends inside ld_imm64"));
}

#[test]
fn control_header_roundtrip() {
  let msg = encode_ctrl(CtrlKind::Handoff, 2);
  assert_eq!(decode_ctrl(&msg), Some((CtrlKind::Handoff, 2)));
  assert_eq!(
    decode_ctrl(&encode_ctrl(CtrlKind::MapFd, 3)),
    Some((CtrlKind::MapFd, 3))
  );
  let mut bad = msg;
  bad[0] ^= 0xff;
  assert_eq!(decode_ctrl(&bad), None);
}

#[test]
fn sd_notify_reaches_datagram_socket() {
  let path = TempSock::new("sd");
  let sock = UnixDatagram::bind(path.path()).expect("bind notify");
  sock
    .set_read_timeout(Some(Duration::from_secs(2)))
    .expect("timeout");
  let notify = SdNotify::at(path.path());
  assert!(notify.is_enabled());
  notify.notify(SdState::Ready).expect("ready");
  notify.status("serving").expect("status");
  notify.notify(SdState::Reloading).expect("reloading");
  notify.main_pid(4242).expect("main pid");
  notify
    .notify_multi(&["MAINPID=4242", "READY=1"])
    .expect("multi");
  notify.notify(SdState::Stopping).expect("stopping");

  let mut buf = [0_u8; 96];
  let mut got_li = Vec::new();
  for _ in 0..6 {
    let cnt = sock.recv(&mut buf).expect("recv notify");
    got_li.push(buf[..cnt].to_vec());
  }
  assert!(got_li.iter().any(|msg| msg == b"READY=1"));
  assert!(got_li.iter().any(|msg| msg == b"STATUS=serving"));
  assert!(
    got_li
      .iter()
      .any(|msg| msg.starts_with(b"RELOADING=1\nMONOTONIC_USEC="))
  );
  assert!(got_li.iter().any(|msg| msg == b"MAINPID=4242"));
  assert!(got_li.iter().any(|msg| msg == b"MAINPID=4242\nREADY=1"));
  assert!(got_li.iter().any(|msg| msg == b"STOPPING=1"));
}

#[test]
fn listener_handover_survives_concurrent_requests() {
  let runtime = Runtime::new().expect("runtime");
  runtime.block_on(async move {
    let core = current_net_core();
    let listener = TcpListener::bind(core.clone(), "127.0.0.1:0").expect("bind http");
    let addr = listener.local_addr().expect("local address");
    let fd = listener.as_raw_fd();
    let old_flag = ShutdownFlag::new();
    let old_app = Router::new().get("/", || async { Response::ok("old") });
    let old_srv = Server::with_listener(listener)
      .cfg(SrvCfg::new().with_drain_timeout(Duration::from_secs(2)))
      .with_shutdown_flag(old_flag.clone());

    let dir = temp_sock("ctl");
    fs::create_dir(&dir).expect("create control directory");
    let ctrl_path = TempSock {
      path: dir.join("s"),
    };
    fs::set_permissions(&dir, Permissions::from_mode(0o755)).expect("shared mode");
    assert!(matches!(
      bind_ctrl(core.clone(), ctrl_path.path()),
      Err(RestartError::Unauthorized)
    ));
    assert!(!ctrl_path.path().exists());
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).expect("private mode");
    let ctrl_listener = bind_ctrl(core.clone(), ctrl_path.path()).expect("ctrl bind");

    let stopping = Rc::new(Cell::new(false));
    let attempt_cnt = Rc::new(Cell::new(0_u32));
    let failed = Rc::new(Cell::new(0_u32));

    let mut client_li = Vec::new();
    for _ in 0..4 {
      let core = core.clone();
      let stop = Rc::clone(&stopping);
      let attempt_cnt = Rc::clone(&attempt_cnt);
      let failed = Rc::clone(&failed);
      client_li.push(spawn_local(async move {
        let mut done = 0_u32;
        while !stop.get() {
          attempt_cnt.set(attempt_cnt.get() + 1);
          if request_once(&core, addr).await {
            done += 1;
          } else {
            failed.set(failed.get() + 1);
            return;
          }
          if done >= 2000 {
            break;
          }
          yield_now().await;
        }
      }));
    }

    let old_task = spawn_local(async move { old_srv.serve(old_app).await });

    let new_flag = ShutdownFlag::new();
    let new_flag_task = new_flag.clone();
    let new_core = core.clone();
    let new_path = ctrl_path.path().to_path_buf();
    let new_task = spawn_local(async move {
      let mut ctrl = UnixStream::connect(new_core.clone(), &new_path)
        .await
        .expect("ctrl connect");
      let listener = recv_listener(&mut ctrl, new_core.clone())
        .await
        .expect("recv listener");
      send_ack(&mut ctrl).await.expect("ctrl ack");
      let app = Router::new().get("/", || async { Response::ok("new") });
      Server::with_listener(listener)
        .with_shutdown_flag(new_flag_task)
        .serve(app)
        .await
    });

    let handoff = spawn_local(async move {
      let mut ctrl = ctrl_listener.accept().await.expect("ctrl accept");
      send_fd_li(&mut ctrl, CtrlKind::Handoff, &[fd])
        .await
        .expect("send listener");
      recv_ack(&mut ctrl).await.expect("handoff ack");
      old_flag.set();
    });

    handoff.await.expect("handoff task");
    drop(ctrl_path);
    fs::remove_dir(dir).expect("remove control directory");
    old_task.await.expect("old serve").expect("old drain");
    // Let clients observe the new instance before the run ends.
    for _ in 0..32 {
      yield_now().await;
    }
    stopping.set(true);
    for client in client_li {
      client.await.expect("client task");
    }
    new_flag.set();
    new_task.await.expect("new serve").expect("new drain");

    assert!(attempt_cnt.get() > 0, "clients never ran");
    assert_eq!(failed.get(), 0, "requests failed during the handover");
  });
}

#[test]
#[cfg(target_os = "linux")]
fn migrate_req_probe_is_readable() {
  // The probe must not fail on a host without the sysctl; it reports `false`
  // and the caller prints `MIGRATE_REQ_HINT`.
  let enabled = migrate_req_enabled().expect("probe");
  let _ = enabled;
}

#[test]
fn restart_controller_drain_and_idle_step() {
  let cfg = ReloadCfg::with_drain_timeout(Duration::from_millis(200));
  let ctrl = RestartController::new(cfg);
  assert!(!ctrl.is_draining());
  assert_eq!(ctrl.in_flight(), 0);
  assert_eq!(
    ctrl.step_with(|| Ok(())).expect("idle"),
    ReloadOutcome::Idle
  );

  let guard = ctrl.enter().expect("enter before drain");
  assert_eq!(ctrl.in_flight(), 1);
  ctrl.begin_drain();
  assert!(ctrl.is_draining());
  assert!(ctrl.enter().is_none());
  drop(guard);
  assert_eq!(ctrl.in_flight(), 0);
  ctrl.shutdown().expect("shutdown after drain");

  ctrl.cancel_drain();
  assert!(!ctrl.is_draining());
  assert!(ctrl.enter().is_some());

  let empty_fds = parse_listen_env(None, Some("1:2"), None, 1);
  assert!(empty_fds.is_empty());
  let fds = parse_listen_env(Some("100"), Some("2"), Some("rpc:health"), 100);
  assert_eq!(fds.len(), 2);
  assert_eq!(fds[0].fd, 3);
  assert_eq!(fds[0].name.as_deref(), Some("rpc"));
  assert_eq!(fds[1].fd, 4);
  assert_eq!(fds[1].name.as_deref(), Some("health"));
}
