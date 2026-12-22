//! Privileged `SK_REUSEPORT` round trip.
//!
//! Creating the maps and loading the program needs `CAP_BPF` and
//! `CAP_NET_ADMIN`. Without them the test reports the kernel reason and skips,
//! instead of passing silently.

#![cfg(target_os = "linux")]

use std::{
  io::{self, Write},
  mem::{size_of, zeroed},
  net::TcpListener,
  os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

use hio_restart::{KernelRouter, MIGRATE_REQ_HINT, migrate_req_enabled};

/// Prints a skip reason to stderr without touching stdout.
fn skip(reason: &str) {
  let _ = writeln!(io::stderr(), "skipping CAP_BPF kernel test: {reason}");
}

/// Builds a router, or reports why the host cannot run the test.
fn router_or_skip(slot_cnt: u32) -> Option<KernelRouter> {
  match KernelRouter::create(slot_cnt) {
    Ok(router) => Some(router),
    Err(err) => {
      skip(&format!(
        "KernelRouter::create failed ({err}); run as root or grant CAP_BPF/CAP_NET_ADMIN"
      ));
      None
    }
  }
}

/// Creates a listening socket with `SO_REUSEADDR | SO_REUSEPORT` on loopback.
///
/// `port` is in host byte order; pass zero for an ephemeral port.
fn bind_reuseport_listener(port: u16) -> io::Result<TcpListener> {
  // SAFETY: `socket` returns a fresh descriptor or -1, handled below.
  let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
  if fd < 0 {
    return Err(io::Error::last_os_error());
  }
  let one: libc::c_int = 1;
  // SAFETY: `fd` is live and `one` is a valid `int` option value.
  let reuse = unsafe {
    libc::setsockopt(
      fd,
      libc::SOL_SOCKET,
      libc::SO_REUSEADDR,
      (&raw const one).cast(),
      size_of::<libc::c_int>() as libc::socklen_t,
    )
  };
  if reuse < 0 {
    // SAFETY: `fd` is owned by this function and not used afterwards.
    unsafe { libc::close(fd) };
    return Err(io::Error::last_os_error());
  }
  // SAFETY: same live descriptor and option layout as above.
  let shared = unsafe {
    libc::setsockopt(
      fd,
      libc::SOL_SOCKET,
      libc::SO_REUSEPORT,
      (&raw const one).cast(),
      size_of::<libc::c_int>() as libc::socklen_t,
    )
  };
  if shared < 0 {
    // SAFETY: `fd` is owned by this function and not used afterwards.
    unsafe { libc::close(fd) };
    return Err(io::Error::last_os_error());
  }
  // SAFETY: an all-zero `sockaddr_in` is a valid template; every field used by
  // `bind` is assigned below.
  let mut addr: libc::sockaddr_in = unsafe { zeroed() };
  addr.sin_family = libc::AF_INET as libc::sa_family_t;
  addr.sin_port = port.to_be();
  addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
  // SAFETY: `addr` is initialized and the length matches `sockaddr_in`.
  let bound = unsafe {
    libc::bind(
      fd,
      (&raw const addr).cast::<libc::sockaddr>(),
      size_of::<libc::sockaddr_in>() as libc::socklen_t,
    )
  };
  if bound < 0 {
    // SAFETY: `fd` is owned by this function and not used afterwards.
    unsafe { libc::close(fd) };
    return Err(io::Error::last_os_error());
  }
  // SAFETY: `fd` is a live stream socket in the listening state below.
  let listen = unsafe { libc::listen(fd, 128) };
  if listen < 0 {
    // SAFETY: `fd` is owned by this function and not used afterwards.
    unsafe { libc::close(fd) };
    return Err(io::Error::last_os_error());
  }
  // SAFETY: `fd` is a fresh owned descriptor and no other owner exists.
  Ok(unsafe { TcpListener::from_raw_fd(fd) })
}

/// Duplicates `fd` into an independently owned descriptor.
fn dup_owned(fd: RawFd) -> io::Result<OwnedFd> {
  // SAFETY: `fcntl` returns a fresh descriptor or -1; nothing is borrowed.
  let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
  if dup < 0 {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: `dup` is a fresh descriptor owned only by this value.
  Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

#[test]
fn sk_reuseport_generation_switch() {
  let Some(router) = router_or_skip(4) else {
    return;
  };
  let first = bind_reuseport_listener(0).expect("gen 0 listener");
  let port = first.local_addr().expect("local address").port();
  let second = bind_reuseport_listener(port).expect("gen 1 listener");
  let (fd0, fd1) = (first.as_raw_fd(), second.as_raw_fd());
  router.set_core_cnt(1).expect("core count");
  router.set_active_gen(0).expect("active gen 0");
  router.insert_sock(0, 0, fd0).expect("gen 0 socket");
  router.attach(fd0).expect("attach gen 0 program");
  // A socket owns only one `SOCKARRAY` slot, so each generation binds its own.
  router.insert_sock(1, 0, fd1).expect("gen 1 socket");
  router.attach(fd1).expect("attach gen 1 program");
  router.set_active_gen(1).expect("active gen 1");
  router.remove_sock(0, 0).expect("drop gen 0 socket");
  // A second delete reports ENOENT, and `clear_gen` must swallow it.
  router.clear_gen(0).expect("clear already empty gen");

  if !migrate_req_enabled().expect("migrate probe") {
    let _ = writeln!(io::stderr(), "hint: {MIGRATE_REQ_HINT}");
  }
}

#[test]
fn sk_reuseport_dual_listener_switch() {
  let Some(router) = router_or_skip(2) else {
    return;
  };
  // Four distinct listeners: a socket owns only one `SOCKARRAY` slot.
  let first = bind_reuseport_listener(0).expect("gen 0 core 0");
  let port = first.local_addr().expect("local address").port();
  let second = bind_reuseport_listener(port).expect("gen 0 core 1");
  let third = bind_reuseport_listener(port).expect("gen 1 core 0");
  let fourth = bind_reuseport_listener(port).expect("gen 1 core 1");
  let (fd0, fd1) = (first.as_raw_fd(), second.as_raw_fd());
  let (fd2, fd3) = (third.as_raw_fd(), fourth.as_raw_fd());
  router.set_core_cnt(2).expect("core count");
  router.set_active_gen(0).expect("active gen 0");
  router.insert_sock(0, 0, fd0).expect("gen 0 core 0");
  router.insert_sock(0, 1, fd1).expect("gen 0 core 1");
  for fd in [fd0, fd1, fd2, fd3] {
    router.attach(fd).expect("attach program");
  }
  router.insert_sock(1, 0, fd2).expect("gen 1 core 0");
  router.insert_sock(1, 1, fd3).expect("gen 1 core 1");
  router.set_active_gen(1).expect("active gen 1");
  router.clear_gen(0).expect("clear idle gen");
  let err = router.remove_sock(0, 0).expect_err("cleared slot is gone");
  assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
}

#[test]
fn from_fd_li_rebinds_the_same_maps() {
  let Some(router) = router_or_skip(1) else {
    return;
  };
  let [cfg, sock, prog] = router.fd_li();
  let fd_li = [
    dup_owned(cfg).expect("dup cfg"),
    dup_owned(sock).expect("dup sock"),
    dup_owned(prog).expect("dup prog"),
  ];
  let clone = KernelRouter::from_fd_li(fd_li, router.slot_cnt()).expect("rebind descriptors");
  clone.set_active_gen(1).expect("shared cfg map");

  let listener = bind_reuseport_listener(0).expect("reuseport listener");
  router
    .insert_sock(1, 0, listener.as_raw_fd())
    .expect("insert through original");
  clone
    .remove_sock(1, 0)
    .expect("remove through the rebound router");
  let err = router
    .remove_sock(1, 0)
    .expect_err("both routers see the same socket map");
  assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
}
