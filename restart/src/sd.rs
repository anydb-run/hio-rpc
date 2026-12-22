//! Minimal `sd_notify` client for `systemd` `Type=notify` units.
//!
//! `systemd` passes the notification socket in `NOTIFY_SOCKET`. A datagram with
//! one or more `KEY=value` lines reports readiness, reload state and the stop
//! transition, so a supervisor waits for the new instance before routing to it
//! and gives the old one its drain window.
//!
//! A path that begins with `@` names the Linux abstract namespace; every other
//! value is a filesystem path. The module is Unix-only: Windows services use
//! their own control channel.

#[cfg(target_os = "linux")]
use core::mem::offset_of;
use std::{
  env, io,
  os::unix::net::UnixDatagram,
  path::{Path, PathBuf},
};
#[cfg(target_os = "linux")]
use std::{
  mem::zeroed,
  os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

/// Notification state reported to `systemd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdState {
  /// The instance is serving and may receive traffic.
  Ready,
  /// The instance is taking over and the previous generation is draining.
  Reloading,
  /// The instance stopped accepting and is leaving.
  Stopping,
}

impl SdState {
  /// Wire line for the state.
  #[inline]
  const fn line(self) -> &'static str {
    match self {
      Self::Ready => "READY=1",
      Self::Reloading => "RELOADING=1",
      Self::Stopping => "STOPPING=1",
    }
  }
}

/// Sender for `systemd` notification datagrams.
#[derive(Debug, Clone)]
pub struct SdNotify {
  /// Notification socket, or `None` when the process is not supervised.
  socket: Option<PathBuf>,
}

impl SdNotify {
  /// Reads `NOTIFY_SOCKET` from the environment.
  #[must_use]
  pub fn from_env() -> Self {
    let socket = env::var_os("NOTIFY_SOCKET")
      .filter(|val| !val.is_empty())
      .map(PathBuf::from);
    Self { socket }
  }

  /// Targets an explicit socket path; useful for tests and embedded
  /// supervisors.
  #[inline]
  pub fn at(path: impl Into<PathBuf>) -> Self {
    Self {
      socket: Some(path.into()),
    }
  }

  /// Whether a notification socket is configured.
  #[inline]
  pub const fn is_enabled(&self) -> bool {
    self.socket.is_some()
  }

  /// Sends one [`SdState`] line.
  ///
  /// A process that is not supervised is a successful no-op.
  ///
  /// # Errors
  ///
  /// Returns the datagram send failure, an unsupported abstract name on a
  /// non-Linux host, or an over-long abstract name.
  pub fn notify(&self, state: SdState) -> io::Result<()> {
    match state {
      // systemd expects the reload stamp in the same datagram as the state.
      SdState::Reloading => self.send_line(&format!(
        "{}\nMONOTONIC_USEC={}",
        state.line(),
        monotonic_usec()
      )),
      SdState::Ready | SdState::Stopping => self.send_line(state.line()),
    }
  }

  /// Reports `MAINPID=<pid>` after the service replaced its main process.
  ///
  /// Combine it with [`SdNotify::notify_multi`] to publish the new pid and
  /// `READY=1` in one datagram.
  ///
  /// # Errors
  ///
  /// Same failures as [`SdNotify::notify`].
  pub fn main_pid(&self, pid: u32) -> io::Result<()> {
    self.send_line(&format!("MAINPID={pid}"))
  }

  /// Sends several `KEY=value` lines in one datagram, in the given order.
  ///
  /// # Errors
  ///
  /// Same failures as [`SdNotify::notify`].
  pub fn notify_multi(&self, line_li: &[&str]) -> io::Result<()> {
    let mut text = String::with_capacity(line_li.iter().map(|line| line.len() + 1).sum());
    for (idx, line) in line_li.iter().enumerate() {
      if idx > 0 {
        text.push('\n');
      }
      text.push_str(line);
    }
    self.send_line(&text)
  }

  /// Sends a free-form `STATUS=` line for `systemctl status`.
  ///
  /// # Errors
  ///
  /// Same failures as [`SdNotify::notify`].
  pub fn status(&self, text: &str) -> io::Result<()> {
    self.send_line(&format!("STATUS={text}"))
  }

  /// Sends `line` to the configured socket.
  fn send_line(&self, line: &str) -> io::Result<()> {
    let Some(path) = self.socket.as_ref() else {
      return Ok(());
    };
    let text = path_to_str(path)?;
    if let Some(abstract_name) = text.strip_prefix('@') {
      return send_abstract(abstract_name, line);
    }
    let sock = UnixDatagram::unbound()?;
    sock.send_to(line.as_bytes(), path)?;
    Ok(())
  }
}

/// Converts a configured socket path to bytes that may start with `@`.
fn path_to_str(path: &Path) -> io::Result<&str> {
  path.to_str().ok_or_else(|| {
    io::Error::new(
      io::ErrorKind::InvalidInput,
      "NOTIFY_SOCKET is not valid UTF-8",
    )
  })
}

/// `CLOCK_MONOTONIC` in microseconds since boot, as `systemd` expects.
#[cfg(target_os = "linux")]
fn monotonic_usec() -> u64 {
  let mut ts = libc::timespec {
    tv_sec: 0,
    tv_nsec: 0,
  };
  // SAFETY: `ts` is a valid writable `timespec`; a failed call leaves the
  // zeroed value and the reported stamp only becomes less precise.
  unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
  ts.tv_sec as u64 * 1_000_000 + ts.tv_nsec as u64 / 1_000
}

/// Hosts without `systemd` have no boot-relative clock to report.
#[cfg(not(target_os = "linux"))]
fn monotonic_usec() -> u64 {
  0
}

/// Sends `line` to the Linux abstract namespace socket `name` (without `@`).
#[cfg(target_os = "linux")]
fn send_abstract(name: &str, line: &str) -> io::Result<()> {
  // SAFETY: `socket` creates a fresh descriptor; a negative result becomes the
  // caller's error and is never wrapped.
  let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
  if raw < 0 {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: `raw` is a fresh owned descriptor and is released by `OwnedFd`.
  let sock = unsafe { OwnedFd::from_raw_fd(raw) };
  let name = name.as_bytes();
  // SAFETY: `sockaddr_un` is plain data and an all-zero value is valid.
  let mut addr: libc::sockaddr_un = unsafe { zeroed() };
  addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
  if name.len() + 1 > addr.sun_path.len() {
    return Err(io::Error::new(
      io::ErrorKind::InvalidInput,
      "NOTIFY_SOCKET abstract name is too long",
    ));
  }
  addr.sun_path[0] = 0;
  for (dst, src) in addr.sun_path[1..].iter_mut().zip(name) {
    *dst = *src as libc::c_char;
  }
  let path_len = 1 + name.len();
  let addr_len = offset_of!(libc::sockaddr_un, sun_path) + path_len;
  // SAFETY: `addr` and `line` live for the call, the length is within the
  // struct, and the descriptor is a live datagram socket.
  let sent = unsafe {
    libc::sendto(
      sock.as_raw_fd(),
      line.as_ptr().cast::<libc::c_void>(),
      line.len(),
      0,
      (&raw const addr).cast::<libc::sockaddr>(),
      addr_len as libc::socklen_t,
    )
  };
  if sent < 0 {
    Err(io::Error::last_os_error())
  } else {
    Ok(())
  }
}

/// Abstract namespace is a Linux feature; other hosts reject the name.
#[cfg(not(target_os = "linux"))]
fn send_abstract(_name: &str, _line: &str) -> io::Result<()> {
  Err(io::Error::new(
    io::ErrorKind::Unsupported,
    "abstract NOTIFY_SOCKET requires Linux",
  ))
}
