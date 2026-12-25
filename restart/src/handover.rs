//! Lossless listener handover over a Unix control channel.
//!
//! The fallback restart path, used on macOS and on Linux without `CAP_BPF`,
//! transfers the listening descriptor with `SCM_RIGHTS`. The new instance
//! adopts the exact same socket, including its pending accept queue, so clients
//! that connected during the switch are never refused. The old instance then
//! stops accepting, drains its in-flight connections and exits.
//!
//! The control message is a fixed eight-byte header followed by no payload: the
//! descriptors travel as ancillary data. An acknowledgement tells the old
//! instance that the new one owns the listener and may stop.

use std::{
  fs, io,
  net::TcpListener as StdTcpListener,
  os::{
    fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    unix::fs::{MetadataExt, PermissionsExt},
  },
  path::Path,
};

use fs::Permissions;
use hio_buf::{IoBufMutExt, LocalBuf, LocalBufMut, ReadRentExt, WriteRentExt};
use hio_net::NetCore;
use hio_tcp::TcpListener;
use hio_trait::{
  AsDriverSock, MAX_PASS_FD, NetStdDriver, TcpDriver, UdsDriver, UdsHandlePassDriver,
};
use hio_uds::{UnixListener, UnixStream};

use crate::{RestartError, Result};

/// Control message magic.
pub const CTRL_MAGIC: [u8; 4] = *b"HIO1";
/// Control protocol version.
pub const CTRL_VER: u8 = 1;
/// Length of a control header.
pub const CTRL_MSG_LEN: usize = 8;
/// Command carried by a control header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtrlKind {
  /// The sender transfers listener descriptors.
  Handoff,
  /// The receiver owns the descriptors and the sender may drain.
  Ack,
  /// The sender transfers BPF map descriptors.
  MapFd,
}

impl CtrlKind {
  /// Wire value of the command.
  #[inline]
  const fn code(self) -> u8 {
    match self {
      Self::Handoff => 1,
      Self::Ack => 2,
      Self::MapFd => 3,
    }
  }

  /// Command for a wire value.
  #[inline]
  const fn from_code(code: u8) -> Option<Self> {
    match code {
      1 => Some(Self::Handoff),
      2 => Some(Self::Ack),
      3 => Some(Self::MapFd),
      _ => None,
    }
  }
}

/// Encodes a control header with the number of descriptors that follow.
#[must_use]
pub fn encode_ctrl(kind: CtrlKind, fd_cnt: u8) -> [u8; CTRL_MSG_LEN] {
  let mut out = [0_u8; CTRL_MSG_LEN];
  out[..4].copy_from_slice(&CTRL_MAGIC);
  out[4] = CTRL_VER;
  out[5] = kind.code();
  out[6] = fd_cnt;
  out
}

/// Decodes a control header, rejecting a foreign magic or version.
#[must_use]
pub fn decode_ctrl(buf: &[u8]) -> Option<(CtrlKind, u8)> {
  if buf.len() < CTRL_MSG_LEN || buf[..4] != CTRL_MAGIC || buf[4] != CTRL_VER {
    return None;
  }
  Some((CtrlKind::from_code(buf[5])?, buf[6]))
}

/// Sends `listener`'s descriptor to the peer and waits for its acknowledgement.
///
/// The sender keeps its own descriptor: `SCM_RIGHTS` hands the receiver a
/// duplicate, so the old instance can finish its in-flight work. The caller
/// should arm its shutdown latch only after this future returns, so no accepted
/// connection is reset while the new instance is still starting.
///
/// # Errors
///
/// Returns a transport failure, an early close, or a malformed acknowledgement.
pub async fn handoff_listener<D>(ctrl: &mut UnixStream<D>, listener: &TcpListener<D>) -> Result<()>
where
  D: TcpDriver + UdsDriver + UdsHandlePassDriver<RawHandle = RawFd> + NetStdDriver,
  D::Sock: AsRawFd,
{
  send_fd_li(ctrl, CtrlKind::Handoff, &[listener.as_raw_fd()]).await?;
  recv_ack(ctrl).await
}

/// Sends `fd_li` to the peer with a control header of `kind`.
///
/// The header is small enough to stay inline, so the send allocates nothing.
/// A stream socket may accept only part of the header; the remainder is then
/// written so the peer still sees exactly one frame before the descriptors.
///
/// # Errors
///
/// Rejects a foreign UID, an empty or oversized descriptor list, a closed
/// channel or a transport failure.
pub async fn send_fd_li<D>(ctrl: &mut UnixStream<D>, kind: CtrlKind, fd_li: &[RawFd]) -> Result<()>
where
  D: UdsDriver + UdsHandlePassDriver<RawHandle = RawFd>,
  D::Sock: AsRawFd,
{
  if fd_li.is_empty() || fd_li.len() > MAX_PASS_FD {
    return Err(RestartError::Protocol(
      "descriptor count outside protocol bounds",
    ));
  }
  check_peer(ctrl.driver_sock().as_raw_fd())?;
  let msg = encode_ctrl(kind, fd_li.len() as u8);
  let (res, back) = ctrl
    .send_with_handle(LocalBuf::copy_from_slice(&msg), fd_li)
    .await;
  let sent = res?;
  if sent == 0 {
    return Err(RestartError::Protocol("control channel closed"));
  }
  if sent < CTRL_MSG_LEN {
    let rest = back
      .as_slice()
      .get(sent..)
      .ok_or(RestartError::Protocol("control header length mismatch"))?;
    let (res, _) = ctrl.write_all(LocalBuf::copy_from_slice(rest)).await;
    res?;
  }
  Ok(())
}

/// Receives descriptors that must carry a `kind` header.
///
/// # Errors
///
/// Rejects a foreign UID or command, a count mismatch, an empty descriptor
/// list or a transport failure.
pub async fn recv_fd_li<D>(ctrl: &mut UnixStream<D>, want: CtrlKind) -> Result<Vec<OwnedFd>>
where
  D: UdsDriver + UdsHandlePassDriver<RawHandle = RawFd>,
  D::Sock: AsRawFd,
{
  check_peer(ctrl.driver_sock().as_raw_fd())?;
  let buf = LocalBufMut::with_cap(CTRL_MSG_LEN);
  let mut fd_li: Vec<RawFd> = Vec::new();
  let (res, back) = ctrl
    .recv_with_handle(buf.slice_mut(..CTRL_MSG_LEN), &mut fd_li)
    .await;
  // Adopt every descriptor the kernel installed before any validation, so a
  // malformed header can never leak a raw descriptor out of the guard.
  let owned_li: Vec<OwnedFd> = fd_li
    .into_iter()
    .map(|fd| {
      // SAFETY: `recv_with_handle` returned each descriptor freshly installed
      // by the kernel and no other owner exists.
      unsafe { OwnedFd::from_raw_fd(fd) }
    })
    .collect();
  let (kind, fd_cnt) = read_ctrl(ctrl, back.into_inner(), res?).await?;
  if kind != want {
    return Err(RestartError::Protocol("unexpected control command"));
  }
  if owned_li.is_empty() || owned_li.len() > MAX_PASS_FD || owned_li.len() != fd_cnt as usize {
    return Err(RestartError::Protocol("descriptor count mismatch"));
  }
  Ok(owned_li)
}

/// Receives one listening descriptor and adopts it on `core`.
///
/// # Errors
///
/// Returns a transport failure, a message that does not carry exactly one
/// descriptor, or the driver adoption failure.
pub async fn recv_listener<D>(ctrl: &mut UnixStream<D>, core: NetCore<D>) -> Result<TcpListener<D>>
where
  D: TcpDriver + UdsDriver + UdsHandlePassDriver<RawHandle = RawFd> + NetStdDriver,
  D::Sock: AsRawFd,
{
  let mut listener_li = recv_listener_li(ctrl, core).await?;
  if listener_li.len() != 1 {
    return Err(RestartError::Protocol("expected exactly one listener"));
  }
  listener_li
    .pop()
    .ok_or(RestartError::Protocol("expected exactly one listener"))
}

/// Receives every listening descriptor and adopts each on `core`.
///
/// # Errors
///
/// Returns a transport failure, a message without descriptors, or the first
/// driver adoption failure. Already adopted listeners close on the error path.
pub async fn recv_listener_li<D>(
  ctrl: &mut UnixStream<D>,
  core: NetCore<D>,
) -> Result<Vec<TcpListener<D>>>
where
  D: TcpDriver + UdsDriver + UdsHandlePassDriver<RawHandle = RawFd> + NetStdDriver,
  D::Sock: AsRawFd,
{
  // From here on every descriptor is owned, so an adoption failure closes the
  // rest instead of leaking them.
  let owned_li = recv_fd_li(ctrl, CtrlKind::Handoff).await?;
  let mut listener_li = Vec::with_capacity(owned_li.len());
  for owned in owned_li {
    let std_sock = StdTcpListener::from(owned);
    listener_li.push(TcpListener::from_std(core.clone(), std_sock)?);
  }
  Ok(listener_li)
}

/// Acknowledges a handoff.
///
/// # Errors
///
/// Returns the transport failure.
pub async fn send_ack<D: UdsDriver>(ctrl: &mut UnixStream<D>) -> Result<()> {
  let msg = encode_ctrl(CtrlKind::Ack, 0);
  let (res, _) = ctrl.write_all(LocalBuf::copy_from_slice(&msg)).await;
  res?;
  Ok(())
}

/// Waits for the peer's acknowledgement.
///
/// # Errors
///
/// Returns the transport failure, an early close, or a malformed header.
pub async fn recv_ack<D: UdsDriver>(ctrl: &mut UnixStream<D>) -> Result<()> {
  match read_ctrl(ctrl, LocalBufMut::with_cap(CTRL_MSG_LEN), 0).await? {
    (CtrlKind::Ack, 0) => Ok(()),
    _ => Err(RestartError::Protocol("invalid acknowledgement")),
  }
}

/// Completes a header without consuming any part of the next frame.
async fn read_ctrl<D: UdsDriver>(
  ctrl: &mut UnixStream<D>,
  msg: LocalBufMut,
  filled: usize,
) -> Result<(CtrlKind, u8)> {
  let (res, view) = ctrl.read_exact(msg.slice_mut(filled..CTRL_MSG_LEN)).await;
  res?;
  let msg = view.into_inner();
  decode_ctrl(msg.as_slice()).ok_or(RestartError::Protocol("invalid control header"))
}

/// Credentials belong to the connected socket, including peers queued before accept.
fn check_peer(fd: RawFd) -> Result<()> {
  let uid = peer_uid(fd).map_err(|err| RestartError::Io(err.into()))?;
  // SAFETY: geteuid has no preconditions.
  if uid != unsafe { libc::geteuid() } {
    return Err(RestartError::Unauthorized);
  }
  Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid(fd: RawFd) -> io::Result<libc::uid_t> {
  use std::mem::{MaybeUninit, size_of};

  use libc::{SO_PEERCRED, SOL_SOCKET, getsockopt, socklen_t, ucred};

  let mut cred = MaybeUninit::<ucred>::uninit();
  let mut len = size_of::<ucred>() as socklen_t;
  // SAFETY: cred points to writable storage of exactly len bytes.
  if unsafe {
    getsockopt(
      fd,
      SOL_SOCKET,
      SO_PEERCRED,
      cred.as_mut_ptr().cast(),
      &raw mut len,
    )
  } != 0
  {
    return Err(io::Error::last_os_error());
  }
  if len as usize != size_of::<ucred>() {
    return Err(io::ErrorKind::InvalidData.into());
  }
  // SAFETY: the kernel returned a complete ucred.
  Ok(unsafe { cred.assume_init() }.uid)
}

#[cfg(any(
  target_vendor = "apple",
  target_os = "freebsd",
  target_os = "netbsd",
  target_os = "openbsd",
  target_os = "dragonfly"
))]
fn peer_uid(fd: RawFd) -> io::Result<libc::uid_t> {
  let (mut uid, mut gid) = (0, 0);
  // SAFETY: both output pointers are valid for the duration of the call.
  if unsafe { libc::getpeereid(fd, &raw mut uid, &raw mut gid) } != 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(uid)
}

#[cfg(not(any(
  target_os = "linux",
  target_os = "android",
  target_vendor = "apple",
  target_os = "freebsd",
  target_os = "netbsd",
  target_os = "openbsd",
  target_os = "dragonfly"
)))]
fn peer_uid(_: RawFd) -> io::Result<libc::uid_t> {
  Err(io::ErrorKind::Unsupported.into())
}

/// Binds a control listener at `path`, removing a stale entry first.
///
/// The caller provides a private directory owned by the service (mode 0700)
/// under trusted ancestors. This isolates the socket from the moment of bind.
/// Both endpoints also check the effective UID before passing descriptors.
///
/// # Errors
///
/// Returns the stale-entry removal, bind or permission failure.
pub fn bind_ctrl<D: UdsDriver>(
  core: NetCore<D>,
  path: impl AsRef<Path>,
) -> Result<UnixListener<D>> {
  let path = path.as_ref();
  let parent = path
    .parent()
    .filter(|p| !p.as_os_str().is_empty())
    .unwrap_or(Path::new("."));
  let dir = fs::metadata(parent).map_err(|err| RestartError::Io(err.into()))?;
  // SAFETY: geteuid has no preconditions.
  if dir.uid() != unsafe { libc::geteuid() } || dir.mode() & 0o077 != 0 {
    return Err(RestartError::Unauthorized);
  }
  match fs::remove_file(path) {
    Ok(()) => {}
    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
    Err(err) => return Err(RestartError::Io(err.into())),
  }
  let listener = UnixListener::bind(core, path)?;
  fs::set_permissions(path, Permissions::from_mode(0o600))
    .map_err(|err| RestartError::Io(err.into()))?;
  Ok(listener)
}
