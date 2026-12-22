//! Linux kernel acceleration for zero-downtime restarts.
//!
//! Two BPF maps describe the routing state:
//!
//! - an `ARRAY` map with one `active_gen` slot and one `core_cnt` slot;
//! - a `SOCKARRAY` map with [`GEN_CNT`] generations of [`CORE_SLOT_CNT`]
//!   listener slots each.
//!
//! The program built by [`BpfProg`] is attached with
//! `SO_ATTACH_REUSEPORT_EBPF`. A new instance publishes its per-core listeners
//! into the idle generation, flips `active_gen`, reports `READY=1`, and only
//! then tells the old instance to drain. With
//! `net.ipv4.tcp_migrate_req = 1` the kernel also moves not-yet-accepted TCP
//! connections from the old generation's sockets to the active one.
//!
//! Loading programs and creating `SOCKARRAY` maps needs `CAP_BPF` and
//! `CAP_NET_ADMIN` (or root). [`KernelRouter::create`] forwards the kernel
//! errno, so a caller can fall back to the `SCM_RIGHTS` handover path.

use std::{
  ffi::c_void,
  fs::read_to_string,
  io,
  mem::size_of,
  os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

use crate::{
  CORE_SLOT_CNT, DcidRoute, GEN_CNT,
  bpf::{BpfProg, CFG_ACTIVE_GEN_KEY, CFG_CORE_CNT_KEY, CFG_MAP_ENTRY_CNT, SOCK_MAP_ENTRY_CNT},
};

/// `BPF_MAP_CREATE`.
const BPF_MAP_CREATE: i32 = 0;
/// `BPF_MAP_UPDATE_ELEM`.
const BPF_MAP_UPDATE_ELEM: i32 = 2;
/// `BPF_MAP_DELETE_ELEM`.
const BPF_MAP_DELETE_ELEM: i32 = 3;
/// `BPF_PROG_LOAD`.
const BPF_PROG_LOAD: i32 = 5;
/// `BPF_MAP_TYPE_ARRAY`.
const BPF_MAP_TYPE_ARRAY: u32 = 2;
/// `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`.
const BPF_MAP_TYPE_REUSEPORT_SOCKARRAY: u32 = 20;
/// `BPF_PROG_TYPE_SK_REUSEPORT`.
const BPF_PROG_TYPE_SK_REUSEPORT: u32 = 21;
/// `BPF_SK_REUSEPORT_SELECT_OR_MIGRATE`, available since Linux 5.14.
const BPF_SK_REUSEPORT_SELECT_OR_MIGRATE: u32 = 40;
/// Attach type of a program that only selects a socket.
const EXPECTED_ATTACH_NONE: u32 = 0;
/// `BPF_ANY`.
const BPF_ANY: u64 = 0;
/// Program license required for reuseport helpers.
const PROG_LICENSE: &[u8] = b"GPL\0";
/// Program debug name visible in `bpftool`.
const PROG_NAME: &[u8] = b"hio_restart";
/// Sysctl that moves pending TCP handshakes with the active generation.
const MIGRATE_REQ_PATH: &str = "/proc/sys/net/ipv4/tcp_migrate_req";

/// `union bpf_attr` prefix for `BPF_MAP_CREATE`.
#[repr(C)]
#[derive(Default)]
struct MapCreateAttr {
  /// Map kind.
  map_type: u32,
  /// Key width.
  key_size: u32,
  /// Value width.
  value_size: u32,
  /// Entry count.
  max_entries: u32,
  /// Creation flags.
  map_flags: u32,
  /// Inner map descriptor for map-in-map types.
  inner_map_fd: u32,
  /// NUMA node, or zero.
  numa_node: u32,
  /// Debug name.
  map_name: [u8; 16],
  /// Bound interface index.
  map_ifindex: u32,
  /// BTF descriptor.
  btf_fd: u32,
  /// BTF key type.
  btf_key_type_id: u32,
  /// BTF value type.
  btf_value_type_id: u32,
  /// BTF vmlinux value type.
  btf_vmlinux_value_type_id: u32,
  /// Type specific extra value.
  map_extra: u64,
}

/// `union bpf_attr` prefix for `BPF_MAP_UPDATE_ELEM`.
#[repr(C)]
struct MapElemAttr {
  /// Target map.
  map_fd: u32,
  /// Alignment gap before the 64-bit key, zeroed for the kernel.
  _pad: u32,
  /// Pointer to the key.
  key: u64,
  /// Pointer to the value.
  value: u64,
  /// Update flags.
  flags: u64,
}

/// `union bpf_attr` prefix for `BPF_MAP_DELETE_ELEM`.
#[repr(C)]
struct MapDeleteAttr {
  /// Target map.
  map_fd: u32,
  /// Alignment gap before the 64-bit key, zeroed for the kernel.
  _pad: u32,
  /// Pointer to the key.
  key: u64,
}

/// `union bpf_attr` prefix for `BPF_PROG_LOAD`.
#[repr(C)]
#[derive(Default)]
struct ProgLoadAttr {
  /// Program kind.
  prog_type: u32,
  /// Instruction count.
  insn_cnt: u32,
  /// Instruction array pointer.
  insns: u64,
  /// License string pointer.
  license: u64,
  /// Verifier log level.
  log_level: u32,
  /// Verifier log capacity.
  log_size: u32,
  /// Verifier log pointer.
  log_buf: u64,
  /// Kernel version for classic programs.
  kern_version: u32,
  /// Load flags.
  prog_flags: u32,
  /// Debug name.
  prog_name: [u8; 16],
  /// Bound interface index.
  prog_ifindex: u32,
  /// Expected attach type.
  expected_attach_type: u32,
  /// BTF descriptor.
  prog_btf_fd: u32,
  /// Function info record size.
  func_info_rec_size: u32,
  /// Function info pointer.
  func_info: u64,
  /// Function info count.
  func_info_cnt: u32,
  /// Line info record size.
  line_info_rec_size: u32,
  /// Line info pointer.
  line_info: u64,
  /// Line info count.
  line_info_cnt: u32,
  /// Attach BTF id.
  attach_btf_id: u32,
  /// Attach program descriptor.
  attach_prog_fd: u32,
  /// Core relocation count, zero without a BTF relocation section.
  ///
  /// The field also fills the four-byte gap older kernels check as trailing
  /// bytes, so leaving it implicit would let stack garbage reach the kernel.
  core_relo_cnt: u32,
  /// Descriptor array pointer.
  fd_array: u64,
}

/// Issued `bpf(2)` calls.
///
/// # Safety
///
/// `attr` must point to a `union bpf_attr` whose leading layout matches the
/// command and to at least `size` readable bytes.
unsafe fn bpf(cmd: i32, attr: *const c_void, size: u32) -> io::Result<i32> {
  // SAFETY: the caller guarantees the attribute layout; `bpf` copies it before
  // returning and keeps no pointer.
  let ret = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr, size) };
  if ret < 0 {
    Err(io::Error::last_os_error())
  } else {
    Ok(ret as i32)
  }
}

/// Creates a map with 32-bit keys and 32-bit values.
fn create_map(map_type: u32, entry_cnt: u32, name: &[u8]) -> io::Result<OwnedFd> {
  let mut attr = MapCreateAttr {
    map_type,
    key_size: size_of::<u32>() as u32,
    value_size: size_of::<u32>() as u32,
    max_entries: entry_cnt,
    ..MapCreateAttr::default()
  };
  let n = name.len().min(attr.map_name.len());
  attr.map_name[..n].copy_from_slice(&name[..n]);
  // SAFETY: `attr` is a fully initialized `MapCreateAttr`, which is the
  // documented `BPF_MAP_CREATE` prefix of `union bpf_attr`.
  let fd = unsafe {
    bpf(
      BPF_MAP_CREATE,
      (&raw const attr).cast::<c_void>(),
      size_of::<MapCreateAttr>() as u32,
    )?
  };
  // SAFETY: `fd` is a fresh descriptor returned by `bpf` and not owned twice.
  Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Loads `prog` and returns its descriptor.
///
/// If the kernel rejects the migrate-aware attach type with `EINVAL` (some
/// pre-5.14 kernels may), the load is retried with `0`, which current kernels
/// map to the plain select type.
fn load_prog(prog: &BpfProg) -> io::Result<OwnedFd> {
  let insn_bytes = prog.encode();
  match load_prog_with(prog, &insn_bytes, BPF_SK_REUSEPORT_SELECT_OR_MIGRATE) {
    Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
      load_prog_with(prog, &insn_bytes, EXPECTED_ATTACH_NONE)
    }
    other => other,
  }
}

/// Issues one `BPF_PROG_LOAD` with `attach_type`.
fn load_prog_with(prog: &BpfProg, insn_bytes: &[u8], attach_type: u32) -> io::Result<OwnedFd> {
  let mut attr = ProgLoadAttr {
    prog_type: BPF_PROG_TYPE_SK_REUSEPORT,
    insn_cnt: prog.insn_li.len() as u32,
    insns: insn_bytes.as_ptr() as u64,
    license: PROG_LICENSE.as_ptr() as u64,
    expected_attach_type: attach_type,
    ..ProgLoadAttr::default()
  };
  attr.prog_name[..PROG_NAME.len()].copy_from_slice(PROG_NAME);
  // SAFETY: `insn_bytes` and `PROG_LICENSE` outlive the call, and `attr` uses
  // the documented `BPF_PROG_LOAD` prefix of `union bpf_attr`.
  let fd = unsafe {
    bpf(
      BPF_PROG_LOAD,
      (&raw const attr).cast::<c_void>(),
      size_of::<ProgLoadAttr>() as u32,
    )?
  };
  // SAFETY: fresh descriptor returned by `bpf`.
  Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Slot count outside the compiled layout.
const ERR_SLOT_CNT: &str = "listener slot count must be in 1..=CORE_SLOT_CNT";
/// Generation outside the dual-generation layout.
const ERR_GEN: &str = "generation outside the socket array";
/// `(gen_id, core_id)` outside the socket array.
const ERR_SOCK_SLOT: &str = "generation or core outside the socket array";

/// Rejects a slot count outside the compiled layout.
fn check_slot_cnt(slot_cnt: u32) -> io::Result<()> {
  if slot_cnt == 0 || slot_cnt > CORE_SLOT_CNT {
    return Err(io::Error::new(io::ErrorKind::InvalidInput, ERR_SLOT_CNT));
  }
  Ok(())
}

/// Rejects a generation outside the dual-generation layout.
fn check_gen(gen_id: u8) -> io::Result<()> {
  if gen_id >= GEN_CNT {
    return Err(io::Error::new(io::ErrorKind::InvalidInput, ERR_GEN));
  }
  Ok(())
}

/// Rejects a `(gen_id, core_id)` outside the socket array.
fn check_sock_slot(slot_cnt: u32, gen_id: u8, core_id: u8) -> io::Result<()> {
  if gen_id >= GEN_CNT || (core_id as u32) >= slot_cnt {
    return Err(io::Error::new(io::ErrorKind::InvalidInput, ERR_SOCK_SLOT));
  }
  Ok(())
}

/// Updates one 32-bit map entry.
fn update_u32(map_fd: RawFd, key: u32, val: u32) -> io::Result<()> {
  let attr = MapElemAttr {
    map_fd: map_fd as u32,
    _pad: 0,
    key: (&raw const key) as u64,
    value: (&raw const val) as u64,
    flags: BPF_ANY,
  };
  // SAFETY: both pointers reference live locals and `attr` is the documented
  // `BPF_MAP_UPDATE_ELEM` prefix.
  unsafe {
    bpf(
      BPF_MAP_UPDATE_ELEM,
      (&raw const attr).cast::<c_void>(),
      size_of::<MapElemAttr>() as u32,
    )?;
  }
  Ok(())
}

/// Kernel routing state shared by every worker of one generation.
pub struct KernelRouter {
  /// `ARRAY` map holding `active_gen` and `core_cnt`.
  cfg: OwnedFd,
  /// `SOCKARRAY` map holding both generations.
  sock: OwnedFd,
  /// Loaded `SK_REUSEPORT` program.
  prog: OwnedFd,
  /// Listeners reserved per generation.
  slot_cnt: u32,
}

impl KernelRouter {
  /// Creates the maps and the program.
  ///
  /// # Errors
  ///
  /// Forwards the kernel errno, typically `EPERM` without `CAP_BPF` /
  /// `CAP_NET_ADMIN`, `EINVAL` with more slots than the layout reserves, or a
  /// verifier rejection.
  pub fn create(slot_cnt: u32) -> io::Result<Self> {
    check_slot_cnt(slot_cnt)?;
    let cfg = create_map(BPF_MAP_TYPE_ARRAY, CFG_MAP_ENTRY_CNT, b"hio_cfg")?;
    let sock = create_map(
      BPF_MAP_TYPE_REUSEPORT_SOCKARRAY,
      SOCK_MAP_ENTRY_CNT,
      b"hio_sock",
    )?;
    let prog = load_prog(&BpfProg::reuseport_route(cfg.as_raw_fd(), sock.as_raw_fd()))?;
    Ok(Self {
      cfg,
      sock,
      prog,
      slot_cnt,
    })
  }

  /// Rebinds the router to map and program descriptors received over
  /// `SCM_RIGHTS`.
  ///
  /// The descriptors are adopted as is; the previous instance keeps its own
  /// references, so both generations observe the same maps during the switch.
  ///
  /// # Errors
  ///
  /// Returns an out-of-range slot count.
  pub fn from_fd_li(fd_li: [OwnedFd; 3], slot_cnt: u32) -> io::Result<Self> {
    check_slot_cnt(slot_cnt)?;
    let [cfg, sock, prog] = fd_li;
    Ok(Self {
      cfg,
      sock,
      prog,
      slot_cnt,
    })
  }

  /// Publishes `active_gen` in the configuration map.
  ///
  /// # Errors
  ///
  /// Returns an out-of-range generation or the map update failure.
  pub fn set_active_gen(&self, gen_id: u8) -> io::Result<()> {
    check_gen(gen_id)?;
    update_u32(self.cfg.as_raw_fd(), CFG_ACTIVE_GEN_KEY, gen_id as u32)
  }

  /// Publishes the live worker-core count used by the TCP hash fan-out.
  ///
  /// # Errors
  ///
  /// Forwards the map update failure.
  pub fn set_core_cnt(&self, core_cnt: u32) -> io::Result<()> {
    if core_cnt > self.slot_cnt {
      return Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "core count exceeds the configured listener slots",
      ));
    }
    update_u32(self.cfg.as_raw_fd(), CFG_CORE_CNT_KEY, core_cnt)
  }

  /// Installs `listener_fd` in the slot owned by `(gen_id, core_id)`.
  ///
  /// The socket must carry `SO_REUSEPORT` and, for `SOCKARRAY` acceptance, be
  /// in the `TCP_LISTEN` state; [`hio_tcp::TcpListener::bind_reused`] provides
  /// both. A socket owns at most one slot, so a generation switch publishes
  /// freshly bound listeners instead of moving the old descriptors.
  ///
  /// # Errors
  ///
  /// Returns an out-of-range slot or the map update failure.
  pub fn insert_sock(&self, gen_id: u8, core_id: u8, listener_fd: RawFd) -> io::Result<()> {
    if listener_fd < 0 {
      return Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "listener descriptor must be non-negative",
      ));
    }
    check_sock_slot(self.slot_cnt, gen_id, core_id)?;
    update_u32(
      self.sock.as_raw_fd(),
      DcidRoute::new(gen_id, core_id).sock_index(),
      listener_fd as u32,
    )
  }

  /// Removes the slot owned by `(gen_id, core_id)`.
  ///
  /// Removing a slot that is already empty reports `ENOENT`; [`Self::clear_gen`]
  /// treats that as already clear.
  ///
  /// # Errors
  ///
  /// Returns an out-of-range slot or the map delete failure.
  pub fn remove_sock(&self, gen_id: u8, core_id: u8) -> io::Result<()> {
    check_sock_slot(self.slot_cnt, gen_id, core_id)?;
    let key = DcidRoute::new(gen_id, core_id).sock_index();
    let attr = MapDeleteAttr {
      map_fd: self.sock.as_raw_fd() as u32,
      _pad: 0,
      key: (&raw const key) as u64,
    };
    // SAFETY: `key` references a live local and `attr` is the documented
    // `BPF_MAP_DELETE_ELEM` prefix.
    unsafe {
      bpf(
        BPF_MAP_DELETE_ELEM,
        (&raw const attr).cast::<c_void>(),
        size_of::<MapDeleteAttr>() as u32,
      )?;
    }
    Ok(())
  }

  /// Removes every slot of `gen_id`, ignoring slots that are already empty.
  ///
  /// The draining generation calls this once its last listener closed, so the
  /// next restart starts from a fully empty idle generation.
  ///
  /// # Errors
  ///
  /// Returns an out-of-range generation or the first delete failure other than
  /// `ENOENT`.
  pub fn clear_gen(&self, gen_id: u8) -> io::Result<()> {
    check_gen(gen_id)?;
    for core_id in 0..self.slot_cnt as u8 {
      match self.remove_sock(gen_id, core_id) {
        Ok(()) => {}
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
        Err(err) => return Err(err),
      }
    }
    Ok(())
  }

  /// Attaches the program to `listener_fd`.
  ///
  /// # Errors
  ///
  /// Forwards the `setsockopt` errno; a listener without `SO_REUSEPORT`
  /// reports `EINVAL`.
  pub fn attach(&self, listener_fd: RawFd) -> io::Result<()> {
    let prog_fd = self.prog.as_raw_fd();
    // SAFETY: `prog_fd` is a live `i32` and the option length matches it.
    let ret = unsafe {
      libc::setsockopt(
        listener_fd,
        libc::SOL_SOCKET,
        libc::SO_ATTACH_REUSEPORT_EBPF,
        (&raw const prog_fd).cast::<c_void>(),
        size_of::<i32>() as libc::socklen_t,
      )
    };
    if ret < 0 {
      Err(io::Error::last_os_error())
    } else {
      Ok(())
    }
  }

  /// Descriptors a new instance receives over `SCM_RIGHTS`: configuration map,
  /// socket map and program.
  #[inline]
  pub fn fd_li(&self) -> [RawFd; 3] {
    [
      self.cfg.as_raw_fd(),
      self.sock.as_raw_fd(),
      self.prog.as_raw_fd(),
    ]
  }

  /// Slot count reserved per generation.
  #[inline]
  pub const fn slot_cnt(&self) -> u32 {
    self.slot_cnt
  }
}

/// Reads `net.ipv4.tcp_migrate_req`, treating a missing file as disabled.
///
/// # Errors
///
/// Forwards a read failure other than `NotFound`.
pub fn migrate_req_enabled() -> io::Result<bool> {
  let text = match read_to_string(MIGRATE_REQ_PATH) {
    Ok(text) => text,
    Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
    Err(err) => return Err(err),
  };
  Ok(text.trim() == "1")
}

/// Hint printed by a caller that found `tcp_migrate_req` disabled.
pub const MIGRATE_REQ_HINT: &str =
  "set net.ipv4.tcp_migrate_req=1 so pending TCP handshakes follow active_gen";
