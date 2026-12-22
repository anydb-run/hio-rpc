//! Platform-independent builder for the `BPF_PROG_TYPE_SK_REUSEPORT` routing
//! program.
//!
//! The instruction array is constructed here, on every platform, so the byte
//! level layout and the routing decision can be tested on macOS or in an
//! unprivileged container. Only `KernelRouter` talks to the Linux `bpf()`
//! syscall.
//!
//! Routing rules, matching [`hio_quic_dcid::DcidRoute`]:
//!
//! - TCP and QUIC long-header packets go to the socket of the active
//!   generation, indexed by `hash % core_cnt`.
//! - QUIC 1-RTT packets carry their generation and core in the DCID and go back
//!   to the exact socket that owns the connection.
//! - Any other protocol, a truncated packet or a failed map lookup returns
//!   `SK_PASS`, letting the kernel fall back to the stock reuseport selection.

use core::mem::offset_of;

use hio_quic_dcid::LONG_HEADER_BIT;

#[cfg(any(test, feature = "test-support"))]
use self::sim::Sim;
use crate::{
  CORE_SLOT_CNT, DCID_TAG, GEN_CNT, SHORT_CORE_OFF, SHORT_GEN_OFF, SHORT_PREFIX_LEN, SHORT_TAG_OFF,
};

#[cfg(any(test, feature = "test-support"))]
mod sim;

/// Mirror of the stable prefix of the kernel `struct sk_reuseport_md`.
///
/// The offsets are derived with `offset_of!` instead of handwritten numbers, so
/// the program and its simulator cannot silently agree on a wrong ABI.
#[repr(C)]
struct SkReuseportMd {
  /// Start of directly accessible data, at the transport header.
  data: u64,
  /// End of directly accessible data.
  data_end: u64,
  /// Total packet length from the transport header.
  len: u32,
  /// Ethernet protocol.
  eth_protocol: u32,
  /// IP protocol.
  ip_protocol: u32,
  /// Whether the socket is bound to an INANY address.
  bind_inany: u32,
  /// Packet four-tuple hash.
  hash: u32,
}

/// Offset of `sk_reuseport_md::data`.
const CTX_DATA: i16 = offset_of!(SkReuseportMd, data) as i16;
/// Offset of `sk_reuseport_md::data_end`.
const CTX_DATA_END: i16 = offset_of!(SkReuseportMd, data_end) as i16;
/// Offset of `sk_reuseport_md::ip_protocol`.
const CTX_IP_PROTOCOL: i16 = offset_of!(SkReuseportMd, ip_protocol) as i16;
/// Offset of `sk_reuseport_md::hash`.
const CTX_HASH: i16 = offset_of!(SkReuseportMd, hash) as i16;

/// Stack slot holding a map key; `r10 - 4` is the first four-byte slot.
const STACK_KEY_OFF: i16 = -4;
/// Length of the UDP header preceding `sk_reuseport_md::data`'s QUIC payload.
const UDP_HDR_LEN: i32 = 8;
/// Offset of the QUIC tag byte inside a 1-RTT packet.
const QUIC_TAG_OFF: i16 = SHORT_TAG_OFF as i16;
/// Shift that scales a generation into the fixed socket-array stride.
const CORE_SHIFT: i32 = CORE_SLOT_CNT.trailing_zeros() as i32;
/// The shift form is only valid while the stride is a power of two.
const _: () = assert!(CORE_SLOT_CNT.is_power_of_two());

/// `IPPROTO_TCP`.
const IPPROTO_TCP: i32 = 6;
/// `IPPROTO_UDP`.
const IPPROTO_UDP: i32 = 17;

/// Bits of the opcode that encode the instruction class.
const CLASS_MASK: u8 = 0x07;
/// `BPF_JMP` instruction class.
const CLASS_JMP: u8 = 0x05;
/// `BPF_JMP32` instruction class, which the program never emits.
const CLASS_JMP32: u8 = 0x06;

/// `bpf_map_lookup_elem` helper id.
const HELPER_MAP_LOOKUP: i32 = 1;
/// `bpf_sk_select_reuseport` helper id.
const HELPER_SK_SELECT: i32 = 82;

/// `SK_PASS` return code.
const SK_PASS: i32 = 1;
/// Slot index of `active_gen` in the configuration array map.
pub const CFG_ACTIVE_GEN_KEY: u32 = 0;
/// Slot index of `core_cnt` in the configuration array map.
pub const CFG_CORE_CNT_KEY: u32 = 1;
/// Number of entries in the configuration array map, read by the Linux loader.
#[cfg(target_os = "linux")]
pub const CFG_MAP_ENTRY_CNT: u32 = 2;
/// Number of entries in the dual-generation socket array.
#[cfg(target_os = "linux")]
pub const SOCK_MAP_ENTRY_CNT: u32 = GEN_CNT as u32 * CORE_SLOT_CNT;

/// `BPF_LD | BPF_DW | BPF_IMM`.
const LD_IMM64: u8 = 0x18;
/// `BPF_LDX | BPF_MEM | BPF_W`.
const LDX_W: u8 = 0x61;
/// `BPF_LDX | BPF_MEM | BPF_B`.
const LDX_B: u8 = 0x71;
/// `BPF_LDX | BPF_MEM | BPF_DW`.
const LDX_DW: u8 = 0x79;
/// `BPF_STX | BPF_MEM | BPF_W`.
const STX_W: u8 = 0x63;
/// `BPF_ALU64 | BPF_MOV | BPF_X`.
const MOV_X: u8 = 0xbf;
/// `BPF_ALU64 | BPF_MOV | BPF_K`.
const MOV_K: u8 = 0xb7;
/// `BPF_ALU64 | BPF_ADD | BPF_K`.
const ADD_K: u8 = 0x07;
/// `BPF_ALU64 | BPF_ADD | BPF_X`.
const ADD_X: u8 = 0x0f;
/// `BPF_ALU64 | BPF_AND | BPF_K`.
const AND_K: u8 = 0x57;
/// `BPF_ALU64 | BPF_LSH | BPF_K`.
const LSH_K: u8 = 0x67;
/// `BPF_ALU64 | BPF_MOD | BPF_X`.
const MOD_X: u8 = 0x9f;
/// `BPF_JMP | BPF_JA`.
const JA: u8 = 0x05;
/// `BPF_JMP | BPF_JEQ | BPF_K`.
const JEQ_K: u8 = 0x15;
/// `BPF_JMP | BPF_JGT | BPF_X`.
const JGT_X: u8 = 0x2d;
/// `BPF_JMP | BPF_JGE | BPF_K`.
const JGE_K: u8 = 0x35;
/// `BPF_JMP | BPF_JGE | BPF_X`.
const JGE_X: u8 = 0x3d;
/// `BPF_JMP | BPF_JNE | BPF_K`.
const JNE_K: u8 = 0x55;
/// `BPF_JMP | BPF_CALL`.
const CALL: u8 = 0x85;
/// `BPF_JMP | BPF_EXIT`.
const EXIT: u8 = 0x95;

/// One classic/extended eBPF instruction in `struct bpf_insn` layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfInsn {
  /// Operation code.
  pub code: u8,
  /// Destination register in the low nibble.
  pub dst: u8,
  /// Source register in the high nibble.
  pub src: u8,
  /// Signed branch displacement, relative to the next instruction.
  pub off: i16,
  /// Immediate operand.
  pub imm: i32,
}

impl BpfInsn {
  /// Serializes the instruction to its 8-byte native-endian wire form.
  ///
  /// `struct bpf_insn` stores `off` and `imm` in host byte order, and the
  /// `dst`/`src` bitfield order flips with the host endianness.
  #[inline]
  pub fn encode(self) -> [u8; 8] {
    let mut out = [0_u8; 8];
    out[0] = self.code;
    #[cfg(target_endian = "little")]
    let reg = (self.dst & 0x0f) | (self.src << 4);
    #[cfg(target_endian = "big")]
    let reg = (self.src & 0x0f) | (self.dst << 4);
    out[1] = reg;
    out[2..4].copy_from_slice(&self.off.to_ne_bytes());
    out[4..8].copy_from_slice(&self.imm.to_ne_bytes());
    out
  }
}

/// A complete routing program with the map descriptors it was built against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfProg {
  /// Instruction array.
  pub insn_li: Vec<BpfInsn>,
  /// Configuration array map descriptor.
  pub cfg_map_fd: i32,
  /// Dual-generation socket array map descriptor.
  pub sock_map_fd: i32,
}

impl BpfProg {
  /// Builds the routing program against two already created map descriptors.
  pub fn reuseport_route(cfg_map_fd: i32, sock_map_fd: i32) -> Self {
    Self {
      insn_li: build_route(cfg_map_fd, sock_map_fd),
      cfg_map_fd,
      sock_map_fd,
    }
  }

  /// Serializes every instruction for `BPF_PROG_LOAD`.
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::with_capacity(self.insn_li.len() * 8);
    for insn in &self.insn_li {
      out.extend_from_slice(&insn.encode());
    }
    out
  }

  /// Checks the structural invariants the verifier relies on: a terminating
  /// exit, forward-only branches inside the array, no 32-bit jump class and no
  /// branch into the second half of a 64-bit immediate load.
  ///
  /// # Errors
  ///
  /// Returns a static description of the first violated invariant.
  pub fn validate(&self) -> Result<(), &'static str> {
    if self.insn_li.is_empty() {
      return Err("empty program");
    }
    let last = self.insn_li.len() - 1;
    if self.insn_li[last].code != EXIT {
      return Err("program does not end with exit");
    }
    if last > 0 && self.insn_li[last - 1].code == LD_IMM64 {
      return Err("program ends inside ld_imm64");
    }
    for (idx, insn) in self.insn_li.iter().enumerate() {
      if insn.code == LD_IMM64 {
        if idx + 1 >= self.insn_li.len() {
          return Err("ld_imm64 is missing its second slot");
        }
        continue;
      }
      if matches!(insn.code, CALL | EXIT) {
        continue;
      }
      let class = insn.code & CLASS_MASK;
      if class == CLASS_JMP32 {
        return Err("jmp32 instructions are not supported");
      }
      if class != CLASS_JMP {
        continue;
      }
      let target = idx as i32 + 1 + insn.off as i32;
      if target <= idx as i32 {
        return Err("jump is not forward");
      }
      if target as usize >= self.insn_li.len() {
        return Err("jump leaves the instruction array");
      }
      let target = target as usize;
      if target > 0 && self.insn_li[target - 1].code == LD_IMM64 {
        return Err("jump enters the second half of ld_imm64");
      }
    }
    Ok(())
  }

  /// Runs the program against a synthetic `sk_reuseport_md` and returns the
  /// socket slot passed to `bpf_sk_select_reuseport`.
  ///
  /// Returns `None` when the program falls through to `SK_PASS` without a
  /// selection, which is the kernel fallback path, and for a malformed
  /// instruction array that names a register outside the register file.
  #[cfg(any(test, feature = "test-support"))]
  pub fn simulate(&self, ctx: &SimCtx<'_>) -> Option<u32> {
    Sim::new(self, ctx).run()
  }
}

/// Synthetic packet and map state for [`BpfProg::simulate`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy)]
pub struct SimCtx<'a> {
  /// Value of `sk_reuseport_md::ip_protocol`.
  pub ip_protocol: u8,
  /// UDP datagram addressed by `sk_reuseport_md::data`: an eight-byte UDP
  /// header followed by the QUIC packet.
  pub payload: &'a [u8],
  /// Value of `sk_reuseport_md::hash`.
  pub hash: u32,
  /// Value of `active_gen` in the configuration map.
  pub active_gen: u32,
  /// Value of `core_cnt` in the configuration map.
  pub core_cnt: u32,
}

/// Small assembler that patches forward branches once their target is known.
struct Asm {
  /// Emitted instructions.
  insn_li: Vec<BpfInsn>,
}

impl Asm {
  /// Empty assembler.
  const fn new() -> Self {
    Self {
      insn_li: Vec::new(),
    }
  }

  /// Appends one instruction.
  fn push(&mut self, code: u8, dst: u8, src: u8, off: i16, imm: i32) -> usize {
    self.insn_li.push(BpfInsn {
      code,
      dst,
      src,
      off,
      imm,
    });
    self.insn_li.len() - 1
  }

  /// `dst = src`.
  fn mov_x(&mut self, dst: u8, src: u8) {
    self.push(MOV_X, dst, src, 0, 0);
  }

  /// `dst = imm`.
  fn mov_k(&mut self, dst: u8, imm: i32) {
    self.push(MOV_K, dst, 0, 0, imm);
  }

  /// `dst += imm`.
  fn add_k(&mut self, dst: u8, imm: i32) {
    self.push(ADD_K, dst, 0, 0, imm);
  }

  /// `dst += src`.
  fn add_x(&mut self, dst: u8, src: u8) {
    self.push(ADD_X, dst, src, 0, 0);
  }

  /// `dst &= imm`.
  fn and_k(&mut self, dst: u8, imm: i32) {
    self.push(AND_K, dst, 0, 0, imm);
  }

  /// `dst <<= imm`.
  fn lsh_k(&mut self, dst: u8, imm: i32) {
    self.push(LSH_K, dst, 0, 0, imm);
  }

  /// `dst %= src`.
  fn mod_x(&mut self, dst: u8, src: u8) {
    self.push(MOD_X, dst, src, 0, 0);
  }

  /// `dst = *(u32 *)(src + off)`.
  fn ldx_w(&mut self, dst: u8, src: u8, off: i16) {
    self.push(LDX_W, dst, src, off, 0);
  }

  /// `dst = *(u8 *)(src + off)`.
  fn ldx_b(&mut self, dst: u8, src: u8, off: i16) {
    self.push(LDX_B, dst, src, off, 0);
  }

  /// `dst = *(u64 *)(src + off)`.
  fn ldx_dw(&mut self, dst: u8, src: u8, off: i16) {
    self.push(LDX_DW, dst, src, off, 0);
  }

  /// `*(u32 *)(dst + off) = src`.
  fn stx_w(&mut self, dst: u8, off: i16, src: u8) {
    self.push(STX_W, dst, src, off, 0);
  }

  /// Loads a map descriptor into `dst` (pseudo instruction pair).
  fn ld_map(&mut self, dst: u8, fd: i32) {
    self.push(LD_IMM64, dst, 1, 0, fd);
    self.push(0, 0, 0, 0, 0);
  }

  /// `call imm`.
  fn call(&mut self, imm: i32) {
    self.push(CALL, 0, 0, 0, imm);
  }

  /// `exit`.
  fn exit(&mut self) {
    self.push(EXIT, 0, 0, 0, 0);
  }

  /// `ja off`, returned for later patching.
  fn ja(&mut self) -> usize {
    self.push(JA, 0, 0, 0, 0)
  }

  /// `if dst == imm goto off`.
  fn jeq_k(&mut self, dst: u8, imm: i32) -> usize {
    self.push(JEQ_K, dst, 0, 0, imm)
  }

  /// `if dst != imm goto off`.
  fn jne_k(&mut self, dst: u8, imm: i32) -> usize {
    self.push(JNE_K, dst, 0, 0, imm)
  }

  /// `if dst > src goto off`.
  fn jgt_x(&mut self, dst: u8, src: u8) -> usize {
    self.push(JGT_X, dst, src, 0, 0)
  }

  /// `if dst >= imm goto off`.
  fn jge_k(&mut self, dst: u8, imm: i32) -> usize {
    self.push(JGE_K, dst, 0, 0, imm)
  }

  /// `if dst >= src goto off`.
  fn jge_x(&mut self, dst: u8, src: u8) -> usize {
    self.push(JGE_X, dst, src, 0, 0)
  }

  /// Points the branch at `from` to the current end of the array.
  fn patch(&mut self, from: usize) {
    let off = self.insn_li.len() as i16 - from as i16 - 1;
    self.insn_li[from].off = off;
  }
}

/// Emits the routing program. See the module documentation for the rules.
fn build_route(cfg_map_fd: i32, sock_map_fd: i32) -> Vec<BpfInsn> {
  let mut a = Asm::new();
  a.mov_x(6, 1);
  a.ldx_w(2, 6, CTX_IP_PROTOCOL);
  let to_tcp = a.jeq_k(2, IPPROTO_TCP);
  let mut to_pass = vec![a.jne_k(2, IPPROTO_UDP)];

  // UDP: `data` starts at the UDP header, so skip it before reading QUIC.
  a.ldx_dw(7, 6, CTX_DATA);
  a.ldx_dw(8, 6, CTX_DATA_END);
  a.add_k(7, UDP_HDR_LEN);
  a.mov_x(0, 7);
  a.add_k(0, 1);
  to_pass.push(a.jgt_x(0, 8));
  a.ldx_b(0, 7, 0);
  a.and_k(0, LONG_HEADER_BIT as i32);
  let to_active = a.jne_k(0, 0);

  // 1-RTT: the DCID follows the first header byte.
  a.mov_x(0, 7);
  a.add_k(0, SHORT_PREFIX_LEN as i32);
  to_pass.push(a.jgt_x(0, 8));
  a.ldx_b(0, 7, QUIC_TAG_OFF);
  to_pass.push(a.jne_k(0, DCID_TAG as i32));
  a.ldx_b(9, 7, SHORT_GEN_OFF as i16);
  a.ldx_b(8, 7, SHORT_CORE_OFF as i16);
  to_pass.push(a.jge_k(9, GEN_CNT as i32));
  // core_cnt = cfg[1]
  a.mov_k(0, CFG_CORE_CNT_KEY as i32);
  a.stx_w(10, STACK_KEY_OFF, 0);
  a.ld_map(1, cfg_map_fd);
  a.mov_x(2, 10);
  a.add_k(2, STACK_KEY_OFF as i32);
  a.call(HELPER_MAP_LOOKUP);
  to_pass.push(a.jeq_k(0, 0));
  a.ldx_w(1, 0, 0);
  to_pass.push(a.jge_x(8, 1));
  a.mov_x(0, 8);
  a.lsh_k(9, CORE_SHIFT);
  a.add_x(0, 9);
  let to_select = a.ja();

  // TCP and long-header packets share the active generation.
  let active_idx = a.insn_li.len();
  a.patch(to_tcp);
  a.patch(to_active);
  // active_gen = cfg[0]
  a.mov_k(0, CFG_ACTIVE_GEN_KEY as i32);
  a.stx_w(10, STACK_KEY_OFF, 0);
  a.ld_map(1, cfg_map_fd);
  a.mov_x(2, 10);
  a.add_k(2, STACK_KEY_OFF as i32);
  a.call(HELPER_MAP_LOOKUP);
  to_pass.push(a.jeq_k(0, 0));
  a.ldx_w(9, 0, 0);
  to_pass.push(a.jge_k(9, GEN_CNT as i32));
  // core_cnt = cfg[1]
  a.mov_k(0, CFG_CORE_CNT_KEY as i32);
  a.stx_w(10, STACK_KEY_OFF, 0);
  a.ld_map(1, cfg_map_fd);
  a.mov_x(2, 10);
  a.add_k(2, STACK_KEY_OFF as i32);
  a.call(HELPER_MAP_LOOKUP);
  to_pass.push(a.jeq_k(0, 0));
  a.ldx_w(8, 0, 0);
  to_pass.push(a.jeq_k(8, 0));
  a.ldx_w(0, 6, CTX_HASH);
  a.mod_x(0, 8);
  a.lsh_k(9, CORE_SHIFT);
  a.add_x(0, 9);

  // select: r0 holds the socket slot.
  let select_idx = a.insn_li.len();
  a.patch(to_select);
  a.stx_w(10, STACK_KEY_OFF, 0);
  a.mov_x(1, 6);
  a.ld_map(2, sock_map_fd);
  a.mov_x(3, 10);
  a.add_k(3, STACK_KEY_OFF as i32);
  a.mov_k(4, 0);
  a.call(HELPER_SK_SELECT);
  a.mov_k(0, SK_PASS);
  a.exit();

  // pass: fall back to the stock kernel selection.
  let pass_idx = a.insn_li.len();
  for &from in &to_pass {
    a.patch(from);
  }
  a.mov_k(0, SK_PASS);
  a.exit();

  // Keep the label indices obviously used and catch accidental rewrites.
  debug_assert!(active_idx < select_idx && select_idx < pass_idx);
  a.insn_li
}
