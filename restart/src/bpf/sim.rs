//! Interpreter for the eBPF subset emitted by the routing builder.
//!
//! The simulator resolves synthetic addresses instead of touching a real
//! `sk_reuseport_md`, so the generation and core decision can be unit tested on
//! any platform.

use super::{
  ADD_K, ADD_X, AND_K, BpfInsn, BpfProg, CALL, CFG_ACTIVE_GEN_KEY, CFG_CORE_CNT_KEY, CTX_DATA,
  CTX_DATA_END, CTX_HASH, CTX_IP_PROTOCOL, EXIT, HELPER_MAP_LOOKUP, HELPER_SK_SELECT, JA, JEQ_K,
  JGE_K, JGE_X, JGT_X, JNE_K, LD_IMM64, LDX_B, LDX_DW, LDX_W, LSH_K, MOD_X, MOV_K, MOV_X, STX_W,
  SimCtx,
};

/// Base address of the synthetic `sk_reuseport_md`.
const CTX_BASE: u64 = 0x1000_0000;
/// Base address of the synthetic packet payload.
const DATA_BASE: u64 = 0x2000_0000;
/// Base address of the synthetic stack frame.
const FP_BASE: u64 = 0x3000_0000;
/// Base address of the synthetic map values.
const MAP_BASE: u64 = 0x4000_0000;
/// Size of the synthetic `sk_reuseport_md` window.
const CTX_WINDOW: u64 = 64;
/// Number of general registers, `r0` through `r10`.
const REG_CNT: usize = 11;
/// Size of the eBPF stack frame addressed through `r10`.
const STACK_LEN: usize = 64;

/// Interpreter state for one program run.
pub(super) struct Sim<'a> {
  /// Instruction array.
  insn_li: &'a [BpfInsn],
  /// Synthetic context.
  ctx: &'a SimCtx<'a>,
  /// General registers.
  reg: [u64; REG_CNT],
  /// 64-byte stack frame addressed through `r10`.
  stack: [u8; STACK_LEN],
  /// Slot passed to `bpf_sk_select_reuseport`.
  chosen: Option<u32>,
  /// Program counter.
  pc: usize,
  /// Remaining step budget.
  budget: usize,
}

impl<'a> Sim<'a> {
  /// Fresh interpreter state.
  pub(super) fn new(prog: &'a BpfProg, ctx: &'a SimCtx<'a>) -> Self {
    let mut reg = [0_u64; REG_CNT];
    reg[1] = CTX_BASE;
    reg[10] = FP_BASE;
    Self {
      insn_li: &prog.insn_li,
      ctx,
      reg,
      stack: [0_u8; STACK_LEN],
      chosen: None,
      pc: 0,
      budget: prog.insn_li.len().saturating_mul(8).saturating_add(64),
    }
  }

  /// Runs until `exit`, the budget runs out, or the program leaves the array.
  pub(super) fn run(mut self) -> Option<u32> {
    while self.pc < self.insn_li.len() && self.budget > 0 {
      self.budget -= 1;
      let insn = self.insn_li[self.pc];
      self.pc += 1;
      // `BpfInsn` fields are public, so a caller may hand in an out-of-range
      // register; report the program as unrunnable instead of panicking.
      if insn.dst as usize >= REG_CNT || insn.src as usize >= REG_CNT {
        return None;
      }
      match insn.code {
        LD_IMM64 => {
          self.reg[insn.dst as usize] = insn.imm as i64 as u64;
          self.pc += 1;
        }
        LDX_W => self.reg[insn.dst as usize] = self.load(self.addr(insn.src, insn.off), 4),
        LDX_B => self.reg[insn.dst as usize] = self.load(self.addr(insn.src, insn.off), 1),
        LDX_DW => self.reg[insn.dst as usize] = self.load(self.addr(insn.src, insn.off), 8),
        STX_W => self.store(
          self.addr(insn.dst, insn.off),
          self.reg[insn.src as usize] as u32,
        ),
        MOV_X => self.reg[insn.dst as usize] = self.reg[insn.src as usize],
        MOV_K => self.reg[insn.dst as usize] = insn.imm as i64 as u64,
        ADD_K => {
          let dst = insn.dst as usize;
          self.reg[dst] = self.reg[dst].wrapping_add(insn.imm as i64 as u64);
        }
        ADD_X => {
          let dst = insn.dst as usize;
          self.reg[dst] = self.reg[dst].wrapping_add(self.reg[insn.src as usize]);
        }
        AND_K => {
          let dst = insn.dst as usize;
          self.reg[dst] &= insn.imm as u64;
        }
        LSH_K => {
          let dst = insn.dst as usize;
          self.reg[dst] = self.reg[dst].wrapping_shl(insn.imm as u32);
        }
        MOD_X => {
          let dst = insn.dst as usize;
          let rhs = self.reg[insn.src as usize];
          self.reg[dst] = if rhs == 0 { 0 } else { self.reg[dst] % rhs };
        }
        JA => self.branch(insn.off),
        JEQ_K => {
          if self.reg[insn.dst as usize] == insn.imm as i64 as u64 {
            self.branch(insn.off);
          }
        }
        JNE_K => {
          if self.reg[insn.dst as usize] != insn.imm as i64 as u64 {
            self.branch(insn.off);
          }
        }
        JGT_X => {
          if self.reg[insn.dst as usize] > self.reg[insn.src as usize] {
            self.branch(insn.off);
          }
        }
        JGE_K => {
          if self.reg[insn.dst as usize] >= insn.imm as i64 as u64 {
            self.branch(insn.off);
          }
        }
        JGE_X => {
          if self.reg[insn.dst as usize] >= self.reg[insn.src as usize] {
            self.branch(insn.off);
          }
        }
        CALL => self.call(insn.imm),
        EXIT => return self.chosen,
        _ => return None,
      }
    }
    None
  }

  /// Applies a signed branch displacement.
  fn branch(&mut self, off: i16) {
    let next = self.pc as i64 + off as i64;
    self.pc = next.max(0) as usize;
  }

  /// Address formed by `reg[src] + off`.
  fn addr(&self, src: u8, off: i16) -> u64 {
    self.reg[src as usize].wrapping_add(off as i64 as u64)
  }

  /// Reads `width` bytes at `addr`.
  fn load(&self, addr: u64, width: u8) -> u64 {
    if (CTX_BASE..CTX_BASE + CTX_WINDOW).contains(&addr) {
      return self.load_ctx(addr);
    }
    if (MAP_BASE..MAP_BASE + CTX_WINDOW).contains(&addr) {
      let key = (addr - MAP_BASE) / 8;
      return match key {
        x if x == CFG_ACTIVE_GEN_KEY as u64 => self.ctx.active_gen as u64,
        x if x == CFG_CORE_CNT_KEY as u64 => self.ctx.core_cnt as u64,
        _ => 0,
      };
    }
    if addr >= DATA_BASE && addr < DATA_BASE + self.ctx.payload.len() as u64 {
      return self.load_bytes(self.ctx.payload, (addr - DATA_BASE) as usize, width);
    }
    if addr <= FP_BASE && addr > FP_BASE - self.stack.len() as u64 {
      return self.load_bytes(&self.stack, (FP_BASE - addr) as usize, width);
    }
    0
  }

  /// Reads a field of the synthetic `sk_reuseport_md`.
  fn load_ctx(&self, addr: u64) -> u64 {
    match addr - CTX_BASE {
      x if x == CTX_DATA as u64 => DATA_BASE,
      x if x == CTX_DATA_END as u64 => DATA_BASE + self.ctx.payload.len() as u64,
      x if x == CTX_IP_PROTOCOL as u64 => self.ctx.ip_protocol as u64,
      x if x == CTX_HASH as u64 => self.ctx.hash as u64,
      _ => 0,
    }
  }

  /// Reads `width` little-endian bytes from `buf[off..]`.
  fn load_bytes(&self, buf: &[u8], off: usize, width: u8) -> u64 {
    let end = off.saturating_add(width as usize);
    let Some(slice) = buf.get(off..end) else {
      return 0;
    };
    let mut out = 0_u64;
    for (shift, byte) in slice.iter().enumerate() {
      out |= (*byte as u64) << (shift * 8);
    }
    out
  }

  /// Writes a 32-bit value to the stack.
  fn store(&mut self, addr: u64, val: u32) {
    if addr <= FP_BASE && addr > FP_BASE - self.stack.len() as u64 {
      let off = (FP_BASE - addr) as usize;
      if let Some(slice) = self.stack.get_mut(off..off + 4) {
        slice.copy_from_slice(&val.to_le_bytes());
      }
    }
  }

  /// Executes a helper call.
  fn call(&mut self, id: i32) {
    match id {
      HELPER_MAP_LOOKUP => {
        if self.reg[1] != 0 {
          let key_addr = self.reg[2];
          let key = self.load(key_addr, 4) as u32;
          self.reg[0] = MAP_BASE + key as u64 * 8;
        }
      }
      HELPER_SK_SELECT => {
        let key_addr = self.reg[3];
        self.chosen = Some(self.load(key_addr, 4) as u32);
        self.reg[0] = 0;
      }
      _ => self.reg[0] = 0,
    }
  }
}
