//! Plane masks, path metadata, freshness views, and ECF/BLEST multi-path selection.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use hio_quic_core::recovery::PathTelemetry;

const DEFAULT_COLD_PROBE_INTERVAL: u32 = 16;
const DEFAULT_STALE_PENALTY_US: u64 = 500;
const DEFAULT_BLEST_SKEW_NUM: u64 = 3;
const DEFAULT_BLEST_SKEW_DEN: u64 = 1;
const UNKNOWN_RTT_US: u64 = 5_000;

/// Network reachability class for an endpoint path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum NetClass {
  /// Private datacenter or VPC network (plaintext CRC32C eligible).
  #[default]
  Private,
  /// Public or cross-region WAN network (mTLS AEAD required).
  Public,
}

/// Traffic plane isolating latency-critical control, foreground data, and background bulk flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Plane {
  /// Consensus heartbeats, votes, and lease renewals.
  Control,
  /// Low-latency KV 2PC and point reads/writes.
  Data,
  /// Bulk EC stripe repair, SST compaction, and object streaming.
  Bulk,
}

/// Bitmask of [`Plane`] capabilities allowed on a path endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlaneMask(pub u8);

impl PlaneMask {
  /// Allows [`Plane::Control`].
  pub const CONTROL: Self = Self(1 << 0);
  /// Allows [`Plane::Data`].
  pub const DATA: Self = Self(1 << 1);
  /// Allows [`Plane::Bulk`].
  pub const BULK: Self = Self(1 << 2);
  /// Allows all three traffic planes.
  pub const ALL: Self = Self(0b111);

  /// Constructs a mask containing a single plane.
  #[must_use]
  #[inline]
  pub const fn from_plane(plane: Plane) -> Self {
    match plane {
      Plane::Control => Self::CONTROL,
      Plane::Data => Self::DATA,
      Plane::Bulk => Self::BULK,
    }
  }

  /// Combines two plane masks.
  #[must_use]
  #[inline]
  pub const fn union(self, other: Self) -> Self {
    Self(self.0 | other.0)
  }

  /// Returns `true` if `plane` is permitted by this mask.
  #[must_use]
  #[inline]
  pub const fn contains(self, plane: Plane) -> bool {
    (self.0 & Self::from_plane(plane).0) != 0
  }
}

impl Default for PlaneMask {
  fn default() -> Self {
    Self::ALL
  }
}

/// Static topology and interface metadata associated with one connection path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathMeta {
  /// Remote socket address targeted by this path.
  pub addr: SocketAddr,
  /// Private vs public network class.
  pub net_class: NetClass,
  /// Permitted traffic planes on this path.
  pub planes: PlaneMask,
  /// Physical NIC or ISP fault-domain identifier for cross-domain hedging.
  pub nic_group: u8,
  /// Relative link bandwidth weight (`>= 1`).
  pub weight: u16,
}

impl PathMeta {
  /// Creates metadata for `addr` allowing all planes with unit weight.
  #[must_use]
  pub const fn new(addr: SocketAddr) -> Self {
    Self {
      addr,
      net_class: NetClass::Private,
      planes: PlaneMask::ALL,
      nic_group: 0,
      weight: 1,
    }
  }

  /// Sets the network class.
  #[must_use]
  pub const fn with_net_class(mut self, net_class: NetClass) -> Self {
    self.net_class = net_class;
    self
  }

  /// Sets allowed traffic planes.
  #[must_use]
  pub const fn with_planes(mut self, planes: PlaneMask) -> Self {
    self.planes = planes;
    self
  }

  /// Sets the physical NIC / ISP fault-domain group identifier.
  #[must_use]
  pub const fn with_nic_group(mut self, nic_group: u8) -> Self {
    self.nic_group = nic_group;
    self
  }

  /// Sets the relative bandwidth weight (clamped to `>= 1`).
  #[must_use]
  pub const fn with_weight(mut self, weight: u16) -> Self {
    self.weight = if weight == 0 { 1 } else { weight };
    self
  }
}

/// Multi-path scheduling policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedMode {
  /// Picks the healthy path with lowest latency/loss cost.
  LowestRtt,
  /// Dispatches on primary and hedges onto a distinct `nic_group` or address family after delay.
  Hedged,
  /// Balances across paths using ECF earliest-completion-time and BLEST HoL protection.
  BandwidthWeighted,
}

/// Per-RPC routing plan pairing traffic [`Plane`], [`SchedMode`], and BLEST ordering flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallPlan {
  /// Traffic isolation plane.
  pub plane: Plane,
  /// Path scheduling mode.
  pub mode: SchedMode,
  /// Enables BLEST head-of-line blocking guard for ordered multi-chunk transfers.
  pub ordered_bulk: bool,
}

impl CallPlan {
  /// Constructs a default plan for `plane`.
  #[must_use]
  pub const fn new(plane: Plane) -> Self {
    let mode = match plane {
      Plane::Control | Plane::Data => SchedMode::LowestRtt,
      Plane::Bulk => SchedMode::BandwidthWeighted,
    };
    Self {
      plane,
      mode,
      ordered_bulk: matches!(plane, Plane::Bulk),
    }
  }

  /// Overrides the scheduling mode.
  #[must_use]
  pub const fn with_mode(mut self, mode: SchedMode) -> Self {
    self.mode = mode;
    self
  }

  /// Sets whether BLEST ordered-bulk head-of-line protection applies.
  #[must_use]
  pub const fn with_ordered_bulk(mut self, ordered_bulk: bool) -> Self {
    self.ordered_bulk = ordered_bulk;
    self
  }
}

/// Three-tier path freshness and circuit-breaker state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathState {
  /// Recently sampled healthy path.
  ActiveFresh,
  /// Healthy path whose telemetry exceeded `fresh_ttl` and needs refresh.
  ActiveStale,
  /// Unprobed cold path or half-open circuit awaiting probe validation.
  Standby,
  /// Path tripped by recent failures and held out until backoff expiry.
  CircuitOpen,
}

/// Read-only view of one candidate path slot passed to [`PathSelector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathSlotView {
  /// Slot index inside [`super::MultiPathRpcClient`].
  pub index: usize,
  /// Path metadata.
  pub meta: PathMeta,
  /// Current freshness/circuit state.
  pub state: PathState,
  /// Live congestion and RTT telemetry from [`crate::RpcConn::telemetry`].
  pub telemetry: PathTelemetry,
  /// Number of RPC calls currently active on this path.
  pub inflight_rpcs: u32,
  /// Queued RPC payload bytes currently in flight on this path.
  pub queued_bytes: u64,
  /// Completed cold-start probes on this slot.
  pub cold_probes: u32,
  /// Milliseconds elapsed since the last telemetry/call sample.
  pub last_sample_age_ms: u64,
}

impl PathSlotView {
  /// Stack-array sentinel used only to prefill fixed-size candidate scratch buffers.
  pub(super) const ZERO: Self = Self {
    index: 0,
    meta: PathMeta::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
    state: PathState::CircuitOpen,
    telemetry: PathTelemetry {
      srtt_us: 0,
      min_rtt_us: 0,
      bw_bps: 0,
      cwnd_avail: 0,
      inflight_byte: 0,
      loss_ppm: 0,
    },
    inflight_rpcs: 0,
    queued_bytes: 0,
    cold_probes: 0,
    last_sample_age_ms: u64::MAX,
  };
}

/// Synchronous `!Send` multi-path selection policy over [`PathSlotView`] snapshots.
pub trait PathSelector {
  /// Chooses the primary slot index from `candidates` for `mode`, `payload_bytes`, and `ordered_bulk`.
  fn select(
    &mut self,
    candidates: &[PathSlotView],
    mode: SchedMode,
    payload_bytes: usize,
    ordered_bulk: bool,
  ) -> Option<usize>;

  /// Chooses a secondary hedge slot index distinct from `primary` when hedging is active.
  fn select_hedge(&mut self, primary: usize, candidates: &[PathSlotView]) -> Option<usize>;
}

/// ECF + BLEST multi-path scheduler with three-tier freshness and cold-start probing.
#[derive(Debug, Clone)]
pub struct EcfBlestPathSelector {
  call_seq: u64,
  cold_probe_interval: u32,
  stale_penalty_us: u64,
  blest_skew_num: u64,
  blest_skew_den: u64,
}

impl Default for EcfBlestPathSelector {
  fn default() -> Self {
    Self::new()
  }
}

impl EcfBlestPathSelector {
  /// Creates a selector with default cold-probe interval and 3x BLEST HoL guard.
  #[must_use]
  pub const fn new() -> Self {
    Self {
      call_seq: 0,
      cold_probe_interval: DEFAULT_COLD_PROBE_INTERVAL,
      stale_penalty_us: DEFAULT_STALE_PENALTY_US,
      blest_skew_num: DEFAULT_BLEST_SKEW_NUM,
      blest_skew_den: DEFAULT_BLEST_SKEW_DEN,
    }
  }

  /// Sets the periodic re-probe interval (in calls) for standby/stale paths.
  #[must_use]
  pub const fn with_cold_probe_interval(mut self, interval: u32) -> Self {
    self.cold_probe_interval = if interval == 0 { 1 } else { interval };
    self
  }

  /// Sets the BLEST slow-path skew ratio threshold (`num / den`).
  #[must_use]
  pub const fn with_blest_skew(mut self, num: u64, den: u64) -> Self {
    self.blest_skew_num = if num == 0 { 1 } else { num };
    self.blest_skew_den = if den == 0 { 1 } else { den };
    self
  }

  fn path_rtt_us(c: &PathSlotView) -> u64 {
    if c.telemetry.srtt_us > 0 {
      u64::from(c.telemetry.srtt_us)
    } else if c.telemetry.min_rtt_us > 0 {
      u64::from(c.telemetry.min_rtt_us)
    } else {
      UNKNOWN_RTT_US
    }
  }

  fn path_bw_bps(c: &PathSlotView) -> u64 {
    if c.telemetry.bw_bps > 0 {
      c.telemetry.bw_bps
    } else {
      u64::from(c.meta.weight.max(1)).saturating_mul(100_000_000)
    }
  }

  fn eta_us(&self, c: &PathSlotView, payload_bytes: usize) -> u64 {
    let rtt_us = Self::path_rtt_us(c);
    let bw_bps = Self::path_bw_bps(c).max(1);
    let total_bytes = c.queued_bytes.saturating_add(payload_bytes as u64).max(64);
    let tx_us = (u128::from(total_bytes).saturating_mul(8_000_000) / u128::from(bw_bps))
      .min(u128::from(u64::MAX)) as u64;
    let cwnd_penalty = if payload_bytes > 0 && c.telemetry.cwnd_avail < payload_bytes as u64 {
      rtt_us
    } else {
      0
    };
    let loss_penalty = rtt_us.saturating_mul(u64::from(c.telemetry.loss_ppm)) / 20_000;
    let stale_penalty = if c.state == PathState::ActiveStale {
      self.stale_penalty_us
    } else {
      0
    };
    (rtt_us / 2)
      .saturating_add(tx_us)
      .saturating_add(cwnd_penalty)
      .saturating_add(loss_penalty)
      .saturating_add(stale_penalty)
      .saturating_add(u64::from(c.inflight_rpcs).saturating_mul(50))
  }

  fn lowest_rtt_score(&self, c: &PathSlotView, payload_bytes: usize) -> (u64, u64) {
    let rtt_us = Self::path_rtt_us(c);
    let loss_penalty = rtt_us.saturating_mul(u64::from(c.telemetry.loss_ppm)) / 20_000;
    let cwnd_penalty = if payload_bytes > 0 && c.telemetry.cwnd_avail < payload_bytes as u64 {
      rtt_us
    } else {
      0
    };
    let stale_penalty = if c.state == PathState::ActiveStale {
      self.stale_penalty_us
    } else {
      0
    };
    let primary = rtt_us
      .saturating_add(loss_penalty)
      .saturating_add(cwnd_penalty)
      .saturating_add(stale_penalty)
      .saturating_add(u64::from(c.inflight_rpcs).saturating_mul(25));
    (primary, self.eta_us(c, payload_bytes))
  }
}

impl PathSelector for EcfBlestPathSelector {
  fn select(
    &mut self,
    candidates: &[PathSlotView],
    mode: SchedMode,
    payload_bytes: usize,
    ordered_bulk: bool,
  ) -> Option<usize> {
    if candidates.is_empty() {
      return None;
    }
    if candidates.len() == 1 {
      return Some(candidates[0].index);
    }

    let seq = self.call_seq;
    self.call_seq = self.call_seq.wrapping_add(1);

    // Cold-start exploration: measure any untested candidate once so dual-stack
    // or multi-NIC links establish baseline RTT/BW before locking onto a winner.
    if let Some(unprobed) = candidates
      .iter()
      .find(|c| c.telemetry.srtt_us == 0 && c.cold_probes == 0 && c.inflight_rpcs == 0)
    {
      return Some(unprobed.index);
    }

    // Periodic refresh probe for standby, stale, or recovering-loss paths.
    if seq.is_multiple_of(u64::from(self.cold_probe_interval))
      && let Some(probe) = candidates.iter().find(|c| {
        (matches!(c.state, PathState::Standby | PathState::ActiveStale) || c.telemetry.loss_ppm > 0)
          && c.inflight_rpcs == 0
      })
    {
      return Some(probe.index);
    }

    match mode {
      SchedMode::LowestRtt | SchedMode::Hedged => candidates
        .iter()
        .min_by_key(|c| self.lowest_rtt_score(c, payload_bytes))
        .map(|c| c.index),
      SchedMode::BandwidthWeighted => {
        let fast = candidates
          .iter()
          .min_by_key(|c| (Self::path_rtt_us(c), self.eta_us(c, payload_bytes)))?;
        let fast_rtt = Self::path_rtt_us(fast);
        let fast_eta = self.eta_us(fast, payload_bytes);

        let mut best_idx = fast.index;
        let mut best_eta = fast_eta;
        for cand in candidates {
          let cand_rtt = Self::path_rtt_us(cand);
          let cand_eta = self.eta_us(cand, payload_bytes);
          if ordered_bulk && cand.index != fast.index {
            let skew_exceeded = cand_rtt.saturating_mul(self.blest_skew_den)
              > fast_rtt.saturating_mul(self.blest_skew_num);
            let fast_laps_slow = cand_eta > fast_eta.saturating_add(fast_rtt);
            if skew_exceeded && fast_laps_slow {
              continue;
            }
          }
          if cand_eta < best_eta {
            best_eta = cand_eta;
            best_idx = cand.index;
          }
        }
        Some(best_idx)
      }
    }
  }

  fn select_hedge(&mut self, primary: usize, candidates: &[PathSlotView]) -> Option<usize> {
    let p_meta = candidates.iter().find(|c| c.index == primary)?.meta;
    // Prefer distinct physical NIC / ISP group, then distinct IP family, then lowest RTT.
    candidates
      .iter()
      .filter(|c| c.index != primary)
      .min_by_key(|c| {
        let same_nic = u8::from(c.meta.nic_group == p_meta.nic_group);
        let same_family = u8::from(c.meta.addr.is_ipv4() == p_meta.addr.is_ipv4());
        (same_nic, same_family, Self::path_rtt_us(c), c.inflight_rpcs)
      })
      .map(|c| c.index)
  }
}
