//! Multi-path per-core `!Send` RPC client with plane isolation, ECF/BLEST scheduling,
//! cross-NIC hedging, and sub-200ms circuit-breaker failover.

mod selector;

use std::{
  cell::RefCell,
  future::Future,
  mem,
  net::SocketAddr,
  pin::pin,
  time::{Duration, Instant},
};

use hio_exec::{Either, select, sleep};
use hio_sync::AbortToken;
pub use selector::{
  CallPlan, EcfBlestPathSelector, NetClass, PathMeta, PathSelector, PathSlotView, PathState, Plane,
  PlaneMask, SchedMode,
};

use crate::{
  client::{CallOpts, ConnRpcClient},
  codec::{decode_msg, encode_msg},
  conn::RpcConn,
  ctx::CallBudget,
  error::{RpcErr, RpcResult},
};

/// Maximum concurrent paths managed per peer inside [`MultiPathRpcClient`].
pub const MAX_PATHS: usize = 8;

const DEFAULT_FRESH_TTL: Duration = Duration::from_millis(500);
const DEFAULT_STALE_TTL: Duration = Duration::from_secs(5);
const DEFAULT_CIRCUIT_BASE_MS: u64 = 50;
const DEFAULT_CIRCUIT_MAX_MS: u64 = 2_000;
const DEFAULT_HEDGE_DELAY: Duration = Duration::from_millis(15);

/// Configuration knobs for [`MultiPathRpcClient`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultiPathCfg {
  /// Duration before an idle sampled path transitions from `ActiveFresh` to `ActiveStale`.
  pub fresh_ttl: Duration,
  /// Duration before an idle sampled path transitions from `ActiveStale` to `Standby`.
  pub stale_ttl: Duration,
  /// Initial circuit-open holdoff duration after path failure.
  pub circuit_base_backoff: Duration,
  /// Maximum exponential circuit-open holdoff duration.
  pub circuit_max_backoff: Duration,
  /// Consecutive non-fatal failures required to trip the path circuit breaker.
  pub fail_threshold: u32,
  /// Delay before launching a hedged request on a distinct NIC/address family.
  pub hedge_delay: Duration,
  /// Default scheduling mode for [`Plane::Control`].
  pub control_sched: SchedMode,
  /// Default scheduling mode for [`Plane::Data`].
  pub data_sched: SchedMode,
  /// Default scheduling mode for [`Plane::Bulk`].
  pub bulk_sched: SchedMode,
}

impl Default for MultiPathCfg {
  fn default() -> Self {
    Self {
      fresh_ttl: DEFAULT_FRESH_TTL,
      stale_ttl: DEFAULT_STALE_TTL,
      circuit_base_backoff: Duration::from_millis(DEFAULT_CIRCUIT_BASE_MS),
      circuit_max_backoff: Duration::from_millis(DEFAULT_CIRCUIT_MAX_MS),
      fail_threshold: 2,
      hedge_delay: DEFAULT_HEDGE_DELAY,
      control_sched: SchedMode::LowestRtt,
      data_sched: SchedMode::LowestRtt,
      bulk_sched: SchedMode::BandwidthWeighted,
    }
  }
}

impl MultiPathCfg {
  /// Returns the default scheduling mode configured for `plane`.
  #[must_use]
  #[inline]
  pub const fn sched_for(&self, plane: Plane) -> SchedMode {
    match plane {
      Plane::Control => self.control_sched,
      Plane::Data => self.data_sched,
      Plane::Bulk => self.bulk_sched,
    }
  }
}

struct HedgedCall<'a> {
  plane: Plane,
  service_id: u32,
  method_id: u32,
  payload: &'a mut Option<Vec<u8>>,
  opts: &'a CallOpts,
}

enum HedgeOutcome {
  Won(Vec<u8>),
  Skipped,
  Exhausted(RpcErr),
}

struct PathSlot<C: RpcConn> {
  meta: PathMeta,
  conn: C,
  state: PathState,
  inflight_rpcs: u32,
  queued_bytes: u64,
  cold_probes: u32,
  consec_fail: u32,
  backoff_ms: u64,
  open_until: Option<Instant>,
  last_sample_at: Option<Instant>,
}

impl<C: RpcConn> PathSlot<C> {
  fn new(meta: PathMeta, conn: C, cfg: &MultiPathCfg) -> Self {
    let base_ms = (cfg.circuit_base_backoff.as_millis() as u64).max(1);
    Self {
      meta,
      conn,
      state: PathState::Standby,
      inflight_rpcs: 0,
      queued_bytes: 0,
      cold_probes: 0,
      consec_fail: 0,
      backoff_ms: base_ms,
      open_until: None,
      last_sample_at: None,
    }
  }

  fn refresh_state(&mut self, now: Instant, cfg: &MultiPathCfg) {
    if self.conn.is_closed() || self.conn.is_peer_draining() {
      self.state = PathState::CircuitOpen;
      return;
    }
    if self.state == PathState::CircuitOpen {
      if self.open_until.is_some_and(|until| now >= until) {
        self.state = PathState::Standby;
        self.open_until = None;
      }
      return;
    }
    let tel = self.conn.telemetry();
    if tel.srtt_us == 0 && self.last_sample_at.is_none() {
      self.state = PathState::Standby;
      return;
    }
    let Some(last) = self.last_sample_at else {
      self.state = PathState::ActiveFresh;
      return;
    };
    let age = now.saturating_duration_since(last);
    self.state = if age <= cfg.fresh_ttl {
      PathState::ActiveFresh
    } else if age <= cfg.stale_ttl {
      PathState::ActiveStale
    } else {
      PathState::Standby
    };
  }

  fn view(&self, index: usize, now: Instant) -> PathSlotView {
    let age_ms = self.last_sample_at.map_or(u64::MAX, |t| {
      now.saturating_duration_since(t).as_millis() as u64
    });
    PathSlotView {
      index,
      meta: self.meta,
      state: self.state,
      telemetry: self.conn.telemetry(),
      inflight_rpcs: self.inflight_rpcs,
      queued_bytes: self.queued_bytes,
      cold_probes: self.cold_probes,
      last_sample_age_ms: age_ms,
    }
  }
}

struct ClientInner<C: RpcConn, S> {
  cfg: MultiPathCfg,
  selector: S,
  slots: Vec<PathSlot<C>>,
}

impl<C: RpcConn, S> ClientInner<C, S> {
  /// Collects slot views matching `plane` and not in `excluded_mask` into a stack buffer.
  fn collect_views<const SKIP_OPEN: bool>(
    &mut self,
    plane: Plane,
    now: Instant,
    excluded_mask: u16,
    buf: &mut [PathSlotView; MAX_PATHS],
  ) -> usize {
    let cfg = self.cfg;
    let mut cnt = 0;
    for (idx, slot) in self.slots.iter_mut().enumerate() {
      if cnt >= MAX_PATHS {
        break;
      }
      if (excluded_mask & (1_u16 << idx)) != 0 || !slot.meta.planes.contains(plane) {
        continue;
      }
      slot.refresh_state(now, &cfg);
      if SKIP_OPEN && slot.state == PathState::CircuitOpen {
        continue;
      }
      buf[cnt] = slot.view(idx, now);
      cnt += 1;
    }
    cnt
  }
}

struct InflightGuard<'a, C: RpcConn, S> {
  inner: &'a RefCell<ClientInner<C, S>>,
  slot: usize,
  bytes: u64,
  armed: bool,
}

impl<C: RpcConn, S> Drop for InflightGuard<'_, C, S> {
  fn drop(&mut self) {
    if !self.armed {
      return;
    }
    let mut inner = self.inner.borrow_mut();
    if let Some(slot) = inner.slots.get_mut(self.slot) {
      slot.inflight_rpcs = slot.inflight_rpcs.saturating_sub(1);
      slot.queued_bytes = slot.queued_bytes.saturating_sub(self.bytes);
    }
  }
}

/// Per-core `!Send` multi-path RPC client with 8-slot pool, plane isolation, and failover.
pub struct MultiPathRpcClient<C: RpcConn, S = EcfBlestPathSelector> {
  inner: RefCell<ClientInner<C, S>>,
}

impl<C: RpcConn> MultiPathRpcClient<C, EcfBlestPathSelector> {
  /// Creates an empty multi-path client using default config and [`EcfBlestPathSelector`].
  #[must_use]
  pub fn with_default() -> Self {
    Self::new(MultiPathCfg::default(), EcfBlestPathSelector::new())
  }
}

impl<C: RpcConn, S: PathSelector> MultiPathRpcClient<C, S> {
  /// Creates a multi-path client with explicit config and path selector.
  #[must_use]
  pub fn new(cfg: MultiPathCfg, selector: S) -> Self {
    Self {
      inner: RefCell::new(ClientInner {
        cfg,
        selector,
        slots: Vec::with_capacity(MAX_PATHS),
      }),
    }
  }

  /// Registers a path slot up to [`MAX_PATHS`], returning its slot index.
  pub fn add_path(&self, meta: PathMeta, conn: C) -> RpcResult<usize> {
    let mut inner = self.inner.borrow_mut();
    if let Some(idx) = inner.slots.iter().position(|s| s.meta.addr == meta.addr) {
      let cfg = inner.cfg;
      inner.slots[idx] = PathSlot::new(meta, conn, &cfg);
      return Ok(idx);
    }
    if inner.slots.len() >= MAX_PATHS {
      return Err(RpcErr::Overloaded);
    }
    let idx = inner.slots.len();
    let slot = PathSlot::new(meta, conn, &inner.cfg);
    inner.slots.push(slot);
    Ok(idx)
  }

  /// Removes the path matching `addr`, returning `true` if one was removed.
  pub fn remove_path(&self, addr: SocketAddr) -> bool {
    let mut inner = self.inner.borrow_mut();
    if let Some(pos) = inner.slots.iter().position(|s| s.meta.addr == addr) {
      inner.slots.remove(pos);
      true
    } else {
      false
    }
  }

  /// Hot-updates slots to match `metas`, preserving healthy connections whose metadata matches.
  pub fn sync_paths(
    &self,
    metas: &[PathMeta],
    mut dial: impl FnMut(&PathMeta) -> RpcResult<C>,
  ) -> RpcResult<()> {
    let mut inner = self.inner.borrow_mut();
    let cfg = inner.cfg;
    let mut next_slots = Vec::with_capacity(metas.len().min(MAX_PATHS));
    let mut existing = mem::take(&mut inner.slots);
    for meta in metas.iter().take(MAX_PATHS) {
      if let Some(pos) = existing.iter().position(|s| {
        s.meta.addr == meta.addr
          && s.meta.net_class == meta.net_class
          && s.meta.nic_group == meta.nic_group
          && !s.conn.is_closed()
          && !s.conn.is_peer_draining()
      }) {
        let mut slot = existing.swap_remove(pos);
        slot.meta = *meta;
        next_slots.push(slot);
      } else {
        let conn = dial(meta)?;
        next_slots.push(PathSlot::new(*meta, conn, &cfg));
      }
    }
    inner.slots = next_slots;
    Ok(())
  }

  /// Returns the number of configured path slots.
  #[must_use]
  pub fn path_count(&self) -> usize {
    self.inner.borrow().slots.len()
  }

  /// Returns `true` if at least one open path slot serves `plane`.
  #[must_use]
  pub fn has_open_path(&self, plane: Plane) -> bool {
    self
      .inner
      .borrow()
      .slots
      .iter()
      .any(|s| s.meta.planes.contains(plane) && !s.conn.is_closed() && !s.conn.is_peer_draining())
  }

  /// Returns live read-only views of candidate slots matching `plane` at the current time.
  #[must_use]
  pub fn slot_views(&self, plane: Plane) -> Vec<PathSlotView> {
    self.slot_views_at(plane, Instant::now())
  }

  /// Returns live read-only views of candidate slots matching `plane` at virtual timestamp `now`.
  #[must_use]
  pub fn slot_views_at(&self, plane: Plane, now: Instant) -> Vec<PathSlotView> {
    let mut inner = self.inner.borrow_mut();
    let mut buf = [PathSlotView::ZERO; MAX_PATHS];
    let cnt = inner.collect_views::<false>(plane, now, 0, &mut buf);
    buf[..cnt].to_vec()
  }

  /// Selects a primary path slot index at `now`, returning `None` if all matching paths are open.
  pub fn select_slot_at(
    &self,
    plane: Plane,
    mode: SchedMode,
    payload_bytes: usize,
    ordered_bulk: bool,
    now: Instant,
  ) -> Option<usize> {
    let mut inner = self.inner.borrow_mut();
    let mut cands = [PathSlotView::ZERO; MAX_PATHS];
    let cnt = inner.collect_views::<true>(plane, now, 0, &mut cands);
    let chosen = inner
      .selector
      .select(&cands[..cnt], mode, payload_bytes, ordered_bulk)?;
    if let Some(slot) = inner.slots.get_mut(chosen)
      && slot.state == PathState::Standby
    {
      slot.cold_probes = slot.cold_probes.saturating_add(1);
    }
    Some(chosen)
  }

  /// Records a successful RPC completion on `slot` at `now`.
  pub fn record_success_at(&self, slot: usize, now: Instant) {
    let mut inner = self.inner.borrow_mut();
    let base_ms = (inner.cfg.circuit_base_backoff.as_millis() as u64).max(1);
    if let Some(s) = inner.slots.get_mut(slot) {
      s.consec_fail = 0;
      s.backoff_ms = base_ms;
      s.open_until = None;
      s.last_sample_at = Some(now);
      s.state = PathState::ActiveFresh;
    }
  }

  /// Records a path failure on `slot` at `now`; `fatal` immediately opens the circuit.
  pub fn record_failure_at(&self, slot: usize, now: Instant, fatal: bool) {
    let mut inner = self.inner.borrow_mut();
    let max_ms = (inner.cfg.circuit_max_backoff.as_millis() as u64).max(1);
    let thresh = inner.cfg.fail_threshold.max(1);
    let multi_path = inner.slots.len() > 1;
    if let Some(s) = inner.slots.get_mut(slot) {
      s.consec_fail = s.consec_fail.saturating_add(1);
      if fatal || (multi_path && s.consec_fail >= thresh) {
        let wait = s.backoff_ms.min(max_ms);
        s.state = PathState::CircuitOpen;
        s.open_until = Some(now + Duration::from_millis(wait));
        s.backoff_ms = s.backoff_ms.saturating_mul(2).min(max_ms);
      }
    }
  }

  /// Opens a raw bidirectional stream on the best healthy path for `plane`.
  pub fn open_stream(&self, plane: Plane) -> RpcResult<(usize, C::Stream)> {
    let now = Instant::now();
    let mode = self.inner.borrow().cfg.sched_for(plane);
    let slot = self
      .select_slot_at(plane, mode, 0, false, now)
      .ok_or(RpcErr::Closed)?;
    let conn = {
      let inner = self.inner.borrow();
      inner.slots.get(slot).map(|s| s.conn.clone())
    }
    .ok_or(RpcErr::Closed)?;
    match conn.open_bidi() {
      Ok(stream) => Ok((slot, stream)),
      Err(err) => {
        self.record_failure_at(slot, now, matches!(err, RpcErr::Closed | RpcErr::Draining));
        Err(err)
      }
    }
  }

  /// Executes a unary RPC on `plane` using the plane's configured default scheduling mode.
  pub async fn unary<Req: icode::Encode, Resp: for<'a> icode::Decode<'a>>(
    &self,
    plane: Plane,
    service_id: u32,
    method_id: u32,
    req: &Req,
    opts: CallOpts,
  ) -> RpcResult<Resp> {
    let mode = self.inner.borrow().cfg.sched_for(plane);
    let plan = CallPlan::new(plane)
      .with_mode(mode)
      .with_ordered_bulk(plane == Plane::Bulk);
    self
      .unary_with_plan(plan, service_id, method_id, req, opts)
      .await
  }

  /// Executes a unary RPC with an explicit [`CallPlan`], failover, and optional hedging.
  pub async fn unary_with_plan<Req: icode::Encode, Resp: for<'a> icode::Decode<'a>>(
    &self,
    plan: CallPlan,
    service_id: u32,
    method_id: u32,
    req: &Req,
    opts: CallOpts,
  ) -> RpcResult<Resp> {
    if opts.cancel.as_ref().is_some_and(AbortToken::is_aborted) {
      return Err(RpcErr::Canceled);
    }
    if opts.budget.is_some_and(CallBudget::is_expired) {
      return Err(RpcErr::Timeout);
    }
    let payload = encode_msg(req)?;
    let payload_len = payload.len();
    let mut payload_opt = Some(payload);
    let mut tried_mask = 0_u16;
    let mut last_err = RpcErr::Closed;
    if plan.mode == SchedMode::Hedged {
      match self
        .try_hedged_round(
          HedgedCall {
            plane: plan.plane,
            service_id,
            method_id,
            payload: &mut payload_opt,
            opts: &opts,
          },
          &mut tried_mask,
        )
        .await?
      {
        HedgeOutcome::Won(resp) => return decode_msg(&resp),
        HedgeOutcome::Exhausted(err) => last_err = err,
        HedgeOutcome::Skipped => {}
      }
    }

    let max_attempts = self.path_count().clamp(1, MAX_PATHS);
    for attempt in 0..max_attempts {
      if opts.cancel.as_ref().is_some_and(AbortToken::is_aborted) {
        return Err(RpcErr::Canceled);
      }
      if opts.budget.is_some_and(CallBudget::is_expired) {
        return Err(RpcErr::Timeout);
      }
      let now = Instant::now();
      let (Some(slot), healthy_cnt) = self.select_unexcluded(plan, payload_len, now, tried_mask)
      else {
        break;
      };
      tried_mask |= 1_u16 << slot;
      let has_more_cands = healthy_cnt > 1 && attempt + 1 < max_attempts;
      let attempt_opts = match opts.budget {
        Some(b) if has_more_cands => {
          let Some(rem) = b.remaining() else {
            return Err(RpcErr::Timeout);
          };
          let share = rem / (healthy_cnt as u32).max(2);
          let cap = share.max(Duration::from_millis(10).min(rem));
          let cap_deadline = b.deadline().min(now + cap);
          opts
            .clone()
            .with_budget(CallBudget::from_deadline(cap_deadline))
        }
        _ => opts.clone(),
      };
      let req_bytes = if has_more_cands {
        match payload_opt.as_ref() {
          Some(bytes) => bytes.clone(),
          None => break,
        }
      } else {
        match payload_opt.take() {
          Some(bytes) => bytes,
          None => break,
        }
      };
      match self
        .exec_on_slot(slot, service_id, method_id, req_bytes, attempt_opts)
        .await
      {
        Ok(bytes) => {
          self.record_success_at(slot, Instant::now());
          return decode_msg(&bytes);
        }
        Err(err @ (RpcErr::Canceled | RpcErr::Status { .. } | RpcErr::Codec(_))) => {
          return Err(err);
        }
        Err(err) => {
          let fatal = matches!(err, RpcErr::Closed | RpcErr::Draining);
          self.record_failure_at(slot, Instant::now(), fatal);
          last_err = err;
        }
      }
    }
    Err(last_err)
  }

  fn select_unexcluded(
    &self,
    plan: CallPlan,
    payload_bytes: usize,
    now: Instant,
    excluded_mask: u16,
  ) -> (Option<usize>, usize) {
    let mut inner = self.inner.borrow_mut();
    let mut cands = [PathSlotView::ZERO; MAX_PATHS];
    let cnt = inner.collect_views::<true>(plan.plane, now, excluded_mask, &mut cands);
    let chosen = inner
      .selector
      .select(&cands[..cnt], plan.mode, payload_bytes, plan.ordered_bulk);
    if let Some(idx) = chosen
      && let Some(slot) = inner.slots.get_mut(idx)
      && slot.state == PathState::Standby
    {
      slot.cold_probes = slot.cold_probes.saturating_add(1);
    }
    (chosen, cnt)
  }

  async fn resolve_hedged_second(
    &self,
    first_slot: usize,
    first_err: RpcErr,
    second_slot: usize,
    second_fut: impl Future<Output = RpcResult<Vec<u8>>>,
  ) -> RpcResult<HedgeOutcome> {
    if matches!(
      first_err,
      RpcErr::Canceled | RpcErr::Status { .. } | RpcErr::Codec(_)
    ) {
      return Err(first_err);
    }
    self.record_failure_at(
      first_slot,
      Instant::now(),
      matches!(first_err, RpcErr::Closed | RpcErr::Draining),
    );
    match second_fut.await {
      Ok(bytes) => {
        self.record_success_at(second_slot, Instant::now());
        Ok(HedgeOutcome::Won(bytes))
      }
      Err(err @ (RpcErr::Canceled | RpcErr::Status { .. } | RpcErr::Codec(_))) => Err(err),
      Err(err) => {
        self.record_failure_at(
          second_slot,
          Instant::now(),
          matches!(err, RpcErr::Closed | RpcErr::Draining),
        );
        Ok(HedgeOutcome::Exhausted(err))
      }
    }
  }

  async fn try_hedged_round(
    &self,
    call: HedgedCall<'_>,
    tried_mask: &mut u16,
  ) -> RpcResult<HedgeOutcome> {
    let now = Instant::now();
    let payload_len = call.payload.as_ref().map_or(0, Vec::len);
    let (primary, hedge, delay, has_fallback_slots) = {
      let mut inner = self.inner.borrow_mut();
      let mut cands = [PathSlotView::ZERO; MAX_PATHS];
      let cnt = inner.collect_views::<true>(call.plane, now, *tried_mask, &mut cands);
      let Some(p) = inner
        .selector
        .select(&cands[..cnt], SchedMode::LowestRtt, payload_len, false)
      else {
        return Ok(HedgeOutcome::Skipped);
      };
      let h = inner.selector.select_hedge(p, &cands[..cnt]);
      let has_fallback_slots = inner.slots.iter().enumerate().any(|(i, s)| {
        s.meta.planes.contains(call.plane)
          && (*tried_mask & (1_u16 << i)) == 0
          && i != p
          && Some(i) != h
      });
      (p, h, inner.cfg.hedge_delay, has_fallback_slots)
    };
    let Some(hedge_slot) = hedge else {
      return Ok(HedgeOutcome::Skipped);
    };

    *tried_mask |= 1_u16 << primary;
    let p_payload = call.payload.as_ref().map_or_else(Vec::new, Vec::clone);
    let mut p_fut = pin!(self.exec_on_slot(
      primary,
      call.service_id,
      call.method_id,
      p_payload,
      call.opts.clone()
    ));
    let mut timer = pin!(sleep(delay));
    match select(p_fut.as_mut(), timer.as_mut()).await {
      Either::Left(Ok(bytes)) => {
        self.record_success_at(primary, Instant::now());
        return Ok(HedgeOutcome::Won(bytes));
      }
      Either::Left(Err(err @ (RpcErr::Canceled | RpcErr::Status { .. } | RpcErr::Codec(_)))) => {
        return Err(err);
      }
      Either::Left(Err(err)) => {
        self.record_failure_at(
          primary,
          Instant::now(),
          matches!(err, RpcErr::Closed | RpcErr::Draining),
        );
        return Ok(HedgeOutcome::Exhausted(err));
      }
      Either::Right(()) => {}
    }

    *tried_mask |= 1_u16 << hedge_slot;
    let h_payload = if has_fallback_slots {
      call.payload.as_ref().map_or_else(Vec::new, Vec::clone)
    } else {
      call.payload.take().unwrap_or_default()
    };
    let mut h_fut = pin!(self.exec_on_slot(
      hedge_slot,
      call.service_id,
      call.method_id,
      h_payload,
      call.opts.clone()
    ));
    match select(p_fut.as_mut(), h_fut.as_mut()).await {
      Either::Left(Ok(bytes)) => {
        self.record_success_at(primary, Instant::now());
        Ok(HedgeOutcome::Won(bytes))
      }
      Either::Right(Ok(bytes)) => {
        self.record_success_at(hedge_slot, Instant::now());
        Ok(HedgeOutcome::Won(bytes))
      }
      Either::Left(Err(err)) => {
        self
          .resolve_hedged_second(primary, err, hedge_slot, h_fut)
          .await
      }
      Either::Right(Err(err)) => {
        self
          .resolve_hedged_second(hedge_slot, err, primary, p_fut)
          .await
      }
    }
  }

  async fn exec_on_slot(
    &self,
    slot: usize,
    service_id: u32,
    method_id: u32,
    payload: Vec<u8>,
    opts: CallOpts,
  ) -> RpcResult<Vec<u8>> {
    let bytes = payload.len() as u64;
    let conn = {
      let mut inner = self.inner.borrow_mut();
      let s = inner.slots.get_mut(slot).ok_or(RpcErr::Closed)?;
      s.inflight_rpcs = s.inflight_rpcs.saturating_add(1);
      s.queued_bytes = s.queued_bytes.saturating_add(bytes);
      s.conn.clone()
    };
    let _guard = InflightGuard {
      inner: &self.inner,
      slot,
      bytes,
      armed: true,
    };
    ConnRpcClient::new(conn)
      .unary_raw_with_opts(service_id, method_id, payload, opts)
      .await
  }
}
