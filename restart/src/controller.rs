//! Unified single-core async graceful reload, drain, and signal controller backed by `sd_reload`.

use core::{cell::RefCell, fmt, time::Duration};
use std::{env, ffi::OsString, path::PathBuf, rc::Rc};

use hio_exec::timeout;
#[cfg(target_os = "linux")]
pub use sd_reload::LinuxReload;
pub use sd_reload::{
  DrainFut, DrainGate, DrainGuard, GracefulReload, ListenFd, PlatformReload, Signal, WarnReload,
  parse_listen_env, platform,
};

use crate::error::Result;

/// Configuration for [`RestartController`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadCfg {
  /// Maximum duration to wait for in-flight work to drain before reload or stop.
  pub drain_timeout: Duration,
  /// Optional binary path for in-place re-exec; defaults to `std::env::current_exe()`.
  pub bin_path: Option<PathBuf>,
  /// Optional CLI arguments for re-exec; empty forwards `std::env::args_os().skip(1)`.
  pub arg_li: Vec<OsString>,
}

impl Default for ReloadCfg {
  fn default() -> Self {
    Self {
      drain_timeout: Duration::from_secs(30),
      bin_path: None,
      arg_li: Vec::new(),
    }
  }
}

impl ReloadCfg {
  /// Creates a configuration with the given drain timeout.
  #[must_use]
  pub fn with_drain_timeout(drain_timeout: Duration) -> Self {
    Self {
      drain_timeout,
      ..Self::default()
    }
  }
}

/// Outcome returned by [`RestartController::step_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadOutcome {
  /// No pending reload or shutdown signal was observed.
  Idle,
  /// A shutdown signal was observed and in-flight requests finished draining.
  Shutdown,
  /// A reload sequence completed (typically `reexec` replaces the process first).
  Reloaded,
}

/// Per-core `!Send` reload acknowledgment tracker replacing shared lock gates.
#[derive(Clone)]
pub struct CoreDrainAck {
  acked: Rc<RefCell<Vec<bool>>>,
}

impl CoreDrainAck {
  /// Creates an acknowledgment tracker for `core_cnt` worker cores.
  #[must_use]
  pub fn new(core_cnt: usize) -> Self {
    Self {
      acked: Rc::new(RefCell::new(vec![false; core_cnt])),
    }
  }

  /// Marks `core_id` as drained for the current reload generation.
  pub fn ack(&self, core_id: usize) -> bool {
    let mut state = self.acked.borrow_mut();
    if let Some(slot) = state.get_mut(core_id) {
      *slot = true;
      true
    } else {
      false
    }
  }

  /// Number of cores that have confirmed drain completion.
  #[must_use]
  pub fn acked_cnt(&self) -> usize {
    self.acked.borrow().iter().filter(|&&done| done).count()
  }

  /// Returns `true` when every registered core has confirmed drain completion.
  #[must_use]
  pub fn all_acked(&self) -> bool {
    self.acked.borrow().iter().all(|&done| done)
  }

  /// Clears all acknowledgments for the next reload round.
  pub fn reset(&self) {
    for slot in self.acked.borrow_mut().iter_mut() {
      *slot = false;
    }
  }
}

/// Unified controller combining `sd_reload` single-core async drain gate, signals, and `sd_notify`.
pub struct RestartController {
  /// Active drain gate tracking in-flight requests/sessions.
  gate: DrainGate,
  /// Platform reload backend (`LinuxReload` on Linux, `WarnReload` elsewhere).
  reload: PlatformReload,
  /// Drain timeout and re-exec configuration.
  cfg: ReloadCfg,
}

impl fmt::Debug for RestartController {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RestartController")
      .field("in_flight", &self.gate.in_flight())
      .field("draining", &self.gate.is_draining())
      .field("cfg", &self.cfg)
      .finish()
  }
}

impl Default for RestartController {
  fn default() -> Self {
    Self::new(ReloadCfg::default())
  }
}

impl RestartController {
  /// Creates a controller with the given reload configuration.
  #[must_use]
  pub fn new(cfg: ReloadCfg) -> Self {
    Self {
      gate: DrainGate::new(),
      reload: platform(),
      cfg,
    }
  }

  /// Creates a controller with a specific drain timeout.
  #[must_use]
  pub fn with_drain_timeout(drain_timeout: Duration) -> Self {
    Self::new(ReloadCfg::with_drain_timeout(drain_timeout))
  }

  /// Returns the underlying drain gate.
  #[inline]
  #[must_use]
  pub fn gate(&self) -> &DrainGate {
    &self.gate
  }

  /// Returns the platform reload driver.
  #[inline]
  #[must_use]
  pub fn reload(&self) -> &PlatformReload {
    &self.reload
  }

  /// Returns the controller configuration.
  #[inline]
  #[must_use]
  pub fn cfg(&self) -> &ReloadCfg {
    &self.cfg
  }

  /// Enters the drain gate for one request or session; returns `None` while draining.
  #[inline]
  #[must_use]
  pub fn enter(&self) -> Option<DrainGuard> {
    self.gate.enter()
  }

  /// Returns the current number of active in-flight guards.
  #[inline]
  #[must_use]
  pub fn in_flight(&self) -> usize {
    self.gate.in_flight()
  }

  /// Returns `true` if draining has started.
  #[inline]
  #[must_use]
  pub fn is_draining(&self) -> bool {
    self.gate.is_draining()
  }

  /// Marks the drain gate as draining without waiting.
  #[inline]
  pub fn begin_drain(&self) {
    self.gate.begin_drain();
  }

  /// Cancels an active drain state (for example after a failed reload).
  #[inline]
  pub fn cancel_drain(&self) {
    self.gate.cancel_drain();
  }

  /// Installs the platform reload and shutdown signal handlers.
  pub fn install_signals(&self) -> Result<()> {
    Ok(self.reload.install_signals()?)
  }

  /// Peeks at the most recent signal without clearing it.
  #[inline]
  #[must_use]
  pub fn poll_signal(&self) -> Option<Signal> {
    self.reload.poll_signal()
  }

  /// Consumes and returns the pending signal, if any.
  #[inline]
  #[must_use]
  pub fn take_signal(&self) -> Option<Signal> {
    self.reload.take_signal()
  }

  /// Clears any pending signal state.
  #[inline]
  pub fn clear_signal(&self) {
    self.reload.clear_signal();
  }

  /// Notifies the service supervisor that the instance is ready.
  pub fn notify_ready(&self) -> Result<bool> {
    Ok(self.reload.notify_ready()?)
  }

  /// Notifies the service supervisor that a reload is in progress.
  pub fn notify_reloading(&self) -> Result<bool> {
    Ok(self.reload.notify_reloading()?)
  }

  /// Notifies the service supervisor that the instance is stopping.
  pub fn notify_stopping(&self) -> Result<bool> {
    Ok(self.reload.notify_stopping()?)
  }

  /// Sends a free-form `STATUS=...` notification line.
  pub fn notify_status(&self, text: &str) -> Result<bool> {
    Ok(self.reload.notify_status(text)?)
  }

  /// Sends a `WATCHDOG=1` heartbeat.
  pub fn notify_watchdog(&self) -> Result<bool> {
    Ok(self.reload.notify_watchdog()?)
  }

  /// Parses `LISTEN_FDS` / `LISTEN_FDNAMES` / `LISTEN_PID` socket-activation descriptors.
  #[must_use]
  pub fn listen_fd_li(&self) -> Vec<ListenFd> {
    self.reload.listen_fd_li()
  }

  /// Initiates non-blocking graceful shutdown drain check.
  pub fn shutdown(&self) -> Result<()> {
    Ok(self.reload.shutdown_with_drain(&self.gate)?)
  }

  /// Asynchronously drains all active in-flight guards without blocking the event loop.
  pub async fn drain_async(&self) -> Result<()> {
    match timeout(self.cfg.drain_timeout, self.gate.drained()).await {
      Ok(()) => Ok(()),
      Err(_) => Err(
        sd_reload::Error::DrainTimeout {
          remaining: self.gate.in_flight(),
        }
        .into(),
      ),
    }
  }

  /// Runs an async graceful reload sequence without emitting `READY=1` on failure.
  pub async fn reload_async<F>(&self, prepare: F) -> Result<()>
  where
    F: FnOnce() -> sd_reload::Result<()>,
  {
    let _ = self.reload.notify_reloading();
    if let Err(err) = self.drain_async().await {
      self.gate.cancel_drain();
      return Err(err);
    }
    if let Err(err) = prepare() {
      self.gate.cancel_drain();
      return Err(err.into());
    }
    let bin_path = match &self.cfg.bin_path {
      Some(path) => path.clone(),
      None => env::current_exe().map_err(sd_reload::Error::Io)?,
    };
    let arg_li = if self.cfg.arg_li.is_empty() {
      env::args_os().skip(1).collect()
    } else {
      self.cfg.arg_li.clone()
    };
    if let Err(err) = self.reload.reexec(&bin_path, &arg_li) {
      self.gate.cancel_drain();
      return Err(err.into());
    }
    Ok(())
  }

  /// Runs a non-blocking graceful reload sequence, invoking `prepare` before `reexec`.
  pub fn reload_with<F>(&self, prepare: F) -> Result<()>
  where
    F: FnOnce() -> sd_reload::Result<()>,
  {
    let bin_path = match &self.cfg.bin_path {
      Some(path) => path.clone(),
      None => env::current_exe().map_err(sd_reload::Error::Io)?,
    };
    let arg_li = if self.cfg.arg_li.is_empty() {
      env::args_os().skip(1).collect()
    } else {
      self.cfg.arg_li.clone()
    };
    Ok(
      self
        .reload
        .reload_with_drain(&self.gate, &bin_path, &arg_li, prepare)?,
    )
  }

  /// Polls and handles at most one pending signal (`Reload` or `Shutdown`).
  pub fn step_with<F>(&self, prepare: F) -> Result<ReloadOutcome>
  where
    F: FnOnce() -> sd_reload::Result<()>,
  {
    match self.take_signal() {
      None => Ok(ReloadOutcome::Idle),
      Some(Signal::Shutdown) => {
        self.shutdown()?;
        Ok(ReloadOutcome::Shutdown)
      }
      Some(Signal::Reload) => {
        self.reload_with(prepare)?;
        Ok(ReloadOutcome::Reloaded)
      }
    }
  }
}
