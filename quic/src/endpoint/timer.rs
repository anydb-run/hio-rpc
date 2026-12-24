//! Endpoint timer heap progression, connection transmit scheduling, and
//! drain-deadline wait calculation.

use std::{
  cmp::Reverse,
  collections::BinaryHeap,
  net::SocketAddr,
  time::{Duration, Instant},
};

use ihash::HashMap;

use super::{inner::Inner, wake::ConnEntry};
use crate::{conn::State, error::code};

/// Delay before retrying datagrams the socket could not accept.
const SEND_RETRY: Duration = Duration::from_micros(500);

/// Smallest wait, so an armed timer does not spin the loop.
const MIN_WAIT: Duration = Duration::from_micros(50);

/// One scheduled wake-up: `(deadline, timer_seq, connection id)`.
pub(super) type TimerEntry = (Instant, u64, u64);

/// Arms `id` only when its next deadline is earlier than the armed one.
///
/// Every datagram refreshes the idle deadline to `now + idle`, which is later
/// than the entry already in the heap. Pushing that entry would grow the heap
/// with one stale item per datagram, so a later or equal deadline leaves the
/// heap untouched and the armed entry re-arms the connection when it fires.
fn arm_timer(
  conn: &mut HashMap<u64, ConnEntry>,
  timers: &mut BinaryHeap<Reverse<TimerEntry>>,
  id: u64,
  now: Instant,
) {
  let Some(entry) = conn.get_mut(&id) else {
    return;
  };
  let Some(deadline) = entry.conn.next_deadline(now) else {
    return;
  };
  if entry.timer_at.is_some_and(|armed| armed <= deadline) {
    return;
  }
  entry.timer_seq = entry.timer_seq.wrapping_add(1);
  entry.timer_at = Some(deadline);
  timers.push(Reverse((deadline, entry.timer_seq, id)));
}

impl Inner {
  /// Marks `id` as needing a transmit poll and refreshes its timer.
  ///
  /// Every path that changes a connection calls this once after the mutation,
  /// so the loop only visits connections that actually changed instead of
  /// scanning the whole table. The timer sequence makes stale heap entries
  /// expire lazily.
  pub(crate) fn schedule(&mut self, id: u64, now: Instant) {
    let queue = {
      let Some(entry) = self.conn.get_mut(&id) else {
        return;
      };
      let queue = !entry.ready;
      if queue {
        entry.ready = true;
      }
      queue
    };
    arm_timer(&mut self.conn, &mut self.timers, id, now);
    if queue {
      self.ready.push_back(id);
    }
  }

  /// Advances timers and collects every datagram connections want to emit.
  pub(super) fn poll(&mut self, now: Instant, out: &mut Vec<(SocketAddr, Vec<u8>)>) {
    if let Some(deadline) = self.drain_deadline
      && now >= deadline
    {
      self.drain_deadline = None;
      let mut woke = Vec::new();
      for (id, entry) in &mut self.conn {
        if entry.conn.is_open() {
          entry.conn.close_app(code::NO_ERROR, b"drain", now);
        }
        if !entry.ready {
          entry.ready = true;
          woke.push(*id);
        }
      }
      self.ready.extend(woke);
    }
    let mut closed = Vec::new();
    while let Some(&Reverse((deadline, seq, id))) = self.timers.peek() {
      if deadline > now {
        break;
      }
      self.timers.pop();
      let Some(entry) = self.conn.get_mut(&id) else {
        continue;
      };
      if entry.timer_seq != seq {
        continue;
      }
      entry.timer_at = None;
      entry.conn.on_timeout(now);
      if matches!(entry.conn.state, State::Closed) {
        closed.push(id);
      } else if !entry.ready {
        entry.ready = true;
        self.ready.push_back(id);
      }
    }
    {
      let Self {
        conn,
        ready,
        timers,
        pool,
        ..
      } = self;
      let mut left = ready.len();
      while left > 0 {
        left -= 1;
        let Some(id) = ready.pop_front() else {
          break;
        };
        let Some(entry) = conn.get_mut(&id) else {
          continue;
        };
        if !entry.ready {
          continue;
        }
        entry.ready = false;
        if matches!(entry.conn.state, State::Closed) {
          closed.push(id);
          continue;
        }
        let more = match entry.conn.poll_transmit(now, out, pool) {
          Ok(more) => more,
          Err(err) => {
            let queued_close = entry.conn.is_open();
            entry.conn.abort(&err, now);
            queued_close
          }
        };
        if matches!(entry.conn.state, State::Closed) {
          closed.push(id);
          continue;
        }
        if more {
          entry.ready = true;
          ready.push_back(id);
          continue;
        }
        arm_timer(conn, timers, id, now);
      }
    }
    self.gc(&closed);
    out.extend(self.out.drain(..));
  }

  /// Next time the loop must wake for timers, ready turns, or send retries.
  ///
  /// Returns `None` when idle so the loop parks with zero timer polling and
  /// wakes directly on packets, handle notifications, or `ShutdownFlag::wait`.
  pub(super) fn wait_hint(&self, now: Instant, pending: bool) -> Option<Duration> {
    let mut wait: Option<Duration> = None;
    let mut arm = |dur: Duration| {
      wait = Some(wait.map_or(dur, |cur| cur.min(dur)));
    };
    if pending {
      arm(SEND_RETRY);
    }
    if !self.ready.is_empty() {
      arm(MIN_WAIT);
    }
    if let Some(deadline) = self.drain_deadline {
      arm(deadline.saturating_duration_since(now));
    }
    if let Some(&Reverse((deadline, ..))) = self.timers.peek() {
      arm(deadline.saturating_duration_since(now));
    }
    wait.map(|dur| dur.max(MIN_WAIT))
  }

  /// Whether the loop may stop after a shutdown request.
  pub(super) fn drain_done(&self) -> bool {
    self.draining && self.conn.is_empty()
  }
}
