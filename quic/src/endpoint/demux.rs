//! Inbound UDP datagram demultiplexing, version negotiation, initial
//! connection admission, and stateless reset handling.

use std::{net::SocketAddr, time::Instant};

use super::{
  flush::recycle_buf,
  inner::Inner,
  wake::{ConnEntry, DcidKey, reset_probe},
};
use crate::{
  conn::{
    Conn,
    recv::{InitialAccept, InitialAcceptCtx},
  },
  crypto::VERSION_1,
  dcid::{DCID_LEN, STATELESS_RESET_MIN, is_long_header},
  packet::{self, PacketKind},
};

impl Inner {
  /// Connection lookup by the destination connection ID of a datagram.
  #[inline]
  fn lookup(&self, dcid: &[u8]) -> Option<u64> {
    self.cid.get(&DcidKey::new(dcid)?).copied()
  }

  /// Feeds one datagram to the matching connection, or starts a connection for
  /// an unknown Initial packet.
  pub fn on_datagram(&mut self, now: Instant, data: &[u8], from: SocketAddr) {
    let Some(first) = data.first().copied() else {
      return;
    };
    if !is_long_header(first) {
      if data.len() < 1 + DCID_LEN {
        return;
      }
      let dcid = &data[1..1 + DCID_LEN];
      self.handle_short(now, data, dcid, from);
      return;
    }
    let Ok(meta) = packet::parse(data, 0, DCID_LEN) else {
      return;
    };
    if meta.kind != PacketKind::VersionNegotiation && meta.version != VERSION_1 {
      if data.len() < packet::MIN_INITIAL_DATAGRAM {
        return;
      }
      let mut reply = Vec::with_capacity(32);
      packet::encode_version_negotiation(meta.scid(data), meta.dcid(data), &mut reply);
      self.out.push_back((from, reply));
      return;
    }
    let dcid = meta.dcid(data);
    let known = self.lookup(dcid).or_else(|| {
      (meta.kind == PacketKind::Initial)
        .then(|| self.orig_cid.get(&DcidKey::new(dcid)?).copied())
        .flatten()
    });
    if let Some(id) = known {
      let mut accepted = false;
      if let Some(entry) = self.conn.get_mut(&id) {
        if let Err(err) = entry.conn.on_datagram(now, data, from) {
          entry.conn.abort(&err, now);
        }
        accepted = entry.wants_accept(self.server.is_some());
        entry.notify.bump();
      }
      self.sync_reset_token(id);
      if accepted {
        self.accept_push(id);
        self.notify.bump();
      }
      self.schedule(id, now);
      return;
    }
    if meta.kind == PacketKind::Initial
      && self.accept_new
      && let Some(cfg) = &self.server
    {
      if data.len() < packet::MIN_INITIAL_DATAGRAM || meta.dcid_len < DCID_LEN {
        return;
      }
      if self.conn.len() >= self.cfg.max_conn {
        return;
      }
      let mut scratch = self.pool.pop().unwrap_or_default();
      let conn = match Conn::accept_initial(
        InitialAcceptCtx {
          cfg,
          reset_key: &self.reset_key,
          now,
          from,
          data,
          meta: &meta,
        },
        &mut scratch,
        &mut self.pool,
      ) {
        InitialAccept::Open(conn) => *conn,
        InitialAccept::Close(packets) => {
          self.out.extend(packets);
          recycle_buf(&mut self.pool, scratch);
          return;
        }
        InitialAccept::Drop => {
          recycle_buf(&mut self.pool, scratch);
          return;
        }
      };
      let Some(cid) = DcidKey::new(&conn.local_cid) else {
        return;
      };
      let Some(orig) = DcidKey::new(dcid) else {
        return;
      };
      let id = self.next_id;
      self.next_id += 1;
      self.cid.insert(cid, id);
      self.orig_cid.insert(orig, id);
      self.conn.insert(id, ConnEntry::new(conn));
      self.schedule(id, now);
    }
  }

  /// Handles a short-header datagram whose connection id is not in the table.
  fn handle_short(&mut self, now: Instant, data: &[u8], dcid: &[u8], from: SocketAddr) {
    if let Some(id) = self.lookup(dcid)
      && let Some(entry) = self.conn.get_mut(&id)
    {
      if let Err(err) = entry.conn.on_datagram(now, data, from) {
        entry.conn.abort(&err, now);
      }
      entry.notify.bump();
      self.sync_reset_token(id);
      self.schedule(id, now);
      return;
    }
    if let Some(token) = reset_probe(data)
      && let Some(id) = self.reset_map.get(&token).copied()
      && let Some(entry) = self.conn.get_mut(&id)
    {
      entry.conn.on_stateless_reset(now);
      entry.notify.bump();
      self.schedule(id, now);
      return;
    }
    if data.len() < STATELESS_RESET_MIN {
      return;
    }
    if self.server.is_some()
      && self.cfg.stateless_reset
      && let Ok(reset) = self.reset_key.stateless_reset(dcid, data.len())
    {
      self.out.push_back((from, reset));
    }
  }
}
