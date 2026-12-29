//! Receive path: decrypted datagram demultiplexing, frame dispatch and every
//! RFC 9000 frame handler a connection needs.

use std::{array::from_fn, mem, net::SocketAddr, time::Instant};

use rustls::quic::{HeaderProtectionKey, PacketKey};

use super::{Conn, MAX_ACK_RANGES, State};
use crate::{
  config::ServerCfg,
  crypto::{ResetKey, Side, VERSION_1, initial_key_set, verify_retry},
  error::{Error, Result, code},
  frame::{AckRange, Frame},
  packet::{self, PacketKind, PacketMeta, SPACE_CNT, SPACE_DATA, SPACE_HANDSHAKE, SPACE_INITIAL},
  stream::Assembler,
};

/// Largest frame payload carried by one datagram.
pub const PAYLOAD_CAP: usize = 1150;

/// Read-only admission inputs for opening the first Initial datagram.
pub(crate) struct InitialAcceptCtx<'a> {
  /// Server endpoint configuration.
  pub(crate) cfg: &'a ServerCfg,
  /// Endpoint stateless reset key.
  pub(crate) reset_key: &'a ResetKey,
  /// Packet arrival timestamp.
  pub(crate) now: Instant,
  /// Remote peer socket address.
  pub(crate) from: SocketAddr,
  /// Full inbound UDP datagram bytes.
  pub(crate) data: &'a [u8],
  /// Parsed Initial packet header metadata.
  pub(crate) meta: &'a PacketMeta,
}

/// Outcome of admitting one initial datagram before registering a connection.
pub(crate) enum InitialAccept {
  /// Authenticated Initial (and any coalesced packets) produced an open connection.
  Open(Box<Conn>),
  /// An authenticated Initial or coalesced packet violated the protocol; transmit
  /// `CONNECTION_CLOSE` datagrams without retaining connection table state.
  Close(Vec<(SocketAddr, Vec<u8>)>),
  /// Unauthenticated, malformed, or closed initial datagram dropped silently.
  Drop,
}

/// Hard ceiling on reassembled CRYPTO bytes in one packet space.
pub const CRYPTO_RECV_MAX: u64 = 64 * 1024;

impl Conn {
  /// Feeds one received datagram to the connection.
  ///
  /// Packets that fail authentication are dropped silently, as RFC 9000 §5.2
  /// requires; a frame that decodes but violates the protocol closes the
  /// connection.
  pub fn on_datagram(&mut self, now: Instant, data: &[u8], from: SocketAddr) -> Result<()> {
    if matches!(self.state, State::Closed | State::Draining) {
      return Ok(());
    }
    self.stat.recv_byte += data.len() as u64;
    self.anti.recv += data.len() as u64;
    let mut off = 0;
    while off < data.len() {
      let mut meta = match packet::parse(data, off, self.local_cid.len()) {
        Ok(meta) => meta,
        Err(_) => break,
      };
      match meta.kind {
        PacketKind::VersionNegotiation => {
          // A client may only act on an unauthenticated VN before it has seen a
          // valid server packet; afterwards the packet is ignored.
          if !self.side.is_client()
            || self.established
            || self.largest_recv.iter().any(Option::is_some)
            || meta.dcid(data) != self.local_cid.as_slice()
            || meta.scid(data) != self.orig_dcid.as_slice()
            || !valid_version_negotiation(&data[meta.end..])
          {
            return Ok(());
          }
          return Err(Error::Protocol("version negotiation received"));
        }
        PacketKind::Retry => {
          self.on_retry(now, data, &meta)?;
          return Ok(());
        }
        _ => {}
      }
      let Some(space) = meta.kind.space() else {
        break;
      };
      if meta.kind == PacketKind::ZeroRtt {
        // 0-RTT is recognised but not accepted; the client resends the data
        // after the handshake.
        off = meta.end;
        continue;
      }
      let end = meta.end;
      let packet = &data[off..end];
      meta.rebase(off);
      let opened = if space == SPACE_DATA && meta.kind == PacketKind::Short {
        self.open_data(packet, &meta)?
      } else {
        let Some(key_set) = self.key_li[space].as_ref() else {
          // A packet of a space whose keys are gone (or not yet installed) is
          // indistinguishable from noise; the peer retransmits.
          off = end;
          continue;
        };
        try_decrypt(
          &mut self.scratch,
          packet,
          &meta,
          key_set.remote_hp.as_ref(),
          key_set.remote_pkt.as_ref(),
          self.largest_recv[space],
        )
      };
      let Some(opened) = opened else {
        off = end;
        continue;
      };
      // A client adopts the server's source connection ID only from the first
      // authenticated Initial or Handshake packet (including after a Retry),
      // so an unauthenticated Initial cannot poison the connection. That
      // packet's SCID is independent of any Retry SCID and may be empty
      // (RFC 9000 §7.2, §7.3), while `retry_scid` preserves the Retry SCID.
      if self.side.is_client()
        && matches!(meta.kind, PacketKind::Initial | PacketKind::Handshake)
        && self.largest_recv[SPACE_INITIAL].is_none()
        && self.largest_recv[SPACE_HANDSHAKE].is_none()
      {
        self.peer_cid = meta.scid(packet).to_vec();
      }
      self.on_opened(now, from, space, &meta, opened)?;
      off = end;
    }
    self.reap_stream();
    Ok(())
  }

  /// Opens the first Initial before allocating TLS or persistent connection state.
  pub(crate) fn accept_initial(
    ctx: InitialAcceptCtx<'_>,
    scratch: &mut Vec<u8>,
    pool: &mut Vec<Vec<u8>>,
  ) -> InitialAccept {
    let InitialAcceptCtx {
      cfg,
      reset_key,
      now,
      from,
      data,
      meta,
    } = ctx;
    let dcid = meta.dcid(data);
    let Ok(initial) = initial_key_set(dcid, Side::Server) else {
      return InitialAccept::Drop;
    };
    let Some(opened) = try_decrypt(
      scratch,
      &data[..meta.end],
      meta,
      initial.remote_hp.as_ref(),
      initial.remote_pkt.as_ref(),
      None,
    ) else {
      return InitialAccept::Drop;
    };
    let Ok(mut conn) =
      Self::new_server(cfg, (dcid, meta.scid(data)), from, reset_key, now, initial)
    else {
      return InitialAccept::Drop;
    };
    conn.stat.recv_byte = meta.end as u64;
    conn.anti.recv = meta.end as u64;
    conn.scratch = mem::take(scratch);
    let res = conn
      .on_opened(now, from, SPACE_INITIAL, meta, opened)
      .and_then(|()| conn.on_datagram(now, &data[meta.end..], from));
    match res {
      Ok(()) if conn.is_open() => InitialAccept::Open(Box::new(conn)),
      Ok(()) => {
        *scratch = mem::take(&mut conn.scratch);
        InitialAccept::Drop
      }
      Err(err) => {
        conn.abort(&err, now);
        let mut close_out = Vec::new();
        let _ = conn.poll_transmit(now, &mut close_out, pool);
        *scratch = mem::take(&mut conn.scratch);
        if close_out.is_empty() {
          InitialAccept::Drop
        } else {
          InitialAccept::Close(close_out)
        }
      }
    }
  }

  /// Dispatches one authenticated packet from the receive scratch buffer.
  fn on_opened(
    &mut self,
    now: Instant,
    from: SocketAddr,
    space: usize,
    meta: &PacketMeta,
    (pn, plain_len): (u64, usize),
  ) -> Result<()> {
    let header_len = packet::payload_off(meta, &self.scratch);
    let (out_of_order, new_largest) = self.on_packet_header(now, space, pn);
    // Move the plaintext buffer out of `self` while the borrowed frames point
    // into it; this lets the frame handlers mutate the connection without
    // tripping the borrow checker and keeps STREAM payload zero-copy.
    let scratch = mem::take(&mut self.scratch);
    let handled = self.handle_plaintext(
      now,
      space,
      &scratch[header_len..header_len + plain_len],
      from,
      out_of_order,
    );
    self.scratch = scratch;
    let ack_eliciting = handled?;
    // RFC 9000 §9.3: a packet from an address other than the primary one puts
    // that address under validation; the old path stays primary until the
    // challenge is answered.
    if self.established && space == SPACE_DATA && from != self.peer_addr {
      self.start_path_challenge(from, now)?;
    }
    if ack_eliciting {
      self.record_ack_eliciting_pn(now, space, pn, new_largest);
    }
    if space == SPACE_HANDSHAKE && self.side.is_server() {
      // RFC 9001 §4.9.1: a server only discards Initial keys once it has
      // successfully processed a client Handshake packet. Before that a lost
      // Initial flight must stay retransmittable.
      self.maybe_discard_space();
    }
    Ok(())
  }

  /// Tries to open one 1-RTT packet under the key generation its Key Phase bit
  /// selects.
  ///
  /// Header protection is independent of the packet key (RFC 9001 §6), so the
  /// header is unprotected exactly once and the revealed Key Phase bit picks
  /// the current or previous generation. The next generation is derived only
  /// when a packet claims a phase this endpoint has not installed yet.
  /// `scratch` holds the plaintext on success.
  fn open_data(&mut self, packet: &[u8], meta: &PacketMeta) -> Result<Option<(u64, usize)>> {
    let largest = self.largest_recv[SPACE_DATA];
    let phase = {
      let Some(key_set) = self.key_li[SPACE_DATA].as_ref() else {
        return Ok(None);
      };
      self.scratch.clear();
      self.scratch.extend_from_slice(packet);
      let Ok(pn) = packet::unprotect(key_set.remote_hp.as_ref(), &mut self.scratch, meta, largest)
      else {
        return Ok(None);
      };
      let phase = packet::key_phase(self.scratch[0]);
      let header_len = packet::payload_off(meta, &self.scratch);
      // A packet matching the current phase uses the current key; any other
      // phase is either a reordered packet from the previous generation or the
      // first packet of the next one.
      let pkt = if phase == key_set.phase {
        Some(key_set.remote_pkt.as_ref())
      } else {
        key_set.prev_remote.as_deref()
      };
      if let Some(pkt) = pkt
        && let Ok(plain) = packet::decrypt(pkt, &mut self.scratch, header_len, pn)
      {
        return Ok(Some((pn, plain.len())));
      }
      phase
    };
    let Some(current) = self.key_li[SPACE_DATA].as_ref() else {
      return Ok(None);
    };
    if phase == current.phase {
      // The current generation rejected the packet and the phase says no other
      // generation owns it, so it is noise.
      return Ok(None);
    }
    let next = self.next_key_set()?;
    let hp = self.key_li[SPACE_DATA]
      .as_ref()
      .map(|key_set| key_set.remote_hp.as_ref())
      .ok_or(Error::NoKey)?;
    let hit = try_decrypt(
      &mut self.scratch,
      packet,
      meta,
      hp,
      next.1.as_ref(),
      largest,
    );
    if let Some((pn, plain_len)) = hit {
      self.install_next_key(next);
      return Ok(Some((pn, plain_len)));
    }
    // The packet was not authentic under the next generation either; keep the
    // derived keys so the next valid packet reuses them instead of advancing the
    // traffic secret again.
    self.next_key = Some(next);
    Ok(None)
  }

  /// Handles a Retry packet by re-deriving Initial keys and replaying the
  /// ClientHello under the server's new connection ID.
  fn on_retry(&mut self, now: Instant, data: &[u8], meta: &PacketMeta) -> Result<()> {
    if !self.side.is_client() || self.established {
      return Ok(());
    }
    // RFC 9000 §17.2.5 allows exactly one Retry per connection attempt; any
    // later Retry, including one after a valid server packet, is ignored.
    if self.retry_done || self.largest_recv.iter().any(Option::is_some) {
      return Ok(());
    }
    let packet = &data[meta.start..meta.end];
    let token = meta.token(data);
    let scid = meta.scid(data);
    // RFC 9000 §17.2.5.2: a forged or malformed Retry is dropped silently. It
    // is unauthenticated traffic, so aborting would let any off-path attacker
    // kill a connection by racing one packet against the real server.
    if !verify_retry(&self.orig_dcid, packet)
      || meta.dcid(data) != self.local_cid.as_slice()
      || token.is_empty()
      || scid.is_empty()
      || scid == self.orig_dcid.as_slice()
    {
      return Ok(());
    }
    self.retry_done = true;
    self.retry_scid = Some(scid.to_vec());
    self.peer_cid = scid.to_vec();
    self.initial_token = token.to_vec();
    self.key_li = from_fn(|_| None);
    self.key_li[SPACE_INITIAL] = Some(initial_key_set(&self.peer_cid, self.side)?);
    self.next_key = None;
    self.next_pn = [0; SPACE_CNT];
    self.crypto_sent = [0; SPACE_CNT];
    // Keep the ClientHello for the replay but drop any stale post-Initial
    // handshake bytes that were protected by the abandoned keys.
    self.crypto_send[SPACE_HANDSHAKE].clear();
    self.crypto_send[SPACE_DATA].clear();
    self.crypto_recv = from_fn(|_| Assembler::default());
    self.largest_recv = [None; SPACE_CNT];
    self.recv_pn = from_fn(|_| Default::default());
    self.ack_pending = [false; SPACE_CNT];
    self.ack_deadline = None;
    for queue in &mut self.retry_li {
      queue.clear();
    }
    for queue in &mut self.probe_li {
      queue.clear();
    }
    self.recovery.discard_space(SPACE_INITIAL);
    self.recovery.discard_space(SPACE_HANDSHAKE);
    self.highest_space = SPACE_INITIAL;
    self.last_recv = now;
    Ok(())
  }

  /// Drops Initial and Handshake keys as soon as the handshake makes them
  /// unnecessary.
  ///
  /// Initial keys go once the endpoint no longer needs them to recover the
  /// handshake: a client discards them after sending its first Handshake
  /// packet, a server only after it has successfully processed a client
  /// Handshake packet. Handshake keys go once the handshake is confirmed.
  /// Abandoned in-flight packets stop counting against the congestion window,
  /// so a late Initial ACK cannot starve the application space's probes.
  pub fn maybe_discard_space(&mut self) {
    let handshake_total = self.crypto_send[SPACE_HANDSHAKE].len() as u64;
    let handshake_packed = self.crypto_sent[SPACE_HANDSHAKE] >= handshake_total;
    // RFC 9001 §4.9.1: discarding Initial keys early on a server makes a lost
    // ServerHello unrecoverable, since only Initial keys can retransmit it.
    let initial_done = if self.side.is_client() {
      self.crypto_sent[SPACE_HANDSHAKE] > 0
    } else {
      self.largest_recv[SPACE_HANDSHAKE].is_some()
    };
    if initial_done {
      self.discard_space(SPACE_INITIAL);
    }
    if self.established && self.handshake_confirmed && handshake_packed {
      // RFC 9001 §4.9.2: both endpoints discard Handshake keys once the
      // handshake is confirmed. The server confirms on the client's Finished,
      // the client on HANDSHAKE_DONE; waiting for an acknowledgement of the
      // last Handshake packet would keep the space and its probes alive when
      // the peer has already discarded its keys and can never ACK it.
      self.discard_space(SPACE_HANDSHAKE);
    }
  }

  /// Builds the acknowledgement ranges owed for `space`.
  pub fn build_ack(&mut self, now: Instant, space: usize) -> Option<Frame> {
    if !self.ack_pending[space] || self.recv_pn[space].is_empty() {
      return None;
    }
    let set = &self.recv_pn[space];
    let mut range_li: Vec<AckRange> = Vec::new();
    let mut iter = set.iter().rev();
    if let Some(&first) = iter.next() {
      let mut range = AckRange {
        smallest: first,
        largest: first,
      };
      for &pn in iter {
        if pn + 1 == range.smallest {
          range.smallest = pn;
        } else {
          range_li.push(range);
          if range_li.len() >= MAX_ACK_RANGES {
            break;
          }
          range = AckRange {
            smallest: pn,
            largest: pn,
          };
        }
      }
      if range_li.len() < MAX_ACK_RANGES {
        range_li.push(range);
      }
    }
    if range_li.is_empty() {
      return None;
    }
    let exp = self.local_param.ack_delay_exponent;
    let delay = if space == SPACE_DATA {
      now.saturating_duration_since(self.ack_base).as_micros() as u64 >> exp
    } else {
      0
    };
    self.ack_pending[space] = false;
    self.recv_pn[space].clear();
    if space == SPACE_DATA {
      self.ack_deadline = None;
    }
    Some(Frame::Ack { delay, range_li })
  }

  /// Whether `space` has any reason to emit a packet whose payload is not an
  /// acknowledgement alone.
  pub fn has_send_work(&self, now: Instant, space: usize) -> bool {
    match space {
      SPACE_INITIAL | SPACE_HANDSHAKE => {
        self.crypto_sent[space] < self.crypto_send[space].len() as u64
          || !self.retry_li[space].is_empty()
          || !self.probe_li[space].is_empty()
          || self
            .ctrl_li
            .iter()
            .any(|frame| matches!(frame, Frame::ConnectionClose { .. }))
      }
      _ => {
        self.crypto_sent[SPACE_DATA] < self.crypto_send[SPACE_DATA].len() as u64
          || !self.ctrl_li.is_empty()
          || !self.path_reply.is_empty()
          || !self.retry_li[SPACE_DATA].is_empty()
          || !self.probe_li[SPACE_DATA].is_empty()
          || !self.send_ready.is_empty()
          || (self.ack_pending[SPACE_DATA]
            && self.ack_deadline.is_some_and(|deadline| deadline <= now))
      }
    }
  }

  /// Closes the connection locally after a fatal frame error.
  pub fn abort(&mut self, err: &Error, now: Instant) {
    let code = err.transport_code().unwrap_or(code::INTERNAL_ERROR);
    let reason = err.to_string();
    self.close_transport(code, reason.as_bytes(), now);
  }
}

/// Whether a Version Negotiation version list is well formed.
///
/// RFC 9000 §6.2 and §17.2.1: the list holds whole four-byte versions, must not
/// be empty, and must not offer the version the client already tried.
fn valid_version_negotiation(buf: &[u8]) -> bool {
  !buf.is_empty()
    && buf.len().is_multiple_of(4)
    && buf
      .as_chunks::<4>()
      .0
      .iter()
      .all(|raw| u32::from_be_bytes(*raw) != VERSION_1)
}

/// Opens `packet` under one key generation, returning the packet number of
/// authenticated plaintext now held in `scratch`.
///
/// Header protection stays constant across key updates (RFC 9001 §6), so the
/// same `hp` opens every generation; only the packet key changes.
fn try_decrypt(
  scratch: &mut Vec<u8>,
  packet: &[u8],
  meta: &PacketMeta,
  hp: &dyn HeaderProtectionKey,
  pkt: &dyn PacketKey,
  largest: Option<u64>,
) -> Option<(u64, usize)> {
  scratch.clear();
  scratch.extend_from_slice(packet);
  let pn = packet::unprotect(hp, scratch, meta, largest).ok()?;
  let header_len = packet::payload_off(meta, scratch);
  let plain = packet::decrypt(pkt, scratch, header_len, pn).ok()?;
  Some((pn, plain.len()))
}
