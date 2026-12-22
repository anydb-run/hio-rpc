//! TLS drive, handshake completion and key updates.

use super::*;

impl Conn {
  /// Runs the rustls write half until it stops producing bytes or keys.
  pub(super) fn drive_tls(&mut self, now: Instant) -> Result<()> {
    loop {
      let space = self.highest_space;
      let mut out = Vec::new();
      let change = self.tls.write_hs(&mut out);
      let upgraded = change.is_some();
      // A key change and the bytes of the same call belong to different spaces
      // depending on what TLS just produced. A client emits its Finished with
      // the 1-RTT change, so the bytes stay in the Handshake space. A server
      // emits its encrypted flight with that change while TLS is still
      // handshaking, but NewSessionTicket once the handshake is complete; RFC
      // 9001 §4.1.1 puts the latter in 1-RTT.
      let out_space = if matches!(change, Some(KeyChange::OneRtt { .. }))
        && self.side.is_server()
        && !self.tls.is_handshaking()
      {
        SPACE_DATA
      } else {
        space
      };
      if let Some(change) = change {
        let (key_set, next) = key_set_of(change);
        match space {
          SPACE_INITIAL => {
            self.key_li[SPACE_HANDSHAKE] = Some(key_set);
            self.highest_space = SPACE_HANDSHAKE;
          }
          SPACE_HANDSHAKE => {
            self.key_li[SPACE_DATA] = Some(key_set);
            self.highest_space = SPACE_DATA;
          }
          _ => return Err(Error::Protocol("key upgrade after 1-RTT")),
        }
        if let Some(next) = next {
          self.tls.stash_next(next);
        }
      }
      if !out.is_empty() {
        self.crypto_send[out_space].extend_from_slice(&out);
      }
      if out.is_empty() && !upgraded {
        break;
      }
    }
    self.finish_handshake(now)
  }

  /// Marks the connection established and applies the peer's parameters.
  pub(super) fn finish_handshake(&mut self, now: Instant) -> Result<()> {
    if self.established || self.tls.is_handshaking() {
      return Ok(());
    }
    let Some(buf) = self.tls.peer_param() else {
      return Err(Error::TransportParam("missing transport parameters"));
    };
    let peer = TransportParam::decode(buf)?;
    if self.side.is_client() {
      // RFC 9000 §7.3/§7.4: the client validates the server's identifiers and
      // requires the parameters only a server may send.
      if peer.original_dcid.as_deref() != Some(self.orig_dcid.as_slice()) {
        return Err(Error::TransportParam(
          "original_destination_connection_id mismatch",
        ));
      }
      if peer.initial_scid.is_none()
        || peer.initial_scid.as_deref() != Some(self.peer_cid.as_slice())
      {
        return Err(Error::TransportParam(
          "initial_source_connection_id mismatch",
        ));
      }
      match (&self.retry_scid, &peer.retry_scid) {
        (None, None) => {}
        (Some(local), Some(remote)) if local == remote => {}
        _ => {
          return Err(Error::TransportParam("retry_source_connection_id mismatch"));
        }
      }
    } else {
      // A server rejects parameters only a client may send, and requires the
      // client's source connection ID to match the wire field.
      if peer.original_dcid.is_some()
        || peer.retry_scid.is_some()
        || peer.preferred_address
        || peer.stateless_reset_token.is_some()
      {
        return Err(Error::TransportParam("client sent a server-only parameter"));
      }
      if peer.initial_scid.as_deref() != Some(self.peer_cid.as_slice()) {
        return Err(Error::TransportParam(
          "initial_source_connection_id mismatch",
        ));
      }
    }
    self.apply_peer_param(peer)?;
    self.alpn = self.tls.alpn();
    self.established = true;
    self.state = State::Established;
    if self.side.is_client() {
      self.peer_reset_token = self.peer_param.stateless_reset_token;
    } else {
      self.ctrl_li.push_back(Frame::HandshakeDone);
      self.handshake_confirmed = true;
      self.recovery.confirm_handshake();
    }
    // RFC 9000 §10.1: the idle timeout is negotiated once the handshake
    // completes, so a disabled timeout (zero on both sides) never arms.
    self.idle_deadline = self.idle_timeout().map(|idle| now + idle);
    self.maybe_discard_space();
    Ok(())
  }

  /// Idle timeout negotiated by both endpoints, or `None` when disabled.
  #[inline]
  pub(super) fn idle_timeout(&self) -> Option<Duration> {
    let local = Duration::from_millis(self.cfg.max_idle_ms);
    let peer = Duration::from_millis(self.peer_param.max_idle_timeout);
    match (local.is_zero(), peer.is_zero()) {
      (true, true) => None,
      (true, false) => Some(peer),
      (false, true) => Some(local),
      (false, false) => Some(local.min(peer)),
    }
  }

  /// Applies the peer's advertised limits to the send side.
  pub(super) fn apply_peer_param(&mut self, peer: TransportParam) -> Result<()> {
    self.send_max_data = peer.initial_max_data;
    self.peer_max_stream_bidi = peer.initial_max_streams_bidi;
    self.peer_max_stream_uni = peer.initial_max_streams_uni;
    self.peer_ack_exp = peer.ack_delay_exponent as u32;
    self.recovery.max_ack_delay = Duration::from_millis(peer.max_ack_delay);
    self.max_dgram = (peer.max_udp_payload_size as usize)
      .min(self.cfg.max_udp)
      .max(MIN_MAX_UDP as usize);
    self.recovery.set_max_datagram(self.max_dgram as u64);
    self.peer_param = peer;
    Ok(())
  }

  /// Derives the next 1-RTT key set, reusing one already derived for a packet
  /// whose authentication had not succeeded yet.
  pub(super) fn next_key_set(&mut self) -> Result<NextKey> {
    if let Some(key) = self.next_key.take() {
      return Ok(key);
    }
    if self.key_li[SPACE_DATA].is_none() {
      return Err(Error::NoKey);
    }
    self.tls.next_1rtt().ok_or(Error::NoKey)
  }

  /// Installs derived packet keys and retains the current remote key as the
  /// previous generation.
  ///
  /// Header protection is not part of a key update (RFC 9001 §6), so the
  /// existing header-protection keys move into the new set unchanged.
  pub(super) fn install_next_key(&mut self, next: NextKey) {
    let Some(old) = self.key_li[SPACE_DATA].take() else {
      return;
    };
    self.key_li[SPACE_DATA] = Some(PacketKeySet {
      local_hp: old.local_hp,
      local_pkt: next.0,
      remote_hp: old.remote_hp,
      remote_pkt: next.1,
      phase: !old.phase,
      prev_remote: Some(old.remote_pkt),
    });
  }

  /// Starts a local 1-RTT key update.
  ///
  /// RFC 9001 §6.5 only allows an endpoint to update after a packet sent under
  /// the current phase is acknowledged; this stack waits until no 1-RTT packet
  /// is in flight, which is stricter and keeps packet-number accounting simple.
  #[cfg(any(test, feature = "test-support"))]
  pub(crate) fn update_key_phase(&mut self) -> Result<()> {
    if self.key_data().is_none() {
      return Err(Error::NoKey);
    }
    if !self.recovery.space[SPACE_DATA].sent.is_empty() {
      return Err(Error::StreamState);
    }
    let next = self.next_key_set()?;
    self.install_next_key(next);
    Ok(())
  }

  /// 1-RTT key set, when the handshake installed one.
  #[cfg(any(test, feature = "test-support"))]
  #[inline]
  pub(crate) fn key_data(&self) -> Option<&PacketKeySet> {
    self.key_li[SPACE_DATA].as_ref()
  }
}
