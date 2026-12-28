#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc<ClientConfig>"
)]
use std::sync::Arc;
use std::{
  cell::RefCell,
  collections::VecDeque,
  net::SocketAddr,
  rc::Rc,
  time::{Duration, Instant},
};

#[cfg(not(miri))]
use hio_quic::varint;
use hio_quic::{
  ClientCfg, EndpointCfg, ServerCfg,
  conn::{Conn, State},
  crypto::{Side, VERSION_1, initial_key_set, provider},
  dcid::DCID_LEN,
  endpoint::{
    flush::{POOL_CAP, drop_pending, is_message_too_long, is_transient_send_err, recycle_buf},
    inner::{CLOSED_NOTE_MAX, Inner},
    wake::{ConnEntry, ConnWake, DcidKey},
  },
  error::{Error, code},
  frame::Frame,
  packet::{self, EncodeCfg, PacketKind, SPACE_DATA},
  transport::MIN_MAX_UDP,
};
use hio_trait::{ErrorKind, IoError};
use hio_udp::UdpError;
use rustls::{ClientConfig, RootCertStore};
#[cfg(not(miri))]
use rustls::{
  ServerConfig,
  pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};

#[test]
fn oversized_datagram_is_a_permanent_send_error() {
  let long = UdpError::Io(IoError::new(ErrorKind::MessageTooLong));
  assert!(is_message_too_long(&long));
  let transient = UdpError::Io(IoError::new(ErrorKind::WouldBlock));
  assert!(!is_message_too_long(&transient));
}

#[test]
fn transient_and_permanent_send_errors_are_distinguished() {
  for kind in [ErrorKind::WouldBlock, ErrorKind::Interrupted] {
    assert!(is_transient_send_err(&UdpError::Io(IoError::new(kind))));
  }
  for kind in [
    ErrorKind::PermissionDenied,
    ErrorKind::ConnectionRefused,
    ErrorKind::AddrNotAvailable,
    ErrorKind::MessageTooLong,
  ] {
    assert!(
      !is_transient_send_err(&UdpError::Io(IoError::new(kind))),
      "{kind:?} is permanent and must not keep the queue"
    );
  }
}

#[test]
fn permanent_send_error_drops_only_the_failing_pending_queue() {
  let bad: SocketAddr = "127.0.0.1:4433".parse().expect("loopback address");
  let good: SocketAddr = "127.0.0.1:4434".parse().expect("loopback address");
  let mut pending = VecDeque::from([
    (bad, vec![0_u8; 8]),
    (good, vec![1_u8; 8]),
    (bad, vec![2_u8; 8]),
  ]);
  let mut pool = Vec::new();

  drop_pending(&mut pool, &mut pending, bad);

  assert_eq!(pending.len(), 1, "the healthy peer keeps its datagrams");
  assert_eq!(pending[0].0, good);
  assert_eq!(pool.len(), 2, "the dropped buffers are recycled");
  assert!(pool.iter().all(Vec::is_empty));
}

#[test]
fn permanent_send_error_drains_only_the_failing_peer() {
  let inner = Inner::new(EndpointCfg::default(), None, None).expect("endpoint state");
  let mut state = inner.borrow_mut();
  let bad: SocketAddr = "127.0.0.1:4433".parse().expect("loopback address");
  let good: SocketAddr = "127.0.0.1:4434".parse().expect("loopback address");
  let mut healthy = established_entry();
  healthy.conn.peer_addr = good;
  healthy.conn.state = State::Established;
  state.conn.insert(1, established_entry());
  state.conn.insert(2, healthy);
  let notify = Rc::clone(&state.conn.get(&1).expect("bad peer").notify);
  let generation = notify.generation();
  let now = Instant::now();

  state.drain_peer(bad, "network unreachable", now);

  let drained = &state.conn.get(&1).expect("bad peer").conn;
  assert_eq!(drained.state, State::Draining);
  assert_eq!(
    drained.close_cause().map(|cause| cause.1),
    Some(code::INTERNAL_ERROR)
  );
  assert_ne!(
    notify.generation(),
    generation,
    "a waiter on the drained connection must wake"
  );
  assert!(state.ready.contains(&1), "the drain deadline is scheduled");
  assert_eq!(
    state.conn.get(&2).expect("healthy peer").conn.state,
    State::Established,
    "an unrelated peer keeps flowing"
  );
}

#[test]
fn unlink_removes_only_the_closed_connection() {
  let inner = Inner::new(EndpointCfg::default(), None, None).expect("endpoint state");
  let mut state = inner.borrow_mut();
  state.cid.insert(DcidKey::new(b"local-a").unwrap(), 1);
  state.cid.insert(DcidKey::new(b"local-b").unwrap(), 2);
  state.orig_cid.insert(DcidKey::new(b"orig-a").unwrap(), 1);
  state.orig_cid.insert(DcidKey::new(b"orig-b").unwrap(), 2);
  state.reset_map.insert([1; 16], 1);
  state.reset_map.insert([2; 16], 2);

  state.unlink(b"local-a", b"orig-a", Some([1; 16]));

  assert_eq!(state.cid.len(), 1);
  assert!(state.cid.contains_key(&DcidKey::new(b"local-b").unwrap()));
  assert_eq!(state.orig_cid.len(), 1);
  assert!(
    state
      .orig_cid
      .contains_key(&DcidKey::new(b"orig-b").unwrap())
  );
  assert_eq!(state.reset_map.len(), 1);
  assert!(state.reset_map.contains_key(&[2; 16]));
}

#[test]
fn closed_note_evicts_the_oldest_entry() {
  let inner = Inner::new(EndpointCfg::default(), None, None).expect("endpoint state");
  let mut state = inner.borrow_mut();
  let total = CLOSED_NOTE_MAX + 44;
  for id in 0..total as u64 {
    state.note_closed(id, (false, id, format!("close-{id}")));
  }
  assert_eq!(state.closed_note.len(), CLOSED_NOTE_MAX);
  assert_eq!(state.closed_order.len(), CLOSED_NOTE_MAX);
  assert!(!state.closed_note.contains_key(&0));
  assert!(!state.closed_note.contains_key(&43));
  assert!(state.closed_note.contains_key(&44));
  assert!(state.closed_note.contains_key(&(total as u64 - 1)));
}

#[test]
fn recycled_buffers_are_bounded_by_the_pool_cap() {
  let mut pool = Vec::new();
  for _ in 0..POOL_CAP * 3 {
    recycle_buf(&mut pool, vec![0; 16]);
  }
  assert_eq!(pool.len(), POOL_CAP);
  assert!(pool.iter().all(Vec::is_empty));
}

/// A client ready to emit its first flight.
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc<ClientConfig>"
)]
fn client_conn() -> Conn {
  let cfg = ClientCfg {
    cfg: EndpointCfg::default(),
    tls: Arc::new(
      ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .expect("safe protocol versions")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth(),
    ),
  };
  let addr: SocketAddr = "127.0.0.1:4433".parse().expect("loopback address");
  Conn::new_client(&cfg, addr, "localhost", Instant::now()).expect("client connection")
}

fn established_entry() -> ConnEntry {
  let mut conn = client_conn();
  conn.established = true;
  ConnEntry::new(conn)
}

#[test]
fn accepted_connection_is_queued_once() {
  let inner = Inner::new(EndpointCfg::default(), None, None).expect("endpoint state");
  let mut state = inner.borrow_mut();
  state.conn.insert(0, established_entry());

  assert!(state.conn.get(&0).expect("entry").wants_accept(true));
  assert!(
    !state.conn.get(&0).expect("entry").wants_accept(false),
    "a client endpoint never exposes connections"
  );

  state.accept_push(0);
  assert!(
    !state.conn.get(&0).expect("entry").wants_accept(true),
    "a queued connection must not be queued again"
  );

  assert_eq!(state.accept_pop().map(|(id, _)| id), Some(0));
  assert!(
    !state.conn.get(&0).expect("entry").wants_accept(true),
    "a delivered connection must not return to the queue"
  );
  assert!(state.accept_pop().is_none());
}

#[test]
fn closed_queued_connection_is_skipped() {
  let inner = Inner::new(EndpointCfg::default(), None, None).expect("endpoint state");
  let mut state = inner.borrow_mut();
  let mut closed = established_entry();
  closed.conn.abort(&Error::Closed, Instant::now());
  assert!(!closed.wants_accept(true));
  state.conn.insert(0, closed);
  state.conn.insert(1, established_entry());

  // Simulate both connections queued before the first one closed.
  state.accept_push(0);
  state.accept_push(1);

  assert_eq!(state.accept_pop().map(|(id, _)| id), Some(1));
  assert!(!state.conn.get(&0).expect("entry").conn.accept_queued);
  assert!(state.accept_pop().is_none());
}

#[test]
fn datagram_on_one_connection_does_not_wake_idle_peer() {
  let inner = Inner::new(EndpointCfg::default(), None, None).expect("endpoint state");
  let mut state = inner.borrow_mut();
  let now = Instant::now();
  let from: SocketAddr = "127.0.0.1:4433".parse().expect("loopback address");

  let mut busy = established_entry();
  busy.conn.state = State::Established;
  let cid = busy.conn.local_cid.clone();
  busy.conn.key_li[SPACE_DATA] = Some(initial_key_set(&cid, Side::Client).expect("receive keys"));
  state.cid.insert(DcidKey::new(&cid).expect("cid key"), 1);
  state.conn.insert(1, busy);
  state.conn.insert(2, established_entry());

  let sender_keys = initial_key_set(&cid, Side::Server).expect("send keys");
  let mut payload = Vec::new();
  Frame::Ping.encode(&mut payload);
  let cfg = EncodeCfg {
    kind: PacketKind::Short,
    dcid: &cid,
    scid: &[],
    token: &[],
    pn: 0,
    pn_len: 2,
    pad_to: 0,
  };
  let mut datagram = Vec::new();
  packet::encode(&sender_keys, &cfg, &payload, &mut datagram).expect("encode ping");

  let busy_gen = state
    .conn
    .get(&1)
    .expect("busy connection")
    .notify
    .generation();
  let idle = Rc::clone(&state.conn.get(&2).expect("idle connection").notify);
  let idle_gen = idle.generation();

  state.on_datagram(now, &datagram, from);

  assert_ne!(
    state
      .conn
      .get(&1)
      .expect("busy connection")
      .notify
      .generation(),
    busy_gen,
    "the connection that received a datagram must wake its waiters"
  );
  assert_eq!(idle.generation(), idle_gen, "an idle peer must not wake");
}

/// A connection at the path floor that coexists with a larger negotiating one.
fn at_floor_entry(state: State) -> ConnEntry {
  let mut entry = established_entry();
  entry.conn.state = state;
  entry.conn.max_dgram = MIN_MAX_UDP as usize;
  entry
}

#[test]
fn rejected_oversize_datagram_shrinks_the_peer_without_closing_it() {
  let inner = Inner::new(EndpointCfg::default(), None, None).expect("endpoint state");
  let mut state = inner.borrow_mut();
  let mut large = established_entry();
  large.conn.state = State::Established;
  large.conn.max_dgram = 1472;
  state.conn.insert(1, large);
  state.conn.insert(2, at_floor_entry(State::Handshaking));

  let addr: SocketAddr = "127.0.0.1:4433".parse().expect("loopback address");
  let now = Instant::now();

  assert!(
    !state.shrink_peer(addr, 1472, now),
    "a datagram above the floor can still converge"
  );
  let large = &state.conn.get(&1).expect("large connection").conn;
  assert_eq!(large.max_dgram, MIN_MAX_UDP as usize);
  assert!(large.is_open());
  let floor = &state.conn.get(&2).expect("handshaking connection").conn;
  assert_eq!(floor.max_dgram, MIN_MAX_UDP as usize);
  assert_eq!(floor.state, State::Handshaking);
  assert!(floor.is_open());

  assert!(
    state.shrink_peer(addr, MIN_MAX_UDP as usize, now),
    "a datagram already at the floor is fatal"
  );
  assert!(!state.conn.get(&1).expect("large connection").conn.is_open());
  assert!(
    !state
      .conn
      .get(&2)
      .expect("handshaking connection")
      .conn
      .is_open()
  );
}

/// A server endpoint whose policy admits at most `max_conn` connections.
///
/// rustls hands its provider and configuration to the builder and the endpoint
/// behind a shared pointer, so both values are converted at the call site.
#[cfg(not(miri))]
fn server_inner(max_conn: usize) -> Rc<RefCell<Inner>> {
  let cfg = EndpointCfg::default().with_max_conn(max_conn);
  let cert = CertificateDer::from(hio_fixture::LOCALHOST_CERT_DER);
  let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(hio_fixture::KEY_DER));
  let tls = ServerConfig::builder_with_provider(provider().into())
    .with_safe_default_protocol_versions()
    .expect("safe protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .expect("server configuration");
  Inner::new(
    cfg.clone(),
    None,
    Some(ServerCfg {
      cfg,
      tls: tls.into(),
    }),
  )
  .expect("endpoint state")
}

/// A full-size Initial that parses but never decrypts.
#[cfg(not(miri))]
fn forged_initial(dcid: [u8; DCID_LEN]) -> Vec<u8> {
  let mut buf = Vec::with_capacity(packet::MIN_INITIAL_DATAGRAM);
  // Long header, fixed bit, Initial, one-byte packet number.
  buf.push(0xc0);
  buf.extend_from_slice(&VERSION_1.to_be_bytes());
  buf.push(DCID_LEN as u8);
  buf.extend_from_slice(&dcid);
  buf.push(0); // source connection ID length
  buf.push(0); // token length
  // The remainder is a two-byte length field, a one-byte packet number and an
  // all-zero payload that no AEAD will authenticate.
  let payload = packet::MIN_INITIAL_DATAGRAM - buf.len() - 2 - 1;
  varint::put(&mut buf, (1 + payload) as u64);
  buf.push(0); // packet number
  buf.resize(packet::MIN_INITIAL_DATAGRAM, 0);
  buf
}

// Building a rustls server configuration reaches graviola's CPU feature probe,
// which executes inline assembly Miri cannot run.
#[cfg(not(miri))]
#[test]
fn initial_past_the_connection_cap_is_dropped() {
  let inner = server_inner(2);
  let mut state = inner.borrow_mut();
  let now = Instant::now();
  let from: SocketAddr = "127.0.0.1:4433".parse().expect("loopback address");
  state.on_datagram(now, &forged_initial([1; DCID_LEN]), from);
  assert!(state.conn.is_empty());
  assert!(state.cid.is_empty() && state.orig_cid.is_empty());
  assert!(state.ready.is_empty() && state.out.is_empty());
  assert_eq!(state.next_id, 0);

  let initial = || {
    let mut out = Vec::new();
    client_conn()
      .poll_transmit(Instant::now(), &mut out, &mut Vec::new())
      .expect("client flight");
    out.remove(0).1
  };
  let last = initial();
  state.on_datagram(now, &initial(), from);
  state.on_datagram(now, &initial(), from);
  state.on_datagram(now, &last, from);
  assert_eq!(state.conn.len(), 2);
  assert_eq!(state.next_id, 2);
  assert_eq!(state.cid.len(), 2);
  assert_eq!(state.orig_cid.len(), 2);

  // Reclaiming a closed connection frees exactly one slot, so admission and
  // reclamation share the table instead of keeping a second counter.
  let id = *state.conn.keys().next().expect("a connection");
  state
    .conn
    .get_mut(&id)
    .expect("entry")
    .conn
    .abort(&Error::Closed, now);
  state.gc(&[id]);
  state.on_datagram(now, &last, from);
  assert_eq!(state.conn.len(), 2);
  assert_eq!(state.next_id, 3);
}

#[test]
fn wait_hint_includes_short_drain_deadline_without_active_timers() {
  let cfg = EndpointCfg::default().with_drain_ms(5);
  let inner = Inner::new(cfg, None, None).expect("endpoint state");
  let mut state = inner.borrow_mut();
  let mut entry = established_entry();
  entry.conn.state = State::Established;
  state.conn.insert(1, entry);

  let now = Instant::now();
  assert!(
    state.wait_hint(now, false).is_none(),
    "idle established state without pending timers must not arm a polling timer"
  );
  state.start_drain(now);

  let hint = state.wait_hint(now, false);
  assert_eq!(
    hint,
    Some(Duration::from_millis(5)),
    "wait_hint must honor drain_deadline directly"
  );

  let mut out = Vec::new();
  state.poll(now + Duration::from_millis(5), &mut out);
  let conn = &state.conn.get(&1).expect("connection").conn;
  assert!(
    !conn.is_open(),
    "connection must be closed as soon as the 5ms drain deadline elapses"
  );
}

#[test]
fn wake_wait_cancel_10000_times_completes_quickly() {
  use std::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
  };

  let wake = ConnWake::default();
  let waker = Waker::noop();
  let mut cx = Context::from_waker(waker);
  for _ in 0..10_000 {
    let mut fut = pin!(wake.wait());
    assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
  }
  let mut live = pin!(wake.wait());
  assert!(matches!(live.as_mut().poll(&mut cx), Poll::Pending));
  wake.bump();
  assert!(matches!(live.as_mut().poll(&mut cx), Poll::Ready(())));
}
