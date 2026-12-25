#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc<ClientConfig>"
)]
use std::sync::Arc;
use std::{net::SocketAddr, time::Instant};

use hio_quic::{
  ClientCfg, EndpointCfg, ServerCfg,
  conn::{Conn, State},
  crypto::{ResetKey, Side, TlsSession, initial_key_set, provider},
  packet::{self, PacketKind, SPACE_DATA, SPACE_INITIAL},
};
use rustls::{ClientConfig, RootCertStore};
#[cfg(not(miri))]
use rustls::{
  ServerConfig,
  pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};

/// Client policy with a TLS configuration that never dials.
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc<ClientConfig>"
)]
pub fn client_cfg_of(cfg: EndpointCfg) -> ClientCfg {
  let tls = ClientConfig::builder_with_provider(Arc::new(provider()))
    .with_safe_default_protocol_versions()
    .expect("safe protocol versions")
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth();
  ClientCfg {
    cfg,
    tls: Arc::new(tls),
  }
}

/// Client policy with the default endpoint configuration.
pub fn client_cfg() -> ClientCfg {
  client_cfg_of(EndpointCfg::default())
}

/// Client policy trusting the fixture certificate so a full handshake can run
/// in memory.
#[cfg(not(miri))]
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc<ClientConfig>"
)]
pub fn trusted_client_cfg() -> ClientCfg {
  let cert = CertificateDer::from(hio_fixture::LOCALHOST_CERT_DER);
  let mut root = RootCertStore::empty();
  root.add(cert).expect("trust anchor");
  let tls = ClientConfig::builder_with_provider(Arc::new(provider()))
    .with_safe_default_protocol_versions()
    .expect("safe protocol versions")
    .with_root_certificates(root)
    .with_no_client_auth();
  ClientCfg {
    cfg: EndpointCfg::default(),
    tls: Arc::new(tls),
  }
}

/// Address the synthetic connection pretends to talk to.
pub fn addr() -> SocketAddr {
  "127.0.0.1:4433".parse().expect("loopback address")
}

/// Bare client connection with no handshake progress.
pub fn client() -> Conn {
  Conn::new_client(&client_cfg(), addr(), "localhost", Instant::now()).expect("client connection")
}

/// Connection with a completed handshake for tests that need one.
pub fn established() -> Conn {
  let now = Instant::now();
  let mut conn =
    Conn::new_client(&client_cfg(), addr(), "localhost", now).expect("client connection");
  conn.established = true;
  conn.state = State::Established;
  conn.peer_max_stream_bidi = 1;
  conn.peer_param.initial_max_stream_data_bidi_remote = 1 << 20;
  conn
}

/// Builds a Retry datagram for `conn`'s current identifiers.
pub fn retry_of(conn: &Conn, dcid: &[u8], scid: &[u8], token: &[u8], corrupt: bool) -> Vec<u8> {
  let mut retry = Vec::new();
  packet::encode_retry(dcid, scid, &conn.orig_dcid, token, &mut retry);
  if corrupt {
    let last = retry.len() - 1;
    retry[last] ^= 0x01;
  }
  retry
}

/// Builds a Version Negotiation datagram.
pub fn version_negotiation(dcid: &[u8], scid: &[u8], version_li: &[u32]) -> Vec<u8> {
  let mut out = vec![0x80_u8];
  out.extend_from_slice(&0_u32.to_be_bytes());
  out.push(dcid.len() as u8);
  out.extend_from_slice(dcid);
  out.push(scid.len() as u8);
  out.extend_from_slice(scid);
  for version in version_li {
    out.extend_from_slice(&version.to_be_bytes());
  }
  out
}

/// Server TLS policy trusting the fixture certificate.
#[cfg(not(miri))]
#[expect(
  clippy::disallowed_types,
  reason = "rustls QUIC constructors take a shared Arc<ServerConfig>"
)]
pub fn server_cfg() -> ServerCfg {
  let cert = CertificateDer::from(hio_fixture::LOCALHOST_CERT_DER);
  let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(hio_fixture::KEY_DER));
  let tls = ServerConfig::builder_with_provider(Arc::new(provider()))
    .with_safe_default_protocol_versions()
    .expect("safe protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .expect("server configuration");
  ServerCfg {
    cfg: EndpointCfg::default(),
    tls: Arc::new(tls),
  }
}

/// Server connection with Initial keys and a lifted amplification budget.
#[cfg(not(miri))]
pub fn server_with(dcid: &[u8], scid: &[u8]) -> Conn {
  let cfg = server_cfg();
  let mut conn = Conn::new_server(
    &cfg,
    (dcid, scid),
    addr(),
    &ResetKey::new(&[7; 32]),
    Instant::now(),
    initial_key_set(dcid, Side::Server).expect("initial keys"),
  )
  .expect("server connection");
  conn.anti.validated = true;
  conn
}

/// Post-Retry server connection using `retry_scid` for Initial keys and
/// `server_cid` as its own source connection ID.
#[cfg(not(miri))]
pub fn retry_server_with(
  orig_dcid: &[u8],
  retry_scid: &[u8],
  server_cid: &[u8],
  client_scid: &[u8],
  now: Instant,
) -> Conn {
  let cfg = server_cfg();
  let mut local_param = cfg.cfg.base_param();
  local_param.original_dcid = Some(orig_dcid.to_vec());
  local_param.initial_scid = Some(server_cid.to_vec());
  local_param.retry_scid = Some(retry_scid.to_vec());
  local_param.stateless_reset_token = Some(ResetKey::new(&[7; 32]).token(server_cid));
  let tls = TlsSession::server(cfg.tls.clone(), &local_param.encode()).expect("server tls");
  let mut conn = Conn::empty(Side::Server, cfg.cfg, tls, local_param, now);
  conn.local_cid = server_cid.to_vec();
  conn.peer_cid = client_scid.to_vec();
  conn.orig_dcid = orig_dcid.to_vec();
  conn.peer_addr = addr();
  conn.key_li[SPACE_INITIAL] =
    Some(initial_key_set(retry_scid, Side::Server).expect("initial keys"));
  conn.anti.validated = true;
  conn
}

/// Server connection paired with `client`'s identifiers.
#[cfg(not(miri))]
pub fn server_for(client: &Conn) -> Conn {
  server_with(&client.orig_dcid, &client.local_cid)
}

/// Server connection with fixed synthetic identifiers.
#[cfg(not(miri))]
pub fn server() -> Conn {
  server_with(b"client-dcid", b"client-scid")
}

/// Builds a server-protected Initial carrying `payload`.
#[cfg(not(miri))]
pub fn server_initial(dcid: &[u8], scid: &[u8], orig_dcid: &[u8], payload: &[u8]) -> Vec<u8> {
  let keys = initial_key_set(orig_dcid, Side::Server).expect("initial keys");
  let cfg = packet::EncodeCfg {
    kind: PacketKind::Initial,
    dcid,
    scid,
    token: &[],
    pn: 0,
    pn_len: 2,
    pad_to: 0,
  };
  let mut out = Vec::new();
  packet::encode(&keys, &cfg, payload, &mut out).expect("encode server Initial");
  out
}

/// Builds a server-style Initial, then damages its AEAD tag so it parses but
/// fails authentication.
#[cfg(not(miri))]
pub fn forged_initial(dcid: &[u8], scid: &[u8], orig_dcid: &[u8]) -> Vec<u8> {
  let mut out = server_initial(dcid, scid, orig_dcid, b"forged");
  let last = out.len() - 1;
  out[last] ^= 0xff;
  out
}

/// Relays datagrams between an in-memory client and server until both stop
/// transmitting.
#[cfg(not(miri))]
pub fn drive(client: &mut Conn, server: &mut Conn, now: Instant) {
  let mut pool = Vec::new();
  for _ in 0..32 {
    let mut out = Vec::new();
    client
      .poll_transmit(now, &mut out, &mut pool)
      .expect("client transmit");
    for (_, datagram) in &out {
      server
        .on_datagram(now, datagram, addr())
        .expect("server receive");
    }
    let mut reply = Vec::new();
    server
      .poll_transmit(now, &mut reply, &mut pool)
      .expect("server transmit");
    for (_, datagram) in &reply {
      client
        .on_datagram(now, datagram, addr())
        .expect("client receive");
    }
    if out.is_empty() && reply.is_empty() {
      break;
    }
  }
}

/// Installs a synthetic data-space key set on `conn` so 1-RTT datagrams can be
/// encoded/decoded in unit tests without a full TLS handshake.
pub fn install_data_key_set(conn: &mut Conn) {
  let keys = initial_key_set(&conn.peer_cid, Side::Client).expect("initial keys");
  conn.key_li[SPACE_DATA] = Some(keys);
}
