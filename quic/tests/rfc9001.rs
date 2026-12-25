//! RFC 9001 Appendix A test vectors, checked byte for byte.
//!
//! A.2 and A.3 decrypt the official Initial packets with keys derived from the
//! client's destination connection ID. A.4 verifies the Retry integrity tag.
//! A.5 protects a 1-RTT packet with ChaCha20-Poly1305 keys the RFC supplies
//! directly, so the short-header parser, packet-number reconstruction, header
//! protection and AEAD are all exercised against published bytes.

use hio_quic::{
  crypto::{PacketKeySet, Side, initial_key_set, provider, verify_retry},
  packet::{self, EncodeCfg, PacketKind, PacketMeta},
};
use rustls::{
  CipherSuite, Side as TlsSide,
  crypto::cipher::{AeadKey, Iv},
  quic::{Suite, Version},
};

/// client_initial from RFC 9001.
const CLIENT_INITIAL: &str = "\
  c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11
  d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399
  1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c
  8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212
  30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5
  457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208
  4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec
  4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3
  485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db
  059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c
  7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8
  9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556
  be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74
  68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a
  c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00
  f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632
  291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964
  25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd
  14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff
  ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198
  e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd
  c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73
  203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f
  cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e
  fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade
  a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047
  90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2
  162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4
  40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0
  6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e
  8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0
  be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400
  54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab
  760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9
  f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4
  056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064
  7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241
  e221af44860018ab0856972e194cd934";

/// server_initial from RFC 9001.
const SERVER_INITIAL: &str = "\
  cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a
  5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3
  dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84
  022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4
  2158407dd074ee";

/// A.5 short-header packet from RFC 9001.
const SHORT_PACKET: &str = "4cfe4189655e5cd55c41f69080575d7999c25a5bfb";

/// Retry from RFC 9001.
const RETRY: &str = "\
  ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f
  0f2496ba";

/// Parses whitespace-insensitive hex.
fn hex(text: &str) -> Vec<u8> {
  let digit_li: Vec<u8> = text.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
  digit_li
    .chunks(2)
    .map(|pair| {
      let hi = (pair[0] as char).to_digit(16).expect("hex digit") as u8;
      let lo = (pair[1] as char).to_digit(16).expect("hex digit") as u8;
      (hi << 4) | lo
    })
    .collect()
}

/// Decrypts one Initial packet and returns its plaintext.
fn decrypt_initial(datagram: &[u8], side: Side) -> (Vec<u8>, u64, PacketMeta) {
  let orig_dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
  let key_set = initial_key_set(&orig_dcid, side).expect("initial keys");
  let meta = packet::parse(datagram, 0, 8).expect("parse Initial");
  let mut buf = datagram.to_vec();
  let pn = packet::unprotect(key_set.remote_hp.as_ref(), &mut buf, &meta, None).expect("unprotect");
  let header_len = packet::payload_off(&meta, &buf);
  assert_eq!(unprotected_first(&buf), expected_first(side));
  let plain = packet::decrypt(key_set.remote_pkt.as_ref(), &mut buf, header_len, pn)
    .expect("decrypt")
    .to_vec();
  (plain, pn, meta)
}

/// First byte after header protection removal.
fn unprotected_first(buf: &[u8]) -> u8 {
  buf[0]
}

/// First byte the RFC's unprotected header carries.
fn expected_first(side: Side) -> u8 {
  match side {
    // A client decrypts the server's Initial.
    Side::Client => 0xc1,
    // A server decrypts the client's Initial.
    Side::Server => 0xc3,
  }
}

#[test]
fn appendix_a2_client_initial_decrypts() {
  let packet = hex(CLIENT_INITIAL);
  assert_eq!(packet.len(), 1200);
  let (plain, pn, meta) = decrypt_initial(&packet, Side::Server);
  assert_eq!(pn, 2);
  assert_eq!(meta.pn_off, 18);
  assert_eq!(plain.len(), 1162);
  // The first frame is CRYPTO with offset 0 and a 241-byte ClientHello.
  assert_eq!(&plain[..4], &[0x06, 0x00, 0x40, 0xf1]);
  assert_eq!(&plain[4..8], &[0x01, 0x00, 0x00, 0xed]);
  assert!(plain[4 + 4 + 241..].iter().all(|b| *b == 0), "padding");
}

#[test]
fn appendix_a3_server_initial_decrypts() {
  let packet = hex(SERVER_INITIAL);
  assert_eq!(packet.len(), 135);
  let (plain, pn, meta) = decrypt_initial(&packet, Side::Client);
  assert_eq!(pn, 1);
  assert_eq!(meta.pn_off, 18);
  // ACK(largest=0) followed by CRYPTO(offset=0, length=0x405a).
  assert_eq!(
    &plain[..9],
    &[0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x40, 0x5a]
  );
}

#[test]
fn appendix_a4_retry_integrity_tag() {
  let retry = hex(RETRY);
  let orig_dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
  assert!(verify_retry(&orig_dcid, &retry));
  let mut corrupt = retry.clone();
  let last = corrupt.len() - 1;
  corrupt[last] ^= 0x01;
  assert!(!verify_retry(&orig_dcid, &corrupt));
}

/// Returns the QUIC suite the provider advertises for `suite`.
fn quic_suite(suite: CipherSuite) -> Suite {
  provider()
    .cipher_suites
    .into_iter()
    .find(|cs| cs.suite() == suite)
    .and_then(|cs| cs.tls13())
    .and_then(|cs| cs.quic_suite())
    .expect("provider ships the QUIC suite")
}

/// Exercises one suite's packet and header protection in both directions.
fn assert_suite_roundtrip(suite: CipherSuite) {
  let suite = quic_suite(suite);
  let dcid = [0x42_u8; 8];
  let client = suite.keys(&dcid, TlsSide::Client, Version::V1);
  let server = suite.keys(&dcid, TlsSide::Server, Version::V1);

  let header = [0xa5_u8; 9];
  let mut payload = *b"packet protection";
  let tag = client
    .local
    .packet
    .encrypt_in_place(42, &header, &mut payload)
    .expect("encrypt");
  let mut sealed = payload.to_vec();
  sealed.extend_from_slice(tag.as_ref());
  let mut bad_tag = sealed.clone();
  let last = bad_tag.len() - 1;
  bad_tag[last] ^= 0x01;
  assert!(
    server
      .remote
      .packet
      .decrypt_in_place(42, &header, &mut bad_tag)
      .is_err(),
    "a corrupted tag must fail authentication"
  );
  let mut other_header = header;
  other_header[0] ^= 0x01;
  let mut bad_aad = sealed.clone();
  assert!(
    server
      .remote
      .packet
      .decrypt_in_place(42, &other_header, &mut bad_aad)
      .is_err(),
    "a corrupted header must fail authentication"
  );
  let plain = server
    .remote
    .packet
    .decrypt_in_place(42, &header, &mut sealed)
    .expect("decrypt");
  assert_eq!(plain, b"packet protection".as_slice());

  let sample = [0x77_u8; 16];
  let mut first = 0x7b;
  let mut pn = [0x11_u8, 0x22, 0x33, 0x44];
  let want = (first, pn);
  client
    .local
    .header
    .encrypt_in_place(&sample, &mut first, &mut pn)
    .expect("protect header");
  assert_ne!((first, pn), want);
  server
    .remote
    .header
    .decrypt_in_place(&sample, &mut first, &mut pn)
    .expect("unprotect header");
  assert_eq!((first, pn), want);
}

#[test]
fn aes256_packet_and_header_protection_roundtrip() {
  assert_suite_roundtrip(CipherSuite::TLS13_AES_256_GCM_SHA384);
}

#[test]
fn chacha20_packet_and_header_protection_roundtrip() {
  assert_suite_roundtrip(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
}

#[test]
fn header_protection_rejects_truncated_packet_number() {
  let suite = quic_suite(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
  let hp = suite
    .keys(&[0x42_u8; 8], TlsSide::Client, Version::V1)
    .local
    .header;
  let sample = [0x77_u8; 16];

  // A four-byte packet number declared by the header cannot fit one byte.
  let mut first = 0x7b;
  let mut pn = [0x11_u8];
  assert!(hp.encrypt_in_place(&sample, &mut first, &mut pn).is_err());
  assert_eq!(first, 0x7b, "the first byte must stay untouched on error");
  assert_eq!(pn, [0x11], "the packet number must stay untouched on error");

  // Protect a full packet number, then decrypt into a short slice.
  let mut protected = 0x7b;
  let mut full = [0x11_u8, 0x22, 0x33, 0x44];
  hp.encrypt_in_place(&sample, &mut protected, &mut full)
    .expect("protect a four-byte packet number");
  let protected_before = protected;
  let mut short = [0x55_u8];
  assert!(
    hp.decrypt_in_place(&sample, &mut protected, &mut short)
      .is_err()
  );
  assert_eq!(
    protected, protected_before,
    "the first byte must stay untouched on error"
  );
  assert_eq!(
    short,
    [0x55],
    "the packet number must stay untouched on error"
  );
}

#[test]
fn appendix_a5_short_header_decrypts() {
  let mut datagram = hex(SHORT_PACKET);
  assert_eq!(datagram.len(), 21);
  let key: [u8; 32] = [
    0xc6, 0xd9, 0x8f, 0xf3, 0x44, 0x1c, 0x3f, 0xe1, 0xb2, 0x18, 0x20, 0x94, 0xf6, 0x9c, 0xaa, 0x2e,
    0xd4, 0xb7, 0x16, 0xb6, 0x54, 0x88, 0x96, 0x0a, 0x7a, 0x98, 0x49, 0x79, 0xfb, 0x23, 0xe1, 0xc8,
  ];
  let iv: [u8; 12] = [
    0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd, 0xd0, 0xe4, 0x4a, 0x41, 0xc1, 0x44,
  ];
  let hp: [u8; 32] = [
    0x25, 0xa2, 0x82, 0xb9, 0xe8, 0x2f, 0x06, 0xf2, 0x1f, 0x48, 0x89, 0x17, 0xa4, 0xfc, 0x8f, 0x1b,
    0x73, 0x57, 0x36, 0x85, 0x60, 0x85, 0x97, 0xd0, 0xef, 0xcb, 0x07, 0x6b, 0x0a, 0xb7, 0xa7, 0xa4,
  ];
  let suite = quic_suite(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
  let key_set = PacketKeySet {
    local_hp: suite.quic.header_protection_key(AeadKey::from(hp)),
    local_pkt: suite.quic.packet_key(AeadKey::from(key), Iv::from(iv)),
    remote_hp: suite.quic.header_protection_key(AeadKey::from(hp)),
    remote_pkt: suite.quic.packet_key(AeadKey::from(key), Iv::from(iv)),
    phase: false,
    prev_remote: None,
  };
  let meta = packet::parse(&datagram, 0, 0).expect("parse short header");
  assert_eq!(meta.kind, PacketKind::Short);
  let pn = packet::unprotect(
    key_set.remote_hp.as_ref(),
    &mut datagram,
    &meta,
    Some(654_360_563),
  )
  .expect("unprotect");
  assert_eq!(pn, 654_360_564);
  assert_eq!(datagram[0], 0x42);
  let header_len = packet::payload_off(&meta, &datagram);
  assert_eq!(header_len, 4);
  let plain =
    packet::decrypt(key_set.remote_pkt.as_ref(), &mut datagram, header_len, pn).expect("decrypt");
  assert_eq!(plain, &[0x01]);
}

#[test]
fn packet_number_encoding_uses_the_shortest_safe_width() {
  assert_eq!(packet::pn_len(0, None), 1);
  assert_eq!(packet::pn_len(0x3f, None), 1);
  assert_eq!(packet::pn_len(0x7f, None), 2);
  assert_eq!(packet::pn_len(0xffff, None), 3);
  assert_eq!(packet::pn_len(0x80_0000, None), 4);
  assert_eq!(packet::pn_len(100, Some(99)), 1);
}

#[test]
fn coalesced_packet_is_rebased_after_copying() {
  let dcid = [0x33; 8];
  let scid = [0x44; 8];
  let client = initial_key_set(&dcid, Side::Client).expect("client initial keys");
  let server = initial_key_set(&dcid, Side::Server).expect("server initial keys");
  let mut data = Vec::new();
  for (pn, payload) in [(0_u64, b"first".as_slice()), (1, b"second")] {
    let cfg = EncodeCfg {
      kind: PacketKind::Initial,
      dcid: &dcid,
      scid: &scid,
      token: &[],
      pn,
      pn_len: 1,
      pad_to: 0,
    };
    packet::encode(&client, &cfg, payload, &mut data).expect("encode");
  }
  let meta = packet::parse(&data, 0, 8).expect("first header");
  let off = meta.end;
  assert!(off > 0 && off < data.len());
  let second = packet::parse(&data, off, 8).expect("second header");
  for (mut meta, start, largest, want) in [
    (meta, 0, None, b"first".as_slice()),
    (second, off, Some(0), b"second".as_slice()),
  ] {
    let mut buf = data[start..meta.end].to_vec();
    meta.rebase(start);
    let pn =
      packet::unprotect(server.remote_hp.as_ref(), &mut buf, &meta, largest).expect("unprotect");
    let header_len = packet::payload_off(&meta, &buf);
    let plain =
      packet::decrypt(server.remote_pkt.as_ref(), &mut buf, header_len, pn).expect("decrypt");
    assert_eq!(&plain[..want.len()], want);
  }
}

#[test]
fn coalesced_short_header_packet_rebases_without_underflow() {
  let dcid = [0x33; 8];
  let scid = [0x44; 8];
  let client = initial_key_set(&dcid, Side::Client).expect("client initial keys");
  let server = initial_key_set(&dcid, Side::Server).expect("server initial keys");
  let mut data = Vec::new();
  // RFC 9000 §12.2 allows a short header as the last packet of a datagram
  // coalesced behind a long-header packet.
  packet::encode(
    &client,
    &EncodeCfg {
      kind: PacketKind::Initial,
      dcid: &dcid,
      scid: &scid,
      token: &[],
      pn: 0,
      pn_len: 1,
      pad_to: 0,
    },
    b"long",
    &mut data,
  )
  .expect("encode initial");
  let off = packet::parse(&data, 0, dcid.len())
    .expect("first header")
    .end;
  packet::encode(
    &client,
    &EncodeCfg {
      kind: PacketKind::Short,
      dcid: &dcid,
      scid: &[],
      token: &[],
      pn: 1,
      pn_len: 1,
      pad_to: 0,
    },
    b"short",
    &mut data,
  )
  .expect("encode short");

  let mut meta = packet::parse(&data, off, dcid.len()).expect("short header");
  assert_eq!(meta.kind, PacketKind::Short);
  let mut buf = data[off..meta.end].to_vec();
  meta.rebase(off);
  assert_eq!(meta.start, 0);
  assert_eq!(meta.dcid_off, 1);
  assert_eq!((meta.scid_off, meta.scid_len), (0, 0));
  assert_eq!((meta.token_off, meta.token_len), (0, 0));
  let pn =
    packet::unprotect(server.remote_hp.as_ref(), &mut buf, &meta, Some(0)).expect("unprotect");
  let header_len = packet::payload_off(&meta, &buf);
  let plain =
    packet::decrypt(server.remote_pkt.as_ref(), &mut buf, header_len, pn).expect("decrypt");
  assert_eq!(plain, b"short");
}

#[test]
fn borrowed_frame_decode_keeps_payload_in_the_packet() {
  use hio_quic::{
    frame::{self, FrameRef},
    varint::Reader,
  };

  // STREAM|LEN, id 0, length 3, payload "abc".
  let stream = [0x0a_u8, 0x00, 0x03, b'a', b'b', b'c'];
  let mut rd = Reader::new(&stream);
  match frame::decode_ref(&mut rd).expect("decode stream") {
    FrameRef::Stream { id, data, .. } => {
      assert_eq!(id, 0);
      // The payload is borrowed straight from the packet, not copied.
      assert_eq!(data.as_ptr(), stream[3..].as_ptr());
      assert_eq!(data, b"abc");
    }
    _ => panic!("expected a borrowed stream frame"),
  }
  assert!(rd.is_empty());

  // CRYPTO, offset 7, length 2, payload "hi".
  let crypto = [0x06_u8, 0x07, 0x02, b'h', b'i'];
  let mut rd = Reader::new(&crypto);
  match frame::decode_ref(&mut rd).expect("decode crypto") {
    FrameRef::Crypto { offset, data } => {
      assert_eq!(offset, 7);
      assert_eq!(data.as_ptr(), crypto[3..].as_ptr());
    }
    _ => panic!("expected a borrowed crypto frame"),
  }
}

#[test]
fn initial_roundtrip_for_arbitrary_payload() {
  let dcid = [0x11; 8];
  let scid = [0x22; 8];
  let client = initial_key_set(&dcid, Side::Client).expect("client initial keys");
  let server = initial_key_set(&dcid, Side::Server).expect("server initial keys");
  let cfg = EncodeCfg {
    kind: PacketKind::Initial,
    dcid: &dcid,
    scid: &scid,
    token: &[],
    pn: 3,
    pn_len: 1,
    pad_to: 1200,
  };
  let mut datagram = Vec::new();
  packet::encode(&client, &cfg, b"payload", &mut datagram).expect("encode");
  assert_eq!(datagram.len(), 1200);
  let meta = packet::parse(&datagram, 0, 8).expect("parse");
  let pn =
    packet::unprotect(server.remote_hp.as_ref(), &mut datagram, &meta, None).expect("unprotect");
  assert_eq!(pn, 3);
  let header_len = packet::payload_off(&meta, &datagram);
  let plain =
    packet::decrypt(server.remote_pkt.as_ref(), &mut datagram, header_len, pn).expect("decrypt");
  assert_eq!(&plain[..7], b"payload");
}
