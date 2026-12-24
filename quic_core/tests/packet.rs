use hio_quic_core::{
  MAX_UDP,
  packet::{EncodeCfg, PacketKind, header_len, write_header},
};

#[test]
fn long_header_length_fits_the_max_udp_datagram() {
  let dcid = [1_u8; 8];
  let scid = [2_u8; 8];
  let cfg = EncodeCfg {
    kind: PacketKind::Handshake,
    dcid: &dcid,
    scid: &scid,
    token: &[],
    pn: 1,
    pn_len: 2,
    pad_to: 0,
  };
  let tag_len = 16;
  let header = header_len(&cfg);
  let payload_len = MAX_UDP - header - tag_len;
  let mut out = Vec::new();
  write_header(&cfg, false, payload_len, tag_len, &mut out);
  let length_off = 1 + 4 + 1 + dcid.len() + 1 + scid.len();
  let raw = u16::from_be_bytes([out[length_off], out[length_off + 1]]);
  assert_eq!(
    usize::from(raw & 0x3fff),
    cfg.pn_len + payload_len + tag_len
  );
  assert_eq!(header + payload_len + tag_len, MAX_UDP);
}
