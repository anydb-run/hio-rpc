//! Server DCID layout must match the eBPF `SK_REUSEPORT` decoder of
//! `hio_srv` byte for byte.

use hio_quic::dcid;
use hio_quic_dcid::{
  CORE_SLOT_CNT, DCID_LEN, DCID_TAG, DcidRoute, GEN_CNT, SHORT_CORE_OFF, SHORT_GEN_OFF,
  SHORT_TAG_OFF, is_long_header,
};

/// Offsets the kernel program reads inside a 1-RTT packet.
const BPF_TAG_OFF: usize = 1;
const BPF_GEN_OFF: usize = 2;
const BPF_CORE_OFF: usize = 3;

#[test]
fn the_shared_route_view_reads_the_stack_dcid() {
  let route = DcidRoute::new(1, 9);
  let dcid = dcid::generate(route).expect("dcid");
  let mut packet = [0_u8; 32];
  packet[0] = 0x40;
  packet[SHORT_TAG_OFF..SHORT_TAG_OFF + DCID_LEN].copy_from_slice(&dcid.encode());
  let parsed =
    DcidRoute::decode_prefix(&packet[SHORT_TAG_OFF..SHORT_TAG_OFF + DCID_LEN]).expect("route");
  assert_eq!(parsed, route);
  assert_eq!(parsed, dcid.route);
  assert_eq!(parsed.sock_index(), route.sock_index());
}

#[test]
fn layout_constants_match_the_kernel_decoder() {
  assert_eq!(SHORT_TAG_OFF, BPF_TAG_OFF);
  assert_eq!(SHORT_GEN_OFF, BPF_GEN_OFF);
  assert_eq!(SHORT_CORE_OFF, BPF_CORE_OFF);
  assert_eq!(DCID_LEN, 8);
  assert_eq!(DCID_TAG, 0x41);
  assert_eq!(GEN_CNT, 2);
  assert_eq!(CORE_SLOT_CNT, 64);
}

#[test]
fn generated_dcid_carries_generation_core_and_random_suffix() {
  let route = DcidRoute::new(1, 37);
  let first = dcid::generate(route).expect("dcid");
  let second = dcid::generate(route).expect("dcid");
  let wire = first.encode();
  assert_eq!(wire[0], DCID_TAG);
  assert_eq!(wire[1], 1);
  assert_eq!(wire[2], 37);
  assert_ne!(wire[3..], second.encode()[3..], "suffix must be random");
  assert_eq!(
    route.sock_index(),
    u32::from(GEN_CNT - 1) * CORE_SLOT_CNT + 37
  );
}

#[test]
fn short_header_offsets_route_to_the_owning_core() {
  for gen_id in 0..GEN_CNT {
    for core_id in 0..CORE_SLOT_CNT {
      let route = DcidRoute::new(gen_id, core_id as u8);
      let dcid = dcid::generate(route).expect("dcid");
      let mut packet = [0_u8; 32];
      // A 1-RTT short header: fixed bit set and no long-header bit.
      packet[0] = 0x40;
      packet[SHORT_TAG_OFF..SHORT_TAG_OFF + DCID_LEN].copy_from_slice(&dcid.encode());
      // This is the exact read the eBPF program performs.
      assert!(!is_long_header(packet[0]));
      assert_eq!(packet[BPF_TAG_OFF], DCID_TAG);
      let gen_id = packet[BPF_GEN_OFF];
      let core_id = packet[BPF_CORE_OFF];
      let idx = u32::from(gen_id) * CORE_SLOT_CNT + u32::from(core_id);
      assert_eq!(idx, route.sock_index());
      assert_eq!(
        DcidRoute::decode_prefix(&packet[SHORT_TAG_OFF..SHORT_TAG_OFF + DCID_LEN]),
        Some(dcid.route)
      );
    }
  }
}

#[test]
fn route_prefix_rejects_foreign_or_out_of_range_id() {
  assert_eq!(DcidRoute::decode_prefix(&[0_u8; 8]), None);
  assert_eq!(
    DcidRoute::decode_prefix(&[DCID_TAG, 0]),
    None,
    "short prefix"
  );
  assert_eq!(
    DcidRoute::decode_prefix(&[DCID_TAG, GEN_CNT, 0, 0, 0, 0, 0, 0]),
    None
  );
  assert_eq!(
    DcidRoute::decode_prefix(&[DCID_TAG, 0, CORE_SLOT_CNT as u8, 0, 0, 0, 0, 0]),
    None
  );
}
