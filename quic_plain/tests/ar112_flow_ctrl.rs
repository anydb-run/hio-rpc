//! AR112_01..03, UR1_23..24, and UR5_08..09 flow-control, draining, and ctrl-queue regression tests.

#[path = "ar112_flow_ctrl/support.rs"]
mod support;

use std::time::{Duration, Instant};

use hio_exec::sleep;
use hio_quic_core::{error::Error, frame::Frame};

use self::support::{
  LossGate, ack_gap_probe, must_ok, run, setup_pair, stream_batch, timed, wait_until,
};

#[test]
fn ar112_01_four_streams_delayed_stop_sending_releases_credit_and_unblocks_fifth() {
  const MAX_DATA: u64 = 1 << 20;
  const STREAM_WIN: usize = 256 * 1024;
  run(async {
    let p = setup_pair(MAX_DATA, STREAM_WIN as u64, 16).await;
    let (mut cs_li, mut ss_li) = (Vec::with_capacity(4), Vec::with_capacity(4));
    for _ in 0..4 {
      let mut cs = must_ok(p.cli_conn.open_bidi(), "open");
      must_ok(cs.send(&[0x5A]).await, "send 1B");
      ss_li.push(must_ok(p.srv_conn.accept_bidi().await, "accept"));
      cs_li.push(cs);
    }
    p.proxy
      .wait_st(
        |g| {
          g.srv_frames.iter().any(|f| matches!(f, Frame::Ack { .. }))
            && g
              .cli_frames
              .iter()
              .filter(|f| matches!(f, Frame::Stream { .. }))
              .count()
              >= 4
        },
        "4x1B acked",
      )
      .await;

    p.proxy.st.borrow_mut().drop_stop_sending = true;
    drop(ss_li);
    let tail = vec![0xA5_u8; STREAM_WIN - 1];
    for cs in &mut cs_li {
      must_ok(cs.send_and_finish(&tail).await, "send tail");
    }
    p.proxy
      .wait_srv(
        |f| matches!(f, Frame::MaxData(v) if *v >= MAX_DATA + MAX_DATA / 2),
        "MAX_DATA >= 1.5 MiB",
      )
      .await;
    p.proxy.st.borrow_mut().drop_stop_sending = false;

    let fifth = vec![0x33_u8; 4096];
    let mut c5 = must_ok(p.cli_conn.open_bidi(), "open 5th");
    timed(c5.send_and_finish(&fifth), "send 5th").await;
    let mut s5 = timed(p.srv_conn.accept_bidi(), "acc 5th").await;
    let got = timed(s5.read_to_end(), "read 5th").await;
    assert_eq!(got, fifth);
    p.proxy.finish();
  });
}

async fn assert_late_stream_closes(seed: &[u8], offset: u64, fin: bool, data: Vec<u8>, ctx: &str) {
  let p = setup_pair(1 << 20, 64 * 1024, 16).await;
  let mut c0 = must_ok(p.cli_conn.open_bidi(), "open 0");
  must_ok(c0.send(seed).await, "send seed");
  let s0 = must_ok(p.srv_conn.accept_bidi().await, "accept 0");
  p.proxy
    .wait_st(
      |g| g.server_dcid.is_some() && !g.srv_frames.is_empty(),
      "dcid",
    )
    .await;
  let dcid = p.proxy.dcid();
  p.proxy.st.borrow_mut().drop_cli_to_srv = true;
  p.proxy.clear();
  drop(s0);

  let fr = Frame::Stream {
    id: 0,
    offset,
    fin,
    data,
  };
  p.proxy.send_raw(&dcid, 500, &[fr], p.srv_addr).await;
  p.proxy
    .wait_srv(|f| matches!(f, Frame::ConnectionClose { .. }), ctx)
    .await;
  p.proxy.finish();
}

#[test]
fn ar112_01_late_stream_after_drop_enforces_flow_control_and_final_size() {
  run(async {
    assert_late_stream_closes(b"a", 64 * 1024, false, vec![0xEE], "FlowControl").await;
    assert_late_stream_closes(b"0123456789", 5, true, Vec::new(), "FinalSize").await;
  });
}

#[test]
fn ar112_02_lost_ctrl_frame_retransmits_while_cwnd_full() {
  run(async {
    let p = setup_pair(1 << 20, 256 * 1024, 16).await;
    let (_c0, mut s0) = p.open_and_recv(b"wake").await;
    let ctrl_stream = must_ok(p.srv_conn.open_bidi(), "open ctrl");
    let ctrl_id = ctrl_stream.id();
    p.proxy.clear();
    {
      let mut g = p.proxy.st.borrow_mut();
      g.ctrl_dropped = false;
      g.gate = LossGate::TriggerSingleCtrlLoss { ctrl_id };
    }
    drop(ctrl_stream);
    p.proxy
      .wait_st(|g| g.ctrl_dropped, "ResetStream dropped")
      .await;

    must_ok(s0.send(&vec![0x7E_u8; 16 * 1024]).await, "send burst");
    p.proxy
      .wait_st(
        |g| {
          g.srv_frames
            .iter()
            .filter(|f| matches!(f, Frame::ResetStream { id, .. } if *id == ctrl_id))
            .count()
            >= 2
        },
        "ResetStream retransmitted",
      )
      .await;
    assert!(p.srv_conn.telemetry().cwnd_avail < 1200);
    p.proxy.finish();
  });
}

#[test]
fn ar112_03_draining_stream_burst_bounds_ctrl_queue_and_rejects_limit() {
  run(async {
    let p = setup_pair(1 << 20, 256 * 1024, 128).await;
    let (_c0, mut s0) = p.open_and_recv(b"init").await;
    let dcid = p.proxy.dcid();
    p.srv_ep.begin_drain();
    p.proxy.st.borrow_mut().drop_ack_from = Some(600);
    p.proxy.clear();

    let dup = stream_batch((0..50).map(|_| 4), b"x");
    for seq in 0..5_u64 {
      p.proxy.send_raw(&dcid, 600 + seq, &dup, p.srv_addr).await;
    }
    let distinct = stream_batch((0..100_u64).map(|i| 8 + i * 4), &[]);
    p.proxy.send_raw(&dcid, 605, &distinct, p.srv_addr).await;

    must_ok(s0.send_and_finish(b"still-alive").await, "send alive");
    p.proxy
      .wait_srv(
        |f| matches!(f, Frame::Stream { id: 0, fin: true, data, .. } if data.as_slice() == b"still-alive"),
        "still-alive emitted",
      )
      .await;
    wait_until(
      || {
        !p.proxy.stop_ids(8).is_empty()
          && p
            .proxy
            .has_srv(|f| matches!(f, Frame::StopSending { id: 4, .. }))
      },
      "StopSending id=4 and distinct >= 8",
    )
    .await;
    let dup_stop = p
      .proxy
      .cnt_srv(|f| matches!(f, Frame::StopSending { id: 4, .. }));
    assert!((1..=2).contains(&dup_stop), "dup_stop={dup_stop}");
    let ids = p.proxy.stop_ids(8);
    assert!(!ids.is_empty() && ids.len() <= 64);
    p.proxy.finish();

    let p2 = setup_pair(1 << 20, 256 * 1024, 4).await;
    let (_c0b, _s0b) = p2.open_and_recv(b"seed").await;
    let dcid2 = p2.proxy.dcid();
    p2.srv_ep.begin_drain();
    p2.proxy.st.borrow_mut().drop_cli_to_srv = true;
    p2.proxy.clear();
    p2.proxy
      .send_raw(
        &dcid2,
        700,
        &stream_batch([16].into_iter(), b"x"),
        p2.srv_addr,
      )
      .await;
    p2.proxy
      .wait_srv(
        |f| matches!(f, Frame::ConnectionClose { .. }),
        "StreamLimit",
      )
      .await;
    assert!(
      !p2
        .proxy
        .has_srv(|f| matches!(f, Frame::StopSending { id: 16, .. }))
    );
    p2.proxy.finish();
  });
}

#[test]
fn ur1_23_drain_over_queue_retransmits_stop_sending_without_max_streams() {
  run(async {
    let p = setup_pair(1 << 20, 256 * 1024, 128).await;
    let mut c0 = must_ok(p.cli_conn.open_bidi(), "open 0");
    must_ok(c0.send_and_finish(b"hold").await, "send hold");
    let s0 = must_ok(p.srv_conn.accept_bidi().await, "accept 0");
    p.proxy.wait_st(|g| g.server_dcid.is_some(), "dcid").await;
    let dcid = p.proxy.dcid();

    p.srv_ep.begin_drain();
    p.proxy.st.borrow_mut().drop_ack_from = Some(600);
    p.proxy.clear();

    let burst_100 = stream_batch((1..=100_u64).map(|s| s * 4), &[]);
    p.proxy.send_raw(&dcid, 600, &burst_100, p.srv_addr).await;
    wait_until(
      || p.proxy.cnt_srv(|f| matches!(f, Frame::StopSending { .. })) >= 64,
      "64 StopSending",
    )
    .await;

    // Streams 65..=100 (id 260..=400) were skipped at cap 64; retransmit must emit all 36.
    p.proxy.clear();
    let tail_36 = stream_batch((65..=100_u64).map(|s| s * 4), &[]);
    p.proxy.send_raw(&dcid, 601, &tail_36, p.srv_addr).await;
    wait_until(
      || p.proxy.stop_ids(260).len() == 36,
      "36 retried StopSending",
    )
    .await;

    drop(s0);
    assert!(!p.proxy.has_srv(|f| matches!(f, Frame::MaxStreams { .. })));
    p.proxy
      .send_raw(
        &dcid,
        602,
        &stream_batch([512].into_iter(), b"z"),
        p.srv_addr,
      )
      .await;
    p.proxy
      .wait_srv(
        |f| matches!(f, Frame::ConnectionClose { .. }),
        "StreamLimit 512",
      )
      .await;
    p.proxy.finish();
  });
}

#[test]
fn ur1_24_bulk_ctrl_frames_do_not_starve_active_data_stream() {
  run(async {
    let p = setup_pair(1 << 20, 256 * 1024, 128).await;
    let (mut c0, mut s0) = p.open_and_recv(b"go").await;

    p.proxy.clear();
    for _ in 0..70 {
      drop(must_ok(p.srv_conn.open_bidi(), "open ctrl"));
    }
    let payload = vec![0x55_u8; 8192];
    must_ok(s0.send_and_finish(&payload).await, "send 8 KiB");
    let got = timed(c0.read_to_end(), "read 8 KiB").await;
    assert_eq!(got, payload);

    let first_data = p.proxy.st.borrow().srv_pkts.iter().position(|pkt| {
      pkt
        .iter()
        .any(|fr| matches!(fr, Frame::Stream { id: 0, .. }))
    });
    assert!(
      first_data.is_some_and(|idx| idx < 3),
      "first_data={first_data:?}"
    );
    p.proxy.finish();
  });
}

#[test]
fn ur1_24_stale_ctrl_dropped_and_window_updates_deduped() {
  run(async {
    let p = setup_pair(1 << 20, 256 * 1024, 16).await;
    let mut c_drop = must_ok(p.cli_conn.open_bidi(), "open drop");
    must_ok(c_drop.send(b"hello").await, "send hello");
    let s_drop = must_ok(p.srv_conn.accept_bidi().await, "accept drop");
    let drop_id = s_drop.id();
    let (mut c_probe, mut s_probe) = p.open_and_recv(b"p").await;

    p.proxy.clear();
    {
      let mut g = p.proxy.st.borrow_mut();
      g.gate = LossGate::DropStopOnce { stop_id: drop_id };
      g.ctrl_dropped = false;
    }
    drop(s_drop);
    p.proxy
      .wait_st(|g| g.ctrl_dropped, "StopSending dropped")
      .await;

    must_ok(c_drop.finish().await, "finish c_drop");
    p.proxy.clear();
    ack_gap_probe(&mut s_probe, &mut c_probe, b"abcd").await;
    assert!(
      !p.proxy
        .has_srv(|f| matches!(f, Frame::StopSending { id, .. } if *id == drop_id))
    );
    p.proxy.finish();

    let p2 = setup_pair(4096, 4096, 16).await;
    let mut c1 = must_ok(p2.cli_conn.open_bidi(), "open c1");
    p2.proxy.st.borrow_mut().drop_cli_blocked_once = true;
    must_ok(c1.send(&[0x11_u8; 5000]).await, "saturate 4096");
    let mut s1 = must_ok(p2.srv_conn.accept_bidi().await, "accept s1");
    p2.proxy
      .wait_st(|g| g.cli_blocked_dropped, "DataBlocked dropped")
      .await;

    p2.proxy.st.borrow_mut().drop_srv_max_data_cnt = 2;
    p2.proxy.clear();
    let mut buf = vec![0_u8; 2048];
    must_ok(s1.recv_exact_into(&mut buf).await, "drain 2048 A");
    p2.proxy
      .wait_st(|g| g.drop_srv_max_data_cnt == 1, "MaxData(6144) dropped")
      .await;
    must_ok(s1.recv_exact_into(&mut buf).await, "drain 2048 B");
    p2.proxy
      .wait_st(|g| g.drop_srv_max_data_cnt == 0, "MaxData(8192) dropped")
      .await;

    p2.proxy.clear();
    let (mut c_ack, mut s_ack) = p2.open_and_recv(b"k").await;
    ack_gap_probe(&mut s_ack, &mut c_ack, b"z").await;
    p2.proxy
      .wait_srv(
        |f| matches!(f, Frame::MaxData(v) if *v >= 8192),
        "MaxData >= 8192",
      )
      .await;
    assert!(!p2.proxy.has_srv(|f| matches!(f, Frame::MaxData(6144))));

    p2.proxy.clear();
    ack_gap_probe(&mut c1, &mut s1, b"ok").await;
    assert!(!p2.proxy.has_cli(|f| matches!(f, Frame::DataBlocked(4096))));
    p2.proxy.finish();
  });
}

#[test]
fn ur5_08_drain_rejected_stop_sending_recovers_on_loss_and_stops_after_ack() {
  run(async {
    let p = setup_pair(1 << 20, 256 * 1024, 16).await;
    let (mut c0, mut s0) = p.open_and_recv(b"live").await;
    p.srv_ep.begin_drain();

    // Exact single-packet drop of StopSending { id: 4, code: 0 }.
    p.proxy.clear();
    {
      let mut g = p.proxy.st.borrow_mut();
      g.ctrl_dropped = false;
      g.gate = LossGate::DropStopOnce { stop_id: 4 };
    }
    let mut c_rej = must_ok(p.cli_conn.open_bidi(), "open drain stream");
    must_ok(c_rej.send(b"x").await, "send initial");
    p.proxy
      .wait_st(|g| g.ctrl_dropped, "drain StopSending dropped")
      .await;

    // Server ignores duplicate stream-4 frames (`drain_rejected` already contains seq=1),
    // so retransmission proves `is_frame_fresh` returned `true` via `drain_stop_pending`.
    wait_until(
      || {
        p.proxy
          .cnt_srv(|f| matches!(f, Frame::StopSending { id: 4, .. }))
          >= 2
      },
      "drain StopSending retransmitted",
    )
    .await;

    // Once ACKed by the peer, `drain_stop_pending` is cleared so no further StopSending is sent.
    sleep(Duration::from_millis(10)).await;
    ack_gap_probe(&mut c0, &mut s0, b"done").await;
    p.proxy.clear();
    ack_gap_probe(&mut c0, &mut s0, b"idle").await;
    sleep(Duration::from_millis(30)).await;
    assert_eq!(
      p.proxy
        .cnt_srv(|f| matches!(f, Frame::StopSending { id: 4, .. })),
      0,
      "StopSending must not repeat after ACK"
    );
    p.proxy.finish();
  });
}

#[test]
fn ur5_08_drain_rejected_client_stream_terminates_cleanly_after_stop_loss() {
  run(async {
    let p = setup_pair(1 << 20, 256 * 1024, 16).await;
    let (_c0, _s0) = p.open_and_recv(b"seed").await;
    p.srv_ep.begin_drain();

    p.proxy.clear();
    {
      let mut g = p.proxy.st.borrow_mut();
      g.ctrl_dropped = false;
      g.gate = LossGate::DropStopOnce { stop_id: 4 };
    }

    let mut c_rej = must_ok(p.cli_conn.open_bidi(), "open drain stream");
    must_ok(c_rej.send(b"hello").await, "send initial");
    p.proxy
      .wait_st(|g| g.ctrl_dropped, "first drain StopSending dropped")
      .await;

    wait_until(
      || {
        p.proxy
          .cnt_srv(|f| matches!(f, Frame::StopSending { id: 4, .. }))
          >= 2
      },
      "retransmitted drain StopSending",
    )
    .await;
    // Retransmitted StopSending must reach client and fail subsequent writes instead of hanging.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
      let outcome = c_rej.send(b"more").await;
      if let Err(Error::StreamStop(0)) = outcome {
        break;
      }
      assert!(
        outcome.is_ok() && Instant::now() < deadline,
        "expected Error::StreamStop(0), got {outcome:?}"
      );
      sleep(Duration::from_millis(5)).await;
    }
    p.proxy.finish();
  });
}

#[test]
fn ur5_09_bulk_ctrl_enqueue_stays_linear_and_prioritizes_max_updates() {
  run(async {
    const STREAM_WIN: usize = 64 * 1024;
    let p = setup_pair(1 << 20, STREAM_WIN as u64, 1024).await;
    let (mut c0, mut s0) = p.open_and_recv(b"base").await;

    // Wait until all 40 KiB from client reaches server before draining synchronously.
    let chunk = vec![0x42_u8; 40 * 1024];
    must_ok(c0.send(&chunk).await, "fill stream 0");
    wait_until(
      || {
        p.proxy
          .st
          .borrow()
          .cli_frames
          .iter()
          .filter_map(|f| match f {
            Frame::Stream {
              id: 0,
              offset,
              data,
              ..
            } => Some(offset + data.len() as u64),
            _ => None,
          })
          .fold(0, u64::max)
          >= 4 + chunk.len() as u64
      },
      "40 KiB delivered to server",
    )
    .await;
    sleep(Duration::from_millis(10)).await;

    // Enqueue 512 ResetStream frames first, then trigger MaxStreamData synchronously.
    p.proxy.clear();
    let t0 = Instant::now();
    for _ in 0..512 {
      drop(must_ok(p.srv_conn.open_bidi(), "open bulk reset"));
    }
    let mut recv_buf = vec![0_u8; chunk.len()];
    timed(s0.recv_exact_into(&mut recv_buf), "drain buffered 40 KiB").await;
    assert!(
      t0.elapsed() < Duration::from_secs(1),
      "bulk enqueue took {:?}",
      t0.elapsed()
    );

    p.proxy
      .wait_srv(
        |f| matches!(f, Frame::MaxStreamData { id: 0, .. }),
        "MaxStreamData emitted",
      )
      .await;
    let first_max_pos = p
      .proxy
      .st
      .borrow()
      .srv_frames
      .iter()
      .position(|f| matches!(f, Frame::MaxData(_) | Frame::MaxStreamData { .. }));
    let first_rst_pos = p
      .proxy
      .st
      .borrow()
      .srv_frames
      .iter()
      .position(|f| matches!(f, Frame::ResetStream { .. }));
    assert!(
      matches!((first_max_pos, first_rst_pos), (Some(m), Some(r)) if m < r),
      "expected Max* update before ResetStream: max={first_max_pos:?}, rst={first_rst_pos:?}"
    );
    p.proxy.finish();
  });
}

#[test]
fn ur6_02_drain_stop_order_compacts_when_head_remains_unacked() {
  run(async {
    const HEAD_ID: u64 = 4;
    const MAX_DRAIN_STOP_PENDING: usize = 256;
    const EXTRA_STREAMS: usize = MAX_DRAIN_STOP_PENDING * 3 + 32;
    let p = setup_pair(1 << 20, 256 * 1024, 2048).await;
    let (mut c0, mut s0) = p.open_and_recv(b"seed").await;

    // Pre-open client handles before the server sets the peer_draining bit on wire.
    let mut c_head = must_ok(p.cli_conn.open_bidi(), "open head 4");
    let mut tail_streams = Vec::with_capacity(EXTRA_STREAMS);
    for _ in 0..EXTRA_STREAMS {
      tail_streams.push(must_ok(p.cli_conn.open_bidi(), "open tail stream"));
    }
    p.srv_ep.begin_drain();

    // Pin stream 4 at the head of `drain_stop_order` by dropping every `StopSending { id: 4 }`.
    p.proxy.st.borrow_mut().drop_stop_id = Some(HEAD_ID);
    must_ok(c_head.send(b"hold").await, "send head 4");
    #[cfg(feature = "test-support")]
    wait_until(
      || p.srv_conn.drain_stop_queue_lens().0 >= 1,
      "stream 4 drain stop pending",
    )
    .await;
    #[cfg(not(feature = "test-support"))]
    p.proxy
      .wait_srv(
        |f| matches!(f, Frame::StopSending { id: HEAD_ID, .. }),
        "stream 4 StopSending emitted",
      )
      .await;

    // Trigger > 3 * MAX_DRAIN_STOP_PENDING subsequent rejected streams.
    #[cfg(feature = "test-support")]
    let mut max_order_seen = 0_usize;
    for chunk in tail_streams.chunks_mut(16) {
      for cs in chunk {
        must_ok(cs.send(b"r").await, "send tail");
      }
      ack_gap_probe(&mut c0, &mut s0, b"a").await;
      #[cfg(feature = "test-support")]
      {
        let order_bound = MAX_DRAIN_STOP_PENDING * 2 + 1;
        let (pending, order_len) = p.srv_conn.drain_stop_queue_lens();
        assert!(
          pending <= MAX_DRAIN_STOP_PENDING,
          "pending {pending} > {MAX_DRAIN_STOP_PENDING}"
        );
        assert!(
          order_len <= order_bound,
          "order_len {order_len} > {order_bound}"
        );
        max_order_seen = max_order_seen.max(order_len);
      }
    }

    // Every tail drain-rejected stream must have emitted its own `StopSending`.
    wait_until(
      || p.proxy.stop_ids(8).len() == EXTRA_STREAMS,
      "tail drain-rejected StopSending emitted",
    )
    .await;
    #[cfg(feature = "test-support")]
    {
      let flush_deadline = Instant::now() + Duration::from_secs(4);
      while p.srv_conn.drain_stop_queue_lens().0 > 1 && Instant::now() < flush_deadline {
        ack_gap_probe(&mut c0, &mut s0, b"b").await;
        sleep(Duration::from_millis(10)).await;
      }
      let order_after_bound = MAX_DRAIN_STOP_PENDING * 2;
      let max_order_bound = MAX_DRAIN_STOP_PENDING * 2 + 1;
      let (pending_after, order_after) = p.srv_conn.drain_stop_queue_lens();
      assert_eq!(pending_after, 1, "only the head stream stays pending");
      assert!(
        order_after <= order_after_bound,
        "order_after {order_after} > {order_after_bound}"
      );
      assert!(
        max_order_seen <= max_order_bound,
        "max_order_seen {max_order_seen} > {max_order_bound}"
      );
    }
    #[cfg(not(feature = "test-support"))]
    ack_gap_probe(&mut c0, &mut s0, b"b").await;
    assert_eq!(p.srv_conn.active_stream_cnt(), 1);

    // Release stream 4's StopSending and verify loss recovery still terminates stream 4 cleanly.
    p.proxy.st.borrow_mut().drop_stop_id = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
      let outcome = c_head.send(b"more").await;
      if let Err(Error::StreamStop(0)) = outcome {
        break;
      }
      assert!(
        outcome.is_ok() && Instant::now() < deadline,
        "expected Error::StreamStop(0), got {outcome:?}"
      );
      sleep(Duration::from_millis(5)).await;
    }
    ack_gap_probe(&mut c0, &mut s0, b"done").await;
    #[cfg(feature = "test-support")]
    wait_until(
      || p.srv_conn.drain_stop_queue_lens() == (0, 0),
      "all drain stops cleared after ACK",
    )
    .await;
    p.proxy.clear();
    ack_gap_probe(&mut c0, &mut s0, b"idle").await;
    sleep(Duration::from_millis(30)).await;
    assert_eq!(
      p.proxy
        .cnt_srv(|f| matches!(f, Frame::StopSending { id: HEAD_ID, .. })),
      0
    );
    p.proxy.finish();
  });
}
