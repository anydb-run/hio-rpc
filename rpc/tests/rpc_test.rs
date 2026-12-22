use std::{
  cell::RefCell,
  future::Future,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  rc::Rc,
  time::Duration,
};

use hio_exec::{Executor, sleep, spawn_local, timeout};
#[cfg(target_os = "linux")]
use hio_linux::LinuxDriver as PlatDriver;
#[cfg(target_os = "macos")]
use hio_mac::MacDriver as PlatDriver;
use hio_net::NetCore;
use hio_trait::{DriverCfg, UdpDriver};
use hio_udp::UdpSock;

thread_local! {
  static CURRENT_NET: RefCell<Option<NetCore<PlatDriver>>> = const { RefCell::new(None) };
}

struct NetGuard(Option<NetCore<PlatDriver>>);

impl Drop for NetGuard {
  fn drop(&mut self) {
    let prev = self.0.take();
    CURRENT_NET.with(|slot| {
      *slot.borrow_mut() = prev;
    });
  }
}

fn run<F: Future>(fut: F) -> F::Output {
  let (driver, _wake) = PlatDriver::new(&DriverCfg::new()).expect("native driver");
  let core = NetCore::new(Rc::clone(&driver));
  let prev = CURRENT_NET.with(|slot| slot.borrow_mut().replace(core));
  let _guard = NetGuard(prev);
  Executor::new(driver).block_on(fut)
}

fn current_net_core() -> NetCore<PlatDriver> {
  CURRENT_NET.with(|slot| {
    slot
      .borrow()
      .as_ref()
      .expect("current_net_core called outside run")
      .clone()
  })
}
use hio_quic_plain::{DcidRoute, PlainCfg, PlainEndpoint, PlainMode, PlainStream};
use hio_rpc::{
  CallCtx, MsgKind, RpcClient, RpcErr, RpcFrame, RpcHandler, RpcResult, RpcServer, decode_msg,
  encode_msg, read_frame, write_frame,
};

const SVC_ECHO: u32 = 1;
const METHOD_UNARY: u32 = 1;
const METHOD_SERVER_STREAM: u32 = 2;
const METHOD_CLIENT_STREAM: u32 = 3;
const METHOD_BIDI_STREAM: u32 = 4;
const METHOD_SLOW: u32 = 5;

#[derive(Debug, PartialEq, icode::Encode, icode::Decode)]
struct EchoReqV1 {
  text: String,
}

#[derive(Debug, Default, PartialEq, icode::Encode, icode::Decode)]
struct EchoReqV2 {
  text: String,
  #[icode(default = 7)]
  tag: u32,
}

#[derive(Debug, PartialEq, icode::Encode, icode::Decode)]
struct EchoResp {
  text: String,
  tag: u32,
}

#[derive(Clone)]
struct TestHandler;

impl<D: UdpDriver + 'static> RpcHandler<D> for TestHandler {
  async fn handle(
    &self,
    _ctx: CallCtx,
    first: RpcFrame,
    mut stream: PlainStream<D>,
  ) -> RpcResult<()> {
    match (first.service_id, first.method_id) {
      (SVC_ECHO, METHOD_UNARY) => {
        // Demonstrates seamless v1 -> v2 field evolution via `#[icode(default)]`.
        let req: EchoReqV2 = decode_msg(&first.payload)?;
        let resp = encode_msg(&EchoResp {
          text: req.text,
          tag: req.tag,
        })?;
        write_frame(
          &mut stream,
          &RpcFrame {
            kind: MsgKind::RespOk,
            service_id: SVC_ECHO,
            method_id: METHOD_UNARY,
            err_code: 0,
            timeout_ms: None,
            hlc_ms: None,
            idem_key: None,
            payload: resp,
          },
          true,
        )
        .await?;
      }
      (SVC_ECHO, METHOD_SERVER_STREAM) => {
        let req: EchoReqV1 = decode_msg(&first.payload)?;
        for idx in 0..3_u32 {
          let payload = encode_msg(&EchoResp {
            text: format!("{}-{idx}", req.text),
            tag: idx,
          })?;
          write_frame(
            &mut stream,
            &RpcFrame {
              kind: MsgKind::StreamItem,
              service_id: SVC_ECHO,
              method_id: METHOD_SERVER_STREAM,
              err_code: 0,
              timeout_ms: None,
              hlc_ms: None,
              idem_key: None,
              payload,
            },
            false,
          )
          .await?;
        }
        write_frame(
          &mut stream,
          &RpcFrame {
            kind: MsgKind::StreamEnd,
            service_id: SVC_ECHO,
            method_id: METHOD_SERVER_STREAM,
            err_code: 0,
            timeout_ms: None,
            hlc_ms: None,
            idem_key: None,
            payload: Vec::new(),
          },
          true,
        )
        .await?;
      }
      (SVC_ECHO, METHOD_CLIENT_STREAM) => {
        let mut count = 0_u32;
        let mut cur = first;
        loop {
          match cur.kind {
            MsgKind::StreamItem => count += 1,
            MsgKind::StreamEnd => break,
            _ => {}
          }
          let Some(next) = read_frame(&mut stream).await? else {
            break;
          };
          cur = next;
        }
        let resp = encode_msg(&EchoResp {
          text: String::from("sum"),
          tag: count,
        })?;
        write_frame(
          &mut stream,
          &RpcFrame {
            kind: MsgKind::RespOk,
            service_id: SVC_ECHO,
            method_id: METHOD_CLIENT_STREAM,
            err_code: 0,
            timeout_ms: None,
            hlc_ms: None,
            idem_key: None,
            payload: resp,
          },
          true,
        )
        .await?;
      }
      (SVC_ECHO, METHOD_BIDI_STREAM) => {
        let mut cur = first;
        loop {
          if cur.kind == MsgKind::StreamEnd {
            write_frame(&mut stream, &cur, true).await?;
            break;
          }
          write_frame(&mut stream, &cur, false).await?;
          let Some(next) = read_frame(&mut stream).await? else {
            break;
          };
          cur = next;
        }
      }
      (SVC_ECHO, METHOD_SLOW) => {
        sleep(Duration::from_millis(250)).await;
      }
      _ => {}
    }
    Ok(())
  }
}

fn loopback() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[test]
fn unary_streaming_evolution_large_payload_and_timeout() {
  run(async {
    let ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let addr = ep.local_addr().unwrap();
    let srv = RpcServer::new(ep);
    let _srv_task = spawn_local(async move {
      let _ = srv.serve(TestHandler).await;
    });

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1)).with_mode(PlainMode::Crc32c),
    )
    .unwrap();
    let conn = cli_ep.connect(addr).await.unwrap();
    let client = RpcClient::new(conn);

    // Unary with v1 -> v2 field evolution (tag defaults to 7).
    let r: EchoResp = client
      .unary(
        SVC_ECHO,
        METHOD_UNARY,
        &EchoReqV1 {
          text: String::from("hello"),
        },
        Some(Duration::from_secs(2)),
      )
      .await
      .unwrap();
    assert_eq!(r.text, "hello");
    assert_eq!(r.tag, 7);

    // Large multi-packet unary payload (16 KiB).
    let big = "x".repeat(16 * 1024);
    let rb: EchoResp = client
      .unary(
        SVC_ECHO,
        METHOD_UNARY,
        &EchoReqV1 { text: big.clone() },
        Some(Duration::from_secs(2)),
      )
      .await
      .unwrap();
    assert_eq!(rb.text.len(), big.len());

    // Server-streaming.
    let mut ss = client.open_stream().unwrap();
    write_frame(
      &mut ss,
      &RpcFrame {
        kind: MsgKind::UnaryReq,
        service_id: SVC_ECHO,
        method_id: METHOD_SERVER_STREAM,
        err_code: 0,
        timeout_ms: None,
        hlc_ms: None,
        idem_key: None,
        payload: encode_msg(&EchoReqV1 {
          text: String::from("s"),
        })
        .unwrap(),
      },
      true,
    )
    .await
    .unwrap();
    let mut items = Vec::new();
    while let Some(fr) = read_frame(&mut ss).await.unwrap() {
      if fr.kind == MsgKind::StreamEnd {
        break;
      }
      let item: EchoResp = decode_msg(&fr.payload).unwrap();
      items.push(item.text);
    }
    assert_eq!(items, vec!["s-0", "s-1", "s-2"]);

    // Client-streaming.
    let mut cs = client.open_stream().unwrap();
    for i in 0..3_u32 {
      write_frame(
        &mut cs,
        &RpcFrame {
          kind: MsgKind::StreamItem,
          service_id: SVC_ECHO,
          method_id: METHOD_CLIENT_STREAM,
          err_code: 0,
          timeout_ms: None,
          hlc_ms: None,
          idem_key: None,
          payload: encode_msg(&EchoReqV1 {
            text: format!("c-{i}"),
          })
          .unwrap(),
        },
        false,
      )
      .await
      .unwrap();
    }
    write_frame(
      &mut cs,
      &RpcFrame {
        kind: MsgKind::StreamEnd,
        service_id: SVC_ECHO,
        method_id: METHOD_CLIENT_STREAM,
        err_code: 0,
        timeout_ms: None,
        hlc_ms: None,
        idem_key: None,
        payload: Vec::new(),
      },
      true,
    )
    .await
    .unwrap();
    let cres = read_frame(&mut cs).await.unwrap().unwrap();
    let cresp: EchoResp = decode_msg(&cres.payload).unwrap();
    assert_eq!(cresp.tag, 3);

    // Bidi-streaming.
    let mut bs = client.open_stream().unwrap();
    for msg in ["one", "two"] {
      write_frame(
        &mut bs,
        &RpcFrame {
          kind: MsgKind::StreamItem,
          service_id: SVC_ECHO,
          method_id: METHOD_BIDI_STREAM,
          err_code: 0,
          timeout_ms: None,
          hlc_ms: None,
          idem_key: None,
          payload: encode_msg(&EchoReqV1 {
            text: String::from(msg),
          })
          .unwrap(),
        },
        false,
      )
      .await
      .unwrap();
      let echoed = read_frame(&mut bs).await.unwrap().unwrap();
      let e: EchoReqV1 = decode_msg(&echoed.payload).unwrap();
      assert_eq!(e.text, msg);
    }
    write_frame(
      &mut bs,
      &RpcFrame {
        kind: MsgKind::StreamEnd,
        service_id: SVC_ECHO,
        method_id: METHOD_BIDI_STREAM,
        err_code: 0,
        timeout_ms: None,
        hlc_ms: None,
        idem_key: None,
        payload: Vec::new(),
      },
      true,
    )
    .await
    .unwrap();
    assert_eq!(
      read_frame(&mut bs).await.unwrap().unwrap().kind,
      MsgKind::StreamEnd
    );

    // Deadline timeout.
    let timed: RpcResult<EchoResp> = client
      .unary(
        SVC_ECHO,
        METHOD_SLOW,
        &EchoReqV1 {
          text: String::from("slow"),
        },
        Some(Duration::from_millis(50)),
      )
      .await;
    assert_eq!(timed, Err(RpcErr::Timeout));
  });
}

#[test]
fn lossy_rpc_and_timeout_cleanup() {
  run(async {
    use std::cell::Cell;

    let ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 0))
        .with_mode(PlainMode::Crc32c)
        .with_max_ack_delay(Duration::from_millis(2)),
    )
    .unwrap();
    let srv_addr = ep.local_addr().unwrap();
    let srv = RpcServer::new(ep);
    let _srv_task = spawn_local(async move {
      let _ = srv.serve(TestHandler).await;
    });

    // Deterministic 3% packet-drop relay.
    let front = Rc::new(UdpSock::bind(current_net_core(), loopback()).unwrap());
    let front_addr = front.local_addr().unwrap();
    let back = Rc::new(UdpSock::bind(current_net_core(), loopback()).unwrap());
    let caddr = Rc::new(Cell::new(None::<SocketAddr>));
    let stop = Rc::new(Cell::new(false));
    let f1 = Rc::clone(&front);
    let b1 = Rc::clone(&back);
    let ca1 = Rc::clone(&caddr);
    let s1 = Rc::clone(&stop);
    let t1 = spawn_local(async move {
      let mut seq = 0_u64;
      let mut buf = vec![0_u8; 4096];
      while !s1.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(20), f1.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, from)) = res else {
          break;
        };
        ca1.set(Some(from));
        seq += 1;
        if seq % 33 == 0 {
          continue;
        }
        let _ = b1.send_to(buf[..n].to_vec(), srv_addr).await;
      }
    });
    let f2 = Rc::clone(&front);
    let b2 = Rc::clone(&back);
    let ca2 = Rc::clone(&caddr);
    let s2 = Rc::clone(&stop);
    let t2 = spawn_local(async move {
      let mut seq = 0_u64;
      let mut buf = vec![0_u8; 4096];
      while !s2.get() {
        let Ok((res, ret)) = timeout(Duration::from_millis(20), b2.recv_from(buf)).await else {
          buf = vec![0_u8; 4096];
          continue;
        };
        buf = ret;
        let Ok((n, _)) = res else {
          break;
        };
        let Some(c) = ca2.get() else {
          continue;
        };
        seq += 1;
        if seq % 33 == 0 {
          continue;
        }
        let _ = f2.send_to(buf[..n].to_vec(), c).await;
      }
    });

    let cli_ep = PlainEndpoint::bind(
      current_net_core(),
      loopback(),
      PlainCfg::new(DcidRoute::new(0, 1))
        .with_mode(PlainMode::Crc32c)
        .with_max_ack_delay(Duration::from_millis(2)),
    )
    .unwrap();
    let conn = cli_ep.connect(front_addr).await.unwrap();
    let client = RpcClient::new(conn.clone());

    for i in 0..40_u32 {
      let r: EchoResp = client
        .unary(
          SVC_ECHO,
          METHOD_UNARY,
          &EchoReqV1 {
            text: format!("lossy-{i}"),
          },
          Some(Duration::from_secs(3)),
        )
        .await
        .unwrap();
      assert_eq!(r.text, format!("lossy-{i}"));
    }

    let timed: RpcResult<EchoResp> = client
      .unary(
        SVC_ECHO,
        METHOD_SLOW,
        &EchoReqV1 {
          text: String::from("slow"),
        },
        Some(Duration::from_millis(40)),
      )
      .await;
    assert_eq!(timed, Err(RpcErr::Timeout));
    sleep(Duration::from_millis(120)).await;
    assert_eq!(conn.pending_waiter_cnt(), 0);
    assert_eq!(conn.active_stream_cnt(), 0);

    stop.set(true);
    t1.abort();
    t2.abort();
  });
}
