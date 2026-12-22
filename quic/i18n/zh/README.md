[![license](https://img.shields.io/badge/license-MulanPSL--2.0-blue.svg)](https://license.coscl.org.cn/MulanPSL2)

[![English](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/en.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/quic/README.md) [![简体中文](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/zh.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/quic/i18n/zh/README.md)

# hio_quic

hio 的单核 QUIC 传输层，从协议字节开始自研。

它实现 RFC 9000 传输、RFC 9001 包保护与 RFC 9002 丢包恢复，不带自己的协议运行时。一个端点在一个核上持有一个 UDP 套接字；一条连接就是由数据报驱动的普通状态机，需要发包时由端点统一取出。TLS 1.3 密钥经 rustls 的 QUIC 接口产生，初始、握手与 1-RTT 密钥都不离开 `rustls-graviola-quic` 提供者。向上可承载 HTTP/3，向下可与热重启的 eBPF 路由对接。

## 核心特点

- RFC 9000 编解码：可变长整数、带重复与角色校验的传输参数、ACK 区间、流帧、流量控制、连接 ID、路径校验与关闭帧。
- 服务端先检查 `max_conn`，再验证未知连接的首个 Initial 包。验证通过后才创建 TLS 会话，处理成功后才登记连接。此校验不能证明发送方拥有源地址。
- 帧与传输参数按加密级别校验：Initial 与 Handshake 空间只接受填充、Ping、ACK、CRYPTO 与传输层关闭帧；仅客户端或仅服务端的参数会被拒绝。
- RFC 9001 包格式：Initial、0-RTT、Handshake 与 Retry 长头及完整性标签校验；短头支持 Key Phase 轮换并保留上一代密钥；包号截断与还原；头保护与 AEAD 载荷保护。
- 初始密钥按客户端目标连接 ID 与 v1 salt 推导；握手与应用密钥由 `rustls::quic::KeyChange` 装入；ALPN 与传输参数走同一份 rustls 配置。
- 客户端最多接受一次 Retry，校验完整性标签与连接 ID，并用新的初始密钥重放 ClientHello；版本协商、固定位与保留位检查补全握手防线。
- RFC 9002 恢复：RTT 估计会把对端上报的 ACK 延迟限制在其声明的上限内；包阈值与时间阈值丢包检测；丢包定时与带指数退避的探测超时；最小窗口为两个数据报的 CUBIC 拥塞避免；令牌桶平滑发送。ACK 中的 ECN 计数可解析，但本栈不协商 ECN。
- 四类流共用一个 `ihash::HashMap`。接收端按不相交区间重组并合并相邻区间，重复、重叠、乱序与碎片帧都收敛为一条有序字节流；最终长度被改写时拒绝连接。
- 连接级与流级流量控制，应用消费字节后自动发送 `MAX_DATA` 与 `MAX_STREAM_DATA`；对端流关闭后两个方向都会补发 `MAX_STREAMS`。两个方向都已结束的流会从流表回收。
- 接收路径按引用解码 STREAM 与 CRYPTO 载荷，只向重组缓冲复制一次；发送路径直接从应用缓冲区编码，丢包记录只保留流偏移与长度；发送与回收只触达有事件的流，热路径开销随活跃流而非流表规模增长。
- 每条流都支持 `finish`、`reset` 与 `stop_sending`，对端错误码会返回给应用。`QuicSendStream::stopped` 在没有待发数据时等待对端 `STOP_SENDING`。
- 每核一个 UDP 套接字：用 `UdpRecvBatch` 异步收包，用 `try_send_slice_batch` 批量发包；同一目的地址的前缀长度一致时用 `try_send_gso_vec` 合并发送。发送队列保持先进先出。
- 已发送的数据报缓冲在端点内复用，池容量有固定上界，突发结束后不会长期驻留。
- 服务端在验证客户端地址之前执行三倍抗放大限制；预算按数据报检查，收到 Handshake 包证明地址后立即解除。
- 路径迁移使用八字节 `PATH_CHALLENGE`。探测数据报填充到最小 Initial 长度，响应帧不重传；未应答的挑战在固定超时后清除；新路径验证成功后重置拥塞与 RTT 状态。
- 未知连接 ID 可生成无状态重置；客户端依据对端传输参数中的令牌识别重置并关闭连接。
- 通过 `hio_signal::ShutdownFlag` 两阶段关闭：不再接受新的 Initial 握手，存量连接继续排空，直到全部关闭或超过排空期限后由应用关闭；通知代际变化会立即唤醒事件循环。
- 八字节服务端连接 ID 布局为 `0x41`、代际、核号与随机后缀，与 `hio_restart` 的 eBPF `SK_REUSEPORT` 解码逐字节一致。

## 文件布局

- `src/lib.rs`：模块声明与对外重导出。
- `src/error.rs`：错误类型，以及本栈主动抛出的传输错误码。
- `src/varint.rs`：RFC 9000 可变长整数与定宽读取器。
- `src/dcid.rs`：基于共享热重启路由的服务端连接 ID，以及客户端随机连接 ID。
- `src/transport.rs`：传输参数的编码、解码与校验。
- `src/frame.rs`：核心帧编解码。
- `src/crypto/mod.rs`：初始密钥推导、rustls 握手桥接、1-RTT 密钥轮换、Retry 完整性标签、无状态重置令牌与随机源。
- `src/crypto/suite.rs`：选用已发布的 `rustls-graviola-quic` 提供者，其 TLS 1.3 套件自带 QUIC 包保护与头保护。
- `src/packet.rs`：头部解析、包保护、包号压缩、Key Phase、版本协商与 Retry 编码。
- `src/recovery.rs`：RTT 估计、按包号空间的丢包检测、CUBIC 与平滑发送。
- `src/stream.rs`：流标识、发送缓冲、接收重组与单流流量控制。
- `src/conn/mod.rs`：连接状态、流表、流量控制窗口、路径状态与定时器。
- `src/conn/recv.rs`：数据报分流、帧处理与接收侧状态机。
- `src/conn/send.rs`：包号空间选择与载荷打包。
- `src/endpoint.rs`：单核事件循环、连接查找，以及批量或合并发送。
- `src/handle.rs`：`QuicConn`、`QuicStream`、`QuicSendStream` 与 `QuicRecvStream`。
- `examples/echo.rs`：接受连接并回显双向流的服务端示例。

## 使用

```rust
// 在当前核绑定一个 UDP 套接字，并创建服务端端点。
let sock = UdpSock::bind(current_net_core(), addr).expect("绑定 UDP 套接字");
let endpoint = Rc::new(
  Endpoint::server(
    sock,
    ServerCfg {
      cfg: EndpointCfg::default().with_identity(DcidRoute::new(0, 0)),
      tls: sync::Arc::new(tls),
    },
  )
  .expect("创建服务端端点"),
);

// 用一个任务驱动所有连接。
let flag = ShutdownFlag::new();
spawn_local({
  let endpoint = Rc::clone(&endpoint);
  async move {
    let _ = endpoint.run(&flag).await;
  }
});

// 握手完成后接受连接，并回显每条双向流。
let conn = endpoint.accept().await.expect("接受连接");
while let Ok(stream) = conn.accept_bidi().await {
  let mut buf = vec![0_u8; 16 * 1024];
  loop {
    let cnt = stream.recv(&mut buf).await.expect("接收");
    if cnt == 0 {
      break;
    }
    stream.send(&buf[..cnt]).await.expect("发送");
  }
  stream.finish().expect("结束发送");
}
```

完整服务端见 `examples/echo.rs`。客户端用 `Endpoint::client` 和 `ClientCfg` 创建端点，再调用 `Endpoint::connect`，之后使用同一套流接口。

## 接口

- `Endpoint::server` 与 `Endpoint::client` 绑定策略和 TLS 配置；`Endpoint::run` 驱动事件循环；`Endpoint::accept` 等待服务端连接；`Endpoint::connect` 发起连接并等待握手；`Endpoint::local_addr` 返回套接字地址。
- `QuicConn` 提供 `open_bidi`、`open_uni`、`accept_bidi`、`accept_uni`、`alpn_protocol`、`peer_addr`、`is_established`、`stat`、`reset_token`、`close_reason` 与 `close`。
- `QuicStream` 提供 `send`、`recv`、`finish`、`reset`、`stop_sending`、`stopped`、`split`、`id` 与 `conn`。`QuicSendStream` 与 `QuicRecvStream` 是单向的两半。
- `ConnStat` 报告收发字节、成功处理的数据报、创建的流与已验证的路径；`ConnStat::validated` 表示对端是否证明了地址。

## 热重启路由

服务端连接 ID 为八字节：`0x41` 标识 hio 布局，接下来是代际、工作核号，最后五字节随机。1-RTT 短头包把该 ID 放在偏移 1 到 8，`hio_restart` 的 eBPF `SK_REUSEPORT` 程序因此读取包偏移 1、2、3 处的标签、代际与核号，选出同一个套接字槽位。重启期间仍在网络中的包，继续到达持有其密钥的进程与核。

## 测试

测试逐字节校验 RFC 9001 附录 A 的 Initial 包、Retry 完整性标签，并经 QUIC 提供者校验 ChaCha20-Poly1305 短头向量；同时校验连接 ID 布局与内核解码偏移，覆盖重叠、重复与相邻帧的流重组。测试还会运行真实的客户端与服务端握手及 ALPN 协商，包括固定使用 AES-256-GCM 与 ChaCha20-Poly1305 的握手，传输超过初始流量控制与流窗口的多流数据，并通过丢弃和打乱数据报的代理验证恢复。测试还覆盖真实的 Retry 交换、CRYPTO 接收上限、帧与传输参数的空间规则、带填充探测包与超时的路径校验、1-RTT 密钥轮换、发送流停止通知、重置与停止传播、无状态重置以及关闭排空。
