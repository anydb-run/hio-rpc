[![crates.io](https://img.shields.io/crates/v/hio_quic_dcid.svg)](https://crates.io/crates/hio_quic_dcid) [![docs.rs](https://img.shields.io/docsrs/hio_quic_dcid)](https://docs.rs/crate/hio_quic_dcid) [![license](https://img.shields.io/badge/license-MulanPSL--2.0-blue.svg)](https://license.coscl.org.cn/MulanPSL2)

[![English](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/en.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/quic_dcid/README.md) [![简体中文](https://fastly.jsdelivr.net/npm/@i18n.site/svg@2.2.2/zh.svg)](https://atomgit.com/anydb/hio-rpc/blob/main/quic_dcid/i18n/zh/README.md)

# hio_quic_dcid

QUIC 目标连接 ID 布局的唯一来源，用户态协议栈与 eBPF `SK_REUSEPORT` 热重启路由共用同一份定义。

服务端签发的 DCID 携带拥有该连接的代际与工作核号，路由据此把 1-RTT 包送回过核；热重启切换代际时，旧连接的包仍能被正确投递。crate 只定义线格式常量、固定标签前缀与 `sock_index` 映射，没有依赖，任何层都可以直接使用而不引入 QUIC 协议栈。

## 布局

八字节服务端 DCID：

- 字节 0：高四位固定魔数 `0x4`，低四位布局版本 `0x1`，合并为 `DCID_TAG`。
- 字节 1：代际，取值为 `0` 或 `1`。
- 字节 2：工作核号。
- 字节 3 到 7：对路由不透明的后缀，由 QUIC 栈填入随机值，用于区分同核上的连接。

编解码只涉及前三字节标签前缀。`DcidRoute` 是路由视图，负责前缀的编码与解码，以及双代际套接字数组中的下标计算。1-RTT 包把该前缀放在首字节之后，调用方按 `SHORT_TAG_OFF` 读取。

## 使用

```rust
use hio_quic_dcid::DcidRoute;

// 编码服务端 DCID 的标签前缀。
let route = DcidRoute::new(1, 9);
let prefix = route.encode_prefix();

// 解码前缀，再映射到套接字槽位。
let mut raw = [0_u8; 8];
raw[..prefix.len()].copy_from_slice(&prefix);
let parsed = DcidRoute::decode_prefix(&raw).expect("route");
assert_eq!(parsed, route);
assert_eq!(parsed.sock_index(), 64 + 9);
```

## 接口

- `DcidRoute`：`new`、`encode_prefix`、`decode_prefix`、`sock_index`。
- `DCID_LEN`、`DCID_MAGIC`、`DCID_VER`、`DCID_TAG`、`SUFFIX_OFF`、`SUFFIX_LEN`：DCID 布局常量。
- `GEN_CNT`、`CORE_SLOT_CNT`：代际数量与每代预留的槽位数。
- `SHORT_TAG_OFF`、`SHORT_GEN_OFF`、`SHORT_CORE_OFF`、`SHORT_PREFIX_LEN`：1-RTT 包内的前缀位置。
- `LONG_HEADER_BIT`、`is_long_header`：长头包判定。
