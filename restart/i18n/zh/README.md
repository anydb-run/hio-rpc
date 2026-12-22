# hio_restart

hio 服务的零中断重启设施，不依赖 HTTP 层。

crate 负责 `SK_REUSEPORT` 分流程序、QUIC DCID 世代布局、`SCM_RIGHTS` 监听交接与 `systemd` 就绪上报。服务端把监听套接字交给它，进程替换期间连接始终有人接受。

## 核心特点

- 在任意平台构造并校验 `BPF_PROG_TYPE_SK_REUSEPORT` 分流程序。
- Linux 上的 `KernelRouter`：创建配置映射与双世代套接字映射，加载并挂载程序，切换 `active_gen`，并遵循 `net.ipv4.tcp_migrate_req`。
- 通过 Unix 控制通道以 `SCM_RIGHTS` 交接监听描述符，旧实例收到确认后才排空。
- `SdNotify` 向 `systemd` 上报 `READY=1`、`RELOADING=1`、`STOPPING=1`、`STATUS=` 与 `MAINPID=`。
- `hio_quic_dcid` 的路由视图在 QUIC 目标连接 ID 中编码 `(版本, 世代, 核)`，短头数据包因此回到持有其密钥的套接字。
- `test-support` 特性只在测试构建中开放指令解释器，生产构建不编译解释器，也不暴露其接口。

## 使用

```rust
use hio_quic_dcid::DcidRoute;
use hio_restart::{SdNotify, SdState};

let route = DcidRoute::new(1, 3);
assert_eq!(DcidRoute::decode_prefix(&route.encode_prefix()), Some(route));

SdNotify::from_env().notify(SdState::Ready)?;
```

## 接口

- `DcidRoute`：由 `hio_quic_dcid` 提供，该 crate 同时持有分流程序链接的 DCID 布局常量；方法有 `new`、`encode_prefix`、`decode_prefix`、`sock_index`。
- `BpfInsn` 与 `BpfProg`：`reuseport_route`、`encode`、`validate`；`simulate` 仅在 `test-support` 下可用。
- `KernelRouter`：`create`、`from_fd_li`、`set_active_gen`、`set_core_cnt`、`insert_sock`、`remove_sock`、`clear_gen`、`attach`、`fd_li`、`slot_cnt`；`migrate_req_enabled` 与 `MIGRATE_REQ_HINT` 暴露内核提示。
- `SdNotify`：`from_env`、`at`、`notify`、`main_pid`、`notify_multi`、`status`、`is_enabled`。
- 交接：`bind_ctrl`、`handoff_listener`、`recv_listener`、`recv_listener_li`、`recv_fd_li`、`send_fd_li`、`send_ack`、`recv_ack`、`encode_ctrl`、`decode_ctrl`。
- `CtrlKind`、`SdState` 与 `RestartError`。

## 内核路径

具备 `CAP_BPF` 与 `CAP_NET_ADMIN` 时，各工作核用 `SO_REUSEPORT` 绑定。`KernelRouter` 创建 `active_gen` 数组映射与双世代套接字映射，加载程序并挂到每个监听套接字。内核拒绝迁移型挂载类型时，加载器改用旧值重试。新实例填充空闲世代，切换 `active_gen`，再上报就绪；排空完成后用 `remove_sock` 与 `clear_gen` 清空旧世代。

## 交接路径

通过 `SCM_RIGHTS` 交接监听描述符时，新旧实例须使用相同的有效用户 ID。

- 先在可信路径下创建服务用户所有的专用目录，权限设为 `0700`。将控制套接字放在该目录中。不要直接使用共享临时目录。
- `bind_ctrl` 在清理旧套接字前检查父目录的属主和权限，绑定后将套接字权限设为 `0600`。
- 收发描述符前，双方通过内核核验对端身份。目录权限或用户身份不符时返回 `RestartError::Unauthorized`。无法查询对端凭据的平台拒绝交接。
- 新实例接管描述符并确认后，旧实例停止接受连接并排空在途请求。
