# OpenVPN 设计

[English](../design.md) · [简体中文](design.md)

## 1. 适用范围

[Kerlico](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md) 以 `openvpn` 入站模块加载 `kerlico/openvpn`。模块通过 TCP 接受 OpenVPN 2.x 连接，用双向 TLS 验证客户端，并在 SDK 的用户态协议栈中终止内层 IP 流量。该模块不提供落地拨号功能。

`key_method 2` 支持 RFC 5705 的 `tls-ekm`（`EXPORTER-OpenVPN-datakeys`）和传统的 `openvpn_PRF`（TLS 1.0 `P_MD5^P_SHA1`）。数据通道支持 `AES-256-GCM`、`AES-128-GCM` 和 `CHACHA20-POLY1305`。模块不支持 UDP 承载、`tls-auth` 或 `tls-crypt` 封装、`key_method 1`、`P_DATA_V1` 和 `--secret` 静态密钥模式。

## 2. 互操作性

参考实现为 OpenVPN 2.x 的 `src/openvpn/ssl_pkt.{h,c}`、`reliable.h`、`ssl.c` 和 `crypto.c`。`tests/openvpn.cpp` 对照 `ssl_pkt.c` 检查报文布局。`tests/inbound.cpp` 用基于 BoringSSL 的模拟客户端验证从 `P_CONTROL_HARD_RESET_CLIENT_V2` 到 `P_DATA_V2` 的完整 TCP 交互和经 `Outbound` 的转发。测试未运行官方客户端程序，也未指定某个 2.x 发行版本。

## 3. 架构

```mermaid
flowchart TB
    CLI["OpenVPN 2.x 官方客户端"]
    subgraph IN["src/inbound.cpp · OpenVpnInbound"]
        IO["src/carrier_io.cpp<br/>TCP 读取与串行写入"]
        LEASE["src/tunnel_subnet.cpp<br/>TunnelLeasePool · 双栈租约"]
        CTL["src/control_channel.cpp<br/>双向 TLS 与可靠 ACK"]
        KEY["key_method 2 密钥派生<br/>（tls-ekm 或 openvpn_PRF）"]
        DATA["P_DATA_V2 AEAD 数据通道"]
    end
    CORE["src/openvpn.cpp<br/>报文层与加解密"]
    STACK["用户态 IP 协议栈<br/>sdk/kerlico/ip_stack<br/>（别名见 src/ip_stack.hpp）"]
    OUT["kerlico-outbound (SDK)"]
    PENDING["src/session_admission.hpp<br/>待认证队列 PendingSessions"]
    IN --> PENDING
    CLI --> IO
    CTL --> IO
    CTL --> CORE
    DATA --> IO
    CTL --> LEASE
    DATA --> LEASE
    CTL --> KEY --> DATA
    DATA --> STACK
    STACK -- "逐流交接 Handoff" --> OUT
```

会话在换钥期间沿用同一个 IP 协议栈。只有 `kerlico-outbound` 负责连接内层 TCP 和 UDP 目标，协议栈在本地应答 ICMP Echo。

| 文件 | 职责 |
|---|---|
| `src/openvpn.cpp/.hpp` | `kerlico::openvpn` 报文层，负责操作码与密钥编号打包、可靠 ACK 块、会话标识、HARD_RESET 消息体、TCP 分帧、密钥派生和数据通道 AEAD |
| `src/inbound.cpp` | `OpenVpnInbound` 管理 TCP 监听、控制通道、用户表和内层报文分发 |
| `src/carrier_io.cpp/.hpp` | `CarrierIo` 借用会话套接字，负责 TCP 接收分帧，将写入和密钥切换串行化 |
| `src/control_channel.cpp/.hpp` | 服务端 TLS 上下文、每个密钥独立的 `ControlChannel`、KM2 协商、密钥派生及 `ControlWriter` 可靠发送 |
| `src/session_admission.hpp` | `PendingSessions` 按接入顺序和源地址索引待认证连接。`ActiveSessionHandle` 在工作线程退出和并发撤销完成前保留套接字。 |
| `src/tunnel_subnet.cpp/.hpp` | `SubnetV4` 和 `SubnetV6` 解析隧道网段。`TunnelLeasePool` 在网关之后分配首个可用的 IPv4 地址，按相同偏移生成 IPv6 地址。分配与回收共用账号锁。`PUSH_REPLY` 和内层数据包源地址检查使用同一份租约。 |
| `src/ip_stack.hpp` | 将 SDK 的 `kerlico/ip_stack` 映射到 `kerlico::openvpn::stack` |
| `src/module.cpp` | `kerlico::modules::openvpn()` 读取 JSON 并创建入站实例，不注册落地拨号器 |

## 4. 报文格式

下表长度均以字节计，多字节整数采用大端序。报文首字节由 5 位操作码和 3 位 `key_id` 组成。

| 层次 | 字段顺序 |
|---|---|
| TCP | `length[2]` 后跟一个 `1..16384` 字节的报文，长度不含长度字段本身 |
| 控制报文 | `opcode/key_id[1]`、`sender_sid[8]`、`ack_len[1]`、`ack_len` 个 `ack_id[4]`、存在 ACK 时的 `remote_sid[8]`、`msg_id[4]`、载荷 |
| `P_ACK_V1` | 与控制报文共用报头和 ACK 块，省去 `msg_id` 和载荷 |
| `P_DATA_V2` | `opcode/key_id[1]`、`peer_id[3]` 和 `pkt_id[4]` 构成 8 字节 AAD，后跟 `AEAD_TAG[16]` 和 `AEAD_CIPHERTEXT` |

## 5. 握手与会话生命周期

```mermaid
sequenceDiagram
    participant C as OpenVPN 2.x 客户端
    participant I as OpenVpnInbound
    participant O as Outbound
    participant T as 隧道内目标
    C->>I: P_CONTROL_HARD_RESET_CLIENT_V2
    I-->>C: P_CONTROL_HARD_RESET_SERVER_V2
    C->>I: 通过 P_CONTROL_V1 进行双向 TLS 握手
    I->>I: 验证证书链和账户
    alt 授权通过
        C->>I: key_method 2
        I-->>C: key_method 2
        C->>I: PUSH_REQUEST
        I-->>C: PUSH_REPLY
        C->>I: P_DATA_V2
        I->>O: Handoff(tag, user, 隧道内目标)
        O->>T: 拨号
        T-->>O: 回复
        O-->>I: 隧道内流量
        I-->>C: P_DATA_V2
    else 证书或账户验证失败
        I-->>C: 关闭连接
    end
```

收到 `PUSH_REQUEST` 后，服务器分配隧道地址，替换该账户原有的活跃会话。`PUSH_REPLY` 携带地址、密码算法、`peer-id 0`、MTU、保活设置以及协商成功时的 `tls-ekm`。

```mermaid
stateDiagram-v2
    [*] --> HardReset
    HardReset --> ControlTLS : 接受重置请求
    ControlTLS --> KeyMethod2 : 证书和账户验证通过
    ControlTLS --> Closed : 验证失败
    KeyMethod2 --> WaitPushRequest : 初始密钥协商完成
    WaitPushRequest --> Established : 已发送 PUSH_REPLY
    Established --> Rekeying : P_CONTROL_SOFT_RESET_V1
    Rekeying --> Established : 启用新密钥
    Rekeying --> Established : 重新协商超时，沿用当前密钥
    Rekeying --> Closed : 密钥使用次数耗尽
    Established --> Closed : remove_user、会话替换或空闲超时
    Closed --> [*]
```

初次握手和重新协商各有 `25 s` 时限。服务器连续 `10 s` 未发送数据时会发出保活报文，连续 `60 s` 未收到流量时关闭会话。换钥后，旧接收密钥最多保留 `60 s`。

接入线程同时等待监听套接字和 SDK 的常驻停止管道。待认证握手全局最多占用 `128` 个名额，每个源 IP 最多占用 `16` 个。名额用尽时，服务端以 `O(1)` 的代价淘汰最早的待认证会话，不影响已认证会话。接入阶段已认证会话的上限为全局 `512` 个、每个用户 `4` 个。

停机时先停止接纳新任务，再通过管道唤醒接入线程，等线程退出后关闭监听套接字。只要待运行的工作线程或并发撤销操作仍持有会话句柄，句柄就保留套接字和备用唤醒管道。所有会话线程退出后才释放 TLS 上下文。

## 6. 数据面

```mermaid
flowchart TB
    RX["CarrierIo · 32 KiB AlignedRawBuf<br/>正好占 2 个 16 KiB 内存页"] --> F["完整帧<br/>每批取一次时间戳"]
    F -->|控制| FLUSH["先发送 ReplyBatch"] --> C["独立持有控制载荷"]
    F -->|数据| D["内嵌 DataChannelCipher<br/>收发按 alignas(64) 分离<br/>open_in_place + uint32_t peer_header"]
    D --> V["过滤 ping、检查 MTU<br/>按 IP 长度裁剪并验证源地址"]
    V --> S["同步交给 IP 协议栈<br/>接管原生 fd"]
    S -->|"读取线程"| RB["SmallVec ReplyBatch（≤32 包 / 32 KiB）<br/>1 次加锁，1 个 sendmsg 循环"]
    S -->|"事件循环线程"| T2["分离 26 B 前缀，原地 seal_scatter<br/>用 2 个 iovec 调用 sendmsg"]
```

承载连接的读取线程合并同步回复，事件循环线程则立即发送。两条路径均由 `carrier_tx_mutex` 串行化写入。

会话使用栈大小为 `1 MiB` 的 `CompactThread`，设置 `25 ms` 的 `SO_RCVTIMEO`，不支持时改用私有停止管道和 `poll`。发送保活报文前，先用宽松内存序读取原子变量 `last_tx_ns`，再获取发送锁。`accept_thread_` 和两个 `CompactWorkerReaper` 线程池也使用 `1 MiB` 栈。原生套接字交接后跳过 `finish_downlink()`。每批接收结束后回收已完成的流处理线程。

每个会话分配一个 `32,768 B` 的 `AlignedRawBuf`，在 macOS arm64 上正好占两个 `16 KiB` 内存页。尾部空间不足 `16,386 B` 时，读取前先整理缓冲区，以容纳最大帧及其长度前缀。空缓冲区一次可读入 `32 KiB`。每批只取一次时间戳。进入 `Established` 时释放 `ctrl_plain` 和 `tx_wire_buf_` 的闲置容量。

`DataChannelCipher` 内嵌状态，不为 `unique_ptr<Impl>` 单独分配堆内存。`alignas(64)` 布局将发送状态（`next_tx_id`、`tx_peer_header_u32`、`send_salt`、`send_ctx`）和接收状态（`highest_rx_id`、防重放窗口、`rx_peer_header_u32`、`recv_salt`、`recv_ctx`）放在不同的 64 字节缓存行中。

`EVP_AEAD_CTX_seal_scatter` 将 TCP 长度、数据报头和标签组成的 `26 B` 前缀与原地生成的密文分开。预留报文编号时禁止在 `UINT32_MAX` 回绕。读取线程用栈内的 `SmallVec` 缓存最多 `32` 帧、载荷合计最多 `32 KiB`。处理控制报文前、启用新密钥前和每批结束时，线程加一次锁，通过能处理部分写入的 `sendmsg` 循环发送整批数据。事件循环线程每次 `sendmsg` 使用两个 `iovec`。

服务端用 `FlatHashMap` 按 CN 和 SHA-256 指纹索引已授权用户。IPv4 的 `/24` 地址池用 `256` 位的 `std::array<uint64_t, 4>` 位图分配地址，其他前缀仍支持 `/8` 至 `/30`。

## 7. 配置

`src/module.cpp` 读取入站 `settings` 和 `users` 中的用户字段。C++ 的 `OpenVpnServerConfig` 还支持 `subnet_v6`，JSON 模块未提供该字段。模块未注册 `make_landing`。

双栈租约使用两个网段都能容纳的相同主机偏移，网关占用偏移 `1`，客户端从 `2` 开始。以 IPv4 `/23` 搭配 IPv6 `/120` 为例，可用偏移为 `2` 至 `255`，共 `254` 份租约。若改用 IPv6 `/64` 或仅分配 IPv4，则可使用 `2` 至 `510`，共 `509` 份租约。地址池耗尽时，服务器拒绝新的租约请求，直到有地址归还。

| 字段 | 类型 | 默认值 | 别名 | 说明 |
|---|---|---|---|---|
| `ca` | 字符串 | 必填 | `caCertificate` | 客户端 CA 证书，内联 PEM 或文件路径 |
| `certificate` | 字符串 | 必填 | `certificateFile` | 服务端证书，内联 PEM 或文件路径 |
| `privateKey` | 字符串 | 必填 | `keyFile` | 服务端私钥，内联 PEM 或文件路径 |
| `subnet` | 字符串 | `"10.8.0.0/24"` | `subnetV4` | IPv4 CIDR，首个可用地址分给服务器，从第二个地址开始分给客户端 |
| `mtu` | 整数 | `1400` | — | `576..9000` 字节 |
| `users[].email` | 字符串 | 必填 | — | 账户唯一标识 |
| `users[].commonName` | 字符串 | `email` | `cn` | 证书 CN 或 64 位十六进制 SHA-256 指纹 |

## 8. 安全注意事项

- 服务器按照 `ca` 验证客户端证书链，用 `X509_NAME_get_index_by_NID` 和 `ASN1_STRING_to_UTF8` 提取证书主体的通用名称。若存在多个 `NID_commonName` 属性、内嵌 NUL 或超过 `4,096 B` 的 UTF-8 CN，则拒绝证书。服务器先匹配证书的 SHA-256 指纹，再精确匹配完整 CN。64 位十六进制账户值会参与两种匹配。
- `ReliableControlSender` 将未确认的控制流量限制在 `64` 个报文和 `64 KiB` 以内。超过任一上限时，服务器立即断开承载连接。
- 同一会话内，对端发起 `P_CONTROL_SOFT_RESET_V1` 重新协商的间隔至少为 `5 s`，反复违规会断开连接。`tx_packet_id` 达到 `0xF0000000` 阈值后，服务器请求软重置。若到 `UINT32_MAX - 1` 仍未完成换钥，服务器停止使用该密钥发送报文。
- `remove_user` 撤销正在使用的数据通道。接收端丢弃认证失败、重放或内层 IPv4/IPv6 源地址与租约不符的报文。日志、API 响应和错误消息均不得泄露 CA、证书或密钥材料。

## 9. 测试

| 测试 | 覆盖范围 |
|---|---|
| `openvpn` | `/30`、`/24` 和 `/23` 地址池耗尽与复用、IPv6 `/120`、`/119` 和 `/64` 的双栈容量限制、双栈地址匹配和 `PUSH_REPLY` 字段 |
| `openvpn` | 待认证队列淘汰顺序、重复移除的幂等性以及交接期间的套接字生命周期 |
| `openvpn` | 对照 `ssl_pkt.c` 检查操作码和密钥编号、可靠 ACK 块、会话标识、服务端 HARD_RESET_V2 消息体和 TCP 分帧 |
| `openvpn` | 三种算法的原地认证与防重放、`ReliableControlSender` 的报文数和字节数上限，以及 X.509 通用名称的 UTF-8 提取 |
| `openvpn_inbound` | 模拟 2.x 客户端通过 TCP 使用 BoringSSL 双向 TLS、`tls-ekm`、PUSH 和 AES-256-GCM `P_DATA_V2`，验证内层 TCP、UDP、ICMPv4 转发及 IPv6 源地址过滤 |
| `openvpn_inbound` | 传统 `openvpn_PRF` 与 CHACHA20-POLY1305 协商、SHA-256 证书指纹认证、拒绝未登记的名称和不受信的 CA，以及 `remove_user` 撤销会话 |
| `openvpn_inbound` | 证书名称包含 NUL、多个 CN、超过 `255 B` 的 UTF-8 名称，以及 `64` 位十六进制名称 |
| `openvpn_inbound` | 握手期间停机、最大帧分段，以及淘汰待认证连接时保留正常握手和活跃会话 |
| `openvpn_inbound` | 活跃流软重置、`P_CONTROL_SOFT_RESET_V1` 限流、`tx_packet_id` 耗尽前主动换钥、耗尽时停发，以及 控制队列溢出时断开连接 |

TLS 1.3 密钥更新后，测试版写入器只为指定客户端预先填满内存中的可靠控制队列。测试确认重新协商时的下一次控制应答会导致连接关闭，单元测试另行检查报文数和字节数上限。发布程序不包含测试钩子。

## 10. 性能

[共享优化指南](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md) 介绍缓冲区和 I/O 技术。本地测试在 macOS arm64 上使用 Release 构建，固定 SDK `da1411f`，比较 `99ac528` 与 `2e1a6e4`。模拟客户端通过 IPv4 回环建立一条 AES-256-GCM 隧道，MTU 为 1400。服务器单独运行，CPU 用量只统计该进程，一个逻辑核心按 100% 计。

在带插桩的 100 Mbit/s 上行测试中（0.5 s 流量，另计建立和拆除连接的时间），基线版本的承载循环在 TCP 和 UDP 下分别调用 `poll` 1,177 次和 5,219 次，每次接收前还要对 16 KiB 向量清零。定时读取路径省去了这两项操作。其他线程仍使用轮询。

下表给出每交付一字节所需的服务端 CPU 相对基线的变化，负值表示用量下降。主测试中每个版本运行 10 s，TCP 每次写入 16 KiB，UDP 每个数据报 1,200 字节。最后一列只在最高速率下颠倒版本顺序复测，每个版本运行 3.5 s。

| 内层流量 | 100 Mbit/s | 200 Mbit/s | 500 Mbit/s | 1,000 Mbit/s | 1,000 Mbit/s 复测 |
|---|---:|---:|---:|---:|---:|
| TCP 上行 | -55.0% | -14.0% | -0.3% | +5.1% | -11.7% |
| TCP 下行 | -7.8% | -6.7% | +11.1% | -32.9% | -14.8% |
| UDP 上行 | -2.3% | -9.7% | -13.4% | -6.5% | -2.1% |
| UDP 下行 | +3.7% | -12.0% | +0.3% | -1.1% | +4.1% |

在 1,000 Mbit/s 下，候选版本主测试的吞吐量为 999.36 至 1,000 Mbit/s。UDP 下行复测时，吞吐量从基线的 999.99 Mbit/s 降至 976.79 Mbit/s。CPU 用量变化受测试顺序影响，TCP 上行甚至出现方向反转。这组单流回环结果无法预测公网性能。
