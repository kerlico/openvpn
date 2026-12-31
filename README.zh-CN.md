# kerlico/openvpn

[English](README.md) · [简体中文](README.zh-CN.md)

[Kerlico](https://github.com/kerlico/kerlico) 的 `openvpn` 入站模块通过 TCP 接受 OpenVPN 2.x 客户端连接，不提供落地拨号功能。

- 双向 TLS 验证客户端证书。账户可按 SHA-256 指纹或 X.509 通用名称（CN）匹配。控制报文不支持 `tls-auth` 或 `tls-crypt` 封装。
- `key_method 2` 支持 RFC 5705 的 `tls-ekm`（`EXPORTER-OpenVPN-datakeys`）和传统的 `openvpn_PRF`。数据通道支持 `AES-256-GCM`、`AES-128-GCM` 和 `CHACHA20-POLY1305`。
- 模块与 WireGuard 共用 SDK 的用户态 IPv4/IPv6 协议栈。协议栈把隧道内的 TCP 和 UDP 流交给 `kerlico-outbound`，在本地应答 ICMP Echo。JSON 配置提供 IPv4 地址池。

## 构建与测试

需要 CMake 3.22 或更高版本和支持 C++20 的编译器。以下命令从仓库根目录运行，假设 Kerlico 主仓位于 `../kerlico`。要自动拉取 SDK，请使用新的构建目录并省略 `-DKERLICO_SDK_DIR`。可用 `-DKERLICO_SDK_REF` 指定分支或标签，默认为 `main`。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-openvpn-server --version
```

## 配置与运行

独立服务器与 `kerlico-server` 使用相同的配置格式。先修改 [examples/config.json](examples/config.json)，再用 `-t` 检查配置，检查通过后启动服务器。把示例中的 `ca.pem`、`cert.pem` 和 `key.pem` 改为自己的 CA 证书、服务端证书和私钥路径。相对路径以服务进程的工作目录为起点。在 `users` 中登记客户端证书身份。

```bash
./build/kerlico-openvpn-server -t -c examples/config.json
./build/kerlico-openvpn-server -c examples/config.json
```

## 文档

- [协议设计、报文格式、生命周期与配置](docs/zh/design.md)
- [Kerlico 系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)

## 许可证

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
