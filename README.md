# kerlico/openvpn

[English](README.md) · [简体中文](README.zh-CN.md)

The `openvpn` inbound accepts OpenVPN 2.x clients over TCP in [Kerlico](https://github.com/kerlico/kerlico). It has no landing role.

- Mutual TLS verifies client certificates. Accounts can match the SHA-256 fingerprint or the X.509 Common Name (CN). Control packets have no `tls-auth` or `tls-crypt` wrapper.
- `key_method 2` supports RFC 5705 `tls-ekm` (`EXPORTER-OpenVPN-datakeys`) and classic `openvpn_PRF`. Data ciphers are `AES-256-GCM`, `AES-128-GCM` and `CHACHA20-POLY1305`.
- The SDK’s user-space IPv4/IPv6 stack, shared with WireGuard, hands inner TCP and UDP flows to `kerlico-outbound` and answers ICMP Echo locally. JSON configures an IPv4 address pool.

## Build and test

Use CMake 3.22 or later and a C++20 compiler. Run these commands from the repository root with a sibling Kerlico checkout at `../kerlico`. To fetch the SDK instead, use a fresh build directory and omit `-DKERLICO_SDK_DIR`. Select a branch or tag with `-DKERLICO_SDK_REF` (default `main`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-openvpn-server --version
```

## Configure and run

The standalone server reads the same format as `kerlico-server`. Edit [examples/config.json](examples/config.json) before checking the configuration with `-t` and starting the server. Set `ca.pem`, `cert.pem` and `key.pem` in the example to your CA, server certificate and private key paths. Relative paths start at the server’s working directory. Register a client certificate identity under `users`.

```bash
./build/kerlico-openvpn-server -t -c examples/config.json
./build/kerlico-openvpn-server -c examples/config.json
```

## Documentation

- [Protocol design, wire format, lifecycle and configuration](docs/design.md)
- [Kerlico system architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
