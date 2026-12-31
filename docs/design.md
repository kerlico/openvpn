# OpenVPN Design

- Repository: `kerlico/openvpn` (module `openvpn`, config alias `openvpn`)
- Role: server inbound only — **no landing role**
- Interoperability: OpenVPN 2.x official sources (`src/openvpn/ssl_pkt.{h,c}`, `reliable.h`, `ssl.c`, `crypto.c`) and official OpenVPN 2.x clients
- Upstream design: [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## 1. Scope

**Supported inbound**: `openvpn + tcp` — OpenVPN 2.x over a TCP carrier, with mutual TLS (X.509 Common Name as the user identity), `key_method 2` key derivation including the RFC 5705 `EXPORTER-OpenVPN-datakeys` tls-ekm variant and the classic `openvpn_PRF` (TLS 1.0 `P_MD5^P_SHA1`) variant, AES-256-GCM and CHACHA20-POLY1305 data channels, and the built-in user-space IPv4/IPv6 stack terminating inner traffic.
**Not supported**: UDP carrier, `tls-auth`/`tls-crypt` control-channel wrapping, `key_method 1`, `--secret` static key mode, and any landing dialer (OpenVPN has no landing role here).

## 2. Interoperability

The references are OpenVPN's own sources. `tests/openvpn.cpp` checks the packet-layer layouts against `ssl_pkt.c`; `tests/inbound.cpp` runs a full OpenVPN 2.x TCP client built on BoringSSL — mutual TLS over `P_CONTROL_V1`, `P_CONTROL_HARD_RESET_CLIENT_V2/SERVER_V2`, `PUSH_REQUEST`/`PUSH_REPLY`, and `P_DATA_V2` — through `Outbound`.

## 3. Architecture

```mermaid
flowchart TB
    CLI["official OpenVPN 2.x client"]
    subgraph IN["src/inbound.cpp · OpenVpnInbound"]
        CTL["control channel: mutual TLS over<br/>P_CONTROL_V1 reliable ACK"]
        KEY["key_method 2 key derivation<br/>(tls-ekm or openvpn_PRF)"]
        DATA["P_DATA_V2 AEAD data channel"]
    end
    CORE["src/openvpn.cpp<br/>packet layer + crypto"]
    STACK["user-space IP stack<br/>sdk/kerlico/ip_stack<br/>(aliased by src/ip_stack.hpp)"]
    OUT["kerlico-outbound (SDK)"]
    CLI --> CTL --> CORE
    CTL --> KEY --> DATA
    DATA --> STACK
    STACK -- "Handoff per inner flow" --> OUT
```

| File | Role |
|---|---|
| `src/openvpn.cpp/.hpp` | packet layer: opcode / key-id packing, reliable ACK block, session ids, HARD_RESET bodies, TCP framing, key derivation, data-channel AEAD (`kerlico::openvpn`) |
| `src/inbound.cpp` | `OpenVpnInbound`: TCP listener, control channel, user (CN) table, inner-packet dispatch |
| `src/ip_stack.hpp` | alias of the SDK's `kerlico/ip_stack` (`kerlico::openvpn::stack`) |
| `src/module.cpp` | `kerlico::modules::openvpn()`: JSON → inbound (no landing) |

## 4. Wire format

Packet: the first byte is `opcode(5 bits) | key_id(3 bits)`; then (without `tls-auth`/`tls-crypt`) `sender_sid(8) ack_len(1) [ack ids...] [remote_sid(8)] [msg_id(4) payload...]`. `P_ACK_V1` carries only `sender_sid(8) ack_len(1) [ids] [remote_sid]`. Data: `P_DATA_V2` is `[opcode|key_id(1) | peer_id(3 BE) | pkt_id(4 BE)]` (8-byte AAD) `|| AEAD_TAG(16) || AEAD_CIPHERTEXT`. On TCP every packet is prefixed with a 16-bit big-endian length.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as OpenVPN 2.x client
    participant I as OpenVpnInbound
    participant O as Outbound
    participant T as inner target
    C->>I: P_CONTROL_HARD_RESET_CLIENT_V2
    I-->>C: P_CONTROL_HARD_RESET_SERVER_V2
    C->>I: mutual TLS over P_CONTROL_V1 (client cert)
    I->>I: verify CA chain + Common Name against users
    alt CN registered
        C->>I: PUSH_REQUEST
        I-->>C: PUSH_REPLY
        C->>I: P_DATA_V2 (inner IP packets)
        I->>O: Handoff(tag, user, inner target)
        O->>T: dial
        T-->>C: replies as P_DATA_V2
    else CN not registered or untrusted CA
        I-->>C: TLS failure
    end
```

```mermaid
stateDiagram-v2
    [*] --> HardReset
    HardReset --> ControlTLS : reset accepted
    ControlTLS --> Data : CN ok + keys derived
    ControlTLS --> Closed : bad CA / unregistered CN
    Data --> Data : inner TCP / UDP / ICMP flows
    Data --> Revoked : remove_user
    Revoked --> [*]
```

The accept thread waits on the listener and a persistent SDK stop pipe. Unauthenticated handshaking sockets enter a bounded pre-auth pool (`<= 128` global, `<= 16` per source IP) that evicts the oldest pre-auth slot in `O(1)` when full, isolating established authenticated sessions (`<= 512` global, `<= 4` concurrent per user) from half-open connection floods. Shutdown stops worker admission, signals the pipe, joins the accept thread and closes the listener. Each session handle owns its socket and any fallback wake pipe through the last reference, including pending workers and concurrent revocation. The TLS context outlives all session workers.

## 6. Data plane

```mermaid
flowchart LR
    RX["32 KiB AlignedRawBuf<br/>2 exact 16 KiB pages"] --> F["Complete frame<br/>hoisted wave timestamp"]
    F -->|Control| FLUSH["Flush ReplyBatch first"] --> C["Owned control payload"]
    F -->|Data| D["Inline DataChannelCipher (alignas(64) split)<br/>open_in_place + uint32_t peer_header"]
    D --> V["Filter ping, enforce MTU, trim IP length and check source"]
    V --> S["Synchronous IP stack delivery<br/>native fd adoption"]
    S -->|"reader thread"| RB["SmallVec ReplyBatch (<=32 pkts / 32 KiB)<br/>1 lock + 1 sendmsg loop"]
    S -->|"reactor thread"| T2["Detached 26 B prefix + in-place seal_scatter<br/>2-iovec sendmsg"]
```

The session thread runs on a `1 MiB` `CompactThread` with a `25 ms` `SO_RCVTIMEO` (or a private stop-pipe `poll` fallback) and checks keepalives via relaxed atomic `last_tx_ns` before locking `carrier_tx_mutex`. `accept_thread_` and both `CompactWorkerReaper`s also use `1 MiB` `CompactThread` stacks, skipping `finish_downlink()` after native socket adoption and reaping finished flow workers promptly after receive waves.

Each session allocates one `32,768 B` `AlignedRawBuf` (exact two macOS arm64 `16 KiB` pages), compacting before refill whenever fewer than `16,386 B` remain so maximum frames always fit while empty refills absorb up to `32 KiB` (`2x` the prior `16 KiB` batch). Upon entering `Established`, unused `ctrl_plain` and `tx_wire_buf_` capacity is released.

`DataChannelCipher` embeds its state inline inside `alignas(64)` storage (no `unique_ptr<Impl>` heap allocation), separating TX (`next_tx_id`, `tx_peer_header_u32`, `send_salt`, `send_ctx`) and RX (`highest_rx_id`, replay window, `rx_peer_header_u32`, `recv_salt`, `recv_ctx`) onto distinct 64-byte cache lines. Outbound `P_DATA_V2` uses `EVP_AEAD_CTX_seal_scatter` with a detached `26 B` `[BE16(len), op|key_id(1), peer_id(3), BE32(pkt_id), tag(16)]` prefix and strict `UINT32_MAX` non-wrapping ID reservation. Synchronous replies emitted on the carrier reader thread coalesce into a stack-inline `SmallVec` (`<= 32` frames / `<= 32 KiB`) and flush under one `carrier_tx_mutex` lock and one partial-write-safe `sendmsg` loop before any control frame, before key promotion, and at the end of every receive wave. Reactor-thread packets flush immediately via 2-`iovec` `sendmsg`.

Authorized users are indexed in `FlatHashMap` by CN and SHA-256 fingerprint, and `/24` IPv4 pools allocate addresses from a `256`-bit `std::array<uint64_t, 4>` bitmap (preserving `/8`..`/30` fallback).

## 7. Configuration

Inbound `settings` (`src/module.cpp`):

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `ca` | string | required | `caCertificate` | inline PEM or file path |
| `certificate` | string | required | `certificateFile` | inline PEM or file path |
| `privateKey` | string | required | `keyFile` | inline PEM or file path |
| `subnet` | string | `"10.8.0.0/24"` | `subnetV4` | inner IPv4 subnet; server `.1`, clients `.2…` |
| `mtu` | number | `1400` | | |

Per-user fields: `email`, `commonName` (alias `cn`; defaults to `email`).

Landing: none — `make_landing` is empty for this module.

## 8. Security notes

- The client certificate is verified against `ca`, and its Subject Common Name is extracted via `X509_NAME_get_index_by_NID` + `ASN1_STRING_to_UTF8`. Certificates carrying multiple `NID_commonName` attributes or an embedded NUL byte are rejected; full-length UTF-8 CNs (up to `4,096 B`) and 64-character hex CNs are matched without truncation or SHA-256 fingerprint lockout.
- `ReliableControlSender` caps unacknowledged control traffic at `64` packets and `64 KiB`; exceeding either limit (for example, TLS 1.3 `KeyUpdate` spam without OpenVPN `P_ACK_V1`) tears down the carrier immediately.
- Peer-initiated `P_CONTROL_SOFT_RESET_V1` key renegotiations are rate-limited (`5 s` minimum interval per session, closing on flood). Before outbound `P_DATA_V2` `tx_packet_id` reaches `UINT32_MAX` (`0xF0000000`), the server initiates a soft-reset key rotation, failing closed cleanly at `UINT32_MAX - 1` if rotation has not completed.
- `remove_user` revokes a running user's data channel.
- CA, certificate and key material never appear in logs, the API or error messages.

## 9. Testing

| Test | Covers |
|---|---|
| `openvpn` | packet layer vs `ssl_pkt.c`: opcode/key-id packing, reliable ACK block, session ids, server HARD_RESET_V2 body, TCP framing, in-place authentication and replay across all three ciphers, `ReliableControlSender` packet/byte overflow bounds, and strict X.509 UTF-8 Common Name extraction |
| `openvpn_inbound` | shutdown with pending handshakes, fragmented maximum frames, soft reset on a live stream, `P_CONTROL_SOFT_RESET_V1` flood throttling, proactive `tx_packet_id` soft-reset rotation and fail-closed exhaustion, TLS 1.3 `KeyUpdate` unacked queue overflow teardown, embedded-NUL / multi-CN / `> 255 B` UTF-8 / `64`-char hex CN handling, pre-auth slot eviction without starving valid handshakes or kicking active sessions, and IPv6 source filtering; 1. full 2.x TCP client (BoringSSL mutual TLS, tls-ekm, PUSH round, P_DATA_V2 AES-256-GCM) relaying inner TCP / UDP / ICMPv4; 2. classic `openvpn_PRF` + CHACHA20-POLY1305 negotiation + SHA-256 cert fingerprint auth; 3. unregistered CN rejection; 4. untrusted CA rejection; 5. `remove_user` revocation |

## 10. Performance

The [shared optimization guide](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) describes the buffer and I/O techniques. Local macOS arm64 Release tests compared `99ac528` with `2e1a6e4` against SDK `da1411f`. A simulated client sent one AES-256-GCM tunnel over IPv4 loopback, MTU 1400. The server ran in a separate process. CPU covers that process only, with one logical core counted as 100%.

In instrumented 100 Mbit/s uplink runs (0.5 s of traffic plus setup and teardown), the baseline carrier loop called `poll` 1,177 times for TCP and 5,219 times for UDP and requested 16 KiB of vector zero-initialization before every receive. The timed-read path required neither operation. Other threads still poll.

The table shows server CPU per delivered byte relative to the baseline. Each main run lasted 10 s per version, with 16 KiB TCP writes or 1,200-byte UDP datagrams. A negative value means less CPU. The last column repeats only the highest rate in reverse order for 3.5 s per version.

| Inner traffic | 100 Mbit/s | 200 Mbit/s | 500 Mbit/s | 1,000 Mbit/s | 1,000 Mbit/s repeat |
|---|---:|---:|---:|---:|---:|
| TCP uplink | -55.0% | -14.0% | -0.3% | +5.1% | -11.7% |
| TCP downlink | -7.8% | -6.7% | +11.1% | -32.9% | -14.8% |
| UDP uplink | -2.3% | -9.7% | -13.4% | -6.5% | -2.1% |
| UDP downlink | +3.7% | -12.0% | +0.3% | -1.1% | +4.1% |

At 1,000 Mbit/s, candidate throughput ranged from 999.36 to 1,000 Mbit/s in the main runs. Repeat UDP downlink fell to 976.79 Mbit/s from the baseline's 999.99 Mbit/s. The CPU changes varied with run order, including a reversal on TCP uplink. These single-flow loopback results do not predict public-network performance.
