# OpenVPN design

[English](design.md) · [简体中文](zh/design.md)

## 1. Scope

[Kerlico](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) loads `kerlico/openvpn` as the `openvpn` inbound. It accepts OpenVPN 2.x over TCP, authenticates clients with mutual TLS and terminates inner IP traffic in the SDK’s user-space stack. There is no landing dialer.

`key_method 2` supports RFC 5705 `tls-ekm` (`EXPORTER-OpenVPN-datakeys`) and classic `openvpn_PRF` (TLS 1.0 `P_MD5^P_SHA1`). Data channels support `AES-256-GCM`, `AES-128-GCM` and `CHACHA20-POLY1305`. The module does not support a UDP carrier, `tls-auth` or `tls-crypt` wrapping, `key_method 1`, `P_DATA_V1` or `--secret` static keys.

## 2. Interoperability

The reference is OpenVPN 2.x (`src/openvpn/ssl_pkt.{h,c}`, `reliable.h`, `ssl.c` and `crypto.c`). `tests/openvpn.cpp` checks packet layouts against `ssl_pkt.c`. `tests/inbound.cpp` uses a simulated BoringSSL client for the full TCP exchange through `Outbound`, from `P_CONTROL_HARD_RESET_CLIENT_V2` to `P_DATA_V2`. These tests do not run an official client binary or pin a specific 2.x release.

## 3. Architecture

```mermaid
flowchart TB
    CLI["official OpenVPN 2.x client"]
    subgraph IN["src/inbound.cpp · OpenVpnInbound"]
        IO["src/carrier_io.cpp<br/>TCP reader and serialized writer"]
        LEASE["src/tunnel_subnet.cpp<br/>TunnelLeasePool · IPv4 and IPv6"]
        CTL["src/control_channel.cpp<br/>mutual TLS and reliable ACK"]
        KEY["key_method 2 key derivation<br/>(tls-ekm or openvpn_PRF)"]
        DATA["P_DATA_V2 AEAD data channel"]
    end
    CORE["src/openvpn.cpp<br/>packet layer + crypto"]
    STACK["user-space IP stack<br/>sdk/kerlico/ip_stack<br/>(aliased by src/ip_stack.hpp)"]
    OUT["kerlico-outbound (SDK)"]
    PENDING["src/session_admission.hpp<br/>PendingSessions"]
    IN --> PENDING
    CLI --> IO
    CTL --> IO
    CTL --> CORE
    DATA --> IO
    CTL --> LEASE
    DATA --> LEASE
    CTL --> KEY --> DATA
    DATA --> STACK
    STACK -- "Handoff per inner flow" --> OUT
```

Each session keeps a single IP stack across key changes. Only `kerlico-outbound` dials inner TCP and UDP destinations. The stack answers ICMP Echo locally.

| File | Role |
|---|---|
| `src/openvpn.cpp/.hpp` | packet layer: opcode / key-id packing, reliable ACK block, session ids, HARD_RESET bodies, TCP framing, key derivation, data-channel AEAD (`kerlico::openvpn`) |
| `src/inbound.cpp` | `OpenVpnInbound` manages TCP listeners, control channels, the user table and inner packet dispatch |
| `src/carrier_io.cpp/.hpp` | `CarrierIo` borrows the session socket, frames TCP reads and serializes writes with cipher promotion |
| `src/control_channel.cpp/.hpp` | Server TLS context, per-key `ControlChannel`, KM2 negotiation, key derivation and reliable `ControlWriter` output |
| `src/session_admission.hpp` | `PendingSessions` indexes pending connections by age and source. Each `ActiveSessionHandle` retains its socket through worker exit and concurrent revocation. |
| `src/tunnel_subnet.cpp/.hpp` | `SubnetV4` and `SubnetV6` parse tunnel networks. `TunnelLeasePool` allocates the first free IPv4 address after the gateway and derives IPv6 from the same offset. Allocation and release share the account lock. `PUSH_REPLY` and inner packet checks read the same lease. |
| `src/ip_stack.hpp` | alias of the SDK's `kerlico/ip_stack` (`kerlico::openvpn::stack`) |
| `src/module.cpp` | `kerlico::modules::openvpn()`: JSON → inbound (no landing) |

## 4. Wire format

All lengths below are bytes. Multibyte integers are big-endian. The first packet byte packs a 5-bit opcode and a 3-bit `key_id`.

| Layer | Fields in wire order |
|---|---|
| TCP | `length[2]` followed by one packet of `1..16384` bytes, excluding the length field |
| Control | `opcode/key_id[1]`, `sender_sid[8]`, `ack_len[1]`, `ack_len` × `ack_id[4]`, `remote_sid[8]` if ACKs are present, `msg_id[4]`, payload |
| `P_ACK_V1` | Same control header and ACK block, without `msg_id` or payload |
| `P_DATA_V2` | `opcode/key_id[1]`, `peer_id[3]` and `pkt_id[4]` form the 8-byte AAD, followed by `AEAD_TAG[16]` and `AEAD_CIPHERTEXT` |

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as OpenVPN 2.x client
    participant I as OpenVpnInbound
    participant O as Outbound
    participant T as Inner target
    C->>I: P_CONTROL_HARD_RESET_CLIENT_V2
    I-->>C: P_CONTROL_HARD_RESET_SERVER_V2
    C->>I: Mutual TLS over P_CONTROL_V1
    I->>I: Verify certificate chain and account
    alt Authorized
        C->>I: key_method 2
        I-->>C: key_method 2
        C->>I: PUSH_REQUEST
        I-->>C: PUSH_REPLY
        C->>I: P_DATA_V2
        I->>O: Handoff(tag, user, inner target)
        O->>T: Dial
        T-->>O: Reply
        O-->>I: Inner flow
        I-->>C: P_DATA_V2
    else Certificate or account rejected
        I-->>C: Close connection
    end
```

On `PUSH_REQUEST` the server leases an address and supersedes the previous active session for that account. `PUSH_REPLY` carries addressing, cipher, `peer-id 0`, MTU, keepalive settings and `tls-ekm` when negotiated.

```mermaid
stateDiagram-v2
    [*] --> HardReset
    HardReset --> ControlTLS : reset accepted
    ControlTLS --> KeyMethod2 : certificate and account verified
    ControlTLS --> Closed : verification failed
    KeyMethod2 --> WaitPushRequest : initial keys negotiated
    WaitPushRequest --> Established : PUSH_REPLY sent
    Established --> Rekeying : P_CONTROL_SOFT_RESET_V1
    Rekeying --> Established : new key promoted
    Rekeying --> Established : renegotiation timed out, retain active key
    Rekeying --> Closed : key exhaustion
    Established --> Closed : remove_user, replacement or idle timeout
    Closed --> [*]
```

The initial handshake and renegotiation each have a `25 s` deadline. The server sends keepalives after `10 s` of send inactivity and closes after `60 s` without receiving traffic. It accepts the previous receive key for up to `60 s` after rotation.

The accept thread waits on the listener and a persistent SDK stop pipe. Pending handshakes occupy at most `128` slots globally and `16` per source IP. A full pool evicts its oldest pending slot in `O(1)` without evicting authenticated sessions (up to `512` globally and `4` per user during admission).

Shutdown stops worker admission, signals the pipe, joins the accept thread and closes the listener. Each session handle retains its socket and any fallback wake pipe through the last reference, including pending workers and concurrent revocation. The TLS context outlives all session workers.

## 6. Data plane

```mermaid
flowchart TB
    RX["CarrierIo · 32 KiB AlignedRawBuf<br/>2 exact 16 KiB pages"] --> F["Complete frame<br/>hoisted wave timestamp"]
    F -->|Control| FLUSH["Flush ReplyBatch first"] --> C["Owned control payload"]
    F -->|Data| D["Inline DataChannelCipher (alignas(64) split)<br/>open_in_place + uint32_t peer_header"]
    D --> V["Filter ping, enforce MTU, trim IP length and check source"]
    V --> S["Synchronous IP stack delivery<br/>native fd adoption"]
    S -->|"reader thread"| RB["SmallVec ReplyBatch (≤32 pkts / 32 KiB)<br/>1 lock + 1 sendmsg loop"]
    S -->|"reactor thread"| T2["Detached 26 B prefix + in-place seal_scatter<br/>2-iovec sendmsg"]
```

The carrier reader batches synchronous replies. Reactor threads send immediately. Both paths serialize writes with `carrier_tx_mutex`.

The session runs on a `1 MiB` `CompactThread` stack with a `25 ms` `SO_RCVTIMEO` or a private stop-pipe `poll` fallback. It checks the relaxed atomic `last_tx_ns` before taking the transmit lock for keepalives. `accept_thread_` and both `CompactWorkerReaper` pools also use `1 MiB` stacks. The handoff skips `finish_downlink()` after native socket adoption. Finished flow workers are reaped after receive batches.

Each session allocates one `32,768 B` `AlignedRawBuf` (two `16 KiB` pages on macOS arm64). Below `16,386 B` of tail space it compacts before refill to fit a maximum frame and its prefix. An empty refill accepts `32 KiB`. The reader timestamps a whole batch once. On entry to `Established` it releases unused `ctrl_plain` and `tx_wire_buf_` capacity.

`DataChannelCipher` holds state inline without a heap-allocated `unique_ptr<Impl>`. Its `alignas(64)` layout separates TX (`next_tx_id`, `tx_peer_header_u32`, `send_salt`, `send_ctx`) from RX (`highest_rx_id`, replay window, `rx_peer_header_u32`, `recv_salt`, `recv_ctx`) on separate 64-byte cache lines.

`EVP_AEAD_CTX_seal_scatter` separates the `26 B` TCP length, data header and tag from the in-place ciphertext. Packet ID reservations cannot wrap at `UINT32_MAX`. The reader’s stack-inline `SmallVec` holds up to `32` frames or `32 KiB` of payload. It flushes with one lock and one partial-write-safe `sendmsg` loop before control processing, key promotion and the end of each batch. Reactor replies use two `iovec` entries per `sendmsg`.

Authorized users are indexed in `FlatHashMap` by CN and SHA-256 fingerprint, and `/24` IPv4 pools allocate addresses from a `256`-bit `std::array<uint64_t, 4>` bitmap (preserving `/8`..`/30` fallback).

## 7. Configuration

`src/module.cpp` reads inbound `settings` and per-user fields from `users`. The C++ `OpenVpnServerConfig` also supports `subnet_v6`, which the JSON module does not expose. No `make_landing` is registered.

A dual-stack lease uses a host offset that fits both subnets. The gateway takes offset `1` and clients start at `2`. An IPv4 `/23` paired with an IPv6 `/120` permits offsets `2` through `255` (`254` leases). With an IPv6 `/64` or IPv4 alone, the same IPv4 pool permits offsets `2` through `510` (`509` leases). An exhausted pool declines new leases until an address is released.

| Key | Type | Default | Alias | Meaning |
|---|---|---|---|---|
| `ca` | string | required | `caCertificate` | Client CA, inline PEM or file path |
| `certificate` | string | required | `certificateFile` | Server certificate, inline PEM or file path |
| `privateKey` | string | required | `keyFile` | Server key, inline PEM or file path |
| `subnet` | string | `"10.8.0.0/24"` | `subnetV4` | IPv4 CIDR, first usable address for server, clients from the second |
| `mtu` | integer | `1400` | — | `576..9000` bytes |
| `users[].email` | string | required | — | Unique account identifier |
| `users[].commonName` | string | `email` | `cn` | Certificate CN or 64 hexadecimal SHA-256 fingerprint digits |

## 8. Security notes

- The server verifies the client chain against `ca` and extracts the Subject Common Name with `X509_NAME_get_index_by_NID` and `ASN1_STRING_to_UTF8`. It rejects multiple `NID_commonName` attributes, embedded NULs and UTF-8 CNs over `4,096 B`. It checks the certificate’s SHA-256 fingerprint first, then the exact CN. A 64-character hexadecimal account value participates in both lookups.
- `ReliableControlSender` caps unacknowledged control traffic at `64` packets and `64 KiB`. If either limit is exceeded, the server closes the carrier immediately.
- A session permits peer-initiated `P_CONTROL_SOFT_RESET_V1` renegotiation at intervals of at least `5 s` and closes on repeated violations. At `tx_packet_id` threshold `0xF0000000` the server requests a soft reset. If rotation has not finished at `UINT32_MAX - 1`, it stops sending under that key.
- `remove_user` revokes the running data channel. The receiver drops unauthenticated or replayed packets and inner IPv4/IPv6 sources that do not match the lease. Never expose CA, certificate or key material in logs, API responses or errors.

## 9. Testing

| Test | Coverage |
|---|---|
| `openvpn` | IPv4 pool exhaustion and reuse for `/30`, `/24` and `/23`, dual-stack limits with IPv6 `/120`, `/119` and `/64`, dual-stack address matching and `PUSH_REPLY` fields |
| `openvpn` | Pending-session eviction order, idempotent removal and socket lifetime across handoff |
| `openvpn` | Packet layout against `ssl_pkt.c`, including opcode and key ID, reliable ACKs, session IDs, the server HARD_RESET_V2 body and TCP framing |
| `openvpn` | In-place authentication and replay checks for all three ciphers, packet and byte limits in `ReliableControlSender`, and UTF-8 extraction of the X.509 common name |
| `openvpn_inbound` | BoringSSL mutual TLS with `tls-ekm`, PUSH and AES-256-GCM `P_DATA_V2` over TCP. A simulated 2.x client relays TCP, UDP and ICMPv4 and checks IPv6 source filtering. |
| `openvpn_inbound` | Classic `openvpn_PRF` with CHACHA20-POLY1305 and SHA-256 certificate fingerprints. The server rejects unregistered names and untrusted CAs and revokes sessions on `remove_user`. |
| `openvpn_inbound` | Certificate names with embedded NULs, multiple CNs, UTF-8 names longer than `255 B` and `64`-character hexadecimal names |
| `openvpn_inbound` | Shutdown during handshakes, fragmented maximum-size frames and eviction of pending connections while preserving valid handshakes and active sessions |
| `openvpn_inbound` | Soft reset on a live stream, `P_CONTROL_SOFT_RESET_V1` rate limits, proactive rotation before `tx_packet_id` exhaustion, stopping transmission on exhaustion and closing the connection on control queue overflow |

After a TLS 1.3 key update the test writer fills the in-memory control queue for one client. The next control reply during renegotiation must close that connection. Separate unit tests check the packet and byte limits. Release binaries omit the test hook.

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
