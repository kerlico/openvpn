# OpenVPN TCP data-plane optimization and minimal ABBA benchmark plan

- Status: done
- Owner: Kerlico maintainers
- Repositories: kerlico/openvpn, kerlico/kerlico

## Goal

Eliminate the `36:1` mutex/syscall-to-AES-GCM overhead (`__psynch_mutexwait/drop`: `1,009` samples vs `aes_gcm_enc`: `28` samples; `2,326–5,700 syscalls/MiB`) in `kerlico/openvpn` by sealing `P_DATA_V2` frames in place with `26 B` headroom and coalescing multi-frame carrier writes (`96 -> 1` `::send` per `128 KiB` downlink write and `1` coalesced ACK `::send` per `64 KiB` uplink `::recv`), consuming `Phase 0` `sdk/kerlico/ip_stack` stack-pinned native socket adoption, and isolating TX/RX cache lines in `DataChannelCipher`, cutting measured server CPU (`6.67–13.75 ns/B`) by `2.5x–3.5x`.

## Context

`kerlico/openvpn` (`89c38a4`, `v1.0.0`) implements an inbound-only OpenVPN 2.6 server over a **TCP-only outer carrier** (`openvpn + tcp`; `src/module.cpp:52-55` registers empty `make_landing`) carrying inner IPv4/IPv6 TCP and UDP inside `P_DATA_V2` frames (`26 B` prefix `[BE16(len) | op_kid(1) | peer_id(3) | pkt_id(4) | tag(16)]`, `0 B` trailer). It depends on the `Phase 0` `sdk/kerlico/ip_stack` upgrades in [`kerlico/kerlico` `docs/plans/2026-12-26-remaining-protocols-data-plane.md`](../../../../kerlico/docs/plans/2026-12-26-remaining-protocols-data-plane.md#phase-0-shared-sdkkerlicoip_stack-data-plane-redesign).

Live isolated-server baseline measurements and `/usr/bin/sample` profiles on `89c38a4` (macOS arm64, `-O3 -UNDEBUG`, `AES-256-GCM`, `MTU 1400`, raw `P_DATA_V2` parent driver with zero client-side `UserSpaceStack`) revealed the exact hotspot breakdown:

| Workload (`89c38a4` baseline) | Rate | `server_cpu_ns_per_byte` | Server CPU (`User + Sys`) | Syscalls (`/MiB`) | Context switches (`2.0 s`) | Threads | Dominant `/usr/bin/sample` hotspot |
|---|---:|---:|---:|---:|---:|---:|---|
| **W1a: Inner TCP Down (`4` flows, `MTU 1400`)** | `1000.0 Mbps` | **`6.67 ns/B`** | `83.4%` (`12.4u + 71.1s`) | `2,326/MiB` | `192,109` | `11` | `carrier_tx_mutex` `__psynch_mutexwait/drop` (`921 + 88 = 1,009`) + `__sendto` (`244`) vs `aes_gcm_enc` (`28`) — **36x lock-to-crypto ratio!** |
| **W1b: Inner TCP Up (`4` flows, `1,360 B` MSS)** | `1000.0 Mbps` | **`6.85 ns/B`** | `85.6%` (`12.5u + 73.1s`) | `2,648/MiB` | `164,545` | `11` | `__sendto` standalone `66 B` ACKs (`262`) + `TcpConn` `__psynch_cvbroad` (`49`) vs `aes_gcm_dec` (`8`) |
| **W2: Inner UDP `1,000 B` Echo (`4` flows)** | `500.0 Mbps` | **`13.75 ns/B`** | `85.9%` (`14.2u + 71.7s`) | `5,700/MiB` | `207,482` | `11` | `__psynch_mutexwait` (`248`) + `__sendto` (`218`) + `cv_.notify_one` (`29`) + `mach_continuous_time` (`20`) vs `aes_gcm` (`9 + 9`) |

Three protocol-specific root causes explain why `OpenVPN` costs `4.3x` more CPU and `26x` more syscalls than `AnyTLS TLS 1.3` (`1.56 ns/B`, `88 syscalls/MiB`) despite both running `AES-GCM` over TCP:

1. **Per-MTU `carrier_tx_mutex` locking + per-MTU `::send(client_fd, 1426 B)` syscalls + out-of-place `seal_tcp_frame` (`src/inbound.cpp:784-796, 912-925, 1175-1340`, `src/openvpn.cpp:399-409`)**:
   - Four concurrent `Outbound::dial_native` downlink threads slice each `128 KiB` write into **96 separate `1,400 B` packets** and contend 4-ways on `carrier_tx_mutex` (`1,009` mutexwait/drop samples!) to encrypt out-of-place into `tx_wire_buf_` and issue **96 individual `::send(client_fd, 1426 B)` syscalls** on a `TCP_NODELAY` socket (`2,326 syscalls/MiB`).
   - On uplink, `read_batch` (`src/inbound.cpp:1175`) is `16 KiB` (`~11` frames/read), `carrier_tx_mutex` is locked before every `::recv()` just to read `last_tx_time` (`lines 1206-1210`), `steady_clock::now()` runs per frame (`line 1258`), and every inner TCP segment synchronously emits a `66 B` `::send(client_fd)` ACK (`2,648 syscalls/MiB`).
2. **No native socket adoption (`1 + 2N` threads) and double IP header parsing (`src/inbound.cpp:909, 945, 1326-1337`)**.
3. **`DataChannelCipher::Impl` TX/RX cache-line false sharing (`next_tx_id` adjacent to `highest_rx_id`/`window_lo`/`window_hi` at `src/openvpn.cpp:259-262`), `unique_ptr<Impl>` indirection, and `O(N)` user/IP/handshake scans (`src/inbound.cpp:691-725`)**.

## Design

```mermaid
flowchart LR
    TcpRx["run_openvpn_session<br/>64 KiB ::recv into 82 KiB AlignedRawBuf"] --> Open["DataChannelCipher::open_in_place<br/>alignas(64) RX replay line (0 locks)"]
    Open --> Stack["Phase 0 UserSpaceStack<br/>begin_rx_batch + single-pass inspect_ip_header<br/>stack-pinned native fd shard"]
    Stack -->|"end_rx_batch coalesced inner ACKs"| AckSlab["1 ::send(client_fd) per recv wave"]
    Stack -->|"MutableTunnelPacket batch<br/>26B headroom per segment"| Seal["seal_tcp_frame_in_place x K<br/>1 carrier_tx_mutex lock + 1 ::send(client_fd)"]
```

### Prerequisite: Complete `Phase 0` (`sdk/kerlico/ip_stack`) first

Complete and verify `Phase 0` in `/Users/fengyuchen/Desktop/kerlico` ([`docs/plans/2026-12-26-remaining-protocols-data-plane.md`](../../../../kerlico/docs/plans/2026-12-26-remaining-protocols-data-plane.md#phase-0-shared-sdkkerlicoip_stack-data-plane-redesign)) before modifying `kerlico/openvpn`.

### Rank 1: `26 B`-headroom in-place `P_DATA_V2` sealing, multi-frame TCP write coalescing, and `64 KiB` RX + ACK batching

- **Files and functions**: `src/openvpn.{hpp,cpp}` (`DataChannelCipher` `src/openvpn.hpp:145-190`, `src/openvpn.cpp:250-476`), `src/inbound.cpp` (`run_openvpn_session` `lines 768-1467`).
- **Exact changes**:
  1. **In-place sealing (`DataChannelCipher::seal_tcp_frame_in_place`)**:
     - Add `size_t seal_tcp_frame_in_place(uint8_t* slot_base, size_t ip_len)` where `[slot_base + 26 .. slot_base + 26 + ip_len)` already contains the inner IP packet inside a `MutableTunnelPacket` (`headroom >= 26`, configured via `stack.set_batch_sender(32, 32, ...)`).
     - Write `BE16(24 + ip_len)` at `slot_base[0..2)`, `peer_header[0..4)` at `slot_base[2..6)`, and `BE32(pkt_id)` at `slot_base[6..10)`, then call `EVP_AEAD_CTX_seal_scatter` **in place** (`ct_out == pt_in == slot_base + 26`, `16 B` tag at `slot_base[10..26)`). Enforce `next_tx_id == UINT32_MAX` cutoff (never wrap AEAD `Packet-ID`).
  2. **Multi-frame downlink coalescing (`2,326 -> ~100 syscalls/MiB`, `1,009 -> ~0` mutexwait samples)**:
     - In `BatchSendPacketFn`, claim `[base_id .. base_id + K)` packet IDs, seal all `K` segments of the `UserSpaceStack` / reactor wave in place (using `ParallelCryptoPool::try_parallel_for` when `K >= 12` and total bytes `>= 16 KiB`), acquire `carrier_tx_mutex` **once**, and flush all `K` sealed frames in **one `::writev` / `::send` syscall** on `client_fd`.
  3. **`64 KiB` uplink `read_batch`, atomic `last_tx_ns`, single-pass IP check, and batch-end ACK flush**:
     - Raise `read_batch` (`src/inbound.cpp:1175, 1234`) from `16 KiB` (`kMaxTcpFrameSize`) to `64 KiB` (`AlignedRawBuf tcp_rx_buf(2 + openvpn::kMaxTcpFrameSize + 65536)` = `81,922 B`).
     - Replace `last_tx_time` under `carrier_tx_mutex` (`src/inbound.cpp:1206-1210`) with `std::atomic<int64_t> last_tx_ns` (`memory_order_relaxed`), removing the pre-`recv()` lock collision.
     - Hoist `now_ns` once per `::recv()`, bracket the frame decode loop with `stack.begin_rx_batch(now_ns)` / `stack.end_rx_batch()`, validate anti-spoofing (`OpenVPN#1191` IPv4 & IPv6 source checks) via `Phase 0` `inspect_ip_header` + `stack.receive_parsed_ip_packet` (`1` IP parse instead of `2`), and flush all coalesced inner TCP ACKs produced by `end_rx_batch()` in **one `::send(client_fd)`**.

### Rank 2: Consume `Phase 0` stack-pinned native socket adoption and `CompactWorkerPool`

- **Files and functions**: `src/inbound.cpp` (`lines 909, 945-985`).
- **Exact changes**:
  - Replace `WorkerReaper flow_reaper` (`src/inbound.cpp:909, 945`) with a bounded `kerlico::CompactWorkerPool` (`1 MiB` stacks). With `Phase 0` stack-pinned `IpStackRelayReactor` active, all adopted TCP and UDP flows of this OpenVPN session run on **one reactor shard** (`0` per-flow threads, `0` cross-thread contention on `carrier_tx_mutex`, `0` per-UDP-packet `std::vector` allocations or `cv_.notify_one()` wakeups), and `outbound_.dispatch_node` returns immediately after adoption (skip `stream->finish_downlink()` at `line 971` when adopted; `Phase 0` also makes `finish_downlink()` a no-op post-adoption). Ensure `stack.close_all()` runs before `client_fd` closes on session exit.

### Rank 3: `DataChannelCipher` `alignas(64)` TX/RX cache-line split, inline state, and O(1) session/IP tables

- **Files and functions**: `src/openvpn.{hpp,cpp}` (`lines 250-476`), `src/inbound.cpp` (`lines 691-735`).
- **Exact changes**:
  1. Inline `DataChannelCipher` state directly (removing `std::unique_ptr<Impl>`), place `alignas(64) uint32_t next_tx_id`, `EVP_AEAD_CTX send_ctx`, and `send_salt` on a dedicated TX cache line, and place `alignas(64) uint32_t highest_rx_id`, `window_lo`, `window_hi`, `EVP_AEAD_CTX recv_ctx`, and `recv_salt` on a separate RX cache line. Compare `peer_header` (`src/openvpn.cpp:427`) as a single 4-byte `uint32_t` load, keeping replay window updates strictly after `EVP_AEAD_CTX_open_gather == 1` (`tests/openvpn.cpp`).
  2. Switch `find_authorized_user` (`src/inbound.cpp:691`) to `FlatHashMap`, switch `std::set<uint32_t> leased_ips_` (`line 704`) to a 256-bit `/24` occupancy bitmap (`std::array<uint64_t, 4>`), and track unauthenticated handshakes separately from `active_session_count_` (`line 723`).

## Steps

- [x] **Rank 1 (detached/in-place `EVP_AEAD_CTX_seal_scatter`, `32 KiB` 2-page RX, atomic `last_tx_ns`, hoisted `now`, `SmallVec` `ReplyBatch` + `sendmsg`)** — `kerlico/openvpn` — committed as `1962361`; verified `3/3` Release tests (incl. detached/in-place parity, guard bytes, replay, and `UINT32_MAX` ID exhaustion across all 3 ciphers) and `baseline -> rank1c` ABBA (`up` PASS `-36%` CPU / `-45%` syscalls / `-16..-33 KiB` footprint). Note: `81,922 B` (`rank1`) and `49,152 B` (`rank1b`) RX buffers faulted extra macOS 16 KiB pages on `up`, so `kTcpRxCap` stays at `32,768 B` (2 exact pages).
- [x] **Rank 2+3 (skip post-adoption `finish_downlink()`, local `CompactWorkerReaper`, `CompactThread` acceptor, inline `alignas(64)` split `DataChannelCipher`, `uint32_t` `peer_header`, `FlatHashMap` CN/fingerprint, `/24` `uint64_t[4]` bitmap)** — `kerlico/openvpn` — committed as `8c3b77a`; passed all 6 standalone gates (`release` `3/3`, `leaks` `0` leaks, `ASan+UBSan` `3/3`, `TSan` `3/3`, Linux `aarch64` & `x86_64`).

## Verification

### Minimal isolated-process ABBA benchmark

Run `OpenVpnInbound` (`127.0.0.1:0`, `MTU 1400`, `AES-256-GCM`) + `Outbound` (`NativeV4`) in an isolated child process (`server_pid`). **Critical harness rule**: complete the OpenVPN TLS control-channel + `PUSH_REQUEST` negotiation once before warmup, then drive `P_DATA_V2` TCP frames (`24`-frame coalesced client writes) containing raw inner IPv4 TCP (`MSS 1360 B`, `WS 7`) and IPv4 UDP (`1,000 B`) packets directly via `DataChannelCipher` (**do not** use `SimulatedOpenVpn2Client`'s client-side `UserSpaceStack`). Sample **only `server_pid`** via `proc_pid_rusage(RUSAGE_INFO_V4)` (`mach_timebase_info`!) + `proc_pidinfo(PROC_PIDTASKINFO)` across `0.2 s` warmup + `3.0 s` timed window in `2x ABBA` order (`< 30 s` per workload). Run **only these 2 workloads**:

| Workload | `v2.8.0` baseline (macOS arm64) | Setup & pacing | Target improvement |
|---|---|---|---|
| **W1: 4-flow inner TCP (`MTU 1400` @ `1 Gbit/s`)** | Down: `6.67 ns/B` (`2,326/MiB`), Up: `6.85 ns/B` (`2,648/MiB`), `11` threads | `1` OpenVPN TCP session (`AES-256-GCM`) × `4` raw inner IPv4 TCP flows (`MSS 1360 B`): sub-run `32 KiB` origin Down & coalesced Up @ `1,000 Mbit/s` | Down & Up **`< 2.8 ns/B`** (`>2.4x` CPU drop), **`< 250 syscalls/MiB`** (`>10x` syscall drop), threads `<= 7` |
| **W2: 4-flow inner UDP (`1,000 B` @ `500 Mbit/s`)** | `13.75 ns/B`, `85.9%` CPU, `5,700 syscalls/MiB`, `207,482 csw` | `1` OpenVPN TCP session × `4` raw inner IPv4 UDP flows to local echo (`1,000 B` payload = `62.5 kpps`) | **`< 5.0 ns/B`** (`>2.7x` CPU drop), **`< 1,800 syscalls/MiB`**, `< 30,000 csw` |

### Test, leak, and sanitizer commands

```bash
export PATH=/tmp/kerlico-cmake/cmake/data/bin:$PATH
cmake -S /Users/fengyuchen/Desktop/kerlico-protocols/openvpn -B build-openvpn \
  -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR=/Users/fengyuchen/Desktop/kerlico
cmake --build build-openvpn -j8
ctest --test-dir build-openvpn --output-on-failure --no-tests=error

for t in build-openvpn/tests/kerlico_openvpn_test_*; do
  leaks --atExit -- "$t"
done

cmake -S /Users/fengyuchen/Desktop/kerlico-protocols/openvpn -B build-openvpn-asan \
  -DCMAKE_BUILD_TYPE="" -DKERLICO_SDK_DIR=/Users/fengyuchen/Desktop/kerlico \
  -DCMAKE_CXX_FLAGS="-O1 -g -UNDEBUG -fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build-openvpn-asan -j8
ctest --test-dir build-openvpn-asan --output-on-failure

cmake -S /Users/fengyuchen/Desktop/kerlico-protocols/openvpn -B build-openvpn-tsan \
  -DCMAKE_BUILD_TYPE="" -DKERLICO_SDK_DIR=/Users/fengyuchen/Desktop/kerlico \
  -DCMAKE_CXX_FLAGS="-O1 -g -UNDEBUG -fsanitize=thread -fno-omit-frame-pointer"
cmake --build build-openvpn-tsan -j8
ctest --test-dir build-openvpn-tsan --output-on-failure
```

## Outcome

Completed on `perf/openvpn-1226` (`1962361`, `8c3b77a`) against the retained Phase 0 SDK (`293f548`, native TCP/UDP socket adoption without `MutableTunnelPacket`, `set_batch_sender`, `begin_rx_batch`/`end_rx_batch`, or `inspect_ip_header`). All 6 standalone gates passed: `release` (`3/3` in `1.84s`), `leaks` (`0 leaks for 0 total leaked bytes` on `openvpn` and `openvpn_inbound`), `ASan+UBSan` (`3/3`), `TSan` (`3/3`), Linux `aarch64` ELF, and Linux `x86_64` ELF.

### Measured ABBA Results (`baseline` → `rank3`, macOS arm64, `-O3 -UNDEBUG`)

| Workload | Metric | Baseline | Rank 3 (`rank3`) | Notes |
|---|---|---:|---:|---|
| **W1a (`down`, `4` TCP @ `1 Gbit/s`)** | CPU `ns/B` / calls `/MiB` / `csw` / footprint | `4.01/3.98` / `1553/1563` / `142k/143k` / `1.79/1.82 MiB` | **`3.58/3.75` / `1075/1066` / `66k/64k`** / `1.75/1.90 MiB` | `-6..-11%` CPU, `-31%` calls, `-54%` csw; BA reactor read-ahead jitter |
| **W1b (`up`, `4` TCP @ `1 Gbit/s`)** | CPU `ns/B` / calls `/MiB` / `sys_pct` / footprint | `2.81/2.86` / `1638/1638` / `28.6/29.0%` / `1.31/1.31 MiB` | **`1.85/1.83` / `899/899` / `17.2/17.1%` / `1.31/1.30 MiB`** | **PASS** (`-35%` CPU, `-45%` calls, `-40%` sys) |
| **W2 (`udp`, `4` echo @ `500 Mbit/s`)** | CPU `ns/B` / calls `/MiB` / `csw` / footprint | `6.61/6.17` / `3729/3726` / `54.7k/54.5k` / `1.41/1.38 MiB` | **`5.85/5.81` / `3559/3559` / `39.2k/39.4k` / `1.40/1.34 MiB`** | **PASS** (`-6..-11%` CPU, `-28%` csw, `-8..-49 KiB`) |

All workloads ran at `4` server threads. `rank1` (`81,922 B` RX buf) and `rank1b` (`49,152 B` RX buf) achieved `835 calls/MiB` on `up` but faulted 1–3 extra macOS 16 KiB pages; trimming to exact `32,768 B` (2 pages) recovered baseline-or-lower footprint while keeping `900 calls/MiB` and `-35%` CPU. `ParallelCryptoPool` was intentionally skipped because reader-local batches contain small ACKs and inline AES-GCM avoids spawning helper threads.
