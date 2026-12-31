// OpenVPN packet-layer tests against the official ssl_pkt.c layouts:
// opcode/key-id packing, the reliable ACK block, session ids, the server
// HARD_RESET_V2 body, and TCP stream framing.

#include "openvpn.hpp"
#include "ip_stack.hpp"
#include "session_admission.hpp"
#include "tunnel_subnet.hpp"

#include <openssl/asn1.h>
#include <openssl/nid.h>
#include <openssl/x509.h>

#undef NDEBUG
#include <cassert>
#include <cstdio>
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

using namespace kerlico::openvpn;

static void check_tunnel_leases() {
    TunnelLeasePool small;
    assert(small.configure("10.0.0.0/30", ""));
    const auto only = small.acquire();
    assert(only && !only->v6.valid() && !small.acquire());
    assert(small.push_addresses(*only) ==
           "PUSH_REPLY,route-gateway 10.0.0.1,topology subnet,ping 10,ping-restart 60,"
           "ifconfig 10.0.0.2 255.255.255.252");
    small.release(*only);
    const auto again = small.acquire();
    assert(again && again->v4 == only->v4);

    TunnelLeasePool dual;
    assert(dual.configure("10.8.0.0/24", "fd00::/64"));
    TunnelLease saved;
    for (uint32_t host = 2; host < 255; ++host) {
        auto lease = dual.acquire();
        assert(lease && lease->v4.to_v4_host_u32() == 0x0A080000u + host);
        assert(lease->owns(lease->v4) && lease->owns(lease->v6));
        if (host == 64) saved = *lease;
        if (host == 65) {
            assert(!saved.owns(lease->v4) && !saved.owns(lease->v6));
        }
    }
    assert(!dual.acquire() && !saved.owns({}));
    dual.release(saved);
    const auto reused = dual.acquire();
    assert(reused && reused->v4 == saved.v4 && reused->v6 == saved.v6);
    assert(dual.push_addresses(*reused).ends_with(",ifconfig-ipv6 fd00::40/64 fd00::1"));
    assert(!dual.acquire());
}

static void check_lease_capacity() {
    auto check = [](const char* ipv6, uint32_t last_host) {
        TunnelLeasePool pool;
        assert(pool.configure("10.8.0.0/23", ipv6));
        const auto subnet = stack::IpCidr::parse(ipv6);
        TunnelLease first, last;
        for (uint32_t host = 2; host <= last_host; ++host) {
            const auto lease = pool.acquire();
            assert(lease && lease->v4.to_v4_host_u32() == 0x0A080000u + host);
            if (subnet) {
                assert(subnet->contains(lease->v6));
                assert(lease->v6.bytes[14] == host / 256 && lease->v6.bytes[15] == host % 256);
            } else {
                assert(!lease->v6.valid());
            }
            if (host == 2) first = *lease;
            if (host == last_host) last = *lease;
        }
        assert(!pool.acquire());
        pool.release(last);
        pool.release(first);
        const auto low = pool.acquire();
        const auto high = pool.acquire();
        assert(low && low->v4 == first.v4 && low->v6 == first.v6);
        assert(high && high->v4 == last.v4 && high->v6 == last.v6);
        assert(!pool.acquire());
    };

    // IPv6 has no broadcast address. Offset 255 fits in /120, but 256 does not.
    check("fd00::/120", 255);
    check("fd00::/119", 510);
    check("fd00::/64", 510);
    check("", 510);
}

static void check_session_admission() {
    PendingSessions pending;
    sockaddr_storage source{};
    source.ss_family = AF_INET;
    auto make_handle = [&] {
        int pair[2];
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
        ::close(pair[1]);
        return std::make_shared<ActiveSessionHandle>(pair[0], source);
    };

    auto promoted = make_handle();
    assert(pending.admit(promoted).empty());
    pending.detach(promoted);
    pending.detach(promoted);

    auto first = make_handle();
    std::weak_ptr<ActiveSessionHandle> lifetime = first;
    assert(pending.admit(first).empty());
    first.reset();
    for (size_t i = 1; i < kMaxPreAuthPerIp; ++i) {
        assert(pending.admit(make_handle()).empty());
    }
    auto replacement = make_handle();
    auto removed = pending.admit(replacement);
    assert(removed.size() == 1 && removed.front() == lifetime.lock());
    assert(!removed.front()->stop.load());
    removed.front()->signal_stop();
    assert(removed.front()->stop.load() && !promoted->stop.load());
    removed.clear();
    assert(lifetime.expired());
}

int main() {
    check_tunnel_leases();
    check_lease_capacity();
    check_session_admission();

    // Opcode/key-id packing.
    ControlHeader header;
    header.opcode = ControlV1;
    header.key_id = 3;
    header.remote_sid = {1, 2, 3, 4, 5, 6, 7, 8};
    header.message_id = 7;
    header.payload = {0xAA, 0xBB};
    auto wire = header.marshal();
    auto back = ControlHeader::unmarshal(wire.data(), wire.size());
    assert(back.has_value());
    assert(back->opcode == ControlV1 && back->key_id == 3);
    assert(back->message_id == 7);
    assert(back->payload == header.payload);
    assert(back->acks.empty());

    // Ack block: multiple ids carry the remote sid once after them.
    ControlHeader acking;
    acking.opcode = AckV1;
    acking.acks = {1, 2, 3};
    acking.ack_sid = {9, 9, 9, 9, 9, 9, 9, 9};
    acking.remote_sid = {1, 1, 1, 1, 1, 1, 1, 1};
    acking.message_id = 4;
    wire = acking.marshal();
    back = ControlHeader::unmarshal(wire.data(), wire.size());
    assert(back.has_value());
    assert(back->acks == acking.acks);
    assert(back->ack_sid == acking.ack_sid);

    // The server HARD_RESET_V2 body layout: op, 1, ack 0, remote sid, pid 0.
    std::array<uint8_t, 8> client_sid = {0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8};
    auto reset = hard_reset_server_v2(client_sid);
    assert(reset.size() == 1 + 1 + 4 + 8 + 4);
    assert(reset[0] == uint8_t(ControlHardResetServerV2 << kOpcodeShift));
    assert(reset[1] == 1);
    assert(reset[2] == 0 && reset[3] == 0 && reset[4] == 0 && reset[5] == 0);
    assert(std::memcmp(reset.data() + 6, client_sid.data(), 8) == 0);
    // The trailing packet id is 0.
    for (size_t i = 14; i < reset.size(); ++i) assert(reset[i] == 0);
    auto reset_back = ControlHeader::unmarshal(reset.data(), reset.size());
    assert(reset_back.has_value());
    assert(reset_back->opcode == ControlHardResetServerV2);
    assert(reset_back->acks == std::vector<uint32_t>{0});
    assert(reset_back->remote_sid == client_sid);

    // P_ACK_V1 helper.
    auto ack = ack_v1({5}, client_sid, 2);
    auto ack_back = ControlHeader::unmarshal(ack.data(), ack.size());
    assert(ack_back.has_value());
    assert(ack_back->opcode == AckV1);
    assert(ack_back->acks == std::vector<uint32_t>{5});
    assert(ack_back->message_id == 2);

    // Malformed: too-short, oversized ack list.
    assert(!ControlHeader::unmarshal(nullptr, 0).has_value());
    std::vector<uint8_t> bad = {uint8_t(ControlV1 << 3), 9};
    assert(!ControlHeader::unmarshal(bad.data(), bad.size()).has_value());

    // TCP framing: 16-bit length prefix, multiple frames, partial tails.
    std::vector<uint8_t> stream;
    auto append_frame = [&](const std::vector<uint8_t>& frame) {
        stream.push_back(uint8_t(frame.size() >> 8));
        stream.push_back(uint8_t(frame.size()));
        stream.insert(stream.end(), frame.begin(), frame.end());
    };
    append_frame(reset);
    auto ack_frame = ack_v1({1}, client_sid, 3);
    append_frame(ack_frame);
    size_t offset = 0;
    auto frames = split_tcp_frames(stream.data(), stream.size(), offset);
    assert(frames.has_value() && frames->size() == 2);
    assert((*frames)[0] == reset);
    assert((*frames)[1] == ack_frame);
    assert(offset == stream.size());

    // A partial frame stays unconsumed.
    stream.push_back(0x00); stream.push_back(0x0A); stream.push_back(1);
    offset = 0;
    frames = split_tcp_frames(stream.data(), stream.size(), offset);
    assert(frames.has_value() && frames->size() == 2);  // the partial stays
    assert(offset == stream.size() - 3);

    // A zero length prefix is invalid.
    std::vector<uint8_t> zero = {0, 0};
    offset = 0;
    assert(!split_tcp_frames(zero.data(), zero.size(), offset).has_value());

    // Zero-allocation `seal_tcp_frame` & reusable `open(..., rx_plain_buf)` verification.
    std::array<uint8_t, 256> key_mat{};
    for (size_t i = 0; i < key_mat.size(); ++i) key_mat[i] = static_cast<uint8_t>(i ^ 0x5Au);
    DataChannelCipher srv_tx, cli_rx, srv_ref;
    assert(srv_tx.init(DataCipherKind::Aes256Gcm, key_mat, true, 0, 7));
    assert(srv_ref.init(DataCipherKind::Aes256Gcm, key_mat, true, 0, 7));
    assert(cli_rx.init(DataCipherKind::Aes256Gcm, key_mat, false, 0, 7));

    std::vector<uint8_t> tx_wire_buf;
    tx_wire_buf.reserve(2048);
    const void* tx_ptr = tx_wire_buf.data();
    std::vector<uint8_t> rx_plain_buf;
    rx_plain_buf.reserve(2048);
    const void* rx_ptr = rx_plain_buf.data();

    for (size_t plen : {size_t(0), size_t(16), size_t(61), size_t(513), size_t(1400)}) {
        std::vector<uint8_t> msg(plen);
        for (size_t i = 0; i < plen; ++i) msg[i] = static_cast<uint8_t>((i * 19 + 3) & 0xFFu);

        assert(srv_tx.seal_tcp_frame(msg.data(), msg.size(), tx_wire_buf));
        assert(tx_wire_buf.data() == tx_ptr);

        auto ref_sealed = srv_ref.seal(msg.data(), msg.size());
        assert(ref_sealed.has_value());
        auto ref_wire = frame_tcp_packet(ref_sealed->data(), ref_sealed->size());
        assert(tx_wire_buf == ref_wire);

        size_t f_len = (size_t(tx_wire_buf[0]) << 8) | size_t(tx_wire_buf[1]);
        assert(2 + f_len == tx_wire_buf.size());
        assert(cli_rx.open(tx_wire_buf.data() + 2, f_len, rx_plain_buf));
        assert(rx_plain_buf.data() == rx_ptr);
        assert(rx_plain_buf == msg);
    }

    // Detached/in-place sealing parity, guard bytes, replay rejection, and ID exhaustion.
    for (auto kind : {DataCipherKind::Aes128Gcm, DataCipherKind::Aes256Gcm,
                      DataCipherKind::ChaCha20Poly1305}) {
        DataChannelCipher ref_tx, det_tx, ip_tx, det_rx, ip_rx;
        assert(ref_tx.init(kind, key_mat, true, 2, 0x123456));
        assert(det_tx.init(kind, key_mat, true, 2, 0x123456));
        assert(ip_tx.init(kind, key_mat, true, 2, 0x123456));
        assert(det_rx.init(kind, key_mat, false, 2, 0x123456));
        assert(ip_rx.init(kind, key_mat, false, 2, 0x123456));

        constexpr size_t pfx = DataChannelCipher::kTcpPrefixSize;
        for (size_t n : {size_t(0), size_t(1), size_t(1400),
                         DataChannelCipher::kMaxDataPayloadSize}) {
            std::vector<uint8_t> msg(n);
            for (size_t i = 0; i < n; ++i) msg[i] = static_cast<uint8_t>((i * 29 + 7) & 0xFFu);

            std::vector<uint8_t> ref_wire;
            assert(ref_tx.seal_tcp_frame(msg.data(), n, ref_wire));

            // Guard bytes around detached prefix and payload buffer.
            std::vector<uint8_t> pfx_buf(pfx + 2, 0xCC);
            std::vector<uint8_t> payload(n + 2, 0xDD);
            if (n > 0) std::memcpy(payload.data() + 1, msg.data(), n);
            assert(det_tx.seal_tcp_detached(n > 0 ? payload.data() + 1 : nullptr,
                                            n, pfx_buf.data() + 1));
            assert(pfx_buf.front() == 0xCC && pfx_buf.back() == 0xCC);
            assert(payload.front() == 0xDD && payload.back() == 0xDD);
            assert(ref_wire.size() == pfx + n);
            assert(std::memcmp(pfx_buf.data() + 1, ref_wire.data(), pfx) == 0);
            if (n > 0) {
                assert(std::memcmp(payload.data() + 1, ref_wire.data() + pfx, n) == 0);
            }

            std::vector<uint8_t> combined(pfx + n);
            std::memcpy(combined.data(), pfx_buf.data() + 1, pfx);
            if (n > 0) std::memcpy(combined.data() + pfx, payload.data() + 1, n);
            auto det_plain = det_rx.open_in_place(std::span(combined).subspan(2));
            assert(det_plain && det_plain->size() == n);
            if (n > 0) assert(std::memcmp(det_plain->data(), msg.data(), n) == 0);
            assert(!det_rx.open_in_place(std::span(ref_wire).subspan(2)));

            // Contiguous in-place slot sealing.
            std::vector<uint8_t> slot(pfx + n + 2, 0xEE);
            if (n > 0) std::memcpy(slot.data() + 1 + pfx, msg.data(), n);
            assert(ip_tx.seal_tcp_frame_in_place(slot.data() + 1, n));
            assert(slot.front() == 0xEE && slot.back() == 0xEE);
            assert(std::memcmp(slot.data() + 1, ref_wire.data(), ref_wire.size()) == 0);
            auto ip_plain = ip_rx.open_in_place(std::span(slot.data() + 3, ref_wire.size() - 2));
            assert(ip_plain && ip_plain->size() == n);
            if (n > 0) assert(std::memcmp(ip_plain->data(), msg.data(), n) == 0);
        }

        // Oversized payload and ID exhaustion cutoff (no wraparound).
        std::vector<uint8_t> big(DataChannelCipher::kMaxDataPayloadSize + 1, 0x11);
        uint8_t prefix26[pfx]{};
        assert(!det_tx.seal_tcp_detached(big.data(), big.size(), prefix26));
        DataChannelCipher exh;
        assert(exh.init(kind, key_mat, true, 1, 0));
        uint32_t first_id = 0;
        assert(!exh.reserve_tx_ids(0, first_id));
        assert(exh.reserve_tx_ids(UINT32_MAX, first_id));
        assert(first_id == 1);
        assert(!exh.reserve_tx_ids(1, first_id));
        uint8_t b = 0x42;
        assert(!exh.seal_tcp_detached(&b, 1, prefix26));
    }

    // A bad tag must not consume a sequence number. A successful open must consume it.
    for (auto kind : {DataCipherKind::Aes128Gcm, DataCipherKind::Aes256Gcm,
                      DataCipherKind::ChaCha20Poly1305}) {
        DataChannelCipher tx, rx;
        assert(tx.init(kind, key_mat, false, 3, 7));
        assert(rx.init(kind, key_mat, true, 3, 7));
        constexpr size_t prefix = kDataV2HeaderSize + kAeadTagSize;
        for (size_t n : {size_t(0), size_t(1), size_t(1400), kMaxTcpFrameSize - prefix}) {
            std::vector<uint8_t> msg(n, 0xa5);
            auto frame = tx.seal(msg.data(), n);
            assert(frame);
            auto copy = *frame;
            assert(!rx.open_in_place(std::span(copy).first(prefix - 1)));
            copy[kDataV2HeaderSize] ^= 1;
            assert(!rx.open_in_place(copy));
            copy = *frame;
            auto plain = rx.open_in_place(copy);
            assert(plain && plain->data() == copy.data() + prefix);
            assert(std::equal(plain->begin(), plain->end(), msg.begin(), msg.end()));
            assert(!rx.open_in_place(*frame));
        }
    }

    // Verify 64-bit IPv4/IPv6 checksum & single-allocation TCP/UDP packet builders.
    auto ref_csum = [](const uint8_t* buf, size_t len, uint32_t sum = 0) -> uint16_t {
        for (size_t i = 0; i + 1 < len; i += 2) {
            sum += (uint32_t(buf[i]) << 8) | uint32_t(buf[i + 1]);
        }
        if (len & 1u) sum += uint32_t(buf[len - 1]) << 8;
        while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
        return static_cast<uint16_t>(~sum & 0xFFFFu);
    };
    auto v4_a = *stack::IpAddr::parse("10.8.0.1");
    auto v4_b = *stack::IpAddr::parse("10.8.0.2");
    auto v6_a = *stack::IpAddr::parse("fd08::1");
    auto v6_b = *stack::IpAddr::parse("fd08::2");
    std::vector<uint8_t> raw_pay(300);
    for (size_t i = 0; i < raw_pay.size(); ++i) raw_pay[i] = static_cast<uint8_t>((i * 41 + 0xFFu) & 0xFFu);
    for (size_t len : {size_t(0), size_t(1), size_t(3), size_t(8), size_t(31),
                       size_t(32), size_t(33), size_t(127), size_t(201)}) {
        const uint8_t* p = raw_pay.data() + 1;
        auto t4 = stack::build_tcp_ip_packet(v4_a, 80, v4_b, 50000, 0x11223344u, 0x55667788u,
                                             0x18, 65535, {2, 4, 0x05, 0x50, 3, 3, 2}, p, len, 99);
        assert(t4.size() == 20 + 28 + len);
        assert(ref_csum(t4.data(), 20) == 0);
        uint32_t ph4 = (uint32_t(t4[12]) << 8 | t4[13]) + (uint32_t(t4[14]) << 8 | t4[15]) +
                       (uint32_t(t4[16]) << 8 | t4[17]) + (uint32_t(t4[18]) << 8 | t4[19]) +
                       6u + static_cast<uint32_t>(28 + len);
        assert(ref_csum(t4.data() + 20, 28 + len, ph4) == 0);

        auto t6 = stack::build_tcp_ip_packet(v6_a, 443, v6_b, 50001, 1, 2,
                                             0x10, 32768, {}, p, len, 100);
        assert(t6.size() == 40 + 20 + len);
        uint32_t ph6 = 6u + static_cast<uint32_t>(20 + len);
        for (size_t i = 8; i < 40; i += 2) ph6 += (uint32_t(t6[i]) << 8) | t6[i + 1];
        assert(ref_csum(t6.data() + 40, 20 + len, ph6) == 0);
    }

    // Regression test: `try_parse_client_km2` split right after `password` preserves `peer_info`.
    {
        auto append_km2_str = [](std::vector<uint8_t>& out, const std::string& s) {
            uint16_t n = static_cast<uint16_t>(s.size() + 1);
            out.push_back(static_cast<uint8_t>((n >> 8) & 0xFFu));
            out.push_back(static_cast<uint8_t>(n & 0xFFu));
            out.insert(out.end(), s.begin(), s.end());
            out.push_back(0);
        };

        std::vector<uint8_t> km2;
        km2.insert(km2.end(), {0, 0, 0, 0, 2});
        km2.insert(km2.end(), 48, 0x11);  // pre_master
        km2.insert(km2.end(), 32, 0x22);  // random1
        km2.insert(km2.end(), 32, 0x33);  // random2
        append_km2_str(km2, "V4,dev-type tun,cipher AES-256-GCM");
        km2.insert(km2.end(), {0, 0});  // empty username
        km2.insert(km2.end(), {0, 0});  // empty password
        const size_t split_after_password = km2.size();
        const std::string expected_peer_info =
            "IV_VER=2.6.12\nIV_PROTO=10\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\n";
        append_km2_str(km2, expected_peer_info);

        ClientKm2Parsed parsed{};
        // Truncated right after password: MUST return 0 (NeedMore), NOT 1 with empty peer_info!
        std::vector<uint8_t> part1(km2.begin(),
                                   km2.begin() + static_cast<ptrdiff_t>(split_after_password));
        assert(try_parse_client_km2(part1, parsed) == 0);

        // Truncated after 1 byte of peer_info length prefix: NeedMore.
        std::vector<uint8_t> part2(km2.begin(),
                                   km2.begin() + static_cast<ptrdiff_t>(split_after_password + 1));
        assert(try_parse_client_km2(part2, parsed) == 0);

        // Truncated midway through peer_info: NeedMore.
        std::vector<uint8_t> part3(km2.begin(),
                                   km2.begin() + static_cast<ptrdiff_t>(split_after_password + 10));
        assert(try_parse_client_km2(part3, parsed) == 0);

        // Full km2 buffer: complete parse preserving full peer_info!
        assert(try_parse_client_km2(km2, parsed) == 1);
        assert(parsed.peer_info == expected_peer_info);
        assert(parsed.consumed == km2.size());
    }

    // Regression test: large (>10 KB) control flight windowing (<= 8 unacked in flight) + RTO.
    {
        ReliableControlSender sender(/*key_id=*/0);
        std::array<uint8_t, 8> srv_sid = {1, 2, 3, 4, 5, 6, 7, 8};
        std::array<uint8_t, 8> cli_sid = {8, 7, 6, 5, 4, 3, 2, 1};
        std::vector<uint8_t> chunk(1000, 0xAB);

        // Enqueue 12 x 1000-byte fragments (12 KB > 8 KB certificate chain flight).
        for (int i = 0; i < 12; ++i) {
            auto mid = sender.enqueue(ControlV1, {}, chunk.data(), chunk.size());
            assert(mid.has_value() && *mid == static_cast<uint32_t>(i));
        }

        auto t0 = std::chrono::steady_clock::now();
        std::vector<std::vector<uint8_t>> tx;
        sender.collect_to_send(t0, srv_sid, cli_sid, tx);
        assert(tx.size() == ReliableControlSender::kMaxInFlight);  // strictly <= 8 in flight!
        assert(sender.in_flight_count() == 8);
        assert(sender.pending_count() == 4);
        assert(sender.is_sent(7));
        assert(!sender.is_sent(8));

        // Second collect before any ACK emits 0 frames.
        tx.clear();
        sender.collect_to_send(t0 + std::chrono::milliseconds(100), srv_sid, cli_sid, tx);
        assert(tx.empty());

        // No retransmit before 2s; 8 retransmits after 2s.
        sender.collect_retransmits(t0 + std::chrono::milliseconds(1500), srv_sid, cli_sid, tx);
        assert(tx.empty());
        sender.collect_retransmits(t0 + std::chrono::milliseconds(2100), srv_sid, cli_sid, tx);
        assert(tx.size() == 8);

        // Client ACKs first 4 frames -> window slides and emits remaining 4 queued frames (8..11).
        sender.on_acks({0, 1, 2, 3});
        tx.clear();
        sender.collect_to_send(t0 + std::chrono::milliseconds(2200), srv_sid, cli_sid, tx);
        assert(tx.size() == 4);
        assert(sender.in_flight_count() == 8);
        assert(sender.pending_count() == 0);
        assert(sender.is_sent(11));

        // Client ACKs remaining 8 frames -> queue completely empty.
        sender.on_acks({4, 5, 6, 7, 8, 9, 10, 11});
        assert(sender.total_unacked() == 0);
        assert(sender.queued_bytes() == 0);
    }

    // Regression test: ReliableControlSender packet-count and byte-budget overflow caps.
    {
        ReliableControlSender sender(/*key_id=*/1);
        std::vector<uint8_t> small_pkt(100, 0x55);
        for (size_t i = 0; i < ReliableControlSender::kMaxUnackedPackets; ++i) {
            auto mid = sender.enqueue(ControlV1, {}, small_pkt.data(), small_pkt.size());
            assert(mid.has_value() && *mid == static_cast<uint32_t>(i));
        }
        assert(sender.total_unacked() == ReliableControlSender::kMaxUnackedPackets);
        assert(sender.queued_bytes() == ReliableControlSender::kMaxUnackedPackets * 100);
        // 65th unacked packet MUST be rejected without growing the queue.
        assert(!sender.enqueue(ControlV1, {}, small_pkt.data(), small_pkt.size()).has_value());
        assert(!sender.enqueue(ControlV1, {}, nullptr, 0).has_value());
        assert(sender.total_unacked() == ReliableControlSender::kMaxUnackedPackets);

        // ACKing 2 packets frees 2 packet slots.
        sender.on_acks({0, 1});
        assert(sender.total_unacked() == ReliableControlSender::kMaxUnackedPackets - 2);
        assert(sender.queued_bytes() == (ReliableControlSender::kMaxUnackedPackets - 2) * 100);
        assert(sender.enqueue(ControlV1, {}, small_pkt.data(), small_pkt.size()).has_value());
        assert(sender.enqueue(ControlV1, {}, small_pkt.data(), small_pkt.size()).has_value());
        assert(!sender.enqueue(ControlV1, {}, small_pkt.data(), small_pkt.size()).has_value());

        // Byte-budget cap (`kMaxUnackedBytes = 64 KiB`) reached before packet cap.
        sender.reset(2);
        std::vector<uint8_t> big_pkt(2048, 0x77);
        constexpr size_t kExpectedBigCount = ReliableControlSender::kMaxUnackedBytes / 2048;
        static_assert(kExpectedBigCount < ReliableControlSender::kMaxUnackedPackets);
        for (size_t i = 0; i < kExpectedBigCount; ++i) {
            auto mid = sender.enqueue(ControlV1, {}, big_pkt.data(), big_pkt.size());
            assert(mid.has_value() && *mid == static_cast<uint32_t>(i));
        }
        assert(sender.queued_bytes() == ReliableControlSender::kMaxUnackedBytes);
        uint8_t one_byte = 1;
        assert(!sender.enqueue(ControlV1, {}, &one_byte, 1).has_value());
        sender.on_acks({0});
        assert(sender.queued_bytes() == ReliableControlSender::kMaxUnackedBytes - 2048);
        assert(sender.enqueue(ControlV1, {}, big_pkt.data(), big_pkt.size()).has_value());
        assert(!sender.enqueue(ControlV1, {}, &one_byte, 1).has_value());
    }

    // Regression test: strict X.509 Common Name extraction (embedded NUL, multiple CNs,
    // >255-byte UTF-8 CNs, 64-char hex CNs, and CN-less certificates).
    {
        auto build_subject_cert = [](const std::vector<std::string>& cns,
                                     bool add_org = true) -> X509* {
            X509* cert = X509_new();
            assert(cert != nullptr);
            X509_NAME* subj = X509_get_subject_name(cert);
            assert(subj != nullptr);
            if (add_org) {
                const char* org = "Kerlico";
                assert(X509_NAME_add_entry_by_NID(
                           subj, NID_organizationName, V_ASN1_UTF8STRING,
                           reinterpret_cast<const uint8_t*>(org), 7, -1, 0) == 1);
            }
            for (const auto& cn : cns) {
                assert(X509_NAME_add_entry_by_NID(
                           subj, NID_commonName, V_ASN1_UTF8STRING,
                           reinterpret_cast<const uint8_t*>(cn.data()),
                           static_cast<ossl_ssize_t>(cn.size()), -1, 0) == 1);
            }
            return cert;
        };

        assert(!extract_x509_common_name(nullptr).has_value());

        // No CN entry -> valid empty string (allows SHA-256 fingerprint-only certs).
        X509* no_cn = build_subject_cert({});
        auto r_no_cn = extract_x509_common_name(no_cn);
        assert(r_no_cn.has_value() && r_no_cn->empty());
        X509_free(no_cn);

        // Embedded NUL byte in CN -> rejected!
        std::string nul_cn("alice.ovpn\0.evil.ovpn", 21);
        X509* cert_nul = build_subject_cert({nul_cn});
        assert(!extract_x509_common_name(cert_nul).has_value());
        X509_free(cert_nul);

        // Multiple CN attributes -> rejected!
        X509* cert_multi = build_subject_cert({"guest.ovpn", "alice.ovpn"});
        assert(!extract_x509_common_name(cert_multi).has_value());
        X509_free(cert_multi);

        // >255-byte UTF-8 CN (320 bytes with multi-byte UTF-8 prefix) -> full string preserved!
        std::string long_utf8_cn = "vpn-\xCE\xB1\xCE\xB2\xCE\xB3-\xE6\xB5\x8B\xE8\xAF\x95-";
        long_utf8_cn.append(320 - long_utf8_cn.size(), 'x');
        assert(long_utf8_cn.size() == 320);
        X509* cert_long = build_subject_cert({long_utf8_cn});
        auto r_long = extract_x509_common_name(cert_long);
        assert(r_long.has_value() && *r_long == long_utf8_cn);
        X509_free(cert_long);

        // 64-char hex CN -> full string preserved!
        std::string hex64_cn = "A0B1C2D3E4F5061728394A5B6C7D8E9FA0B1C2D3E4F5061728394A5B6C7D8E9F";
        X509* cert_hex64 = build_subject_cert({hex64_cn});
        auto r_hex64 = extract_x509_common_name(cert_hex64);
        assert(r_hex64.has_value() && *r_hex64 == hex64_cn);
        X509_free(cert_hex64);

        // Oversized (> kMaxCommonNameBytes) CN -> rejected!
        std::string huge_cn(kMaxCommonNameBytes + 1, 'z');
        X509* cert_huge = build_subject_cert({huge_cn});
        assert(!extract_x509_common_name(cert_huge).has_value());
        X509_free(cert_huge);
    }

    std::printf("openvpn packet layer tests ok\n");
    return 0;
}
