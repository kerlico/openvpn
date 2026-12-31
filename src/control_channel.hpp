#pragma once

#include "openvpn.hpp"

#include <openssl/ssl.h>

#include <map>

namespace kerlico::openvpn {

using SessionId = std::array<uint8_t, kSessionIdSize>;

struct NegotiatedParams {
    DataCipherKind cipher{DataCipherKind::Aes256Gcm};
    bool use_ekm{false};
    std::string client_auth{"SHA1"};
};

// One session reader drives each control channel. During a soft reset the
// old and new channels own independent TLS and reliable-control state.
// After SSL_set_bio, ssl owns both BIOs and rbio/wbio are borrowed handles.
struct ControlChannel {
    enum class Stage {
        TlsHandshake,
        WaitClientKm2,
        WaitPushRequest,
        Established,
    };

    uint8_t key_id{0};
    bool is_reneg{false};
    bool server_initiated{false};
    SSL* ssl{nullptr};
    BIO* rbio{nullptr};
    BIO* wbio{nullptr};
    uint32_t rx_ctrl_id{0};
    std::map<uint32_t, std::vector<uint8_t>> reordered_ctrl;
    std::vector<uint8_t> ctrl_plain;
    ReliableControlSender tx_queue;
    Stage stage{Stage::TlsHandshake};
    ClientKm2Parsed client_km2{};
    NegotiatedParams negotiated{};
    std::array<uint8_t, 32> server_random1{};
    std::array<uint8_t, 32> server_random2{};
    std::chrono::steady_clock::time_point started_at{std::chrono::steady_clock::now()};

    ControlChannel(uint8_t kid, bool reneg)
        : key_id(kid & kKeyIdMask), is_reneg(reneg), tx_queue(kid) {}

    ~ControlChannel();
    ControlChannel(const ControlChannel&) = delete;
    ControlChannel& operator=(const ControlChannel&) = delete;

    bool init_ssl(SSL_CTX* ctx);

    // A complete client KM2 must be available. Consume only its bytes so a
    // pipelined PUSH_REQUEST stays buffered. Renegotiation keeps the data cipher.
    std::optional<std::vector<uint8_t>> server_km2(uint16_t mtu, bool ipv6_carrier,
                                                   DataCipherKind session_cipher);
    std::shared_ptr<DataChannelCipher> derive_cipher(
        DataCipherKind kind, const SessionId& client_sid, const SessionId& server_sid) const;
};

class CarrierIo;

// Only the session reader emits control frames. Both session IDs and the
// borrowed carrier must outlive the writer, including during a soft reset.
struct ControlWriter {
    using Time = std::chrono::steady_clock::time_point;
    CarrierIo& carrier;
    const SessionId& server_sid;
    const SessionId& client_sid;

    bool send_ack_packet(uint8_t kid, const std::vector<uint32_t>& acks);
    bool flush_ctrl_tx(ControlChannel& ch, Time now);
    bool retransmit_ctrl_tx(ControlChannel& ch, Time now);
    bool flush_wbio(ControlChannel& ch, Time now, uint32_t* last_mid_out = nullptr);
    bool ssl_write_and_flush(ControlChannel& ch, const uint8_t* plain, size_t len,
                             Time now, uint32_t* last_mid_out = nullptr);
};

// The inbound owns the returned context until every session worker joins.
// A failed load leaves any existing context untouched.
SSL_CTX* make_server_context(const OpenVpnServerConfig& config);

}  // namespace kerlico::openvpn
