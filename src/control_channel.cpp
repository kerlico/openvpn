#include "control_channel.hpp"
#include "carrier_io.hpp"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <climits>
#include <cstring>
#include <string_view>

namespace kerlico::openvpn {

#ifdef KERLICO_OPENVPN_TEST_QUEUE
void prepare_test_queue(const SessionId& client, ReliableControlSender& queue);
#endif

namespace {

constexpr size_t kControlFragmentSize = 1000;

bool write_km2_string(std::vector<uint8_t>& out, const std::string& text) {
    if (text.size() >= UINT16_MAX || text.find('\0') != std::string::npos) {
        return false;
    }
    uint16_t len_with_nul = static_cast<uint16_t>(text.size() + 1);
    out.push_back(static_cast<uint8_t>((len_with_nul >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(len_with_nul & 0xFFu));
    out.insert(out.end(), text.begin(), text.end());
    out.push_back(0);
    return true;
}

bool is_valid_auth_token(std::string_view token) noexcept {
    if (token.empty() || token.size() > 32) return false;
    for (unsigned char c : token) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                        c == '.' || c == '[' || c == ']';
        if (!ok) return false;
    }
    return true;
}

NegotiatedParams negotiate_km2(const ClientKm2Parsed& km2) {
    NegotiatedParams res;
    uint32_t iv_proto = 0;
    std::vector<std::string> iv_ciphers;

    size_t pos = 0;
    while (pos < km2.peer_info.size()) {
        size_t eol = km2.peer_info.find('\n', pos);
        std::string line = (eol == std::string::npos)
                               ? km2.peer_info.substr(pos)
                               : km2.peer_info.substr(pos, eol - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("IV_PROTO=", 0) == 0) {
            try {
                iv_proto = static_cast<uint32_t>(std::stoul(line.substr(9)));
            } catch (...) {
                iv_proto = 0;
            }
        } else if (line.rfind("IV_CIPHERS=", 0) == 0) {
            std::string list = line.substr(11);
            size_t cpos = 0;
            while (cpos <= list.size()) {
                size_t col = list.find(':', cpos);
                std::string item = (col == std::string::npos)
                                       ? list.substr(cpos)
                                       : list.substr(cpos, col - cpos);
                if (!item.empty()) iv_ciphers.push_back(item);
                if (col == std::string::npos) break;
                cpos = col + 1;
            }
        }
        if (eol == std::string::npos) break;
        pos = eol + 1;
    }

    // Parse options tokens ("cipher X", "auth Y").
    std::string opt_cipher;
    size_t opos = 0;
    while (opos <= km2.options.size()) {
        size_t comma = km2.options.find(',', opos);
        std::string tok = (comma == std::string::npos)
                              ? km2.options.substr(opos)
                              : km2.options.substr(opos, comma - opos);
        if (tok.rfind("cipher ", 0) == 0) {
            opt_cipher = tok.substr(7);
        } else if (tok.rfind("auth ", 0) == 0) {
            std::string_view candidate(tok.data() + 5, tok.size() - 5);
            if (is_valid_auth_token(candidate)) {
                res.client_auth.assign(candidate.data(), candidate.size());
            } else {
                res.client_auth = "SHA1";
            }
        }
        if (comma == std::string::npos) break;
        opos = comma + 1;
    }

    auto has_cipher = [&](const char* name) {
        for (const auto& c : iv_ciphers) {
            if (c == name) return true;
        }
        return false;
    };

    if (!iv_ciphers.empty()) {
        if (has_cipher("AES-256-GCM")) {
            res.cipher = DataCipherKind::Aes256Gcm;
        } else if (has_cipher("AES-128-GCM")) {
            res.cipher = DataCipherKind::Aes128Gcm;
        } else if (has_cipher("CHACHA20-POLY1305")) {
            res.cipher = DataCipherKind::ChaCha20Poly1305;
        }
    } else if (opt_cipher == "AES-128-GCM") {
        res.cipher = DataCipherKind::Aes128Gcm;
    } else if (opt_cipher == "CHACHA20-POLY1305") {
        res.cipher = DataCipherKind::ChaCha20Poly1305;
    } else {
        res.cipher = DataCipherKind::Aes256Gcm;
    }

    // Bit 3 (8) = IV_PROTO_TLS_KEY_EXPORT (OpenVPN 2.5/2.6 RFC 5705 exporter).
    res.use_ekm = ((iv_proto & 8u) != 0);
    return res;
}

}  // namespace

ControlChannel::~ControlChannel() {
    client_km2.cleanse();
    OPENSSL_cleanse(server_random1.data(), server_random1.size());
    OPENSSL_cleanse(server_random2.data(), server_random2.size());
    if (ssl) {
        SSL_free(ssl);
        ssl = nullptr;
    }
    ERR_clear_error();
}

bool ControlChannel::init_ssl(SSL_CTX* ctx) {
    ssl = SSL_new(ctx);
    if (!ssl) return false;
    rbio = BIO_new(BIO_s_mem());
    wbio = BIO_new(BIO_s_mem());
    if (!rbio || !wbio) {
        if (rbio) BIO_free(rbio);
        if (wbio) BIO_free(wbio);
        SSL_free(ssl);
        ssl = nullptr;
        rbio = nullptr;
        wbio = nullptr;
        return false;
    }
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_accept_state(ssl);
    return true;
}

std::optional<std::vector<uint8_t>> ControlChannel::server_km2(
    uint16_t mtu, bool ipv6_carrier, DataCipherKind session_cipher) {
    ctrl_plain.erase(
        ctrl_plain.begin(),
        ctrl_plain.begin() + static_cast<ptrdiff_t>(client_km2.consumed));
    negotiated = negotiate_km2(client_km2);
    if (!client_km2.password.empty()) {
        OPENSSL_cleanse(client_km2.password.data(), client_km2.password.size());
        std::string().swap(client_km2.password);
    }

    if (RAND_bytes(server_random1.data(), server_random1.size()) != 1 ||
        RAND_bytes(server_random2.data(), server_random2.size()) != 1) {
        return std::nullopt;
    }

    DataCipherKind active_cipher =
        is_reneg ? session_cipher : negotiated.cipher;
    std::string proto_name = ipv6_carrier ? "TCPv6_SERVER" : "TCPv4_SERVER";
    std::string c_name = cipher_name(active_cipher);
    std::string keysize_str =
        (active_cipher == DataCipherKind::Aes128Gcm) ? "128" : "256";
    std::string srv_opts =
        "V4,dev-type tun,link-mtu 1549,tun-mtu " +
        std::to_string(mtu) + ",proto " + proto_name +
        ",cipher " + c_name + ",auth " + negotiated.client_auth +
        ",keysize " + keysize_str + ",key-method 2,tls-server";

    std::vector<uint8_t> srv_km2;
    srv_km2.reserve(256);
    srv_km2.insert(srv_km2.end(), {0, 0, 0, 0, 2});
    srv_km2.insert(srv_km2.end(),
                   server_random1.begin(), server_random1.end());
    srv_km2.insert(srv_km2.end(),
                   server_random2.begin(), server_random2.end());
    if (!write_km2_string(srv_km2, srv_opts)) return std::nullopt;
    srv_km2.insert(srv_km2.end(), {0, 0, 0, 0});  // empty user & pass
    if (!write_km2_string(
            srv_km2,
            "IV_PROTO=10\nIV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n")) {
        return std::nullopt;
    }
    return srv_km2;
}

std::shared_ptr<DataChannelCipher> ControlChannel::derive_cipher(
    DataCipherKind kind, const SessionId& client_sid, const SessionId& server_sid) const {
    std::array<uint8_t, 256> key_material{};
    if (negotiated.use_ekm) {
        static const char* kEkmLabel = "EXPORTER-OpenVPN-datakeys";
        if (SSL_export_keying_material(ssl, key_material.data(), key_material.size(),
                                       kEkmLabel, std::strlen(kEkmLabel),
                                       nullptr, 0, 0) != 1) {
            return nullptr;
        }
    } else {
        key_material = derive_keys_openvpn_prf(
            client_km2.pre_master,
            client_km2.random1, server_random1,
            client_km2.random2, server_random2,
            client_sid, server_sid);
    }
    auto cipher = std::make_shared<DataChannelCipher>();
    bool ok = cipher->init(kind, key_material, /*is_server=*/true, key_id, 0);
    OPENSSL_cleanse(key_material.data(), key_material.size());
    if (!ok) return nullptr;
    return cipher;
}

bool ControlWriter::send_ack_packet(uint8_t kid, const std::vector<uint32_t>& acks) {
    WireControlPacket pkt;
    pkt.opcode = AckV1;
    pkt.key_id = kid & kKeyIdMask;
    pkt.local_sid = server_sid;
    pkt.acks = acks;
    if (!acks.empty()) pkt.ack_remote_sid = client_sid;
    auto body = pkt.marshal();
    return carrier.send_raw_frame(body.data(), body.size());
}

bool ControlWriter::flush_ctrl_tx(ControlChannel& ch, Time now) {
    std::vector<std::vector<uint8_t>> frames;
    ch.tx_queue.collect_to_send(now, server_sid, client_sid, frames);
    for (const auto& f : frames) {
        if (!carrier.send_raw_frame(f.data(), f.size())) return false;
    }
    return true;
}

bool ControlWriter::retransmit_ctrl_tx(ControlChannel& ch, Time now) {
    std::vector<std::vector<uint8_t>> frames;
    ch.tx_queue.collect_retransmits(now, server_sid, client_sid, frames);
    for (const auto& f : frames) {
        if (!carrier.send_raw_frame(f.data(), f.size())) return false;
    }
    return true;
}

bool ControlWriter::flush_wbio(ControlChannel& ch, Time now,
                               uint32_t* last_mid_out) {
    uint8_t tmp[kControlFragmentSize];
    for (;;) {
        int n = BIO_read(ch.wbio, tmp, sizeof(tmp));
        if (n <= 0) break;
#ifdef KERLICO_OPENVPN_TEST_QUEUE
        prepare_test_queue(client_sid, ch.tx_queue);
#endif
        auto mid = ch.tx_queue.enqueue(ControlV1, {}, tmp,
                                       static_cast<size_t>(n));
        if (!mid.has_value()) return false;
        if (last_mid_out != nullptr) *last_mid_out = *mid;
    }
    return flush_ctrl_tx(ch, now);
}

bool ControlWriter::ssl_write_and_flush(ControlChannel& ch,
                                        const uint8_t* plain, size_t len, Time now,
                                        uint32_t* last_mid_out) {
    size_t off = 0;
    while (off < len) {
        int w = SSL_write(ch.ssl, plain + off, static_cast<int>(len - off));
        if (w <= 0) return false;
        off += static_cast<size_t>(w);
    }
    return flush_wbio(ch, now, last_mid_out);
}

SSL_CTX* make_server_context(const OpenVpnServerConfig& config) {
    constexpr size_t kMaxPemSize = static_cast<size_t>(INT_MAX);
    if (config.ca_pem.empty() || config.cert_pem.empty() || config.key_pem.empty() ||
        config.ca_pem.size() > kMaxPemSize || config.cert_pem.size() > kMaxPemSize ||
        config.key_pem.size() > kMaxPemSize) {
        return nullptr;
    }
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return nullptr;

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    {
        BIO* ca_bio = BIO_new_mem_buf(config.ca_pem.data(),
                                      static_cast<int>(config.ca_pem.size()));
        if (!ca_bio) {
            SSL_CTX_free(ctx);
            return nullptr;
        }
        X509_STORE* store = SSL_CTX_get_cert_store(ctx);
        int ca_count = 0;
        ERR_clear_error();
        while (X509* ca = PEM_read_bio_X509(ca_bio, nullptr, nullptr, nullptr)) {
            if (X509_STORE_add_cert(store, ca) == 1) {
                SSL_CTX_add_client_CA(ctx, ca);
                ++ca_count;
            } else {
                const uint32_t store_err = ERR_peek_last_error();
                ERR_clear_error();
                if (ERR_GET_REASON(store_err) != X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                    X509_free(ca);
                    BIO_free(ca_bio);
                    SSL_CTX_free(ctx);
                    return nullptr;
                }
            }
            X509_free(ca);
        }
        const uint32_t ca_err = ERR_peek_last_error();
        const bool ca_eof =
            (ca_err == 0) ||
            (ERR_GET_LIB(ca_err) == ERR_LIB_PEM &&
             ERR_GET_REASON(ca_err) == PEM_R_NO_START_LINE);
        BIO_free(ca_bio);
        ERR_clear_error();
        if (!ca_eof || ca_count == 0) {
            SSL_CTX_free(ctx);
            return nullptr;
        }
    }

    // SSL_CTX_add_extra_chain_cert takes ownership only on success.
    {
        BIO* cert_bio = BIO_new_mem_buf(config.cert_pem.data(),
                                        static_cast<int>(config.cert_pem.size()));
        if (!cert_bio) {
            SSL_CTX_free(ctx);
            return nullptr;
        }
        ERR_clear_error();
        X509* leaf = PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr);
        if (!leaf || SSL_CTX_use_certificate(ctx, leaf) != 1) {
            if (leaf) X509_free(leaf);
            BIO_free(cert_bio);
            ERR_clear_error();
            SSL_CTX_free(ctx);
            return nullptr;
        }
        X509_free(leaf);
        ERR_clear_error();
        while (X509* extra = PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr)) {
            if (SSL_CTX_add_extra_chain_cert(ctx, extra) != 1) {
                X509_free(extra);
                BIO_free(cert_bio);
                ERR_clear_error();
                SSL_CTX_free(ctx);
                return nullptr;
            }
        }
        const uint32_t chain_err = ERR_peek_last_error();
        const bool chain_eof =
            (chain_err == 0) ||
            (ERR_GET_LIB(chain_err) == ERR_LIB_PEM &&
             ERR_GET_REASON(chain_err) == PEM_R_NO_START_LINE);
        BIO_free(cert_bio);
        ERR_clear_error();
        if (!chain_eof) {
            SSL_CTX_free(ctx);
            return nullptr;
        }
    }

    // Keep key material and parser diagnostics out of module errors.
    {
        BIO* key_bio = BIO_new_mem_buf(config.key_pem.data(),
                                       static_cast<int>(config.key_pem.size()));
        if (!key_bio) {
            SSL_CTX_free(ctx);
            return nullptr;
        }
        auto no_password_cb = +[](char*, int, int, void*) -> int { return -1; };
        ERR_clear_error();
        EVP_PKEY* pkey = PEM_read_bio_PrivateKey(key_bio, nullptr, no_password_cb, nullptr);
        BIO_free(key_bio);
        if (!pkey || SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
            if (pkey) EVP_PKEY_free(pkey);
            ERR_clear_error();
            SSL_CTX_free(ctx);
            return nullptr;
        }
        EVP_PKEY_free(pkey);
        if (SSL_CTX_check_private_key(ctx) != 1) {
            ERR_clear_error();
            SSL_CTX_free(ctx);
            return nullptr;
        }
        ERR_clear_error();
    }

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    return ctx;
}

}  // namespace kerlico::openvpn
