#include "openvpn.hpp"
#include "carrier_io.hpp"
#include "control_channel.hpp"
#include "session_admission.hpp"
#include "ip_stack.hpp"
#include "tunnel_subnet.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/listener.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <set>
#include <sys/socket.h>
#include <sys/uio.h>
#include <system_error>
#include <thread>
#include <unistd.h>

namespace kerlico {

namespace {

constexpr uint32_t kControlWindowSize = 64;
constexpr size_t kMaxControlPlaintext = 32 * 1024;
constexpr int kTickMs = 25;
constexpr int kHandshakeTimeoutSec = 25;
constexpr int kKeepaliveIntervalSec = 10;
constexpr int kIdleTimeoutSec = 60;
constexpr int kLameDuckTimeoutSec = 60;
constexpr size_t kMaxAuthedSessions = 512;
constexpr size_t kMaxSessionsPerUser = 4;
constexpr size_t kMaxLiveWorkers = 768;
constexpr uint32_t kMaxSoftResetViolations = 3;
constexpr uint32_t kMaxDupSoftResetAcks = 8;

void set_nosigpipe_tcp(int fd) {
    kerlico::tune_tcp_socket(fd);
}

struct CompactWorkerReaper {
    struct Entry {
        CompactThread thread;
        std::atomic<bool> done{false};
    };
    std::mutex mutex;
    bool shutdown{false};
    std::vector<std::shared_ptr<Entry>> workers;

    ~CompactWorkerReaper() { join_all(); }

    void begin_shutdown() {
        std::lock_guard<std::mutex> lock(mutex);
        shutdown = true;
    }

    bool spawn(std::function<void()> fn) {
        std::vector<std::shared_ptr<Entry>> finished;
        auto entry = std::make_shared<Entry>();
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (shutdown) return false;
            for (auto it = workers.begin(); it != workers.end();) {
                if ((*it)->done.load(std::memory_order_acquire)) {
                    finished.push_back(std::move(*it));
                    it = workers.erase(it);
                } else {
                    ++it;
                }
            }
            try {
                entry->thread = CompactThread([entry, fn = std::move(fn)]() mutable {
                    fn();
                    entry->done.store(true, std::memory_order_release);
                });
            } catch (...) {
                return false;
            }
            workers.push_back(entry);
        }
        for (auto& w : finished) {
            if (w->thread.joinable()) w->thread.join();
        }
        return true;
    }

    void reap_finished() {
        std::vector<std::shared_ptr<Entry>> finished;
        {
            std::lock_guard<std::mutex> lock(mutex);
            for (auto it = workers.begin(); it != workers.end();) {
                if ((*it)->done.load(std::memory_order_acquire)) {
                    finished.push_back(std::move(*it));
                    it = workers.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (auto& w : finished) {
            if (w->thread.joinable()) w->thread.join();
        }
    }

    void join_all() {
        std::vector<std::shared_ptr<Entry>> all;
        {
            std::lock_guard<std::mutex> lock(mutex);
            shutdown = true;
            all.swap(workers);
        }
        for (auto& w : all) {
            if (w->thread.joinable()) w->thread.join();
        }
    }
};

bool spawn_worker(CompactWorkerReaper& reaper, std::function<void()> task) {
    try {
        return reaper.spawn(std::move(task));
    } catch (const std::system_error&) {
        return false;
    }
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool is_hex_64(const std::string& s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

std::string x509_sha256_hex(X509* cert) {
    if (!cert) return {};
    uint8_t* der = nullptr;
    int der_len = i2d_X509(cert, &der);
    if (der_len <= 0 || !der) return {};
    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256(der, static_cast<size_t>(der_len), digest);
    OPENSSL_free(der);

    static const char* kHex = "0123456789abcdef";
    std::string hex;
    hex.reserve(64);
    for (uint8_t b : digest) {
        hex.push_back(kHex[(b >> 4) & 0x0F]);
        hex.push_back(kHex[b & 0x0F]);
    }
    return hex;
}

using openvpn::ActiveSessionHandle;
using openvpn::ControlChannel;
using openvpn::SubnetV4;
using openvpn::SubnetV6;

}  // namespace

struct OpenVpnInbound::Impl {
    struct RegisteredUser {
        std::string email;
        std::string common_name;
        std::string fp_hex;  // lowercase 64-hex if common_name is 64-hex
        std::atomic<bool> revoked{false};
        std::atomic<uint64_t> generation{1};
    };

    std::string tag_;
    Outbound& outbound_;
    Stats& stats_;

    SSL_CTX* ssl_ctx_{nullptr};
    SubnetV4 subnet_{};
    std::optional<SubnetV6> subnet_v6_;
    uint16_t mtu_{1400};
    bool ipv6_carrier_{false};
    uint32_t soft_reset_tx_id_threshold_{0xF0000000u};
    uint32_t max_tx_packet_id_{UINT32_MAX - 1u};
    int min_soft_reset_interval_ms_{5000};

    StopPipe listener_stop_;
    int listen_fd_{-1};
    uint16_t bound_port_{0};
    std::atomic<bool> stopping_{false};
    CompactThread accept_thread_;

    // Serializes user indexes, address leases, admission queues and session
    // counts. Copy handles out before signaling or joining any worker.
    std::mutex accounts_mutex_;
    std::map<std::string, std::shared_ptr<RegisteredUser>> users_by_email_;
    FlatHashMap<std::string, std::shared_ptr<RegisteredUser>> users_by_cn_;
    FlatHashMap<std::string, std::shared_ptr<RegisteredUser>> users_by_fp_;
    std::array<uint64_t, 4> leased_v4_24_{};
    std::set<uint32_t> leased_ips_;
    std::map<uint64_t, std::shared_ptr<ActiveSessionHandle>> sessions_;
    openvpn::PendingSessions pending_;
    size_t authed_session_count_{0};
    std::map<std::string, size_t> authed_count_by_email_;
    std::map<std::string, uint64_t> active_session_by_email_;
    uint64_t next_session_id_{1};

    std::atomic<size_t> active_worker_count_{0};
    CompactWorkerReaper session_reaper_;

    Impl(std::string tag, Outbound& outbound, Stats& stats)
        : tag_(std::move(tag)), outbound_(outbound), stats_(stats) {}

    ~Impl() {
        stop();
    }

    void stop() {
        stopping_.store(true);
        session_reaper_.begin_shutdown();
        listener_stop_.signal();
        if (accept_thread_.joinable()) accept_thread_.join();
        if (listen_fd_ >= 0) ::close(listen_fd_);
        std::vector<std::shared_ptr<ActiveSessionHandle>> to_stop;
        {
            std::lock_guard<std::mutex> lock(accounts_mutex_);
            for (auto& [sid, h] : sessions_) {
                (void)sid;
                to_stop.push_back(h);
            }
        }
        for (auto& h : to_stop) {
            h->signal_stop();
        }
        session_reaper_.join_all();
        if (ssl_ctx_) {
            SSL_CTX_free(ssl_ctx_);
            ssl_ctx_ = nullptr;
        }
    }

    bool init_ssl_ctx(const OpenVpnServerConfig& config) {
        auto* next = openvpn::make_server_context(config);
        if (!next) return false;
        if (ssl_ctx_) SSL_CTX_free(ssl_ctx_);
        ssl_ctx_ = next;
        return true;
    }

    bool listen(const std::string& address, uint16_t port,
                const OpenVpnServerConfig& config) {
        if (listen_fd_ >= 0 || config.mtu < 576 || config.mtu > 9000) return false;
        if (config.max_tx_packet_id == 0 || config.max_tx_packet_id >= UINT32_MAX ||
            config.soft_reset_tx_id_threshold == 0 ||
            config.soft_reset_tx_id_threshold > config.max_tx_packet_id ||
            config.min_soft_reset_interval_ms < 0) {
            return false;
        }

        auto parsed_sub = SubnetV4::parse(config.subnet_v4);
        if (!parsed_sub.has_value()) return false;
        subnet_ = *parsed_sub;

        if (!config.subnet_v6.empty()) {
            auto parsed_v6 = SubnetV6::parse(config.subnet_v6);
            if (!parsed_v6.has_value()) return false;
            subnet_v6_ = *parsed_v6;
        } else {
            subnet_v6_.reset();
        }
        mtu_ = config.mtu;
        soft_reset_tx_id_threshold_ = config.soft_reset_tx_id_threshold;
        max_tx_packet_id_ = config.max_tx_packet_id;
        min_soft_reset_interval_ms_ = config.min_soft_reset_interval_ms;

        if (!init_ssl_ctx(config)) return false;

        sockaddr_storage bind_ss{};
        socklen_t bind_len = 0;
        int family = 0;
        in_addr v4{};
        in6_addr v6{};
        if (::inet_pton(AF_INET, address.c_str(), &v4) == 1) {
            family = AF_INET;
            ipv6_carrier_ = false;
            auto* sin = reinterpret_cast<sockaddr_in*>(&bind_ss);
            sin->sin_family = AF_INET;
            sin->sin_addr = v4;
            sin->sin_port = htons(port);
            bind_len = sizeof(sockaddr_in);
        } else if (::inet_pton(AF_INET6, address.c_str(), &v6) == 1) {
            family = AF_INET6;
            ipv6_carrier_ = true;
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&bind_ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_addr = v6;
            sin6->sin6_port = htons(port);
            bind_len = sizeof(sockaddr_in6);
        } else {
            return false;
        }

        int fd = ::socket(family, SOCK_STREAM, 0);
        if (fd < 0) return false;
        set_nosigpipe_tcp(fd);

        int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (family == AF_INET6) {
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) != 0) {
                ::close(fd);
                return false;
            }
        }

        if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_ss), bind_len) != 0 ||
            ::listen(fd, 64) != 0 || !prepare_listener(fd) || !listener_stop_.open()) {
            ::close(fd);
            return false;
        }

        sockaddr_storage actual_ss{};
        socklen_t actual_len = sizeof(actual_ss);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&actual_ss), &actual_len) == 0) {
            if (actual_ss.ss_family == AF_INET) {
                bound_port_ = ntohs(reinterpret_cast<sockaddr_in*>(&actual_ss)->sin_port);
            } else if (actual_ss.ss_family == AF_INET6) {
                bound_port_ = ntohs(reinterpret_cast<sockaddr_in6*>(&actual_ss)->sin6_port);
            }
        }

        listen_fd_ = fd;
        try {
            accept_thread_ = CompactThread([this]() { accept_loop(); });
        } catch (const std::system_error&) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            bound_port_ = 0;
            listener_stop_.reset();
            return false;
        }
        return true;
    }

    bool add_user(const OpenVpnAccount& account) {
        if (account.email.empty() || account.common_name.empty() ||
            account.common_name.size() > openvpn::kMaxCommonNameBytes ||
            account.common_name.find('\0') != std::string::npos) {
            return false;
        }
        const bool hex64 = is_hex_64(account.common_name);
        std::string lower_fp = hex64 ? to_lower_ascii(account.common_name) : std::string{};

        std::lock_guard<std::mutex> lock(accounts_mutex_);
        if (users_by_email_.find(account.email) != users_by_email_.end()) return false;
        if (users_by_cn_.find(account.common_name) != nullptr) return false;
        if (hex64 && users_by_fp_.find(lower_fp) != nullptr) return false;

        auto user = std::make_shared<RegisteredUser>();
        user->email = account.email;
        user->common_name = account.common_name;
        user->fp_hex = std::move(lower_fp);
        users_by_cn_.insert_or_assign(user->common_name, user);
        if (hex64) {
            users_by_fp_.insert_or_assign(user->fp_hex, user);
        }
        users_by_email_[user->email] = std::move(user);
        return true;
    }

    bool remove_user(const std::string& email) {
        std::vector<std::shared_ptr<ActiveSessionHandle>> to_stop;
        {
            std::lock_guard<std::mutex> lock(accounts_mutex_);
            auto it = users_by_email_.find(email);
            if (it == users_by_email_.end()) return false;
            it->second->revoked.store(true, std::memory_order_release);
            users_by_cn_.erase(it->second->common_name);
            if (!it->second->fp_hex.empty()) {
                users_by_fp_.erase(it->second->fp_hex);
            }
            users_by_email_.erase(it);

            auto sit = active_session_by_email_.find(email);
            if (sit != active_session_by_email_.end()) {
                auto hit = sessions_.find(sit->second);
                if (hit != sessions_.end()) {
                    to_stop.push_back(hit->second);
                }
                active_session_by_email_.erase(sit);
            }
            for (auto& [sid, h] : sessions_) {
                (void)sid;
                if (h->is_authenticated && h->authed_user_email == email) {
                    to_stop.push_back(h);
                }
            }
        }
        for (auto& h : to_stop) {
            h->signal_stop();
        }
        return true;
    }

    std::shared_ptr<RegisteredUser> find_authorized_user(const std::string& cn,
                                                         const std::string& sha256_hex) {
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        if (!sha256_hex.empty()) {
            if (auto* found = users_by_fp_.find(sha256_hex)) {
                if (!(*found)->revoked.load(std::memory_order_acquire)) return *found;
            }
        }
        if (!cn.empty()) {
            if (auto* found = users_by_cn_.find(cn)) {
                if (!(*found)->revoked.load(std::memory_order_acquire)) return *found;
            }
        }
        return nullptr;
    }

    std::optional<uint32_t> allocate_client_ip_locked() {
        if (subnet_.netmask == 0xFFFFFF00u) {
            for (uint32_t host = 2; host < 255; ++host) {
                uint64_t& word = leased_v4_24_[host >> 6];
                const uint64_t bit = 1ULL << (host & 63u);
                if ((word & bit) == 0) {
                    word |= bit;
                    return subnet_.network + host;
                }
            }
            return std::nullopt;
        }
        for (uint32_t candidate = subnet_.network + 2; candidate < subnet_.broadcast; ++candidate) {
            if (leased_ips_.find(candidate) == leased_ips_.end()) {
                leased_ips_.insert(candidate);
                return candidate;
            }
        }
        return std::nullopt;
    }

    void release_client_ip(uint32_t ip_u32) {
        if (ip_u32 == 0) return;
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        if (subnet_.netmask == 0xFFFFFF00u) {
            const uint32_t host = ip_u32 - subnet_.network;
            if (host < 256) {
                leased_v4_24_[host >> 6] &= ~(1ULL << (host & 63u));
            }
            return;
        }
        leased_ips_.erase(ip_u32);
    }

    bool promote_session_authenticated(const std::shared_ptr<ActiveSessionHandle>& handle,
                                       const std::string& email) {
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        if (stopping_.load(std::memory_order_relaxed) ||
            handle->stop.load(std::memory_order_acquire)) {
            return false;
        }
        if (handle->is_authenticated) return true;
        if (authed_session_count_ >= kMaxAuthedSessions) return false;
        size_t& user_cnt = authed_count_by_email_[email];
        if (user_cnt >= kMaxSessionsPerUser) return false;
        pending_.detach(handle);
        handle->is_authenticated = true;
        handle->authed_user_email = email;
        ++authed_session_count_;
        ++user_cnt;
        return true;
    }

    void cleanup_session_handle(const std::shared_ptr<ActiveSessionHandle>& handle,
                                uint32_t leased_ip) {
        release_client_ip(leased_ip);
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        pending_.detach(handle);
        if (handle->is_authenticated) {
            if (authed_session_count_ > 0) --authed_session_count_;
            auto uit = authed_count_by_email_.find(handle->authed_user_email);
            if (uit != authed_count_by_email_.end()) {
                if (uit->second <= 1) {
                    authed_count_by_email_.erase(uit);
                } else {
                    --uit->second;
                }
            }
            auto ait = active_session_by_email_.find(handle->authed_user_email);
            if (ait != active_session_by_email_.end() && ait->second == handle->session_id) {
                active_session_by_email_.erase(ait);
            }
            handle->is_authenticated = false;
        }
        sessions_.erase(handle->session_id);
    }

    void accept_loop() {
        while (!stopping_.load(std::memory_order_relaxed)) {
            sockaddr_storage peer_ss{};
            socklen_t peer_len = sizeof(peer_ss);
            int cfd = accept_client(listen_fd_, listener_stop_,
                                    reinterpret_cast<sockaddr*>(&peer_ss), &peer_len);
            if (cfd < 0) break;

            if (active_worker_count_.load(std::memory_order_acquire) >= openvpn::kMaxPreAuthSessions) {
                session_reaper_.reap_finished();
                if (active_worker_count_.load(std::memory_order_acquire) >= kMaxLiveWorkers) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    session_reaper_.reap_finished();
                    if (active_worker_count_.load(std::memory_order_acquire) >= kMaxLiveWorkers) {
                        ::close(cfd);
                        continue;
                    }
                }
            }

            auto handle = std::make_shared<ActiveSessionHandle>(cfd, peer_ss);

            std::vector<std::shared_ptr<ActiveSessionHandle>> evicted;
            {
                std::lock_guard<std::mutex> lock(accounts_mutex_);
                if (stopping_.load(std::memory_order_relaxed)) break;

                handle->session_id = next_session_id_++;
                sessions_[handle->session_id] = handle;
                evicted = pending_.admit(handle);
            }
            for (auto& victim : evicted) {
                victim->signal_stop();
            }

            active_worker_count_.fetch_add(1, std::memory_order_acq_rel);
            bool spawned = spawn_worker(session_reaper_, [this, handle]() {
                handle_client_connection(handle);
                active_worker_count_.fetch_sub(1, std::memory_order_acq_rel);
            });
            if (!spawned) {
                active_worker_count_.fetch_sub(1, std::memory_order_acq_rel);
                cleanup_session_handle(handle, 0);
            }
        }
    }

    void handle_client_connection(const std::shared_ptr<ActiveSessionHandle>& handle) {
        int client_fd = handle->client_fd;
        uint32_t leased_ip = 0;
        if (!stopping_.load(std::memory_order_relaxed) &&
            !handle->stop.load(std::memory_order_acquire)) {
            set_nosigpipe_tcp(client_fd);
            int nodelay = 1;
            ::setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
            timeval wtv{5, 0};
            ::setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &wtv, sizeof(wtv));

            // Bound each blocking read by one timer interval. Only the fallback
            // poll path needs an extra wake pipe. Both paths support shutdown().
            const timeval slice{0, kTickMs * 1000};
            if (::setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &slice, sizeof(slice)) == 0 ||
                handle->wake.open()) {
                run_openvpn_session(client_fd, handle->session_id, handle, leased_ip);
            }
        }
        cleanup_session_handle(handle, leased_ip);
    }

    // The session joins every flow worker before pending_flow_reap expires.
    // A queued handoff rechecks the user generation after a concurrent login.
    void start_flow(CompactWorkerReaper& flow_reaper,
                    std::atomic<uint32_t>& pending_flow_reap,
                    const std::shared_ptr<ActiveSessionHandle>& handle,
                    const std::shared_ptr<RegisteredUser>& user, uint64_t user_gen,
                    Destination dest, std::shared_ptr<openvpn::stack::TunnelStream> stream) {
        if (handle->stop.load(std::memory_order_acquire) ||
            !user || user->revoked.load(std::memory_order_acquire) ||
            user->generation.load(std::memory_order_acquire) != user_gen) {
            stream->abort();
            return;
        }

        Outbound* ob = &outbound_;
        Stats* st = &stats_;
        std::string node_tag = tag_;
        std::string u_email = user->email;
        auto u_ref = user;
        uint64_t gen = user_gen;
        auto h_ref = handle;

        bool spawned = spawn_worker(flow_reaper,
            [&pending_flow_reap, ob, st, node_tag = std::move(node_tag),
             u_email = std::move(u_email), u_ref = std::move(u_ref),
             gen, h_ref = std::move(h_ref),
             dest = std::move(dest), stream]() mutable {
                if (!h_ref->stop.load(std::memory_order_acquire) &&
                    !u_ref->revoked.load(std::memory_order_acquire) &&
                    u_ref->generation.load(std::memory_order_acquire) == gen) {
                    Handoff flow{std::move(node_tag), std::move(u_email),
                                 std::move(dest), stream};
                    ob->dispatch_node(std::move(flow), *st);
                    if (!stream->is_adopted()) {
                        stream->finish_downlink();
                    }
                } else {
                    stream->abort();
                }
                pending_flow_reap.fetch_add(1, std::memory_order_release);
            });
        if (!spawned) {
            stream->abort();
        }
    }

    // Publish the lease and bump the generation together under accounts_mutex_.
    // Shutdown of the superseded connection runs outside the account lock.
    bool activate_lease(const std::shared_ptr<RegisteredUser>& user, uint64_t session_id,
                        uint64_t& user_gen, uint32_t& leased_ip_out,
                        openvpn::stack::IpAddr& client_ip_addr,
                        openvpn::stack::IpAddr& client_ipv6_addr) {
        std::shared_ptr<ActiveSessionHandle> superseded;
        {
            std::lock_guard<std::mutex> lock(accounts_mutex_);
            if (user->revoked.load(std::memory_order_acquire)) {
                return false;
            }
            auto ip_opt = allocate_client_ip_locked();
            if (!ip_opt.has_value()) {
                return false;
            }
            leased_ip_out = *ip_opt;
            client_ip_addr =
                openvpn::stack::IpAddr::from_v4_host_u32(leased_ip_out);
            if (subnet_v6_.has_value()) {
                uint32_t offset = leased_ip_out - subnet_.network;
                client_ipv6_addr = subnet_v6_->client_for_host_offset(offset);
            }
            user_gen =
                user->generation.fetch_add(1, std::memory_order_acq_rel) + 1;

            auto old_it = active_session_by_email_.find(user->email);
            if (old_it != active_session_by_email_.end() &&
                old_it->second != session_id) {
                auto hit = sessions_.find(old_it->second);
                if (hit != sessions_.end()) superseded = hit->second;
            }
            active_session_by_email_[user->email] = session_id;
        }
        if (superseded) superseded->signal_stop();
        return true;
    }

    void run_openvpn_session(int client_fd, uint64_t session_id,
                             const std::shared_ptr<ActiveSessionHandle>& handle,
                             uint32_t& leased_ip_out) {
        std::array<uint8_t, openvpn::kSessionIdSize> server_sid{};
        if (RAND_bytes(server_sid.data(), server_sid.size()) != 1) return;

        bool has_client_sid = false;
        std::array<uint8_t, openvpn::kSessionIdSize> client_sid{};

        auto active_ctrl = std::make_unique<ControlChannel>(0, /*is_reneg=*/false);
        if (!active_ctrl->init_ssl(ssl_ctx_)) return;
        std::unique_ptr<ControlChannel> reneg_ctrl;

        bool data_active = false;
        uint8_t current_data_key_id = 0;
        openvpn::DataCipherKind session_cipher_kind = openvpn::DataCipherKind::Aes256Gcm;

        std::shared_ptr<RegisteredUser> user;
        uint64_t user_gen = 0;
        openvpn::stack::IpAddr client_ip_addr{};
        openvpn::stack::IpAddr client_ipv6_addr{};
        openvpn::stack::IpAddr gateway_ip_addr =
            openvpn::stack::IpAddr::from_v4_host_u32(subnet_.gateway);
        openvpn::stack::IpAddr netmask_ip_addr =
            openvpn::stack::IpAddr::from_v4_host_u32(subnet_.netmask);

        std::atomic<bool> need_server_soft_reset{false};
        bool has_server_soft_reset = false;
        std::chrono::steady_clock::time_point last_server_soft_reset_at{};
        bool has_peer_soft_reset = false;
        std::chrono::steady_clock::time_point last_peer_soft_reset_at{};
        uint32_t soft_reset_violations = 0;
        uint32_t dup_soft_reset_count = 0;
        std::shared_ptr<openvpn::DataChannelCipher> primary_cipher;
        std::shared_ptr<openvpn::DataChannelCipher> lame_duck_cipher;
        std::chrono::steady_clock::time_point lame_duck_expires_at{};
        std::shared_ptr<openvpn::DataChannelCipher> pending_reneg_cipher;
        uint32_t pending_reneg_km2_mid = 0;
        bool has_pending_reneg_km2_mid = false;

        auto last_rx_time = std::chrono::steady_clock::now();
        openvpn::CarrierIo carrier(client_fd, last_rx_time);
        auto handshake_deadline = last_rx_time + std::chrono::seconds(kHandshakeTimeoutSec);

        openvpn::ControlWriter control{carrier, server_sid, client_sid};

        auto fail_tx_closed_locked = [&]() {
            carrier.fail_locked();
            handle->signal_stop();
        };

        auto note_tx_ids_used_locked = [&]() {
            if (primary_cipher &&
                primary_cipher->tx_packet_id() >= soft_reset_tx_id_threshold_) {
                need_server_soft_reset.store(true, std::memory_order_relaxed);
            }
        };

        auto promote_data_cipher = [&](std::shared_ptr<openvpn::DataChannelCipher> next_cipher,
                                       std::chrono::steady_clock::time_point now) {
            std::lock_guard<std::mutex> lock(carrier.carrier_tx_mutex);
            if (primary_cipher) {
                lame_duck_cipher = std::move(primary_cipher);
                lame_duck_expires_at = now + std::chrono::seconds(kLameDuckTimeoutSec);
            }
            primary_cipher = std::move(next_cipher);
            current_data_key_id = primary_cipher->key_id();
            need_server_soft_reset.store(
                primary_cipher->tx_packet_id() >= soft_reset_tx_id_threshold_,
                std::memory_order_relaxed);
            pending_reneg_cipher.reset();
            has_pending_reneg_km2_mid = false;
        };

        auto maybe_promote_pending_cipher = [&](std::chrono::steady_clock::time_point now) {
            if (pending_reneg_cipher && has_pending_reneg_km2_mid && active_ctrl &&
                active_ctrl->tx_queue.is_sent(pending_reneg_km2_mid)) {
                promote_data_cipher(std::move(pending_reneg_cipher), now);
            }
        };

        // Only the reader may append to this batch. Replies from the stack
        // reactor take the transmit lock and write immediately.
        static constexpr size_t kReplyBatchMaxPackets = 32;
        static constexpr size_t kReplyBatchMaxBytes = 32 * 1024;
        struct ReplyBatch {
            bool active{false};
            size_t bytes{0};
            SmallVec<std::vector<uint8_t>, kReplyBatchMaxPackets> pkts;
            std::array<uint8_t, openvpn::DataChannelCipher::kTcpPrefixSize>
                prefixes[kReplyBatchMaxPackets];
            iovec iovs[kReplyBatchMaxPackets * 2]{};
        };
        thread_local const void* t_rx_batch_owner = nullptr;
        ReplyBatch reply_batch;

        auto flush_reply_batch = [&](std::chrono::steady_clock::time_point now_tp) -> bool {
            if (reply_batch.pkts.empty()) return true;
            if (handle->stop.load(std::memory_order_acquire) ||
                (user && user->revoked.load(std::memory_order_acquire))) {
                reply_batch.pkts.clear();
                reply_batch.bytes = 0;
                return false;
            }
            bool ok = true;
            {
                std::lock_guard<std::mutex> lock(carrier.carrier_tx_mutex);
                if (carrier.failed_locked() || !primary_cipher) {
                    ok = false;
                } else {
                    const uint32_t count = static_cast<uint32_t>(reply_batch.pkts.size());
                    const uint32_t cur_id = primary_cipher->tx_packet_id();
                    uint32_t first_id = 0;
                    if (cur_id >= max_tx_packet_id_ ||
                        count > max_tx_packet_id_ - cur_id ||
                        !primary_cipher->reserve_tx_ids(count, first_id)) {
                        fail_tx_closed_locked();
                        ok = false;
                    } else {
                        note_tx_ids_used_locked();
                        size_t niov = 0;
                        for (uint32_t i = 0; i < count; ++i) {
                            auto& pkt = reply_batch.pkts[i];
                            uint8_t* pfx = reply_batch.prefixes[i].data();
                            if (!primary_cipher->seal_tcp_detached_at_id(
                                    first_id + i, pkt.data(), pkt.size(), pfx)) {
                                ok = false;
                                break;
                            }
                            reply_batch.iovs[niov].iov_base = pfx;
                            reply_batch.iovs[niov].iov_len =
                                openvpn::DataChannelCipher::kTcpPrefixSize;
                            ++niov;
                            if (!pkt.empty()) {
                                reply_batch.iovs[niov].iov_base = pkt.data();
                                reply_batch.iovs[niov].iov_len = pkt.size();
                                ++niov;
                            }
                        }
                        if (ok && niov > 0) {
                            ok = carrier.send_iovecs_locked(reply_batch.iovs, niov, now_tp);
                        }
                    }
                }
            }
            reply_batch.pkts.clear();
            reply_batch.bytes = 0;
            return ok;
        };

        CompactWorkerReaper flow_reaper;
        std::atomic<uint32_t> pending_flow_reap{0};

        // The stack outlives every key generation and closes before the flow workers join.
        openvpn::stack::UserSpaceStack stack(
            mtu_,
            [&](uint64_t /*peer_id*/, std::vector<uint8_t> ip_pkt) {
                if (handle->stop.load(std::memory_order_acquire) ||
                    (user && user->revoked.load(std::memory_order_acquire))) {
                    return;
                }
                if (ip_pkt.size() > openvpn::DataChannelCipher::kMaxDataPayloadSize) return;
                if (t_rx_batch_owner == &reply_batch && reply_batch.active) {
                    if (reply_batch.pkts.size() >= kReplyBatchMaxPackets ||
                        (!reply_batch.pkts.empty() &&
                         reply_batch.bytes + ip_pkt.size() > kReplyBatchMaxBytes)) {
                        if (!flush_reply_batch(std::chrono::steady_clock::now())) {
                            return;
                        }
                    }
                    reply_batch.bytes += ip_pkt.size();
                    reply_batch.pkts.push_back(std::move(ip_pkt));
                    return;
                }
                uint8_t prefix26[openvpn::DataChannelCipher::kTcpPrefixSize];
                iovec iovs[2]{};
                size_t niov = 1;
                std::lock_guard<std::mutex> lock(carrier.carrier_tx_mutex);
                if (carrier.failed_locked() || !primary_cipher) return;
                if (primary_cipher->tx_packet_id() >= max_tx_packet_id_ ||
                    !primary_cipher->seal_tcp_detached(ip_pkt.data(), ip_pkt.size(), prefix26)) {
                    fail_tx_closed_locked();
                    return;
                }
                note_tx_ids_used_locked();
                iovs[0].iov_base = prefix26;
                iovs[0].iov_len = sizeof(prefix26);
                if (!ip_pkt.empty()) {
                    iovs[1].iov_base = ip_pkt.data();
                    iovs[1].iov_len = ip_pkt.size();
                    niov = 2;
                }
                (void)carrier.send_iovecs_locked(iovs, niov, std::chrono::steady_clock::now());
            },
            [&](uint64_t /*peer_id*/, Destination dest,
                std::shared_ptr<openvpn::stack::TunnelStream> stream) {
                start_flow(flow_reaper, pending_flow_reap, handle, user, user_gen,
                           std::move(dest), std::move(stream));
            });

        // Only a completed soft reset replaces the active control channel.
        // The caller retains both channels until this callback returns.
        auto drive_control_channel = [&](ControlChannel& ch,
                                         std::chrono::steady_clock::time_point now,
                                         bool& reneg_completed) -> bool {
            if (ch.stage == ControlChannel::Stage::TlsHandshake) {
                int hs_rc = SSL_do_handshake(ch.ssl);
                if (!control.flush_wbio(ch, now)) return false;
                if (hs_rc == 1) {
                    if (SSL_get_verify_result(ch.ssl) != X509_V_OK) return false;
                    X509* peer_cert = SSL_get_peer_certificate(ch.ssl);
                    if (!peer_cert) return false;
                    auto cn_opt = openvpn::extract_x509_common_name(peer_cert);
                    std::string fp = x509_sha256_hex(peer_cert);
                    X509_free(peer_cert);
                    if (!cn_opt.has_value()) return false;

                    auto found = find_authorized_user(*cn_opt, fp);
                    if (!found) return false;
                    if (!ch.is_reneg) {
                        if (!promote_session_authenticated(handle, found->email)) {
                            return false;
                        }
                        user = found;
                        user_gen = user->generation.load(std::memory_order_acquire);
                    } else {
                        if (!user || found->email != user->email ||
                            user->revoked.load(std::memory_order_acquire)) {
                            return false;
                        }
                    }
                    ch.stage = ControlChannel::Stage::WaitClientKm2;
                } else {
                    int err = SSL_get_error(ch.ssl, hs_rc);
                    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                        return false;
                    }
                }
            }

            if (ch.stage != ControlChannel::Stage::TlsHandshake) {
                uint8_t pbuf[4096];
                for (;;) {
                    int rn = SSL_read(ch.ssl, pbuf, sizeof(pbuf));
                    if (!control.flush_wbio(ch, now)) return false;
                    if (rn > 0) {
                        if (ch.ctrl_plain.size() + static_cast<size_t>(rn) >
                            kMaxControlPlaintext) {
                            return false;
                        }
                        ch.ctrl_plain.insert(ch.ctrl_plain.end(), pbuf, pbuf + rn);
                    } else {
                        int err = SSL_get_error(ch.ssl, rn);
                        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                            return false;
                        }
                        break;
                    }
                }
            }

            if (ch.stage == ControlChannel::Stage::WaitClientKm2 && !ch.ctrl_plain.empty()) {
                int km_rc = openvpn::try_parse_client_km2(ch.ctrl_plain, ch.client_km2);
                if (km_rc < 0) return false;
                if (km_rc == 1) {
                    auto srv_km2 = ch.server_km2(mtu_, ipv6_carrier_, session_cipher_kind);
                    if (!srv_km2) return false;

                    uint32_t last_km2_mid = 0;
                    if (!control.ssl_write_and_flush(ch, srv_km2->data(), srv_km2->size(),
                                             now, &last_km2_mid)) {
                        return false;
                    }

                    if (!ch.is_reneg) {
                        ch.stage = ControlChannel::Stage::WaitPushRequest;
                    } else {
                        // A soft reset keeps the lease and inner flows. Do not send
                        // under the new key before its final KM2 fragment is on the wire.
                        auto next_cipher = ch.derive_cipher(
                            session_cipher_kind, client_sid, server_sid);
                        if (!next_cipher) return false;
                        if (ch.tx_queue.is_sent(last_km2_mid)) {
                            promote_data_cipher(std::move(next_cipher), now);
                        } else {
                            pending_reneg_cipher = std::move(next_cipher);
                            pending_reneg_km2_mid = last_km2_mid;
                            has_pending_reneg_km2_mid = true;
                        }
                        ch.stage = ControlChannel::Stage::Established;
                        if (ch.ctrl_plain.empty()) {
                            std::vector<uint8_t>().swap(ch.ctrl_plain);
                        }
                        carrier.release_control_buffer();
                        reneg_completed = true;
                        return true;
                    }
                }
            }

            if (ch.stage == ControlChannel::Stage::WaitPushRequest) {
                for (;;) {
                    auto nul_it = std::find(ch.ctrl_plain.begin(), ch.ctrl_plain.end(), 0);
                    if (nul_it == ch.ctrl_plain.end()) break;
                    std::string msg(ch.ctrl_plain.begin(), nul_it);
                    ch.ctrl_plain.erase(ch.ctrl_plain.begin(), nul_it + 1);

                    if (msg == "PUSH_REQUEST") {
                        if (!user || user->revoked.load(std::memory_order_acquire)) {
                            const char* auth_fail = "AUTH_FAILED";
                            (void)control.ssl_write_and_flush(
                                ch, reinterpret_cast<const uint8_t*>(auth_fail),
                                std::strlen(auth_fail) + 1, now);
                            return false;
                        }

                        if (!activate_lease(user, session_id, user_gen, leased_ip_out,
                                            client_ip_addr, client_ipv6_addr)) {
                            return false;
                        }

                        session_cipher_kind = ch.negotiated.cipher;
                        auto init_cipher = ch.derive_cipher(
                            session_cipher_kind, client_sid, server_sid);
                        if (!init_cipher) return false;
                        promote_data_cipher(std::move(init_cipher), now);

                        std::string push_reply =
                            "PUSH_REPLY,route-gateway " + gateway_ip_addr.to_string() +
                            ",topology subnet,ping 10,ping-restart 60,ifconfig " +
                            client_ip_addr.to_string() + " " + netmask_ip_addr.to_string();
                        if (subnet_v6_.has_value() && client_ipv6_addr.valid()) {
                            push_reply += ",ifconfig-ipv6 " + client_ipv6_addr.to_string() + "/" +
                                          std::to_string(subnet_v6_->cidr.prefix) + " " +
                                          subnet_v6_->gateway.to_string();
                        }
                        push_reply += ",peer-id 0,cipher " +
                                      std::string(openvpn::cipher_name(session_cipher_kind));
                        if (ch.negotiated.use_ekm) {
                            push_reply += ",key-derivation tls-ekm";
                        }
                        push_reply += ",tun-mtu " + std::to_string(mtu_) +
                                      ",socket-flags TCP_NODELAY";

                        if (!control.ssl_write_and_flush(
                                ch, reinterpret_cast<const uint8_t*>(push_reply.c_str()),
                                push_reply.size() + 1, now)) {
                            return false;
                        }
                        ch.stage = ControlChannel::Stage::Established;
                        if (ch.ctrl_plain.empty()) {
                            std::vector<uint8_t>().swap(ch.ctrl_plain);
                        }
                        carrier.release_control_buffer();
                        data_active = true;
                        break;
                    }
                }
            }

            if (ch.stage == ControlChannel::Stage::Established) {
                for (;;) {
                    auto nul_it = std::find(ch.ctrl_plain.begin(), ch.ctrl_plain.end(), 0);
                    if (nul_it == ch.ctrl_plain.end()) break;
                    std::string msg(ch.ctrl_plain.begin(), nul_it);
                    ch.ctrl_plain.erase(ch.ctrl_plain.begin(), nul_it + 1);
                    if (msg == "EXIT" || msg.rfind(" OCC_EXIT", 0) == 0) {
                        return false;
                    }
                }
            }
            return true;
        };

        auto maybe_initiate_server_soft_reset =
            [&](std::chrono::steady_clock::time_point now) -> bool {
            if (!data_active || reneg_ctrl || pending_reneg_cipher ||
                !need_server_soft_reset.load(std::memory_order_relaxed)) {
                return true;
            }
            if (has_server_soft_reset &&
                (now - last_server_soft_reset_at) <
                    std::chrono::milliseconds(min_soft_reset_interval_ms_)) {
                return true;
            }
            uint8_t cur_kid = 0;
            {
                std::lock_guard<std::mutex> lock(carrier.carrier_tx_mutex);
                if (!primary_cipher ||
                    primary_cipher->tx_packet_id() < soft_reset_tx_id_threshold_) {
                    need_server_soft_reset.store(false, std::memory_order_relaxed);
                    return true;
                }
                cur_kid = primary_cipher->key_id();
            }
            uint8_t next_kid = static_cast<uint8_t>((cur_kid + 1u) & openvpn::kKeyIdMask);
            if (next_kid == 0) next_kid = 1;

            auto next_ch = std::make_unique<ControlChannel>(next_kid, /*reneg=*/true);
            if (!next_ch->init_ssl(ssl_ctx_)) return false;
            next_ch->server_initiated = true;
            next_ch->rx_ctrl_id = 0;
            next_ch->started_at = now;
            if (!next_ch->tx_queue.enqueue(openvpn::ControlSoftResetV1, {}, nullptr, 0)
                     .has_value()) {
                return false;
            }
            if (!control.flush_ctrl_tx(*next_ch, now)) return false;
            has_server_soft_reset = true;
            last_server_soft_reset_at = now;
            dup_soft_reset_count = 0;
            reneg_ctrl = std::move(next_ch);
            return true;
        };

        auto last_tick = std::chrono::steady_clock::now();
        auto last_reap = last_tick;
        constexpr int64_t kKeepaliveNs =
            int64_t(kKeepaliveIntervalSec) * 1'000'000'000LL;

        while (!stopping_.load(std::memory_order_relaxed) &&
               !handle->stop.load(std::memory_order_acquire)) {
            if (user && (user->revoked.load(std::memory_order_acquire) ||
                         user->generation.load(std::memory_order_acquire) != user_gen)) {
                break;
            }

            auto now = std::chrono::steady_clock::now();
            if (!data_active && now > handshake_deadline) {
                break;
            }
            if (now - last_rx_time > std::chrono::seconds(kIdleTimeoutSec)) {
                break;
            }
            if (lame_duck_cipher && now >= lame_duck_expires_at) {
                lame_duck_cipher->reset();
                lame_duck_cipher.reset();
            }
            if (reneg_ctrl &&
                (now - reneg_ctrl->started_at) > std::chrono::seconds(kHandshakeTimeoutSec)) {
                reneg_ctrl.reset();
            }
            if (data_active &&
                carrier.idle_for(now, kKeepaliveNs)) {
                std::lock_guard<std::mutex> lock(carrier.carrier_tx_mutex);
                if (!carrier.failed_locked() && primary_cipher &&
                    carrier.idle_for(now, kKeepaliveNs)) {
                    if (primary_cipher->tx_packet_id() >= max_tx_packet_id_ ||
                        !primary_cipher->seal_tcp_frame(openvpn::kOpenVpnPingBytes.data(),
                                                       openvpn::kOpenVpnPingBytes.size(),
                                                       carrier.wire_buffer_locked())) {
                        fail_tx_closed_locked();
                    } else {
                        note_tx_ids_used_locked();
                        (void)carrier.send_buffer_locked();
                    }
                }
                if (carrier.failed_locked()) break;
            }

            const auto read = carrier.refill(handle->wake, kTickMs);
            if (read == openvpn::CarrierIo::Read::Closed) break;
            if (stopping_.load(std::memory_order_relaxed) ||
                handle->stop.load(std::memory_order_acquire)) break;

            // Timeouts and interrupted reads still drive the timers below.
            if (read == openvpn::CarrierIo::Read::Data) {
                now = std::chrono::steady_clock::now();

                bool fatal = false;
                t_rx_batch_owner = &reply_batch;
                reply_batch.active = true;
                struct ResetRxBatch {
                    const void*& owner;
                    bool& active;
                    ~ResetRxBatch() {
                        active = false;
                        owner = nullptr;
                    }
                } reset_rx_batch{t_rx_batch_owner, reply_batch.active};

                for (;;) {
                    std::span<uint8_t> frame;
                    const auto status = carrier.next_frame(frame);
                    if (status == openvpn::CarrierIo::Frame::Incomplete) break;
                    if (status == openvpn::CarrierIo::Frame::Invalid) {
                        fatal = true;
                        break;
                    }
                    const auto* frame_ptr = frame.data();
                    const auto frame_len = frame.size();
                    const uint8_t op = frame_ptr[0] >> openvpn::kOpcodeShift;
                    const uint8_t pkt_key_id = frame_ptr[0] & openvpn::kKeyIdMask;

                    // Reject unsupported opcodes (`P_CONTROL_V2`, `--tls-crypt-v2`, `P_DATA_V1`)
                    // immediately instead of hanging until the 25s handshake timeout.
                    if (op == openvpn::ControlV2 ||
                        op == openvpn::ControlWkcV1 ||
                        op == openvpn::ControlWkcV2 ||
                        op == openvpn::ControlHardResetClientV3 ||
                        op == openvpn::DataV1 ||
                        op == 0 || op > openvpn::ControlWkcV2) {
                        fatal = true;
                        break;
                    }

                    if (op == openvpn::DataV2) {
                        if (!data_active) continue;
                        std::optional<std::span<const uint8_t>> decrypted;
                        if (primary_cipher && primary_cipher->key_id() == pkt_key_id) {
                            decrypted = primary_cipher->open_in_place(frame);
                        } else if (pending_reneg_cipher &&
                                   pending_reneg_cipher->key_id() == pkt_key_id) {
                            decrypted = pending_reneg_cipher->open_in_place(frame);
                            if (decrypted) {
                                if (!flush_reply_batch(now)) {
                                    fatal = true;
                                    break;
                                }
                                promote_data_cipher(std::move(pending_reneg_cipher), now);
                            }
                        } else if (lame_duck_cipher && now < lame_duck_expires_at &&
                                   lame_duck_cipher->key_id() == pkt_key_id) {
                            decrypted = lame_duck_cipher->open_in_place(frame);
                        }
                        if (!decrypted) continue;
                        auto packet = *decrypted;
                        last_rx_time = now;

                        if (packet.size() == openvpn::kOpenVpnPingBytes.size() &&
                            std::memcmp(packet.data(), openvpn::kOpenVpnPingBytes.data(),
                                        openvpn::kOpenVpnPingBytes.size()) == 0) {
                            continue;
                        }
                        if (packet.empty() || packet.size() > mtu_) continue;

                        openvpn::stack::IpAddr src_ip, dst_ip;
                        if (!openvpn::stack::trim_and_extract_ips(packet, src_ip, dst_ip)) {
                            continue;
                        }
                        // Enforce source-IP anti-spoofing for BOTH IPv4 and IPv6 (OpenVPN#1191).
                        if (src_ip.is_v4()) {
                            if (!client_ip_addr.valid() || src_ip != client_ip_addr) continue;
                        } else if (src_ip.is_v6()) {
                            if (!client_ipv6_addr.valid() || src_ip != client_ipv6_addr) continue;
                        } else {
                            continue;
                        }
                        stack.receive_ip_packet(0, packet.data(), packet.size());
                        continue;
                    }

                    // Flush queued data-channel replies before any control write or key change.
                    if (!flush_reply_batch(now)) {
                        fatal = true;
                        break;
                    }

                    // Control packet handling.
                    auto ctrl = openvpn::WireControlPacket::unmarshal(frame_ptr, frame_len);
                    if (!ctrl.has_value()) {
                        fatal = true;
                        break;
                    }
                    if (!ctrl->acks.empty() && ctrl->ack_remote_sid != server_sid) {
                        continue;
                    }
                    last_rx_time = now;

                    if (!has_client_sid) {
                        if ((ctrl->opcode != openvpn::ControlHardResetClientV2 &&
                             ctrl->opcode != openvpn::ControlHardResetClientV1) ||
                            !ctrl->message_id.has_value() || *ctrl->message_id != 0 ||
                            !ctrl->payload.empty()) {
                            // Reject --tls-crypt or invalid initial control frame immediately.
                            fatal = true;
                            break;
                        }
                        has_client_sid = true;
                        client_sid = ctrl->local_sid;
                        active_ctrl->key_id = ctrl->key_id;
                        active_ctrl->tx_queue.reset(ctrl->key_id);
                        active_ctrl->rx_ctrl_id = 1;
                        if (!active_ctrl->tx_queue
                                 .enqueue(openvpn::ControlHardResetServerV2, {0}, nullptr, 0)
                                 .has_value() ||
                            !control.flush_ctrl_tx(*active_ctrl, now)) {
                            fatal = true;
                            break;
                        }
                        continue;
                    }

                    if (ctrl->local_sid != client_sid) continue;

                    // Process incoming ACKs against matching control channel to slide the 8-frame window.
                    if (!ctrl->acks.empty()) {
                        ControlChannel* ack_ch = nullptr;
                        if (reneg_ctrl && ctrl->key_id == reneg_ctrl->key_id) {
                            ack_ch = reneg_ctrl.get();
                        } else if (active_ctrl && ctrl->key_id == active_ctrl->key_id) {
                            ack_ch = active_ctrl.get();
                        }
                        if (ack_ch) {
                            ack_ch->tx_queue.on_acks(ctrl->acks);
                            if (!control.flush_ctrl_tx(*ack_ch, now)) {
                                fatal = true;
                                break;
                            }
                            maybe_promote_pending_cipher(now);
                        }
                    }

                    if (ctrl->opcode == openvpn::AckV1) {
                        continue;
                    }
                    if (!ctrl->message_id.has_value()) continue;
                    const uint32_t mid = *ctrl->message_id;

                    // Duplicate initial HARD_RESET_CLIENT_V2/V1.
                    if ((ctrl->opcode == openvpn::ControlHardResetClientV2 ||
                         ctrl->opcode == openvpn::ControlHardResetClientV1) &&
                        mid == 0 && ctrl->key_id == active_ctrl->key_id) {
                        if (!control.send_ack_packet(ctrl->key_id, {0})) {
                            fatal = true;
                            break;
                        }
                        continue;
                    }

                    // A soft reset leaves the existing data channel active during negotiation.
                    if (ctrl->opcode == openvpn::ControlSoftResetV1) {
                        if (mid != 0 || !ctrl->payload.empty()) {
                            fatal = true;
                            break;
                        }
                        if (!data_active) {
                            if (++soft_reset_violations >= kMaxSoftResetViolations) {
                                fatal = true;
                                break;
                            }
                            continue;
                        }
                        if (reneg_ctrl && ctrl->key_id == reneg_ctrl->key_id) {
                            if (++dup_soft_reset_count > kMaxDupSoftResetAcks) {
                                fatal = true;
                                break;
                            }
                            if (!control.send_ack_packet(ctrl->key_id, {0})) {
                                fatal = true;
                                break;
                            }
                            if (reneg_ctrl->server_initiated && reneg_ctrl->rx_ctrl_id == 0) {
                                reneg_ctrl->rx_ctrl_id = 1;
                            }
                            continue;
                        }
                        // Valid rotated key_id: 1..7 (skipping 0 after initial handshake) and != active.
                        if (ctrl->key_id == 0 || ctrl->key_id == current_data_key_id) {
                            if (++soft_reset_violations >= kMaxSoftResetViolations) {
                                fatal = true;
                                break;
                            }
                            continue;
                        }
                        // Throttle concurrent or rapid peer-initiated soft resets.
                        if (reneg_ctrl != nullptr ||
                            (has_peer_soft_reset &&
                             (now - last_peer_soft_reset_at) <
                                 std::chrono::milliseconds(min_soft_reset_interval_ms_))) {
                            if (++soft_reset_violations >= kMaxSoftResetViolations) {
                                fatal = true;
                                break;
                            }
                            continue;
                        }

                        auto next_ch = std::make_unique<ControlChannel>(ctrl->key_id, /*reneg=*/true);
                        if (!next_ch->init_ssl(ssl_ctx_)) {
                            fatal = true;
                            break;
                        }
                        next_ch->rx_ctrl_id = 1;
                        next_ch->started_at = now;
                        if (!next_ch->tx_queue
                                 .enqueue(openvpn::ControlSoftResetV1, {0}, nullptr, 0)
                                 .has_value() ||
                            !control.flush_ctrl_tx(*next_ch, now)) {
                            fatal = true;
                            break;
                        }
                        has_peer_soft_reset = true;
                        last_peer_soft_reset_at = now;
                        soft_reset_violations = 0;
                        dup_soft_reset_count = 0;
                        reneg_ctrl = std::move(next_ch);
                        continue;
                    }

                    if (ctrl->opcode != openvpn::ControlV1) continue;

                    // Route P_CONTROL_V1 to either active_ctrl or reneg_ctrl by key_id.
                    ControlChannel* target_ch = nullptr;
                    if (reneg_ctrl && ctrl->key_id == reneg_ctrl->key_id) {
                        target_ch = reneg_ctrl.get();
                    } else if (active_ctrl && ctrl->key_id == active_ctrl->key_id) {
                        target_ch = active_ctrl.get();
                    } else {
                        continue;
                    }

                    if (mid >= target_ch->rx_ctrl_id + kControlWindowSize ||
                        ctrl->payload.size() > 4096) {
                        continue;
                    }

                    if (!control.send_ack_packet(target_ch->key_id, {mid})) {
                        fatal = true;
                        break;
                    }

                    if (mid >= target_ch->rx_ctrl_id) {
                        target_ch->reordered_ctrl.emplace(mid, std::move(ctrl->payload));
                    }
                    for (;;) {
                        auto it = target_ch->reordered_ctrl.find(target_ch->rx_ctrl_id);
                        if (it == target_ch->reordered_ctrl.end()) break;
                        const auto& seg_bytes = it->second;
                        if (!seg_bytes.empty()) {
                            BIO_write(target_ch->rbio, seg_bytes.data(),
                                      static_cast<int>(seg_bytes.size()));
                        }
                        target_ch->reordered_ctrl.erase(it);
                        ++target_ch->rx_ctrl_id;
                    }

                    bool reneg_completed = false;
                    if (!drive_control_channel(*target_ch, now, reneg_completed)) {
                        fatal = true;
                        break;
                    }
                    if (reneg_completed && reneg_ctrl) {
                        active_ctrl = std::move(reneg_ctrl);
                    }
                }

                if (!fatal &&
                    (!flush_reply_batch(now) ||
                     handle->stop.load(std::memory_order_acquire) ||
                     !maybe_initiate_server_soft_reset(now))) {
                    fatal = true;
                } else {
                    reply_batch.pkts.clear();
                    reply_batch.bytes = 0;
                }

                if (fatal) break;
            }

            now = std::chrono::steady_clock::now();
            if (pending_flow_reap.exchange(0, std::memory_order_acq_rel) > 0) {
                flow_reaper.reap_finished();
            }
            if (!maybe_initiate_server_soft_reset(now)) break;
            if (now - last_tick >= std::chrono::milliseconds(kTickMs)) {
                last_tick = now;
                stack.tick();
                if (active_ctrl && !control.retransmit_ctrl_tx(*active_ctrl, now)) break;
                if (reneg_ctrl && !control.retransmit_ctrl_tx(*reneg_ctrl, now)) break;
            }
            if (now - last_reap >= std::chrono::seconds(1)) {
                last_reap = now;
                flow_reaper.reap_finished();
            }
        }

        flow_reaper.begin_shutdown();
        stack.close_all();
        flow_reaper.join_all();
        if (primary_cipher) primary_cipher->reset();
        if (lame_duck_cipher) lame_duck_cipher->reset();
        if (pending_reneg_cipher) pending_reneg_cipher->reset();
    }
};

OpenVpnInbound::OpenVpnInbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_unique<Impl>(std::move(tag), outbound, stats)) {}

OpenVpnInbound::~OpenVpnInbound() = default;

bool OpenVpnInbound::listen(const std::string& address, uint16_t port,
                            const OpenVpnServerConfig& config) {
    return impl_->listen(address, port, config);
}

bool OpenVpnInbound::add_user(const OpenVpnAccount& account) {
    return impl_->add_user(account);
}

bool OpenVpnInbound::remove_user(const std::string& email) {
    return impl_->remove_user(email);
}

uint16_t OpenVpnInbound::bound_port() const {
    return impl_->bound_port_;
}

}  // namespace kerlico
