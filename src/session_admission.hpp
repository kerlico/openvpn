#pragma once

#include "kerlico/core/listener.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <list>
#include <map>
#include <memory>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace kerlico::openvpn {

inline constexpr size_t kMaxPreAuthSessions = 128;
inline constexpr size_t kMaxPreAuthPerIp = 16;

using PeerIpKey = std::array<uint8_t, 16>;

inline PeerIpKey extract_peer_ip_key(const sockaddr_storage& ss) noexcept {
    PeerIpKey key{};
    if (ss.ss_family == AF_INET) {
        key[10] = 0xFF;
        key[11] = 0xFF;
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
        std::memcpy(key.data() + 12, &sin->sin_addr, 4);
    } else if (ss.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        std::memcpy(key.data(), &sin6->sin6_addr, 16);
    }
    return key;
}

// The handle closes the socket only after all worker and revocation
// references are gone. signal_stop interrupts I/O without recycling the fd.
struct ActiveSessionHandle {
    ActiveSessionHandle(int fd, const sockaddr_storage& peer)
        : client_fd(fd), peer_ip(extract_peer_ip_key(peer)) {}
    ~ActiveSessionHandle() { ::close(client_fd); }

    const int client_fd;
    StopPipe wake;
    std::atomic<bool> stop{false};
    uint64_t session_id{0};
    const PeerIpKey peer_ip;
    bool is_authenticated{false};
    std::string authed_user_email;

    void signal_stop() {
        if (!stop.exchange(true)) {
            wake.signal();
            ::shutdown(client_fd, SHUT_RDWR);
        }
    }

private:
    friend class PendingSessions;
    bool in_preauth{false};
    std::list<std::shared_ptr<ActiveSessionHandle>>::iterator global_preauth_it{};
    std::list<std::shared_ptr<ActiveSessionHandle>>::iterator ip_preauth_it{};
};

// The inbound holds accounts_mutex_ across queue changes and the corresponding
// session-table update. Promotion and cleanup can both detach the same handle.
class PendingSessions {
    using Handle = std::shared_ptr<ActiveSessionHandle>;
    using Queue = std::list<Handle>;

public:
    // Evict by source first. The caller signals victims after releasing the
    // account lock, retaining each descriptor until its worker has exited.
    std::vector<Handle> admit(const Handle& handle) {
        std::vector<Handle> evicted;
        auto source = by_ip_.find(handle->peer_ip);
        while (source != by_ip_.end() && source->second.size() >= kMaxPreAuthPerIp) {
            evicted.push_back(source->second.front());
            detach(evicted.back());
            source = by_ip_.find(handle->peer_ip);
        }
        while (global_.size() >= kMaxPreAuthSessions) {
            evicted.push_back(global_.front());
            detach(evicted.back());
        }

        auto& peers = by_ip_[handle->peer_ip];
        handle->global_preauth_it = global_.insert(global_.end(), handle);
        handle->ip_preauth_it = peers.insert(peers.end(), handle);
        handle->in_preauth = true;
        return evicted;
    }

    void detach(const Handle& handle) {
        if (!handle->in_preauth) return;
        global_.erase(handle->global_preauth_it);
        auto source = by_ip_.find(handle->peer_ip);
        if (source != by_ip_.end()) {
            source->second.erase(handle->ip_preauth_it);
            if (source->second.empty()) by_ip_.erase(source);
        }
        handle->in_preauth = false;
    }

private:
    Queue global_;
    std::map<PeerIpKey, Queue> by_ip_;
};

}  // namespace kerlico::openvpn
