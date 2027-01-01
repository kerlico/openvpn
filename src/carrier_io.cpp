#include "carrier_io.hpp"

#include <cerrno>
#include <cstring>
#include <sys/socket.h>

namespace kerlico::openvpn {
namespace {

int send_no_sig() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

}  // namespace

CarrierIo::Read CarrierIo::refill(const StopPipe& wake, int tick_ms) {
    if (offset_ > 0 && rx_.capacity() - end_ < kMaxTcpFrameSize + 2) {
        end_ -= offset_;
        std::memmove(rx_.data(), rx_.data() + offset_, end_);
        offset_ = 0;
    }
    const bool polling = wake.fd() >= 0;
    if (polling) {
        const int rc = wake.wait_readable(fd_, tick_ms);
        if (rc < 0) return Read::Closed;
        if (rc == 0) return Read::Tick;
    }
    const ssize_t n = ::recv(fd_, rx_.data() + end_, rx_.capacity() - end_,
                             polling ? MSG_DONTWAIT : 0);
    if (n == 0) return Read::Closed;
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return Read::Tick;
        return Read::Closed;
    }
    end_ += static_cast<size_t>(n);
    return Read::Data;
}

void CarrierIo::release_control_buffer() {
    std::lock_guard<std::mutex> lock(carrier_tx_mutex);
    std::vector<uint8_t>().swap(tx_wire_buf_);
}

bool CarrierIo::send_iovecs_locked(iovec* iovs, size_t iov_cnt,
                                   Clock::time_point now_tp) {
    if (failed_) return false;
    size_t idx = 0;
    while (idx < iov_cnt) {
        while (idx < iov_cnt && iovs[idx].iov_len == 0) ++idx;
        if (idx >= iov_cnt) break;
        msghdr msg{};
        msg.msg_iov = iovs + idx;
        msg.msg_iovlen = static_cast<decltype(msg.msg_iovlen)>(iov_cnt - idx);
        ssize_t w = ::sendmsg(fd_, &msg, send_no_sig());
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
            failed_ = true;
            ::shutdown(fd_, SHUT_RDWR);
            return false;
        }
        size_t rem = static_cast<size_t>(w);
        while (idx < iov_cnt && rem >= iovs[idx].iov_len) {
            rem -= iovs[idx].iov_len;
            ++idx;
        }
        if (idx < iov_cnt && rem > 0) {
            iovs[idx].iov_base = static_cast<uint8_t*>(iovs[idx].iov_base) + rem;
            iovs[idx].iov_len -= rem;
        }
    }
    last_tx_ns.store(nanos(now_tp), std::memory_order_relaxed);
    return true;
}

bool CarrierIo::send_wire_locked(const uint8_t* data, size_t len) {
    if (failed_) return false;
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = ::send(fd_, data + sent, len - sent, send_no_sig());
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
            failed_ = true;
            ::shutdown(fd_, SHUT_RDWR);
            return false;
        }
        sent += static_cast<size_t>(w);
    }
    last_tx_ns.store(nanos(Clock::now()), std::memory_order_relaxed);
    return true;
}

bool CarrierIo::send_raw_frame(const uint8_t* frame_body, size_t frame_len) {
    if (frame_len == 0 || frame_len > kMaxTcpFrameSize) return false;
    std::lock_guard<std::mutex> lock(carrier_tx_mutex);
    if (failed_) return false;
    tx_wire_buf_.resize(2 + frame_len);
    tx_wire_buf_[0] = static_cast<uint8_t>((frame_len >> 8) & 0xFFu);
    tx_wire_buf_[1] = static_cast<uint8_t>(frame_len & 0xFFu);
    std::memcpy(tx_wire_buf_.data() + 2, frame_body, frame_len);
    return send_wire_locked(tx_wire_buf_.data(), tx_wire_buf_.size());
}

}  // namespace kerlico::openvpn
