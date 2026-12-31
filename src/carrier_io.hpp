#pragma once

#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/listener.hpp"
#include "openvpn.hpp"

#include <atomic>
#include <chrono>
#include <mutex>
#include <span>
#include <sys/uio.h>

namespace kerlico::openvpn {

// The session handle owns the descriptor. The reader alone advances the
// receive cursor. Stack callbacks may send until the stack has shut down.
class CarrierIo {
public:
    using Clock = std::chrono::steady_clock;
    enum class Read { Data, Tick, Closed };
    enum class Frame { Ready, Incomplete, Invalid };

    CarrierIo(int fd, Clock::time_point start) : fd_(fd), last_tx_ns(nanos(start)) {}

    // A timeout or interrupted read still lets the session run its timers.
    Read refill(const StopPipe& wake, int tick_ms);

    // The returned frame borrows mutable storage for in-place decryption
    // until the next refill. An incomplete frame stays buffered.
    Frame next_frame(std::span<uint8_t>& frame) noexcept {
        if (end_ - offset_ < 2) return Frame::Incomplete;
        uint8_t* header = rx_.data() + offset_;
        const size_t length = (size_t(header[0]) << 8) | size_t(header[1]);
        if (length == 0 || length > kMaxTcpFrameSize) return Frame::Invalid;
        if (end_ - offset_ < length + 2) return Frame::Incomplete;
        frame = {header + 2, length};
        offset_ += length + 2;
        if (offset_ == end_) end_ = offset_ = 0;
        return Frame::Ready;
    }

    // Serialize cipher promotion, packet ID reservation, sealing and writing
    // under one lock so the wire order matches the reserved IDs.
    std::mutex carrier_tx_mutex;
    bool send_raw_frame(const uint8_t* frame_body, size_t frame_len);
    void release_control_buffer();
    bool idle_for(Clock::time_point now, int64_t interval_ns) const noexcept {
        return nanos(now) - last_tx_ns.load(std::memory_order_relaxed) >= interval_ns;
    }

    // The caller holds carrier_tx_mutex for all *_locked operations.
    // Partial writes advance the borrowed iovecs. A write failure is terminal.
    bool failed_locked() const noexcept { return failed_; }
    void fail_locked() noexcept { failed_ = true; }
    bool send_iovecs_locked(iovec* iovs, size_t count, Clock::time_point now);
    std::vector<uint8_t>& wire_buffer_locked() { return tx_wire_buf_; }
    bool send_buffer_locked() {
        return send_wire_locked(tx_wire_buf_.data(), tx_wire_buf_.size());
    }

private:
    static int64_t nanos(Clock::time_point tp) noexcept {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(tp.time_since_epoch()).count();
    }
    bool send_wire_locked(const uint8_t* data, size_t len);

    const int fd_;
    std::atomic<int64_t> last_tx_ns;
    bool failed_{false};
    std::vector<uint8_t> tx_wire_buf_;
    // Two 16 KiB pages on macOS arm64, with room for a maximum frame and prefix.
    AlignedRawBuf rx_{32768};
    size_t offset_{0};
    size_t end_{0};
};

}  // namespace kerlico::openvpn
