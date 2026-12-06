#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "icd/messages.hpp"
#include "icd_poc/core/error.hpp"
#include "icd_poc/core/result.hpp"
#include "icd_poc/protocol/ring_buffer.hpp"

namespace icd_poc::protocol {

struct FramerStats {
    uint64_t frames_decoded = 0U;
    uint64_t resync_bytes_dropped = 0U;
    uint64_t header_errors = 0U;
    uint64_t crc_errors = 0U;
    uint64_t payload_errors = 0U;
    uint64_t buffer_overflows = 0U;
};

class StreamFramer {
public:
    static constexpr std::size_t kBufferCapacity = 4096U;

    Result<void> push_bytes(std::span<const uint8_t> chunk) noexcept;

    /// Extracts the next valid frame from the stream.
    /// Returns ErrorCode::NeedMoreData when waiting for additional TCP bytes.
    Result<icd::DecodedFrame> pop_frame() noexcept;

    void reset() noexcept;

    [[nodiscard]] const FramerStats& stats() const noexcept { return stats_; }
    [[nodiscard]] std::size_t buffered_bytes() const noexcept { return rx_buf_.size(); }

private:
    RingBuffer<kBufferCapacity> rx_buf_{};
    std::array<uint8_t, icd::kMaxFrameSize> scratch_{};
    FramerStats stats_{};
};

}  // namespace icd_poc::protocol
