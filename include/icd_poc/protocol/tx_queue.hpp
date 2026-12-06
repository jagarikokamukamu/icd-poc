#pragma once

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>

#include "icd/messages.hpp"
#include "icd_poc/core/error.hpp"
#include "icd_poc/core/result.hpp"

namespace icd_poc::protocol {

struct RawFrame {
    std::array<uint8_t, icd::kMaxFrameSize> bytes{};
    std::size_t len = 0U;

    [[nodiscard]] constexpr std::span<const uint8_t> span() const noexcept {
        return std::span<const uint8_t>(bytes.data(), len);
    }
};

template <std::size_t MaxFrames = 16U>
class FixedFrameQueue {
    static_assert(MaxFrames > 0U, "FixedFrameQueue capacity must be positive");

public:
    [[nodiscard]] constexpr bool empty() const noexcept { return count_ == 0U; }
    [[nodiscard]] constexpr bool full() const noexcept { return count_ == MaxFrames; }
    [[nodiscard]] constexpr std::size_t size() const noexcept { return count_; }

    constexpr void clear() noexcept {
        head_ = 0U;
        tail_ = 0U;
        count_ = 0U;
    }

    template <typename MsgT>
    constexpr Result<void> enqueue(const MsgT& msg, uint16_t seq_num) noexcept {
        if (full()) {
            return Result<void>::err(ErrorCode::QueueFull);
        }
        RawFrame& slot = frames_[tail_];
        auto enc_r = icd::encode_frame(msg, seq_num, slot.bytes);
        if (enc_r.is_err()) {
            return Result<void>::err(enc_r.error());
        }
        slot.len = enc_r.value();
        tail_ = (tail_ + 1U) % MaxFrames;
        ++count_;
        return Result<void>::ok();
    }

    [[nodiscard]] constexpr const RawFrame* front() const noexcept {
        if (empty()) {
            return nullptr;
        }
        return &frames_[head_];
    }

    constexpr void pop() noexcept {
        assert(!empty());
        head_ = (head_ + 1U) % MaxFrames;
        --count_;
    }

private:
    std::array<RawFrame, MaxFrames> frames_{};
    std::size_t head_ = 0U;
    std::size_t tail_ = 0U;
    std::size_t count_ = 0U;
};

}  // namespace icd_poc::protocol
