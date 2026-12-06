#pragma once

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>

#include "icd_poc/core/error.hpp"
#include "icd_poc/core/result.hpp"

namespace icd_poc::protocol {

template <std::size_t Capacity>
class RingBuffer {
    static_assert(Capacity > 0U, "RingBuffer capacity must be positive");

public:
    [[nodiscard]] constexpr std::size_t size() const noexcept { return size_; }
    [[nodiscard]] constexpr std::size_t capacity() const noexcept { return Capacity; }
    [[nodiscard]] constexpr std::size_t writable() const noexcept { return Capacity - size_; }
    [[nodiscard]] constexpr bool empty() const noexcept { return size_ == 0U; }

    constexpr void clear() noexcept {
        head_ = 0U;
        tail_ = 0U;
        size_ = 0U;
    }

    constexpr Result<void> push_all(std::span<const uint8_t> data) noexcept {
        if (data.size() > writable()) {
            return Result<void>::err(ErrorCode::QueueFull);
        }
        for (const uint8_t b : data) {
            buf_[tail_] = b;
            tail_ = (tail_ + 1U) % Capacity;
        }
        size_ += data.size();
        return Result<void>::ok();
    }

    [[nodiscard]] constexpr uint8_t peek_at(std::size_t offset) const noexcept {
        assert(offset < size_);
        return buf_[(head_ + offset) % Capacity];
    }

    constexpr void peek_copy(std::span<uint8_t> dst) const noexcept {
        assert(dst.size() <= size_);
        std::size_t idx = head_;
        for (uint8_t& out_b : dst) {
            out_b = buf_[idx];
            idx = (idx + 1U) % Capacity;
        }
    }

    constexpr void consume(std::size_t count) noexcept {
        assert(count <= size_);
        head_ = (head_ + count) % Capacity;
        size_ -= count;
    }

private:
    std::array<uint8_t, Capacity> buf_{};
    std::size_t head_ = 0U;
    std::size_t tail_ = 0U;
    std::size_t size_ = 0U;
};

}  // namespace icd_poc::protocol
