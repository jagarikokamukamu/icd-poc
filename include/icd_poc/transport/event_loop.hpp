#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "icd_poc/core/result.hpp"
#include "icd_poc/protocol/device_engine.hpp"
#include "icd_poc/transport/unique_fd.hpp"

namespace icd_poc::transport {

[[nodiscard]] protocol::TimestampMs monotonic_now_ms() noexcept;

using FdEventCallback = void (*)(void* ctx, int fd, uint32_t epoll_events) noexcept;
using TimerCallback = void (*)(void* ctx, protocol::TimestampMs now_ms) noexcept;

class PosixEventLoop {
public:
    static constexpr std::size_t kMaxHandlers = 16U;
    static constexpr std::size_t kMaxTimerListeners = 8U;

    PosixEventLoop() noexcept = default;

    static Result<PosixEventLoop> create() noexcept;

    Result<void> add_timer_listener(TimerCallback cb, void* ctx) noexcept;
    void remove_timer_listener(void* ctx) noexcept;

    Result<void> add_fd(int fd, uint32_t epoll_events, FdEventCallback cb, void* ctx) noexcept;
    Result<void> modify_fd(int fd, uint32_t epoll_events) noexcept;
    Result<void> remove_fd(int fd) noexcept;

    void request_deadline(protocol::TimestampMs deadline_ms) noexcept;
    Result<void> commit_timer(protocol::TimestampMs now_ms) noexcept;

    Result<int> poll_once(int max_wait_ms = 50) noexcept;

private:
    struct HandlerSlot {
        bool active = false;
        int fd = -1;
        FdEventCallback cb = nullptr;
        void* ctx = nullptr;
    };

    struct TimerSlot {
        bool active = false;
        TimerCallback cb = nullptr;
        void* ctx = nullptr;
    };

    PosixEventLoop(UniqueFd epoll_fd, UniqueFd timer_fd) noexcept
        : epoll_fd_(std::move(epoll_fd)), timer_fd_(std::move(timer_fd)) {}

    UniqueFd epoll_fd_{};
    UniqueFd timer_fd_{};
    protocol::TimestampMs next_requested_deadline_ms_ = UINT64_MAX;
    std::array<HandlerSlot, kMaxHandlers> slots_{};
    std::array<TimerSlot, kMaxTimerListeners> timer_slots_{};
};

}  // namespace icd_poc::transport
