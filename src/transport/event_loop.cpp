#include "icd_poc/transport/event_loop.hpp"

#include <algorithm>
#include <cerrno>
#include <ctime>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <unistd.h>

namespace icd_poc::transport {

protocol::TimestampMs monotonic_now_ms() noexcept {
    timespec ts{};
    (void)::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<protocol::TimestampMs>(ts.tv_sec) * 1000ULL +
           static_cast<protocol::TimestampMs>(ts.tv_nsec / 1000000L);
}

Result<PosixEventLoop> PosixEventLoop::create() noexcept {
    UniqueFd ep_fd(::epoll_create1(EPOLL_CLOEXEC));
    if (!ep_fd.valid()) {
        return Result<PosixEventLoop>::err(ErrorCode::SocketError);
    }

    UniqueFd t_fd(::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC));
    if (!t_fd.valid()) {
        return Result<PosixEventLoop>::err(ErrorCode::TimerError);
    }

    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.fd = t_fd.get();
    if (::epoll_ctl(ep_fd.get(), EPOLL_CTL_ADD, t_fd.get(), &ev) != 0) {
        return Result<PosixEventLoop>::err(ErrorCode::TimerError);
    }

    return Result<PosixEventLoop>::ok(PosixEventLoop(std::move(ep_fd), std::move(t_fd)));
}

Result<void> PosixEventLoop::add_timer_listener(TimerCallback cb, void* ctx) noexcept {
    for (auto& slot : timer_slots_) {
        if (!slot.active) {
            slot.active = true;
            slot.cb = cb;
            slot.ctx = ctx;
            return Result<void>::ok();
        }
    }
    return Result<void>::err(ErrorCode::QueueFull);
}

void PosixEventLoop::remove_timer_listener(void* ctx) noexcept {
    for (auto& slot : timer_slots_) {
        if (slot.active && slot.ctx == ctx) {
            slot = {};
        }
    }
}

Result<void> PosixEventLoop::add_fd(
    int fd,
    uint32_t epoll_events,
    FdEventCallback cb,
    void* ctx) noexcept {
    if (fd < 0 || cb == nullptr) {
        return Result<void>::err(ErrorCode::InvalidState);
    }

    HandlerSlot* free_slot = nullptr;
    for (auto& slot : slots_) {
        if (slot.active && slot.fd == fd) {
            return Result<void>::err(ErrorCode::InvalidState);
        }
        if (!slot.active && free_slot == nullptr) {
            free_slot = &slot;
        }
    }
    if (free_slot == nullptr) {
        return Result<void>::err(ErrorCode::QueueFull);
    }

    epoll_event ev{};
    ev.events = epoll_events;
    ev.data.fd = fd;
    if (::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_ADD, fd, &ev) != 0) {
        return Result<void>::err(ErrorCode::SocketError);
    }

    free_slot->active = true;
    free_slot->fd = fd;
    free_slot->cb = cb;
    free_slot->ctx = ctx;
    return Result<void>::ok();
}

Result<void> PosixEventLoop::modify_fd(int fd, uint32_t epoll_events) noexcept {
    epoll_event ev{};
    ev.events = epoll_events;
    ev.data.fd = fd;
    if (::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_MOD, fd, &ev) != 0) {
        return Result<void>::err(ErrorCode::SocketError);
    }
    return Result<void>::ok();
}

Result<void> PosixEventLoop::remove_fd(int fd) noexcept {
    if (fd < 0) {
        return Result<void>::ok();
    }
    (void)::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_DEL, fd, nullptr);
    for (auto& slot : slots_) {
        if (slot.active && slot.fd == fd) {
            slot = {};
            break;
        }
    }
    return Result<void>::ok();
}

void PosixEventLoop::request_deadline(protocol::TimestampMs deadline_ms) noexcept {
    next_requested_deadline_ms_ = std::min(next_requested_deadline_ms_, deadline_ms);
}

Result<void> PosixEventLoop::commit_timer(protocol::TimestampMs now_ms) noexcept {
    if (next_requested_deadline_ms_ == UINT64_MAX) {
        return Result<void>::ok();
    }

    const uint64_t wait_ms =
        (next_requested_deadline_ms_ > now_ms) ? (next_requested_deadline_ms_ - now_ms) : 0ULL;
    next_requested_deadline_ms_ = UINT64_MAX;

    itimerspec spec{};
    if (wait_ms == 0ULL) {
        // Setting both sec and nsec to 0 disarms timerfd; use 1ns for immediate expiration.
        spec.it_value.tv_sec = 0;
        spec.it_value.tv_nsec = 1L;
    } else {
        spec.it_value.tv_sec = static_cast<time_t>(wait_ms / 1000ULL);
        spec.it_value.tv_nsec = static_cast<long>((wait_ms % 1000ULL) * 1000000ULL);
    }

    if (::timerfd_settime(timer_fd_.get(), 0, &spec, nullptr) != 0) {
        return Result<void>::err(ErrorCode::TimerError);
    }
    return Result<void>::ok();
}

Result<int> PosixEventLoop::poll_once(int max_wait_ms) noexcept {
    std::array<epoll_event, kMaxHandlers + 1U> events{};
    const int n = ::epoll_wait(
        epoll_fd_.get(),
        events.data(),
        static_cast<int>(events.size()),
        max_wait_ms);
    if (n < 0) {
        if (errno == EINTR) {
            return Result<int>::ok(0);
        }
        return Result<int>::err(ErrorCode::SocketError);
    }

    bool timer_fired = false;
    for (int i = 0; i < n; ++i) {
        const int ready_fd = events[static_cast<std::size_t>(i)].data.fd;
        const uint32_t ev_mask = events[static_cast<std::size_t>(i)].events;

        if (ready_fd == timer_fd_.get()) {
            uint64_t expirations = 0;
            (void)::read(timer_fd_.get(), &expirations, sizeof(expirations));
            timer_fired = true;
            continue;
        }

        for (const auto& slot : slots_) {
            if (slot.active && slot.fd == ready_fd && slot.cb != nullptr) {
                slot.cb(slot.ctx, ready_fd, ev_mask);
                break;
            }
        }
    }

    if (timer_fired) {
        const protocol::TimestampMs now_ms = monotonic_now_ms();
        for (const auto& t_slot : timer_slots_) {
            if (t_slot.active && t_slot.cb != nullptr) {
                t_slot.cb(t_slot.ctx, now_ms);
            }
        }
        (void)commit_timer(now_ms);
    }

    return Result<int>::ok(n);
}

}  // namespace icd_poc::transport
