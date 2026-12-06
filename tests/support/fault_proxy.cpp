#include "fault_proxy.hpp"

#include <algorithm>
#include <cassert>
#include <sys/epoll.h>
#include <utility>

namespace icd_poc::test_support {

DeterministicFaultProxy::DeterministicFaultProxy(
    transport::PosixEventLoop& loop,
    transport::TcpListener tcp_listener,
    transport::UdpSocket udp_sock,
    transport::EndpointAddr real_device_tcp,
    transport::EndpointAddr real_controller_udp,
    FaultConfig cfg) noexcept
    : loop_(&loop),
      tcp_listener_(std::move(tcp_listener)),
      udp_sock_(std::move(udp_sock)),
      real_device_tcp_(real_device_tcp),
      real_controller_udp_(real_controller_udp),
      cfg_(cfg),
      rng_(cfg.seed) {}

DeterministicFaultProxy::DeterministicFaultProxy(DeterministicFaultProxy&& other) noexcept
    : loop_(std::exchange(other.loop_, nullptr)),
      tcp_listener_(std::move(other.tcp_listener_)),
      ctrl_side_(std::move(other.ctrl_side_)),
      dev_side_(std::move(other.dev_side_)),
      udp_sock_(std::move(other.udp_sock_)),
      real_device_tcp_(other.real_device_tcp_),
      real_controller_udp_(other.real_controller_udp_),
      cfg_(other.cfg_),
      rng_(other.rng_),
      attached_(std::exchange(other.attached_, false)),
      has_held_udp_(other.has_held_udp_),
      held_udp_buf_(other.held_udp_buf_),
      held_udp_len_(other.held_udp_len_),
      stats_(other.stats_) {
    assert(!attached_ && "Move only before attach_to_loop()");
}

DeterministicFaultProxy::~DeterministicFaultProxy() noexcept {
    if (loop_ != nullptr && attached_) {
        if (ctrl_side_.valid()) {
            (void)loop_->remove_fd(ctrl_side_.fd());
        }
        if (dev_side_.valid()) {
            (void)loop_->remove_fd(dev_side_.fd());
        }
        if (tcp_listener_.valid()) {
            (void)loop_->remove_fd(tcp_listener_.fd());
        }
        if (udp_sock_.valid()) {
            (void)loop_->remove_fd(udp_sock_.fd());
        }
    }
}

Result<DeterministicFaultProxy> DeterministicFaultProxy::create(
    transport::PosixEventLoop& loop,
    transport::EndpointAddr real_device_tcp,
    transport::EndpointAddr real_controller_udp,
    FaultConfig cfg) noexcept {
    auto lis_r = transport::TcpListener::bind_and_listen({0x7F000001U, 0U});
    if (lis_r.is_err()) {
        return Result<DeterministicFaultProxy>::err(lis_r.error());
    }
    auto udp_r = transport::UdpSocket::bind_nonblocking({0x7F000001U, 0U});
    if (udp_r.is_err()) {
        return Result<DeterministicFaultProxy>::err(udp_r.error());
    }
    return Result<DeterministicFaultProxy>::ok(DeterministicFaultProxy(
        loop,
        std::move(lis_r.value()),
        std::move(udp_r.value()),
        real_device_tcp,
        real_controller_udp,
        cfg));
}

Result<void> DeterministicFaultProxy::attach_to_loop() noexcept {
    if (attached_) {
        return Result<void>::err(ErrorCode::InvalidState);
    }
    if (auto r = loop_->add_fd(
            tcp_listener_.fd(),
            EPOLLIN,
            &DeterministicFaultProxy::on_listen_event,
            this);
        r.is_err()) {
        return r;
    }
    if (auto r = loop_->add_fd(
            udp_sock_.fd(),
            EPOLLIN,
            &DeterministicFaultProxy::on_udp_event,
            this);
        r.is_err()) {
        (void)loop_->remove_fd(tcp_listener_.fd());
        return r;
    }
    attached_ = true;
    return Result<void>::ok();
}

bool DeterministicFaultProxy::roll(double prob) noexcept {
    if (prob <= 0.0) {
        return false;
    }
    std::uniform_real_distribution<double> dist(0.0, 1.0);
    return dist(rng_) < prob;
}

void DeterministicFaultProxy::on_listen_event(void* ctx, int fd, uint32_t events) noexcept {
    (void)fd;
    (void)events;
    auto* self = static_cast<DeterministicFaultProxy*>(ctx);
    auto acc_r = self->tcp_listener_.accept_client();
    if (acc_r.is_err()) {
        return;
    }
    auto upstream_r = transport::TcpConnection::connect_nonblocking(self->real_device_tcp_);
    if (upstream_r.is_err()) {
        return;
    }

    self->ctrl_side_ = transport::TcpConnection(std::move(acc_r.value()), false);
    self->dev_side_ = std::move(upstream_r.value());

    (void)self->loop_->add_fd(
        self->ctrl_side_.fd(),
        EPOLLIN | EPOLLRDHUP,
        &DeterministicFaultProxy::on_controller_side_event,
        self);
    uint32_t dev_mask = EPOLLIN | EPOLLRDHUP;
    if (self->dev_side_.is_connecting()) {
        dev_mask |= EPOLLOUT;
    }
    (void)self->loop_->add_fd(
        self->dev_side_.fd(),
        dev_mask,
        &DeterministicFaultProxy::on_device_side_event,
        self);
}

void DeterministicFaultProxy::on_controller_side_event(
    void* ctx,
    int fd,
    uint32_t events) noexcept {
    (void)fd;
    auto* self = static_cast<DeterministicFaultProxy*>(ctx);
    if ((events & EPOLLOUT) != 0U) {
        (void)self->ctrl_side_.flush_tx();
    }
    if ((events & EPOLLIN) != 0U) {
        // Inject stream fragmentation and deterministic pre-frame noise on Controller -> Device
        self->pump_tcp(self->ctrl_side_, self->dev_side_, true);
    }
    self->update_tcp_masks();
}

void DeterministicFaultProxy::on_device_side_event(
    void* ctx,
    int fd,
    uint32_t events) noexcept {
    (void)fd;
    auto* self = static_cast<DeterministicFaultProxy*>(ctx);
    if (self->dev_side_.is_connecting() && (events & EPOLLOUT) != 0U) {
        (void)self->dev_side_.finish_connect();
    }
    if ((events & EPOLLOUT) != 0U) {
        (void)self->dev_side_.flush_tx();
    }
    if ((events & EPOLLIN) != 0U) {
        self->pump_tcp(self->dev_side_, self->ctrl_side_, false);
    }
    self->update_tcp_masks();
}

void DeterministicFaultProxy::pump_tcp(
    transport::TcpConnection& src,
    transport::TcpConnection& dst,
    bool inject_stream_faults) noexcept {
    while (src.valid() && dst.valid()) {
        auto rx_r = src.recv_some(scratch_);
        if (rx_r.is_err()) {
            break;
        }
        const std::size_t n = rx_r.value();
        std::size_t offset = 0U;

        // Only inject garbage bytes right before a frame header sync word (0xAA55)
        // so valid frames remain intact while forcing StreamFramer to resynchronize!
        if (inject_stream_faults && n >= 2U &&
            scratch_[0] == 0xAAU && scratch_[1] == 0x55U &&
            roll(cfg_.tcp_noise_injection_prob)) {
            static constexpr std::array<uint8_t, 4U> kNoise = {0xDE, 0xAD, 0xAA, 0x00};
            (void)dst.queue_send(kNoise);
            ++stats_.tcp_noise_events;
        }

        const std::size_t max_chunk = std::max<std::size_t>(1U, cfg_.tcp_max_chunk_bytes);
        std::uniform_int_distribution<std::size_t> chunk_dist(1U, max_chunk);

        while (offset < n) {
            const std::size_t seg = std::min(chunk_dist(rng_), n - offset);
            (void)dst.queue_send(std::span<const uint8_t>(scratch_.data() + offset, seg));
            offset += seg;
            ++stats_.tcp_chunks_forwarded;
        }
    }
}

void DeterministicFaultProxy::update_tcp_masks() noexcept {
    if (ctrl_side_.valid()) {
        uint32_t m = EPOLLIN | EPOLLRDHUP;
        if (ctrl_side_.has_pending_tx()) {
            m |= EPOLLOUT;
        }
        (void)loop_->modify_fd(ctrl_side_.fd(), m);
    }
    if (dev_side_.valid()) {
        uint32_t m = EPOLLIN | EPOLLRDHUP;
        if (dev_side_.is_connecting() || dev_side_.has_pending_tx()) {
            m |= EPOLLOUT;
        }
        (void)loop_->modify_fd(dev_side_.fd(), m);
    }
}

void DeterministicFaultProxy::on_udp_event(void* ctx, int fd, uint32_t events) noexcept {
    (void)fd;
    (void)events;
    auto* self = static_cast<DeterministicFaultProxy*>(ctx);
    self->handle_udp();
}

void DeterministicFaultProxy::handle_udp() noexcept {
    while (true) {
        auto rx_r = udp_sock_.recv_from(scratch_);
        if (rx_r.is_err()) {
            break;
        }
        const std::size_t len = rx_r.value();
        ++stats_.udp_packets_received;

        if (roll(cfg_.udp_drop_prob)) {
            ++stats_.udp_packets_dropped;
            continue;
        }

        if (roll(cfg_.udp_corrupt_prob) && len > 0U) {
            std::array<uint8_t, 512U> corrupted{};
            const std::size_t copy_len = std::min(len, corrupted.size());
            std::copy_n(scratch_.data(), copy_len, corrupted.data());
            corrupted[copy_len - 1U] ^= 0xFFU;  // Corrupt CRC byte
            (void)udp_sock_.send_to(
                std::span<const uint8_t>(corrupted.data(), copy_len),
                real_controller_udp_);
            ++stats_.udp_packets_corrupted;
            continue;
        }

        if (!has_held_udp_ && roll(cfg_.udp_reorder_prob) && len <= held_udp_buf_.size()) {
            std::copy_n(scratch_.data(), len, held_udp_buf_.data());
            held_udp_len_ = len;
            has_held_udp_ = true;
            continue;
        }

        const auto pkt = std::span<const uint8_t>(scratch_.data(), len);
        (void)udp_sock_.send_to(pkt, real_controller_udp_);

        if (roll(cfg_.udp_duplicate_prob)) {
            (void)udp_sock_.send_to(pkt, real_controller_udp_);
            ++stats_.udp_packets_duplicated;
        }

        if (has_held_udp_) {
            (void)udp_sock_.send_to(
                std::span<const uint8_t>(held_udp_buf_.data(), held_udp_len_),
                real_controller_udp_);
            has_held_udp_ = false;
            ++stats_.udp_packets_reordered;
        }
    }
}

}  // namespace icd_poc::test_support
