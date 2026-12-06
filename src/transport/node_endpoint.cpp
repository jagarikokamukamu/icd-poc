#include "icd_poc/transport/node_endpoint.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>

namespace icd_poc::transport {

namespace {

uint16_t query_peer_port(int fd) noexcept {
    if (fd < 0) {
        return 0U;
    }
    sockaddr_in sa{};
    socklen_t len = sizeof(sa);
    if (::getpeername(fd, reinterpret_cast<sockaddr*>(&sa), &len) != 0) {
        return 0U;
    }
    return ntohs(sa.sin_port);
}

}  // namespace

// ============================================================================
// DeviceNodeEndpoint
// ============================================================================

DeviceNodeEndpoint::DeviceNodeEndpoint(
    PosixEventLoop& loop,
    TcpListener listener,
    UdpSocket udp_sock,
    EndpointAddr udp_target,
    protocol::DeviceConfig cfg,
    protocol::TimestampMs now_ms) noexcept
    : loop_(&loop),
      listener_(std::move(listener)),
      udp_sock_(std::move(udp_sock)),
      udp_target_(udp_target),
      engine_(cfg, now_ms) {}

DeviceNodeEndpoint::DeviceNodeEndpoint(DeviceNodeEndpoint&& other) noexcept
    : loop_(std::exchange(other.loop_, nullptr)),
      listener_(std::move(other.listener_)),
      client_(std::move(other.client_)),
      client_peer_port_(other.client_peer_port_),
      udp_sock_(std::move(other.udp_sock_)),
      udp_target_(other.udp_target_),
      engine_(std::move(other.engine_)),
      attached_(std::exchange(other.attached_, false)),
      tap_cb_(other.tap_cb_),
      tap_user_(other.tap_user_) {
    assert(!attached_ && "Move only before attach_to_loop()");
}

DeviceNodeEndpoint::~DeviceNodeEndpoint() noexcept {
    if (loop_ != nullptr && attached_) {
        if (client_.valid()) {
            (void)loop_->remove_fd(client_.fd());
        }
        if (listener_.valid()) {
            (void)loop_->remove_fd(listener_.fd());
        }
        loop_->remove_timer_listener(this);
    }
}

Result<DeviceNodeEndpoint> DeviceNodeEndpoint::create(
    PosixEventLoop& loop,
    EndpointAddr tcp_listen_addr,
    EndpointAddr udp_local_addr,
    EndpointAddr controller_udp_target,
    protocol::DeviceConfig cfg) noexcept {
    auto lis_r = TcpListener::bind_and_listen(tcp_listen_addr);
    if (lis_r.is_err()) {
        return Result<DeviceNodeEndpoint>::err(lis_r.error());
    }
    auto udp_r = UdpSocket::bind_nonblocking(udp_local_addr);
    if (udp_r.is_err()) {
        return Result<DeviceNodeEndpoint>::err(udp_r.error());
    }

    const protocol::TimestampMs now_ms = monotonic_now_ms();
    return Result<DeviceNodeEndpoint>::ok(DeviceNodeEndpoint(
        loop,
        std::move(lis_r.value()),
        std::move(udp_r.value()),
        controller_udp_target,
        cfg,
        now_ms));
}

Result<void> DeviceNodeEndpoint::attach_to_loop() noexcept {
    if (attached_) {
        return Result<void>::err(ErrorCode::InvalidState);
    }
    if (auto r = loop_->add_fd(listener_.fd(), EPOLLIN, &DeviceNodeEndpoint::on_listen_event, this);
        r.is_err()) {
        return r;
    }
    if (auto r = loop_->add_timer_listener(&DeviceNodeEndpoint::on_timer_tick, this); r.is_err()) {
        (void)loop_->remove_fd(listener_.fd());
        return r;
    }
    attached_ = true;
    const protocol::TimestampMs now_ms = monotonic_now_ms();
    sync_outputs_and_timer(now_ms);
    (void)loop_->commit_timer(now_ms);
    return Result<void>::ok();
}

void DeviceNodeEndpoint::on_listen_event(void* ctx, int fd, uint32_t events) noexcept {
    (void)fd;
    (void)events;
    auto* self = static_cast<DeviceNodeEndpoint*>(ctx);
    while (true) {
        auto acc_r = self->listener_.accept_client();
        if (acc_r.is_err()) {
            break;
        }
        const protocol::TimestampMs now_ms = monotonic_now_ms();
        if (self->client_.valid()) {
            self->close_client(now_ms);
        }
        self->client_ = TcpConnection(std::move(acc_r.value()), false);
        self->client_peer_port_ = query_peer_port(self->client_.fd());
        (void)self->loop_->add_fd(
            self->client_.fd(),
            EPOLLIN | EPOLLRDHUP,
            &DeviceNodeEndpoint::on_client_event,
            self);
        self->engine_.on_tcp_connected(now_ms);
        self->engine_.on_tick(now_ms);
        self->sync_outputs_and_timer(now_ms);
        (void)self->loop_->commit_timer(now_ms);
    }
}

void DeviceNodeEndpoint::on_client_event(void* ctx, int fd, uint32_t events) noexcept {
    (void)fd;
    auto* self = static_cast<DeviceNodeEndpoint*>(ctx);
    self->handle_client_io(events);
}

void DeviceNodeEndpoint::on_timer_tick(void* ctx, protocol::TimestampMs now_ms) noexcept {
    auto* self = static_cast<DeviceNodeEndpoint*>(ctx);
    self->engine_.on_tick(now_ms);
    self->sync_outputs_and_timer(now_ms);
}

void DeviceNodeEndpoint::handle_client_io(uint32_t events) noexcept {
    const protocol::TimestampMs now_ms = monotonic_now_ms();
    if ((events & (EPOLLERR | EPOLLHUP)) != 0U) {
        close_client(now_ms);
        sync_outputs_and_timer(now_ms);
        (void)loop_->commit_timer(now_ms);
        return;
    }

    if ((events & EPOLLIN) != 0U) {
        while (client_.valid()) {
            auto rx_r = client_.recv_some(rx_scratch_);
            if (rx_r.is_err()) {
                if (rx_r.error() == ErrorCode::WouldBlock) {
                    break;
                }
                close_client(now_ms);
                break;
            }
            const auto slice = std::span<const uint8_t>(rx_scratch_.data(), rx_r.value());
            (void)engine_.on_tcp_bytes(slice, now_ms);
        }
    }

    if (client_.valid() && (events & EPOLLOUT) != 0U) {
        if (client_.flush_tx().is_err()) {
            close_client(now_ms);
        }
    }

    sync_outputs_and_timer(now_ms);
    (void)loop_->commit_timer(now_ms);
}

void DeviceNodeEndpoint::close_client(protocol::TimestampMs now_ms) noexcept {
    if (client_.valid()) {
        (void)loop_->remove_fd(client_.fd());
        client_.close();
        engine_.on_tcp_disconnected(now_ms);
    }
}

void DeviceNodeEndpoint::sync_outputs_and_timer(protocol::TimestampMs now_ms) noexcept {
    if (client_.valid()) {
        while (const protocol::RawFrame* f = engine_.peek_tcp_tx()) {
            if (tap_cb_ != nullptr) {
                tap_cb_(tap_user_, true, tcp_listen_port(), client_peer_port_, f->span());
            }
            if (client_.queue_send(f->span()).is_err()) {
                close_client(now_ms);
                break;
            }
            engine_.pop_tcp_tx();
        }
        if (client_.valid()) {
            uint32_t mask = EPOLLIN | EPOLLRDHUP;
            if (client_.has_pending_tx()) {
                mask |= EPOLLOUT;
            }
            (void)loop_->modify_fd(client_.fd(), mask);
        }
    }

    while (const protocol::RawFrame* uf = engine_.peek_udp_tx()) {
        if (udp_target_.port != 0U) {
            if (tap_cb_ != nullptr) {
                tap_cb_(tap_user_, false, udp_local_port(), udp_target_.port, uf->span());
            }
            (void)udp_sock_.send_to(uf->span(), udp_target_);
        }
        engine_.pop_udp_tx();
    }

    loop_->request_deadline(engine_.next_deadline(now_ms));
}

// ============================================================================
// ControllerNodeEndpoint
// ============================================================================

ControllerNodeEndpoint::ControllerNodeEndpoint(
    PosixEventLoop& loop,
    TcpConnection tcp_conn,
    uint16_t device_tcp_port,
    UdpSocket udp_sock,
    protocol::ControllerConfig cfg,
    protocol::TimestampMs now_ms) noexcept
    : loop_(&loop),
      tcp_conn_(std::move(tcp_conn)),
      device_tcp_port_(device_tcp_port),
      udp_sock_(std::move(udp_sock)),
      engine_(cfg, now_ms) {}

ControllerNodeEndpoint::ControllerNodeEndpoint(ControllerNodeEndpoint&& other) noexcept
    : loop_(std::exchange(other.loop_, nullptr)),
      tcp_conn_(std::move(other.tcp_conn_)),
      device_tcp_port_(other.device_tcp_port_),
      udp_sock_(std::move(other.udp_sock_)),
      engine_(std::move(other.engine_)),
      attached_(std::exchange(other.attached_, false)),
      tap_cb_(other.tap_cb_),
      tap_user_(other.tap_user_) {
    assert(!attached_ && "Move only before attach_to_loop()");
}

ControllerNodeEndpoint::~ControllerNodeEndpoint() noexcept {
    if (loop_ != nullptr && attached_) {
        if (tcp_conn_.valid()) {
            (void)loop_->remove_fd(tcp_conn_.fd());
        }
        if (udp_sock_.valid()) {
            (void)loop_->remove_fd(udp_sock_.fd());
        }
        loop_->remove_timer_listener(this);
    }
}

Result<ControllerNodeEndpoint> ControllerNodeEndpoint::create(
    PosixEventLoop& loop,
    EndpointAddr device_tcp_addr,
    EndpointAddr udp_bind_addr,
    protocol::ControllerConfig cfg) noexcept {
    auto conn_r = TcpConnection::connect_nonblocking(device_tcp_addr);
    if (conn_r.is_err()) {
        return Result<ControllerNodeEndpoint>::err(conn_r.error());
    }
    auto udp_r = UdpSocket::bind_nonblocking(udp_bind_addr);
    if (udp_r.is_err()) {
        return Result<ControllerNodeEndpoint>::err(udp_r.error());
    }

    const protocol::TimestampMs now_ms = monotonic_now_ms();
    return Result<ControllerNodeEndpoint>::ok(ControllerNodeEndpoint(
        loop,
        std::move(conn_r.value()),
        device_tcp_addr.port,
        std::move(udp_r.value()),
        cfg,
        now_ms));
}

Result<void> ControllerNodeEndpoint::attach_to_loop() noexcept {
    if (attached_) {
        return Result<void>::err(ErrorCode::InvalidState);
    }
    const protocol::TimestampMs now_ms = monotonic_now_ms();
    uint32_t tcp_mask = EPOLLIN | EPOLLRDHUP;
    if (tcp_conn_.is_connecting()) {
        tcp_mask |= EPOLLOUT;
    } else {
        engine_.on_tcp_connected(now_ms);
        engine_.on_tick(now_ms);
    }

    if (auto r = loop_->add_fd(tcp_conn_.fd(), tcp_mask, &ControllerNodeEndpoint::on_tcp_event, this);
        r.is_err()) {
        return r;
    }
    if (auto r = loop_->add_fd(udp_sock_.fd(), EPOLLIN, &ControllerNodeEndpoint::on_udp_event, this);
        r.is_err()) {
        (void)loop_->remove_fd(tcp_conn_.fd());
        return r;
    }
    if (auto r = loop_->add_timer_listener(&ControllerNodeEndpoint::on_timer_tick, this); r.is_err()) {
        (void)loop_->remove_fd(tcp_conn_.fd());
        (void)loop_->remove_fd(udp_sock_.fd());
        return r;
    }

    attached_ = true;
    sync_outputs_and_timer(now_ms);
    (void)loop_->commit_timer(now_ms);
    return Result<void>::ok();
}

void ControllerNodeEndpoint::on_tcp_event(void* ctx, int fd, uint32_t events) noexcept {
    (void)fd;
    auto* self = static_cast<ControllerNodeEndpoint*>(ctx);
    self->handle_tcp_io(events);
}

void ControllerNodeEndpoint::on_udp_event(void* ctx, int fd, uint32_t events) noexcept {
    (void)fd;
    (void)events;
    auto* self = static_cast<ControllerNodeEndpoint*>(ctx);
    self->handle_udp_io();
}

void ControllerNodeEndpoint::on_timer_tick(void* ctx, protocol::TimestampMs now_ms) noexcept {
    auto* self = static_cast<ControllerNodeEndpoint*>(ctx);
    self->engine_.on_tick(now_ms);
    self->sync_outputs_and_timer(now_ms);
}

void ControllerNodeEndpoint::handle_tcp_io(uint32_t events) noexcept {
    const protocol::TimestampMs now_ms = monotonic_now_ms();
    if ((events & (EPOLLERR | EPOLLHUP)) != 0U) {
        (void)loop_->remove_fd(tcp_conn_.fd());
        tcp_conn_.close();
        engine_.on_tcp_disconnected(now_ms);
        return;
    }

    if (tcp_conn_.is_connecting() && (events & EPOLLOUT) != 0U) {
        if (tcp_conn_.finish_connect().is_err()) {
            (void)loop_->remove_fd(tcp_conn_.fd());
            tcp_conn_.close();
            engine_.on_tcp_disconnected(now_ms);
            return;
        }
        engine_.on_tcp_connected(now_ms);
        engine_.on_tick(now_ms);
    }

    if ((events & EPOLLIN) != 0U) {
        while (tcp_conn_.valid()) {
            auto rx_r = tcp_conn_.recv_some(rx_scratch_);
            if (rx_r.is_err()) {
                if (rx_r.error() == ErrorCode::WouldBlock) {
                    break;
                }
                (void)loop_->remove_fd(tcp_conn_.fd());
                tcp_conn_.close();
                engine_.on_tcp_disconnected(now_ms);
                break;
            }
            const auto slice = std::span<const uint8_t>(rx_scratch_.data(), rx_r.value());
            (void)engine_.on_tcp_bytes(slice, now_ms);
        }
    }

    if (tcp_conn_.valid() && (events & EPOLLOUT) != 0U) {
        if (tcp_conn_.flush_tx().is_err()) {
            (void)loop_->remove_fd(tcp_conn_.fd());
            tcp_conn_.close();
            engine_.on_tcp_disconnected(now_ms);
        }
    }

    sync_outputs_and_timer(now_ms);
    (void)loop_->commit_timer(now_ms);
}

void ControllerNodeEndpoint::handle_udp_io() noexcept {
    const protocol::TimestampMs now_ms = monotonic_now_ms();
    while (true) {
        auto rx_r = udp_sock_.recv_from(rx_scratch_);
        if (rx_r.is_err()) {
            break;
        }
        const auto datagram = std::span<const uint8_t>(rx_scratch_.data(), rx_r.value());
        (void)engine_.on_udp_datagram(datagram, now_ms);
    }
}

void ControllerNodeEndpoint::sync_outputs_and_timer(protocol::TimestampMs now_ms) noexcept {
    if (tcp_conn_.valid() && !tcp_conn_.is_connecting()) {
        while (const protocol::RawFrame* f = engine_.peek_tcp_tx()) {
            if (tap_cb_ != nullptr) {
                tap_cb_(tap_user_, true, tcp_local_port(), device_tcp_port_, f->span());
            }
            if (tcp_conn_.queue_send(f->span()).is_err()) {
                (void)loop_->remove_fd(tcp_conn_.fd());
                tcp_conn_.close();
                engine_.on_tcp_disconnected(now_ms);
                break;
            }
            engine_.pop_tcp_tx();
        }
        if (tcp_conn_.valid()) {
            uint32_t mask = EPOLLIN | EPOLLRDHUP;
            if (tcp_conn_.has_pending_tx()) {
                mask |= EPOLLOUT;
            }
            (void)loop_->modify_fd(tcp_conn_.fd(), mask);
        }
    }

    loop_->request_deadline(engine_.next_deadline(now_ms));
}

}  // namespace icd_poc::transport
