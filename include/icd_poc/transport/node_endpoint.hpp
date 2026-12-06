#pragma once

#include <array>
#include <cstdint>
#include <span>

#include "icd_poc/protocol/controller_engine.hpp"
#include "icd_poc/protocol/device_engine.hpp"
#include "icd_poc/transport/event_loop.hpp"
#include "icd_poc/transport/posix_socket.hpp"

namespace icd_poc::transport {

using WireTapCallback = void (*)(
    void* user,
    bool is_tcp,
    uint16_t src_port,
    uint16_t dst_port,
    std::span<const uint8_t> payload) noexcept;

class DeviceNodeEndpoint {
public:
    static Result<DeviceNodeEndpoint> create(
        PosixEventLoop& loop,
        EndpointAddr tcp_listen_addr,
        EndpointAddr udp_local_addr,
        EndpointAddr controller_udp_target,
        protocol::DeviceConfig cfg = {}) noexcept;

    ~DeviceNodeEndpoint() noexcept;

    DeviceNodeEndpoint(const DeviceNodeEndpoint&) = delete;
    DeviceNodeEndpoint& operator=(const DeviceNodeEndpoint&) = delete;
    DeviceNodeEndpoint(DeviceNodeEndpoint&& other) noexcept;
    DeviceNodeEndpoint& operator=(DeviceNodeEndpoint&&) = delete;

    Result<void> attach_to_loop() noexcept;
    void set_wire_tap(WireTapCallback cb, void* user) noexcept {
        tap_cb_ = cb;
        tap_user_ = user;
    }
    void set_udp_target(EndpointAddr target) noexcept { udp_target_ = target; }

    void sync_outputs_and_timer(protocol::TimestampMs now_ms) noexcept;

    [[nodiscard]] uint16_t tcp_listen_port() const noexcept { return listener_.local_port(); }
    [[nodiscard]] uint16_t udp_local_port() const noexcept { return udp_sock_.local_port(); }
    [[nodiscard]] protocol::DeviceEngine& engine() noexcept { return engine_; }
    [[nodiscard]] const protocol::DeviceEngine& engine() const noexcept { return engine_; }

private:
    DeviceNodeEndpoint(
        PosixEventLoop& loop,
        TcpListener listener,
        UdpSocket udp_sock,
        EndpointAddr udp_target,
        protocol::DeviceConfig cfg,
        protocol::TimestampMs now_ms) noexcept;

    static void on_listen_event(void* ctx, int fd, uint32_t events) noexcept;
    static void on_client_event(void* ctx, int fd, uint32_t events) noexcept;
    static void on_timer_tick(void* ctx, protocol::TimestampMs now_ms) noexcept;
    void handle_client_io(uint32_t events) noexcept;
    void close_client(protocol::TimestampMs now_ms) noexcept;

    PosixEventLoop* loop_ = nullptr;
    TcpListener listener_{};
    TcpConnection client_{};
    uint16_t client_peer_port_ = 0U;
    UdpSocket udp_sock_{};
    EndpointAddr udp_target_{};
    protocol::DeviceEngine engine_;
    bool attached_ = false;
    WireTapCallback tap_cb_ = nullptr;
    void* tap_user_ = nullptr;
    std::array<uint8_t, 1024U> rx_scratch_{};
};

class ControllerNodeEndpoint {
public:
    static Result<ControllerNodeEndpoint> create(
        PosixEventLoop& loop,
        EndpointAddr device_tcp_addr,
        EndpointAddr udp_bind_addr,
        protocol::ControllerConfig cfg = {}) noexcept;

    ~ControllerNodeEndpoint() noexcept;

    ControllerNodeEndpoint(const ControllerNodeEndpoint&) = delete;
    ControllerNodeEndpoint& operator=(const ControllerNodeEndpoint&) = delete;
    ControllerNodeEndpoint(ControllerNodeEndpoint&& other) noexcept;
    ControllerNodeEndpoint& operator=(ControllerNodeEndpoint&&) = delete;

    Result<void> attach_to_loop() noexcept;
    void set_wire_tap(WireTapCallback cb, void* user) noexcept {
        tap_cb_ = cb;
        tap_user_ = user;
    }

    void sync_outputs_and_timer(protocol::TimestampMs now_ms) noexcept;

    [[nodiscard]] uint16_t udp_local_port() const noexcept { return udp_sock_.local_port(); }
    [[nodiscard]] uint16_t tcp_local_port() const noexcept { return tcp_conn_.local_port(); }
    [[nodiscard]] protocol::ControllerEngine& engine() noexcept { return engine_; }
    [[nodiscard]] const protocol::ControllerEngine& engine() const noexcept { return engine_; }

private:
    ControllerNodeEndpoint(
        PosixEventLoop& loop,
        TcpConnection tcp_conn,
        uint16_t device_tcp_port,
        UdpSocket udp_sock,
        protocol::ControllerConfig cfg,
        protocol::TimestampMs now_ms) noexcept;

    static void on_tcp_event(void* ctx, int fd, uint32_t events) noexcept;
    static void on_udp_event(void* ctx, int fd, uint32_t events) noexcept;
    static void on_timer_tick(void* ctx, protocol::TimestampMs now_ms) noexcept;
    void handle_tcp_io(uint32_t events) noexcept;
    void handle_udp_io() noexcept;

    PosixEventLoop* loop_ = nullptr;
    TcpConnection tcp_conn_{};
    uint16_t device_tcp_port_ = 0U;
    UdpSocket udp_sock_{};
    protocol::ControllerEngine engine_;
    bool attached_ = false;
    WireTapCallback tap_cb_ = nullptr;
    void* tap_user_ = nullptr;
    std::array<uint8_t, 1024U> rx_scratch_{};
};

}  // namespace icd_poc::transport
