#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <random>

#include "icd_poc/transport/event_loop.hpp"
#include "icd_poc/transport/posix_socket.hpp"

namespace icd_poc::test_support {

struct FaultConfig {
    uint32_t seed = 12345U;
    std::size_t tcp_max_chunk_bytes = 5U;
    double tcp_noise_injection_prob = 0.20;
    double udp_drop_prob = 0.15;
    double udp_duplicate_prob = 0.10;
    double udp_reorder_prob = 0.20;
    double udp_corrupt_prob = 0.08;
};

struct FaultProxyStats {
    uint64_t tcp_chunks_forwarded = 0U;
    uint64_t tcp_noise_events = 0U;
    uint64_t udp_packets_received = 0U;
    uint64_t udp_packets_dropped = 0U;
    uint64_t udp_packets_duplicated = 0U;
    uint64_t udp_packets_reordered = 0U;
    uint64_t udp_packets_corrupted = 0U;
};

class DeterministicFaultProxy {
public:
    static Result<DeterministicFaultProxy> create(
        transport::PosixEventLoop& loop,
        transport::EndpointAddr real_device_tcp,
        transport::EndpointAddr real_controller_udp,
        FaultConfig cfg = {}) noexcept;

    ~DeterministicFaultProxy() noexcept;

    DeterministicFaultProxy(const DeterministicFaultProxy&) = delete;
    DeterministicFaultProxy& operator=(const DeterministicFaultProxy&) = delete;
    DeterministicFaultProxy(DeterministicFaultProxy&& other) noexcept;
    DeterministicFaultProxy& operator=(DeterministicFaultProxy&&) = delete;

    Result<void> attach_to_loop() noexcept;
    void set_controller_udp(transport::EndpointAddr addr) noexcept { real_controller_udp_ = addr; }

    [[nodiscard]] uint16_t tcp_listen_port() const noexcept { return tcp_listener_.local_port(); }
    [[nodiscard]] uint16_t udp_listen_port() const noexcept { return udp_sock_.local_port(); }
    [[nodiscard]] const FaultProxyStats& stats() const noexcept { return stats_; }

private:
    DeterministicFaultProxy(
        transport::PosixEventLoop& loop,
        transport::TcpListener tcp_listener,
        transport::UdpSocket udp_sock,
        transport::EndpointAddr real_device_tcp,
        transport::EndpointAddr real_controller_udp,
        FaultConfig cfg) noexcept;

    static void on_listen_event(void* ctx, int fd, uint32_t events) noexcept;
    static void on_controller_side_event(void* ctx, int fd, uint32_t events) noexcept;
    static void on_device_side_event(void* ctx, int fd, uint32_t events) noexcept;
    static void on_udp_event(void* ctx, int fd, uint32_t events) noexcept;

    void pump_tcp(
        transport::TcpConnection& src,
        transport::TcpConnection& dst,
        bool inject_stream_faults) noexcept;
    void update_tcp_masks() noexcept;
    void handle_udp() noexcept;
    bool roll(double prob) noexcept;

    transport::PosixEventLoop* loop_ = nullptr;
    transport::TcpListener tcp_listener_{};
    transport::TcpConnection ctrl_side_{};
    transport::TcpConnection dev_side_{};
    transport::UdpSocket udp_sock_{};
    transport::EndpointAddr real_device_tcp_{};
    transport::EndpointAddr real_controller_udp_{};
    FaultConfig cfg_{};
    std::mt19937 rng_;
    bool attached_ = false;

    bool has_held_udp_ = false;
    std::array<uint8_t, 512U> held_udp_buf_{};
    std::size_t held_udp_len_ = 0U;

    std::array<uint8_t, 1024U> scratch_{};
    FaultProxyStats stats_{};
};

}  // namespace icd_poc::test_support
