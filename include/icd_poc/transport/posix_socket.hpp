#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "icd_poc/core/result.hpp"
#include "icd_poc/protocol/ring_buffer.hpp"
#include "icd_poc/transport/unique_fd.hpp"

namespace icd_poc::transport {

struct EndpointAddr {
    uint32_t ipv4_host = 0x7F000001U;  // 127.0.0.1
    uint16_t port = 0U;
};

[[nodiscard]] uint16_t query_bound_port(int fd) noexcept;

class TcpListener {
public:
    TcpListener() noexcept = default;

    static Result<TcpListener> bind_and_listen(EndpointAddr local, int backlog = 8) noexcept;

    Result<UniqueFd> accept_client() noexcept;

    [[nodiscard]] int fd() const noexcept { return fd_.get(); }
    [[nodiscard]] bool valid() const noexcept { return fd_.valid(); }
    [[nodiscard]] uint16_t local_port() const noexcept { return query_bound_port(fd_.get()); }

private:
    explicit TcpListener(UniqueFd fd) noexcept : fd_(std::move(fd)) {}
    UniqueFd fd_{};
};

class TcpConnection {
public:
    static constexpr std::size_t kTxBufferCapacity = 8192U;

    TcpConnection() noexcept = default;
    explicit TcpConnection(UniqueFd fd, bool connecting = false) noexcept
        : fd_(std::move(fd)), connecting_(connecting) {}

    static Result<TcpConnection> connect_nonblocking(EndpointAddr remote) noexcept;

    Result<void> finish_connect() noexcept;
    Result<void> queue_send(std::span<const uint8_t> bytes) noexcept;
    Result<void> flush_tx() noexcept;
    Result<std::size_t> recv_some(std::span<uint8_t> dst) noexcept;

    void close() noexcept {
        fd_.reset();
        tx_buf_.clear();
        connecting_ = false;
    }

    [[nodiscard]] int fd() const noexcept { return fd_.get(); }
    [[nodiscard]] bool valid() const noexcept { return fd_.valid(); }
    [[nodiscard]] bool is_connecting() const noexcept { return connecting_; }
    [[nodiscard]] bool has_pending_tx() const noexcept { return !tx_buf_.empty(); }
    [[nodiscard]] uint16_t local_port() const noexcept { return query_bound_port(fd_.get()); }

private:
    UniqueFd fd_{};
    bool connecting_ = false;
    protocol::RingBuffer<kTxBufferCapacity> tx_buf_{};
    std::array<uint8_t, 1024U> flush_scratch_{};
};

class UdpSocket {
public:
    UdpSocket() noexcept = default;

    static Result<UdpSocket> bind_nonblocking(EndpointAddr local) noexcept;

    Result<void> send_to(std::span<const uint8_t> datagram, EndpointAddr remote) noexcept;
    Result<std::size_t> recv_from(
        std::span<uint8_t> dst,
        EndpointAddr* out_peer = nullptr) noexcept;

    [[nodiscard]] int fd() const noexcept { return fd_.get(); }
    [[nodiscard]] bool valid() const noexcept { return fd_.valid(); }
    [[nodiscard]] uint16_t local_port() const noexcept { return query_bound_port(fd_.get()); }

private:
    explicit UdpSocket(UniqueFd fd) noexcept : fd_(std::move(fd)) {}
    UniqueFd fd_{};
};

}  // namespace icd_poc::transport
