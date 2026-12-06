#include "icd_poc/transport/posix_socket.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

namespace icd_poc::transport {

namespace {

sockaddr_in to_sockaddr(EndpointAddr ep) noexcept {
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(ep.ipv4_host);
    sa.sin_port = htons(ep.port);
    return sa;
}

void enable_tcp_nodelay(int fd) noexcept {
    const int one = 1;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

}  // namespace

uint16_t query_bound_port(int fd) noexcept {
    if (fd < 0) {
        return 0U;
    }
    sockaddr_in sa{};
    socklen_t len = sizeof(sa);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&sa), &len) != 0) {
        return 0U;
    }
    return ntohs(sa.sin_port);
}

Result<TcpListener> TcpListener::bind_and_listen(EndpointAddr local, int backlog) noexcept {
    UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        return Result<TcpListener>::err(ErrorCode::SocketError);
    }

    const int reuse = 1;
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    const sockaddr_in sa = to_sockaddr(local);
    if (::bind(fd.get(), reinterpret_cast<const sockaddr*>(&sa), sizeof(sa)) != 0) {
        return Result<TcpListener>::err(ErrorCode::SocketError);
    }

    if (::listen(fd.get(), backlog) != 0) {
        return Result<TcpListener>::err(ErrorCode::SocketError);
    }

    return Result<TcpListener>::ok(TcpListener(std::move(fd)));
}

Result<UniqueFd> TcpListener::accept_client() noexcept {
    sockaddr_in peer{};
    socklen_t len = sizeof(peer);
    const int client_fd = ::accept4(
        fd_.get(),
        reinterpret_cast<sockaddr*>(&peer),
        &len,
        SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (client_fd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return Result<UniqueFd>::err(ErrorCode::WouldBlock);
        }
        return Result<UniqueFd>::err(ErrorCode::SocketError);
    }
    enable_tcp_nodelay(client_fd);
    return Result<UniqueFd>::ok(UniqueFd(client_fd));
}

Result<TcpConnection> TcpConnection::connect_nonblocking(EndpointAddr remote) noexcept {
    UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        return Result<TcpConnection>::err(ErrorCode::SocketError);
    }
    enable_tcp_nodelay(fd.get());

    const sockaddr_in sa = to_sockaddr(remote);
    const int rc = ::connect(fd.get(), reinterpret_cast<const sockaddr*>(&sa), sizeof(sa));
    if (rc == 0) {
        return Result<TcpConnection>::ok(TcpConnection(std::move(fd), false));
    }
    if (errno == EINPROGRESS) {
        return Result<TcpConnection>::ok(TcpConnection(std::move(fd), true));
    }
    return Result<TcpConnection>::err(ErrorCode::SocketError);
}

Result<void> TcpConnection::finish_connect() noexcept {
    if (!connecting_) {
        return Result<void>::ok();
    }
    int so_err = 0;
    socklen_t len = sizeof(so_err);
    if (::getsockopt(fd_.get(), SOL_SOCKET, SO_ERROR, &so_err, &len) != 0 || so_err != 0) {
        return Result<void>::err(ErrorCode::SocketError);
    }
    connecting_ = false;
    return Result<void>::ok();
}

Result<void> TcpConnection::queue_send(std::span<const uint8_t> bytes) noexcept {
    if (!fd_.valid()) {
        return Result<void>::err(ErrorCode::InvalidState);
    }
    if (auto r = tx_buf_.push_all(bytes); r.is_err()) {
        return r;
    }
    if (connecting_) {
        return Result<void>::ok();
    }
    return flush_tx();
}

Result<void> TcpConnection::flush_tx() noexcept {
    if (!fd_.valid()) {
        return Result<void>::err(ErrorCode::InvalidState);
    }
    if (connecting_) {
        if (auto r = finish_connect(); r.is_err()) {
            return r;
        }
    }

    while (!tx_buf_.empty()) {
        const std::size_t chunk_len =
            tx_buf_.size() < flush_scratch_.size() ? tx_buf_.size() : flush_scratch_.size();
        tx_buf_.peek_copy(std::span<uint8_t>(flush_scratch_.data(), chunk_len));

        const ssize_t sent =
            ::send(fd_.get(), flush_scratch_.data(), chunk_len, MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return Result<void>::ok();
            }
            return Result<void>::err(ErrorCode::SocketError);
        }
        if (sent == 0) {
            return Result<void>::err(ErrorCode::ConnectionClosed);
        }
        tx_buf_.consume(static_cast<std::size_t>(sent));
    }
    return Result<void>::ok();
}

Result<std::size_t> TcpConnection::recv_some(std::span<uint8_t> dst) noexcept {
    if (!fd_.valid()) {
        return Result<std::size_t>::err(ErrorCode::InvalidState);
    }
    while (true) {
        const ssize_t n = ::recv(fd_.get(), dst.data(), dst.size(), 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return Result<std::size_t>::err(ErrorCode::WouldBlock);
            }
            return Result<std::size_t>::err(ErrorCode::SocketError);
        }
        if (n == 0) {
            return Result<std::size_t>::err(ErrorCode::ConnectionClosed);
        }
        return Result<std::size_t>::ok(static_cast<std::size_t>(n));
    }
}

Result<UdpSocket> UdpSocket::bind_nonblocking(EndpointAddr local) noexcept {
    UniqueFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        return Result<UdpSocket>::err(ErrorCode::SocketError);
    }

    const int reuse = 1;
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    const sockaddr_in sa = to_sockaddr(local);
    if (::bind(fd.get(), reinterpret_cast<const sockaddr*>(&sa), sizeof(sa)) != 0) {
        return Result<UdpSocket>::err(ErrorCode::SocketError);
    }

    return Result<UdpSocket>::ok(UdpSocket(std::move(fd)));
}

Result<void> UdpSocket::send_to(
    std::span<const uint8_t> datagram,
    EndpointAddr remote) noexcept {
    if (!fd_.valid()) {
        return Result<void>::err(ErrorCode::InvalidState);
    }
    const sockaddr_in sa = to_sockaddr(remote);
    const ssize_t sent = ::sendto(
        fd_.get(),
        datagram.data(),
        datagram.size(),
        MSG_NOSIGNAL,
        reinterpret_cast<const sockaddr*>(&sa),
        sizeof(sa));
    if (sent < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return Result<void>::err(ErrorCode::WouldBlock);
        }
        return Result<void>::err(ErrorCode::SocketError);
    }
    return Result<void>::ok();
}

Result<std::size_t> UdpSocket::recv_from(
    std::span<uint8_t> dst,
    EndpointAddr* out_peer) noexcept {
    if (!fd_.valid()) {
        return Result<std::size_t>::err(ErrorCode::InvalidState);
    }
    sockaddr_in peer{};
    socklen_t peer_len = sizeof(peer);
    while (true) {
        const ssize_t n = ::recvfrom(
            fd_.get(),
            dst.data(),
            dst.size(),
            0,
            reinterpret_cast<sockaddr*>(&peer),
            &peer_len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return Result<std::size_t>::err(ErrorCode::WouldBlock);
            }
            return Result<std::size_t>::err(ErrorCode::SocketError);
        }
        if (out_peer != nullptr) {
            out_peer->ipv4_host = ntohl(peer.sin_addr.s_addr);
            out_peer->port = ntohs(peer.sin_port);
        }
        return Result<std::size_t>::ok(static_cast<std::size_t>(n));
    }
}

}  // namespace icd_poc::transport
