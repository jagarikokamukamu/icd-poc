#pragma once

#include <cstdint>
#include <cstdio>
#include <span>

#include "icd_poc/core/result.hpp"

namespace icd_poc::test_support {

class PcapWriter {
public:
    PcapWriter() noexcept = default;
    ~PcapWriter() noexcept { close(); }

    PcapWriter(const PcapWriter&) = delete;
    PcapWriter& operator=(const PcapWriter&) = delete;

    PcapWriter(PcapWriter&& other) noexcept;
    PcapWriter& operator=(PcapWriter&& other) noexcept;

    static Result<PcapWriter> open(const char* path) noexcept;

    void close() noexcept;

    Result<void> write_udp_packet(
        uint32_t src_ip_host,
        uint16_t src_port,
        uint32_t dst_ip_host,
        uint16_t dst_port,
        std::span<const uint8_t> payload) noexcept;

    Result<void> write_tcp_segment(
        bool client_to_server,
        uint32_t src_ip_host,
        uint16_t src_port,
        uint32_t dst_ip_host,
        uint16_t dst_port,
        std::span<const uint8_t> payload) noexcept;

private:
    explicit PcapWriter(std::FILE* fp) noexcept : fp_(fp) {}

    Result<void> write_ethernet_ipv4_frame(
        uint8_t ip_proto,
        uint32_t src_ip_host,
        uint32_t dst_ip_host,
        std::span<const uint8_t> l4_header,
        std::span<const uint8_t> payload) noexcept;

    std::FILE* fp_ = nullptr;
    uint32_t ts_sec_ = 1700000000U;
    uint32_t ts_usec_ = 0U;
    uint32_t client_seq_ = 1000U;
    uint32_t server_seq_ = 5000U;
};

}  // namespace icd_poc::test_support
