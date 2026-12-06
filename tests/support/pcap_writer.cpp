#include "pcap_writer.hpp"

#include <array>
#include <utility>

#include "icd_poc/core/byte_io.hpp"

namespace icd_poc::test_support {

namespace {

uint16_t ipv4_checksum(std::span<const uint8_t> hdr) noexcept {
    uint32_t sum = 0U;
    for (std::size_t i = 0; i + 1U < hdr.size(); i += 2U) {
        const uint16_t word = static_cast<uint16_t>((static_cast<uint16_t>(hdr[i]) << 8U) | hdr[i + 1U]);
        sum += word;
    }
    while ((sum >> 16U) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<uint16_t>(~sum);
}

}  // namespace

PcapWriter::PcapWriter(PcapWriter&& other) noexcept
    : fp_(std::exchange(other.fp_, nullptr)),
      ts_sec_(other.ts_sec_),
      ts_usec_(other.ts_usec_),
      client_seq_(other.client_seq_),
      server_seq_(other.server_seq_) {}

PcapWriter& PcapWriter::operator=(PcapWriter&& other) noexcept {
    if (this != &other) {
        close();
        fp_ = std::exchange(other.fp_, nullptr);
        ts_sec_ = other.ts_sec_;
        ts_usec_ = other.ts_usec_;
        client_seq_ = other.client_seq_;
        server_seq_ = other.server_seq_;
    }
    return *this;
}

Result<PcapWriter> PcapWriter::open(const char* path) noexcept {
    std::FILE* fp = std::fopen(path, "wb");
    if (fp == nullptr) {
        return Result<PcapWriter>::err(ErrorCode::SocketError);
    }

    // Standard PCAP Global Header (little-endian)
    std::array<uint8_t, 24U> ghdr{};
    ByteWriter w(ghdr);
    (void)w.write_u32_le(0xA1B2C3D4U);  // Magic (microsecond resolution)
    (void)w.write_u16_le(2U);           // Major version
    (void)w.write_u16_le(4U);           // Minor version
    (void)w.write_i32_le(0);            // thiszone
    (void)w.write_u32_le(0U);           // sigfigs
    (void)w.write_u32_le(65535U);       // snaplen
    (void)w.write_u32_le(1U);           // LINKTYPE_ETHERNET

    if (std::fwrite(ghdr.data(), 1U, ghdr.size(), fp) != ghdr.size()) {
        std::fclose(fp);
        return Result<PcapWriter>::err(ErrorCode::SocketError);
    }

    return Result<PcapWriter>::ok(PcapWriter(fp));
}

void PcapWriter::close() noexcept {
    if (fp_ != nullptr) {
        std::fflush(fp_);
        std::fclose(fp_);
        fp_ = nullptr;
    }
}

Result<void> PcapWriter::write_udp_packet(
    uint32_t src_ip_host,
    uint16_t src_port,
    uint32_t dst_ip_host,
    uint16_t dst_port,
    std::span<const uint8_t> payload) noexcept {
    std::array<uint8_t, 8U> udp_hdr{};
    ByteWriter w(udp_hdr);
    (void)w.write_u16_be(src_port);
    (void)w.write_u16_be(dst_port);
    (void)w.write_u16_be(static_cast<uint16_t>(8U + payload.size()));
    (void)w.write_u16_be(0U);  // UDP checksum optional in IPv4 (0 = unused)

    return write_ethernet_ipv4_frame(17U, src_ip_host, dst_ip_host, udp_hdr, payload);
}

Result<void> PcapWriter::write_tcp_segment(
    bool client_to_server,
    uint32_t src_ip_host,
    uint16_t src_port,
    uint32_t dst_ip_host,
    uint16_t dst_port,
    std::span<const uint8_t> payload) noexcept {
    const uint32_t seq = client_to_server ? client_seq_ : server_seq_;
    const uint32_t ack = client_to_server ? server_seq_ : client_seq_;

    if (client_to_server) {
        client_seq_ += static_cast<uint32_t>(payload.size());
    } else {
        server_seq_ += static_cast<uint32_t>(payload.size());
    }

    std::array<uint8_t, 20U> tcp_hdr{};
    ByteWriter w(tcp_hdr);
    (void)w.write_u16_be(src_port);
    (void)w.write_u16_be(dst_port);
    (void)w.write_u32_be(seq);
    (void)w.write_u32_be(ack);
    (void)w.write_u8(0x50U);      // Data offset = 5 (20 bytes)
    (void)w.write_u8(0x18U);      // Flags = PSH | ACK
    (void)w.write_u16_be(65535U); // Window
    (void)w.write_u16_be(0U);     // Checksum (not validated by default in tshark)
    (void)w.write_u16_be(0U);     // Urgent pointer

    return write_ethernet_ipv4_frame(6U, src_ip_host, dst_ip_host, tcp_hdr, payload);
}

Result<void> PcapWriter::write_ethernet_ipv4_frame(
    uint8_t ip_proto,
    uint32_t src_ip_host,
    uint32_t dst_ip_host,
    std::span<const uint8_t> l4_header,
    std::span<const uint8_t> payload) noexcept {
    if (fp_ == nullptr) {
        return Result<void>::err(ErrorCode::InvalidState);
    }

    const std::size_t ip_total_len = 20U + l4_header.size() + payload.size();
    const std::size_t eth_frame_len = 14U + ip_total_len;

    // Advance synthetic timestamp by 1ms per packet
    ts_usec_ += 1000U;
    if (ts_usec_ >= 1000000U) {
        ++ts_sec_;
        ts_usec_ -= 1000000U;
    }

    std::array<uint8_t, 16U> pkt_hdr{};
    {
        ByteWriter pw(pkt_hdr);
        (void)pw.write_u32_le(ts_sec_);
        (void)pw.write_u32_le(ts_usec_);
        (void)pw.write_u32_le(static_cast<uint32_t>(eth_frame_len));
        (void)pw.write_u32_le(static_cast<uint32_t>(eth_frame_len));
    }

    std::array<uint8_t, 14U> eth_hdr = {
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02,  // Dst MAC
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01,  // Src MAC
        0x08, 0x00                           // EtherType: IPv4
    };

    std::array<uint8_t, 20U> ip_hdr{};
    {
        ByteWriter iw(ip_hdr);
        (void)iw.write_u8(0x45U);  // Version 4, IHL 5
        (void)iw.write_u8(0x00U);  // DSCP/ECN
        (void)iw.write_u16_be(static_cast<uint16_t>(ip_total_len));
        (void)iw.write_u16_be(0U);
        (void)iw.write_u16_be(0x4000U);  // Don't Fragment
        (void)iw.write_u8(64U);          // TTL
        (void)iw.write_u8(ip_proto);
        (void)iw.write_u16_be(0U);       // Checksum placeholder
        (void)iw.write_u32_be(src_ip_host);
        (void)iw.write_u32_be(dst_ip_host);

        const uint16_t csum = ipv4_checksum(ip_hdr);
        ip_hdr[10] = static_cast<uint8_t>((csum >> 8U) & 0xFFU);
        ip_hdr[11] = static_cast<uint8_t>(csum & 0xFFU);
    }

    if (std::fwrite(pkt_hdr.data(), 1U, pkt_hdr.size(), fp_) != pkt_hdr.size() ||
        std::fwrite(eth_hdr.data(), 1U, eth_hdr.size(), fp_) != eth_hdr.size() ||
        std::fwrite(ip_hdr.data(), 1U, ip_hdr.size(), fp_) != ip_hdr.size() ||
        std::fwrite(l4_header.data(), 1U, l4_header.size(), fp_) != l4_header.size() ||
        (!payload.empty() && std::fwrite(payload.data(), 1U, payload.size(), fp_) != payload.size())) {
        return Result<void>::err(ErrorCode::SocketError);
    }
    std::fflush(fp_);
    return Result<void>::ok();
}

}  // namespace icd_poc::test_support
