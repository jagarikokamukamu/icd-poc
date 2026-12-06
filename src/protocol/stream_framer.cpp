#include "icd_poc/protocol/stream_framer.hpp"

namespace icd_poc::protocol {

Result<void> StreamFramer::push_bytes(std::span<const uint8_t> chunk) noexcept {
    auto r = rx_buf_.push_all(chunk);
    if (r.is_err()) {
        ++stats_.buffer_overflows;
    }
    return r;
}

Result<icd::DecodedFrame> StreamFramer::pop_frame() noexcept {
    while (true) {
        if (rx_buf_.size() < 2U) {
            return Result<icd::DecodedFrame>::err(ErrorCode::NeedMoreData);
        }

        const uint16_t sync = static_cast<uint16_t>(
            (static_cast<uint16_t>(rx_buf_.peek_at(0U)) << 8U) | rx_buf_.peek_at(1U));
        if (sync != icd::kSyncWord) {
            rx_buf_.consume(1U);
            ++stats_.resync_bytes_dropped;
            continue;
        }

        if (rx_buf_.size() < icd::kHeaderSize) {
            return Result<icd::DecodedFrame>::err(ErrorCode::NeedMoreData);
        }

        rx_buf_.peek_copy(std::span<uint8_t>(scratch_.data(), icd::kHeaderSize));
        ByteReader hdr_reader(std::span<const uint8_t>(scratch_.data(), icd::kHeaderSize));
        auto hdr_r = icd::decode_header(hdr_reader);
        if (hdr_r.is_err()) {
            // False sync or corrupted header; slide by 1 byte to resynchronize.
            ++stats_.header_errors;
            ++stats_.resync_bytes_dropped;
            rx_buf_.consume(1U);
            continue;
        }

        const std::size_t total_len =
            icd::kHeaderSize + hdr_r.value().payload_len + icd::kCrcSize;
        if (rx_buf_.size() < total_len) {
            return Result<icd::DecodedFrame>::err(ErrorCode::NeedMoreData);
        }

        rx_buf_.peek_copy(std::span<uint8_t>(scratch_.data(), total_len));
        auto dec_r = icd::decode_any_frame(std::span<const uint8_t>(scratch_.data(), total_len));
        if (dec_r.is_err()) {
            if (dec_r.error() == ErrorCode::CrcMismatch) {
                ++stats_.crc_errors;
                ++stats_.resync_bytes_dropped;
                rx_buf_.consume(1U);
                continue;
            }
            // Frame boundaries and CRC were valid, but application payload validation failed.
            ++stats_.payload_errors;
            rx_buf_.consume(total_len);
            return dec_r;
        }

        ++stats_.frames_decoded;
        rx_buf_.consume(total_len);
        return dec_r;
    }
}

void StreamFramer::reset() noexcept {
    rx_buf_.clear();
}

}  // namespace icd_poc::protocol
