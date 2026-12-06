#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

#include "icd_poc/core/error.hpp"
#include "icd_poc/core/result.hpp"

namespace icd_poc {

class ByteWriter {
public:
    constexpr explicit ByteWriter(std::span<uint8_t> buffer) noexcept : buf_(buffer), pos_(0) {}

    [[nodiscard]] constexpr std::size_t size() const noexcept { return pos_; }
    [[nodiscard]] constexpr std::size_t remaining() const noexcept { return buf_.size() - pos_; }
    [[nodiscard]] constexpr std::span<const uint8_t> written() const noexcept {
        return buf_.subspan(0, pos_);
    }

    constexpr Result<void> write_u8(uint8_t v) noexcept {
        if (remaining() < 1U) {
            return Result<void>::err(ErrorCode::BufferTooSmall);
        }
        buf_[pos_++] = v;
        return Result<void>::ok();
    }

    constexpr Result<void> write_i8(int8_t v) noexcept {
        return write_u8(static_cast<uint8_t>(v));
    }

    constexpr Result<void> write_u16_be(uint16_t v) noexcept {
        if (remaining() < 2U) {
            return Result<void>::err(ErrorCode::BufferTooSmall);
        }
        buf_[pos_++] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
        buf_[pos_++] = static_cast<uint8_t>(v & 0xFFU);
        return Result<void>::ok();
    }

    constexpr Result<void> write_u16_le(uint16_t v) noexcept {
        if (remaining() < 2U) {
            return Result<void>::err(ErrorCode::BufferTooSmall);
        }
        buf_[pos_++] = static_cast<uint8_t>(v & 0xFFU);
        buf_[pos_++] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
        return Result<void>::ok();
    }

    constexpr Result<void> write_i16_be(int16_t v) noexcept {
        return write_u16_be(static_cast<uint16_t>(v));
    }

    constexpr Result<void> write_i16_le(int16_t v) noexcept {
        return write_u16_le(static_cast<uint16_t>(v));
    }

    constexpr Result<void> write_u32_be(uint32_t v) noexcept {
        if (remaining() < 4U) {
            return Result<void>::err(ErrorCode::BufferTooSmall);
        }
        buf_[pos_++] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
        buf_[pos_++] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
        buf_[pos_++] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
        buf_[pos_++] = static_cast<uint8_t>(v & 0xFFU);
        return Result<void>::ok();
    }

    constexpr Result<void> write_u32_le(uint32_t v) noexcept {
        if (remaining() < 4U) {
            return Result<void>::err(ErrorCode::BufferTooSmall);
        }
        buf_[pos_++] = static_cast<uint8_t>(v & 0xFFU);
        buf_[pos_++] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
        buf_[pos_++] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
        buf_[pos_++] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
        return Result<void>::ok();
    }

    constexpr Result<void> write_i32_be(int32_t v) noexcept {
        return write_u32_be(static_cast<uint32_t>(v));
    }

    constexpr Result<void> write_i32_le(int32_t v) noexcept {
        return write_u32_le(static_cast<uint32_t>(v));
    }

    constexpr Result<void> write_u64_be(uint64_t v) noexcept {
        if (remaining() < 8U) {
            return Result<void>::err(ErrorCode::BufferTooSmall);
        }
        for (int shift = 56; shift >= 0; shift -= 8) {
            buf_[pos_++] = static_cast<uint8_t>((v >> static_cast<unsigned>(shift)) & 0xFFU);
        }
        return Result<void>::ok();
    }

    constexpr Result<void> write_u64_le(uint64_t v) noexcept {
        if (remaining() < 8U) {
            return Result<void>::err(ErrorCode::BufferTooSmall);
        }
        for (unsigned shift = 0; shift < 64U; shift += 8U) {
            buf_[pos_++] = static_cast<uint8_t>((v >> shift) & 0xFFU);
        }
        return Result<void>::ok();
    }

    constexpr Result<void> write_i64_be(int64_t v) noexcept {
        return write_u64_be(static_cast<uint64_t>(v));
    }

    constexpr Result<void> write_i64_le(int64_t v) noexcept {
        return write_u64_le(static_cast<uint64_t>(v));
    }

    constexpr Result<void> write_bytes(std::span<const uint8_t> src) noexcept {
        if (remaining() < src.size()) {
            return Result<void>::err(ErrorCode::BufferTooSmall);
        }
        std::copy(src.begin(), src.end(), buf_.begin() + static_cast<std::ptrdiff_t>(pos_));
        pos_ += src.size();
        return Result<void>::ok();
    }

private:
    std::span<uint8_t> buf_;
    std::size_t pos_;
};

class ByteReader {
public:
    constexpr explicit ByteReader(std::span<const uint8_t> buffer) noexcept
        : buf_(buffer), pos_(0) {}

    [[nodiscard]] constexpr std::size_t position() const noexcept { return pos_; }
    [[nodiscard]] constexpr std::size_t remaining() const noexcept { return buf_.size() - pos_; }
    [[nodiscard]] constexpr bool empty() const noexcept { return pos_ == buf_.size(); }

    constexpr Result<uint8_t> read_u8() noexcept {
        if (remaining() < 1U) {
            return Result<uint8_t>::err(ErrorCode::UnexpectedEof);
        }
        return Result<uint8_t>::ok(buf_[pos_++]);
    }

    constexpr Result<int8_t> read_i8() noexcept {
        auto r = read_u8();
        if (r.is_err()) {
            return Result<int8_t>::err(r.error());
        }
        return Result<int8_t>::ok(static_cast<int8_t>(r.value()));
    }

    constexpr Result<uint16_t> read_u16_be() noexcept {
        if (remaining() < 2U) {
            return Result<uint16_t>::err(ErrorCode::UnexpectedEof);
        }
        const uint16_t hi = buf_[pos_++];
        const uint16_t lo = buf_[pos_++];
        return Result<uint16_t>::ok(static_cast<uint16_t>((hi << 8U) | lo));
    }

    constexpr Result<uint16_t> read_u16_le() noexcept {
        if (remaining() < 2U) {
            return Result<uint16_t>::err(ErrorCode::UnexpectedEof);
        }
        const uint16_t lo = buf_[pos_++];
        const uint16_t hi = buf_[pos_++];
        return Result<uint16_t>::ok(static_cast<uint16_t>((hi << 8U) | lo));
    }

    constexpr Result<int16_t> read_i16_be() noexcept {
        auto r = read_u16_be();
        if (r.is_err()) {
            return Result<int16_t>::err(r.error());
        }
        return Result<int16_t>::ok(static_cast<int16_t>(r.value()));
    }

    constexpr Result<int16_t> read_i16_le() noexcept {
        auto r = read_u16_le();
        if (r.is_err()) {
            return Result<int16_t>::err(r.error());
        }
        return Result<int16_t>::ok(static_cast<int16_t>(r.value()));
    }

    constexpr Result<uint32_t> read_u32_be() noexcept {
        if (remaining() < 4U) {
            return Result<uint32_t>::err(ErrorCode::UnexpectedEof);
        }
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            v = (v << 8U) | buf_[pos_++];
        }
        return Result<uint32_t>::ok(v);
    }

    constexpr Result<uint32_t> read_u32_le() noexcept {
        if (remaining() < 4U) {
            return Result<uint32_t>::err(ErrorCode::UnexpectedEof);
        }
        uint32_t v = 0;
        for (unsigned shift = 0; shift < 32U; shift += 8U) {
            v |= static_cast<uint32_t>(buf_[pos_++]) << shift;
        }
        return Result<uint32_t>::ok(v);
    }

    constexpr Result<int32_t> read_i32_be() noexcept {
        auto r = read_u32_be();
        if (r.is_err()) {
            return Result<int32_t>::err(r.error());
        }
        return Result<int32_t>::ok(static_cast<int32_t>(r.value()));
    }

    constexpr Result<int32_t> read_i32_le() noexcept {
        auto r = read_u32_le();
        if (r.is_err()) {
            return Result<int32_t>::err(r.error());
        }
        return Result<int32_t>::ok(static_cast<int32_t>(r.value()));
    }

    constexpr Result<uint64_t> read_u64_be() noexcept {
        if (remaining() < 8U) {
            return Result<uint64_t>::err(ErrorCode::UnexpectedEof);
        }
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) {
            v = (v << 8U) | buf_[pos_++];
        }
        return Result<uint64_t>::ok(v);
    }

    constexpr Result<uint64_t> read_u64_le() noexcept {
        if (remaining() < 8U) {
            return Result<uint64_t>::err(ErrorCode::UnexpectedEof);
        }
        uint64_t v = 0;
        for (unsigned shift = 0; shift < 64U; shift += 8U) {
            v |= static_cast<uint64_t>(buf_[pos_++]) << shift;
        }
        return Result<uint64_t>::ok(v);
    }

    constexpr Result<int64_t> read_i64_be() noexcept {
        auto r = read_u64_be();
        if (r.is_err()) {
            return Result<int64_t>::err(r.error());
        }
        return Result<int64_t>::ok(static_cast<int64_t>(r.value()));
    }

    constexpr Result<int64_t> read_i64_le() noexcept {
        auto r = read_u64_le();
        if (r.is_err()) {
            return Result<int64_t>::err(r.error());
        }
        return Result<int64_t>::ok(static_cast<int64_t>(r.value()));
    }

    constexpr Result<std::span<const uint8_t>> read_bytes(std::size_t len) noexcept {
        if (remaining() < len) {
            return Result<std::span<const uint8_t>>::err(ErrorCode::UnexpectedEof);
        }
        const auto slice = buf_.subspan(pos_, len);
        pos_ += len;
        return Result<std::span<const uint8_t>>::ok(slice);
    }

private:
    std::span<const uint8_t> buf_;
    std::size_t pos_;
};

}  // namespace icd_poc
