#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace icd_poc {

namespace detail {

consteval std::array<uint16_t, 256> make_crc16_ccitt_table() noexcept {
    std::array<uint16_t, 256> table{};
    for (std::size_t i = 0; i < 256; ++i) {
        uint16_t crc = static_cast<uint16_t>(i << 8U);
        for (int bit = 0; bit < 8; ++bit) {
            if ((crc & 0x8000U) != 0U) {
                crc = static_cast<uint16_t>((crc << 1U) ^ 0x1021U);
            } else {
                crc = static_cast<uint16_t>(crc << 1U);
            }
        }
        table[i] = crc;
    }
    return table;
}

inline constexpr auto kCrc16CcittTable = make_crc16_ccitt_table();

}  // namespace detail

[[nodiscard]] constexpr uint16_t crc16_ccitt(
    std::span<const uint8_t> data,
    uint16_t init = 0xFFFFU) noexcept {
    uint16_t crc = init;
    for (const uint8_t byte : data) {
        const std::size_t idx = ((crc >> 8U) ^ byte) & 0xFFU;
        crc = static_cast<uint16_t>((crc << 8U) ^ detail::kCrc16CcittTable[idx]);
    }
    return crc;
}

namespace detail {
inline constexpr std::array<uint8_t, 9> kCheckVector = {
    '1', '2', '3', '4', '5', '6', '7', '8', '9'};
static_assert(crc16_ccitt(kCheckVector) == 0x29B1U, "CRC-16/CCITT-FALSE check failed");
}  // namespace detail

}  // namespace icd_poc
