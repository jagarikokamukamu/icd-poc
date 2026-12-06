#include <array>
#include <cstdint>
#include <gtest/gtest.h>

#include "icd/messages.hpp"

namespace {

using namespace icd_poc;
using namespace icd_poc::icd;

TEST(CodecTest, AllMessagesRoundtrip) {
    std::array<uint8_t, kMaxFrameSize> buf{};

    // 1. Heartbeat
    {
        Heartbeat hb{};
        hb.uptime_ms = 0x12345678U;
        hb.current_mode = DeviceMode::Armed;

        auto enc = encode_frame(hb, 7U, buf);
        ASSERT_TRUE(enc.is_ok());
        uint16_t seq = 0U;
        auto dec = decode_frame_Heartbeat(std::span<const uint8_t>(buf.data(), enc.value()), &seq);
        ASSERT_TRUE(dec.is_ok());
        EXPECT_EQ(seq, 7U);
        EXPECT_EQ(dec.value(), hb);
    }

    // 2. SetModeCmd
    {
        SetModeCmd cmd{};
        cmd.target_mode = DeviceMode::Running;
        cmd.safety_key = 0x5A5AU;

        auto enc = encode_frame(cmd, 42U, buf);
        ASSERT_TRUE(enc.is_ok());
        auto dec = decode_any_frame(std::span<const uint8_t>(buf.data(), enc.value()));
        ASSERT_TRUE(dec.is_ok());
        EXPECT_EQ(dec.value().header.seq_num, 42U);
        const auto* out = std::get_if<SetModeCmd>(&dec.value().message);
        ASSERT_NE(out, nullptr);
        EXPECT_EQ(*out, cmd);
    }

    // 3. WriteParamsCmd (0 items and max 8 items)
    {
        WriteParamsCmd empty_cmd{};
        empty_cmd.apply_immediately = 0U;
        empty_cmd.params_count = 0U;
        // Unused tail element intentionally dirty to verify count-aware operator==
        empty_cmd.params[3] = ParamEntry{999U, -123};

        auto enc0 = encode_frame(empty_cmd, 10U, buf);
        ASSERT_TRUE(enc0.is_ok());
        EXPECT_EQ(enc0.value(), kHeaderSize + 2U + kCrcSize);

        auto dec0 = decode_frame_WriteParamsCmd(std::span<const uint8_t>(buf.data(), enc0.value()));
        ASSERT_TRUE(dec0.is_ok());
        EXPECT_EQ(dec0.value(), empty_cmd);

        WriteParamsCmd full_cmd{};
        full_cmd.apply_immediately = 1U;
        full_cmd.params_count = 8U;
        for (uint8_t i = 0U; i < 8U; ++i) {
            full_cmd.params[i] = ParamEntry{
                static_cast<uint16_t>(i + 1U),
                static_cast<int16_t>(-1000 + static_cast<int>(i) * 250)};
        }
        auto enc8 = encode_frame(full_cmd, 11U, buf);
        ASSERT_TRUE(enc8.is_ok());
        auto dec8 = decode_frame_WriteParamsCmd(std::span<const uint8_t>(buf.data(), enc8.value()));
        ASSERT_TRUE(dec8.is_ok());
        EXPECT_EQ(dec8.value(), full_cmd);
    }

    // 4. CommandAck
    {
        CommandAck ack{};
        ack.ack_seq_num = 999U;
        ack.ref_msg_id = static_cast<uint8_t>(MsgId::WriteParamsCmd);
        ack.status = AckStatus::OutOfRange;
        ack.resulting_mode = DeviceMode::Fault;

        auto enc = encode_frame(ack, 1000U, buf);
        ASSERT_TRUE(enc.is_ok());
        auto dec = decode_frame_CommandAck(std::span<const uint8_t>(buf.data(), enc.value()));
        ASSERT_TRUE(dec.is_ok());
        EXPECT_EQ(dec.value(), ack);
    }
}

TEST(CodecTest, LittleEndianAndBitfieldsExactWireLayout) {
    SensorTelemetry tel{};
    tel.timestamp_us = 0x0102030405060708ULL;
    // Verify inline bitfield generates type-safe nested struct SensorTelemetry::StatusFlags
    SensorTelemetry::StatusFlags flags{};
    flags.set_power_good(true);
    flags.set_sensor_ready(false);
    flags.set_over_temp_warn(true);
    flags.set_comm_degraded(false);
    ASSERT_TRUE(flags.set_active_bank(3U).is_ok());
    EXPECT_EQ(flags.set_active_bank(4U).error(), ErrorCode::ValueOutOfRange);
    tel.status_flags = flags;

    tel.mode = DeviceMode::Running;
    tel.temperature_cdeg = -5500;  // 0xEA84 -> LE wire bytes: 0x84, 0xEA
    tel.position_mm = -500000;
    tel.voltage_mv = 36000U;

    std::array<uint8_t, kMaxFrameSize> buf{};
    auto enc = encode_frame(tel, 0xBEEFU, buf);
    ASSERT_TRUE(enc.is_ok());

    // Payload starts at offset 8:
    // [8..15]: timestamp_us (8B BE)
    // [16]: status_flags = bit0(1) | bit2(4) | bank(3 << 4 = 0x30) = 0x35
    // [17]: mode = Running (2)
    // [18..19]: temperature_cdeg (-5500 = 0xEA84 in LE -> 0x84, 0xEA)
    EXPECT_EQ(buf[8], 0x01U);
    EXPECT_EQ(buf[15], 0x08U);
    EXPECT_EQ(buf[16], 0x35U);
    EXPECT_EQ(buf[17], 0x02U);
    EXPECT_EQ(buf[18], 0x84U);
    EXPECT_EQ(buf[19], 0xEAU);

    uint16_t seq = 0U;
    auto dec = decode_frame_SensorTelemetry(std::span<const uint8_t>(buf.data(), enc.value()), &seq);
    ASSERT_TRUE(dec.is_ok());
    EXPECT_EQ(seq, 0xBEEFU);
    EXPECT_TRUE(dec.value().status_flags.power_good());
    EXPECT_FALSE(dec.value().status_flags.sensor_ready());
    EXPECT_TRUE(dec.value().status_flags.over_temp_warn());
    EXPECT_EQ(dec.value().status_flags.active_bank(), 3U);
    EXPECT_EQ(dec.value().temperature_cdeg, -5500);
}

TEST(CodecTest, RejectsInvalidInputsDeterministically) {
    std::array<uint8_t, kMaxFrameSize> buf{};

    // Out-of-range on encode
    {
        SensorTelemetry bad_tel{};
        bad_tel.temperature_cdeg = 15001;  // max is 15000
        EXPECT_EQ(encode_frame(bad_tel, 1U, buf).error(), ErrorCode::ValueOutOfRange);
    }

    // Array count exceeded on encode
    {
        WriteParamsCmd bad_arr{};
        bad_arr.params_count = 9U;  // max is 8
        EXPECT_EQ(encode_frame(bad_arr, 1U, buf).error(), ErrorCode::ArrayCountExceeded);
    }

    // Invalid enum on encode
    {
        Heartbeat bad_enum{};
        bad_enum.current_mode = static_cast<DeviceMode>(99U);
        EXPECT_EQ(encode_frame(bad_enum, 1U, buf).error(), ErrorCode::InvalidEnumValue);
    }

    // Buffer too small
    {
        Heartbeat hb{};
        std::array<uint8_t, 9U> tiny{};
        EXPECT_EQ(encode_frame(hb, 1U, tiny).error(), ErrorCode::BufferTooSmall);
    }

    // Corrupt valid frame to verify header/CRC/enum/payload mismatch checks
    Heartbeat good_hb{};
    good_hb.uptime_ms = 100U;
    good_hb.current_mode = DeviceMode::Idle;
    const std::size_t frame_len = encode_frame(good_hb, 1U, buf).value();

    // 1. CRC bit flip
    {
        auto copy = buf;
        copy[frame_len - 1U] ^= 0x01U;
        EXPECT_EQ(
            decode_any_frame(std::span<const uint8_t>(copy.data(), frame_len)).error(),
            ErrorCode::CrcMismatch);
    }

    // 2. Invalid sync
    {
        auto copy = buf;
        copy[0] = 0x00U;
        EXPECT_EQ(
            decode_any_frame(std::span<const uint8_t>(copy.data(), frame_len)).error(),
            ErrorCode::InvalidSync);
    }

    // 3. Unsupported version
    {
        auto copy = buf;
        copy[2] = 99U;
        EXPECT_EQ(
            decode_any_frame(std::span<const uint8_t>(copy.data(), frame_len)).error(),
            ErrorCode::UnsupportedVersion);
    }

    // 4. Unknown msg_id
    {
        auto copy = buf;
        copy[3] = 0xFEU;
        EXPECT_EQ(
            decode_any_frame(std::span<const uint8_t>(copy.data(), frame_len)).error(),
            ErrorCode::UnknownMsgId);
    }

    // 5. Invalid enum on decode (with recomputed valid CRC)
    {
        auto copy = buf;
        copy[8 + 4] = 0x7FU;  // Invalid DeviceMode
        const uint16_t crc = crc16_ccitt(std::span<const uint8_t>(copy.data(), frame_len - 2U));
        copy[frame_len - 2U] = static_cast<uint8_t>((crc >> 8U) & 0xFFU);
        copy[frame_len - 1U] = static_cast<uint8_t>(crc & 0xFFU);
        EXPECT_EQ(
            decode_any_frame(std::span<const uint8_t>(copy.data(), frame_len)).error(),
            ErrorCode::InvalidEnumValue);
    }

    // 6. Payload length mismatch (extra unparsed byte inside valid CRC frame)
    {
        auto copy = buf;
        copy[7] = 6U;  // Heartbeat payload is 5B, claim 6B
        copy[8 + 4] = 0U;
        copy[8 + 5] = 0xFFU;
        const std::size_t forged_len = 8U + 6U + 2U;
        const uint16_t crc = crc16_ccitt(std::span<const uint8_t>(copy.data(), forged_len - 2U));
        copy[forged_len - 2U] = static_cast<uint8_t>((crc >> 8U) & 0xFFU);
        copy[forged_len - 1U] = static_cast<uint8_t>(crc & 0xFFU);
        EXPECT_EQ(
            decode_any_frame(std::span<const uint8_t>(copy.data(), forged_len)).error(),
            ErrorCode::PayloadLengthMismatch);
    }
}

}  // namespace
