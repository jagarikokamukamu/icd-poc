#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <gtest/gtest.h>
#include <sstream>
#include <string>
#include <vector>

#include "icd/messages.hpp"

namespace {

using namespace icd_poc;
using namespace icd_poc::icd;

uint8_t hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return static_cast<uint8_t>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<uint8_t>(10 + (c - 'a'));
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<uint8_t>(10 + (c - 'A'));
    }
    return 0U;
}

std::vector<uint8_t> parse_hex(const std::string& hex) {
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2U);
    for (std::size_t i = 0; i + 1U < hex.size(); i += 2U) {
        out.push_back(static_cast<uint8_t>((hex_nibble(hex[i]) << 4U) | hex_nibble(hex[i + 1U])));
    }
    return out;
}

std::string to_hex(std::span<const uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2U);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

std::string run_capture_stdout(const std::string& cmd, int* out_rc = nullptr) {
    FILE* pipe = ::popen(cmd.c_str(), "r");
    if (pipe == nullptr) {
        if (out_rc != nullptr) {
            *out_rc = -1;
        }
        return {};
    }
    std::string output;
    std::array<char, 512> chunk{};
    while (std::fgets(chunk.data(), static_cast<int>(chunk.size()), pipe) != nullptr) {
        output.append(chunk.data());
    }
    const int status = ::pclose(pipe);
    if (out_rc != nullptr) {
        *out_rc = status;
    }
    return output;
}

TEST(CrossLanguageSymmetryTest, PythonGoldenVectorsDecodeInCppAndMatchFields) {
    const std::string cmd =
        std::string("PYTHONPATH=\"") + ICD_SOURCE_DIR + "/tools/icd_gen/src\" \"" +
        ICD_UV_EXECUTABLE + "\" run --no-sync python -m icd_gen.cli golden-vectors --tsv --icd \"" +
        ICD_SOURCE_DIR + "/icd/device_protocol.yaml\"";

    int rc = -1;
    const std::string tsv = run_capture_stdout(cmd, &rc);
    ASSERT_EQ(rc, 0);
    ASSERT_FALSE(tsv.empty());

    std::istringstream iss(tsv);
    std::string line;
    int count = 0;
    while (std::getline(iss, line)) {
        if (line.empty()) {
            continue;
        }
        const auto tab1 = line.find('\t');
        const auto tab2 = line.find('\t', tab1 + 1U);
        ASSERT_NE(tab1, std::string::npos);
        ASSERT_NE(tab2, std::string::npos);

        const std::string msg_name = line.substr(0U, tab1);
        const auto expected_seq = static_cast<uint16_t>(std::stoul(line.substr(tab1 + 1U, tab2 - tab1 - 1U)));
        const std::vector<uint8_t> raw = parse_hex(line.substr(tab2 + 1U));

        auto dec = decode_any_frame(raw);
        ASSERT_TRUE(dec.is_ok()) << "Failed on golden vector: " << msg_name;
        EXPECT_EQ(dec.value().header.seq_num, expected_seq);

        if (msg_name == "Heartbeat") {
            const auto* m = std::get_if<Heartbeat>(&dec.value().message);
            ASSERT_NE(m, nullptr);
            EXPECT_EQ(m->uptime_ms, 12345678U);
            EXPECT_EQ(m->current_mode, DeviceMode::Armed);
        } else if (msg_name == "SetModeCmd") {
            const auto* m = std::get_if<SetModeCmd>(&dec.value().message);
            ASSERT_NE(m, nullptr);
            EXPECT_EQ(m->target_mode, DeviceMode::Running);
            EXPECT_EQ(m->safety_key, 0x5A5AU);
        } else if (msg_name == "WriteParamsCmd") {
            const auto* m = std::get_if<WriteParamsCmd>(&dec.value().message);
            ASSERT_NE(m, nullptr);
            EXPECT_EQ(m->apply_immediately, 1U);
            ASSERT_EQ(m->params_count, 3U);
            EXPECT_EQ(m->params[0].param_id, 1U);
            EXPECT_EQ(m->params[0].param_value, -10000);
            EXPECT_EQ(m->params[2].param_id, 1000U);
            EXPECT_EQ(m->params[2].param_value, 9999);
        } else if (msg_name == "CommandAck") {
            const auto* m = std::get_if<CommandAck>(&dec.value().message);
            ASSERT_NE(m, nullptr);
            EXPECT_EQ(m->ack_seq_num, 100U);
            EXPECT_EQ(m->ref_msg_id, 0x11U);
            EXPECT_EQ(m->status, AckStatus::Ok);
        } else if (msg_name == "SensorTelemetry") {
            const auto* m = std::get_if<SensorTelemetry>(&dec.value().message);
            ASSERT_NE(m, nullptr);
            EXPECT_EQ(m->timestamp_us, 9876543210123ULL);
            EXPECT_TRUE(m->status_flags.power_good());
            EXPECT_TRUE(m->status_flags.sensor_ready());
            EXPECT_FALSE(m->status_flags.over_temp_warn());
            EXPECT_TRUE(m->status_flags.comm_degraded());
            EXPECT_EQ(m->status_flags.active_bank(), 2U);
            EXPECT_EQ(m->temperature_cdeg, -1234);
            EXPECT_EQ(m->position_mm, -250000);
            EXPECT_EQ(m->voltage_mv, 24150U);
        }

        // Re-encode in C++ and verify byte-for-byte identity with Python reference output!
        std::array<uint8_t, kMaxFrameSize> reencoded{};
        std::size_t re_len = 0U;
        if (const auto* hb = std::get_if<Heartbeat>(&dec.value().message)) {
            re_len = encode_frame(*hb, expected_seq, reencoded).value();
        } else if (const auto* sm = std::get_if<SetModeCmd>(&dec.value().message)) {
            re_len = encode_frame(*sm, expected_seq, reencoded).value();
        } else if (const auto* wp = std::get_if<WriteParamsCmd>(&dec.value().message)) {
            re_len = encode_frame(*wp, expected_seq, reencoded).value();
        } else if (const auto* ca = std::get_if<CommandAck>(&dec.value().message)) {
            re_len = encode_frame(*ca, expected_seq, reencoded).value();
        } else if (const auto* st = std::get_if<SensorTelemetry>(&dec.value().message)) {
            re_len = encode_frame(*st, expected_seq, reencoded).value();
        }
        ASSERT_EQ(re_len, raw.size());
        EXPECT_EQ(std::memcmp(reencoded.data(), raw.data(), raw.size()), 0)
            << "Byte mismatch on " << msg_name;

        ++count;
    }
    EXPECT_EQ(count, 5);
}

TEST(CrossLanguageSymmetryTest, CppEncodedFrameVerifiedByPythonReferenceDecoder) {
    SensorTelemetry tel{};
    tel.timestamp_us = 555666777ULL;
    tel.status_flags.set_power_good(true);
    tel.status_flags.set_over_temp_warn(true);
    ASSERT_TRUE(tel.status_flags.set_active_bank(3U).is_ok());
    tel.mode = DeviceMode::Armed;
    tel.temperature_cdeg = -4321;
    tel.position_mm = 123456;
    tel.voltage_mv = 28000U;

    std::array<uint8_t, kMaxFrameSize> buf{};
    auto enc = encode_frame(tel, 777U, buf);
    ASSERT_TRUE(enc.is_ok());
    const std::string hex = to_hex(std::span<const uint8_t>(buf.data(), enc.value()));

    const std::string cmd =
        std::string("PYTHONPATH=\"") + ICD_SOURCE_DIR + "/tools/icd_gen/src\" \"" +
        ICD_UV_EXECUTABLE + "\" run --no-sync python -m icd_gen.cli verify-hex --icd \"" +
        ICD_SOURCE_DIR + "/icd/device_protocol.yaml\" --expected-msg SensorTelemetry "
        "--expected-seq 777 --hex " + hex;

    int rc = -1;
    const std::string out = run_capture_stdout(cmd, &rc);
    EXPECT_EQ(rc, 0) << "Python verify-hex failed: " << out;
    EXPECT_NE(out.find("-4321"), std::string::npos);
}

}  // namespace
