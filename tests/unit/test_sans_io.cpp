#include <array>
#include <cstdint>
#include <gtest/gtest.h>
#include <vector>

#include "icd_poc/protocol/controller_engine.hpp"
#include "icd_poc/protocol/device_engine.hpp"
#include "icd_poc/protocol/stream_framer.hpp"
#include "icd_poc/protocol/telemetry_tracker.hpp"

namespace {

using namespace icd_poc;
using namespace icd_poc::icd;
using namespace icd_poc::protocol;

void pump_sans_io_tcp(ControllerEngine& ctrl, DeviceEngine& dev, TimestampMs now_ms) {
    while (const RawFrame* f = ctrl.peek_tcp_tx()) {
        ASSERT_TRUE(dev.on_tcp_bytes(f->span(), now_ms).is_ok());
        ctrl.pop_tcp_tx();
    }
    while (const RawFrame* f = dev.peek_tcp_tx()) {
        ASSERT_TRUE(ctrl.on_tcp_bytes(f->span(), now_ms).is_ok());
        dev.pop_tcp_tx();
    }
}

TEST(SansIoProtocolTest, StreamFramerHandlesByteByByteCoalescedAndFalseSyncResync) {
    StreamFramer framer;

    Heartbeat hb1{100U, DeviceMode::Idle};
    SetModeCmd cmd{DeviceMode::Armed, kRequiredSafetyKey};
    Heartbeat hb2{200U, DeviceMode::Armed};

    std::array<uint8_t, kMaxFrameSize> f1{}, f2{}, f3{};
    const std::size_t n1 = encode_frame(hb1, 1U, f1).value();
    const std::size_t n2 = encode_frame(cmd, 2U, f2).value();
    const std::size_t n3 = encode_frame(hb2, 3U, f3).value();

    // Build dirty stream:
    // [3 random bytes] + [False Sync 0xAA 0x55 + invalid version 0x99] + [Frame 1] +
    // [Corrupted CRC copy of Frame 2] + [Valid Frame 2] + [Valid Frame 3]
    std::vector<uint8_t> stream = {0x11U, 0x22U, 0x33U, 0xAAU, 0x55U, 0x99U};
    stream.insert(stream.end(), f1.begin(), f1.begin() + static_cast<std::ptrdiff_t>(n1));

    auto bad_f2 = f2;
    bad_f2[n2 - 1U] ^= 0xFFU;
    stream.insert(stream.end(), bad_f2.begin(), bad_f2.begin() + static_cast<std::ptrdiff_t>(n2));

    stream.insert(stream.end(), f2.begin(), f2.begin() + static_cast<std::ptrdiff_t>(n2));
    stream.insert(stream.end(), f3.begin(), f3.begin() + static_cast<std::ptrdiff_t>(n3));

    // Feed 1 byte at a time to verify partial-read framing
    std::vector<DecodedFrame> decoded;
    for (uint8_t byte : stream) {
        ASSERT_TRUE(framer.push_bytes(std::span<const uint8_t>(&byte, 1U)).is_ok());
        while (true) {
            auto r = framer.pop_frame();
            if (r.is_err()) {
                ASSERT_EQ(r.error(), ErrorCode::NeedMoreData);
                break;
            }
            decoded.push_back(r.value());
        }
    }

    ASSERT_EQ(decoded.size(), 3U);
    EXPECT_EQ(decoded[0].header.seq_num, 1U);
    EXPECT_EQ(decoded[1].header.seq_num, 2U);
    EXPECT_EQ(decoded[2].header.seq_num, 3U);
    EXPECT_GT(framer.stats().resync_bytes_dropped, 0U);
    EXPECT_GE(framer.stats().header_errors, 1U);
    EXPECT_GE(framer.stats().crc_errors, 1U);
}

TEST(SansIoProtocolTest, TelemetryTrackerHandlesWrapAroundLossDuplicateAndOutOfOrder) {
    TelemetryTracker tracker;
    std::array<uint8_t, kMaxFrameSize> buf{};

    auto make_pkt = [&](uint16_t seq, int32_t pos) {
        SensorTelemetry t{};
        t.position_mm = pos;
        const std::size_t n = encode_frame(t, seq, buf).value();
        return tracker.on_datagram(std::span<const uint8_t>(buf.data(), n));
    };

    // Start near uint16 wrap-around: 65534 -> 65535 -> 0
    ASSERT_EQ(make_pkt(65534U, 10).value().disposition, DatagramDisposition::Accepted);
    ASSERT_EQ(make_pkt(65535U, 20).value().disposition, DatagramDisposition::Accepted);
    ASSERT_EQ(make_pkt(0U, 30).value().disposition, DatagramDisposition::Accepted);
    EXPECT_EQ(tracker.stats().sequence_gaps, 0U);

    // Jump from 0 -> 4 (3 dropped packets: 1, 2, 3)
    ASSERT_EQ(make_pkt(4U, 40).value().disposition, DatagramDisposition::Accepted);
    EXPECT_EQ(tracker.stats().sequence_gaps, 3U);

    // Duplicate seq 4
    ASSERT_EQ(make_pkt(4U, 40).value().disposition, DatagramDisposition::DuplicateDropped);
    EXPECT_EQ(tracker.stats().duplicate_packets, 1U);

    // Delayed out-of-order seq 2 must be dropped without overwriting latest position (40)
    ASSERT_EQ(make_pkt(2U, 999).value().disposition, DatagramDisposition::OutOfOrderDropped);
    EXPECT_EQ(tracker.stats().out_of_order_packets, 1U);
    EXPECT_EQ(tracker.latest().position_mm, 40);
}

TEST(SansIoProtocolTest, StateMachineTransitionsAckTimeoutAndHeartbeatFaultZeroSleep) {
    DeviceConfig dev_cfg{200U, 600U, 50U};
    ControllerConfig ctrl_cfg{200U, 600U, 300U};

    TimestampMs now = 1000U;
    DeviceEngine dev(dev_cfg, now);
    ControllerEngine ctrl(ctrl_cfg, now);

    dev.on_tcp_connected(now);
    ctrl.on_tcp_connected(now);
    dev.on_tick(now);
    ctrl.on_tick(now);
    pump_sans_io_tcp(ctrl, dev, now);

    // 1. Direct Idle -> Running transition must be rejected with InvalidState
    now += 10U;
    ASSERT_TRUE(ctrl.send_set_mode(DeviceMode::Running, kRequiredSafetyKey, now).is_ok());
    pump_sans_io_tcp(ctrl, dev, now);
    ASSERT_TRUE(ctrl.has_last_ack());
    EXPECT_EQ(ctrl.last_ack().status, AckStatus::InvalidState);
    EXPECT_EQ(dev.mode(), DeviceMode::Idle);

    // 2. Wrong safety key on Idle -> Armed must be Rejected
    now += 10U;
    ASSERT_TRUE(ctrl.send_set_mode(DeviceMode::Armed, 0x0000U, now).is_ok());
    pump_sans_io_tcp(ctrl, dev, now);
    EXPECT_EQ(ctrl.last_ack().status, AckStatus::Rejected);
    EXPECT_EQ(dev.mode(), DeviceMode::Idle);

    // 3. Valid Idle -> Armed -> Running + WriteParamsCmd
    now += 10U;
    ASSERT_TRUE(ctrl.send_set_mode(DeviceMode::Armed, kRequiredSafetyKey, now).is_ok());
    pump_sans_io_tcp(ctrl, dev, now);
    EXPECT_EQ(ctrl.last_ack().status, AckStatus::Ok);
    EXPECT_EQ(dev.mode(), DeviceMode::Armed);

    WriteParamsCmd wp{};
    wp.apply_immediately = 1U;
    wp.params_count = 2U;
    wp.params[0] = ParamEntry{10U, 4321};
    wp.params[1] = ParamEntry{20U, -777};
    now += 10U;
    ASSERT_TRUE(ctrl.send_write_params(wp, now).is_ok());
    pump_sans_io_tcp(ctrl, dev, now);
    EXPECT_EQ(ctrl.last_ack().status, AckStatus::Ok);
    EXPECT_EQ(dev.get_param(10U), 4321);
    EXPECT_EQ(dev.get_param(20U), -777);

    now += 10U;
    ASSERT_TRUE(ctrl.send_set_mode(DeviceMode::Running, kRequiredSafetyKey, now).is_ok());
    pump_sans_io_tcp(ctrl, dev, now);
    EXPECT_EQ(dev.mode(), DeviceMode::Running);

    // 4. Simulate ACK loss: send command, drop TX frame, advance virtual clock by 300ms
    now += 10U;
    ASSERT_TRUE(ctrl.send_set_mode(DeviceMode::Armed, kRequiredSafetyKey, now).is_ok());
    ctrl.pop_tcp_tx();  // Drop command frame
    EXPECT_TRUE(ctrl.has_pending_command());
    now += 300U;
    ctrl.on_tick(now);
    EXPECT_FALSE(ctrl.has_pending_command());
    EXPECT_EQ(ctrl.stats().ack_timeouts, 1U);

    // 5. Simulate Heartbeat silence for 600ms -> Device transitions to Fault
    now += 600U;
    dev.on_tick(now);
    EXPECT_EQ(dev.mode(), DeviceMode::Fault);
    EXPECT_EQ(dev.stats().heartbeat_timeouts, 1U);

    // 6. Recover Fault -> Idle via SetModeCmd(Idle)
    ctrl.pop_tcp_tx();
    while (ctrl.peek_tcp_tx() != nullptr) {
        ctrl.pop_tcp_tx();
    }
    ASSERT_TRUE(ctrl.send_set_mode(DeviceMode::Idle, 0U, now).is_ok());
    pump_sans_io_tcp(ctrl, dev, now);
    EXPECT_EQ(dev.mode(), DeviceMode::Idle);
}

}  // namespace
