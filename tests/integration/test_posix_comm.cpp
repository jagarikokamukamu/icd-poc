#include <cstdint>
#include <gtest/gtest.h>

#include "../support/pcap_writer.hpp"
#include "icd_poc/transport/event_loop.hpp"
#include "icd_poc/transport/node_endpoint.hpp"

namespace {

using namespace icd_poc;
using namespace icd_poc::icd;
using namespace icd_poc::protocol;
using namespace icd_poc::transport;
using namespace icd_poc::test_support;

struct TapContext {
    PcapWriter* pcap = nullptr;
    uint16_t real_device_tcp_port = 0U;
};

void record_to_pcap(
    void* user,
    bool is_tcp,
    uint16_t src_port,
    uint16_t dst_port,
    std::span<const uint8_t> payload) noexcept {
    auto* ctx = static_cast<TapContext*>(user);
    if (ctx == nullptr || ctx->pcap == nullptr) {
        return;
    }
    constexpr uint32_t kLoopback = 0x7F000001U;
    if (is_tcp) {
        const bool from_device = (src_port == ctx->real_device_tcp_port);
        const uint16_t mapped_src = from_device ? kDefaultTcpPort : 45000U;
        const uint16_t mapped_dst = from_device ? 45000U : kDefaultTcpPort;
        const bool client_to_server = !from_device;

        // Intentionally split WriteParamsCmd into 2 TCP segments in PCAP
        // to test Wireshark Lua Dissector TCP reassembly (desegment_len)!
        if (client_to_server && payload.size() > 8U &&
            payload[3] == static_cast<uint8_t>(MsgId::WriteParamsCmd)) {
            const std::size_t split_at = 5U;  // Split right inside the 8-byte header
            (void)ctx->pcap->write_tcp_segment(
                true, kLoopback, mapped_src, kLoopback, mapped_dst, payload.subspan(0U, split_at));
            (void)ctx->pcap->write_tcp_segment(
                true, kLoopback, mapped_src, kLoopback, mapped_dst, payload.subspan(split_at));
            return;
        }

        (void)ctx->pcap->write_tcp_segment(
            client_to_server, kLoopback, mapped_src, kLoopback, mapped_dst, payload);
    } else {
        (void)ctx->pcap->write_udp_packet(
            kLoopback, 46000U, kLoopback, kDefaultUdpPort, payload);
    }
    (void)dst_port;
}

TEST(PosixIntegrationTest, EndToEndControlAndTelemetryWithPcapExport) {
    auto pcap_r = PcapWriter::open(ICD_TEST_PCAP_PATH);
    ASSERT_TRUE(pcap_r.is_ok());
    PcapWriter pcap = std::move(pcap_r.value());

    auto loop_r = PosixEventLoop::create();
    ASSERT_TRUE(loop_r.is_ok());
    PosixEventLoop loop = std::move(loop_r.value());

    DeviceConfig dev_cfg{80U, 500U, 20U};
    ControllerConfig ctrl_cfg{80U, 500U, 250U};

    auto dev_r = DeviceNodeEndpoint::create(
        loop,
        EndpointAddr{0x7F000001U, 0U},
        EndpointAddr{0x7F000001U, 0U},
        EndpointAddr{0x7F000001U, 0U},
        dev_cfg);
    ASSERT_TRUE(dev_r.is_ok());
    DeviceNodeEndpoint dev = std::move(dev_r.value());
    dev.engine().set_simulated_sensors(-1234, 77777, 24500U);

    auto ctrl_r = ControllerNodeEndpoint::create(
        loop,
        EndpointAddr{0x7F000001U, dev.tcp_listen_port()},
        EndpointAddr{0x7F000001U, 0U},
        ctrl_cfg);
    ASSERT_TRUE(ctrl_r.is_ok());
    ControllerNodeEndpoint ctrl = std::move(ctrl_r.value());

    dev.set_udp_target(EndpointAddr{0x7F000001U, ctrl.udp_local_port()});

    TapContext tap_ctx{&pcap, dev.tcp_listen_port()};
    dev.set_wire_tap(&record_to_pcap, &tap_ctx);
    ctrl.set_wire_tap(&record_to_pcap, &tap_ctx);

    ASSERT_TRUE(dev.attach_to_loop().is_ok());
    ASSERT_TRUE(ctrl.attach_to_loop().is_ok());

    enum class Step {
        WaitConnected,
        SendArmed,
        WaitArmedAck,
        SendWriteParams,
        WaitParamsAck,
        SendRunning,
        WaitRunningAndTelemetry,
        Done,
    };

    Step step = Step::WaitConnected;
    const TimestampMs start_ms = monotonic_now_ms();

    while (step != Step::Done && (monotonic_now_ms() - start_ms) < 3000U) {
        ASSERT_TRUE(loop.poll_once(15).is_ok());
        const TimestampMs now = monotonic_now_ms();

        switch (step) {
            case Step::WaitConnected:
                if (ctrl.engine().stats().heartbeats_received >= 1U) {
                    step = Step::SendArmed;
                }
                break;

            case Step::SendArmed:
                if (ctrl.engine().send_set_mode(DeviceMode::Armed, kRequiredSafetyKey, now).is_ok()) {
                    ctrl.sync_outputs_and_timer(now);
                    (void)loop.commit_timer(now);
                    step = Step::WaitArmedAck;
                }
                break;

            case Step::WaitArmedAck:
                if (!ctrl.engine().has_pending_command() && ctrl.engine().has_last_ack()) {
                    ASSERT_EQ(ctrl.engine().last_ack().status, AckStatus::Ok);
                    ASSERT_EQ(dev.engine().mode(), DeviceMode::Armed);
                    step = Step::SendWriteParams;
                }
                break;

            case Step::SendWriteParams: {
                WriteParamsCmd wp{};
                wp.apply_immediately = 1U;
                wp.params_count = 3U;
                wp.params[0] = ParamEntry{1U, 100};
                wp.params[1] = ParamEntry{2U, -200};
                wp.params[2] = ParamEntry{3U, 300};
                if (ctrl.engine().send_write_params(wp, now).is_ok()) {
                    ctrl.sync_outputs_and_timer(now);
                    (void)loop.commit_timer(now);
                    step = Step::WaitParamsAck;
                }
                break;
            }

            case Step::WaitParamsAck:
                if (!ctrl.engine().has_pending_command()) {
                    ASSERT_EQ(ctrl.engine().last_ack().status, AckStatus::Ok);
                    EXPECT_EQ(dev.engine().get_param(1U), 100);
                    EXPECT_EQ(dev.engine().get_param(2U), -200);
                    EXPECT_EQ(dev.engine().get_param(3U), 300);
                    step = Step::SendRunning;
                }
                break;

            case Step::SendRunning:
                if (ctrl.engine().send_set_mode(DeviceMode::Running, kRequiredSafetyKey, now).is_ok()) {
                    ctrl.sync_outputs_and_timer(now);
                    (void)loop.commit_timer(now);
                    step = Step::WaitRunningAndTelemetry;
                }
                break;

            case Step::WaitRunningAndTelemetry:
                if (!ctrl.engine().has_pending_command() &&
                    dev.engine().mode() == DeviceMode::Running &&
                    ctrl.engine().telemetry().stats().packets_accepted >= 3U &&
                    ctrl.engine().telemetry().latest().mode == DeviceMode::Running) {
                    step = Step::Done;
                }
                break;

            case Step::Done:
                break;
        }
    }

    ASSERT_EQ(step, Step::Done) << "Integration scenario timed out";
    EXPECT_EQ(ctrl.engine().telemetry().latest().temperature_cdeg, -1234);
    EXPECT_EQ(ctrl.engine().telemetry().latest().position_mm, 77777);
    EXPECT_EQ(ctrl.engine().telemetry().latest().voltage_mv, 24500U);
    EXPECT_EQ(ctrl.engine().stats().ack_timeouts, 0U);

    pcap.close();
}

}  // namespace
