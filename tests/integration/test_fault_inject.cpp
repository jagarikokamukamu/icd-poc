#include <cstdint>
#include <gtest/gtest.h>

#include "../support/fault_proxy.hpp"
#include "icd_poc/transport/event_loop.hpp"
#include "icd_poc/transport/node_endpoint.hpp"

namespace {

using namespace icd_poc;
using namespace icd_poc::icd;
using namespace icd_poc::protocol;
using namespace icd_poc::transport;
using namespace icd_poc::test_support;

TEST(FaultInjectionTest, SurvivesDeterministicTcpFragmentationNoiseAndUdpChaos) {
    auto loop_r = PosixEventLoop::create();
    ASSERT_TRUE(loop_r.is_ok());
    PosixEventLoop loop = std::move(loop_r.value());

    DeviceConfig dev_cfg{60U, 600U, 10U};
    ControllerConfig ctrl_cfg{60U, 600U, 400U};

    auto dev_r = DeviceNodeEndpoint::create(
        loop,
        EndpointAddr{0x7F000001U, 0U},
        EndpointAddr{0x7F000001U, 0U},
        EndpointAddr{0x7F000001U, 0U},
        dev_cfg);
    ASSERT_TRUE(dev_r.is_ok());
    DeviceNodeEndpoint dev = std::move(dev_r.value());

    // Bind temporary UDP port via Controller after knowing proxy port?
    // Instead, create proxy after finding out Device TCP port, then update proxy or bind Controller UDP first!
    // Let's create a temporary UdpSocket or create Controller pointing to proxy TCP port:
    // Wait: proxy needs real_controller_udp, and Controller needs proxy.tcp_listen_port()!
    // Solution: Controller binds its UDP port, and connects TCP to proxy!
    // Let's check: proxy.create() takes real_controller_udp, so we can bind a known ephemeral port
    // or pass real_controller_udp after? Even simpler: proxy doesn't use real_controller_udp until UDP arrives!
    // Wait: Device hasn't started sending UDP until set_udp_target(proxy.udp_listen_port()) is called!
    // Let's check: proxy stores real_controller_udp_ by value. Let's pick a free port or let Controller bind to a reserved port?
    // Even cleaner: reserve an ephemeral UDP port first or probe a port, OR just create proxy after?
    // Wait: ControllerNodeEndpoint::create connects TCP immediately to device_tcp_addr!
    // So proxy's TCP listener MUST exist before ControllerNodeEndpoint::create!
    // And proxy's real_controller_udp only needs to be known before UDP packets flow!
    // Can we bind a UdpSocket on {127.0.0.1, 0} to get a free port? No, closing it has a tiny race,
    // or we can simply add `proxy.set_controller_udp(addr)`? Wait: let's avoid modifying fault_proxy if not needed,
    // OR adding `set_controller_udp` to `DeterministicFaultProxy` is literally 1 line and 100% race-free!

    FaultConfig fault_cfg{};
    fault_cfg.seed = 20261206U;
    fault_cfg.tcp_max_chunk_bytes = 4U;
    fault_cfg.tcp_noise_injection_prob = 0.55;
    fault_cfg.udp_drop_prob = 0.15;
    fault_cfg.udp_duplicate_prob = 0.15;
    fault_cfg.udp_reorder_prob = 0.25;
    fault_cfg.udp_corrupt_prob = 0.12;

    // Bind Controller to an ephemeral UDP port, and connect TCP via proxy:
    // Let's use port 0 on proxy first, then set real_controller_udp!
    auto proxy_r = DeterministicFaultProxy::create(
        loop,
        EndpointAddr{0x7F000001U, dev.tcp_listen_port()},
        EndpointAddr{0x7F000001U, 0U},
        fault_cfg);
    ASSERT_TRUE(proxy_r.is_ok());
    DeterministicFaultProxy proxy = std::move(proxy_r.value());

    auto ctrl_r = ControllerNodeEndpoint::create(
        loop,
        EndpointAddr{0x7F000001U, proxy.tcp_listen_port()},
        EndpointAddr{0x7F000001U, 0U},
        ctrl_cfg);
    ASSERT_TRUE(ctrl_r.is_ok());
    ControllerNodeEndpoint ctrl = std::move(ctrl_r.value());

    proxy.set_controller_udp(EndpointAddr{0x7F000001U, ctrl.udp_local_port()});
    dev.set_udp_target(EndpointAddr{0x7F000001U, proxy.udp_listen_port()});

    ASSERT_TRUE(dev.attach_to_loop().is_ok());
    ASSERT_TRUE(proxy.attach_to_loop().is_ok());
    ASSERT_TRUE(ctrl.attach_to_loop().is_ok());

    bool sent_armed = false;
    bool sent_running = false;
    bool commands_completed = false;

    const TimestampMs start_ms = monotonic_now_ms();
    while ((monotonic_now_ms() - start_ms) < 4000U) {
        ASSERT_TRUE(loop.poll_once(10).is_ok());
        const TimestampMs now = monotonic_now_ms();

        if (!sent_armed && ctrl.engine().stats().heartbeats_received >= 1U) {
            if (ctrl.engine().send_set_mode(DeviceMode::Armed, kRequiredSafetyKey, now).is_ok()) {
                ctrl.sync_outputs_and_timer(now);
                (void)loop.commit_timer(now);
                sent_armed = true;
            }
        } else if (sent_armed && !sent_running &&
                   !ctrl.engine().has_pending_command() &&
                   dev.engine().mode() == DeviceMode::Armed) {
            if (ctrl.engine().send_set_mode(DeviceMode::Running, kRequiredSafetyKey, now).is_ok()) {
                ctrl.sync_outputs_and_timer(now);
                (void)loop.commit_timer(now);
                sent_running = true;
            }
        } else if (sent_running && !ctrl.engine().has_pending_command() &&
                   dev.engine().mode() == DeviceMode::Running) {
            commands_completed = true;
        }

        const auto& ts = ctrl.engine().telemetry().stats();
        if (commands_completed &&
            proxy.stats().tcp_noise_events >= 1U &&
            ts.packets_accepted >= 15U &&
            ts.sequence_gaps >= 1U &&
            ts.duplicate_packets >= 1U &&
            ts.out_of_order_packets >= 1U &&
            ts.invalid_frames >= 1U) {
            break;
        }
    }

    EXPECT_TRUE(commands_completed);
    EXPECT_EQ(dev.engine().mode(), DeviceMode::Running);

    // Verify TCP resynchronization and comm_degraded status flag propagation
    EXPECT_GE(proxy.stats().tcp_noise_events, 1U);
    EXPECT_GT(dev.engine().framer_stats().resync_bytes_dropped, 0U);
    EXPECT_TRUE(ctrl.engine().telemetry().latest().status_flags.comm_degraded());

    // Verify UDP chaos tracking
    const auto& ts = ctrl.engine().telemetry().stats();
    EXPECT_GE(ts.packets_accepted, 15U);
    EXPECT_GE(ts.sequence_gaps, 1U);
    EXPECT_GE(ts.duplicate_packets, 1U);
    EXPECT_GE(ts.out_of_order_packets, 1U);
    EXPECT_GE(ts.invalid_frames, 1U);
}

}  // namespace
