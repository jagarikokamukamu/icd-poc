#pragma once

#include <cstdint>
#include <span>

#include "icd/messages.hpp"
#include "icd_poc/core/result.hpp"
#include "icd_poc/protocol/device_engine.hpp"
#include "icd_poc/protocol/stream_framer.hpp"
#include "icd_poc/protocol/telemetry_tracker.hpp"
#include "icd_poc/protocol/tx_queue.hpp"

namespace icd_poc::protocol {

struct ControllerConfig {
    uint64_t heartbeat_interval_ms = 200U;
    uint64_t heartbeat_timeout_ms = 600U;
    uint64_t command_ack_timeout_ms = 300U;
};

struct ControllerStats {
    uint64_t commands_sent = 0U;
    uint64_t acks_received = 0U;
    uint64_t unexpected_acks = 0U;
    uint64_t ack_timeouts = 0U;
    uint64_t heartbeats_sent = 0U;
    uint64_t heartbeats_received = 0U;
    uint64_t peer_heartbeat_timeouts = 0U;
};

class ControllerEngine {
public:
    explicit ControllerEngine(ControllerConfig cfg = {}, TimestampMs start_ms = 0U) noexcept;

    void on_tcp_connected(TimestampMs now_ms) noexcept;
    void on_tcp_disconnected(TimestampMs now_ms) noexcept;

    Result<uint16_t> send_set_mode(
        icd::DeviceMode target_mode,
        uint16_t safety_key,
        TimestampMs now_ms) noexcept;

    Result<uint16_t> send_write_params(
        const icd::WriteParamsCmd& cmd,
        TimestampMs now_ms) noexcept;

    Result<void> on_tcp_bytes(std::span<const uint8_t> bytes, TimestampMs now_ms) noexcept;
    Result<TelemetryOutcome> on_udp_datagram(
        std::span<const uint8_t> datagram,
        TimestampMs now_ms) noexcept;

    void on_tick(TimestampMs now_ms) noexcept;

    [[nodiscard]] TimestampMs next_deadline(TimestampMs now_ms) const noexcept;

    [[nodiscard]] const RawFrame* peek_tcp_tx() const noexcept { return tcp_tx_.front(); }
    void pop_tcp_tx() noexcept { tcp_tx_.pop(); }

    [[nodiscard]] bool has_pending_command() const noexcept { return pending_.active; }
    [[nodiscard]] bool has_last_ack() const noexcept { return has_last_ack_; }
    [[nodiscard]] const icd::CommandAck& last_ack() const noexcept { return last_ack_; }
    [[nodiscard]] icd::DeviceMode observed_peer_mode() const noexcept { return peer_mode_; }
    [[nodiscard]] bool is_peer_alive() const noexcept { return peer_alive_; }

    [[nodiscard]] const ControllerStats& stats() const noexcept { return stats_; }
    [[nodiscard]] const FramerStats& framer_stats() const noexcept { return framer_.stats(); }
    [[nodiscard]] const TelemetryTracker& telemetry() const noexcept { return telemetry_; }

private:
    struct PendingCommand {
        bool active = false;
        uint16_t seq_num = 0U;
        icd::MsgId msg_id = icd::MsgId::SetModeCmd;
        TimestampMs deadline_ms = 0U;
    };

    void handle_frame(const icd::DecodedFrame& frame, TimestampMs now_ms) noexcept;

    ControllerConfig cfg_;
    TimestampMs boot_ms_ = 0U;
    bool tcp_connected_ = false;
    bool peer_alive_ = false;
    icd::DeviceMode peer_mode_ = icd::DeviceMode::Idle;

    TimestampMs last_peer_activity_ms_ = 0U;
    TimestampMs next_hb_tx_ms_ = 0U;
    uint16_t tcp_seq_ = 0U;

    PendingCommand pending_{};
    bool has_last_ack_ = false;
    icd::CommandAck last_ack_{};

    StreamFramer framer_{};
    TelemetryTracker telemetry_{};
    FixedFrameQueue<16U> tcp_tx_{};
    ControllerStats stats_{};
};

}  // namespace icd_poc::protocol
