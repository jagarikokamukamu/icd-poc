#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "icd/messages.hpp"
#include "icd_poc/core/result.hpp"
#include "icd_poc/protocol/stream_framer.hpp"
#include "icd_poc/protocol/tx_queue.hpp"

namespace icd_poc::protocol {

using TimestampMs = uint64_t;

inline constexpr uint16_t kRequiredSafetyKey = 0x5A5AU;

struct DeviceConfig {
    uint64_t heartbeat_interval_ms = 200U;
    uint64_t heartbeat_timeout_ms = 600U;
    uint64_t telemetry_interval_ms = 50U;
};

struct DeviceStats {
    uint64_t commands_processed = 0U;
    uint64_t commands_rejected = 0U;
    uint64_t heartbeats_received = 0U;
    uint64_t heartbeats_sent = 0U;
    uint64_t heartbeat_timeouts = 0U;
    uint64_t telemetry_sent = 0U;
};

class DeviceEngine {
public:
    static constexpr std::size_t kMaxParamId = 1000U;

    explicit DeviceEngine(DeviceConfig cfg = {}, TimestampMs start_ms = 0U) noexcept;

    void on_tcp_connected(TimestampMs now_ms) noexcept;
    void on_tcp_disconnected(TimestampMs now_ms) noexcept;

    Result<void> on_tcp_bytes(std::span<const uint8_t> bytes, TimestampMs now_ms) noexcept;
    void on_tick(TimestampMs now_ms) noexcept;

    [[nodiscard]] TimestampMs next_deadline(TimestampMs now_ms) const noexcept;

    [[nodiscard]] const RawFrame* peek_tcp_tx() const noexcept { return tcp_tx_.front(); }
    void pop_tcp_tx() noexcept { tcp_tx_.pop(); }

    [[nodiscard]] const RawFrame* peek_udp_tx() const noexcept { return udp_tx_.front(); }
    void pop_udp_tx() noexcept { udp_tx_.pop(); }

    void set_simulated_sensors(int16_t temp_cdeg, int32_t pos_mm, uint16_t voltage_mv) noexcept;

    [[nodiscard]] icd::DeviceMode mode() const noexcept { return mode_; }
    [[nodiscard]] bool is_tcp_connected() const noexcept { return tcp_connected_; }
    [[nodiscard]] int16_t get_param(uint16_t param_id) const noexcept;
    [[nodiscard]] const DeviceStats& stats() const noexcept { return stats_; }
    [[nodiscard]] const FramerStats& framer_stats() const noexcept { return framer_.stats(); }

private:
    void handle_frame(const icd::DecodedFrame& frame, TimestampMs now_ms) noexcept;
    icd::AckStatus process_mode_transition(icd::DeviceMode target, uint16_t safety_key) noexcept;
    icd::AckStatus process_write_params(const icd::WriteParamsCmd& cmd) noexcept;

    DeviceConfig cfg_;
    TimestampMs boot_ms_ = 0U;
    icd::DeviceMode mode_ = icd::DeviceMode::Idle;
    bool tcp_connected_ = false;

    TimestampMs last_peer_activity_ms_ = 0U;
    TimestampMs next_hb_tx_ms_ = 0U;
    TimestampMs next_telemetry_tx_ms_ = 0U;

    uint16_t tcp_seq_ = 0U;
    uint16_t udp_seq_ = 0U;

    int16_t sim_temp_cdeg_ = 2500;
    int32_t sim_pos_mm_ = 0;
    uint16_t sim_voltage_mv_ = 24000U;

    std::array<int16_t, kMaxParamId + 1U> param_store_{};

    StreamFramer framer_{};
    FixedFrameQueue<16U> tcp_tx_{};
    FixedFrameQueue<16U> udp_tx_{};
    DeviceStats stats_{};
};

}  // namespace icd_poc::protocol
