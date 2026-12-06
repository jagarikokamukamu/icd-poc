#pragma once

#include <cstdint>
#include <span>

#include "icd/messages.hpp"
#include "icd_poc/core/result.hpp"

namespace icd_poc::protocol {

enum class DatagramDisposition : uint8_t {
    Accepted = 0,
    DuplicateDropped,
    OutOfOrderDropped,
};

struct TelemetryStats {
    uint64_t packets_accepted = 0U;
    uint64_t sequence_gaps = 0U;
    uint64_t duplicate_packets = 0U;
    uint64_t out_of_order_packets = 0U;
    uint64_t invalid_frames = 0U;
};

struct TelemetryOutcome {
    DatagramDisposition disposition = DatagramDisposition::Accepted;
    uint16_t seq_num = 0U;
    icd::SensorTelemetry telemetry{};
};

class TelemetryTracker {
public:
    Result<TelemetryOutcome> on_datagram(std::span<const uint8_t> datagram) noexcept;

    void reset() noexcept;

    [[nodiscard]] bool has_latest() const noexcept { return initialized_; }
    [[nodiscard]] uint16_t last_seq() const noexcept { return last_seq_; }
    [[nodiscard]] const icd::SensorTelemetry& latest() const noexcept { return latest_; }
    [[nodiscard]] const TelemetryStats& stats() const noexcept { return stats_; }

private:
    bool initialized_ = false;
    uint16_t last_seq_ = 0U;
    icd::SensorTelemetry latest_{};
    TelemetryStats stats_{};
};

}  // namespace icd_poc::protocol
