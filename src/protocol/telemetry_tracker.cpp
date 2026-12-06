#include "icd_poc/protocol/telemetry_tracker.hpp"

namespace icd_poc::protocol {

Result<TelemetryOutcome> TelemetryTracker::on_datagram(
    std::span<const uint8_t> datagram) noexcept {
    uint16_t seq = 0U;
    auto dec_r = icd::decode_frame_SensorTelemetry(datagram, &seq);
    if (dec_r.is_err()) {
        ++stats_.invalid_frames;
        return Result<TelemetryOutcome>::err(dec_r.error());
    }

    TelemetryOutcome out{};
    out.seq_num = seq;
    out.telemetry = dec_r.value();

    if (!initialized_) {
        initialized_ = true;
        last_seq_ = seq;
        latest_ = out.telemetry;
        ++stats_.packets_accepted;
        out.disposition = DatagramDisposition::Accepted;
        return Result<TelemetryOutcome>::ok(out);
    }

    // RFC 1982 wrap-around safe 16-bit sequence delta
    const auto delta = static_cast<int16_t>(static_cast<uint16_t>(seq - last_seq_));
    if (delta == 0) {
        ++stats_.duplicate_packets;
        out.disposition = DatagramDisposition::DuplicateDropped;
        return Result<TelemetryOutcome>::ok(out);
    }
    if (delta < 0) {
        ++stats_.out_of_order_packets;
        out.disposition = DatagramDisposition::OutOfOrderDropped;
        return Result<TelemetryOutcome>::ok(out);
    }

    if (delta > 1) {
        stats_.sequence_gaps += static_cast<uint64_t>(delta - 1);
    }

    last_seq_ = seq;
    latest_ = out.telemetry;
    ++stats_.packets_accepted;
    out.disposition = DatagramDisposition::Accepted;
    return Result<TelemetryOutcome>::ok(out);
}

void TelemetryTracker::reset() noexcept {
    initialized_ = false;
    last_seq_ = 0U;
    latest_ = {};
}

}  // namespace icd_poc::protocol
