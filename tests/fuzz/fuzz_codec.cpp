#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "icd/messages.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    using namespace icd_poc::icd;

    const std::span<const uint8_t> input(data, size);
    auto dec_r = decode_any_frame(input);
    if (dec_r.is_err()) {
        return 0;
    }

    // Differential / Roundtrip invariant: any frame accepted by decode_any_frame
    // MUST re-encode cleanly and decode back to an equal message.
    std::array<uint8_t, kMaxFrameSize> reencoded{};
    const uint16_t seq = dec_r.value().header.seq_num;
    std::size_t encoded_len = 0U;

    if (const auto* m = std::get_if<Heartbeat>(&dec_r.value().message)) {
        auto r = encode_frame(*m, seq, reencoded);
        if (r.is_err()) {
            __builtin_trap();
        }
        encoded_len = r.value();
    } else if (const auto* m = std::get_if<SetModeCmd>(&dec_r.value().message)) {
        auto r = encode_frame(*m, seq, reencoded);
        if (r.is_err()) {
            __builtin_trap();
        }
        encoded_len = r.value();
    } else if (const auto* m = std::get_if<WriteParamsCmd>(&dec_r.value().message)) {
        auto r = encode_frame(*m, seq, reencoded);
        if (r.is_err()) {
            __builtin_trap();
        }
        encoded_len = r.value();
    } else if (const auto* m = std::get_if<CommandAck>(&dec_r.value().message)) {
        auto r = encode_frame(*m, seq, reencoded);
        if (r.is_err()) {
            __builtin_trap();
        }
        encoded_len = r.value();
    } else if (const auto* m = std::get_if<SensorTelemetry>(&dec_r.value().message)) {
        auto r = encode_frame(*m, seq, reencoded);
        if (r.is_err()) {
            __builtin_trap();
        }
        encoded_len = r.value();
    }

    if (encoded_len != size) {
        __builtin_trap();
    }

    auto dec2_r = decode_any_frame(std::span<const uint8_t>(reencoded.data(), encoded_len));
    if (dec2_r.is_err() || !(dec2_r.value().message == dec_r.value().message)) {
        __builtin_trap();
    }

    return 0;
}
