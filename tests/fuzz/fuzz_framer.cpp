#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

#include "icd_poc/protocol/stream_framer.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    using namespace icd_poc;
    using namespace icd_poc::protocol;

    if (size == 0U) {
        return 0;
    }

    StreamFramer framer;
    const std::size_t chunk_hint = std::max<std::size_t>(1U, (data[0] % 32U) + 1U);

    std::size_t offset = 1U;
    while (offset < size) {
        const std::size_t n = std::min(chunk_hint, size - offset);
        auto push_r = framer.push_bytes(std::span<const uint8_t>(data + offset, n));
        if (push_r.is_err()) {
            framer.reset();
        }
        offset += n;

        std::size_t guard = 0U;
        while (true) {
            if (++guard > StreamFramer::kBufferCapacity + 2U) {
                // Guarantee termination (no infinite resync loop)
                __builtin_trap();
            }
            auto pop_r = framer.pop_frame();
            if (pop_r.is_err() && pop_r.error() == ErrorCode::NeedMoreData) {
                break;
            }
        }
    }

    return 0;
}
