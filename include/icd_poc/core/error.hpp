#pragma once

#include <cstdint>
#include <string_view>

namespace icd_poc {

enum class ErrorCode : uint8_t {
    Ok = 0,
    BufferTooSmall,
    UnexpectedEof,
    TrailingBytes,
    InvalidSync,
    UnsupportedVersion,
    UnknownMsgId,
    PayloadLengthExceeded,
    PayloadLengthMismatch,
    CrcMismatch,
    InvalidEnumValue,
    ValueOutOfRange,
    ArrayCountExceeded,
    NeedMoreData,
    QueueFull,
    InvalidState,
    SocketError,
    ConnectionClosed,
    WouldBlock,
    TimerError,
};

[[nodiscard]] constexpr std::string_view to_string(ErrorCode code) noexcept {
    switch (code) {
        case ErrorCode::Ok:
            return "Ok";
        case ErrorCode::BufferTooSmall:
            return "BufferTooSmall";
        case ErrorCode::UnexpectedEof:
            return "UnexpectedEof";
        case ErrorCode::TrailingBytes:
            return "TrailingBytes";
        case ErrorCode::InvalidSync:
            return "InvalidSync";
        case ErrorCode::UnsupportedVersion:
            return "UnsupportedVersion";
        case ErrorCode::UnknownMsgId:
            return "UnknownMsgId";
        case ErrorCode::PayloadLengthExceeded:
            return "PayloadLengthExceeded";
        case ErrorCode::PayloadLengthMismatch:
            return "PayloadLengthMismatch";
        case ErrorCode::CrcMismatch:
            return "CrcMismatch";
        case ErrorCode::InvalidEnumValue:
            return "InvalidEnumValue";
        case ErrorCode::ValueOutOfRange:
            return "ValueOutOfRange";
        case ErrorCode::ArrayCountExceeded:
            return "ArrayCountExceeded";
        case ErrorCode::NeedMoreData:
            return "NeedMoreData";
        case ErrorCode::QueueFull:
            return "QueueFull";
        case ErrorCode::InvalidState:
            return "InvalidState";
        case ErrorCode::SocketError:
            return "SocketError";
        case ErrorCode::ConnectionClosed:
            return "ConnectionClosed";
        case ErrorCode::WouldBlock:
            return "WouldBlock";
        case ErrorCode::TimerError:
            return "TimerError";
    }
    return "UnknownError";
}

}  // namespace icd_poc
