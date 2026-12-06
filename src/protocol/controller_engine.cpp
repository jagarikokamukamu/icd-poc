#include "icd_poc/protocol/controller_engine.hpp"

#include <algorithm>
#include <limits>

namespace icd_poc::protocol {

ControllerEngine::ControllerEngine(ControllerConfig cfg, TimestampMs start_ms) noexcept
    : cfg_(cfg),
      boot_ms_(start_ms),
      last_peer_activity_ms_(start_ms),
      next_hb_tx_ms_(start_ms + cfg.heartbeat_interval_ms) {}

void ControllerEngine::on_tcp_connected(TimestampMs now_ms) noexcept {
    tcp_connected_ = true;
    peer_alive_ = true;
    framer_.reset();
    last_peer_activity_ms_ = now_ms;
    next_hb_tx_ms_ = now_ms;
}

void ControllerEngine::on_tcp_disconnected(TimestampMs now_ms) noexcept {
    (void)now_ms;
    tcp_connected_ = false;
    peer_alive_ = false;
    pending_ = {};
    framer_.reset();
    tcp_tx_.clear();
}

Result<uint16_t> ControllerEngine::send_set_mode(
    icd::DeviceMode target_mode,
    uint16_t safety_key,
    TimestampMs now_ms) noexcept {
    if (!tcp_connected_ || pending_.active) {
        return Result<uint16_t>::err(ErrorCode::InvalidState);
    }

    icd::SetModeCmd cmd{};
    cmd.target_mode = target_mode;
    cmd.safety_key = safety_key;

    const uint16_t seq = tcp_seq_;
    if (auto r = tcp_tx_.enqueue(cmd, seq); r.is_err()) {
        return Result<uint16_t>::err(r.error());
    }
    ++tcp_seq_;
    ++stats_.commands_sent;

    pending_.active = true;
    pending_.seq_num = seq;
    pending_.msg_id = icd::MsgId::SetModeCmd;
    pending_.deadline_ms = now_ms + cfg_.command_ack_timeout_ms;
    return Result<uint16_t>::ok(seq);
}

Result<uint16_t> ControllerEngine::send_write_params(
    const icd::WriteParamsCmd& cmd,
    TimestampMs now_ms) noexcept {
    if (!tcp_connected_ || pending_.active) {
        return Result<uint16_t>::err(ErrorCode::InvalidState);
    }

    const uint16_t seq = tcp_seq_;
    if (auto r = tcp_tx_.enqueue(cmd, seq); r.is_err()) {
        return Result<uint16_t>::err(r.error());
    }
    ++tcp_seq_;
    ++stats_.commands_sent;

    pending_.active = true;
    pending_.seq_num = seq;
    pending_.msg_id = icd::MsgId::WriteParamsCmd;
    pending_.deadline_ms = now_ms + cfg_.command_ack_timeout_ms;
    return Result<uint16_t>::ok(seq);
}

Result<void> ControllerEngine::on_tcp_bytes(
    std::span<const uint8_t> bytes,
    TimestampMs now_ms) noexcept {
    if (auto push_r = framer_.push_bytes(bytes); push_r.is_err()) {
        return push_r;
    }

    while (true) {
        auto frame_r = framer_.pop_frame();
        if (frame_r.is_err()) {
            if (frame_r.error() == ErrorCode::NeedMoreData) {
                return Result<void>::ok();
            }
            continue;
        }
        handle_frame(frame_r.value(), now_ms);
    }
}

Result<TelemetryOutcome> ControllerEngine::on_udp_datagram(
    std::span<const uint8_t> datagram,
    TimestampMs now_ms) noexcept {
    (void)now_ms;
    auto r = telemetry_.on_datagram(datagram);
    if (r.is_ok() && r.value().disposition == DatagramDisposition::Accepted) {
        peer_mode_ = r.value().telemetry.mode;
    }
    return r;
}

void ControllerEngine::handle_frame(
    const icd::DecodedFrame& frame,
    TimestampMs now_ms) noexcept {
    last_peer_activity_ms_ = now_ms;
    peer_alive_ = true;

    if (const auto* hb = std::get_if<icd::Heartbeat>(&frame.message)) {
        peer_mode_ = hb->current_mode;
        ++stats_.heartbeats_received;
        return;
    }

    if (const auto* ack = std::get_if<icd::CommandAck>(&frame.message)) {
        if (pending_.active &&
            ack->ack_seq_num == pending_.seq_num &&
            ack->ref_msg_id == static_cast<uint8_t>(pending_.msg_id)) {
            pending_.active = false;
            has_last_ack_ = true;
            last_ack_ = *ack;
            peer_mode_ = ack->resulting_mode;
            ++stats_.acks_received;
        } else {
            ++stats_.unexpected_acks;
        }
        return;
    }
}

void ControllerEngine::on_tick(TimestampMs now_ms) noexcept {
    if (!tcp_connected_) {
        return;
    }

    if (pending_.active && now_ms >= pending_.deadline_ms) {
        pending_.active = false;
        ++stats_.ack_timeouts;
    }

    if (now_ms >= last_peer_activity_ms_ + cfg_.heartbeat_timeout_ms) {
        if (peer_alive_) {
            peer_alive_ = false;
            ++stats_.peer_heartbeat_timeouts;
        }
        last_peer_activity_ms_ = now_ms;
    }

    if (now_ms >= next_hb_tx_ms_) {
        icd::Heartbeat hb{};
        hb.uptime_ms = static_cast<uint32_t>(now_ms - boot_ms_);
        hb.current_mode = peer_mode_;
        if (tcp_tx_.enqueue(hb, tcp_seq_++).is_ok()) {
            ++stats_.heartbeats_sent;
        }
        next_hb_tx_ms_ = now_ms + cfg_.heartbeat_interval_ms;
    }
}

TimestampMs ControllerEngine::next_deadline(TimestampMs now_ms) const noexcept {
    if (!tcp_connected_) {
        return now_ms + 1000U;
    }
    TimestampMs deadline = std::min(next_hb_tx_ms_, last_peer_activity_ms_ + cfg_.heartbeat_timeout_ms);
    if (pending_.active) {
        deadline = std::min(deadline, pending_.deadline_ms);
    }
    return deadline;
}

}  // namespace icd_poc::protocol
