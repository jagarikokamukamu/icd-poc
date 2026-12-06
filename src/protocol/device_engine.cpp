#include "icd_poc/protocol/device_engine.hpp"

#include <algorithm>
#include <limits>

namespace icd_poc::protocol {

DeviceEngine::DeviceEngine(DeviceConfig cfg, TimestampMs start_ms) noexcept
    : cfg_(cfg),
      boot_ms_(start_ms),
      last_peer_activity_ms_(start_ms),
      next_hb_tx_ms_(start_ms + cfg.heartbeat_interval_ms),
      next_telemetry_tx_ms_(start_ms + cfg.telemetry_interval_ms) {}

void DeviceEngine::on_tcp_connected(TimestampMs now_ms) noexcept {
    tcp_connected_ = true;
    framer_.reset();
    last_peer_activity_ms_ = now_ms;
    next_hb_tx_ms_ = now_ms;  // Send initial heartbeat on next tick
}

void DeviceEngine::on_tcp_disconnected(TimestampMs now_ms) noexcept {
    (void)now_ms;
    tcp_connected_ = false;
    framer_.reset();
    tcp_tx_.clear();
    if (mode_ == icd::DeviceMode::Running || mode_ == icd::DeviceMode::Armed) {
        mode_ = icd::DeviceMode::Fault;
    }
}

Result<void> DeviceEngine::on_tcp_bytes(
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
            // Payload validation failed on an otherwise well-framed message; continue draining.
            continue;
        }
        handle_frame(frame_r.value(), now_ms);
    }
}

void DeviceEngine::handle_frame(
    const icd::DecodedFrame& frame,
    TimestampMs now_ms) noexcept {
    last_peer_activity_ms_ = now_ms;

    if (const auto* hb = std::get_if<icd::Heartbeat>(&frame.message)) {
        (void)hb;
        ++stats_.heartbeats_received;
        return;
    }

    if (const auto* set_mode = std::get_if<icd::SetModeCmd>(&frame.message)) {
        const icd::AckStatus st =
            process_mode_transition(set_mode->target_mode, set_mode->safety_key);
        if (st == icd::AckStatus::Ok) {
            ++stats_.commands_processed;
        } else {
            ++stats_.commands_rejected;
        }
        icd::CommandAck ack{};
        ack.ack_seq_num = frame.header.seq_num;
        ack.ref_msg_id = static_cast<uint8_t>(frame.header.msg_id);
        ack.status = st;
        ack.resulting_mode = mode_;
        (void)tcp_tx_.enqueue(ack, tcp_seq_++);
        return;
    }

    if (const auto* write_params = std::get_if<icd::WriteParamsCmd>(&frame.message)) {
        const icd::AckStatus st = process_write_params(*write_params);
        if (st == icd::AckStatus::Ok) {
            ++stats_.commands_processed;
        } else {
            ++stats_.commands_rejected;
        }
        icd::CommandAck ack{};
        ack.ack_seq_num = frame.header.seq_num;
        ack.ref_msg_id = static_cast<uint8_t>(frame.header.msg_id);
        ack.status = st;
        ack.resulting_mode = mode_;
        (void)tcp_tx_.enqueue(ack, tcp_seq_++);
        return;
    }
}

icd::AckStatus DeviceEngine::process_mode_transition(
    icd::DeviceMode target,
    uint16_t safety_key) noexcept {
    if (target == icd::DeviceMode::Fault) {
        return icd::AckStatus::InvalidState;
    }

    if ((target == icd::DeviceMode::Armed || target == icd::DeviceMode::Running) &&
        safety_key != kRequiredSafetyKey) {
        return icd::AckStatus::Rejected;
    }

    if (target == mode_) {
        return icd::AckStatus::Ok;
    }

    bool allowed = false;
    switch (mode_) {
        case icd::DeviceMode::Idle:
            allowed = (target == icd::DeviceMode::Armed);
            break;
        case icd::DeviceMode::Armed:
            allowed = (target == icd::DeviceMode::Idle || target == icd::DeviceMode::Running);
            break;
        case icd::DeviceMode::Running:
            allowed = (target == icd::DeviceMode::Armed);
            break;
        case icd::DeviceMode::Fault:
            allowed = (target == icd::DeviceMode::Idle);
            break;
    }

    if (!allowed) {
        return icd::AckStatus::InvalidState;
    }

    mode_ = target;
    return icd::AckStatus::Ok;
}

icd::AckStatus DeviceEngine::process_write_params(
    const icd::WriteParamsCmd& cmd) noexcept {
    if (mode_ == icd::DeviceMode::Fault) {
        return icd::AckStatus::InvalidState;
    }

    for (std::size_t i = 0; i < static_cast<std::size_t>(cmd.params_count); ++i) {
        const auto& entry = cmd.params[i];
        if (entry.param_id == 0U || entry.param_id > kMaxParamId) {
            return icd::AckStatus::OutOfRange;
        }
    }

    if (cmd.apply_immediately == 1U) {
        for (std::size_t i = 0; i < static_cast<std::size_t>(cmd.params_count); ++i) {
            const auto& entry = cmd.params[i];
            param_store_[entry.param_id] = entry.param_value;
        }
    }
    return icd::AckStatus::Ok;
}

void DeviceEngine::on_tick(TimestampMs now_ms) noexcept {
    if (tcp_connected_) {
        if (now_ms >= last_peer_activity_ms_ + cfg_.heartbeat_timeout_ms) {
            if (mode_ != icd::DeviceMode::Fault) {
                mode_ = icd::DeviceMode::Fault;
                ++stats_.heartbeat_timeouts;
            }
            last_peer_activity_ms_ = now_ms;
        }

        if (now_ms >= next_hb_tx_ms_) {
            icd::Heartbeat hb{};
            hb.uptime_ms = static_cast<uint32_t>(now_ms - boot_ms_);
            hb.current_mode = mode_;
            if (tcp_tx_.enqueue(hb, tcp_seq_++).is_ok()) {
                ++stats_.heartbeats_sent;
            }
            next_hb_tx_ms_ = now_ms + cfg_.heartbeat_interval_ms;
        }
    }

    if (now_ms >= next_telemetry_tx_ms_) {
        icd::SensorTelemetry tel{};
        tel.timestamp_us = (now_ms - boot_ms_) * 1000ULL;
        tel.status_flags.set_power_good(sim_voltage_mv_ >= 18000U);
        tel.status_flags.set_sensor_ready(true);
        tel.status_flags.set_over_temp_warn(sim_temp_cdeg_ >= 8500);
        const auto& fs = framer_.stats();
        tel.status_flags.set_comm_degraded(fs.crc_errors > 0U || fs.resync_bytes_dropped > 0U);
        (void)tel.status_flags.set_active_bank(1U);
        tel.mode = mode_;
        tel.temperature_cdeg = sim_temp_cdeg_;
        tel.position_mm = sim_pos_mm_;
        tel.voltage_mv = sim_voltage_mv_;

        if (udp_tx_.enqueue(tel, udp_seq_++).is_ok()) {
            ++stats_.telemetry_sent;
        }
        next_telemetry_tx_ms_ = now_ms + cfg_.telemetry_interval_ms;
    }
}

TimestampMs DeviceEngine::next_deadline(TimestampMs now_ms) const noexcept {
    (void)now_ms;
    TimestampMs deadline = next_telemetry_tx_ms_;
    if (tcp_connected_) {
        deadline = std::min(deadline, next_hb_tx_ms_);
        deadline = std::min(deadline, last_peer_activity_ms_ + cfg_.heartbeat_timeout_ms);
    }
    return deadline;
}

void DeviceEngine::set_simulated_sensors(
    int16_t temp_cdeg,
    int32_t pos_mm,
    uint16_t voltage_mv) noexcept {
    sim_temp_cdeg_ = temp_cdeg;
    sim_pos_mm_ = pos_mm;
    sim_voltage_mv_ = voltage_mv;
}

int16_t DeviceEngine::get_param(uint16_t param_id) const noexcept {
    if (param_id > kMaxParamId) {
        return 0;
    }
    return param_store_[param_id];
}

}  // namespace icd_poc::protocol
