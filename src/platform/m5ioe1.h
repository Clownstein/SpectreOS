/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <array>
#include <cstdint>
#include <string>

namespace platform::m5ioe1 {

struct M5IOE1Status {
    bool ready{false};
    bool gpio_lock{false};
    bool power_detected{false};
    bool power_enabled{false};
    bool key_led_sequence_active{false};
    bool key_led_sequence_forward{false};
    bool backlight_pwm_initialized{false};
    std::uint8_t power_state{0};
    std::uint8_t hardware_version{0};
    std::uint8_t minor_version{0};
    std::uint16_t power_off_delay_ms{0};
    std::uint16_t power_detect_threshold_mv{0};
    std::uint16_t power_detect_voltage_mv{0};
    std::array<std::uint8_t, 3> key_led_modes{0, 0, 0};
};

M5IOE1Status decode_m5ioe1_status_registers(const std::array<std::uint8_t, 16>& registers);
const char* power_state_name(std::uint8_t state);
const char* hardware_version_name(std::uint8_t value);
bool read_m5ioe1_status(const std::string& i2c_path, M5IOE1Status& status, std::string& error);
bool read_system_m5ioe1_status(M5IOE1Status& status, std::string& error);
std::string summarize_m5ioe1_status(const M5IOE1Status& status);

} // namespace platform::m5ioe1
