/*
 * SPDX-License-Identifier: MIT
 */
#include "m5ioe1.h"

#include <sstream>

#if defined(__linux__)
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/i2c.h>
#include <linux/i2c-dev.h>
#include <sys/ioctl.h>
#include <unistd.h>
#endif

#ifndef APP_M5IOE1_I2C_PATH
#define APP_M5IOE1_I2C_PATH "/dev/i2c-1"
#endif

namespace platform::m5ioe1 {
namespace {

constexpr std::uint8_t kI2CAddress = 0x4f;
constexpr std::uint8_t kRegisterBase = 0xb0;

std::uint16_t little_endian_u16(std::uint8_t low, std::uint8_t high) {
    return static_cast<std::uint16_t>(low | (static_cast<std::uint16_t>(high) << 8));
}

#if defined(__linux__)
bool read_registers(int fd, std::uint8_t first_register, std::uint8_t* data, std::uint16_t length,
                    std::string& error) {
    i2c_msg messages[2]{};
    messages[0].addr = kI2CAddress;
    messages[0].flags = 0;
    messages[0].len = 1;
    messages[0].buf = &first_register;
    messages[1].addr = kI2CAddress;
    messages[1].flags = I2C_M_RD;
    messages[1].len = length;
    messages[1].buf = data;

    i2c_rdwr_ioctl_data transaction{};
    transaction.msgs = messages;
    transaction.nmsgs = 2;
    if (ioctl(fd, I2C_RDWR, &transaction) < 0) {
        error = std::string("M5IOE1 I2C read failed: ") + std::strerror(errno);
        return false;
    }
    return true;
}
#endif

} // namespace

M5IOE1Status decode_m5ioe1_status_registers(const std::array<std::uint8_t, 16>& registers) {
    M5IOE1Status status;
    status.ready = (registers[0] & 0x01) != 0;
    status.gpio_lock = (registers[1] & 0x01) != 0;
    status.power_off_delay_ms = little_endian_u16(registers[2], registers[3]);
    status.power_detect_threshold_mv = little_endian_u16(registers[4], registers[5]);
    status.power_state = registers[6];
    status.hardware_version = registers[8];
    const auto flags = registers[9];
    status.power_detected = (flags & 0x01) != 0;
    status.power_enabled = (flags & 0x02) != 0;
    status.key_led_sequence_active = (flags & 0x04) != 0;
    status.key_led_sequence_forward = (flags & 0x08) != 0;
    status.backlight_pwm_initialized = (flags & 0x10) != 0;
    status.minor_version = registers[10];
    status.power_detect_voltage_mv = little_endian_u16(registers[11], registers[12]);
    status.key_led_modes = {registers[13], registers[14], registers[15]};
    return status;
}

const char* power_state_name(std::uint8_t state) {
    switch (state) {
        case 0: return "idle";
        case 1: return "power-on";
        case 2: return "debounce";
        case 3: return "power-off";
        case 4: return "off-to-idle";
        default: return "unknown";
    }
}

const char* hardware_version_name(std::uint8_t value) {
    switch (value) {
        case 0x03: return "V3";
        case 0x06: return "V6";
        case 0x07: return "V7";
        case 0x08: return "V8";
        case 0x09: return "V9";
        case 0x0a: return "V10";
        default: return "unknown";
    }
}

bool read_m5ioe1_status(const std::string& i2c_path, M5IOE1Status& status, std::string& error) {
#if defined(__linux__)
    error.clear();
    const int fd = open(i2c_path.c_str(), O_RDWR);
    if (fd < 0) {
        error = "open " + i2c_path + " failed: " + std::strerror(errno);
        return false;
    }
    std::array<std::uint8_t, 16> registers{};
    const bool ok = read_registers(fd, kRegisterBase, registers.data(),
                                   static_cast<std::uint16_t>(registers.size()), error);
    close(fd);
    if (!ok) return false;
    status = decode_m5ioe1_status_registers(registers);
    return true;
#else
    (void)i2c_path;
    (void)status;
    error = "M5IOE1 backend unsupported on this build";
    return false;
#endif
}

bool read_system_m5ioe1_status(M5IOE1Status& status, std::string& error) {
    return read_m5ioe1_status(APP_M5IOE1_I2C_PATH, status, error);
}

std::string summarize_m5ioe1_status(const M5IOE1Status& status) {
    std::ostringstream out;
    out << power_state_name(status.power_state);
    if (status.power_detect_voltage_mv) out << ' ' << status.power_detect_voltage_mv << "mV";
    if (status.hardware_version) out << " hw-" << hardware_version_name(status.hardware_version);
    out << (status.power_enabled ? " pwr-en" : " pwr-off");
    return out.str();
}

} // namespace platform::m5ioe1
