/*
 * SPDX-License-Identifier: MIT
 */
#include "cap_power.h"

#include <cerrno>
#include <charconv>
#include <cstring>
#include <fstream>
#include <sstream>

#if defined(__linux__)
#include <fcntl.h>
#include <unistd.h>
#endif

namespace platform::cap {
namespace {

bool read_first_line(const std::filesystem::path& path, std::string& value) {
    constexpr std::size_t kMaximumBytes = 32;
#if defined(__linux__)
    const int fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct CloseOnExit {
        int fd;
        ~CloseOnExit() { if (fd >= 0) close(fd); }
    } close_on_exit{fd};
    value.clear();
    for (;;) {
        char character = 0;
        const auto count = read(fd, &character, 1);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return false;
        if (count == 0 || character == '\n') break;
        if (value.size() >= kMaximumBytes) return false;
        value.push_back(character);
    }
#else
    std::ifstream input(path, std::ios::binary);
    if (!input) return false;
    value.clear();
    char character = 0;
    while (input.get(character)) {
        if (character == '\n') break;
        if (value.size() >= kMaximumBytes) return false;
        value.push_back(character);
    }
    if (input.bad()) return false;
#endif
    while (!value.empty() && static_cast<unsigned char>(value.back()) <= 32) value.pop_back();
    std::size_t first = 0;
    while (first < value.size() && static_cast<unsigned char>(value[first]) <= 32) ++first;
    value.erase(0, first);
    return !value.empty();
}

} // namespace

CapPowerStatus read_cap_power_status(const std::filesystem::path& control_path) {
    CapPowerStatus status;
    status.path = control_path.string();
    std::error_code ec;
    status.present = std::filesystem::exists(control_path, ec);
    if (!status.present) return status;
    std::string value;
    if (!read_first_line(control_path, value)) return status;
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), status.brightness, 10);
    if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() || status.brightness < 0) {
        status.brightness = -1;
        return status;
    }
    status.enabled = status.brightness > 0;
    return status;
}

CapPowerStatus read_system_cap_power_status() {
    return read_cap_power_status("/sys/class/leds/ext_5v_out/brightness");
}

std::string summarize_cap_power_status(const CapPowerStatus& status) {
    if (!status.present) return "EXT5V control missing";
    if (status.brightness < 0) return "EXT5V control unreadable";
    std::ostringstream out;
    out << "EXT5V " << (status.enabled ? "on" : "off");
    out << " brightness " << status.brightness;
    return out.str();
}

CapPowerManager::CapPowerManager(std::filesystem::path control_path)
    : control_path_(std::move(control_path)) {}

bool CapPowerManager::enabled(bool& enabled, std::string& error) const {
    const auto status = read_cap_power_status(control_path_);
    if (!status.present) {
        error = "cap power control missing: " + control_path_.string();
        return false;
    }
    if (status.brightness < 0) {
        error = "cap power control unreadable: " + control_path_.string();
        return false;
    }
    enabled = status.enabled;
    return true;
}

bool CapPowerManager::write_enabled(bool enable, std::string& error) const {
#if defined(__linux__)
    const int fd = open(control_path_.c_str(), O_WRONLY);
    if (fd < 0) {
        error = "open cap power control failed: " + std::string(std::strerror(errno));
        return false;
    }
    const char value = enable ? '1' : '0';
    const bool ok = write(fd, &value, 1) == 1;
    if (!ok) error = "write cap power control failed: " + std::string(std::strerror(errno));
    close(fd);
    return ok;
#else
    std::ofstream output(control_path_, std::ios::trunc);
    if (!(output << (enable ? '1' : '0') << '\n')) {
        error = "write cap power control failed";
        return false;
    }
    return true;
#endif
}

bool CapPowerManager::acquire(const std::string& owner, std::string& error) {
    if (owner.empty()) {
        error = "cap power owner must not be empty";
        return false;
    }
    if (owner_count_ == 0 && !write_enabled(true, error)) return false;
    ++owner_count_;
    return true;
}

bool CapPowerManager::release(const std::string& owner, bool allow_power_off, std::string& error) {
    if (owner.empty() || owner_count_ <= 0) {
        error = "cap power release without matching acquire";
        return false;
    }
    --owner_count_;
    if (owner_count_ > 0) return true;
    if (!allow_power_off) {
        error.clear();
        return true;
    }
    return write_enabled(false, error);
}

int CapPowerManager::owner_count() const {
    return owner_count_;
}

} // namespace platform::cap
