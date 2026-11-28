// SPDX-License-Identifier: MIT
#include "system_evidence.h"

#include "security_event.h"

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

namespace spectre::core {
namespace {

constexpr std::size_t kMaxProcLineBytes = 512;
constexpr std::size_t kMaxSysfsEntriesPerGroup = 64;
constexpr std::size_t kMaxSysfsNameBytes = 128;

std::string safe_metadata(std::string value, std::size_t maximum) {
    if (value.size() > maximum) value.resize(maximum);
    std::replace_if(value.begin(), value.end(), [](unsigned char ch) {
        return ch < 32 || ch == 127;
    }, '?');
    return value;
}

std::string read_first_line(const std::string& path) {
    std::ifstream input(path);
    std::array<char, kMaxProcLineBytes + 1> buffer{};
    input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    if (input.bad() || (input.fail() && !input.eof())) return "line exceeds 512-byte limit";
    const auto value = safe_metadata(std::string(buffer.data()), kMaxProcLineBytes);
    return value.empty() ? "unavailable" : value;
}

void append_sysfs_entries(std::ostringstream& report, const std::string& title, const std::string& root) {
    report << title << ':' << std::endl;
    std::error_code ec;
    if (!std::filesystem::exists(root, ec)) {
        report << "  unavailable" << std::endl;
        return;
    }
    bool any = false;
    std::size_t count = 0;
    std::filesystem::directory_iterator iterator(root, ec), end;
    while (!ec && iterator != end && count < kMaxSysfsEntriesPerGroup) {
        report << "  " << safe_metadata(iterator->path().filename().string(), kMaxSysfsNameBytes) << '\n';
        any = true;
        ++count;
        iterator.increment(ec);
    }
    if (ec) report << "  unavailable: " << safe_metadata(ec.message(), 256) << '\n';
    else if (!any) report << "  none visible\n";
    else if (iterator != end) report << "  truncated after 64 entries\n";
}

} // namespace

std::string collect_system_evidence_text() {
    std::ostringstream report;
    report << "SPECTRE volatile system evidence report\n";
    report << "schema_version=1\n";
    report << "timestamp_ms=" << unix_time_ms() << '\n';
    report << "collection_boundary=read-only bounded system metadata; no credentials or user file contents\n\n";
    report << "kernel_release=" << read_first_line("/proc/sys/kernel/osrelease") << '\n';
    report << "hostname=" << read_first_line("/proc/sys/kernel/hostname") << '\n';
    report << "uptime=" << read_first_line("/proc/uptime") << '\n';
    report << "memory_info=" << read_first_line("/proc/meminfo") << "\n\n";
    append_sysfs_entries(report, "network_interfaces", "/sys/class/net");
    report << '\n';
    append_sysfs_entries(report, "power_supplies", "/sys/class/power_supply");
    report << '\n';
    append_sysfs_entries(report, "usb_sysfs_entries", "/sys/bus/usb/devices");
    return report.str();
}

} // namespace spectre::core
