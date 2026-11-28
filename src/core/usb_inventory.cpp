// SPDX-License-Identifier: MIT
#include "usb_inventory.h"

#include <filesystem>
#include <fstream>
#include <algorithm>
#include <array>
#include <cctype>
#include <sstream>

namespace spectre::core {
namespace {

bool read_field(const std::filesystem::path& path, bool required, std::string& value, std::string& error) {
    value.clear();
    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (ec || (!exists && required)) { error = "USB descriptor unavailable: " + path.string(); return false; }
    if (!exists) return true;
    std::ifstream input(path, std::ios::binary);
    if (!input) { error = "unable to open USB descriptor: " + path.string(); return false; }
    std::array<char, 515> buffer{};
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    const auto count = static_cast<std::size_t>(input.gcount());
    if (input.bad() || count == buffer.size()) { error = "invalid or oversized USB descriptor"; return false; }
    value.assign(buffer.data(), count);
    if (!value.empty() && value.back() == '\n') value.pop_back();
    if (!value.empty() && value.back() == '\r') value.pop_back();
    if (value.size() > 512 || std::any_of(value.begin(), value.end(), [](unsigned char ch) { return ch < 32 || ch == 127; })) {
        error = "USB descriptor contains controls or exceeds size limit"; return false;
    }
    return true;
}

std::string class_name(const std::string& numeric) {
    if (numeric == "09") return "hub";
    if (numeric == "03") return "hid";
    if (numeric == "08") return "mass-storage";
    if (numeric == "02" || numeric == "0a" || numeric == "e0") return "network";
    if (numeric == "0e") return "video";
    if (numeric == "01") return "audio";
    if (numeric.empty()) return "unknown";
    return "class-" + numeric;
}

} // namespace

bool select_usb_inventory_mode(const std::string& selection_path, bool default_live,
                               bool& live, std::string& error) {
    live = default_live; error.clear();
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(selection_path, ec);
    if (ec == std::errc::no_such_file_or_directory || (!ec && status.type() == std::filesystem::file_type::not_found)) return true;
    if (ec) { error = "USB mode selection unavailable: " + ec.message(); return false; }
    std::string mode;
    if (!read_field(selection_path, true, mode, error)) return false;
    if (mode == "live") { live = true; return true; }
    if (mode == "fixture") { live = false; return true; }
    error = "USB mode must be live or fixture";
    return false;
}

UsbInventoryProbe probe_usb_inventory(const std::string& root) {
    UsbInventoryProbe probe;
    probe.root = root;
    std::error_code ec;
    if (!std::filesystem::is_directory(root, ec)) {
        probe.error = ec ? ec.message() : "USB sysfs directory unavailable";
        return probe;
    }

    std::size_t entries = 0;
    for (const auto& entry : std::filesystem::directory_iterator(root, ec)) {
        if (ec) break;
        if (++entries > 8192) { probe.error = "USB sysfs entry limit exceeded"; return probe; }
        const auto device_path = entry.path();
        const bool has_vendor = std::filesystem::exists(device_path / "idVendor", ec);
        if (ec) { probe.error = ec.message(); return probe; }
        const bool has_product = std::filesystem::exists(device_path / "idProduct", ec);
        if (ec) { probe.error = ec.message(); return probe; }
        if (!has_vendor && !has_product) continue;
        if (!has_vendor || !has_product) { probe.error = "incomplete USB device descriptors"; return probe; }

        TrustUsbDevice device;
        device.path = device_path.string();
        std::string numeric_class;
        if (!read_field(device_path / "idVendor", true, device.vendor_id, probe.error) ||
            !read_field(device_path / "idProduct", true, device.product_id, probe.error) ||
            !read_field(device_path / "manufacturer", false, device.manufacturer, probe.error) ||
            !read_field(device_path / "product", false, device.product, probe.error) ||
            !read_field(device_path / "serial", false, device.serial, probe.error) ||
            !read_field(device_path / "bDeviceClass", false, numeric_class, probe.error)) return probe;
        if (!numeric_class.empty() && (numeric_class.size() != 2 ||
            !std::all_of(numeric_class.begin(), numeric_class.end(), [](unsigned char ch) { return std::isxdigit(ch) != 0; }))) {
            probe.error = "invalid USB class descriptor"; return probe;
        }
        std::transform(device.vendor_id.begin(), device.vendor_id.end(), device.vendor_id.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        std::transform(device.product_id.begin(), device.product_id.end(), device.product_id.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        device.device_class = class_name(numeric_class);
        if (!valid_trust_usb_device(device)) { probe.error = "invalid USB identity or descriptor"; return probe; }
        if (probe.devices.size() >= 4096) { probe.error = "USB device limit exceeded"; return probe; }
        probe.devices.push_back(device);
    }
    if (ec) probe.error = ec.message();
    if (probe.error.empty()) {
        std::sort(probe.devices.begin(), probe.devices.end(), [](const auto& a, const auto& b) { return a.path < b.path; });
        probe.probed = true;
    }
    return probe;
}

std::string usb_inventory_as_fixture_text(const UsbInventoryProbe& probe) {
    std::ostringstream text;
    text << "name=Linux sysfs USB inventory\n";
    text << "captured_at=runtime\n\n";
    for (const auto& device : probe.devices) {
        text << "device\n";
        text << "path=" << device.path << '\n';
        text << "vendor_id=" << device.vendor_id << '\n';
        text << "product_id=" << device.product_id << '\n';
        text << "manufacturer=" << device.manufacturer << '\n';
        text << "product=" << device.product << '\n';
        text << "serial=" << device.serial << '\n';
        text << "class=" << device.device_class << '\n';
        text << "end\n\n";
    }
    return text.str();
}

} // namespace spectre::core
