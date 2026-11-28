/*
 * SPDX-License-Identifier: MIT
 */
#include "usb_sysfs.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <fstream>
#include <sstream>
#include <system_error>

namespace platform::usb {
namespace {

std::string read_field(const std::filesystem::path& path) {
    std::ifstream input(path);
    if (!input) return {};
    std::array<char, 513> buffer{};
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    const auto count = static_cast<std::size_t>(input.gcount());
    if (input.bad() || count == buffer.size()) return {};
    std::string value(buffer.data(), count);
    while (!value.empty() && static_cast<unsigned char>(value.back()) <= 32) value.pop_back();
    std::replace_if(value.begin(), value.end(), [](unsigned char ch) {
        return ch < 32 || ch == 127;
    }, '?');
    return value;
}

constexpr std::size_t kMaxUsbSysfsEntries = 4096;
constexpr std::size_t kMaxUsbSysfsDevices = 256;

bool hex4(const std::string& value) {
    if (value.size() != 4) return false;
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) { return std::isxdigit(ch) != 0; });
}

} // namespace

UsbSysfsInventory probe_usb_sysfs(const std::filesystem::path& root) {
    UsbSysfsInventory inventory;
    std::error_code ec;
    if (!std::filesystem::exists(root, ec)) {
        if (ec) inventory.error = "unable to inspect USB sysfs root";
        return inventory;
    }
    std::size_t entries = 0;
    std::filesystem::directory_iterator iterator(root, ec), end;
    if (ec) {
        inventory.error = "unable to enumerate USB sysfs";
        return inventory;
    }
    while (!ec && iterator != end) {
        if (++entries > kMaxUsbSysfsEntries) {
            inventory.truncated = true;
            break;
        }
        const auto device_path = iterator->path();
        const auto vendor = read_field(device_path / "idVendor");
        const auto product_id = read_field(device_path / "idProduct");
        if (!hex4(vendor) || !hex4(product_id)) {
            iterator.increment(ec);
            continue;
        }
        if (inventory.devices.size() >= kMaxUsbSysfsDevices) {
            inventory.truncated = true;
            break;
        }
        UsbSysfsDevice device;
        device.name = device_path.filename().string();
        device.path = device_path.string();
        device.vendor_id = vendor;
        device.product_id = product_id;
        device.product = read_field(device_path / "product");
        device.device_class = read_field(device_path / "bDeviceClass");
        inventory.devices.push_back(std::move(device));
        iterator.increment(ec);
    }
    if (ec) inventory.error = "USB sysfs enumeration ended with an error";
    std::sort(inventory.devices.begin(), inventory.devices.end(), [](const auto& left, const auto& right) {
        return left.name < right.name;
    });
    return inventory;
}

UsbSysfsInventory probe_system_usb_sysfs() {
    return probe_usb_sysfs("/sys/bus/usb/devices");
}

std::string summarize_usb_sysfs(const UsbSysfsInventory& inventory) {
    if (inventory.devices.empty()) {
        if (!inventory.error.empty()) return "USB inventory unavailable: " + inventory.error;
        return inventory.truncated ? "no USB devices (inventory truncated)" : "no USB devices";
    }
    std::ostringstream out;
    out << inventory.devices.size() << " USB";
    const auto limit = inventory.devices.size() < 2 ? inventory.devices.size() : 2;
    for (std::size_t index = 0; index < limit; ++index) {
        const auto& device = inventory.devices[index];
        out << ' ' << device.vendor_id << ':' << device.product_id;
        if (!device.product.empty()) out << ' ' << device.product;
    }
    if (inventory.truncated) out << " (inventory truncated)";
    if (!inventory.error.empty()) out << " (partial: " << inventory.error << ')';
    return out.str();
}

} // namespace platform::usb
