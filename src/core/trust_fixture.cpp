/*
 * SPDX-License-Identifier: MIT
 */
#include "trust_fixture.h"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <set>

namespace spectre::core {
namespace {

constexpr std::size_t kMaxFixtureLines = 65536;
constexpr std::size_t kMaxFixtureLineBytes = 8192;

std::string trim(std::string value) {
    const auto not_space = [](unsigned char ch) { return std::isspace(ch) == 0; };
    value.erase(value.begin(), std::find_if(value.begin(), value.end(), not_space));
    value.erase(std::find_if(value.rbegin(), value.rend(), not_space).base(), value.end());
    return value;
}

void assign_device_field(TrustUsbDevice& device, const std::string& key, const std::string& value) {
    if (key == "path") device.path = value;
    else if (key == "vendor_id") device.vendor_id = value;
    else if (key == "product_id") device.product_id = value;
    else if (key == "manufacturer") device.manufacturer = value;
    else if (key == "product") device.product = value;
    else if (key == "serial") device.serial = value;
    else if (key == "class" || key == "device_class") device.device_class = value;
}

} // namespace

bool valid_trust_usb_device(const TrustUsbDevice& device) {
    const auto hex4 = [](const std::string& value) {
        return value.size() == 4 && std::all_of(value.begin(), value.end(), [](unsigned char ch) {
            return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
        });
    };
    const auto safe = [](const std::string& value) {
        return value.size() <= 512 && std::all_of(value.begin(), value.end(), [](unsigned char ch) { return ch >= 32 && ch != 127; });
    };
    return hex4(device.vendor_id) && hex4(device.product_id) &&
           (!device.path.empty() || !device.serial.empty() || !device.product.empty()) &&
           safe(device.path) && safe(device.manufacturer) && safe(device.product) && safe(device.serial) && safe(device.device_class);
}

bool parse_trust_fixture(const std::string& text, TrustFixture& fixture, std::string& error) {
    fixture = TrustFixture{};
    error.clear();
    if (text.size() > 4U * 1024U * 1024U || text.find('\0') != std::string::npos) {
        error = "USB inventory exceeds size limit or contains NUL"; return false;
    }

    std::string line;
    TrustUsbDevice current;
    bool in_device = false;
    std::size_t line_number = 0;
    std::set<std::string> fields;
    std::set<std::string> metadata_fields;

    std::size_t offset = 0;
    while (offset < text.size()) {
        const auto newline = text.find('\n', offset);
        const auto end = newline == std::string::npos ? text.size() : newline;
        const auto line_size = end - offset;
        ++line_number;
        if (line_number > kMaxFixtureLines) { error = "USB inventory has too many lines"; return false; }
        if (line_size > kMaxFixtureLineBytes) { error = "USB inventory line exceeds limit"; return false; }
        line.assign(text.data() + offset, line_size);
        offset = newline == std::string::npos ? text.size() : newline + 1;
        line = trim(line);
        if (line.empty() || line.front() == '#') continue;

        if (line == "device") {
            if (in_device) {
                error = "nested device at line " + std::to_string(line_number);
                return false;
            }
            current = TrustUsbDevice{};
            fields.clear();
            in_device = true;
            continue;
        }

        if (line == "end") {
            if (!in_device) {
                error = "end without device at line " + std::to_string(line_number);
                return false;
            }
            if (!valid_trust_usb_device(current)) {
                error = "device without usable USB identity at line " + std::to_string(line_number);
                return false;
            }
            if (fixture.devices.size() >= 4096) { error = "too many USB devices"; return false; }
            fixture.devices.push_back(current);
            in_device = false;
            continue;
        }

        const auto separator = line.find('=');
        if (separator == std::string::npos) {
            error = "expected key=value at line " + std::to_string(line_number);
            return false;
        }
        const auto key = trim(line.substr(0, separator));
        const auto value = trim(line.substr(separator + 1));
        if (key.empty()) {
            error = "empty key at line " + std::to_string(line_number);
            return false;
        }

        if (in_device) {
            const auto normalized = key == "device_class" ? "class" : key;
            static const std::set<std::string> allowed = {"path", "vendor_id", "product_id", "manufacturer", "product", "serial", "class"};
            if (!allowed.count(normalized) || !fields.insert(normalized).second) {
                error = "unknown or duplicate USB device field"; return false;
            }
            assign_device_field(current, key, value);
        }
        else if (key == "name" || key == "captured_at") {
            if (!metadata_fields.insert(key).second) {
                error = "duplicate USB inventory metadata field at line " + std::to_string(line_number);
                return false;
            }
            if (key == "name") fixture.name = value;
            else fixture.captured_at = value;
        }
        else { error = "unknown USB inventory header"; return false; }
    }

    if (in_device) {
        error = "unterminated device record";
        return false;
    }
    if (fixture.devices.empty()) {
        error = "fixture contains no USB devices";
        return false;
    }
    return true;
}

std::string trust_fixture_summary(const TrustFixture& fixture) {
    std::ostringstream summary;
    summary << (fixture.name.empty() ? "usb inventory fixture" : fixture.name)
            << ": " << fixture.devices.size() << " device" << (fixture.devices.size() == 1 ? "" : "s");
    if (!fixture.captured_at.empty()) summary << " captured " << fixture.captured_at;
    return summary.str();
}

std::string usb_device_key(const TrustUsbDevice& device) {
    std::string key = device.vendor_id + ':' + device.product_id;
    if (!device.serial.empty()) return key + ':' + device.serial;
    if (!device.path.empty()) return key + ':' + device.path;
    return key + ':' + device.product;
}

std::string usb_device_label(const TrustUsbDevice& device) {
    if (!device.product.empty()) return device.product;
    if (!device.manufacturer.empty()) return device.manufacturer + " USB device";
    return device.vendor_id + ':' + device.product_id;
}

std::string usb_device_hint(const TrustUsbDevice& device) {
    const auto value = device.device_class;
    if (value == "hid" || value == "input") return "input-capable";
    if (value == "mass-storage" || value == "storage") return "storage-capable";
    if (value == "network" || value == "ethernet") return "network-capable";
    if (value == "hub") return "USB hub";
    return "unclassified USB device";
}

} // namespace spectre::core
