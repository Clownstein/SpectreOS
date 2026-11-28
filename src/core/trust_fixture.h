/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <string>
#include <vector>

namespace spectre::core {

struct TrustUsbDevice {
    std::string path;
    std::string vendor_id;
    std::string product_id;
    std::string manufacturer;
    std::string product;
    std::string serial;
    std::string device_class;
};

struct TrustFixture {
    std::string name;
    std::string captured_at;
    std::vector<TrustUsbDevice> devices;
};

// Line-oriented offline USB inventory format. A line containing only 'device'
// starts a record and 'end' closes it. This is descriptive fixture data, not a
// claim that the host can currently enumerate physical USB hardware.
bool parse_trust_fixture(const std::string& text, TrustFixture& fixture, std::string& error);
bool valid_trust_usb_device(const TrustUsbDevice& device);
std::string trust_fixture_summary(const TrustFixture& fixture);
std::string usb_device_key(const TrustUsbDevice& device);
std::string usb_device_label(const TrustUsbDevice& device);
std::string usb_device_hint(const TrustUsbDevice& device);

} // namespace spectre::core
