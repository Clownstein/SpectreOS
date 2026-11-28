// SPDX-License-Identifier: MIT
#pragma once

#include "trust_fixture.h"

#include <string>
#include <vector>

namespace spectre::core {

struct UsbInventoryProbe {
    std::vector<TrustUsbDevice> devices;
    std::string root;
    std::string error;
    bool probed{false};
};

// Read-only Linux sysfs USB inventory probe. It never writes to USB devices,
// never automounts storage. An unavailable or incomplete probe reports error;
// a successful empty inventory has probed=true and no devices.
UsbInventoryProbe probe_usb_inventory(const std::string& root = "/sys/bus/usb/devices");
// The optional selection file contains exactly "live" or "fixture".
bool select_usb_inventory_mode(const std::string& selection_path, bool default_live,
                               bool& live, std::string& error);
std::string usb_inventory_as_fixture_text(const UsbInventoryProbe& probe);

} // namespace spectre::core
