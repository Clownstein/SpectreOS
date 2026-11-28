/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace platform::usb {

struct UsbSysfsDevice {
    std::string name;
    std::string path;
    std::string vendor_id;
    std::string product_id;
    std::string product;
    std::string device_class;
};

struct UsbSysfsInventory {
    std::vector<UsbSysfsDevice> devices;
    bool truncated{false};
    std::string error;
};

UsbSysfsInventory probe_usb_sysfs(const std::filesystem::path& root);
UsbSysfsInventory probe_system_usb_sysfs();
std::string summarize_usb_sysfs(const UsbSysfsInventory& inventory);

} // namespace platform::usb
