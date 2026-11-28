/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <cstdint>
#include <string>

namespace platform::camera {

struct CameraDeviceCapabilities {
    std::string path;
    bool probed{false};
    bool capture_supported{false};
    bool streaming_supported{false};
    std::string driver;
    std::string card;
    std::string bus_info;
    std::uint32_t capabilities{0};
    std::uint32_t device_capabilities{0};
};

CameraDeviceCapabilities decode_camera_capabilities(const std::string& path,
                                                    const std::string& driver,
                                                    const std::string& card,
                                                    const std::string& bus_info,
                                                    std::uint32_t capabilities,
                                                    std::uint32_t device_capabilities);
bool probe_camera_device(const std::string& path, CameraDeviceCapabilities& capabilities, std::string& error);
std::string summarize_camera_capabilities(const CameraDeviceCapabilities& capabilities);

} // namespace platform::camera
