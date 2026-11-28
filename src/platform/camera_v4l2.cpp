/*
 * SPDX-License-Identifier: MIT
 */
#include "camera_v4l2.h"

#include <sstream>

#if defined(__linux__)
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/videodev2.h>
#include <sys/ioctl.h>
#include <unistd.h>
#endif

namespace platform::camera {
namespace {

constexpr std::uint32_t kCapture = 0x00000001U;
constexpr std::uint32_t kCaptureMplane = 0x00001000U;
constexpr std::uint32_t kStreaming = 0x04000000U;
constexpr std::uint32_t kDeviceCaps = 0x80000000U;

#if defined(__linux__)
std::string bounded_text(const std::uint8_t* data, std::size_t size) {
    std::size_t length = 0;
    while (length < size && data[length] != 0) ++length;
    return std::string(reinterpret_cast<const char*>(data), length);
}
#endif

} // namespace

CameraDeviceCapabilities decode_camera_capabilities(const std::string& path,
                                                    const std::string& driver,
                                                    const std::string& card,
                                                    const std::string& bus_info,
                                                    std::uint32_t capabilities,
                                                    std::uint32_t device_capabilities) {
    CameraDeviceCapabilities result;
    result.path = path;
    result.probed = true;
    result.driver = driver;
    result.card = card;
    result.bus_info = bus_info;
    result.capabilities = capabilities;
    result.device_capabilities = device_capabilities;
    const auto effective = (capabilities & kDeviceCaps) ? device_capabilities : capabilities;
    result.capture_supported = (effective & (kCapture | kCaptureMplane)) != 0;
    result.streaming_supported = (effective & kStreaming) != 0;
    return result;
}

bool probe_camera_device(const std::string& path, CameraDeviceCapabilities& result, std::string& error) {
    result = CameraDeviceCapabilities{};
#if defined(__linux__)
    error.clear();
    const int fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        error = "open " + path + " failed: " + std::strerror(errno);
        return false;
    }
    v4l2_capability query{};
    if (ioctl(fd, VIDIOC_QUERYCAP, &query) < 0) {
        error = "VIDIOC_QUERYCAP failed for " + path + ": " + std::strerror(errno);
        close(fd);
        return false;
    }
    close(fd);
    result = decode_camera_capabilities(path,
                                        bounded_text(query.driver, sizeof(query.driver)),
                                        bounded_text(query.card, sizeof(query.card)),
                                        bounded_text(query.bus_info, sizeof(query.bus_info)),
                                        query.capabilities,
                                        query.device_caps);
    return true;
#else
    (void)path;
    (void)result;
    error = "camera backend unsupported on this build";
    return false;
#endif
}

std::string summarize_camera_capabilities(const CameraDeviceCapabilities& capabilities) {
    if (!capabilities.probed) return "not probed";
    std::ostringstream out;
    out << (capabilities.driver.empty() ? "unknown-driver" : capabilities.driver);
    if (!capabilities.card.empty()) out << ' ' << capabilities.card;
    out << ' ' << (capabilities.capture_supported ? "capture" : "no-capture")
        << '/' << (capabilities.streaming_supported ? "streaming" : "no-streaming");
    return out.str();
}

} // namespace platform::camera
