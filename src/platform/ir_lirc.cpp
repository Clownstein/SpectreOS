/*
 * SPDX-License-Identifier: MIT
 */
#include "ir_lirc.h"

#include <sstream>

#if defined(__linux__)
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/lirc.h>
#include <sys/ioctl.h>
#include <unistd.h>
#endif

namespace platform::ir {
namespace {

constexpr std::uint32_t kLircCanSendMask = 0x0000003fU;
constexpr std::uint32_t kLircCanReceiveMask = kLircCanSendMask << 16;
constexpr std::uint32_t kLircCanSendPulse = 0x00000002U;
constexpr std::uint32_t kLircCanReceiveMode2 = 0x00040000U;

} // namespace

IrDeviceCapabilities decode_ir_features(const std::string& path, std::uint32_t features) {
    IrDeviceCapabilities capabilities;
    capabilities.path = path;
    capabilities.probed = true;
    capabilities.features = features;
    capabilities.can_send = (features & kLircCanSendMask) != 0;
    capabilities.can_receive = (features & kLircCanReceiveMask) != 0;
    capabilities.can_send_pulse = (features & kLircCanSendPulse) != 0;
    capabilities.can_receive_mode2 = (features & kLircCanReceiveMode2) != 0;
    return capabilities;
}

bool probe_ir_device(const std::string& path, IrDeviceCapabilities& capabilities, std::string& error) {
#if defined(__linux__)
    error.clear();
    const int fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        error = "open " + path + " failed: " + std::strerror(errno);
        return false;
    }
    std::uint32_t features = 0;
    if (ioctl(fd, LIRC_GET_FEATURES, &features) < 0) {
        error = "LIRC_GET_FEATURES failed for " + path + ": " + std::strerror(errno);
        close(fd);
        return false;
    }
    close(fd);
    capabilities = decode_ir_features(path, features);
    return true;
#else
    (void)path;
    (void)capabilities;
    error = "LIRC backend unsupported on this build";
    return false;
#endif
}

std::string summarize_ir_capabilities(const IrDeviceCapabilities& capabilities) {
    if (!capabilities.probed) return "not probed";
    std::ostringstream out;
    out << (capabilities.can_receive_mode2 ? "receive-mode2" :
            capabilities.can_receive ? "receive-other" : "no-receive") << '/'
        << (capabilities.can_send_pulse ? "send-pulse" :
            capabilities.can_send ? "send-other" : "no-send");
    return out.str();
}

} // namespace platform::ir
