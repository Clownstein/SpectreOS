/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <cstdint>
#include <string>

namespace platform::ir {

struct IrDeviceCapabilities {
    std::string path;
    bool probed{false};
    bool can_send{false};
    bool can_receive{false};
    bool can_send_pulse{false};
    bool can_receive_mode2{false};
    std::uint32_t features{0};
};

IrDeviceCapabilities decode_ir_features(const std::string& path, std::uint32_t features);
bool probe_ir_device(const std::string& path, IrDeviceCapabilities& capabilities, std::string& error);
std::string summarize_ir_capabilities(const IrDeviceCapabilities& capabilities);

} // namespace platform::ir
