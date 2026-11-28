/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace platform::display {

struct DisplayConnector {
    std::string name;
    std::string path;
    std::string status;
    std::string enabled;
    std::vector<std::string> modes;
    [[nodiscard]] bool connected() const;
};

struct DisplayOutputInventory {
    std::vector<DisplayConnector> connectors;
    bool truncated{false};
    std::string error;
    [[nodiscard]] bool has_connected_external_output() const;
};

DisplayOutputInventory probe_display_outputs(const std::filesystem::path& drm_root);
DisplayOutputInventory probe_system_display_outputs();
std::string summarize_display_outputs(const DisplayOutputInventory& inventory);

} // namespace platform::display
