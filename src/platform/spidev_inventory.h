/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace platform::spi {

struct SpiDeviceNode {
    std::string name;
    std::string path;
    int bus{-1};
    int chip_select{-1};
};

struct SpiInventory {
    std::vector<SpiDeviceNode> nodes;
    bool has_spi01{false};
    bool has_spi02{false};
    bool truncated{false};
    std::string error;
};

SpiInventory probe_spidev_nodes(const std::filesystem::path& dev_root);
SpiInventory probe_system_spidev_nodes();
std::string summarize_spidev_inventory(const SpiInventory& inventory);

} // namespace platform::spi
