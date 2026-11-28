// SPDX-License-Identifier: MIT
#pragma once

#include <string>
#include <vector>

namespace spectre::core {

struct NetworkInterfaceRecord {
    std::string name;
    std::string mac;
    std::string operstate;
};

struct NetworkNeighborRecord {
    std::string ip;
    std::string mac;
    std::string interface_name;
    std::string flags;
};

struct NetworkInventoryProbe {
    std::vector<NetworkInterfaceRecord> interfaces;
    std::vector<NetworkNeighborRecord> neighbors;
    std::string root;
    std::string error;
};

NetworkInventoryProbe probe_network_inventory(const std::string& root = "/");
bool select_network_interface(const NetworkInventoryProbe& input, const std::string& name,
                              NetworkInventoryProbe& selected, std::string& error);
std::string network_inventory_as_fixture_text(const NetworkInventoryProbe& probe);

} // namespace spectre::core
