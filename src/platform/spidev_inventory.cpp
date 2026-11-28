/*
 * SPDX-License-Identifier: MIT
 */
#include "spidev_inventory.h"

#include <algorithm>
#include <sstream>
#include <system_error>

namespace platform::spi {
namespace {

constexpr std::size_t kMaxDevDirectoryEntries = 4096;
constexpr std::size_t kMaxSpidevNodes = 64;

bool parse_spidev_name(const std::string& name, int& bus, int& chip_select) {
    const std::string prefix = "spidev";
    if (name.size() <= prefix.size() + 2 || name.compare(0, prefix.size(), prefix) != 0) return false;
    const auto dot = name.find('.', prefix.size());
    if (dot == std::string::npos || dot + 1 >= name.size()) return false;
    try {
        bus = std::stoi(name.substr(prefix.size(), dot - prefix.size()));
        chip_select = std::stoi(name.substr(dot + 1));
    }
    catch (...) {
        return false;
    }
    return bus >= 0 && chip_select >= 0;
}

} // namespace

SpiInventory probe_spidev_nodes(const std::filesystem::path& dev_root) {
    SpiInventory inventory;
    std::error_code ec;
    if (!std::filesystem::exists(dev_root, ec)) {
        if (ec) inventory.error = "unable to inspect device-node directory";
        return inventory;
    }
    std::filesystem::directory_iterator iterator(dev_root, ec), end;
    if (ec) {
        inventory.error = "unable to enumerate device-node directory";
        return inventory;
    }
    std::size_t entries = 0;
    while (!ec && iterator != end) {
        if (++entries > kMaxDevDirectoryEntries) {
            inventory.truncated = true;
            break;
        }
        SpiDeviceNode node;
        const auto path = iterator->path();
        node.name = path.filename().string();
        if (!parse_spidev_name(node.name, node.bus, node.chip_select)) {
            iterator.increment(ec);
            continue;
        }
        inventory.has_spi01 = inventory.has_spi01 || (node.bus == 0 && node.chip_select == 1);
        inventory.has_spi02 = inventory.has_spi02 || (node.bus == 0 && node.chip_select == 2);
        if (inventory.nodes.size() >= kMaxSpidevNodes) {
            inventory.truncated = true;
            break;
        }
        node.path = path.string();
        inventory.nodes.push_back(node);
        iterator.increment(ec);
    }
    if (ec) inventory.error = "device-node enumeration ended with an error";
    std::sort(inventory.nodes.begin(), inventory.nodes.end(), [](const auto& left, const auto& right) {
        if (left.bus != right.bus) return left.bus < right.bus;
        if (left.chip_select != right.chip_select) return left.chip_select < right.chip_select;
        return left.name < right.name;
    });
    return inventory;
}

SpiInventory probe_system_spidev_nodes() {
    return probe_spidev_nodes("/dev");
}

std::string summarize_spidev_inventory(const SpiInventory& inventory) {
    if (inventory.nodes.empty()) {
        if (!inventory.error.empty()) return "SPI inventory unavailable: " + inventory.error;
        return inventory.truncated ? "no spidev nodes (inventory truncated)" : "no spidev nodes";
    }
    std::ostringstream out;
    out << inventory.nodes.size() << " spidev";
    for (const auto& node : inventory.nodes) out << ' ' << node.name;
    if (inventory.truncated) out << " (inventory truncated)";
    if (!inventory.error.empty()) out << " (partial: " << inventory.error << ')';
    return out.str();
}

} // namespace platform::spi
