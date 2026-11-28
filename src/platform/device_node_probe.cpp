/*
 * SPDX-License-Identifier: MIT
 */
#include "device_node_probe.h"

#include <algorithm>
#include <sstream>

#ifndef APP_DEVICE_ROOT
#define APP_DEVICE_ROOT "/dev"
#endif

namespace platform::nodes {
namespace {

constexpr std::size_t kMaxDeviceDirectoryEntries = 4096;
constexpr std::size_t kMaxMatchingDeviceNodes = 64;

} // namespace

std::vector<DeviceNode> list_nodes_with_prefix(const std::filesystem::path& dev_root,
                                                const std::string& prefix,
                                                bool* truncated,
                                                std::string* error) {
    std::vector<DeviceNode> nodes;
    if (truncated) *truncated = false;
    if (error) error->clear();
    std::error_code ec;
    if (!std::filesystem::exists(dev_root, ec)) {
        if (ec && error) *error = "unable to inspect device-node directory";
        return nodes;
    }
    std::filesystem::directory_iterator iterator(dev_root, ec), end;
    if (ec) {
        if (error) *error = "unable to enumerate device-node directory";
        return nodes;
    }
    std::size_t entries = 0;
    while (!ec && iterator != end) {
        if (++entries > kMaxDeviceDirectoryEntries) {
            if (truncated) *truncated = true;
            break;
        }
        const auto path = iterator->path();
        const auto name = path.filename().string();
        if (name.rfind(prefix, 0) == 0) {
            if (nodes.size() >= kMaxMatchingDeviceNodes) {
                if (truncated) *truncated = true;
                break;
            }
            nodes.push_back(DeviceNode{name, path.string()});
        }
        iterator.increment(ec);
    }
    if (ec && error) *error = "device-node enumeration ended with an error";
    std::sort(nodes.begin(), nodes.end(), [](const auto& left, const auto& right) {
        return left.name < right.name;
    });
    return nodes;
}

CameraNodeProbe probe_camera_nodes(const std::filesystem::path& dev_root) {
    CameraNodeProbe probe;
    bool media_truncated = false, video_truncated = false;
    std::string media_error, video_error;
    probe.media_nodes = list_nodes_with_prefix(dev_root, "media", &media_truncated, &media_error);
    probe.video_nodes = list_nodes_with_prefix(dev_root, "video", &video_truncated, &video_error);
    probe.truncated = media_truncated || video_truncated;
    probe.error = !media_error.empty() ? media_error : video_error;
    probe.has_media_node = !probe.media_nodes.empty();
    probe.has_video_node = !probe.video_nodes.empty();
    return probe;
}

IrNodeProbe probe_ir_nodes(const std::filesystem::path& dev_root) {
    IrNodeProbe probe;
    probe.nodes = list_nodes_with_prefix(dev_root, "lirc", &probe.truncated, &probe.error);
    probe.has_nodes = !probe.nodes.empty();
    return probe;
}

CameraNodeProbe probe_system_camera_nodes() {
    return probe_camera_nodes(APP_DEVICE_ROOT);
}

IrNodeProbe probe_system_ir_nodes() {
    return probe_ir_nodes(APP_DEVICE_ROOT);
}

std::string summarize_camera_nodes(const CameraNodeProbe& probe) {
    if (!probe.has_media_node && !probe.has_video_node) {
        if (!probe.error.empty()) return "media/video node inventory unavailable: " + probe.error;
        return probe.truncated ? "no media/video nodes (inventory truncated)" : "no media/video nodes";
    }
    std::ostringstream out;
    out << probe.media_nodes.size() << " media, " << probe.video_nodes.size() << " video nodes";
    if (probe.truncated) out << " (inventory truncated)";
    if (!probe.error.empty()) out << " (partial: " << probe.error << ')';
    return out.str();
}

std::string summarize_ir_nodes(const IrNodeProbe& probe) {
    if (!probe.has_nodes) {
        if (!probe.error.empty()) return "LIRC node inventory unavailable: " + probe.error;
        return probe.truncated ? "no lirc nodes (inventory truncated)" : "no lirc nodes";
    }
    std::ostringstream out;
    out << probe.nodes.size() << " lirc node" << (probe.nodes.size() == 1 ? "" : "s");
    if (probe.truncated) out << " (inventory truncated)";
    if (!probe.error.empty()) out << " (partial: " << probe.error << ')';
    return out.str();
}

} // namespace platform::nodes
