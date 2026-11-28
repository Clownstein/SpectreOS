/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace platform::nodes {

struct DeviceNode {
    std::string name;
    std::string path;
};

struct CameraNodeProbe {
    bool has_media_node{false};
    bool has_video_node{false};
    bool truncated{false};
    std::string error;
    std::vector<DeviceNode> media_nodes;
    std::vector<DeviceNode> video_nodes;
};

struct IrNodeProbe {
    bool has_nodes{false};
    bool truncated{false};
    std::string error;
    std::vector<DeviceNode> nodes;
};

std::vector<DeviceNode> list_nodes_with_prefix(const std::filesystem::path& dev_root,
                                                const std::string& prefix,
                                                bool* truncated = nullptr,
                                                std::string* error = nullptr);
CameraNodeProbe probe_camera_nodes(const std::filesystem::path& dev_root);
IrNodeProbe probe_ir_nodes(const std::filesystem::path& dev_root);
CameraNodeProbe probe_system_camera_nodes();
IrNodeProbe probe_system_ir_nodes();
std::string summarize_camera_nodes(const CameraNodeProbe& probe);
std::string summarize_ir_nodes(const IrNodeProbe& probe);

} // namespace platform::nodes
