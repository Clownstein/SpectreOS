// SPDX-License-Identifier: MIT
#pragma once

#include "module_manifest.h"

#include <filesystem>
#include <string>
#include <vector>

namespace spectre::core {

struct ModuleRegistryEntry {
    std::filesystem::path path;
    bool valid{false};
    ModuleManifest manifest;
    std::string manifest_sha256;
    std::vector<std::string> errors;
    std::vector<std::string> warnings;
};

struct ModuleRegistryScan {
    std::filesystem::path root;
    std::vector<ModuleRegistryEntry> entries;
    std::string error;
};

struct SelectedModuleAction {
    ModuleRegistryEntry entry;
    std::string source;
    std::string action_id;
};

ModuleRegistryScan scan_declarative_modules(const std::filesystem::path& root,
                                            std::size_t max_file_bytes = 65536);
ModuleRegistryEntry load_declarative_module(const std::filesystem::path& path,
                                            std::size_t max_file_bytes = 65536);
// An explicit selection names source, manifest (except fixture), and action.
// Without one, a sole valid user module or the synthetic fixture is chosen.
bool select_module_action(const ModuleRegistryScan& user, const ModuleRegistryScan& bundled,
                          const ModuleRegistryEntry& fixture, bool has_selection, const std::string& selection_text,
                          SelectedModuleAction& selected, std::string& error);
std::string summarize_module_registry_scan(const ModuleRegistryScan& scan);

} // namespace spectre::core
