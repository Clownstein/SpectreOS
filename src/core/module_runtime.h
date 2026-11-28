// SPDX-License-Identifier: MIT
#pragma once

#include "module_manifest.h"
#include "security_event.h"

#include <filesystem>

#include <string>
#include <vector>

namespace spectre::core {

class InvestigationDatabase;

struct ModuleExecutionContext {
    InvestigationDatabase* database{nullptr};
    std::string case_id{"default"};
    std::string source{"declarative-module"};
    std::filesystem::path module_directory;
    std::string python_executable{"/usr/bin/python3"};
    bool executable_approved{false};
    // Hex SHA-256 of the approved entry-script content, captured when the
    // operator approved execution. The runtime re-hashes the script before
    // launching and refuses on any mismatch, so approval stays bound to the
    // exact bytes that were reviewed even if the file changes afterwards.
    std::string approved_script_sha256;
};

struct ModuleExecutionResult {
    bool success{false};
    std::string action_id;
    std::string summary;
    std::string error;
    std::vector<SecurityEvent> events;
};

bool declarative_module_has_permission(const ModuleManifest& manifest, const std::string& permission);
ModuleExecutionResult execute_declarative_module_action(const ModuleManifest& manifest,
                                                         const std::string& action_id,
                                                         const ModuleExecutionContext& context);
bool parse_restricted_module_output(const std::string& output,
                                    const ModuleManifest& manifest,
                                    const std::string& action_id,
                                    std::vector<SecurityEvent>& events,
                                    std::string& error);

} // namespace spectre::core
