// SPDX-License-Identifier: MIT
#include "module_registry.h"

#include "sha256.h"
#include "confined_file.h"

#include <algorithm>
#include <fstream>
#include <sstream>
#include <set>
#include <system_error>

namespace spectre::core {
namespace {

bool read_bounded_text_file(const std::filesystem::path& path,
                            std::size_t max_file_bytes,
                            std::string& text,
                            std::string& error) {
    std::uint64_t size = 0;
    std::string digest;
    const auto bounded_limit = std::min(max_file_bytes, kMaxModuleManifestBytes);
    if (!read_confined_bundle_file(path.parent_path(), path.filename().string(), bounded_limit,
                                   &text, size, digest, error)) return false;
    if (size == 0) {
        error = "manifest is empty or exceeds the declarative size limit";
        return false;
    }
    return true;
}

} // namespace

ModuleRegistryEntry load_declarative_module(const std::filesystem::path& path, std::size_t max_file_bytes) {
    ModuleRegistryEntry result;
    result.path = path;
    std::string text, error;
    if (!read_bounded_text_file(path, max_file_bytes, text, error)) result.errors.push_back(error);
    else {
        result.manifest_sha256 = sha256_hex(text);
        const auto validation = validate_module_manifest_text(text, result.manifest);
        result.valid = validation.valid; result.errors = validation.errors; result.warnings = validation.warnings;
    }
    return result;
}

ModuleRegistryScan scan_declarative_modules(const std::filesystem::path& root,
                                            std::size_t max_file_bytes) {
    ModuleRegistryScan scan;
    scan.root = root;
    std::error_code ec;
    const auto root_status = std::filesystem::symlink_status(root, ec);
    if (ec && ec != std::errc::no_such_file_or_directory) {
        scan.error = "unable to inspect module directory: " + ec.message();
        return scan;
    }
    if (ec || root_status.type() == std::filesystem::file_type::not_found) {
        scan.error = "module directory does not exist";
        return scan;
    }
    if (!std::filesystem::is_directory(root_status)) {
        scan.error = "module path is not a directory";
        return scan;
    }

    std::filesystem::directory_iterator iterator(root, ec), end;
    std::size_t entries_examined = 0;
    while (!ec && iterator != end) {
        if (entries_examined >= 512) {
            scan.error = "module directory exceeds 512 entries";
            break;
        }
        ++entries_examined;
        const auto& entry = *iterator;
        const auto filename = entry.path().filename().string();
        if (filename.size() >= 12 && filename.compare(filename.size() - 12, 12, ".module.json") == 0) {
            if (scan.entries.size() >= 256) { scan.error = "module directory exceeds 256 manifests"; break; }
            scan.entries.push_back(load_declarative_module(entry.path(), max_file_bytes));
        }
        iterator.increment(ec);
    }
    if (ec) scan.error = ec.message();
    std::sort(scan.entries.begin(), scan.entries.end(), [](const auto& left, const auto& right) {
        return left.path.filename().string() < right.path.filename().string();
    });
    return scan;
}

bool select_module_action(const ModuleRegistryScan& user, const ModuleRegistryScan& bundled,
                          const ModuleRegistryEntry& fixture, bool has_selection, const std::string& selection_text,
                          SelectedModuleAction& selected, std::string& error) {
    selected = {}; error.clear();
    if (!user.error.empty() && user.error != "module directory does not exist") { error = "user module discovery failed: " + user.error; return false; }
    const ModuleRegistryEntry* entry = nullptr;
    std::string source, filename, action;
    if (has_selection) {
        if (selection_text.size() > 1024 || selection_text.find('\0') != std::string::npos) { error = "module selection exceeds size limit or contains NUL"; return false; }
        std::istringstream input(selection_text);
        std::set<std::string> keys;
        std::string line;
        while (std::getline(input, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
            const auto separator = line.find('=');
            if (separator == std::string::npos) { error = "invalid module selection line"; return false; }
            const auto key = line.substr(0, separator), value = line.substr(separator + 1);
            if (value.empty() || !keys.insert(key).second) { error = "empty or duplicate module selection field"; return false; }
            if (key == "source") source = value;
            else if (key == "manifest") filename = value;
            else if (key == "action") action = value;
            else { error = "unknown module selection field"; return false; }
        }
        if (action.empty()) { error = "module selection requires an action"; return false; }
        if (source == "fixture") {
            if (!filename.empty()) { error = "fixture selection must not name a manifest"; return false; }
            entry = &fixture;
        } else if (source == "user" || source == "bundled") {
            if (!is_safe_bundle_path(filename) || filename.find('/') != std::string::npos ||
                filename.size() < 12 || filename.compare(filename.size() - 12, 12, ".module.json") != 0) {
                error = "module selection requires a manifest filename"; return false;
            }
            const auto& scan = source == "user" ? user : bundled;
            if (!scan.error.empty()) { error = "selected module directory unavailable: " + scan.error; return false; }
            const auto it = std::find_if(scan.entries.begin(), scan.entries.end(), [&](const auto& item) { return item.path.filename().string() == filename; });
            if (it == scan.entries.end()) { error = "selected module manifest not found"; return false; }
            entry = &*it;
        } else { error = "module source must be user, bundled, or fixture"; return false; }
    } else {
        std::size_t valid = 0;
        for (const auto& candidate : user.entries) if (candidate.valid) { entry = &candidate; ++valid; }
        if (valid > 1) { error = "multiple user modules; select one in modules/selected.txt"; return false; }
        if (valid == 0 && !user.entries.empty()) { error = "no valid user manifests; inspect rejected entries"; return false; }
        source = valid ? "user" : "fixture";
        if (!valid) entry = &fixture;
    }
    if (!entry || !entry->valid) {
        error = "selected module is invalid";
        if (entry && !entry->errors.empty()) error += ": " + entry->errors.front();
        return false;
    }
    if (entry->manifest.actions.empty()) { error = "selected module has no actions"; return false; }
    if (!has_selection) action = entry->manifest.actions.front().id;
    const auto it = std::find_if(entry->manifest.actions.begin(), entry->manifest.actions.end(), [&](const auto& item) { return item.id == action; });
    if (it == entry->manifest.actions.end()) { error = "selected action is not declared by the module"; return false; }
    selected.entry = *entry; selected.source = source; selected.action_id = action;
    return true;
}

std::string summarize_module_registry_scan(const ModuleRegistryScan& scan) {
    std::size_t valid = 0;
    for (const auto& entry : scan.entries) if (entry.valid) ++valid;
    std::ostringstream out;
    out << valid << '/' << scan.entries.size() << " valid declarative modules";
    if (!scan.error.empty()) out << " (" << scan.error << ')';
    return out.str();
}

} // namespace spectre::core
