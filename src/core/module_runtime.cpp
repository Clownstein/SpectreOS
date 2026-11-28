// SPDX-License-Identifier: MIT
#include "module_runtime.h"

#include "investigation_database.h"
#include "restricted_process.h"
#include "sha256.h"

#include <algorithm>
#include <map>
#include <system_error>
#include <sstream>

namespace spectre::core {
namespace {

constexpr std::size_t kMaxRestrictedModuleOutputBytes = 64U * 1024U;

const ModuleActionManifest* find_action(const ModuleManifest& manifest, const std::string& action_id) {
    for (const auto& action : manifest.actions) {
        if (action.id == action_id) return &action;
    }
    return nullptr;
}

bool has_local_read_permission(const ModuleManifest& manifest) {
    return std::any_of(manifest.permissions.begin(), manifest.permissions.end(), [](const auto& permission) {
        return permission == "state.read_local" ||
               (permission.size() > 11 && permission.compare(permission.size() - 11, 11, ".read_local") == 0);
    });
}

std::string counts_summary(const InvestigationDatabase& database) {
    std::ostringstream out;
    out << database.count_devices() << " devices, "
        << database.count_events() << " events, "
        << database.count_evidence_items() << " evidence items";
    return out.str();
}

std::string module_distribution_summary(const InvestigationDatabase& database) {
    std::map<std::string, int> counts;
    for (const auto& event : database.list_events(100)) ++counts[module_name(event.module)];
    if (counts.empty()) return "no persisted module events";
    std::ostringstream out;
    bool first = true;
    for (const auto& item : counts) {
        if (!first) out << ", ";
        first = false;
        out << item.first << '=' << item.second;
    }
    return out.str();
}

ModuleExecutionResult failure(const std::string& action_id, const std::string& error) {
    ModuleExecutionResult result;
    result.action_id = action_id;
    result.error = error;
    result.summary = error;
    return result;
}

} // namespace

bool declarative_module_has_permission(const ModuleManifest& manifest, const std::string& permission) {
    return std::find(manifest.permissions.begin(), manifest.permissions.end(), permission) != manifest.permissions.end();
}

bool parse_restricted_module_output(const std::string& output,
                                    const ModuleManifest& manifest,
                                    const std::string& action_id,
                                    std::vector<SecurityEvent>& events,
                                    std::string& error) {
    events.clear();
    error.clear();
    if (output.size() > kMaxRestrictedModuleOutputBytes) {
        error = "restricted module output exceeds the 64 KiB limit";
        return false;
    }
    JsonValue root;
    if (!parse_json(output, root, error)) {
        error = "restricted module output is not valid JSON: " + error;
        return false;
    }
    const auto* output_events = root.find("events");
    if (!output_events || !output_events->is_array()) {
        error = "restricted module output must contain an events array";
        return false;
    }
    if (output_events->array().size() > 8) {
        error = "restricted module emitted too many events";
        return false;
    }
    for (const auto& item : output_events->array()) {
        if (!item.is_object()) {
            error = "restricted module event must be an object";
            return false;
        }
        const auto* type = item.find("event_type");
        const auto* summary = item.find("summary");
        if (!type || !type->is_string() || !summary || !summary->is_string() || summary->string().empty() || summary->string().size() > 240) {
            error = "restricted module event requires bounded event_type and summary strings";
            return false;
        }
        if (std::find(manifest.emits.begin(), manifest.emits.end(), type->string()) == manifest.emits.end()) {
            error = "restricted module emitted an undeclared event type: " + type->string();
            return false;
        }
        Severity severity = Severity::Info;
        if (const auto* severity_value = item.find("severity")) {
            if (!severity_value->is_string() || !parse_severity(severity_value->string(), severity)) {
                error = "restricted module event has invalid severity";
                return false;
            }
            if (severity == Severity::High || severity == Severity::Critical) {
                error = "restricted modules may not directly emit high/critical severity";
                return false;
            }
        }
        SecurityEvent event;
        event.event_id = make_event_id("module");
        event.module = Module::Modules;
        event.severity = severity;
        event.event_type = type->string();
        event.timestamp_ms = unix_time_ms();
        event.summary = summary->string();
        event.details_json = std::string{"{\"module_id\":\""} + json_escape(manifest.id) +
                             "\",\"action_id\":\"" + json_escape(action_id) +
                             "\",\"restricted\":true}";
        if (const auto* details = item.find("details")) {
            if (!details->is_string() || details->string().size() > 1000) {
                error = "restricted module details must be a bounded string";
                return false;
            }
            event.details_json = std::string{"{\"module_id\":\""} + json_escape(manifest.id) +
                                 "\",\"action_id\":\"" + json_escape(action_id) +
                                 "\",\"details\":\"" + json_escape(details->string()) +
                                 "\",\"restricted\":true}";
        }
        event.source = "restricted-module:" + manifest.id;
        event.correlation_id = manifest.id;
        events.push_back(event);
    }
    return true;
}

ModuleExecutionResult execute_declarative_module_action(const ModuleManifest& manifest,
                                                         const std::string& action_id,
                                                         const ModuleExecutionContext& context) {
    const auto* action = find_action(manifest, action_id);
    if (!action) return failure(action_id, "declarative action not found: " + action_id);
    if (!context.database || !context.database->is_open()) {
        return failure(action_id, "declarative action requires the mediated investigation database context");
    }
    if (!has_local_read_permission(manifest)) {
        return failure(action_id, "declarative action lacks a bounded *.read_local permission");
    }

    ModuleExecutionResult result;
    result.success = true;
    result.action_id = action_id;
    if (action->kind == "inspect") {
        result.summary = action->title + ": " + counts_summary(*context.database);
        return result;
    }

    if (action->kind == "analyze") {
        result.summary = action->title + ": " + module_distribution_summary(*context.database);
        return result;
    }

    if (action->kind == "report") {
        if (!declarative_module_has_permission(manifest, "events.emit")) {
            return failure(action_id, "report action lacks events.emit permission");
        }
        if (manifest.emits.empty()) {
            return failure(action_id, "report action declares no emitted event type");
        }
        SecurityEvent event;
        event.event_id = make_event_id("module");
        event.module = Module::Modules;
        event.severity = Severity::Info;
        event.event_type = manifest.emits.front();
        event.timestamp_ms = unix_time_ms();
        event.summary = manifest.display_name + ": " + action->title + " — " + counts_summary(*context.database);
        event.details_json = std::string{"{\"module_id\":\""} + json_escape(manifest.id) +
                             "\",\"action_id\":\"" + json_escape(action->id) +
                             "\",\"mediated\":true}";
        event.source = context.source.empty() ? "declarative-module" : context.source;
        event.correlation_id = manifest.id;
        result.events.push_back(event);
        result.summary = action->title + ": report event prepared";
        return result;
    }

    if (action->kind == "command") {
        if (!declarative_module_has_permission(manifest, "process.execute_restricted")) {
            return failure(action_id, "command action lacks process.execute_restricted permission");
        }
        if (!context.executable_approved) {
            return failure(action_id, "restricted executable action requires explicit user approval");
        }
        if (context.module_directory.empty()) {
            return failure(action_id, "restricted executable module directory is unavailable");
        }
        const auto script_path = (context.module_directory / action->entry).lexically_normal();
        std::error_code filesystem_error;
        if (!std::filesystem::is_regular_file(script_path, filesystem_error)) {
            return failure(action_id, "restricted module entry is missing: " + action->entry);
        }
        // Defense in depth: independently of manifest validation, verify the
        // canonical entry path stays inside the canonical module directory so
        // symlink or traversal tricks cannot escape the module boundary.
        const auto canonical_directory = std::filesystem::weakly_canonical(context.module_directory, filesystem_error);
        if (filesystem_error) return failure(action_id, "module directory cannot be canonicalized");
        const auto canonical_script = std::filesystem::weakly_canonical(script_path, filesystem_error);
        if (filesystem_error) return failure(action_id, "restricted module entry cannot be canonicalized");
        const auto relative = canonical_script.lexically_relative(canonical_directory);
        if (relative.empty() || *relative.begin() == "..") {
            return failure(action_id, "restricted module entry escapes the module directory");
        }
        // Approval is bound to content: re-hash the exact script bytes and
        // compare against what the operator approved. A swapped, truncated,
        // or modified script never executes under a stale approval.
        if (context.approved_script_sha256.empty()) {
            return failure(action_id, "restricted action lacks content-bound approval");
        }
        std::string script_digest;
        std::uint64_t script_size = 0;
        std::string hash_error;
        if (!sha256_file_hex_bounded(canonical_script.string(), 256 * 1024, script_digest, script_size, hash_error)) {
            return failure(action_id, "restricted module entry cannot be hashed: " + hash_error);
        }
        if (script_digest != context.approved_script_sha256) {
            return failure(action_id, "restricted module entry content changed since approval");
        }
        RestrictedProcessRequest request;
        request.executable = context.python_executable;
        request.arguments.push_back(canonical_script.string());
        request.arguments.insert(request.arguments.end(), action->args.begin(), action->args.end());
        request.working_directory = context.module_directory.string();
        request.timeout_ms = action->timeout_ms;
        request.disable_network = true;
        request.verified_input_path = canonical_script.string();
        request.verified_input_sha256 = context.approved_script_sha256;
        const auto process = run_restricted_process(request);
        if (!process.error.empty()) {
            return failure(action_id, "restricted module failed closed: " + process.error);
        }
        std::vector<SecurityEvent> events;
        std::string parse_error;
        if (!parse_restricted_module_output(process.standard_output, manifest, action->id, events, parse_error)) {
            return failure(action_id, parse_error);
        }
        result.events = events;
        result.summary = action->title + ": restricted execution completed, " + std::to_string(events.size()) + " events";
        return result;
    }

    return failure(action_id, "unsupported declarative action kind: " + action->kind);
}

} // namespace spectre::core
