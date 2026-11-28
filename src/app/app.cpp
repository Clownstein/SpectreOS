/*
 * SPDX-FileCopyrightText: 2026 M5Stack Technology CO LTD
 *
 * SPDX-License-Identifier: MIT
 */

#include "app.h"

#include "application_config.h"
#include "asset_manager.h"
#include "help_popup.h"
#include "logger.h"
#include "linux_input.h"
#include "screenshot_service.h"
#include "screen_manager.h"
#include "base_viewmodel.h"
#include "theme.h"
#include "toast.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <sstream>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#if USE_DESKTOP
#include "desktop_simulator_frame.h"
#endif

#include "event_bus.h"
#include "confined_file.h"
#include "forensic_export.h"
#include "firmware_analysis.h"
#include "firmware_acquisition.h"
#include "intel_import.h"
#include "live_capture.h"
#include "zclaw_client.h"
#include "lab_playbook.h"
#include "module_manifest.h"
#include "module_registry.h"
#include "module_runtime.h"
#include "network_inventory.h"
#include "ipc_transport.h"
#include "sha256.h"
#include "system_evidence.h"
#include "investigation_database.h"
#include "radar_import.h"
#include "radar_baseline.h"
#include "trust_import.h"
#include "trust_hash.h"
#include "usb_inventory.h"
#include "pcap_analyzer.h"
#include "packet_evidence.h"
#include "private_file.h"
#include "worker.h"

#if !USE_DESKTOP
#if APP_USE_DRM
#include "src/drivers/display/drm/lv_linux_drm.h"
#else
#include "src/drivers/display/fb/lv_linux_fbdev.h"
#endif
#endif

#ifndef APP_FRAMEBUFFER_DEVICE
#define APP_FRAMEBUFFER_DEVICE "/dev/fb0"
#endif

#ifndef APP_DRM_DEVICE
#define APP_DRM_DEVICE "/dev/dri/card0"
#endif

#ifndef APP_DRM_CONNECTOR_ID
#define APP_DRM_CONNECTOR_ID -1
#endif

#ifndef APP_CONFIG_FILE
#define APP_CONFIG_FILE "spectre-os.conf"
#endif

namespace app {
namespace {

void quit_requested_observer(lv_observer_t* observer, lv_subject_t* subject) {
    auto* running = static_cast<bool*>(lv_observer_get_user_data(observer));
    if (running && lv_subject_get_int(subject)) {
        *running = false;
    }
}

struct DarkModePersistence {
    std::string config_path;
    bool last_dark_mode{false};
};

bool read_asset_text(const AssetManager& assets, const std::filesystem::path& relative_path,
                     std::uint64_t max_bytes, std::string& contents, std::string& error,
                     const spectre::core::CancellationToken* cancellation = nullptr) {
    contents.clear();
    error.clear();
    if (relative_path.empty() || relative_path.is_absolute()) {
        error = "asset path must be relative";
        return false;
    }
    for (const auto& root : assets.roots()) {
        std::error_code status_error;
        const auto status = std::filesystem::symlink_status(root / relative_path, status_error);
        if (status_error == std::errc::no_such_file_or_directory ||
            (!status_error && status.type() == std::filesystem::file_type::not_found)) continue;
        if (status_error) {
            error = "unable to inspect asset: " + status_error.message();
            return false;
        }
        std::uint64_t size = 0;
        std::string digest;
        if (!spectre::core::read_confined_bundle_file(root, relative_path.generic_string(),
                max_bytes, &contents, size, digest, error, cancellation)) {
            error = "asset rejected by confined reader: " + error;
            return false;
        }
        return true;
    }
    error = "asset not found";
    return false;
}

bool parse_case_definition(const std::string& text, std::string& title,
                          std::string& description, std::string& error) {
    title.clear();
    description.clear();
    error.clear();
    if (text.empty() || text.size() > 4096 || text.find('\0') != std::string::npos) {
        error = "case definition is empty, oversized, or contains NUL";
        return false;
    }
    bool title_seen = false, description_seen = false;
    std::istringstream input(text);
    std::string line;
    std::size_t line_number = 0;
    while (std::getline(input, line)) {
        ++line_number;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.size() > 2304) { error = "case definition line exceeds limit"; return false; }
        if (line.empty() || line.front() == '#') continue;
        const auto separator = line.find('=');
        if (separator == std::string::npos) { error = "expected key=value at line " + std::to_string(line_number); return false; }
        const auto key = line.substr(0, separator);
        const auto value = line.substr(separator + 1);
        if (value.empty() || std::any_of(value.begin(), value.end(), [](unsigned char ch) { return ch < 32 || ch == 127; })) {
            error = "case values must be non-empty and contain no control characters";
            return false;
        }
        if (key == "title" && !title_seen && value.size() <= 256) { title = value; title_seen = true; }
        else if (key == "description" && !description_seen && value.size() <= 2048) { description = value; description_seen = true; }
        else { error = "unknown, duplicate, or oversized case field at line " + std::to_string(line_number); return false; }
    }
    if (!title_seen || std::all_of(title.begin(), title.end(), [](unsigned char ch) { return std::isspace(ch) != 0; })) {
        error = "case definition requires a readable title";
        return false;
    }
    return true;
}

bool selected_case_id(const std::filesystem::path& data_root,
                      spectre::core::InvestigationDatabase& database,
                      std::string& case_id, std::string& error) {
    case_id = "default";
    error.clear();
    const auto case_dir = data_root / "case";
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(case_dir / "selected.txt", ec);
    if (ec == std::errc::no_such_file_or_directory ||
        (!ec && status.type() == std::filesystem::file_type::not_found)) return true;
    if (ec) { error = "unable to inspect selected case: " + ec.message(); return false; }
    std::string selected, digest;
    std::uint64_t size = 0;
    if (!spectre::core::read_confined_bundle_file(case_dir, "selected.txt", 256,
            &selected, size, digest, error)) return false;
    while (!selected.empty() && (selected.back() == '\n' || selected.back() == '\r')) selected.pop_back();
    if (selected.empty() || selected.find_first_of("\r\n") != std::string::npos ||
        selected.find('\0') != std::string::npos || selected.size() > 128) {
        error = "selected case must contain one bounded case id";
        return false;
    }
    spectre::core::CaseRecord record;
    bool found = false;
    if (!database.find_case(selected, record, found, error)) return false;
    if (!found) { error = "selected case does not exist"; return false; }
    case_id = std::move(selected);
    return true;
}

bool path_entry_exists(const std::filesystem::path& path, bool& exists, std::string& error) {
    exists = false;
    error.clear();
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (ec == std::errc::no_such_file_or_directory ||
        (!ec && status.type() == std::filesystem::file_type::not_found)) return true;
    if (ec) { error = ec.message(); return false; }
    exists = true;
    return true;
}

bool send_daemon_control(const std::string& line,
                         const std::string& data_root,
                         std::string& response,
                         std::string& error,
                         unsigned timeout_ms = 1500) {
    std::string token;
    std::string token_error;
    const auto token_path = (std::filesystem::path(data_root) / "control-token").string();
    if (!spectre::core::ipc::read_control_token_file(token_path, token, token_error)) {
        error = "daemon control token unavailable (start spectre-daemon first): " + token_error;
        return false;
    }
    const auto authenticated_line = "AUTH " + token + ' ' + line;
#if defined(__linux__) || defined(__unix__)
    return spectre::core::ipc::send_unix_line(spectre::core::ipc::default_daemon_control_socket_path(),
                                              authenticated_line,
                                              response,
                                              error,
                                              timeout_ms);
#else
    return spectre::core::ipc::send_tcp_line("127.0.0.1", 44170, authenticated_line, response, error, timeout_ms);
#endif
}

// Sends a terse, metadata-only notification to the preinstalled ZClaw
// assistant when the user has explicitly opted in through zclaw.conf.
// Evidence content and secrets are never included or persisted here.
std::string notify_zclaw_if_enabled(const std::string& config_path, const std::string& content) {
    spectre::core::ZclawClientConfig config;
    std::string error;
    if (!spectre::core::load_zclaw_client_config(config_path, config, error)) return {};
    if (!config.enabled) return {};
    std::string status;
    if (!spectre::core::send_zclaw_webhook_message(config, content, 1200, status, error)) {
        return " [zclaw notify failed: " + error + "]";
    }
    return " [zclaw notified]";
}

std::string primary_module_action(model::AppPage page,
                                  spectre::core::EventBus& event_bus,
                                  spectre::core::InvestigationDatabase* database,
                                  AssetManager& assets,
                                  const std::string& export_root,
                                  const std::string& module_root,
                                  const std::string& zclaw_config_path,
                                  const std::string& authorized_capture_interface,
                                  const spectre::core::CancellationToken* cancellation,
                                  spectre::core::RadarBaselineApproval* radar_approval,
                                  spectre::core::UsbBaselineApproval* usb_approval,
                                  const spectre::core::ForensicProgress& progress) {
    if (page == model::AppPage::Case) {
        if (!database) return "CASE note unavailable: investigation database is not open.";
        std::string error;
        if (!database->ensure_default_case(error)) return "CASE note failed: " + error;
        const auto case_dir = std::filesystem::path(export_root).parent_path() / "case";
        const auto read_case_file = [&](const char* filename, std::size_t maximum,
                                        std::string& contents, bool& present) {
            present = false;
            std::error_code ec;
            const auto path = case_dir / filename;
            const auto status = std::filesystem::symlink_status(path, ec);
            if (ec == std::errc::no_such_file_or_directory ||
                (!ec && status.type() == std::filesystem::file_type::not_found)) return true;
            if (ec) { error = "unable to inspect case input: " + ec.message(); return false; }
            present = true;
            std::uint64_t size = 0;
            std::string digest;
            if (!spectre::core::read_confined_bundle_file(case_dir, filename, maximum,
                    &contents, size, digest, error, cancellation)) {
                error = "case input rejected: " + error;
                return false;
            }
            return true;
        };

        // Case metadata and operator-authored notes use the same confined,
        // size-bounded file-selection convention as other Cardputer workflows.
        std::string definition;
        bool has_definition = false;
        if (!read_case_file("new-case.txt", 4096, definition, has_definition)) return "CASE: " + error;
        std::string case_id;
        if (has_definition) {
            std::string title, description, parse_error;
            if (!parse_case_definition(definition, title, description, parse_error))
                return "CASE definition invalid: " + parse_error;
            const auto identity = title + '\n' + description;
            case_id = "case-" + spectre::core::sha256_hex(identity).substr(0, 32);
            const auto now = spectre::core::unix_time_ms();
            spectre::core::CaseRecord record{case_id, title, "open", now, now, description};
            if (!database->begin_transaction(error)) return "CASE creation failed: " + error;
            struct CaseCreateTransaction { spectre::core::InvestigationDatabase* db{nullptr}; bool active = true;
                ~CaseCreateTransaction() { if (db && active) db->rollback_transaction(); } } create_transaction{database};
            bool inserted = false;
            if (!database->create_case(record, error, &inserted)) return "CASE creation failed: " + error;
            if (inserted) {
                spectre::core::SecurityEvent created_event;
                created_event.event_id = "case-created-" + case_id;
                created_event.module = spectre::core::Module::Forensic;
                created_event.severity = spectre::core::Severity::Info;
                created_event.event_type = "case.created";
                created_event.timestamp_ms = now;
                created_event.summary = "Case created: " + case_id;
                created_event.details_json = spectre::core::make_details_json("case_id", case_id);
                created_event.source = "case-definition-file";
                created_event.correlation_id = case_id;
                if (!database->insert_event(created_event, error)) return "CASE creation audit failed: " + error;
                if (!database->commit_transaction(error)) return "CASE creation commit failed: " + error;
                create_transaction.active = false;
                event_bus.publish(created_event);
            } else {
                if (!database->commit_transaction(error)) return "CASE creation commit failed: " + error;
                create_transaction.active = false;
            }
        }

        std::string selected_case;
        bool has_selection = false;
        if (!read_case_file("selected.txt", 256, selected_case, has_selection)) return "CASE: " + error;
        if (has_selection) {
            while (!selected_case.empty() && (selected_case.back() == '\n' || selected_case.back() == '\r')) selected_case.pop_back();
            if (selected_case.empty() || selected_case.find_first_of("\r\n") != std::string::npos ||
                selected_case.find('\0') != std::string::npos)
                return "CASE selection must contain one case id.";
            case_id = selected_case;
        }
        if (case_id.empty()) case_id = "default";
        spectre::core::CaseRecord selected_record;
        bool case_found = false;
        if (!database->find_case(case_id, selected_record, case_found, error)) return "CASE lookup failed: " + error;
        if (!case_found) return "CASE selection names an unknown case.";

        std::string status_input;
        bool has_status = false;
        if (!read_case_file("status.txt", 16, status_input, has_status)) return "CASE: " + error;
        if (has_status) {
            while (!status_input.empty() && (status_input.back() == '\n' || status_input.back() == '\r')) status_input.pop_back();
            if (status_input != "open" && status_input != "closed") return "CASE status must be exactly open or closed.";
            if (status_input != selected_record.status) {
                const auto now = spectre::core::unix_time_ms();
                if (!database->begin_transaction(error)) return "CASE status update failed: " + error;
                struct CaseStatusTransaction { spectre::core::InvestigationDatabase* db{nullptr}; bool active = true;
                    ~CaseStatusTransaction() { if (db && active) db->rollback_transaction(); } } status_transaction{database};
                if (!database->set_case_status(case_id, status_input, now, error))
                    return "CASE status update failed: " + error;
                spectre::core::SecurityEvent status_event;
                status_event.event_id = "case-status-" + spectre::core::sha256_hex(case_id + '\n' + status_input + '\n' + std::to_string(now));
                status_event.module = spectre::core::Module::Forensic;
                status_event.severity = spectre::core::Severity::Info;
                status_event.event_type = "case.status.changed";
                status_event.timestamp_ms = now;
                status_event.summary = "Case status changed: " + case_id + " is " + status_input;
                status_event.details_json = spectre::core::make_details_json("case_id", case_id);
                status_event.source = "case-status-file";
                status_event.correlation_id = case_id;
                if (!database->insert_event(status_event, error)) return "CASE status recorded but audit event failed: " + error;
                if (!database->commit_transaction(error)) return "CASE status commit failed: " + error;
                status_transaction.active = false;
                event_bus.publish(status_event);
            }
        }

        std::string authored_note;
        bool has_authored_note = false;
        if (!read_case_file("note.txt", 8192, authored_note, has_authored_note)) return "CASE: " + error;
        const auto events = database->list_events(1);
        const auto event_count = database->count_events();
        const auto device_count = database->count_devices();
        const auto baseline_count = database->count_baselines();
        const auto evidence_count = database->count_evidence_items();

        std::string note_content;
        if (has_authored_note) {
            if (authored_note.empty() || authored_note.find('\0') != std::string::npos ||
                std::any_of(authored_note.begin(), authored_note.end(), [](unsigned char ch) {
                    return (ch < 32 && ch != '\n' && ch != '\t') || ch == 127;
                }) ||
                std::all_of(authored_note.begin(), authored_note.end(), [](unsigned char ch) { return std::isspace(ch) != 0; }))
                return "CASE note must contain readable text.";
            note_content = authored_note;
        } else {
            std::ostringstream note_text;
            note_text << "Snapshot: " << event_count << " events, " << device_count << " devices, "
                      << baseline_count << " baselines, " << evidence_count << " evidence items.";
            if (!events.empty()) {
                note_text << " Latest: " << spectre::core::module_name(events.front().module)
                          << " " << events.front().summary;
            }
            note_content = note_text.str();
        }

        spectre::core::CaseNoteRecord note;
        note.case_id = case_id;
        note.event_id = events.empty() ? "" : events.front().event_id;
        note.note = note_content;
        const std::string note_identity = note.case_id + '\n' +
            (has_authored_note ? std::string("operator-note") : note.event_id) + '\n' + note.note;
        note.note_id = "case-note-" + spectre::core::sha256_hex(note_identity);
        note.created_at_ms = spectre::core::unix_time_ms();
        note.source = has_authored_note ? "case-note-file" : "case-snapshot-action";
        bool inserted = false;
        if (!database->begin_transaction(error)) return "CASE note failed: " + error;
        struct CaseNoteTransaction { spectre::core::InvestigationDatabase* db{nullptr}; bool active = true;
            ~CaseNoteTransaction() { if (db && active) db->rollback_transaction(); } } note_transaction{database};
        if (!database->insert_case_note(note, error, &inserted)) return "CASE note failed: " + error;
        if (inserted) {
            spectre::core::SecurityEvent note_event;
            note_event.event_id = "case-note-event-" + spectre::core::sha256_hex(note.note_id);
            note_event.module = spectre::core::Module::Forensic;
            note_event.severity = spectre::core::Severity::Info;
            note_event.event_type = "case.note.added";
            note_event.timestamp_ms = note.created_at_ms;
            note_event.summary = "Note added to case " + case_id;
            note_event.details_json = spectre::core::make_details_json("note_id", note.note_id);
            note_event.source = note.source;
            note_event.correlation_id = case_id;
            if (!database->insert_event(note_event, error)) return "CASE note audit failed: " + error;
            if (!database->commit_transaction(error)) return "CASE note commit failed: " + error;
            note_transaction.active = false;
            event_bus.publish(note_event);
        } else {
            if (!database->commit_transaction(error)) return "CASE note commit failed: " + error;
            note_transaction.active = false;
        }
        return inserted ? (has_authored_note ? "CASE: operator note added to " + case_id + '.' : "CASE: snapshot note added to " + case_id + '.')
                        : "CASE: note already current for " + case_id + '.';
    }

    if (page == model::AppPage::Modules) {
        auto user_scan = spectre::core::scan_declarative_modules(module_root);
        if (user_scan.error == "module directory does not exist") user_scan.error.clear();
        if (!user_scan.error.empty()) return "MODULES discovery failed: " + user_scan.error;
        const auto bundled_path = assets.resolve("modules");
        auto bundled_scan = bundled_path.empty() ? spectre::core::ModuleRegistryScan{} : spectre::core::scan_declarative_modules(bundled_path);
        if (!bundled_scan.error.empty()) return "MODULES bundled discovery failed: " + bundled_scan.error;
        const auto fixture_path = assets.resolve("fixtures/example_declarative.module.json");
        if (fixture_path.empty()) return "MODULES example manifest missing from assets.";
        const auto fixture_entry = spectre::core::load_declarative_module(fixture_path);
        const auto selection_path = std::filesystem::path(module_root) / "selected.txt";
        std::error_code selection_ec;
        const auto selection_status = std::filesystem::symlink_status(selection_path, selection_ec);
        if (selection_ec && selection_ec != std::errc::no_such_file_or_directory)
            return "MODULES selection unavailable: " + selection_ec.message();
        const bool has_selection = !selection_ec && selection_status.type() != std::filesystem::file_type::not_found;
        std::string selection_text, error;
        if (has_selection) {
            std::uint64_t size = 0; std::string digest;
            if (!spectre::core::read_confined_bundle_file(module_root, "selected.txt", 1024, &selection_text, size, digest, error))
                return "MODULES selection failed: " + error;
        }
        spectre::core::SelectedModuleAction selection;
        if (!spectre::core::select_module_action(user_scan, bundled_scan, fixture_entry, has_selection,
                                                  selection_text, selection, error)) return "MODULES selection failed: " + error;
        auto manifest = selection.entry.manifest;
        const std::string module_source = selection.source == "fixture" ? "embedded-module-fixture" :
            "module:" + selection.source + ':' + selection.entry.path.filename().string();
        const auto module_directory = selection.entry.path.parent_path();

        spectre::core::DeclarativeModule module(manifest);
        const auto summary = spectre::core::module_manifest_summary(module.manifest());
        if (!database) return "MODULES validated: " + summary + " (database unavailable; action not run)";
        const auto action_it = std::find_if(manifest.actions.begin(), manifest.actions.end(), [&](const auto& candidate) {
            return candidate.id == selection.action_id;
        });
        if (action_it == manifest.actions.end()) return "MODULES selection changed; select the action again.";
        const auto& action = *action_it;

        spectre::core::ModuleExecutionContext context;
        context.database = database;
        context.source = module_source;
        if (action.kind == "command") {
            // Approval is bound to both the manifest and the exact script
            // bytes: the persisted key is a combined digest, so modifying
            // either file invalidates every prior approval. The flow is a
            // deliberate three-press sequence — request, approve, execute.
            const auto script_path = (module_directory / action.entry).lexically_normal();
            std::string manifest_digest, script_digest, hash_error;
            std::uint64_t hashed_size = 0;
            if (!spectre::core::sha256_file_hex_bounded(selection.entry.path.string(), 128 * 1024, manifest_digest, hashed_size, hash_error))
                return "MODULES approval unavailable: unable to hash manifest: " + hash_error;
            if (!spectre::core::sha256_file_hex_bounded(script_path.string(), 256 * 1024, script_digest, hashed_size, hash_error))
                return "MODULES approval unavailable: unable to hash entry script: " + hash_error;
            const auto combined = spectre::core::sha256_hex(manifest_digest + ':' + script_digest);

            spectre::core::ModuleApprovalRecord record;
            if (!database->find_module_approval(manifest.id, action.id, combined, record)) {
                spectre::core::ModuleApprovalRecord request_record;
                request_record.approval_id = spectre::core::make_event_id("approval");
                request_record.module_id = manifest.id;
                request_record.action_id = action.id;
                request_record.manifest_sha256 = combined;
                request_record.approved = false;
                request_record.requested_at_ms = spectre::core::unix_time_ms();
                request_record.source = module_source;
                if (!database->upsert_module_approval(request_record, error))
                    return "MODULES approval persistence failed: " + error;
                std::string permissions;
                for (const auto& permission : manifest.permissions) permissions += (permissions.empty() ? "" : ", ") + permission;
                return "MODULES restricted execution review: '" + action.title + "' runs a sandboxed Python script (read-only filesystem, no network). Permissions: " + permissions + ". Press 5 again to approve this exact content.";
            }
            if (!record.approved) {
                record.approved = true;
                record.approved_at_ms = spectre::core::unix_time_ms();
                if (!database->upsert_module_approval(record, error))
                    return "MODULES approval persistence failed: " + error;
                return "MODULES execution approved for the reviewed content. Press 5 again to execute.";
            }
            context.executable_approved = true;
            context.approved_script_sha256 = script_digest;
        }

        context.module_directory = module_directory;
        auto execution = spectre::core::execute_declarative_module_action(manifest, action.id, context);
        if (!execution.success) return "MODULES action denied: " + execution.error;

        if (!database->begin_transaction(error)) return "MODULES report persistence failed: " + error;
        struct ModuleTransaction { spectre::core::InvestigationDatabase* db{nullptr}; bool active = true;
            ~ModuleTransaction() { if (db && active) db->rollback_transaction(); } } transaction{database};
        for (auto& emitted : execution.events) {
            if (!database->insert_event(emitted, error)) return "MODULES report persistence failed: " + error;
        }

        spectre::core::SecurityEvent event;
        event.event_id = spectre::core::make_event_id("modules");
        event.module = spectre::core::Module::Modules;
        event.severity = spectre::core::Severity::Info;
        event.event_type = "modules.action.executed";
        event.timestamp_ms = spectre::core::unix_time_ms();
        event.summary = "Declarative action executed: " + manifest.id + '/' + action.id;
        event.details_json = spectre::core::make_details_json("module_id", manifest.id);
        event.source = module_source;
        event.correlation_id = manifest.id;
        if (!database->insert_event(event, error) || !database->commit_transaction(error))
            return "MODULES report persistence failed: " + error;
        transaction.active = false;
        for (const auto& emitted : execution.events) event_bus.publish(emitted);
        event_bus.publish(event);
        return "MODULES: " + execution.summary;
    }

    if (page == model::AppPage::Deception) {
        std::string response;
        std::string error;
        const auto data_root = std::filesystem::path(export_root).parent_path().string();
        if (!send_daemon_control("STATUS", data_root, response, error)) {
            return "DECEPTION status unavailable: start spectre-daemon (" + error + ')';
        }
        spectre::core::JsonValue status;
        if (!spectre::core::parse_json(response, status, error) || !status.is_object())
            return "DECEPTION received invalid daemon status: " + error;
        const auto* active = status.find("deception");
        if (!active || !active->is_bool()) return "DECEPTION status is missing its listener state.";

        const std::string command = active->boolean() ? "STOP_DECEPTION" : "START_DECEPTION 47080";
        if (!send_daemon_control(command, data_root, response, error))
            return "DECEPTION control request failed: " + error;
        if (response.rfind("OK ", 0) != 0) return "DECEPTION daemon rejected request: " + response;
        return active->boolean() ? "DECEPTION: listener stopped (" + response.substr(3) + ')'
                                 : "DECEPTION: defensive decoy listener active (" + response.substr(3) + ')';
    }

    if (page == model::AppPage::Lab) {
        if (!database) return "LAB unavailable: investigation database is not open.";
        std::filesystem::path playbook_path;
        std::string playbook_source = "embedded-playbook";
        const auto playbook_dir = std::filesystem::path(export_root).parent_path() / "playbooks";
        std::error_code playbook_scan_error;
        std::vector<std::filesystem::path> user_playbooks;
        const auto dir_status = std::filesystem::symlink_status(playbook_dir, playbook_scan_error);
        if (playbook_scan_error && playbook_scan_error != std::errc::no_such_file_or_directory)
            return "LAB playbook directory unavailable: " + playbook_scan_error.message();
        const bool directory_present = !playbook_scan_error && dir_status.type() != std::filesystem::file_type::not_found;
        if (directory_present && !std::filesystem::is_directory(dir_status)) return "LAB playbook directory is not a regular directory.";
        if (directory_present) {
            std::filesystem::directory_iterator it(playbook_dir, playbook_scan_error), end;
            if (playbook_scan_error) return "LAB playbook discovery failed: " + playbook_scan_error.message();
            while (it != end) {
                if (cancellation && cancellation->cancelled()) return "LAB run cancelled.";
                if (it->path().extension() == ".playbook") {
                    if (user_playbooks.size() >= 256) return "LAB has too many playbook files.";
                    user_playbooks.push_back(it->path());
                }
                it.increment(playbook_scan_error);
                if (playbook_scan_error) return "LAB playbook discovery failed: " + playbook_scan_error.message();
            }
            std::sort(user_playbooks.begin(), user_playbooks.end());
        }
        const auto selection_path = playbook_dir / "selected.txt";
        playbook_scan_error.clear();
        const auto selection_status = std::filesystem::symlink_status(selection_path, playbook_scan_error);
        if (playbook_scan_error && playbook_scan_error != std::errc::no_such_file_or_directory)
            return "LAB selection unavailable: " + playbook_scan_error.message();
        const bool selection_present = !playbook_scan_error && selection_status.type() != std::filesystem::file_type::not_found;
        if (selection_present) {
            std::string selected, digest, read_error; std::uint64_t size = 0;
            if (!spectre::core::read_confined_bundle_file(playbook_dir, "selected.txt", 256, &selected, size, digest, read_error, cancellation))
                return "LAB selection failed: " + read_error;
            while (!selected.empty() && (selected.back() == '\n' || selected.back() == '\r')) selected.pop_back();
            if (!spectre::core::is_safe_bundle_path(selected) || selected.find('/') != std::string::npos ||
                std::filesystem::path(selected).extension() != ".playbook") return "LAB selection must name one .playbook file.";
            playbook_path = playbook_dir / selected;
            playbook_source = "user-playbook";
        } else if (user_playbooks.size() == 1) {
            playbook_path = user_playbooks.front(); playbook_source = "user-playbook";
        } else if (user_playbooks.size() > 1) {
            return "LAB: choose a playbook in playbooks/selected.txt.";
        } else {
            playbook_path = assets.resolve("fixtures/lab_verify_home_lab.playbook");
            if (playbook_path.empty()) return "LAB playbook fixture missing from assets.";
        }
        const bool user_playbook = playbook_source == "user-playbook";
        if (user_playbook) playbook_source += ":" + playbook_path.filename().string();
        spectre::core::LabPlaybook playbook;
        std::string error, playbook_text, digest; std::uint64_t playbook_size = 0;
        if (progress) progress("Reading playbook");
        if (!spectre::core::read_confined_bundle_file(playbook_path.parent_path(), playbook_path.filename().string(),
                                                     spectre::core::kMaxLabPlaybookBytes, &playbook_text, playbook_size,
                                                     digest, error, cancellation)) return "LAB playbook read failed: " + error;
        if (!spectre::core::parse_lab_playbook(playbook_text, playbook, error)) {
            return "LAB playbook parse failed (" + playbook_path.filename().string() + "): " + error;
        }
        spectre::core::LabRunResult result;
        if (!spectre::core::run_lab_playbook(playbook, *database, result, error, playbook_source, digest, cancellation, progress)) {
            return "LAB playbook failed: " + error;
        }
        event_bus.publish(result.event);
        return "LAB: " + result.event.summary + (user_playbook ? " [user playbook " + playbook_path.filename().string() + ']' : " [synthetic playbook]");
    }

    if (page == model::AppPage::Lens) {
        if (!database) return "LENS evidence registration unavailable: database is not open.";
        std::string active_case, case_error;
        if (!selected_case_id(std::filesystem::path(export_root).parent_path(), *database, active_case, case_error))
            return "LENS case selection invalid: " + case_error;
        const auto local_firmware = std::filesystem::path(export_root).parent_path() / "lens" / "firmware.bin";
        std::error_code local_error;
        const auto local_status = std::filesystem::symlink_status(local_firmware, local_error);
        if (local_error && local_error != std::errc::no_such_file_or_directory)
            return "LENS firmware selection unavailable: " + local_error.message();
        const bool local_selected = !local_error && local_status.type() != std::filesystem::file_type::not_found;
        if (local_selected) {
            spectre::core::FirmwareAcquisitionResult acquisition;
            std::string error;
            if (!spectre::core::acquire_firmware_evidence(*database, event_bus, local_firmware.string(), export_root,
                                                         cancellation, acquisition, error, active_case)) {
                return "LENS local firmware failed: " + error;
            }
            return "LENS local firmware retained: " + spectre::core::firmware_analysis_summary(acquisition.analysis);
        }
        const auto image_path = assets.resolve("images/spectre.png");
        if (image_path.empty()) return "LENS fixture image missing from assets.";
        std::string digest;
        std::string error;
        std::uint64_t size = 0;
        if (!spectre::core::sha256_file_hex_bounded(image_path.string(), 64ULL * 1024ULL * 1024ULL,
                digest, size, error)) {
            return "LENS fixture hashing failed: " + error;
        }

        spectre::core::EvidenceItemRecord item;
        item.evidence_id = "lens-fixture-photo-" + digest;
        item.case_id = active_case;
        item.kind = "photo";
        item.title = "Synthetic device-label capture fixture";
        item.path = image_path.string();
        item.sha256 = digest;
        item.size_bytes = static_cast<std::int64_t>(size);
        item.created_at_ms = spectre::core::unix_time_ms();
        item.source = "embedded-lens-fixture";
        item.metadata_json = R"({"simulated":true,"note":"fixture image, not camera telemetry"})";
        bool inserted = false;
        if (!database->insert_evidence_item(item, error, &inserted)) {
            return "LENS evidence registration failed: " + error;
        }

        if (inserted && !database->event_exists(item.evidence_id)) {
            spectre::core::SecurityEvent event;
            event.event_id = item.evidence_id;
            event.module = spectre::core::Module::Lens;
            event.severity = spectre::core::Severity::Info;
            event.event_type = "lens.evidence.registered";
            event.timestamp_ms = item.created_at_ms;
            event.summary = "LENS evidence fixture registered";
            event.details_json = item.metadata_json;
            event.source = item.source;
            event.correlation_id = item.evidence_id;
            if (!database->insert_event(event, error)) return "LENS fixture event failed: " + error;
            event_bus.publish(event);
        }
        const auto firmware_path = assets.resolve("fixtures/firmware_sample.bin");
        spectre::core::FirmwareAnalysis firmware;
        std::string firmware_error;
        bool firmware_inserted = false;
        bool firmware_analyzed = false;
        if (!firmware_path.empty() && spectre::core::analyze_firmware_file(firmware_path.string(), firmware, firmware_error, cancellation)) {
            firmware_analyzed = true;
            spectre::core::EvidenceItemRecord firmware_item;
            firmware_item.evidence_id = "lens-firmware-" + firmware.sha256;
            firmware_item.case_id = active_case;
            firmware_item.kind = "firmware";
            firmware_item.title = "Synthetic firmware static-analysis fixture";
            firmware_item.path = firmware_path.string();
            firmware_item.sha256 = firmware.sha256;
            firmware_item.size_bytes = static_cast<std::int64_t>(firmware.size_bytes);
            firmware_item.created_at_ms = spectre::core::unix_time_ms();
            firmware_item.source = "embedded-firmware-fixture";
            firmware_item.metadata_json = std::string(R"JSON({"simulated":true,"format":")JSON" + spectre::core::json_escape(firmware.format) +
                R"JSON(","architecture":")JSON" + spectre::core::json_escape(firmware.architecture) + R"JSON(","static_analysis_only":true})JSON");
            if (!database->insert_evidence_item(firmware_item, error, &firmware_inserted)) {
                return "LENS firmware evidence registration failed: " + error;
            }
            if (firmware_inserted && !database->event_exists(firmware_item.evidence_id)) {
                spectre::core::SecurityEvent firmware_event;
                firmware_event.event_id = firmware_item.evidence_id;
                firmware_event.module = spectre::core::Module::Lens;
                firmware_event.severity = spectre::core::Severity::Info;
                firmware_event.event_type = "lens.firmware.analyzed";
                firmware_event.timestamp_ms = firmware_item.created_at_ms;
                firmware_event.summary = "Firmware analyzed: " + spectre::core::firmware_analysis_summary(firmware);
                firmware_event.details_json = firmware_item.metadata_json;
                firmware_event.source = firmware_item.source;
                firmware_event.correlation_id = firmware_item.evidence_id;
                if (!database->insert_event(firmware_event, error)) return "LENS firmware event failed: " + error;
                event_bus.publish(firmware_event);
            }
        }

        std::ostringstream message;
        message << "LENS: photo " << (inserted ? "registered" : "already indexed");
        if (firmware_analyzed) {
            message << "; firmware " << firmware.format;
            if (!firmware.architecture.empty()) message << '/' << firmware.architecture;
            message << ' ' << (firmware_inserted ? "registered" : "already indexed");
        }
        else message << "; firmware fixture unavailable";
        return message.str();
    }

    if (page == model::AppPage::Intel) {
        if (!database) return "INTEL import unavailable: investigation database is not open.";
        const auto local_path = std::filesystem::path(export_root).parent_path() / "intel" / "advisories.txt";
        std::error_code filesystem_error;
        const auto local_status = std::filesystem::symlink_status(local_path, filesystem_error);
        if (filesystem_error && filesystem_error != std::errc::no_such_file_or_directory)
            return "INTEL local input unavailable: " + filesystem_error.message();
        const bool local_available = !filesystem_error && local_status.type() != std::filesystem::file_type::not_found;
        const auto import_path = local_available ? local_path : assets.resolve("fixtures/intel_advisories.fixture");
        if (import_path.empty()) return "INTEL advisory fixture missing from assets.";
        const auto import_source = local_available ? std::string("local-advisory-file:operator-selected")
                                                   : std::string("embedded-advisory-cache");
        spectre::core::IntelImportService service(event_bus, database);
        spectre::core::IntelImportResult result;
        std::string error;
        if (!service.import_file(import_path.string(), import_source, result, error, cancellation, progress)) {
            return error.empty() ? "INTEL import failed." : "INTEL import failed: " + error;
        }
        std::ostringstream message;
        message << (local_available ? "INTEL local import: " : "INTEL synthetic fixture: ")
                << result.advisories_upserted << " advisories, "
                << result.correlations << " correlations";
        if (!result.new_import_event) message << ", input previously imported";
        if (!result.database_persisted) message << " (not persisted)";
        if (!result.notification_error.empty())
            message << "; some event notifications could not be delivered: " << result.notification_error;
        message << notify_zclaw_if_enabled(zclaw_config_path,
                                           "SPECTRE INTEL cache updated: " +
                                               std::to_string(result.advisories_upserted) + " advisories, " +
                                               std::to_string(result.correlations) +
                                               " correlations. Open SPECTRE INTEL for details.");
        return message.str();
    }

    if (page == model::AppPage::Forensic) {
        if (!database) return "FORENSIC export unavailable: investigation database is not open.";
        if (cancellation && cancellation->cancelled()) return "FORENSIC export cancelled.";
        std::string active_case, case_error;
        if (!selected_case_id(std::filesystem::path(export_root).parent_path(), *database, active_case, case_error))
            return "FORENSIC case selection invalid: " + case_error;

        std::error_code filesystem_error;
        const auto acquisition_dir = std::filesystem::path(export_root) / "acquisitions";
        std::filesystem::create_directories(acquisition_dir, filesystem_error);
        if (filesystem_error) return "FORENSIC acquisition directory unavailable: " + filesystem_error.message();
        const auto collected_at_ms = spectre::core::unix_time_ms();
        const auto report_path = acquisition_dir / (spectre::core::make_event_id("volatile-system") + ".txt");
        std::string error;
        const auto report_text = spectre::core::collect_system_evidence_text();
        spectre::core::PrivateFileWriter report;
        if (!report.create(report_path, error) ||
            !report.write(report_text.data(), report_text.size(), error) || !report.close(error))
            return "FORENSIC volatile evidence report could not be written: " + error;
        if (cancellation && cancellation->cancelled()) return "FORENSIC acquisition cancelled before registration.";
        std::string digest;
        std::uint64_t report_size = 0;
        if (!spectre::core::sha256_file_hex_bounded(report_path.string(), report_text.size(),
                digest, report_size, error)) {
            return "FORENSIC volatile evidence hashing failed: " + error;
        }
        if (report_size != report_text.size()) return "FORENSIC volatile evidence changed while hashing.";
        spectre::core::EvidenceItemRecord acquisition;
        acquisition.evidence_id = "volatile-system-" + digest;
        acquisition.case_id = active_case;
        acquisition.kind = "volatile-report";
        acquisition.title = "Read-only volatile system metadata report";
        acquisition.path = report_path.string();
        acquisition.sha256 = digest;
        acquisition.size_bytes = static_cast<std::int64_t>(report_size);
        acquisition.created_at_ms = collected_at_ms;
        acquisition.source = "system-evidence-collector";
#if USE_DESKTOP
        acquisition.metadata_json = R"({"context":"desktop host simulation","read_only":true})";
#else
        acquisition.metadata_json = R"({"context":"linux device","read_only":true})";
#endif
        bool evidence_inserted = false;
        if (!database->insert_evidence_item(acquisition, error, &evidence_inserted)) {
            return "FORENSIC volatile evidence registration failed: " + error;
        }

        spectre::core::ForensicExportResult result;
        if (!spectre::core::export_forensic_bundle(*database, export_root, result, error, cancellation, progress, active_case)) {
            return error.empty() ? "FORENSIC export failed." : "FORENSIC export failed: " + error;
        }

        // Immediately re-verify the written bundle so integrity failures are
        // surfaced at creation time rather than during later review.
        spectre::core::ForensicVerificationResult verification;
        std::string verify_error;
        const bool verified = spectre::core::verify_forensic_bundle(result.export_directory, verification, verify_error,
                                                                    result.manifest_sha256, cancellation, progress);
        const bool verification_cancelled = !verified && cancellation && cancellation->cancelled();

        spectre::core::SecurityEvent event;
        event.event_id = spectre::core::make_event_id("forensic");
        event.module = spectre::core::Module::Forensic;
        event.severity = (verified || verification_cancelled) ? spectre::core::Severity::Info : spectre::core::Severity::High;
        event.event_type = verified ? "forensic.export.created" : verification_cancelled ? "forensic.export.verification_cancelled" : "forensic.export.verification_failed";
        event.timestamp_ms = spectre::core::unix_time_ms();
        event.summary = verified
                            ? "Evidence snapshot export verified: " + std::to_string(result.event_count) + " events"
                            : verification_cancelled ? "Evidence export created; verification cancelled" : "Evidence export created but verification failed: " + verify_error;
        event.details_json = std::string{R"({"manifest_id":")"} + spectre::core::json_escape(result.manifest_id) +
                             "\",\"manifest_sha256\":\"" + result.manifest_sha256 + "\"}";
        event.source = "forensic-export";
        event.correlation_id = result.manifest_id;
        if (!database->insert_event(event, error)) return "FORENSIC export created; audit event could not be recorded: " + error;
        event_bus.publish(event);
        if (verification_cancelled) return "FORENSIC export created; verification cancelled. Re-verify before use.";
        if (!verified) {
            return "FORENSIC export verification FAILED: " + verify_error;
        }
        return "FORENSIC snapshot export verified: " + std::to_string(result.event_count) + " events, hash " +
               result.manifest_sha256.substr(0, 12) +
               notify_zclaw_if_enabled(zclaw_config_path,
                                       "SPECTRE forensic export created with " +
                                           std::to_string(result.event_count) +
                                           " events. Open SPECTRE FORENSIC for details.");
    }

    if (page == model::AppPage::Packet) {
        spectre::core::PcapAnalysis analysis;
        std::string error;
        std::string capture_label;
        std::string capture_source;
        std::string capture_correlation;
        std::string capture_note;
        spectre::core::EvidenceItemRecord packet_evidence;
        bool packet_evidence_written = false;
        bool live_capture_selected = false;
        std::string active_case = "default";
        if (database) {
            std::string case_error;
            if (!selected_case_id(std::filesystem::path(export_root).parent_path(), *database, active_case, case_error))
                return "PACKET case selection invalid: " + case_error;
        }
        std::filesystem::path local_capture_path;

        std::vector<std::uint8_t> bytes;
        if (!authorized_capture_interface.empty()) {
            live_capture_selected = true;
            if (!database) return "PACKET live capture unavailable: investigation database is not open.";
            spectre::core::LiveCaptureOptions options;
            options.interface_name = authorized_capture_interface;
            options.cancellation = cancellation;
            const auto live = spectre::core::capture_live_packets(options);
            if (!live.error.empty() || live.packets.empty()) {
                return "PACKET live capture failed: " + live.error;
            }
            bytes = spectre::core::build_pcap_file_bytes(live.packets);
            if (!spectre::core::analyze_pcap_bytes(bytes, analysis, error)) {
                return "PACKET live capture analysis failed: " + error;
            }
            capture_label = "live interface " + authorized_capture_interface;
            capture_source = "live-capture:" + authorized_capture_interface;
            capture_note = "Live packet of interest";
        }
        else {
            const auto import_path = std::filesystem::path(export_root).parent_path() / "packet" / "import.pcap";
            bool local_input = false;
            std::string filesystem_error;
            if (!path_entry_exists(import_path, local_input, filesystem_error))
                return "PACKET import unavailable: " + filesystem_error;
            local_capture_path = local_input ? import_path : assets.resolve("fixtures/packet_home_lab.pcap");
            if (local_capture_path.empty()) return "PACKET fixture missing from assets.";
            capture_label = local_capture_path.filename().string();
            capture_source = local_input ? "local-pcap" : "embedded-packet-fixture";
            capture_note = "DNS transaction of interest";
            if (local_input) {
                if (!database) return "PACKET evidence unavailable: database is not open.";
                if (!spectre::core::write_packet_evidence_file_from_path(export_root, local_capture_path.string(),
                        capture_source, packet_evidence, error, cancellation)) {
                    return "PACKET evidence retention failed: " + error;
                }
                packet_evidence.case_id = active_case;
                packet_evidence_written = true;
                capture_correlation = packet_evidence.evidence_id;
                local_capture_path = packet_evidence.path;
            }
            if (!spectre::core::analyze_pcap_file(local_capture_path.string(), analysis, error, cancellation)) {
                return error.empty() ? "PACKET analysis failed." : "PACKET failed: " + error;
            }
        }
        if (cancellation && cancellation->cancelled())
            return "PACKET operation cancelled before analysis persistence; retained evidence may need reconciliation.";
        if (capture_source == "embedded-packet-fixture") capture_correlation = "packet-fixture:home-lab";
        else {
            if (!database) return "PACKET evidence unavailable: database is not open.";
            if (live_capture_selected) {
                if (!spectre::core::write_packet_evidence_file(export_root, bytes, capture_source, packet_evidence, error)) {
                    return "PACKET evidence retention failed: " + error;
                }
                packet_evidence.case_id = active_case;
                packet_evidence_written = true;
                capture_correlation = packet_evidence.evidence_id;
            }
        }

        spectre::core::SecurityEvent event;
        event.event_id = spectre::core::make_event_id("packet");
        event.module = spectre::core::Module::Packet;
        event.severity = spectre::core::Severity::Info;
        event.event_type = "packet.capture.analyzed";
        event.timestamp_ms = spectre::core::unix_time_ms();
        event.summary = spectre::core::pcap_analysis_summary(analysis);
        event.details_json = spectre::core::make_details_json("capture", capture_label);
        event.source = capture_source;
        event.correlation_id = capture_correlation;
        bool packet_transaction = false;
        if (database && packet_evidence_written) {
            if (!database->begin_transaction(error)) {
                return "PACKET evidence written to " + packet_evidence.path +
                       " but database transaction could not start: " + error;
            }
            packet_transaction = true;
        }
        struct PacketTransactionGuard {
            spectre::core::InvestigationDatabase* database;
            bool active;
            ~PacketTransactionGuard() { if (database && active) database->rollback_transaction(); }
        } packet_transaction_guard{database, packet_transaction};
        if (database && packet_evidence_written) {
            bool inserted = false;
            if (!database->insert_evidence_item(packet_evidence, error, &inserted) || !inserted) {
                if (error.empty()) error = "packet evidence identifier collision";
                return "PACKET evidence registration failed: " + error +
                       "; retained payload remains at " + packet_evidence.path;
            }
        }
        if (database && !database->insert_event(event, error)) {
            return "PACKET analyzed but persistence failed: " + error +
                   (packet_evidence_written ? "; retained payload remains at " + packet_evidence.path : std::string{});
        }
        if (database && packet_transaction && !database->commit_transaction(error)) {
            return "PACKET evidence and event could not be committed: " + error +
                   "; retained payload remains at " + packet_evidence.path;
        }
        packet_transaction_guard.active = false;
        event_bus.publish(event);

        bool annotation_added = false;
        if (database && !analysis.packets.empty()) {
            const auto dns_packet = std::find_if(analysis.packets.begin(), analysis.packets.end(), [](const auto& packet) { return packet.dns; });
            const auto& packet = dns_packet != analysis.packets.end() ? *dns_packet : analysis.packets.front();
            spectre::core::PacketAnnotationRecord annotation;
            annotation.capture_id = event.correlation_id;
            annotation.packet_index = static_cast<std::int64_t>(packet.index);
            annotation.note = packet.dns ? capture_note : "First packet in capture";
            annotation.annotation_id = "packet-note-" + annotation.capture_id + '-' + std::to_string(packet.index);
            annotation.created_at_ms = event.timestamp_ms;
            annotation.source = "packet-analysis";
            bool inserted = false;
            if (!database->insert_packet_annotation(annotation, error, &inserted)) {
                return "PACKET analysis persisted but annotation failed: " + error;
            }
            if (inserted) {
                annotation_added = true;
                spectre::core::SecurityEvent note_event;
                note_event.event_id = spectre::core::make_event_id("packet-note");
                note_event.module = spectre::core::Module::Packet;
                note_event.severity = spectre::core::Severity::Info;
                note_event.event_type = "packet.annotation.created";
                note_event.timestamp_ms = event.timestamp_ms;
                note_event.summary = "Packet annotation created for packet " + std::to_string(packet.index);
                note_event.source = annotation.source;
                note_event.correlation_id = annotation.capture_id;
                if (!database->insert_event(note_event, error)) return "PACKET annotation saved but event failed: " + error;
                event_bus.publish(note_event);
            }
        }
        std::string message = "PACKET (" + capture_source + "): " + event.summary;
        if (annotation_added) message += ", annotation added";
        if (!database) message += " (not persisted)";
        return message;
    }

    if (page == model::AppPage::Trust) {
        struct UsbApprovalGuard {
            spectre::core::UsbBaselineApproval* approval{nullptr};
            bool preserve = false;
            ~UsbApprovalGuard() { if (approval && !preserve) approval->reset(); }
        } approval_guard{usb_approval};
        if (!database) return "TRUST unavailable: investigation database is not open.";
        const auto trust_root = std::filesystem::path(export_root).parent_path() / "trust";
        std::string error;
        bool live = false;
#if USE_DESKTOP
        constexpr bool default_live_usb = false;
#else
        constexpr bool default_live_usb = true;
#endif
        if (!spectre::core::select_usb_inventory_mode((trust_root / "usb-mode.txt").string(), default_live_usb, live, error))
            return "TRUST mode selection failed: " + error;
        if (cancellation && cancellation->cancelled()) return "TRUST operation cancelled.";
        spectre::core::TrustImportService service(event_bus, database);
        spectre::core::TrustImportResult result;
        if (live) {
            const auto probe = spectre::core::probe_usb_inventory();
            if (!probe.probed || !probe.error.empty()) return "TRUST live USB inventory unavailable: " + probe.error;
            if (cancellation && cancellation->cancelled()) return "TRUST operation cancelled.";
            spectre::core::TrustFixture inventory;
            inventory.name = "Linux sysfs USB inventory";
            inventory.devices = probe.devices;
            if (!service.import_inventory(inventory, "trust-v2:live-usb", result, error, cancellation)) return "TRUST import failed: " + error;
        } else {
            const auto fixture_path = assets.resolve("fixtures/trust_usb_inventory.fixture");
            if (fixture_path.empty()) return "TRUST USB fixture missing from assets.";
            if (!service.import_file(fixture_path.string(), "trust-v2:fixture", result, error, cancellation)) return "TRUST fixture import failed: " + error;
        }
        if (cancellation && cancellation->cancelled()) return "TRUST inventory recorded; anchor verification cancelled.";

        spectre::core::FileHashVerificationResult hash_result;
        const auto selection = trust_root / "anchor-path.txt";
        std::error_code selection_error;
        const auto selection_status = std::filesystem::symlink_status(selection, selection_error);
        if (selection_error && selection_error != std::errc::no_such_file_or_directory)
            return "TRUST inventory recorded; anchor selection failed: " + selection_error.message();
        const bool selected_anchor = !selection_error && selection_status.type() != std::filesystem::file_type::not_found;
        std::string anchor_path;
        if (selected_anchor) {
            if (!spectre::core::load_trust_anchor_selection(selection.string(), anchor_path, error))
                return "TRUST inventory recorded; anchor selection failed: " + error;
        } else if (!live) anchor_path = assets.resolve("fixtures/trust_hash_anchor.txt").string();
        std::string hash_status;
        if (!anchor_path.empty()) {
            if (!spectre::core::verify_file_hash_anchor(anchor_path, event_bus, database,
                    selected_anchor ? "local-file-anchor" : "embedded-file-anchor", hash_result, error, cancellation))
                return "TRUST inventory recorded; anchor failed: " + error;
            hash_status = hash_result.status;
        }

        std::ostringstream message;
        message << (live ? "TRUST live USB" : "TRUST synthetic fixture") << ": " << result.devices << " observed";
        if (result.new_events == 0) message << ", no new events";
        else message << ", " << result.new_events << " new events";
        if (!hash_status.empty()) message << ", " << (selected_anchor ? "local" : "fixture") << " anchor " << hash_status;
        if (!result.database_persisted) message << " (not persisted)";
        const std::string source = live ? "trust-v2:live-usb" : "trust-v2:fixture";
        spectre::core::BaselineRecord previous;
        bool found = false;
        if (!database->latest_usb_baseline_for_source(source, previous, found, error)) {
            if (usb_approval) usb_approval->reset();
            return message.str() + "; USB baseline lookup failed: " + error;
        }
        std::vector<spectre::core::UsbDeviceRecord> baseline_devices;
        if (found && !database->list_usb_baseline_devices(previous.baseline_id, baseline_devices, error)) {
            if (usb_approval) usb_approval->reset();
            return message.str() + "; USB baseline read failed: " + error;
        }
        const auto diff = spectre::core::compare_usb_baseline(baseline_devices, result.current_devices);
        message << "; baseline: +" << diff.added << " not-seen " << diff.not_seen << " changed " << diff.changed;
        if (!found || diff.added || diff.not_seen || diff.changed) {
            const auto now = std::chrono::steady_clock::now();
            if (cancellation && cancellation->cancelled()) { if (usb_approval) usb_approval->reset(); return message.str() + "; review cancelled"; }
            if (usb_approval && usb_approval->confirm(source, previous.baseline_id, result.current_devices, now)) {
                spectre::core::BaselineRecord baseline;
                baseline.baseline_id = spectre::core::make_event_id("usb-baseline");
                baseline.name = "USB inventory baseline"; baseline.source = source; baseline.created_at_ms = spectre::core::unix_time_ms();
                spectre::core::SecurityEvent event;
                event.event_id = spectre::core::make_event_id("usb-baseline-accepted");
                event.module = spectre::core::Module::Trust; event.severity = spectre::core::Severity::Info;
                event.event_type = "trust.usb_baseline.accepted"; event.timestamp_ms = baseline.created_at_ms;
                event.summary = "USB baseline accepted"; event.source = source; event.correlation_id = baseline.baseline_id;
                event.details_json = spectre::core::make_details_json("snapshot_sha256", spectre::core::usb_snapshot_digest(result.current_devices));
                if (!database->create_usb_baseline(baseline, result.current_devices, error, &event, previous.baseline_id))
                    return message.str() + "; baseline acceptance failed: " + error;
                event_bus.publish(event);
                message << "; baseline accepted";
            } else if (usb_approval) {
                usb_approval->arm(source, previous.baseline_id, result.current_devices, now);
                approval_guard.preserve = true;
                message << "; press 5 again within 90s to accept this inventory";
            }
        } else if (usb_approval) usb_approval->reset();
        return message.str();
    }

    if (page != model::AppPage::Radar) return {};
    if (cancellation && cancellation->cancelled()) return "RADAR operation cancelled.";

    struct ApprovalGuard {
        spectre::core::RadarBaselineApproval* approval{nullptr};
        bool preserve = false;
        ~ApprovalGuard() { if (approval && !preserve) approval->reset(); }
    } approval_guard{radar_approval};

    std::string inventory_text;
    std::string source;
    std::string mode;
    std::error_code selection_error;
    const auto selection_path = std::filesystem::path(export_root).parent_path() / "radar" / "interface.txt";
    const auto selection_status = std::filesystem::symlink_status(selection_path, selection_error);
    if (selection_error && selection_error != std::errc::no_such_file_or_directory)
        return "RADAR selection unavailable: " + selection_error.message();
    const bool live_selected = !selection_error && selection_status.type() != std::filesystem::file_type::not_found;
    if (live_selected) {
        std::string interface_name, error;
        if (progress) progress("Reading selected network interface");
        if (!spectre::core::load_capture_interface_file(selection_path.string(), interface_name, error)) return "RADAR selection invalid: " + error;
        if (cancellation && cancellation->cancelled()) return "RADAR operation cancelled.";
        if (progress) progress("Collecting passive neighbor inventory");
        const auto probe = spectre::core::probe_network_inventory();
        spectre::core::NetworkInventoryProbe selected;
        if (!spectre::core::select_network_interface(probe, interface_name, selected, error)) return "RADAR passive inventory unavailable: " + error;
        if (selected.neighbors.empty()) {
            if (radar_approval) radar_approval->reset();
            return "RADAR: no cached neighbors on " + interface_name + "; no baseline change made.";
        }
        inventory_text = spectre::core::network_inventory_as_fixture_text(selected);
        source = "radar-v2:passive:" + interface_name;
        mode = "RADAR passive cache " + interface_name;
    }
    else {
        if (cancellation && cancellation->cancelled()) return "RADAR operation cancelled.";
        if (progress) progress("Loading synthetic inventory fixture");
        std::string error;
        if (!read_asset_text(assets, "fixtures/radar_home_lab.fixture",
                             4U * 1024U * 1024U, inventory_text, error, cancellation))
            return "RADAR fixture could not be read safely: " + error;
        source = "radar-v2:fixture";
        mode = "RADAR synthetic fixture";
    }

    spectre::core::RadarImportService service(event_bus, database);
    spectre::core::RadarImportResult result;
    std::string error;
    if (progress) progress("Importing observations and checking baseline");
    if (cancellation && cancellation->cancelled()) return "RADAR operation cancelled.";
    if (!service.import_text(inventory_text, source, result, error, cancellation)) {
        return error.empty() ? "RADAR inventory import failed." : "RADAR import failed: " + error;
    }

    std::ostringstream message;
    message << mode << ": " << result.hosts << " observed devices";
    if (result.new_events == 0) message << ", input previously observed";
    else message << ", " << result.new_events << " new events";
    if (cancellation && cancellation->cancelled()) return "RADAR inventory recorded; baseline review cancelled.";

    if (database) {
        if (progress) progress("Comparing source-scoped baseline");
        const auto& current_devices = result.current_devices;
        spectre::core::BaselineRecord baseline;
        bool baseline_found = false;
        if (!database->latest_baseline_for_source(source, baseline, baseline_found, error)) return "RADAR baseline lookup failed: " + error;
        if (!baseline_found) {
            if (radar_approval) radar_approval->reset();
            baseline.baseline_id = spectre::core::make_event_id("radar-baseline");
            baseline.name = "Initial RADAR baseline";
            baseline.created_at_ms = spectre::core::unix_time_ms();
            baseline.source = source;
            spectre::core::SecurityEvent event;
                event.event_id = spectre::core::make_event_id("radar");
                event.module = spectre::core::Module::Radar;
                event.severity = spectre::core::Severity::Info;
                event.event_type = "radar.baseline.created";
                event.timestamp_ms = spectre::core::unix_time_ms();
                event.summary = "RADAR baseline created with " + std::to_string(current_devices.size()) + " devices";
                event.source = source;
                event.correlation_id = baseline.baseline_id;
            if (!database->create_baseline(baseline, current_devices, error, &event)) return "RADAR baseline creation failed: " + error;
            event_bus.publish(event);
            message << ", baseline created";
        }
        else {
            constexpr std::size_t max_baseline_devices = 4096;
            const auto baseline_devices = database->list_baseline_devices(baseline.baseline_id,
                max_baseline_devices + 1);
            const auto baseline_count = database->count_baseline_devices(baseline.baseline_id, error);
            if (baseline_count < 0 || baseline_count > static_cast<std::int64_t>(max_baseline_devices) ||
                baseline_count != static_cast<std::int64_t>(baseline_devices.size()))
                return "RADAR baseline could not be read completely or exceeds the 4,096-device limit: " + error;
            const auto diff = spectre::core::compare_device_sets(baseline_devices, current_devices);
            const auto now = std::chrono::steady_clock::now();
            if (!diff.empty() && radar_approval && radar_approval->confirm(source, baseline.baseline_id, current_devices, now)) {
                spectre::core::BaselineRecord replacement;
                replacement.baseline_id = spectre::core::make_event_id("radar-baseline");
                replacement.name = "Accepted RADAR baseline";
                replacement.created_at_ms = spectre::core::unix_time_ms();
                replacement.source = source;
                spectre::core::SecurityEvent event;
                    event.event_id = spectre::core::make_event_id("radar");
                    event.module = spectre::core::Module::Radar;
                    event.severity = spectre::core::Severity::Info;
                    event.event_type = "radar.baseline.replaced";
                    event.timestamp_ms = spectre::core::unix_time_ms();
                    event.summary = "RADAR baseline replaced with " + std::to_string(current_devices.size()) + " devices";
                    event.source = "user-rebaseline";
                    event.details_json = spectre::core::make_details_json("inventory_source", source);
                    event.correlation_id = replacement.baseline_id;
                if (!database->create_baseline(replacement, current_devices, error, &event)) return "RADAR baseline acceptance failed: " + error;
                event_bus.publish(event);
                message << ", baseline replaced with observed set";
                if (!result.database_persisted) message << " (not persisted)";
                return message.str();
            }
            spectre::core::SecurityEvent event;
            event.event_id = spectre::core::make_event_id("radar");
            event.module = spectre::core::Module::Radar;
            event.severity = diff.empty() ? spectre::core::Severity::Info : spectre::core::Severity::Medium;
            event.event_type = diff.empty() ? "radar.baseline.unchanged" : "radar.baseline.changed";
            event.timestamp_ms = spectre::core::unix_time_ms();
            if (diff.empty()) event.summary = "RADAR baseline unchanged";
            else {
                std::ostringstream summary;
                summary << "RADAR " << (live_selected ? "cache " : "fixture ") << "diff: +" << diff.added_count()
                        << " not-seen " << diff.removed_count()
                        << " ~" << diff.changed_count();
                event.summary = summary.str();
            }
            event.source = source;
            event.correlation_id = baseline.baseline_id;
            if (!database->insert_event(event, error)) return "RADAR comparison persistence failed: " + error;
            event_bus.publish(event);
            if (radar_approval) {
                if (diff.empty()) radar_approval->reset();
                else {
                    radar_approval->arm(source, baseline.baseline_id, current_devices, now);
                    approval_guard.preserve = true;
                    if (progress) progress("Review baseline changes, then press 5 again within 90s");
                }
            }
            if (diff.empty()) message << ", baseline unchanged";
            else {
                message.str("");
                message.clear();
                message << (live_selected ? "Cache" : "Fixture") << " diff +" << diff.added_count()
                        << " not-seen " << diff.removed_count() << " ~" << diff.changed_count()
                        << ". Press 5 within 90s to accept.";
            }
        }
    }

    if (!result.database_persisted) message << " (not persisted)";
    return message.str();
}

std::string persisted_module_rows(model::AppPage page,
                                  spectre::core::InvestigationDatabase* database,
                                  AssetManager& assets,
                                  const std::string& module_root,
                                  const std::string& export_root) {
    if (!database || !database->is_open()) {
        return "Investigation database unavailable.";
    }

    std::ostringstream rows;
    if (page == model::AppPage::Radar) {
        const auto selection_path = std::filesystem::path(export_root).parent_path() / "radar" / "interface.txt";
        bool selection_exists = false;
        std::string selection_error;
        if (!path_entry_exists(selection_path, selection_exists, selection_error))
            return "RADAR selection unavailable: " + selection_error;
        if (selection_exists) {
            std::string selected, error;
            if (!spectre::core::load_capture_interface_file(selection_path.string(), selected, error)) return "RADAR selection invalid: " + error;
            rows << "Selected: passive cache " << selected;
        }
        else rows << "Selected: synthetic fixture";
        const auto devices = database->list_devices(3);
        if (devices.empty()) return rows.str() + "\nPress 5 to observe.";
        rows << "\nRecorded devices (historical):";
        for (const auto& device : devices) {
            rows << '\n' << (device.ip.empty() ? device.mac : device.ip)
                 << "  " << (device.hostname.empty() ? "unknown" : device.hostname)
                 << " [" << (device.source == "radar-v2:fixture" ? "fixture" :
                              (device.source.rfind("radar-v2:passive:", 0) == 0 ? "passive" : "legacy")) << "]";
        }
        return rows.str();
    }

    if (page == model::AppPage::Packet) {
        const auto packet_root = std::filesystem::path(export_root).parent_path() / "packet";
        std::string selection_error;
        bool live_selected = false;
        if (!path_entry_exists(packet_root / "live-interface.txt", live_selected, selection_error))
            return "PACKET selection unavailable: " + selection_error;
        std::string interface_name;
        if (live_selected) {
            std::string selection_error_text;
            if (!spectre::core::load_capture_interface_file((packet_root / "live-interface.txt").string(), interface_name, selection_error_text))
                return "Invalid live interface selection: " + selection_error_text;
            rows << "Live " << interface_name << ": 5 twice to authorize.";
        }
        else {
            bool import_selected = false;
            if (!path_entry_exists(packet_root / "import.pcap", import_selected, selection_error))
                return "PACKET selection unavailable: " + selection_error;
            rows << (import_selected ? "Selected: local import.pcap" : "Selected: synthetic fixture");
        }

        std::filesystem::path capture_path;
        std::string capture_id;
        spectre::core::SecurityEvent last_capture_event;
        bool capture_event_found = false;
        std::string capture_lookup_error;
        if (!database->find_latest_event(spectre::core::Module::Packet, "packet.capture.analyzed",
                                         last_capture_event, capture_event_found, capture_lookup_error))
            return "PACKET capture history unavailable: " + capture_lookup_error;
        if (capture_event_found) capture_id = last_capture_event.correlation_id;
        if (capture_id == "packet-fixture:home-lab") capture_path = assets.resolve("fixtures/packet_home_lab.pcap");
        else if (!capture_id.empty()) {
            spectre::core::EvidenceItemRecord evidence;
            bool evidence_found = false;
            if (!database->find_evidence_item(capture_id, evidence, evidence_found, capture_lookup_error))
                return rows.str() + "\nCapture evidence lookup failed: " + capture_lookup_error;
            if (evidence_found && evidence.kind == "pcap-capture") capture_path = evidence.path;
            if (capture_path.empty()) return rows.str() + "\nLast capture evidence is unavailable.";
        }
        spectre::core::PcapAnalysis analysis;
        std::string error;
        if (!capture_path.empty() && spectre::core::analyze_pcap_file(capture_path.string(), analysis, error)) {
            rows << "\nLast analysis:";
            const std::size_t limit = analysis.packets.size() < 2 ? analysis.packets.size() : 2;
            for (std::size_t index = 0; index < limit; ++index) {
                const auto& packet = analysis.packets[index];
                rows << '\n' << '#' << packet.index << ' ' << packet.protocol << ' '
                     << packet.source << ':' << packet.source_port << ">"
                     << packet.destination << ':' << packet.destination_port;
                rows << '\n' << spectre::core::pcap_packet_protocol_tree(packet)
                     << " len " << packet.captured_length;
                if (!packet.dns_query.empty()) rows << '\n' << "dns qname " << packet.dns_query;
                if (!packet.tls_server_name.empty()) rows << '\n' << "tls sni " << packet.tls_server_name;
                const auto hex = spectre::core::pcap_packet_hex_preview(packet, 12);
                if (!hex.empty()) rows << '\n' << hex;
            }
            const auto endpoints = spectre::core::summarize_pcap_endpoints(analysis, 1);
            if (!endpoints.empty()) {
                rows << '\n' << "top endpoint " << endpoints.front().address << ' '
                     << endpoints.front().packets << "p/" << endpoints.front().bytes << 'B';
            }
            const auto conversations = spectre::core::summarize_pcap_conversations(analysis, 1);
            if (!conversations.empty()) {
                rows << '\n' << "conv " << conversations.front().key << ' '
                     << conversations.front().packets << "p/" << conversations.front().bytes << 'B';
                if (conversations.front().dns_packets) rows << " dns" << conversations.front().dns_packets;
            }
            const auto annotations = database->list_packet_annotations(capture_id, 2);
            for (const auto& annotation : annotations) {
                rows << '\n' << "note p" << annotation.packet_index << ": " << annotation.note;
            }
            return rows.str();
        }

        rows << "Analysis events:";
        std::size_t shown = 0;
        for (const auto& event : database->list_events(20)) {
            if (event.module != spectre::core::Module::Packet) continue;
            rows << '\n' << event.summary;
            if (++shown == 2) break;
        }
        return shown ? rows.str() : rows.str() + "\nNo capture analysis yet.";
    }

    if (page == model::AppPage::Modules) {
        rows << "Declarative modules:";
        const auto scan = spectre::core::scan_declarative_modules(module_root);
        std::size_t shown = 0;
        for (const auto& entry : scan.entries) {
            rows << '\n' << entry.path.filename().string() << ' '
                 << (entry.valid ? "[valid]" : "[rejected]");
            if (!entry.valid && !entry.errors.empty()) rows << ' ' << entry.errors.front();
            if (entry.valid) rows << ' ' << entry.manifest.id << " v" << entry.manifest.version;
            if (entry.valid) for (const auto& action : entry.manifest.actions)
                rows << "\n  action=" << action.id << " (" << action.kind << ')';
            ++shown;
        }
        if (shown == 0) {
            std::string manifest_text, asset_error;
            if (!read_asset_text(assets, "fixtures/example_declarative.module.json",
                                 65536, manifest_text, asset_error))
                return "MODULES fixture manifest could not be read safely: " + asset_error;
            spectre::core::ModuleManifest manifest;
            const auto validation = spectre::core::validate_module_manifest_text(manifest_text, manifest);
            if (!validation.valid) return "MODULES manifest invalid: " + (validation.errors.empty() ? "schema error" : validation.errors.front());
            rows << '\n' << manifest.id << " v" << manifest.version << "  [embedded validated]";
            for (const auto& action : manifest.actions) rows << '\n' << action.id << "  (" << action.kind << ')';
        }
        rows << '\n' << spectre::core::summarize_module_registry_scan(scan);
        rows << "\nSelection file: modules/selected.txt (source=user|bundled|fixture, manifest=filename, action=id)";
        rows << "\nLinux command actions: sandboxed after approval; other actions mediated";
        return rows.str();
    }

    if (page == model::AppPage::Deception) {
        std::string response;
        std::string error;
        const bool daemon_online = send_daemon_control("STATUS", std::filesystem::path(export_root).parent_path().string(), response, error, 300);
        std::size_t shown = 0;
        if (daemon_online) rows << "Daemon online: " << response << '\n';
        rows << "Deception events:";
        for (const auto& event : database->list_events(30)) {
            if (event.module != spectre::core::Module::Deception) continue;
            rows << '\n' << event.summary;
            if (++shown == 3) break;
        }
        if (shown == 0) rows << "\nNo decoy telemetry yet.";
        if (!daemon_online) rows << "\nDaemon offline: start spectre-daemon to enable the listener.";
        return rows.str();
    }

    if (page == model::AppPage::Lab) {
        const auto runs = database->list_playbook_runs(2);
        if (runs.empty()) return "No playbook runs yet. Press 5 to run Verify Home Lab.";
        rows << "Playbook runs:";
        for (const auto& run : runs) {
            rows << '\n' << run.playbook_id << "  " << run.steps_passed << '/' << run.steps_total
                 << "  [" << run.status << ']';
        }
        std::vector<spectre::core::PlaybookStepRecord> steps;
        std::string error;
        if (!database->list_playbook_steps(runs.front().run_id, steps, error)) return "LAB step history unavailable: " + error;
        for (const auto& step : steps) {
            rows << '\n' << (step.passed ? "PASS " : "FAIL ") << step.title << ": " << step.message;
            if (rows.tellp() > 400) break;
        }
        return rows.str();
    }

    if (page == model::AppPage::Lens) {
        const auto local_firmware = std::filesystem::path(export_root).parent_path() / "lens" / "firmware.bin";
        std::error_code filesystem_error;
        const auto status = std::filesystem::symlink_status(local_firmware, filesystem_error);
        if (filesystem_error && filesystem_error != std::errc::no_such_file_or_directory)
            return "LENS selection unavailable: " + filesystem_error.message();
        const bool local_selected = !filesystem_error && status.type() != std::filesystem::file_type::not_found;
        rows << (local_selected ? "Selected: local firmware" : "Selected: synthetic fixtures") << " (camera off)";
        const auto items = database->list_evidence_items(50);
        std::size_t shown = 0;
        for (const auto& item : items) {
            if (item.source != "local-firmware" && item.source != "embedded-firmware-fixture" && item.source != "embedded-lens-fixture") continue;
            rows << '\n' << item.kind << ' ' << item.title.substr(0, 28)
                 << "  " << item.sha256.substr(0, 10);
            if (++shown == 2) break;
        }
        if (!shown) rows << "\nPress 5 to analyze.";
        return rows.str();
    }

    if (page == model::AppPage::Intel) {
        const auto advisories = database->list_advisories(3);
        if (advisories.empty()) return "Press 5 to import intel/advisories.txt or the synthetic fixture.";
        rows << "Advisory cache:";
        for (const auto& advisory : advisories) {
            rows << '\n' << advisory.advisory_id << " [" << advisory.severity << "] "
                 << advisory.product << " [" << (advisory.source == "embedded-advisory-cache" ? "fixture" :
                     (advisory.source.rfind("local-advisory-file:", 0) == 0 ? "local" : "other")) << "]";
        }
        rows << '\n' << database->count_advisories() << " advisories, "
             << database->count_advisory_correlations() << " correlations";
        const auto correlations = database->list_advisory_correlations(1);
        if (!correlations.empty()) {
            rows << '\n' << "match " << correlations.front().advisory_id << " -> "
                 << correlations.front().asset_type;
        }
        if (!advisories.empty()) {
            const auto matches = database->search_advisories(advisories.front().product, 4);
            rows << '\n' << "indexed search '" << advisories.front().product << "': " << matches.size() << " hit"
                 << (matches.size() == 1 ? "" : "s");
        }
        return rows.str();
    }

    if (page == model::AppPage::Forensic) {
        const auto manifests = database->list_evidence_manifests(3);
        if (manifests.empty()) return "No evidence exports yet. Press 5 to create a hash-chained export.";
        rows << "Evidence exports:";
        for (const auto& manifest : manifests) {
            rows << '\n' << manifest.manifest_id.substr(0, 18) << "  "
                 << manifest.event_count << " events  case " << manifest.case_id << "  "
                 << manifest.manifest_sha256.substr(0, 10);
        }
        rows << '\n' << database->count_evidence_manifests() << " manifests persisted";
        return rows.str();
    }

    if (page == model::AppPage::Trust) {
        const auto trust_root = std::filesystem::path(export_root).parent_path() / "trust";
        bool live = false;
        std::string mode_error;
#if USE_DESKTOP
        constexpr bool default_live_usb = false;
#else
        constexpr bool default_live_usb = true;
#endif
        if (!spectre::core::select_usb_inventory_mode((trust_root / "usb-mode.txt").string(), default_live_usb, live, mode_error))
            return "TRUST mode invalid: " + mode_error;
        rows << (live ? "Selected: live USB" : "Selected: synthetic USB fixture");
        const auto devices = database->list_usb_devices(2);
        if (devices.empty()) return rows.str() + "\nPress 5 to inspect.";
        rows << "\nRecent records (historical):";
        for (const auto& device : devices) {
            rows << '\n' << device.vendor_id << ':' << device.product_id << ' '
                 << (device.product.empty() ? "unknown" : device.product)
                 << " [" << (device.source == "trust-v2:live-usb" ? "live" :
                             device.source == "trust-v2:fixture" ? "fixture" : "legacy") << ']';
        }
        return rows.str();
    }

    if (page == model::AppPage::Timeline) {
        std::string error;
        if (!database->ensure_default_case(error)) return "Timeline case initialization failed: " + error;
        const auto event_count = database->count_events();
        const auto note_count = database->count_case_notes("default");
        if (event_count < 0 || note_count < 0) return "Timeline counts unavailable; check investigation database health.";
        std::vector<std::pair<std::int64_t, std::string>> timeline_rows;
        for (const auto& event : database->list_events(5)) {
            timeline_rows.emplace_back(event.timestamp_ms,
                std::string(spectre::core::severity_name(event.severity)) + ' ' +
                spectre::core::module_name(event.module) + "  " + event.summary);
        }
        for (const auto& note : database->list_case_notes("default", 3)) {
            constexpr std::size_t preview_limit = 180;
            auto preview = note.note.substr(0, preview_limit);
            if (note.note.size() > preview_limit) preview += "...";
            timeline_rows.emplace_back(note.created_at_ms, std::string("NOTE CASE  ") + preview);
        }
        if (timeline_rows.empty()) return "No persisted events yet. Run RADAR or PACKET fixture actions.";
        std::sort(timeline_rows.begin(), timeline_rows.end(), [](const auto& left, const auto& right) {
            return left.first > right.first;
        });
        rows << "Timeline:";
        const std::size_t limit = timeline_rows.size() < 4 ? timeline_rows.size() : 4;
        for (std::size_t index = 0; index < limit; ++index) rows << '\n' << timeline_rows[index].second;
        rows << '\n' << event_count << " events, " << note_count << " case notes";
        return rows.str();
    }

    if (page == model::AppPage::Case) {
        std::string error;
        if (!database->ensure_default_case(error)) return "CASE initialization failed: " + error;
        const auto cases = database->list_cases(2);
        if (cases.empty()) return "No cases available.";
        std::string selected_case = "default";
        const auto case_dir = std::filesystem::path(export_root).parent_path() / "case";
        std::error_code selection_ec;
        const auto selection_status = std::filesystem::symlink_status(case_dir / "selected.txt", selection_ec);
        if (selection_ec && selection_ec != std::errc::no_such_file_or_directory)
            return "CASE selection unavailable: " + selection_ec.message();
        if (!selection_ec && selection_status.type() != std::filesystem::file_type::not_found) {
            std::string digest;
            std::uint64_t size = 0;
            if (!spectre::core::read_confined_bundle_file(case_dir, "selected.txt", 256,
                    &selected_case, size, digest, error)) return "CASE selection invalid: " + error;
            while (!selected_case.empty() && (selected_case.back() == '\n' || selected_case.back() == '\r')) selected_case.pop_back();
            if (selected_case.empty() || selected_case.find_first_of("\r\n") != std::string::npos ||
                selected_case.find('\0') != std::string::npos) return "CASE selection must contain one case id.";
        }
        spectre::core::CaseRecord selected_record;
        bool selected_found = false;
        if (!database->find_case(selected_case, selected_record, selected_found, error))
            return "CASE selection lookup failed: " + error;
        if (!selected_found) return "CASE selection names an unknown case.";
        const auto event_count = database->count_events();
        const auto device_count = database->count_devices();
        const auto baseline_count = database->count_baselines();
        const auto note_count = database->count_case_notes(selected_case);
        if (event_count < 0 || device_count < 0 || baseline_count < 0 || note_count < 0)
            return "CASE counts unavailable; check investigation database health.";
        rows << "Cases:";
        for (const auto& record : cases) {
            rows << '\n' << (record.case_id == selected_case ? "> " : "  ") << record.title << "  [" << record.status << ']';
        }
        rows << "\nSelected: " << selected_record.title << " [" << selected_record.status << ']';
        rows << "\nID: " << selected_case;
        rows << '\n' << event_count << " events, " << device_count << " devices, "
             << baseline_count << " baselines, " << note_count << " notes";
        const auto notes = database->list_case_notes(selected_case, 1);
        if (!notes.empty()) {
            constexpr std::size_t preview_limit = 180;
            auto preview = notes.front().note.substr(0, preview_limit);
            if (notes.front().note.size() > preview_limit) preview += "...";
            rows << '\n' << "Latest note: " << preview;
        }
        rows << "\nInputs: case/new-case.txt, selected.txt, status.txt, note.txt";
        rows << "\nEvidence remains local in investigation.db";
        return rows.str();
    }

    return {};
}

std::string writable_config_path() {
#if defined(_WIN32)
    if (const char* appdata = std::getenv("APPDATA")) {
        const std::filesystem::path root(appdata);
        if (!root.empty() && root.is_absolute()) {
            return (root / "spectre-os" / "spectre-os.conf").string();
        }
    }
#else
    if (const char* xdg_config_home = std::getenv("XDG_CONFIG_HOME")) {
        const std::filesystem::path root(xdg_config_home);
        if (!root.empty() && root.is_absolute()) {
            return (root / "spectre-os" / "spectre-os.conf").string();
        }
    }
    if (const char* home = std::getenv("HOME")) {
        const std::filesystem::path root(home);
        if (!root.empty() && root.is_absolute()) {
            return (root / ".config" / "spectre-os" / "spectre-os.conf").string();
        }
    }
#endif
    return (std::filesystem::current_path() / ".spectre-os-config" / "spectre-os.conf").string();
}

std::filesystem::path user_data_root() {
#if defined(_WIN32)
    if (const char* appdata = std::getenv("APPDATA")) {
        const std::filesystem::path root(appdata);
        if (!root.empty() && root.is_absolute()) return root / "spectre-os";
    }
#else
    if (const char* xdg_data_home = std::getenv("XDG_DATA_HOME")) {
        const std::filesystem::path root(xdg_data_home);
        if (!root.empty() && root.is_absolute()) return root / "spectre-os";
    }
#endif
    if (const char* home = std::getenv("HOME")) {
        const std::filesystem::path root(home);
        if (!root.empty() && root.is_absolute()) {
#if defined(_WIN32)
            return root / "AppData" / "Roaming" / "spectre-os";
#else
            return root / ".local" / "share" / "spectre-os";
#endif
        }
    }
    return std::filesystem::current_path() / "spectre-os-data";
}

void persist_dark_mode_observer(lv_observer_t* observer, lv_subject_t* subject) {
    auto* persistence = static_cast<DarkModePersistence*>(lv_observer_get_user_data(observer));
    if (!persistence) {
        return;
    }
    const bool dark_mode = lv_subject_get_int(subject) != 0;
    if (dark_mode == persistence->last_dark_mode) {
        return;
    }
    persistence->last_dark_mode = dark_mode;

    ApplicationConfig config;
    config.dark_mode = dark_mode;
    std::string error;
    if (save_application_config(persistence->config_path, config, error)) {
        LOG_INFO("saved config: {} (dark_mode={})",
                 persistence->config_path,
                 config.dark_mode ? "yes" : "no");
    } else {
        LOG_WARN("failed to save config {}: {}", persistence->config_path, error);
    }
}

class ShortcutController {
public:
    ShortcutController(viewmodel::BaseViewModel& view_model, AssetManager& assets)
        : view_model_(view_model),
          toast_(std::make_unique<view::widgets::Toast>(lv_layer_top(), view_model, assets)),
          help_popup_(std::make_unique<view::widgets::HelpPopup>(lv_layer_top(), view_model, assets)) {
        toast_->build();
        help_popup_->build();
        platform::set_global_key_listener(global_key_listener, this);
        platform::set_key_release_listener(key_release_listener, this);
    }

    ~ShortcutController() {
        platform::clear_key_release_listener(key_release_listener, this);
        platform::clear_global_key_listener(global_key_listener, this);
    }

private:
    bool handle_key(uint32_t key, bool long_pressed) {
        if (key == platform::kKeyPrintScreen) {
            if (!long_pressed) {
                const auto result = platform::screenshot::capture_active_screen();
                if (result.success) {
                    LOG_INFO("screenshot saved");
                    toast_->show_highlighted("Saved to ",
                                             result.path,
                                             "",
                                             view::widgets::ToastTone::Success,
                                             5200,
                                             true);
                }
                else {
                    LOG_WARN("screenshot failed: {}", result.error);
                    toast_->show("Screenshot failed: " + result.error,
                                 view::widgets::ToastTone::Error,
                                 3200);
                }
            }
            return true;
        }

        if (key == platform::kKeyHelp) {
            if (!long_pressed) {
                toast_->hide();
                if (help_popup_->visible()) {
                    help_popup_->hide();
                }
                else {
                    help_popup_->show(view_model_.current_page());
                }
            }
            return true;
        }

        if (help_popup_->visible()) {
            if (key == LV_KEY_ESC && !long_pressed) {
                help_popup_->hide();
            }
            return true;
        }

        const bool exit_key = key == LV_KEY_ESC || key == '4';
        if (!exit_key || view_model_.current_page() != model::AppPage::Home) {
            return false;
        }

        if (long_pressed) {
            if (exit_key_pressed_ == key && exit_armed_) {
                toast_->hide();
                view_model_.request_quit();
            }
        }
        else {
            exit_key_pressed_ = key;
            exit_armed_ = true;
            toast_->show_persistent_highlighted("Hold ",
                                                "ESC/4",
                                                " to exit",
                                                view::widgets::ToastTone::Warning);
        }
        return true;
    }

    void handle_release(uint32_t key) {
        if (key != exit_key_pressed_) {
            return;
        }

        if (exit_armed_) {
            toast_->hide();
        }
        exit_key_pressed_ = 0;
        exit_armed_ = false;
    }

    static bool global_key_listener(uint32_t key,
                                    const char*,
                                    bool long_pressed,
                                    void* user_data) {
        auto* controller = static_cast<ShortcutController*>(user_data);
        return controller && controller->handle_key(key, long_pressed);
    }

    static void key_release_listener(uint32_t key, const char*, void* user_data) {
        auto* controller = static_cast<ShortcutController*>(user_data);
        if (controller) {
            controller->handle_release(key);
        }
    }

    viewmodel::BaseViewModel& view_model_;
    std::unique_ptr<view::widgets::Toast> toast_;
    std::unique_ptr<view::widgets::HelpPopup> help_popup_;
    uint32_t exit_key_pressed_{0};
    bool exit_armed_{false};
};

#if !USE_DESKTOP
lv_display_t* init_device_display() {
#if APP_USE_DRM
    auto* display = lv_linux_drm_create();
    if (!display) {
        return nullptr;
    }

    if (lv_linux_drm_set_file(display, APP_DRM_DEVICE, APP_DRM_CONNECTOR_ID) != LV_RESULT_OK) {
        lv_display_delete(display);
        return nullptr;
    }

    platform::init_key_input(display);
    return display;
#else
    auto* display = lv_linux_fbdev_create();
    if (!display) {
        return nullptr;
    }

    if (lv_linux_fbdev_set_file(display, APP_FRAMEBUFFER_DEVICE) != LV_RESULT_OK) {
        lv_display_delete(display);
        return nullptr;
    }

    platform::init_key_input(display);
    return display;
#endif
}
#endif

} // namespace

int Application::run() {
    logger::Logger::init();
    logger::Logger::set_tag("spectre");

    lv_init();

    AssetManager assets;
    for (const auto& root : assets.roots()) {
        LOG_INFO("asset root: {}", root.string());
    }

    viewmodel::BaseViewModel view_model;
    const std::string user_config_path = writable_config_path();
    std::string loaded_config_path = APP_CONFIG_FILE;
    if (user_config_path != APP_CONFIG_FILE) {
        std::error_code filesystem_error;
        if (std::filesystem::is_regular_file(user_config_path, filesystem_error)) {
            loaded_config_path = user_config_path;
        }
    }

    ApplicationConfig config;
    std::string config_error;
    if (load_application_config(loaded_config_path, config, config_error)) {
        view_model.set_dark_mode(config.dark_mode);
        LOG_INFO("loaded config: {} (dark_mode={})",
                 loaded_config_path,
                 config.dark_mode ? "yes" : "no");
    } else {
        LOG_WARN("failed to load config {}: {}; using defaults", loaded_config_path, config_error);
    }

    spectre::core::EventBus event_bus;
    const auto event_log_subscription = event_bus.subscribe([](const spectre::core::SecurityEvent& event) {
        LOG_INFO("event [{}:{}] {}", spectre::core::module_name(event.module), event.event_type, event.summary);
    });

    spectre::core::InvestigationDatabase investigation_db;
    std::string db_error;
    const auto data_root = user_data_root();
    std::error_code data_dir_error;
    const bool data_root_exists = std::filesystem::exists(data_root, data_dir_error);
    if (!data_dir_error && data_root_exists) {
        if (!spectre::core::secure_private_directory(data_root, db_error))
            data_dir_error = std::make_error_code(std::errc::permission_denied);
    }
    else if (!data_dir_error) {
        std::filesystem::create_directories(data_root.parent_path(), data_dir_error);
        if (!data_dir_error && !spectre::core::create_private_directory(data_root, db_error))
            data_dir_error = std::make_error_code(std::errc::permission_denied);
    }
    bool investigation_db_ready = false;
    if (data_dir_error) {
        LOG_WARN("failed to secure data directory {}: {}", data_root.string(),
                 db_error.empty() ? data_dir_error.message() : db_error);
    }
    else {
        const auto db_path = (data_root / "investigation.db").string();
        investigation_db_ready = investigation_db.open(db_path, db_error) && investigation_db.migrate(db_error);
        if (investigation_db_ready) {
            if (!investigation_db.ensure_default_case(db_error)) LOG_WARN("failed to initialize default case: {}", db_error);
            LOG_INFO("investigation database ready: {}", db_path);
        }
        else LOG_WARN("investigation database unavailable: {}", db_error);
    }

    spectre::core::CaptureConfirmation capture_confirmation;
    spectre::core::RadarBaselineApproval radar_approval;
    spectre::core::RadarBaselineApproval worker_radar_approval;
    spectre::core::UsbBaselineApproval usb_approval, worker_usb_approval;
    std::size_t trust_navigation_generation = 0, worker_trust_generation = 0;
    auto last_page = view_model.current_page();
    std::string action_worker_result;
    std::string action_worker_progress;
    std::mutex action_worker_mutex;
    bool action_pending = false;
    model::AppPage worker_page = model::AppPage::Home;
    spectre::core::Worker action_worker;
    view_model.set_primary_action_handler([&event_bus, &investigation_db, investigation_db_ready, &assets, &data_root,
                                           &capture_confirmation, &radar_approval, &worker_radar_approval, &usb_approval, &worker_usb_approval,
                                           &trust_navigation_generation, &worker_trust_generation,
                                           &action_worker, &action_pending, &worker_page,
                                           &action_worker_result, &action_worker_progress, &action_worker_mutex](model::AppPage page) {
        std::string confirmed_interface;
        if (page == model::AppPage::Packet || page == model::AppPage::Lens || page == model::AppPage::Trust || page == model::AppPage::Forensic || page == model::AppPage::Intel || page == model::AppPage::Lab || page == model::AppPage::Radar) {
            const std::string label = page == model::AppPage::Packet ? "PACKET" : page == model::AppPage::Lens ? "LENS" : page == model::AppPage::Trust ? "TRUST" : page == model::AppPage::Intel ? "INTEL" : page == model::AppPage::Lab ? "LAB" : page == model::AppPage::Radar ? "RADAR" : "FORENSIC";
            if (action_pending) {
                if (worker_page != page) return std::string("Another operation is running.");
                action_worker.request_cancel();
                return label + " cancellation requested.";
            }
            if (page == model::AppPage::Packet) {
                const auto selection = data_root / "packet" / "live-interface.txt";
                bool live_selected = false;
                std::string selection_error;
                if (!path_entry_exists(selection, live_selected, selection_error))
                    return std::string("PACKET selection unavailable: ") + selection_error;
                if (live_selected) {
                    std::string requested, error;
                    if (!spectre::core::load_capture_interface_file(selection.string(), requested, error)) {
                        capture_confirmation.reset();
                        return std::string("PACKET selection invalid: ") + error;
                    }
                    const auto now = std::chrono::steady_clock::now();
                    if (!capture_confirmation.confirm(requested, now)) {
                        return std::string("Capture on ") + requested + " only if authorized. Press 5 again within 30s.";
                    }
                    confirmed_interface = requested;
                }
            }
            capture_confirmation.reset();
            action_pending = true;
            worker_page = page;
            auto approval_copy = usb_approval;
            auto radar_approval_copy = radar_approval;
            usb_approval.reset();
            radar_approval.reset();
            worker_trust_generation = trust_navigation_generation;
            const bool started = action_worker.start([&event_bus, &assets, &data_root, investigation_db_ready,
                                                       &action_worker_result, &action_worker_progress, &action_worker_mutex, &worker_usb_approval, &worker_radar_approval,
                                                       page, confirmed_interface, label, approval_copy, radar_approval_copy](spectre::core::CancellationToken& token) mutable {
                std::string message;
                const spectre::core::ForensicProgress progress = [&](const std::string& stage) {
                    std::lock_guard<std::mutex> lock(action_worker_mutex);
                    action_worker_progress = label + ": " + stage + "; press 5 to cancel.";
                };
                try {
                    spectre::core::InvestigationDatabase worker_db;
                    std::string error;
                    if (investigation_db_ready && !worker_db.open((data_root / "investigation.db").string(), error)) {
                        message = label + " database unavailable: " + error;
                    }
                    else {
                        message = primary_module_action(page, event_bus,
                            investigation_db_ready ? &worker_db : nullptr, assets, (data_root / "exports").string(),
                            (data_root / "modules").string(), (data_root / "zclaw.conf").string(), confirmed_interface, &token,
                            page == model::AppPage::Radar ? &radar_approval_copy : nullptr,
                            page == model::AppPage::Trust ? &approval_copy : nullptr, progress);
                    }
                }
                catch (const std::exception& exception) { message = label + " operation failed: " + exception.what(); }
                catch (...) { message = label + " operation failed unexpectedly."; }
                std::lock_guard<std::mutex> lock(action_worker_mutex);
                action_worker_result = std::move(message);
                worker_usb_approval = approval_copy;
                worker_radar_approval = radar_approval_copy;
            });
            if (!started) { action_pending = false; return std::string("Background worker unavailable."); }
            return label + " working; press 5 to cancel.";
        }
        capture_confirmation.reset();
        return primary_module_action(page,
                                     event_bus,
                                     investigation_db_ready ? &investigation_db : nullptr,
                                     assets,
                                     (data_root / "exports").string(),
                                     (data_root / "modules").string(),
                                     (data_root / "zclaw.conf").string(),
                                     confirmed_interface, nullptr, &radar_approval, nullptr, {});
    });
    view_model.set_module_rows_provider([&investigation_db, investigation_db_ready, &assets, &data_root](model::AppPage page) {
        return persisted_module_rows(page,
                                     investigation_db_ready ? &investigation_db : nullptr,
                                     assets,
                                     (data_root / "modules").string(),
                                     (data_root / "exports").string());
    });

    spectre::core::SecurityEvent startup_event;
    startup_event.event_id = spectre::core::make_event_id("spectre");
    startup_event.module = spectre::core::Module::System;
    startup_event.severity = spectre::core::Severity::Info;
    startup_event.event_type = "app.started";
    startup_event.timestamp_ms = spectre::core::unix_time_ms();
    startup_event.summary = "SPECTRE OS shell started";
    startup_event.details_json = spectre::core::make_details_json("runtime", view_model.runtime_mode_label());
    startup_event.source = "foreground";
    event_bus.publish(startup_event);
    if (investigation_db_ready && !investigation_db.insert_event(startup_event, db_error)) {
        LOG_WARN("failed to persist startup event: {}", db_error);
    }

#if USE_DESKTOP
    DesktopSimulatorFrame simulator_frame(assets);
    auto* display = simulator_frame.display();
#else
    auto* display = init_device_display();
#endif
    if (!display) {
        LOG_ERROR("failed to initialize display");
        return 1;
    }

    auto* standard_font = assets.load_standard_font(14);
    view::apply_lvgl_theme(display,
                           view_model.is_dark_mode(),
                           standard_font ? standard_font : LV_FONT_DEFAULT);

#if USE_DESKTOP
    simulator_frame.bind_dark_mode(view_model.dark_mode_subject());
#endif

    ScreenManager screen_manager(view_model, assets);
    screen_manager.start();
    ShortcutController shortcuts(view_model, assets);

    DarkModePersistence dark_mode_persistence{user_config_path, view_model.is_dark_mode()};
    auto* dark_mode_observer = lv_subject_add_observer(view_model.dark_mode_subject(),
                                                        persist_dark_mode_observer,
                                                        &dark_mode_persistence);

    bool running = true;
    auto* quit_observer = lv_subject_add_observer(view_model.quit_requested_subject(),
                                                  quit_requested_observer,
                                                  &running);

    LOG_INFO("LVGL app started at {}x{}", lv_display_get_horizontal_resolution(display),
             lv_display_get_vertical_resolution(display));
    while (running
#if USE_DESKTOP
           && simulator_frame.process_events()
#endif
    ) {
        if (view_model.current_page() != last_page) {
            ++trust_navigation_generation;
            usb_approval.reset();
            last_page = view_model.current_page();
        }
        if (view_model.current_page() != model::AppPage::Packet) capture_confirmation.reset();
        if (view_model.current_page() != model::AppPage::Radar) radar_approval.reset();
        if (action_pending && !action_worker.finished()) {
            std::string progress;
            { std::lock_guard<std::mutex> lock(action_worker_mutex); progress.swap(action_worker_progress); }
            if (!progress.empty()) view_model.report_background_result(worker_page, progress);
        }
        if (action_pending && action_worker.finished()) {
            action_worker.stop();
            std::string message;
            { std::lock_guard<std::mutex> lock(action_worker_mutex);
              message = std::move(action_worker_result);
              action_worker_progress.clear();
              if (worker_page == model::AppPage::Trust && view_model.current_page() == worker_page &&
                  worker_trust_generation == trust_navigation_generation) usb_approval = worker_usb_approval;
              if (worker_page == model::AppPage::Radar && view_model.current_page() == worker_page &&
                  worker_trust_generation == trust_navigation_generation) radar_approval = worker_radar_approval;
            }
            const auto worker_error = action_worker.error();
            if (message.empty() && !worker_error.empty()) message = "Background action failed: " + worker_error;
            action_pending = false;
            view_model.report_background_result(worker_page, message);
        }
        lv_timer_handler();
        lv_delay_ms(5);
    }

    action_worker.stop();
    if (quit_observer) {
        lv_observer_remove(quit_observer);
    }
    if (dark_mode_observer) {
        lv_observer_remove(dark_mode_observer);
    }
    event_bus.unsubscribe(event_log_subscription);

    return 0;
}

} // namespace app
