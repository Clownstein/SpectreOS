/*
 * SPDX-License-Identifier: MIT
 */
#include "lab_playbook.h"
#include "worker.h"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <set>

namespace spectre::core {
namespace {

std::string trim(std::string value) {
    const auto not_space = [](unsigned char ch) { return std::isspace(ch) == 0; };
    value.erase(value.begin(), std::find_if(value.begin(), value.end(), not_space));
    value.erase(std::find_if(value.rbegin(), value.rend(), not_space).base(), value.end());
    return value;
}

void assign_step_field(LabStep& step, const std::string& key, const std::string& value) {
    if (key == "id") step.id = value;
    else if (key == "title") step.title = value;
    else if (key == "check") step.check = value;
    else if (key == "hint") step.hint = value;
}

bool evaluate_check(const std::string& check, InvestigationDatabase& database, std::string& message, std::string& error) {
    if (check == "devices_present") {
        const auto count = database.count_devices();
        if (count < 0) { error = "unable to read network device count"; return false; }
        message = std::to_string(count) + " persisted network devices";
        return count > 0;
    }
    if (check == "usb_devices_present") {
        const auto count = database.count_usb_devices();
        if (count < 0) { error = "unable to read USB device count"; return false; }
        message = std::to_string(count) + " persisted USB devices";
        return count > 0;
    }
    if (check == "advisories_present") {
        const auto count = database.count_advisories();
        if (count < 0) { error = "unable to read advisory count"; return false; }
        message = std::to_string(count) + " persisted advisories";
        return count > 0;
    }
    if (check == "evidence_items_present") {
        const auto count = database.count_evidence_items();
        if (count < 0) { error = "unable to read evidence count"; return false; }
        message = std::to_string(count) + " evidence items";
        return count > 0;
    }
    if (check == "events_present") {
        const auto count = database.count_events();
        if (count < 0) { error = "unable to read event count"; return false; }
        message = std::to_string(count) + " timeline events";
        return count > 0;
    }
    if (check == "baseline_present") {
        const auto count = database.count_baselines();
        if (count < 0) { error = "unable to read baseline count"; return false; }
        message = std::to_string(count) + " RADAR baselines";
        return count > 0;
    }
    message = "unknown check: " + check;
    return false;
}

} // namespace

bool parse_lab_playbook(const std::string& text, LabPlaybook& playbook, std::string& error) {
    playbook = LabPlaybook{};
    error.clear();
    if (text.size() > kMaxLabPlaybookBytes || text.find('\0') != std::string::npos) {
        error = "playbook exceeds the size limit or contains a NUL byte"; return false;
    }
    std::istringstream input(text);
    std::string line;
    LabStep current;
    bool in_step = false;
    std::size_t line_number = 0;
    std::set<std::string> top_keys, step_keys, step_ids;
    while (std::getline(input, line)) {
        ++line_number;
        if (line.size() > 4096) { error = "playbook line exceeds limit at line " + std::to_string(line_number); return false; }
        line = trim(line);
        if (line.empty() || line.front() == '#') continue;
        if (line == "step") {
            if (in_step) { error = "nested step at line " + std::to_string(line_number); return false; }
            current = LabStep{};
            step_keys.clear();
            in_step = true;
            continue;
        }
        if (line == "end") {
            if (!in_step) { error = "end without step at line " + std::to_string(line_number); return false; }
            if (current.id.empty() || current.title.empty() || current.check.empty()) {
                error = "step requires id, title, and check at line " + std::to_string(line_number);
                return false;
            }
            if (playbook.steps.size() >= kMaxLabSteps || !step_ids.insert(current.id).second) {
                error = "too many steps or duplicate step id at line " + std::to_string(line_number); return false;
            }
            playbook.steps.push_back(current);
            in_step = false;
            continue;
        }
        const auto separator = line.find('=');
        if (separator == std::string::npos) { error = "expected key=value at line " + std::to_string(line_number); return false; }
        const auto key = trim(line.substr(0, separator));
        const auto value = trim(line.substr(separator + 1));
        if (in_step) {
            if ((key != "id" && key != "title" && key != "check" && key != "hint") || !step_keys.insert(key).second) {
                error = "unknown or duplicate step field at line " + std::to_string(line_number); return false;
            }
            assign_step_field(current, key, value);
        } else {
            const auto normalized = key == "playbook_id" ? "id" : key;
            if ((normalized != "id" && normalized != "name" && normalized != "description") || !top_keys.insert(normalized).second) {
                error = "unknown or duplicate playbook field at line " + std::to_string(line_number); return false;
            }
            if (normalized == "id") playbook.playbook_id = value;
            else if (normalized == "name") playbook.name = value;
            else playbook.description = value;
        }
    }
    if (in_step) { error = "unterminated step"; return false; }
    if (playbook.playbook_id.empty() || playbook.name.empty()) { error = "playbook requires id and name"; return false; }
    if (playbook.steps.empty()) { error = "playbook contains no steps"; return false; }
    return true;
}

bool run_lab_playbook(const LabPlaybook& playbook,
                      InvestigationDatabase& database,
                      LabRunResult& result,
                      std::string& error, const std::string& source,
                      const std::string& content_sha256, const CancellationToken* cancellation,
                      const std::function<void(const std::string&)>& progress) {
    result = LabRunResult{};
    error.clear();
    if (!database.is_open()) { error = "database is not open"; return false; }
    if (playbook.playbook_id.empty() || playbook.name.empty() || playbook.steps.empty() || playbook.steps.size() > kMaxLabSteps) {
        error = "invalid playbook"; return false;
    }
    if (cancellation && cancellation->cancelled()) { error = "LAB run cancelled"; return false; }
    if (!database.begin_transaction(error)) return false;
    struct Guard { InvestigationDatabase& database; bool active = true; ~Guard() { if (active) database.rollback_transaction(); } } guard{database};
    result.run.run_id = make_event_id("lab-run");
    result.run.playbook_id = playbook.playbook_id;
    result.run.started_at_ms = unix_time_ms();
    result.run.steps_total = static_cast<std::int64_t>(playbook.steps.size());

    for (const auto& step : playbook.steps) {
        if (cancellation && cancellation->cancelled()) { error = "LAB run cancelled"; return false; }
        if (progress) progress("Checking " + step.id);
        LabStepResult step_result;
        step_result.id = step.id;
        step_result.title = step.title;
        step_result.passed = evaluate_check(step.check, database, step_result.message, error);
        if (!error.empty()) return false;
        if (!step_result.passed && !step.hint.empty()) step_result.message += " — " + step.hint;
        if (step_result.passed) ++result.run.steps_passed;
        result.steps.push_back(step_result);
    }
    result.run.finished_at_ms = unix_time_ms();
    result.run.status = result.run.steps_passed == result.run.steps_total ? "passed" : "failed";
    if (!database.insert_playbook_run(result.run, error)) return false;
    for (std::size_t i = 0; i < result.steps.size(); ++i) {
        if (cancellation && cancellation->cancelled()) { error = "LAB run cancelled"; return false; }
        const auto& step = result.steps[i];
        PlaybookStepRecord record;
        record.run_id = result.run.run_id; record.ordinal = static_cast<std::int64_t>(i);
        record.step_id = step.id; record.title = step.title; record.passed = step.passed; record.message = step.message;
        if (!database.insert_playbook_step(record, error)) return false;
    }
    result.event.event_id = result.run.run_id;
    result.event.module = Module::Lab;
    result.event.severity = result.run.status == "passed" ? Severity::Info : Severity::Low;
    result.event.event_type = "lab.playbook.completed";
    result.event.timestamp_ms = result.run.finished_at_ms;
    result.event.summary = playbook.name + ": " + std::to_string(result.run.steps_passed) + "/" +
                           std::to_string(result.run.steps_total) + " checks passed";
    result.event.source = source; result.event.correlation_id = playbook.playbook_id;
    result.event.details_json = make_details_json("playbook_sha256", content_sha256);
    if (!database.insert_event(result.event, error)) return false;
    if (cancellation && cancellation->cancelled()) { error = "LAB run cancelled"; return false; }
    if (!database.commit_transaction(error)) return false;
    guard.active = false;
    return true;
}

} // namespace spectre::core
