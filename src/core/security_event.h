/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <cstdint>
#include <string>

namespace spectre::core {

enum class Module {
    System,
    Radar,
    Lens,
    Intel,
    Packet,
    Trust,
    Forensic,
    Deception,
    Lab,
    Modules,
};

enum class Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
};

struct SecurityEvent {
    std::string event_id;
    Module module{Module::System};
    Severity severity{Severity::Info};
    std::string event_type;
    std::int64_t timestamp_ms{0};
    std::string summary;
    std::string details_json;
    std::string source;
    std::string correlation_id;
};

const char* module_name(Module module);
const char* severity_name(Severity severity);
bool parse_module(const std::string& value, Module& module);
bool parse_severity(const std::string& value, Severity& severity);
std::int64_t unix_time_ms();
std::string make_event_id(const char* prefix = "evt");
std::string json_escape(const std::string& value);
std::string make_details_json(const std::string& key, const std::string& value);

} // namespace spectre::core
