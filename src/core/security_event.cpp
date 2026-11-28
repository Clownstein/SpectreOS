/*
 * SPDX-License-Identifier: MIT
 */
#include "security_event.h"

#include <atomic>
#include <chrono>
#include <cctype>
#include <sstream>

namespace spectre::core {
namespace {

std::string lower(std::string value) {
    for (auto& ch : value) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return value;
}

} // namespace

const char* module_name(Module module) {
    switch (module) {
        case Module::Radar: return "radar";
        case Module::Lens: return "lens";
        case Module::Intel: return "intel";
        case Module::Packet: return "packet";
        case Module::Trust: return "trust";
        case Module::Forensic: return "forensic";
        case Module::Deception: return "deception";
        case Module::Lab: return "lab";
        case Module::Modules: return "modules";
        case Module::System:
        default: return "system";
    }
}

const char* severity_name(Severity severity) {
    switch (severity) {
        case Severity::Low: return "low";
        case Severity::Medium: return "medium";
        case Severity::High: return "high";
        case Severity::Critical: return "critical";
        case Severity::Info:
        default: return "info";
    }
}

bool parse_module(const std::string& value, Module& module) {
    const auto normalized = lower(value);
    if (normalized == "system") module = Module::System;
    else if (normalized == "radar") module = Module::Radar;
    else if (normalized == "lens") module = Module::Lens;
    else if (normalized == "intel") module = Module::Intel;
    else if (normalized == "packet") module = Module::Packet;
    else if (normalized == "trust") module = Module::Trust;
    else if (normalized == "forensic") module = Module::Forensic;
    else if (normalized == "deception") module = Module::Deception;
    else if (normalized == "lab") module = Module::Lab;
    else if (normalized == "modules") module = Module::Modules;
    else return false;
    return true;
}

bool parse_severity(const std::string& value, Severity& severity) {
    const auto normalized = lower(value);
    if (normalized == "info") severity = Severity::Info;
    else if (normalized == "low") severity = Severity::Low;
    else if (normalized == "medium") severity = Severity::Medium;
    else if (normalized == "high") severity = Severity::High;
    else if (normalized == "critical") severity = Severity::Critical;
    else return false;
    return true;
}

std::int64_t unix_time_ms() {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

std::string make_event_id(const char* prefix) {
    static std::atomic<unsigned long long> sequence{0};
    std::ostringstream id;
    id << (prefix ? prefix : "evt") << '-' << unix_time_ms() << '-' << ++sequence;
    return id.str();
}

std::string json_escape(const std::string& value) {
    std::string escaped;
    escaped.reserve(value.size() + 8);
    for (const char ch : value) {
        switch (ch) {
            case '\\': escaped += "\\\\"; break;
            case '"': escaped += "\\\""; break;
            case '\n': escaped += "\\n"; break;
            case '\r': escaped += "\\r"; break;
            case '\t': escaped += "\\t"; break;
            default:
                if (static_cast<unsigned char>(ch) < 0x20) {
                    constexpr char hex[] = "0123456789abcdef";
                    escaped += "\\u00";
                    escaped += hex[(static_cast<unsigned char>(ch) >> 4) & 0x0f];
                    escaped += hex[static_cast<unsigned char>(ch) & 0x0f];
                }
                else escaped += ch;
        }
    }
    return escaped;
}

std::string make_details_json(const std::string& key, const std::string& value) {
    return std::string{"{\""} + json_escape(key) + "\":\"" + json_escape(value) + "\"}";
}

} // namespace spectre::core
