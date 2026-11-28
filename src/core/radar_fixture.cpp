/*
 * SPDX-License-Identifier: MIT
 */
#include "radar_fixture.h"

#include <algorithm>
#include <cctype>
#include <set>
#include <sstream>

namespace spectre::core {
namespace {

constexpr std::size_t kMaxFixtureLines = 65536;
constexpr std::size_t kMaxFixtureLineBytes = 8192;

std::string trim(std::string value) {
    const auto not_space = [](unsigned char ch) { return std::isspace(ch) == 0; };
    value.erase(value.begin(), std::find_if(value.begin(), value.end(), not_space));
    value.erase(std::find_if(value.rbegin(), value.rend(), not_space).base(), value.end());
    return value;
}

bool assign_host_field(RadarHost& host, const std::string& key, const std::string& value) {
    if (key == "ip") host.ip = value;
    else if (key == "mac") host.mac = value;
    else if (key == "hostname") host.hostname = value;
    else if (key == "vendor") host.vendor = value;
    else if (key == "first_seen") host.first_seen = value;
    else if (key == "last_seen") host.last_seen = value;
    else return false;
    return true;
}

bool valid_host(const RadarHost& host) {
    return !host.ip.empty() || !host.mac.empty();
}

} // namespace

bool parse_radar_fixture(const std::string& text, RadarFixture& fixture, std::string& error) {
    fixture = RadarFixture{};
    error.clear();
    if (text.size() > 4U * 1024U * 1024U || text.find('\0') != std::string::npos) {
        error = "RADAR input exceeds the size limit or contains a NUL byte"; return false;
    }

    std::string line;
    RadarHost current;
    bool in_host = false;
    std::size_t line_number = 0;
    std::set<std::string> fields;
    std::set<std::string> metadata_fields;

    std::size_t offset = 0;
    while (offset < text.size()) {
        const auto newline = text.find('\n', offset);
        const auto end = newline == std::string::npos ? text.size() : newline;
        const auto line_size = end - offset;
        ++line_number;
        if (line_number > kMaxFixtureLines) { error = "RADAR input has too many lines"; return false; }
        if (line_size > kMaxFixtureLineBytes) { error = "RADAR input line too long"; return false; }
        line.assign(text.data() + offset, line_size);
        offset = newline == std::string::npos ? text.size() : newline + 1;
        line = trim(line);
        if (line.empty() || line.front() == '#') continue;

        if (line == "host") {
            if (in_host) {
                error = "nested host at line " + std::to_string(line_number);
                return false;
            }
            current = RadarHost{};
            fields.clear();
            in_host = true;
            continue;
        }

        if (line == "end") {
            if (!in_host) {
                error = "end without host at line " + std::to_string(line_number);
                return false;
            }
            if (!valid_host(current)) {
                error = "host without ip or mac at line " + std::to_string(line_number);
                return false;
            }
            if (fixture.hosts.size() >= 4096) { error = "too many RADAR hosts"; return false; }
            fixture.hosts.push_back(current);
            in_host = false;
            continue;
        }

        const auto separator = line.find('=');
        if (separator == std::string::npos) {
            error = "expected key=value at line " + std::to_string(line_number);
            return false;
        }
        const auto key = trim(line.substr(0, separator));
        const auto value = trim(line.substr(separator + 1));
        if (key.empty()) {
            error = "empty key at line " + std::to_string(line_number);
            return false;
        }

        if (in_host) {
            static const std::set<std::string> allowed = {"ip", "mac", "hostname", "vendor", "first_seen", "last_seen"};
            if (!allowed.count(key) || !fields.insert(key).second || !assign_host_field(current, key, value)) {
                error = "unknown or duplicate RADAR host field at line " + std::to_string(line_number);
                return false;
            }
        }
        else if (key == "name" || key == "captured_at") {
            if (!metadata_fields.insert(key).second) {
                error = "duplicate RADAR metadata field at line " + std::to_string(line_number);
                return false;
            }
            if (key == "name") fixture.name = value;
            else fixture.captured_at = value;
        }
        else {
            error = "unknown RADAR metadata field at line " + std::to_string(line_number);
            return false;
        }
    }

    if (in_host) {
        error = "unterminated host record";
        return false;
    }
    if (fixture.hosts.empty()) {
        error = "fixture contains no hosts";
        return false;
    }
    return true;
}

std::string radar_fixture_summary(const RadarFixture& fixture) {
    std::ostringstream summary;
    summary << (fixture.name.empty() ? "radar fixture" : fixture.name)
            << ": " << fixture.hosts.size() << " host" << (fixture.hosts.size() == 1 ? "" : "s");
    if (!fixture.captured_at.empty()) summary << " captured " << fixture.captured_at;
    return summary.str();
}

} // namespace spectre::core
