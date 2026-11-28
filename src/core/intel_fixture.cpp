/*
 * SPDX-License-Identifier: MIT
 */
#include "intel_fixture.h"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <set>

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

void assign_field(AdvisoryRecord& advisory, const std::string& key, const std::string& value) {
    if (key == "id" || key == "advisory_id") advisory.advisory_id = value;
    else if (key == "title") advisory.title = value;
    else if (key == "severity") advisory.severity = value;
    else if (key == "product") advisory.product = value;
    else if (key == "version_hint") advisory.version_hint = value;
    else if (key == "published_at") advisory.published_at = value;
    else if (key == "retrieved_at") advisory.retrieved_at = value;
    else if (key == "source") advisory.source = value;
    else if (key == "summary") advisory.summary = value;
    else if (key == "reference") advisory.reference = value;
}

} // namespace

bool parse_intel_fixture(const std::string& text, IntelFixture& fixture, std::string& error) {
    fixture = IntelFixture{};
    error.clear();
    if (text.size() > kMaxIntelImportBytes || text.find('\0') != std::string::npos) {
        error = "advisory input exceeds the size limit or contains a NUL byte";
        return false;
    }
    std::string line;
    AdvisoryRecord current;
    bool in_advisory = false;
    std::size_t line_number = 0;
    std::set<std::string> advisory_ids;
    std::set<std::string> keys;
    std::set<std::string> metadata_fields;

    std::size_t offset = 0;
    while (offset < text.size()) {
        const auto newline = text.find('\n', offset);
        const auto end = newline == std::string::npos ? text.size() : newline;
        const auto line_size = end - offset;
        ++line_number;
        if (line_number > kMaxFixtureLines) {
            error = "advisory input has too many lines at line " + std::to_string(line_number);
            return false;
        }
        if (line_size > kMaxFixtureLineBytes) {
            error = "advisory line exceeds the size limit at line " + std::to_string(line_number);
            return false;
        }
        line.assign(text.data() + offset, line_size);
        offset = newline == std::string::npos ? text.size() : newline + 1;
        line = trim(line);
        if (line.empty() || line.front() == '#') continue;
        if (line == "advisory") {
            if (in_advisory) {
                error = "nested advisory at line " + std::to_string(line_number);
                return false;
            }
            current = AdvisoryRecord{};
            keys.clear();
            in_advisory = true;
            continue;
        }
        if (line == "end") {
            if (!in_advisory) {
                error = "end without advisory at line " + std::to_string(line_number);
                return false;
            }
            if (current.advisory_id.empty() || current.title.empty()) {
                error = "advisory without id or title at line " + std::to_string(line_number);
                return false;
            }
            if (fixture.advisories.size() >= kMaxIntelAdvisories || !advisory_ids.insert(current.advisory_id).second) {
                error = "too many advisories or duplicate advisory id at line " + std::to_string(line_number);
                return false;
            }
            fixture.advisories.push_back(current);
            in_advisory = false;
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
        if (in_advisory) {
            const auto normalized_key = key == "advisory_id" ? "id" : key;
            static const std::set<std::string> allowed = {"id", "title", "severity", "product", "version_hint",
                "published_at", "retrieved_at", "source", "summary", "reference"};
            if (!allowed.count(normalized_key) || !keys.insert(normalized_key).second) {
                error = "unknown or duplicate advisory field at line " + std::to_string(line_number);
                return false;
            }
            assign_field(current, key, value);
        }
        else if (key == "name" || key == "retrieved_at") {
            if (!metadata_fields.insert(key).second) {
                error = "duplicate advisory metadata field at line " + std::to_string(line_number);
                return false;
            }
            if (key == "name") fixture.name = value;
            else fixture.retrieved_at = value;
        }
        else { error = "unknown advisory header at line " + std::to_string(line_number); return false; }
    }

    if (in_advisory) {
        error = "unterminated advisory record";
        return false;
    }
    if (fixture.advisories.empty()) {
        error = "fixture contains no advisories";
        return false;
    }
    return true;
}

std::string intel_fixture_summary(const IntelFixture& fixture) {
    std::ostringstream summary;
    summary << (fixture.name.empty() ? "advisory fixture" : fixture.name)
            << ": " << fixture.advisories.size() << " advisories";
    if (!fixture.retrieved_at.empty()) summary << " retrieved " << fixture.retrieved_at;
    return summary.str();
}

} // namespace spectre::core
