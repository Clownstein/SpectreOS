/*
 * SPDX-FileCopyrightText: 2026 M5Stack Technology CO LTD
 *
 * SPDX-License-Identifier: MIT
 */

#include "application_config.h"

#include "confined_file.h"
#include "private_file.h"
#include "security_event.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <sstream>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace app {
namespace {

constexpr std::uint64_t kMaxConfigBytes = 64U * 1024U;
constexpr std::size_t kMaxConfigLineBytes = 4096;
constexpr std::size_t kMaxConfigLines = 256;

bool read_existing_config(const std::filesystem::path& path, std::string& contents,
                          bool& present, std::string& error) {
    contents.clear();
    present = false;
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (ec == std::errc::no_such_file_or_directory ||
        (!ec && status.type() == std::filesystem::file_type::not_found)) return true;
    if (ec) { error = "could not inspect file"; return false; }
    present = true;
    std::uint64_t size = 0;
    std::string digest;
    if (!spectre::core::read_confined_bundle_file(path.parent_path(), path.filename().string(),
            kMaxConfigBytes, &contents, size, digest, error)) return false;
    return true;
}

bool replace_config_atomically(const std::filesystem::path& path, const std::string& contents,
                               std::string& error) {
    const auto parent = path.parent_path();
    if (parent.empty()) { error = "config path must have a parent directory"; return false; }
    std::error_code ec;
    auto parent_status = std::filesystem::symlink_status(parent, ec);
    const bool parent_missing = ec == std::errc::no_such_file_or_directory ||
        (!ec && parent_status.type() == std::filesystem::file_type::not_found);
    if (ec && ec != std::errc::no_such_file_or_directory) {
        error = "could not inspect config directory";
        return false;
    }
    if (parent_missing) {
        std::filesystem::create_directories(parent.parent_path(), ec);
        if (ec || !spectre::core::create_private_directory(parent, error)) {
            if (error.empty()) error = "could not create private config directory";
            return false;
        }
    } else if (!spectre::core::secure_private_directory(parent, error)) {
        error = "config directory is unsafe: " + error;
        return false;
    }

    auto temporary = path;
    temporary += "." + spectre::core::make_event_id("config-tmp");
    struct TemporaryCleanup {
        std::filesystem::path path;
        bool keep{false};
        ~TemporaryCleanup() {
            if (!keep) { std::error_code ignored; std::filesystem::remove(path, ignored); }
        }
    } cleanup{temporary};
    spectre::core::PrivateFileWriter writer;
    if (!writer.create(temporary, error)) return false;
    if (!writer.write(contents.data(), contents.size(), error)) return false;
    if (!writer.close(error)) return false;

#ifdef _WIN32
    if (!MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        error = "could not atomically replace config file";
        return false;
    }
#else
    if (::rename(temporary.c_str(), path.c_str()) != 0) {
        const int saved_errno = errno;
        error = "could not atomically replace config file (error " + std::to_string(saved_errno) + ')';
        return false;
    }
    const int dirfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd >= 0) { (void)::fsync(dirfd); (void)::close(dirfd); }
#endif
    cleanup.keep = true;
    return true;
}

std::string trim(std::string value) {
    const auto is_not_space = [](unsigned char character) {
        return !std::isspace(character);
    };

    value.erase(value.begin(), std::find_if(value.begin(), value.end(), is_not_space));
    value.erase(std::find_if(value.rbegin(), value.rend(), is_not_space).base(), value.end());
    return value;
}

std::string lowercase(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char character) {
        return static_cast<char>(std::tolower(character));
    });
    return value;
}

bool parse_bool(const std::string& value, bool& result) {
    const auto normalized = lowercase(trim(value));
    if (normalized == "yes" || normalized == "true" || normalized == "1") {
        result = true;
        return true;
    }
    if (normalized == "no" || normalized == "false" || normalized == "0") {
        result = false;
        return true;
    }
    return false;
}

bool is_section(const std::string& line, const std::string& expected) {
    const auto normalized = trim(line);
    return normalized.size() >= 2 && normalized.front() == '[' && normalized.back() == ']' &&
           lowercase(trim(normalized.substr(1, normalized.size() - 2))) == expected;
}

bool is_key(const std::string& line, const std::string& expected) {
    const auto separator = line.find('=');
    return separator != std::string::npos &&
           lowercase(trim(line.substr(0, separator))) == expected;
}

} // namespace

bool load_application_config(const std::string& path,
                             ApplicationConfig& config,
                             std::string& error) {
    error.clear();
    std::string contents;
    bool present = false;
    if (!read_existing_config(std::filesystem::path(path), contents, present, error)) return false;
    if (!present) { error = "config file does not exist"; return false; }

    std::string section;
    std::string line;
    std::istringstream input(contents);
    std::size_t line_number = 0;
    while (std::getline(input, line)) {
        ++line_number;
        if (line_number > kMaxConfigLines || line.size() > kMaxConfigLineBytes) {
            error = "config exceeds line or line-count limits";
            return false;
        }
        line = trim(line);
        if (line.empty() || line.front() == '#' || line.front() == ';') {
            continue;
        }

        if (line.front() == '[' && line.back() == ']') {
            section = lowercase(trim(line.substr(1, line.size() - 2)));
            continue;
        }

        const auto separator = line.find('=');
        if (separator == std::string::npos) {
            continue;
        }

        const auto key = lowercase(trim(line.substr(0, separator)));
        if (section == "application" && key == "dark_mode") {
            if (!parse_bool(line.substr(separator + 1), config.dark_mode)) {
                error = "invalid dark_mode value at line " + std::to_string(line_number);
                return false;
            }
        }
    }

    return true;
}

bool save_application_config(const std::string& path,
                             const ApplicationConfig& config,
                             std::string& error) {
    error.clear();

    const std::filesystem::path config_path(path);
    std::string existing_contents;
    bool present = false;
    if (!read_existing_config(config_path, existing_contents, present, error)) return false;
    std::vector<std::string> lines;
    std::istringstream input(existing_contents);
    std::string line;
    while (std::getline(input, line)) {
        if (lines.size() >= kMaxConfigLines || line.size() > kMaxConfigLineBytes) {
            error = "config exceeds line or line-count limits";
            return false;
        }
        lines.push_back(line);
    }

    std::vector<std::string> updated;
    bool in_application_section = false;
    bool found_application_section = false;
    bool wrote_dark_mode = false;
    const std::string dark_mode_line = config.dark_mode ? "dark_mode=yes" : "dark_mode=no";

    for (const auto& current_line : lines) {
        const auto normalized = trim(current_line);
        const bool section_header = normalized.size() >= 2 && normalized.front() == '[' &&
                                    normalized.back() == ']';
        if (section_header) {
            if (in_application_section && !wrote_dark_mode) {
                updated.push_back(dark_mode_line);
                wrote_dark_mode = true;
            }
            in_application_section = is_section(current_line, "application");
            found_application_section = found_application_section || in_application_section;
        }

        if (in_application_section && is_key(current_line, "dark_mode")) {
            if (!wrote_dark_mode) {
                updated.push_back(dark_mode_line);
                wrote_dark_mode = true;
            }
            continue;
        }
        updated.push_back(current_line);
    }

    if (!wrote_dark_mode) {
        if (!updated.empty() && !updated.back().empty()) {
            updated.emplace_back();
        }
        if (!found_application_section) {
            updated.emplace_back("[application]");
        }
        updated.push_back(dark_mode_line);
    }

    std::ostringstream output;
    for (const auto& updated_line : updated) {
        output << updated_line << '\n';
    }
    const auto updated_contents = output.str();
    if (updated_contents.size() > kMaxConfigBytes || updated.size() > kMaxConfigLines) {
        error = "updated config exceeds storage limits";
        return false;
    }
    (void)present;
    return replace_config_atomically(config_path, updated_contents, error);
}

} // namespace app
