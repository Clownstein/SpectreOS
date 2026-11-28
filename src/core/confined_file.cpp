// SPDX-License-Identifier: MIT
#include "confined_file.h"
#include "sha256.h"
#include "worker.h"
#include <array>
#include <algorithm>
#include <vector>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace spectre::core {
namespace {
bool portable_component(const std::string& component) {
    if (component.empty() || component == "." || component == ".." || component.back() == '.') return false;
    auto stem = component.substr(0, component.find('.'));
    std::transform(stem.begin(), stem.end(), stem.begin(), [](unsigned char ch) {
        return ch >= 'a' && ch <= 'z' ? static_cast<char>(ch - 'a' + 'A') : static_cast<char>(ch);
    });
    if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL") return false;
    if (stem.size() == 4 && (stem.compare(0, 3, "COM") == 0 || stem.compare(0, 3, "LPT") == 0) &&
        stem[3] >= '1' && stem[3] <= '9') return false;
    return true;
}
}
bool is_safe_bundle_path(const std::string& relative) {
    if (relative.empty() || relative.size() > 1024 || relative.front() == '/' || relative.back() == '/') return false;
    std::string component;
    for (const unsigned char ch : relative) {
        if (ch == '/') {
            if (!portable_component(component)) return false;
            component.clear();
        } else {
            if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-')) return false;
            component.push_back(static_cast<char>(ch));
        }
    }
    return portable_component(component);
}

bool read_confined_bundle_file(const std::filesystem::path& root, const std::string& relative,
                               std::uint64_t max_bytes, std::string* contents,
                               std::uint64_t& size, std::string& digest, std::string& error,
                               const CancellationToken* cancellation, const ConfinedFileSink& sink) {
    size = 0; digest.clear(); error.clear();
    if (cancellation && cancellation->cancelled()) { error = "bundle verification cancelled"; return false; }
    if (contents) contents->clear();
    if (!is_safe_bundle_path(relative)) { error = "bundle path is outside the permitted relative namespace"; return false; }
    std::vector<std::string> components;
    for (const auto& component : std::filesystem::path(relative)) components.push_back(component.string());
    if (components.empty()) { error = "empty bundle path"; return false; }
#ifdef _WIN32
    struct Handles {
        std::vector<HANDLE> values;
        ~Handles() { for (auto handle : values) CloseHandle(handle); }
    } handles;
    auto open_checked = [&](const std::filesystem::path& path, bool directory) -> HANDLE {
        const DWORD access = directory ? FILE_READ_ATTRIBUTES : GENERIC_READ | FILE_READ_ATTRIBUTES;
        const DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : FILE_FLAG_SEQUENTIAL_SCAN);
        HANDLE handle = CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, flags, nullptr);
        if (handle == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
        BY_HANDLE_FILE_INFORMATION info{};
        if (GetFileType(handle) != FILE_TYPE_DISK || !GetFileInformationByHandle(handle, &info) ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            (!!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != directory) || (!directory && info.nNumberOfLinks != 1)) {
            CloseHandle(handle); return INVALID_HANDLE_VALUE;
        }
        handles.values.push_back(handle);
        return handle;
    };
    // Hold each ancestor without delete sharing. Besides rejecting junctions,
    // this prevents an ancestor from being swapped while child paths open.
    std::error_code path_error;
    const auto absolute = std::filesystem::absolute(root, path_error).lexically_normal();
    if (path_error || absolute.root_path().empty()) { error = "bundle directory path is invalid"; return false; }
    handles.values.reserve(absolute.native().size() + components.size() + 1);
    auto current = absolute.root_path();
    if (open_checked(current, true) == INVALID_HANDLE_VALUE) { error = "bundle root is unavailable or a link"; return false; }
    for (const auto& component : absolute.relative_path()) {
        current /= component;
        if (open_checked(current, true) == INVALID_HANDLE_VALUE) { error = "bundle directory is unavailable or a link"; return false; }
    }
    HANDLE file = INVALID_HANDLE_VALUE;
    for (std::size_t i = 0; i < components.size(); ++i) {
        current /= components[i];
        file = open_checked(current, i + 1 != components.size());
        if (file == INVALID_HANDLE_VALUE) { error = "bundle file is unavailable, linked, or not regular"; return false; }
    }
    Sha256 hash;
    std::array<std::uint8_t, 16384> buffer{};
    for (;;) {
        if (cancellation && cancellation->cancelled()) { error = "bundle verification cancelled"; return false; }
        DWORD count = 0;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &count, nullptr)) { error = "unable to read bundle file"; return false; }
        if (!count) break;
        if (size > max_bytes || count > max_bytes - size) { error = "bundle file exceeds allowed size"; return false; }
        size += count;
        hash.update(buffer.data(), count);
        if (sink && !sink(buffer.data(), count, error)) {
            if (error.empty()) error = "confined file sink rejected input";
            return false;
        }
        if (contents) contents->append(reinterpret_cast<const char*>(buffer.data()), count);
    }
#else
    struct Descriptors {
        std::vector<int> values;
        ~Descriptors() { for (int fd : values) ::close(fd); }
    } descriptors;
    std::error_code path_error;
    const auto absolute = std::filesystem::absolute(root, path_error).lexically_normal();
    if (path_error || absolute.root_path().empty()) { error = "bundle directory path is invalid"; return false; }
    descriptors.values.reserve(absolute.native().size() + components.size() + 1);
    int directory = ::open(absolute.root_path().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0) { error = "bundle directory is unavailable or a link"; return false; }
    descriptors.values.push_back(directory);
    // Resolve the root one component at a time. O_NOFOLLOW on open(root)
    // protects only the final component and would otherwise allow a symlink
    // in an ancestor to redirect the supposedly confined root.
    for (const auto& component : absolute.relative_path()) {
        if (component.empty() || component == ".") continue;
        const int next = ::openat(directory, component.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) { error = "bundle root contains an unavailable or linked ancestor"; return false; }
        struct stat info{};
        if (::fstat(next, &info) != 0 || !S_ISDIR(info.st_mode)) {
            ::close(next);
            error = "bundle root ancestor is not a directory";
            return false;
        }
        descriptors.values.push_back(next);
        directory = next;
    }
    int file = -1;
    for (std::size_t i = 0; i < components.size(); ++i) {
        const bool last = i + 1 == components.size();
        file = ::openat(directory, components[i].c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (last ? 0 : O_DIRECTORY));
        if (file < 0) { error = "bundle file is unavailable or a link"; return false; }
        descriptors.values.push_back(file);
        struct stat info{};
        if (::fstat(file, &info) != 0 || (last ? (!S_ISREG(info.st_mode) || info.st_nlink != 1) : !S_ISDIR(info.st_mode))) {
            error = "bundle file is linked or not regular"; return false;
        }
        if (!last) directory = file;
    }
    Sha256 hash;
    std::array<std::uint8_t, 16384> buffer{};
    for (;;) {
        if (cancellation && cancellation->cancelled()) { error = "bundle verification cancelled"; return false; }
        const auto count = ::read(file, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { error = "unable to read bundle file"; return false; }
        if (!count) break;
        const auto amount = static_cast<std::uint64_t>(count);
        if (size > max_bytes || amount > max_bytes - size) { error = "bundle file exceeds allowed size"; return false; }
        size += amount;
        hash.update(buffer.data(), static_cast<std::size_t>(count));
        if (sink && !sink(buffer.data(), static_cast<std::size_t>(count), error)) {
            if (error.empty()) error = "confined file sink rejected input";
            return false;
        }
        if (contents) contents->append(reinterpret_cast<const char*>(buffer.data()), static_cast<std::size_t>(count));
    }
#endif
    const auto bytes = hash.final();
    digest = hex_encode(bytes.data(), bytes.size());
    return true;
}
} // namespace spectre::core
