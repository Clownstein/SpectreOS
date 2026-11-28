// SPDX-License-Identifier: MIT
#pragma once

#include <cstddef>
#include <filesystem>
#include <string>

namespace spectre::core {

// Creates a new directory that only the current user can access. Existing
// paths (including links) are rejected.
bool create_private_directory(const std::filesystem::path& path, std::string& error);
// Secures an existing, current-user-owned directory in place. Links and paths
// owned by another principal are rejected.
bool secure_private_directory(const std::filesystem::path& path, std::string& error);
// Creates or validates a private regular file for a database or other API
// which must open the path itself (for example SQLite).
bool prepare_private_file(const std::filesystem::path& path, std::string& error);

// Creates a new owner-only file without following links or replacing an
// existing path, and writes through the verified file handle.
class PrivateFileWriter {
public:
    PrivateFileWriter() = default;
    ~PrivateFileWriter();
    PrivateFileWriter(const PrivateFileWriter&) = delete;
    PrivateFileWriter& operator=(const PrivateFileWriter&) = delete;

    bool create(const std::filesystem::path& path, std::string& error);
    bool write(const void* data, std::size_t size, std::string& error);
    bool close(std::string& error);

private:
#ifdef _WIN32
    void* handle_{nullptr};
#else
    int fd_{-1};
#endif
};

} // namespace spectre::core
