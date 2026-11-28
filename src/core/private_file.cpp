// SPDX-License-Identifier: MIT
#include "private_file.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <vector>

namespace spectre::core {

#ifdef _WIN32
namespace {

bool current_user_sid(std::vector<unsigned char>& storage) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD required = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &required);
    storage.resize(required);
    const bool ok = required != 0 && GetTokenInformation(token, TokenUser, storage.data(), required, &required);
    CloseHandle(token);
    return ok;
}

bool build_owner_only_security(std::vector<unsigned char>& sid_storage,
                               std::vector<unsigned char>& acl_storage,
                               SECURITY_DESCRIPTOR& descriptor, bool inherit = false) {
    if (!current_user_sid(sid_storage)) return false;
    PSID user = reinterpret_cast<TOKEN_USER*>(sid_storage.data())->User.Sid;
    const DWORD acl_size = sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(user);
    acl_storage.resize(acl_size);
    auto* acl = reinterpret_cast<PACL>(acl_storage.data());
    return InitializeAcl(acl, acl_size, ACL_REVISION) &&
           AddAccessAllowedAceEx(acl, ACL_REVISION,
                                 inherit ? OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE : 0,
                                 GENERIC_ALL, user) &&
           InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) &&
           SetSecurityDescriptorOwner(&descriptor, user, FALSE) &&
           SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) &&
           SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED);
}

bool handle_is_owner_only(HANDLE handle, PSID expected_user, bool directory) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(handle) != FILE_TYPE_DISK || !GetFileInformationByHandle(handle, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        (!!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != directory) ||
        (!directory && info.nNumberOfLinks != 1)) return false;

    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &dacl, nullptr, &descriptor) != ERROR_SUCCESS) return false;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    bool ok = owner && EqualSid(owner, expected_user) && dacl &&
              GetSecurityDescriptorControl(descriptor, &control, &revision) &&
              (control & SE_DACL_PROTECTED);
    bool owner_allowed = false;
    if (ok) {
        for (DWORD index = 0; index < dacl->AceCount; ++index) {
            void* raw = nullptr;
            if (!GetAce(dacl, index, &raw)) { ok = false; break; }
            auto* header = static_cast<ACE_HEADER*>(raw);
            if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || (header->AceFlags & INHERITED_ACE)) {
                ok = false;
                break;
            }
            auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
            if (!EqualSid(&ace->SidStart, expected_user)) { ok = false; break; }
            owner_allowed = true;
        }
    }
    LocalFree(descriptor);
    return ok && owner_allowed;
}

bool handle_owned_by_user(HANDLE handle, PSID expected_user, bool directory) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(handle) != FILE_TYPE_DISK || !GetFileInformationByHandle(handle, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        (!!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != directory) ||
        (!directory && info.nNumberOfLinks != 1)) return false;
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                        &owner, nullptr, nullptr, nullptr, &descriptor) != ERROR_SUCCESS) return false;
    const bool ok = owner && EqualSid(owner, expected_user);
    LocalFree(descriptor);
    return ok;
}

} // namespace
#endif

bool create_private_directory(const std::filesystem::path& path, std::string& error) {
    error.clear();
    if (path.empty()) { error = "private directory path is empty"; return false; }
#ifdef _WIN32
    std::vector<unsigned char> sid_storage, acl_storage;
    SECURITY_DESCRIPTOR descriptor{};
    if (!build_owner_only_security(sid_storage, acl_storage, descriptor, true)) {
        error = "unable to construct owner-only directory permissions";
        return false;
    }
    auto* user = reinterpret_cast<TOKEN_USER*>(sid_storage.data())->User.Sid;
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), &descriptor, FALSE};
    if (!CreateDirectoryW(path.c_str(), &attributes)) {
        error = "unable to exclusively create private directory: " + path.string();
        return false;
    }
    HANDLE directory = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_READ,
                                   nullptr, OPEN_EXISTING,
                                   FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (directory == INVALID_HANDLE_VALUE) {
        error = "unable to verify private directory: " + path.string();
        return false;
    }
    const bool safe = handle_is_owner_only(directory, user, true);
    CloseHandle(directory);
    if (!safe) { error = "private directory has unsafe ownership or permissions: " + path.string(); return false; }
#else
    if (::mkdir(path.c_str(), 0700) != 0) {
        error = "unable to exclusively create private directory: " + path.string();
        return false;
    }
    const int directory = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0) { error = "unable to verify private directory: " + path.string(); return false; }
    struct stat info{};
    const bool safe = ::fstat(directory, &info) == 0 && S_ISDIR(info.st_mode) &&
                      info.st_uid == geteuid() && ::fchmod(directory, 0700) == 0;
    const int close_result = ::close(directory);
    if (!safe || close_result != 0) { error = "private directory has unsafe ownership or permissions: " + path.string(); return false; }
#endif
    return true;
}

bool secure_private_directory(const std::filesystem::path& path, std::string& error) {
    error.clear();
    if (path.empty()) { error = "private directory path is empty"; return false; }
#ifdef _WIN32
    std::vector<unsigned char> sid_storage, acl_storage;
    SECURITY_DESCRIPTOR descriptor{};
    if (!build_owner_only_security(sid_storage, acl_storage, descriptor, true)) {
        error = "unable to construct owner-only directory permissions";
        return false;
    }
    auto* user = reinterpret_cast<TOKEN_USER*>(sid_storage.data())->User.Sid;
    HANDLE directory = CreateFileW(path.c_str(), READ_CONTROL | WRITE_DAC,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING,
                                   FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (directory == INVALID_HANDLE_VALUE || !handle_owned_by_user(directory, user, true)) {
        if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
        error = "private directory has unsafe ownership or type: " + path.string();
        return false;
    }
    auto* acl = reinterpret_cast<PACL>(acl_storage.data());
    const DWORD status = SetSecurityInfo(directory, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    const bool safe = status == ERROR_SUCCESS && handle_is_owner_only(directory, user, true);
    CloseHandle(directory);
    if (!safe) { error = "unable to secure private directory permissions: " + path.string(); return false; }
#else
    const int directory = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0) { error = "unable to open private directory: " + path.string(); return false; }
    struct stat info{};
    const bool safe = ::fstat(directory, &info) == 0 && S_ISDIR(info.st_mode) &&
                      info.st_uid == geteuid() && ::fchmod(directory, 0700) == 0;
    const int close_result = ::close(directory);
    if (!safe || close_result != 0) { error = "private directory has unsafe ownership or type: " + path.string(); return false; }
#endif
    return true;
}

bool prepare_private_file(const std::filesystem::path& path, std::string& error) {
    error.clear();
#ifdef _WIN32
    std::vector<unsigned char> sid_storage, acl_storage;
    SECURITY_DESCRIPTOR descriptor{};
    if (!build_owner_only_security(sid_storage, acl_storage, descriptor)) {
        error = "unable to construct owner-only file permissions";
        return false;
    }
    auto* user = reinterpret_cast<TOKEN_USER*>(sid_storage.data())->User.Sid;
    HANDLE file = CreateFileW(path.c_str(), READ_CONTROL | WRITE_DAC,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND) {
        PrivateFileWriter writer;
        return writer.create(path, error) && writer.close(error);
    }
    if (file == INVALID_HANDLE_VALUE || !handle_owned_by_user(file, user, false)) {
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        error = "database file has unsafe ownership, permissions, or type: " + path.string();
        return false;
    }
    auto* acl = reinterpret_cast<PACL>(acl_storage.data());
    const DWORD status = SetSecurityInfo(file, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    const bool safe = status == ERROR_SUCCESS && handle_is_owner_only(file, user, false);
    CloseHandle(file);
    if (!safe) { error = "unable to secure database file permissions: " + path.string(); return false; }
#else
    int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0 && errno == ENOENT) {
        fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
        if (fd < 0 && errno == EEXIST) fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    }
    if (fd < 0) { error = "unable to open or create private database file: " + path.string(); return false; }
    struct stat info{};
    const bool safe = ::fstat(fd, &info) == 0 && S_ISREG(info.st_mode) &&
                      info.st_uid == geteuid() && info.st_nlink == 1 && ::fchmod(fd, 0600) == 0;
    const int close_result = ::close(fd);
    if (!safe || close_result != 0) { error = "database file has unsafe ownership or type: " + path.string(); return false; }
#endif
    return true;
}

PrivateFileWriter::~PrivateFileWriter() {
#ifdef _WIN32
    if (handle_) CloseHandle(static_cast<HANDLE>(handle_));
#else
    if (fd_ >= 0) ::close(fd_);
#endif
}

bool PrivateFileWriter::create(const std::filesystem::path& path, std::string& error) {
    error.clear();
#ifdef _WIN32
    if (handle_) { error = "private file writer is already open"; return false; }
    std::vector<unsigned char> sid_storage, acl_storage;
    SECURITY_DESCRIPTOR descriptor{};
    if (!build_owner_only_security(sid_storage, acl_storage, descriptor)) {
        error = "unable to construct owner-only file permissions";
        return false;
    }
    auto* user = reinterpret_cast<TOKEN_USER*>(sid_storage.data())->User.Sid;
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), &descriptor, FALSE};
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE | READ_CONTROL, 0, &attributes, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) { error = "unable to exclusively create private file: " + path.string(); return false; }
    if (!handle_is_owner_only(file, user, false)) {
        CloseHandle(file);
        error = "private file has unsafe ownership or permissions: " + path.string();
        return false;
    }
    handle_ = file;
#else
    if (fd_ >= 0) { error = "private file writer is already open"; return false; }
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { error = "unable to exclusively create private file: " + path.string(); return false; }
    struct stat info{};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() || info.st_nlink != 1 ||
        ::fchmod(fd, 0600) != 0) {
        ::close(fd);
        error = "private file has unsafe ownership or permissions: " + path.string();
        return false;
    }
    fd_ = fd;
#endif
    return true;
}

bool PrivateFileWriter::write(const void* data, std::size_t size, std::string& error) {
    error.clear();
    if (!data && size != 0) { error = "private file write has a null buffer"; return false; }
#ifdef _WIN32
    if (!handle_) { error = "private file writer is not open"; return false; }
    const auto* bytes = static_cast<const unsigned char*>(data);
    while (size != 0) {
        const DWORD chunk = static_cast<DWORD>(size > MAXDWORD ? MAXDWORD : size);
        DWORD written = 0;
        if (!WriteFile(static_cast<HANDLE>(handle_), bytes, chunk, &written, nullptr) || written == 0) {
            error = "unable to write private file";
            return false;
        }
        bytes += written;
        size -= written;
    }
#else
    if (fd_ < 0) { error = "private file writer is not open"; return false; }
    const auto* bytes = static_cast<const unsigned char*>(data);
    while (size != 0) {
        const auto written = ::write(fd_, bytes, size);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) { error = "unable to write private file"; return false; }
        bytes += written;
        size -= static_cast<std::size_t>(written);
    }
#endif
    return true;
}

bool PrivateFileWriter::close(std::string& error) {
    error.clear();
#ifdef _WIN32
    if (!handle_) return true;
    HANDLE file = static_cast<HANDLE>(handle_);
    if (!CloseHandle(file)) { error = "unable to close private file"; return false; }
    handle_ = nullptr;
#else
    if (fd_ < 0) return true;
    const int fd = fd_;
    fd_ = -1;
    if (::close(fd) != 0) { error = "unable to close private file"; return false; }
#endif
    return true;
}

} // namespace spectre::core
