// SPDX-License-Identifier: MIT
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "ipc_transport.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

namespace spectre::core::ipc {
namespace {

#ifdef _WIN32
using SocketHandle = SOCKET;
constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
void close_socket(SocketHandle socket) { closesocket(socket); }
int socket_error() { return WSAGetLastError(); }
#else
using SocketHandle = int;
constexpr SocketHandle kInvalidSocket = -1;
void close_socket(SocketHandle socket) { ::close(socket); }
int socket_error() { return errno; }
#endif

std::string invoke_line_handler(const LineHandler& handler, const std::string& line) {
    if (!handler) return "ERROR no handler";
    try { return handler(line); }
    catch (...) { return "ERROR request handler failed"; }
}

class SocketRuntime {
public:
    SocketRuntime() {
#ifdef _WIN32
        WSADATA data{};
        ok_ = WSAStartup(MAKEWORD(2, 2), &data) == 0;
#endif
    }
    ~SocketRuntime() {
#ifdef _WIN32
        if (ok_) WSACleanup();
#endif
    }
    [[nodiscard]] bool ok() const { return ok_; }
private:
    bool ok_ = true;
};

SocketRuntime& runtime() {
    static SocketRuntime instance;
    return instance;
}

std::string last_error_text(const std::string& operation) {
    return operation + " failed (socket error " + std::to_string(socket_error()) + ')';
}

bool parse_ipv4(const std::string& host, sockaddr_in& address) {
    std::memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    const char* numeric = host.empty() || host == "localhost" ? "127.0.0.1" : host.c_str();
    return inet_pton(AF_INET, numeric, &address.sin_addr) == 1;
}

bool wait_readable(SocketHandle socket, unsigned timeout_ms) {
#ifdef _WIN32
    fd_set read_set;
    FD_ZERO(&read_set);
    FD_SET(socket, &read_set);
    timeval timeout{};
    timeout.tv_sec = static_cast<long>(timeout_ms / 1000);
    timeout.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
    const int result = select(static_cast<int>(socket + 1), &read_set, nullptr, nullptr, &timeout);
    return result > 0 && FD_ISSET(socket, &read_set);
#else
    pollfd descriptor{socket, POLLIN, 0};
    const int timeout = timeout_ms > static_cast<unsigned>(INT_MAX) ? INT_MAX : static_cast<int>(timeout_ms);
    int result;
    do { result = ::poll(&descriptor, 1, timeout); } while (result < 0 && errno == EINTR);
    return result > 0 && (descriptor.revents & POLLIN) != 0;
#endif
}

bool receive_line(SocketHandle socket, std::string& line, unsigned timeout_ms) {
    line.clear();
    char byte = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (line.size() < 4096) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (!wait_readable(socket, static_cast<unsigned>(remaining + 1))) return false;
#ifdef _WIN32
        const int count = recv(socket, &byte, 1, 0);
#else
        const ssize_t count = recv(socket, &byte, 1, 0);
#endif
        // End-of-stream terminates a partial line: peers are not required to
        // newline-terminate their final bytes (HTTP bodies, closed pipes).
        if (count == 0) return !line.empty();
        if (count < 0) return false;
        if (byte == '\n') return true;
        if (byte != '\r') line.push_back(byte);
    }
    return false;
}

bool send_all(SocketHandle socket, const std::string& bytes) {
    std::size_t offset = 0;
    while (offset < bytes.size()) {
#ifdef _WIN32
        const int count = send(socket, bytes.data() + offset, static_cast<int>(bytes.size() - offset), 0);
#else
#ifdef MSG_NOSIGNAL
        const ssize_t count = send(socket, bytes.data() + offset, bytes.size() - offset, MSG_NOSIGNAL);
#else
        const ssize_t count = send(socket, bytes.data() + offset, bytes.size() - offset, 0);
#endif
#endif
        if (count <= 0) return false;
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

using RequestDeadline = std::chrono::steady_clock::time_point;

bool set_nonblocking(SocketHandle socket) {
#ifdef _WIN32
    u_long enabled = 1;
    return ioctlsocket(socket, FIONBIO, &enabled) == 0;
#else
    const int flags = fcntl(socket, F_GETFL, 0);
    return flags >= 0 && fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

bool wait_ready_until(SocketHandle socket, bool writable, RequestDeadline deadline) {
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (remaining < 1) remaining = 1;
#ifdef _WIN32
        fd_set ready_set;
        FD_ZERO(&ready_set);
        FD_SET(socket, &ready_set);
        timeval timeout{};
        timeout.tv_sec = static_cast<long>(remaining / 1000);
        timeout.tv_usec = static_cast<long>((remaining % 1000) * 1000);
        const int result = writable
            ? select(0, nullptr, &ready_set, nullptr, &timeout)
            : select(0, &ready_set, nullptr, nullptr, &timeout);
        if (result > 0) return FD_ISSET(socket, &ready_set) != 0;
        if (result == 0) return false;
        if (WSAGetLastError() != WSAEINTR) return false;
#else
        pollfd descriptor{socket, static_cast<short>(writable ? POLLOUT : POLLIN), 0};
        const auto bounded = remaining > INT_MAX ? INT_MAX : static_cast<int>(remaining);
        const int result = ::poll(&descriptor, 1, bounded);
        if (result > 0) {
            const short terminal = POLLERR | POLLHUP | POLLNVAL;
            return (descriptor.revents & (descriptor.events | terminal)) != 0;
        }
        if (result == 0) return false;
        if (errno != EINTR) return false;
#endif
    }
}

bool connect_until(SocketHandle socket, const sockaddr* address, int address_size, RequestDeadline deadline) {
    if (::connect(socket, address, address_size) == 0) return true;
#ifdef _WIN32
    const int pending_error = WSAGetLastError();
    if (pending_error != WSAEWOULDBLOCK && pending_error != WSAEINPROGRESS && pending_error != WSAEINTR) return false;
    if (!wait_ready_until(socket, true, deadline)) return false;
    int socket_status = 0;
    int status_size = sizeof(socket_status);
#else
    if (errno != EINPROGRESS && errno != EALREADY && errno != EINTR) return false;
    if (!wait_ready_until(socket, true, deadline)) return false;
    int socket_status = 0;
    socklen_t status_size = sizeof(socket_status);
#endif
    return getsockopt(socket, SOL_SOCKET, SO_ERROR,
                      reinterpret_cast<char*>(&socket_status), &status_size) == 0 && socket_status == 0;
}

bool send_all_until(SocketHandle socket, const std::string& bytes, RequestDeadline deadline) {
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        if (std::chrono::steady_clock::now() >= deadline) return false;
#ifdef _WIN32
        const auto remaining = bytes.size() - offset;
        const int request_size = static_cast<int>(std::min<std::size_t>(remaining, static_cast<std::size_t>(INT_MAX)));
        const int count = send(socket, bytes.data() + offset, request_size, 0);
        if (count > 0) { offset += static_cast<std::size_t>(count); continue; }
        if (count == 0) return false;
        const int error = WSAGetLastError();
        if (error == WSAEINTR) continue;
        if (error != WSAEWOULDBLOCK) return false;
#else
#ifdef MSG_NOSIGNAL
        const ssize_t count = send(socket, bytes.data() + offset, bytes.size() - offset, MSG_NOSIGNAL);
#else
        const ssize_t count = send(socket, bytes.data() + offset, bytes.size() - offset, 0);
#endif
        if (count > 0) { offset += static_cast<std::size_t>(count); continue; }
        if (count == 0) return false;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return false;
#endif
        if (!wait_ready_until(socket, true, deadline)) return false;
    }
    return true;
}

bool receive_line_until(SocketHandle socket, std::string& line, RequestDeadline deadline) {
    line.clear();
    char byte = 0;
    while (line.size() < 4096) {
        if (!wait_ready_until(socket, false, deadline)) return false;
#ifdef _WIN32
        const int count = recv(socket, &byte, 1, 0);
        if (count == SOCKET_ERROR) {
            const int error = WSAGetLastError();
            if (error == WSAEINTR || error == WSAEWOULDBLOCK) continue;
            return false;
        }
#else
        const ssize_t count = recv(socket, &byte, 1, 0);
        if (count < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return false;
        }
#endif
        if (count == 0) return !line.empty();
        if (byte == '\n') return true;
        if (byte != '\r') line.push_back(byte);
    }
    return false;
}

bool valid_client_line(const std::string& line) {
    return !line.empty() && line.size() < 4096 &&
           line.find_first_of("\r\n\0", 0, 3) == std::string::npos;
}

} // namespace

#ifdef _WIN32
namespace {
bool current_user_sid(std::vector<unsigned char>& storage) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    storage.resize(size);
    const bool ok = size != 0 && GetTokenInformation(token, TokenUser, storage.data(), size, &size);
    CloseHandle(token);
    return ok;
}

bool secure_token_handle(HANDLE file, PSID user) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        info.nNumberOfLinks != 1) return false;
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &dacl, nullptr, &descriptor) != ERROR_SUCCESS) return false;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    bool ok = owner && EqualSid(owner, user) && dacl &&
              GetSecurityDescriptorControl(descriptor, &control, &revision) && (control & SE_DACL_PROTECTED);
    bool owner_allowed = false;
    if (ok) {
        for (DWORD index = 0; index < dacl->AceCount; ++index) {
            void* raw = nullptr;
            if (!GetAce(dacl, index, &raw)) { ok = false; break; }
            auto* header = static_cast<ACE_HEADER*>(raw);
            if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || (header->AceFlags & INHERITED_ACE)) {
                ok = false; break;
            }
            auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
            if (!EqualSid(&ace->SidStart, user)) { ok = false; break; }
            owner_allowed = true;
        }
    }
    LocalFree(descriptor);
    return ok && owner_allowed;
}
} // namespace
#endif

bool send_tcp_line(const std::string& host,
                   std::uint16_t port,
                   const std::string& line,
                   std::string& response,
                   std::string& error,
                   unsigned timeout_ms) {
    response.clear();
    error.clear();
    if (!valid_client_line(line)) {
        error = "control request must be one bounded line";
        return false;
    }
    if (!runtime().ok()) {
        error = "socket runtime initialization failed";
        return false;
    }
    sockaddr_in address{};
    if (!parse_ipv4(host, address)) {
        error = "only numeric IPv4/localhost control endpoints are supported";
        return false;
    }
    address.sin_port = htons(port);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    SocketHandle socket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (socket == kInvalidSocket) {
        error = last_error_text("socket");
        return false;
    }
    if (!set_nonblocking(socket) || !connect_until(socket, reinterpret_cast<sockaddr*>(&address),
                                                    static_cast<int>(sizeof(address)), deadline)) {
        error = "daemon control connection timed out or failed";
        close_socket(socket);
        return false;
    }
    const bool success = send_all_until(socket, line + "\n", deadline) &&
                         receive_line_until(socket, response, deadline);
    if (!success) error = "daemon control request timed out or connection closed";
    close_socket(socket);
    return success;
}

struct TcpLineServer::Impl {
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> is_running{false};
    std::atomic<bool> startup_complete{false};
    std::atomic<std::uint16_t> bound_port{0};
    std::thread worker;
    LineHandler handler;

    ~Impl() { stop(); }

    bool start(const std::string& host, std::uint16_t port, LineHandler next_handler, std::string& error) {
        if (!runtime().ok()) {
            error = "socket runtime initialization failed";
            return false;
        }
        if (is_running.load()) {
            error = "server already running";
            return false;
        }
        handler = std::move(next_handler);
        stop_requested = false;
        startup_complete = false;
        worker = std::thread([this, host, port]() { run(host, port); });
        for (int attempt = 0; attempt < 100 && !is_running.load() && !startup_complete.load(); ++attempt) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        if (!is_running.load()) {
            stop();
            error = error_text.empty() ? "server failed to start" : error_text;
            return false;
        }
        return true;
    }

    void stop() {
        stop_requested = true;
        if (worker.joinable()) worker.join();
        is_running = false;
    }

    std::string error_text;

    void run(const std::string& host, std::uint16_t port) {
        struct StartupCompletion {
            std::atomic<bool>& complete;
            ~StartupCompletion() { complete = true; }
        } startup_completion{startup_complete};
        sockaddr_in address{};
        if (!parse_ipv4(host, address)) {
            error_text = "control endpoint must be numeric IPv4 or localhost";
            return;
        }
        address.sin_port = htons(port);
        SocketHandle listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listener == kInvalidSocket) {
            error_text = last_error_text("socket");
            return;
        }
        int yes = 1;
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));
        if (::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 || ::listen(listener, 8) != 0) {
            error_text = last_error_text("bind/listen");
            close_socket(listener);
            return;
        }
        sockaddr_in bound{};
#ifdef _WIN32
        int length = sizeof(bound);
#else
        socklen_t length = sizeof(bound);
#endif
        if (getsockname(listener, reinterpret_cast<sockaddr*>(&bound), &length) == 0) bound_port = ntohs(bound.sin_port);
        is_running = true;
        while (!stop_requested.load()) {
            if (!wait_readable(listener, 100)) continue;
            sockaddr_in peer{};
#ifdef _WIN32
            int peer_length = sizeof(peer);
#else
            socklen_t peer_length = sizeof(peer);
#endif
            SocketHandle client = accept(listener, reinterpret_cast<sockaddr*>(&peer), &peer_length);
            if (client == kInvalidSocket) continue;
            // Allow a small batch of commands while bounding one peer's control
            // session so an idle or chatty client cannot monopolize the server.
            std::string line;
            const auto session_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            unsigned commands = 0;
            while (commands < 8 && std::chrono::steady_clock::now() < session_deadline &&
                   receive_line(client, line, 1000)) {
                if (stop_requested.load()) break;
                const std::string response = invoke_line_handler(handler, line);
                if (!send_all(client, response + "\n")) break;
                ++commands;
            }
            close_socket(client);
        }
        close_socket(listener);
        is_running = false;
    }
};

TcpLineServer::TcpLineServer() = default;
TcpLineServer::~TcpLineServer() { stop(); }

bool TcpLineServer::start(const std::string& host, std::uint16_t port, LineHandler handler, std::string& error) {
    stop();
    impl_.reset();
    impl_ = std::make_unique<Impl>();
    if (!impl_->start(host, port, std::move(handler), error)) {
        impl_.reset();
        return false;
    }
    return true;
}

void TcpLineServer::stop() {
    if (impl_) impl_->stop();
}

bool TcpLineServer::running() const { return impl_ && impl_->is_running.load(); }
std::uint16_t TcpLineServer::port() const { return impl_ ? impl_->bound_port.load() : 0; }


std::string generate_control_token() {
    static constexpr char hex[] = "0123456789abcdef";
    unsigned char random_bytes[20]{};
#ifdef _WIN32
    if (BCryptGenRandom(nullptr, random_bytes, sizeof(random_bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return {};
#elif defined(__linux__)
    std::size_t offset = 0;
    while (offset < sizeof(random_bytes)) {
        const auto n = ::getrandom(random_bytes + offset, sizeof(random_bytes) - offset, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return {};
        offset += static_cast<std::size_t>(n);
    }
#else
    const int random_fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (random_fd < 0) return {};
    std::size_t offset = 0;
    while (offset < sizeof(random_bytes)) {
        const auto n = ::read(random_fd, random_bytes + offset, sizeof(random_bytes) - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { ::close(random_fd); return {}; }
        offset += static_cast<std::size_t>(n);
    }
    if (::close(random_fd) != 0) return {};
#endif
    std::string token;
    token.reserve(40);
    for (const auto byte : random_bytes) {
        token.push_back(hex[byte >> 4]);
        token.push_back(hex[byte & 15]);
    }
    return token;
}

bool control_token_valid_format(const std::string& token) {
    if (token.size() != 40) return false;
    return std::all_of(token.begin(), token.end(), [](unsigned char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
}

bool control_token_equal(const std::string& expected, const std::string& presented) {
    if (expected.size() != presented.size()) return false;
    unsigned char difference = 0;
    for (std::size_t index = 0; index < expected.size(); ++index) {
        difference |= static_cast<unsigned char>(expected[index] ^ presented[index]);
    }
    return difference == 0;
}

bool write_control_token_file(const std::string& path, const std::string& token, std::string& error) {
    error.clear();
    if (!control_token_valid_format(token)) {
        error = "control token has an invalid format";
        return false;
    }
#if !defined(_WIN32)
    // Create the file with restrictive permissions from the first byte so the
    // token is never readable through a default-umask window. ofstream cannot
    // express creation mode, so use open(2) directly.
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        error = "unable to write control token file: " + path;
        return false;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() ||
        (info.st_mode & 0777) != 0600 || info.st_nlink != 1) {
        ::close(fd);
        error = "new control token file has unsafe ownership or permissions";
        return false;
    }
    const std::string contents = token + '\n';
    std::size_t offset = 0;
    while (offset < contents.size()) {
        const ssize_t written = ::write(fd, contents.data() + offset, contents.size() - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) break;
        offset += static_cast<std::size_t>(written);
    }
    const int close_result = ::close(fd);
    if (offset != contents.size() || close_result != 0) {
        error = "unable to write complete control token file: " + path;
        return false;
    }
#else
    std::vector<unsigned char> sid_buffer;
    if (!current_user_sid(sid_buffer)) { error = "unable to determine control token owner"; return false; }
    PSID user = reinterpret_cast<TOKEN_USER*>(sid_buffer.data())->User.Sid;
    const DWORD acl_size = sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(user);
    std::vector<unsigned char> acl_buffer(acl_size);
    auto* acl = reinterpret_cast<PACL>(acl_buffer.data());
    SECURITY_DESCRIPTOR descriptor{};
    if (!InitializeAcl(acl, acl_size, ACL_REVISION) || !AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, user) ||
        !InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&descriptor, user, FALSE) ||
        !SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) ||
        !SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        error = "unable to construct owner-only token permissions"; return false;
    }
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), &descriptor, FALSE};
    HANDLE file = CreateFileA(path.c_str(), GENERIC_WRITE | READ_CONTROL, 0, &attributes, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) { error = "unable to create control token file: " + path; return false; }
    const std::string contents = token + '\n';
    DWORD written = 0;
    const bool ok = secure_token_handle(file, user) &&
                    WriteFile(file, contents.data(), static_cast<DWORD>(contents.size()), &written, nullptr) &&
                    written == contents.size();
    const bool closed = CloseHandle(file) != 0;
    if (!ok || !closed) { error = "unable to write secure control token file: " + path; return false; }
#endif
    return true;
}

bool read_control_token_file(const std::string& path, std::string& token, std::string& error) {
    error.clear();
    token.clear();
    char bytes[43]{};
    std::size_t count = 0;
#ifndef _WIN32
    const int fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { error = "control token file unavailable: " + path; return false; }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() ||
        (info.st_mode & 0777) != 0600 || info.st_nlink != 1) {
        ::close(fd); error = "control token file has unsafe ownership or permissions"; return false;
    }
    while (count < sizeof(bytes)) {
        const ssize_t n = ::read(fd, bytes + count, sizeof(bytes) - count);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { ::close(fd); error = "unable to read control token file"; return false; }
        if (n == 0) break;
        count += static_cast<std::size_t>(n);
    }
    if (::close(fd) != 0) { error = "unable to close control token file"; return false; }
#else
    std::vector<unsigned char> sid_buffer;
    if (!current_user_sid(sid_buffer)) { error = "unable to determine control token owner"; return false; }
    PSID user = reinterpret_cast<TOKEN_USER*>(sid_buffer.data())->User.Sid;
    HANDLE file = CreateFileA(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) { error = "control token file unavailable: " + path; return false; }
    DWORD read_count = 0;
    const bool ok = secure_token_handle(file, user) && ReadFile(file, bytes, sizeof(bytes), &read_count, nullptr);
    const bool closed = CloseHandle(file) != 0;
    if (!ok || !closed) { error = "control token file has unsafe permissions or is unreadable"; return false; }
    count = read_count;
#endif
    if (count == 41 && bytes[40] == '\n') count = 40;
    else if (count == 42 && bytes[40] == '\r' && bytes[41] == '\n') count = 40;
    const std::string line(bytes, count);
    if (!control_token_valid_format(line)) {
        error = "control token file is malformed";
        return false;
    }
    token = line;
    return true;
}

std::string default_daemon_control_socket_path() {
#if defined(__linux__) || defined(__unix__)
    const char* runtime_dir = std::getenv("XDG_RUNTIME_DIR");
    std::string base;
    if (runtime_dir && *runtime_dir) base = runtime_dir;
    else base = "/tmp/spectre-os-runtime-" + std::to_string(static_cast<unsigned long>(geteuid()));
    return base + "/spectre-os/daemon.sock";
#else
    return {};
#endif
}

#if defined(__linux__) || defined(__unix__)
namespace {

bool make_unix_address(const std::string& path, sockaddr_un& address, std::string& error) {
    std::memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (path.empty() || path.front() != '/' || path.size() >= sizeof(address.sun_path)) {
        error = "unix control socket path must be absolute and fit the platform limit";
        return false;
    }
    std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
    return true;
}

bool remove_stale_owned_socket(const std::string& path, const sockaddr_un& address, std::string& error) {
    struct stat original {};
    if (::lstat(path.c_str(), &original) != 0) {
        if (errno == ENOENT) return true;
        error = "unable to inspect existing unix control path: " + path;
        return false;
    }
    if (!S_ISSOCK(original.st_mode) || original.st_uid != geteuid()) {
        error = "refusing to replace a non-socket or foreign-owned unix control path: " + path;
        return false;
    }

    const SocketHandle probe = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (probe == kInvalidSocket) {
        error = last_error_text("unix stale-socket probe");
        return false;
    }
    const int connect_result = ::connect(probe, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    const int connect_error = errno;
    close_socket(probe);
    if (connect_result == 0) {
        error = "unix control socket is already active: " + path;
        return false;
    }
    if (connect_error != ECONNREFUSED && connect_error != ENOENT) {
        error = "unable to verify existing unix control socket: " + path;
        return false;
    }

    struct stat current {};
    if (::lstat(path.c_str(), &current) != 0) {
        if (errno == ENOENT) return true;
        error = "unable to recheck stale unix control path: " + path;
        return false;
    }
    if (current.st_dev != original.st_dev || current.st_ino != original.st_ino ||
        !S_ISSOCK(current.st_mode) || current.st_uid != geteuid()) {
        error = "unix control path changed during stale-socket recovery: " + path;
        return false;
    }
    if (::unlink(path.c_str()) != 0) {
        error = "unable to remove stale unix control socket: " + path;
        return false;
    }
    return true;
}

void unlink_bound_socket(const std::string& path, dev_t device, ino_t inode) {
    struct stat current {};
    if (::lstat(path.c_str(), &current) == 0 && S_ISSOCK(current.st_mode) &&
        current.st_uid == geteuid() && current.st_dev == device && current.st_ino == inode) {
        (void)::unlink(path.c_str());
    }
}

bool peer_is_same_user(SocketHandle socket) {
#if defined(__linux__)
    ucred credentials{};
    socklen_t length = sizeof(credentials);
    if (getsockopt(socket, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0) return false;
    return credentials.uid == geteuid();
#else
    (void)socket;
    return true;
#endif
}

} // namespace
#endif

bool send_unix_line(const std::string& path,
                    const std::string& line,
                    std::string& response,
                    std::string& error,
                    unsigned timeout_ms) {
#if defined(__linux__) || defined(__unix__)
    response.clear();
    error.clear();
    if (!valid_client_line(line)) {
        error = "control request must be one bounded line";
        return false;
    }
    sockaddr_un address{};
    if (!make_unix_address(path, address, error)) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    SocketHandle socket = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (socket == kInvalidSocket) {
        error = last_error_text("socket");
        return false;
    }
    if (!set_nonblocking(socket) || !connect_until(socket, reinterpret_cast<sockaddr*>(&address),
                                                    static_cast<int>(sizeof(address)), deadline)) {
        error = "daemon Unix control connection timed out or failed";
        close_socket(socket);
        return false;
    }
    if (!peer_is_same_user(socket)) {
        error = "daemon control peer belongs to a different user";
        close_socket(socket);
        return false;
    }
    const bool success = send_all_until(socket, line + "\n", deadline) &&
                         receive_line_until(socket, response, deadline);
    if (!success) error = "daemon control request timed out or connection closed";
    close_socket(socket);
    return success;
#else
    (void)path;
    (void)line;
    (void)response;
    (void)timeout_ms;
    error = "unix control sockets unsupported on this build";
    return false;
#endif
}

struct UnixLineServer::Impl {
#if defined(__linux__) || defined(__unix__)
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> is_running{false};
    std::atomic<bool> startup_complete{false};
    std::thread worker;
    LineHandler handler;
    std::string bound_path;
    std::string error_text;

    ~Impl() { stop(); }

    bool start(const std::string& path, LineHandler next_handler, std::string& error) {
        if (is_running.load()) {
            error = "unix control server already running";
            return false;
        }
        handler = std::move(next_handler);
        stop_requested = false;
        startup_complete = false;
        error_text.clear();
        worker = std::thread([this, path]() { run(path); });
        for (int attempt = 0; attempt < 100 && !is_running.load() && !startup_complete.load(); ++attempt) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        if (!is_running.load()) {
            stop();
            error = error_text.empty() ? "unix control server failed to start" : error_text;
            return false;
        }
        return true;
    }

    void stop() {
        stop_requested = true;
        if (worker.joinable()) worker.join();
        is_running = false;
    }

    void run(const std::string& path) {
        struct StartupCompletion {
            std::atomic<bool>& complete;
            ~StartupCompletion() { complete = true; }
        } startup_completion{startup_complete};
        sockaddr_un address{};
        std::string address_error;
        if (!make_unix_address(path, address, address_error)) {
            error_text = address_error;
            return;
        }
        if (!remove_stale_owned_socket(path, address, error_text)) return;
        SocketHandle listener = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (listener == kInvalidSocket) {
            error_text = last_error_text("socket");
            return;
        }
        if (::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            error_text = last_error_text("unix bind/listen");
            close_socket(listener);
            return;
        }
        struct stat bound_status {};
        if (::lstat(path.c_str(), &bound_status) != 0 || !S_ISSOCK(bound_status.st_mode) ||
            bound_status.st_uid != geteuid()) {
            error_text = "unable to verify newly bound unix control socket";
            close_socket(listener);
            return;
        }
        const auto bound_device = bound_status.st_dev;
        const auto bound_inode = bound_status.st_ino;
        if (::chmod(path.c_str(), 0600) != 0 || ::listen(listener, 8) != 0) {
            error_text = last_error_text("unix socket permissions/listen");
            close_socket(listener);
            unlink_bound_socket(path, bound_device, bound_inode);
            return;
        }
        if (::lstat(path.c_str(), &bound_status) != 0 || !S_ISSOCK(bound_status.st_mode) ||
            bound_status.st_uid != geteuid() || bound_status.st_dev != bound_device ||
            bound_status.st_ino != bound_inode || (bound_status.st_mode & 0777) != 0600) {
            error_text = "new unix control socket has unsafe ownership or permissions";
            close_socket(listener);
            unlink_bound_socket(path, bound_device, bound_inode);
            return;
        }
        bound_path = path;
        is_running = true;
        while (!stop_requested.load()) {
            if (!wait_readable(listener, 100)) continue;
            SocketHandle client = accept(listener, nullptr, nullptr);
            if (client == kInvalidSocket) continue;
            if (!peer_is_same_user(client)) {
                close_socket(client);
                continue;
            }
            std::string line;
            const auto session_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            unsigned commands = 0;
            while (commands < 8 && std::chrono::steady_clock::now() < session_deadline &&
                   receive_line(client, line, 1000)) {
                if (stop_requested.load()) break;
                const std::string response = invoke_line_handler(handler, line);
                if (!send_all(client, response + "\n")) break;
                ++commands;
            }
            close_socket(client);
        }
        close_socket(listener);
        unlink_bound_socket(path, bound_device, bound_inode);
        is_running = false;
    }
#endif
};

UnixLineServer::UnixLineServer() = default;
UnixLineServer::~UnixLineServer() { stop(); }

bool UnixLineServer::start(const std::string& path, LineHandler handler, std::string& error) {
#if defined(__linux__) || defined(__unix__)
    stop();
    impl_.reset();
    impl_ = std::make_unique<Impl>();
    if (!impl_->start(path, std::move(handler), error)) {
        impl_.reset();
        return false;
    }
    return true;
#else
    (void)path;
    (void)handler;
    error = "unix control sockets unsupported on this build";
    return false;
#endif
}

void UnixLineServer::stop() {
#if defined(__linux__) || defined(__unix__)
    if (impl_) impl_->stop();
#endif
}

bool UnixLineServer::running() const {
#if defined(__linux__) || defined(__unix__)
    return impl_ && impl_->is_running.load();
#else
    return false;
#endif
}

std::string UnixLineServer::path() const {
#if defined(__linux__) || defined(__unix__)
    return impl_ ? impl_->bound_path : std::string();
#else
    return {};
#endif
}

} // namespace spectre::core::ipc
