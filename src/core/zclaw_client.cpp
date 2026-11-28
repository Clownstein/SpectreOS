// SPDX-License-Identifier: MIT
#include "zclaw_client.h"
#include "confined_file.h"
#include "private_file.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <climits>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <sstream>

#include "security_event.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace spectre::core {
namespace {

#ifdef _WIN32
using SocketHandle = SOCKET;
constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
void close_socket(SocketHandle socket) { closesocket(socket); }
#else
using SocketHandle = int;
constexpr SocketHandle kInvalidSocket = -1;
void close_socket(SocketHandle socket) { ::close(socket); }
#endif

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

bool is_loopback_host(const std::string& host) {
    return host.empty() || host == "localhost" || host == "127.0.0.1" || host == "::1" ||
           host.rfind("127.", 0) == 0;
}

std::string trim(const std::string& value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

bool wait_readable_until(SocketHandle socket, std::chrono::steady_clock::time_point deadline) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return false;
    const auto remaining = std::chrono::duration_cast<std::chrono::microseconds>(deadline - now).count();
#ifdef _WIN32
    fd_set read_set;
    FD_ZERO(&read_set);
    FD_SET(socket, &read_set);
    timeval timeout{};
    timeout.tv_sec = static_cast<long>(remaining / 1000000);
    timeout.tv_usec = static_cast<long>(remaining % 1000000);
    const int result = select(0, &read_set, nullptr, nullptr, &timeout);
    return result > 0 && FD_ISSET(socket, &read_set);
#else
    const auto timeout_ms64 = (remaining + 999) / 1000;
    const int timeout_ms = timeout_ms64 > INT_MAX ? INT_MAX : static_cast<int>(timeout_ms64);
    pollfd descriptor{socket, POLLIN, 0};
    int result;
    do { result = ::poll(&descriptor, 1, timeout_ms); } while (result < 0 && errno == EINTR);
    return result > 0 && (descriptor.revents & POLLIN) != 0;
#endif
}

bool set_nonblocking(SocketHandle socket) {
#ifdef _WIN32
    u_long enabled = 1;
    return ioctlsocket(socket, FIONBIO, &enabled) == 0;
#else
    const int flags = fcntl(socket, F_GETFL, 0);
    return flags >= 0 && fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

bool wait_writable_until(SocketHandle socket, std::chrono::steady_clock::time_point deadline) {
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const auto remaining = std::chrono::duration_cast<std::chrono::microseconds>(deadline - now).count();
#ifdef _WIN32
        fd_set write_set;
        FD_ZERO(&write_set);
        FD_SET(socket, &write_set);
        timeval timeout{};
        timeout.tv_sec = static_cast<long>(remaining / 1000000);
        timeout.tv_usec = static_cast<long>(remaining % 1000000);
        const int result = select(0, nullptr, &write_set, nullptr, &timeout);
        if (result > 0) return FD_ISSET(socket, &write_set) != 0;
        if (result == 0 || WSAGetLastError() != WSAEINTR) return false;
#else
        const auto timeout_ms64 = (remaining + 999) / 1000;
        const int timeout_ms = timeout_ms64 > INT_MAX ? INT_MAX : static_cast<int>(timeout_ms64);
        pollfd descriptor{socket, POLLOUT, 0};
        const int result = ::poll(&descriptor, 1, timeout_ms);
        if (result > 0) return (descriptor.revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL)) != 0;
        if (result == 0 || errno != EINTR) return false;
#endif
    }
}

bool connect_until(SocketHandle socket, sockaddr_in& address,
                   std::chrono::steady_clock::time_point deadline) {
    if (::connect(socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0) return true;
#ifdef _WIN32
    const int connect_error = WSAGetLastError();
    if (connect_error != WSAEWOULDBLOCK && connect_error != WSAEINPROGRESS && connect_error != WSAEINTR) return false;
    if (!wait_writable_until(socket, deadline)) return false;
    int status = 0;
    int status_size = sizeof(status);
#else
    if (errno != EINPROGRESS && errno != EALREADY && errno != EINTR) return false;
    if (!wait_writable_until(socket, deadline)) return false;
    int status = 0;
    socklen_t status_size = sizeof(status);
#endif
    return getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&status), &status_size) == 0 && status == 0;
}

bool send_all_until(SocketHandle socket, const std::string& bytes,
                    std::chrono::steady_clock::time_point deadline) {
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        if (std::chrono::steady_clock::now() >= deadline) return false;
#ifdef _WIN32
        const int request_size = static_cast<int>((std::min<std::size_t>)(bytes.size() - offset, INT_MAX));
        const int count = send(socket, bytes.data() + offset, request_size, 0);
        if (count > 0) { offset += static_cast<std::size_t>(count); continue; }
        if (count == 0) return false;
        const int send_error = WSAGetLastError();
        if (send_error == WSAEINTR) continue;
        if (send_error != WSAEWOULDBLOCK) return false;
#else
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags |= MSG_NOSIGNAL;
#endif
        const ssize_t count = send(socket, bytes.data() + offset, bytes.size() - offset, flags);
        if (count > 0) { offset += static_cast<std::size_t>(count); continue; }
        if (count == 0) return false;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return false;
#endif
        if (!wait_writable_until(socket, deadline)) return false;
    }
    return true;
}

bool receive_line_until(SocketHandle socket, std::string& line,
                        std::chrono::steady_clock::time_point deadline) {
    line.clear();
    char byte = 0;
    while (line.size() < 4096) {
        if (!wait_readable_until(socket, deadline)) return false;
#ifdef _WIN32
        const int count = recv(socket, &byte, 1, 0);
        if (count == SOCKET_ERROR) {
            const int receive_error = WSAGetLastError();
            if (receive_error == WSAEINTR || receive_error == WSAEWOULDBLOCK) continue;
            return false;
        }
#else
        const ssize_t count = recv(socket, &byte, 1, 0);
        if (count < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return false;
        }
#endif
        if (count == 0) return false;
        if (byte == '\n') return true;
        if (byte != '\r') line.push_back(byte);
    }
    return false;
}

void drain_response(SocketHandle socket, std::chrono::steady_clock::time_point deadline) {
    std::array<char, 512> buffer{};
    std::size_t drained = 0;
    while (drained < 4096 && wait_readable_until(socket, deadline)) {
#ifdef _WIN32
        const int count = recv(socket, buffer.data(), static_cast<int>((std::min)(buffer.size(), 4096 - drained)), 0);
        if (count == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) continue;
#else
        const auto count = recv(socket, buffer.data(), (std::min)(buffer.size(), 4096 - drained), 0);
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
#endif
        if (count <= 0) return;
        drained += static_cast<std::size_t>(count);
    }
}

} // namespace

std::string default_zclaw_config_path() {
    return "zclaw.conf";
}

bool load_zclaw_client_config(const std::string& path, ZclawClientConfig& config, std::string& error) {
    config = ZclawClientConfig{};
    error.clear();
    std::error_code filesystem_error;
    const auto config_size = std::filesystem::file_size(path, filesystem_error);
    if (filesystem_error || config_size > 16 * 1024) {
        error = "zclaw config is unavailable or exceeds 16 KiB";
        return false;
    }
    if (!prepare_private_file(std::filesystem::path(path), error)) {
        error = "zclaw config has unsafe storage permissions: " + error;
        return false;
    }
    std::string contents, digest;
    std::uint64_t observed_size = 0;
    const std::filesystem::path config_path(path);
    if (!read_confined_bundle_file(config_path.parent_path(), config_path.filename().string(),
                                   16U * 1024U, &contents, observed_size, digest, error)) {
        error = "zclaw config could not be read safely: " + error;
        config = ZclawClientConfig{};
        return false;
    }
    std::istringstream input(contents);
    std::string line;
    while (std::getline(input, line)) {
        const auto trimmed = trim(line);
        if (trimmed.empty() || trimmed.front() == '#') continue;
        const auto equals = trimmed.find('=');
        if (equals == std::string::npos) {
            error = "malformed zclaw config line (expected key=value)";
            config = ZclawClientConfig{};
            return false;
        }
        const std::string key = trim(trimmed.substr(0, equals));
        const std::string value = trim(trimmed.substr(equals + 1));
        // Reject embedded control characters: values are interpolated into
        // HTTP headers, so a stray carriage return inside a secret must not
        // become header-splitting material.
        if (std::any_of(value.begin(), value.end(), [](unsigned char ch) { return ch < 0x20 || ch == 0x7f; })) {
            error = "zclaw config values may not contain control characters";
            config = ZclawClientConfig{};
            return false;
        }
        if (key == "enabled") {
            config.enabled = value == "true" || value == "1" || value == "yes";
        }
        else if (key == "host") {
            config.host = value.empty() ? "127.0.0.1" : value;
        }
        else if (key == "port") {
            try {
                std::size_t parsed = 0;
                const long port = std::stol(value, &parsed);
                if (parsed != value.size() || port <= 0 || port > 65535) {
                    error = "zclaw config port out of range";
                    config = ZclawClientConfig{};
                    return false;
                }
                config.port = static_cast<std::uint16_t>(port);
            }
            catch (...) {
                error = "zclaw config port is not numeric";
                config = ZclawClientConfig{};
                return false;
            }
        }
        else if (key == "secret") {
            config.secret = value;
        }
    }
    if (config.enabled && config.secret.empty()) {
        error = "zclaw integration enabled but no webhook secret configured";
        config.enabled = false;
        return false;
    }
    return true;
}

std::string build_zclaw_webhook_body(const std::string& content) {
    return std::string{"{\"type\":\"message\",\"content\":\""} + json_escape(content) + "\"}";
}

bool send_zclaw_webhook_message(const ZclawClientConfig& config,
                                const std::string& content,
                                unsigned timeout_ms,
                                std::string& status_line,
                                std::string& error) {
    status_line.clear();
    error.clear();
    if (!config.enabled) {
        error = "zclaw integration is disabled";
        return false;
    }
    if (!is_loopback_host(config.host)) {
        error = "zclaw webhook host must be loopback";
        return false;
    }
    if (content.empty() || content.size() > 1024) {
        error = "zclaw notification content must be 1-1024 characters";
        return false;
    }
    if (config.port == 0 || config.secret.empty() || config.secret.size() > 4096 ||
        std::any_of(config.secret.begin(), config.secret.end(), [](unsigned char ch) {
            return ch < 0x20 || ch == 0x7f;
        })) {
        error = "zclaw webhook secret or port is invalid";
        return false;
    }
    static SocketRuntime runtime;
    if (!runtime.ok()) {
        error = "socket runtime unavailable";
        return false;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    const char* numeric = config.host == "localhost" ? "127.0.0.1" : config.host.c_str();
    if (inet_pton(AF_INET, numeric, &address.sin_addr) != 1) {
        error = "zclaw host is not a numeric IPv4 loopback address";
        return false;
    }
    address.sin_port = htons(config.port);

    const auto request_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    SocketHandle socket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (socket == kInvalidSocket) {
        error = "zclaw socket creation failed";
        return false;
    }
    if (!set_nonblocking(socket) || !connect_until(socket, address, request_deadline)) {
        close_socket(socket);
        error = "zclaw gateway connection timed out or failed on 127.0.0.1:" + std::to_string(config.port);
        return false;
    }

    const std::string body = build_zclaw_webhook_body(content);
    std::ostringstream request;
    request << "POST /webhook HTTP/1.1\r\n"
            << "Host: 127.0.0.1:" << config.port << "\r\n"
            << "Content-Type: application/json\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "X-Webhook-Secret: " << config.secret << "\r\n"
            << "Connection: close\r\n"
            << "\r\n"
            << body;
    if (!send_all_until(socket, request.str(), request_deadline)) {
        close_socket(socket);
        error = "zclaw webhook request send failed";
        return false;
    }
    std::string line;
    if (!receive_line_until(socket, line, request_deadline)) {
        close_socket(socket);
        error = "zclaw gateway did not return an HTTP status line";
        return false;
    }
    // Consume a small bounded response tail. It shares the original request
    // deadline, so a local peer cannot extend the operation by holding open
    // the connection after sending a status line.
    drain_response(socket, (std::min)(request_deadline,
        std::chrono::steady_clock::now() + std::chrono::milliseconds(200)));
    close_socket(socket);
    if (line.rfind("HTTP/1.1 ", 0) != 0 && line.rfind("HTTP/1.0 ", 0) != 0) {
        error = "zclaw gateway returned a non-HTTP response";
        return false;
    }
    status_line = line;
    if (line.size() < 12 || line[8] != ' ' || !std::isdigit(static_cast<unsigned char>(line[9])) ||
        !std::isdigit(static_cast<unsigned char>(line[10])) || !std::isdigit(static_cast<unsigned char>(line[11]))) {
        error = "zclaw gateway returned a malformed HTTP status line";
        return false;
    }
    const int status_code = (line[9] - '0') * 100 + (line[10] - '0') * 10 + (line[11] - '0');
    if (status_code < 200 || status_code >= 300) {
        error = "zclaw gateway rejected the webhook with HTTP " + std::to_string(status_code);
        return false;
    }
    return true;
}

} // namespace spectre::core
