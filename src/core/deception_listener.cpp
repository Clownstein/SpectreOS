// SPDX-License-Identifier: MIT
#include "deception_listener.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <cerrno>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <arpa/inet.h>
#endif

#include <atomic>
#include <algorithm>
#include <chrono>
#include <climits>
#include <cstring>
#include <thread>

namespace spectre::core {

std::string classify_probe_metadata(const std::string& bytes) {
    if (bytes.empty()) return {};
    if (bytes.rfind("SSH-", 0) == 0) return "protocol=ssh";
    for (const char* method : {"GET", "POST", "HEAD", "PUT", "OPTIONS", "DELETE", "PATCH", "CONNECT", "TRACE"}) {
        if (bytes.rfind(std::string(method) + ' ', 0) == 0) return std::string("protocol=http method=") + method;
    }
    if (bytes.rfind("HTTP/", 0) == 0) return "protocol=http response";
    return "protocol=unclassified";
}

std::string deception_http_response(bool head_request) {
    static constexpr char kBody[] =
        "<html><title>Router Login</title><body><form method=post>User <input name=u> Pass <input type=password name=p></form></body>";
    return "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " +
           std::to_string(sizeof(kBody) - 1) + "\r\nConnection: close\r\n\r\n" + (head_request ? "" : kBody);
}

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

bool send_all(SocketHandle socket, const std::string& bytes) {
    std::size_t sent = 0;
    while (sent < bytes.size()) {
        const auto remaining = bytes.size() - sent;
#ifdef _WIN32
        const int count = ::send(socket, bytes.data() + sent,
                                 static_cast<int>(std::min<std::size_t>(remaining, INT_MAX)), 0);
        if (count == SOCKET_ERROR) return false;
#else
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags |= MSG_NOSIGNAL;
#endif
        const auto count = ::send(socket, bytes.data() + sent, remaining, flags);
        if (count < 0) {
            if (errno == EINTR) continue;
            return false;
        }
#endif
        if (count <= 0) return false;
        sent += static_cast<std::size_t>(count);
    }
    return true;
}

bool socket_runtime_ok() {
#ifdef _WIN32
    static const bool ok = [] {
        WSADATA data{};
        return WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ok;
#else
    return true;
#endif
}

bool wait_readable(SocketHandle socket, unsigned timeout_ms) {
#ifdef _WIN32
    fd_set read_set;
    FD_ZERO(&read_set);
    FD_SET(socket, &read_set);
    timeval timeout{};
    timeout.tv_sec = static_cast<long>(timeout_ms / 1000);
    timeout.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
    return select(static_cast<int>(socket + 1), &read_set, nullptr, nullptr, &timeout) > 0;
#else
    pollfd descriptor{socket, POLLIN, 0};
    const int timeout = timeout_ms > static_cast<unsigned>(INT_MAX) ? INT_MAX : static_cast<int>(timeout_ms);
    int result;
    do { result = ::poll(&descriptor, 1, timeout); } while (result < 0 && errno == EINTR);
    return result > 0 && (descriptor.revents & POLLIN) != 0;
#endif
}

bool parse_ipv4(const std::string& host, sockaddr_in& address) {
    std::memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    const char* numeric = host.empty() || host == "localhost" ? "127.0.0.1" : host.c_str();
    return inet_pton(AF_INET, numeric, &address.sin_addr) == 1;
}

} // namespace

struct DeceptionListener::Impl {
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> is_running{false};
    std::atomic<bool> startup_complete{false};
    std::atomic<std::uint16_t> bound_port{0};
    std::thread worker;
    DeceptionConnectionHandler handler;
    std::string error_text;

    ~Impl() { stop(); }

    bool start(const std::string& host, std::uint16_t port, DeceptionConnectionHandler next_handler, std::string& error) {
        if (!socket_runtime_ok()) {
            error = "socket runtime initialization failed";
            return false;
        }
        if (is_running.load()) {
            error = "deception listener already running";
            return false;
        }
        handler = std::move(next_handler);
        stop_requested = false;
        startup_complete = false;
        error_text.clear();
        worker = std::thread([this, host, port]() { run(host, port); });
        for (int attempt = 0; attempt < 100 && !is_running.load() && !startup_complete.load(); ++attempt) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        if (!is_running.load()) {
            stop();
            error = error_text.empty() ? "deception listener failed to start" : error_text;
            return false;
        }
        return true;
    }

    void stop() {
        stop_requested = true;
        if (worker.joinable()) worker.join();
        is_running = false;
    }

    void run(const std::string& host, std::uint16_t port) {
        struct StartupCompletion {
            std::atomic<bool>& complete;
            ~StartupCompletion() { complete = true; }
        } startup_completion{startup_complete};
        sockaddr_in address{};
        if (!parse_ipv4(host, address)) {
            error_text = "deception listener bind address must be numeric IPv4";
            return;
        }
        address.sin_port = htons(port);
        SocketHandle listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listener == kInvalidSocket) {
            error_text = "deception socket creation failed";
            return;
        }
        int yes = 1;
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));
        if (::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 || ::listen(listener, 8) != 0) {
            error_text = "deception listener bind/listen failed";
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
            char ip[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
            std::string probe_bytes;
            if (wait_readable(client, 150)) {
                char buffer[256];
                const auto count = recv(client, buffer, sizeof(buffer), 0);
                if (count > 0) probe_bytes.assign(buffer, buffer + count);
            }
            const auto peer_text = std::string(ip) + ':' + std::to_string(ntohs(peer.sin_port));
            const auto metadata = classify_probe_metadata(probe_bytes);
            if (handler) {
                try { handler(peer_text, metadata); }
                catch (...) {
                    // A telemetry callback must not terminate the listener's
                    // worker thread or prevent the fixed decoy response.
                }
            }
            // Answer in the protocol the probe appears to speak; responses are
            // fixed strings and never reflect attacker-controlled content.
            if (metadata.rfind("protocol=http method=", 0) == 0) {
                (void)send_all(client, deception_http_response(probe_bytes.rfind("HEAD ", 0) == 0));
            }
            else {
                (void)send_all(client, "SSH-2.0-SPECTRE-Decoy\r\n");
            }
            close_socket(client);
        }
        close_socket(listener);
        is_running = false;
    }
};

DeceptionListener::DeceptionListener() = default;
DeceptionListener::~DeceptionListener() { stop(); }

bool DeceptionListener::start(const std::string& host,
                              std::uint16_t port,
                              DeceptionConnectionHandler handler,
                              std::string& error) {
    stop();
    impl_.reset();
    impl_ = std::make_unique<Impl>();
    if (!impl_->start(host, port, std::move(handler), error)) {
        impl_.reset();
        return false;
    }
    return true;
}

void DeceptionListener::stop() { if (impl_) impl_->stop(); }
bool DeceptionListener::running() const { return impl_ && impl_->is_running.load(); }
std::uint16_t DeceptionListener::port() const { return impl_ ? impl_->bound_port.load() : 0; }

} // namespace spectre::core
