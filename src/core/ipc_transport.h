// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace spectre::core::ipc {

using LineHandler = std::function<std::string(const std::string&)>;

bool send_tcp_line(const std::string& host,
                   std::uint16_t port,
                   const std::string& line,
                   std::string& response,
                   std::string& error,
                   unsigned timeout_ms = 1500);

class TcpLineServer {
public:
    TcpLineServer();
    ~TcpLineServer();
    TcpLineServer(const TcpLineServer&) = delete;
    TcpLineServer& operator=(const TcpLineServer&) = delete;

    bool start(const std::string& host, std::uint16_t port, LineHandler handler, std::string& error);
    void stop();
    [[nodiscard]] bool running() const;
    [[nodiscard]] std::uint16_t port() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Control-plane token authentication. The daemon writes a random token
// with owner-only permissions into the user data directory; clients must
// prefix every control line with "AUTH <token> ". This closes the gap on
// transports (such as TCP loopback) where peer credentials are unavailable
// and adds defense in depth on authenticated Unix sockets.
std::string generate_control_token();
bool write_control_token_file(const std::string& path, const std::string& token, std::string& error);
bool read_control_token_file(const std::string& path, std::string& token, std::string& error);
bool control_token_valid_format(const std::string& token);
bool control_token_equal(const std::string& expected, const std::string& presented);

std::string default_daemon_control_socket_path();
bool send_unix_line(const std::string& path,
                    const std::string& line,
                    std::string& response,
                    std::string& error,
                    unsigned timeout_ms = 1500);

class UnixLineServer {
public:
    UnixLineServer();
    ~UnixLineServer();
    UnixLineServer(const UnixLineServer&) = delete;
    UnixLineServer& operator=(const UnixLineServer&) = delete;

    bool start(const std::string& path, LineHandler handler, std::string& error);
    void stop();
    [[nodiscard]] bool running() const;
    [[nodiscard]] std::string path() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace spectre::core::ipc
