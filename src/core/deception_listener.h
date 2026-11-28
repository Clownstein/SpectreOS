// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace spectre::core {

// The handler receives the peer address and a protocol/method classification.
// Request targets, headers, and payload bytes are never retained.
using DeceptionConnectionHandler = std::function<void(const std::string& peer, const std::string& probe_metadata)>;

// Defensive decoy listener. It never executes input; it records the peer
// and metadata-only classification, then answers with a protocol-appropriate fixed
// response (HTTP requests receive a static HTTP response; anything else receives
// the SSH-style banner) and closes the connection.
std::string classify_probe_metadata(const std::string& bytes);
std::string deception_http_response(bool head_request = false);
class DeceptionListener {
public:
    DeceptionListener();
    ~DeceptionListener();
    DeceptionListener(const DeceptionListener&) = delete;
    DeceptionListener& operator=(const DeceptionListener&) = delete;

    bool start(const std::string& host,
               std::uint16_t port,
               DeceptionConnectionHandler handler,
               std::string& error);
    void stop();
    [[nodiscard]] bool running() const;
    [[nodiscard]] std::uint16_t port() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace spectre::core
