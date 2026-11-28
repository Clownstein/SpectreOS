// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <string>

namespace spectre::core {

// Client configuration for the preinstalled CardputerZero ZClaw/ZeroClaw
// assistant. The secret is read from the user's own config file at runtime
// and is never logged, persisted to the investigation database, or copied.
struct ZclawClientConfig {
    bool enabled = false;
    std::string host = "127.0.0.1";
    std::uint16_t port = 42617;
    std::string secret;
};

std::string default_zclaw_config_path();

// Parses a simple key=value config (enabled/host/port/secret). Unknown keys
// are ignored; malformed files produce an error and a disabled config.
bool load_zclaw_client_config(const std::string& path, ZclawClientConfig& config, std::string& error);

// Builds the documented ZeroClaw fallback webhook payload:
//   {"type":"message","content":"..."}
std::string build_zclaw_webhook_body(const std::string& content);

// Posts one message to the loopback ZeroClaw fallback webhook. Loopback
// hosts are enforced; any non-loopback host is rejected before connecting.
// status_line receives the first HTTP response line on success.
bool send_zclaw_webhook_message(const ZclawClientConfig& config,
                                const std::string& content,
                                unsigned timeout_ms,
                                std::string& status_line,
                                std::string& error);

} // namespace spectre::core
