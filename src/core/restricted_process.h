// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace spectre::core {

struct RestrictedProcessRequest {
    std::string executable;
    std::vector<std::string> arguments;
    std::string working_directory;
    std::uint32_t timeout_ms{3000};
    std::size_t max_output_bytes{16384};
    bool disable_network{true};
    std::uint64_t memory_limit_bytes{256ULL * 1024ULL * 1024ULL};
    // Optional exact-content input verification. When both values are set,
    // the sandbox child reads this absolute host path once, verifies the
    // bytes against the hex SHA-256, copies those exact bytes into the
    // private jail filesystem, and rewrites matching arguments to that copy.
    // This closes the rehash-to-exec swap race for approved module scripts.
    std::string verified_input_path;
    std::string verified_input_sha256;
    std::size_t verified_input_max_bytes{256U * 1024U};
};

struct RestrictedProcessResult {
    bool started{false};
    bool timed_out{false};
    bool network_isolated{false};
    bool filesystem_isolated{false};
    int exit_code{-1};
    std::string standard_output;
    std::string standard_error;
    std::string error;
};

// Executes the request under a Linux user/mount/network namespace jail:
// read-only filesystem binds, no host network when requested, resource
// limits, scrubbed environment, and process-group timeout enforcement.
// Every isolation boundary fails closed; on non-Linux platforms execution
// is always refused.
RestrictedProcessResult run_restricted_process(const RestrictedProcessRequest& request);

} // namespace spectre::core
