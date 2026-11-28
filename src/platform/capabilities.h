/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <string>
#include <vector>

namespace platform {

enum class CapabilityState {
    Missing,
    Unknown,
    Simulated,
    Available,
};

struct Capability {
    std::string id;
    std::string label;
    CapabilityState state{CapabilityState::Unknown};
    std::string detail;
};

const char* capability_state_name(CapabilityState state);
std::vector<Capability> probe_capabilities();

} // namespace platform
