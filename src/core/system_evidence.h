// SPDX-License-Identifier: MIT
#pragma once

#include <string>

namespace spectre::core {

// Collect a bounded, read-only volatile system report. Linux device builds use
// procfs/sysfs when present; desktop builds label missing hardware telemetry.
std::string collect_system_evidence_text();

} // namespace spectre::core
