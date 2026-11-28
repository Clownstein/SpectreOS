// SPDX-License-Identifier: MIT
#pragma once
#include "event_bus.h"
#include "firmware_analysis.h"
#include "investigation_database.h"
#include "worker.h"

namespace spectre::core {
struct FirmwareAcquisitionResult {
    EvidenceItemRecord evidence;
    FirmwareAnalysis analysis;
};

// Copies an operator-selected file, analyzes the retained bytes, and commits
// its evidence record and event together. No executable content is run.
bool acquire_firmware_evidence(InvestigationDatabase& database, EventBus& events,
                               const std::string& input_path, const std::string& export_root,
                               const CancellationToken* cancellation,
                               FirmwareAcquisitionResult& result, std::string& error,
                               const std::string& case_id = "default");
}
