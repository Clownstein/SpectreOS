/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "investigation_database.h"

#include <string>
#include <vector>
#include <functional>

namespace spectre::core {
class CancellationToken;
constexpr std::size_t kMaxLabPlaybookBytes = 256 * 1024;
constexpr std::size_t kMaxLabSteps = 256;

struct LabStep {
    std::string id;
    std::string title;
    std::string check;
    std::string hint;
};

struct LabPlaybook {
    std::string playbook_id;
    std::string name;
    std::string description;
    std::vector<LabStep> steps;
};

struct LabStepResult {
    std::string id;
    std::string title;
    bool passed{false};
    std::string message;
};

struct LabRunResult {
    PlaybookRunRecord run;
    std::vector<LabStepResult> steps;
    SecurityEvent event;
};

bool parse_lab_playbook(const std::string& text, LabPlaybook& playbook, std::string& error);
bool run_lab_playbook(const LabPlaybook& playbook,
                      InvestigationDatabase& database,
                      LabRunResult& result,
                      std::string& error,
                      const std::string& source = "lab-playbook",
                      const std::string& content_sha256 = {},
                      const CancellationToken* cancellation = nullptr,
                      const std::function<void(const std::string&)>& progress = {});

} // namespace spectre::core
