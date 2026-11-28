/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "investigation_database.h"

#include <string>
#include <vector>

namespace spectre::core {

struct IntelFixture {
    std::string name;
    std::string retrieved_at;
    std::vector<AdvisoryRecord> advisories;
};

constexpr std::size_t kMaxIntelImportBytes = 4 * 1024 * 1024;
constexpr std::size_t kMaxIntelAdvisories = 4096;

// Line-oriented offline advisory fixture format. Fixture identifiers in the
// bundled corpus are synthetic examples and must not be presented as real CVEs.
bool parse_intel_fixture(const std::string& text, IntelFixture& fixture, std::string& error);
std::string intel_fixture_summary(const IntelFixture& fixture);

} // namespace spectre::core
