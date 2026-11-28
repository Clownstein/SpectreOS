/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace spectre::core {

struct RadarHost {
    std::string ip;
    std::string mac;
    std::string hostname;
    std::string vendor;
    std::string first_seen;
    std::string last_seen;
};

struct RadarFixture {
    std::string name;
    std::string captured_at;
    std::vector<RadarHost> hosts;
};

// Line-oriented fixture format: comments begin with '#'; key=value lines define
// fixture metadata or fields in the current host record. A line containing only
// 'host' starts a record and 'end' closes it. This intentionally avoids adding
// a JSON dependency to the first offline RADAR prototype.
bool parse_radar_fixture(const std::string& text, RadarFixture& fixture, std::string& error);
std::string radar_fixture_summary(const RadarFixture& fixture);

} // namespace spectre::core
