/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <string>
#include <vector>

namespace platform::gps {

struct GpsFix {
    bool position_valid{false};
    bool has_time{false};
    bool has_position{false};
    bool has_altitude{false};
    bool has_speed{false};
    int fix_quality{0};
    int satellites{0};
    double latitude_degrees{0.0};
    double longitude_degrees{0.0};
    double altitude_meters{0.0};
    double speed_knots{0.0};
    std::string utc_time;
};

bool parse_nmea_sentence(const std::string& sentence, GpsFix& fix, std::string& error);
std::string summarize_gps_fix(const GpsFix& fix);
bool read_gps_nmea_sentences(const std::string& serial_path,
                             int max_lines,
                             int timeout_ms,
                             std::vector<std::string>& lines,
                             std::string& error);

} // namespace platform::gps
