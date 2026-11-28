/*
 * SPDX-License-Identifier: MIT
 */
#include "gps_nmea.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <sstream>
#include <utility>

#if defined(__linux__)
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace platform::gps {
namespace {

constexpr std::size_t kMaxNmeaSentenceBytes = 256;
constexpr std::size_t kMaxNmeaFields = 32;
constexpr int kMaxNmeaLinesPerRead = 64;
constexpr int kMaxNmeaReadTimeoutMs = 10000;

bool split_bounded(const std::string& value, char delimiter, std::vector<std::string>& fields) {
    fields.clear();
    std::size_t start = 0;
    for (std::size_t index = 0; index <= value.size(); ++index) {
        if (index != value.size() && value[index] != delimiter) continue;
        if (fields.size() >= kMaxNmeaFields) return false;
        fields.emplace_back(value.substr(start, index - start));
        start = index + 1;
    }
    return true;
}

bool checksum_valid(const std::string& sentence) {
    if (sentence.size() < 5 || sentence.size() > kMaxNmeaSentenceBytes || sentence.front() != '$') return false;
    const auto star = sentence.find('*');
    if (star == std::string::npos || star + 3 != sentence.size()) return false;
    unsigned int checksum = 0;
    for (std::size_t index = 1; index < star; ++index) checksum ^= static_cast<unsigned char>(sentence[index]);
    const auto hex_digit = [](char ch) -> int {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        return -1;
    };
    const int high = hex_digit(sentence[star + 1]);
    const int low = hex_digit(sentence[star + 2]);
    return high >= 0 && low >= 0 && checksum == static_cast<unsigned int>((high << 4) | low);
}

bool parse_coordinate(const std::string& value, char hemisphere, int degree_digits, double& output) {
    const auto decimal = value.find('.');
    const auto integer_size = decimal == std::string::npos ? value.size() : decimal;
    if (integer_size != static_cast<std::size_t>(degree_digits + 2) || value.size() > static_cast<std::size_t>(degree_digits + 9)) return false;
    if (decimal != std::string::npos && (decimal + 1 == value.size() || value.find('.', decimal + 1) != std::string::npos)) return false;
    for (std::size_t index = 0; index < value.size(); ++index) {
        if (index == decimal) continue;
        if (!std::isdigit(static_cast<unsigned char>(value[index]))) return false;
    }
    const bool latitude = degree_digits == 2;
    if ((latitude && hemisphere != 'N' && hemisphere != 'S') ||
        (!latitude && hemisphere != 'E' && hemisphere != 'W')) return false;
    char* end = nullptr;
    const double raw = std::strtod(value.c_str(), &end);
    if (!end || *end != '\0' || !std::isfinite(raw) || raw < 0.0) return false;
    const int degrees = static_cast<int>(raw / 100.0);
    const double minutes = raw - static_cast<double>(degrees * 100);
    const int max_degrees = latitude ? 90 : 180;
    if (degrees > max_degrees || minutes < 0.0 || minutes >= 60.0 ||
        (degrees == max_degrees && minutes != 0.0)) return false;
    output = static_cast<double>(degrees) + minutes / 60.0;
    if (hemisphere == 'S' || hemisphere == 'W') output = -output;
    return true;
}

bool parse_decimal(const std::string& value, double& result) {
    if (value.empty() || value.size() > 16) return false;
    std::size_t index = value.front() == '+' || value.front() == '-' ? 1 : 0;
    bool has_digit = false;
    bool has_decimal_point = false;
    for (; index < value.size(); ++index) {
        const auto ch = static_cast<unsigned char>(value[index]);
        if (std::isdigit(ch)) {
            has_digit = true;
            continue;
        }
        if (value[index] == '.' && !has_decimal_point) {
            has_decimal_point = true;
            continue;
        }
        return false;
    }
    if (!has_digit) return false;
    char* end = nullptr;
    const double parsed = std::strtod(value.c_str(), &end);
    if (!end || end != value.c_str() + value.size() || !std::isfinite(parsed)) return false;
    result = parsed;
    return true;
}

bool parse_integer(const std::string& value, int& result) {
    if (value.empty() || value.size() > 3) return false;
    int parsed = 0;
    const auto conversion = std::from_chars(value.data(), value.data() + value.size(), parsed, 10);
    if (conversion.ec != std::errc{} || conversion.ptr != value.data() + value.size()) return false;
    result = parsed;
    return true;
}

bool valid_utc_time(const std::string& value) {
    if (value.size() < 6 || value.size() > 13) return false;
    for (std::size_t index = 0; index < 6; ++index) {
        if (!std::isdigit(static_cast<unsigned char>(value[index]))) return false;
    }
    const int hour = (value[0] - '0') * 10 + (value[1] - '0');
    const int minute = (value[2] - '0') * 10 + (value[3] - '0');
    const int second = (value[4] - '0') * 10 + (value[5] - '0');
    if (hour > 23 || minute > 59 || second > 60) return false;
    if (value.size() == 6) return true;
    if (value[6] != '.' || value.size() == 7) return false;
    for (std::size_t index = 7; index < value.size(); ++index) {
        if (!std::isdigit(static_cast<unsigned char>(value[index]))) return false;
    }
    return true;
}

#if defined(__linux__)
bool configure_serial(int fd, termios& original) {
    if (tcgetattr(fd, &original) != 0) return false;
    termios settings = original;
    settings.c_iflag &= ~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    settings.c_oflag &= ~OPOST;
    settings.c_lflag &= ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    settings.c_cflag &= ~(CSIZE | PARENB);
    settings.c_cflag |= CS8 | CREAD | CLOCAL;
    settings.c_cc[VMIN] = 0;
    settings.c_cc[VTIME] = 0;
    cfsetispeed(&settings, B115200);
    cfsetospeed(&settings, B115200);
    return tcsetattr(fd, TCSANOW, &settings) == 0;
}
#endif

} // namespace

bool parse_nmea_sentence(const std::string& sentence, GpsFix& fix, std::string& error) {
    error.clear();
    if (sentence.size() > kMaxNmeaSentenceBytes ||
        std::any_of(sentence.begin(), sentence.end(), [](unsigned char ch) { return ch < 0x20 || ch == 0x7f; })) {
        error = "NMEA sentence exceeds the size limit or contains control bytes";
        return false;
    }
    if (!checksum_valid(sentence)) {
        error = "invalid NMEA checksum or framing";
        return false;
    }

    const auto star = sentence.find('*');
    const auto body = sentence.substr(1, star - 1);
    std::vector<std::string> fields;
    if (!split_bounded(body, ',', fields)) {
        error = "NMEA sentence has too many fields";
        return false;
    }
    if (fields.size() < 2 || fields[0].size() < 3) {
        error = "missing NMEA sentence fields";
        return false;
    }
    const std::string type = fields[0].substr(fields[0].size() - 3);
    GpsFix updated = fix;

    if (type == "GGA") {
        int quality = 0;
        int satellites = 0;
        if (fields.size() < 10 || !parse_integer(fields[6], quality) || quality < 0 || quality > 8 ||
            !parse_integer(fields[7], satellites) || satellites < 0 || satellites > 99 ||
            (!fields[1].empty() && !valid_utc_time(fields[1]))) {
            error = "short or malformed GGA sentence";
            return false;
        }
        if (!fields[1].empty()) {
            updated.utc_time = fields[1];
            updated.has_time = true;
        }
        updated.fix_quality = quality;
        updated.satellites = satellites;
        double latitude = 0.0;
        double longitude = 0.0;
        const bool any_position_field = !fields[2].empty() || !fields[3].empty() || !fields[4].empty() || !fields[5].empty();
        const bool position = !fields[2].empty() && !fields[3].empty() && !fields[4].empty() && !fields[5].empty() &&
                              parse_coordinate(fields[2], fields[3].empty() ? '\0' : fields[3][0], 2, latitude) &&
                              parse_coordinate(fields[4], fields[5].empty() ? '\0' : fields[5][0], 3, longitude);
        if ((any_position_field && !position) || (quality > 0 && !position)) {
            error = "invalid GGA coordinates";
            return false;
        }
        updated.has_position = position;
        if (position) {
            updated.latitude_degrees = latitude;
            updated.longitude_degrees = longitude;
        }
        updated.has_altitude = false;
        if (!fields[9].empty()) {
            if (!parse_decimal(fields[9], updated.altitude_meters) || std::abs(updated.altitude_meters) > 100000.0) {
                error = "invalid GGA altitude";
                return false;
            }
            updated.has_altitude = true;
        }
        updated.position_valid = updated.fix_quality > 0 && updated.has_position;
        fix = std::move(updated);
        return true;
    }

    if (type == "RMC") {
        if (fields.size() < 10 || (fields[2] != "A" && fields[2] != "V") ||
            (!fields[1].empty() && !valid_utc_time(fields[1]))) {
            error = "short or malformed RMC sentence";
            return false;
        }
        if (!fields[1].empty()) {
            updated.utc_time = fields[1];
            updated.has_time = true;
        }
        double latitude = 0.0;
        double longitude = 0.0;
        const bool any_position_field = !fields[3].empty() || !fields[4].empty() || !fields[5].empty() || !fields[6].empty();
        const bool position = !fields[3].empty() && !fields[4].empty() && !fields[5].empty() && !fields[6].empty() &&
                              parse_coordinate(fields[3], fields[4].empty() ? '\0' : fields[4][0], 2, latitude) &&
                              parse_coordinate(fields[5], fields[6].empty() ? '\0' : fields[6][0], 3, longitude);
        if ((any_position_field && !position) || (fields[2] == "A" && !position)) {
            error = "invalid RMC coordinates";
            return false;
        }
        updated.has_position = position;
        if (position) {
            updated.latitude_degrees = latitude;
            updated.longitude_degrees = longitude;
        }
        updated.has_speed = false;
        if (!fields[7].empty()) {
            if (!parse_decimal(fields[7], updated.speed_knots) || updated.speed_knots < 0.0 || updated.speed_knots > 2000.0) {
                error = "invalid RMC speed";
                return false;
            }
            updated.has_speed = true;
        }
        updated.position_valid = fields[2] == "A" && updated.has_position;
        fix = std::move(updated);
        return true;
    }

    error = "unsupported NMEA sentence type";
    return false;
}

std::string summarize_gps_fix(const GpsFix& fix) {
    if (!fix.position_valid) return "no valid GPS fix";
    std::ostringstream out;
    out.precision(6);
    out.setf(std::ios::fixed);
    out << fix.latitude_degrees << ',' << fix.longitude_degrees;
    if (fix.has_altitude) out << ' ' << fix.altitude_meters << "m";
    if (fix.satellites) out << ' ' << fix.satellites << "sat";
    return out.str();
}

bool read_gps_nmea_sentences(const std::string& serial_path,
                             int max_lines,
                             int timeout_ms,
                             std::vector<std::string>& lines,
                             std::string& error) {
    lines.clear();
    error.clear();
    if (serial_path.empty() || serial_path.size() > 4096 || max_lines < 1 ||
        max_lines > kMaxNmeaLinesPerRead || timeout_ms < 1 || timeout_ms > kMaxNmeaReadTimeoutMs) {
        error = "invalid GPS serial path or bounded read limits";
        return false;
    }
#if defined(__linux__)
    int fd = open(serial_path.c_str(), O_RDONLY | O_NOCTTY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        error = "open " + serial_path + " failed: " + std::strerror(errno);
        return false;
    }

    struct SerialHandle {
        int fd{-1};
        termios original{};
        bool configured{false};
        bool restore(std::string& failure) {
            if (!configured) return true;
            configured = false;
            if (tcsetattr(fd, TCSANOW, &original) == 0) return true;
            failure = "restore GPS serial settings failed: " + std::string(std::strerror(errno));
            return false;
        }
        ~SerialHandle() {
            if (configured) (void)tcsetattr(fd, TCSANOW, &original);
            if (fd >= 0) close(fd);
        }
    } serial{fd};

    struct stat info{};
    if (fstat(fd, &info) != 0 || !S_ISCHR(info.st_mode)) {
        error = "GPS serial path is not a character device";
        return false;
    }

    if (!configure_serial(fd, serial.original)) {
        error = "configure GPS serial failed: " + std::string(std::strerror(errno));
        return false;
    }
    serial.configured = true;

    std::string pending;
    bool discarding_sentence = false;
    bool overlong_sentence = false;
    try {
        lines.reserve(static_cast<std::size_t>(max_lines));
        pending.reserve(kMaxNmeaSentenceBytes);
    }
    catch (...) {
        error = "unable to allocate bounded GPS read buffers";
        return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (error.empty() && static_cast<int>(lines.size()) < max_lines && std::chrono::steady_clock::now() < deadline) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        pollfd descriptor{fd, POLLIN, 0};
        const int ready = poll(&descriptor, 1, static_cast<int>(remaining > 0 ? remaining : 1));
        if (ready < 0) {
            if (errno == EINTR) continue;
            error = "poll GPS serial failed: " + std::string(std::strerror(errno));
            break;
        }
        if (ready == 0) break;
        if ((descriptor.revents & POLLIN) == 0) {
            error = "GPS serial device became unavailable";
            break;
        }
        char buffer[128];
        const auto count = read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            error = "read GPS serial failed: " + std::string(std::strerror(errno));
            break;
        }
        if (count == 0) {
            error = "GPS serial device closed";
            break;
        }
        for (ssize_t index = 0; index < count; ++index) {
            const char ch = buffer[index];
            if (ch == '\r') continue;
            if (ch != '\n') {
                if (discarding_sentence) continue;
                if (pending.empty() && ch != '$') continue;
                if (static_cast<unsigned char>(ch) < 0x20 || static_cast<unsigned char>(ch) > 0x7e) {
                    pending.clear();
                    discarding_sentence = true;
                    continue;
                }
                if (pending.size() >= kMaxNmeaSentenceBytes) {
                    pending.clear();
                    discarding_sentence = true;
                    overlong_sentence = true;
                    continue;
                }
                try {
                    pending.push_back(ch);
                }
                catch (...) {
                    error = "unable to allocate bounded GPS sentence buffer";
                    lines.clear();
                    break;
                }
                continue;
            }
            if (!discarding_sentence && !pending.empty() && pending.front() == '$') {
                try {
                    lines.push_back(pending);
                }
                catch (...) {
                    error = "unable to allocate bounded GPS sentence list";
                    lines.clear();
                    break;
                }
            }
            pending.clear();
            discarding_sentence = false;
            if (static_cast<int>(lines.size()) >= max_lines) break;
        }
    }

    if (!serial.restore(error)) {
        lines.clear();
        return false;
    }
    serial.fd = -1;
    if (close(fd) != 0) {
        error = "close GPS serial failed: " + std::string(std::strerror(errno));
        lines.clear();
        return false;
    }
    if (!error.empty()) {
        lines.clear();
        return false;
    }
    if (!lines.empty()) return true;
    if (error.empty()) error = overlong_sentence ? "NMEA sentence exceeds the size limit" : "no complete NMEA sentences received";
    return false;
#else
    (void)serial_path;
    error = "GPS UART backend unsupported on this build";
    return false;
#endif
}

} // namespace platform::gps
