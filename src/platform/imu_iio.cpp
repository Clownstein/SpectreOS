/*
 * SPDX-License-Identifier: MIT
 */
#include "imu_iio.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <fstream>
#include <sstream>

#ifndef APP_IIO_DEVICES_ROOT
#define APP_IIO_DEVICES_ROOT "/sys/bus/iio/devices"
#endif

namespace platform::imu {
namespace {

constexpr std::size_t kMaxIioEntries = 256;
constexpr std::size_t kMaxIioNameBytes = 128;

bool read_text(const std::filesystem::path& path, std::string& value, bool& truncated) {
    std::ifstream input(path);
    if (!input) return false;
    std::array<char, kMaxIioNameBytes + 1> buffer{};
    input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    if (input.bad()) return false;
    if (input.fail() && !input.eof()) {
        truncated = true;
        return false;
    }
    value.assign(buffer.data());
    std::replace_if(value.begin(), value.end(), [](unsigned char ch) {
        return ch < 32 || ch == 127;
    }, '?');
    return true;
}

bool read_double(const std::filesystem::path& path, double& value) {
    std::ifstream input(path);
    return bool(input >> value);
}

std::string lowercase(std::string value) {
    for (auto& ch : value) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    return value;
}

bool read_channel(const std::filesystem::path& device,
                  const char* prefix,
                  char axis,
                  double& value) {
    if (device.empty()) return false;
    double raw = 0.0;
    double scale = 1.0;
    const std::string base = std::string(prefix) + "_" + axis;
    if (!read_double(device / (base + "_raw"), raw)) return false;
    read_double(device / (std::string(prefix) + "_scale"), scale);
    value = raw * scale;
    return true;
}

bool read_triplet(const std::filesystem::path& device,
                  const char* prefix,
                  double& x,
                  double& y,
                  double& z) {
    return read_channel(device, prefix, 'x', x) &&
           read_channel(device, prefix, 'y', y) &&
           read_channel(device, prefix, 'z', z);
}

} // namespace

ImuDeviceDiscovery discover_imu_iio(const std::filesystem::path& iio_root) {
    ImuDeviceDiscovery discovery;
    std::error_code ec;
    if (!std::filesystem::exists(iio_root, ec)) {
        if (ec) discovery.error = "unable to inspect IIO directory";
        return discovery;
    }
    std::filesystem::directory_iterator iterator(iio_root, ec), end;
    if (ec) {
        discovery.error = "unable to enumerate IIO directory";
        return discovery;
    }
    std::size_t entries = 0;
    while (!ec && iterator != end) {
        if (++entries > kMaxIioEntries) {
            discovery.truncated = true;
            break;
        }
        const auto entry_path = iterator->path();
        if (!iterator->is_directory(ec)) {
            if (ec) break;
            iterator.increment(ec);
            continue;
        }
        std::string name;
        if (!read_text(entry_path / "name", name, discovery.truncated)) {
            iterator.increment(ec);
            continue;
        }
        name = lowercase(name);
        const auto path = entry_path.string();
        if (name.find("bmi270") != std::string::npos) {
            discovery.has_bmi270 = true;
            if (std::filesystem::exists(entry_path / "in_accel_x_raw", ec) && discovery.accelerometer_path.empty()) {
                discovery.accelerometer_path = path;
            }
            if (std::filesystem::exists(entry_path / "in_anglvel_x_raw", ec) && discovery.gyroscope_path.empty()) {
                discovery.gyroscope_path = path;
            }
        }
        if (name.find("bmm150") != std::string::npos) {
            discovery.has_bmm150 = true;
            if (std::filesystem::exists(entry_path / "in_magn_x_raw", ec) && discovery.magnetometer_path.empty()) {
                discovery.magnetometer_path = path;
            }
        }
        if (ec) break;
        iterator.increment(ec);
    }
    if (ec) discovery.error = "IIO discovery ended with an error";
    return discovery;
}

ImuDeviceDiscovery discover_system_imu() {
    return discover_imu_iio(APP_IIO_DEVICES_ROOT);
}

bool read_nine_axis(const ImuDeviceDiscovery& device, NineAxisReading& reading, std::string& error) {
    reading = NineAxisReading{};
    error.clear();

    if (!device.accelerometer_path.empty()) {
        reading.accel_valid = read_triplet(device.accelerometer_path, "in_accel",
                                           reading.accel_x, reading.accel_y, reading.accel_z);
    }
    if (!device.gyroscope_path.empty()) {
        reading.gyro_valid = read_triplet(device.gyroscope_path, "in_anglvel",
                                          reading.gyro_x, reading.gyro_y, reading.gyro_z);
    }
    if (!device.magnetometer_path.empty()) {
        reading.magn_valid = read_triplet(device.magnetometer_path, "in_magn",
                                          reading.magn_x, reading.magn_y, reading.magn_z);
    }

    if (!reading.accel_valid && !reading.gyro_valid && !reading.magn_valid) {
        error = "no readable BMI270/BMM150 IIO channels";
        return false;
    }
    return true;
}

std::string summarize_imu_discovery(const ImuDeviceDiscovery& device) {
    if (!device.has_bmi270 && !device.has_bmm150) {
        if (!device.error.empty()) return "IIO inventory unavailable: " + device.error;
        return device.truncated ? "no BMI270/BMM150 IIO device (inventory truncated)" : "no BMI270/BMM150 IIO device";
    }
    std::ostringstream out;
    if (device.has_bmi270) out << "BMI270";
    if (device.has_bmm150) {
        if (device.has_bmi270) out << '+';
        out << "BMM150";
    }
    if (device.truncated) out << " (inventory truncated)";
    if (!device.error.empty()) out << " (partial: " << device.error << ')';
    return out.str();
}

} // namespace platform::imu
