/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <filesystem>
#include <string>

namespace platform::imu {

struct ImuDeviceDiscovery {
    bool has_bmi270{false};
    bool has_bmm150{false};
    bool truncated{false};
    std::string error;
    std::string accelerometer_path;
    std::string gyroscope_path;
    std::string magnetometer_path;
};

struct NineAxisReading {
    bool accel_valid{false};
    bool gyro_valid{false};
    bool magn_valid{false};
    double accel_x{0.0};
    double accel_y{0.0};
    double accel_z{0.0};
    double gyro_x{0.0};
    double gyro_y{0.0};
    double gyro_z{0.0};
    double magn_x{0.0};
    double magn_y{0.0};
    double magn_z{0.0};
};

ImuDeviceDiscovery discover_imu_iio(const std::filesystem::path& iio_root);
ImuDeviceDiscovery discover_system_imu();
bool read_nine_axis(const ImuDeviceDiscovery& device, NineAxisReading& reading, std::string& error);
std::string summarize_imu_discovery(const ImuDeviceDiscovery& device);

} // namespace platform::imu
