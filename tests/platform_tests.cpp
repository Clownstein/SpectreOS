/*
 * SPDX-License-Identifier: MIT
 */
#include "camera_v4l2.h"
#include "cap_power.h"
#include "display_output.h"
#include "device_node_probe.h"
#include "gps_nmea.h"
#include "imu_iio.h"
#include "ir_lirc.h"
#include "m5ioe1.h"
#include "power_supply.h"
#include "spidev_inventory.h"
#include "usb_sysfs.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <exception>
#include <string>
#include <vector>
#if defined(__linux__)
#include <sys/stat.h>
#endif

namespace {
int failures = 0;

void check(bool condition, const char* expression, int line) {
    if (!condition) {
        ++failures;
        std::cerr << "FAIL line " << line << ": " << expression << '\n';
    }
}
#define CHECK(expr) check((expr), #expr, __LINE__)

void write_file(const std::filesystem::path& path, const std::string& value) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream output(path);
    output << value << '\n';
}

std::filesystem::path fixture_root(const char* name) {
    const auto root = std::filesystem::temp_directory_path() /
                      (std::string("spectre-platform-") + name + "-" + std::to_string(std::rand()));
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);
    return root;
}

void test_power_supply_fixture() {
    const auto root = fixture_root("power");
    const auto battery = root / "BAT0";
    write_file(battery / "type", "Battery");
    write_file(battery / "status", "Charging");
    write_file(battery / "present", "1");
    write_file(battery / "capacity", "87");
    write_file(battery / "charge_now", "1234000");
    write_file(battery / "charge_full", "1500000");
    write_file(battery / "voltage_now", "7400000");
    write_file(battery / "current_now", "250000");

    const auto supplies = platform::power::read_power_supplies(root);
    CHECK(supplies.size() == 1);
    CHECK(supplies[0].name == "BAT0");
    CHECK(supplies[0].type == "Battery");
    CHECK(supplies[0].present);
    CHECK(supplies[0].charging);
    CHECK(!supplies[0].discharging);
    CHECK(supplies[0].capacity_percent == 87);
    CHECK(supplies[0].charge_now_uah == 1234000);
    CHECK(supplies[0].charge_full_uah == 1500000);
    CHECK(platform::power::summarize_power_supplies(supplies).find("87%") != std::string::npos);

    const auto many_root = fixture_root("many-power-supplies");
    for (std::size_t index = 0; index < 65; ++index) {
        write_file(many_root / ("supply" + std::to_string(index)) / "type", "Battery");
    }
    bool truncated = false;
    std::string error;
    const auto many_supplies = platform::power::read_power_supplies(many_root, &truncated, &error);
    CHECK(many_supplies.size() == 64);
    CHECK(truncated);
    CHECK(error.empty());
    CHECK(platform::power::summarize_power_supplies(many_supplies, truncated, error).find("inventory truncated") != std::string::npos);
    const auto invalid_root = many_root / "not-a-directory";
    write_file(invalid_root, "file");
    const auto unavailable = platform::power::read_power_supplies(invalid_root, &truncated, &error);
    CHECK(unavailable.empty());
    CHECK(!error.empty());
    CHECK(platform::power::summarize_power_supplies(unavailable, truncated, error).find("unavailable") != std::string::npos);
    std::filesystem::remove_all(many_root);

    const auto oversized_root = fixture_root("oversized-power-field");
    write_file(oversized_root / "BAT0" / "type", std::string(700, 'B'));
    const auto oversized_supplies = platform::power::read_power_supplies(oversized_root);
    CHECK(oversized_supplies.size() == 1);
    CHECK(oversized_supplies[0].type.empty());
    std::filesystem::remove_all(oversized_root);
    std::filesystem::remove_all(root);
}

void test_imu_iio_fixture() {
    const auto root = fixture_root("imu");
    const auto bmi = root / "iio-device0";
    write_file(bmi / "name", "bmi270");
    write_file(bmi / "in_accel_scale", "0.001");
    write_file(bmi / "in_accel_x_raw", "1000");
    write_file(bmi / "in_accel_y_raw", "2000");
    write_file(bmi / "in_accel_z_raw", "3000");
    write_file(bmi / "in_anglvel_scale", "0.01");
    write_file(bmi / "in_anglvel_x_raw", "10");
    write_file(bmi / "in_anglvel_y_raw", "20");
    write_file(bmi / "in_anglvel_z_raw", "30");
    const auto bmm = root / "iio-device1";
    write_file(bmm / "name", "bmm150");
    write_file(bmm / "in_magn_scale", "0.1");
    write_file(bmm / "in_magn_x_raw", "4");
    write_file(bmm / "in_magn_y_raw", "5");
    write_file(bmm / "in_magn_z_raw", "6");

    const auto discovery = platform::imu::discover_imu_iio(root);
    CHECK(discovery.has_bmi270);
    CHECK(discovery.has_bmm150);
    CHECK(!discovery.accelerometer_path.empty());
    CHECK(!discovery.gyroscope_path.empty());
    CHECK(!discovery.magnetometer_path.empty());
    CHECK(platform::imu::summarize_imu_discovery(discovery) == "BMI270+BMM150");

    platform::imu::NineAxisReading reading;
    std::string error;
    CHECK(platform::imu::read_nine_axis(discovery, reading, error));
    CHECK(reading.accel_valid);
    CHECK(reading.gyro_valid);
    CHECK(reading.magn_valid);
    CHECK(std::fabs(reading.accel_x - 1.0) < 0.0001);
    CHECK(std::fabs(reading.accel_z - 3.0) < 0.0001);
    CHECK(std::fabs(reading.gyro_y - 0.2) < 0.0001);
    CHECK(std::fabs(reading.magn_z - 0.6) < 0.0001);

    const auto many_root = fixture_root("many-imu-devices");
    for (std::size_t index = 0; index < 257; ++index) {
        std::filesystem::create_directories(many_root / ("iio-device" + std::to_string(index)));
    }
    const auto many_discovery = platform::imu::discover_imu_iio(many_root);
    CHECK(many_discovery.truncated);
    CHECK(platform::imu::summarize_imu_discovery(many_discovery).find("inventory truncated") != std::string::npos);
    std::filesystem::remove_all(many_root);

    const auto invalid_root = root / "iio-not-directory";
    write_file(invalid_root, "file");
    const auto unavailable = platform::imu::discover_imu_iio(invalid_root);
    CHECK(!unavailable.error.empty());
    CHECK(platform::imu::summarize_imu_discovery(unavailable).find("unavailable") != std::string::npos);

    const auto oversized_root = fixture_root("oversized-imu-name");
    const auto oversized_device = oversized_root / "iio-device0";
    write_file(oversized_device / "name", std::string(200, 'X'));
    const auto oversized_discovery = platform::imu::discover_imu_iio(oversized_root);
    CHECK(oversized_discovery.truncated);
    CHECK(platform::imu::summarize_imu_discovery(oversized_discovery).find("inventory truncated") != std::string::npos);
    std::filesystem::remove_all(oversized_root);
    std::filesystem::remove_all(root);
}

void test_device_node_fixture() {
    const auto root = fixture_root("nodes");
    write_file(root / "video0", "");
    write_file(root / "video1", "");
    write_file(root / "media0", "");
    write_file(root / "lirc0", "");
    write_file(root / "not-a-match", "");

    const auto camera = platform::nodes::probe_camera_nodes(root);
    CHECK(camera.has_media_node);
    CHECK(camera.has_video_node);
    CHECK(camera.media_nodes.size() == 1);
    CHECK(camera.video_nodes.size() == 2);
    CHECK(platform::nodes::summarize_camera_nodes(camera).find("2 video") != std::string::npos);

    const auto ir = platform::nodes::probe_ir_nodes(root);
    CHECK(ir.has_nodes);
    CHECK(ir.nodes.size() == 1);
    CHECK(ir.nodes[0].name == "lirc0");
    CHECK(platform::nodes::summarize_ir_nodes(ir).find("1 lirc") != std::string::npos);

    const auto many_nodes_root = fixture_root("many-device-nodes");
    for (std::size_t index = 0; index < 65; ++index) {
        write_file(many_nodes_root / ("video" + std::to_string(index)), "");
    }
    const auto many_camera = platform::nodes::probe_camera_nodes(many_nodes_root);
    CHECK(many_camera.video_nodes.size() == 64);
    CHECK(many_camera.truncated);
    CHECK(platform::nodes::summarize_camera_nodes(many_camera).find("inventory truncated") != std::string::npos);
    std::filesystem::remove_all(many_nodes_root);

    const auto invalid_root = root / "not-a-directory";
    write_file(invalid_root, "file");
    const auto unavailable_camera = platform::nodes::probe_camera_nodes(invalid_root);
    CHECK(!unavailable_camera.error.empty());
    CHECK(platform::nodes::summarize_camera_nodes(unavailable_camera).find("unavailable") != std::string::npos);
    std::filesystem::remove_all(root);
}


void test_spi_usb_display_and_cap_power_fixtures() {
    const auto root = fixture_root("hardware-inventory");
    write_file(root / "spidev0.1", "");
    write_file(root / "spidev0.2", "");
    write_file(root / "spidev1.0", "");
    write_file(root / "not-spi", "");
    const auto spi = platform::spi::probe_spidev_nodes(root);
    CHECK(spi.nodes.size() == 3);
    CHECK(spi.has_spi01);
    CHECK(spi.has_spi02);
    CHECK(spi.nodes[0].bus == 0);
    CHECK(spi.nodes[0].chip_select == 1);
    CHECK(platform::spi::summarize_spidev_inventory(spi).find("spidev0.1") != std::string::npos);

    const auto many_spi_root = root / "many-spi";
    for (std::size_t index = 0; index < 65; ++index) {
        write_file(many_spi_root / ("spidev2." + std::to_string(index)), "");
    }
    const auto many_spi = platform::spi::probe_spidev_nodes(many_spi_root);
    CHECK(many_spi.nodes.size() == 64);
    CHECK(many_spi.truncated);
    CHECK(platform::spi::summarize_spidev_inventory(many_spi).find("inventory truncated") != std::string::npos);
    const auto invalid_spi_root = root / "spi-not-directory";
    write_file(invalid_spi_root, "not a directory");
    const auto invalid_spi = platform::spi::probe_spidev_nodes(invalid_spi_root);
    CHECK(!invalid_spi.error.empty());
    CHECK(platform::spi::summarize_spidev_inventory(invalid_spi).find("unavailable") != std::string::npos);

    const auto usb_root = root / "usb";
    write_file(usb_root / "1-1" / "idVendor", "046d");
    write_file(usb_root / "1-1" / "idProduct", "c52b");
    write_file(usb_root / "1-1" / "product", "Receiver");
    write_file(usb_root / "1-1" / "bDeviceClass", "00");
    write_file(usb_root / "usb1" / "idVendor", "1d6b");
    write_file(usb_root / "usb1" / "idProduct", "0002");
    const auto usb = platform::usb::probe_usb_sysfs(usb_root);
    CHECK(usb.devices.size() == 2);
    CHECK(usb.devices[0].vendor_id == "046d" || usb.devices[1].vendor_id == "046d");
    CHECK(platform::usb::summarize_usb_sysfs(usb).find("2 USB") != std::string::npos);

    const auto many_usb_root = root / "many-usb";
    for (std::size_t index = 0; index < 257; ++index) {
        const auto device = many_usb_root / ("device" + std::to_string(index));
        write_file(device / "idVendor", "1234");
        write_file(device / "idProduct", "abcd");
        write_file(device / "product", std::string(700, 'x'));
    }
    const auto many_usb = platform::usb::probe_usb_sysfs(many_usb_root);
    CHECK(many_usb.devices.size() == 256);
    CHECK(many_usb.truncated);
    CHECK(std::all_of(many_usb.devices.begin(), many_usb.devices.end(), [](const auto& device) {
        return device.product.size() <= 512;
    }));
    CHECK(platform::usb::summarize_usb_sysfs(many_usb).find("inventory truncated") != std::string::npos);
    const auto invalid_usb_root = root / "usb-not-directory";
    write_file(invalid_usb_root, "not a directory");
    const auto invalid_usb = platform::usb::probe_usb_sysfs(invalid_usb_root);
    CHECK(!invalid_usb.error.empty());
    CHECK(platform::usb::summarize_usb_sysfs(invalid_usb).find("unavailable") != std::string::npos);

    const auto drm = root / "drm";
    write_file(drm / "card1-HDMI-A-1" / "status", "connected");
    write_file(drm / "card1-HDMI-A-1" / "enabled", "enabled");
    write_file(drm / "card1-HDMI-A-1" / "modes", "1920x1080\n1280x720\n");
    write_file(drm / "card1-DSI-1" / "status", "connected");
    write_file(drm / "card1-DSI-1" / "enabled", "enabled");
    write_file(drm / "card1-DSI-1" / "modes", "320x170\n");
    write_file(drm / "card1", "");
    const auto displays = platform::display::probe_display_outputs(drm);
    CHECK(displays.connectors.size() == 2);
    CHECK(displays.has_connected_external_output());
    CHECK(displays.connectors[0].connected());
    CHECK(platform::display::summarize_display_outputs(displays).find("HDMI") != std::string::npos);

    const auto many_drm_root = root / "many-drm";
    for (std::size_t index = 0; index < 65; ++index) {
        const auto connector = many_drm_root / ("card0-HDMI-A-" + std::to_string(index));
        write_file(connector / "status", "connected");
        write_file(connector / "modes", std::string(300, 'x'));
    }
    const auto many_displays = platform::display::probe_display_outputs(many_drm_root);
    CHECK(many_displays.connectors.size() == 64);
    CHECK(many_displays.truncated);
    CHECK(platform::display::summarize_display_outputs(many_displays).find("inventory truncated") != std::string::npos);
    const auto invalid_drm_root = root / "drm-not-directory";
    write_file(invalid_drm_root, "not a directory");
    const auto invalid_displays = platform::display::probe_display_outputs(invalid_drm_root);
    CHECK(!invalid_displays.error.empty());
    CHECK(platform::display::summarize_display_outputs(invalid_displays).find("unavailable") != std::string::npos);

    const auto power_control = root / "ext_5v_out" / "brightness";
    write_file(power_control, "0");
    auto status = platform::cap::read_cap_power_status(power_control);
    CHECK(status.present);
    CHECK(!status.enabled);
    platform::cap::CapPowerManager manager(power_control);
    std::string error;
    CHECK(manager.acquire("test", error));
    CHECK(manager.owner_count() == 1);
    bool enabled = false;
    CHECK(manager.enabled(enabled, error));
    CHECK(enabled);
    CHECK(manager.release("test", true, error));
    CHECK(manager.owner_count() == 0);
    status = platform::cap::read_cap_power_status(power_control);
    CHECK(!status.enabled);
    write_file(power_control, "1invalid");
    status = platform::cap::read_cap_power_status(power_control);
    CHECK(status.present);
    CHECK(status.brightness == -1);
    CHECK(platform::cap::summarize_cap_power_status(status) == "EXT5V control unreadable");
    write_file(power_control, std::string(1024U * 1024U, '1'));
    status = platform::cap::read_cap_power_status(power_control);
    CHECK(status.present);
    CHECK(status.brightness == -1);
#if defined(__linux__)
    const auto fifo_path = root / "ext_5v_out" / "brightness-fifo";
    CHECK(::mkfifo(fifo_path.c_str(), 0600) == 0);
    status = platform::cap::read_cap_power_status(fifo_path);
    CHECK(status.present);
    CHECK(status.brightness == -1);
#endif
    std::filesystem::remove_all(root);
}

void test_m5ioe1_decode() {
    std::array<std::uint8_t, 16> registers{};
    registers[0] = 1;
    registers[1] = 1;
    registers[2] = 0xd0;
    registers[3] = 0x07;
    registers[4] = 0xe8;
    registers[5] = 0x03;
    registers[6] = 1;
    registers[8] = 0x08;
    registers[9] = 0x13;
    registers[10] = 1;
    registers[11] = 0x2c;
    registers[12] = 0x01;
    registers[13] = 1;
    registers[14] = 2;
    registers[15] = 3;

    const auto status = platform::m5ioe1::decode_m5ioe1_status_registers(registers);
    CHECK(status.ready);
    CHECK(status.gpio_lock);
    CHECK(status.power_off_delay_ms == 2000);
    CHECK(status.power_detect_threshold_mv == 1000);
    CHECK(status.power_state == 1);
    CHECK(std::string(platform::m5ioe1::power_state_name(status.power_state)) == "power-on");
    CHECK(status.hardware_version == 0x08);
    CHECK(std::string(platform::m5ioe1::hardware_version_name(status.hardware_version)) == "V8");
    CHECK(status.power_detected);
    CHECK(status.power_enabled);
    CHECK(status.backlight_pwm_initialized);
    CHECK(status.power_detect_voltage_mv == 300);
    CHECK(status.key_led_modes[0] == 1);
    CHECK(status.key_led_modes[2] == 3);
    CHECK(platform::m5ioe1::summarize_m5ioe1_status(status).find("power-on") != std::string::npos);
}

void test_gps_nmea_parser() {
    platform::gps::GpsFix fix;
    std::string error;
    const auto sentence_with_checksum = [](const std::string& body) {
        unsigned char checksum = 0;
        for (const unsigned char ch : body) checksum ^= ch;
        constexpr char hex[] = "0123456789ABCDEF";
        std::string sentence = "$" + body + "*";
        sentence.push_back(hex[(checksum >> 4) & 0x0f]);
        sentence.push_back(hex[checksum & 0x0f]);
        return sentence;
    };
    CHECK(platform::gps::parse_nmea_sentence("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47", fix, error));
    CHECK(fix.position_valid);
    CHECK(fix.has_position);
    CHECK(fix.fix_quality == 1);
    CHECK(fix.satellites == 8);
    CHECK(std::fabs(fix.latitude_degrees - 48.1173) < 0.0001);
    CHECK(std::fabs(fix.longitude_degrees - 11.5166667) < 0.0001);
    CHECK(std::fabs(fix.altitude_meters - 545.4) < 0.001);
    CHECK(platform::gps::summarize_gps_fix(fix).find("8sat") != std::string::npos);

    CHECK(platform::gps::parse_nmea_sentence("$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6A", fix, error));
    CHECK(fix.position_valid);
    CHECK(fix.has_speed);
    CHECK(std::fabs(fix.speed_knots - 22.4) < 0.001);

    CHECK(!platform::gps::parse_nmea_sentence("$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6B", fix, error));
    CHECK(!error.empty());

    const double preserved_latitude = fix.latitude_degrees;
    CHECK(!platform::gps::parse_nmea_sentence(sentence_with_checksum(
        "GPGGA,123519,9100.000,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,"), fix, error));
    CHECK(fix.latitude_degrees == preserved_latitude);
    CHECK(!platform::gps::parse_nmea_sentence(sentence_with_checksum(
        "GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,0x1p4,M,46.9,M,,"), fix, error));
    CHECK(!platform::gps::parse_nmea_sentence(sentence_with_checksum(
        "GPGGA,246019,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,"), fix, error));
    CHECK(!platform::gps::parse_nmea_sentence("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47x", fix, error));
    CHECK(!platform::gps::parse_nmea_sentence(std::string(257, 'A'), fix, error));

    std::string too_many_fields = "GPGGA";
    for (int index = 0; index < 40; ++index) too_many_fields += ",x";
    CHECK(!platform::gps::parse_nmea_sentence(sentence_with_checksum(too_many_fields), fix, error));

    std::vector<std::string> lines;
    CHECK(!platform::gps::read_gps_nmea_sentences("missing", 0, 10, lines, error));
    CHECK(!platform::gps::read_gps_nmea_sentences("missing", 1, 10001, lines, error));
    CHECK(!platform::gps::read_gps_nmea_sentences("definitely-not-a-serial-device", 1, 10, lines, error));
    CHECK(!error.empty());
}


void test_ir_and_camera_capability_decode() {
    const auto ir = platform::ir::decode_ir_features("/dev/lirc0", 0x00000001U | 0x00010000U);
    CHECK(ir.probed);
    CHECK(ir.can_send);
    CHECK(ir.can_receive);
    CHECK(!ir.can_send_pulse);
    CHECK(!ir.can_receive_mode2);
    CHECK(platform::ir::summarize_ir_capabilities(ir) == "receive-other/send-other");
    const auto mode2_pulse = platform::ir::decode_ir_features("/dev/lirc0", 0x00040002U);
    CHECK(mode2_pulse.can_send_pulse);
    CHECK(mode2_pulse.can_receive_mode2);
    CHECK(platform::ir::summarize_ir_capabilities(mode2_pulse) == "receive-mode2/send-pulse");
    const auto non_mode_ir = platform::ir::decode_ir_features("/dev/lirc0", 0x00800000U);
    CHECK(!non_mode_ir.can_receive);
    CHECK(!non_mode_ir.can_send);

    const auto camera = platform::camera::decode_camera_capabilities(
        "/dev/video0", "unicam", "imx219", "platform:fe801000.csi", 0x00000001U | 0x04000000U, 0);
    CHECK(camera.probed);
    CHECK(camera.capture_supported);
    CHECK(camera.streaming_supported);
    CHECK(camera.driver == "unicam");
    CHECK(camera.card == "imx219");
    CHECK(platform::camera::summarize_camera_capabilities(camera).find("capture/streaming") != std::string::npos);
    const auto legacy_camera = platform::camera::decode_camera_capabilities(
        "/dev/video0", "driver", "card", "bus", 0x00000001U, 0x04000000U);
    CHECK(legacy_camera.capture_supported);
    CHECK(!legacy_camera.streaming_supported);
    const auto device_caps = platform::camera::decode_camera_capabilities(
        "/dev/video0", "driver", "card", "bus", 0x80000001U, 0x04000000U);
    CHECK(!device_caps.capture_supported);
    CHECK(device_caps.streaming_supported);
}

} // namespace

int main() {
    try {
        test_power_supply_fixture();
        test_imu_iio_fixture();
        test_device_node_fixture();
        test_spi_usb_display_and_cap_power_fixtures();
        test_m5ioe1_decode();
        test_gps_nmea_parser();
        test_ir_and_camera_capability_decode();
    }
    catch (const std::exception& error) {
        std::cerr << "platform test exception: " << error.what() << "\n";
        return EXIT_FAILURE;
    }

    if (failures) return EXIT_FAILURE;
    std::cout << "platform tests passed\n";
    return EXIT_SUCCESS;
}
