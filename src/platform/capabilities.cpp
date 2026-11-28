/*
 * SPDX-License-Identifier: MIT
 */
#include "capabilities.h"

#include <filesystem>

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

namespace platform {
namespace {

bool exists(const char* path) {
    std::error_code ec;
    return std::filesystem::exists(path, ec);
}

Capability capability(const char* id, const char* label, CapabilityState state, const char* detail) {
    return Capability{id, label, state, detail};
}

} // namespace

const char* capability_state_name(CapabilityState state) {
    switch (state) {
        case CapabilityState::Missing: return "missing";
        case CapabilityState::Simulated: return "simulated";
        case CapabilityState::Available: return "available";
        case CapabilityState::Unknown:
        default: return "unknown";
    }
}

std::vector<Capability> probe_capabilities() {
#if USE_DESKTOP
    return {
        capability("display", "320x170 LVGL display", CapabilityState::Simulated, "SDL desktop simulator"),
        capability("input", "navigation keyboard", CapabilityState::Simulated, "host keyboard input"),
        capability("network", "Wi-Fi/Ethernet telemetry", CapabilityState::Simulated, "desktop fixture only; not live device telemetry"),
        capability("camera", "libcamera/IMX219", CapabilityState::Missing, "not probed in desktop simulator"),
        capability("imu", "BMI270/BMM150 IIO", CapabilityState::Missing, "not probed in desktop simulator"),
        capability("m5ioe1", "M5IOE1 power controller", CapabilityState::Missing, "not probed in desktop simulator"),
        capability("gps", "GPS UART/NMEA", CapabilityState::Missing, "not probed in desktop simulator"),
        capability("ir", "Linux LIRC", CapabilityState::Missing, "not probed in desktop simulator"),
        capability("usb", "USB inventory", CapabilityState::Missing, "not probed in desktop simulator"),
        capability("cap_lora", "Cap LoRa SPI/GPS UART", CapabilityState::Missing, "not probed in desktop simulator"),
        capability("cap_cc1101", "Cap CC1101 SPI", CapabilityState::Missing, "not probed in desktop simulator"),
        capability("cap_nfc", "Cap NFC SPI", CapabilityState::Missing, "not probed in desktop simulator"),
        capability("display_output", "DSI/HDMI outputs", CapabilityState::Simulated, "SDL desktop simulator"),
    };
#else
    bool power_truncated = false;
    std::string power_error;
    const auto supplies = power::read_system_power_supplies(&power_truncated, &power_error);
    const auto power_detail = power::summarize_power_supplies(supplies, power_truncated, power_error);
    const auto camera_nodes = nodes::probe_system_camera_nodes();
    camera::CameraDeviceCapabilities camera_capabilities;
    std::string camera_error;
    bool camera_probed = false;
    for (const auto& node : camera_nodes.video_nodes) {
        if (camera::probe_camera_device(node.path, camera_capabilities, camera_error)) {
            camera_probed = true;
            break;
        }
    }
    const auto camera_detail = camera_probed
        ? camera::summarize_camera_capabilities(camera_capabilities) + "; preview not implemented"
        : nodes::summarize_camera_nodes(camera_nodes) + (camera_error.empty() ? "" : "; " + camera_error);
    // A V4L2 node does not prove the libcamera/IMX219 session is usable.
    const auto camera_state = camera_nodes.has_media_node || camera_nodes.has_video_node
        ? CapabilityState::Unknown : CapabilityState::Missing;
    const auto imu_device = imu::discover_system_imu();
    imu::NineAxisReading imu_reading;
    std::string imu_error;
    const bool imu_readable = imu::read_nine_axis(imu_device, imu_reading, imu_error);
    auto imu_detail = imu::summarize_imu_discovery(imu_device);
    if ((imu_device.has_bmi270 || imu_device.has_bmm150) && !imu_readable && !imu_error.empty()) {
        imu_detail += "; " + imu_error;
    }
    const auto ir_nodes = nodes::probe_system_ir_nodes();
    ir::IrDeviceCapabilities ir_capabilities;
    std::string ir_error;
    bool ir_probed = false;
    for (const auto& node : ir_nodes.nodes) {
        if (ir::probe_ir_device(node.path, ir_capabilities, ir_error)) {
            ir_probed = true;
            break;
        }
    }
    const auto ir_detail = ir_probed
        ? ir::summarize_ir_capabilities(ir_capabilities) + "; transmit not implemented"
        : nodes::summarize_ir_nodes(ir_nodes) + (ir_error.empty() ? "" : "; " + ir_error);
    // The ioctl confirms driver features, but this application has no
    // operator-facing receive/transmit workflow yet. Keep overall workflow
    // availability unknown instead of advertising the feature as ready.
    const auto ir_state = ir_probed || ir_nodes.has_nodes
        ? CapabilityState::Unknown
        : CapabilityState::Missing;
    m5ioe1::M5IOE1Status m5_status;
    std::string m5_error;
    const bool m5_read = m5ioe1::read_system_m5ioe1_status(m5_status, m5_error);
    const auto m5_detail = m5_read ? m5ioe1::summarize_m5ioe1_status(m5_status) : m5_error;
    const bool gps_uart_present = exists("/dev/ttyS0");
    const auto usb_inventory = usb::probe_system_usb_sysfs();
    const auto usb_detail = usb::summarize_usb_sysfs(usb_inventory);
    const auto spi_inventory = spi::probe_system_spidev_nodes();
    const auto spi_detail = spi::summarize_spidev_inventory(spi_inventory);
    const auto cap_power_status = cap::read_system_cap_power_status();
    const auto cap_power_detail = cap::summarize_cap_power_status(cap_power_status);
    const auto display_inventory = display::probe_system_display_outputs();
    const auto display_detail = display::summarize_display_outputs(display_inventory);
    const bool cap_power_known = cap_power_status.present;
    const auto cap_presence_state = [&](bool bus_present) {
        return bus_present && cap_power_known ? CapabilityState::Unknown : CapabilityState::Missing;
    };
    const auto cap_detail = [&](const char* bus) {
        return std::string(bus) + "; " + spi_detail + "; " + cap_power_detail;
    };
    const auto lora_detail = cap_detail("SX1262 uses spidev0.1; GNSS uses ttyS0") +
                             (gps_uart_present ? "; ttyS0 present" : "; ttyS0 missing");
    const auto nfc_detail = cap_detail("ST25R3916 uses spidev0.2") +
                            "; overlay/config verification required";

    return {
        capability("network", "network interfaces", exists("/sys/class/net") ? CapabilityState::Available : CapabilityState::Missing, "/sys/class/net"),
        capability("battery", "power supply telemetry", supplies.empty() ? CapabilityState::Missing : CapabilityState::Available, power_detail.c_str()),
        capability("camera", "V4L2/libcamera camera", camera_state, camera_detail.c_str()),
        capability("imu", "BMI270/BMM150 IIO", imu_readable ? CapabilityState::Available : (imu_device.has_bmi270 || imu_device.has_bmm150 ? CapabilityState::Unknown : CapabilityState::Missing), imu_detail.c_str()),
        capability("m5ioe1", "M5IOE1 power controller", m5_read ? CapabilityState::Available : (exists("/dev/i2c-1") ? CapabilityState::Unknown : CapabilityState::Missing), m5_detail.c_str()),
        capability("gps", "GPS UART/NMEA", gps_uart_present ? CapabilityState::Unknown : CapabilityState::Missing, gps_uart_present ? "/dev/ttyS0 present; fix not acquired during probe" : "/dev/ttyS0 missing"),
        capability("ir", "Linux LIRC", ir_state, ir_detail.c_str()),
        capability("usb", "USB inventory", usb_inventory.devices.empty() ? CapabilityState::Missing : CapabilityState::Available, usb_detail.c_str()),
        capability("cap_lora", "Cap LoRa SPI/GPS UART", cap_presence_state(spi_inventory.has_spi01 && gps_uart_present), lora_detail.c_str()),
        capability("cap_cc1101", "Cap CC1101 SPI", cap_presence_state(spi_inventory.has_spi01), cap_detail("CC1101 uses spidev0.1").c_str()),
        capability("cap_nfc", "Cap NFC SPI", cap_presence_state(spi_inventory.has_spi02), nfc_detail.c_str()),
        capability("display_output", "DSI/HDMI outputs", display_inventory.connectors.empty() ? CapabilityState::Missing : CapabilityState::Available, display_detail.c_str()),
    };
#endif
}

} // namespace platform
