/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <array>
#include <cstddef>

namespace model {

enum class AppPage {
    Home = 0, Radar = 1, Lens = 2, Intel = 3, Packet = 4, Trust = 5,
    Forensic = 6, Deception = 7, Lab = 8, Modules = 9,
    Timeline = 10, Case = 11,
};

enum class ModuleStatus { Planned, FixtureReady, Simulated, HardwareGated, Available, Service };

struct ModuleDescriptor {
    AppPage page;
    const char* id;
    const char* name;
    const char* tagline;
    ModuleStatus status;
    const char* capability;
};

inline constexpr std::array<ModuleDescriptor, 9> kModuleDescriptors = {{
    {AppPage::Radar, "radar", "RADAR", "Network presence and topology awareness", ModuleStatus::FixtureReady, "wifi/ethernet scan backend"},
    {AppPage::Lens, "lens", "LENS", "Firmware evidence and static analysis", ModuleStatus::FixtureReady, "offline firmware; camera gated"},
    {AppPage::Intel, "intel", "INTEL", "Local advisory cache and asset correlation", ModuleStatus::FixtureReady, "offline advisory fixture/cache"},
    {AppPage::Packet, "packet", "PACKET", "Authorized packet capture and analysis", ModuleStatus::FixtureReady, "pcap fixture/capture backend"},
    {AppPage::Trust, "trust", "TRUST", "USB, peripheral, and trust inventory", ModuleStatus::FixtureReady, "usb fixture/udev inventory"},
    {AppPage::Forensic, "forensic", "FORENSIC", "Evidence export and investigation integrity", ModuleStatus::Available, "hash-chained local export"},
    {AppPage::Deception, "deception", "DECEPTION", "Daemon-backed defensive decoy listener", ModuleStatus::Service, "optional background daemon"},
    {AppPage::Lab, "lab", "LAB", "Offline analysis and guided playbooks", ModuleStatus::FixtureReady, "fixture corpus"},
    {AppPage::Modules, "modules", "MODULES", "Permission-mediated declarative module management", ModuleStatus::FixtureReady, "manifest actions; sandboxed execution on Linux"},
}};

constexpr std::size_t module_count() { return kModuleDescriptors.size(); }
const ModuleDescriptor* module_at(std::size_t index);
const ModuleDescriptor* module_for_page(AppPage page);
const char* page_title(AppPage page);
const char* module_status_label(ModuleStatus status);
bool is_module_page(AppPage page);
int module_index_for_page(AppPage page);

} // namespace model
