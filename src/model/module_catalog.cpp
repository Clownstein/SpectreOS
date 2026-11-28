/*
 * SPDX-License-Identifier: MIT
 */
#include "module_catalog.h"

namespace model {

const ModuleDescriptor* module_at(std::size_t index) {
    return index < kModuleDescriptors.size() ? &kModuleDescriptors[index] : nullptr;
}

const ModuleDescriptor* module_for_page(AppPage page) {
    for (const auto& descriptor : kModuleDescriptors) {
        if (descriptor.page == page) return &descriptor;
    }
    return nullptr;
}

const char* page_title(const AppPage page) {
    if (page == AppPage::Home) return "SPECTRE OS";
    if (page == AppPage::Timeline) return "TIMELINE";
    if (page == AppPage::Case) return "CASE";
    if (const auto* descriptor = module_for_page(page)) return descriptor->name;
    return "SPECTRE OS";
}

const char* module_status_label(const ModuleStatus status) {
    switch (status) {
        case ModuleStatus::FixtureReady: return "FIXTURE";
        case ModuleStatus::Simulated: return "SIMULATED";
        case ModuleStatus::HardwareGated: return "HARDWARE";
        case ModuleStatus::Available: return "READY";
        case ModuleStatus::Service: return "SERVICE";
        case ModuleStatus::Planned:
        default: return "PLANNED";
    }
}

bool is_module_page(const AppPage page) { return module_for_page(page) != nullptr; }

int module_index_for_page(const AppPage page) {
    for (std::size_t index = 0; index < kModuleDescriptors.size(); ++index) {
        if (kModuleDescriptors[index].page == page) return static_cast<int>(index);
    }
    return -1;
}

} // namespace model
