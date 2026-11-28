/*
 * SPDX-License-Identifier: MIT
 */
#include "base_model.h"

#include <cstdlib>
#include <iostream>
#include <string>

namespace {
int failures = 0;
void check(bool condition, const char* expression, int line) {
    if (!condition) {
        ++failures;
        std::cerr << "FAIL line " << line << ": " << expression << '\n';
    }
}
#define CHECK(expr) check((expr), #expr, __LINE__)
} // namespace

int main() {
    model::BaseModel model;
    CHECK(model.current_page() == model::AppPage::Home);
    CHECK(model.selected_module_index() == 0);
    model.select_previous_module();
    CHECK(model.selected_module_index() == static_cast<int>(model::module_count()) - 1);
    model.select_next_module();
    CHECK(model.selected_module_index() == 0);
    const auto page = model.activate_selected_module();
    CHECK(page == model::AppPage::Radar);
    CHECK(model.current_page() == model::AppPage::Radar);
    model.show_home();
    CHECK(model.current_page() == model::AppPage::Home);
    CHECK(model::module_for_page(model::AppPage::Packet) != nullptr);
    CHECK(model::module_index_for_page(model::AppPage::Home) == -1);
    const auto* modules = model::module_for_page(model::AppPage::Modules);
    CHECK(modules != nullptr);
    if (modules) {
        CHECK(std::string(modules->tagline).find("Signed") == std::string::npos);
        CHECK(std::string(modules->capability).find("sandboxed") != std::string::npos);
    }
    const auto* deception = model::module_for_page(model::AppPage::Deception);
    CHECK(deception != nullptr);
    if (deception) {
        CHECK(deception->status == model::ModuleStatus::Service);
        CHECK(std::string(deception->capability).find("daemon") != std::string::npos);
        CHECK(std::string(model::module_status_label(deception->status)) == "SERVICE");
    }

    if (failures) return EXIT_FAILURE;
    std::cout << "model tests passed\n";
    return EXIT_SUCCESS;
}
