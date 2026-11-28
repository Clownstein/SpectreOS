/*
 * SPDX-License-Identifier: MIT
 */
#include "base_model.h"

namespace model {

const char* BaseModel::app_title() { return "SPECTRE OS"; }
const char* BaseModel::current_title() const { return page_title(current_page_); }
const char* BaseModel::runtime_mode_label() {
#if USE_DESKTOP
    return "DESKTOP SIMULATION";
#else
    return "DEVICE RUNTIME";
#endif
}

bool BaseModel::dark_mode() const { return dark_mode_; }
void BaseModel::set_dark_mode(const bool enabled) { dark_mode_ = enabled; }
void BaseModel::toggle_dark_mode() { dark_mode_ = !dark_mode_; }
AppPage BaseModel::current_page() const { return current_page_; }

void BaseModel::set_current_page(const AppPage page) {
    current_page_ = page;
    if (const int index = module_index_for_page(page); index >= 0) selected_module_index_ = index;
}

void BaseModel::show_home() { current_page_ = AppPage::Home; }
int BaseModel::selected_module_index() const { return selected_module_index_; }

void BaseModel::set_selected_module_index(int index) {
    const int count = static_cast<int>(module_count());
    if (count <= 0) { selected_module_index_ = 0; return; }
    index %= count;
    if (index < 0) index += count;
    selected_module_index_ = index;
}

void BaseModel::select_next_module() { set_selected_module_index(selected_module_index_ + 1); }
void BaseModel::select_previous_module() { set_selected_module_index(selected_module_index_ - 1); }

AppPage BaseModel::activate_selected_module() {
    if (const auto* descriptor = module_at(static_cast<std::size_t>(selected_module_index_))) {
        set_current_page(descriptor->page);
        return descriptor->page;
    }
    return current_page_;
}

} // namespace model
