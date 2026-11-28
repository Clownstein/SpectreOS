/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "module_catalog.h"

namespace model {

class BaseModel {
public:
    [[nodiscard]] static const char* app_title();
    [[nodiscard]] const char* current_title() const;
    [[nodiscard]] static const char* runtime_mode_label();

    [[nodiscard]] bool dark_mode() const;
    void set_dark_mode(bool enabled);
    void toggle_dark_mode();

    [[nodiscard]] AppPage current_page() const;
    void set_current_page(AppPage page);
    void show_home();

    [[nodiscard]] int selected_module_index() const;
    void set_selected_module_index(int index);
    void select_next_module();
    void select_previous_module();
    AppPage activate_selected_module();

private:
    bool dark_mode_ = true;
    AppPage current_page_ = AppPage::Home;
    int selected_module_index_ = 0;
};

} // namespace model
