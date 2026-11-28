/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "subjects.h"
#include "base_model.h"
#include "lvgl.h"

#include <functional>
#include <string>
#include <vector>

namespace viewmodel {

class BaseViewModel {
public:
    using PrimaryActionHandler = std::function<std::string(model::AppPage)>;
    using ModuleRowsProvider = std::function<std::string(model::AppPage)>;
    BaseViewModel();
    ~BaseViewModel();
    BaseViewModel(const BaseViewModel&) = delete;
    BaseViewModel& operator=(const BaseViewModel&) = delete;

    lv_subject_t* title_subject();
    lv_subject_t* dark_mode_subject();
    lv_subject_t* current_page_subject();
    lv_subject_t* selected_module_subject();
    lv_subject_t* activity_subject();
    lv_subject_t* module_rows_subject();
    lv_subject_t* quit_requested_subject();

    [[nodiscard]] bool is_dark_mode() const;
    [[nodiscard]] const char* runtime_mode_label() const;
    void set_dark_mode(bool enabled);
    void toggle_dark_mode();

    [[nodiscard]] model::AppPage current_page() const;
    [[nodiscard]] int selected_module_index() const;
    void show_home();
    void open_module(model::AppPage page);
    void select_next_module();
    void select_previous_module();
    void activate_selected_module();
    void open_next_module();
    void primary_action();
    void set_primary_action_handler(PrimaryActionHandler handler);
    void set_module_rows_provider(ModuleRowsProvider provider);
    void refresh_module_rows();
    void report_background_result(model::AppPage page, const std::string& message);
    void status_action();
    void request_quit();

private:
    void publish_all();
    void set_activity(const char* message);

    model::BaseModel model_;
    reactive::StringSubject<48> title_subject_;
    reactive::BoolSubject dark_mode_subject_;
    reactive::IntSubject current_page_subject_;
    reactive::IntSubject selected_module_subject_;
    reactive::StringSubject<160> activity_subject_;
    reactive::StringSubject<512> module_rows_subject_;
    reactive::BoolSubject quit_requested_subject_;
    PrimaryActionHandler primary_action_handler_;
    ModuleRowsProvider module_rows_provider_;
};

} // namespace viewmodel
