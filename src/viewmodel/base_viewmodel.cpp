/*
 * SPDX-License-Identifier: MIT
 */
#include "base_viewmodel.h"

#include <utility>

namespace viewmodel {
namespace {
int page_to_int(model::AppPage page) { return static_cast<int>(page); }
} // namespace

BaseViewModel::BaseViewModel()
    : title_subject_(model_.app_title()),
      dark_mode_subject_(model_.dark_mode()),
      current_page_subject_(page_to_int(model_.current_page())),
      selected_module_subject_(model_.selected_module_index()),
      activity_subject_("Select a module. Fixture-backed workflows are labeled; hardware support is capability-gated."),
      module_rows_subject_("Persisted rows will appear after import or analysis."),
      quit_requested_subject_(false) {}

BaseViewModel::~BaseViewModel() = default;
lv_subject_t* BaseViewModel::title_subject() { return title_subject_.native(); }
lv_subject_t* BaseViewModel::dark_mode_subject() { return dark_mode_subject_.native(); }
lv_subject_t* BaseViewModel::current_page_subject() { return current_page_subject_.native(); }
lv_subject_t* BaseViewModel::selected_module_subject() { return selected_module_subject_.native(); }
lv_subject_t* BaseViewModel::activity_subject() { return activity_subject_.native(); }
lv_subject_t* BaseViewModel::module_rows_subject() { return module_rows_subject_.native(); }
lv_subject_t* BaseViewModel::quit_requested_subject() { return quit_requested_subject_.native(); }
bool BaseViewModel::is_dark_mode() const { return model_.dark_mode(); }
const char* BaseViewModel::runtime_mode_label() const { return model_.runtime_mode_label(); }

void BaseViewModel::set_dark_mode(const bool enabled) { model_.set_dark_mode(enabled); publish_all(); }
void BaseViewModel::toggle_dark_mode() { model_.toggle_dark_mode(); publish_all(); }
model::AppPage BaseViewModel::current_page() const { return model_.current_page(); }
int BaseViewModel::selected_module_index() const { return model_.selected_module_index(); }

void BaseViewModel::show_home() {
    model_.show_home();
    set_activity("Home. Use 5/7 or arrows to select a module, 8 to open.");
    publish_all();
}

void BaseViewModel::open_module(const model::AppPage page) {
    if (page == model::AppPage::Timeline || page == model::AppPage::Case) {
        model_.set_current_page(page);
        set_activity(page == model::AppPage::Timeline ?
            "Investigation timeline. Press 5 for case overview." :
            "Case overview. Press 5 to apply case files or add a snapshot note; 7 opens the timeline.");
        publish_all();
        return;
    }
    if (!model::is_module_page(page)) { show_home(); return; }
    model_.set_current_page(page);
    if (const auto* descriptor = model::module_for_page(page)) set_activity(descriptor->tagline);
    publish_all();
}

void BaseViewModel::select_next_module() {
    model_.select_next_module();
    set_activity("Module selection moved forward.");
    publish_all();
}

void BaseViewModel::select_previous_module() {
    model_.select_previous_module();
    set_activity("Module selection moved back.");
    publish_all();
}

void BaseViewModel::activate_selected_module() {
    const auto page = model_.activate_selected_module();
    if (const auto* descriptor = model::module_for_page(page)) set_activity(descriptor->tagline);
    publish_all();
}

void BaseViewModel::open_next_module() {
    if (model_.current_page() == model::AppPage::Timeline) {
        open_module(model::AppPage::Case);
        return;
    }
    if (model_.current_page() == model::AppPage::Case) {
        open_module(model::AppPage::Timeline);
        return;
    }
    const int current = model::module_index_for_page(model_.current_page());
    if (current >= 0) {
        model_.set_selected_module_index(current + 1);
    }
    else {
        model_.select_next_module();
    }
    activate_selected_module();
}

void BaseViewModel::set_primary_action_handler(PrimaryActionHandler handler) {
    primary_action_handler_ = std::move(handler);
}

void BaseViewModel::set_module_rows_provider(ModuleRowsProvider provider) {
    module_rows_provider_ = std::move(provider);
    refresh_module_rows();
}

void BaseViewModel::refresh_module_rows() {
    if (!module_rows_provider_) return;
    module_rows_subject_.set(module_rows_provider_(model_.current_page()).c_str());
}

void BaseViewModel::report_background_result(model::AppPage page, const std::string& message) {
    if (model_.current_page() != page) return;
    set_activity(message.c_str());
    refresh_module_rows();
}

void BaseViewModel::primary_action() {
    const auto page = model_.current_page();
    if (page == model::AppPage::Home) { activate_selected_module(); return; }
    if (page == model::AppPage::Timeline) { open_module(model::AppPage::Case); return; }
    if (primary_action_handler_) {
        const auto message = primary_action_handler_(page);
        if (!message.empty()) {
            set_activity(message.c_str());
            refresh_module_rows();
            return;
        }
    }
    if (page == model::AppPage::Case) { open_module(model::AppPage::Timeline); return; }
    if (const auto* descriptor = model::module_for_page(page)) {
        if (descriptor->status == model::ModuleStatus::FixtureReady)
            set_activity("No module action handler is connected in this runtime.");
        else if (descriptor->status == model::ModuleStatus::HardwareGated)
            set_activity("Hardware-gated module. No physical device validation is claimed yet.");
        else
            set_activity("Module action is unavailable in this runtime.");
    }
}

void BaseViewModel::status_action() {
    if (model_.current_page() == model::AppPage::Timeline) {
        set_activity("Timeline shows persisted security events. Use 4 to return home.");
        return;
    }
    if (model_.current_page() == model::AppPage::Case) {
        open_module(model::AppPage::Timeline);
        return;
    }
    open_module(model::AppPage::Timeline);
}

void BaseViewModel::request_quit() { quit_requested_subject_.set(true); }

void BaseViewModel::publish_all() {
    refresh_module_rows();
    title_subject_.set(model_.current_title());
    dark_mode_subject_.set(model_.dark_mode());
    current_page_subject_.set(page_to_int(model_.current_page()));
    selected_module_subject_.set(model_.selected_module_index());
}

void BaseViewModel::set_activity(const char* message) { activity_subject_.set(message ? message : ""); }

} // namespace viewmodel
