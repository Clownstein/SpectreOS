/*
 * SPDX-License-Identifier: MIT
 */
#include "home_screen.h"

#include "asset_manager.h"
#include "bindings.h"
#include "theme.h"

namespace screen {
namespace {

lv_color_t status_color(const model::ModuleDescriptor& descriptor, const bool dark_mode) {
    const auto colors = view::palette(dark_mode);
    switch (descriptor.status) {
        case model::ModuleStatus::FixtureReady: return colors.success;
        case model::ModuleStatus::HardwareGated: return colors.warning;
        case model::ModuleStatus::Available: return colors.primary;
        case model::ModuleStatus::Service: return colors.info;
        case model::ModuleStatus::Simulated: return colors.info;
        case model::ModuleStatus::Planned:
        default: return colors.text_disabled;
    }
}

void set_text_style(lv_obj_t* label, const lv_font_t* font, const lv_color_t color) {
    lv_obj_set_style_text_font(label, font, 0);
    lv_obj_set_style_text_color(label, color, 0);
}

} // namespace

HomeScreen::HomeScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets)
    : BaseScreen(view_model, assets) {
    init();
}

void HomeScreen::build_content(lv_obj_t* content) {
    const auto colors = view::palette(view_model().is_dark_mode());
    const auto* small_font = assets().load_standard_font(10, app::StandardFontWeight::Regular);
    if (!small_font) small_font = &lv_font_montserrat_10;
    const auto* label_font = assets().load_standard_font(11, app::StandardFontWeight::Regular);
    if (!label_font) label_font = &lv_font_montserrat_12;

    auto* mode = lv_label_create(content);
    lv_label_set_text(mode, view_model().runtime_mode_label());
    set_text_style(mode, small_font, colors.warning);
    lv_obj_align(mode, LV_ALIGN_TOP_LEFT, 8, 3);

    auto* count = lv_label_create(content);
    lv_label_set_text(count, "9 DEFENSIVE MODULES");
    set_text_style(count, small_font, colors.info);
    lv_obj_align(count, LV_ALIGN_TOP_RIGHT, -8, 3);

    for (std::size_t index = 0; index < model::module_count(); ++index) {
        const auto* descriptor = model::module_at(index);
        if (!descriptor) continue;
        const int column = static_cast<int>(index % 3);
        const int row = static_cast<int>(index / 3);

        auto* tile = lv_obj_create(content);
        tiles_[index] = tile;
        lv_obj_remove_style_all(tile);
        lv_obj_set_size(tile, 96, 22);
        lv_obj_set_pos(tile, 7 + column * 103, 18 + row * 26);
        lv_obj_clear_flag(tile, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_style_radius(tile, 3, 0);
        lv_obj_set_style_border_width(tile, 1, 0);
        lv_obj_set_style_pad_all(tile, 0, 0);

        auto* name = lv_label_create(tile);
        name_labels_[index] = name;
        lv_label_set_text(name, descriptor->name);
        set_text_style(name, label_font, colors.text);
        lv_obj_align(name, LV_ALIGN_LEFT_MID, 5, 0);

        auto* status = lv_label_create(tile);
        status_labels_[index] = status;
        lv_label_set_text(status, model::module_status_label(descriptor->status));
        set_text_style(status, small_font, status_color(*descriptor, view_model().is_dark_mode()));
        lv_obj_align(status, LV_ALIGN_RIGHT_MID, -5, 0);
    }

    auto* activity = lv_label_create(content);
    lv_label_bind_text(activity, view_model().activity_subject(), nullptr);
    lv_label_set_long_mode(activity, LV_LABEL_LONG_SCROLL_CIRCULAR);
    lv_obj_set_width(activity, 304);
    set_text_style(activity, small_font, colors.text);
    lv_obj_align(activity, LV_ALIGN_BOTTOM_MID, 0, -2);

    reactive::observe_obj(content, view_model().selected_module_subject(), selection_observer_cb, this);
    reactive::observe_obj(content, view_model().dark_mode_subject(), theme_observer_cb, this);
    update_selection();
}

void HomeScreen::update_selection() {
    for (std::size_t index = 0; index < tiles_.size(); ++index) {
        apply_tile_style(index);
    }
}

void HomeScreen::apply_tile_style(std::size_t index) {
    if (index >= tiles_.size() || !tiles_[index]) return;
    const auto* descriptor = model::module_at(index);
    if (!descriptor) return;

    const bool selected = static_cast<int>(index) == view_model().selected_module_index();
    const bool dark = view_model().is_dark_mode();
    const auto colors = view::palette(dark);
    lv_obj_set_style_bg_opa(tiles_[index], LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(tiles_[index], selected ? colors.button : colors.surface, 0);
    lv_obj_set_style_border_color(tiles_[index], selected ? colors.primary : colors.border, 0);
    lv_obj_set_style_border_width(tiles_[index], selected ? 2 : 1, 0);
    if (name_labels_[index]) {
        lv_obj_set_style_text_color(name_labels_[index], selected ? colors.primary : colors.text, 0);
    }
    if (status_labels_[index]) {
        lv_obj_set_style_text_color(status_labels_[index], status_color(*descriptor, dark), 0);
    }
}

void HomeScreen::selection_observer_cb(lv_observer_t* observer, lv_subject_t*) {
    auto* screen = static_cast<HomeScreen*>(lv_observer_get_user_data(observer));
    if (screen) screen->update_selection();
}

void HomeScreen::theme_observer_cb(lv_observer_t* observer, lv_subject_t*) {
    auto* screen = static_cast<HomeScreen*>(lv_observer_get_user_data(observer));
    if (screen) screen->update_selection();
}

} // namespace screen
