/*
 * SPDX-License-Identifier: MIT
 */
#include "timeline_screen.h"

#include "asset_manager.h"
#include "bindings.h"
#include "theme.h"

namespace screen {

TimelineScreen::TimelineScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets)
    : BaseScreen(view_model, assets) {
    init();
}

void TimelineScreen::build_content(lv_obj_t* content) {
    const auto colors = view::palette(view_model().is_dark_mode());
    const auto* title_font = assets().load_standard_font(15);
    if (!title_font) title_font = &lv_font_montserrat_14;
    const auto* small_font = assets().load_standard_font(10, app::StandardFontWeight::Regular);
    if (!small_font) small_font = &lv_font_montserrat_10;

    auto* heading = lv_label_create(content);
    lv_label_set_text(heading, "INVESTIGATION TIMELINE");
    lv_obj_set_style_text_font(heading, title_font, 0);
    lv_obj_set_style_text_color(heading, colors.primary, 0);
    lv_obj_align(heading, LV_ALIGN_TOP_LEFT, 8, 4);

    auto* explanation = lv_label_create(content);
    lv_label_set_text(explanation, "Merged security events and case notes across modules, newest first.");
    lv_label_set_long_mode(explanation, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(explanation, 300);
    lv_obj_set_style_text_font(explanation, small_font, 0);
    lv_obj_align(explanation, LV_ALIGN_TOP_LEFT, 8, 25);
    reactive::bind_theme(explanation, view_model().dark_mode_subject(), reactive::ThemeRole::Text);

    auto* rows = lv_label_create(content);
    lv_label_bind_text(rows, view_model().module_rows_subject(), nullptr);
    lv_label_set_long_mode(rows, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(rows, 300);
    lv_obj_set_style_text_font(rows, small_font, 0);
    lv_obj_align(rows, LV_ALIGN_TOP_LEFT, 8, 47);
    reactive::bind_theme(rows, view_model().dark_mode_subject(), reactive::ThemeRole::Text);

    auto* activity = lv_label_create(content);
    lv_label_bind_text(activity, view_model().activity_subject(), nullptr);
    lv_label_set_long_mode(activity, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(activity, 300);
    lv_obj_set_style_text_font(activity, small_font, 0);
    lv_obj_set_style_text_color(activity, colors.info, 0);
    lv_obj_align(activity, LV_ALIGN_BOTTOM_LEFT, 8, -3);
}

} // namespace screen
