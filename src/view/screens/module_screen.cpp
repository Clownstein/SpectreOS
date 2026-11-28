/*
 * SPDX-License-Identifier: MIT
 */
#include "module_screen.h"

#include "asset_manager.h"
#include "capabilities.h"
#include "confined_file.h"
#include "radar_fixture.h"
#include "bindings.h"
#include "theme.h"

#include <filesystem>
#include <cstdint>
#include <string>

namespace screen {

namespace {

const char* capability_id_for_page(model::AppPage page) {
    switch (page) {
        case model::AppPage::Radar: return "network";
        case model::AppPage::Lens: return "camera";
        case model::AppPage::Trust: return "usb";
        case model::AppPage::Deception: return "network";
        default: return nullptr;
    }
}


spectre::core::RadarFixture load_embedded_radar_fixture(app::AssetManager& assets) {
    spectre::core::RadarFixture fixture;
    std::string error;
    std::string contents;
    std::string digest;
    std::uint64_t size = 0;
    constexpr std::uint64_t kMaxRadarFixtureBytes = 4U * 1024U * 1024U;
    const std::filesystem::path relative_path{"fixtures/radar_home_lab.fixture"};
    bool loaded = false;
    for (const auto& root : assets.roots()) {
        std::error_code status_error;
        const auto status = std::filesystem::symlink_status(root / relative_path, status_error);
        if (status_error == std::errc::no_such_file_or_directory ||
            (!status_error && status.type() == std::filesystem::file_type::not_found)) continue;
        if (status_error || !spectre::core::read_confined_bundle_file(
                root, relative_path.generic_string(), kMaxRadarFixtureBytes,
                &contents, size, digest, error)) {
            error = "RADAR fixture could not be read safely";
            break;
        }
        loaded = true;
        break;
    }
    if (loaded) spectre::core::parse_radar_fixture(contents, fixture, error);
    if (!error.empty()) fixture = spectre::core::RadarFixture{};
    return fixture;
}

} // namespace

ModuleScreen::ModuleScreen(viewmodel::BaseViewModel& view_model,
                           app::AssetManager& assets,
                           model::AppPage page)
    : BaseScreen(view_model, assets), page_(page) {
    init();
}

void ModuleScreen::build_content(lv_obj_t* content) {
    const auto* descriptor = model::module_for_page(page_);
    const auto colors = view::palette(view_model().is_dark_mode());
    const auto* title_font = assets().load_standard_font(15);
    if (!title_font) title_font = &lv_font_montserrat_14;
    const auto* body_font = assets().load_standard_font(11, app::StandardFontWeight::Regular);
    if (!body_font) body_font = &lv_font_montserrat_12;
    const auto* small_font = assets().load_standard_font(10, app::StandardFontWeight::Regular);
    if (!small_font) small_font = &lv_font_montserrat_10;

    if (!descriptor) {
        auto* missing = lv_label_create(content);
        lv_label_set_text(missing, "Unknown module");
        lv_obj_center(missing);
        reactive::bind_theme(missing, view_model().dark_mode_subject(), reactive::ThemeRole::Text);
        return;
    }

    auto* status = lv_label_create(content);
    const bool compact_rows = page_ == model::AppPage::Intel || page_ == model::AppPage::Packet ||
                              page_ == model::AppPage::Radar || page_ == model::AppPage::Lens || page_ == model::AppPage::Trust;
    lv_label_set_text(status, page_ == model::AppPage::Intel ? "OFFLINE" :
                      page_ == model::AppPage::Packet ? "PCAP" : page_ == model::AppPage::Radar ? "PASSIVE" :
                      page_ == model::AppPage::Lens ? "FILES" : page_ == model::AppPage::Trust ? "USB" :
                      model::module_status_label(descriptor->status));
    lv_obj_set_style_text_font(status, small_font, 0);
    lv_obj_set_style_text_color(status,
                                descriptor->status == model::ModuleStatus::FixtureReady ? colors.success :
                                descriptor->status == model::ModuleStatus::HardwareGated ? colors.warning : colors.info,
                                0);
    lv_obj_align(status, LV_ALIGN_TOP_RIGHT, -8, 4);

    auto* heading = lv_label_create(content);
    lv_label_set_text_fmt(heading, "%s MODULE", descriptor->name);
    lv_obj_set_style_text_font(heading, title_font, 0);
    lv_obj_set_style_text_color(heading, colors.primary, 0);
    lv_obj_align(heading, LV_ALIGN_TOP_LEFT, 8, 4);

    auto* tagline = lv_label_create(content);
    lv_label_set_text(tagline, descriptor->tagline);
    lv_label_set_long_mode(tagline, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(tagline, 300);
    lv_obj_set_style_text_font(tagline, body_font, 0);
    lv_obj_align(tagline, LV_ALIGN_TOP_LEFT, 8, 25);
    reactive::bind_theme(tagline, view_model().dark_mode_subject(), reactive::ThemeRole::Text);

    spectre::core::RadarFixture radar_fixture;
    bool has_radar_fixture = false;
    if (page_ == model::AppPage::Radar) {
        radar_fixture = load_embedded_radar_fixture(assets());
        has_radar_fixture = !radar_fixture.hosts.empty();
    }

    auto* capability = lv_label_create(content);
    if (has_radar_fixture) {
        lv_label_set_text_fmt(capability, "Fixture: %s", spectre::core::radar_fixture_summary(radar_fixture).c_str());
    }
    else {
        lv_label_set_text_fmt(capability, "Backend: %s", descriptor->capability);
    }
    lv_label_set_long_mode(capability, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(capability, 300);
    lv_obj_set_style_text_font(capability, small_font, 0);
    lv_obj_set_style_text_color(capability, colors.warning, 0);
    lv_obj_align(capability, LV_ALIGN_TOP_LEFT, 8, 49);

    auto* honesty = lv_label_create(content);
#if USE_DESKTOP
    lv_label_set_text(honesty, "Desktop: simulated or fixture-backed only; no hardware telemetry is claimed.");
#else
    lv_label_set_text(honesty, "Device: runtime probes gate hardware availability.");
#endif
    if (has_radar_fixture) {
        lv_label_set_text(honesty, "Offline RADAR topology prototype: synthetic fixture data, not a live scan.");
    }
    lv_label_set_long_mode(honesty, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(honesty, 300);
    lv_obj_set_style_text_font(honesty, small_font, 0);
    lv_obj_align(honesty, LV_ALIGN_TOP_LEFT, 8, 66);
    reactive::bind_theme(honesty, view_model().dark_mode_subject(), reactive::ThemeRole::Text);
    if (compact_rows) {
        // The advisory rows already identify their source. Reserve the small
        // device viewport for results and action feedback without overlap.
        lv_obj_add_flag(capability, LV_OBJ_FLAG_HIDDEN);
        lv_obj_add_flag(honesty, LV_OBJ_FLAG_HIDDEN);
    }

    const char* capability_id = capability_id_for_page(page_);
    const platform::Capability* probed = nullptr;
    const auto capabilities = platform::probe_capabilities();
    for (const auto& item : capabilities) {
        if (capability_id && item.id == capability_id) {
            probed = &item;
            break;
        }
    }
    auto* probe = lv_label_create(content);
    if (page_ == model::AppPage::Radar || page_ == model::AppPage::Packet || page_ == model::AppPage::Trust || page_ == model::AppPage::Forensic || page_ == model::AppPage::Intel || page_ == model::AppPage::Lens ||
        page_ == model::AppPage::Lab || page_ == model::AppPage::Deception ||
        page_ == model::AppPage::Modules) {
        lv_label_bind_text(probe, view_model().module_rows_subject(), nullptr);
    }
    else if (probed) {
        lv_label_set_text_fmt(probe,
                              "Probe: %s (%s)",
                              platform::capability_state_name(probed->state),
                              probed->detail.c_str());
    }
    else {
        lv_label_set_text(probe, "Probe: no direct hardware dependency in the initial shell");
    }
    lv_label_set_long_mode(probe, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(probe, 300);
    lv_obj_set_style_text_font(probe, small_font, 0);
    lv_obj_set_style_text_color(probe, colors.text_disabled, 0);
    if (compact_rows) {
        lv_obj_set_height(probe, 39);
        lv_obj_align(probe, LV_ALIGN_TOP_LEFT, 8, 43);
    }
    else lv_obj_align(probe, LV_ALIGN_TOP_LEFT, 8, 78);

    auto* activity = lv_label_create(content);
    lv_label_bind_text(activity, view_model().activity_subject(), nullptr);
    lv_label_set_long_mode(activity, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(activity, 300);
    lv_obj_set_style_text_font(activity, small_font, 0);
    lv_obj_set_style_text_color(activity, colors.info, 0);
    lv_obj_align(activity, LV_ALIGN_BOTTOM_LEFT, 8, -3);
    if (compact_rows) {
        lv_obj_set_height(activity, 23);
    }
}

} // namespace screen
