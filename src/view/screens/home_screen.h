/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "base_screen.h"

#include <array>

namespace screen {

class HomeScreen final : public BaseScreen {
public:
    HomeScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets);

protected:
    void build_content(lv_obj_t* content) override;

private:
    void update_selection();
    void apply_tile_style(std::size_t index);
    static void selection_observer_cb(lv_observer_t* observer, lv_subject_t* subject);
    static void theme_observer_cb(lv_observer_t* observer, lv_subject_t* subject);

    std::array<lv_obj_t*, 9> tiles_{};
    std::array<lv_obj_t*, 9> name_labels_{};
    std::array<lv_obj_t*, 9> status_labels_{};
};

} // namespace screen
