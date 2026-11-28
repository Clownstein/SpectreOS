/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "base_screen.h"

namespace screen {

class TimelineScreen final : public BaseScreen {
public:
    TimelineScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets);

protected:
    void build_content(lv_obj_t* content) override;
};

} // namespace screen
