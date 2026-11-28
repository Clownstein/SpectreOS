/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "base_screen.h"

namespace screen {

class ModuleScreen final : public BaseScreen {
public:
    ModuleScreen(viewmodel::BaseViewModel& view_model,
                 app::AssetManager& assets,
                 model::AppPage page);

protected:
    void build_content(lv_obj_t* content) override;

private:
    model::AppPage page_;
};

} // namespace screen
