/*
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include <cstdint>

namespace view {

constexpr const char* ICON_SIGN_OUT           = "\uE42A";
constexpr const char* ICON_MOON               = "\uE330";
constexpr const char* ICON_SUN                = "\uE474";
constexpr const char* ICON_SQUARE_ARROW_LEFT  = "\uE074";
constexpr const char* ICON_SQUARE_ARROW_RIGHT = "\uE076";
constexpr const char* ICON_INFO               = "\uE2CE";
constexpr const char* ICON_WIFI_NONE          = "\uE4F0";
constexpr const char* ICON_WIFI_LOW           = "\uE4EC";
constexpr const char* ICON_WIFI_MEDIUM        = "\uE4EE";
constexpr const char* ICON_WIFI_HIGH          = "\uE4EA";
constexpr const char* ICON_ETHERNET           = "\uEDDE";
constexpr const char* ICON_BAT_FULL           = "\uE7C4";
constexpr const char* ICON_BAT_HIGH           = "\uE7C2";
constexpr const char* ICON_BAT_MEDIUM         = "\uE7C0";
constexpr const char* ICON_BAT_LOW            = "\uE7BE";
constexpr const char* ICON_BAT_EMPTY          = "\uE7C6";
constexpr const char* ICON_BAT_CHARGING       = "\uE0BC";

namespace color {

namespace light {
constexpr uint32_t kPrimary      = 0x006d7a;
constexpr uint32_t kInfo         = 0x5b3fc4;
constexpr uint32_t kSuccess      = 0x087f5b;
constexpr uint32_t kWarning      = 0xa15c00;
constexpr uint32_t kError        = 0xc92a4a;
constexpr uint32_t kBody         = 0xf3f6f8;
constexpr uint32_t kCard         = 0xffffff;
constexpr uint32_t kAction       = 0xe8eef2;
constexpr uint32_t kButton       = 0xe2e9ee;
constexpr uint32_t kBorder       = 0x9fb0ba;
constexpr uint32_t kTextPrimary  = 0x101820;
constexpr uint32_t kTextDisabled = 0x75838c;
} // namespace light

namespace dark {
// SPECTRE brand anchors: Spectre Black, Obsidian, Spectral Cyan, Phantom Violet.
constexpr uint32_t kPrimary      = 0x00e5ff;
constexpr uint32_t kInfo         = 0x8b5cf6;
constexpr uint32_t kSuccess      = 0x2ee6a8;
constexpr uint32_t kWarning      = 0xffb547;
constexpr uint32_t kError        = 0xff4d6d;
constexpr uint32_t kBody         = 0x0b0c12;
constexpr uint32_t kCard         = 0x101820;
constexpr uint32_t kAction       = 0x151c26;
constexpr uint32_t kButton       = 0x172230;
constexpr uint32_t kBorder       = 0x244252;
constexpr uint32_t kTextPrimary  = 0xe8f7fb;
constexpr uint32_t kTextDisabled = 0x617485;
} // namespace dark

} // namespace color

} // namespace view
