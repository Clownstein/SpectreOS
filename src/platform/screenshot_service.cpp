/*
 * SPDX-FileCopyrightText: 2026 M5Stack Technology CO LTD
 *
 * SPDX-License-Identifier: MIT
 */

#include "screenshot_service.h"

#include "lvgl.h"
#include "private_file.h"

#include <png.h>

#include <chrono>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <string>
#include <vector>

#if !defined(_WIN32)
#include <pwd.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace platform::screenshot {
namespace {

std::filesystem::path screenshot_directory() {
    if (const char* home = std::getenv("HOME"); home && home[0] != '\0') {
        return std::filesystem::path(home) / "Pictures" / "Screenshots" / "SPECTRE OS";
    }
#if !defined(_WIN32)
    if (const passwd* user = getpwuid(getuid()); user && user->pw_dir && user->pw_dir[0] != '\0') {
        return std::filesystem::path(user->pw_dir) / "Pictures" / "Screenshots" / "SPECTRE OS";
    }
    return std::filesystem::path("/tmp") / ("spectre-os-screenshots-" + std::to_string(getuid()));
#else
    if (const char* profile = std::getenv("USERPROFILE"); profile && profile[0] != '\0') {
        return std::filesystem::path(profile) / "Pictures" / "Screenshots" / "SPECTRE OS";
    }
    if (const char* appdata = std::getenv("APPDATA"); appdata && appdata[0] != '\0') {
        return std::filesystem::path(appdata) / "spectre-os" / "Screenshots";
    }
    std::error_code ec;
    auto temporary_directory = std::filesystem::temp_directory_path(ec);
    if (ec || temporary_directory.empty()) return {};
    return temporary_directory / "spectre-os-screenshots";
#endif
}

bool ensure_private_screenshot_directory(const std::filesystem::path& directory, std::string& error) {
    error.clear();
    if (directory.empty() || directory.filename().empty()) {
        error = "Screenshot directory is unavailable";
        return false;
    }
    std::error_code ec;
    std::filesystem::create_directories(directory.parent_path(), ec);
    if (ec) {
        error = "Unable to create screenshot parent directory: " + ec.message();
        return false;
    }
    const auto status = std::filesystem::symlink_status(directory, ec);
    if (ec == std::errc::no_such_file_or_directory ||
        (!ec && status.type() == std::filesystem::file_type::not_found)) {
        return spectre::core::create_private_directory(directory, error);
    }
    if (ec) {
        error = "Unable to inspect screenshot directory: " + ec.message();
        return false;
    }
    return spectre::core::secure_private_directory(directory, error);
}

std::string timestamp_filename() {
    const auto now = std::chrono::system_clock::now();
    const auto timestamp = std::chrono::system_clock::to_time_t(now);
    const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  now.time_since_epoch()) %
                              1000;

    std::tm local_time{};
#if defined(_WIN32)
    localtime_s(&local_time, &timestamp);
#else
    localtime_r(&timestamp, &local_time);
#endif

    char buffer[48]{};
    std::snprintf(buffer,
                  sizeof(buffer),
                  "spectre_os_%04d%02d%02d_%02d%02d%02d_%03d.png",
                  local_time.tm_year + 1900,
                  local_time.tm_mon + 1,
                  local_time.tm_mday,
                  local_time.tm_hour,
                  local_time.tm_min,
                  local_time.tm_sec,
                  static_cast<int>(milliseconds.count()));
    return buffer;
}

bool write_png(const std::filesystem::path& path,
               const lv_draw_buf_t* snapshot,
               std::string& error) {
    if (!snapshot || !snapshot->data || snapshot->header.cf != LV_COLOR_FORMAT_ARGB8888) {
        error = "Invalid LVGL snapshot";
        return false;
    }

    const auto width = static_cast<png_uint_32>(snapshot->header.w);
    const auto height = static_cast<png_uint_32>(snapshot->header.h);
    constexpr std::uint64_t kMaxScreenshotBytes = 32ULL * 1024ULL * 1024ULL;
    const auto row_bytes = static_cast<std::uint64_t>(width) * 4U;
    if (width == 0 || height == 0 || row_bytes > kMaxScreenshotBytes ||
        static_cast<std::uint64_t>(height) > kMaxScreenshotBytes / row_bytes ||
        snapshot->header.stride < row_bytes) {
        error = "Screenshot dimensions or stride are invalid or exceed the 32 MiB limit";
        return false;
    }

    spectre::core::PrivateFileWriter output;
    if (!output.create(path, error)) return false;
    std::vector<uint8_t> row(static_cast<std::size_t>(row_bytes));
    struct OutputContext {
        spectre::core::PrivateFileWriter* writer{nullptr};
        std::string error;
    } output_context{&output, {}};
    const auto write_callback = [](png_structp png, png_bytep data, png_size_t length) {
        auto* context = static_cast<OutputContext*>(png_get_io_ptr(png));
        if (!context || !context->writer || !context->writer->write(data, length, context->error)) {
            png_error(png, "unable to write private PNG data");
        }
    };
    const auto flush_callback = [](png_structp) {};

    png_structp png = png_create_write_struct(PNG_LIBPNG_VER_STRING, nullptr, nullptr, nullptr);
    png_infop info = png ? png_create_info_struct(png) : nullptr;
    if (!png || !info) {
        if (png) {
            png_destroy_write_struct(&png, nullptr);
        }
        std::string close_error;
        (void)output.close(close_error);
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
        error = "Unable to initialize PNG encoder";
        return false;
    }

    if (setjmp(png_jmpbuf(png))) {
        png_destroy_write_struct(&png, &info);
        std::string close_error;
        (void)output.close(close_error);
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
        error = output_context.error.empty() ? "PNG encoding failed" : output_context.error;
        return false;
    }

    png_set_write_fn(png, &output_context, write_callback, flush_callback);
    png_set_IHDR(png,
                 info,
                 width,
                 height,
                 8,
                 PNG_COLOR_TYPE_RGBA,
                 PNG_INTERLACE_NONE,
                 PNG_COMPRESSION_TYPE_DEFAULT,
                 PNG_FILTER_TYPE_DEFAULT);
    png_write_info(png, info);

    const auto* source = static_cast<const uint8_t*>(snapshot->data);
    for (png_uint_32 y = 0; y < height; ++y) {
        const auto* source_row = source + static_cast<std::size_t>(y) * snapshot->header.stride;
        for (png_uint_32 x = 0; x < width; ++x) {
            const auto* bgra = source_row + static_cast<std::size_t>(x) * 4U;
            auto* rgba = row.data() + static_cast<std::size_t>(x) * 4U;
            rgba[0] = bgra[2];
            rgba[1] = bgra[1];
            rgba[2] = bgra[0];
            rgba[3] = bgra[3];
        }
        png_write_row(png, row.data());
    }

    png_write_end(png, nullptr);
    png_destroy_write_struct(&png, &info);
    if (!output.close(error)) {
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
        return false;
    }
    return true;
}

} // namespace

CaptureResult capture_active_screen() {
    CaptureResult result;
    auto* screen = lv_screen_active();
    if (!screen) {
        result.error = "No active screen";
        return result;
    }

    const auto directory = screenshot_directory();
    if (!ensure_private_screenshot_directory(directory, result.error)) {
        result.error = "Unable to prepare private screenshot directory: " + result.error;
        return result;
    }

    const auto path = directory / timestamp_filename();
    lv_draw_buf_t* snapshot = lv_snapshot_take(screen, LV_COLOR_FORMAT_ARGB8888);
    if (!snapshot) {
        result.error = "LVGL snapshot failed";
        return result;
    }

    result.success = write_png(path, snapshot, result.error);
    lv_draw_buf_destroy(snapshot);
    if (result.success) {
        result.path = path.string();
    }
    return result;
}

} // namespace platform::screenshot
