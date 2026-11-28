// SPDX-License-Identifier: MIT
#include "application_config.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>

namespace {
int failures = 0;

void check(bool condition, const char* expression, int line) {
    if (!condition) {
        std::cerr << "FAIL line " << line << ": " << expression << '\n';
        ++failures;
    }
}

#define CHECK(value) check(static_cast<bool>(value), #value, __LINE__)

std::string read_all(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

void test_round_trip_and_atomic_update(const std::filesystem::path& root) {
    const auto path = root / "prefs" / "spectre-os.conf";
    app::ApplicationConfig config;
    config.dark_mode = true;
    std::string error;
    const bool first_save = app::save_application_config(path.string(), config, error);
    if (!first_save) std::cerr << "config save failed: " << error << '\n';
    CHECK(first_save);
    CHECK(std::filesystem::is_regular_file(path));
    CHECK(read_all(path).find("dark_mode=yes") != std::string::npos);

    app::ApplicationConfig loaded;
    const bool first_load = app::load_application_config(path.string(), loaded, error);
    if (!first_load) std::cerr << "config load failed: " << error << '\n';
    CHECK(first_load);
    CHECK(loaded.dark_mode);

    config.dark_mode = false;
    CHECK(app::save_application_config(path.string(), config, error));
    CHECK(app::load_application_config(path.string(), loaded, error));
    CHECK(!loaded.dark_mode);
    std::size_t entries = 0;
    for (const auto& entry : std::filesystem::directory_iterator(path.parent_path())) {
        (void)entry;
        ++entries;
    }
    CHECK(entries == 1);
}

void test_link_rejection_and_bounds(const std::filesystem::path& root) {
    const auto directory = root / "unsafe";
    std::error_code ec;
    std::filesystem::create_directories(directory, ec);
    CHECK(!ec);
    const auto victim = directory / "victim.txt";
    const auto config = directory / "spectre-os.conf";
    { std::ofstream output(victim, std::ios::binary); output << "preserve this file\n"; }
    std::filesystem::create_hard_link(victim, config, ec);
    if (!ec) {
        app::ApplicationConfig loaded;
        std::string error;
        CHECK(!app::load_application_config(config.string(), loaded, error));
        app::ApplicationConfig replacement;
        replacement.dark_mode = true;
        CHECK(!app::save_application_config(config.string(), replacement, error));
        CHECK(read_all(victim) == "preserve this file\n");
    }

    const auto oversized = directory / "oversized.conf";
    { std::ofstream output(oversized, std::ios::binary); output << std::string(64U * 1024U + 1U, 'x'); }
    app::ApplicationConfig loaded;
    std::string error;
    CHECK(!app::load_application_config(oversized.string(), loaded, error));
}
} // namespace

int main() {
    const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto root = std::filesystem::temp_directory_path() / ("spectre-config-tests-" + std::to_string(nonce));
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    ec.clear();
    std::filesystem::create_directories(root, ec);
    CHECK(!ec);
    test_round_trip_and_atomic_update(root);
    test_link_rejection_and_bounds(root);
    std::filesystem::remove_all(root, ec);
    return failures == 0 ? 0 : 1;
}
