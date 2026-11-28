// SPDX-License-Identifier: MIT
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <variant>
#include <vector>

namespace spectre::core {

constexpr std::size_t kMaxModuleManifestBytes = 65536;

class JsonValue {
public:
    using Array = std::vector<JsonValue>;
    using Object = std::map<std::string, JsonValue>;
    using Value = std::variant<std::nullptr_t, bool, double, std::string, Array, Object>;

    JsonValue() : value_(nullptr) {}
    explicit JsonValue(Value value) : value_(std::move(value)) {}

    [[nodiscard]] bool is_null() const { return std::holds_alternative<std::nullptr_t>(value_); }
    [[nodiscard]] bool is_bool() const { return std::holds_alternative<bool>(value_); }
    [[nodiscard]] bool is_number() const { return std::holds_alternative<double>(value_); }
    [[nodiscard]] bool is_string() const { return std::holds_alternative<std::string>(value_); }
    [[nodiscard]] bool is_array() const { return std::holds_alternative<Array>(value_); }
    [[nodiscard]] bool is_object() const { return std::holds_alternative<Object>(value_); }

    [[nodiscard]] double number() const { return is_number() ? std::get<double>(value_) : 0.0; }
    [[nodiscard]] bool boolean() const { return is_bool() ? std::get<bool>(value_) : false; }
    [[nodiscard]] const std::string& string() const;
    [[nodiscard]] const Array& array() const;
    [[nodiscard]] const Object& object() const;
    [[nodiscard]] const JsonValue* find(const std::string& key) const;

private:
    Value value_;
};

bool parse_json(const std::string& text, JsonValue& value, std::string& error);

struct ModuleActionManifest {
    std::string id;
    std::string title;
    std::string kind;
    std::string runtime;
    std::string entry;
    std::vector<std::string> args;
    std::uint32_t timeout_ms{3000};
};

struct ModuleManifest {
    std::string id;
    std::string version;
    std::string display_name;
    std::vector<std::string> permissions;
    std::vector<std::string> hardware;
    std::vector<ModuleActionManifest> actions;
    std::vector<std::string> emits;
    std::vector<std::string> subscribes;
};

struct ModuleValidationResult {
    bool valid{false};
    std::vector<std::string> errors;
    std::vector<std::string> warnings;
};

ModuleValidationResult validate_module_manifest_text(const std::string& text, ModuleManifest& manifest);
std::string module_manifest_summary(const ModuleManifest& manifest);

// Internal API foundation: modules expose metadata and declarative actions but do
// not receive database write access or execute arbitrary commands.
class ISpectreModule {
public:
    virtual ~ISpectreModule() = default;
    [[nodiscard]] virtual ModuleManifest manifest() const = 0;
};

class DeclarativeModule final : public ISpectreModule {
public:
    explicit DeclarativeModule(ModuleManifest manifest) : manifest_(std::move(manifest)) {}
    ModuleManifest manifest() const override { return manifest_; }
private:
    ModuleManifest manifest_;
};

} // namespace spectre::core
