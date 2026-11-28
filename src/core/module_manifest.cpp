// SPDX-License-Identifier: MIT
#include "module_manifest.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <set>
#include <sstream>

namespace spectre::core {
namespace {

const std::string& empty_string() {
    static const std::string value;
    return value;
}
const JsonValue::Array& empty_array() {
    static const JsonValue::Array value;
    return value;
}
const JsonValue::Object& empty_object() {
    static const JsonValue::Object value;
    return value;
}

constexpr std::size_t kMaxManifestActions = 32;
constexpr std::size_t kMaxManifestPermissions = 32;
constexpr std::size_t kMaxManifestHardwareEntries = 32;
constexpr std::size_t kMaxManifestCommandArguments = 32;
constexpr std::size_t kMaxManifestEventNames = 64;

class JsonParser {
public:
    explicit JsonParser(const std::string& text) : text_(text) {}

    bool parse(JsonValue& value, std::string& error) {
        skip_ws();
        if (!parse_value(value, error)) return false;
        skip_ws();
        if (position_ != text_.size()) {
            error = "trailing data at byte " + std::to_string(position_);
            return false;
        }
        return true;
    }

private:
    // Nested arrays/objects recurse; without a depth bound a small hostile
    // document can overflow the stack. 32 levels is far beyond any
    // legitimate manifest or restricted-module output.
    static constexpr std::size_t kMaxDepth = 32;
    const std::string& text_;
    std::size_t position_ = 0;
    std::size_t depth_ = 0;

    void skip_ws() {
        while (position_ < text_.size() && std::isspace(static_cast<unsigned char>(text_[position_]))) ++position_;
    }

    bool consume(char expected) {
        skip_ws();
        if (position_ < text_.size() && text_[position_] == expected) {
            ++position_;
            return true;
        }
        return false;
    }

    bool fail(const std::string& message, std::string& error) const {
        error = message + " at byte " + std::to_string(position_);
        return false;
    }

    bool parse_value(JsonValue& value, std::string& error) {
        skip_ws();
        if (position_ >= text_.size()) return fail("unexpected end of JSON", error);
        if (depth_ >= kMaxDepth) return fail("JSON nesting exceeds the depth limit", error);
        const char current = text_[position_];
        if (current == '{') {
            ++depth_;
            const bool ok = parse_object(value, error);
            --depth_;
            return ok;
        }
        if (current == '[') {
            ++depth_;
            const bool ok = parse_array(value, error);
            --depth_;
            return ok;
        }
        if (current == '"') {
            std::string result;
            if (!parse_string(result, error)) return false;
            value = JsonValue(JsonValue::Value(result));
            return true;
        }
        if (current == 't') return parse_literal("true", JsonValue::Value(true), value, error);
        if (current == 'f') return parse_literal("false", JsonValue::Value(false), value, error);
        if (current == 'n') return parse_literal("null", JsonValue::Value(nullptr), value, error);
        if (current == '-' || std::isdigit(static_cast<unsigned char>(current))) return parse_number(value, error);
        return fail("unexpected JSON token", error);
    }

    bool parse_literal(const char* literal, JsonValue::Value result, JsonValue& value, std::string& error) {
        const std::size_t length = std::string(literal).size();
        if (text_.compare(position_, length, literal) != 0) return fail("invalid literal", error);
        position_ += length;
        value = JsonValue(std::move(result));
        return true;
    }

    bool unicode_unit(std::uint32_t& unit, std::string& error) {
        if (position_ + 4 > text_.size()) return fail("short unicode escape", error);
        unit = 0;
        for (int digit = 0; digit < 4; ++digit) {
            const unsigned char ch = static_cast<unsigned char>(text_[position_++]);
            unsigned value;
            if (ch >= '0' && ch <= '9') value = ch - '0';
            else if (ch >= 'a' && ch <= 'f') value = ch - 'a' + 10;
            else if (ch >= 'A' && ch <= 'F') value = ch - 'A' + 10;
            else return fail("invalid unicode escape", error);
            unit = (unit << 4) | value;
        }
        return true;
    }

    bool parse_string(std::string& result, std::string& error) {
        if (!consume('"')) return fail("expected string", error);
        result.clear();
        while (position_ < text_.size()) {
            const char current = text_[position_++];
            if (current == '"') return true;
            if (current == '\\') {
                if (position_ >= text_.size()) break;
                const char escape = text_[position_++];
                switch (escape) {
                    case '"': result.push_back('"'); break;
                    case '\\': result.push_back('\\'); break;
                    case '/': result.push_back('/'); break;
                    case 'b': result.push_back('\b'); break;
                    case 'f': result.push_back('\f'); break;
                    case 'n': result.push_back('\n'); break;
                    case 'r': result.push_back('\r'); break;
                    case 't': result.push_back('\t'); break;
                    case 'u': {
                        std::uint32_t codepoint = 0;
                        if (!unicode_unit(codepoint, error)) return false;
                        if (codepoint >= 0xd800 && codepoint <= 0xdbff) {
                            if (position_ + 2 > text_.size() || text_[position_] != '\\' || text_[position_ + 1] != 'u')
                                return fail("missing low surrogate", error);
                            position_ += 2;
                            std::uint32_t low = 0;
                            if (!unicode_unit(low, error)) return false;
                            if (low < 0xdc00 || low > 0xdfff) return fail("invalid low surrogate", error);
                            codepoint = 0x10000 + ((codepoint - 0xd800) << 10) + (low - 0xdc00);
                        }
                        else if (codepoint >= 0xdc00 && codepoint <= 0xdfff) return fail("unexpected low surrogate", error);
                        if (codepoint <= 0x7f) result.push_back(static_cast<char>(codepoint));
                        else if (codepoint <= 0x7ff) {
                            result.push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
                            result.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
                        } else if (codepoint <= 0xffff) {
                            result.push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
                            result.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
                            result.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
                        } else {
                            result.push_back(static_cast<char>(0xf0 | (codepoint >> 18)));
                            result.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3f)));
                            result.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
                            result.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
                        }
                        break;
                    }
                    default: return fail("invalid string escape", error);
                }
            }
            else {
                if (static_cast<unsigned char>(current) < 0x20) return fail("control character in string", error);
                result.push_back(current);
            }
        }
        return fail("unterminated string", error);
    }

    bool parse_number(JsonValue& value, std::string& error) {
        const std::size_t start = position_;
        if (text_[position_] == '-') ++position_;
        if (position_ >= text_.size() || !std::isdigit(static_cast<unsigned char>(text_[position_]))) {
            return fail("invalid number", error);
        }
        if (text_[position_] == '0') ++position_;
        else while (position_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[position_]))) ++position_;
        if (position_ < text_.size() && text_[position_] == '.') {
            ++position_;
            if (position_ >= text_.size() || !std::isdigit(static_cast<unsigned char>(text_[position_]))) return fail("invalid fraction", error);
            while (position_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[position_]))) ++position_;
        }
        if (position_ < text_.size() && (text_[position_] == 'e' || text_[position_] == 'E')) {
            ++position_;
            if (position_ < text_.size() && (text_[position_] == '+' || text_[position_] == '-')) ++position_;
            if (position_ >= text_.size() || !std::isdigit(static_cast<unsigned char>(text_[position_]))) return fail("invalid exponent", error);
            while (position_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[position_]))) ++position_;
        }
        try {
            value = JsonValue(JsonValue::Value(std::stod(text_.substr(start, position_ - start))));
            return true;
        }
        catch (...) {
            return fail("invalid number", error);
        }
    }

    bool parse_array(JsonValue& value, std::string& error) {
        consume('[');
        JsonValue::Array array;
        skip_ws();
        if (consume(']')) {
            value = JsonValue(JsonValue::Value(array));
            return true;
        }
        while (true) {
            JsonValue item;
            if (!parse_value(item, error)) return false;
            array.push_back(std::move(item));
            if (consume(']')) break;
            if (!consume(',')) return fail("expected ',' or ']'", error);
        }
        value = JsonValue(JsonValue::Value(array));
        return true;
    }

    bool parse_object(JsonValue& value, std::string& error) {
        consume('{');
        JsonValue::Object object;
        skip_ws();
        if (consume('}')) {
            value = JsonValue(JsonValue::Value(object));
            return true;
        }
        while (true) {
            std::string key;
            if (!parse_string(key, error)) return false;
            if (!consume(':')) return fail("expected ':'", error);
            JsonValue item;
            if (!parse_value(item, error)) return false;
            // Reject duplicate keys instead of silently overwriting: silent
            // shadowing can hide which permission or entry actually applies.
            if (object.count(key) != 0) return fail("duplicate object key", error);
            object[key] = std::move(item);
            if (consume('}')) break;
            if (!consume(',')) return fail("expected ',' or '}'", error);
        }
        value = JsonValue(JsonValue::Value(object));
        return true;
    }
};

std::string string_field(const JsonValue& object, const std::string& key, std::size_t max_bytes = 256) {
    const auto* value = object.find(key);
    return value && value->is_string() && value->string().size() <= max_bytes
               ? value->string()
               : std::string();
}

bool strings_from_array(const JsonValue* value, std::vector<std::string>& output,
                        std::size_t max_items, std::size_t max_item_bytes) {
    output.clear();
    if (!value) return true;
    if (!value->is_array() || value->array().size() > max_items) return false;
    std::vector<std::string> parsed;
    parsed.reserve(value->array().size());
    for (const auto& item : value->array()) {
        if (!item.is_string() || item.string().size() > max_item_bytes) return false;
        parsed.push_back(item.string());
    }
    output = std::move(parsed);
    return true;
}

bool ascii_alnum(unsigned char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
}

bool identifier_shape(const std::string& value) {
    if (value.empty() || value.size() > 64 || !ascii_alnum(static_cast<unsigned char>(value.front()))) return false;
    return std::all_of(value.begin(), value.end(), [](char c) {
        return ascii_alnum(static_cast<unsigned char>(c)) || c == '-' || c == '_' || c == '.';
    });
}

bool version_shape(const std::string& value) {
    std::size_t first = value.find('.');
    std::size_t second = first == std::string::npos ? std::string::npos : value.find('.', first + 1);
    if (first == std::string::npos || second == std::string::npos || value.find('.', second + 1) != std::string::npos) return false;
    const auto numeric = [](const std::string& part) {
        return !part.empty() && std::all_of(part.begin(), part.end(), [](char c) {
            const auto byte = static_cast<unsigned char>(c);
            return byte >= '0' && byte <= '9';
        });
    };
    return numeric(value.substr(0, first)) && numeric(value.substr(first + 1, second - first - 1)) && numeric(value.substr(second + 1));
}

bool safe_label_text(const std::string& value, std::size_t maximum) {
    return !value.empty() && value.size() <= maximum &&
           std::all_of(value.begin(), value.end(), [](unsigned char ch) { return ch >= 0x20 && ch != 0x7f; });
}

bool dangerous_permission(const std::string& permission) {
    static const char* denied[] = {"system.", "database.", "credentials.", "network.write"};
    for (const char* prefix : denied) {
        if (permission.rfind(prefix, 0) == 0) return true;
    }
    if (permission.rfind("process.", 0) == 0 && permission != "process.execute_restricted") return true;
    return false;
}

bool safe_python_entry(const std::string& entry) {
    if (entry.empty() || entry.size() > 120 || entry.front() == 47 || entry.front() == 92) return false;
    if (entry.find("..") != std::string::npos || entry.find(static_cast<char>(92)) != std::string::npos) return false;
    if (entry.size() < 4 || entry.compare(entry.size() - 3, 3, ".py") != 0) return false;
    return std::all_of(entry.begin(), entry.end(), [](char ch) {
        return std::isalnum(static_cast<unsigned char>(ch)) || ch == '_' || ch == '-' || ch == '.' || ch == '/';
    });
}

bool safe_argument(const std::string& argument) {
    if (argument.size() > 256) return false;
    return std::all_of(argument.begin(), argument.end(), [](unsigned char ch) { return ch >= 0x20; });
}

} // namespace

const std::string& JsonValue::string() const { return is_string() ? std::get<std::string>(value_) : empty_string(); }
const JsonValue::Array& JsonValue::array() const { return is_array() ? std::get<Array>(value_) : empty_array(); }
const JsonValue::Object& JsonValue::object() const { return is_object() ? std::get<Object>(value_) : empty_object(); }
const JsonValue* JsonValue::find(const std::string& key) const {
    if (!is_object()) return nullptr;
    const auto it = std::get<Object>(value_).find(key);
    return it == std::get<Object>(value_).end() ? nullptr : &it->second;
}

bool parse_json(const std::string& text, JsonValue& value, std::string& error) {
    error.clear();
    value = JsonValue{};
    JsonParser parser(text);
    return parser.parse(value, error);
}

ModuleValidationResult validate_module_manifest_text(const std::string& text, ModuleManifest& manifest) {
    ModuleValidationResult result;
    manifest = ModuleManifest{};
    if (text.size() > kMaxModuleManifestBytes) {
        result.errors.push_back("manifest exceeds the 65536-byte limit");
        return result;
    }
    JsonValue root;
    std::string parse_error;
    if (!parse_json(text, root, parse_error)) {
        result.errors.push_back("JSON parse failed: " + parse_error);
        return result;
    }
    if (!root.is_object()) {
        result.errors.push_back("manifest root must be an object");
        return result;
    }

    manifest.id = string_field(root, "id", 64);
    manifest.version = string_field(root, "version", 32);
    manifest.display_name = string_field(root, "display_name", 80);

    if (!identifier_shape(manifest.id)) result.errors.push_back("id must be a bounded alphanumeric module identifier");
    if (!version_shape(manifest.version)) result.errors.push_back("version must use numeric major.minor.patch form");
    if (!safe_label_text(manifest.display_name, 80)) result.errors.push_back("display_name must be bounded printable text without control characters");

    if (!strings_from_array(root.find("permissions"), manifest.permissions,
                            kMaxManifestPermissions, 64)) {
        result.errors.push_back("permissions must contain at most 32 bounded strings");
    }
    if (!strings_from_array(root.find("hardware"), manifest.hardware,
                            kMaxManifestHardwareEntries, 64)) {
        result.errors.push_back("hardware must contain at most 32 bounded strings");
    }
    for (const auto& permission : manifest.permissions) {
        if (!identifier_shape(permission)) result.errors.push_back("invalid permission identifier");
        if (dangerous_permission(permission)) result.errors.push_back("permission is not allowed for declarative modules");
    }
    for (const auto& hardware : manifest.hardware) {
        if (!identifier_shape(hardware)) result.errors.push_back("invalid hardware identifier");
    }

    const auto* actions = root.find("actions");
    if (!actions || !actions->is_array() || actions->array().empty()) {
        result.errors.push_back("actions must be a non-empty array");
    }
    else if (actions->array().size() > kMaxManifestActions) {
        result.errors.push_back("actions exceed the 32-action limit");
    }
    else {
        std::set<std::string> action_ids;
        for (const auto& item : actions->array()) {
            if (!item.is_object()) {
                result.errors.push_back("each action must be an object");
                continue;
            }
            ModuleActionManifest action;
            action.id = string_field(item, "id", 64);
            action.title = string_field(item, "title", 80);
            action.kind = string_field(item, "kind", 16);
            if (!identifier_shape(action.id)) result.errors.push_back("invalid action id");
            if (!action_ids.insert(action.id).second) result.errors.push_back("duplicate action id");
            if (!safe_label_text(action.title, 80)) result.errors.push_back("action title must be bounded printable text");
            if (action.kind != "inspect" && action.kind != "analyze" && action.kind != "report" && action.kind != "command") {
                result.errors.push_back("action kind must be inspect/analyze/report/command");
            }
            if (action.kind == "command") {
                action.runtime = string_field(item, "runtime", 16);
                action.entry = string_field(item, "entry", 120);
                if (!strings_from_array(item.find("args"), action.args,
                                        kMaxManifestCommandArguments, 256)) {
                    result.errors.push_back("command args must contain at most 32 bounded strings");
                }
                if (const auto* timeout = item.find("timeout_ms")) {
                    if (!timeout->is_number()) result.errors.push_back("command timeout_ms must be numeric");
                    else {
                        const double milliseconds = timeout->number();
                        if (!std::isfinite(milliseconds) || milliseconds < 250 || milliseconds > 10000 ||
                            std::floor(milliseconds) != milliseconds) {
                            result.errors.push_back("command timeout_ms must be an integer from 250 to 10000");
                        } else {
                            action.timeout_ms = static_cast<std::uint32_t>(milliseconds);
                        }
                    }
                }
                if (action.runtime != "python") result.errors.push_back("only the restricted python runtime is supported");
                if (!safe_python_entry(action.entry)) result.errors.push_back("command entry must be a bounded relative .py path");
                if (action.timeout_ms < 250 || action.timeout_ms > 10000) result.errors.push_back("command timeout_ms must be 250-10000");
                for (const auto& argument : action.args) {
                    if (!safe_argument(argument)) result.errors.push_back("unsafe command argument in action");
                }
            }
            manifest.actions.push_back(action);
        }
    }

    const auto has_command = std::any_of(manifest.actions.begin(), manifest.actions.end(), [](const auto& action) {
        return action.kind == "command";
    });
    const auto has_restricted_permission = std::find(manifest.permissions.begin(), manifest.permissions.end(), "process.execute_restricted") != manifest.permissions.end();
    if (has_command && !has_restricted_permission) {
        result.errors.push_back("command actions require the process.execute_restricted permission declaration");
    }
    if (!has_command && has_restricted_permission) {
        result.warnings.push_back("process.execute_restricted declared without command actions");
    }

    const auto* events = root.find("events");
    if (events) {
        if (!events->is_object()) result.errors.push_back("events must be an object");
        else {
            if (!strings_from_array(events->find("emits"), manifest.emits,
                                    kMaxManifestEventNames, 64)) {
                result.errors.push_back("events.emits must contain at most 64 bounded strings");
            }
            if (!strings_from_array(events->find("subscribes"), manifest.subscribes,
                                    kMaxManifestEventNames, 64)) {
                result.errors.push_back("events.subscribes must contain at most 64 bounded strings");
            }
        }
    }
    for (const auto& event_name : manifest.emits) if (!identifier_shape(event_name)) result.errors.push_back("invalid emitted event identifier");
    for (const auto& event_name : manifest.subscribes) if (!identifier_shape(event_name)) result.errors.push_back("invalid subscribed event identifier");

    if (manifest.hardware.empty()) result.warnings.push_back("manifest declares no hardware dependencies");
    result.valid = result.errors.empty();
    return result;
}

std::string module_manifest_summary(const ModuleManifest& manifest) {
    std::ostringstream output;
    output << manifest.display_name << " v" << manifest.version << ": "
           << manifest.actions.size() << " actions, "
           << manifest.permissions.size() << " permissions";
    return output.str();
}

} // namespace spectre::core
